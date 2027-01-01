// winnative: an address goes past WinDivert (the rules of when are in orchestra/orch_direct.h).
//
// WinDivert filters are fixed when the handle opens, so the address is taken away one level below: the Windows Filtering
// Platform asks the filters of one sublayer by weight and stops at the first PERMIT. A PERMIT filter for the address with the
// highest weight in WinDivert's own sublayer ends the question before WinDivert's callout is asked, the packet never leaves the
// kernel. It is a soft permit: the firewall, antivirus and VPN live in other sublayers and still decide for themselves.
//
// What has to hold:
//   - one filter per address. Thousands of conditions in one filter are compared one by one (30000: 8 MB/s), and adding
//     thousands of filters stops the network for ~2 s; 64 single ones cost ~0.4 ms each and nothing in traffic
//   - no filter outlives the driver. It refers to WinDivert's sublayer: the unloading driver cannot delete the sublayer then,
//     and the next start fails with FWP_E_ALREADY_EXISTS (0x80320009, reproduced on win10 2026-12-25). The session is dynamic
//     (the filters go with the process, killed or not), wn_direct_stop runs before the WinDivert handle closes, and
//     wn_WinDivertOpen tries again after that code
//   - the sublayer belongs to every program with WinDivert: while another one has a handle, our filter would hide the address
//     from it too. Then nothing goes past the engine
//   - without the events of new connections (applist_fast.c) nothing goes past the engine
// The session is opened before the sandbox and works after it. WN_DIRECT=0 turns all of it off.
//
// Downloads. The engine only gets copies of them, and the driver makes every copy on the processor that serves the network card.
// On win10 2026-12-26 one download made 1430 MB/s without Zapret and 102-115 with it, that processor had nothing left, and the
// copies came ten seconds late: exactly the heavy downloads were not seen here. So Windows itself is asked how much every TCP
// connection has received (downloads_look). With the address away: 293 MB/s, and a ping of 5 ms instead of 19.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tcpestats.h>
#include <fwpmu.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "orchestra/orch_direct.h"
#include "stood.h"

// not in the headers of mingw: outgoing and incoming packets, IPv4 and IPv6, and WinDivert's sublayers there (sys/windivert.c)
static const GUID LAYER[4] = {
	{0x1e5c9fae,0x8a84,0x4135,{0xa3,0x31,0x95,0x0b,0x54,0x22,0x9e,0xcd}}, {0xc86fd1bf,0x21cd,0x497e,{0xa0,0xbb,0x17,0x42,0x5c,0x88,0x5c,0x58}},
	{0xa3b3ab6b,0x3564,0x488c,{0x91,0x17,0xf3,0x4e,0x82,0x14,0x27,0x63}}, {0xf52032cb,0x991c,0x46e7,{0x97,0x1d,0x26,0x01,0x45,0x9a,0x91,0xca}} };
static const GUID SUBLAYER[4] = {
	{0xB0BB07C6,0x3B3B,0x41FE,{0x83,0x8B,0xD8,0x37,0xDD,0xB8,0x75,0x41}}, {0x82A99281,0x0389,0x4DE2,{0xAE,0x2D,0xA4,0x51,0x59,0x16,0x26,0x06}},
	{0x6672F761,0xA0F2,0x4578,{0x92,0x50,0x09,0x03,0x0D,0x4E,0x8C,0x46}}, {0xD7674846,0x3AB5,0x4E93,{0x82,0xD0,0x2F,0xCC,0x03,0xA2,0x88,0x7A}} };
static const GUID REMOTE_ADDRESS = {0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
static const GUID LOCAL_INTERFACE = {0x4cd62a49,0x59c3,0x4969,{0xb7,0xf3,0xbd,0xa5,0xd3,0x28,0x90,0xa4}};
#define SESSION_DYNAMIC 1u
#define OTHERS_EVERY_MS 5000
#define OTHERS_TELL_MS 20000

static HANDLE engine, wake, worker;
static volatile LONG running;      // 0 off, 1 on, 2 stopping, 3 given up until the next start
static CRITICAL_SECTION cs;
static bool cs_ready;
static orch_direct table;

// told once per start, from the worker thread. code: the Windows error, 0 = another program uses WinDivert
void (*wn_direct_off_hook)(unsigned long code) = NULL;
static bool told_code, told_others;
static ULONGLONG started;
// an address is back in the engine: how long it was away, why (orch_direct_why). from the worker thread
void (*wn_direct_back_hook)(const uint8_t ip[16], double seconds, int why) = NULL;
// Windows took this long to accept the filter. While the processor of the network card is busy to the last percent no filter gets
// in, the transfer stays in the engine all that time (win10 2026-12-26, 115 MB/s down and 37 up). stood: the longest time the
// packets stood meanwhile (stood.h), care: slow_here stays on. from the worker thread
void (*wn_direct_slow_hook)(const uint8_t ip[16], unsigned ms, bool back, unsigned stood, bool care) = NULL;
extern stood_watch wn_stood; // batch.c
int64_t wn_clock_ms(int64_t ticks);
#define SLOW_MS 1000
#define PAUSE_MS 3000
// the network stood while Windows was slow to put or take a filter: until the restart it is asked late and never under a full load.
// Also on while the last slow answer is not judged yet
static volatile LONG slow_here;
bool wn_direct_slow_here(void) { return slow_here; }

// ---- which addresses are heavy: every packet the engine gets, and every copy of the sniffing thread (split.c) ----
#define HEAT_LIMIT 400          // packets a second through the engine: ~5 Mbit/s of upload
#define HEAT_LIMIT_SNIFFED 1500 // copies of incoming data: ~17 Mbit/s of download
#define BURST_RATE (ORCH_BURST_PACKETS * 1000 / ORCH_BURST_MS) // at least so many a second (orch_heat_burst)
// what the engine does not touch goes past it from a much lower rate on, while the engine has something to do at all. Reports of
// 23-31.12.2026: 57 % of its loaded time were many small flows, nine tenths of them a torrent sending to hundreds of peers
#define HEAT_LIMIT_IDLE 5 // 200 peers share 3000 packets/s: 15 each (win10 31.12.2026: a limit of 30 let none of them go)
#define HEAT_ENGINE_BUSY 500
void (*wn_light_hook)(const uint8_t ip[16], unsigned rate) = NULL; // engine thread, twice in a row and below HEAT_LIMIT
void (*wn_hot_hook)(const uint8_t ip[16], unsigned rate, int seconds, bool down) = NULL; // engine thread. down: incoming data
static orch_heat heat_engine, heat_sniffed;
static struct { uint8_t ip[16]; unsigned rate; int seconds; } told[8]; // from the sniffing thread to the engine's
static volatile LONG ntold;

static bool remote_of(const uint8_t *p, size_t len, bool out, uint8_t ip[16])
{
	if (len >= 20 && (p[0] >> 4) == 4)
	{
		memset(ip, 0, 10);
		ip[10] = ip[11] = 0xFF;
		memcpy(ip + 12, p + (out ? 16 : 12), 4);
		return true;
	}
	if (len < 40 || (p[0] >> 4) != 6) return false;
	memcpy(ip, p + (out ? 24 : 8), 16);
	return true;
}

void wn_heat_packet(const uint8_t *p, size_t len, bool out)
{
	uint8_t ip[16];
	unsigned rate = 0;
	if (running != 1 || !wn_hot_hook || !remote_of(p, len, out, ip)) return;
	ULONGLONG now = GetTickCount64();
	// a heavy download keeps the processor of the network card in the driver without a break, and it is the one that ends the waits
	// of the idle ones: the worker's wait of one second took eleven (win10 2026-12-26). The engine still gets packets then
	static ULONGLONG woken;
	if (now - woken >= 1000) { woken = now; SetEvent(wake); }
	static ULONGLONG sec_at;
	static unsigned sec_n, engine_rate;
	sec_n++;
	if (now - sec_at >= 1000) { engine_rate = (unsigned)(sec_n * 1000ull / (now - sec_at)); sec_n = 0; sec_at = now; }
	int seconds = orch_heat_add(&heat_engine, ip, (uint32_t)now, engine_rate >= HEAT_ENGINE_BUSY ? HEAT_LIMIT_IDLE : HEAT_LIMIT, &rate);
	if (seconds && rate < HEAT_LIMIT)
	{
		if (seconds >= 2 && wn_light_hook) wn_light_hook(ip, rate);
		seconds = 0;
	}
	bool burst = !slow_here && orch_heat_burst(&heat_engine, ip, (uint32_t)now);
	if (seconds) wn_hot_hook(ip, rate, seconds, false);
	else if (burst) wn_hot_hook(ip, BURST_RATE, 1, false);
	while (ntold)
	{
		EnterCriticalSection(&cs);
		LONG i = ntold - 1;
		memcpy(ip, told[i].ip, 16);
		rate = told[i].rate;
		seconds = told[i].seconds;
		ntold = i;
		LeaveCriticalSection(&cs);
		wn_hot_hook(ip, rate, seconds, true);
	}
}

static void tell_engine(const uint8_t ip[16], unsigned rate, int seconds)
{
	EnterCriticalSection(&cs);
	if (ntold < (LONG)(sizeof(told) / sizeof(told[0])))
	{
		memcpy(told[ntold].ip, ip, 16);
		told[ntold].rate = rate;
		told[ntold].seconds = seconds;
		ntold++;
	}
	LeaveCriticalSection(&cs);
}

void wn_heat_sniffed(const uint8_t *p, size_t len)
{
	uint8_t ip[16];
	unsigned rate = 0;
	if (running != 1 || !remote_of(p, len, false, ip)) return;
	uint32_t now = (uint32_t)GetTickCount64();
	int seconds = orch_heat_add(&heat_sniffed, ip, now, HEAT_LIMIT_SNIFFED, &rate);
	bool burst = !slow_here && orch_heat_burst(&heat_sniffed, ip, now);
	if (seconds) tell_engine(ip, rate, seconds);
	else if (burst) tell_engine(ip, BURST_RATE, 1);
}

// ---- heavy downloads, from the counters of Windows (the worker thread, once a second) ----
#define DL_PACKET 1400
#define DL_CONNS 512
typedef struct { uint8_t ip[16]; uint16_t lport, rport; ULONG64 bytes; bool seen; } dl_conn;
static dl_conn dl[DL_CONNS];
static int ndl;

static void dl_note(const uint8_t ip[16], uint16_t lport, uint16_t rport, bool known, ULONG64 bytes, unsigned ms, dl_conn *sum, int *nsum)
{
	int i;
	for (i = 0; i < ndl; i++) if (dl[i].lport == lport && dl[i].rport == rport && !memcmp(dl[i].ip, ip, 16)) break;
	if (i == ndl)
	{
		if (ndl == DL_CONNS) return;
		memcpy(dl[ndl].ip, ip, 16);
		dl[ndl].lport = lport; dl[ndl].rport = rport; dl[ndl].bytes = bytes; dl[ndl].seen = true;
		ndl++;
		return;
	}
	ULONG64 got = known && bytes > dl[i].bytes ? bytes - dl[i].bytes : 0;
	dl[i].bytes = bytes;
	dl[i].seen = true;
	if (got * 1000 / ms < 50000) return;
	for (i = 0; i < *nsum; i++) if (!memcmp(sum[i].ip, ip, 16)) break;
	if (i == *nsum)
	{
		if (*nsum == 32) return;
		memcpy(sum[i].ip, ip, 16);
		sum[i].bytes = 0;
		(*nsum)++;
	}
	sum[i].bytes += got;
}

static void downloads_look(void)
{
	static ULONGLONG at;
	static uint64_t was;
	static void *buf;
	static ULONG cap;
	static bool refused;
	MIB_IPSTATS st;
	uint64_t in = 0;
	ULONGLONG now = GetTickCount64();
	unsigned ms = at && now > at ? (unsigned)(now - at) : 1000;
	if (at && ms < 900) return; // woken for something else
	if (!GetIpStatisticsEx(&st, AF_INET)) in += st.dwInReceives;
	if (!GetIpStatisticsEx(&st, AF_INET6)) in += st.dwInReceives;
	bool busy = at && in > was && (in - was) * 1000 / ms >= HEAT_LIMIT_SNIFFED;
	at = now;
	was = in;
	// the lists of connections are only read while the computer receives much
	if (!busy || refused) { ndl = 0; return; }
	dl_conn sum[32];
	int nsum = 0;
	for (int i = 0; i < ndl; i++) dl[i].seen = false;
	for (int six = 0; six < 2; six++)
	{
		ULONG need = cap;
		ULONG r = six ? GetTcp6Table(buf, &need, FALSE) : GetTcpTable(buf, &need, FALSE);
		if (r == ERROR_INSUFFICIENT_BUFFER)
		{
			void *b = realloc(buf, need + 4096);
			if (!b) return;
			buf = b;
			cap = need = need + 4096;
			r = six ? GetTcp6Table(buf, &need, FALSE) : GetTcpTable(buf, &need, FALSE);
		}
		if (r) continue;
		DWORD n = *(DWORD *)buf;
		for (DWORD i = 0; i < n && running == 1; i++)
		{
			uint8_t ip[16];
			uint16_t lport, rport;
			MIB_TCPROW *r4 = &((MIB_TCPTABLE *)buf)->table[six ? 0 : i];
			MIB_TCP6ROW *r6 = &((MIB_TCP6TABLE *)buf)->table[six ? i : 0];
			if ((six ? (DWORD)r6->State : r4->dwState) != MIB_TCP_STATE_ESTAB) continue;
			if (six) { memcpy(ip, &r6->RemoteAddr, 16); lport = (uint16_t)r6->dwLocalPort; rport = (uint16_t)r6->dwRemotePort; }
			else
			{
				uint8_t *a = (uint8_t *)&r4->dwRemoteAddr;
				if (a[0] == 127 || a[0] == 10 || (a[0] == 192 && a[1] == 168)) continue;
				memset(ip, 0, 10); ip[10] = ip[11] = 0xFF; memcpy(ip + 12, a, 4);
				lport = (uint16_t)r4->dwLocalPort; rport = (uint16_t)r4->dwRemotePort;
			}
			TCP_ESTATS_DATA_RW_v0 rw = { 0 };
			TCP_ESTATS_DATA_ROD_v0 rod;
			memset(&rod, 0, sizeof(rod));
			r = six ? GetPerTcp6ConnectionEStats(r6, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof(rw), NULL, 0, 0, (PUCHAR)&rod, 0, sizeof(rod))
				: GetPerTcpConnectionEStats(r4, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof(rw), NULL, 0, 0, (PUCHAR)&rod, 0, sizeof(rod));
			if (r) continue;
			bool known = rw.EnableCollection == TRUE;
			if (!known)
			{
				rw.EnableCollection = TRUE;
				r = six ? SetPerTcp6ConnectionEStats(r6, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof(rw), 0)
					: SetPerTcpConnectionEStats(r4, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof(rw), 0);
				if (r == ERROR_ACCESS_DENIED)
				{
					refused = true;
					printf("direct: Windows does not tell the speed of downloads, error %lu\n", r);
					fflush(stdout);
					return;
				}
			}
			dl_note(ip, lport, rport, known, known ? rod.ThruBytesReceived : 0, ms, sum, &nsum); // counted from now on
		}
	}
	int k = 0;
	for (int i = 0; i < ndl; i++) if (dl[i].seen) dl[k++] = dl[i];
	ndl = k;
	for (int i = 0; i < nsum; i++)
	{
		unsigned rate = (unsigned)(sum[i].bytes * 1000 / ms / DL_PACKET);
		if (rate >= HEAT_LIMIT_SNIFFED) tell_engine(sum[i].ip, rate, 1);
	}
}

static bool is_v4(const uint8_t ip[16])
{
	static const uint8_t p[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
	return !memcmp(ip, p, 12);
}

static DWORD filters_add(const uint8_t ip[16], bool in_only, uint64_t id[2])
{
	int first = is_v4(ip) ? 0 : 2;
	UINT64 weight = ~0ull;
	FWP_BYTE_ARRAY16 a6;
	FWPM_FILTER_CONDITION0 c;
	memset(&c, 0, sizeof(c));
	c.fieldKey = REMOTE_ADDRESS;
	c.matchType = FWP_MATCH_EQUAL;
	if (!first)
	{
		c.conditionValue.type = FWP_UINT32;
		c.conditionValue.uint32 = (UINT32)ip[12] << 24 | (UINT32)ip[13] << 16 | (UINT32)ip[14] << 8 | ip[15];
	}
	else
	{
		memcpy(a6.byteArray16, ip, 16);
		c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
		c.conditionValue.byteArray16 = &a6;
	}
	id[0] = id[1] = 0;
	// all that is asked for or nothing. 0 is the outgoing layer, 1 the incoming one
	DWORD r = FwpmTransactionBegin0(engine, 0);
	if (r) return r;
	for (int k = in_only ? 1 : 0; k < 2; k++)
	{
		FWPM_FILTER0 f;
		memset(&f, 0, sizeof(f));
		f.displayData.name = L"Zapret: a transfer that needs no bypass";
		f.layerKey = LAYER[first + k];
		f.subLayerKey = SUBLAYER[first + k];
		f.weight.type = FWP_UINT64;
		f.weight.uint64 = &weight;
		f.action.type = FWP_ACTION_PERMIT;
		f.numFilterConditions = 1;
		f.filterCondition = &c;
		if ((r = FwpmFilterAdd0(engine, &f, NULL, &id[k]))) break;
	}
	if (!r) r = FwpmTransactionCommit0(engine);
	else FwpmTransactionAbort0(engine);
	if (r) id[0] = id[1] = 0;
	return r;
}

static DWORD filters_delete(const uint64_t id[2])
{
	DWORD bad = 0;
	for (int k = 0; k < 2; k++)
	{
		if (!id[k]) continue;
		DWORD r = FwpmFilterDeleteById0(engine, id[k]);
		if (r && r != (DWORD)FWP_E_FILTER_NOT_FOUND) bad = r;
	}
	return bad;
}

// more handles of WinDivert than our own on one of the four layers. No answer from Windows counts as one too
static int own_in = 1; // ours that take incoming packets: the diverting one and the sniffing one (split.c). Outgoing: one
static bool others_on(HANDLE engine, int k)
{
	FWPM_FILTER_ENUM_TEMPLATE0 t;
	HANDLE en;
	FWPM_FILTER0 **f = NULL;
	UINT32 n = 0;
	int have = 0;
	memset(&t, 0, sizeof(t));
	t.layerKey = LAYER[k];
	t.enumType = FWP_FILTER_ENUM_OVERLAPPING;
	t.actionMask = 0xFFFFFFFF;
	if (FwpmFilterCreateEnumHandle0(engine, &t, &en)) return true;
	if (FwpmFilterEnum0(engine, en, 4096, &f, &n)) have = 1000;
	else
		for (UINT32 i = 0; i < n; i++)
			if ((f[i]->action.type & FWP_ACTION_FLAG_CALLOUT) && !memcmp(&f[i]->subLayerKey, &SUBLAYER[k], sizeof(GUID))) have++;
	if (f) FwpmFreeMemory0((void **)&f);
	FwpmFilterDestroyEnumHandle0(engine, en);
	return have > (k & 1 ? own_in : 1);
}

static bool others_use_windivert(HANDLE engine)
{
	for (int k = 0; k < 4; k++) if (others_on(engine, k)) return true;
	return false;
}

static void tell_off(DWORD code)
{
	bool *told = code ? &told_code : &told_others;
	// at a restart the engine before this one is still there for a moment: no other program
	if (*told || (!code && GetTickCount64() - started < OTHERS_TELL_MS)) return;
	*told = true;
	if (wn_direct_off_hook) wn_direct_off_hook(code);
}

static DWORD WINAPI worker_main(LPVOID arg)
{
	ULONGLONG looked = 0;
	bool others = false;
	int stuck = 0;
	struct { bool wait, sure, back; unsigned took; uint8_t ip[16]; } slowly = { .sure = slow_here };
	(void)arg;
	SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL); // a new connection waits for its address to come back
	while (running == 1)
	{
		int have;
		WaitForSingleObject(wake, slowly.wait ? STOOD_AFTER_MS : 1000); // and once a second from wn_heat_packet
		if (running != 1) break;
		if (slowly.wait && stood_due(&wn_stood, wn_clock_ms(0)))
		{
			int64_t stood = stood_verdict(&wn_stood);
			slowly.wait = false;
			if (stood >= STOOD_MS) slowly.sure = true;
			InterlockedExchange(&slow_here, slowly.sure);
			EnterCriticalSection(&cs);
			table.slow = slowly.sure;
			LeaveCriticalSection(&cs);
			if (wn_direct_slow_hook) wn_direct_slow_hook(slowly.ip, slowly.took, slowly.back, (unsigned)stood, slowly.sure);
		}
		downloads_look();
		for (;;)
		{
			ULONGLONG now = GetTickCount64();
			uint8_t ip[16];
			uint64_t id[2];
			EnterCriticalSection(&cs);
			int i = orch_direct_work(&table, now);
			bool add = i >= 0 && table.s[i].state == ORCH_DIRECT_ADDING, in_only = i >= 0 && table.s[i].in_only;
			if (i >= 0) { memcpy(ip, table.s[i].ip, 16); memcpy(id, table.s[i].id, sizeof(id)); }
			LeaveCriticalSection(&cs);
			if (i < 0) break;
			bool ok, slow = false;
			DWORD r = 0;
			stood_begin(&wn_stood, wn_clock_ms(0), slowly.wait);
			if (add)
			{
				if (!looked || now - looked >= OTHERS_EVERY_MS) { others = others_use_windivert(engine); looked = now; }
				if (others) tell_off(0);
				else if ((r = filters_add(ip, in_only, id))) tell_off(r);
				ok = !others && !r;
			}
			else ok = !(r = filters_delete(id));
			ULONGLONG took = GetTickCount64() - now;
			stood_end(&wn_stood, wn_clock_ms(0));
			if (took >= SLOW_MS)
			{
				InterlockedExchange(&slow_here, 1);
				if (!slowly.wait || took > slowly.took) { slowly.took = (unsigned)took; slowly.back = !add; memcpy(slowly.ip, ip, 16); }
				slowly.wait = true;
			}
			else if (!slowly.wait) wn_stood.from = 0;
			/* the processor of the network card is full: the filter got in when the load was nearly over (9-12 s, win10 2026-12-26).
			 * Asking for the next address now would only make Windows wait again */
			slow = took >= PAUSE_MS;
			EnterCriticalSection(&cs);
			table.slow = slow_here;
			if (add) memcpy(table.s[i].id, id, sizeof(id));
			double away = add ? 0 : (GetTickCount64() - table.s[i].since) / 1000.0;
			int why = table.s[i].why;
			orch_direct_done(&table, i, ok, GetTickCount64());
			if (slow) orch_direct_pause(&table, GetTickCount64());
			LeaveCriticalSection(&cs);
			if (!add) stuck = ok ? 0 : stuck + 1;
			if (!add && ok && wn_direct_back_hook) wn_direct_back_hook(ip, away, why);
			if (stuck >= 5)
			{
				// Windows keeps the filter (a game protection refuses changes): the address must come back all the same, the end of
				// the session takes all filters along
				InterlockedCompareExchange(&running, 3, 1);
				FwpmEngineClose0(engine);
				engine = NULL;
				tell_off(r);
				return 0;
			}
			if (!add && !ok) Sleep(20);
			if (running != 1) break;
		}
		// another program may have started WinDivert meanwhile
		ULONGLONG now = GetTickCount64();
		if (now - looked >= OTHERS_EVERY_MS)
		{
			EnterCriticalSection(&cs);
			have = orch_direct_count(&table);
			LeaveCriticalSection(&cs);
			if (have)
			{
				looked = now;
				if ((others = others_use_windivert(engine)))
				{
					tell_off(0);
					EnterCriticalSection(&cs);
					orch_direct_lift_all(&table);
					LeaveCriticalSection(&cs);
					SetEvent(wake);
				}
			}
		}
	}
	return 0;
}

// Windows tells the counters of connections (downloads_look) to administrators only, and the sandbox takes that away from the
// process. So this one thread keeps it: a copy of the token made before the sandbox, without a single privilege. It asks for
// counters and filters and touches nothing that comes from the network
static void keep_right(HANDLE thread)
{
	static HANDLE imp;
	HANDLE own, bare;
	if (!imp && OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &own))
	{
		if (CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &bare))
		{
			if (!DuplicateTokenEx(bare, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &imp)) imp = NULL;
			CloseHandle(bare);
		}
		CloseHandle(own);
	}
	if (!imp || !SetThreadToken(&thread, imp)) printf("direct: the thread has no rights of its own, error %lu\n", GetLastError());
}

// ---- a VPN tunnel goes past the engine as a whole ----
// What enters a tunnel is encrypted before the provider sees it: such a connection gets no strategy and no verdict. But every packet
// of it was still taken and given back, and whatever a VPN carries passes twice, inside the tunnel and outside (users' reports
// 2027-01-01: 8 % of the people, 14 % of all the load of the engine, 99 % of those packets only let through). One filter for the
// adapter ends that whatever the addresses. What comes out of the VPN program goes through the engine as before.
// DNS servers stay in sight: names from DNS answers serve the connections outside of the tunnel too. Not the ones in the tunnel's own
// network: sing-tun sends everything of the tunnel through such an address inside Windows (172.19.0.2, "DNS server" and the other end
// of every connection at once), with it in sight 3000-16000 packets a second stayed in the engine (win10 2027-01-01).
// A thread and a session of its own: the list of adapters took up to 800 ms while a VPN was starting, and the worker above has to
// bring addresses back at once
#define TUNNELS 4
#define TUNNEL_DNS 8
#define TUNNEL_DNS_MS 30000
enum { TUN_FREE = 0, TUN_ASKED, TUN_ON };
typedef struct { uint8_t ip[2][TUNNEL_DNS][16]; int n[2]; } dns_list; // IPv4 in the first 4 bytes, IPv6
static struct { unsigned idx; int state; NET_LUID luid; uint64_t id[4]; } tun[TUNNELS]; // idx and state under cs
static HANDLE tun_engine, tun_wake, tun_worker;
static ULONGLONG tun_pause; // under cs
static volatile LONG tun_lost; // Windows did not let the thread go in time: no second one beside it, tunnels stay in the engine until the restart

static bool dns_read(dns_list *d)
{
	ULONG flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME, size = 16384, r = ERROR_BUFFER_OVERFLOW;
	IP_ADAPTER_ADDRESSES *all = NULL;
	memset(d, 0, sizeof(*d));
	for (int k = 0; k < 4 && r == ERROR_BUFFER_OVERFLOW; k++)
	{
		free(all);
		if (!(all = malloc(size))) return false;
		r = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, all, &size);
	}
	if (!r)
		for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next)
			for (IP_ADAPTER_DNS_SERVER_ADDRESS *s = a->FirstDnsServerAddress; s; s = s->Next)
			{
				bool six = s->Address.lpSockaddr->sa_family == AF_INET6;
				uint8_t ip[16] = { 0 };
				if (six) memcpy(ip, &((struct sockaddr_in6 *)s->Address.lpSockaddr)->sin6_addr, 16);
				else if (s->Address.lpSockaddr->sa_family == AF_INET) memcpy(ip, &((struct sockaddr_in *)s->Address.lpSockaddr)->sin_addr, 4);
				else continue;
				bool have = d->n[six] == TUNNEL_DNS;
				for (int i = 0; i < d->n[six]; i++) have |= !memcmp(d->ip[six][i], ip, 16);
				if (!have) memcpy(d->ip[six][d->n[six]++], ip, 16);
			}
	free(all);
	return !r;
}

static bool in_net(const uint8_t *a, const uint8_t *b, unsigned bits)
{
	return !memcmp(a, b, bits / 8) && (!(bits % 8) || !((a[bits / 8] ^ b[bits / 8]) >> (8 - bits % 8)));
}

// the DNS servers in the network of this adapter are no reason to look into it
static void dns_outside(dns_list *d, NET_LUID luid)
{
	MIB_UNICASTIPADDRESS_TABLE *t = NULL;
	if (GetUnicastIpAddressTable(AF_UNSPEC, &t)) return;
	for (ULONG i = 0; i < t->NumEntries; i++)
	{
		const MIB_UNICASTIPADDRESS_ROW *r = &t->Table[i];
		bool six = r->Address.si_family == AF_INET6;
		const uint8_t *own = six ? (const uint8_t *)&r->Address.Ipv6.sin6_addr : (const uint8_t *)&r->Address.Ipv4.sin_addr;
		if (r->InterfaceLuid.Value != luid.Value || !r->OnLinkPrefixLength || r->OnLinkPrefixLength > (six ? 128 : 32)) continue;
		for (int k = 0; k < d->n[six];)
		{
			if (in_net(d->ip[six][k], own, r->OnLinkPrefixLength)) memcpy(d->ip[six][k], d->ip[six][--d->n[six]], 16);
			else k++;
		}
	}
	FreeMibTable(t);
}

static DWORD tunnel_filters_add(NET_LUID luid, dns_list dns, uint64_t id[4])
{
	UINT64 weight = ~0ull, adapter = luid.Value;
	dns_outside(&dns, luid);
	FWPM_FILTER_CONDITION0 c[TUNNEL_DNS + 2];
	FWP_RANGE0 range[TUNNEL_DNS + 1];
	orch_range r[TUNNEL_DNS + 1];
	memset(id, 0, 4 * sizeof(id[0]));
	DWORD e = FwpmTransactionBegin0(tun_engine, 0);
	if (e) return e;
	for (int k = 0; k < 4 && !e; k++)
	{
		int six = k / 2, n = dns.n[six] ? orch_all_but(dns.ip[six], dns.n[six], six ? 16 : 4, r) : 0;
		memset(c, 0, sizeof(c));
		c[0].fieldKey = LOCAL_INTERFACE;
		c[0].matchType = FWP_MATCH_EQUAL;
		c[0].conditionValue.type = FWP_UINT64;
		c[0].conditionValue.uint64 = &adapter;
		for (int i = 0; i < n; i++) // conditions on one field: any of them
		{
			if (six)
			{
				range[i].valueLow.type = range[i].valueHigh.type = FWP_BYTE_ARRAY16_TYPE;
				range[i].valueLow.byteArray16 = (FWP_BYTE_ARRAY16 *)r[i].lo;
				range[i].valueHigh.byteArray16 = (FWP_BYTE_ARRAY16 *)r[i].hi;
			}
			else
			{
				UINT32 lo, hi;
				memcpy(&lo, r[i].lo, 4);
				memcpy(&hi, r[i].hi, 4);
				range[i].valueLow.type = range[i].valueHigh.type = FWP_UINT32;
				range[i].valueLow.uint32 = ntohl(lo);
				range[i].valueHigh.uint32 = ntohl(hi);
			}
			c[i + 1].fieldKey = REMOTE_ADDRESS;
			c[i + 1].matchType = FWP_MATCH_RANGE;
			c[i + 1].conditionValue.type = FWP_RANGE_TYPE;
			c[i + 1].conditionValue.rangeValue = &range[i];
		}
		FWPM_FILTER0 f;
		memset(&f, 0, sizeof(f));
		f.displayData.name = L"Zapret: a VPN tunnel needs no bypass";
		f.layerKey = LAYER[k];
		f.subLayerKey = SUBLAYER[k];
		f.weight.type = FWP_UINT64;
		f.weight.uint64 = &weight;
		f.action.type = FWP_ACTION_PERMIT;
		f.numFilterConditions = (UINT32)n + 1;
		f.filterCondition = c;
		e = FwpmFilterAdd0(tun_engine, &f, NULL, &id[k]);
	}
	if (!e) e = FwpmTransactionCommit0(tun_engine);
	else FwpmTransactionAbort0(tun_engine);
	if (e) memset(id, 0, 4 * sizeof(id[0]));
	return e;
}

static bool tunnel_filters_delete(const uint64_t id[4])
{
	bool ok = true;
	for (int k = 0; k < 4; k++)
	{
		DWORD r = id[k] ? FwpmFilterDeleteById0(tun_engine, id[k]) : 0;
		if (r && r != (DWORD)FWP_E_FILTER_NOT_FOUND) ok = false;
	}
	return ok;
}

static bool adapter_alive(NET_LUID luid, unsigned idx)
{
	MIB_IF_ROW2 row;
	memset(&row, 0, sizeof(row));
	row.InterfaceLuid = luid;
	return !GetIfEntry2(&row) && row.InterfaceIndex == idx && row.OperStatus != IfOperStatusDown && row.OperStatus != IfOperStatusNotPresent && row.OperStatus != IfOperStatusLowerLayerDown;
}

static DWORD WINAPI tunnels_main(LPVOID arg)
{
	dns_list dns, fresh;
	ULONGLONG dns_at = 0, looked = 0;
	bool others = false, changed = false;
	int stuck = 0;
	(void)arg;
	memset(&dns, 0, sizeof(dns));
	while (running == 1 && !tun_lost && stuck < 5)
	{
		int busy = 0;
		for (int i = 0; i < TUNNELS; i++) busy += tun[i].state != TUN_FREE;
		if (WaitForSingleObject(tun_wake, busy ? 1000 : INFINITE) == WAIT_FAILED) Sleep(1000);
		if (running != 1 || tun_lost) break;
		ULONGLONG now = GetTickCount64();
		if (!looked || now - looked >= OTHERS_EVERY_MS) { others = others_use_windivert(tun_engine); looked = now; }
		if (!dns_at || now - dns_at >= TUNNEL_DNS_MS)
		{
			dns_at = now;
			changed = dns_read(&fresh) && memcmp(&fresh, &dns, sizeof(dns));
			if (changed) dns = fresh;
		}
		for (int i = 0; i < TUNNELS && running == 1 && !tun_lost; i++)
		{
			EnterCriticalSection(&cs);
			int state = tun[i].state;
			unsigned idx = tun[i].idx;
			LeaveCriticalSection(&cs);
			if (state == TUN_FREE) continue;
			DWORD r = 0;
			bool on = state == TUN_ON;
			if (!on)
			{
				if (others) tell_off(0);
				else if (!ConvertInterfaceIndexToLuid(idx, &tun[i].luid) && adapter_alive(tun[i].luid, idx))
				{
					if ((r = tunnel_filters_add(tun[i].luid, dns, tun[i].id))) tell_off(r);
					on = !r;
				}
			}
			else if (others || changed || !adapter_alive(tun[i].luid, idx))
			{
				on = !tunnel_filters_delete(tun[i].id); // the next connection in the tunnel asks again
				stuck = on ? stuck + 1 : 0;
			}
			EnterCriticalSection(&cs);
			tun[i].state = on ? TUN_ON : TUN_FREE;
			if (r || others) tun_pause = GetTickCount64() + (r ? ORCH_DIRECT_PAUSE_MS : OTHERS_EVERY_MS);
			LeaveCriticalSection(&cs);
		}
		changed = false;
	}
	// running 3: the other thread has given up. stuck: Windows keeps a filter, the end of the session takes it along
	bool clean = true;
	if (tun_lost) return 0; // its session is closed, and the filters with it
	for (int i = 0; i < TUNNELS; i++) if (tun[i].state == TUN_ON && !tunnel_filters_delete(tun[i].id)) clean = false;
	EnterCriticalSection(&cs);
	for (int i = 0; i < TUNNELS; i++) tun[i].state = TUN_FREE;
	tun_pause = ~0ull;
	LeaveCriticalSection(&cs);
	if (!clean) { FwpmEngineClose0(tun_engine); tun_engine = NULL; }
	return 0;
}

static void tunnels_start(void)
{
	if (!tun_engine || tun_lost) return;
	memset(tun, 0, sizeof(tun));
	tun_pause = 0;
	if (!tun_wake) tun_wake = CreateEventW(NULL, FALSE, FALSE, NULL);
	tun_worker = tun_wake ? CreateThread(NULL, 0, tunnels_main, NULL, CREATE_SUSPENDED, NULL) : NULL;
	if (tun_worker) { keep_right(tun_worker); ResumeThread(tun_worker); }
}

// running is not 1 any more
static void tunnels_stop(void)
{
	if (!tun_worker) return;
	SetEvent(tun_wake);
	bool over = WaitForSingleObject(tun_worker, 5000) == WAIT_OBJECT_0;
	CloseHandle(tun_worker);
	tun_worker = NULL;
	if (!over) InterlockedExchange(&tun_lost, 1);
	if (!over && tun_engine) { FwpmEngineClose0(tun_engine); tun_engine = NULL; }
}

// a connection begins in the tunnel of this adapter. true: its packets leave the engine or will in a moment
bool wn_tunnel_ask(unsigned idx)
{
	if (running != 1 || !tun_worker) return false;
	int at = -1;
	EnterCriticalSection(&cs);
	for (int i = 0; i < TUNNELS; i++)
	{
		if (tun[i].state != TUN_FREE && tun[i].idx == idx) { LeaveCriticalSection(&cs); return true; }
		if (tun[i].state == TUN_FREE && at < 0) at = i;
	}
	if (GetTickCount64() < tun_pause) at = -1;
	if (at >= 0) { tun[at].idx = idx; tun[at].state = TUN_ASKED; }
	LeaveCriticalSection(&cs);
	if (at >= 0) SetEvent(tun_wake);
	return at >= 0;
}

bool wn_tunnel_past(unsigned idx)
{
	bool on = false;
	if (running != 1 || !tun_worker) return false;
	EnterCriticalSection(&cs);
	for (int i = 0; i < TUNNELS; i++) on |= tun[i].state == TUN_ON && tun[i].idx == idx;
	LeaveCriticalSection(&cs);
	return on;
}

// the WinDivert handles are open, the sandbox is still ahead
void wn_direct_start(bool sniffing)
{
	char v[8];
	DWORD n = GetEnvironmentVariableA("WN_DIRECT", v, sizeof(v));
	if (running || (n && n < sizeof(v) && v[0] == '0')) return;
	FWPM_SESSION0 s;
	memset(&s, 0, sizeof(s));
	s.displayData.name = L"Zapret";
	s.flags = SESSION_DYNAMIC;
	s.txnWaitTimeoutInMSec = 1000;
	if (!engine && !tun_engine && !tun_lost && FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &s, &tun_engine)) tun_engine = NULL;
	// WinDivert is opened again when the network comes back, after the sandbox: the session of the first start is still there
	DWORD r = engine ? 0 : FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &s, &engine);
	for (int k = 0; !r && k < 4; k++)
	{
		FWPM_SUBLAYER0 *sub = NULL;
		r = FwpmSubLayerGetByKey0(engine, &SUBLAYER[k], &sub);
		if (sub) FwpmFreeMemory0((void **)&sub);
	}
	if (r)
	{
		printf("direct: off, code 0x%lx\n", r);
		if (engine) { FwpmEngineClose0(engine); engine = NULL; }
		return;
	}
	if (!cs_ready) { InitializeCriticalSection(&cs); cs_ready = true; }
	memset(&table, 0, sizeof(table));
	told_code = told_others = false;
	started = GetTickCount64();
	own_in = sniffing ? 2 : 1;
	if (!wake) wake = CreateEventW(NULL, FALSE, FALSE, NULL);
	InterlockedExchange(&running, 1);
	worker = wake ? CreateThread(NULL, 0, worker_main, NULL, CREATE_SUSPENDED, NULL) : NULL;
	if (worker) { keep_right(worker); ResumeThread(worker); }
	if (!worker) { InterlockedExchange(&running, 0); FwpmEngineClose0(engine); engine = NULL; return; }
	tunnels_start();
	printf("direct: heavy transfers without a bypass, heavy downloads and VPN tunnels go past the engine\n");
}

// before the WinDivert handle closes: the filters must be gone when the driver unloads
void wn_direct_stop(void)
{
	if (InterlockedCompareExchange(&running, 2, 1) != 1 && InterlockedCompareExchange(&running, 2, 3) != 3) return;
	SetEvent(wake);
	tunnels_stop();
	// a call into Windows waits at most for its own timeout of 1 s
	bool clean = WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0;
	CloseHandle(worker);
	worker = NULL;
	for (int i = 0; engine && clean && i < ORCH_DIRECT_MAX; i++)
		if (table.s[i].state != ORCH_DIRECT_FREE && filters_delete(table.s[i].id)) clean = false;
	// the end of a dynamic session takes its filters along
	if (!clean && engine) { FwpmEngineClose0(engine); engine = NULL; }
	InterlockedExchange(&running, 0);
}

bool wn_direct_on(void) { return running == 1; }

// for the line about the load: addresses with packets in the engine in the last two seconds, and those past it
unsigned wn_heat_addresses(void)
{
	unsigned n = 0;
	uint32_t now = (uint32_t)GetTickCount64();
	for (int i = 0; i < ORCH_HEAT_SLOTS; i++) n += heat_engine.s[i].used && now - heat_engine.s[i].t < 2000;
	return n;
}
unsigned wn_direct_away(void)
{
	if (running != 1) return 0;
	EnterCriticalSection(&cs);
	unsigned n = (unsigned)orch_direct_count(&table);
	LeaveCriticalSection(&cs);
	return n;
}

// the engine is done with this address for now
bool wn_direct_ask(const uint8_t ip[16], bool in_only)
{
	if (running != 1) return false;
	EnterCriticalSection(&cs);
	bool ok = orch_direct_ask(&table, ip, in_only, GetTickCount64());
	LeaveCriticalSection(&cs);
	if (ok) SetEvent(wake);
	return ok;
}

// was the engine blind to this address at some moment of the last ms milliseconds
bool wn_direct_blind(const uint8_t ip[16], uint64_t ms)
{
	if (!cs_ready) return false;
	EnterCriticalSection(&cs);
	bool blind = orch_direct_blind(&table, ip, ms, GetTickCount64());
	LeaveCriticalSection(&cs);
	return blind;
}

// a program opens a connection (applist_fast.c, before its first packet)
void wn_direct_connect(const uint8_t ip[16])
{
	if (running != 1) return;
	EnterCriticalSection(&cs);
	bool back = orch_direct_connect(&table, ip, GetTickCount64());
	LeaveCriticalSection(&cs);
	if (back) SetEvent(wake);
}
