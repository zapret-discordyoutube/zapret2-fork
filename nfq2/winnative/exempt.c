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
#define SESSION_DYNAMIC 1u
#define OTHERS_EVERY_MS 5000

static HANDLE engine, wake, worker;
static volatile LONG running;      // 0 off, 1 on, 2 stopping, 3 given up until the next start
static CRITICAL_SECTION cs;
static bool cs_ready;
static orch_direct table;

// told once per start, from the worker thread. code: the Windows error, 0 = another program uses WinDivert
void (*wn_direct_off_hook)(unsigned long code) = NULL;
static bool told_code, told_others;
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
static bool others_on(int k)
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

static bool others_use_windivert(void)
{
	for (int k = 0; k < 4; k++) if (others_on(k)) return true;
	return false;
}

static void tell_off(DWORD code)
{
	bool *told = code ? &told_code : &told_others;
	if (*told) return;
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
				if (!looked || now - looked >= OTHERS_EVERY_MS) { others = others_use_windivert(); looked = now; }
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
				if ((others = others_use_windivert()))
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
	own_in = sniffing ? 2 : 1;
	if (!wake) wake = CreateEventW(NULL, FALSE, FALSE, NULL);
	InterlockedExchange(&running, 1);
	worker = wake ? CreateThread(NULL, 0, worker_main, NULL, CREATE_SUSPENDED, NULL) : NULL;
	if (worker) { keep_right(worker); ResumeThread(worker); }
	if (!worker) { InterlockedExchange(&running, 0); FwpmEngineClose0(engine); engine = NULL; return; }
	printf("direct: heavy transfers without a bypass and heavy downloads go past the engine\n");
}

// before the WinDivert handle closes: the filters must be gone when the driver unloads
void wn_direct_stop(void)
{
	if (InterlockedCompareExchange(&running, 2, 1) != 1 && InterlockedCompareExchange(&running, 2, 3) != 3) return;
	SetEvent(wake);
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
