// Batched reinjection of unmodified packets.
// winws2 receives packets from windivert in bulk but reinjects them one by one : one syscall per packet.
// Here consecutive unmodified packets of the received bulk are collected and sent by one WinDivertSendEx call.
// Order of packets on the wire is preserved : anything else that is sent (modified packet, fake from lua)
// flushes the collected run first. Next receive flushes it too.
// The run must not outlive the receive loop : on quit and when the logical network disappears upstream returns
// from windivert_recv() before the next receive, frees the receive buffer and closes the filter handle.
// Both exits start with usleep(0), so usleep flushes the run as well. WinDivertClose forgets the run of the handle
// and never touches the collected packets : on quit the receive buffer is already freed when the handle is closed.
// Upstream sources are not changed. WinDivertRecvEx/WinDivertSend/WinDivertClose/usleep are redirected here
// by macros in compat.h.
// Set environment variable WINWS2_NO_BATCH=1 to turn batching off.

#include "windivert/windivert.h"
#include "send_lanes.h"
#include "load_log.h"
#include "slept.h"
#include "stood.h"

#undef WinDivertRecvEx
#undef WinDivertSend
#undef WinDivertClose
#undef usleep

/* split.c: the incoming data of downloads comes from a sniffing handle */
BOOL wn_split_recv(HANDLE handle, VOID *pPacket, UINT packetLen, UINT *pRecvLen, UINT64 flags, WINDIVERT_ADDRESS *pAddr, UINT *pAddrLen, LPOVERLAPPED lpOverlapped);
bool wn_split_is_sniffed(const WINDIVERT_ADDRESS *a);
void wn_split_close(HANDLE handle);
void wn_direct_stop(void); /* exempt.c */

static const uint8_t *rcv_buf = NULL;	// last receive buffer
static size_t rcv_size = 0;
static const WINDIVERT_ADDRESS *rcv_addr = NULL;	// last receive address array
static unsigned int rcv_addr_count = 0;
static HANDLE run_handle = NULL;	// collected run
static const uint8_t *run_pkt = NULL;
static size_t run_len = 0;
static const WINDIVERT_ADDRESS *run_addr = NULL;
static unsigned int run_count = 0;
static int batch_off = -1;

// how late the engine is. every packet carries the time the driver took it (QueryPerformanceCounter units). one thread
// handles all packets : while it is busy, every connection of the computer waits. upstream does not notice it, and the
// orchestrator took the packets that piled up meanwhile for an answerless site (user log 2026-12-22, 30 sites in a second)
// before: the part of the wait the engine still worked on earlier packets, what is left besides "busy" Windows took to hand the packet over
void (*wn_lag_hook)(long age, long busy, long before, unsigned packets, bool copy) = NULL; // copy: a copy of a download, the traffic itself did not wait
static LONGLONG hand_time = 0, told_stamp = 0, want_time = 0;
// what the engine waited for: the sends of its own thread, the looks at the list files (fast.c). since the last sample of
// wn_load_since
static LONGLONG send_ticks = 0;
static uint64_t send_count = 0;	// packets
static uint64_t send_errors = 0; static unsigned long send_last_error = 0; // packets Windows did not take
extern long long wn_files_ticks;
// the search for the program of a connection (applist_fast.c), the questions about network adapters (orch_engine.c)
long long wn_names_ticks = 0, wn_net_ticks = 0;
static long spent_send = 0, spent_files = 0, spent_names = 0, spent_net = 0;
// how often the engine touched memory that was not in its place since the last sample: with a full memory Windows takes pages away, and
// the engine waits for the disk without a call of its own. New memory counts too, so only a big number says something
unsigned wn_page_faults = 0;

typedef struct { DWORD cb, faults; SIZE_T sizes[8]; } memory_counters; // PROCESS_MEMORY_COUNTERS, psapi.h is not needed for it
static void faults_look(void)
{
	typedef BOOL (WINAPI *t_info)(HANDLE, memory_counters *, DWORD);
	static t_info info;
	static bool tried;
	static DWORD was;
	if (!tried)
	{
		tried = true;
		info = (t_info)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32GetProcessMemoryInfo");
	}
	memory_counters m = { .cb = sizeof(m) };
	if (!info || !info(GetCurrentProcess(), &m, sizeof(m))) return;
	wn_page_faults = was ? (unsigned)(m.faults - was) : 0;
	was = m.faults;
}

// The memory the engine works with stays in its place. With a full memory Windows takes pages of quiet programs away, the engine is
// quiet between two packets, and every page it needs then is a read from a disk that is busy with the pages of all the others: a user's
// report 2026-12-29, memory 95 % full: 1156 pages came back in 6.9 s, 1 packet, 0 ms of work, the network stood.
// The pages are locked (VirtualLock). A hard minimum of the working set alone was not enough on win10: a cleaner of the memory takes
// them all the same. Called when the engine has loaded and once a minute (load_watch.c), for what came since. WN_KEEP=0 turns it off
#define KEEP_MORE ((SIZE_T)8 << 20)
#define KEEP_MOST ((SIZE_T)96 << 20)
static SIZE_T keep_walk(bool lock, unsigned long *error)
{
	static const wchar_t *const mine[] = { NULL, L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"msvcrt.dll", L"ws2_32.dll", L"WinDivert.dll" };
	SIZE_T sum = 0;
	MEMORY_BASIC_INFORMATION r;
	for (char *p = NULL; VirtualQuery(p, &r, sizeof(r)); )
	{
		char *next = (char *)r.BaseAddress + r.RegionSize;
		if (next <= p) break;
		p = next;
		if (r.State != MEM_COMMIT || (r.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || sum + r.RegionSize > KEEP_MOST) continue;
		bool take = r.Type == MEM_PRIVATE;
		for (unsigned i = 0; !take && r.Type == MEM_IMAGE && i < sizeof(mine) / sizeof(mine[0]); i++)
			take = (void *)GetModuleHandleW(mine[i]) == r.AllocationBase;
		if (!take) continue;
		if (lock && !VirtualLock(r.BaseAddress, r.RegionSize)) { *error = GetLastError(); continue; } // freed meanwhile, or not to be had
		sum += r.RegionSize;
	}
	return sum;
}

void wn_keep_memory(void)
{
	static SIZE_T room;
	static bool off, told;
	const char *v = told ? NULL : getenv("WN_KEEP");
	if (v && *v == '0') off = true;
	if (off) return;
	unsigned long error = 0;
	SIZE_T want = keep_walk(false, NULL) + KEEP_MORE; // Windows locks no more than the minimum of the working set, that is all it is for: the locks hold the pages, not the minimum
	if (want > room)
	{
		if (SetProcessWorkingSetSizeEx(GetCurrentProcess(), want, want + ((SIZE_T)256 << 20), QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE)) room = want;
		else { error = GetLastError(); off = true; } // Windows has no memory to promise
	}
	SIZE_T kept = off ? 0 : keep_walk(true, &error);
	if (told) return;
	told = true;
	if (kept) printf("memory: %u MB of the engine are kept in memory\n", (unsigned)(kept >> 20));
	else printf("memory: Windows does not keep the engine in memory, error %lu\n", error);
	fflush(stdout);
}

/* early.c: the packets of the time the engine loads */
void wn_early_stop(void);
void wn_say(const char *line); /* fast.c */

static LONGLONG qpc(void)
{
	LARGE_INTEGER t;
	QueryPerformanceCounter(&t);
	return t.QuadPart;
}

static long ticks_ms(LONGLONG d)
{
	static LARGE_INTEGER f;
	if (!f.QuadPart) QueryPerformanceFrequency(&f);
	return d <= 0 ? 0 : (long)(d * 1000 / f.QuadPart);
}

// the clock of the packets in ms, 64 bits: ticks_ms ends at 24 days. 0 = now
int64_t wn_clock_ms(int64_t ticks)
{
	LARGE_INTEGER f;
	QueryPerformanceFrequency(&f);
	return (ticks ? ticks : qpc()) * 1000 / f.QuadPart;
}

long wn_batch_age_ms(void)
{
	return rcv_addr && rcv_addr_count && rcv_addr[0].Timestamp ? ticks_ms(qpc() - rcv_addr[0].Timestamp) : 0;
}

// a bulk is handed to the engine (split.c)
void wn_batch_handed(void)
{
	hand_time = qpc();
}

// the engine is free and waits for packets from here on
void wn_batch_wanted(void)
{
	want_time = qpc();
}

static uint64_t ft64(FILETIME t)
{
	return ((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime;
}

// what the time went to: *own = processor time of this thread (ms), *cpu = how busy the computer was (percent), both since
// the last sample. without "want" the sample is only renewed, once a second. a long "busy" with a small *own means that
// Windows took the processor away (or a disk was waited for), not that the engine had much to do
bool wn_load_since(bool want, long *own, int *cpu)
{
	static LONGLONG at = 0;
	static uint64_t was_own, was_idle, was_all;
	LONGLONG now = qpc();
	if (!want && at && ticks_ms(now - at) < 1000) return false;
	FILETIME c, e, k, u, idle, sk, su;
	if (!GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u) || !GetSystemTimes(&idle, &sk, &su)) return false;
	uint64_t t_own = ft64(k) + ft64(u), t_idle = ft64(idle), t_all = ft64(sk) + ft64(su); // kernel time includes idle
	bool ok = at && t_all > was_all;
	if (ok)
	{
		*own = (long)((t_own - was_own) / 10000);
		*cpu = 100 - (int)((t_idle - was_idle) * 100 / (t_all - was_all));
		if (*cpu < 0) *cpu = 0;
	}
	static LONGLONG was_send, was_files, was_names, was_net;
	spent_send = ticks_ms(send_ticks - was_send); spent_files = ticks_ms(wn_files_ticks - was_files);
	spent_names = ticks_ms(wn_names_ticks - was_names); spent_net = ticks_ms(wn_net_ticks - was_net);
	was_send = send_ticks; was_files = wn_files_ticks; was_names = wn_names_ticks; was_net = wn_net_ticks;
	faults_look();
	at = now; was_own = t_own; was_idle = t_idle; was_all = t_all;
	return ok;
}

// how full the memory of the computer is, percent: with a full one Windows drops its file cache, and every look at a file is a wait
// for the disk
unsigned wn_memory_load(void)
{
	MEMORYSTATUSEX m = { .dwLength = sizeof(m) };
	return GlobalMemoryStatusEx(&m) ? (unsigned)m.dwMemoryLoad : 0;
}

// what the engine did while there was much to do: speed, delay, its threads (load_log.h says when a line is due). the
// orchestrator writes it into its journal, the engines without it print one line
void (*wn_load_hook)(const load_line *l, const lane_stats *s, int engine_cpu, int all_cpu) = NULL;

// what one packet costs on its way back to the network, tenths of a microsecond since the last call: the driver and Windows, not
// the engine. it says how much one connection can get through at all, and whether threads for sending would help here
unsigned wn_send_cost(void)
{
	static LONGLONG was_ticks;
	static uint64_t was_count;
	LARGE_INTEGER f;
	QueryPerformanceFrequency(&f);
	uint64_t n = send_count - was_count;
	unsigned r = n ? (unsigned)((double)(send_ticks - was_ticks) * 1e7 / (double)f.QuadPart / (double)n) : 0;
	was_ticks = send_ticks; was_count = send_count;
	return r;
}

static void load_check(void)
{
	static uint64_t was_own, was_all;
	static lane_stats was;
	load_line l;
	enum load_say say = load_tick(GetTickCount64(), &l);
	if (say == LOAD_NOTHING) return;
	FILETIME c, e, k, u;
	uint64_t own = 0, all = 0;
	if (GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u)) own = ft64(k) + ft64(u);
	if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) all = ft64(k) + ft64(u);
	lane_stats s, d;
	lanes_stats(&s);
	s.errors += send_errors;
	if (send_errors) s.last_error = send_last_error;
	if (say == LOAD_LINE)
	{
		// percent of one processor, over the loaded seconds
		uint64_t span = (uint64_t)l.secs * 10000000;
		int own_pct = (int)((own - was_own) * 100 / span), all_pct = (int)((all - was_all) * 100 / span);
		d = s;
		d.by_lanes -= was.by_lanes; d.by_engine -= was.by_engine; d.waits -= was.waits; d.moved -= was.moved; d.errors -= was.errors;
		if (wn_load_hook) wn_load_hook(&l, &d, own_pct, all_pct);
		else
		{
			char line[600];
			snprintf(line, sizeof(line), "load: %u s, %.0f Mbit/s, %llu packets/s, longest wait %ld ms, a packet is sent in %.1f us, engine thread %d%%, all threads %d%%, send threads %u (%llu%% of packets, queue up to %u, moved %llu, waited %llu times), send errors %llu; memory of the computer %u%% used%s\n",
				l.secs, (double)l.bytes * 8 / 1e6 / l.secs, (unsigned long long)(l.sent / l.secs), l.late, wn_send_cost() / 10.0, own_pct, all_pct, d.lanes,
				(unsigned long long)(l.sent ? d.by_lanes * 100 / l.sent : 0), d.depth, (unsigned long long)d.moved, (unsigned long long)d.waits, (unsigned long long)d.errors, wn_memory_load(), l.over ? ", over" : "");
			wn_say(line); // written by another thread: a busy disk must not stop the engine
		}
	}
	was_own = own; was_all = all; was = s;
}

void wn_spent(long *send, long *files, long *names, long *net) { *send = spent_send; *files = spent_files; *names = spent_names; *net = spent_net; }

// the part of the last wait that was a sleep of the computer, ms (slept.h)
long wn_slept_ms = 0;
stood_watch wn_stood; // a slow answer of Windows about a filter (exempt.c)
static long slept_ms(LONGLONG now, LONGLONG stamp)
{
	static slept_watch w;
	static LARGE_INTEGER f;
	if (!f.QuadPart) QueryPerformanceFrequency(&f);
	int64_t ms = now * 1000 / f.QuadPart; // 64 bits: ticks_ms ends at 24 days
	ULONGLONG awake;
	if (slept_due(&w, ms) && QueryUnbiasedInterruptTime(&awake)) slept_look(&w, ms, (int64_t)(awake / 10000));
	return (long)slept_part(&w, ms, stamp * 1000 / f.QuadPart);
}

static void lag_check(void)
{
	// a receive without new packets (a timeout, a control request) leaves the old bulk in the buffer
	if (!rcv_addr || !rcv_addr_count || !rcv_addr[0].Timestamp || rcv_addr[0].Timestamp == told_stamp) return;
	told_stamp = rcv_addr[0].Timestamp;
	LONGLONG now = qpc();
	long late = ticks_ms(now - told_stamp);
	wn_slept_ms = slept_ms(now, told_stamp);
	bool copy = wn_split_is_sniffed(&rcv_addr[0]);
	if (!copy)
	{
		// the packets that came while the engine loaded waited for the start, not for its work: the line "loaded in" tells that
		static LONGLONG first;
		if (!first) first = now;
		if (told_stamp >= first) load_late(late - wn_slept_ms);
		int64_t stamp = wn_clock_ms(told_stamp);
		stood_bulk(&wn_stood, stamp, stamp + late - wn_slept_ms);
	}
	// every packet of the bulk while Windows is slow with a filter: the stop may lie inside it. else the last one is enough
	unsigned all = 0;
	while (all < rcv_addr_count && rcv_addr[all].Timestamp >= told_stamp) all++;
	for (unsigned i = wn_stood.from ? 0 : all; i < all; i++)
		if (!rcv_addr[i].Outbound) stood_in(&wn_stood, copy, wn_clock_ms(rcv_addr[i].Timestamp));
	if (!wn_stood.from)
		for (unsigned i = all; i-- > 0;)
			if (!rcv_addr[i].Outbound) { stood_in(&wn_stood, copy, wn_clock_ms(rcv_addr[i].Timestamp)); break; }
	if (!wn_lag_hook) return;
	unsigned n = 0;
	while (n < rcv_addr_count && rcv_addr[n].Timestamp >= told_stamp) n++;
	long before = want_time ? ticks_ms(want_time - told_stamp) - wn_slept_ms : 0;
	wn_lag_hook(ticks_ms(now - told_stamp), hand_time ? ticks_ms(now - hand_time) : -1, before < 0 ? 0 : before, n, copy);
}

// the threads that send (send_lanes.h) are off unless asked for. on win10 2026-12-25 with 8 uploads they gave from 0.2 to 3 times the
// speed of one thread: a virtual machine whose processors are taken away loses more in the driver than it wins. the line about the
// load tells what a send costs on real computers, then it is decided again
_Static_assert(sizeof(lane_addr) == sizeof(WINDIVERT_ADDRESS) && WINDIVERT_BATCH_MAX <= 256, "send_lanes.h");

static unsigned long send_now(void *h, const uint8_t *pkt, size_t len, const lane_addr *a, unsigned n)
{
	UINT sent;
	return WinDivertSendEx((HANDLE)h, pkt, (UINT)len, &sent, 0, (const WINDIVERT_ADDRESS *)a, n * sizeof(WINDIVERT_ADDRESS), NULL) ? 0 : GetLastError();
}

static bool to_lanes(HANDLE h, const uint8_t *pkt, size_t len, const WINDIVERT_ADDRESS *a, unsigned n)
{
	static int off = -1;
	if (off < 0)
	{
		const char *v = getenv("WINWS2_SEND_THREADS"); // four at most
		unsigned max = v ? (unsigned)atoi(v) : 0;
		off = !max;
		lanes_init(max, send_now);
	}
	return !off && lanes_send(h, pkt, len, (const lane_addr *)a, n);
}

// the driver sends a bulk packet by packet and stops at the first one Windows refuses: the rest was lost without a word, although
// upstream had been told that all are sent. then each goes on its own. one that has left already goes twice, TCP drops the copy
static void send_run(void)
{
	unsigned long e = send_now(run_handle, run_pkt, run_len, (const lane_addr *)run_addr, run_count);
	if (!e) return;
	size_t off = 0;
	for (unsigned i = 0; i < run_count; i++)
	{
		const uint8_t *p = run_pkt + off;
		size_t left = run_len - off, l = left < 20 ? 0 : (p[0] >> 4) == 4 ? (size_t)(p[2] << 8 | p[3]) : left < 40 ? 0 : 40 + (size_t)(p[4] << 8 | p[5]);
		if (!l || l > left) break;
		if (run_count > 1) e = send_now(run_handle, p, l, (const lane_addr *)(run_addr + i), 1);
		if (e) { send_errors++; send_last_error = e; }
		off += l;
	}
}

void wn_files_flush(void); // compat.c
static void wn_batch_flush(void)
{
	if (run_count)
	{
		LONGLONG t = qpc();
		if (!to_lanes(run_handle, run_pkt, run_len, run_addr, run_count))
			send_run();
		send_ticks += qpc() - t;
		send_count += run_count;
		run_count = 0;
		run_len = 0;
	}
}

BOOL wn_WinDivertRecvEx(HANDLE handle, VOID *pPacket, UINT packetLen, UINT *pRecvLen, UINT64 flags, WINDIVERT_ADDRESS *pAddr, UINT *pAddrLen, LPOVERLAPPED lpOverlapped)
{
	wn_early_stop();
	static bool loaded;
	if (!loaded) { loaded = true; wn_keep_memory(); }
	// receive buffer is about to be overwritten
	wn_batch_flush();
	wn_files_flush();
	lag_check();
	load_check();
	wn_control_poll();
	if (batch_off < 0) batch_off = getenv("WINWS2_NO_BATCH") != NULL;
	rcv_buf = (const uint8_t*)pPacket;
	rcv_size = packetLen;
	rcv_addr = pAddr;
	rcv_addr_count = (pAddr && pAddrLen) ? *pAddrLen / sizeof(WINDIVERT_ADDRESS) : 0;
	wn_batch_wanted();
	return wn_split_recv(handle, pPacket, packetLen, pRecvLen, flags, pAddr, pAddrLen, lpOverlapped);
}

BOOL wn_WinDivertSend(HANDLE handle, const VOID *pPacket, UINT packetLen, UINT *pSendLen, const WINDIVERT_ADDRESS *pAddr)
{
	const uint8_t *pkt = (const uint8_t*)pPacket;

	// a sniffed copy: Windows delivered the original already, nothing goes back (split.c)
	if (wn_split_is_sniffed(pAddr))
	{
		load_count(0, 0, 1);
		if (pSendLen) *pSendLen = packetLen;
		return TRUE;
	}

	load_count(1, packetLen, 0);
	// packet that lives inside the receive buffer and has its original address is a reinject of unmodified packet.
	// both buffers stay valid until the next receive
	if (!batch_off && rcv_buf && pkt >= rcv_buf && pkt + packetLen <= rcv_buf + rcv_size &&
		rcv_addr && pAddr >= rcv_addr && pAddr < rcv_addr + rcv_addr_count)
	{
		if (run_count && (handle != run_handle || pkt != run_pkt + run_len || pAddr != run_addr + run_count || run_count >= WINDIVERT_BATCH_MAX))
			wn_batch_flush();
		if (!run_count)
		{
			run_handle = handle;
			run_pkt = pkt;
			run_addr = pAddr;
		}
		run_len += packetLen;
		run_count++;
		if (pSendLen) *pSendLen = packetLen;
		return TRUE;
	}
	wn_batch_flush();
	// a fake or a changed packet follows the packets of its connection that are still on the way
	if (pAddr && to_lanes(handle, pkt, packetLen, pAddr, 1))
	{
		if (pSendLen) *pSendLen = packetLen;
		return TRUE;
	}
	LONGLONG t = qpc();
	BOOL ok = WinDivertSend(handle, pPacket, packetLen, pSendLen, pAddr);
	DWORD e = GetLastError();
	send_ticks += qpc() - t;
	send_count++;
	if (!ok) { send_errors++; send_last_error = e; }
	SetLastError(e);
	return ok;
}

BOOL wn_WinDivertClose(HANDLE handle)
{
	wn_early_stop();
	if (run_handle == handle)
	{
		run_handle = NULL;
		run_count = 0;
		run_len = 0;
	}
	// the receive buffer may be freed after the close. next receive sets it again
	rcv_buf = NULL;
	rcv_addr = NULL;
	rcv_addr_count = 0;
	wn_direct_stop(); // its filters must be gone before the driver can unload
	lanes_drain(2000); // packets given to the threads leave before the handle closes
	wn_split_close(handle);
	return WinDivertClose(handle);
}

// upstream calls usleep(0) to "make signals working" before it checks the quit flag and the logical network.
// do what cygwin did there : send what is held and deliver the pending control events.
// the waiting loop "logical network is not present" sleeps by usleep too and gets the stop request this way
int wn_usleep(useconds_t us)
{
	wn_batch_flush();
	int r = usleep(us);
	load_check(); // the end of a load: no packets come any more
	wn_control_poll();
	return r;
}
