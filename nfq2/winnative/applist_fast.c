// winnative: fast process lookup for the program filter (--applist / --filter-applist, upstream applist.c).
//
// Upstream answers "which program owns this connection" on the first packet of every new connection by
// fetching the WHOLE Windows connection table (GetTcpTable2 / GetExtendedUdpTable), scanning it, and then
// asking the kernel for the process image name. If any profile uses an app filter, this runs for every new
// connection of every program, and a busy machine (torrents, scanners) pays CPU for it.
//
// Here Windows tells us instead: a WinDivert handle on the SOCKET layer (sniff, receive only) reports
// BIND / CONNECT / LISTEN / ACCEPT / CLOSE of every TCP and UDP socket with its process id, before the first
// packet of the connection. A background thread keeps "local address:port -> process id" in a hash table, and
// the lookup is one table probe plus a cached pid -> name. A closed socket stays known for a few seconds, so a
// UDP socket that sends one datagram and closes at once is still recognised (upstream misses it: the table no
// longer has the socket when the packet is processed).
//
// Anything not in the table (the event has not arrived yet, the SOCKET layer could not be opened, a socket
// created before winws2 started) goes to the unchanged upstream lookup, so the result is never worse.
//
// Neither the engine nor the thread of the socket events asks Windows itself: a thread of its own does (see "questions").
//
// The SOCKET layer is opened right after the own WinDivert handle (windivert_init), before the first packet is looked at.
// So windivert_init is wrapped too, and the handle is opened only if some profile uses an app filter.
//
// Linked with -Wl,--wrap=app_process_for_conn,--wrap=app_cleanup,--wrap=windivert_init,--wrap=ConntrackPoolFeed (build.sh, winws2 only):
// upstream files are not edited. WN_APPLIST_FAST=0 in the environment turns the fast path off (for comparison and debugging).

#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "windivert/windivert.h"
#include "nthacks.h"
#include "redirect_core.h"
#include "ask.h"

char *__real_app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port);
void __real_app_cleanup(void);
bool __real_windivert_init(const char *filter, INT16 prio);
bool wn_applist_present(void);   // applist_fast_params.c
bool wn_app_filters(void);
bool wn_track_asks(const void *ctrack, const void *dis, bool reverse, bool named_too, ask_conn *c);
void wn_track_name(void *ctrack, char *name, bool choose_again);
bool wn_orchestra_present(void);
void wn_direct_start(bool sniffing); // exempt.c
void wn_watch_start(void); // load_watch.c
bool wn_split_on(void);
void wn_direct_connect(const uint8_t ip[16]);

#define WN_PROTO_TCP 6
#define WN_PROTO_UDP 17
#define WN_IPPROTO_IP 0
#define WN_IPPROTO_IPV6 41

#define TABLE_BITS 14                       // 16384 slots
#define TABLE_SIZE (1u << TABLE_BITS)
#define CLOSED_GRACE_MS 5000                // a closed socket stays known this long
#define NAME_CACHE_SIZE 128
#define NAME_CACHE_TTL_MS 2000              // pids are reused by Windows; keep names only briefly

struct sock_entry
{
	uint8_t used;                           // 0 empty, 1 used, 2 deleted (tombstone)
	uint8_t proto;
	uint16_t port;                          // network byte order
	uint8_t addr[16];                       // network byte order, IPv4 as ::ffff:a.b.c.d, all zero = any
	uint32_t pid;
	uint64_t closed_at;                     // GetTickCount64 of CLOSE, 0 while open
	uint64_t opened;	// when the socket was reported
};

static struct sock_entry *g_table;
static uint32_t g_used;
static SRWLOCK g_lock = SRWLOCK_INIT;
static HANDLE g_handle = INVALID_HANDLE_VALUE;
static HANDLE g_thread;
static volatile LONG g_state;               // 0 not started, 1 running, 2 failed/disabled, 3 stopping
static volatile LONG64 g_hits, g_misses;
static DWORD g_open_error;
static volatile LONG64 g_lookups, g_lookup_ticks;   // every lookup, fast or upstream: count and QPC ticks spent                  // GetLastError of a failed SOCKET layer open, for the stats line

struct name_entry { uint32_t pid; uint64_t at; char *name; };
static SRWLOCK g_names_lock = SRWLOCK_INIT; // the names are found by the thread of the socket events, the engine reads them
static struct name_entry g_names[NAME_CACHE_SIZE];

// ---------------------------------------------------------------------------------------------------------
// addresses

static void addr_from_windivert(uint8_t out[16], const UINT32 in[4])
{
	// WinDivert keeps the address as four host-order words, most significant word last.
	for (int i = 0; i < 4; i++)
	{
		UINT32 w = in[3 - i];
		out[i * 4 + 0] = (uint8_t)(w >> 24);
		out[i * 4 + 1] = (uint8_t)(w >> 16);
		out[i * 4 + 2] = (uint8_t)(w >> 8);
		out[i * 4 + 3] = (uint8_t)w;
	}
}

static void addr_from_engine(uint8_t out[16], uint8_t l3proto, const void *addr)
{
	memset(out, 0, 16);
	if (l3proto == WN_IPPROTO_IP)
	{
		out[10] = out[11] = 0xFF;
		memcpy(out + 12, addr, 4);          // already network order
	}
	else
		memcpy(out, addr, 16);
}

static bool addr_is_any(const uint8_t a[16])
{
	static const uint8_t zero[16], v4any[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF, 0,0,0,0 };
	return !memcmp(a, zero, 16) || !memcmp(a, v4any, 16);
}

// ---------------------------------------------------------------------------------------------------------
// hash table (open addressing, linear probing)

static uint32_t key_hash(uint8_t proto, uint16_t port, const uint8_t addr[16])
{
	uint32_t h = 2166136261u;
	h = (h ^ proto) * 16777619u;
	h = (h ^ (port & 0xFF)) * 16777619u;
	h = (h ^ (port >> 8)) * 16777619u;
	for (int i = 0; i < 16; i++) h = (h ^ addr[i]) * 16777619u;
	return h & (TABLE_SIZE - 1);
}

static struct sock_entry *table_find(uint8_t proto, uint16_t port, const uint8_t addr[16])
{
	for (uint32_t i = key_hash(proto, port, addr), n = 0; n < TABLE_SIZE; i = (i + 1) & (TABLE_SIZE - 1), n++)
	{
		struct sock_entry *e = &g_table[i];
		if (!e->used) return NULL;
		if (e->used == 1 && e->proto == proto && e->port == port && !memcmp(e->addr, addr, 16)) return e;
	}
	return NULL;
}

static void table_purge(uint64_t now)
{
	// drop sockets closed long ago; if the table is still too full, start over (lookups fall back to upstream)
	uint32_t live = 0;
	for (uint32_t i = 0; i < TABLE_SIZE; i++)
	{
		struct sock_entry *e = &g_table[i];
		if (e->used == 1 && e->closed_at && now - e->closed_at > CLOSED_GRACE_MS) e->used = 2;
		if (e->used == 1) live++;
	}
	if (live > TABLE_SIZE / 2)
	{
		memset(g_table, 0, sizeof(*g_table) * TABLE_SIZE);
		live = 0;
	}
	else
	{
		// rehash in place is not needed for correctness; tombstones are reused by table_put
	}
	g_used = live;
}

static void table_put(uint8_t proto, uint16_t port, const uint8_t addr[16], uint32_t pid, bool closed, uint64_t now)
{
	struct sock_entry *e = table_find(proto, port, addr);
	if (e)
	{
		if (closed)
		{
			if (e->pid == pid) e->closed_at = now;   // a newer socket on the same port is not closed by an old event
		}
		else
		{
			e->pid = pid;
			e->closed_at = 0;
			e->opened = now;
		}
		return;
	}
	if (closed) return;                     // close of a socket we never saw
	if (g_used >= TABLE_SIZE * 3 / 4) table_purge(now);
	for (uint32_t i = key_hash(proto, port, addr), n = 0; n < TABLE_SIZE; i = (i + 1) & (TABLE_SIZE - 1), n++)
	{
		e = &g_table[i];
		if (e->used != 1)
		{
			e->used = 1;
			e->proto = proto;
			e->port = port;
			memcpy(e->addr, addr, 16);
			e->pid = pid;
			e->closed_at = 0;
			e->opened = now;
			g_used++;
			return;
		}
	}
}

static uint32_t table_lookup(uint8_t proto, uint16_t port, const uint8_t addr[16], uint64_t now, uint64_t *opened)
{
	static const uint8_t any4[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF, 0,0,0,0 }, any6[16];
	const uint8_t *tries[3] = { addr, any4, any6 };
	for (int t = 0; t < 3; t++)
	{
		struct sock_entry *e = table_find(proto, port, tries[t]);
		if (e && (!e->closed_at || now - e->closed_at <= CLOSED_GRACE_MS))
		{
			*opened = e->opened;
			return e->pid;
		}
	}
	return 0;
}

// ---------------------------------------------------------------------------------------------------------
// socket events

static void learn_later(uint32_t pid);

static DWORD WINAPI socket_events_thread(LPVOID arg)
{
	(void)arg;
	WINDIVERT_ADDRESS addrs[64];
	for (;;)
	{
		UINT addr_len = sizeof(addrs);
		if (!WinDivertRecvEx(g_handle, NULL, 0, NULL, 0, addrs, &addr_len, NULL))
		{
			DWORD err = GetLastError();
			if (err == ERROR_NO_DATA || err == ERROR_INVALID_HANDLE || err == ERROR_OPERATION_ABORTED || InterlockedCompareExchange(&g_state, 0, 0) == 3)
				break;
			continue;
		}
		uint64_t now = GetTickCount64();
		UINT count = addr_len / sizeof(WINDIVERT_ADDRESS);
		// an address that goes past the engine comes back before the first packets of the new connection are answered
		for (UINT i = 0; i < count; i++)
			if (addrs[i].Event == WINDIVERT_EVENT_SOCKET_CONNECT)
			{
				uint8_t remote[16];
				addr_from_windivert(remote, addrs[i].Socket.RemoteAddr);
				wn_direct_connect(remote);
			}
		AcquireSRWLockExclusive(&g_lock);
		for (UINT i = 0; i < count; i++)
		{
			const WINDIVERT_ADDRESS *a = &addrs[i];
			uint8_t proto = a->Socket.Protocol;
			if (proto != WN_PROTO_TCP && proto != WN_PROTO_UDP) continue;
			uint8_t local[16];
			addr_from_windivert(local, a->Socket.LocalAddr);
			uint16_t port = (uint16_t)((a->Socket.LocalPort >> 8) | (a->Socket.LocalPort << 8));
			switch (a->Event)
			{
			case WINDIVERT_EVENT_SOCKET_BIND:
			case WINDIVERT_EVENT_SOCKET_CONNECT:
			case WINDIVERT_EVENT_SOCKET_LISTEN:
			case WINDIVERT_EVENT_SOCKET_ACCEPT:
				table_put(proto, port, local, a->Socket.ProcessId, false, now);
				break;
			case WINDIVERT_EVENT_SOCKET_CLOSE:
				table_put(proto, port, local, a->Socket.ProcessId, true, now);
				break;
			}
		}
		ReleaseSRWLockExclusive(&g_lock);
		// after the table, so that the engine never waits for a name to see the socket
		for (UINT i = 0; i < count; i++)
			if (addrs[i].Event != WINDIVERT_EVENT_SOCKET_CLOSE) learn_later(addrs[i].Socket.ProcessId);
	}
	return 0;
}

static bool fast_path_wanted(void)
{
	char v[8];
	DWORD n = GetEnvironmentVariableA("WN_APPLIST_FAST", v, sizeof(v));
	return !(n && n < sizeof(v) && v[0] == '0');
}

static void ensure_started(void)
{
	if (InterlockedCompareExchange(&g_state, 0, 0) != 0) return;
	if (!fast_path_wanted() || !(g_table = calloc(TABLE_SIZE, sizeof(*g_table))))
	{
		InterlockedExchange(&g_state, 2);
		return;
	}
	g_handle = WinDivertOpen("tcp or udp", WINDIVERT_LAYER_SOCKET, 0, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
	if (g_handle == INVALID_HANDLE_VALUE) g_open_error = GetLastError();
	if (g_handle == INVALID_HANDLE_VALUE || !(g_thread = CreateThread(NULL, 0, socket_events_thread, NULL, 0, NULL)))
	{
		if (g_handle != INVALID_HANDLE_VALUE) WinDivertClose(g_handle);
		g_handle = INVALID_HANDLE_VALUE;
		InterlockedExchange(&g_state, 2);
		return;
	}
	InterlockedExchange(&g_state, 1);
}

// ---------------------------------------------------------------------------------------------------------
// pid -> program name (same normalisation as upstream: file name only, lower case, utf-8)

static char *process_name_from_wide(LPCWSTR path)
{
	LPCWSTR base = path, p;
	for (p = path; *p; p++)
		if (*p == L'\\' || *p == L'/') base = p + 1;
	if (!*base) return NULL;
	size_t len = wcslen(base);
	LPWSTR lower = malloc((len + 1) * sizeof(*lower));
	if (!lower) return NULL;
	wcscpy(lower, base);
	CharLowerBuffW(lower, (DWORD)len);
	int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower, -1, NULL, 0, NULL, NULL);
	char *utf8 = n ? malloc((size_t)n) : NULL;
	if (utf8 && !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower, -1, utf8, n, NULL, NULL))
	{
		free(utf8);
		utf8 = NULL;
	}
	free(lower);
	return utf8;
}

static char *process_name_for_pid(uint32_t pid)
{
	SYSTEM_PROCESS_ID_INFORMATION info;
	WCHAR stack_buf[512];
	LPWSTR dyn_buf = NULL, buf = stack_buf;
	char *name = NULL;

	if (!pid) return NULL;
	memset(&info, 0, sizeof(info));
	info.ProcessId = (HANDLE)(ULONG_PTR)pid;
	info.ImageName.MaximumLength = sizeof(stack_buf) - sizeof(WCHAR);
	info.ImageName.Buffer = stack_buf;
	NTSTATUS status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	if (status == STATUS_INFO_LENGTH_MISMATCH && info.ImageName.MaximumLength)
	{
		if (!(dyn_buf = malloc((size_t)info.ImageName.MaximumLength + sizeof(WCHAR)))) return NULL;
		buf = dyn_buf;
		info.ImageName.Length = 0;
		info.ImageName.Buffer = dyn_buf;
		status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	}
	if (NT_SUCCESS(status) && info.ImageName.Buffer == buf && info.ImageName.Length > 0 &&
		info.ImageName.Length <= info.ImageName.MaximumLength && (info.ImageName.Length % sizeof(WCHAR)) == 0)
	{
		buf[info.ImageName.Length / sizeof(WCHAR)] = 0;
		name = process_name_from_wide(buf);
	}
	free(dyn_buf);
	return name;
}

static void name_keep(uint32_t pid, const char *name, uint64_t at)
{
	char *copy = _strdup(name);
	if (!copy) return;
	AcquireSRWLockExclusive(&g_names_lock);
	struct name_entry *slot = &g_names[(pid >> 2) % NAME_CACHE_SIZE]; // process numbers are multiples of 4
	char *old = slot->name;
	slot->name = copy;
	slot->pid = pid;
	slot->at = at;
	ReleaseSRWLockExclusive(&g_names_lock);
	free(old);
}

// the name of a process found not earlier than NAME_CACHE_TTL_MS before "since": the number may have been another program's then
static char *name_known(uint32_t pid, uint64_t since)
{
	AcquireSRWLockShared(&g_names_lock);
	const struct name_entry *slot = &g_names[(pid >> 2) % NAME_CACHE_SIZE];
	char *name = slot->name && slot->pid == pid && slot->at + NAME_CACHE_TTL_MS >= since ? _strdup(slot->name) : NULL;
	ReleaseSRWLockShared(&g_names_lock);
	return name;
}

// ---------------------------------------------------------------------------------------------------------
// questions
//
// Windows tells the name of a program in microseconds, but with a busy processor or a full memory after 0.3-20 s (users' reports
// 22.0.1.108-144), and so it is with the table of connections and the list of adapters of the upstream lookup. The engine asked with
// the first packet of a connection, and every connection of the computer stood until the answer. Now a thread asks, and the engine
// waits for it ASK_MS at most (ASK_FILTER_MS where a profile depends on a program not named lately, once in ASK_CALM_MS), then goes on
// with the name this process had when it was asked about last, or without one. The answer that comes later is given to the connection with one of its next packets (__wrap_ConntrackPoolFeed). After one answer that did not come
// in time the engine does not wait at all until Windows is quick again

#define LEARNS 64
static SRWLOCK g_ask_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_ask_want = CONDITION_VARIABLE_INIT, g_ask_done = CONDITION_VARIABLE_INIT;
static ask_list g_asks;
static uint32_t g_learn[LEARNS];
static unsigned g_nlearn;
static HANDLE g_ask_thread;
static bool g_ask_stop, g_ask_filters;

static void name_learn(uint32_t pid)
{
	uint64_t now = GetTickCount64();
	char *name = name_known(pid, now);
	if (!name && (name = process_name_for_pid(pid))) name_keep(pid, name, now);
	free(name);
}

// the thread of the socket events: a program it cannot tell at once must not hold up the events behind it
static void learn_later(uint32_t pid)
{
	if (!g_ask_thread) { name_learn(pid); return; }
	uint64_t now = GetTickCount64();
	char *name = name_known(pid, now);
	free(name);
	if (name) return;
	AcquireSRWLockExclusive(&g_ask_lock);
	unsigned i = 0;
	while (i < g_nlearn && g_learn[i] != pid) i++;
	if (i == g_nlearn && g_nlearn < LEARNS) // one more than that is asked about with its first packet
	{
		g_learn[g_nlearn++] = pid;
		WakeConditionVariable(&g_ask_want);
	}
	ReleaseSRWLockExclusive(&g_ask_lock);
}

static char *ask_windows(const ask_conn *c, uint32_t pid, uint64_t opened)
{
	char *name = pid ? name_known(pid, opened) : NULL;
	if (name) return name;
	uint64_t now = GetTickCount64();
	if (pid && (name = process_name_for_pid(pid)))
	{
		name_keep(pid, name, now);
		return name;
	}
	return __real_app_process_for_conn(c->l3, c->l4, c->src, c->dst, c->sport, c->dport);
}

static DWORD WINAPI ask_thread(LPVOID arg)
{
	(void)arg;
	AcquireSRWLockExclusive(&g_ask_lock);
	while (!g_ask_stop)
	{
		int i = ask_next(&g_asks, GetTickCount64());
		if (i >= 0)
		{
			ask_item q = g_asks.a[i];
			ReleaseSRWLockExclusive(&g_ask_lock);
			char *name = ask_windows(&q.conn, q.pid, q.opened);
			AcquireSRWLockExclusive(&g_ask_lock);
			ask_answer(&g_asks, i, name, GetTickCount64());
			WakeAllConditionVariable(&g_ask_done);
		}
		else if (g_nlearn)
		{
			uint32_t pid = g_learn[0];
			memmove(g_learn, g_learn + 1, --g_nlearn * sizeof(*g_learn));
			ReleaseSRWLockExclusive(&g_ask_lock);
			name_learn(pid);
			AcquireSRWLockExclusive(&g_ask_lock);
		}
		else SleepConditionVariableSRW(&g_ask_want, &g_ask_lock, INFINITE, 0);
	}
	ReleaseSRWLockExclusive(&g_ask_lock);
	return 0;
}

// before the first packet: the engine creates no threads later
static void ask_start(void)
{
	if (g_ask_thread) return;
	g_ask_filters = wn_app_filters();
	g_ask_thread = CreateThread(NULL, 0, ask_thread, NULL, 0, NULL);
	// its work is microseconds, and with a busy processor the engine waits for them
	if (g_ask_thread) SetThreadPriority(g_ask_thread, THREAD_PRIORITY_HIGHEST);
}

// the thread of the engine. result is malloced, as upstream's
static char *ask(const ask_conn *c, uint32_t pid, uint64_t opened)
{
	if (!g_ask_thread) return ask_windows(c, pid, opened);
	uint64_t start = GetTickCount64();
	char *name = NULL, *lately = g_ask_filters && pid ? name_known(pid, start > ASK_RECENT_MS ? start - ASK_RECENT_MS : 0) : NULL;
	bool unknown = g_ask_filters && !lately;
	free(lately);
	AcquireSRWLockExclusive(&g_ask_lock);
	unsigned limit = ask_limit(&g_asks, unknown, start);
	int i = ask_put(&g_asks, c, pid, opened, start);
	if (i >= 0)
	{
		WakeConditionVariable(&g_ask_want);
		for (;;)
		{
			uint64_t spent = GetTickCount64() - start;
			if (g_asks.a[i].state == ASK_ANSWERED)
			{
				name = ask_take(&g_asks, i);
				if (spent >= ASK_QUICK_MS) ask_slow(&g_asks, start + spent); // in time, but the next connection must not wait so long again
				break;
			}
			if (g_asks.late || spent >= limit)
			{
				// the old name is wrong only if the number of the process went to another one since, no name is wrong for a profile always
				name = pid ? name_known(pid, 0) : NULL;
				ask_leave(&g_asks, i, !name || g_ask_filters, start + spent);
				break;
			}
			SleepConditionVariableSRW(&g_ask_done, &g_ask_lock, (DWORD)(limit - spent), 0);
		}
	}
	ReleaseSRWLockExclusive(&g_ask_lock);
	return name;
}

// for the journal: how long Windows thought and how many connections went on without a name. Once an answer has come
bool wn_ask_slow(unsigned *ms, unsigned *n)
{
	if (!g_asks.gone || !g_asks.longest) return false;
	AcquireSRWLockExclusive(&g_ask_lock);
	bool r = ask_told(&g_asks, ms, n);
	ReleaseSRWLockExclusive(&g_ask_lock);
	return r;
}

// a packet of a connection the engine left without a name, or with an old one. Called for every such packet while an answer is still to be given
bool __real_ConntrackPoolFeed(void *p, const void *dis, void **ctrack, bool *reverse);
bool __wrap_ConntrackPoolFeed(void *p, const void *dis, void **ctrack, bool *reverse)
{
	bool ok = __real_ConntrackPoolFeed(p, dis, ctrack, reverse);
	ask_conn c;
	if (ok && g_asks.left && ctrack && *ctrack && wn_track_asks(*ctrack, dis, *reverse, g_ask_filters, &c))
	{
		AcquireSRWLockExclusive(&g_ask_lock);
		int i = ask_find(&g_asks, &c);
		char *name = i >= 0 ? ask_take(&g_asks, i) : NULL;
		ReleaseSRWLockExclusive(&g_ask_lock);
		if (name) wn_track_name(*ctrack, name, g_ask_filters);
	}
	return ok;
}

// ---------------------------------------------------------------------------------------------------------
// wrapped upstream entry points

char *wn_split_filters(const char *filter, const char *keep, char **sniff);
void wn_split_start(const char *sniff_filter, INT16 prio);
void wn_split_close(HANDLE handle);
extern bool wn_split_asks;
bool wn_orchestra_present(void);
extern HANDLE wn_diverting; /* open_probe.c */
void wn_early_start(HANDLE h); /* early.c */
extern long long wn_names_ticks; /* batch.c */

bool __wrap_windivert_init(const char *filter, INT16 prio)
{
	/* redirected addresses need their bare ACKs in the engine too (redirect.c) */
	const char *f = wn_redirect_filter(filter);
	/* the incoming data of downloads is sniffed by a second handle, not diverted (split.c) */
	char *sniff = NULL, *main_filter = wn_split_filters(f, wn_redirect_keep(), &sniff);
	wn_split_close(NULL);
	bool ok = __real_windivert_init(main_filter ? main_filter : f, prio);
	if (ok) wn_early_start(wn_diverting);
	wn_split_asks = wn_orchestra_present();
	if (ok && sniff) wn_split_start(sniff, prio);
	else wn_split_asks = false;
	free(main_filter);
	free(sniff);
	if (ok && wn_applist_present())
	{
		ask_start();
		ensure_started();
	}
	// only with the events of new connections (exempt.c)
	if (ok && wn_orchestra_present()) wn_watch_start();
	if (ok && wn_orchestra_present() && InterlockedCompareExchange(&g_state, 0, 0) == 1) wn_direct_start(wn_split_on());
	return ok;
}

static char *lookup(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port);

char *__wrap_app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	LARGE_INTEGER t0, t1;
	QueryPerformanceCounter(&t0);
	char *name = lookup(l3proto, l4proto, src_addr, dst_addr, src_port, dst_port);
	QueryPerformanceCounter(&t1);
	InterlockedIncrement64(&g_lookups);
	InterlockedExchangeAdd64(&g_lookup_ticks, t1.QuadPart - t0.QuadPart);
	wn_names_ticks += t1.QuadPart - t0.QuadPart;
	return name;
}

static char *lookup(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	if ((l4proto != WN_PROTO_TCP && l4proto != WN_PROTO_UDP) || (l3proto != WN_IPPROTO_IP && l3proto != WN_IPPROTO_IPV6)) return NULL;
	uint32_t pid = 0;
	uint64_t opened = 0;
	if (InterlockedCompareExchange(&g_state, 0, 0) == 1)
	{
		uint8_t src[16], dst[16];
		addr_from_engine(src, l3proto, src_addr);
		addr_from_engine(dst, l3proto, dst_addr);
		uint64_t now = GetTickCount64();
		AcquireSRWLockShared(&g_lock);
		// the local end of the connection is the one a socket of this machine is bound to
		pid = table_lookup(l4proto, src_port, src, now, &opened);
		if (!pid) pid = table_lookup(l4proto, dst_port, dst, now, &opened);
		ReleaseSRWLockShared(&g_lock);
		if (pid)
		{
			char *name = name_known(pid, opened);
			if (name)
			{
				InterlockedIncrement64(&g_hits);
				return name;
			}
		}
		InterlockedIncrement64(&g_misses);
	}
	ask_conn c;
	ask_conn_set(&c, l3proto, l4proto, src_addr, dst_addr, src_port, dst_port, l3proto == WN_IPPROTO_IP ? 4 : 16);
	return ask(&c, pid, opened);
}

// false: Windows still holds the thread. It keeps its memory then, the process ends in a moment anyway
static bool ask_stopped(void)
{
	if (!g_ask_thread) return true;
	AcquireSRWLockExclusive(&g_ask_lock);
	g_ask_stop = true;
	WakeAllConditionVariable(&g_ask_want);
	ReleaseSRWLockExclusive(&g_ask_lock);
	if (WaitForSingleObject(g_ask_thread, 500) != WAIT_OBJECT_0) return false;
	CloseHandle(g_ask_thread);
	g_ask_thread = NULL;
	for (int i = 0; i < ASKS; i++) free(g_asks.a[i].name);
	memset(&g_asks, 0, sizeof(g_asks));
	return true;
}

void __wrap_app_cleanup(void)
{
	char v[8];
	DWORD n = GetEnvironmentVariableA("WN_APPLIST_FAST_STATS", v, sizeof(v));
	if (n && n < sizeof(v) && v[0] == '1')
	{
		HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
		char line[200];
		LARGE_INTEGER freq;
		QueryPerformanceFrequency(&freq);
		long avg_ns = g_lookups ? (long)(g_lookup_ticks * 1000000000LL / freq.QuadPart / g_lookups) : 0;
		int len = wsprintfA(line, "applist fast path: state=%ld hits=%ld misses=%ld open_error=%lu lookups=%ld avg_ns=%ld\r\n",
			(long)g_state, (long)g_hits, (long)g_misses, (unsigned long)g_open_error, (long)g_lookups, avg_ns);
		DWORD written;
		if (err && err != INVALID_HANDLE_VALUE) WriteFile(err, line, (DWORD)len, &written, NULL);
	}
	if (InterlockedCompareExchange(&g_state, 3, 1) == 1)
	{
		WinDivertShutdown(g_handle, WINDIVERT_SHUTDOWN_BOTH);
		// a thread that Windows still holds keeps its names and its table: the process ends in a moment anyway
		bool ended = WaitForSingleObject(g_thread, 2000) == WAIT_OBJECT_0;
		WinDivertClose(g_handle);
		CloseHandle(g_thread);
		g_handle = INVALID_HANDLE_VALUE;
		g_thread = NULL;
		if (!ended) return;
	}
	if (!ask_stopped()) return;
	for (int i = 0; i < NAME_CACHE_SIZE; i++)
	{
		free(g_names[i].name);
		g_names[i].name = NULL;
	}
	free(g_table);
	g_table = NULL;
	__real_app_cleanup();
}

// counters for tests and the debug log: hits answered here, misses that went to upstream
void wn_applist_fast_stats(long long *hits, long long *misses)
{
	if (hits) *hits = InterlockedCompareExchange64(&g_hits, 0, 0);
	if (misses) *misses = InterlockedCompareExchange64(&g_misses, 0, 0);
}
