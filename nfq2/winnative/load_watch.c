// winnative: what the computer was busy with while the engine was late or under load (winws2 with the orchestrator).
//
// The journal said "the processor is 100 % busy" and not whose work it was: on the owner's PC 2026-12-26 the driver took the whole
// processor of the network card, and no list of programs shows that. A thread of its own takes the counters of Windows once a second:
// every processor (all of its time, and the part of drivers: DPC and interrupts), the packets of the whole computer, the TCP segments
// sent again. The list of programs is read only while there is a load, once in five seconds.
// The engine thread asks Windows for nothing here: it reads the last seconds from memory, and goes on without them when the thread is
// writing at this moment.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "load_watch.h"

LONG NTAPI NtQuerySystemInformation(int what, void *buf, ULONG size, ULONG *got);
typedef struct { LARGE_INTEGER idle, kernel, user, dpc, irq; ULONG irqs; } cpu_times; // kernel includes idle, dpc and irq
typedef struct {
	ULONG next, threads;
	LARGE_INTEGER ws_private;
	ULONG faults, threads_high;
	ULONGLONG cycles;
	LARGE_INTEGER created, user, kernel;
	struct { USHORT len, max; WCHAR *s; } name;
	LONG prio;
	HANDLE pid;
} proc_info;

#define CPUS 64
#define SECONDS 64
#define PROCS 1024
#define SCAN_MS 5000
static watch_second ring[SECONDS];
static unsigned count;
static char top[160];
static uint64_t top_at;
static SRWLOCK lock = SRWLOCK_INIT;
static LONG started;
static uint64_t started_at; // 0: the thread does not run

static bool take_cpus(watch_second *s, uint64_t span)
{
	static cpu_times was[CPUS];
	static int had;
	static cpu_times t[CPUS];
	ULONG got = 0;
	if (NtQuerySystemInformation(8, t, sizeof(t), &got)) return false;
	int n = (int)(got / sizeof(t[0]));
	bool ok = n && had == n && span;
	int sum = 0, best = -1;
	for (int i = 0; ok && i < n; i++)
	{
		int64_t d = (t[i].kernel.QuadPart - was[i].kernel.QuadPart) + (t[i].user.QuadPart - was[i].user.QuadPart);
		if (d <= 0) continue;
		int busy = (int)(100 - (t[i].idle.QuadPart - was[i].idle.QuadPart) * 100 / d);
		int drv = (int)(((t[i].dpc.QuadPart - was[i].dpc.QuadPart) + (t[i].irq.QuadPart - was[i].irq.QuadPart)) * 100 / d);
		if (busy < 0) busy = 0;
		sum += busy;
		if (busy >= 95) s->full++;
		if (drv > best) { best = drv; s->core = i; s->core_drv = drv; s->core_busy = busy; }
	}
	if (ok) s->all = sum / n;
	s->cpus = n;
	memcpy(was, t, sizeof(was));
	had = n;
	return ok;
}

static void take_net(watch_second *s, uint64_t ms)
{
	static uint32_t was[4];
	uint32_t v[4] = { 0 };
	for (int six = 0; six < 2; six++)
	{
		MIB_IPSTATS ip;
		MIB_TCPSTATS tcp;
		int f = six ? AF_INET6 : AF_INET;
		if (!GetIpStatisticsEx(&ip, f)) { v[0] += ip.dwInReceives; v[1] += ip.dwOutRequests; }
		if (!GetTcpStatisticsEx(&tcp, f)) { v[2] += tcp.dwOutSegs; v[3] += tcp.dwRetransSegs; }
	}
	if (ms)
	{
		s->in = (unsigned)((uint64_t)(v[0] - was[0]) * 1000 / ms);
		s->out = (unsigned)((uint64_t)(v[1] - was[1]) * 1000 / ms);
		s->segs = v[2] - was[2];
		s->again = v[3] - was[3];
	}
	memcpy(was, v, sizeof(was));
}

// the three programs that took most of the processor since the last look. fresh: the last look is old, only a new start
static void take_programs(uint64_t now, bool fresh)
{
	static struct { uintptr_t pid; int64_t t; } was[PROCS], cur[PROCS];
	static int nwas;
	static uint64_t at;
	static char *buf;
	static ULONG size;
	ULONG got = 0;
	LONG r;
	while ((r = NtQuerySystemInformation(5, buf, size, &got)) == (LONG)0xC0000004)
	{
		ULONG want = got + 65536;
		char *b = want > (16u << 20) ? NULL : realloc(buf, want);
		if (!b) return;
		buf = b;
		size = want;
	}
	if (r) return;
	struct { int pct; char name[48]; } best[3];
	memset(best, 0, sizeof(best));
	int n = 0;
	for (char *p = buf;;)
	{
		proc_info *i = (proc_info *)p;
		if (i->pid && n < PROCS)
		{
			int64_t t = i->user.QuadPart + i->kernel.QuadPart, d = 0;
			cur[n].pid = (uintptr_t)i->pid;
			cur[n].t = t;
			/* the list keeps its order: the same program stands near its last place */
			for (int k = 0; !fresh && k < nwas; k++)
			{
				int j = (n + k) % nwas;
				if (was[j].pid == cur[n].pid) { d = t - was[j].t; break; }
			}
			n++;
			int pct = now > at ? (int)(d / 100 / (int64_t)(now - at)) : 0;
			for (int k = 0; k < 3; k++)
				if (pct > best[k].pct)
				{
					for (int m = 2; m > k; m--) best[m] = best[m - 1];
					best[k].pct = pct;
					int l = i->name.s ? WideCharToMultiByte(CP_UTF8, 0, i->name.s, i->name.len / 2, best[k].name, sizeof(best[k].name) - 1, NULL, NULL) : 0;
					best[k].name[l > 0 ? l : 0] = 0;
					break;
				}
		}
		if (!i->next) break;
		p += i->next;
	}
	memcpy(was, cur, sizeof(was));
	nwas = n;
	at = now;
	if (fresh) return;
	char line[sizeof(top)] = "";
	size_t l = 0;
	for (int k = 0; k < 3 && best[k].pct >= 5; k++)
	{
		for (char *c = best[k].name; *c; c++) if (*c == '"' || *c == '\\' || (unsigned char)*c < 32) *c = '_';
		int w = snprintf(line + l, sizeof(line) - l, "%s%s %d", l ? ", " : "", best[k].name, best[k].pct);
		if (w < 0 || (size_t)w >= sizeof(line) - l) { line[l] = 0; break; }
		l += (size_t)w;
	}
	AcquireSRWLockExclusive(&lock);
	memcpy(top, line, sizeof(top));
	top_at = now;
	ReleaseSRWLockExclusive(&lock);
}

void wn_keep_memory(void); /* batch.c */

static DWORD WINAPI watch_thread(LPVOID arg)
{
	uint64_t was = 0, scanned = 0;
	(void)arg;
	for (;;)
	{
		watch_second s;
		memset(&s, 0, sizeof(s));
		uint64_t now = GetTickCount64();
		bool ok = take_cpus(&s, was ? now - was : 0);
		take_net(&s, was ? now - was : 0);
		s.at = now;
		was = now;
		if (ok)
		{
			AcquireSRWLockExclusive(&lock);
			ring[count++ % SECONDS] = s;
			ReleaseSRWLockExclusive(&lock);
			if (s.core_drv >= 50 || s.all >= 70 || s.full || s.in + s.out >= WATCH_PACKETS)
			{
				bool fresh = !scanned || now - scanned > 3 * SCAN_MS;
				if (fresh || now - scanned >= SCAN_MS) { take_programs(now, fresh); scanned = now; }
			}
		}
		static unsigned turn;
		if (++turn % 60 == 0) wn_keep_memory();
		Sleep(1000);
	}
	return 0;
}

// before the engine takes packets: a new thread can be held by an antivirus (fast.c)
void wn_watch_start(void)
{
	char v[4];
	DWORD n = GetEnvironmentVariableA("WN_WATCH", v, sizeof(v)); // 0: off, to measure what the watching costs
	if (n && n < sizeof(v) && v[0] == '0') return;
	if (InterlockedExchange(&started, 1)) return;
	HANDLE h = CreateThread(NULL, 0, watch_thread, NULL, 0, NULL);
	if (!h) return;
	started_at = GetTickCount64();
	CloseHandle(h);
}

// false when nothing is counted here (WN_WATCH=0, no thread, no answer of Windows)
bool wn_watch_full(void)
{
	if (!started_at) return false;
	if (!TryAcquireSRWLockShared(&lock)) return true; // the next second tells
	bool full = watch_full(ring, SECONDS, count, started_at, GetTickCount64());
	ReleaseSRWLockShared(&lock);
	return full;
}

bool wn_watch_look(unsigned secs, watch_sum *o)
{
	memset(o, 0, sizeof(*o));
	if (!TryAcquireSRWLockShared(&lock)) return false;
	uint64_t now = GetTickCount64();
	watch_add(o, ring, SECONDS, count, now, secs);
	if (top_at && now - top_at < 2 * SCAN_MS) memcpy(o->top, top, sizeof(o->top));
	ReleaseSRWLockShared(&lock);
	return o->n > 0;
}
