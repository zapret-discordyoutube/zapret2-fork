// winnative: small costs that upstream pays per connection and per packet, cheap on Linux and dear on Windows.
//
// file_mod_signature: every connection asks for every list of every profile whether its file has changed. stat() opens and
// closes the file on Windows (30-50 us, more with an antivirus): 96 % of the engine's time in a burst of new connections, 5 ms
// for each one, and everything else on the computer waited meanwhile (200 connections a second: the ping of another program
// 586 ms, 2026-12-25). One look per file and second is enough: a changed list is taken up to a second later.
// The look is made by a thread of its own: with a busy disk Windows answers after seconds (users' reports 2026-12-25: 5 s and
// more on one new connection; with a look of 3 s on win10 the whole network of the computer stood), and the engine waits for it 20 ms at most, then goes on with the list it has.
// desync_instance (winws2): the name "<function>_<profile>_<number>" is made for every strategy of the profile on every packet,
// and an orchestrated profile has hundreds of them: ~60 % of the engine's time was snprintf.
// Linked with -Wl,--wrap=file_mod_signature,--wrap=append_to_list_file,--wrap=desync_instance (build.sh). All of them are called
// by the thread of the engine only.
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include "helpers.h"

bool __real_file_mod_signature(const char *filename, file_mod_sig *ms);
bool __real_append_to_list_file(const char *filename, const char *s);

long long wn_files_ticks; // QueryPerformanceCounter units the engine spent on it (batch.c tells it with a delay of the engine)

#define SIG_SLOTS 512
#define SIG_PROBES 8
#define SIG_MS 1000
#define LOOK_WAIT_MS 20	// in a second, for all files together
// "own": the engine has written the file itself, an older look says nothing about it
// "good", "seen": the last look that Windows allowed
static struct { char *name; file_mod_sig sig, good; bool ok, fresh, asked, seen, told; unsigned own; uint64_t at; } sigs[SIG_SLOTS];
static SRWLOCK look_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE look_want = CONDITION_VARIABLE_INIT, look_done = CONDITION_VARIABLE_INIT;
static uint64_t look_since;	// the look that runs now, 0 = none
static long look_longest;	// ms, since the last question of the journal
static bool look_late;		// the engine did not get an answer in time: until one comes it does not wait again
static int look_runs;		// the thread: 0 not started, 1 runs, -1 Windows gave none
static char say_line[600];	// a line for the output, empty = none

static long ticks_ms(long long d)
{
	static LARGE_INTEGER f;
	if (!f.QuadPart) QueryPerformanceFrequency(&f);
	return (long)(d * 1000 / f.QuadPart);
}

// a changed list is read here once before the engine is told: then the engine reads it from the memory of Windows, and an antivirus
// has already looked at it. Kaspersky holds a file until its cloud answers, and that question waits in the engine like every packet:
// 21 s, the time Windows waits for a connection (users' reports 2026-12-25)
static void read_ahead(const char *name)
{
	static char buf[65536];
	FILE *F = fopen(name, "rb");
	if (!F) return;
	while (fread(buf, 1, sizeof(buf), F) == sizeof(buf));
	fclose(F);
}

static DWORD WINAPI look_thread(LPVOID arg)
{
	(void)arg;
	AcquireSRWLockExclusive(&look_lock);
	for (;;)
	{
		bool any = false;
		for (int i = 0; i < SIG_SLOTS; i++)
		{
			if (!sigs[i].asked) continue;
			any = true;
			sigs[i].asked = false;
			const char *name = sigs[i].name;
			unsigned own = sigs[i].own;
			file_mod_sig was = sigs[i].sig;
			look_since = GetTickCount64();
			ReleaseSRWLockExclusive(&look_lock);
			file_mod_sig s;
			bool ok = __real_file_mod_signature(name, &s);
			if (ok && !FILE_MOD_COMPARE(&was, &s)) read_ahead(name);
			AcquireSRWLockExclusive(&look_lock);
			uint64_t now = GetTickCount64();
			if ((long)(now - look_since) > look_longest) look_longest = (long)(now - look_since);
			look_since = 0;
			look_late = false;
			if (own == sigs[i].own)
			{
				sigs[i].sig = s;
				sigs[i].ok = ok;
				sigs[i].at = now;
			}
			WakeAllConditionVariable(&look_done);
		}
		if (*say_line)
		{
			char line[sizeof(say_line)];
			memcpy(line, say_line, sizeof(line));
			*say_line = 0;
			ReleaseSRWLockExclusive(&look_lock);
			printf("%s", line);
			AcquireSRWLockExclusive(&look_lock);
			continue;
		}
		if (!any) SleepConditionVariableSRW(&look_want, &look_lock, INFINITE, 0);
	}
	return 0;
}

// under look_lock. it starts with the first look at a list, before the engine takes any packets: when it started on the first
// packets, it held the engine for 21 and 28 s on two computers with Kaspersky (users' reports 2026-12-25, see read_ahead)
static bool look_start(void)
{
	if (!look_runs)
	{
		HANDLE h = CreateThread(NULL, 0, look_thread, NULL, 0, NULL);
		look_runs = h ? 1 : -1;
		if (h) CloseHandle(h);
	}
	return look_runs > 0;
}

// a line of the engine for its output, written by the thread. the engine never waits: a line that comes while the last one is
// not taken yet replaces it
void wn_say(const char *line)
{
	AcquireSRWLockExclusive(&look_lock);
	if (look_start())
	{
		snprintf(say_line, sizeof(say_line), "%s", line);
		WakeConditionVariable(&look_want);
	}
	ReleaseSRWLockExclusive(&look_lock);
}

// the longest look at a list file since the last call, ms: a busy disk
long wn_look_longest(void)
{
	AcquireSRWLockExclusive(&look_lock);
	long r = look_longest, now = look_since ? (long)(GetTickCount64() - look_since) : 0;
	look_longest = 0;
	ReleaseSRWLockExclusive(&look_lock);
	return now > r ? now : r;
}

static int sig_slot(const char *filename, bool create)
{
	uint32_t h = 2166136261u;
	for (const char *p = filename; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
	for (unsigned k = 0; k < SIG_PROBES; k++)
	{
		unsigned i = (h + k) % SIG_SLOTS;
		if (!sigs[i].name) return create && (sigs[i].name = strdup(filename)) ? (int)i : -1;
		if (!strcmp(sigs[i].name, filename)) return (int)i;
	}
	return -1;
}

bool __wrap_file_mod_signature(const char *filename, file_mod_sig *ms)
{
	int i = sig_slot(filename, true);
	if (i < 0) return __real_file_mod_signature(filename, ms);
	uint64_t now = GetTickCount64();
	LARGE_INTEGER a, b;
	AcquireSRWLockExclusive(&look_lock);
	bool runs = look_start();
	bool stale = !sigs[i].fresh || now - sigs[i].at >= SIG_MS;
	if (stale)
	{
		QueryPerformanceCounter(&a);
		if (!sigs[i].fresh || !runs)
		{
			// the first look (at the start), and the one right after the engine wrote the file: the exact answer is needed
			sigs[i].own++;
			ReleaseSRWLockExclusive(&look_lock);
			file_mod_sig s;
			bool ok = __real_file_mod_signature(filename, &s);
			AcquireSRWLockExclusive(&look_lock);
			sigs[i].sig = s;
			sigs[i].ok = ok;
			sigs[i].fresh = true;
			sigs[i].at = GetTickCount64();
		}
		else
		{
			uint64_t was = sigs[i].at;
			sigs[i].asked = true;
			WakeConditionVariable(&look_want);
			static uint64_t second;
			static long long waited;
			if (now - second >= 1000) { second = now; waited = 0; }
			for (LARGE_INTEGER t = a; !look_late && sigs[i].at == was;)
			{
				long left = LOOK_WAIT_MS - ticks_ms(waited);
				if (left <= 0) break;
				if (!SleepConditionVariableSRW(&look_done, &look_lock, (DWORD)left, 0)) look_late = true;
				QueryPerformanceCounter(&b);
				waited += b.QuadPart - t.QuadPart;
				t = b;
			}
		}
		QueryPerformanceCounter(&b);
		wn_files_ticks += b.QuadPart - a.QuadPart;
	}
	bool ok = sigs[i].ok;
	if (ok)
	{
		sigs[i].good = sigs[i].sig;
		sigs[i].seen = true;
		sigs[i].told = false;
	}
	else if (sigs[i].seen)
	{
		// a list that was loaded and cannot be looked at now (deleted, or refused after the engine gave up its rights) is not changed:
		// the engine keeps what it has, and it is told once, not with every connection
		sigs[i].sig = sigs[i].good;
		ok = true;
		if (!sigs[i].told && !*say_line && look_runs > 0)
		{
			sigs[i].told = true;
			snprintf(say_line, sizeof(say_line), "cannot look at the list '%s' any more, its loaded content stays\n", filename);
			WakeConditionVariable(&look_want);
		}
	}
	*ms = sigs[i].sig;
	ReleaseSRWLockExclusive(&look_lock);
	return ok;
}

// the engine adds a site to its own list and takes the new signature right after it, so as not to read the file again
bool __wrap_append_to_list_file(const char *filename, const char *s)
{
	int i = sig_slot(filename, false);
	if (i >= 0)
	{
		AcquireSRWLockExclusive(&look_lock);
		sigs[i].fresh = false;
		sigs[i].own++;
		ReleaseSRWLockExclusive(&look_lock);
	}
	return __real_append_to_list_file(filename, s);
}

#ifdef WN_FAST_NAMES
static char *put_u(char *p, const char *end, unsigned v)
{
	char b[12];
	int n = 0;
	do b[n++] = (char)('0' + v % 10); while (v /= 10);
	while (n && p < end) *p++ = b[--n];
	return p;
}

void __wrap_desync_instance(const char *func, unsigned int dp_n, unsigned int func_n, char *instance, size_t inst_size)
{
	if (!inst_size) return;
	char *p = instance;
	const char *end = instance + inst_size - 1;
	while (*func && p < end) *p++ = *func++;
	if (p < end) *p++ = '_';
	p = put_u(p, end, dp_n);
	if (p < end) *p++ = '_';
	p = put_u(p, end, func_n);
	*p = 0;
}
#endif
