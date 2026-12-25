// winnative: small costs that upstream pays per connection and per packet, cheap on Linux and dear on Windows.
//
// file_mod_signature: every connection asks for every list of every profile whether its file has changed. stat() opens and
// closes the file on Windows (30-50 us, more with an antivirus): 96 % of the engine's time in a burst of new connections, 5 ms
// for each one, and everything else on the computer waited meanwhile (200 connections a second: the ping of another program
// 586 ms, 2026-12-25). One look per file and second is enough: a changed list is taken up to a second later.
// desync_instance (winws2): the name "<function>_<profile>_<number>" is made for every strategy of the profile on every packet,
// and an orchestrated profile has hundreds of them: ~60 % of the engine's time was snprintf.
// Linked with -Wl,--wrap=file_mod_signature,--wrap=append_to_list_file,--wrap=desync_instance (build.sh), one thread only.
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <windows.h>
#include "helpers.h"

bool __real_file_mod_signature(const char *filename, file_mod_sig *ms);
bool __real_append_to_list_file(const char *filename, const char *s);

#define SIG_SLOTS 512
#define SIG_PROBES 8
#define SIG_MS 1000
static struct { char *name; file_mod_sig sig; bool ok, fresh; uint64_t at; } sigs[SIG_SLOTS];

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
	if (!sigs[i].fresh || now - sigs[i].at >= SIG_MS)
	{
		sigs[i].ok = __real_file_mod_signature(filename, &sigs[i].sig);
		sigs[i].fresh = true;
		sigs[i].at = now;
	}
	*ms = sigs[i].sig;
	return sigs[i].ok;
}

// the engine adds a site to its own list and takes the new signature right after it, so as not to read the file again
bool __wrap_append_to_list_file(const char *filename, const char *s)
{
	int i = sig_slot(filename, false);
	if (i >= 0) sigs[i].fresh = false;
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
