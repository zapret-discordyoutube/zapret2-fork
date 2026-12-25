// winws2: the network goes on while the engine loads.
//
// WinDivert takes the packets of the computer from the moment the handle opens, and the engine asks for the first of them only after
// it has loaded Lua, the strategies, the hints and what it learned. With a busy disk that takes seconds (a start together with
// Windows, user's report 2026-12-25: 28 s), and the whole network of the computer stood meanwhile. Lua cannot be loaded before the
// handle opens: the upstream starts it without the rights of an administrator, and the handle needs them.
// So a thread gives the packets back untouched until the engine takes over. It waits EARLY_WAIT_MS first: an ordinary start is
// faster than that, and then a connection that was made meanwhile gets its strategy.
// Called by applist_fast.c (start) and batch.c (stop, before the first receive and before a close).
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <winsock2.h>
#include <windows.h>
#include "windivert/windivert.h"

#define EARLY_WAIT_MS 300
#define EARLY_BUF (256 * 1024)
#define EARLY_PACKETS 64

static HANDLE h_div, th, ev_stop;
static ULONGLONG started;
static unsigned long passed;

static bool asked_to_stop(DWORD ms)
{
	return WaitForSingleObject(ev_stop, ms) != WAIT_TIMEOUT;
}

static DWORD WINAPI early_thread(LPVOID arg)
{
	(void)arg;
	if (asked_to_stop(EARLY_WAIT_MS)) return 0;
	static WINDIVERT_ADDRESS addr[EARLY_PACKETS];
	uint8_t *buf = malloc(EARLY_BUF);
	HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
	while (buf && ev && !asked_to_stop(0))
	{
		OVERLAPPED ovl = { .hEvent = ev };
		UINT len = 0, alen = sizeof(addr);
		DWORD got = 0;
		ResetEvent(ev);
		if (WinDivertRecvEx(h_div, buf, EARLY_BUF, &len, 0, addr, &alen, &ovl)) got = len;
		else
		{
			if (GetLastError() != ERROR_IO_PENDING) break;
			HANDLE w[2] = { ev, ev_stop };
			// a packet that came at the very moment of the stop is still ours: the cancel comes too late for it
			if (WaitForMultipleObjects(2, w, FALSE, INFINITE) != WAIT_OBJECT_0) CancelIoEx(h_div, &ovl);
			if (!GetOverlappedResult(h_div, &ovl, &got, TRUE)) break;
		}
		if (!got || !alen) continue;
		WinDivertSendEx(h_div, buf, got, NULL, 0, addr, alen, NULL);
		passed += alen / sizeof(addr[0]);
	}
	if (ev) CloseHandle(ev);
	free(buf);
	return 0;
}

void wn_early_start(HANDLE h)
{
	if (th || !h || h == INVALID_HANDLE_VALUE) return;
	if (!ev_stop && !(ev_stop = CreateEventW(NULL, TRUE, FALSE, NULL))) return;
	ResetEvent(ev_stop);
	h_div = h;
	passed = 0;
	started = GetTickCount64();
	th = CreateThread(NULL, 0, early_thread, NULL, 0, NULL);
}

// the engine takes over: when this returns, every packet the thread took is back in the network
void wn_early_stop(void)
{
	if (!th) return;
	SetEvent(ev_stop);
	WaitForSingleObject(th, INFINITE);
	CloseHandle(th);
	th = NULL;
	h_div = NULL;
	printf("loaded in %lu ms, %lu packets passed untouched meanwhile\n", (unsigned long)(GetTickCount64() - started), passed);
	fflush(stdout);
}
