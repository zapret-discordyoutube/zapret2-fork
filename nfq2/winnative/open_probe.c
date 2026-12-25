// What exactly Windows refuses when the filter does not open.
// FWP_E_IN_USE (0x8032000A, "The object is referenced by other objects so cannot be deleted") : 32 people in the user
// reports of 2026-12, all of them on Windows 11, none on Windows 10. It lasts for minutes, a full reload of the driver
// does not cure it and it could not be reproduced here. The driver puts one callout and one filter per direction and
// address family into the Windows Filtering Platform, so after a refusal every one of them is tried alone and the result
// is printed in one line. Nothing is captured : the handles only sniff, match no real packet and are closed at once.
// FWP_E_ALREADY_EXISTS (0x80320009) : the driver unloaded while somebody's filter still held one of its sublayers, and the next
// start finds the old sublayer. The failed start removes what is left (its own unload code), so the next try succeeds as soon
// as that filter is gone (reproduced on win10 2026-12-25 with a foreign filter). The open is tried again a few times.
// Upstream sources are not changed : WinDivertOpen is redirected here by a macro in compat.h.
// Set environment variable WINWS2_OPEN_PROBE=1 to print the line before a normal start.

#include <stdio.h>
#include <stdlib.h>
#include <winsock2.h>
#include "windivert/windivert.h"

#undef WinDivertOpen

static void probe_one(const char *name, const char *filter, INT16 prio)
{
	HANDLE h = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, prio, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
	if (h == INVALID_HANDLE_VALUE)
		printf(" %s=0x%lx", name, (unsigned long)GetLastError());
	else
	{
		printf(" %s=ok", name);
		WinDivertClose(h);
	}
}

static void probe(const char *filter, INT16 prio)
{
	// the word "windivert" with a colon marks errors for the gui. do not use it here
	printf("open probe:");
	probe_one("nothing", "false", prio);
	probe_one("out4", "outbound and ip and ip.TTL == 0 and ip.Protocol == 255", prio);
	probe_one("in4", "inbound and ip and ip.TTL == 0 and ip.Protocol == 255", prio);
	probe_one("out6", "outbound and ipv6 and ipv6.HopLimit == 0 and ipv6.NextHdr == 255", prio);
	probe_one("in6", "inbound and ipv6 and ipv6.HopLimit == 0 and ipv6.NextHdr == 255", prio);
	probe_one("full", filter, prio);
	probe_one("full_other_priority", filter, prio > 0 ? prio - 1 : prio + 1);
	printf("\n");
	fflush(stdout);
}

HANDLE wn_diverting; // the handle that takes the packets (early.c)

HANDLE wn_WinDivertOpen(const char *filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags)
{
	const char *force = getenv("WINWS2_OPEN_PROBE");
	HANDLE h;
	DWORD err;

	if (force && *force == '1' && layer == WINDIVERT_LAYER_NETWORK) probe(filter, priority);
	h = WinDivertOpen(filter, layer, priority, flags);
	for (int i = 1; h == INVALID_HANDLE_VALUE && GetLastError() == 0x80320009 && i <= 6; i++)
	{
		printf("open: the driver's old objects are still there (0x80320009), try %d\n", i + 1);
		fflush(stdout);
		Sleep(250);
		h = WinDivertOpen(filter, layer, priority, flags);
	}
	if (h != INVALID_HANDLE_VALUE)
	{
		if (layer == WINDIVERT_LAYER_NETWORK && !flags) wn_diverting = h;
		return h;
	}
	err = GetLastError();
	if (layer == WINDIVERT_LAYER_NETWORK && (err >> 16) == 0x8032) probe(filter, priority);
	SetLastError(err);
	return h;
}
