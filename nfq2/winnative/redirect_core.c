// winnative: the portable half of redirect.c (no windows headers), so the host tests can check it.
//
// wn_redirect_widen: winws2 ANDs "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)" in front of its
// whole WinDivert filter unless --wf-tcp-empty is given, to keep the bare ACKs of every download out of the engine.
// For a redirected address that is fatal: the ACKs of the browser leave for the closed address, the working server
// never hears them, resends its first window and the page stops at ~17 KB (owner PC 2026-12-19, rt.pornhub.org got
// 17 KB in 25 s through the redirect and 1.1 MB in 0.8 s straight). So only the redirected addresses pass that clause.
//
// wn_redirect_rewrite: one address of an IPv4 packet changes and both checksums are computed in full (an
// incremental fix keeps a checksum that was wrong before: offload leaves partial or stale ones).

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "redirect_core.h"

#define EMPTY_CLAUSE "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)"

static int ip_text(uint32_t a, char *out, size_t cap)
{
	const uint8_t *b = (const uint8_t *)&a;
	return snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

size_t wn_redirect_widen(const char *filter, const uint32_t *bad, const uint32_t *good, int n, char *out, size_t cap)
{
	const char *at = filter ? strstr(filter, EMPTY_CLAUSE) : NULL;
	if (!at || n <= 0 || !out || !cap) return 0;
	size_t head = (size_t)(at - filter), used;
	const size_t close_at = strlen(EMPTY_CLAUSE) - 1; /* the clause without its closing parenthesis */
	if (head + close_at >= cap) return 0;
	memcpy(out, filter, head + close_at);
	used = head + close_at;
	for (int k = 0; k < n; k++)
	{
		char a[16], b[16];
		ip_text(bad[k], a, sizeof(a));
		ip_text(good[k], b, sizeof(b));
		int w = snprintf(out + used, cap - used, " or ip.DstAddr==%s or ip.SrcAddr==%s", a, b);
		if (w < 0 || (size_t)w >= cap - used) return 0;
		used += (size_t)w;
	}
	int w = snprintf(out + used, cap - used, "%s", at + close_at);
	if (w < 0 || (size_t)w >= cap - used) return 0;
	return used + (size_t)w;
}

static uint32_t sum16(const uint8_t *p, size_t len, uint32_t sum)
{
	for (; len > 1; p += 2, len -= 2) sum += (uint32_t)((p[0] << 8) | p[1]);
	if (len) sum += (uint32_t)(p[0] << 8);
	return sum;
}

static uint16_t fold(uint32_t sum)
{
	while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
	return (uint16_t)~sum;
}

void wn_redirect_rewrite(uint8_t *pkt, size_t len, int at, uint32_t to)
{
	if (len < 20) return;
	size_t hl = (size_t)(pkt[0] & 0x0F) * 4;
	size_t total = (size_t)((pkt[2] << 8) | pkt[3]);
	if (hl < 20 || hl > len) return;
	if (total < hl || total > len) total = len;
	memcpy(pkt + at, &to, 4);
	pkt[10] = pkt[11] = 0;
	uint16_t c = fold(sum16(pkt, hl, 0));
	pkt[10] = (uint8_t)(c >> 8);
	pkt[11] = (uint8_t)c;
	size_t l4 = total - hl;
	int off;
	if (pkt[9] == 6 && l4 >= 20) off = 16;
	else if (pkt[9] == 17 && l4 >= 8 && (pkt[hl + 6] | pkt[hl + 7])) off = 6; /* UDP without a checksum keeps none */
	else return;
	uint8_t *seg = pkt + hl;
	seg[off] = seg[off + 1] = 0;
	uint32_t s = sum16(pkt + 12, 8, 0) + pkt[9] + (uint32_t)l4;
	c = fold(sum16(seg, l4, s));
	if (pkt[9] == 17 && !c) c = 0xFFFF;
	seg[off] = (uint8_t)(c >> 8);
	seg[off + 1] = (uint8_t)c;
}
