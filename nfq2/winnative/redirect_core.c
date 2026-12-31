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

//
// wn_make_reset: the engine tells the browser that a connection is dead (orch_engine.c, fake_reached).

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdbool.h>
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

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

size_t wn_make_reset(const uint8_t *pkt, size_t len, uint32_t seq, uint32_t ack, uint8_t *out, size_t cap)
{
	size_t hl, ohl;
	uint32_t s;
	if (len < 40) return 0;
	if ((pkt[0] >> 4) == 4)
	{
		hl = (size_t)(pkt[0] & 0x0F) * 4;
		ohl = 20;
		if (pkt[9] != 6) return 0;
	}
	else if ((pkt[0] >> 4) == 6)
	{
		hl = ohl = 40;
		if (pkt[6] != 6) return 0; /* extension headers: not worth it */
	}
	else return 0;
	if (hl < 20 || len < hl + 20 || cap < ohl + 20) return 0;
	memcpy(out, pkt, ohl);
	uint8_t *t = out + ohl;
	memset(t, 0, 20);
	memcpy(t, pkt + hl, 4); /* the ports */
	put32(t + 4, seq);
	put32(t + 8, ack);
	t[12] = 0x50;
	t[13] = 0x14; /* RST, ACK */
	uint16_t c;
	if (ohl == 20)
	{
		out[0] = 0x45;
		out[2] = 0; out[3] = 40;
		out[4] = out[5] = out[6] = out[7] = 0;
		out[10] = out[11] = 0;
		c = fold(sum16(out, 20, 0));
		out[10] = (uint8_t)(c >> 8);
		out[11] = (uint8_t)c;
		s = sum16(out + 12, 8, 0);
	}
	else
	{
		out[4] = 0; out[5] = 20;
		s = sum16(out + 8, 32, 0);
	}
	c = fold(sum16(t, 20, s + 6 + 20));
	t[16] = (uint8_t)(c >> 8);
	t[17] = (uint8_t)c;
	return ohl + 20;
}

static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

size_t wn_make_ask(const uint8_t *head, size_t head_len, uint32_t end, uint8_t last, uint8_t *out, size_t cap)
{
	size_t hl, len = head_len + 1;
	if (head_len < 40 || cap < len) return 0;
	if ((head[0] >> 4) == 4) { hl = (size_t)(head[0] & 0x0F) * 4; if (hl < 20 || head[9] != 6) return 0; }
	else if ((head[0] >> 4) == 6) { hl = 40; if (head[6] != 6) return 0; }
	else return 0;
	if (head_len < hl + 20 || (size_t)(head[hl + 12] >> 4) * 4 != head_len - hl) return 0;
	memcpy(out, head, head_len);
	out[head_len] = last;
	uint8_t *t = out + hl;
	uint32_t s;
	uint16_t c;
	put32(t + 4, end - 1);
	t[13] = 0x10; /* ACK alone */
	t[16] = t[17] = t[18] = t[19] = 0;
	if (hl == 40 && (head[0] >> 4) == 6)
	{
		out[4] = (uint8_t)((len - 40) >> 8); out[5] = (uint8_t)(len - 40);
		s = sum16(out + 8, 32, 0);
	}
	else
	{
		out[2] = (uint8_t)(len >> 8); out[3] = (uint8_t)len;
		out[10] = out[11] = 0;
		c = fold(sum16(out, hl, 0));
		out[10] = (uint8_t)(c >> 8); out[11] = (uint8_t)c;
		s = sum16(out + 12, 8, 0);
	}
	c = fold(sum16(t, len - hl, s + 6 + (uint32_t)(len - hl)));
	t[16] = (uint8_t)(c >> 8); t[17] = (uint8_t)c;
	return len;
}

size_t wn_ask_answer(const uint8_t *pkt, size_t len)
{
	size_t hl, total;
	if (len < 40) return 0;
	if ((pkt[0] >> 4) == 4) { hl = (size_t)(pkt[0] & 0x0F) * 4; total = (size_t)(pkt[2] << 8 | pkt[3]); if (hl < 20 || pkt[9] != 6) return 0; }
	else if ((pkt[0] >> 4) == 6) { hl = 40; total = 40 + (size_t)(pkt[4] << 8 | pkt[5]); if (pkt[6] != 6) return 0; }
	else return 0;
	if (total > len || len < hl + 20) return 0;
	const uint8_t *t = pkt + hl;
	size_t thl = (size_t)(t[12] >> 4) * 4;
	if (thl <= 20 || total != hl + thl || (t[13] & 0x17) != 0x10) return 0; /* data, SYN, FIN, RST: no answer of this kind */
	for (size_t i = 20; i < thl && t[i]; )
	{
		if (t[i] == 1) { i++; continue; }
		if (i + 1 >= thl || t[i + 1] < 2 || i + t[i + 1] > thl) return 0;
		if (t[i] == 5) return t[i + 1] >= 10 && get32(t + i + 6) - get32(t + i + 2) == 1 ? hl : 0;
		i += t[i + 1];
	}
	return 0;
}

size_t wn_make_refusal(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap)
{
	uint8_t back[80];
	size_t hl, al, src;
	if (len < 40) return 0;
	if ((pkt[0] >> 4) == 4) { hl = (size_t)(pkt[0] & 0x0F) * 4; al = 4; src = 12; }
	else if ((pkt[0] >> 4) == 6) { hl = 40; al = 16; src = 8; }
	else return 0;
	if (hl < 20 || len < hl + 20) return 0;
	size_t doff = (size_t)(pkt[hl + 12] >> 4) * 4;
	/* the size by the IP header: a short packet comes with the padding of its frame */
	size_t total = al == 4 ? (size_t)(pkt[2] << 8 | pkt[3]) : 40 + (size_t)(pkt[4] << 8 | pkt[5]);
	if (total > len) total = len;
	if (doff < 20 || total < hl + doff) return 0;
	uint32_t next = get32(pkt + hl + 4) + (uint32_t)(total - hl - doff) + (pkt[hl + 13] & 0x02 ? 1 : 0);
	memcpy(back, pkt, hl + 20);
	memcpy(back + src, pkt + src + al, al);
	memcpy(back + src + al, pkt + src, al);
	memcpy(back + hl, pkt + hl + 2, 2);
	memcpy(back + hl + 2, pkt + hl, 2);
	return wn_make_reset(back, hl + 20, pkt[hl + 13] & 0x10 ? get32(pkt + hl + 8) : 0, next, out, cap);
}

size_t wn_make_quic_no(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap)
{
	bool v4 = len >= 28 && (pkt[0] >> 4) == 4, v6 = len >= 48 && (pkt[0] >> 4) == 6;
	size_t hl = v4 ? (size_t)(pkt[0] & 0x0F) * 4 : 40, head = v4 ? 20 : 40;
	if ((!v4 && !v6) || hl < 20 || len < hl + 8 + 7 || pkt[v4 ? 9 : 6] != 17) return 0;
	if (v4 && ((pkt[6] & 0x3F) || pkt[7])) return 0; /* a fragment */
	const uint8_t *q = pkt + hl + 8, *end = pkt + len;
	/* a long header with a version: the client is still at the handshake */
	if (!(q[0] & 0x80) || !(q[1] | q[2] | q[3] | q[4])) return 0;
	size_t dl = q[5];
	if (dl > 20 || q + 6 + dl + 1 > end) return 0;
	size_t sl = q[6 + dl];
	if (sl > 20 || q + 7 + dl + sl > end) return 0;
	size_t ul = 8 + 5 + 1 + sl + 1 + dl + 4, total = head + ul;
	if (cap < total) return 0;
	memset(out, 0, total);
	uint8_t *u = out + head, *p = u + 8;
	uint32_t s;
	uint16_t c;
	if (v4)
	{
		out[0] = 0x45;
		out[2] = (uint8_t)(total >> 8); out[3] = (uint8_t)total;
		out[8] = 64; out[9] = 17;
		memcpy(out + 12, pkt + 16, 4);
		memcpy(out + 16, pkt + 12, 4);
		c = fold(sum16(out, 20, 0));
		out[10] = (uint8_t)(c >> 8); out[11] = (uint8_t)c;
		s = sum16(out + 12, 8, 17 + (uint32_t)ul);
	}
	else
	{
		out[0] = 0x60;
		out[4] = (uint8_t)(ul >> 8); out[5] = (uint8_t)ul;
		out[6] = 17; out[7] = 64;
		memcpy(out + 8, pkt + 24, 16);
		memcpy(out + 24, pkt + 8, 16);
		s = sum16(out + 8, 32, 17 + (uint32_t)ul);
	}
	memcpy(u, pkt + hl + 2, 2);
	memcpy(u + 2, pkt + hl, 2);
	u[4] = (uint8_t)(ul >> 8); u[5] = (uint8_t)ul;
	p[0] = 0xC0 | (q[0] & 0x3F);           /* version 0: version negotiation (RFC 9000, 17.2.1) */
	p[5] = (uint8_t)sl;
	memcpy(p + 6, q + 7 + dl, sl);
	p[6 + sl] = (uint8_t)dl;
	memcpy(p + 7 + sl, q + 6, dl);
	memset(p + 7 + sl + dl, 0, 4);
	p[7 + sl + dl] = 0x1A; p[8 + sl + dl] = 0x2A; p[9 + sl + dl] = 0x3A; p[10 + sl + dl] = 0x4A; /* a reserved version nobody speaks */
	c = fold(sum16(u, ul, s));
	if (!c) c = 0xFFFF;
	u[6] = (uint8_t)(c >> 8); u[7] = (uint8_t)c;
	return total;
}
