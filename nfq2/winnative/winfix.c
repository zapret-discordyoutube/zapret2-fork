// winnative: the window of a connection that a strategy opened with "wssize" (portable, tests/test_winfix.c).
//
// wssize makes the server answer in pieces of a few bytes, and the filter lets such an answer through: silent servers of
// googlevideo.com, Russian line 2026-12-25: 18 of 18 connections against 0 of 18 with the usual strategies. But the window scale it
// lowers in the SYN stays for the whole connection, the server believes the window is 128 times smaller: 32 KB/s, a video that
// only buffers. (wssize_fixer of the author repairs that in lua, 1800 KB/s there; the orchestrator runs lua for the first packets only.)
// Here the engine itself sees that the SYN left with a smaller scale than the program asked for, and from the first request on
// writes into every later packet of that connection the window the program means. A strategy that writes the window itself is left alone.
#include <string.h>
#include <stdio.h>
#include "winfix.h"

#define SLOTS 512
#define IDLE_S 300
typedef struct { uint8_t ip[16]; uint16_t cport, sport; uint8_t shift; bool asked; double seen; } flow;
static flow flows[SLOTS];

typedef struct { size_t hl, thl; bool v6; const uint8_t *dst; uint16_t cport, sport; uint8_t flags; uint16_t win; size_t data; } tcp_view;

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

static bool view(const uint8_t *p, size_t len, tcp_view *t)
{
	if (len < 40) return false;
	size_t total;
	t->v6 = (p[0] >> 4) == 6;
	if (t->v6)
	{
		if (len < 60 || p[6] != 6) return false;
		t->hl = 40; t->dst = p + 24; total = 40 + (size_t)be16(p + 4);
	}
	else
	{
		if ((p[0] >> 4) != 4 || p[9] != 6 || (be16(p + 6) & 0x3FFF)) return false;
		t->hl = (size_t)(p[0] & 15) * 4; t->dst = p + 16; total = be16(p + 2);
	}
	if (t->hl < 20 || total > len || total < t->hl + 20) return false;
	const uint8_t *h = p + t->hl;
	t->thl = (size_t)(h[12] >> 4) * 4;
	if (t->thl < 20 || t->hl + t->thl > total) return false;
	t->cport = be16(h); t->sport = be16(h + 2); t->flags = h[13]; t->win = be16(h + 14);
	t->data = total - t->hl - t->thl;
	return true;
}

/* the window scale of a SYN; -1: the option is not there */
static int syn_scale(const uint8_t *p, const tcp_view *t)
{
	const uint8_t *o = p + t->hl + 20, *end = p + t->hl + t->thl;
	while (o < end && *o)
	{
		if (*o == 1) { o++; continue; }
		if (o + 1 >= end || o[1] < 2 || o + o[1] > end) break;
		if (*o == 3 && o[1] == 3) return o[2] > 14 ? 14 : o[2];
		o += o[1];
	}
	return -1;
}

static flow *find(const tcp_view *t, bool create, double now)
{
	uint8_t ip[16] = {0};
	memcpy(ip, t->dst, t->v6 ? 16 : 4);
	size_t h = (size_t)(t->cport * 31u + t->sport + ip[3] * 7u + ip[15] * 13u) % SLOTS;
	flow *spare = NULL;
	for (int i = 0; i < 16; i++)
	{
		flow *f = &flows[(h + (size_t)i) % SLOTS];
		if (f->shift && f->cport == t->cport && f->sport == t->sport && !memcmp(f->ip, ip, 16)) return f;
		if (!spare || !f->shift || (spare->shift && f->seen < spare->seen)) if (!spare || spare->shift) spare = f;
	}
	if (!create) return NULL;
	memset(spare, 0, sizeof(*spare));
	memcpy(spare->ip, ip, 16);
	spare->cport = t->cport; spare->sport = t->sport; spare->seen = now;
	return spare;
}

static uint32_t sum(const uint8_t *p, size_t len, uint32_t s)
{
	for (; len > 1; p += 2, len -= 2) s += be16(p);
	return len ? s + (uint32_t)(p[0] << 8) : s;
}

static void set_window(uint8_t *p, const tcp_view *t, uint16_t win)
{
	uint8_t *h = p + t->hl;
	size_t len = t->thl + t->data;
	h[14] = (uint8_t)(win >> 8); h[15] = (uint8_t)win;
	h[16] = h[17] = 0;
	uint32_t s = t->v6 ? sum(p + 8, 32, 0) : sum(p + 12, 8, 0); /* in full: offload leaves a partial checksum */
	s = sum(h, len, s + 6 + (uint32_t)len);
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	s = ~s & 0xFFFF;
	h[16] = (uint8_t)(s >> 8); h[17] = (uint8_t)s;
}

bool wn_winfix(const uint8_t *in, size_t in_len, uint8_t *mod, size_t *mod_len, size_t cap, winfix_state state, double now)
{
	tcp_view a, b;
	if (!view(in, in_len, &a)) return false;
	if (state == WINFIX_MODIFIED && !view(mod, *mod_len, &b)) return false;
	if (a.flags & 2)
	{
		if (a.flags & 16) return false;
		int was = syn_scale(in, &a), is = state == WINFIX_MODIFIED ? syn_scale(mod, &b) : was;
		flow *f = find(&a, false, now);
		if (is >= 0 && was > is)
		{
			if (!f) f = find(&a, true, now);
			f->shift = (uint8_t)(was - is); f->asked = false; f->seen = now;
		}
		else if (f && state != WINFIX_DROPPED) f->shift = 0;
		return false;
	}
	flow *f = find(&a, false, now);
	if (!f) return false;
	if (now - f->seen > IDLE_S || (a.flags & 4)) { f->shift = 0; return false; }
	f->seen = now;
	bool asked = f->asked;
	if (a.data) f->asked = true;
	/* the small window has to stay until the request has left; the strategy writes it (or its own repair) itself */
	if (!asked || !a.win || state == WINFIX_DROPPED || (state == WINFIX_MODIFIED && b.win != a.win)) return false;
	uint32_t win = (uint32_t)a.win << f->shift;
	if (win > 0xFFFF) win = 0xFFFF;
	if (win == a.win) return false;
	if (state == WINFIX_PASSED)
	{
		if (in_len > cap) return false;
		memcpy(mod, in, in_len);
		*mod_len = in_len;
		b = a;
	}
	set_window(mod, &b, (uint16_t)win);
	return true;
}

size_t wn_winfix_widen(const char *filter, char *out, size_t cap)
{
	static const char clause[] = "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0", nets[] =
		" or (outbound and tcp.DstPort==443 and ((ip.DstAddr>=74.125.0.0 and ip.DstAddr<=74.125.255.255) or "
		"(ip.DstAddr>=173.194.0.0 and ip.DstAddr<=173.194.255.255) or "
		"(ipv6.DstAddr>=2a00:1450:: and ipv6.DstAddr<=2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff)))";
	const char *at = filter ? strstr(filter, clause) : NULL;
	if (!at) return 0;
	size_t head = (size_t)(at - filter) + sizeof(clause) - 1;
	int w = snprintf(out, cap, "%.*s%s%s", (int)head, filter, nets, filter + head);
	return w < 0 || (size_t)w >= cap ? 0 : (size_t)w;
}
