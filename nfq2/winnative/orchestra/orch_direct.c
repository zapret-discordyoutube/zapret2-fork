/* see orch_direct.h */
#include "orch_direct.h"
#include <string.h>

static uint32_t ip_hash(const uint8_t ip[16])
{
	uint32_t h = 2166136261u;
	for (int i = 0; i < 16; i++) h = (h ^ ip[i]) * 16777619u;
	return h ^ (h >> 15);
}

int orch_heat_add(orch_heat *h, const uint8_t ip[16], uint32_t ms, unsigned limit, unsigned *rate)
{
	unsigned i = ip_hash(ip) % ORCH_HEAT_SLOTS;
	if (!h->s[i].used || memcmp(h->s[i].ip, ip, 16))
	{
		/* another address lives here: it keeps the slot while it is busy */
		if (h->s[i].used && ms - h->s[i].t < 1000 && h->s[i].n > 1) { h->s[i].n--; return 0; }
		memcpy(h->s[i].ip, ip, 16);
		h->s[i].used = 1; h->s[i].t = ms; h->s[i].n = 1; h->s[i].hot = 0; h->s[i].bn = 0;
		return 0;
	}
	uint32_t d = ms - h->s[i].t;
	h->s[i].n++;
	if (d < 1000) return 0;
	unsigned r = (unsigned)((uint64_t)h->s[i].n * 1000 / d);
	if (r >= limit) { if (h->s[i].hot < 255) h->s[i].hot++; }
	else h->s[i].hot = 0;
	h->s[i].t = ms;
	h->s[i].n = 0;
	if (h->s[i].hot && rate) *rate = r;
	return h->s[i].hot;
}

bool orch_heat_burst(orch_heat *h, const uint8_t ip[16], uint32_t ms)
{
	unsigned i = ip_hash(ip) % ORCH_HEAT_SLOTS;
	if (!h->s[i].used || memcmp(h->s[i].ip, ip, 16)) return false; /* a busier address lives here */
	if (!h->s[i].bn || ms - h->s[i].bt > ORCH_BURST_MS) { h->s[i].bt = ms; h->s[i].bn = 0; }
	if (++h->s[i].bn < ORCH_BURST_PACKETS) return false;
	h->s[i].bn = 0;
	return true;
}

void orch_book_note(orch_book *b, const uint8_t ip[16], double now)
{
	unsigned at = ip_hash(ip) % ORCH_BOOK_SLOTS, old = at;
	for (unsigned k = 0; k < 8; k++)
	{
		unsigned i = (at + k) % ORCH_BOOK_SLOTS;
		if (b->s[i].t > 0 && !memcmp(b->s[i].ip, ip, 16)) { b->s[i].t = now; return; }
		if (b->s[i].t < b->s[old].t) old = i;
	}
	memcpy(b->s[old].ip, ip, 16);
	b->s[old].t = now;
}

bool orch_book_has(const orch_book *b, const uint8_t ip[16], double now, double within)
{
	unsigned at = ip_hash(ip) % ORCH_BOOK_SLOTS;
	for (unsigned k = 0; k < 8; k++)
	{
		unsigned i = (at + k) % ORCH_BOOK_SLOTS;
		if (b->s[i].t > 0 && !memcmp(b->s[i].ip, ip, 16)) return now - b->s[i].t <= within;
	}
	return false;
}

/* the slot of an address. A new one takes the oldest of its neighbours, one that needs a bypass last */
static int proof_slot(orch_proof *p, const uint8_t ip[16], bool create)
{
	unsigned at = ip_hash(ip) % ORCH_PROOF_SLOTS, old = at;
	for (unsigned k = 0; k < 16; k++)
	{
		unsigned i = (at + k) % ORCH_PROOF_SLOTS;
		if (!p->s[i].used) { old = i; break; }
		if (!memcmp(p->s[i].ip, ip, 16)) return (int)i;
		if (p->s[i].needs != p->s[old].needs ? !p->s[i].needs : p->s[i].t < p->s[old].t) old = i;
	}
	if (!create) return -1;
	memset(&p->s[old], 0, sizeof(p->s[old]));
	memcpy(p->s[old].ip, ip, 16);
	p->s[old].used = 1;
	return (int)old;
}

void orch_proof_win(orch_proof *p, const uint8_t ip[16])
{
	int i = proof_slot(p, ip, true);
	p->s[i].t = ++p->clock;
	if (p->s[i].wins < 255) p->s[i].wins++;
}

void orch_proof_lose(orch_proof *p, const uint8_t ip[16])
{
	int i = proof_slot(p, ip, true);
	p->s[i].t = ++p->clock;
	p->s[i].wins = 0;
}

void orch_proof_needs(orch_proof *p, const uint8_t ip[16])
{
	int i = proof_slot(p, ip, true);
	p->s[i].t = ++p->clock;
	p->s[i].needs = 1;
	p->s[i].wins = 0;
}

bool orch_proof_ok(const orch_proof *p, const uint8_t ip[16])
{
	int i = proof_slot((orch_proof *)p, ip, false);
	return i >= 0 && !p->s[i].needs && p->s[i].wins >= ORCH_PROOF_WINS;
}

bool orch_proof_needed(const orch_proof *p, const uint8_t ip[16])
{
	int i = proof_slot((orch_proof *)p, ip, false);
	return i >= 0 && p->s[i].needs;
}

static int find(const orch_direct *d, const uint8_t ip[16])
{
	for (int i = 0; i < ORCH_DIRECT_MAX; i++)
		if (d->s[i].state && !memcmp(d->s[i].ip, ip, 16)) return i;
	return -1;
}

static bool lift(orch_direct *d, int i, uint8_t why)
{
	if (d->s[i].state == ORCH_DIRECT_ADDING || d->s[i].state == ORCH_DIRECT_ON) d->s[i].why = why;
	switch (d->s[i].state)
	{
		case ORCH_DIRECT_ADD: d->s[i].state = ORCH_DIRECT_FREE; return false; /* the filter was not even asked for */
		case ORCH_DIRECT_ADDING: d->s[i].lift = true; return true;
		case ORCH_DIRECT_ON: d->s[i].state = ORCH_DIRECT_LIFT; return true;
		default: return false;
	}
}

bool orch_direct_ask(orch_direct *d, const uint8_t ip[16], bool in_only, uint64_t ms)
{
	int slot = -1, have = find(d, ip);
	if (have >= 0 && d->s[have].in_only && !in_only && d->s[have].state == ORCH_DIRECT_ON) lift(d, have, ORCH_DIRECT_BY_TIME);
	if (ms < d->pause_until || have >= 0) return false;
	for (int i = 0; i < ORCH_DIRECT_CONNECTS; i++)
		if (d->c[i].t && ms - d->c[i].t < (d->slow ? ORCH_DIRECT_CALM_SLOW_MS : ORCH_DIRECT_CALM_MS) && !memcmp(d->c[i].ip, ip, 16)) return false;
	for (int i = 0; i < ORCH_DIRECT_MAX && slot < 0; i++) if (!d->s[i].state) slot = i;
	if (slot < 0) return false;
	memset(&d->s[slot], 0, sizeof(d->s[slot]));
	memcpy(d->s[slot].ip, ip, 16);
	d->s[slot].in_only = in_only;
	d->s[slot].state = ORCH_DIRECT_ADD;
	d->s[slot].since = ms;
	return true;
}


bool orch_direct_connect(orch_direct *d, const uint8_t ip[16], uint64_t ms)
{
	int i;
	/* one entry per address: a program that opens hundreds of connections a second to one server must not push the others out */
	for (i = 0; i < ORCH_DIRECT_CONNECTS; i++) if (d->c[i].t && !memcmp(d->c[i].ip, ip, 16)) break;
	if (i == ORCH_DIRECT_CONNECTS) { i = d->next_c; d->next_c = (d->next_c + 1) % ORCH_DIRECT_CONNECTS; memcpy(d->c[i].ip, ip, 16); }
	d->c[i].t = ms ? ms : 1;
	i = find(d, ip);
	return i >= 0 && lift(d, i, ORCH_DIRECT_BY_CONNECT);
}

bool orch_direct_blind(const orch_direct *d, const uint8_t ip[16], uint64_t ms_ago, uint64_t ms)
{
	int i = find(d, ip);
	if (i >= 0 && d->s[i].state != ORCH_DIRECT_ADD) return true;
	for (i = 0; i < ORCH_DIRECT_MAX; i++)
		if (d->b[i].t && ms - d->b[i].t <= ms_ago && !memcmp(d->b[i].ip, ip, 16)) return true;
	return false;
}

void orch_direct_lift_all(orch_direct *d)
{
	for (int i = 0; i < ORCH_DIRECT_MAX; i++) if (d->s[i].state) lift(d, i, ORCH_DIRECT_BY_OTHERS);
}

int orch_direct_work(orch_direct *d, uint64_t ms)
{
	int add = -1;
	for (int i = 0; i < ORCH_DIRECT_MAX; i++)
	{
		if (d->s[i].state == ORCH_DIRECT_ON && ms - d->s[i].since >= ORCH_DIRECT_TTL_MS) lift(d, i, ORCH_DIRECT_BY_TIME);
		/* the way back first: a new connection waits for it */
		if (d->s[i].state == ORCH_DIRECT_LIFT) { d->s[i].state = ORCH_DIRECT_LIFTING; return i; }
		if (d->s[i].state == ORCH_DIRECT_ADD && add < 0) add = i;
	}
	if (add >= 0) d->s[add].state = ORCH_DIRECT_ADDING;
	return add;
}

void orch_direct_done(orch_direct *d, int i, bool ok, uint64_t ms)
{
	if (d->s[i].state == ORCH_DIRECT_ADDING)
	{
		if (!ok) { d->s[i].state = ORCH_DIRECT_FREE; d->pause_until = ms + ORCH_DIRECT_PAUSE_MS; return; }
		d->s[i].state = d->s[i].lift ? ORCH_DIRECT_LIFT : ORCH_DIRECT_ON;
		d->s[i].since = ms;
	}
	/* a filter that could not be deleted is tried again on the next round */
	else if (d->s[i].state == ORCH_DIRECT_LIFTING)
	{
		if (ok)
		{
			memcpy(d->b[d->next_b].ip, d->s[i].ip, 16);
			d->b[d->next_b].t = ms ? ms : 1;
			d->next_b = (d->next_b + 1) % ORCH_DIRECT_MAX;
			memset(&d->s[i], 0, sizeof(d->s[i]));
		}
		else d->s[i].state = ORCH_DIRECT_LIFT;
	}
}

void orch_direct_pause(orch_direct *d, uint64_t ms) { d->pause_until = ms + ORCH_DIRECT_PAUSE_MS; }

int orch_direct_count(const orch_direct *d)
{
	int n = 0;
	for (int i = 0; i < ORCH_DIRECT_MAX; i++) n += d->s[i].state != ORCH_DIRECT_FREE;
	return n;
}

static bool step(uint8_t *a, int width, int by)
{
	for (int i = width - 1; i >= 0; i--)
	{
		uint8_t was = a[i];
		a[i] = (uint8_t)(was + by);
		if (by > 0 ? was != 0xFF : was != 0) return true;
	}
	return false; /* went round the end */
}

int orch_all_but(uint8_t (*skip)[16], int n, int width, orch_range *out)
{
	uint8_t lo[16] = { 0 }, t[16];
	int k = 0;
	for (int i = 1; i < n; i++)
		for (int j = i; j > 0 && memcmp(skip[j], skip[j - 1], width) < 0; j--)
		{
			memcpy(t, skip[j], width);
			memcpy(skip[j], skip[j - 1], width);
			memcpy(skip[j - 1], t, width);
		}
	for (int i = 0; i < n; i++)
	{
		int c = memcmp(skip[i], lo, width);
		if (c < 0) continue; /* the same one twice */
		if (c > 0)
		{
			memcpy(out[k].lo, lo, 16);
			memcpy(out[k].hi, skip[i], width);
			step(out[k++].hi, width, -1);
		}
		memcpy(lo, skip[i], width);
		if (!step(lo, width, 1)) return k;
	}
	memcpy(out[k].lo, lo, 16);
	memset(out[k++].hi, 0xFF, width);
	return k;
}
