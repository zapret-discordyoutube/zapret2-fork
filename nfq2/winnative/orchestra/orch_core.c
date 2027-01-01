/* Native orchestrator of winws2 : choice, learning and locks. See orch_core.h */
#include "orch_core.h"
#include "../../uthash.h"
#include <math.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	char id[ORCH_ID_MAX];
	uint8_t tier;
	uint16_t cost;        /* how heavy it is: extra packets and calls per connection (orch_strategy_set_cost), 0 none */
	bool plain;           /* it only cuts the real request, no fakes (orch_strategy_set_plain) */
	float gbig;           /* answers it carried past the volume cut on this machine (ORCH_PROOF_BIG) */
	float kok[ORCH_BLOCK_N], kfail[ORCH_BLOCK_N]; /* outcomes on sites blocked each way (orch_note_block), this run */
} strat_t;

typedef struct excl {
	char *suffix;
	int idx;
	struct excl *next;
} excl_t;

/* a browser opens several connections to a site at once : while nothing has worked there yet they get
 * different strategies, so one burst checks several of them instead of failing six times with one
 * (ovh.net 2026-12-17: six cuts in a row with the same strategy before the seventh connection) */
#define FLY_MAX 16
#define FLY_S 6.0

#define NB_BUCKETS 256 /* networks of sites known by address */
typedef struct host {
	char name[ORCH_HOST_MAX];
	struct host *nb_next;  /* sites known by address, one list per bucket of networks (neighbours_scan) */
	int lock, lock_fails;
	uint16_t lock_hist;   /* last outcomes of the lock, newest in bit 0 (1 = failure) */
	uint8_t lock_n;       /* how many of them are counted (up to LOCK_WINDOW) */
	int streak_idx, streak;
	double t;             /* time of the counts */
	int cap;              /* size of the arrays */
	float *ok, *fail;
	uint8_t *banned;
	uint8_t *miss;        /* failures in a row of each strategy for this site (this run) */
	uint8_t *late;        /* tried after everything else here (pass on a site of a known blocked service) */
	uint8_t *big;         /* carried an answer past the volume cut here (this run) */
	bool cut_seen;        /* a stream to this site was cut by volume (this run): small answers prove nothing */
	uint8_t fake_bad;     /* fakes that reached this server (ORCH_PROOF_FAKE), this run */
	uint8_t plain_fail;   /* strategies without fakes that failed here since */
	uint8_t block;        /* how this site is blocked besides the cut (ORCH_BLOCK_*), this run */
	struct { int idx; double t; } fly[FLY_MAX]; /* strategies handed to connections still without a verdict */
	int nfly;
	double rest_next, rest_step; /* orch_rest: the next real try and the pause after it, this run */
	bool rest_said, rest_alive;
	bool apart;          /* a server's record (orch_server): it has a memory of its own */
	int down;            /* a server's record: failures in a row */
	char ok_srv[64];     /* the server that answered last, and when: a failure of another one is that server's own */
	double ok_t;
	uint32_t ok_ring[8]; /* the last servers of the site that answered (hashes of orch_server), this run */
	uint8_t ok_pos;
	uint8_t lone;        /* failures of the lock kept for their own servers since its last success */
	/* the full names of the site that answered lately, each with its server network and strategy (orch_part), this run */
	struct { uint32_t name; char net[48]; double t; int idx; bool big; uint8_t bad; } names[8];
	uint8_t parts;
	double sil_t;        /* the last silent failure (ORCH_PROOF_SILENT) */
	int undo_idx;        /* the lock dropped by failures in a row, when, its successes and those failures (orch_report_late) */
	int undo_fails;
	float undo_ok;
	double undo_t;
	double alert_t;      /* the last refusal by TLS alert that was counted against a proven strategy (orch_alert_counts) */
	double bref_t;       /* the browser refused the answer with no bypass (orch_browser_refused): since when */
	double bref_from;    /* the hour in which bref_n refusals were counted against other strategies */
	uint8_t bref_n;
	bool bref_asked;     /* one connection has gone without bypass to find out */
	bool pinned;         /* lock set by the user : never dropped by failures or a DPI change */
	bool home;           /* seen on a Russian service's network (orch_choose_home): no bypass is the best strategy here */
	bool dirty;
	double off_until;    /* until then the pool's "off" strategy is used here (QUIC that gets stuck) */
	uint8_t off_n;       /* off windows in a row (orch_quic_stuck), reset when the protocol works here */
	/* how fast each strategy is here (owner 2026-12-19: «не просто открывать, а открывать максимально быстро»):
	 * running means of log2 of the first answer time (ms) and of the download speed (KB/s), with their sample
	 * counts. Logarithms: 90 vs 180 ms and 1 vs 2 s are the same "twice slower" whatever the site */
	float *lat, *rate;
	uint8_t *nlat, *nrate;
	/* the probe of a locked site (orch_choose_net): a parallel connection now and then tries a strategy that may be
	 * faster than the lock; two failed probes leave the site alone for a day */
	int ch_idx;
	double ch_t, ch_off_until;
	uint8_t ch_fail;
	uint16_t ch_tick;
	UT_hash_handle hh;
} host_t;

#define RECENT_MAX 64
typedef struct { char name[ORCH_HOST_MAX]; double from, until; int n, idx[ORCH_NAME_TRIES]; } refused_name_t;
#define REFUSED_NAMES 32

struct orch_pool {
	char key[32];
	orch_config cfg;
	uint64_t rng;
	strat_t *s;
	int n, cap;
	double *gok, *gfail, gt;
	host_t *hosts;
	host_t *nb[NB_BUCKETS];
	host_t *nets;         /* server networks of named sites (orch_note_net): this run only, never saved */
	host_t *srvs;         /* servers of sites that failed (orch_server), "host|server": this run only */
	int nsrvs;
	char srv[64];         /* the server of the next choice or verdict */
	bool srv_held;
	bool srv_hard;       /* other people open this server only with strategies the site's lock is not (orch_server_hard) */
	int unlock_ok, unlock_held; /* of the last unlock (orch_unlock_facts) */
	excl_t *ex;
	orch_event_cb cb;
	void *ud;
	struct { double t; host_t *h; bool ok; } recent[RECENT_MAX]; /* locked sites of the last minute and how each ended last */
	int nrecent;
	refused_name_t *refused; /* names whose certificate the browser refuses (orch_name_refused): this run only */
	int next_refused;
	bool changed;         /* something to save since the last snapshot */
	int off;              /* strategy that turns the protocol off for a site, -1 none (orch_pool_set_off) */
};

/* prior success rate of a strategy nobody tried yet, by tier */
/* a lock that fails often, even between successes, goes: LOCK_BAD failures of the last LOCK_WINDOW checks */
#define LOCK_WINDOW 10
#define LOCK_BAD 4

static int popcount16(unsigned v) { int n = 0; for (; v; v &= v - 1) n++; return n; }

static void lock_hist_push(host_t *h, bool failed)
{
	h->lock_hist = (uint16_t)(((h->lock_hist << 1) | (failed ? 1u : 0u)) & ((1u << LOCK_WINDOW) - 1));
	if (h->lock_n < LOCK_WINDOW) h->lock_n++;
}

static const double tier_mean[ORCH_TIER_COUNT] = { 0.5, 0.45, 0.4, 0.15 };
#define TIER_WEIGHT 2.0

void orch_config_default(orch_config *c)
{
	c->half_life_s = 7 * 24 * 3600.0;
	c->lock_successes = 3;
	c->lock_tests = 5;
	c->lock_rate = 0.6;
	c->unlock_fails = 3;
	c->prior_weight = 3.0;
	c->explore = 0.05;
	c->dpi_change_locks = 5;
	c->dpi_change_window_s = 60;
	c->dpi_change_keep = 0.25;
}

static uint64_t rnd64(orch_pool *p)
{
	/* xorshift64* */
	uint64_t x = p->rng;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	p->rng = x;
	return x * 0x2545F4914F6CDD1DULL;
}
static double rnd01(orch_pool *p)
{
	return ((rnd64(p) >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}
static double rnd_normal(orch_pool *p)
{
	return sqrt(-2.0 * log(rnd01(p))) * cos(6.283185307179586 * rnd01(p));
}
/* Marsaglia-Tsang */
static double rnd_gamma(orch_pool *p, double a)
{
	if (a < 1.0)
		return rnd_gamma(p, a + 1.0) * pow(rnd01(p), 1.0 / a);
	double d = a - 1.0 / 3.0, c = 1.0 / sqrt(9.0 * d);
	for (;;)
	{
		double x = rnd_normal(p), v = 1.0 + c * x;
		if (v <= 0) continue;
		v = v * v * v;
		double u = rnd01(p);
		if (log(u) < 0.5 * x * x + d - d * v + d * log(v)) return d * v;
	}
}
static double rnd_beta(orch_pool *p, double a, double b)
{
	double x = rnd_gamma(p, a), y = rnd_gamma(p, b);
	return x / (x + y);
}

static double decay_factor(const orch_pool *p, double from, double to)
{
	if (to <= from || p->cfg.half_life_s <= 0) return 1.0;
	return exp2(-(to - from) / p->cfg.half_life_s);
}

orch_pool *orch_pool_create(const char *key, const orch_config *cfg, uint64_t seed)
{
	orch_pool *p = calloc(1, sizeof(*p));
	if (!p) return NULL;
	strncpy(p->key, key ? key : "", sizeof(p->key) - 1);
	if (cfg) p->cfg = *cfg; else orch_config_default(&p->cfg);
	p->rng = seed ? seed : 0x9E3779B97F4A7C15ULL;
	p->off = -1;
	return p;
}

static void host_free(host_t *h)
{
	free(h->ok); free(h->fail); free(h->banned); free(h->miss); free(h->late); free(h->big);
	free(h->lat); free(h->rate); free(h->nlat); free(h->nrate); free(h);
}

void orch_pool_destroy(orch_pool *p)
{
	host_t *h, *tmp;
	excl_t *e;
	if (!p) return;
	HASH_ITER(hh, p->hosts, h, tmp)
	{
		HASH_DEL(p->hosts, h);
		host_free(h);
	}
	HASH_ITER(hh, p->nets, h, tmp)
	{
		HASH_DEL(p->nets, h);
		host_free(h);
	}
	HASH_ITER(hh, p->srvs, h, tmp)
	{
		HASH_DEL(p->srvs, h);
		host_free(h);
	}
	while ((e = p->ex))
	{
		p->ex = e->next;
		free(e->suffix); free(e);
	}
	free(p->s); free(p->gok); free(p->gfail); free(p->refused); free(p);
}

void orch_pool_set_event_cb(orch_pool *p, orch_event_cb cb, void *ud)
{
	p->cb = cb; p->ud = ud;
}
const char *orch_pool_key(const orch_pool *p) { return p->key; }
int orch_strategy_count(const orch_pool *p) { return p->n; }
const char *orch_strategy_id(const orch_pool *p, int idx) { return (idx >= 0 && idx < p->n) ? p->s[idx].id : NULL; }

int orch_strategy_find(const orch_pool *p, const char *id)
{
	for (int i = 0; i < p->n; i++)
		if (!strcmp(p->s[i].id, id)) return i;
	return -1;
}

int orch_strategy_add(orch_pool *p, const char *id, enum orch_tier tier)
{
	if (!id || !*id || strlen(id) >= ORCH_ID_MAX || orch_strategy_find(p, id) >= 0) return -1;
	if (p->n == p->cap)
	{
		int cap = p->cap ? p->cap * 2 : 64;
		strat_t *s = realloc(p->s, cap * sizeof(*s));
		if (!s) return -1;
		p->s = s;
		double *gok = realloc(p->gok, cap * sizeof(double));
		if (!gok) return -1;
		p->gok = gok;
		double *gfail = realloc(p->gfail, cap * sizeof(double));
		if (!gfail) return -1;
		p->gfail = gfail;
		p->cap = cap;
	}
	memset(&p->s[p->n], 0, sizeof(strat_t));
	strcpy(p->s[p->n].id, id);
	p->s[p->n].tier = (tier >= 0 && tier < ORCH_TIER_COUNT) ? tier : ORCH_TIER_STOCK;
	p->gok[p->n] = p->gfail[p->n] = 0;
	return p->n++;
}

void orch_strategy_set_plain(orch_pool *p, int idx, bool plain)
{
	if (p && idx >= 0 && idx < p->n) p->s[idx].plain = plain;
}

/* a new try on a site whose server takes the fakes for real requests: up to three strategies without fakes go first */
#define PLAIN_TRIES 3
static bool plain_first(const orch_pool *p, const host_t *h, int i)
{
	return h->fake_bad && h->plain_fail < PLAIN_TRIES && p->s[i].plain;
}

bool orch_host_fakes_reach(orch_pool *p, const char *name)
{
	host_t *h;
	if (!p || !name) return false;
	HASH_FIND_STR(p->hosts, name, h);
	return h && h->fake_bad;
}

void orch_strategy_set_cost(orch_pool *p, int idx, int cost)
{
	if (p && idx >= 0 && idx < p->n) p->s[idx].cost = (uint16_t)(cost < 0 ? 0 : cost > 65535 ? 65535 : cost);
}

int orch_strategy_cost(const orch_pool *p, int idx)
{
	return (p && idx >= 0 && idx < p->n) ? p->s[idx].cost : 0;
}

bool orch_exclude_add(orch_pool *p, const char *host_suffix, const char *strategy_id)
{
	int idx = orch_strategy_find(p, strategy_id);
	if (idx < 0 || !host_suffix || !*host_suffix) return false;
	excl_t *e = calloc(1, sizeof(*e));
	if (!e || !(e->suffix = strdup(host_suffix))) { free(e); return false; }
	e->idx = idx;
	e->next = p->ex;
	p->ex = e;
	return true;
}

/* the name without the IP family tag */
static size_t host_name_len(const char *host)
{
	size_t l = strlen(host), lt = sizeof(ORCH_V6_TAG) - 1;
	return l > lt && !strcmp(host + l - lt, ORCH_V6_TAG) ? l - lt : l;
}

static bool host_matches_suffix(const char *host, const char *suffix)
{
	size_t lh = host_name_len(host), ls = strlen(suffix);
	if (lh < ls) return false;
	if (strncmp(host + lh - ls, suffix, ls)) return false;
	return lh == ls || host[lh - ls - 1] == '.';
}

static bool host_grow(host_t *h, int n)
{
	if (h->cap >= n) return true;
	float *ok = realloc(h->ok, n * sizeof(float));
	if (!ok) return false;
	h->ok = ok;
	float *fail = realloc(h->fail, n * sizeof(float));
	if (!fail) return false;
	h->fail = fail;
	uint8_t *banned = realloc(h->banned, n);
	if (!banned) return false;
	h->banned = banned;
	uint8_t *miss = realloc(h->miss, n);
	if (!miss) return false;
	h->miss = miss;
	uint8_t *late = realloc(h->late, n);
	if (!late) return false;
	h->late = late;
	uint8_t *big = realloc(h->big, n);
	if (!big) return false;
	h->big = big;
	float *lat = realloc(h->lat, n * sizeof(float));
	if (!lat) return false;
	h->lat = lat;
	float *rate = realloc(h->rate, n * sizeof(float));
	if (!rate) return false;
	h->rate = rate;
	uint8_t *nlat = realloc(h->nlat, n);
	if (!nlat) return false;
	h->nlat = nlat;
	uint8_t *nrate = realloc(h->nrate, n);
	if (!nrate) return false;
	h->nrate = nrate;
	for (int i = h->cap; i < n; i++)
	{
		h->ok[i] = h->fail[i] = 0; h->banned[i] = 0; h->miss[i] = 0; h->late[i] = 0; h->big[i] = 0;
		h->lat[i] = h->rate[i] = 0; h->nlat[i] = h->nrate[i] = 0;
	}
	h->cap = n;
	return true;
}

/* two sites known by address are neighbours when they share the /16 of IPv4 or the /32 of IPv6: one
 * provider's network, where the filter treats them alike (Discord voice servers 35.217.x.x 2026-12-18).
 * The length of that shared prefix, 0 for a named site */
static size_t addr_prefix_len(const char *name)
{
	if (!strchr(name, '/')) return 0;
	char sep = strchr(name, ':') ? ':' : '.';
	const char *s = strchr(name, sep);
	if (!s) return 0;
	s = strchr(s + 1, sep);
	return s ? (size_t)(s - name + 1) : 0;
}

/* the list a site known by address belongs to, NULL for a named one: the first two parts of the address say it */
static host_t **nb_bucket(orch_pool *p, const char *name)
{
	size_t l = addr_prefix_len(name);
	uint32_t x = 2166136261u;
	if (!l) return NULL;
	for (size_t i = 0; i < l; i++) x = (x ^ (uint8_t)name[i]) * 16777619u;
	return &p->nb[(x ^ x >> 16) % NB_BUCKETS];
}

static void host_drop(orch_pool *p, host_t *h)
{
	host_t **at = nb_bucket(p, h->name);
	while (at && *at && *at != h) at = &(*at)->nb_next;
	if (at && *at) *at = h->nb_next;
	HASH_DEL(p->hosts, h);
}

static host_t *host_get(orch_pool *p, const char *name, bool create)
{
	host_t *h;
	if (!name || !*name) return NULL;
	HASH_FIND_STR(p->hosts, name, h);
	if (h || !create || strlen(name) >= ORCH_HOST_MAX) return h;
	if (!(h = calloc(1, sizeof(*h)))) return NULL;
	strcpy(h->name, name);
	h->lock = h->streak_idx = h->ch_idx = -1;
	h->t = -1;
	if (!host_grow(h, p->n ? p->n : 1)) { host_free(h); return NULL; }
	for (excl_t *e = p->ex; e; e = e->next)
		/* a site of a known blocked service : this strategy (pass) is tried last, not forbidden: the site may
		 * be open on this network after all, and the learning finds it out (owner 2026-12-17) */
		if (host_matches_suffix(name, e->suffix)) h->late[e->idx] = 1;
	HASH_ADD_STR(p->hosts, name, h);
	host_t **at = nb_bucket(p, name);
	if (at) { h->nb_next = *at; *at = h; }
	return h;
}

/* the same named site over the other IP family (x.org <-> x.org#6), NULL when it is not known */
static host_t *host_sibling(orch_pool *p, const host_t *h)
{
	char name[ORCH_HOST_MAX + sizeof(ORCH_V6_TAG)];
	size_t l = host_name_len(h->name);
	if (!l || strchr(h->name, '/')) return NULL; /* a site known by its address: no name, no sibling */
	if (l == strlen(h->name)) snprintf(name, sizeof(name), "%s%s", h->name, ORCH_V6_TAG);
	else snprintf(name, sizeof(name), "%.*s", (int)l, h->name);
	host_t *s;
	HASH_FIND_STR(p->hosts, name, s);
	return s && host_grow(s, p->n) ? s : NULL;
}

/* strategy i works for the site over the other IP family: its lock, or it succeeded there more than it failed */
static bool sibling_works(const host_t *s, int i)
{
	if (!s || s->banned[i]) return false;
	if (s->lock == i) return true;
	return s->ok[i] >= 0.5f && s->miss[i] < 2 && s->ok[i] > s->fail[i];
}

/* what the neighbours of a site known by address say about each strategy: nb[i] = 1 it works on one of
 * them, 2 it is proven there (NB_PROVEN successes and hardly a failure), -1 it failed on one and works on none, 0 nothing
 * known or it works on one of them and breaks as often on others. False when the site has no neighbours */
#define NB_PROVEN 3.0f
static bool neighbours_scan(orch_pool *p, const host_t *h, signed char *nb)
{
	size_t l = addr_prefix_len(h->name);
	if (!l) return false;
	bool any = false;
	memset(nb, 0, (size_t)p->n);
	float *sum = calloc((size_t)p->n * 2, sizeof(float)); /* all the neighbours together: successes, failures */
	/* only the sites of this network: a computer with torrents and games knows thousands of addresses, and all of them were
	 * looked through for every new nameless connection */
	for (host_t *s = *nb_bucket(p, h->name); s; s = s->nb_next)
	{
		if (s == h || addr_prefix_len(s->name) != l || strncmp(s->name, h->name, l)) continue;
		any = true;
		int n = s->cap < p->n ? s->cap : p->n;
		for (int i = 0; i < n; i++)
		{
			if (s->banned[i]) continue;
			if (sum) { sum[i * 2] += s->ok[i]; sum[i * 2 + 1] += s->fail[i]; }
			if (s->lock == i || (s->ok[i] >= 0.5f && s->miss[i] < 2 && s->ok[i] > s->fail[i])) nb[i] = 1;
			else if (!nb[i] && s->fail[i] >= 0.5f && s->ok[i] < 0.5f) nb[i] = -1;
		}
	}
	/* (a call that broke half of the time next door is no recommendation: ZAP-0488 2026-12-22, fake_x6_stun_discord) */
	for (int i = 0; sum && i < p->n; i++)
	{
		if (nb[i] <= 0) continue;
		if (sum[i * 2] >= NB_PROVEN && sum[i * 2] >= 4 * sum[i * 2 + 1]) nb[i] = 2;
		else if (sum[i * 2 + 1] >= 1.8f && sum[i * 2] < 2 * sum[i * 2 + 1]) nb[i] = 0;
	}
	free(sum);
	return any;
}

/* counts lose half their weight in 7 days: decaying them more often than once a minute changes nothing but costs a pass
 * over all strategies on every connection; the next decay uses the whole time since, so nothing is lost */
#define DECAY_EVERY_S 60.0
static void host_decay(orch_pool *p, host_t *h, double now)
{
	if (h->t < 0) { h->t = now; return; }
	if (now - h->t < DECAY_EVERY_S) return;
	double f = decay_factor(p, h->t, now);
	if (f < 1.0)
		for (int i = 0; i < h->cap; i++) { h->ok[i] *= (float)f; h->fail[i] *= (float)f; }
	if (now > h->t) h->t = now;
}
static void pool_decay(orch_pool *p, double now)
{
	if (p->gt > 0 && now - p->gt < DECAY_EVERY_S) return;
	double f = decay_factor(p, p->gt, now);
	if (f < 1.0)
		for (int i = 0; i < p->n; i++) { p->gok[i] *= f; p->gfail[i] *= f; }
	if (now > p->gt) p->gt = now;
}

static void emit_ev(orch_pool *p, orch_event *ev, const host_t *h, int idx)
{
	if (h && idx >= 0 && idx < h->cap) { ev->ok = h->ok[idx]; ev->fail = h->fail[idx]; }
	p->cb(p->ud, ev);
}

static void emit(orch_pool *p, enum orch_event_kind kind, const host_t *h, int idx, int n)
{
	if (!p->cb) return;
	orch_event ev = { kind, p->key, h ? h->name : NULL, orch_strategy_id(p, idx), 0, 0, n, NULL, 0, 0, 0, 0 };
	emit_ev(p, &ev, h, idx);
}

/* ---- speed ---- */
#define SPEED_A 0.3f       /* weight of a new sample in the running mean */
#define SPEED_W 0.2        /* a strategy twice slower than the fastest working one here loses this much */
#define FASTER_LOG2 0.263  /* log2(1.2): a lock moves to a strategy at least 20 % faster */
/* and by this much in absolute terms: at 10-20 ms a 20 % difference is the noise of one measurement (ebally.co.uk 212 vs
 * 222 ms, yandex.net 10 vs 12 ms on the owner's PC 2026-12-19) */
#define FASTER_MIN_MS 25.0
#define FASTER_MIN_KBS 200.0
#define PROBE_MIN_MS 60.0  /* a lock that answers quicker is fast enough: no probes */
#define CH_EVERY 10        /* one probe per this many connections of a locked site (owner 2026-12-19: 1 of 10) */
#define CH_OFF_S 86400.0   /* two failed probes: the site is left alone for a day */

static double ms_of(float l) { return exp2(l); }

/* it reliably opens this site: the lock, or clearly more successes than failures and none failed lately */
static bool works_here(const host_t *h, int i)
{
	if (h->banned[i]) return false;
	return h->lock == i || (h->ok[i] >= 1.5f && !h->miss[i] && h->ok[i] >= 2 * h->fail[i]);
}

/* of two strategies that open a site about as reliably and as fast the lighter goes first: fewer extra packets for the
 * filter to see, less work for the processor (owner 2026-12-21 «наиболее простая для процессора и для памяти, и для
 * сети»). The heaviest loses COST_W, as much as a strategy ~15 % slower or a few points of success rate: it only
 * orders near ties and never puts a light flaky one before a reliable one. Cost 1 loses 1/5 of it, 3 loses 2/5, 31+ all */
#define COST_W 0.04
/* Only a strategy proven here or on this computer may be preferred for its weight. An untried one is not "as reliable",
 * it is unknown, and the light ones fail most: in the reports of 2026-12-18..21 the strategy an empty database starts with
 * (weight 7) opened 65 % of 2903 sites, the four lightest recommended ones 0, 39, 1 and 0 %. All the unknown ones lose the
 * same, so their order stays as it was */
#define COST_PROVEN 5.0
static double cost_pen(const orch_pool *p, const host_t *h, int i)
{
	if (!works_here(h, i) && !(p->gok[i] >= COST_PROVEN && p->gok[i] >= 2 * p->gfail[i])) return COST_W;
	return COST_W * fmin(1.0, log2(1.0 + p->s[i].cost) / 5.0);
}

/* the best first answer time and download speed among the strategies that work here (log2), -1/+inf none */
static void speed_best(const orch_pool *p, const host_t *h, float *bl, float *br)
{
	*bl = INFINITY; *br = -INFINITY;
	for (int i = 0; i < p->n && i < h->cap; i++)
	{
		if (!works_here(h, i)) continue;
		if (h->nlat[i] >= 2 && h->lat[i] < *bl) *bl = h->lat[i];
		if (h->nrate[i] >= 2 && h->rate[i] > *br) *br = h->rate[i];
	}
}

/* how much slower than the best here: 0 the fastest (or unknown), 1 twice slower, at most 1.5 */
static double slowness(const host_t *h, int i, float bl, float br)
{
	double s = 0;
	if (h->nlat[i] >= 2 && isfinite(bl)) s += fmax(0.0, h->lat[i] - bl);
	if (h->nrate[i] >= 2 && isfinite(br)) s += fmax(0.0, br - h->rate[i]);
	return fmin(1.5, s);
}

/* strategy i is clearly faster here than the lock l: by 20 % on the first answer without a worse download, or
 * by 20 % on the download without a worse first answer; three measured successes of each at least */
static int faster_pct(const host_t *h, int i, int l)
{
	if (!works_here(h, i) || h->ok[i] < 2.5f || h->nlat[i] < 3 || h->nlat[l] < 3) return 0;
	bool rates = h->nrate[i] >= 2 && h->nrate[l] >= 2;
	if (h->lat[i] <= h->lat[l] - FASTER_LOG2 && exp2(h->lat[l]) - exp2(h->lat[i]) >= FASTER_MIN_MS &&
	    (!rates || h->rate[i] >= h->rate[l] - FASTER_LOG2))
		return (int)lround((1.0 - exp2(h->lat[i] - h->lat[l])) * 100);
	if (rates && h->rate[i] >= h->rate[l] + FASTER_LOG2 && exp2(h->rate[i]) - exp2(h->rate[l]) >= FASTER_MIN_KBS &&
	    h->lat[i] <= h->lat[l] + FASTER_LOG2)
		return (int)lround((exp2(h->rate[i] - h->rate[l]) - 1.0) * 100);
	return 0;
}

static void speed_add(float *v, uint8_t *n, double x)
{
	if (!*n) *v = (float)x;
	else
	{
		/* one odd connection (a cold cache, a busy server) moves the mean at most fourfold */
		double d = fmax(-2.0, fmin(2.0, x - *v));
		*v += SPEED_A * (float)d;
	}
	if (*n < 255) (*n)++;
}

/* what the whole network says about strategy i, as a success rate */
static double pool_mean(const orch_pool *p, int i)
{
	return (p->gok[i] + TIER_WEIGHT * tier_mean[p->s[i].tier]) / (p->gok[i] + p->gfail[i] + TIER_WEIGHT);
}

/* connections of this host that got strategy i and are still waiting for a verdict */
static int fly_count(host_t *h, int i, double now)
{
	int n = 0, j = 0;
	for (int k = 0; k < h->nfly; k++)
	{
		if (now - h->fly[k].t > FLY_S) continue; /* no verdict came (the browser dropped it) */
		h->fly[j++] = h->fly[k];
		if (h->fly[j - 1].idx == i) n++;
	}
	h->nfly = j;
	return n;
}

static void fly_add(host_t *h, int i, double now)
{
	if (h->nfly == FLY_MAX)
	{
		memmove(h->fly, h->fly + 1, (FLY_MAX - 1) * sizeof(h->fly[0]));
		h->nfly--;
	}
	h->fly[h->nfly].idx = i;
	h->fly[h->nfly].t = now;
	h->nfly++;
}

static void fly_done(host_t *h, int i)
{
	for (int k = 0; k < h->nfly; k++)
		if (h->fly[k].idx == i)
		{
			memmove(h->fly + k, h->fly + k + 1, (h->nfly - k - 1) * sizeof(h->fly[0]));
			h->nfly--;
			return;
		}
}

/* the counts of a server network (orch_note_net) */
static host_t *net_get(orch_pool *p, const char *net, bool create)
{
	host_t *h;
	if (!net || !*net) return NULL;
	HASH_FIND_STR(p->nets, net, h);
	if (!h && create && strlen(net) < ORCH_HOST_MAX && (h = calloc(1, sizeof(*h))))
	{
		strcpy(h->name, net);
		h->lock = h->streak_idx = h->ch_idx = -1;
		h->t = -1;
		if (!host_grow(h, p->n ? p->n : 1)) { host_free(h); return NULL; }
		HASH_ADD_STR(p->nets, name, h);
	}
	return h && host_grow(h, p->n) ? h : NULL;
}

void orch_note_net(orch_pool *p, const char *net, int idx, bool success, double now)
{
	if (idx < 0 || idx >= p->n) return;
	host_t *h = net_get(p, net, true);
	if (!h) return;
	host_decay(p, h, now);
	if (success) h->ok[idx] += 1; else h->fail[idx] += 1;
}

void orch_note_net_big(orch_pool *p, const char *net, int idx, bool big)
{
	if (idx < 0 || idx >= p->n) return;
	host_t *h = net_get(p, net, true);
	if (h) h->big[idx] = big;
}

/* the record of one server of a site (orch_server) */
#define SERVERS_MAX 400
static host_t *srv_get(orch_pool *p, const char *host, bool create)
{
	char key[ORCH_HOST_MAX];
	host_t *h;
	if (!p->srv[0] || strchr(host, '/')) return NULL;
	if (snprintf(key, sizeof(key), "%s|%s", host, p->srv) >= (int)sizeof(key)) return NULL;
	HASH_FIND_STR(p->srvs, key, h);
	if (!h && create && (h = calloc(1, sizeof(*h))))
	{
		if (p->nsrvs >= SERVERS_MAX)
		{
			host_t *old = p->srvs; /* the first added */
			HASH_DEL(p->srvs, old);
			host_free(old);
			p->nsrvs--;
		}
		strcpy(h->name, key);
		h->lock = h->streak_idx = h->ch_idx = -1;
		h->t = -1;
		if (!host_grow(h, p->n ? p->n : 1)) { host_free(h); return NULL; }
		HASH_ADD_STR(p->srvs, name, h);
		p->nsrvs++;
	}
	return h && host_grow(h, p->n) ? h : NULL;
}

void orch_server(orch_pool *p, const char *server)
{
	snprintf(p->srv, sizeof(p->srv), "%s", server ? server : "");
}

bool orch_server_held(const orch_pool *p) { return p->srv_held; }

void orch_server_hard(orch_pool *p, bool hard) { p->srv_hard = hard; }
void orch_unlock_facts(const orch_pool *p, int *ok, int *held) { *ok = p->unlock_ok; *held = p->unlock_held; }

bool orch_server_apart(orch_pool *p, const char *host)
{
	host_t *s = srv_get(p, host, false);
	return s && s->apart;
}

static uint32_t srv_hash(const char *s)
{
	uint32_t v = 2166136261u;
	while (*s) v = (v ^ (unsigned char)*s++) * 16777619u;
	return v ? v : 1;
}

/* ---- a part of a site with servers of its own (orch_part) ---- */
#define VETO 2 /* host_t.late: the user forbade it for the site, so for its part too (not saved as a ban of the part) */

static int name_row(host_t *h, const char *full, bool create)
{
	uint32_t v = srv_hash(full);
	int n = (int)(sizeof(h->names) / sizeof(*h->names));
	for (int i = 0; i < n; i++) if (h->names[i].name == v) return i;
	if (!create) return -1;
	/* the place of a name that never answered, else of the oldest answer: a page of forty broken names must not push out the one
	 * that works, it is the evidence */
	int i = 0;
	for (int k = 1; k < n; k++)
		if (h->names[i].name && (!h->names[k].name || h->names[k].t < h->names[i].t)) i = k;
	memset(&h->names[i], 0, sizeof(h->names[i]));
	h->names[i].name = v;
	h->names[i].idx = -1;
	return i;
}

static bool part_allowed(const char *site, const char *full)
{
	return full && *full && strcmp(site, full) && !strchr(site, '/') && strlen(full) < ORCH_HOST_MAX;
}

const char *orch_part(orch_pool *p, const char *site, const char *full)
{
	if (!part_allowed(site, full)) return NULL;
	host_t *part = host_get(p, full, false), *h;
	if (!part || !host_grow(part, p->n)) return NULL;
	if (!(h = host_get(p, site, false)) || !host_grow(h, p->n)) return part->name;
	if (h->pinned && !part->pinned) return NULL; /* the user's own choice for the whole site */
	for (int i = 0; i < p->n; i++)
		if (h->banned[i]) part->late[i] = VETO;
		else if (part->late[i] == VETO) part->late[i] = 0;
	return part->name;
}

void orch_part_ok(orch_pool *p, const char *site, const char *full, const char *net, int idx, bool big, double now)
{
	host_t *h;
	if (!net || !*net || !full || !*full || strchr(site, '/') || !(h = host_get(p, site, true))) return;
	int i = name_row(h, full, true);
	/* a big answer stays known: small ones after it (another strategy too) say nothing against it */
	if (h->names[i].big && !big && now - h->names[i].t < ORCH_SERVER_FRESH_S && h->names[i].idx != idx) return;
	h->names[i].big = big || (h->names[i].big && h->names[i].idx == idx);
	h->names[i].idx = idx;
	h->names[i].t = now;
	h->names[i].bad = 0;
	snprintf(h->names[i].net, sizeof(h->names[i].net), "%s", net);
}

bool orch_part_fail(orch_pool *p, const char *site, const char *full, const char *net, int idx, int proof, double now)
{
	host_t *h, *part;
	if (!net || !*net || idx < 0 || idx >= p->n || proof == ORCH_PROOF_HOLD || !part_allowed(site, full)) return false;
	if (!(h = host_get(p, site, false)) || h->pinned || h->parts >= ORCH_PARTS_MAX || host_get(p, full, false)) return false;
	int own = name_row(h, full, true);
	uint32_t v = srv_hash(full);
	bool same = false, big = false;
	for (int i = 0; i < (int)(sizeof(h->names) / sizeof(*h->names)); i++)
	{
		if (!h->names[i].name || h->names[i].name == v || h->names[i].idx < 0 || !strcmp(h->names[i].net, net) || now - h->names[i].t > ORCH_SERVER_FRESH_S) continue;
		same = same || h->names[i].idx == idx;
		big = big || h->names[i].big;
	}
	if (!same && !big) return false;
	bool cut = proof == ORCH_PROOF_CUT;
	if ((same || (cut && big)) && h->names[own].bad < 255) h->names[own].bad++;
	/* it carried big answers here with this very strategy: one break is an accident, not a difference between the clouds (users'
	 * logs 2026-12-22: 29 of 206 first cuts), only a row of them counts */
	bool proven = h->names[own].big && h->names[own].idx == idx && now - h->names[own].t <= ORCH_SERVER_FRESH_S;
	bool at_once = (cut && big) || (same && (cut || proof == ORCH_PROOF_BROKEN || proof == ORCH_PROOF_FAKE));
	if ((!at_once || proven) && h->names[own].bad < ORCH_PART_FAILS) return false;
	if (!(part = host_get(p, full, true)) || !host_grow(part, p->n)) return false;
	h->parts++;
	/* what it is known to need: the strategy of its own big answer */
	int good = h->names[own].big && h->names[own].idx != idx ? h->names[own].idx : -1;
	if (good >= 0 && good < p->n) { part->ok[good] = 1; part->big[good] = 1; }
	part->t = now;
	if (cut) h->cut_seen = false; /* the cut was this part's, not the site's */
	part->dirty = true;
	p->changed = true;
	if (p->cb)
	{
		orch_event ev = { ORCH_EV_PART, p->key, part->name, orch_strategy_id(p, idx), 0, 0, cut ? 1 : 0, h->name, 0, 0, 0, 0 };
		emit_ev(p, &ev, part, idx);
	}
	return true;
}

static bool answered_before(const orch_pool *p, const host_t *h)
{
	uint32_t v = srv_hash(p->srv);
	for (size_t i = 0; i < sizeof(h->ok_ring) / sizeof(*h->ok_ring); i++) if (h->ok_ring[i] == v) return true;
	return false;
}

/* a new server given by its whole address: the memory of another one of its /24 that knows what works there (the caches of
 * one provider need the same trick: 46.61.170.76 and .80 in a user's log 2026-12-22) */
static host_t *srv_neighbour(orch_pool *p, const char *host)
{
	char key[ORCH_HOST_MAX];
	const char *dot = strrchr(p->srv, '.');
	if (!dot || strchr(p->srv, '/')) return NULL;
	int len = snprintf(key, sizeof(key), "%s|%.*s.", host, (int)(dot - p->srv), p->srv);
	if (len >= (int)sizeof(key)) return NULL;
	for (host_t *s = p->srvs; s; s = s->hh.next)
	{
		if (!s->apart || strncmp(s->name, key, (size_t)len) || !host_grow(s, p->n)) continue;
		for (int i = 0; i < p->n; i++) if (s->ok[i] >= 0.5f && s->miss[i] < 2 && s->ok[i] > s->fail[i]) return s;
	}
	return NULL;
}

/* another server of the site worked lately: what fails here is this server's own */
static bool works_elsewhere(const orch_pool *p, const host_t *h, double now)
{
	/* a site of many servers told apart by address, with a proven lock: its successes were on other servers, however long
	 * ago (user log 2026-12-22: the video went over QUIC, the TLS lock with 246 successes of the days before fell to two
	 * closed servers) */
	if (p->srv[0] && !strchr(p->srv, '/') && h->lock >= 0 && h->ok[h->lock] >= ORCH_ALERT_PROVEN && !answered_before(p, h)) return true;
	return h->ok_srv[0] && strcmp(h->ok_srv, p->srv) && now - h->ok_t < ORCH_SERVER_FRESH_S;
}

/* what a hint of the report server adds to a strategy not tried here. Rank 5 (the first for this very site) outweighs the
 * best of this computer, which is the best for other sites: on googlevideo.com at Rostelecom (automatic reports 2026-12-22)
 * the five hinted strategies carried about half of the tries, the ones that open everything else one in twenty */
static double hint_gain(int rank) { return 0.5 + 0.16 * rank; }

/* the strategy for a server with a memory of its own: what worked on it, then the shared hints, then the best of the pool;
 * what failed on it goes last, however good it is for the rest of the site */
static int server_choose(orch_pool *p, host_t *h, host_t *s, const signed char *hint, double now)
{
	host_decay(p, h, now);
	host_decay(p, s, now);
	pool_decay(p, now);
	fly_count(s, -1, now);
	bool known = false;
	for (int i = 0; i < p->n && !known; i++) known = s->ok[i] >= 0.5f && s->miss[i] < 2 && s->ok[i] > s->fail[i];
	double w = p->cfg.prior_weight, best = -1e9;
	int besti = -1;
	for (int i = 0; i < p->n; i++)
	{
		if (h->banned[i] || h->late[i] == VETO || i == p->off) continue;
		double v = (h->ok[i] + w * pool_mean(p, i)) / (h->ok[i] + h->fail[i] + w);
		if (s->ok[i] >= 0.5f && s->miss[i] < 2) v += 1.5 * s->ok[i] / (s->ok[i] + s->fail[i]);
		else if (s->fail[i] >= 0.5f || s->miss[i]) v -= 1.5 + 0.1 * fmin(5.0, s->fail[i]);
		else if (hint && hint[i] > 0) v += hint_gain(hint[i]);
		if (h->late[i] && s->ok[i] < 0.5f) v -= 0.9;
		v -= cost_pen(p, h, i);
		if (!known) for (int k = 0; k < s->nfly; k++) if (s->fly[k].idx == i) v -= 0.5;
		if (v > best) { best = v; besti = i; }
	}
	if (besti >= 0)
	{
		fly_add(s, besti, now);
		emit(p, ORCH_EV_CHOOSE, h, besti, ORCH_WHY_SERVER);
	}
	return besti;
}

/* the verdict of a connection to one server. true: a failure that is this server's own, nothing else may count it */
static bool server_report(orch_pool *p, host_t *h, int idx, bool success, double now)
{
	host_t *s = srv_get(p, h->name, !success);
	if (s)
	{
		host_decay(p, s, now);
		fly_done(s, idx);
	}
	if (success)
	{
		if (p->srv[0])
		{
			snprintf(h->ok_srv, sizeof(h->ok_srv), "%s", p->srv);
			h->ok_t = now;
			if (!answered_before(p, h)) h->ok_ring[h->ok_pos++ % (sizeof(h->ok_ring) / sizeof(*h->ok_ring))] = srv_hash(p->srv);
		}
		if (h->lock == idx) h->lone = 0;
		if (s) { s->ok[idx] += 1; s->miss[idx] = 0; s->down = 0; }
		return false;
	}
	if (!s) return false;
	s->fail[idx] += 1;
	if (s->miss[idx] < 255) s->miss[idx]++;
	s->down++;
	if (h->pinned || !works_elsewhere(p, h, now)) return false;
	if (!s->apart && s->down >= ORCH_SERVER_FAILS)
	{
		s->apart = true;
		if (p->cb)
		{
			orch_event ev = { ORCH_EV_SERVER, p->key, h->name, orch_strategy_id(p, idx), 0, 0, s->down, p->srv, 0, 0, 0, 0 };
			emit_ev(p, &ev, h, idx);
		}
	}
	if (s->apart) return true;
	/* the first failure of a proven lock on a server that never answered before says nothing about the lock: three closed
	 * servers of googlevideo.com, one failure each, took away a strategy with 64 successes and no failure in 5 s (user log
	 * 2026-12-22). A server that did answer counts at once, and so do too many silent ones in a row: then the filter changed */
	if (h->lock != idx || h->ok[idx] < ORCH_ALERT_PROVEN || answered_before(p, h) || h->lone >= ORCH_LONE_FAILS) return false;
	h->lone++;
	return true;
}

/* A probe of a locked site: now and then a parallel connection (another one of the page is under way, so the page
 * itself goes by the lock) tries a strategy that may be faster than the lock. Only reliable candidates: proven here
 * and not known to be slower, or not tried here yet but working on this site over the other IP family, on other sites
 * of the same server network, on sites blocked the same way, or almost everywhere on this computer. Sites known by
 * address (voice and game servers) are never probed. -1: this connection goes by the lock */
static int probe_choose(orch_pool *p, host_t *h, int l, const char *net, double now)
{
	if (h->pinned || h->ch_off_until > now || l < 0 || l >= h->cap || h->nlat[l] < 3 || p->n < 2 || strchr(h->name, '/'))
		return -1;
	/* a lock on "no bypass" is the best a site can have: a trick adds only risk (owner PC 2026-12-19: yandex.ru on pass at
	 * 10 ms was probed with three bypass strategies at 23-28 ms) */
	if (l == orch_strategy_find(p, "pass")) return -1;
	/* nothing to win: a lock moves only for FASTER_MIN_MS, and the one here answers quicker than PROBE_MIN_MS already (or it
	 * loads at a crawl: then a probe is worth it). One probe in eight fails and costs the person up to 5 s of waiting (users'
	 * logs 2026-12-22: 18 of 140 below 60 ms; owner's PC: both stalls of 32 requests to YouTube were probes against a lock
	 * answering in 13 ms). A site told apart by address: its servers stand at different distances, the time to answer
	 * says which server it was, not how good the strategy is */
	if (ms_of(h->lat[l]) < PROBE_MIN_MS && !(h->nrate[l] >= 2 && exp2(h->rate[l]) < FASTER_MIN_KBS)) return -1;
	if (p->srv[0] && !strchr(p->srv, '/')) return -1;
	fly_count(h, -1, now);
	if (!h->nfly) return -1;              /* the first connection of a page always goes by the lock */
	if (++h->ch_tick % CH_EVERY) return -1;
	if (h->ch_idx >= 0 && now - h->ch_t < 60) return -1; /* one probe at a time */
	host_t *sib = host_sibling(p, h), *nh = net_get(p, net, false);
	int best = -1;
	double bestv = -1e9;
	for (int i = 0; i < p->n; i++)
	{
		if (i == l || i == p->off || h->banned[i] || h->late[i] || h->miss[i]) continue;
		double v;
		if (works_here(h, i) || (h->ok[i] >= 0.5f && h->ok[i] > 2 * h->fail[i])) /* proven here, or worked here before */
		{
			bool rates = h->nrate[i] >= 2 && h->nrate[l] >= 2;
			/* measured here and not faster: nothing to find out */
			if (h->nlat[i] >= 3 && (h->lat[i] > h->lat[l] - 0.1f || exp2(h->lat[l]) - exp2(h->lat[i]) < FASTER_MIN_MS) &&
			    !(rates && h->rate[i] > h->rate[l] + 0.1f)) continue;
			v = 2.0 + (h->nlat[i] ? h->lat[l] - h->lat[i] : 0.5);
		}
		else
		{
			if (h->ok[i] >= 0.5f || h->fail[i] >= 0.5f) continue;
			int k = h->block;
			bool promising = sibling_works(sib, i) || (nh && nh->ok[i] >= 0.9f && nh->ok[i] > nh->fail[i]) ||
				(k > 0 && k < ORCH_BLOCK_N && p->s[i].kok[k] >= 2 && p->s[i].kok[k] > 2 * p->s[i].kfail[k]) ||
				(p->gok[i] >= 5 && p->gok[i] >= 4 * p->gfail[i]);
			if (!promising) continue;
			v = pool_mean(p, i);
		}
		if (v > bestv) { bestv = v; best = i; }
	}
	if (best < 0) return -1;
	h->ch_idx = best;
	h->ch_t = now;
	fly_add(h, best, now);
	if (p->cb)
	{
		orch_event ev = { ORCH_EV_CHOOSE, p->key, h->name, orch_strategy_id(p, best), 0, 0, ORCH_WHY_PROBE,
			orch_strategy_id(p, l), ms_of(h->lat[l]), h->nlat[best] ? ms_of(h->lat[best]) : 0, 0, 0 };
		emit_ev(p, &ev, h, best);
	}
	return best;
}

static int choose_impl(orch_pool *p, const char *name, const char *net, const signed char *hint, double now);

int orch_choose(orch_pool *p, const char *name, double now)
{
	return choose_impl(p, name, NULL, NULL, now);
}

int orch_choose_net(orch_pool *p, const char *name, const char *net, double now)
{
	return choose_impl(p, name, net, NULL, now);
}

int orch_choose_hinted(orch_pool *p, const char *name, const char *net, const signed char *hint, double now)
{
	return choose_impl(p, name, net, hint, now);
}

int orch_choose_home(orch_pool *p, const char *name, const char *net, double now)
{
	return orch_choose_home_hinted(p, name, net, NULL, now);
}

int orch_choose_home_hinted(orch_pool *p, const char *name, const char *net, const signed char *hint, double now)
{
	int pass = orch_strategy_find(p, "pass");
	host_t *h = pass >= 0 && pass != p->off ? host_get(p, name, true) : NULL;
	/* a site on a Russian service's network (owner 2026-12-19: rutube.ru and rambler.ru got bypass tricks they do not
	 * need, two of them broke it with a reset): until pass has a verdict here its first connection goes without bypass,
	 * a site learned before too («если это белые адреса нужно переобучить оркестратор пробовать в начале pass»: ya.ru and
	 * vkvideo.ru kept locks on bypass strategies). Only one connection at a time, the parallel ones get the usual choice,
	 * so a blocked site loses at most one try. A pass that works takes the lock (orch_report_proof); a user's lock stays */
	if (h && host_grow(h, p->n)) h->home = true;
	/* pass stays the choice while it has not failed twice in a row here: one cut picture or one lost answer among dozens
	 * of thumbnails loading at once must not hand a Russian site back to bypass tricks (vkuserphoto.ru 2026-12-19 22:08
	 * went to a syndata strategy after three old failures of pass, and that strategy broke the pictures at 40-57 KB) */
	if (h && h->home && !h->pinned && h->lock != pass && !h->banned[pass] && !h->late[pass] && h->miss[pass] < 2 &&
	    (h->ok[pass] >= 0.5f || !fly_count(h, pass, now)))
	{
		fly_add(h, pass, now);
		emit(p, ORCH_EV_CHOOSE, h, pass, ORCH_WHY_HOME);
		return pass;
	}
	return choose_impl(p, name, net, hint, now);
}

static bool browser_refuses(const host_t *h, double now)
{
	return h->bref_t > 0 && now >= h->bref_t && now - h->bref_t < ORCH_BREF_S;
}

static int choose_impl(orch_pool *p, const char *name, const char *net, const signed char *hint, double now)
{
	if (!p->n) return -1;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return 0;
	if (h->bref_n >= ORCH_BREF_ASK && !h->pinned && h->lock < 0)
	{
		int pass = orch_strategy_find(p, "pass");
		bool known = h->bref_n >= ORCH_BREF_TRIES && browser_refuses(h, now);
		if (pass >= 0 && pass != p->off && !h->banned[pass] && (known || !h->bref_asked) && now - h->bref_from < ORCH_BREF_S)
		{
			h->bref_asked = true;
			fly_add(h, pass, now);
			emit(p, ORCH_EV_CHOOSE, h, pass, ORCH_WHY_REFUSED);
			return pass;
		}
	}
	host_t *srv = h->pinned ? NULL : srv_get(p, name, false);
	if (!srv && !h->pinned && !answered_before(p, h)) srv = srv_neighbour(p, name);
	/* a server that is silent to the lock everywhere: its own choice from the first connection, not after two or three tries of
	 * 5 s each (googlevideo.com at Rostelecom, reports 2026-12-25: 20 % of the usual tries open there, 88 % on the rest) */
	if (p->srv_hard && hint && !h->pinned && p->srv[0] && !strchr(p->srv, '/') && !(srv && srv->apart) && !answered_before(p, h))
	{
		host_t *own = srv_get(p, name, true);
		if (own) { own->apart = true; srv = own; }
	}
	if (srv && srv->apart) return server_choose(p, h, srv, hint, now);
	/* the protocol is off for this site for a while: a clean refusal beats a half-working one (QUIC whose
	 * handshake gets stuck makes the browser wait ~10 s; with no answer at all it goes to TCP at once).
	 * A lock the user set still wins */
	if (p->off >= 0 && p->off < p->n && h->off_until > now && !h->pinned)
	{
		emit(p, ORCH_EV_CHOOSE, h, p->off, ORCH_WHY_OFF);
		return p->off;
	}
	int avoid = -1;
	if (h->lock >= 0 && h->lock < p->n && !h->banned[h->lock] && h->late[h->lock] != VETO)
	{
		/* the lock never worked on this server network and failed there, while it is proven on the site: this
		 * network chooses for itself and the lock stays for the others (twitch.tv 2026-12-19: fine on Fastly,
		 * stalled on CloudFront 3.171/16; four stalls there unlocked the site everywhere and broke the video) */
		int l = h->lock;
		/* (not for a site whose servers are told apart by address: each has a memory of its own, orch_server) */
		bool by_address = p->srv[0] && !strchr(p->srv, '/');
		host_t *ln = !h->pinned && !strchr(name, '/') && !by_address ? net_get(p, net, false) : NULL;
		if (ln) host_decay(p, ln, now);
		if (!(ln && ln->fail[l] >= 0.9f && ln->ok[l] < 0.5f && h->ok[l] >= 2.5f))
		{
			int probe = probe_choose(p, h, l, net, now);
			if (probe >= 0) return probe;
			fly_add(h, l, now); /* the next connection of the page sees this one under way */
			return l;
		}
		avoid = l;
	}
	host_decay(p, h, now);
	pool_decay(p, now);

	bool explore = p->cfg.explore > 0 && rnd01(p) < p->cfg.explore && !(h->fake_bad && h->plain_fail < PLAIN_TRIES);
	double best_nofly = -1e9, best_raw = -1e9;
	int besti_nofly = -1, besti_raw = -1; /* raw: the best if all strategies weighed the same */
	/* has anything worked here ? then every connection takes the best one, else spread the burst */
	bool known = false;
	/* an old success of a strategy that failed twice since proves nothing now (cdnx365.com 2026-12-19: one stale success
	 * stopped the spread, four parallel connections got the same failing strategy, 15 tried in 3 minutes) */
	/* (on a site cut by volume only a big answer means that something works: small ones pass under the cut whatever the strategy) */
	for (int i = 0; i < p->n && !known; i++)
		known = h->ok[i] >= 0.5f && !h->banned[i] && h->miss[i] < 2 && h->ok[i] > h->fail[i] && (!h->cut_seen || h->big[i]);
	/* (failures in a row are not saved: after a restart 1 success against 7 failures looked "known" again and five
	 * parallel connections of pic.cdnx365.com got the same strategy on 22.0.1.20; the saved counts decide) */
	host_t *sib = host_sibling(p, h);
	/* a site known by address learns from its neighbours: a voice server the call has not reached yet
	 * starts with what worked on another server of the same network, not with what works on unblocked
	 * servers elsewhere, and skips what already failed next door */
	signed char nbs[1024], *nb = p->n <= (int)sizeof(nbs) ? nbs : malloc((size_t)p->n);
	bool has_nb = nb && neighbours_scan(p, h, nb), nb_proven = false;
	for (int i = 0; has_nb && i < p->n; i++) nb_proven |= nb[i] > 1;
	/* a named site learns from the other sites on servers of the same network: a CDN answers a trick the same
	 * way whatever the site (dw.com and krymr.com on Akamai 2026-12-18: the same strategy failed on both and
	 * the same one worked, each found it again from scratch) */
	host_t *nh = !strchr(name, '/') ? net_get(p, net, false) : NULL;
	if (nh) host_decay(p, nh, now);
	fly_count(h, -1, now); /* drop the expired ones */
	float bl, br;
	speed_best(p, h, &bl, &br);
	double w = p->cfg.prior_weight, best = -1;
	int besti = -1;
	for (int i = 0; i < p->n; i++)
	{
		if (h->banned[i] || h->late[i] == VETO || i == p->off || i == avoid) continue; /* "off" is not a way to reach the site, only a refusal */
		double m = pool_mean(p, i);
		/* only small answers so far on a site cut by volume: neither proven nor refused, the same as not tried yet. It keeps
		 * its place, so the next big answer decides (s.elementagames.com 2026-12-22: the strategy that carries 255 KB there
		 * loaded a 15 KB script first, went behind the untried ones for it and was not taken again for six minutes) */
		bool open = h->cut_seen && !h->big[i] && h->fail[i] < 0.5f && !h->miss[i];
		double a = (open ? 0 : h->ok[i]) + w * m, b = h->fail[i] + w * (1.0 - m);
		/* greedy on the expected rate; sometimes a Thompson draw lets a less known strategy show itself */
		double v = explore ? rnd_beta(p, a + 0.01, b + 0.01) : a / (a + b);
		/* failed here and never worked here : behind everything not tried yet for this site,
		 * however well it does on other sites (a site often needs another trick than its neighbours).
		 * The same for a strategy that failed here twice in a row now, whatever it did before:
		 * the provider changed something, its old successes say nothing (meduza.io 2026-12-17 got
		 * its former lock five times in a row after the unlock) */
		/* on a site cut by volume, small answers prove nothing: what carried big answers on this machine goes first */
		/* a site blocked by name (or by resets): what worked on other sites blocked that way goes first, what failed
		 * there goes back (the kind decides the trick, not the site) */
		if (h->block > 0 && h->block < ORCH_BLOCK_N)
		{
			double ko = p->s[i].kok[h->block], kf = p->s[i].kfail[h->block];
			v += 0.6 * ko / (ko + kf + 1.0) - 0.3 * kf / (ko + kf + 1.0);
		}
		if (h->cut_seen)
		{
			if (h->ok[i] >= 0.5f && !h->big[i] && !open) v -= 0.3;
			v += 0.25 * fmin(1.0, p->s[i].gbig / 5.0);
			/* it carried a big answer from the same server network, for whatever site */
			if (nh && nh->big[i] && !h->miss[i]) v += 0.5;
		}
		/* not tried here yet and it works for this site over the other IP family: the filter is often the same */
		bool fresh = (h->ok[i] < 0.5f && h->fail[i] < 0.5f && !h->miss[i]) || open;
		/* it works on this very site: a bonus for "works next door", "on this network" or "for this kind of block" must not
		 * send the next connection away from it (a Discord call went through three strategies that way, ZAP-0488 2026-12-22) */
		if (h->ok[i] >= 0.5f && h->miss[i] < 2 && h->ok[i] > h->fail[i] && (!h->cut_seen || h->big[i])) v += 1.0;
		if (fresh && !known && plain_first(p, h, i)) v += 1.2;
		else if (fresh && sibling_works(sib, i)) v += 0.35;
		else if (fresh && has_nb && nb[i] > 0) v += nb[i] > 1 ? 0.9 : 0.35;
		else if (fresh && has_nb && nb[i] < 0) v -= 0.8; /* failed next door and worked on no neighbour */
		else if (fresh && nh && nh->ok[i] >= 0.9f && nh->ok[i] > nh->fail[i]) v += 0.5;
		else if (fresh && nh && nh->fail[i] >= 1.8f && nh->ok[i] < 0.5f) v -= 0.6; /* (counts decay: 0.9, 1.8) */
		/* nothing works here yet and this one was not tried: it works for other people on the same provider (the report
		 * server's hints for the site, its server subnet or the protocol, owner 2026-12-21: «у людей будет сразу
		 * использоваться лучшие стратегии для сайтов отдельных или подсетей»). Never over this computer's own experience */
		/* rank 5 (the best for this very site or subnet) outweighs the pool's best: a wrong hint costs one try */
		/* ... nor over what is proven next door (ZAP-2353 2026-12-22: each new voice network of Discord began with the strategy
		 * other people like, dead here on five networks in a row) */
		if (hint && !known && fresh && hint[i] > 0 && !(nb_proven && nb[i] < 2)) v += hint_gain(hint[i]);
		if ((h->fail[i] > 0.5f && h->ok[i] < 0.5f) || h->miss[i] >= 2) v -= 1.0;
		else if (h->late[i] && h->ok[i] < 0.5f) v -= 0.9;
		/* of the strategies that work here the faster goes first: twice slower loses SPEED_W, which reorders
		 * strategies that work about as reliably and never puts a flaky fast one before a reliable one */
		if (works_here(h, i)) v -= SPEED_W * slowness(h, i, bl, br);
		if (v > best_raw || besti_raw < 0) { best_raw = v; besti_raw = i; }
		v -= cost_pen(p, h, i);
		if (v > best_nofly || besti_nofly < 0) { best_nofly = v; besti_nofly = i; }
		/* already being tried by a parallel connection : the next one tries the next candidate */
		/* (not for what is proven next door: a call opens several sockets at once, and the one that got something else died) */
		if (!known && h->nfly && !(fresh && has_nb && nb[i] > 1)) { int f = 0; for (int k = 0; k < h->nfly; k++) f += h->fly[k].idx == i; v -= 0.5 * f; }
		if (v > best || besti < 0) { best = v; besti = i; }
	}
	if (besti >= 0) fly_add(h, besti, now);
	/* why this one, for the log (owner 2026-12-17: the log must show the logic of the orchestrator) */
	int why = ORCH_WHY_NEW;
	if (besti < 0) why = 0;
	else if (explore) why = ORCH_WHY_EXPLORE;
	else if (besti != besti_nofly) why = ORCH_WHY_SPREAD;
	else if (h->ok[besti] >= 0.5f && h->miss[besti] < 2)
	{
		why = ORCH_WHY_WORKED_HERE;
		/* the fastest of several that work here */
		if (works_here(h, besti) && slowness(h, besti, bl, br) < 0.05)
			for (int i = 0; i < p->n; i++)
				if (i != besti && works_here(h, i) && slowness(h, i, bl, br) >= 0.15) { why = ORCH_WHY_FASTEST; break; }
	}
	else if (!known && h->ok[besti] < 0.5f && h->fail[besti] < 0.5f && !h->miss[besti] && plain_first(p, h, besti)) why = ORCH_WHY_PLAIN;
	else if (h->ok[besti] < 0.5f && h->fail[besti] < 0.5f && !h->miss[besti] && sibling_works(sib, besti)) why = ORCH_WHY_SIBLING;
	else if (h->ok[besti] < 0.5f && h->fail[besti] < 0.5f && !h->miss[besti] && has_nb && nb[besti] > 0) why = ORCH_WHY_NEIGHBOUR;
	else if (h->ok[besti] < 0.5f && h->fail[besti] < 0.5f && !h->miss[besti] && nh && nh->ok[besti] >= 0.9f && nh->ok[besti] > nh->fail[besti]) why = ORCH_WHY_NET;
	else if (hint && !known && h->ok[besti] < 0.5f && h->fail[besti] < 0.5f && !h->miss[besti] && hint[besti] > 0) why = ORCH_WHY_HINT;
	else if (h->late[besti]) why = ORCH_WHY_LATE;
	else if (h->fail[besti] > 0.5f || h->miss[besti] >= 2) why = ORCH_WHY_ALL_FAILED;
	if (nb && nb != nbs) free(nb);
	if (besti >= 0 && avoid >= 0) why = ORCH_WHY_NET_LOCK;
	/* it won only by being lighter than an equal one: the log names the heavier one it was preferred to */
	if (besti >= 0 && besti_raw >= 0 && besti_raw != besti && besti == besti_nofly &&
	    (why == ORCH_WHY_NEW || why == ORCH_WHY_WORKED_HERE || why == ORCH_WHY_FASTEST) && p->s[besti].cost < p->s[besti_raw].cost)
	{
		if (p->cb && (h->lock < 0 || avoid >= 0))
		{
			orch_event ev = { ORCH_EV_CHOOSE, p->key, h->name, orch_strategy_id(p, besti), 0, 0, ORCH_WHY_LIGHTER,
				orch_strategy_id(p, besti_raw), h->nlat[besti_raw] ? ms_of(h->lat[besti_raw]) : 0,
				h->nlat[besti] ? ms_of(h->lat[besti]) : 0, p->s[besti_raw].cost, p->s[besti].cost };
			emit_ev(p, &ev, h, besti);
		}
		return besti;
	}
	if (besti >= 0 && (h->lock < 0 || avoid >= 0)) emit(p, ORCH_EV_CHOOSE, h, besti, why);
	return besti;
}

/* the last outcome of a locked site */
static void recent_put(orch_pool *p, host_t *h, bool ok, double now)
{
	int i, j;
	/* drop old entries and the previous entry of the same host */
	for (i = j = 0; i < p->nrecent; i++)
		if (now - p->recent[i].t <= p->cfg.dpi_change_window_s && p->recent[i].h != h)
			p->recent[j++] = p->recent[i];
	p->nrecent = j;
	if (p->nrecent == RECENT_MAX)
	{
		memmove(p->recent, p->recent + 1, (RECENT_MAX - 1) * sizeof(p->recent[0]));
		p->nrecent--;
	}
	p->recent[p->nrecent].t = now;
	p->recent[p->nrecent].h = h;
	p->recent[p->nrecent].ok = ok;
	p->nrecent++;
}

/* The provider changed the filter: many locks fail, and hardly any still works. Five failures a minute alone say nothing on
 * a busy computer (users' logs 2026-12-22: 230 such events in 464 runs; in 182 of them more than a third as many locked
 * sites opened in the same minute, and the "broken" strategies went on working, 1062 successes to 555 failures). The
 * failures must also last DPI_SPAN_S: a line that stands still for some seconds looks the same at first (orch_line) */
#define DPI_SPAN_S 8.0
static void dpi_change_check(orch_pool *p, host_t *h, double now)
{
	int i, failing = 0, working = 0;
	double first = now;
	recent_put(p, h, false, now);
	for (i = 0; i < p->nrecent; i++)
	{
		if (p->recent[i].ok) { working++; continue; }
		failing++;
		if (p->recent[i].t < first) first = p->recent[i].t;
	}
	if (p->cfg.dpi_change_locks <= 0 || failing < p->cfg.dpi_change_locks) return;
	if (working * 3 > failing || now - first < DPI_SPAN_S) return;

	int dropped = 0;
	for (i = 0; i < p->nrecent; i++)
	{
		host_t *x = p->recent[i].h;
		if (p->recent[i].ok) continue;
		if (x->lock >= 0 && !x->pinned)
		{
			x->lock = -1; x->lock_fails = 0; x->dirty = true; p->changed = true;
			dropped++;
		}
	}
	p->nrecent = 0;
	for (i = 0; i < p->n; i++) { p->gok[i] *= p->cfg.dpi_change_keep; p->gfail[i] *= p->cfg.dpi_change_keep; }
	emit(p, ORCH_EV_DPI_CHANGED, NULL, -1, dropped);
}

void orch_note_block(orch_pool *p, const char *name, int kind, double now)
{
	if (kind <= 0 || kind >= ORCH_BLOCK_N) return;
	host_t *h = host_get(p, name, true);
	(void)now;
	if (h) h->block = (uint8_t)kind;
}

void orch_report(orch_pool *p, const char *name, int idx, bool success, double now)
{
	orch_report_proof(p, name, idx, success, ORCH_PROOF_NONE, now);
}

void orch_report_proof(orch_pool *p, const char *name, int idx, bool success, int proof, double now)
{
	if (idx < 0 || idx >= p->n) return;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return;
	if (proof == ORCH_PROOF_SILENT)
	{
		proof = ORCH_PROOF_NONE;
		if (!success) h->sil_t = now;
	}
	host_decay(p, h, now);
	pool_decay(p, now);
	h->dirty = true;
	p->changed = true;
	p->srv_held = false;
	fly_done(h, idx);
	if (success) { h->bref_t = 0; h->bref_n = 0; h->bref_asked = false; }
	/* without bypass this name is really blocked: the refusals were of another name of the same site (zws1.web.telegram.org
	 * with a foreign certificate from the hosts file next to web.telegram.org, 2026-12-23), the usual search goes on */
	else if (proof != ORCH_PROOF_HOLD && idx == orch_strategy_find(p, "pass")) h->bref_t = 0;
	if (!success && proof == ORCH_PROOF_HOLD)
	{
		/* the address is down, not the trick: nothing is counted against the strategy, and nothing is written either:
		 * the "address closed" event already said it (374 such lines in half an hour of a VPN client, 2026-12-19) */
		if (h->ch_idx == idx) h->ch_idx = -1;
		return;
	}
	p->srv_held = server_report(p, h, idx, success, now);
	if (p->srv_held)
	{
		if (h->ch_idx == idx) h->ch_idx = -1;
		emit(p, ORCH_EV_FAIL, h, idx, 1); /* n 1: counted only for its server */
		return;
	}
	/* the outcome of a probe of a locked site (probe_choose): two failures leave the site alone for a day */
	bool probe = h->ch_idx == idx && h->lock >= 0 && h->lock != idx;
	if (h->ch_idx == idx) h->ch_idx = -1;
	if (probe && success) h->ch_fail = 0;
	else if (probe && ++h->ch_fail >= 2) { h->ch_off_until = now + CH_OFF_S; h->ch_fail = 0; }
	if (success)
	{
		h->ok[idx] += 1; p->gok[idx] += 1;
		h->miss[idx] = 0;
		if (idx != p->off) h->off_n = 0; /* the protocol works here: a later stuck handshake starts a new short series */
		if (proof == ORCH_PROOF_BIG) { h->big[idx] = 1; p->s[idx].gbig += 1; }
		if (h->block > 0 && h->block < ORCH_BLOCK_N) p->s[idx].kok[h->block] += 1;
		if (h->streak_idx == idx) h->streak++; else { h->streak_idx = idx; h->streak = 1; }
		emit(p, ORCH_EV_SUCCESS, h, idx, 0);
		if (h->lock == idx)
		{
			h->lock_fails = 0;
			lock_hist_push(h, false);
			recent_put(p, h, true, now);
		}
		/* no bypass worked on a Russian service's network: that is the best strategy there, it takes the lock at once */
		else if (h->home && !h->pinned && !h->banned[idx] && idx == orch_strategy_find(p, "pass"))
		{
			int old = h->lock;
			h->lock = idx; h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0;
			(void)old;
			emit(p, ORCH_EV_LOCK, h, idx, 1);
		}
		/* a site whose streams were cut by volume is locked only by a strategy that carried a big answer:
		 * small answers pass under the cut whatever the strategy (challenges.cloudflare.com 2026-12-18:
		 * a lock made of 2-6 KB answers, then the 50 KB script was cut at 18 KB again and again) */
		else if (h->lock < 0 && !h->banned[idx] && (!h->cut_seen || h->big[idx]))
		{
			double tests = h->ok[idx] + h->fail[idx];
			if (h->streak >= p->cfg.lock_successes ||
			    (tests >= p->cfg.lock_tests - 0.001 && h->ok[idx] / tests >= p->cfg.lock_rate))
			{
				h->lock = idx; h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0;
				emit(p, ORCH_EV_LOCK, h, idx, (int)(tests + 0.5));
			}
		}
	}
	else
	{
		/* a Russian service's own server is not cut by volume on its way here: with no bypass a slow or stopped picture
		 * is the server or the line (VK thumbnails 14-21 KB/s with dozens loading at once, owner 2026-12-19), not a block
		 * a trick would pass. A normal failure then, the lock on "no bypass" goes only by failures in a row */
		if (h->home && proof == ORCH_PROOF_CUT) proof = ORCH_PROOF_NONE;
		if (h->fake_bad && p->s[idx].plain && h->plain_fail < 255) h->plain_fail++;
		/* the fake reached the server: as final as any broken connection, and the site remembers it (plain_first) */
		if (proof == ORCH_PROOF_FAKE)
		{
			if (h->fake_bad < 255) h->fake_bad++;
			proof = ORCH_PROOF_BROKEN;
		}
		h->fail[idx] += 1; p->gfail[idx] += 1;
		if (h->block > 0 && h->block < ORCH_BLOCK_N) p->s[idx].kfail[h->block] += 1;
		if (h->miss[idx] < 255) h->miss[idx]++;
		if (proof == ORCH_PROOF_CUT || proof == ORCH_PROOF_BROKEN || proof == ORCH_PROOF_REDIRECT)
		{
			/* a cut by volume is a proof, not bad luck: the strategy does not pass the block here.
			 * It goes behind the others at once, and a lock made of it goes now. The same for a strategy
			 * whose fake reached the server and broke the connection (the browser refused the answer) */
			if (proof == ORCH_PROOF_CUT) { h->cut_seen = true; h->big[idx] = 0; }
			if (h->miss[idx] < 2) h->miss[idx] = 2;
			if (h->lock == idx && !h->pinned && h->lock_fails < p->cfg.unlock_fails - 1) h->lock_fails = p->cfg.unlock_fails - 1;
		}
		if (h->streak_idx == idx) { h->streak_idx = -1; h->streak = 0; }
		emit(p, ORCH_EV_FAIL, h, idx, 0);
		if (h->lock == idx && !h->pinned)
		{
			h->lock_fails++;
			lock_hist_push(h, true);
			bool flaky = h->lock_n >= LOCK_WINDOW && popcount16(h->lock_hist) >= LOCK_BAD;
			if (h->lock_fails >= p->cfg.unlock_fails || flaky)
			{
				/* n of the event: failures in a row, -1 when one cut by volume was the proof, -3 when the browser
				 * refused the answer */
				int n = proof == ORCH_PROOF_CUT ? -1 : proof == ORCH_PROOF_BROKEN ? -3 : proof == ORCH_PROOF_REDIRECT ? -4
					: flaky ? popcount16(h->lock_hist) : h->lock_fails;
				p->unlock_ok = (int)(h->ok[idx] + 0.5f);
				p->unlock_held = h->lone;
				h->undo_t = 0;
				if (proof == ORCH_PROOF_NONE)
				{
					h->undo_idx = idx; h->undo_t = now; h->undo_ok = h->ok[idx];
					h->undo_fails = flaky ? 1 : h->lock_fails;
				}
				h->lock = -1; h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0; h->lone = 0;
				/* the successes that made the lock are stale now : keep at most as many as the
				 * failures, so after a restart too it does not win over strategies not tried yet */
				if (h->ok[idx] > h->fail[idx]) h->ok[idx] = h->fail[idx];
				emit(p, ORCH_EV_UNLOCK, h, idx, n);
			}
			dpi_change_check(p, h, now);
		}
	}
}

/* a lock dropped a moment ago by failures that were not the strategy's */
static bool relock(orch_pool *p, host_t *h, int fails, int why)
{
	int idx = h->undo_idx;
	h->undo_t = 0;
	if (h->lock >= 0 || idx < 0 || idx >= p->n || idx >= h->cap || h->banned[idx]) return false;
	h->lock = idx; h->lock_fails = fails; h->lock_hist = 0; h->lock_n = 0;
	h->miss[idx] = 0;
	if (h->ok[idx] < h->undo_ok) h->ok[idx] = h->undo_ok;
	h->dirty = true;
	p->changed = true;
	emit(p, ORCH_EV_RELOCK, h, idx, why);
	return true;
}

bool orch_report_late(orch_pool *p, const char *name, int idx, double now)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, false);
	if (!h || !host_grow(h, p->n)) return false;
	host_decay(p, h, now);
	pool_decay(p, now);
	if (h->fail[idx] < 0.5f) return false; /* decayed away already */
	host_t *s = srv_get(p, name, false);
	if (s && s->fail[idx] >= 0.5f)
	{
		s->fail[idx] = s->fail[idx] > 1 ? s->fail[idx] - 1 : 0;
		if (s->miss[idx]) s->miss[idx]--;
		if (s->down) s->down--;
	}
	h->fail[idx] -= 1; if (h->fail[idx] < 0) h->fail[idx] = 0;
	p->gfail[idx] -= 1; if (p->gfail[idx] < 0) p->gfail[idx] = 0;
	if (h->block > 0 && h->block < ORCH_BLOCK_N && p->s[idx].kfail[h->block] >= 1) p->s[idx].kfail[h->block] -= 1;
	if (h->miss[idx]) h->miss[idx]--;
	if (h->lock == idx && h->lock_fails > 0)
	{
		h->lock_fails--;
		h->lock_hist &= (uint16_t)~1u; /* the newest mark of the lock's window was this failure */
	}
	h->dirty = true;
	p->changed = true;
	for (int i = 0; i < p->nrecent; i++)
		if (p->recent[i].h == h) p->recent[i].ok = true; /* slow, not blocked: no sign of a new filter */
	emit(p, ORCH_EV_LATE, h, idx, 0);
	if (h->undo_t > 0 && h->undo_idx == idx && now - h->undo_t <= ORCH_UNDO_S)
	{
		if (h->undo_fails > 0) h->undo_fails--;
		relock(p, h, h->undo_fails, 1);
	}
	return true;
}

int orch_pool_line_down(orch_pool *p, double now)
{
	host_t *h, *tmp;
	int back = 0;
	HASH_ITER(hh, p->hosts, h, tmp)
	{
		if (h->sil_t <= 0 || now - h->sil_t > ORCH_LINE_WINDOW_S) continue;
		if (h->lock >= 0)
		{
			h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0;
			if (h->lock < h->cap) h->miss[h->lock] = 0;
		}
		else if (h->undo_t > 0 && now - h->undo_t <= ORCH_LINE_WINDOW_S && relock(p, h, 0, 0)) back++;
	}
	/* the failures of the last seconds were the line's, not a new filter's */
	int i, j;
	for (i = j = 0; i < p->nrecent; i++)
		if (p->recent[i].ok || now - p->recent[i].t > ORCH_LINE_WINDOW_S) p->recent[j++] = p->recent[i];
	p->nrecent = j;
	return back;
}

static uint32_t line_key(const char *s)
{
	uint32_t x = 2166136261u;
	for (; s && *s; s++) x = (x ^ (unsigned char)*s) * 16777619u;
	return x ? x : 1;
}

bool orch_line_down(const orch_line *l, double now)
{
	return l->since > 0 && now >= l->since && now <= l->until;
}

int orch_line_note(orch_line *l, const char *key, bool bad, double t_req, double now)
{
	const int n = (int)(sizeof(l->e) / sizeof(l->e[0]));
	uint32_t k = line_key(key);
	int i, at = 0, nbad = 0, ngood = 0;
	/* one entry per network, its last word; a new one takes the place of the oldest */
	for (i = 0; i < n; i++)
	{
		if (l->e[i].key == k) { at = i; break; }
		if (l->e[i].t < l->e[at].t) at = i;
	}
	l->e[at].key = k; l->e[at].bad = bad; l->e[at].t_req = t_req; l->e[at].t = now;
	double first = now;
	#define LINE_FRESH(x) ((x).key && now - (x).t <= ORCH_LINE_WINDOW_S && (x).t <= now)
	for (i = 0; i < n; i++)
		if (LINE_FRESH(l->e[i]) && l->e[i].bad)
		{
			nbad++;
			if (l->e[i].t_req < first) first = l->e[i].t_req;
		}
	/* only the answers given while those requests waited speak for the line */
	for (i = 0; i < n; i++) if (LINE_FRESH(l->e[i]) && !l->e[i].bad && l->e[i].t >= first) ngood++;
	#undef LINE_FRESH
	bool stands = nbad >= ORCH_LINE_SITES && ngood < nbad;
	if (l->since > 0)
	{
		if (bad && stands) l->until = now + ORCH_LINE_WINDOW_S;
		else if (!bad && ngood >= nbad + ORCH_LINE_SITES) l->until = now - 0.001; /* it answers again */
		return 0;
	}
	if (!bad || !stands || now < l->quiet_until) return 0;
	l->since = now; l->until = now + ORCH_LINE_WINDOW_S; l->held = 0;
	return nbad;
}

static void site_of(const char *name, size_t len, char *out, size_t cap);

static bool same_site(const char *a, const char *b)
{
	char x[ORCH_HOST_MAX], y[ORCH_HOST_MAX];
	site_of(a, strlen(a), x, sizeof(x));
	site_of(b, strlen(b), y, sizeof(y));
	return *x && !strcmp(x, y);
}

static bool name_in(const char *host, const char *const *names)
{
	size_t l = host ? strlen(host) : 0;
	for (; *names; names++)
	{
		size_t n = strlen(*names);
		if (l >= n && !strcasecmp(host + l - n, *names) && (l == n || host[l - n - 1] == '.')) return true;
	}
	return false;
}

bool orch_portal_probe(const char *host)
{
	static const char *const names[] = { "msftconnecttest.com", "msftncsi.com", "steamconnecttest.com", "detectportal.firefox.com",
		"connectivitycheck.gstatic.com", "captive.apple.com", NULL };
	return name_in(host, names);
}

bool orch_portal_note(orch_portal *p, const char *to, double now)
{
	/* http://www.msftconnecttest.com/redirect is Microsoft's own way to its start page */
	static const char *const own[] = { "msn.com", "microsoft.com", "bing.com", "live.com", "msftconnecttest.com", NULL };
	if (!to || !*to || name_in(to, own)) return false;
	bool begins = p->since <= 0;
	if (begins) { memset(p, 0, sizeof(*p)); p->since = now; }
	snprintf(p->to, sizeof(p->to), "%s", to);
	p->last = now;
	return begins;
}

bool orch_portal_holds(orch_portal *p, const char *to, bool dead, double now)
{
	if (p->since <= 0 || now - p->last > ORCH_PORTAL_S) return false;
	if (to && *to && same_site(to, p->to)) p->last = now;
	else if (!dead || p->open || now - p->last > ORCH_PORTAL_DEAD_S) return false;
	p->held++;
	return true;
}

void orch_portal_good(orch_portal *p, bool probe)
{
	if (p->since <= 0) return;
	if (probe) p->last = -ORCH_PORTAL_S; /* over at the next look */
	else p->open = true;
}

bool orch_portal_over(orch_portal *p, double now, double *seconds, int *held)
{
	if (p->since <= 0 || (p->last > 0 && now - p->last <= ORCH_PORTAL_S)) return false;
	*seconds = p->last > 0 ? p->last - p->since : now - p->since;
	*held = p->held;
	char to[sizeof(p->to)];
	memcpy(to, p->to, sizeof(to));
	memset(p, 0, sizeof(*p));
	memcpy(p->to, to, sizeof(to)); /* its name, for the words about the end */
	return true;
}

bool orch_line_over(orch_line *l, double now, double *seconds, int *held)
{
	if (l->since <= 0) return false;
	bool too_long = now - l->since > ORCH_LINE_MAX_S;
	if (now >= l->since && now <= l->until && !too_long) return false;
	*seconds = now > l->since ? now - l->since : 0;
	*held = l->held;
	/* two minutes of it is no hiccup: let the failures count for a while */
	double quiet = too_long ? now + ORCH_LINE_MAX_S / 2 : 0;
	memset(l, 0, sizeof(*l));
	l->quiet_until = quiet;
	return true;
}

bool orch_if_tunnel(unsigned type, const char *driver)
{
	/* 53: wintun, WireGuard, Tailscale, OpenVPN DCO; 131: tunnel. The old TAP driver of OpenVPN calls itself Ethernet */
	return type == 53 || type == 131 || (type == 6 && driver && (!strncmp(driver, "TAP-", 4) || strstr(driver, "TAP-Windows")));
}

bool orch_tunnel_use(orch_tunnels *t, unsigned idx, double now)
{
	int i, at = 0;
	for (i = 0; i < ORCH_TUNNELS; i++)
	{
		if (t->e[i].idx == idx) { at = i; break; }
		if (t->e[i].last < t->e[at].last) at = i;
	}
	if (t->e[at].idx != idx) { memset(&t->e[at], 0, sizeof(t->e[at])); t->e[at].idx = idx; }
	if (!t->e[at].n) t->e[at].first = now;
	t->e[at].n++;
	t->e[at].last = now;
	if (t->e[at].told || (t->e[at].said > 0 && now - t->e[at].said < ORCH_TUNNEL_SAY_S)) return false;
	t->e[at].told = true;
	t->e[at].said = now;
	return true;
}

unsigned orch_tunnel_over(orch_tunnels *t, double now, int *n, double *seconds)
{
	for (int i = 0; i < ORCH_TUNNELS; i++)
	{
		if (!t->e[i].n || now - t->e[i].last < ORCH_TUNNEL_IDLE_S) continue;
		bool told = t->e[i].told;
		*n = t->e[i].past ? 0 : t->e[i].n; /* past the engine nobody counted them */
		*seconds = t->e[i].last - t->e[i].first;
		t->e[i].n = 0;
		t->e[i].told = t->e[i].past = false;
		if (told) return t->e[i].idx;
	}
	return 0;
}

bool orch_tunnel_past(orch_tunnels *t, unsigned idx, double now)
{
	for (int i = 0; i < ORCH_TUNNELS; i++)
	{
		if (t->e[i].idx != idx || !t->e[i].n) continue;
		bool say = t->e[i].told && !t->e[i].past;
		t->e[i].last = now;
		t->e[i].past = true;
		return say;
	}
	return false;
}

bool orch_tunnel_broke(const orch_tunnels *t, double t_conn, double now)
{
	for (int i = 0; i < ORCH_TUNNELS; i++)
		if (t->e[i].n && t->e[i].first >= t_conn && now - t->e[i].first <= ORCH_TUNNEL_GRACE_S) return true;
	return false;
}

int orch_host_lock(orch_pool *p, const char *name)
{
	host_t *h = host_get(p, name, false);
	return h ? h->lock : -1;
}

bool orch_host_stat(orch_pool *p, const char *name, int idx, double now, double *ok, double *fail)
{
	host_t *h = host_get(p, name, false);
	if (!h || idx < 0 || idx >= h->cap) return false;
	double f = h->t < 0 ? 1.0 : decay_factor(p, h->t, now);
	*ok = h->ok[idx] * f; *fail = h->fail[idx] * f;
	return true;
}

int orch_rest(orch_pool *p, const char *name, double now, int *tried)
{
	host_t *h = p && name ? host_get(p, name, false) : NULL;
	int n = 0;
	*tried = 0;
	if (!h || h->lock >= 0) return ORCH_REST_NO;
	for (int i = 0; i < h->cap; i++)
	{
		if (h->ok[i] >= 0.05f) return ORCH_REST_NO;
		if (h->fail[i] >= 0.05f || (h->miss && h->miss[i])) n++;
	}
	*tried = n;
	if (n < ORCH_REST_TRIED) return ORCH_REST_NO;
	if (now >= h->rest_next || h->rest_next > now + ORCH_REST_MAX_S)
	{
		h->rest_step = h->rest_step > 0 ? h->rest_step * 2 : ORCH_REST_MIN_S;
		if (h->rest_step > ORCH_REST_MAX_S) h->rest_step = ORCH_REST_MAX_S;
		h->rest_next = now + h->rest_step;
		return ORCH_REST_NO; /* one real try */
	}
	if (h->rest_said) return ORCH_REST_ON;
	h->rest_said = true;
	return ORCH_REST_BEGINS;
}

bool orch_rest_answered(orch_pool *p, const char *name, double now)
{
	host_t *h = p && name ? host_get(p, name, false) : NULL;
	if (!h || h->rest_step <= 0) return false;
	h->rest_next = now + ORCH_REST_MAX_S;
	if (h->rest_alive) return false;
	h->rest_alive = true;
	return true;
}

bool orch_app_browser(const char *app)
{
	static const char *const names[] = { "chrome.exe", "firefox.exe", "msedge.exe", "opera.exe", "browser.exe", "vivaldi.exe", "brave.exe",
		"zen.exe", "librewolf.exe", "waterfox.exe", "floorp.exe", "chromium.exe", "thorium.exe", "supermium.exe", "catsxp.exe", "arc.exe",
		"tor.exe", "iexplore.exe", "palemoon.exe", "mullvadbrowser.exe", "msedgewebview2.exe", "steamwebhelper.exe", "avastbrowser.exe",
		"avgbrowser.exe", "ccleanerbrowser.exe", "duckduckgo.exe", "maxthon.exe", "360se.exe", "360chrome.exe", "360chromex.exe", "qqbrowser.exe",
		"ucbrowser.exe", "whale.exe", "epic.exe", "dragon.exe", "slimjet.exe", "seamonkey.exe", "basilisk.exe", "k-meleon.exe", "falkon.exe",
		"atom.exe", "helium.exe", "comet.exe", "dia.exe", "samsunginternet.exe", "sidekick.exe", "cachyos-browser.exe" };
	for (size_t i = 0; app && i < sizeof(names) / sizeof(*names); i++) if (!strcasecmp(app, names[i])) return true;
	return false;
}

unsigned orch_close_after_ms(bool browser, bool cut) { return browser ? ORCH_ASK_QUIET_MS : cut ? ORCH_CLOSE_PROGRAM_MS : 0; }

int orch_ask_patience(double ok, double fail, int resent, bool video, bool browser)
{
	bool proven = ok >= 2.5 && ok > 2 * fail;
	if (!video && !browser && resent <= 0) return ORCH_ASK_HELD_MS;
	if (!video) return resent <= 0 && proven ? ORCH_ASK_HELD_MS : ORCH_ASK_QUIET_MS;
	if (resent <= 0) return ORCH_ASK_HELD_MS;
	return resent < 2 && proven ? ORCH_ASK_HELD_MS : ORCH_ASK_QUIET_MS;
}

bool orch_ask_due(orch_ask *a, uint64_t t_wait, uint64_t ms)
{
	if (!t_wait || ms < t_wait + ORCH_ASK_FIRST_MS || ms - t_wait >= ORCH_ASK_GIVE_UP_MS) return false;
	if (a->t_wait != t_wait) { memset(a, 0, sizeof(*a)); a->t_wait = t_wait; }
	if (a->sent && ms - a->t_sent < (uint64_t)(a->unanswered == 1 ? ORCH_ASK_AGAIN_MS : ORCH_ASK_KEEP_MS)) return false;
	a->sent++;
	a->unanswered++;
	a->t_sent = ms;
	return true;
}

void orch_ask_said(orch_ask *a, uint32_t seq, uint32_t ack, uint32_t in_next, uint32_t out_end, uint64_t ms)
{
	if (!a->unanswered) return;
	a->unanswered = 0;
	a->t_said = ms;
	a->rtt_ms = (uint32_t)(ms - a->t_sent);
	int32_t up = (int32_t)(out_end - ack), down = (int32_t)(seq - in_next);
	a->said = up > 0 ? ORCH_SAID_UNHEARD : down > 0 ? ORCH_SAID_LOST : ORCH_SAID_HELD;
	a->missing = (uint32_t)(up > 0 ? up : down > 0 ? down : 0);
}

bool orch_ask_holds(const orch_ask *a, uint64_t t_wait, uint64_t ms)
{
	return a->said == ORCH_SAID_HELD && a->t_wait == t_wait && ms - a->t_said <= ORCH_ASK_FRESH_MS;
}

bool orch_ask_held(const orch_ask *a, uint64_t t_wait)
{
	return t_wait && a->said == ORCH_SAID_HELD && a->t_wait == t_wait;
}

bool orch_ask_dead(const orch_ask *a, uint64_t t_wait, uint64_t ms)
{
	return t_wait && a->t_wait == t_wait && a->said == ORCH_SAID_NOTHING && a->unanswered >= 2 && ms - t_wait >= ORCH_ASK_QUIET_MS &&
		ms - a->t_sent >= ORCH_ASK_AGAIN_MS;
}

bool orch_ask_gone(const orch_ask *a, uint64_t t_wait, uint64_t ms, bool line_lives)
{
	return orch_ask_dead(a, t_wait, ms) && (line_lives || a->unanswered >= ORCH_ASK_ALONE);
}

int orch_video_silent_ms(double mean, bool line_lives)
{
	double ms = 3 * mean;
	if (!line_lives) return ORCH_VIDEO_SILENT_ALONE_MS;
	return ms < ORCH_VIDEO_SILENT_MIN_MS ? ORCH_VIDEO_SILENT_MIN_MS : ms > ORCH_VIDEO_SILENT_MAX_MS ? ORCH_VIDEO_SILENT_MAX_MS : (int)ms;
}

int orch_chat_in(orch_chat *s, uint32_t seq, uint32_t len, uint64_t ms)
{
	uint32_t end = seq + len;
	if (s->t_in && (int32_t)(end - s->in_next) <= 0) return ORCH_CHAT_GO; /* a repeat of the server: it answers nothing */
	s->in_next = end;
	s->t_in = ms;
	s->t_ask = 0;
	s->said = s->resent = 0;
	if (s->ok || ms - s->t_start < ORCH_CHAT_OK_MS) return ORCH_CHAT_GO;
	s->ok = true;
	return ORCH_CHAT_OK;
}

void orch_chat_out(orch_chat *s, uint32_t seq, uint32_t len, uint64_t ms)
{
	uint32_t end = seq + len;
	if ((int32_t)(end - s->out_end) <= 0) { if (s->t_ask) s->resent++; return; }
	s->out_end = end;
	s->said++;
	if (!s->t_ask) s->t_ask = ms;
}

int orch_chat_tick(orch_chat *s, bool deaf, uint64_t ms)
{
	if (deaf && s->t_ask) { s->t_ask = ms; s->said = 1; s->resent = 0; }
	if (!s->t_ask) return ORCH_CHAT_GO;
	uint64_t wait = ms - s->t_ask;
	return (wait >= ORCH_CHAT_LOST_MS && s->resent >= ORCH_CHAT_RESENT) || (wait >= ORCH_CHAT_MUTE_MS && s->said >= 2)
		? ORCH_CHAT_CUT : ORCH_CHAT_GO;
}

int orch_chat_close(const orch_chat *s, bool client, bool rst, uint64_t ms)
{
	if (!client) return rst && ms - s->t_start < ORCH_CHAT_RST_MS ? ORCH_CHAT_CUT : ORCH_CHAT_END;
	/* a person leaves a call with a word unanswered too (Discord's "I speak" gets no reply), so once proves nothing */
	if (s->t_ask && ms - s->t_ask >= ORCH_CHAT_LEFT_MS) return s->resent >= 2 ? ORCH_CHAT_CUT : ORCH_CHAT_SUSPECT;
	return ORCH_CHAT_END;
}

bool orch_is_youtube_video(const char *host)
{
	static const char zone[] = ".c.youtube.com";
	size_t l = host ? strlen(host) : 0, z = sizeof(zone) - 1;
	if (l && host[l - 1] == '.') l--;
	if (l <= z) return false;
	for (size_t i = 0; i < z; i++)
		if (tolower((unsigned char)host[l - z + i]) != zone[i]) return false;
	return true;
}

bool orch_resent_is_drop(int resent, int limit, uint64_t ms_since_request, bool spare)
{
	return resent >= limit && ms_since_request >= (spare ? ORCH_RESENT_SPARE_MS : ORCH_RESENT_MIN_MS);
}

bool orch_alert_counts(orch_pool *p, const char *name, int idx, double now)
{
	double ok, fail;
	host_t *h = host_get(p, name, false);
	if (!h || !orch_host_stat(p, name, idx, now, &ok, &fail) || ok < ORCH_ALERT_PROVEN) return true;
	if (h->alert_t > 0 && now >= h->alert_t && now - h->alert_t < ORCH_ALERT_PAUSE_S) return false;
	h->alert_t = now;
	return true;
}

void orch_browser_refused(orch_pool *p, const char *name, double now)
{
	host_t *h = host_get(p, name, true);
	if (h && !browser_refuses(h, now)) h->bref_t = now;
}

bool orch_browser_refusal_counts(orch_pool *p, const char *name, double now)
{
	host_t *h = host_get(p, name, true);
	if (!h) return true;
	if (!h->bref_n || now < h->bref_from || now - h->bref_from >= ORCH_BREF_S)
	{
		h->bref_from = now;
		h->bref_n = 0;
		h->bref_asked = false;
	}
	if (h->bref_n >= ORCH_BREF_TRIES && browser_refuses(h, now)) return false;
	if (h->bref_n < 255) h->bref_n++;
	return true;
}

static refused_name_t *refused_name(orch_pool *p, const char *name)
{
	for (int i = 0; p->refused && i < REFUSED_NAMES; i++)
		if (p->refused[i].name[0] && !strcmp(p->refused[i].name, name)) return &p->refused[i];
	return NULL;
}

bool orch_name_refused(orch_pool *p, const char *name, int idx, double now)
{
	if (!name || !*name || strlen(name) >= ORCH_HOST_MAX || idx < 0 || idx >= p->n) return false;
	if (!p->refused && !(p->refused = calloc(REFUSED_NAMES, sizeof(*p->refused)))) return false;
	refused_name_t *r = refused_name(p, name);
	if (!r)
	{
		r = &p->refused[p->next_refused];
		p->next_refused = (p->next_refused + 1) % REFUSED_NAMES;
		memset(r, 0, sizeof(*r));
		strcpy(r->name, name);
		r->from = now;
	}
	if (now >= r->from && now < r->until) return true;
	if (!p->s[idx].plain) return false;
	if (r->until > 0 || now < r->from || now - r->from >= ORCH_BREF_S)
	{
		r->from = now;
		r->until = 0;
		r->n = 0;
	}
	for (int i = 0; i < r->n; i++)
		if (r->idx[i] == idx) return false; /* the same strategy again proves nothing new */
	r->idx[r->n++] = idx;
	if (r->n < ORCH_NAME_TRIES) return false;
	r->until = now + ORCH_NAME_S;
	return true;
}

void orch_name_opened(orch_pool *p, const char *name)
{
	refused_name_t *r = name && *name ? refused_name(p, name) : NULL;
	if (r) memset(r, 0, sizeof(*r));
}

void orch_pool_stat(orch_pool *p, int idx, double now, double *ok, double *fail)
{
	double f = decay_factor(p, p->gt, now);
	*ok = (idx >= 0 && idx < p->n) ? p->gok[idx] * f : 0;
	*fail = (idx >= 0 && idx < p->n) ? p->gfail[idx] * f : 0;
}

static void recent_forget(orch_pool *p, host_t *h)
{
	int i, j;
	for (i = j = 0; i < p->nrecent; i++)
		if (p->recent[i].h != h) p->recent[j++] = p->recent[i];
	p->nrecent = j;
}

bool orch_host_reset(orch_pool *p, const char *name)
{
	host_t *h = host_get(p, name, false);
	if (!h) return false;
	recent_forget(p, h);
	host_t *s, *tmp;
	size_t len = strlen(h->name);
	HASH_ITER(hh, p->srvs, s, tmp)
		if (!strncmp(s->name, h->name, len) && s->name[len] == '|')
		{
			HASH_DEL(p->srvs, s);
			host_free(s);
			p->nsrvs--;
		}
	host_drop(p, h);
	/* its parts too (orch_part) */
	host_t *q, *qtmp;
	HASH_ITER(hh, p->hosts, q, qtmp)
	{
		size_t lq = strlen(q->name);
		if (lq > len + 1 && q->name[lq - len - 1] == '.' && !strcmp(q->name + lq - len, h->name))
		{
			recent_forget(p, q);
			host_drop(p, q);
			emit(p, ORCH_EV_RESET, q, -1, 0);
			host_free(q);
		}
	}
	emit(p, ORCH_EV_RESET, h, -1, 0);
	host_free(h);
	return true;
}

bool orch_host_unlock(orch_pool *p, const char *name)
{
	host_t *h = host_get(p, name, false);
	if (!h || h->lock < 0) return false;
	int idx = h->lock;
	h->lock = -1; h->lock_fails = 0; h->pinned = false; h->dirty = true; p->changed = true;
	emit(p, ORCH_EV_UNLOCK, h, idx, 0);
	return true;
}

bool orch_host_ban(orch_pool *p, const char *name, int idx)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return false;
	h->banned[idx] = 1; h->dirty = true; p->changed = true;
	if (h->lock == idx) orch_host_unlock(p, name);
	return true;
}

bool orch_load_host_stat(orch_pool *p, const char *name, int idx, double ok, double fail, double t)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return false;
	if (h->t < 0) h->t = t;
	/* bring the saved counts to the time of the host */
	double f = t < h->t ? decay_factor(p, t, h->t) : 1.0;
	if (t > h->t) { host_decay(p, h, t); }
	h->ok[idx] = (float)(ok * f); h->fail[idx] = (float)(fail * f);
	return true;
}

bool orch_load_lock(orch_pool *p, const char *name, int idx)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n) || h->banned[idx]) return false;
	h->lock = idx; h->lock_fails = 0;
	return true;
}

bool orch_host_mark(orch_pool *p, const char *name, int idx)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n) || h->lock == idx) return false;
	h->lock = idx; h->lock_fails = 0;
	h->dirty = true;
	p->changed = true;
	emit(p, ORCH_EV_LOCK, h, idx, 1);
	return true;
}

int orch_host_failed(orch_pool *p, const char *name, bool *worked)
{
	host_t *h = host_get(p, name, false);
	int n = 0;
	*worked = false;
	if (!h) return 0;
	for (int i = 0; i < h->cap && i < p->n; i++)
	{
		/* works now: it worked here and has not failed since (a site whose address got closed later worked
		 * before; its old successes say nothing about the address now) */
		if (h->ok[i] >= 0.5f && !h->miss[i]) *worked = true;
		else if (h->fail[i] >= 0.5f || h->miss[i]) n++;
	}
	return n;
}

bool orch_load_user_lock(orch_pool *p, const char *name, int idx)
{
	if (idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return false;
	/* the user asked for exactly this strategy : it wins over a ban */
	h->banned[idx] = 0;
	h->lock = idx; h->lock_fails = 0; h->pinned = true;
	return true;
}

bool orch_host_pinned(orch_pool *p, const char *name)
{
	host_t *h = host_get(p, name, false);
	return h && h->pinned && h->lock >= 0;
}

orch_config *orch_pool_config(orch_pool *p) { return &p->cfg; }

void orch_load_pool_stat(orch_pool *p, int idx, double ok, double fail, double t)
{
	if (idx < 0 || idx >= p->n) return;
	if (p->gt <= 0) p->gt = t;
	double f = t < p->gt ? decay_factor(p, t, p->gt) : 1.0;
	if (t > p->gt) pool_decay(p, t);
	p->gok[idx] = ok * f; p->gfail[idx] = fail * f;
}

void orch_clear_dirty(orch_pool *p)
{
	host_t *h, *tmp;
	HASH_ITER(hh, p->hosts, h, tmp) h->dirty = false;
}

/* true once after anything changed : the snapshot skips a pool with nothing new (an idle pool wrote every 10 s) */
bool orch_pool_take_changed(orch_pool *p)
{
	bool c = p->changed;
	p->changed = false;
	return c;
}

double orch_pool_half_life(const orch_pool *p) { return p->cfg.half_life_s; }

void orch_visit_dirty(orch_pool *p, orch_host_visitor v, void *ud)
{
	host_t *h, *tmp;
	HASH_ITER(hh, p->hosts, h, tmp)
	{
		if (!h->dirty) continue;
		h->dirty = false;
		orch_speed_view sv = { h->lat, h->rate, h->nlat, h->nrate };
		v(ud, h->name, h->lock, h->ok, h->fail, h->cap < p->n ? h->cap : p->n, h->t, h->banned, &sv);
	}
}

bool orch_quic_initial(const uint8_t *data, size_t len)
{
	/* long header + fixed bit; v1 Initial is type 0, v2 (0x6b3343cf) Initial is type 1 */
	if (!data || len < 1200 || (data[0] & 0xC0) != 0xC0) return false;
	uint32_t version = (uint32_t)data[1] << 24 | (uint32_t)data[2] << 16 | (uint32_t)data[3] << 8 | data[4];
	unsigned type = (data[0] >> 4) & 3;
	return (version == 1 && type == 0) || (version == 0x6b3343cfu && type == 1);
}

bool orch_quic_short(const uint8_t *data, size_t len)
{
	/* header form 0 + fixed bit 1, and room for a connection id and a packet number */
	return data && len >= 8 && (data[0] & 0xC0) == 0x40;
}

void orch_pool_set_off(orch_pool *p, int idx)
{
	if (p) p->off = idx >= 0 && idx < p->n ? idx : -1;
}

int orch_pool_off(const orch_pool *p)
{
	return p ? p->off : -1;
}

void orch_host_off(orch_pool *p, const char *host, double until)
{
	if (!p || p->off < 0) return;
	host_t *h = host_get(p, host, true);
	if (h) h->off_until = until;
}

bool orch_host_is_off(orch_pool *p, const char *host, double now)
{
	host_t *h = p ? host_get(p, host, false) : NULL;
	return h && p->off >= 0 && h->off_until > now;
}

#define OFF_BASE_S 120.0
#define OFF_MAX_S 600.0 /* an hour until 31.12.2026: a browser that comes back to QUIC must get a real try */
double orch_quic_stuck(orch_pool *p, const char *name, int idx, double now)
{
	if (!p || idx < 0 || idx >= p->n) return 0;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return 0;
	/* a server that never answered here, while others of the site do: its own trouble (server_report) */
	if (p->srv[0] && !h->pinned && works_elsewhere(p, h, now) && !answered_before(p, h)) return 0;
	/* a stuck handshake is final for this strategy here: it goes behind the others, a lock of it goes now
	 * (n -2 of the event: the QUIC handshake got stuck) */
	h->miss[idx] = 2;
	if (h->lock == idx && !h->pinned)
	{
		h->lock = -1; h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0;
		if (h->ok[idx] > h->fail[idx] + 1) h->ok[idx] = h->fail[idx] + 1;
		h->dirty = true; p->changed = true;
		emit(p, ORCH_EV_UNLOCK, h, idx, -2);
	}
	if (p->off < 0 || h->pinned) return 0;
	/* another strategy worked here: the next connection takes it, nothing is turned off */
	for (int i = 0; i < p->n; i++)
		if (i != idx && i != p->off && !h->banned[i] && h->ok[i] >= 0.5f && h->miss[i] < 2) return 0;
	double w = OFF_BASE_S * (double)(1u << (h->off_n < 5 ? h->off_n : 5));
	if (w > OFF_MAX_S) w = OFF_MAX_S;
	if (h->off_n < 255) h->off_n++;
	h->off_until = now + w;
	return w;
}

#define QADDR_SLOTS 256
static struct { char ip[46]; double t, refuse_until; int fails; bool answered; } qaddr[QADDR_SLOTS];
static int qaddr_find(const char *ip)
{
	if (!ip || !*ip) return -1;
	for (int i = 0; i < QADDR_SLOTS; i++) if (qaddr[i].ip[0] && !strcmp(qaddr[i].ip, ip)) return i;
	return -1;
}
static int qaddr_slot(const char *ip, double now)
{
	int i = qaddr_find(ip), old = 0;
	if (i < 0)
	{
		if (!ip || !*ip) return -1;
		for (int k = 0; k < QADDR_SLOTS; k++)
		{
			if (!qaddr[k].ip[0]) { old = k; break; }
			if (qaddr[k].t < qaddr[old].t) old = k;
		}
		memset(&qaddr[old], 0, sizeof(qaddr[old]));
		snprintf(qaddr[old].ip, sizeof(qaddr[old].ip), "%s", ip);
		i = old;
	}
	qaddr[i].t = now;
	return i;
}
bool orch_qaddr_fail(const char *ip, double now, int *n)
{
	int i = qaddr_slot(ip, now);
	*n = 0;
	if (i < 0) return false;
	*n = ++qaddr[i].fails;
	if (qaddr[i].answered || qaddr[i].fails < ORCH_QADDR_FAILS || qaddr[i].refuse_until > now) return false;
	qaddr[i].refuse_until = now + ORCH_QADDR_REFUSE_S;
	return true;
}
void orch_qaddr_answered(const char *ip, double now)
{
	int i = qaddr_slot(ip, now);
	if (i < 0) return;
	qaddr[i].answered = true;
	qaddr[i].fails = 0;
	qaddr[i].refuse_until = 0;
}
bool orch_qaddr_refused(const char *ip, double now)
{
	int i = qaddr_find(ip);
	return i >= 0 && qaddr[i].refuse_until > now;
}
int orch_choose_dead(orch_pool *p, const char *name, double now)
{
	host_t *h = p && p->off >= 0 && p->off < p->n ? host_get(p, name, true) : NULL;
	(void)now;
	if (!h || h->pinned) return -1;
	emit(p, ORCH_EV_CHOOSE, h, p->off, ORCH_WHY_DEAD);
	return p->off;
}

void orch_note_big(orch_pool *p, const char *host, int idx)
{
	if (!p || idx < 0 || idx >= p->n) return;
	host_t *h = host_get(p, host, true);
	if (!h || !host_grow(h, p->n)) return;
	if (!h->big[idx]) p->s[idx].gbig += 1;
	h->big[idx] = 1;
}

/* the site of a name: its last two labels ("blocked.mgts.ru" -> "mgts.ru"); an address stays whole */
static void site_of(const char *name, size_t len, char *out, size_t cap)
{
	while (len && name[len - 1] == '.') len--;
	size_t start = 0;
	int dots = 0;
	bool digits = true;
	for (size_t i = 0; i < len; i++) if (!(name[i] == '.' || (name[i] >= '0' && name[i] <= '9'))) digits = false;
	if (!digits && !memchr(name, ':', len))
		for (size_t i = len; i > 0; i--)
			if (name[i - 1] == '.' && ++dots == 2) { start = i; break; }
	size_t n = len - start < cap - 1 ? len - start : cap - 1;
	for (size_t i = 0; i < n; i++) out[i] = (char)((name[start + i] >= 'A' && name[start + i] <= 'Z') ? name[start + i] + 32 : name[start + i]);
	out[n] = 0;
}

bool orch_http_dpi_redirect(const uint8_t *data, size_t len, const char *host, char *loc, size_t loc_cap)
{
	if (loc && loc_cap) *loc = 0;
	if (!data || !host || !*host || len < 12 || memcmp(data, "HTTP/1.", 7) || data[8] != ' ' || data[9] != '3') return false;
	int code = (data[9] - '0') * 100 + (data[10] - '0') * 10 + (data[11] - '0');
	if (code != 301 && code != 302 && code != 303 && code != 307 && code != 308) return false;
	/* the Location header, at the start of a line, any case */
	const char *p = (const char *)data, *end = p + len, *v = NULL;
	for (const char *q = p; q + 10 < end; q++)
		if (q[0] == '\n' && (q[1] | 32) == 'l' && (q[2] | 32) == 'o' && (q[3] | 32) == 'c' && (q[4] | 32) == 'a' &&
		    (q[5] | 32) == 't' && (q[6] | 32) == 'i' && (q[7] | 32) == 'o' && (q[8] | 32) == 'n' && q[9] == ':')
		{ v = q + 10; break; }
	if (!v) return false;
	while (v < end && (*v == ' ' || *v == '\t')) v++;
	/* an absolute url: scheme://host...; a relative one stays on the site */
	const char *s = v;
	while (s < end && s[0] != '\r' && s[0] != '\n' && s[0] != ':' && s[0] != '/') s++;
	if (!(s + 2 < end && s[0] == ':' && s[1] == '/' && s[2] == '/')) { if (!(v + 1 < end && v[0] == '/' && v[1] == '/')) return false; s = v - 1; }
	const char *h = s + 3, *he = h;
	if (h < end && *h == '[') { h++; he = h; while (he < end && *he != ']') he++; }
	else while (he < end && *he != '/' && *he != ':' && *he != '?' && *he != '#' && *he != '\r' && *he != '\n' && *he != ' ') he++;
	if (he == h) return false;
	/* the requested host without the IP family tag */
	size_t hl = strlen(host), tl = sizeof(ORCH_V6_TAG) - 1;
	if (hl > tl && !strcmp(host + hl - tl, ORCH_V6_TAG)) hl -= tl;
	char a[ORCH_HOST_MAX], b[ORCH_HOST_MAX];
	site_of(host, hl, a, sizeof(a));
	site_of(h, (size_t)(he - h), b, sizeof(b));
	bool stub = *a && *b && strcmp(a, b) != 0;
	/* a blocked site often sends its visitors to a new mirror itself (porno365.plus -> 2porno365.vip, porno365.sexy ->
	 * go.porno365x.fun on the owner's PC 2026-12-19): the name of the site in the new host is the site's own redirect */
	if (stub)
	{
		const char *dot = strchr(a, '.');
		size_t ll = dot ? (size_t)(dot - a) : strlen(a);
		char label[64], lh[ORCH_HOST_MAX];
		if (ll >= 4 && ll < sizeof(label))
		{
			memcpy(label, a, ll);
			label[ll] = 0;
			size_t n = (size_t)(he - h) < sizeof(lh) - 1 ? (size_t)(he - h) : sizeof(lh) - 1;
			for (size_t i = 0; i < n; i++) lh[i] = (char)((h[i] >= 'A' && h[i] <= 'Z') ? h[i] + 32 : h[i]);
			lh[n] = 0;
			if (strstr(lh, label)) stub = false;
		}
	}
	if (stub && loc && loc_cap)
	{
		size_t n = (size_t)(he - h) < loc_cap - 1 ? (size_t)(he - h) : loc_cap - 1;
		memcpy(loc, h, n);
		loc[n] = 0;
	}
	return stub;
}

void orch_report_speed(orch_pool *p, const char *name, int idx, double ttfb_ms, double kbs, double now)
{
	(void)now;
	if (!p || idx < 0 || idx >= p->n || idx == p->off || (ttfb_ms <= 0 && kbs <= 0)) return;
	host_t *h = host_get(p, name, false);
	if (!h || !host_grow(h, p->n)) return;
	if (ttfb_ms > 0) speed_add(&h->lat[idx], &h->nlat[idx], log2(fmax(1.0, ttfb_ms)));
	if (kbs > 0) speed_add(&h->rate[idx], &h->nrate[idx], log2(fmax(1.0, kbs)));
	h->dirty = true;
	p->changed = true;
	/* proven faster than the lock: the lock moves to it (a lock the user set stays) */
	int l = h->lock;
	if (l < 0 || l == idx || h->pinned || l >= h->cap) return;
	int pct = faster_pct(h, idx, l);
	if (pct <= 0) return;
	h->lock = idx; h->lock_fails = 0; h->lock_hist = 0; h->lock_n = 0;
	h->streak_idx = idx; h->streak = 0;
	if (p->cb)
	{
		orch_event ev = { ORCH_EV_FASTER, p->key, h->name, orch_strategy_id(p, idx), 0, 0, pct, orch_strategy_id(p, l),
			ms_of(h->lat[l]), ms_of(h->lat[idx]), h->nrate[l] ? ms_of(h->rate[l]) : 0, h->nrate[idx] ? ms_of(h->rate[idx]) : 0 };
		emit_ev(p, &ev, h, idx);
	}
}

bool orch_host_speed(orch_pool *p, const char *name, int idx, double *ms, int *nms, double *kbs, int *nkbs)
{
	host_t *h = p ? host_get(p, name, false) : NULL;
	if (!h || idx < 0 || idx >= h->cap || (!h->nlat[idx] && !h->nrate[idx])) return false;
	*ms = h->nlat[idx] ? ms_of(h->lat[idx]) : 0; *nms = h->nlat[idx];
	*kbs = h->nrate[idx] ? ms_of(h->rate[idx]) : 0; *nkbs = h->nrate[idx];
	return true;
}

bool orch_load_host_speed(orch_pool *p, const char *name, int idx, double ms, int nms, double kbs, int nkbs)
{
	if (!p || idx < 0 || idx >= p->n) return false;
	host_t *h = host_get(p, name, true);
	if (!h || !host_grow(h, p->n)) return false;
	if (ms > 0 && nms > 0) { h->lat[idx] = (float)log2(ms); h->nlat[idx] = (uint8_t)(nms > 255 ? 255 : nms); }
	if (kbs > 0 && nkbs > 0) { h->rate[idx] = (float)log2(kbs); h->nrate[idx] = (uint8_t)(nkbs > 255 ? 255 : nkbs); }
	return true;
}

/* own networks (orch_core.h) */
void orch_own_add6(orch_own_nets *o, const uint8_t addr[16])
{
	if (!o || !addr || (addr[0] & 0xE0) != 0x20 || o->n6 >= ORCH_OWN_MAX) return;  /* 2000::/3 : global unicast */
	for (int i = 0; i < o->n6; i++)
		if (!memcmp(o->net6[i], addr, 8)) return;
	memcpy(o->net6[o->n6++], addr, 8);
}

void orch_own_add4(orch_own_nets *o, uint32_t ip)
{
	if (!o || !ip || o->n4 >= ORCH_OWN_MAX) return;
	for (int i = 0; i < o->n4; i++)
		if (o->ip4[i] == ip) return;
	o->ip4[o->n4++] = ip;
}

bool orch_own_has6(const orch_own_nets *o, const uint8_t addr[16])
{
	if (!o || !addr) return false;
	for (int i = 0; i < o->n6; i++)
		if (!memcmp(o->net6[i], addr, 8)) return true;
	return false;
}

bool orch_own_has4(const orch_own_nets *o, uint32_t ip)
{
	if (!o) return false;
	for (int i = 0; i < o->n4; i++)
		if (o->ip4[i] == ip) return true;
	return false;
}

/* ---- storm ---- */
#define STORM_ROWS 16
static struct { char key[ORCH_HOST_MAX + 48]; double t0, last, tried, said; int n, opened; bool on; } storms[STORM_ROWS];

static int storm_row(const char *key)
{
	for (int i = 0; i < STORM_ROWS; i++) if (storms[i].key[0] && !strcmp(storms[i].key, key)) return i;
	return -1;
}

bool orch_storm_open(const char *key, double now, int *say)
{
	if (say) *say = 0;
	if (!key || !*key) return false;
	int i = storm_row(key);
	if (i < 0)
	{
		i = 0;
		for (int k = 1; k < STORM_ROWS && storms[i].key[0]; k++) if (!storms[k].key[0] || storms[k].last < storms[i].last) i = k;
		memset(&storms[i], 0, sizeof(storms[i]));
		snprintf(storms[i].key, sizeof(storms[i].key), "%s", key);
		storms[i].t0 = now;
		storms[i].said = -ORCH_STORM_SAY_S;
	}
	if (now - storms[i].t0 >= ORCH_STORM_WIN_S)
	{
		if (storms[i].n < ORCH_STORM_N) { storms[i].on = false; storms[i].opened = 0; }
		storms[i].t0 = now;
		storms[i].n = 0;
	}
	storms[i].last = now;
	storms[i].n++;
	storms[i].opened++;
	if (!storms[i].on && storms[i].n >= ORCH_STORM_N) { storms[i].on = true; storms[i].tried = now; }
	else if (!storms[i].on) return false;
	if (now - storms[i].said >= ORCH_STORM_SAY_S)
	{
		if (say) *say = storms[i].opened;
		storms[i].said = now;
		storms[i].opened = 0;
	}
	if (now - storms[i].tried < ORCH_STORM_TRY_S) return true;
	storms[i].tried = now;
	return false;
}

void orch_storm_answer(const char *key)
{
	int i = key && *key ? storm_row(key) : -1;
	if (i < 0) return;
	storms[i].on = false;
	storms[i].n = 0;
	storms[i].t0 = storms[i].last;
	storms[i].opened = 0;
}

/* ---- no verdict ---- */
/* strangers (orch_core.h) */
#define PEER_APPS 12
#define PEER_ROWS 64
typedef struct { uint32_t ip; uint16_t port; double t; } peer_addr;
static struct { char app[64]; double last, said, on; int n; peer_addr silent[PEER_ROWS], heard[PEER_ROWS]; } peers[PEER_APPS];

static uint32_t peer_hash(const char *s)
{
	uint32_t h = 2166136261u;
	for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
	return h ? h : 1;
}
static int peer_app(const char *app, bool add, double now)
{
	int old = 0;
	for (int i = 0; i < PEER_APPS; i++)
	{
		if (peers[i].app[0] && !strcmp(peers[i].app, app)) { peers[i].last = now; return i; }
		if (peers[old].app[0] && (!peers[i].app[0] || peers[i].last < peers[old].last)) old = i;
	}
	if (!add) return -1;
	memset(&peers[old], 0, sizeof(peers[old]));
	snprintf(peers[old].app, sizeof(peers[old].app), "%s", app);
	peers[old].last = now;
	peers[old].said = -ORCH_PEERS_WIN_S;
	peers[old].on = -ORCH_PEERS_WIN_S;
	return old;
}
static bool peer_fresh(const peer_addr *a, double now) { return a->ip && now - a->t < ORCH_PEERS_WIN_S; }
/* one row per address and port, the oldest gives way */
static void peer_put(peer_addr *rows, uint32_t ip, uint16_t port, double now)
{
	int old = 0;
	for (int i = 0; i < PEER_ROWS; i++)
	{
		if (rows[i].ip == ip && rows[i].port == port) { rows[i].t = now; return; }
		if (rows[old].ip && (!rows[i].ip || rows[i].t < rows[old].t)) old = i;
	}
	rows[old] = (peer_addr){ ip, port, now };
}
/* different addresses: all of them, and those of one port */
static int peer_count(const peer_addr *rows, uint16_t port, double now, int *on_port)
{
	int n = 0;
	*on_port = 0;
	for (int i = 0; i < PEER_ROWS; i++)
	{
		if (!peer_fresh(&rows[i], now)) continue;
		if (rows[i].port == port) ++*on_port;
		bool seen = false;
		for (int k = 0; k < i && !seen; k++) seen = peer_fresh(&rows[k], now) && rows[k].ip == rows[i].ip;
		n += !seen;
	}
	return n;
}

void orch_peer_answered(const char *app, const char *ip, unsigned port, double now)
{
	if (!app || !*app || !ip || !*ip) return;
	peer_put(peers[peer_app(app, true, now)].heard, peer_hash(ip), (uint16_t)port, now);
}

bool orch_peer_silent(const char *app, const char *ip, unsigned port, double now, int *say)
{
	if (say) *say = 0;
	if (!app || !*app || !ip || !*ip) return false;
	int i = peer_app(app, true, now), silent_here, heard_here;
	uint32_t h = peer_hash(ip);
	/* an address that did answer lately and went quiet: that is a failure like any other */
	for (int k = 0; k < PEER_ROWS; k++) if (peers[i].heard[k].ip == h && peer_fresh(&peers[i].heard[k], now)) return false;
	peer_put(peers[i].silent, h, (uint16_t)port, now);
	int silent = peer_count(peers[i].silent, (uint16_t)port, now, &silent_here);
	int heard = peer_count(peers[i].heard, (uint16_t)port, now, &heard_here);
	if (silent < ORCH_PEERS_SILENT || heard < ORCH_PEERS_ANSWERED) return false;
	if (silent_here >= ORCH_PEERS_PORT && !heard_here) return false;
	peers[i].on = now;
	peers[i].n++;
	if (now - peers[i].said >= ORCH_PEERS_WIN_S)
	{
		if (say) *say = peers[i].n;
		peers[i].said = now;
		peers[i].n = 0;
	}
	return true;
}

bool orch_peers_on(const char *app, double now)
{
	int i = app && *app ? peer_app(app, false, now) : -1;
	return i >= 0 && now - peers[i].on < ORCH_PEERS_WIN_S;
}

#define UNJUDGED_ROWS 64
static struct { char key[ORCH_HOST_MAX + 24]; double last, said; int n; } unjudged[UNJUDGED_ROWS];

static int unjudged_row(const char *key)
{
	for (int i = 0; i < UNJUDGED_ROWS; i++) if (unjudged[i].key[0] && !strcmp(unjudged[i].key, key)) return i;
	return -1;
}

int orch_unjudged(const char *key, double now)
{
	if (!key || !*key) return 0;
	int i = unjudged_row(key);
	if (i < 0)
	{
		i = 0;
		for (int k = 1; k < UNJUDGED_ROWS && unjudged[i].key[0]; k++) if (!unjudged[k].key[0] || unjudged[k].last < unjudged[i].last) i = k;
		snprintf(unjudged[i].key, sizeof(unjudged[i].key), "%s", key);
		unjudged[i].n = 0;
		unjudged[i].said = -ORCH_UNJUDGED_SAY_S;
	}
	unjudged[i].last = now;
	if (++unjudged[i].n < ORCH_UNJUDGED_N || now - unjudged[i].said < ORCH_UNJUDGED_SAY_S) return 0;
	int n = unjudged[i].n;
	unjudged[i].n = 0;
	unjudged[i].said = now;
	return n;
}

void orch_judged(const char *key)
{
	int i = key && *key ? unjudged_row(key) : -1;
	if (i >= 0) unjudged[i].n = 0;
}

uint32_t orch_hello_size(const uint8_t *data, size_t len)
{
	return len >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 ? 5u + ((uint32_t)data[3] << 8 | data[4]) : 0;
}

uint32_t orch_ack_extra(uint32_t ack, uint32_t first, uint32_t end, uint32_t hello)
{
	uint32_t sent = end - first;
	if (!hello && sent >= ORCH_FULL_PACKET) return 0;
	if (hello > sent) sent = hello;
	return (int32_t)(ack - first) > (int32_t)sent + 1 ? ack - first - sent : 0;
}

bool orch_torrent_packet(const uint8_t *d, size_t len, bool udp)
{
	static const uint8_t tracker[12] = { 0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0 };
	if (!d) return false;
	if (!udp) return len >= 20 && !memcmp(d, "\x13" "BitTorrent protocol", 20);
	if (len == 16 && !memcmp(d, tracker, sizeof(tracker))) return true;
	if (len >= 12 && d[0] == 'd' && (!memcmp(d, "d1:ad2:id20:", 12) || !memcmp(d, "d1:rd2:id20:", 12))) return true;
	if (len < 20) return false;
	bool window = d[12] | d[13] | d[14] | d[15];
	if (d[0] == 0x41 && window && !d[8] && !d[9] && !d[10] && !d[11] && !d[18] && !d[19])
	{
		if (!d[1]) return len == 20;
		/* one extension: its next is 0 (or 1, 2), its length takes the packet to its end */
		return d[1] <= 2 && len >= 22 && len <= 64 && d[20] <= 2 && (size_t)d[21] + 22 <= len;
	}
	return d[0] == 0x21 && !d[1] && len == 20 && window && (d[4] | d[5] | d[6] | d[7]) && (d[16] | d[17]);
}
