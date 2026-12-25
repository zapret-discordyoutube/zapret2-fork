/* see send_lanes.h */
#include "send_lanes.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LANES_MAX 8
#define JOBS 16                 /* bulks waiting in a lane; with JOB_BYTES 1.5 MB per lane, taken when the lane starts */
#define JOB_PKTS 64
#define JOB_BYTES 98304         /* the largest packet (64 KB) always fits */
#define SLOTS 4096
#define HEAVY 4                 /* packets of one connection in a bulk that are worth a lane */
#define BUSY 2                  /* all lanes have this many bulks waiting: one more lane */

/* after: a connection has moved here from another lane, whose bulks up to this one have to be sent first. They were given
 * earlier than this job, so two lanes never wait for each other */
typedef struct { void *h; size_t len; unsigned n; uint64_t after[LANES_MAX]; bool waits; lane_addr addr[JOB_PKTS]; uint8_t data[JOB_BYTES]; } job;
typedef struct {
	pthread_t th;
	pthread_mutex_t m;
	pthread_cond_t work, room;
	job *jobs;
	uint64_t head;              /* bulks given; written by the engine's thread under m */
	uint64_t done;              /* bulks sent; written by the lane under m, read by both */
	uint64_t drop;              /* bulks before this one are thrown away: their handle is gone */
	bool open, stop;            /* open: jobs[head % JOBS] is being filled, not given yet (engine's thread only) */
	uint64_t errors;
	unsigned long last_error;
	uint64_t busy_ns, sent;     /* time spent in sends and packets sent */
} lane;

static lane L[LANES_MAX];
static unsigned max_lanes, nlanes;
static lane_send_fn do_send;
static lane_stats st;
/* a connection (or several that share a hash): where its last packet went */
static struct { uint64_t ticket; uint32_t run, n; uint8_t in, to; } slot[SLOTS];
static uint32_t run_id;

/* How many threads are worth it. The driver has locks of its own, and on some computers (and at some times on the same one)
 * four threads send less than two: 167-186 MB/s or 30-64 MB/s for the same upload on win10, the processor time was the same.
 * So it is measured: what the threads can send in a second = threads * packets / their time in sends. One more is tried for
 * a moment while they are all busy and stays when it brings GAIN; one less is tried now and then, and at once when the figure
 * falls, and stays when nothing is lost */
#define TUNE_NS 300000000ull
#define TUNE_PKTS 1500          /* fewer packets in that time say nothing */
#define GAIN 1.15
#define SAME 0.95
#define TRY_NS 10000000000ull   /* a trial that failed is repeated after this, then after twice as long ... */
#define TRY_MAX_NS 60000000000ull
static struct { unsigned limit; int trial; unsigned settle; bool fell; double cap, before; uint64_t t0, pkts0, busy0, up_at, down_at, up_wait, down_wait; } tune;

static uint64_t done_of(lane *l) { return __atomic_load_n(&l->done, __ATOMIC_ACQUIRE); }
static bool on_the_way(unsigned s) { return slot[s].in && done_of(&L[slot[s].in - 1]) < slot[s].ticket; }

static size_t packet_len(const uint8_t *p, size_t left)
{
	size_t l = 0;
	if (left >= 20 && (p[0] >> 4) == 4) l = (size_t)p[2] << 8 | p[3];
	else if (left >= 40 && (p[0] >> 4) == 6) l = 40 + ((size_t)p[4] << 8 | p[5]);
	return l >= 20 && l <= left ? l : 0;
}

/* The parts of a fragmented packet have no ports but one number: they stay together. Only a fragment of TCP (a strategy makes
 * them) has to keep its place among the other packets of the connection: -1. Datagrams have no order to keep */
static int slot_of(const uint8_t *p, size_t len)
{
	uint32_t h = 2166136261u;
	size_t hl, from, to, id = 0, id_len = 0;
	uint8_t proto;
	if ((p[0] >> 4) == 4)
	{
		hl = (size_t)(p[0] & 15) * 4; proto = p[9]; from = 12; to = 20;
		if ((p[6] & 0x3F) || p[7]) { id = 4; id_len = 2; }
	}
	else
	{
		hl = 40; proto = p[6]; from = 8; to = 40;
		if (proto == 44 && len >= 48) { proto = p[40]; id = 44; id_len = 4; }
		else if (proto == 0 || proto == 43 || proto == 60) return -1;  /* extension headers: anything may follow */
	}
	if (id_len && proto == 6) return -1;
	for (size_t i = from; i < to; i++) h = (h ^ p[i]) * 16777619u;
	if (id_len) for (size_t i = id; i < id + id_len; i++) h = (h ^ p[i]) * 16777619u;
	else if ((proto == 6 || proto == 17) && len >= hl + 4) for (size_t i = hl; i < hl + 4; i++) h = (h ^ p[i]) * 16777619u;
	h = (h ^ proto) * 16777619u;
	return (int)((h ^ (h >> 16)) % SLOTS);
}

static uint64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static void wait_for(lane *l, uint64_t bulk)
{
	if (done_of(l) >= bulk) return;
	pthread_mutex_lock(&l->m);
	while (l->done < bulk) pthread_cond_wait(&l->room, &l->m);
	pthread_mutex_unlock(&l->m);
}

static void *lane_main(void *arg)
{
	lane *l = arg;
	pthread_mutex_lock(&l->m);
	for (;;)
	{
		while (l->head == l->done && !l->stop) pthread_cond_wait(&l->work, &l->m);
		if (l->head == l->done) break;
		job *j = &l->jobs[l->done % JOBS];
		unsigned long e = 0;
		if (l->done >= l->drop)
		{
			pthread_mutex_unlock(&l->m);
			if (j->waits) for (unsigned k = 0; k < LANES_MAX; k++) if (j->after[k]) wait_for(&L[k], j->after[k]);
			/* the handle may have gone while it waited */
			if (__atomic_load_n(&l->drop, __ATOMIC_ACQUIRE) <= done_of(l))
			{
				uint64_t t = now_ns();
				e = do_send(j->h, j->data, j->len, j->addr, j->n);
				__atomic_fetch_add(&l->busy_ns, now_ns() - t, __ATOMIC_RELAXED);
				__atomic_fetch_add(&l->sent, j->n, __ATOMIC_RELAXED);
			}
			pthread_mutex_lock(&l->m);
		}
		if (e) { l->errors++; l->last_error = e; }
		__atomic_store_n(&l->done, l->done + 1, __ATOMIC_RELEASE);
		pthread_cond_broadcast(&l->room);
	}
	pthread_mutex_unlock(&l->m);
	return NULL;
}

static bool lane_start(void)
{
	lane *l = &L[nlanes];
	memset(l, 0, sizeof(*l));
	if (!(l->jobs = calloc(JOBS, sizeof(job)))) return false;
	pthread_mutex_init(&l->m, NULL);
	pthread_cond_init(&l->work, NULL);
	pthread_cond_init(&l->room, NULL);
	if (pthread_create(&l->th, NULL, lane_main, l)) { free(l->jobs); l->jobs = NULL; return false; }
	nlanes++;
	return true;
}

static void give(lane *l)
{
	if (!l->open) return;
	l->open = false;
	pthread_mutex_lock(&l->m);
	l->head++;
	unsigned depth = (unsigned)(l->head - l->done);
	pthread_cond_signal(&l->work);
	pthread_mutex_unlock(&l->m);
	if (depth > st.depth) st.depth = depth;
}

static void put(unsigned k, void *h, const uint8_t *p, size_t len, const lane_addr *a, unsigned s)
{
	lane *l = &L[k];
	job *j = &l->jobs[l->head % JOBS];
	if (l->open && (j->n == JOB_PKTS || j->len + len > JOB_BYTES || j->h != h)) give(l);
	if (!l->open)
	{
		pthread_mutex_lock(&l->m);
		if (l->head - l->done == JOBS) st.waits++;
		while (l->head - l->done == JOBS) pthread_cond_wait(&l->room, &l->m);
		pthread_mutex_unlock(&l->m);
		j = &l->jobs[l->head % JOBS];
		j->h = h; j->len = 0; j->n = 0;
		if (j->waits) memset(j->after, 0, sizeof(j->after));
		j->waits = false;
		l->open = true;
	}
	if (slot[s].in && slot[s].in != k + 1 && on_the_way(s))
	{
		unsigned from = slot[s].in - 1u;
		if (L[from].open && slot[s].ticket == L[from].head + 1) give(&L[from]); /* given before the one that waits for it */
		if (slot[s].ticket > j->after[from]) j->after[from] = slot[s].ticket;
		j->waits = true;
		st.moved++;
	}
	memcpy(j->data + j->len, p, len);
	j->addr[j->n++] = *a;
	j->len += len;
	slot[s].in = (uint8_t)(k + 1);
	slot[s].ticket = l->head + 1;
	st.by_lanes++;
}

static void tune_look(void)
{
	uint64_t now = now_ns(), pkts = 0, busy = 0, d = now - tune.t0;
	if (d < TUNE_NS) return;
	for (unsigned k = 0; k < nlanes; k++)
	{
		pkts += __atomic_load_n(&L[k].sent, __ATOMIC_RELAXED);
		busy += __atomic_load_n(&L[k].busy_ns, __ATOMIC_RELAXED);
	}
	uint64_t p = pkts - tune.pkts0, b = busy - tune.busy0;
	bool fresh = tune.t0 && d < 3 * TUNE_NS && p >= TUNE_PKTS && b;
	tune.t0 = now; tune.pkts0 = pkts; tune.busy0 = busy;
	if (!fresh)
	{
		/* the load is over in the middle of a trial: it has shown nothing */
		if (tune.trial) { tune.limit = (unsigned)((int)tune.limit - tune.trial); tune.trial = 0; }
		tune.cap = 0;
		tune.settle = 0;
		tune.fell = false;
		return;
	}
	/* after a change the packets of the old order are still on the way */
	if (tune.settle) { tune.settle--; return; }
	double cap = tune.limit * (double)p * 1e9 / (double)b;
	bool full = b >= d * tune.limit * 8 / 10;
	if (tune.trial)
	{
		bool good = cap >= tune.before * (tune.trial > 0 ? GAIN : SAME);
		uint64_t *at = tune.trial > 0 ? &tune.up_at : &tune.down_at, *wait = tune.trial > 0 ? &tune.up_wait : &tune.down_wait;
		if (good) { *wait = TRY_NS; *at = now; }
		else
		{
			tune.limit = (unsigned)((int)tune.limit - tune.trial);
			*at = now + *wait;
			*wait = *wait * 2 > TRY_MAX_NS ? TRY_MAX_NS : *wait * 2;
		}
		/* what one direction has just gained is not taken back by the other at once */
		if (good) *(tune.trial > 0 ? &tune.down_at : &tune.up_at) = now + TRY_NS;
		else tune.settle = 1;
		tune.trial = 0;
		tune.cap = good ? cap : 0;
		return;
	}
	/* a fall in the middle of this time: the next one tells the new figure */
	if (!tune.fell && tune.cap > 0 && cap < tune.cap * 0.7) { tune.fell = true; tune.cap = 0; return; }
	bool fell = tune.fell;
	tune.fell = false;
	tune.cap = tune.cap > 0 ? tune.cap * 0.7 + cap * 0.3 : cap;
	if (tune.limit > 1 && (fell || now >= tune.down_at)) tune.trial = -1;
	else if (full && tune.limit < max_lanes && now >= tune.up_at) tune.trial = 1;
	if (tune.trial) { tune.before = tune.cap; tune.limit = (unsigned)((int)tune.limit + tune.trial); tune.settle = 1; }
}

/* the lane with the least work; -1 none could start */
static int best_lane(void)
{
	int best = -1;
	uint64_t least = 0;
	for (unsigned k = 0; k < nlanes && k < tune.limit; k++)
	{
		uint64_t q = L[k].head - done_of(&L[k]) + L[k].open;
		if (best < 0 || q < least) { best = (int)k; least = q; }
	}
	if ((best < 0 || least >= BUSY) && nlanes < tune.limit && lane_start()) best = (int)nlanes - 1;
	return best;
}

static uint64_t queue_of(unsigned k) { return L[k].head - done_of(&L[k]) + L[k].open; }

/* A connection whose packets are still on the way: it stays, unless its lane is not used any more or another one has nothing to
 * do. The new lane stands until the old one has sent the last packet of the connection, so a move costs something and is made
 * one at a time: each run every other move undid the one before and only one lane worked */
#define MOVE_NS 20000000ull
static int stay_or_move(unsigned in)
{
	static uint64_t last;
	int to = best_lane();
	if (to < 0 || (unsigned)to == in) return (int)in;
	if (in < tune.limit)
	{
		if (queue_of((unsigned)to) > 1 || queue_of(in) < JOBS / 4) return (int)in;
		uint64_t now = now_ns();
		if (now - last < MOVE_NS) return (int)in;
		last = now;
	}
	return to;
}

static void by_engine(void *h, const uint8_t *p, size_t len, const lane_addr *a, unsigned n)
{
	unsigned long e = do_send(h, p, len, a, n);
	if (e) { st.errors++; st.last_error = e; }
	st.by_engine += n;
}

void lanes_init(unsigned max, lane_send_fn send)
{
	max_lanes = max > LANES_MAX ? LANES_MAX : max;
	do_send = send;
	memset(&tune, 0, sizeof(tune));
	tune.limit = max_lanes < 2 ? max_lanes : 2;
	tune.up_wait = tune.down_wait = TRY_NS;
	tune.down_at = now_ns() + TRY_NS;
}

bool lanes_send(void *h, const uint8_t *pkt, size_t len, const lane_addr *a, unsigned n)
{
	int16_t s[256];
	if (!max_lanes || !n || n > 256) return false;
	run_id++;
	size_t off = 0;
	for (unsigned i = 0; i < n; i++)
	{
		size_t l = packet_len(pkt + off, len - off);
		int k = l ? slot_of(pkt + off, l) : -1;
		if (k < 0)
		{
			/* what cannot be told apart waits for everything before it, as with one thread */
			lanes_drain(2000);
			if (n > 1) { by_engine(h, pkt, len, a, n); return true; }
			return false;
		}
		s[i] = (int16_t)k;
		if (slot[k].run != run_id) { slot[k].run = run_id; slot[k].n = 0; slot[k].to = 0; }
		slot[k].n++;
		off += l;
	}
	if (n == 1 && !on_the_way((unsigned)s[0])) return false;
	/* to: 0 not decided, 1 the engine sends it, k + 2 lane k */
	off = 0;
	bool rest = false;
	for (unsigned i = 0; i < n; i++)
	{
		unsigned k = (unsigned)s[i];
		size_t l = packet_len(pkt + off, len - off);
		if (!slot[k].to)
		{
			int to = -1;
			if (on_the_way(k)) to = slot[k].n >= HEAVY ? stay_or_move(slot[k].in - 1u) : slot[k].in - 1;
			else if (slot[k].n >= HEAVY) to = best_lane();
			slot[k].to = (uint8_t)(to + 2);
		}
		if (slot[k].to >= 2) put(slot[k].to - 2u, h, pkt + off, l, &a[i], k);
		else rest = true;
		off += l;
	}
	for (unsigned k = 0; k < nlanes; k++) give(&L[k]);
	if (nlanes) tune_look();
	/* the lanes work already, the engine sends the light ones, neighbours together */
	if (rest)
	{
		size_t from = 0;
		unsigned first = 0, cnt = 0;
		off = 0;
		for (unsigned i = 0; i < n; i++)
		{
			size_t l = packet_len(pkt + off, len - off);
			if (slot[s[i]].to < 2) { if (!cnt) { from = off; first = i; } cnt++; }
			else if (cnt) { by_engine(h, pkt + from, off - from, a + first, cnt); cnt = 0; }
			off += l;
		}
		if (cnt) by_engine(h, pkt + from, off - from, a + first, cnt);
	}
	return true;
}

bool lanes_drain(unsigned ms)
{
	struct timespec end;
	bool ok = true;
	if (!nlanes) return true;
	clock_gettime(CLOCK_REALTIME, &end);
	end.tv_sec += ms / 1000;
	end.tv_nsec += (long)(ms % 1000) * 1000000L;
	if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
	for (unsigned k = 0; k < nlanes; k++)
	{
		lane *l = &L[k];
		give(l);
		pthread_mutex_lock(&l->m);
		while (l->head != l->done && ok) if (pthread_cond_timedwait(&l->room, &l->m, &end)) ok = l->head == l->done;
		pthread_mutex_unlock(&l->m);
	}
	/* the driver hangs: the handle is closed all the same, and its number may belong to another one soon. All lanes at
	 * once: a bulk that waits for another lane must not find it empty while it is still allowed to leave itself */
	if (!ok)
	{
		for (unsigned k = 0; k < nlanes; k++) pthread_mutex_lock(&L[k].m);
		for (unsigned k = 0; k < nlanes; k++) __atomic_store_n(&L[k].drop, L[k].head, __ATOMIC_RELEASE);
		for (unsigned k = 0; k < nlanes; k++) pthread_mutex_unlock(&L[k].m);
	}
	return ok;
}

void lanes_stats(lane_stats *s)
{
	*s = st;
	for (unsigned k = 0; k < nlanes; k++)
	{
		pthread_mutex_lock(&L[k].m);
		s->errors += L[k].errors;
		if (L[k].last_error) s->last_error = L[k].last_error;
		pthread_mutex_unlock(&L[k].m);
	}
	s->lanes = nlanes < tune.limit ? nlanes : tune.limit;
	st.depth = 0;
}

void lanes_stop(void)
{
	lanes_drain(2000);
	for (unsigned k = 0; k < nlanes; k++)
	{
		lane *l = &L[k];
		pthread_mutex_lock(&l->m);
		l->stop = true;
		pthread_cond_signal(&l->work);
		pthread_mutex_unlock(&l->m);
		pthread_join(l->th, NULL);
		st.errors += l->errors;
		if (l->last_error) st.last_error = l->last_error;
		pthread_mutex_destroy(&l->m);
		pthread_cond_destroy(&l->work);
		pthread_cond_destroy(&l->room);
		free(l->jobs);
		memset(l, 0, sizeof(*l));
	}
	nlanes = 0;
	tune.t0 = 0;
	memset(slot, 0, sizeof(slot));
}
