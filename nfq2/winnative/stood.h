/* Did the network stand while Windows was slow to put or take a filter (exempt.c)? A slow answer alone says nothing: on the owner's PC
 * 2026-12-27 a filter took 1.4 s and no packet waited longer than 56 ms, on win10 the same answer stopped everything for 2 s. Three
 * signs, all from the engine's own packets: one that waited, a time without any (a heavy transfer is under way then, its packets or
 * acknowledgements come all the time), and a time without incoming ones: the network card alone may stand while the computer goes on
 * sending (win10 2026-12-28: a ping waited 836 ms, the outgoing packets none). Incoming packets come in two rows, those the engine
 * holds and copies of downloads (split.c), and the copies may be seconds late: both must have the hole, and the verdict waits for a copy
 * taken after the call. Pure logic, ms of one clock. begin/end/due/verdict: the thread of the filters, bulk/in: the engine's */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define STOOD_MS 250        /* so long is a stop */
#define STOOD_AFTER_MS 700  /* the packets of the stop are handled after it: the verdict waits for them */
#define STOOD_COPY_MS 3000  /* and so long for a copy taken after it: with the address away none may come */

typedef struct {
	volatile int64_t from, to;  /* the slow call, 0 = none / not over yet */
	volatile int64_t last;      /* when the driver took the last packets */
	volatile int64_t worst;
	volatile int64_t in[2];     /* the same for incoming packets: held by the engine, copies */
	volatile int64_t hole[2];   /* the longest time without them in the call */
} stood_watch;

static inline int64_t stood_part(int64_t a, int64_t b, int64_t from, int64_t to)
{
	if (a < from) a = from;
	if (b > to) b = to;
	return b > a ? b - a : 0;
}

/* packets the driver took at "stamp" are handled "now" */
static inline void stood_bulk(stood_watch *w, int64_t stamp, int64_t now)
{
	int64_t from = w->from, to = w->to, last = w->last;
	if (stamp > last) w->last = stamp;
	if (!from) return;
	if (!to) to = now;
	int64_t waited = stamp <= to ? now - (stamp > from ? stamp : from) : 0, none = last ? stood_part(last, stamp, from, to) : 0;
	if (none > waited) waited = none;
	if (waited > w->worst) w->worst = waited;
}

/* an incoming packet the driver took at "stamp", copy: of a download */
static inline void stood_in(stood_watch *w, bool copy, int64_t stamp)
{
	int64_t from = w->from, to = w->to, last = w->in[copy];
	if (stamp > last) w->in[copy] = stamp;
	if (!from) return;
	int64_t none = stood_part(last, stamp, from, to ? to : stamp);
	if (none > w->hole[copy]) w->hole[copy] = none;
}

/* a call begins. One that is not judged yet goes on: both are judged together */
static inline void stood_begin(stood_watch *w, int64_t now, bool goes_on)
{
	w->to = 0;
	if (goes_on) return;
	w->worst = w->hole[0] = w->hole[1] = 0;
	w->from = now;
}

static inline void stood_end(stood_watch *w, int64_t now) { w->to = now; }
static inline bool stood_due(const stood_watch *w, int64_t now)
{
	return w->to && now - w->to >= STOOD_AFTER_MS && (w->in[1] >= w->to || now - w->to >= STOOD_COPY_MS);
}

/* the longest stop, ms */
static inline int64_t stood_verdict(stood_watch *w)
{
	int64_t none = w->last ? stood_part(w->last, w->to, w->from, w->to) : w->to - w->from;
	int64_t r = w->worst > none ? w->worst : none, hole[2];
	for (int k = 0; k < 2; k++)
	{
		hole[k] = stood_part(w->in[k], w->to, w->from, w->to);
		if (w->hole[k] > hole[k]) hole[k] = w->hole[k];
	}
	if (hole[0] > hole[1]) hole[0] = hole[1];
	if (hole[0] > r) r = hole[0];
	w->from = 0;
	return r;
}
