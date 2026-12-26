/* the seconds taken by load_watch.c, and their sum for a line of the journal. watch_add is pure logic (tests/test_load_watch.c) */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define WATCH_PACKETS 2000

typedef struct {
	uint64_t at;                /* ms */
	int cpus, all, full;        /* processors, how busy all of them were, how many had nothing left (95 %) */
	int core, core_drv, core_busy; /* the processor with the most work of drivers: percent of drivers, percent in all */
	unsigned in, out;           /* packets a second of the whole computer */
	unsigned segs, again;       /* TCP segments sent, and sent again */
} watch_second;

typedef struct {
	int n;                      /* seconds found */
	int all, full;              /* mean; the most of the seconds */
	int core, core_drv, core_busy; /* of the worst second */
	int drv_mean;               /* the same share, mean of all the seconds */
	unsigned in, out;           /* mean */
	unsigned again10;           /* sent again, tenths of a percent */
	char top[160];              /* "qbittorrent.exe 31, System 12": percent of one processor */
} watch_sum;

static inline void watch_add(watch_sum *o, const watch_second *ring, unsigned size, unsigned count, uint64_t now, unsigned secs)
{
	uint64_t all = 0, in = 0, out = 0, segs = 0, again = 0, drv = 0;
	for (unsigned k = 0; k < size && k < count; k++)
	{
		const watch_second *s = &ring[(count - 1 - k) % size];
		/* a second is written after it has passed: one more is looked at */
		if (now - s->at > ((uint64_t)secs + 1) * 1000) break;
		o->n++;
		drv += (unsigned)s->core_drv; all += (unsigned)s->all; in += s->in; out += s->out; segs += s->segs; again += s->again;
		if (s->full > o->full) o->full = s->full;
		if (o->n == 1 || s->core_drv > o->core_drv) { o->core = s->core; o->core_drv = s->core_drv; o->core_busy = s->core_busy; }
	}
	if (!o->n) return;
	o->all = (int)(all / (unsigned)o->n);
	o->drv_mean = (int)(drv / (unsigned)o->n);
	o->in = (unsigned)(in / (unsigned)o->n);
	o->out = (unsigned)(out / (unsigned)o->n);
	o->again10 = segs ? (unsigned)(again * 1000 / segs) : 0;
}

/* drivers have taken a whole processor: percent of it in the last second, and how old that second may be. While it is so the thread
 * that counts is late itself. Nothing counted ten seconds after the start: Windows does not tell it here, that is no full processor */
#define WATCH_FULL 90
#define WATCH_FRESH_MS 2500
static inline bool watch_full(const watch_second *ring, unsigned size, unsigned count, uint64_t started_at, uint64_t now)
{
	if (!count) return now - started_at < 10000;
	const watch_second *s = &ring[(count + size - 1) % size];
	return now - s->at > WATCH_FRESH_MS || s->core_drv >= WATCH_FULL;
}

void wn_watch_start(void);
bool wn_watch_full(void);
bool wn_watch_look(unsigned secs, watch_sum *o);
