#pragma once
#include <stdbool.h>
#include <stdint.h>

// how much of a packet's wait was the sleep of the computer. the clock of the driver goes on in a sleep: a packet taken before it is
// handed over after it, and "waited" 41 s (report of 2026-12-26: four lines "sites stood for 14-41 s", the computer was asleep).
// two clocks are compared, one of them stands in a sleep. a sleep is remembered: the packets of before it come in several bulks

#define SLEPT_LOOK_MS 1000
#define SLEPT_EDGE_MS 3000 // Windows stops the programs a little before the sleep and starts them a little after it

typedef struct { int64_t now, awake, len, end; bool seen; } slept_watch;

// both clocks in ms. true: time to read the clock that stands in a sleep and to call slept_look
static inline bool slept_due(const slept_watch *w, int64_t now) { return !w->seen || now - w->now >= SLEPT_LOOK_MS; }

static inline void slept_look(slept_watch *w, int64_t now, int64_t awake)
{
	int64_t r = w->seen ? (now - w->now) - (awake - w->awake) : 0;
	if (r > 1000) { w->len = r; w->end = now; }
	w->now = now; w->awake = awake; w->seen = true;
}

// ms of the wait that were a sleep; stamp: when the packet came. 0: the packet came after the sleep, its wait is a real one
static inline int64_t slept_part(const slept_watch *w, int64_t now, int64_t stamp)
{
	int64_t late = now - stamp;
	if (!w->len || stamp >= w->end || late < w->len) return 0;
	return late - w->len < SLEPT_EDGE_MS ? late : w->len;
}
