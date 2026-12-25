/* When is the engine under load, and when is a line about it due. Pure logic (batch.c feeds it and asks Windows for the rest).
 * A line after 10 loaded seconds, then one a minute, one at the end: a download of an hour is ~60 lines. Loads shorter than
 * 3 s are only counted and told with the next line */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define LOAD_PACKETS 2000   /* packets a second, sent and copies together */
#define LOAD_LATE_MS 100    /* or a packet waited this long */
#define LOAD_FIRST_S 10
#define LOAD_EVERY_S 60
#define LOAD_CALM_S 5       /* this long without load: it is over */
#define LOAD_SHORT_S 3

typedef struct {
	unsigned secs;          /* loaded seconds since the last line */
	unsigned bursts;        /* short loads before, not told on their own */
	bool over;              /* the load has ended */
	uint64_t sent, bytes, copies;
	long late;              /* the longest a packet waited for the engine, ms */
} load_line;
enum load_say { LOAD_NOTHING, LOAD_BEGIN, LOAD_LINE };

void load_count(uint64_t sent, uint64_t bytes, uint64_t copies);
void load_late(long ms);
/* call often. LOAD_BEGIN: a load has begun (take the first sample of the processor time); LOAD_LINE: out is filled */
enum load_say load_tick(uint64_t ms, load_line *out);
