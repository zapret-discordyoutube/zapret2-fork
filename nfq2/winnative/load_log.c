/* see load_log.h */
#include "load_log.h"
#include <string.h>

static load_line now, sum;      /* the second under way, and what is not told yet */
static uint64_t t0;
static bool on, told;
static unsigned calm, bursts;

void load_count(uint64_t sent, uint64_t bytes, uint64_t copies)
{
	now.sent += sent;
	now.bytes += bytes;
	now.copies += copies;
}

void load_late(long ms) { if (ms > now.late) now.late = ms; }

static enum load_say tell(load_line *out, bool over)
{
	*out = sum;
	out->bursts = bursts;
	out->over = over;
	memset(&sum, 0, sizeof(sum));
	bursts = 0;
	told = true;
	return LOAD_LINE;
}

enum load_say load_tick(uint64_t ms, load_line *out)
{
	if (!t0) { t0 = ms; return LOAD_NOTHING; }
	uint64_t d = ms - t0;
	if (d < 1000) return LOAD_NOTHING;
	load_line w = now;
	memset(&now, 0, sizeof(now));
	t0 = ms;
	bool loaded = (w.sent + w.copies) * 1000 / d >= LOAD_PACKETS || w.late >= LOAD_LATE_MS;
	if (loaded)
	{
		bool begins = !on;
		on = true;
		calm = 0;
		sum.secs += (unsigned)((d + 500) / 1000);
		sum.sent += w.sent; sum.bytes += w.bytes; sum.copies += w.copies;
		if (w.late > sum.late) sum.late = w.late;
		if (begins) { told = false; return LOAD_BEGIN; }
		if (sum.secs >= (told ? LOAD_EVERY_S : LOAD_FIRST_S)) return tell(out, false);
		return LOAD_NOTHING;
	}
	if (!on) return LOAD_NOTHING;
	calm += (unsigned)(d / 1000);
	if (calm < LOAD_CALM_S) return LOAD_NOTHING;
	on = false;
	if (sum.secs >= LOAD_SHORT_S || (told && sum.secs)) return tell(out, true);
	if (sum.secs) bursts++;
	memset(&sum, 0, sizeof(sum));
	return LOAD_NOTHING;
}
