// host test of load_watch.h: the seconds of a load added up
#include <stdio.h>
#include "../load_watch.h"
static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
int main(void)
{
	static watch_second r[8];
	static watch_sum o;
	watch_add(&o, r, 8, 0, 5000, 10);
	CHECK(o.n == 0, "nothing taken yet");
	for (unsigned i = 0; i < 11; i++)
		r[i % 8] = (watch_second){ .at = 1000 + i * 1000, .cpus = 8, .all = i == 9 ? 100 : 20, .full = i == 9, .core = i == 9 ? 0 : 3,
			.core_drv = i == 9 ? 97 : 5, .core_busy = i == 9 ? 100 : 30, .in = 1000, .out = 500, .segs = 1000, .again = i == 9 ? 60 : 0 };
	watch_add(&o, r, 8, 11, 11200, 2);
	CHECK(o.n == 3, "the last two seconds and the one under way");
	CHECK(o.core == 0 && o.core_drv == 97 && o.core_busy == 100 && o.full == 1, "the worst second is told");
	CHECK(o.drv_mean == 35, "drivers, mean");
	CHECK(o.all == 46 && o.in == 1000 && o.out == 500 && o.again10 == 20, "means");
	memset(&o, 0, sizeof(o));
	watch_add(&o, r, 8, 11, 11200, 1000);
	CHECK(o.n == 8, "no more than the ring keeps");
	memset(&o, 0, sizeof(o));
	watch_add(&o, r, 8, 11, 60000, 3);
	CHECK(o.n == 0, "old seconds (the thread was held) say nothing");
	CHECK(watch_full(r, 8, 0, 1000, 5000), "nothing counted yet");
	CHECK(!watch_full(r, 8, 0, 1000, 11000), "Windows never tells: as before");
	CHECK(!watch_full(r, 8, 11, 1000, 11200), "the last second is calm");
	CHECK(watch_full(r, 8, 10, 1000, 10200), "drivers took the processor");
	CHECK(watch_full(r, 8, 11, 1000, 11000 + WATCH_FRESH_MS + 1), "the counting thread is held: the processor is full");
	if (!fails) printf("load_watch: ok\n");
	return fails != 0;
}
