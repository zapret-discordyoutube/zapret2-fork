// a slow answer of Windows about a filter: did the packets stand meanwhile
#include <stdio.h>
#include "../stood.h"

static int bad;
/* incoming packets of both rows, all the time */
static void in(stood_watch *w, int64_t from, int64_t to)
{
	for (int64_t t = from; t <= to; t += 10) { stood_in(w, false, t); stood_in(w, true, t); }
}
#define CHECK(x) do { if (!(x)) { printf("test_stood: line %d: %s\n", __LINE__, #x); bad++; } } while (0)

int main(void)
{
	stood_watch w = {0};
	int64_t t;
	// packets come all the time, none waits: 1.4 s of Windows is no stop
	for (t = 1000; t < 10000; t += 10) stood_bulk(&w, t, t + 1);
	stood_begin(&w, 10000, false);
	for (; t < 11400; t += 10) stood_bulk(&w, t, t + 50);
	CHECK(!stood_due(&w, 11400));
	in(&w, 8900, 11400);
	stood_end(&w, 11400);
	for (; t < 12100; t += 10) stood_bulk(&w, t, t + 1);
	CHECK(!stood_due(&w, 12099) && stood_due(&w, 12100));
	CHECK(stood_verdict(&w) < 100);
	// a wait before the call and one after it are not its fault
	stood_begin(&w, 20000, false);
	stood_bulk(&w, 19000, 19900);
	for (t = 20000; t <= 21500; t += 10) stood_bulk(&w, t, t);
	in(&w, 19000, 21500);
	stood_end(&w, 21500);
	stood_bulk(&w, 21600, 22100);
	CHECK(stood_verdict(&w) < 100);
	// a stand of the engine that began long before the call and ended with its first moment
	stood_begin(&w, 25000, false);
	stood_bulk(&w, 24600, 25005);
	for (t = 25010; t <= 26200; t += 10) stood_bulk(&w, t, t);
	in(&w, 23700, 26200);
	stood_end(&w, 26200);
	CHECK(stood_verdict(&w) < 100);
	// taken by the driver in the call, handled after it
	for (t = 30000; t < 31000; t += 10) stood_bulk(&w, t, t);
	stood_begin(&w, 31000, false);
	stood_bulk(&w, 31100, 31100);
	in(&w, 30500, 33000);
	stood_end(&w, 33000);
	stood_bulk(&w, 31110, 33050);
	CHECK(stood_verdict(&w) == 1940);
	// nothing was taken at all: seen by the next packet, and without one
	stood_bulk(&w, 40000, 40000);
	stood_begin(&w, 40100, false);
	in(&w, 39500, 42000);
	stood_end(&w, 42000);
	stood_bulk(&w, 42010, 42010);
	CHECK(stood_verdict(&w) == 1900);
	stood_begin(&w, 50000, false);
	stood_bulk(&w, 50100, 50100);
	in(&w, 49000, 51500);
	stood_end(&w, 51500);
	CHECK(stood_verdict(&w) == 1400);
	// a second call before the verdict: the stop of the first is not forgotten
	stood_bulk(&w, 60000, 60000);
	stood_begin(&w, 60000, false);
	in(&w, 58700, 61200);
	stood_end(&w, 61200);
	stood_bulk(&w, 61200, 61200);
	stood_begin(&w, 61300, true);
	CHECK(!stood_due(&w, 70000));
	in(&w, 58900, 61400);
	stood_end(&w, 61400);
	stood_bulk(&w, 61410, 61410);
	CHECK(stood_verdict(&w) == 1200);
	// after the verdict nothing is counted
	stood_bulk(&w, 61500, 65000);
	stood_begin(&w, 65100, false);
	stood_bulk(&w, 65100, 65100);
	in(&w, 62610, 65110);
	stood_end(&w, 65110);
	CHECK(stood_verdict(&w) < 100);
	// only the incoming packets stand, the computer goes on sending
	in(&w, 79000, 80100);
	stood_begin(&w, 80000, false);
	for (t = 80000; t <= 82400; t += 10) stood_bulk(&w, t, t);
	in(&w, 80940, 82400);
	stood_end(&w, 82400);
	CHECK(!stood_due(&w, 85399) == (w.in[1] < w.to));
	CHECK(stood_verdict(&w) == 840);
	// an upload: no copies at all, the acknowledgements come all the time
	stood_begin(&w, 90000, false);
	for (t = 90000; t <= 92000; t += 10) { stood_bulk(&w, t, t); stood_in(&w, false, t); }
	stood_end(&w, 92000);
	CHECK(!stood_due(&w, 94999) && stood_due(&w, 95000));
	CHECK(stood_verdict(&w) < 100);
	// a download: the engine holds few incoming packets, the copies come without a hole but late, after a newer live packet
	stood_begin(&w, 100000, false);
	for (t = 100000; t <= 102000; t += 10) stood_bulk(&w, t, t);
	stood_end(&w, 102000);
	stood_in(&w, false, 102100);
	CHECK(!stood_due(&w, 103000));
	for (t = 99990; t <= 102010; t += 10) stood_in(&w, true, t);
	CHECK(stood_due(&w, 103000) && stood_verdict(&w) < 100);
	if (!bad) printf("test_stood: ok\n");
	return bad != 0;
}
