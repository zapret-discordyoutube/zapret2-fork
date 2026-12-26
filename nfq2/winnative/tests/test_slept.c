// a sleep of the computer is no delay of the engine
#include <stdio.h>
#include "../slept.h"

static int bad;
#define CHECK(x) do { if (!(x)) { printf("test_slept: line %d: %s\n", __LINE__, #x); bad++; } } while (0)

int main(void)
{
	slept_watch w = {0};
	CHECK(slept_due(&w, 5000));
	slept_look(&w, 5000, 1000);
	CHECK(!slept_due(&w, 5999) && slept_due(&w, 6000));
	slept_look(&w, 6000, 2000);
	CHECK(slept_part(&w, 6000, 5000) == 0); // awake: a wait of a second is a real one
	// asleep from 7000 to 48000 (41 s), a packet of 6500, seen at 48500: half a second on each side of the sleep is not a wait either
	slept_look(&w, 48500, 3500);
	CHECK(w.len == 41000);
	CHECK(slept_part(&w, 48500, 6500) == 42000);
	CHECK(slept_part(&w, 48600, 6600) == 42000); // the next bulk, the clocks were not read again
	slept_look(&w, 49600, 4600);
	CHECK(slept_part(&w, 49600, 6700) == 42900); // a copy handed over a second later
	CHECK(slept_part(&w, 49600, 48400) == 0); // came after the sleep and before it was noticed: a real wait
	CHECK(slept_part(&w, 60000, 49000) == 0); // came after the sleep, waited 11 s: a real one
	CHECK(slept_part(&w, 60000, 6500) == 41000); // 12.5 s more than the sleep: the rest is a real wait
	// a stand of the engine without a sleep: both clocks go on
	slept_look(&w, 90000, 45000);
	CHECK(slept_part(&w, 90000, 60000) == 0);
	if (!bad) printf("test_slept: ok\n");
	return bad != 0;
}
