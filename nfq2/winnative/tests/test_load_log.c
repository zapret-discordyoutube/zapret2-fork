// host test of load_log.c: when a line about the load is due
#include <stdio.h>
#include "../load_log.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
static uint64_t t = 1000;
static load_line l;
static unsigned lines, begins;

static void second(unsigned packets, long late)
{
	for (int i = 0; i < 20; i++)
	{
		load_count(packets / 20, packets / 20 * 1000, 0);
		if (i == 3) load_late(late);
		t += 50;
		enum load_say s = load_tick(t, &l);
		lines += s == LOAD_LINE;
		begins += s == LOAD_BEGIN;
	}
}
static void seconds(int n, unsigned packets) { while (n--) second(packets, 1); }

int main(void)
{
	load_tick(t, &l);
	seconds(100, 1000);
	CHECK(!lines && !begins, "a quiet computer says nothing");
	seconds(9, 8000);
	CHECK(begins == 1 && !lines, "not yet");
	seconds(1, 8000);
	CHECK(lines == 1 && l.secs == 10 && !l.over && l.sent == 80000 && l.bytes == 80000000, "after ten seconds");
	seconds(120, 8000);
	CHECK(lines == 3 && l.secs == 60, "then once a minute");
	seconds(20, 8000);
	seconds(10, 100);
	CHECK(lines == 4 && l.over && l.secs == 20, "and at the end");
	for (int i = 0; i < 5; i++) { seconds(1, 9000); seconds(8, 0); }
	CHECK(lines == 4 && begins == 6, "short bursts are not told");
	second(100, 1500);
	seconds(3, 4000);
	seconds(6, 0);
	CHECK(lines == 5 && l.bursts == 5 && l.late == 1500 && l.over && l.secs == 4, "they are counted in the next line, a late packet is a load");
	if (!fails) printf("load_log: ok\n");
	return fails != 0;
}
