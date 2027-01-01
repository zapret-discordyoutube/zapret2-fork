// host test of orchestra/orch_direct.c: which addresses go past the engine and when they come back
#include <stdio.h>
#include <string.h>
#include "../orchestra/orch_direct.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
static void ip(uint8_t a[16], unsigned v) { memset(a, 0, 16); a[10] = a[11] = 0xFF; a[12] = 77; a[13] = (uint8_t)(v >> 16); a[14] = (uint8_t)(v >> 8); a[15] = (uint8_t)v; }

static void test_heat(void)
{
	static orch_heat h;
	uint8_t a[16], b[16];
	unsigned rate = 0;
	int hot = 0, best = 0;
	ip(a, 1); ip(b, 2);
	for (uint32_t t = 0; t < 3500; t++) { hot = orch_heat_add(&h, a, t, 400, &rate); if (hot > best) best = hot; }
	CHECK(best == 3 && rate >= 900 && rate <= 1100, "1000 packets a second for 3 seconds");
	best = 0;
	for (uint32_t t = 0; t < 5000; t += 10) { hot = orch_heat_add(&h, b, t, 400, &rate); if (hot > best) best = hot; }
	CHECK(best == 0, "100 packets a second are not heavy");
	/* a burst, silence, one packet: the packets are spread over the silence */
	best = 0;
	for (int i = 0; i < 900; i++) orch_heat_add(&h, b, 10000, 400, &rate);
	best = orch_heat_add(&h, b, 40000, 400, &rate);
	CHECK(best == 0, "a burst and a long silence are not heavy");
}

static void test_burst(void)
{
	static orch_heat h;
	uint8_t a[16];
	unsigned rate;
	int first = -1, times = 0;
	ip(a, 5);
	/* 500 Mbit/s: 43 packets a millisecond */
	for (int n = 0; n < 6000; n++) { orch_heat_add(&h, a, 1000 + n / 43, 1500, &rate); if (orch_heat_burst(&h, a, 1000 + n / 43)) { times++; if (first < 0) first = n / 43; } }
	CHECK(first >= 30 && first <= 40 && times >= 3, "seen after 40 ms, and again while it goes on");
	/* a page: 700 packets at once, then nothing */
	times = 0;
	for (int k = 0; k < 10; k++) for (int n = 0; n < 700; n++) { orch_heat_add(&h, a, 10000 + k * 400 + n / 43, 1500, &rate); times += orch_heat_burst(&h, a, 10000 + k * 400 + n / 43); }
	CHECK(times == 0, "pages of 1 MB are no transfer");
	/* 40 Mbit/s: 3400 a second */
	times = 0;
	for (int n = 0; n < 10000; n++) { orch_heat_add(&h, a, 20000 + n * 10 / 34, 1500, &rate); times += orch_heat_burst(&h, a, 20000 + n * 10 / 34); }
	CHECK(times == 0, "the slow way finds this one");
}

static void test_book(void)
{
	static orch_book b;
	uint8_t a[16];
	ip(a, 7);
	CHECK(!orch_book_has(&b, a, 100, 60), "unknown address");
	orch_book_note(&b, a, 100);
	CHECK(orch_book_has(&b, a, 150, 60) && !orch_book_has(&b, a, 161, 60), "known for a minute");
	for (unsigned i = 0; i < 20000; i++) { uint8_t x[16]; ip(x, 1000 + i); orch_book_note(&b, x, 200 + i); }
	ip(a, 1000 + 19999);
	CHECK(orch_book_has(&b, a, 20200, 60), "the newest stays in a full book");
}

static int step(orch_direct *d, uint64_t ms, bool ok) { int i = orch_direct_work(d, ms); if (i >= 0) orch_direct_done(d, i, ok, ms); return i; }

static void test_direct(void)
{
	static orch_direct d;
	uint8_t a[16], b[16];
	ip(a, 1); ip(b, 2);
	/* a new connection was opened a moment ago: its first packets belong to the engine */
	orch_direct_connect(&d, a, 1000);
	CHECK(!orch_direct_ask(&d, a, false, 1000 + ORCH_DIRECT_CALM_MS - 1), "too early after a new connection");
	CHECK(orch_direct_ask(&d, b, false, 1100), "another address is not held");
	d.slow = true;
	CHECK(!orch_direct_ask(&d, a, false, 1000 + ORCH_DIRECT_CALM_MS), "Windows is slow here: a new connection holds it for longer");
	d.slow = false;
	CHECK(orch_direct_ask(&d, a, false, 1000 + ORCH_DIRECT_CALM_MS), "asked");
	CHECK(!orch_direct_ask(&d, a, false, 9000), "asked once");
	CHECK(step(&d, 3000, true) >= 0 && step(&d, 3000, true) >= 0 && step(&d, 3000, true) < 0, "two filters to add");
	CHECK(orch_direct_count(&d) == 2, "both are out");
	/* a new connection brings the address back, the other one stays */
	CHECK(orch_direct_connect(&d, a, 5000), "comes back");
	CHECK(!orch_direct_connect(&d, a, 5001), "said once");
	int i = orch_direct_work(&d, 5002);
	CHECK(i >= 0 && d.s[i].state == ORCH_DIRECT_LIFTING && !memcmp(d.s[i].ip, a, 16), "its filter goes");
	orch_direct_done(&d, i, false, 5003);
	CHECK(orch_direct_count(&d) == 2 && step(&d, 5004, true) == i, "a filter that did not go is tried again");
	CHECK(orch_direct_count(&d) == 1, "only the other is out");
	/* looked at again after a while, whatever happens */
	CHECK(step(&d, 3000 + ORCH_DIRECT_TTL_MS - 1, true) < 0, "not yet");
	CHECK(step(&d, 3000 + ORCH_DIRECT_TTL_MS, true) >= 0 && orch_direct_count(&d) == 0, "comes back by itself");
	/* a new connection while Windows adds the filter: the filter goes at once, never ON */
	CHECK(orch_direct_ask(&d, b, false, 200000), "asked again");
	i = orch_direct_work(&d, 200000);
	CHECK(orch_direct_connect(&d, b, 200001), "the worker is told");
	orch_direct_done(&d, i, true, 200002);
	CHECK(d.s[i].state == ORCH_DIRECT_LIFT && step(&d, 200003, true) == i && !orch_direct_count(&d), "added and taken away");
	/* a new connection before Windows was asked: nothing to undo */
	CHECK(orch_direct_ask(&d, a, false, 300000) && !orch_direct_connect(&d, a, 300001) && orch_direct_work(&d, 300002) < 0, "not even added");
	/* Windows refuses: a pause */
	CHECK(orch_direct_ask(&d, a, false, 400000), "asked");
	step(&d, 400000, false);
	CHECK(!orch_direct_count(&d) && !orch_direct_ask(&d, b, false, 400001) && orch_direct_ask(&d, b, false, 400000 + ORCH_DIRECT_PAUSE_MS), "pause after a refusal");
	/* the way back goes before new ones */
	step(&d, 500000, true);
	orch_direct_ask(&d, a, false, 500001);
	orch_direct_connect(&d, b, 500002);
	i = orch_direct_work(&d, 500003);
	CHECK(i >= 0 && d.s[i].state == ORCH_DIRECT_LIFTING, "the way back first");
	orch_direct_done(&d, i, true, 500003);
	step(&d, 500004, true);
	/* a full table refuses, all of them come back together */
	for (unsigned k = 0; k < ORCH_DIRECT_MAX + 5; k++) { uint8_t x[16]; ip(x, 100 + k); orch_direct_ask(&d, x, false, 500005); }
	CHECK(orch_direct_count(&d) == ORCH_DIRECT_MAX, "no more than the table holds");
	while (step(&d, 500006, true) >= 0) ;
	orch_direct_lift_all(&d);
	while (step(&d, 500007, true) >= 0) ;
	CHECK(orch_direct_count(&d) == 0, "all came back");
	/* a program that opens hundreds of connections to one server does not hide the connection of another */
	orch_direct_connect(&d, a, 600000);
	for (int k = 0; k < 1000; k++) orch_direct_connect(&d, b, 600001);
	CHECK(!orch_direct_ask(&d, a, false, 600100), "one entry per address");
}

static orch_proof proof;
static void test_proof(void)
{
	uint8_t a[16], b[16], c[16];
	ip(a, 1); ip(b, 2);
	CHECK(!orch_proof_ok(&proof, a), "an unknown address stays");
	orch_proof_win(&proof, a); orch_proof_win(&proof, a);
	CHECK(!orch_proof_ok(&proof, a), "two successes are not enough");
	orch_proof_win(&proof, a);
	CHECK(orch_proof_ok(&proof, a), "three in a row");
	CHECK(!orch_proof_ok(&proof, b), "the neighbour is no proof");
	orch_proof_lose(&proof, a);
	CHECK(!orch_proof_ok(&proof, a), "a failure starts the count anew");
	orch_proof_win(&proof, a); orch_proof_win(&proof, a);
	CHECK(!orch_proof_ok(&proof, a), "two after a failure");
	orch_proof_win(&proof, a);
	CHECK(orch_proof_ok(&proof, a), "three after a failure");
	orch_proof_needs(&proof, a);
	for (int i = 0; i < 20; i++) orch_proof_win(&proof, a);
	CHECK(!orch_proof_ok(&proof, a), "a bypass was needed once: never again");
	/* many other addresses: the ones that need a bypass are forgotten last */
	for (unsigned i = 0; i < 20000; i++) { ip(c, 100 + i * 419); orch_proof_win(&proof, c); }
	for (int i = 0; i < 5; i++) orch_proof_win(&proof, a);
	CHECK(!orch_proof_ok(&proof, a), "still known after 20000 other addresses");
	CHECK(orch_proof_needed(&proof, a) && !orch_proof_needed(&proof, c), "a bypass was needed there, not here");
	ip(c, 9999991);
	for (int i = 0; i < 3; i++) orch_proof_win(&proof, c);
	CHECK(orch_proof_ok(&proof, c), "a full table still learns");
}

/* the incoming half of an address (a download from a site that needs a bypass) */
static void test_half(void)
{
	static orch_direct d;
	uint8_t a[16];
	ip(a, 1);
	CHECK(orch_direct_ask(&d, a, true, 1000), "the incoming half");
	int i = orch_direct_work(&d, 1001);
	CHECK(i >= 0 && d.s[i].in_only, "the filter is asked for incoming packets only");
	orch_direct_done(&d, i, true, 1001);
	CHECK(!orch_direct_ask(&d, a, true, 2000) && orch_direct_work(&d, 2000) < 0, "it is there already");
	CHECK(!orch_direct_ask(&d, a, false, 3000), "all of it: the half has to come back first");
	i = orch_direct_work(&d, 3001);
	CHECK(i >= 0 && d.s[i].state == ORCH_DIRECT_LIFTING, "the half comes back");
	orch_direct_done(&d, i, true, 3001);
	CHECK(orch_direct_ask(&d, a, false, 4000), "then all of it");
	i = orch_direct_work(&d, 4001);
	CHECK(i >= 0 && !d.s[i].in_only, "both directions");
	orch_direct_done(&d, i, true, 4001);
	CHECK(!orch_direct_ask(&d, a, true, 5000) && orch_direct_work(&d, 5000) < 0, "all of it is not made a half");
	CHECK(orch_direct_connect(&d, a, 6000), "a new connection brings it back");
	/* Windows is slow to bring it back: what the new connection got meanwhile was not seen */
	CHECK(orch_direct_blind(&d, a, 10, 8000), "still away");
	i = orch_direct_work(&d, 8000);
	orch_direct_done(&d, i, true, 9000);
	CHECK(orch_direct_blind(&d, a, 3000, 12000), "opened before the address came back");
	CHECK(!orch_direct_blind(&d, a, 2999, 12000), "opened after it");
	ip(a, 2);
	CHECK(!orch_direct_blind(&d, a, 100000, 12000), "another address was never away");
	orch_direct_pause(&d, 20000);
	CHECK(!orch_direct_ask(&d, a, true, 20001) && orch_direct_ask(&d, a, true, 20000 + ORCH_DIRECT_PAUSE_MS), "a pause after a slow filter");
}

static void test_all_but(void)
{
	uint8_t v4[4][16] = { {8,8,8,8}, {1,1,1,1}, {8,8,8,8}, {1,1,1,2} }, ends[2][16] = { {255,255,255,255}, {0,0,0,0} }, v6[1][16];
	orch_range r[5];
	static const uint8_t lo0[4] = {0,0,0,0}, hi0[4] = {1,1,1,0}, lo1[4] = {1,1,1,3}, hi1[4] = {8,8,8,7}, lo2[4] = {8,8,8,9}, hi2[4] = {255,255,255,255};
	CHECK(orch_all_but(v4, 4, 4, r) == 3, "three ranges around neighbours and a double");
	CHECK(!memcmp(r[0].lo, lo0, 4) && !memcmp(r[0].hi, hi0, 4) && !memcmp(r[1].lo, lo1, 4) && !memcmp(r[1].hi, hi1, 4) && !memcmp(r[2].lo, lo2, 4) && !memcmp(r[2].hi, hi2, 4), "their ends");
	CHECK(orch_all_but(ends, 2, 4, r) == 1 && r[0].lo[3] == 1 && r[0].hi[3] == 254 && r[0].hi[0] == 255, "the first and the last address");
	CHECK(orch_all_but(ends, 0, 4, r) == 1 && !memcmp(r[0].lo, lo0, 4) && !memcmp(r[0].hi, hi2, 4), "nothing to leave out");
	memset(v6[0], 0, 16); v6[0][0] = 0x20; v6[0][1] = 1;
	CHECK(orch_all_but(v6, 1, 16, r) == 2 && r[0].hi[1] == 0 && r[0].hi[15] == 0xFF && r[1].lo[1] == 1 && r[1].lo[15] == 1, "IPv6: a borrow through all bytes");
}

int main(void)
{
	test_all_but();
	test_half();
	test_proof();
	test_heat();
	test_burst();
	test_book();
	test_direct();
	if (!fails) printf("orch_direct: ok\n");
	return fails != 0;
}
