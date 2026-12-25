// host test of send_lanes.c: nothing is lost, nothing is sent twice, the order inside a connection never changes
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../send_lanes.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
#define FLOWS 300
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static uint32_t last[FLOWS + 1];
static _Atomic uint64_t sent;
static uint64_t wrong, badaddr;
static _Atomic unsigned slow_us;
static pthread_t engine;
static uint64_t foreign;
static _Atomic unsigned long fail_with;

static size_t make(uint8_t *p, unsigned flow, uint32_t seq, size_t len)
{
	memset(p, 0, 32);
	p[0] = 0x45; p[2] = (uint8_t)(len >> 8); p[3] = (uint8_t)len; p[9] = 6;
	p[12] = 10; p[15] = 1; p[16] = 77; p[18] = (uint8_t)(flow >> 8); p[19] = (uint8_t)flow;
	p[20] = 0xC0; p[21] = (uint8_t)flow; p[23] = 1;
	memcpy(p + 24, &flow, 4);
	memcpy(p + 28, &seq, 4);
	return len;
}

static unsigned long record(void *h, const uint8_t *p, size_t len, const lane_addr *a, unsigned n)
{
	(void)h;
	size_t off = 0;
	if (slow_us) usleep(slow_us);
	pthread_mutex_lock(&m);
	if (!pthread_equal(pthread_self(), engine)) foreign += n;
	for (unsigned i = 0; i < n; i++)
	{
		uint32_t flow, seq;
		size_t l = (size_t)p[off + 2] << 8 | p[off + 3];
		memcpy(&flow, p + off + 24, 4);
		memcpy(&seq, p + off + 28, 4);
		if (flow > FLOWS || seq != last[flow] + 1) wrong++;
		if (flow <= FLOWS) last[flow] = seq;
		if (a[i].b[0] != ((uint64_t)flow << 32 | seq)) badaddr++;
		sent++;
		off += l;
	}
	if (off != len) wrong++;
	pthread_mutex_unlock(&m);
	return fail_with;
}

/* a driver whose sends cost the same however many threads there are, or more with every thread */
static _Atomic int inside, crowd;
static unsigned long driver(void *h, const uint8_t *p, size_t len, const lane_addr *a, unsigned n)
{
	(void)h; (void)p; (void)len; (void)a;
	int k = ++inside;
	usleep(n * 10 * (unsigned)(crowd ? k * k : 1));
	inside--;
	return 0;
}

static uint32_t next_seq[FLOWS + 1];
static uint8_t buf[300 * 1600];
static lane_addr ad[300];

static void run(unsigned n, unsigned (*pick)(unsigned i))
{
	size_t len = 0;
	for (unsigned i = 0; i < n; i++)
	{
		unsigned f = pick(i);
		uint32_t s = ++next_seq[f];
		len += make(buf + len, f, s, 40 + (size_t)(rand() % 1400));
		ad[i].b[0] = (uint64_t)f << 32 | s;
	}
	if (lanes_send(NULL, buf, len, ad, n)) { memset(buf, 0xEE, len); return; } /* the caller's buffer is free again */
	record(NULL, buf, len, ad, n);
}

static unsigned pick_mixed(unsigned i) { return rand() % 3 ? 1 + (unsigned)rand() % 4 : 5 + (i * 7 + (unsigned)rand()) % (FLOWS - 5); }
static unsigned pick_one(unsigned i) { (void)i; return 1; }
static unsigned pick_light(unsigned i) { return 10 + i; }

int main(void)
{
	uint64_t given = 0;
	lane_stats st;
	engine = pthread_self();
	srand(7);
	lanes_init(4, record);
	/* a quiet computer: no threads at all */
	for (int i = 0; i < 200; i++) { run(1, pick_mixed); given++; run(3, pick_light); given += 3; }
	lanes_stats(&st);
	CHECK(st.lanes == 0 && foreign == 0, "light traffic starts no thread");
	/* everything at once, bulks and single packets, slow and fast sends */
	for (int round = 0; round < 4; round++)
	{
		slow_us = round & 1 ? 200 : 0;
		for (int i = 0; i < (slow_us ? 600 : 20000); i++)
		{
			unsigned n = rand() % 4 ? 1 + (unsigned)rand() % 128 : 1;
			run(n, rand() % 5 ? pick_mixed : pick_one);
			given += n;
		}
	}
	CHECK(lanes_drain(5000), "drained");
	CHECK(sent == given, "all packets were sent once");
	CHECK(wrong == 0, "the order inside a connection holds");
	CHECK(badaddr == 0, "every packet has its own address");
	lanes_stats(&st);
	CHECK(st.lanes >= 1 && st.lanes <= 4 && foreign > given / 4, "heavy connections use the lanes");
	CHECK(st.moved > 0, "and move between them");
	CHECK(st.by_lanes == foreign, "counted");
	/* a fragment waits for all before it */
	slow_us = 3000;
	run(128, pick_one); given += 128;
	size_t l = make(buf, 1, ++next_seq[1], 100);
	buf[6] = 0x20;
	ad[0].b[0] = (uint64_t)1 << 32 | next_seq[1];
	CHECK(!lanes_send(NULL, buf, l, ad, 1), "a fragment of tcp is left to the engine");
	record(NULL, buf, l, ad, 1); given++;
	CHECK(wrong == 0 && sent == given, "and goes after the others");
	/* one of a datagram does not wait */
	run(128, pick_one); given += 128;
	uint64_t before = sent;
	l = make(buf, 250, ++next_seq[250], 100);
	buf[6] = 0x20; buf[9] = 17;
	ad[0].b[0] = (uint64_t)250 << 32 | next_seq[250];
	CHECK(!lanes_send(NULL, buf, l, ad, 1) && sent < before + 128, "a fragment of udp goes at once");
	record(NULL, buf, l, ad, 1); given++;
	/* a single packet of a busy connection goes to its lane, one of a free connection does not wait */
	run(128, pick_one); given += 128;
	l = make(buf, 1, ++next_seq[1], 100);
	ad[0].b[0] = (uint64_t)1 << 32 | next_seq[1];
	CHECK(lanes_send(NULL, buf, l, ad, 1), "follows its own packets"); given++;
	l = make(buf, 200, ++next_seq[200], 100);
	ad[0].b[0] = (uint64_t)200 << 32 | next_seq[200];
	CHECK(!lanes_send(NULL, buf, l, ad, 1), "another connection is sent at once");
	record(NULL, buf, l, ad, 1); given++;
	/* errors of the threads are counted; the stop sends what is left; and it starts again */
	fail_with = 5;
	run(128, pick_one); given += 128;
	lanes_stop();
	lanes_stats(&st);
	CHECK(st.errors >= 1 && st.last_error == 5 && st.lanes == 0, "errors are counted");
	CHECK(sent == given && wrong == 0, "the stop loses nothing");
	/* a driver that hangs: the drain gives up in time and the rest is not sent with a dead handle */
	fail_with = 0; slow_us = 100000;
	for (int i = 0; i < 6; i++) run(128, pick_one);
	CHECK(!lanes_drain(150), "gives up");
	slow_us = 0;
	usleep(500000);
	uint64_t after = sent;
	CHECK(lanes_drain(2000) && sent == after && after < given + 6 * 128, "the rest is thrown away");
	given = sent;
	pthread_mutex_lock(&m); last[1] = next_seq[1]; pthread_mutex_unlock(&m);
	for (int i = 0; i < 500; i++) { run(100, pick_mixed); given += 100; }
	lanes_stop();
	CHECK(sent == given && wrong == 0, "after a new start too");
	/* as many threads as are worth it, and fewer when the driver cannot take them any more */
	lanes_init(4, driver);
	for (int phase = 0; phase < 2; phase++)
	{
		crowd = phase;
		/* until it is so: how fast depends on what else this computer does */
		time_t end = time(NULL) + 40;
		for (int i = 0; time(NULL) < end; i++)
		{
			if (!(i % 50)) { lanes_stats(&st); if (phase ? st.lanes <= 2 : st.lanes == 4) break; }
			size_t len = 0;
			for (unsigned i = 0; i < 128; i++) { len += make(buf + len, 1 + i / 16, 1, 60); ad[i].b[0] = 0; }
			lanes_send(NULL, buf, len, ad, 128);
		}
		lanes_stats(&st);
		if (!phase) CHECK(st.lanes == 4, "four threads where they help");
		else CHECK(st.lanes <= 2, "fewer where they stand in each other's way");
	}
	lanes_stop();
	lanes_init(0, record);
	CHECK(!lanes_send(NULL, buf, l, ad, 1), "turned off");
	if (!fails) printf("send_lanes: ok, %llu packets, %llu by threads\n", (unsigned long long)sent, (unsigned long long)foreign);
	return fails != 0;
}
