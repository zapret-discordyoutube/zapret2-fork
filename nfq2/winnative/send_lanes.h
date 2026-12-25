/* Packets go back to the network by several threads.
 *
 * One packet through WinDivert costs ~24 us, 92 % of it is the send (win10 2026-12-25), and one thread did all of it: 55 MB/s of
 * upload was the ceiling of the whole computer, and everything else waited behind it. The engine keeps one thread for reading,
 * strategies and learning (its tables and Lua are shared), only the sends are spread.
 *
 * The order of the packets of one connection never changes: a lost order looks like packet loss to TCP (several readers of one
 * handle: 58 -> 15 MB/s) and breaks strategies, whose fakes must leave before the real packet. A connection stays in its lane
 * while a packet of it is on the way there; when it moves to a freer one, that lane first waits until the old one has sent them. A connection with a few packets in the bulk
 * is sent by the engine itself, at once: a game or a new page does not queue behind a big transfer.
 * Threads start when there is work for them; a quiet computer has none.
 *
 * All functions are called by the engine's thread. Portable (pthread), tested on Linux: tests/test_send_lanes.c */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t b[10]; } lane_addr;   /* WINDIVERT_ADDRESS */
/* sends n packets that lie one after another; 0 or the error. Called from several threads */
typedef unsigned long (*lane_send_fn)(void *h, const uint8_t *pkt, size_t len, const lane_addr *a, unsigned n);

typedef struct {
	uint64_t by_lanes, by_engine;   /* packets */
	uint64_t waits;                 /* the engine waited for room in a lane */
	uint64_t moved;                 /* times a connection took another lane with packets on the way */
	uint64_t errors;                /* sends that failed */
	unsigned long last_error;
	unsigned lanes;                 /* threads in use: as many as are worth it here (send_lanes.c, tune) */
	unsigned depth;                 /* the longest queue of a lane since the last look, bulks */
} lane_stats;

/* max: threads at most, 0 turns the lanes off */
void lanes_init(unsigned max, lane_send_fn send);
/* n packets one after another, len bytes in all. false: the caller has to send them itself */
bool lanes_send(void *h, const uint8_t *pkt, size_t len, const lane_addr *a, unsigned n);
/* everything given to the lanes is sent (before the handle closes). false: not within ms, the rest is thrown away */
bool lanes_drain(unsigned ms);
/* counters since the start; depth since the last call */
void lanes_stats(lane_stats *s);
/* drain and end the threads */
void lanes_stop(void);
