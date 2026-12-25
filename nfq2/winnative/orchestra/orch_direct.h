/* Traffic that needs no engine goes past it while it is heavy. Pure logic, no Windows (exempt.c does the filters).
 *
 * One packet through WinDivert costs ~24 us whatever the program does with it, one thread: 58 MB/s of upload is the ceiling
 * on a fast PC, and everything else waits behind such a transfer (measured 2026-12-25). A connection opened without a bypass
 * and working needs nothing more from the engine, so its address is taken away from WinDivert for the time of the transfer.
 *
 * An address is no site: users' logs (1098 runs, 2026-12-25) have ~580 connections of sites that needed a bypass on an address
 * another site, or the same one earlier, had opened without it. So nothing is remembered as "good": the address leaves only
 * while a heavy transfer runs on it, and comes back at once when any program opens a new connection to it (Windows reports the
 * connection before its first packet), so the engine sees every new connection from the server's first answer on. It also
 * comes back every ORCH_DIRECT_TTL_MS to be looked at again */
#pragma once
#include <stdbool.h>
#include <stdint.h>

/* packets per second by address */
#define ORCH_HEAT_SLOTS 1024
typedef struct { struct { uint8_t ip[16]; uint32_t t, n; uint8_t used, hot; } s[ORCH_HEAT_SLOTS]; } orch_heat;
/* one packet of ip. When a second of it is over and it had limit packets: how many such seconds in a row (1..255), *rate is
 * packets per second. Else 0 */
int orch_heat_add(orch_heat *h, const uint8_t ip[16], uint32_t ms, unsigned limit, unsigned *rate);

/* addresses and when something was seen on them last */
#define ORCH_BOOK_SLOTS 512
typedef struct { struct { uint8_t ip[16]; double t; } s[ORCH_BOOK_SLOTS]; } orch_book;
void orch_book_note(orch_book *b, const uint8_t ip[16], double now);
bool orch_book_has(const orch_book *b, const uint8_t ip[16], double now, double within);

/* what an address has shown since the engine started. It may leave only when nobody has needed a bypass there and the last
 * ORCH_PROOF_WINS verdicts on it were all successes without one (owner 2026-12-25: strict rules. In the logs of 1098 runs
 * that would have hurt 7 connections, a single success instead of three about 580) */
#define ORCH_PROOF_SLOTS 2048
#define ORCH_PROOF_WINS 3
typedef struct { struct { uint8_t ip[16]; uint32_t t; uint8_t used, wins, needs; } s[ORCH_PROOF_SLOTS]; uint32_t clock; } orch_proof;
void orch_proof_win(orch_proof *p, const uint8_t ip[16]);    /* a success without a bypass */
void orch_proof_lose(orch_proof *p, const uint8_t ip[16]);   /* a failure, with a bypass or without */
void orch_proof_needs(orch_proof *p, const uint8_t ip[16]);  /* a bypass was chosen there */
bool orch_proof_ok(const orch_proof *p, const uint8_t ip[16]);

/* the addresses that go past the engine. The caller locks */
#define ORCH_DIRECT_MAX 64
#define ORCH_DIRECT_TTL_MS 120000   /* below the 300 s after which the engine forgets a silent connection */
#define ORCH_DIRECT_CALM_MS 1500    /* a new connection was opened: its first packets come first */
#define ORCH_DIRECT_CONNECTS 256
#define ORCH_DIRECT_PAUSE_MS 60000  /* Windows refused the filter: not again for a while */
enum orch_direct_state { ORCH_DIRECT_FREE = 0, ORCH_DIRECT_ADD, ORCH_DIRECT_ADDING, ORCH_DIRECT_ON, ORCH_DIRECT_LIFT, ORCH_DIRECT_LIFTING };
typedef struct {
	struct { uint8_t ip[16]; uint8_t state, why; bool lift; uint64_t since; uint64_t id[2]; } s[ORCH_DIRECT_MAX];
	struct { uint8_t ip[16]; uint64_t t; } c[ORCH_DIRECT_CONNECTS]; /* new connections lately */
	int next_c;
	uint64_t pause_until;
} orch_direct;
/* why an address came back */
enum orch_direct_why { ORCH_DIRECT_BY_CONNECT = 1, ORCH_DIRECT_BY_TIME, ORCH_DIRECT_BY_OTHERS };
/* ask for an address. false: a connection to it was opened a moment ago, it is there already, no room, or a pause */
bool orch_direct_ask(orch_direct *d, const uint8_t ip[16], uint64_t ms);
/* a program opens a connection to ip. true: the address has to come back now */
bool orch_direct_connect(orch_direct *d, const uint8_t ip[16], uint64_t ms);
/* the next work for the filters: the index with state ADDING or LIFTING, -1 none. Report it with orch_direct_done */
int orch_direct_work(orch_direct *d, uint64_t ms);
void orch_direct_done(orch_direct *d, int i, bool ok, uint64_t ms);
/* all of them come back */
void orch_direct_lift_all(orch_direct *d);
int orch_direct_count(const orch_direct *d);
