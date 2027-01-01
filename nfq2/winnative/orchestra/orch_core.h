/* Native orchestrator of winws2 : choice, learning and locks. Pure logic, no Lua, no Windows.
 *
 * A pool is the list of strategies of one orchestra profile (key tls, http, quic ...).
 * Every host (site name cut to its registrable part, or an ip subnet for udp) keeps decayed
 * success/failure counts per strategy; the pool keeps the same counts over all hosts
 * ("how this strategy does against the DPI of this network"). A new connection gets a
 * strategy by Thompson sampling: each candidate draws a number from
 * Beta(host_ok + prior_ok, host_fail + prior_fail), the prior coming from the pool counts or,
 * without them, from the tier of the strategy (recommended > stable > stock > experimental).
 * A host that keeps succeeding with one strategy is locked to it; a lock that keeps failing
 * is dropped. Many locks failing at once means the DPI changed: they are all dropped and the
 * pool counts are mostly forgotten.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ORCH_ID_MAX 96
#define ORCH_HOST_MAX 256

enum orch_tier { ORCH_TIER_RECOMMENDED = 0, ORCH_TIER_STABLE, ORCH_TIER_STOCK, ORCH_TIER_EXPERIMENTAL, ORCH_TIER_COUNT };

enum orch_event_kind {
	ORCH_EV_CHOOSE,        /* strategy picked for a new connection (not locked) */
	ORCH_EV_SUCCESS,
	ORCH_EV_FAIL,
	ORCH_EV_LOCK,
	ORCH_EV_UNLOCK,        /* lock dropped after consecutive fails */
	ORCH_EV_DPI_CHANGED,   /* many locks failed at once */
	ORCH_EV_RESET,         /* host forgotten by a command */
	ORCH_EV_FASTER,        /* the lock moved to a faster strategy (from: the old lock, n: how much faster, %) */
	ORCH_EV_SERVER,        /* one server of the site does not open while others do: it gets a search of its own (from: the
	                        * server, n: failures in a row there; see orch_server) */
	ORCH_EV_LATE,          /* a failure taken back: the server answered after the verdict (orch_report_late) */
	ORCH_EV_RELOCK,        /* a lock dropped a moment ago is back (n 1: the server answered after all, 0: the line stood) */
	ORCH_EV_PART           /* a part of a site with servers of its own is learned apart from now on (host: the part, from: the
	                        * site, n 1: a stream cut by volume was the proof, 0: failures; see orch_part) */
};

typedef struct {
	enum orch_event_kind kind;
	const char *pool;      /* pool key */
	const char *host;      /* NULL for pool wide events */
	const char *strategy;  /* strategy id or NULL */
	double ok, fail;       /* host counts of that strategy after the event (decayed) */
	int n;                 /* LOCK: tests, UNLOCK: fails in a row, DPI_CHANGED: locks dropped */
	const char *from;      /* FASTER: the old lock; CHOOSE of a probe: the lock it may beat */
	double ms_old, ms_new;   /* FASTER / probe CHOOSE: first answer time here, ms (0 unknown) */
	double kbs_old, kbs_new; /* FASTER: download speed here, KB/s (0 unknown) */
} orch_event;

typedef void (*orch_event_cb)(void *ud, const orch_event *ev);

typedef struct {
	double half_life_s;        /* counts lose half of their weight in this time. default 7 days */
	int lock_successes;        /* successes in a row with one strategy -> lock. default 3 */
	int lock_tests;            /* or at least this many tests ... default 5 */
	double lock_rate;          /* ... with this success rate. default 0.6 */
	int unlock_fails;          /* fails in a row of the locked strategy -> unlock. default 3 */
	double prior_weight;       /* how many tests the pool knowledge is worth for a host. default 3 */
	double explore;            /* share of choices made by a Thompson draw instead of the best expected rate. default 0.05 */
	int dpi_change_locks;      /* this many different locks failing ... default 5 */
	double dpi_change_window_s;/* ... within this time -> DPI changed. default 60 */
	double dpi_change_keep;    /* pool counts are multiplied by this on DPI change. default 0.25 */
} orch_config;

typedef struct orch_pool orch_pool;

void orch_config_default(orch_config *cfg);

orch_pool *orch_pool_create(const char *key, const orch_config *cfg, uint64_t seed);
void orch_pool_destroy(orch_pool *p);
void orch_pool_set_event_cb(orch_pool *p, orch_event_cb cb, void *ud);
const char *orch_pool_key(const orch_pool *p);

/* strategies are added once, in catalog order. returns the index or -1 (duplicate id, no memory) */
int orch_strategy_add(orch_pool *p, const char *id, enum orch_tier tier);
/* how heavy a strategy is (extra packets and calls per connection, from its instances): of near equal ones the lighter
 * goes first (ORCH_WHY_LIGHTER). 0 = nothing extra (pass) or not known */
void orch_strategy_set_cost(orch_pool *p, int idx, int cost);
int orch_strategy_cost(const orch_pool *p, int idx);
/* the strategy only cuts the real request and sends no fakes: first choice on a site whose server takes fakes for real
 * requests (ORCH_PROOF_FAKE) */
void orch_strategy_set_plain(orch_pool *p, int idx, bool plain);
bool orch_host_fakes_reach(orch_pool *p, const char *host);
int orch_strategy_count(const orch_pool *p);
int orch_strategy_find(const orch_pool *p, const char *id);
const char *orch_strategy_id(const orch_pool *p, int idx);
/* this strategy is never chosen for this host or its subdomains (the "pass" strategy for sites that are surely blocked) */
bool orch_exclude_add(orch_pool *p, const char *host_suffix, const char *strategy_id);

/* strategy for a new connection of the host. -1 only if the pool is empty or everything is excluded */
int orch_choose(orch_pool *p, const char *host, double now);
/* the same, for a named site whose server address is in the network net ("92.123.0.0/16", "2a02:26f0::/32"):
 * what worked or failed for other sites on that network goes into the choice (orch_note_net) */
int orch_choose_net(orch_pool *p, const char *host, const char *net, double now);
/* the same for a server on a Russian service's network: a new site tries "pass" (no bypass) first, one connection at a time */
int orch_choose_home(orch_pool *p, const char *host, const char *net, double now);
/* shared hints of the report server (ZapretGUI auto reports, owner 2026-12-21): hint[i] is the rank of strategy i for
 * this connection from what worked for other people on the same provider (0 none, 1..5, 5 the best; the engine builds
 * it from the site, its server subnet and the protocol). Used only while nothing works here yet: this computer's own
 * experience, a lock and the Russian-network rule always win. hint may be NULL (the same as orch_choose_net/home) */
/* One name, thousands of servers: googlevideo.com is one site for the orchestra, and the provider closes its servers one by
 * one (users' logs 2026-12-22: after a failure another strategy opens the same server in 8 % of the tries, after a success the
 * same one opens it again in 77 %; the site as a whole looked "known", so the shared hints were not asked, and the failures of
 * one closed server spoiled the good strategies for all the others). server: the subnet of the server the next choice or
 * verdict is about ("173.194.165.0/24", "" none), told before each of them. When a server fails twice in a row while another
 * one of the site worked in the last half an hour, it gets a memory of its own: the hints and what worked there decide, and
 * its failures no longer count against the site. This run only, never saved */
void orch_server(orch_pool *p, const char *server);
/* the last failure reported counted only for its server */
bool orch_server_held(const orch_pool *p);
/* before the choice: the shared hints say that this server opens with other strategies than the rest of its site */
void orch_server_hard(orch_pool *p, bool hard);
/* inside the unlock event: the successes the strategy had, and the failures on new servers that were not counted before it */
void orch_unlock_facts(const orch_pool *p, int *ok, int *held);
/* the server the last orch_server() named has a memory of its own */
bool orch_server_apart(orch_pool *p, const char *host);
/* One site, two clouds: silverpalace.elementagames.com is a page on 43.169.37.106, its pictures and scripts come from
 * s.elementagames.com, which is CloudFront, and the provider cuts CloudFront by volume and nothing else (owner 2026-12-22,
 * «некоторые сайты не грузят»). Both were learned as elementagames.com: what carried the page counted as "worked here" for the
 * pictures, got the lock and was cut at 28 KB again and again, and a new page load started the circle once more. So a full name
 * on a network of its own gets a memory of its own, kept on disk like any site, once there is a proof that the two differ:
 *  - its stream is cut by volume while another name of the site on another network carried a big answer;
 *  - the strategy that works for the other name there breaks here;
 *  - or three failures in a row here of what works there (always three when this name carried big answers with it itself).
 * orch_part: the name to learn this connection under, NULL when it is the site itself. orch_part_ok: a success of full on the
 * network net. orch_part_fail: called before a failure is reported; true: the part was just made, the failure is its own */
const char *orch_part(orch_pool *p, const char *site, const char *full);
void orch_part_ok(orch_pool *p, const char *site, const char *full, const char *net, int idx, bool big, double now);
bool orch_part_fail(orch_pool *p, const char *site, const char *full, const char *net, int idx, int proof, double now);
#define ORCH_PART_FAILS 3
#define ORCH_PARTS_MAX 8
/* this strategy carried an answer past the volume cut on this server network: goes first on other sites cut there */
void orch_note_net_big(orch_pool *p, const char *net, int idx, bool big);
/* a video server under its second name: rr5---sn-u15hn5-58.c.youtube.com (the first one is googlevideo.com) */
bool orch_is_youtube_video(const char *host);
/* a TLS alert as the first answer, to a strategy that has opened this site many times: the server itself refuses (doh.sb in a
 * user's log 2026-12-22 answered so to "pass", to a foreign name and to 50 strategies; the lock with 3776 successes was gone
 * in a second). Such a failure counts once a minute, so only a refusal that lasts takes the lock away. False: not counted */
bool orch_alert_counts(orch_pool *p, const char *host, int idx, double now);
/* the browser refuses the server's answer (a fatal alert inside the handshake) on a connection with no bypass: no fake can be
 * to blame, usually the browser does not trust the certificate of the site (cdn.tbank.ru, 2026-12-23: signed by the Russian
 * Trusted CA; 50 strategies in three minutes were called broken). For an hour such refusals say nothing about the other
 * strategies. ORCH_BREF_TRIES of them an hour still count: the certificate may be a stub of the provider, and a strategy
 * that gets past it exists. After ORCH_BREF_ASK of them one connection goes without bypass to find out (ORCH_WHY_REFUSED),
 * and once it is known all of them do. Any success on the site ends it */
void orch_browser_refused(orch_pool *p, const char *host, double now);
/* the same, but without bypass the filter cuts the connection, so the browser never gets to refuse there: zws1.web.telegram.org
 * led by the hosts file to 149.154.167.220, whose certificate is for *.telegram.org (reports 2026-12-26: five people, 3724
 * "broken strategies" in a day, and the choice of the whole telegram.org was spoilt with them). The name is what the browser
 * asked for, not the site. True: the server's whole answer came and was refused with ORCH_NAME_TRIES different strategies that
 * send no fake (a fake that reached the server makes the browser refuse in the same way), so none is to blame; it is so for
 * ORCH_NAME_S, then the name is tried again. A success of the name ends it (orch_name_opened) */
bool orch_name_refused(orch_pool *p, const char *name, int idx, double now);
void orch_name_opened(orch_pool *p, const char *name);
bool orch_browser_refusal_counts(orch_pool *p, const char *host, double now);
/* is a request sent again a drop? Windows resends the end of a request as a probe after about two round trips, 10-50 ms on a
 * near server; only a resend by the timer (300 ms and later) means that the packets are gone. Two probes gave "no answer" to
 * twenty live Russian sites 0.0-0.1 s after their hello (user log ZAP-1995 2026-12-22), the answer came at 0.1 s */
bool orch_resent_is_drop(int resent, int limit, uint64_t ms_since_request, bool spare);
/* how long a request to a video server may wait for its answer before that is a failure, ms. YouTube holds a request on
 * purpose (a live stream until the next piece exists; 9 s was common), and Windows sends a request again when it did not
 * reach the server. So a request that was never resent gets HELD with any strategy: the server has it. One resend is still
 * HELD for a strategy that has proven itself here; all others QUIET. A packet log of a user (ZAP-0488 2026-12-22, right after
 * the learning was cleared): 13 of 13 such "stalled" connections had the whole request acknowledged and the answer came after
 * the engine had closed them; seven working strategies were thrown away so, the first one 8 s after YouTube was opened, and
 * the search went on for 80 s more. Automatic reports 2026-12-18..22: of the "stalled" verdicts of proven strategies on googlevideo.com half and more
 * were taken back (22.0.1.73: 1486 of 1590), and since 2026-12-21 the engine had reset those live connections after 4 s */
#define ORCH_ASK_QUIET_MS 4000
#define ORCH_ASK_HELD_MS 20000
/* any other site: only a request that was never resent and only a strategy that has proven itself there. Automatic reports of
 * 2026-12-23..24: of such "stalled" verdicts 332 of 417 were taken back, the server did answer (discord.com asks every five
 * minutes and is answered after 9.8 s); of the verdicts on a strategy with nothing proven only 64 of 378 */
/* a program that is no browser: a request that was never resent gets HELD with any strategy too. An answer of a language model begins
 * after 5-60 s, and the program is told of a closed connection (users of opencode and codex, 31.12.2026, "ECONNRESET": a request of
 * 13 KB was received by the server, 4.7 s later the engine had closed it and thrown the working strategy away, again and again) */
int orch_ask_patience(double ok, double fail, int resent, bool video, bool browser);
/* a browser opens a connection that was closed under it again, without a word. Any other program reports an error, and a request
 * that is not repeated is lost. An unknown name is no browser */
bool orch_app_browser(const char *app);
/* a dead connection is closed for the program after this much silence, 0: never. cut: the answer stopped inside a TLS record, else
 * the request has no answer. Reports of 26-31.12.2026: after a close for silence the next connection of a program worked in 11 % of
 * 298 cases; of the streams of programs that went on by themselves 9 of 10 did so within 15 s */
unsigned orch_close_after_ms(bool browser, bool cut);
#define ORCH_CLOSE_PROGRAM_MS 15000
/* is the site slow, or is its answer lost on the way? A late answer alone says neither (owner 2026-12-25: "are you sure that
 * it is the site and not TSPU?"). So a server that is silent for ORCH_ASK_FIRST_MS is asked: the last byte of the request is
 * sent once more. The server has it, throws it away and answers at once with an empty packet (RFC 9293 3.10.7.4) that holds two
 * numbers: how much it has received and how much it has sent. 40 of 40 public servers answered so on 2026-12-25, 37 of them
 * with a D-SACK block, by which the driver tells the answer from the empty packets of every upload (split.c); Meta's servers
 * leave the block out, so an answer that was not seen proves nothing */
#define ORCH_ASK_FIRST_MS 1500
#define ORCH_ASK_AGAIN_MS 1000   /* no answer yet */
#define ORCH_ASK_KEEP_MS 5000    /* it answered, or two questions got nothing */
#define ORCH_ASK_FRESH_MS 7000   /* the last answer still counts */
#define ORCH_ASK_GIVE_UP_MS 60000 /* the server still thinks: no verdict (oculus.com holds a request for exactly 60 s) */
enum { ORCH_SAID_NOTHING = 0,
	ORCH_SAID_HELD,      /* it has the whole request and has sent nothing: the site itself is slow */
	ORCH_SAID_LOST,      /* it has sent more than has come here: the answer is lost on the way */
	ORCH_SAID_UNHEARD }; /* it has not got the whole request: that is lost on the way */
typedef struct { uint64_t t_wait, t_sent, t_said; int sent, unanswered, said; uint32_t rtt_ms, missing; } orch_ask;
/* t_wait: when the oldest unanswered request went out; true: ask now (counted as asked) */
bool orch_ask_due(orch_ask *a, uint64_t t_wait, uint64_t ms);
/* seq and ack of the server's answer; in_next: the end of what came from it; out_end: the end of what was sent to it */
void orch_ask_said(orch_ask *a, uint32_t seq, uint32_t ack, uint32_t in_next, uint32_t out_end, uint64_t ms);
/* the server said lately that it has the request and has sent nothing: neither the strategy nor the filter is to blame */
bool orch_ask_holds(const orch_ask *a, uint64_t t_wait, uint64_t ms);
/* it said so about this very request, and nothing else since: some servers answer the first question only (Fastly, Twitch).
 * Reports of 25.12.2026: 1210 of 3936 "stalled" verdicts were such, twitchcdn.net 171 of 189. Not a word against the strategy */
bool orch_ask_held(const orch_ask *a, uint64_t t_wait);
/* a video server that got the request and then says nothing, not even to two questions: the connection is dead, waiting for the
 * piece is of no use. Reports of 24-26.12.2026, requests that waited past 4 s: 1869 of those that never got an answer were such and
 * 96 of those that did (1585 of these said "I have it"). Each cost the film 21 s. Only for a line that lives (the engine looks) */
bool orch_ask_dead(const orch_ask *a, uint64_t t_wait, uint64_t ms);
/* the same with no other server heard meanwhile: a person who watches one stream has no other connection, so nothing shows that the
 * line lives. Then three questions have to stay unanswered (about 9 s). Reports of 22.0.1.128-134, 27.12.2026: half of the dead
 * servers still cost 21 s for want of a witness; of those that were silent past 8 s 675 never answered and some 23 did */
#define ORCH_ASK_ALONE 3
bool orch_ask_gone(const orch_ask *a, uint64_t t_wait, uint64_t ms, bool line_lives);
/* how long a video server may keep silent after the hello, ms. mean: its usual first answer on this line, 0 unknown. Reports of
 * 25-26.12.2026: 13 346 far servers with a small window answered in 0.34 s (half) and 0.97 s (99 of 100), 0.16 % later than 1.5 s;
 * a silent one cost a live stream 2.8 s, more than its player has in store (ZAP-0488 2026-12-26: "lags every couple of minutes") */
#define ORCH_VIDEO_SILENT_MIN_MS 1200
#define ORCH_VIDEO_SILENT_MAX_MS 2000
/* no other server is heard: the line itself may have stopped, so a little longer, but not the usual 4 s. Reports of 27.12.2026: up to
 * one silent video server in eight (1048 of 8363) was waited for 4-5 s, mostly when one stream was all the person had open */
#define ORCH_VIDEO_SILENT_ALONE_MS 2500
int orch_video_silent_ms(double mean, bool line_lives);
/* the service channel of a Discord call (a websocket to *.discord.media): Discord says "I am here" every 13.75 s and is always
 * answered at once. It was judged by the first answer, 0.1 s after the start, and never looked at again. Automatic reports
 * 2026-12-20..22: calls with up to 50 new channels in 10 minutes, each one a "success" of "pass", nobody heard in the call
 * (ZAP-2353-8191-EACA: a new one every 24 s). So it works only when the server still answers ORCH_CHAT_OK_MS after the start */
typedef struct {
	uint64_t t_start, t_in, t_ask; /* the first data, the last answer, the oldest words still unanswered (0 none) */
	int said, resent;              /* new words and resends since the last answer */
	uint32_t out_end, in_next;     /* the end of the client's data, the byte the client waits for */
	bool ok;                       /* ORCH_CHAT_OK was returned */
} orch_chat;
enum { ORCH_CHAT_GO = 0, ORCH_CHAT_OK, ORCH_CHAT_CUT, ORCH_CHAT_END,
	ORCH_CHAT_SUSPECT };           /* the client left with its words unanswered for long: a cut when it happens again at once */
#define ORCH_CHAT_OK_MS 30000
#define ORCH_CHAT_LOST_MS 4000   /* unanswered this long and resent ORCH_CHAT_RESENT times: nothing gets through */
#define ORCH_CHAT_RESENT 3
#define ORCH_CHAT_MUTE_MS 16000  /* unanswered longer than one "I am here" with more said since */
#define ORCH_CHAT_LEFT_MS 8000
#define ORCH_CHAT_RST_MS 120000  /* a reset of the server this early is the filter's */
int orch_chat_in(orch_chat *s, uint32_t seq, uint32_t len, uint64_t ms);
void orch_chat_out(orch_chat *s, uint32_t seq, uint32_t len, uint64_t ms);
/* deaf: nothing came from anywhere, or the engine itself stood. The wait starts anew: after a sleep or a dead line the words
 * are old, and it is not the strategy's fault */
int orch_chat_tick(orch_chat *s, bool deaf, uint64_t ms);
int orch_chat_close(const orch_chat *s, bool client, bool rst, uint64_t ms);
/* Windows resends an unanswered hello after about two RTT (a probe) and again at 0.3 s (its timer): two resends, one loss. The
 * next one comes at 0.6-1.3 s. Users' logs 2026-12-24: 1095 of 1180 such failures were said before one second, and 332 times the
 * server answered within that second. A video server is judged at once: the player has a spare one */
#define ORCH_RESENT_MIN_MS 700
#define ORCH_RESENT_SPARE_MS 200
#define ORCH_ALERT_PROVEN 5.0
#define ORCH_ALERT_PAUSE_S 60.0
#define ORCH_BREF_S 3600.0
#define ORCH_BREF_TRIES 5
#define ORCH_NAME_S 21600.0
#define ORCH_NAME_TRIES 3
#define ORCH_BREF_ASK 3
#define ORCH_SERVER_FAILS 2
#define ORCH_SERVER_FRESH_S 1800.0
#define ORCH_LONE_FAILS 5

int orch_choose_hinted(orch_pool *p, const char *host, const char *net, const signed char *hint, double now);
int orch_choose_home_hinted(orch_pool *p, const char *host, const char *net, const signed char *hint, double now);
/* a verdict of a named site on a server of the network net: counted for the network, not kept on disk */
void orch_note_net(orch_pool *p, const char *net, int idx, bool success, double now);
/* the engine itself locks a site to a strategy (a DNS server that forges answers -> the pool's drop): saved
 * like any lock and written to the log as a lock. False when it already was */
bool orch_host_mark(orch_pool *p, const char *name, int idx);
/* how many strategies failed on the site and never worked there; *worked: one did work there */
int orch_host_failed(orch_pool *p, const char *name, bool *worked);
/* outcome of a connection that used strategy idx */
void orch_report(orch_pool *p, const char *host, int idx, bool success, double now);
/* how strong an outcome is (the TSPU volume block cuts foreign hosts after ~16 KB of an answer):
 * BIG - the answer went past the cut, CUT - the stream was cut by volume */
/* how a site is blocked (owner 2026-12-19: «блокируют по-разному, нужно чтобы программа всё это понимала"): the pool
 * learns which strategies work on sites blocked the same way and tries them first on the next such site */
enum { ORCH_BLOCK_NONE = 0, ORCH_BLOCK_NAME = 1 /* the request never reaches the server: filter by name */,
	ORCH_BLOCK_RST = 2 /* the provider resets the connection */, ORCH_BLOCK_N = 3 };
void orch_note_block(orch_pool *p, const char *name, int kind, double now);

enum { ORCH_PROOF_NONE = 0, ORCH_PROOF_BIG = 1, ORCH_PROOF_CUT = 2,
	/* BROKEN - the browser refused the server's answer (a fatal TLS alert): the strategy damages the connection,
	 * as final as a cut, but it says nothing about a volume cut (unlock n -3) */
	ORCH_PROOF_BROKEN = 3,
	/* REDIRECT - the first answer to a plain HTTP request was a redirect to another site (the provider's stub page,
	 * http://blocked.mgts.ru/ 2026-12-19): the request got to the filter, the strategy does not pass it here (unlock n -4) */
	ORCH_PROOF_REDIRECT = 4,
	/* HOLD - the address of the site answers nothing at all now (the strategy proven there went silent with others):
	 * the failure is logged but not counted, the knowledge stays for when the address comes back
	 * (go.porno365x.fun 2026-12-19: the address went down and up, 20 strategies got failures meanwhile) */
	ORCH_PROOF_HOLD = 5,
	/* FAKE - a fake of the strategy reached the server and it answered the fake (iana.org 2026-12-21, the engine's
	 * fake_reached): final like BROKEN, and other strategies with fakes will most likely do the same here, so a new try
	 * takes one without fakes (ORCH_WHY_PLAIN) */
	ORCH_PROOF_FAKE = 6,
	/* SILENT - a normal failure, and nothing at all came back: when the line turns out to stand still, this one is
	 * forgiven (orch_pool_line_down) */
	ORCH_PROOF_SILENT = 7 };
void orch_report_proof(orch_pool *p, const char *host, int idx, bool success, int proof, double now);
/* the server answered after a "no answer" verdict: that failure is taken back (its count, the miss in a row, the lock's
 * failure), and a lock dropped by it in the last ORCH_UNDO_S comes back (users' logs 2026-12-22: 61 of 497 unlocks by failures
 * in a row were followed by the answer). false: nothing to take back */
bool orch_report_late(orch_pool *p, const char *host, int idx, double now);
#define ORCH_UNDO_S 30.0

/* The line itself stands still: a full upload queue, Wi-Fi, the provider for ten seconds. Every site is silent then, and
 * each silence was charged to a strategy (users' logs 2026-12-22: 38 of 255 "nothing works" reports; yandex.ru lost "no
 * bypass" after 379 successes, all sites answered 7-8 s later). A filter cannot look like this: it does not slow sites down
 * and does not touch the ones that open without a bypass. So the evidence is an answer that came long after the request, or
 * silence of a site that opens without a bypass every time; three server networks of that within ORCH_LINE_WINDOW_S, more
 * than networks that answered normally since. One object for all pools */
typedef struct {
	struct { uint32_t key; bool bad; double t_req, t; } e[32];
	double since, until;   /* down since (0: not), and until when without new evidence */
	double quiet_until;    /* no new state before this (after ORCH_LINE_MAX_S in a row) */
	int held;              /* failures not counted meanwhile */
} orch_line;
#define ORCH_LINE_WINDOW_S 12.0
#define ORCH_LINE_SITES 3
#define ORCH_LINE_MAX_S 120.0
#define ORCH_LINE_PROVEN 5.0   /* successes without a bypass that make a silence evidence */
#define ORCH_LINE_LATE_MS 3000 /* an answer this long after the request is evidence */
/* bad: evidence, else a normal quick answer. key: the server's network. t_req: when the request went out.
 * Returns how many networks say so when the line has just gone down, else 0 */
int orch_line_note(orch_line *l, const char *key, bool bad, double t_req, double now);
bool orch_line_down(const orch_line *l, double now);
/* true once when the line works again: how long it stood (s) and the failures not counted */
bool orch_line_over(orch_line *l, double now, double *seconds, int *held);
/* The provider's own page instead of the whole internet: the bill is not paid, or the network asks to sign in. Windows, Steam
 * and browsers ask addresses of their own to learn that ("connectivity test"); nobody blocks those, so a redirect of one of
 * them speaks for the line, not for the site. Reports of 24-25.12.2026: balance.beeline.ru, promo.south.rt.ru, www.tinkoff.ru;
 * 9 people sent 15563 failures of steamconnecttest.com alone, 30-60 strategies per site were burned and locks were lost */
#define ORCH_PORTAL_S 600.0      /* no redirect for so long: it is over */
#define ORCH_PORTAL_DEAD_S 60.0  /* silences are its fault only so long after a redirect, and while no foreign site opens */
typedef struct { char to[128]; double since, last; int held; bool open; } orch_portal;
bool orch_portal_probe(const char *host);
/* a connectivity test was sent to the page of "to"; true: it has just begun */
bool orch_portal_note(orch_portal *p, const char *to, double now);
/* a failure that says nothing about the strategy. to: where the answer led ("" - no redirect), dead: nothing came through */
bool orch_portal_holds(orch_portal *p, const char *to, bool dead, double now);
/* a real answer. probe: of a connectivity test, else of a foreign site over TLS */
void orch_portal_good(orch_portal *p, bool probe);
/* true once when it is over: how long (s) and the failures not counted */
bool orch_portal_over(orch_portal *p, double now, double *seconds, int *held);

/* A VPN tunnel on this computer (its adapter has the type "virtual"). What goes into it is encrypted before the provider sees
 * it: there is nothing to bypass, the VPN program itself often ends the connection and takes a fake of a strategy for real
 * data, and an answer or a refusal comes from the tunnel, not from a filter. Owner's PC 2026-12-24: a test tunnel took all
 * traffic for 8 minutes and refused IPv6 at once; the orchestrator said "the provider changed the block" five times, dropped
 * 37 locks and burned 30-60 strategies per site. So connections through a tunnel get no strategy and no verdict. A PPP
 * connection (type 23) is how many providers give the internet: never a tunnel here */
bool orch_if_tunnel(unsigned type, const char *driver);
#define ORCH_TUNNELS 8
#define ORCH_TUNNEL_IDLE_S 60.0   /* nothing goes through it for so long: it is over */
#define ORCH_TUNNEL_SAY_S 600.0   /* the same tunnel is said again not sooner */
#define ORCH_TUNNEL_GRACE_S 60.0  /* connections older than the tunnel may die of it, not of the filter */
typedef struct {
	struct { unsigned idx; double first, last, said; int n; bool told, past; } e[ORCH_TUNNELS];
} orch_tunnels;
/* a connection goes through the tunnel idx; true: say that it has begun */
bool orch_tunnel_use(orch_tunnels *t, unsigned idx, double now);
/* a tunnel that was said and is over now: its number, the connections (n, 0 when they went past the engine) and seconds; 0 none */
unsigned orch_tunnel_over(orch_tunnels *t, double now, int *n, double *seconds);
/* its packets go past the engine now (exempt.c): it is not over, and n stops counting. true: say that they do */
bool orch_tunnel_past(orch_tunnels *t, unsigned idx, double now);
/* a connection that began at t_conn broke now, and a tunnel took over the traffic in between */
bool orch_tunnel_broke(const orch_tunnels *t, double t_conn, double now);

/* the line went down: forgive the silences of the last ORCH_LINE_WINDOW_S and give back the locks they dropped. Returns how many */
int orch_pool_line_down(orch_pool *p, double now);
/* a connection judged on a small answer carried a big one later: the strategy passes the cut here */
void orch_note_big(orch_pool *p, const char *host, int idx);
/* how fast a successful connection of strategy idx was here: first answer time (ms, 0 unknown) and download speed
 * (KB/s over a big answer, 0 unknown). The chooser prefers the fastest of the strategies that work on a site, and a
 * lock moves to a strategy that proved 20 % faster (ORCH_EV_FASTER). Call it after the success is reported */
void orch_report_speed(orch_pool *p, const char *host, int idx, double ttfb_ms, double kbs, double now);
/* the running means of strategy idx here: ms of the first answer, KB/s, sample counts. False when nothing measured */
bool orch_host_speed(orch_pool *p, const char *host, int idx, double *ms, int *nms, double *kbs, int *nkbs);
bool orch_load_host_speed(orch_pool *p, const char *host, int idx, double ms, int nms, double kbs, int nkbs);

/* state, for the store and the gui */
int orch_host_lock(orch_pool *p, const char *host);  /* -1 : not locked */
bool orch_host_stat(orch_pool *p, const char *host, int idx, double now, double *ok, double *fail);
void orch_pool_stat(orch_pool *p, int idx, double now, double *ok, double *fail);
bool orch_host_reset(orch_pool *p, const char *host);
/* user commands */
bool orch_host_unlock(orch_pool *p, const char *host);
bool orch_host_ban(orch_pool *p, const char *host, int idx); /* never choose idx for host again */

/* loading saved knowledge. counts are given as of time t */
bool orch_load_host_stat(orch_pool *p, const char *host, int idx, double ok, double fail, double t);
bool orch_load_lock(orch_pool *p, const char *host, int idx);
/* a lock the user set : kept whatever happens, until the user removes it */
bool orch_load_user_lock(orch_pool *p, const char *host, int idx);
bool orch_host_pinned(orch_pool *p, const char *host);
/* settings of the pool, changed before the first packet */
orch_config *orch_pool_config(orch_pool *p);
void orch_load_pool_stat(orch_pool *p, int idx, double ok, double fail, double t);

/* own networks : the /64 of this computer's global IPv6 addresses and its own IPv4 addresses. A provider with IPv6
 * (MGTS) gives every home device a public address of one /64 : traffic inside it is the home network, not an internet
 * site (owner log 2026-12-21: tailscaled's direct path to the PC's own address and to Hyper-V machines of the same /64
 * went through the strategies and was "blocked" with 116 failures). orch_engine fills it from the adapters. */
#define ORCH_OWN_MAX 16
typedef struct {
	uint8_t net6[ORCH_OWN_MAX][8];
	int n6;
	uint32_t ip4[ORCH_OWN_MAX];  /* host byte order */
	int n4;
} orch_own_nets;
void orch_own_add6(orch_own_nets *o, const uint8_t addr[16]);  /* global unicast (2000::/3) only */
void orch_own_add4(orch_own_nets *o, uint32_t ip);
bool orch_own_has6(const orch_own_nets *o, const uint8_t addr[16]);
bool orch_own_has4(const orch_own_nets *o, uint32_t ip);

/* iteration for the store : hosts touched since the last call (dirty) */
typedef struct {
	const float *lat, *rate;     /* log2 of ms / KB/s (orch_report_speed) */
	const uint8_t *nlat, *nrate;
} orch_speed_view;
typedef void (*orch_host_visitor)(void *ud, const char *host, int lock, const float *ok, const float *fail, int n, double t,
	const uint8_t *banned, const orch_speed_view *speed);
void orch_visit_dirty(orch_pool *p, orch_host_visitor v, void *ud);
bool orch_pool_take_changed(orch_pool *p);
double orch_pool_half_life(const orch_pool *p);  /* seconds, see half_life_s */

/* why a strategy was chosen (the n of a CHOOSE event) */
enum {
	ORCH_WHY_WORKED_HERE = 1, /* it worked on this site */
	ORCH_WHY_NEW = 2,         /* not tried here yet: the best by what this computer learned and its tier */
	ORCH_WHY_SPREAD = 3,      /* a parallel connection: the better ones are being tried by others */
	ORCH_WHY_EXPLORE = 4,     /* a random check of a less known strategy */
	ORCH_WHY_LATE = 5,        /* pass on a site of a known blocked service, after everything else */
	ORCH_WHY_ALL_FAILED = 6,  /* everything failed here: the least bad one again */
	ORCH_WHY_OFF = 7,         /* the protocol is off here for a while (stuck QUIC): the browser goes to TCP */
	ORCH_WHY_SIBLING = 8,     /* not tried here yet, but it works for this site over the other IP family */
	ORCH_WHY_NEIGHBOUR = 9,   /* not tried here yet, but it works on neighbouring addresses of the same network */
	ORCH_WHY_NET = 10,        /* not tried here yet, but it works for other sites on servers of the same network */
	ORCH_WHY_NET_LOCK = 11,   /* the locked one fails on servers of this network: here another one is chosen */
	ORCH_WHY_PROBE = 12,      /* a probe of a locked site: this one may be faster than the lock (from) */
	ORCH_WHY_FASTEST = 13,    /* it works here and is the fastest of the strategies that do */
	ORCH_WHY_HOME = 14,       /* a new site on a Russian service's network: first without bypass (orch_choose_home) */
	ORCH_WHY_HINT = 15,       /* not tried here yet: it works for other people on the same provider (report server hints) */
	ORCH_WHY_LIGHTER = 16,    /* as reliable and fast as the heavier one (from), lighter: fewer extra packets.
	                           * kbs_old / kbs_new carry the two costs */
	ORCH_WHY_SERVER = 18,     /* chosen for this one server of the site: others of the site open (orch_server) */
	ORCH_WHY_REFUSED = 19,    /* the browser refuses the site's answer whatever the strategy: without bypass (orch_browser_refused) */
	ORCH_WHY_DEAD = 20,       /* this address never answered QUIC: the browser is sent to TCP at once (orch_qaddr_refused) */
	ORCH_WHY_PLAIN = 17,      /* fakes reach this server: a strategy without fakes first */
};

/* A named site reached over IPv6 is learned apart from the same site over IPv4: its key is the name + this tag.
 * The filter often treats the two paths differently (rutracker.org 2026-12-18 on the owner's PC: first byte in
 * 1.6 s over IPv4, 20.5 s over IPv6), and IPv6 is often the path that gets through, so it is never switched off
 * (owner 2026-12-18): a failure over one family no longer drops a lock that works over the other, and each family
 * finds its own strategy. A strategy that works for the site over the other family is tried first. Sites known
 * only by an address are already apart (a /24 and a /48). */
#define ORCH_V6_TAG "#6"

/* a strategy that turns the protocol off for a site (drop of QUIC): never chosen by learning, only for
 * sites put "off" for a while; its connections get no verdict */
void orch_pool_set_off(orch_pool *p, int idx);
int orch_pool_off(const orch_pool *p);
void orch_host_off(orch_pool *p, const char *host, double until);
/* the QUIC handshake of strategy idx got stuck on this site. The strategy goes behind the others at once (a lock of
 * it is dropped by this failure), and the protocol is turned off for a SHORT while only when nothing else is known to
 * work here: 2 min, then 4, 8, 16, 32, at most 60, each expiry trying the next strategy (owner 2026-12-18: "nothing
 * is switched off wholesale", a whole hour off on the first stuck handshake hid the strategies that work).
 * A handshake that ends resets the series. Returns the seconds of the off window, 0 when not turned off.
 * Call it before the failure is reported. */
double orch_quic_stuck(orch_pool *p, const char *host, int idx, double now);

/* An address that has never answered QUIC in this run (a proxy of a hosts file, a server with QUIC closed). A browser of the Chromium
 * family waits 0.35 s for QUIC on every new connection there, a refusal costs it nothing (measured 31.12.2026 with real browsers:
 * 449 ms against 95 with no QUIC and 125 with a refusal; Firefox loses nothing either way). After ORCH_QADDR_FAILS silences the
 * browser is refused for ORCH_QADDR_REFUSE_S, then a real try with the next strategy follows, for ever: owner 31.12.2026 «лучше один раз
 * проверить, чем не проверить», and of 872 such addresses with three strategies failed 5.6 % answered later, of 43 with sixteen 11.6 %.
 * The window is shorter than the 5 minutes for which Chromium itself leaves a broken QUIC alone: each time it comes back, it is a real try.
 * An address that has answered once is never refused: after three silences in a row 34 % of them answer again.
 * fail: true when a refusal begins; *n the silences so far */
#define ORCH_QADDR_FAILS 3
#define ORCH_QADDR_REFUSE_S 240.0
bool orch_qaddr_fail(const char *ip, double now, int *n);
void orch_qaddr_answered(const char *ip, double now);
bool orch_qaddr_refused(const char *ip, double now);
/* the "off" strategy of the pool for such an address (with its event), -1: the pool has none or the user has locked the site */
int orch_choose_dead(orch_pool *p, const char *host, double now);
bool orch_host_is_off(orch_pool *p, const char *host, double now);
void orch_clear_dirty(orch_pool *p);

/* A program that opens connection after connection to a server which does not say a byte (sing-box to a dead VPN server on
 * the owner's PC 2026-12-22: up to 90 a second, 53000 tries of 360 strategies in an hour, each with its fakes, a log of
 * 12 MB). Trying another strategy on every one of them finds nothing and feeds the flood. After ORCH_STORM_N connections in
 * ORCH_STORM_WIN_S without an answer only one per ORCH_STORM_TRY_S gets a strategy, the search goes on slowly; the first
 * byte from the server ends the storm. key: the name and the address */
#define ORCH_STORM_N 30
#define ORCH_STORM_WIN_S 10.0
#define ORCH_STORM_TRY_S 2.0
#define ORCH_STORM_SAY_S 60.0
/* a new connection. true: leave it without a strategy. *say (may be NULL): connections since the last report when it is
 * time to write one (at the start of the storm, then once a minute), else 0 */
bool orch_storm_open(const char *key, double now, int *say);
/* the server sent data on a connection of key */
void orch_storm_answer(const char *key);

/* A program that asks many strangers: a list of game servers, neighbours of Windows, nodes of ZeroTier, Tor or a VPN. Most are
 * switched off, and each silence was charged to a strategy and written as «the site does not open»: 9510 of 20002 failures
 * in the reports of 2026-12-23..24, people read them as errors on every site. The silence of one more address proves nothing
 * while the program has ORCH_PEERS_SILENT different silent addresses and ORCH_PEERS_ANSWERED that did answer in the last
 * ORCH_PEERS_WIN_S: the protocol gets through. A port where ORCH_PEERS_PORT addresses were silent and none answered is judged as before: a
 * filter may cut that service alone (game servers on 8081). UDP without a site name only.
 * true: this silence is not a failure. *say (may be NULL): silences left out since the last line when it is time for one,
 * else 0 */
#define ORCH_PEERS_SILENT 8
#define ORCH_PEERS_ANSWERED 3
#define ORCH_PEERS_PORT 3
#define ORCH_PEERS_WIN_S 600.0
bool orch_peer_silent(const char *app, const char *ip, unsigned port, double now, int *say);
void orch_peer_answered(const char *app, const char *ip, unsigned port, double now);
/* the program asks strangers now: its choices are not worth a line each */
bool orch_peers_on(const char *app, double now);

/* A nameless UDP server (a node of ZeroTier, a DNSCrypt relay, a computer that is switched off) that answers nothing whatever the
 * strategy. Reports of 24-25.12.2026: of 51516 such servers that ever answered only 74 did it after 16 different strategies, but
 * 146000 of 329000 failures were spent on servers that never did. So after ORCH_REST_TRIED strategies with not one success the
 * server is left alone: no strategy, its silence is no failure; one real try after ORCH_REST_MIN_S, then ever more seldom.
 * Any answer ends it. *tried: how many strategies failed.
 * Most pools of nameless UDP have no "pass": there the connection simply gets no strategy, and orch_rest_answered tells of an
 * answer: the server needs no bypass, so the next real try is put off. true: the first such answer, worth a line */
#define ORCH_REST_TRIED 16
#define ORCH_REST_MIN_S 120.0
#define ORCH_REST_MAX_S 1800.0
enum { ORCH_REST_NO = 0, ORCH_REST_ON, ORCH_REST_BEGINS };
int orch_rest(orch_pool *p, const char *name, double now, int *tried);
bool orch_rest_answered(orch_pool *p, const char *name, double now);

/* Connections that end with no verdict: a short answer, a program that left early, a server that refused the connection
 * itself. One is nothing, a site that never gets a verdict learns nothing and no line of the log said why (users' logs
 * 2026-12-22: 1.2 % of the sites, up to hundreds of tries). Returns how many there were since the last line when it is time
 * for one: ORCH_UNJUDGED_N in a row, then at most every ORCH_UNJUDGED_SAY_S; else 0. key: the pool and the site */
#define ORCH_UNJUDGED_N 4
#define ORCH_UNJUDGED_SAY_S 600.0
int orch_unjudged(const char *key, double now);
/* the site got a verdict: the row starts anew */
void orch_judged(const char *key);

/* bytes the server acknowledges beyond what the browser can have sent: they are a fake of the strategy. first and end: seq
 * of the browser's first data and of the end of what the engine has seen from it; hello: the size of the browser's TLS
 * hello by its own header (0 unknown). The engine may have seen only the first packet of the hello, the server
 * acknowledges all of it: 1400 seen, 1790 acknowledged, a good connection was reset (Chrome's hello of 1.8 KB on 22.0.1.69,
 * 2026-12-22, 257 of 258 such verdicts were false). Without the header a full first packet proves nothing. 0: all is well */
uint32_t orch_ack_extra(uint32_t ack, uint32_t first, uint32_t end, uint32_t hello);
#define ORCH_FULL_PACKET 1000
/* size of the TLS hello by the header of its first record, 0 when the data is not one */
uint32_t orch_hello_size(const uint8_t *data, size_t len);

/* the first packet of a connection between torrent peers. UDP: the opening packet of uTP (BEP 29: type 4, version 1, 20
 * bytes, an extension may follow; no time difference and nothing acknowledged yet), its answer (type 2, 20 bytes, taken when
 * the engine started in the middle), the request to a UDP tracker (BEP 15) and DHT (BEP 5). TCP: the plain handshake.
 * An encrypted TCP handshake is random bytes: only the name of the program tells it */
bool orch_torrent_packet(const uint8_t *data, size_t len, bool udp);

/* QUIC datagrams (RFC 9000 17.2-17.3): an Initial of a client starts a QUIC connection; a short header
 * packet from the server means the handshake is over and the page data flows. Until then a QUIC
 * answer proves nothing : the server can answer the Initial and the handshake still never finishes
 * (rutracker.org/meduza.io 2026-12-17: "answer" in 0.2 s, the browser waited ~10 s, then went to TCP) */
bool orch_quic_initial(const uint8_t *data, size_t len); /* a client Initial of QUIC v1 or v2 */
bool orch_quic_short(const uint8_t *data, size_t len);   /* a 1-RTT (short header) packet */

/* The first answer to a plain HTTP request is a redirect (301/302/303/307/308) whose Location leads to another site than
 * host: a provider's stub page ("blocked.mgts.ru" for porno365.plus on the owner's PC 2026-12-19, answered in 3-5 ms,
 * 69 bytes, which the engine took for a success and locked). Sites are compared by their last two labels, as the
 * original zapret2 does (is_dpi_redirect): http -> https of the same site and www. are not a stub. The host of the
 * Location goes to loc (may be NULL) */
bool orch_http_dpi_redirect(const uint8_t *data, size_t len, const char *host, char *loc, size_t loc_cap);
