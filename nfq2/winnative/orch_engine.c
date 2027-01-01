/* Native orchestrator inside winws2 : glue between the engine and orch_core.
 *
 * A profile is orchestrated when one of its desync instances is 'orchestra' (an empty Lua function from
 * lua/orchestra.lua, it only has to exist). The instances after it carry strategy=<catalog id> and optional
 * stier=<r|s|k|e> (recommended, stable, stock, experimental). Example :
 *   --filter-tcp=443 --in-range=-d1000 --out-range=-d10
 *   --lua-desync=orchestra:key=tls:events=\\.\pipe\winws2_orchestra
 *   --lua-desync=fake:blob=tls_google:repeats=6:strategy=fake_google:stier=r
 *   --lua-desync=multisplit:pos=1:strategy=multisplit_1:stier=k
 *
 * The engine asks lua_instance_cutoff_check() about every instance on every packet (desync.c). It is wrapped
 * (-Wl,--wrap) : for the orchestra instance it feeds the packet to the success/failure detector and picks the
 * strategy of a new connection; for a strategy instance it answers "cut off" unless that strategy is the one
 * picked for the connection. Instances of other strategies are never called, the choice costs no Lua at all.
 * No upstream file is changed.
 *
 * orchestra args : key (pool name, default tls), events (file or pipe for JSON lines), db (SQLite file), nld (2),
 *   lock_successes (3 successes in a row lock a site), unlock_fails (3 fails in a row of a learned lock unlock it),
 *   success_bytes (64 KB: well past the ~16 KB a DPI lets through before cutting a stream), tcp_out (6 outgoing data packets with no answer = silent drop),
 *   retrans (2 retransmissions of the request, not the early probes = drop), udp_out (4), udp_in (1), skip_pass (file of domains
 *   where the 'pass' strategy is never chosen), hints (file of the report server's shared hints, see load_hints), closed_ips (file "ip until-epoch" per line: addresses the program
 *   proved closed by IP, they get no strategy; re-read when it changes), torrent_apps (exe names joined by '+': their
 *   connections to servers without a name get no strategy, see torrent_flow).
 */
/* paths relative to this file : a bare "lua.h" would find the header of luajit first */
#include "../params.h"
#include <pthread.h>
#include "../lua.h"
#include "../conntrack.h"
#include "../darkmagic.h"
#include "../uthash.h"
#include "orchestra/orch_core.h"
#include "orchestra/orch_events.h"
#include "orchestra/orch_store.h"
#include "orchestra/orch_stream.h"
#include "send_lanes.h"
#include "load_log.h"
#include "orchestra/orch_direct.h"
#include "load_watch.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <strings.h>

bool __real_lua_instance_cutoff_check(lua_State *L, const t_lua_desync_context *ctx, bool bIn);
bool __real_lua_init(void);
void __real_lua_shutdown(void);
void __real_lua_dlog_error(void);

#define ORCH_FUNC "orchestra"
/* seconds of silence before a connection is judged */
#define QUIET_S 4
#define QUIET_MS (QUIET_S * 1000)
/* the "big" answer took longer than this from its first byte : the speed is capped (TSPU throttling:
 * YouTube 2024 ~128 kbit/s = 16 KB/s, Twitter 2021 ~130-150 kbit/s), not a working strategy */
#define THROTTLE_MS 4000
/* a policer often lets the first ~16 KB go at full speed and caps the rest: from 16 KB to 64 KB (48 KB)
 * slower than THROTTLE_TAIL_MS (= under 24 KB/s) is throttling too */
#define THROTTLE_HEAD 16384
/* an answer proves that the strategy passes the volume cut only from here on. It was 16 KB, but the cut comes later on many
 * networks: 2280 cuts in users' logs 2026-12-22, 77 % below 16 KB, 88 % below 28 KB, 95 % below 40 KB; at the owner's the
 * pictures of s.elementagames.com stopped at 27-29 KB, and files of 20-23 KB gave the lock to a strategy that is cut there */
#define CUT_MAX 40960
/* no handshake is that large: a client whose request is shorter than REQ_MIN (curl, updaters) got its answer all the same */
#define ANSWER_SURE 24576
/* a program that has everything closes at once, one that waited for the rest of a frozen answer closes after its timeout */
#define CLOSE_PROMPT_MS 1000
/* a download speed is measured only over this much of an answer: a small one says more about the server than the path */
#define SPEED_BYTES (48 * 1024)
#define THROTTLE_TAIL_MS 2000
#define QUIC_HANDSHAKE_MS 3000 /* a QUIC answer with no short header packet after this : the handshake is stuck */
/* a UDP flow (STUN, Discord voice, other) is judged "no answer" only after this long: a browser sends its STUN
 * checks every few ms, three of them went out in 0.1 s, before any server could answer
 * (Discord in Chromium 2026-12-18: 35.217.8.172:50008 "no answer" after 0.1 s) */
#define UDP_ANSWER_MS 700
/* rotate=N lets a UDP flow without an answer try the next strategy on its next packets. Off by default:
 * the filter judges a UDP flow by its first packets and keeps the verdict for the flow, so a later fake
 * changes nothing, and every strategy tried that way was charged a false failure (Discord in Chromium
 * 2026-12-18: 6 strategies in 4 s on 35.217.3.191:50005, all "no answer", among them the one that passed
 * the voice server's own discovery packet from the first packet). The next call gets the next strategy */
#define UDP_ROTATE_MAX 0
/* games and other UDP (pool «unknown», WireGuard): the first answer proves little. A game server answers the first
 * small packets of anyone (QoS ping, connection challenge) and the filter may cut the flow right after them: the log
 * said «есть ответ» while Fortnite did not work (owner 2026-12-20). Such a flow is a success only when the exchange
 * keeps going UDP_HOLD_MS after the first answer with UDP_HOLD_IN answers, or ends by itself with nothing unanswered;
 * answered and then silent for UDP_CUT_MS while the program kept sending is a failure («udp_cut»).
 * Voice (discord, stun) keeps the first-answer rule: a voice server is silent while nobody speaks (2026-12-19). */
#define UDP_HOLD_MS 3000
#define UDP_HOLD_IN 3
#define UDP_CUT_MS 3000
#define MAX_PROFILES 64
#define MAX_POOLS 16

typedef struct {
	const struct desync_profile *dp;
	unsigned orch_n;           /* func_n of the orchestra instance, 0 : profile not orchestrated */
	int *strat_of;             /* by func_n : strategy index, -1 no strategy tag */
	unsigned nfunc;
	orch_pool *pool;
	int nld, success_bytes, tcp_out, retrans, udp_out, udp_in;
	int rotate;                /* rotations of a UDP flow without an answer (calls: stun, discord), 0 none */
	bool voice;                /* the pool of Discord calls: judged by the voice server's answers over time (voice_packet) */
	int udp_hold;              /* ms a UDP exchange must keep going to be a success (UDP_HOLD_MS), 0 = first answer */
	unsigned dns_drop_n;       /* dns pool: func_n of the lone "drop" instance that throws away forged answers, 0 none */
	/* judge=start: an unknown protocol on any port (the tcp_other pool): only the start of a connection is judged, the
	 * server answered or not. A VPN tunnel (Throne/VLESS to xmfhlpy.com:11371, another user 2026-12-19) keeps one
	 * connection long and the server is quiet while nothing goes through it: judged like a page, every quiet spell
	 * was a "volume cut" (175 in half an hour), the lock never held and the strategies churned without end */
	bool start_only;
	/* by strategy index: the strategy puts data into the SYN (syndata). A server or a filter that drops such a SYN
	 * leaves the connection unanswered at the very first packet, the same picture as a closed address: toldot.com and
	 * ru.wikipedia.org on the owner's PC 2026-12-19 were "closed" right after syndata strategies, moved to other
	 * addresses for a day, while their addresses answered a plain connection at once */
	uint8_t *syn_touch;
	int nsyn_touch;            /* of syn_touch and of idle */
	/* by strategy index: it consists of "pass" alone and touches nothing. By name it is only found in the pools with a catalog,
	 * the others have pass_9d4e and alike: a speed test on port 8080 never went past the engine (owner's PC 2026-12-26) */
	uint8_t *idle;
	/* the way of wn_func_next, NULL: every function in its turn. By func_n: the function, the next one of the same strategy (0 none);
	 * by strategy index: its first one */
	struct func_list **func_at;
	unsigned *same_next, *first_of;
	int nstrat;
} oprofile;

typedef struct oconn_s {
	const t_ctrack *ct;        /* key */
	struct timespec t_start;   /* a ctrack freed and allocated again at the same address is another connection */
	oprofile *op;
	char host[ORCH_HOST_MAX];
	bool name_undone;            /* quiet_name_undo is done */
	bool cached_name;            /* chosen on a bare SYN by a name of the address cache: re-keyed by the first data */
	int strat;                 /* -1 not chosen yet */
	bool done;                 /* outcome reported */
	uint64_t last_pc_in, last_pc_out;
	uint32_t out_end;          /* highest seq+len sent */
	bool out_end_set;
	int out_data, in_data, retrans;
	uint32_t hello;            /* size of the browser's TLS hello by its header: it may take several packets */
	uint32_t out_first;        /* seq of the client's first data: how much the server says it got (fake_reached) */
	int retrans_in;            /* the hello resent after the server had already spoken: its answer was not taken */
	uint64_t in_bytes;
	uint64_t in_new;             /* server bytes without its retransmissions: the download speed counts only these */
	time_t seen;
	time_t first_out, last_in;   /* first data sent, last data received */
	/* details for the log : where, how fast, how it ended (owner 2026-12-17: logs that show how a site is blocked) */
	char ip[48];
	uint16_t port;
	uint64_t t_out_ms, t_in_ms, t_last_in_ms; /* monotonic ms : first data sent, first and last data received */
	uint64_t t_16k_ms;           /* when the answer passed 16 KB : the speed after the first burst tells throttling */
	uint64_t t_last_out_ms;      /* last new data sent : a request after the last answer that gets nothing is a stall */
	uint64_t out_bytes;
	bool in_short;               /* the last new packet of the answer was not full: the server had said what it had */
	uint64_t idle_ms, idle_16k;  /* silence with nothing owed, not a slow answer; its part before 16 KB */
	uint64_t t_idle_ms;          /* the silence is counted up to here (the client broke it) */
	uint32_t gap_ms;             /* the longest silence inside a record that ended by itself */
	bool hang;                   /* judged cut inside a record, the program still waits on it (hang_check) */
	bool hang_cut;               /* ... inside a record; else its request has no answer */
	orch_stream st;              /* the answer as TLS records, in order : a cut stream ends inside a record */
	bool quic;                   /* began with a QUIC Initial : success only when the handshake ends */
	uint64_t t_quic_ok;          /* its handshake ended (quic_not_stuck) */
	uint8_t rst[60];             /* the server's refusal for this connection, ready to send (refuse), rst_len 0 none */
	uint8_t rst_len;
	unsigned rst_if, rst_sub;    /* the interface it goes in by */
	bool left_alone;             /* a call joined in its middle, or a storm: no strategy for all of its packets */
	bool rested;                 /* nothing ever opened this nameless server (orch_rest): no strategy, its silence is no failure */
	bool heard;                  /* the server sent data (orch_storm_answer was told) */
	bool client_fin;             /* the client closed its side */
	bool watch;                  /* judged a success on a small answer : still watched until it passes the cut */
	/* the browser's requests: a request is new client data after server data (after the handshake, every
	 * page request); t_wait_ms is when the oldest request still without an answer was sent. A stall is
	 * timed from it, not from the last client packet (keep-alive pings reset that one: rutracker.org
	 * 2026-12-18 waited 11.2 s for a verdict instead of 4) */
	int reqs;
	uint64_t in_after_req;       /* server bytes after the browser's first request (TLS: after the handshake) */
	bool spoke_last;             /* the server sent the last data: the next client data is a new request */
	uint64_t t_wait_ms;
	uint64_t t_req_ms;           /* when the browser's first request went out (closed_early) */
	int ask_resent;              /* resends of the client's last data: none means that it reached the server */
	uint32_t held_ms;            /* the longest time a request waited for an answer that did come */
	uint32_t burst;              /* client bytes since the server last spoke: a request only from REQ_MIN on */
	bool burst_open;             /* that burst is not counted as a request yet */
	/* the highest end of the server's data: a retransmission brings nothing new. It neither answers a
	 * request nor counts as one (google.com over IPv6 2026-12-18: a fake that reached the server broke the
	 * handshake, the browser showed ERR_SSL_PROTOCOL_ERROR, and 5-6 retransmissions of the server's
	 * handshake made 1239 "complete" answers and a lock) */
	uint32_t in_hi;
	bool in_hi_set;
	bool fin_early;              /* the server's FIN came before all the data in front of it (server_closed), fin_at its place */
	uint32_t fin_at;
	/* the browser began with a TLS hello: a server answer that is not TLS records is no answer to it (a DPI page, or
	 * the engine lost the record boundaries), and the browser's abort of the handshake is seen by its shape
	 * (tls_handshake_abort). ZAP-3928-FC25-0688 2026-12-21: google.com locked on a strategy whose fake reached the
	 * server, 181 "successes" while the browser showed SSL_ERROR_BAD_MAC_READ */
	bool tls_client;
	bool out_after_in;           /* the browser sent data after the server first spoke */
	/* quick replies of the server to the client's words (dialogue): a long-lived connection is judged by them */
	uint8_t dialog;
	bool ask_open;               /* the client spoke after the server, no reply yet */
	uint64_t t_ask_ms;
	/* a Discord call (voice_packet): its pings 1337CAFE and the server's answers 1337F00D */
	int vping, vpong, vlost;     /* pings sent, answered, unanswered in a row */
	int vin;                     /* packets of the voice server besides the address discovery */
	int vrtt;                    /* the last ping, ms */
	uint32_t vping_id;
	uint64_t t_vping_ms, t_ping_ms; /* the first ping still unanswered, the last ping sent */
	uint16_t vport;              /* the local port of the call */
	int rotations;               /* strategies this UDP flow went through (udp_fail_rotate) */
	int out_since_in;            /* UDP packets the program sent since the server last answered (udp_cut) */
	bool udp;
	char srv[64];                /* the server's own subnet ("173.194.165.0/24"; a video server: its address): see orch_server */
	char net[48];                /* server network of a named site ("92.123.0.0/16"), "" for sites known by address */
	char sni[ORCH_HOST_MAX];     /* the full name the browser asked for (the key is cut to nld parts) */
	/* the program that opened the connection (chrome.exe, a game): the log says which program asked for which
	 * site (owner 2026-12-19: sites appeared in the log from nowhere) */
	char app[48];
	bool quiet;                  /* a connection of the program itself (its own checks): bypassed, never learned */
	bool late_check;             /* failed for no answer: a late answer of the server takes the failure back */
	/* the question to a silent server (ask_server): the headers of the client's last packet, where it ended, its last byte */
	orch_ask ask;
	uint8_t ask_head[120], ask_last;
	uint8_t ask_len;
	uint32_t ask_end;
	unsigned ask_if, ask_sub;
	bool won;                    /* judged a success */
	uint64_t lost_ms;            /* when it was judged a failure, 0 never */
	UT_hash_handle hh;
} oconn;

static oprofile profiles[MAX_PROFILES];
static int nprofiles;
static orch_pool *pools[MAX_POOLS];
static bool pool_loaded[MAX_POOLS];
static int npools;
static orch_run_counters counters;
static time_t last_snapshot;
static oconn *conns;
static time_t last_purge;
static time_t last_scan;

/* the answer of the server as TLS records : true while a record is not complete */
static bool tls_incomplete(const oconn *c)
{
	return orch_stream_incomplete(&c->st);
}

/* a real answer came: TLS - at least ANSWER_MIN bytes after the browser's first request (a handshake alone is
 * not an answer: meduza.io 2026-12-18 got "complete" on 4 KB of handshake while curl never sent a request,
 * and preconnects the browser never used made rutracker.org look locked by 11 such "successes");
 * plain HTTP - any answer */
#define ANSWER_MIN 1024
#define CERT_MIN 2048
/* a server that closes this soon after the request, having sent less than this, did not answer it (closed_early) */
#define EARLY_CLOSE_BYTES 4096
#define EARLY_CLOSE_MS 1500
/* client data after the server spoke is a request only from this size: the TLS finish with the HTTP/2 preface and
 * settings of a connection the browser opened in advance is ~156 bytes and asks nothing (www.google.com preconnects
 * "stalled" dozens of times on the owner's PC 2026-12-19, ↑1 KB ↓5 KB, and kept unlocking google.com over IPv6);
 * the shortest real request (curl) is ~220 bytes, a browser's 400+ */
#define REQ_MIN 180
/* a long-lived connection: this many quick replies (within DIALOG_REPLY_MS of the client's words) are its verdict */
#define DIALOG_N 4
#define DIALOG_REPLY_MS 3000
static bool answered(const oconn *c)
{
	/* tls_off means "not TLS, any answer counts" - only for a connection that did not begin with a TLS hello */
	return (c->st.off && !c->tls_client) || c->in_after_req >= ANSWER_MIN || (c->tls_client && c->in_new > ANSWER_SURE);
}
static void tls_feed(oconn *c, uint32_t seq, const uint8_t *p, size_t len)
{
	if (!len) return;
	if (!c->st.set)
	{
		/* the answer starts right after the server's SYN-ACK: taking the first data packet seen instead started the
		 * record count in the middle of a record when the first segment came late or by another path, and the next
		 * byte was taken for "not TLS" (st.off) */
		uint32_t s0 = c->ct ? c->ct->pos.server.seq0 : 0;
		orch_stream_start(&c->st, s0 && (int32_t)(seq - (s0 + 1)) >= 0 && seq - (s0 + 1) < 0x10000 ? s0 + 1 : seq);
	}
	orch_stream_feed(&c->st, seq, p, len);
}
static void conn_free(oconn *c)
{
	orch_stream_free(&c->st);
	free(c);
}
/* how long the answer has really been coming: the browser thinking between two requests and a server that writes word by
 * word (a chat, a live feed) are not a slow path. silverpalace.elementagames.com 2026-12-22: three requests, 64 KB, 6.5 s,
 * "throttled to 9 KB/s"; 478 such verdicts in users' logs, two thirds with several requests, deepseek.com first */
static uint64_t busy_ms(const oconn *c)
{
	uint64_t span = c->t_last_in_ms > c->t_in_ms ? c->t_last_in_ms - c->t_in_ms : 0;
	return span > c->idle_ms ? span - c->idle_ms : 0;
}
/* the same after the first 16 KB */
static uint64_t busy_tail_ms(const oconn *c)
{
	uint64_t span = c->t_16k_ms && c->t_last_in_ms > c->t_16k_ms ? c->t_last_in_ms - c->t_16k_ms : 0, idle = c->idle_ms - c->idle_16k;
	return span > idle ? span - idle : 0;
}
static bool events_started;

static double now_wall(void) { return (double)time(NULL); }

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

#define ENGINE_LATE_MS 200

/* the engine stood (no processor), and packets wait in its queue: the time counted meanwhile is no silence of a site.
 * owner's PC 2026-12-22, a stop of 1.7 s: "QUIC stuck" for the video servers, and QUIC was off there for two minutes.
 * the verdicts that need time wait until the queue is read, and then as long again as the engine stood */
static uint64_t judge_from_ms;
static bool idle_now; /* no packet waits (idle_tick): the last one is old, the engine is not late */
static bool engine_behind(void)
{
	return (!idle_now && wn_batch_age_ms() >= ENGINE_LATE_MS) || now_ms() < judge_from_ms;
}

/* why the last outcome was decided : goes into the event, the program shows it in its log */
static const char *report_why;
static uint64_t report_in;
static const struct oconn_s *report_conn;
/* the SYN with a strategy's data that nobody answered (syn_scan): there is no connection to describe its failure by */
static const char *report_syn_sni, *report_syn_ip, *report_syn_app;
static uint16_t report_syn_port;
static bool report_guess;        /* the site of a «choose» event is a guess by the address, the program has said nothing yet */
static const char *report_app;   /* the program of the connection a «choose» event is about */
/* programs whose connections are bypassed but neither learned nor logged: the GUI's own checks of hosts relays and
 * addresses (owner's log 2026-12-19: 103 of 172 failures were zapret.exe probing dead relays; each one taught the
 * pool that strategies fail on amd.com, brave.com…) */
static char quiet_apps[256];
static bool quiet_now;

static bool app_in(const char *list, const char *app)
{
	if (!app || !*app || !list[0]) return false;
	size_t n = strlen(app);
	for (const char *p = list; (p = strstr(p, app)); p += n)
		if ((p == list || p[-1] == ',') && (p[n] == ',' || !p[n])) return true;
	return false;
}
static bool app_is_quiet(const char *app) { return app_in(quiet_apps, app); }
/* torrent clients: their connections to nameless peers get no strategy (torrent_flow). Trackers have names and keep theirs */
static char torrent_apps[1024];
static char report_loc[ORCH_HOST_MAX]; /* where a provider's redirect sent the browser (orch_http_dpi_redirect) */
static uint32_t report_sent, report_acked; /* fake_reached: bytes the browser sent and bytes the server says it got */
/* a reset for the browser's side of a dead connection, sent by the packet hook (redirect.c) after this packet: seq is
 * what the browser expects next, or Windows would ignore the reset */
bool wn_rst_want;
uint32_t wn_rst_seq, wn_rst_ack;
/* a video site hands out two servers for every film, and its player goes to the second one as soon as the first refuses; a
 * silent one it waits for. YouTube's player in Edge on win10 2026-12-22, the first server made silent: 7.2 s to the second
 * one, made to reset: at once. The provider closes these servers one by one, by address, where no strategy helps (users'
 * logs: the program's own TLS with another name was silent too in 85 % of the checks), and another server's address is no
 * substitute: it answers the film of the first one with 400 or 421. So a server that says nothing is refused to the player */
bool wn_out_if(unsigned *idx, unsigned *sub);
void wn_send_in(const uint8_t *pkt, size_t len, unsigned idx, unsigned sub);
size_t wn_make_quic_no(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap);
size_t wn_make_refusal(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap);
size_t wn_make_reset(const uint8_t *pkt, size_t len, uint32_t seq, uint32_t ack, uint8_t *out, size_t cap);
static bool report_refused;
size_t wn_make_ask(const uint8_t *head, size_t head_len, uint32_t end, uint8_t last, uint8_t *out, size_t cap);
void wn_send_out(const uint8_t *pkt, size_t len, unsigned idx, unsigned sub);
extern bool wn_split_asks; /* split.c: the answers to the questions are seen */
extern void (*wn_idle_hook)(void); /* split.c: the wait for packets ran out */
static int report_alert; /* the code of the server's TLS alert (RFC 8446 6.2), 0 none */

static bool is_video_site(const char *host)
{
	static const char site[] = "googlevideo.com";
	const size_t n = sizeof(site) - 1;
	return !strncmp(host, site, n) && (!host[n] || host[n] == '#');
}

/* the service channel of a Discord call; latency.discord.media is a plain page */
static bool chat_site(const oconn *c)
{
	static const char zone[] = "discord.media";
	const size_t z = sizeof(zone) - 1;
	const char *name = c->sni[0] ? c->sni : c->host;
	size_t l = strlen(name);
	if (c->udp || !c->tls_client || c->quiet || l < z || strncasecmp(name, "latency.", 8) == 0) return false;
	return !strcasecmp(name + l - z, zone) && (l == z || name[l - z - 1] == '.');
}

static bool has_spare_servers(const oconn *c)
{
	return !c->udp && !c->quiet && is_video_site(c->host);
}

/* an outgoing packet: the refusal of the server as it would look now */
static void refusal_note(oconn *c, const struct dissect *dis)
{
	if (!(has_spare_servers(c) || (c->tls_client && !c->udp && !c->quiet && !c->rst_len)) || !dis->tcp || !dis->data_pkt) return;
	c->rst_len = wn_out_if(&c->rst_if, &c->rst_sub) ? (uint8_t)wn_make_refusal(dis->data_pkt, dis->len_pkt, c->rst, sizeof(c->rst)) : 0;
}

/* new data of the client: what a question to the server would repeat (orch_core.h orch_ask) */
static void ask_note(oconn *c, const struct dissect *dis)
{
	size_t head = dis->len_l3 + dis->len_l4;
	c->ask_len = 0;
	if (!wn_split_asks || c->quiet || !c->in_data || !dis->data_pkt || !dis->len_payload || head > sizeof(c->ask_head) || dis->len_pkt < head + dis->len_payload) return;
	if (!wn_out_if(&c->ask_if, &c->ask_sub)) return;
	memcpy(c->ask_head, dis->data_pkt, head);
	c->ask_last = dis->data_payload[dis->len_payload - 1];
	c->ask_end = ntohl(dis->tcp->th_seq) + (uint32_t)dis->len_payload;
	c->ask_len = (uint8_t)head;
}

/* a request waits: the server is asked whether it has it and whether it has answered */
static void ask_server(oconn *c, uint64_t ms)
{
	uint8_t pkt[sizeof(c->ask_head) + 1];
	if (!c->ask_len || !c->reqs || !c->t_wait_ms || c->client_fin || c->udp || !orch_ask_due(&c->ask, c->t_wait_ms, ms)) return;
	size_t n = wn_make_ask(c->ask_head, c->ask_len, c->ask_end, c->ask_last, pkt, sizeof(pkt));
	if (n) wn_send_out(pkt, n, c->ask_if, c->ask_sub);
}

/* its answer (redirect.c): the numbers say who keeps the page waiting */
void orch_ask_hook(const uint8_t *pkt, size_t len, size_t hl)
{
	oconn *c, *tmp;
	const uint8_t *t = pkt + hl;
	size_t al = hl == 40 && (pkt[0] >> 4) == 6 ? 16 : 4, src = al == 16 ? 8 : 12;
	if (len < hl + 20) return;
	HASH_ITER(hh, conns, c, tmp)
	{
		if (!c->ask.unanswered || !c->ask_len || ((c->ask_head[0] ^ pkt[0]) & 0xF0)) continue;
		const uint8_t *o = c->ask_head + (al == 16 ? 40 : (size_t)(c->ask_head[0] & 15) * 4);
		if (memcmp(o, t + 2, 2) || memcmp(o + 2, t, 2) || memcmp(c->ask_head + src, pkt + src + al, al) || memcmp(c->ask_head + src + al, pkt + src, al)) continue;
		uint32_t seq = (uint32_t)t[4] << 24 | (uint32_t)t[5] << 16 | (uint32_t)t[6] << 8 | t[7], ack = (uint32_t)t[8] << 24 | (uint32_t)t[9] << 16 | (uint32_t)t[10] << 8 | t[11];
		orch_ask_said(&c->ask, seq, ack, c->in_hi, c->ask_end, now_ms());
		return;
	}
}

static void refuse(oconn *c)
{
	if (c->rst_len) wn_send_in(c->rst, c->rst_len, c->rst_if, c->rst_sub);
	c->rst_len = 0;
}

/* who sent data when, by half-seconds of the last 32 s : whether the line lived while one connection stood */
#define HEARD_STEP_MS 500
static struct { uint64_t step; uint32_t ip[2]; } heard[64];
static uint32_t ip_mark(const char *ip)
{
	uint32_t h = 2166136261u;
	while (*ip) h = (h ^ (uint8_t)*ip++) * 16777619u;
	return h ? h : 1;
}
static void heard_note(const char *ip, uint64_t ms)
{
	uint64_t step = ms / HEARD_STEP_MS;
	uint32_t m = ip_mark(ip);
	int i = (int)(step % 64);
	if (heard[i].step != step) { heard[i].step = step; heard[i].ip[0] = m; heard[i].ip[1] = 0; }
	else if (heard[i].ip[0] != m) heard[i].ip[1] = m;
}
/* another server was heard early in this silence. Not "since it began" : when the whole line stood and came back, the others
 * are heard first and this server only at its next retransmission, up to twice the pause later (win10 2026-12-22: the line
 * stood 6 s, a connection that was about to go on was closed at 6.4 s) */
static bool heard_between(const char *ip, uint64_t from, uint64_t to)
{
	uint32_t m = ip_mark(ip);
	for (uint64_t s = from / HEARD_STEP_MS + 1; s < to / HEARD_STEP_MS; s++)
	{
		int i = (int)(s % 64);
		if (heard[i].step == s && (heard[i].ip[0] != m || heard[i].ip[1])) return true;
	}
	return false;
}
static bool others_heard(const char *ip, uint64_t quiet_from)
{
	return heard_between(ip, quiet_from + 1000, quiet_from + QUIET_MS - 500);
}
/* a video server that says nothing to the hello: the player has a spare one, and waiting the usual QUIET_S cost 5.2 s for each silent
 * server, most of all the time the site lost (orch_video_silent_ms). Only while other servers are heard: when the whole line stands,
 * it waits as before */
static double video_first_ms[2]; /* the usual first answer: of the ordinary strategies, of those with a small window (more round trips) */
static uint64_t video_until;     /* a hello to a video server may be unanswered till then: it is looked at more often (video_tick) */
static bool small_window(const oconn *c) { return !strncmp(orch_strategy_id(c->op->pool, c->strat), "wssize", 6); }
static uint64_t silence_enough(const oconn *c, uint64_t ms)
{
	return has_spare_servers(c) ? (uint64_t)orch_video_silent_ms(video_first_ms[small_window(c)],
		heard_between(c->ip, c->t_out_ms + 500, ms + HEARD_STEP_MS)) : QUIET_MS;
}

static void json_str(char *dst, size_t size, const char *s);
static void hang_say(const oconn *c, bool resumed, uint64_t ms)
{
	char host[ORCH_HOST_MAX * 2], app[100], line[600];
	json_str(host, sizeof(host), c->sni[0] ? c->sni : c->host);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":0,\"fail\":0,\"n\":0,\"in\":%llu,\"wait\":%llu,\"whole\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), resumed ? "resumed" : "hung", orch_pool_key(c->op->pool), host, orch_strategy_id(c->op->pool, c->strat),
		(unsigned long long)c->in_bytes, (unsigned long long)(ms - c->t_last_in_ms), !tls_incomplete(c), c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* a stream cut inside a record: nothing will come on it any more, but the program is not told. The browser keeps the
 * connection for the whole site (HTTP/2) and waits on it: in users' logs 2026-12-22 after 41 % of the cuts the program did
 * nothing at that site for two minutes, the strategy found meanwhile was of no use until the page was reloaded by hand. The
 * connection is closed for it, and it opens a new one at once. Only while other servers answer: a line that stands is no
 * cut, and the answer may go on. Silence before an answer is left alone: 3.6-30 % of such servers answered after all */
#define HANG_GIVE_UP_MS 20000
/* a request with no answer is the filter's work when nothing came after the handshake, or the answer stands in the cut zone,
 * and the strategy has not proven itself here: 9 % of such servers answered later, of a proven strategy 51 % (users' logs
 * 2026-12-22). After real answers a page may hold its request open on purpose */
static bool in_cut_zone(const oconn *c);
static bool swallowed(const oconn *c)
{
	double ok = 0, fail = 0;
	if (c->in_after_req >= ANSWER_MIN && !in_cut_zone(c)) return false;
	return !orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) || ok < 5 || ok <= 4 * fail;
}
/* a handshake cut half-way: the browser takes one reset silently and tries again, after the second it shows an error page
 * (win10 2026-12-22: page in 7.5 s after one, "connection reset" after two). One per site in a minute, then it waits as before */
#define HELLO_CLOSE_MS 60000
static bool hello_closed_lately(const char *sni, uint64_t ms)
{
	static struct { char sni[128]; uint64_t ms; } last[32];
	int old = 0;
	for (int i = 0; i < 32; i++)
	{
		if (last[i].ms && !strcmp(last[i].sni, sni))
		{
			if (ms - last[i].ms < HELLO_CLOSE_MS) return true;
			last[i].ms = ms;
			return false;
		}
		if (last[i].ms < last[old].ms) old = i;
	}
	snprintf(last[old].sni, sizeof(last[old].sni), "%.127s", sni);
	last[old].ms = ms;
	return false;
}
static bool address_busy(const oconn *c);
/* the request the server owes an answer to has waited too long (orch_ask_patience for a video server) */
static bool asked_in_vain(const oconn *c, uint64_t ms)
{
	double ok = 0, fail = 0;
	int patience = QUIET_MS;
	if (!c->t_wait_ms || ms - c->t_wait_ms < QUIET_MS) return false;
	/* the server itself says that it has the request and has sent nothing yet: no strategy would make it faster. A video server
	 * keeps its own limit, its player has a spare one to go to */
	if (!is_video_site(c->host) && orch_ask_holds(&c->ask, c->t_wait_ms, ms)) return false;
	/* a file is being sent: the server answers when it has all of it. The engine follows only the first packets of the client
	 * and took the rest of the upload for silence */
	if (address_busy(c)) return false;
	/* a video server that does not even answer the questions about it, while others are heard or for longer */
	if (is_video_site(c->host) && orch_ask_gone(&c->ask, c->t_wait_ms, ms, heard_between(c->ip, c->t_wait_ms + 1000, ms))) return true;
	if (c->reqs)
	{
		orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail);
		patience = orch_ask_patience(ok, fail, c->ask_resent, is_video_site(c->host), orch_app_browser(c->app));
	}
	return ms - c->t_wait_ms >= (uint64_t)patience;
}

static void hang_check(oconn *c, uint64_t ms)
{
	if (!c->hang) return;
	uint64_t quiet = ms - c->t_last_in_ms;
	if (c->client_fin || c->st.off || !c->rst_len || quiet >= HANG_GIVE_UP_MS) { c->hang = false; return; }
	unsigned after = orch_close_after_ms(orch_app_browser(c->app), c->hang_cut);
	if (!after) { c->hang = false; return; }
	if (quiet < after || !others_heard(c->ip, c->t_last_in_ms)) return;
	if (!c->out_after_in && hello_closed_lately(c->sni[0] ? c->sni : c->host, ms)) { c->hang = false; return; }
	uint8_t rst[60];
	/* the reset is taken only at the byte the client waits for: the end of what came in order, not the highest one */
	size_t n = wn_make_reset(c->rst, c->rst_len, c->st.next, c->out_end, rst, sizeof(rst));
	if (n) { wn_send_in(rst, n, c->rst_if, c->rst_sub); hang_say(c, false, ms); }
	c->hang = false;
	c->rst_len = 0;
}

static double report_off;       /* seconds QUIC of the site is off after this failure (orch_quic_stuck), 0 none */

static const char *arg_get(const struct func_list *f, const char *name)
{
	const struct str2_list *a;
	LIST_FOREACH(a, &f->args, next)
		if (a->str1 && !strcmp(a->str1, name)) return a->str2 ? a->str2 : "";
	return NULL;
}
static int arg_int(const struct func_list *f, const char *name, int def)
{
	const char *v = arg_get(f, name);
	return (v && *v) ? (int)strtol(v, NULL, 0) : def;
}

static bool is_pipe(const char *p)
{
	return (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') && p[2] == '.' && (p[3] == '\\' || p[3] == '/');
}
/* the folder of db= and events= : nobody else creates it. A pipe (\\.\pipe\...) is the business of the program that creates it */
static void prepare_dir(const char *path)
{
	char dir[PATH_MAX];
	if (!path || !*path || is_pipe(path)) return;
	snprintf(dir, sizeof(dir), "%s", path);
	char *slash = NULL;
	for (char *c = dir; *c; c++) if (*c == '/' || *c == '\\') slash = c;
	if (!slash) return;
	*slash = 0;
	if (mkdir(dir, 0755) && errno != EEXIST)
		DLOG_ERR("orchestra: cannot create the folder '%s'\n", dir);
}
/* Upstream gives up the administrator rights here (privileges removed, low integrity) and starts Lua without them. Ours keeps them
 * (owner's decision 2026-12-27): everything opened later was refused on some computers - the Lua files (the engine died at every start,
 * 0xE24C4A02), the lists, the database of the orchestrator in a folder without the low label. Only the job stays: the engine starts no
 * other programs. winws 1 never gave its rights up. */
BOOL JobSandbox(void);
bool __wrap_win_sandbox(void)
{
	static bool prepared;
	if (prepared) return true;
	prepared = true;
	lua_read_init_script_files();
	const struct desync_profile_list *dpl;
	const struct func_list *f;
	LIST_FOREACH(dpl, &params.desync_profiles, next)
		LIST_FOREACH(f, &dpl->dp.lua_desync, next)
			if (!strcmp(f->func, ORCH_FUNC))
			{
				prepare_dir(arg_get(f, "db"));
				prepare_dir(arg_get(f, "events"));
			}
	if (!JobSandbox())
		DLOG_ERR("cannot forbid starting other programs. error %u, the engine works on\n", w_win32_error);
	return true;
}

static void json_str(char *dst, size_t size, const char *s)
{
	size_t j = 0;
	for (; s && *s && j + 7 < size; s++)
	{
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') { dst[j++] = '\\'; dst[j++] = c; }
		else if (c < 0x20) j += snprintf(dst + j, size - j, "\\u%04x", c);
		else dst[j++] = c;
	}
	dst[j] = 0;
}

static const char *ask_word(const orch_ask *a)
{
	static const char *const words[] = { "", "held", "lost", "unheard" };
	return words[a->said];
}

static void on_event(void *ud, const orch_event *ev)
{
	static const char *names[] = { "choose", "success", "fail", "lock", "unlock", "dpi_changed", "reset", "faster", "server", "late", "relock", "part" };
	char host[ORCH_HOST_MAX * 2], strat[ORCH_ID_MAX * 2], line[1000];
	(void)ud;
	if (quiet_now) return;
	json_str(host, sizeof(host), ev->host ? ev->host : "");
	json_str(strat, sizeof(strat), ev->strategy ? ev->strategy : "");
	int len = snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":%.2f,\"fail\":%.2f,\"n\":%d",
		now_wall(), names[ev->kind], ev->pool, host, strat, ev->ok, ev->fail, ev->n);
	if (report_guess && ev->kind == ORCH_EV_CHOOSE && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"guess\":1");
	/* the lock moved to a faster strategy, or a probe tries one: which one it beats and how fast both are here */
	if (ev->from && len > 0 && (size_t)len < sizeof(line))
	{
		char f[ORCH_ID_MAX * 2];
		json_str(f, sizeof(f), ev->from);
		len += snprintf(line + len, sizeof(line) - len, ",\"from\":\"%s\",\"ms_old\":%.0f,\"ms_new\":%.0f,\"kbs_old\":%.0f,\"kbs_new\":%.0f",
			f, ev->ms_old, ev->ms_new, ev->kbs_old, ev->kbs_new);
	}
	if (report_why && (ev->kind == ORCH_EV_SUCCESS || ev->kind == ORCH_EV_FAIL) && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"why\":\"%s\",\"in\":%llu", report_why, (unsigned long long)report_in);
	if (report_loc[0] && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
	{
		char l[ORCH_HOST_MAX * 2];
		json_str(l, sizeof(l), report_loc);
		len += snprintf(line + len, sizeof(line) - len, ",\"loc\":\"%s\"", l);
	}
	if (report_acked && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"sent\":%u,\"acked\":%u,\"reset\":%d", report_sent, report_acked, wn_rst_want ? 1 : 0);
	if (report_conn && report_conn->vping && (ev->kind == ORCH_EV_SUCCESS || ev->kind == ORCH_EV_FAIL) && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"ping\":%d,\"pings\":%d,\"pongs\":%d,\"silent\":%lld",
			report_conn->vpong ? report_conn->vrtt : -1, report_conn->vping, report_conn->vpong,
			report_conn->t_last_in_ms ? (long long)(now_ms() - report_conn->t_last_in_ms) : -1LL);
	if (report_alert && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"alert\":%d", report_alert);
	if (report_refused && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"refused\":1");
	/* a lost lock: what it had and which server took it (a user's log 2026-12-22 showed only "3 failures in a row") */
	if (report_conn && report_conn->op && report_conn->op->pool && ev->kind == ORCH_EV_UNLOCK && ev->n && ev->n != -2 && len > 0 && (size_t)len < sizeof(line))
	{
		int had, held;
		orch_unlock_facts(report_conn->op->pool, &had, &held);
		len += snprintf(line + len, sizeof(line) - len, ",\"had\":%d,\"held\":%d,\"ip\":\"%s\"", had, held, report_conn->ip);
	}
	if (report_off > 0 && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"off\":%.0f", report_off);
	{
		const char *app = ev->kind == ORCH_EV_CHOOSE ? report_app
			: (ev->kind == ORCH_EV_SUCCESS || ev->kind == ORCH_EV_FAIL || ev->kind == ORCH_EV_LATE) && report_conn ? report_conn->app : NULL;
		if (app && *app && len > 0 && (size_t)len < sizeof(line))
		{
			char a[100];
			json_str(a, sizeof(a), app);
			len += snprintf(line + len, sizeof(line) - len, ",\"app\":\"%s\"", a);
		}
	}
	if (report_conn && (ev->kind == ORCH_EV_SUCCESS || ev->kind == ORCH_EV_FAIL || ev->kind == ORCH_EV_LATE) && len > 0 && (size_t)len < sizeof(line))
	{
		const oconn *c = report_conn;
		uint64_t now = now_ms();
		long ttfb = c->t_in_ms && c->t_out_ms ? (long)(c->t_in_ms - c->t_out_ms) : -1;
		long dur = c->t_out_ms ? (long)(now - c->t_out_ms) : -1;
		/* answer speed after its first byte, KB/s : a flat low value is throttling */
		long span = c->t_in_ms ? (long)busy_ms(c) : 0, tail = (long)busy_tail_ms(c);
		long kbs = span >= 500 ? (long)(c->in_bytes * 1000 / 1024 / (uint64_t)span) : -1;
		/* after the first burst the speed is what a policer leaves */
		if (tail > 200 && c->in_bytes > THROTTLE_HEAD)
			kbs = (long)((c->in_bytes - THROTTLE_HEAD) * 1000 / 1024 / (uint64_t)tail);
		/* req: requests the browser sent after the server spoke (1 = only the handshake finish + first request);
		 * wait: how long the oldest unanswered request waits, ms (-1 none): "the handshake passed, the data
		 * was swallowed" reads as req 1, wait 4000 */
		long wait = c->t_wait_ms ? (long)(now - c->t_wait_ms) : -1;
		len += snprintf(line + len, sizeof(line) - len, ",\"ip\":\"%s\",\"port\":%u,\"ttfb\":%ld,\"dur\":%ld,\"out\":%llu,\"inr\":%d,\"rec\":%d,\"kbs\":%ld,\"req\":%d,\"wait\":%ld",
			c->ip, (unsigned)c->port, ttfb, dur, (unsigned long long)c->out_bytes, c->st.resent, c->st.records, kbs, c->reqs, wait);
		if (c->retrans && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"resent\":%d", c->retrans);
		/* holes: pieces of the answer that came before their turn (losses on the way); idle: how long the server had nothing
		 * to say between its answers, ms (not counted into the speed) */
		if (c->st.holes && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"holes\":%d", c->st.holes);
		/* did the request that got no answer reach the server (0 resends: it did), and how long one waited for an answer that came */
		if (ev->kind == ORCH_EV_FAIL && c->t_wait_ms && c->reqs && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"ask_resent\":%d", c->ask_resent);
		if (c->held_ms >= 2000 && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"held\":%u", c->held_ms);
		/* what the server said when it was asked (ask_server), and after how long: "said" is why the answer is late */
		if (c->ask.sent && (ev->kind != ORCH_EV_SUCCESS || c->held_ms >= 2000) && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"asked\":%d,\"said\":\"%s\",\"said_ms\":%u,\"missing\":%u", c->ask.sent, ask_word(&c->ask), c->ask.rtt_ms, c->ask.missing);
		/* it waited and was never asked: why (the client had closed its side, or its last packet was not kept). And no other server
		 * was heard meanwhile: the wait was longer for that (orch_ask_gone) */
		if (ev->kind == ORCH_EV_FAIL && c->reqs && c->t_wait_ms && !c->udp && now - c->t_wait_ms >= QUIET_MS && len > 0 && (size_t)len < sizeof(line))
		{
			if (!c->ask.sent) len += snprintf(line + len, sizeof(line) - len, ",\"unasked\":\"%s\"", c->client_fin ? "left" : !c->ask_len ? "no_packet" : "late");
			else if (!heard_between(c->ip, c->t_wait_ms + 1000, now)) len += snprintf(line + len, sizeof(line) - len, ",\"alone\":1");
		}
		if (c->gap_ms >= 700 && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"gap\":%u", c->gap_ms);
		if (c->idle_ms >= 500 && len > 0 && (size_t)len < sizeof(line))
			len += snprintf(line + len, sizeof(line) - len, ",\"idle\":%llu", (unsigned long long)c->idle_ms);
		/* the full name the browser asked for: the key is cut to the site (ei.phncdn.com is learned as phncdn.com),
		 * the log shows which server of the site it was (owner 2026-12-19: «улучши логи чтобы понять как работало») */
		if (c->sni[0] && strcmp(c->sni, c->host) && len > 0 && (size_t)len < sizeof(line))
		{
			char s[ORCH_HOST_MAX * 2];
			json_str(s, sizeof(s), c->sni);
			len += snprintf(line + len, sizeof(line) - len, ",\"sni\":\"%s\"", s);
		}
	}
	/* which server of the site it was decided on: a lock, a lost lock, a choice of its own (owner 2026-12-22: "write the
	 * exact googlevideo, it has a sub-address") */
	if ((ev->kind == ORCH_EV_LOCK || ev->kind == ORCH_EV_UNLOCK || ev->kind == ORCH_EV_SERVER || ev->kind == ORCH_EV_FASTER) &&
	    report_conn && report_conn->sni[0] && strcmp(report_conn->sni, report_conn->host) && len > 0 && (size_t)len < sizeof(line))
	{
		char s[ORCH_HOST_MAX * 2];
		json_str(s, sizeof(s), report_conn->sni);
		len += snprintf(line + len, sizeof(line) - len, ",\"sni\":\"%s\"", s);
	}
	if (report_syn_ip && ev->kind == ORCH_EV_FAIL && len > 0 && (size_t)len < sizeof(line))
	{
		char s[ORCH_HOST_MAX * 2], a[100];
		json_str(s, sizeof(s), report_syn_sni);
		json_str(a, sizeof(a), report_syn_app);
		len += snprintf(line + len, sizeof(line) - len, ",\"ip\":\"%s\",\"port\":%u%s%s%s%s%s%s", report_syn_ip, (unsigned)report_syn_port,
			*s ? ",\"sni\":\"" : "", s, *s ? "\"" : "", *a ? ",\"app\":\"" : "", a, *a ? "\"" : "");
	}
	if (ev->kind == ORCH_EV_PART && report_conn && len > 0 && (size_t)len < sizeof(line))
		len += snprintf(line + len, sizeof(line) - len, ",\"ip\":\"%s\",\"net\":\"%s\"", report_conn->ip, report_conn->net);
	if (len > 0 && (size_t)len < sizeof(line) - 1) { line[len] = '}'; line[len + 1] = 0; }
	if (ev->kind != ORCH_EV_CHOOSE) DLOG("orchestra: %s\n", line);
	/* a choice is written only while a site is being learned (a locked site emits none), with its reason */
	orch_events_put(line);
	switch (ev->kind)
	{
		case ORCH_EV_CHOOSE: counters.chooses++; break;
		case ORCH_EV_SUCCESS: counters.successes++; break;
		case ORCH_EV_FAIL: counters.fails++; break;
		case ORCH_EV_LOCK: counters.locks++; break;
		case ORCH_EV_UNLOCK: counters.unlocks++; break;
		case ORCH_EV_DPI_CHANGED: counters.dpi_changes++; break;
		case ORCH_EV_FASTER: counters.locks++; break; /* a lock moved: counted as a lock */
		case ORCH_EV_LATE: if (counters.fails) counters.fails--; break; /* a failure taken back */
		case ORCH_EV_RESET:
			for (int i = 0; i < npools; i++)
				if (!strcmp(orch_pool_key(pools[i]), ev->pool)) orch_store_forget(pools[i], ev->host);
			break;
		case ORCH_EV_SERVER: case ORCH_EV_PART: break;
		case ORCH_EV_RELOCK: if (counters.unlocks) counters.unlocks--; break;
	}
}

static orch_pool *pool_get(const char *key)
{
	for (int i = 0; i < npools; i++)
		if (!strcmp(orch_pool_key(pools[i]), key)) return pools[i];
	if (npools == MAX_POOLS) return NULL;
	orch_config cfg;
	orch_config_default(&cfg);
	orch_pool *p = orch_pool_create(key, &cfg, (uint64_t)time(NULL) * 2654435761ULL ^ (uint64_t)(uintptr_t)&cfg);
	if (!p) return NULL;
	orch_pool_set_event_cb(p, on_event, NULL);
	pools[npools++] = p;
	return p;
}

/* how heavy one instance of a strategy is: one Lua call, plus the packets it sends (a fake or a send times its repeats),
 * the parts it cuts the request into and an overlap. A rough count, it only orders strategies that work about as well */
#define UNKNOWN_COST 8
static int instance_cost(const struct func_list *f)
{
	/* the plain tricks of zapret-antidpi.lua: their arguments say what they send. A composite function of the
	 * program's own Lua (tls_aggressive, http_mgts_combo ...) sends what its code decides: counted as an average
	 * strategy, never as a light one (win10 2026-12-21: tls_aggressive came out as weight 1 and won every tie) */
	static const char *const plain[] = { "send", "pktmod", "http_domcase", "http_hostcase", "http_methodeol", "http_unixeol",
		"synack_split", "synack", "wsize", "wssize", "syndata", "rst", "fake", "multisplit", "multidisorder",
		"multidisorder_legacy", "hostfakesplit", "fakedsplit", "fakeddisorder", "tcpseg", "oob", "udplen", "dht_dn", NULL };
	const char *fn = f->func;
	if (!strcmp(fn, "pass") || !strcmp(fn, "drop")) return 0;
	bool known = false;
	for (int i = 0; plain[i] && !known; i++) known = !strcmp(fn, plain[i]);
	if (!known) return UNKNOWN_COST;
	int c = 1;
	if (strstr(fn, "fake") || strstr(fn, "send") || strstr(fn, "syndata") || strstr(fn, "flood") || strstr(fn, "garbage") ||
	    strstr(fn, "pipeline"))
	{
		int r = arg_int(f, "repeats", 1);
		c += r < 1 ? 1 : r > 100 ? 100 : r;
	}
	const char *pos = arg_get(f, "pos");
	if (pos) { c++; for (const char *s = pos; *s; s++) c += *s == ','; }
	else if (strstr(fn, "split") || strstr(fn, "disorder")) c++;
	if (arg_get(f, "seqovl")) c++;
	return c;
}

/* it cuts or reorders the real request and sends nothing of its own (orch_strategy_set_plain) */
static bool instance_plain(const struct func_list *f)
{
	static const char *const cut[] = { "multisplit", "multidisorder", "multidisorder_legacy", "tcpseg", NULL };
	for (int i = 0; cut[i]; i++) if (!strcmp(f->func, cut[i])) return true;
	return false;
}

static enum orch_tier tier_of(const char *s)
{
	if (!s || !*s) return ORCH_TIER_STOCK;
	switch (tolower((unsigned char)*s))
	{
		case 'r': case '0': return ORCH_TIER_RECOMMENDED;
		case 's': case '1': return ORCH_TIER_STABLE;
		case 'e': case '3': return ORCH_TIER_EXPERIMENTAL;
		default: return ORCH_TIER_STOCK;
	}
}

/* networks of Russian services (lists/ipset-ru-white.txt, refreshed at every build; owner 2026-12-19 «айпсеты точнее»):
 * a new site there tries "no bypass" first (orch_choose_home). Sorted, merged ranges: one binary search per new connection */
typedef struct { uint8_t lo[16], hi[16]; } home_range;
typedef struct { home_range *r4, *r6; size_t n4, n6; } home_nets;
static home_range *home4, *home6;
static size_t nhome4, nhome6;
/* the file, and when it was last read: an update can put the file in place a moment after the engine starts
 * (the owner's PC 2026-12-19: the list appeared at 20:20:48.9, the engine read its config at 20:20:48.1, and every
 * Russian site kept its bypass strategy); while the list is empty it is read again once a minute */
static char home_path[512];
static time_t home_read_at;

static int home_cmp(const void *a, const void *b) { return memcmp(((const home_range *)a)->lo, ((const home_range *)b)->lo, 16); }

static size_t home_merge(home_range *r, size_t n)
{
	if (!n) return 0;
	qsort(r, n, sizeof(*r), home_cmp);
	size_t j = 0;
	for (size_t i = 1; i < n; i++)
	{
		if (memcmp(r[i].lo, r[j].hi, 16) <= 0) { if (memcmp(r[i].hi, r[j].hi, 16) > 0) memcpy(r[j].hi, r[i].hi, 16); }
		else r[++j] = r[i];
	}
	return j + 1;
}

static bool read_home(const char *file, home_nets *h)
{
	char line[128];
	size_t cap4 = 0, cap6 = 0;
	memset(h, 0, sizeof(*h));
	if (*file == '@') file++;
	FILE *F = fopen(file, "rt");
	if (!F) return false;
	while (fgets(line, sizeof(line), F))
	{
		char *s = line, *slash;
		while (isspace((unsigned char)*s)) s++;
		s[strcspn(s, " \t\r\n#")] = 0;
		if (!*s) continue;
		int bits = -1;
		if ((slash = strchr(s, '/'))) { *slash = 0; bits = atoi(slash + 1); }
		home_range r;
		memset(&r, 0, sizeof(r));
		bool v6 = strchr(s, ':') != NULL;
		int len = v6 ? 16 : 4;
		if (inet_pton(v6 ? AF_INET6 : AF_INET, s, r.lo + (v6 ? 0 : 12)) != 1) continue;
		if (bits < 0 || bits > len * 8) bits = len * 8;
		memcpy(r.hi, r.lo, 16);
		for (int b = bits; b < len * 8; b++)
		{
			int byte = (v6 ? 0 : 12) + b / 8;
			r.lo[byte] &= (uint8_t)~(0x80 >> (b % 8));
			r.hi[byte] |= (uint8_t)(0x80 >> (b % 8));
		}
		home_range **arr = v6 ? &h->r6 : &h->r4;
		size_t *n = v6 ? &h->n6 : &h->n4, *cap = v6 ? &cap6 : &cap4;
		if (*n == *cap)
		{
			size_t nc = *cap ? *cap * 2 : 4096;
			home_range *g = realloc(*arr, nc * sizeof(**arr));
			if (!g) break;
			*arr = g; *cap = nc;
		}
		(*arr)[(*n)++] = r;
	}
	fclose(F);
	h->n4 = home_merge(h->r4, h->n4);
	h->n6 = home_merge(h->r6, h->n6);
	return true;
}

static void take_home(const home_nets *h)
{
	free(home4);
	free(home6);
	home4 = h->r4; home6 = h->r6; nhome4 = h->n4; nhome6 = h->n6;
	DLOG("orchestra: home ipset: %zu IPv4 and %zu IPv6 ranges\n", nhome4, nhome6);
}

static bool ip_home(const char *ip)
{
	uint8_t x[16] = { 0 };
	bool v6 = strchr(ip, ':') != NULL;
	if (inet_pton(v6 ? AF_INET6 : AF_INET, ip, x + (v6 ? 0 : 12)) != 1) return false;
	const home_range *r = v6 ? home6 : home4;
	size_t lo = 0, hi = v6 ? nhome6 : nhome4;
	while (lo < hi) /* the last range starting at or before x */
	{
		size_t mid = (lo + hi) / 2;
		if (memcmp(r[mid].lo, x, 16) <= 0) lo = mid + 1; else hi = mid;
	}
	return lo > 0 && memcmp(x, r[lo - 1].hi, 16) <= 0;
}

/* addresses the program proved closed by IP (its layered probe: no answer to a connect twice and again after a pause,
 * while other addresses answer). No strategy opens them: a connection there gets none and teaches nothing (owner
 * 2026-12-20: an xray user's DNS checks spent 333 strategies on one closed address). The program writes the file
 * ("ip until-epoch" per line) and the engine reads it again when it changes; a line past its time is ignored */
#define CLOSED_MAX 256
typedef struct { struct { char ip[48]; time_t until; } a[CLOSED_MAX]; int n; } closed_list;
static closed_list closed;
static char closed_path[512];
static time_t closed_mtime, closed_checked;

/* true: the file has changed, here is what it says now */
static bool read_closed(closed_list *l)
{
	struct stat st;
	if (stat(closed_path, &st) || st.st_mtime == closed_mtime) return false;
	closed_mtime = st.st_mtime;
	FILE *F = fopen(closed_path, "rt");
	if (!F) return false;
	char line[128], ip[48];
	long long until;
	l->n = 0;
	while (l->n < CLOSED_MAX && fgets(line, sizeof(line), F))
		if (sscanf(line, "%47s %lld", ip, &until) == 2 && until > (long long)time(NULL))
		{
			snprintf(l->a[l->n].ip, sizeof(l->a[l->n].ip), "%s", ip);
			l->a[l->n++].until = (time_t)until;
		}
	fclose(F);
	return true;
}

static void take_closed(const closed_list *l)
{
	closed = *l;
	DLOG("orchestra: %d address(es) closed by IP: no strategies there\n", closed.n);
}

static bool ip_closed(const char *ip)
{
	if (!closed.n || !ip || !*ip) return false;
	time_t now = time(NULL);
	for (int i = 0; i < closed.n; i++)
		if (closed.a[i].until > now && !strcmp(closed.a[i].ip, ip)) return true;
	return false;
}

/* shared hints of the report server (ZapretGUI auto reports, owner 2026-12-21): what worked for other people on the same
 * provider, for a site, a server subnet (/24, /48) and a protocol. The program writes the file (lines «T|S|P <tab> pool
 * <tab> key <tab> id,id,...», the best first) and the engine reads it again when it changes (checked at most every 30 s
 * on the packet path; nothing is parsed per connection). Used only for a site where nothing works yet (orch_choose_hinted) */
#define HINTS_MAX 60000
typedef struct { char kind; const char *pool, *key, *ids; } hint_row;
typedef struct { hint_row *rows; int n; char *buf; } hint_table;
static hint_row *hint_rows;
static int nhints;
static char *hints_buf;
static char hints_path[512];
static time_t hints_mtime, hints_checked;

static int hint_cmp(const void *a, const void *b)
{
	const hint_row *x = a, *y = b;
	if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
	int c = strcmp(x->pool, y->pool);
	return c ? c : strcmp(x->key, y->key);
}

static bool read_hints(hint_table *t)
{
	struct stat st;
	if (stat(hints_path, &st) || st.st_mtime == hints_mtime) return false;
	hints_mtime = st.st_mtime;
	if (st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) return false;
	FILE *F = fopen(hints_path, "rb");
	if (!F) return false;
	char *buf = malloc((size_t)st.st_size + 1);
	hint_row *rows = malloc(sizeof(hint_row) * HINTS_MAX);
	size_t got = buf ? fread(buf, 1, (size_t)st.st_size, F) : 0;
	fclose(F);
	if (!buf || !rows) { free(buf); free(rows); return false; }
	buf[got] = 0;
	int n = 0;
	for (char *line = buf, *next; line && *line && n < HINTS_MAX; line = next)
	{
		next = strchr(line, '\n');
		if (next) *next++ = 0;
		size_t len = strlen(line);
		if (len && line[len - 1] == '\r') line[len - 1] = 0;
		char *f[4] = { line, NULL, NULL, NULL };
		for (int k = 1; k < 4 && f[k - 1]; k++) { f[k] = strchr(f[k - 1], '\t'); if (f[k]) *f[k]++ = 0; }
		if (!f[3] || (line[0] != 'T' && line[0] != 'S' && line[0] != 'P') || line[1]) continue;
		rows[n].kind = line[0];
		rows[n].pool = f[1];
		rows[n].key = f[2];
		rows[n].ids = f[3];
		n++;
	}
	qsort(rows, (size_t)n, sizeof(hint_row), hint_cmp);
	t->rows = rows;
	t->buf = buf;
	t->n = n;
	return true;
}

static void take_hints(const hint_table *t)
{
	free(hint_rows);
	free(hints_buf);
	hint_rows = t->rows;
	hints_buf = t->buf;
	nhints = t->n;
	DLOG("orchestra: %d shared hint line(s) of the report server\n", nhints);
}

static const char *hint_ids(char kind, const char *pool, const char *key)
{
	if (!nhints || !key || !*key) return NULL;
	hint_row k = { kind, pool, key, NULL };
	const hint_row *r = bsearch(&k, hint_rows, (size_t)nhints, sizeof(hint_row), hint_cmp);
	return r ? r->ids : NULL;
}

static void hint_apply(orch_pool *p, const char *ids, const signed char *ranks, signed char *out, int n)
{
	char id[ORCH_ID_MAX];
	for (int k = 0; ids && *ids && k < 5; k++)
	{
		const char *end = strchr(ids, ',');
		size_t len = end ? (size_t)(end - ids) : strlen(ids);
		if (len && len < sizeof(id))
		{
			memcpy(id, ids, len);
			id[len] = 0;
			int idx = orch_strategy_find(p, id);
			if (idx >= 0 && idx < n && out[idx] < ranks[k]) out[idx] = ranks[k];
		}
		ids = end ? end + 1 : NULL;
	}
}

/* the server subnet the report server counts by: /24 for IPv4, /48 for IPv6 (as Python's ipaddress writes it) */
static void hint_subnet(char *dst, size_t size, const char *ip)
{
	*dst = 0;
	if (!ip || !*ip) return;
	if (strchr(ip, ':'))
	{
		struct in6_addr a;
		char buf[INET6_ADDRSTRLEN];
		if (inet_pton(AF_INET6, ip, &a) != 1) return;
		memset(a.s6_addr + 6, 0, 10);
		if (inet_ntop(AF_INET6, &a, buf, sizeof(buf))) snprintf(dst, size, "%s/48", buf);
	}
	else
	{
		unsigned a, b, c;
		if (sscanf(ip, "%u.%u.%u.", &a, &b, &c) == 3) snprintf(dst, size, "%u.%u.%u.0/24", a, b, c);
	}
}

/* the engine looks at these files again while it runs. The look and the reading are made by a thread of its own: with a busy disk
 * they took 3-7 s, each time on the first packet of a new connection, and the whole network of the computer stood (users' reports
 * 2026-12-25, 22.0.1.105). The engine only asks, and takes a finished table with one of the next connections */
enum { FILE_CLOSED = 1, FILE_HINTS = 2, FILE_HOME = 4 };
static pthread_mutex_t files_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t files_cond = PTHREAD_COND_INITIALIZER;
static unsigned files_asked;
static volatile unsigned files_ready;
static bool files_run;
static closed_list new_closed;
static hint_table new_hints;
static home_nets new_home;

static void *files_main(void *arg)
{
	(void)arg;
	static closed_list c;
	hint_table t;
	home_nets h;
	pthread_mutex_lock(&files_mtx);
	for (;;)
	{
		/* a table the engine has not taken yet is not read again */
		unsigned what = files_asked & ~files_ready;
		files_asked = 0;
		if (!what) { pthread_cond_wait(&files_cond, &files_mtx); continue; }
		pthread_mutex_unlock(&files_mtx);
		unsigned done = 0;
		if ((what & FILE_CLOSED) && read_closed(&c)) done |= FILE_CLOSED;
		if ((what & FILE_HINTS) && read_hints(&t)) done |= FILE_HINTS;
		if ((what & FILE_HOME) && read_home(home_path, &h)) done |= FILE_HOME;
		pthread_mutex_lock(&files_mtx);
		if (done & FILE_CLOSED) new_closed = c;
		if (done & FILE_HINTS) new_hints = t;
		if (done & FILE_HOME) new_home = h;
		files_ready |= done;
	}
	return NULL;
}

/* before the first packet; the files themselves have been read by then (profile_get) */
static void files_start(void)
{
	pthread_t th;
	if (files_run || (!closed_path[0] && !hints_path[0] && !home_path[0])) return;
	if (!pthread_create(&th, NULL, files_main, NULL)) { pthread_detach(th); files_run = true; }
}

/* Windows was slow to say whose a connection is, and the engine went on without the answer: said once a minute at most */
bool wn_ask_slow(unsigned *ms, unsigned *n); /* applist_fast.c */
unsigned wn_memory_load(void); /* batch.c */
static void asks_say(time_t now)
{
	static time_t said;
	unsigned ms, n;
	char line[200];
	if ((said && now - said < 60) || !wn_ask_slow(&ms, &n) || ms < 100) return;
	said = now;
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"ask_slow\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%u,\"ms\":%u,\"ram\":%u}", now_wall(), n, ms, wn_memory_load());
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* with every new connection */
static void files_refresh(void)
{
	time_t now = time(NULL);
	unsigned ask = 0;
	asks_say(now);
	if (!files_run) return;
	if (closed_path[0] && now - closed_checked >= 2) { closed_checked = now; ask |= FILE_CLOSED; }
	if (hints_path[0] && now - hints_checked >= 30) { hints_checked = now; ask |= FILE_HINTS; }
	if (home_path[0] && !nhome4 && !nhome6 && now - home_read_at >= 60) { home_read_at = now; ask |= FILE_HOME; }
	if (!ask && !files_ready) return;
	pthread_mutex_lock(&files_mtx);
	if (files_ready & FILE_CLOSED) take_closed(&new_closed);
	if (files_ready & FILE_HINTS) take_hints(&new_hints);
	if (files_ready & FILE_HOME) take_home(&new_home);
	files_ready = 0;
	if (ask) { files_asked |= ask; pthread_cond_signal(&files_cond); }
	pthread_mutex_unlock(&files_mtx);
}

/* ranks of this connection's strategies from the hints: the site's own list first (5..1), then its server subnet
 * (4..1); the list of the protocol on this provider (2, 1) only when neither is known: it is made of the sites that open,
 * and on googlevideo.com its leaders, never good there, went before the site's own ones (ZAP-0488 2026-12-22: 33 strategies
 * in two minutes). False when no hint applies */
static bool hints_for(orch_pool *p, const char *host, const char *ip, signed char *out, int n)
{
	static const signed char rank_site[5] = { 5, 4, 3, 2, 1 }, rank_net[5] = { 4, 3, 2, 2, 1 }, rank_proto[5] = { 2, 1, 1, 1, 1 };
	if (!nhints || n <= 0) return false;
	memset(out, 0, (size_t)n);
	const char *pool = orch_pool_key(p);
	char subnet[64];
	hint_subnet(subnet, sizeof(subnet), ip);
	hint_apply(p, hint_ids('T', pool, host), rank_site, out, n);
	if (*subnet && strcmp(subnet, host)) hint_apply(p, hint_ids('S', pool, subnet), rank_net, out, n);
	for (int i = 0; i < n; i++) if (out[i] > 0) return true;
	hint_apply(p, hint_ids('P', pool, "-"), rank_proto, out, n);
	for (int i = 0; i < n; i++) if (out[i] > 0) return true;
	return false;
}

/* is id among the first n of "a,b,c" ? */
static bool ids_have(const char *ids, const char *id, size_t len, int n)
{
	for (int k = 0; ids && *ids && k < n; k++)
	{
		size_t l = strcspn(ids, ",");
		if (l == len && !strncmp(ids, id, l)) return true;
		ids += l + (ids[l] == ',');
	}
	return false;
}

/* the best strategy of other people on this very subnet is one of the two best of the whole site, and the lock is not even among
 * the five of the subnet: such servers are silent to the usual strategies (orch_server_hard) */
static bool hard_server(orch_pool *p, const char *host, const char *ip)
{
	int lock = nhints ? orch_host_lock(p, host) : -1;
	if (lock < 0) return false;
	char subnet[64];
	hint_subnet(subnet, sizeof(subnet), ip);
	const char *pool = orch_pool_key(p), *site = hint_ids('T', pool, host), *net = *subnet ? hint_ids('S', pool, subnet) : NULL;
	if (!site || !net) return false;
	const char *mine = orch_strategy_id(p, lock);
	return ids_have(site, net, strcspn(net, ","), 2) && !ids_have(net, mine, strlen(mine), 5);
}

/* Google's own video servers over IPv4 (the caches of the providers are other networks). Reports of 25-26.12.2026, 401 people: the
 * wssize strategies fail there in 21 % of the tries, all the others in 69 %; better at each of the 35 providers that have both and
 * for 72 of 79 people, worse for one. The hints said so only where the provider has enough people, and the lock came first.
 * Only the networks whose empty ACKs the engine sees (winfix.c): elsewhere the window stays small and the video crawls */
static bool google_video(const oprofile *op, const char *host, const char *ip)
{
	return !op->voice && !strcmp(host, "googlevideo.com") && (!strncmp(ip, "74.125.", 7) || !strncmp(ip, "173.194.", 8));
}

static const char *const video_first[] = { "wssize_1_1_multisplit_complex", "wssize_1_1_multidisorder_complex" };

/* such a server that has not answered yet begins with them. False: the pool has none (QUIC), or people of this provider open
 * this very subnet with the lock */
static bool video_hints(orch_pool *p, const char *host, const char *ip, signed char *out, int n, bool hinted)
{
	bool any = false;
	int lock = orch_host_lock(p, host);
	char subnet[64];
	hint_subnet(subnet, sizeof(subnet), ip);
	const char *net = lock >= 0 ? hint_ids('S', orch_pool_key(p), subnet) : NULL, *mine = lock >= 0 ? orch_strategy_id(p, lock) : "";
	if (net && ids_have(net, mine, strlen(mine), 1)) return false;
	for (int k = 0; k < 2; k++) if (orch_strategy_find(p, video_first[k]) == lock && lock >= 0) return false;
	for (int k = 0; k < 2; k++)
	{
		int idx = orch_strategy_find(p, video_first[k]);
		if (idx < 0 || idx >= n) continue;
		if (!any && !hinted) memset(out, 0, (size_t)n);
		if (out[idx] < 6 - k) out[idx] = (signed char)(6 - k); /* before every shared hint (5..1) */
		any = true;
	}
	return any;
}

static void load_skip_pass(orch_pool *p, const char *file)
{
	char line[ORCH_HOST_MAX], *s, *e;
	if (*file == '@') file++;
	FILE *F = fopen(file, "rt");
	if (!F) { DLOG_ERR("orchestra: cannot open skip_pass file '%s'\n", file); return; }
	while (fgets(line, sizeof(line), F))
	{
		for (s = line; isspace((unsigned char)*s); s++);
		for (e = s + strlen(s); e > s && isspace((unsigned char)e[-1]); e--);
		*e = 0;
		if (!*s || *s == '#') continue;
		for (char *c = s; *c; c++) *c = tolower((unsigned char)*c);
		orch_exclude_add(p, s, "pass");
	}
	fclose(F);
}

/* profile description, built on the first packet of the profile */
/* the way straight to the functions of a strategy. The function "orchestra" itself is empty in Lua, orch_packet does its work while the
 * engine asks whether it is cut off: a payload type that does not exist keeps the engine from making the tables of a packet for it */
static void jump_make(oprofile *op, struct desync_profile *dp)
{
	int ns = orch_strategy_count(op->pool);
	op->func_at = calloc(op->nfunc + 1, sizeof(*op->func_at));
	op->same_next = calloc(op->nfunc + 1, sizeof(*op->same_next));
	op->first_of = calloc(ns > 0 ? ns : 1, sizeof(*op->first_of));
	if (!op->func_at || !op->same_next || !op->first_of)
	{
		free(op->func_at); free(op->same_next); free(op->first_of);
		op->func_at = NULL; op->same_next = op->first_of = NULL;
		return;
	}
	op->nstrat = ns;
	struct func_list *f;
	unsigned k = 0;
	LIST_FOREACH(f, &dp->lua_desync, next)
	{
		op->func_at[++k] = f;
		if (k == op->orch_n) f->payload_type = 1ULL << 63;
	}
	for (k = op->nfunc; k > op->orch_n; k--)
	{
		int idx = op->strat_of[k];
		if (idx < 0 || idx >= ns) continue;
		op->same_next[k] = op->first_of[idx];
		op->first_of[idx] = k;
	}
}

static oprofile *profile_get(const struct desync_profile *dp)
{
	int i;
	for (i = 0; i < nprofiles; i++)
		if (profiles[i].dp == dp) return &profiles[i];
	if (nprofiles == MAX_PROFILES) return NULL;
	oprofile *op = &profiles[nprofiles++];
	memset(op, 0, sizeof(*op));
	op->dp = dp;

	const struct func_list *f, *orch = NULL;
	unsigned n = 0;
	LIST_FOREACH(f, &dp->lua_desync, next) n++;
	op->nfunc = n;
	op->strat_of = calloc(n + 1, sizeof(int));
	if (!op->strat_of) { op->nfunc = 0; return op; }
	n = 0;
	LIST_FOREACH(f, &dp->lua_desync, next)
	{
		n++;
		op->strat_of[n] = -1;
		if (!orch && !strcmp(f->func, ORCH_FUNC))
		{
			orch = f;
			op->orch_n = n;
			const char *key = arg_get(f, "key");
			op->pool = pool_get(key && *key ? key : "tls");
			op->nld = arg_int(f, "nld", 2);
			op->success_bytes = arg_int(f, "success_bytes", 0x10000);
			op->tcp_out = arg_int(f, "tcp_out", 6);
			op->retrans = arg_int(f, "retrans", 2);
			op->udp_out = arg_int(f, "udp_out", 4);
			op->udp_in = arg_int(f, "udp_in", 1);
			{
				const char *judge = arg_get(f, "judge");
				op->start_only = judge && *judge ? !strcmp(judge, "start") : (key && !strcmp(key, "tcp_other"));
			}
			{
				const char *k = key && *key ? key : "tls";
				op->rotate = arg_int(f, "rotate", UDP_ROTATE_MAX);
				op->voice = !strcmp(k, "discord");
				op->udp_hold = arg_int(f, "udp_hold", !strcmp(k, "unknown") || !strcmp(k, "wireguard") ? UDP_HOLD_MS : 0);
			}
			if (op->pool)
			{
				/* lock rules of the pool, from the program settings */
				orch_config *pc = orch_pool_config(op->pool);
				pc->lock_successes = arg_int(f, "lock_successes", pc->lock_successes);
				pc->unlock_fails = arg_int(f, "unlock_fails", pc->unlock_fails);
			}
			const char *ev = arg_get(f, "events");
			if (!events_started) events_started = orch_events_start(ev);
			if (!op->pool) { DLOG_ERR("orchestra: too many pools\n"); op->orch_n = 0; return op; }
			continue;
		}
		if (orch && op->pool)
		{
			const char *id = arg_get(f, "strategy");
			if (!id) { DLOG_ERR("orchestra: profile %u instance %u '%s' has no strategy tag, it is never called\n", dp->n, n, f->func); continue; }
			int idx = orch_strategy_find(op->pool, id);
			if (idx < 0) idx = orch_strategy_add(op->pool, id, tier_of(arg_get(f, "stier")));
			op->strat_of[n] = idx;
		}
	}
	if (orch && op->pool)
	{
		op->nsyn_touch = orch_strategy_count(op->pool);
		op->syn_touch = calloc(op->nsyn_touch > 0 ? op->nsyn_touch : 1, 1);
		unsigned k = 0;
		LIST_FOREACH(f, &dp->lua_desync, next)
		{
			k++;
			int idx = op->strat_of[k];
			if (op->syn_touch && idx >= 0 && idx < op->nsyn_touch && !strcmp(f->func, "syndata")) op->syn_touch[idx] = 1;
		}
		op->idle = calloc(op->nsyn_touch > 0 ? op->nsyn_touch : 1, 1);
		for (int pass = 1; op->idle && pass >= 0; pass--) /* every strategy with a "pass" in it, then without those that do more */
		{
			k = 0;
			LIST_FOREACH(f, &dp->lua_desync, next)
			{
				int idx = op->strat_of[++k];
				if (idx >= 0 && idx < op->nsyn_touch && !strcmp(f->func, "pass") == pass) op->idle[idx] = (uint8_t)pass;
			}
		}
		/* the weight of each strategy in this profile; one used by several profiles of the pool keeps the heaviest */
		int ns = orch_strategy_count(op->pool);
		int *cost = calloc(ns > 0 ? ns : 1, sizeof(int));
		if (cost)
		{
			k = 0;
			LIST_FOREACH(f, &dp->lua_desync, next)
			{
				k++;
				int idx = op->strat_of[k];
				if (idx >= 0 && idx < ns) cost[idx] += instance_cost(f);
			}
			for (int i = 0; i < ns; i++)
			{
				bool any = false, plain = true;
				k = 0;
				LIST_FOREACH(f, &dp->lua_desync, next)
					if (op->strat_of[++k] == i) { any = true; plain = plain && instance_plain(f); }
				if (any) orch_strategy_set_plain(op->pool, i, plain);
			}
			for (int i = 0; i < ns; i++)
				if (cost[i] > orch_strategy_cost(op->pool, i)) orch_strategy_set_cost(op->pool, i, cost[i]);
			free(cost);
		}
	}
	/* a QUIC pool with a strategy that is only "drop": the way to turn QUIC off for a site whose handshake
	 * gets stuck (rutracker.org/meduza.io 2026-12-17: the browser waited ~10 s each time) */
	if (orch && op->pool && !strcmp(orch_pool_key(op->pool), "quic"))
	{
		unsigned k = 0;
		LIST_FOREACH(f, &dp->lua_desync, next)
		{
			k++;
			int idx = op->strat_of[k];
			if (idx < 0 || strcmp(f->func, "drop")) continue;
			int uses = 0;
			for (unsigned j = 1; j <= n; j++) uses += op->strat_of[j] == idx;
			if (uses == 1) { orch_pool_set_off(op->pool, idx); break; } /* "drop" alone, not "fake + drop" */
		}
	}
	/* the DNS pool: a lone "drop" is never a strategy to choose, it throws away answers of a DNS server that
	 * forges them (owner 2026-12-18: 1.1.1.1 and 8.8.8.8 answered ru.euronews.com with NXDOMAIN in 4-37 ms,
	 * the router with its addresses; Windows took the first answer and showed ERR_NAME_NOT_RESOLVED) */
	if (orch && op->pool && !strcmp(orch_pool_key(op->pool), "dns"))
	{
		unsigned k = 0;
		LIST_FOREACH(f, &dp->lua_desync, next)
		{
			k++;
			int idx = op->strat_of[k];
			if (idx < 0 || strcmp(f->func, "drop")) continue;
			orch_pool_set_off(op->pool, idx);
			op->dns_drop_n = k;
			break;
		}
	}
	if (orch && op->pool && op->orch_n == 1 && !op->dns_drop_n && n > 2) jump_make(op, (struct desync_profile *)dp);
	if (orch)
	{
		const char *sp = arg_get(orch, "skip_pass");
		if (sp && *sp) load_skip_pass(op->pool, sp);
		const char *cp = arg_get(orch, "closed_ips");
		if (cp && *cp && !closed_path[0])
		{
			snprintf(closed_path, sizeof(closed_path), "%s", *cp == '@' ? cp + 1 : cp);
			closed_checked = time(NULL);
			static closed_list c;
			if (read_closed(&c)) take_closed(&c);
		}
		const char *hn = arg_get(orch, "hints");
		if (hn && *hn && !hints_path[0])
		{
			snprintf(hints_path, sizeof(hints_path), "%s", *hn == '@' ? hn + 1 : hn);
			hint_table t;
			hints_checked = time(NULL);
			if (read_hints(&t)) take_hints(&t);
		}
		const char *hp = arg_get(orch, "home_ipset");
		if (hp && *hp && !home_path[0])
		{
			snprintf(home_path, sizeof(home_path), "%s", hp);
			home_nets h;
			home_read_at = time(NULL);
			if (read_home(home_path, &h)) take_home(&h);
			else DLOG("orchestra: home ipset '%s' is not there yet\n", home_path);
		}
		const char *qa = arg_get(orch, "quiet_apps");
		if (qa && *qa)
		{
			snprintf(quiet_apps, sizeof(quiet_apps), "%s", qa);
			for (char *q = quiet_apps; *q; q++) *q = (char)tolower((unsigned char)*q);
		}
		const char *ta = arg_get(orch, "torrent_apps");
		if (ta && *ta)
		{
			snprintf(torrent_apps, sizeof(torrent_apps), "%s", ta);
			/* the names come joined by '+': a comma splits the arguments of the program's config */
			for (char *q = torrent_apps; *q; q++) *q = *q == '+' ? ',' : (char)tolower((unsigned char)*q);
		}
		/* what earlier runs learned. db= of the first orchestra instance opens the database */
		const char *dbp = arg_get(orch, "db");
		if (dbp && *dbp && !orch_store_is_open() && !orch_store_open(dbp, now_wall()))
			DLOG_ERR("orchestra: cannot open the database '%s', learning is not saved\n", dbp);
		for (int k = 0; k < npools; k++)
			if (pools[k] == op->pool && !pool_loaded[k] && orch_store_is_open())
				pool_loaded[k] = orch_store_load(op->pool);
		DLOG("orchestra: profile %u pool '%s' has %d strategies\n", dp->n, orch_pool_key(op->pool), orch_strategy_count(op->pool));
	}
	return op;
}

/* the registrable part of a name : nld labels, one more for a.co.uk style suffixes */
static void host_key(char *dst, size_t size, const char *name, int nld)
{
	char low[ORCH_HOST_MAX];
	size_t l = 0;
	for (; name[l] && l < sizeof(low) - 1; l++) low[l] = tolower((unsigned char)name[l]);
	while (l && low[l - 1] == '.') l--;
	low[l] = 0;
	if (nld <= 0) { snprintf(dst, size, "%s", low); return; }
	int labels = 0;
	const char *p = low + l, *start = low;
	const char *dots[8];
	for (const char *c = low + l - 1; c >= low; c--)
		if (*c == '.' && labels < 8) dots[labels++] = c;
	(void)p;
	int keep = nld;
	if (labels >= 2 && nld == 2)
	{
		/* second label from the end : co, com, net, org, gov, edu, ac before a 2 letter tld */
		const char *tld = dots[0] + 1;
		size_t sl = dots[0] - dots[1] - 1;
		const char *sld = dots[1] + 1;
		if (strlen(tld) == 2 && sl <= 3 &&
		    (!strncmp(sld, "co", sl) || !strncmp(sld, "com", sl) || !strncmp(sld, "net", sl) || !strncmp(sld, "org", sl) ||
		     !strncmp(sld, "gov", sl) || !strncmp(sld, "edu", sl) || !strncmp(sld, "ac", sl)))
			keep = 3;
	}
	if (labels >= keep) start = dots[keep - 1] + 1;
	snprintf(dst, size, "%s", start);
}

/* the key of a site known only by its address : its network, not the single address.
 * a service answers from many addresses of one network (and IPv6 privacy addresses change every day) :
 * IPv4 /24, IPv6 /48 */
static void remote_ip(char *dst, size_t size, const struct dissect *dis, bool incoming)
{
	*dst = 0;
	if (dis->ip)
	{
		struct in_addr a = incoming ? dis->ip->ip_src : dis->ip->ip_dst;
		a.s_addr &= htonl(0xFFFFFF00);
		char buf[INET_ADDRSTRLEN];
		if (inet_ntop(AF_INET, &a, buf, sizeof(buf))) snprintf(dst, size, "%s/24", buf);
	}
	else if (dis->ip6)
	{
		struct in6_addr a = incoming ? dis->ip6->ip6_src : dis->ip6->ip6_dst;
		memset(a.s6_addr + 6, 0, 10);
		char buf[INET6_ADDRSTRLEN];
		if (inet_ntop(AF_INET6, &a, buf, sizeof(buf))) snprintf(dst, size, "%s/48", buf);
	}
}

/* The key of the site a flow goes to. A name is the site's only when the flow's own protocol carries it (TLS SNI, HTTP
 * Host, QUIC) or nothing is known yet (a bare SYN: the decision for syndata strategies is made there). For any other
 * protocol a name in the connection table came from the address cache (DNS answers, earlier connections to the same
 * address) and says nothing about this flow: such a flow is keyed by its server subnet (ZapretGUI auto reports
 * 2026-12-21: qBittorrent trackers on Cloudflare :2095 and UDP :1337/:6969, xray :8443 were all learned as one site
 * «example.com», and one name over many unrelated servers made the orchestrator «find nothing») */
static bool l7_names_site(t_l7proto l7)
{
	return l7 == L7_HTTP || l7 == L7_TLS || l7 == L7_QUIC;
}

/* the video servers of YouTube have a second name: rr5---sn-u15hn5-58.c.youtube.com is the same machine, address and
 * certificate as rr5---sn-u15hn5-58.googlevideo.com. Counted as youtube.com it got the strategy of the site, a live stream
 * waited 4 s for a silent server (owner's log 2026-12-22; in the reports 122 failures to 35 answers under this name) */
static const char *video_name(const char *name)
{
	return orch_is_youtube_video(name) ? "googlevideo.com" : name;
}

/* a whole TLS hello with no name in it: the name of the connection table is the one of the address cache, some other site on
 * the same server (hydra.exe on Cloudflare, users' logs 2026-12-22: 45 successes learned as «example.com») */
static bool hello_without_name(const t_ctrack *ct, const struct dissect *dis)
{
	const uint8_t *p = dis->data_payload;
	size_t len = dis->len_payload;
	char name[256];
	if (!dis->tcp) return false;
	if (ct->reasm_client.size) { p = ct->reasm_client.packet; len = ct->reasm_client.size_present; }
	return IsTLSClientHello(p, len, false) && !TLSHelloExtractHost(p, len, name, sizeof(name), false);
}

static void flow_key(char *key, size_t size, const t_ctrack *ct, const struct dissect *dis, int nld)
{
	bool named = ct->hostname && *ct->hostname && !ct->hostname_is_ip;
	if (named && dis->len_payload && (!l7_names_site(ct->l7proto) || hello_without_name(ct, dis))) named = false;
	if (named)
	{
		host_key(key, size, video_name(ct->hostname), nld);
		/* the same site over IPv6 is learned apart: the filter often treats the two paths differently */
		size_t kl = strlen(key);
		if (dis->ip6 && kl && kl + sizeof(ORCH_V6_TAG) <= size) memcpy(key + kl, ORCH_V6_TAG, sizeof(ORCH_V6_TAG));
	}
	else if (!dis->tcp || dis->len_payload)
		remote_ip(key, size, dis, false);
	else
		*key = 0;
}

/* this computer's own networks (orch_core.h orch_own_nets) : read from the adapters, again every 30 s (a provider gives
 * a new IPv6 prefix after a reconnect). the first time at once, then in a thread of its own: Windows lists the adapters in
 * 5 ms, but in up to 800 ms while a VPN starts (win10, 2026-12-24), and every packet waited for that */
#define OWN_REFRESH_S 30
static orch_own_nets own_nets, own_fresh;
static pthread_mutex_t own_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile bool own_ready;
static bool own_started;

static bool own_read(orch_own_nets *fresh)
{
	struct ifaddrs *list = NULL;
	if (getifaddrs(&list) || !list) return false;
	memset(fresh, 0, sizeof(*fresh));
	for (struct ifaddrs *a = list; a; a = a->ifa_next)
	{
		if (!a->ifa_addr) continue;
		if (a->ifa_addr->sa_family == AF_INET6)
			orch_own_add6(fresh, ((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr.s6_addr);
		else if (a->ifa_addr->sa_family == AF_INET)
			orch_own_add4(fresh, ntohl(((const struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr));
	}
	freeifaddrs(list);
	return true;
}

static void *own_main(void *arg)
{
	(void)arg;
	for (;;)
	{
		orch_own_nets fresh;
		sleep(OWN_REFRESH_S);
		if (!own_read(&fresh)) continue;
		pthread_mutex_lock(&own_mtx);
		own_fresh = fresh;
		own_ready = true;
		pthread_mutex_unlock(&own_mtx);
	}
	return NULL;
}

static void own_refresh(void)
{
	if (!own_started)
	{
		pthread_t th;
		orch_own_nets fresh;
		own_started = true;
		if (own_read(&fresh)) own_nets = fresh;
		if (!pthread_create(&th, NULL, own_main, NULL)) pthread_detach(th);
	}
	if (!own_ready) return;
	pthread_mutex_lock(&own_mtx);
	own_nets = own_fresh;
	own_ready = false;
	pthread_mutex_unlock(&own_mtx);
}

/* ---- a VPN tunnel (orch_core.h orch_tunnels) ----
 * what Windows said about an adapter is kept for a minute (a number is given anew after its adapter is gone), for a second
 * when it knows none. the names stay in the slot: tunnel_over is said when the adapter is already gone.
 * a thread of its own asks: Windows answers in 0.1 ms, but on a busy computer in 0.2 s (users' reports .143, .144), and every
 * packet waited for that. the engine waits for a new adapter 10 ms at most, an old one keeps its old answer meanwhile */
#define ADAPTERS_MAX 16
#define ADAPTERS_S 60
#define ADAPTER_WAIT_MS 10
static struct { unsigned idx; time_t at; bool known; struct wn_adapter a; } adapters[ADAPTERS_MAX];
static orch_tunnels tunnels;
static SRWLOCK net_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE net_want = CONDITION_VARIABLE_INIT, net_done = CONDITION_VARIABLE_INIT;
static struct { unsigned idx; volatile bool asked, ready; bool known; struct wn_adapter a; } net_q; /* one question at a time */
static bool net_runs;

extern long long wn_net_ticks; /* batch.c */

static void *net_main(void *arg)
{
	(void)arg;
	AcquireSRWLockExclusive(&net_lock);
	for (;;)
	{
		if (!net_q.asked || net_q.ready) { SleepConditionVariableSRW(&net_want, &net_lock, INFINITE, 0); continue; }
		unsigned idx = net_q.idx;
		struct wn_adapter a;
		ReleaseSRWLockExclusive(&net_lock);
		memset(&a, 0, sizeof(a));
		bool known = wn_adapter_get(idx, &a);
		AcquireSRWLockExclusive(&net_lock);
		net_q.known = known;
		net_q.a = a;
		net_q.ready = true;
		WakeAllConditionVariable(&net_done);
	}
	return NULL;
}

/* before the first packet */
static void net_start(void)
{
	pthread_t th;
	if (net_runs || pthread_create(&th, NULL, net_main, NULL)) return;
	pthread_detach(th);
	net_runs = true;
}

/* under net_lock: the finished answer goes into its slot */
static void net_take(void)
{
	if (!net_q.ready) return;
	for (int i = 0; i < ADAPTERS_MAX; i++)
	{
		if (adapters[i].idx != net_q.idx) continue;
		adapters[i].known = net_q.known;
		if (net_q.known) adapters[i].a = net_q.a;
	}
	net_q.asked = net_q.ready = false;
}

static const struct wn_adapter *adapter_of(unsigned idx, bool gone_too)
{
	time_t now = time(NULL);
	int slot = 0;
	for (int i = 0; i < ADAPTERS_MAX; i++)
	{
		if (adapters[i].idx == idx) { slot = i; break; }
		if (adapters[i].at < adapters[slot].at) slot = i;
	}
	if (adapters[slot].idx != idx)
	{
		memset(&adapters[slot], 0, sizeof(adapters[slot]));
		adapters[slot].idx = idx;
	}
	time_t age = now - adapters[slot].at;
	bool old = !adapters[slot].at || age < 0 || age >= (adapters[slot].known ? ADAPTERS_S : 1);
	if (net_q.ready || (old && !net_q.asked))
	{
		LARGE_INTEGER a, b;
		QueryPerformanceCounter(&a);
		AcquireSRWLockExclusive(&net_lock);
		net_take();
		if (old && !net_runs)
		{
			adapters[slot].at = now;
			adapters[slot].known = wn_adapter_get(idx, &adapters[slot].a);
		}
		else if (old && !net_q.asked)
		{
			bool first = !adapters[slot].at;
			adapters[slot].at = now;
			net_q.idx = idx;
			net_q.asked = true;
			WakeConditionVariable(&net_want);
			if (first)
			{
				if (!net_q.ready) SleepConditionVariableSRW(&net_done, &net_lock, ADAPTER_WAIT_MS, 0);
				net_take();
			}
		}
		ReleaseSRWLockExclusive(&net_lock);
		QueryPerformanceCounter(&b);
		wn_net_ticks += b.QuadPart - a.QuadPart;
	}
	return adapters[slot].known || gone_too ? &adapters[slot].a : NULL;
}

static void tunnel_event(const char *ev, unsigned idx, int n, double seconds)
{
	const struct wn_adapter *a = adapter_of(idx, true);
	char name[200], driver[200], line[700];
	json_str(name, sizeof(name), a->name);
	json_str(driver, sizeof(driver), a->driver);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"sec\":%.0f,\"name\":\"%s\",\"driver\":\"%s\"}",
		now_wall(), ev, n, seconds, name, driver);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

bool wn_tunnel_ask(unsigned idx);  /* exempt.c */
bool wn_tunnel_past(unsigned idx);
/* the packet under way leaves by a VPN tunnel. count: it begins a connection */
static bool by_tunnel(bool count)
{
	unsigned idx, sub;
	if (!wn_out_if(&idx, &sub)) return false;
	const struct wn_adapter *a = adapter_of(idx, false);
	if (!a || !orch_if_tunnel(a->type, a->driver)) return false;
	if (count)
	{
		if (orch_tunnel_use(&tunnels, idx, now_wall())) tunnel_event("tunnel", idx, 0, 0);
		wn_tunnel_ask(idx);
	}
	return true;
}

static void tunnel_tick(void)
{
	int n;
	double seconds;
	for (int i = 0; i < ORCH_TUNNELS; i++)
	{
		unsigned at = tunnels.e[i].idx;
		if (tunnels.e[i].n && wn_tunnel_past(at) && orch_tunnel_past(&tunnels, at, now_wall())) tunnel_event("tunnel_past", at, 0, 0);
	}
	unsigned idx = orch_tunnel_over(&tunnels, now_wall(), &n, &seconds);
	if (idx) tunnel_event("tunnel_over", idx, n, seconds);
}

/* addresses that are not internet sites : the local network, loopback, link-local, multicast,
 * broadcast, carrier NAT, this computer's own addresses and the /64 of its global IPv6 (the home network of a
 * provider with IPv6). nothing to bypass there and nothing to learn : such connections pass as they are */
static bool remote_is_local(const struct dissect *dis)
{
	own_refresh();
	if (dis->ip)
	{
		uint32_t a = ntohl(dis->ip->ip_dst.s_addr);
		return orch_own_has4(&own_nets, a) || (a >> 24) == 0 || (a >> 24) == 10 || (a >> 24) == 127 ||
			(a & 0xFFF00000) == 0xAC100000 ||   /* 172.16/12 */
			(a & 0xFFFF0000) == 0xC0A80000 ||   /* 192.168/16 */
			(a & 0xFFFF0000) == 0xA9FE0000 ||   /* 169.254/16 */
			(a & 0xFFC00000) == 0x64400000 ||   /* 100.64/10 */
			(a & 0xFFFE0000) == 0xC6120000 ||   /* 198.18/15 : fake addresses of local proxies (TUN mode) */
			(a >> 28) == 0xE ||                 /* 224/4 multicast */
			a == 0xFFFFFFFF;
	}
	if (dis->ip6)
	{
		const uint8_t *b = dis->ip6->ip6_dst.s6_addr;
		static const uint8_t loop[16] = { [15] = 1 };
		return !memcmp(b, loop, 16) ||
			orch_own_has6(&own_nets, b) ||      /* the /64 of this computer's own global IPv6 */
			b[0] == 0xFF ||                     /* multicast */
			(b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || /* fe80::/10 link-local */
			(b[0] & 0xFE) == 0xFC;              /* fc00::/7 unique local */
	}
	return false;
}

/* the browser closed the connection itself before an answer was decided: no verdict.
 * Chrome closes spare and raced connections it did not need within milliseconds, and cancels
 * streamed answers (chatgpt.com) : counting them as failures pushed working strategies away
 * (owner log 2026-12-17: 23 "gave_up" and 26 "cut" of chatgpt.com). A real block is silence,
 * and "silent" already catches it after QUIET_S, before a browser gives up on a handshake. */
static const char *judged_key(const oconn *c, char *key, size_t size)
{
	snprintf(key, size, "%s|%s", orch_pool_key(c->op->pool), c->host);
	return key;
}
/* a site whose connections end with no verdict again and again: said once in a while, with the last one as the example */
static void unjudged_say(const oconn *c, const char *why)
{
	char key[ORCH_HOST_MAX + 24];
	if (c->quiet || c->udp || c->done || c->strat < 0 || !c->host[0] || !c->op || !c->op->pool) return;
	int n = orch_unjudged(judged_key(c, key, sizeof(key)), now_wall());
	if (!n) return;
	char host[ORCH_HOST_MAX * 2], sni[ORCH_HOST_MAX * 2], app[100], strat[ORCH_ID_MAX * 2], line[1000];
	json_str(host, sizeof(host), c->host);
	json_str(sni, sizeof(sni), c->sni);
	json_str(app, sizeof(app), c->app);
	json_str(strat, sizeof(strat), orch_strategy_id(c->op->pool, c->strat));
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"unjudged\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":0,\"fail\":0,\"n\":%d,\"why\":\"%s\",\"in\":%llu,\"out\":%llu,\"dur\":%ld,\"ip\":\"%s\",\"port\":%u,\"sni\":\"%s\",\"app\":\"%s\"}",
		now_wall(), orch_pool_key(c->op->pool), host, strat, n, why, (unsigned long long)c->in_bytes, (unsigned long long)c->out_bytes,
		c->t_out_ms ? (long)(now_ms() - c->t_out_ms) : -1, c->ip, (unsigned)c->port, sni, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

static void conn_drop(oconn *c)
{
	/* opened and closed without a word: a spare connection of the browser, not worth a count */
	if (c->out_data || c->in_data)
		unjudged_say(c, !c->in_data ? "gave_up" : tls_incomplete(c) ? "left" : c->tls_client && !c->reqs ? "unused" : "short");
	c->done = true;
}

/* the strategy has put its data into the SYN of this connection */
static bool syn_touched(const oconn *c)
{
	return c->op && c->op->syn_touch && c->strat >= 0 && c->strat < c->op->nsyn_touch && c->op->syn_touch[c->strat];
}

/* no bypass to a Russian service's network (the home ipset): the provider's filter does not touch these */
static bool home_pass(const oconn *c)
{
	return (nhome4 || nhome6) && c->ip[0] && ip_home(c->ip) && c->op && c->op->pool &&
		c->strat == orch_strategy_find(c->op->pool, "pass");
}

static bool in_cut_zone(const oconn *c);

/* the browser closes a connection whose hello got nothing back once another connection to the same server has
 * answered: Edge on the owner's PC 2026-12-19 opened 2-6 connections to pic.cdnx365.com at once, the server answered
 * the others in ~50 ms, and the one with the "best by this PC's experience" strategy was closed after its hello
 * was resent, before the "retrans" verdict. No verdict meant the same dead strategy was picked first again and
 * again (8 times in 4 minutes) while the pictures did not load. Same server, same moment: one hello answered in
 * RTT, this one resent and unanswered for 3 RTT - its packets were dropped, a failure of its strategy */
static bool sibling_answered(const oconn *c, uint64_t ms)
{
	if (c->in_data || !c->out_data || !c->t_out_ms || c->retrans < 1 || c->udp || c->quic || !c->ip[0]) return false;
	oconn *o, *tmp;
	HASH_ITER(hh, conns, o, tmp)
	{
		if (o == c || o->op != c->op || o->strat == c->strat || o->port != c->port || strcmp(o->ip, c->ip)) continue;
		if (!o->in_data || !o->t_out_ms || !o->t_in_ms || o->t_in_ms < o->t_out_ms) continue;
		uint64_t rtt = o->t_in_ms - o->t_out_ms;
		/* the other hello went out around the same time (not a connection from minutes ago) */
		if (o->t_out_ms + 2000 < c->t_out_ms || o->t_out_ms > c->t_out_ms + 2000) continue;
		if (ms - c->t_out_ms >= 3 * rtt + 100) return true;
	}
	return false;
}

/* bytes of this server segment beyond everything the server sent before (0 : a retransmission) */
static uint32_t in_fresh(oconn *c, uint32_t seq, uint32_t len)
{
	uint32_t end = seq + len;
	if (!c->in_hi_set) { c->in_hi = end; c->in_hi_set = true; return len; }
	int32_t d = (int32_t)(end - c->in_hi);
	if (d <= 0) return 0;
	c->in_hi = end;
	return (uint32_t)d < len ? (uint32_t)d : len;
}

/* this packet brings the end of the server's data: its FIN, or the last piece in front of a FIN that came earlier. The FIN goes
 * through the diverting handle and the data through the sniffing one (split.c), so the FIN may be here first; and when the
 * answer is lost on the way, a FIN alone still comes. Taken for "closed with nothing said", it left a slow site without its
 * success and a swallowed answer without a failure (win10 2026-12-25: 1 of 3 answers after 9 s, 2 of 2 lost ones) */
static bool server_closed(oconn *c, const struct dissect *dis)
{
	uint32_t end = ntohl(dis->tcp->th_seq) + (uint32_t)dis->len_payload;
	if (dis->tcp->th_flags & TH_FIN)
	{
		if (!c->in_hi_set || (int32_t)(end - c->in_hi) <= 0) return true;
		c->fin_early = true;
		c->fin_at = end;
		return false;
	}
	return c->fin_early && dis->len_payload && (int32_t)(c->fin_at - c->in_hi) <= 0;
}

/* a plaintext fatal TLS alert from the browser: it refused the server's handshake (the record of an alert
 * sent before the keys are agreed is 2 bytes: level 2 = fatal). After the handshake alerts are encrypted and
 * longer, a close_notify never matches. Typical when a fake of the strategy reached the server: the server
 * answered the fake hello, the browser shows ERR_SSL_PROTOCOL_ERROR */
static bool client_fatal_alert(const uint8_t *p, size_t len)
{
	return len >= 7 && p[0] == 0x15 && p[1] == 0x03 && p[3] == 0 && p[4] == 2 && p[5] == 2;
}

/* TLS 1.3: the browser's first data after the server's hello is a single encrypted record of 19 bytes (an alert:
 * 2 bytes, its type byte, a 16-byte tag), maybe after the compatibility change_cipher_spec. Its Finished is 53 bytes
 * and more, so a 19-byte record before it is the handshake aborted: the browser could not read the server's
 * encrypted hello - its keys differ, because a fake of the strategy reached the server inside the ClientHello
 * (SSL_ERROR_BAD_MAC_READ, ERR_SSL_PROTOCOL_ERROR). A close_notify of an idle connection is 19 bytes too, but comes
 * after the Finished, never first */
static bool tls_handshake_abort(const oconn *c, const uint8_t *p, size_t len)
{
	if (!c->tls_client || !c->in_data || c->out_after_in) return false;
	size_t i = 0;
	if (len >= 6 && p[0] == 0x14 && p[1] == 0x03 && p[3] == 0 && p[4] == 1) i = 6;
	return len - i == 24 && p[i] == 0x17 && p[i + 1] == 0x03 && p[i + 3] == 0 && p[i + 4] == 19;
}

/* the server says it received more than the browser sent: the extra bytes are a fake of the strategy that was meant to
 * die on the way. The server took the fake for the hello and answers it; Windows throws such answers away (they
 * acknowledge what it never sent) and resends the hello until it gives up after ~20 s, the page hangs. Such a
 * connection is dead at the server's first packet. iana.org on win10 2026-12-21: 185 bytes sent, 681 acknowledged,
 * six tries of 12 s with no verdict at all, the same strategy again and again. Returns the bytes the server got, 0 when
 * all is well. One extra is the client's FIN; only before the browser's second word and while every client packet is seen
 * (the orchestra instance stops at the tenth) */
static uint32_t fake_reached(const oconn *c, const struct tcphdr *tcp)
{
	if (!(tcp->th_flags & TH_ACK) || (tcp->th_flags & TH_RST) || !c->out_end_set || c->out_after_in || c->out_data + c->retrans >= 8) return 0;
	uint32_t ack = ntohl(tcp->th_ack);
	return orch_ack_extra(ack, c->out_first, c->out_end, c->hello) ? ack - c->out_first : 0;
}

static void addr_blocked_check(oconn *c, bool silent, bool mute);
static void line_note(const oconn *c, bool bad);
static bool addr_silence(oconn *c, bool silent);

/* the server answered a connection already judged "no answer": the failure is taken back, and the address is open */
static void late_answer(oconn *c)
{
	c->late_check = false;
	if (!c->op || !c->op->pool) return;
	report_conn = c;
	orch_server(c->op->pool, c->srv);
	/* first what it says about the line: the locks come back with it */
	/* TLS only: other programs keep a connection open and quiet on purpose */
	/* ... unless the server has said that it was the one who waited */
	if (c->tls_client && c->t_out_ms && now_ms() - c->t_out_ms >= ORCH_LINE_LATE_MS && c->ask.said != ORCH_SAID_HELD) line_note(c, true);
	orch_report_late(c->op->pool, c->host, c->strat, now_wall());
	report_conn = NULL;
	addr_silence(c, false);
	/* the first word of the server: the connection lives, and its strategy earns its success (or a real failure) like any other.
	 * Users' logs 2026-12-24: pomogite.co.uk answered after 0.3-2 s every time, each failure was taken back, no success was ever
	 * written, and 89 strategies went round "not tried here yet" */
	if (!c->in_data) c->done = false;
}
static bool addr_down(const oconn *c);

/* ---- the line itself (orch_core.h orch_line) ---- */
static orch_line line_state;

static void line_event(const char *ev, int n, int relocked, double seconds)
{
	char line[300];
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"relocked\":%d,\"sec\":%.0f}",
		now_wall(), ev, n, relocked, seconds);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* what a connection says about the line: bad - it waited for long though the filter does not touch it, else a quick answer */
static void line_note(const oconn *c, bool bad)
{
	if (!c->t_out_ms) return;
	double now = now_wall();
	int n = orch_line_note(&line_state, c->net[0] ? c->net : c->host, bad, now - (double)(now_ms() - c->t_out_ms) / 1000.0, now);
	if (!n) return;
	int back = 0;
	for (int i = 0; i < npools; i++) back += orch_pool_line_down(pools[i], now);
	line_event("line_down", n, back, 0);
}

/* silent although it opens here without any bypass every time: not the filter */
static bool line_witness(const oconn *c)
{
	double ok = 0, fail = 0;
	return !c->udp && c->strat == orch_strategy_find(c->op->pool, "pass") &&
		orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) && ok >= ORCH_LINE_PROVEN && fail * 4 <= ok;
}

/* ---- the provider's own page instead of the internet (orch_core.h orch_portal) ---- */
static orch_portal portal;

static void portal_event(const char *ev, int n, int relocked, double seconds)
{
	char to[260], line[600];
	json_str(to, sizeof(to), portal.to);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"relocked\":%d,\"sec\":%.0f,\"loc\":\"%s\"}",
		now_wall(), ev, n, relocked, seconds, to);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

static const char *conn_name(const oconn *c)
{
	return c->sni[0] ? c->sni : c->host;
}

/* the answer led to another site (report_loc): is the whole line led there */
static void portal_look(const oconn *c)
{
	if (!orch_portal_probe(conn_name(c)) || !orch_portal_note(&portal, report_loc, now_wall())) return;
	int back = 0;
	for (int i = 0; i < npools; i++) back += orch_pool_line_down(pools[i], now_wall());
	portal_event("portal", 0, back, 0);
}

/* a failure of a line led to the provider's page: no strategy is to blame */
static bool portal_fault(const oconn *c, const char *why)
{
	bool led = !strcmp(why, "dpi_redirect");
	bool dead = !c->in_data || !strcmp(why, "fake_reached") || !strcmp(why, "rst") || (!strcmp(why, "stalled") && !c->in_after_req);
	return orch_portal_holds(&portal, led ? report_loc : "", dead, now_wall());
}

static void portal_good(const oconn *c)
{
	if (portal.since <= 0) return;
	if (orch_portal_probe(conn_name(c))) orch_portal_good(&portal, true);
	/* the provider's own and other Russian sites may open without money too */
	else if (c->tls_client && c->ip[0] && !((nhome4 || nhome6) && ip_home(c->ip))) orch_portal_good(&portal, false);
}

static void portal_tick(void)
{
	double seconds;
	int held;
	if (orch_portal_over(&portal, now_wall(), &seconds, &held)) portal_event("portal_over", held, 0, seconds);
}

static void line_tick(void)
{
	double seconds;
	int held;
	portal_tick();
	if (orch_line_over(&line_state, now_wall(), &seconds, &held)) line_event("line_up", held, 0, seconds);
}

/* the full name of the connection as a site of its own ("s.elementagames.com", with the tag of IPv6), false for a site known by
 * its address or a video server: those are told apart by address already (orch_server) */
static bool part_key(char *dst, size_t size, const char *key, const char *full)
{
	size_t l = 0, kl = strlen(key), tl = sizeof(ORCH_V6_TAG) - 1;
	*dst = 0;
	if (!full || !*full || !kl || strchr(key, '/') || is_video_site(key)) return false;
	bool v6 = kl > tl && !strcmp(key + kl - tl, ORCH_V6_TAG);
	if (strlen(full) + tl >= size) return false;
	for (; full[l]; l++) dst[l] = (char)tolower((unsigned char)full[l]);
	while (l && dst[l - 1] == '.') l--;
	snprintf(dst + l, size - l, "%s", v6 ? ORCH_V6_TAG : "");
	return true;
}

/* the part of the site learned apart, if there is one (orch_core.h orch_part) */
static void key_part(orch_pool *pool, char *key, size_t size, const char *full)
{
	char name[ORCH_HOST_MAX];
	const char *part = pool && part_key(name, sizeof(name), key, full) ? orch_part(pool, key, name) : NULL;
	if (part) snprintf(key, size, "%s", part);
}

/* before a verdict: a success tells the core which name of the site works on which network, a failure may show that this
 * name has to be learned apart; the verdict goes there then */
static void conn_part(oconn *c, bool success, bool big, int proof)
{
	char name[ORCH_HOST_MAX];
	key_part(c->op->pool, c->host, sizeof(c->host), c->sni);
	if (!part_key(name, sizeof(name), c->host, c->sni)) return;
	if (success) orch_part_ok(c->op->pool, c->host, name, c->net, c->strat, big, now_wall());
	else if (orch_part_fail(c->op->pool, c->host, name, c->net, c->strat, proof, now_wall())) snprintf(c->host, sizeof(c->host), "%s", name);
}

/* ---- heavy transfers that need no engine (orchestra/orch_direct.h: why and when, exempt.c: how) ---- */
bool wn_direct_ask(const uint8_t ip[16], bool in_only);
bool wn_direct_blind(const uint8_t ip[16], uint64_t ms);
bool wn_direct_on(void);
bool wn_direct_slow_here(void);
static bool chat_on(const char *ip);
bool wn_redirect_has(const uint8_t ip4[4]);
extern void (*wn_hot_hook)(const uint8_t ip[16], unsigned rate, int seconds, bool down);
extern void (*wn_direct_off_hook)(unsigned long code);
#define DIRECT_LOST_MS 60000   /* a failure on this address */
#define DIRECT_SAY_S 600.0     /* one line per address */
#define DIRECT_BUSY_S 3.0
static orch_proof direct_proof;
static orch_book direct_said, direct_busy;
unsigned wn_direct_away(void);
/* Transfers the engine does nothing to, yet every packet of them went through it: 65-70 MB/s and a whole core of the processor against
 * 2500 MB/s past it (win10 31.12.2026). Reports of 23-31.12.2026: 81 % of the 1722 heavy uploads kept in the engine were of torrents. TCP
 * without a site name gets no profile at all, the orchestrator never hears of it (idle_flows asks the connection table of the engine);
 * UDP peers do have one and are left alone (torrent_flow), their addresses are remembered here */
static orch_book direct_peers;
#define DIRECT_PEER_S 21600.0
#define IDLE_PACKETS 20
extern void (*wn_direct_back_hook)(const uint8_t ip[16], double seconds, int why);
extern void (*wn_direct_slow_hook)(const uint8_t ip[16], unsigned ms, bool back, unsigned stood, bool care);

static bool ip16_of(const char *ip, uint8_t out[16])
{
	memset(out, 0, 16);
	if (strchr(ip, ':')) return inet_pton(AF_INET6, ip, out) == 1;
	out[10] = out[11] = 0xFF;
	return inet_pton(AF_INET, ip, out + 12) == 1;
}

/* packets of this address went past the engine since then: a silence is not to be judged */
static bool blind_since(const char *ip, uint64_t since)
{
	uint8_t a[16];
	return since && ip[0] && ip16_of(ip, a) && wn_direct_blind(a, now_ms() - since);
}

static bool is_pass(const oconn *c)
{
	return c->strat >= 0 && c->op && c->op->idle && c->strat < c->op->nsyn_touch && c->op->idle[c->strat];
}

static bool address_busy(const oconn *c)
{
	uint8_t ip[16];
	return c->ip[0] && ip16_of(c->ip, ip) && orch_book_has(&direct_busy, ip, now_wall(), DIRECT_BUSY_S);
}

static void direct_chosen(const oconn *c)
{
	uint8_t ip[16];
	if (c->strat >= 0 && !is_pass(c) && ip16_of(c->ip, ip)) orch_proof_needs(&direct_proof, ip);
}

static void direct_verdict(oconn *c, bool success)
{
	uint8_t ip[16];
	bool known = ip16_of(c->ip, ip);
	if (!success)
	{
		c->lost_ms = now_ms();
		if (known) orch_proof_lose(&direct_proof, ip);
		return;
	}
	c->won = true;
	if (known && is_pass(c)) orch_proof_win(&direct_proof, ip);
}

/* may the engine lose sight of what comes from this address: every connection to it is judged and none is watched for silence to
 * its end (calls, chats, nameless exchanges). NULL no, else the connection to tell of */
static const char *direct_no; /* why the last question ended with NULL */

/* the engine may let this connection go before its verdict: the server has answered, and the strategy has opened this site before */
static bool direct_known(const oconn *c)
{
	double ok = 0, fail = 0;
	return !wn_direct_slow_here() && c->in_data && c->strat >= 0 && c->op && c->op->pool && c->host[0] &&
		orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) && ok >= ORCH_LINE_PROVEN && fail * 4 <= ok;
}

static const oconn *direct_in_ready(const char *text, uint64_t ms)
{
	const oconn *best = NULL;
	oconn *c, *tmp;
	direct_no = "chat";
	if (chat_on(text)) return NULL;
	HASH_ITER(hh, conns, c, tmp)
	{
		if (strcmp(c->ip, text)) continue;
		direct_no = "udp";
		if (c->udp && !c->quic) return NULL;
		direct_no = "lost";
		if (c->lost_ms && ms - c->lost_ms < DIRECT_LOST_MS) return NULL;
		direct_no = "early";
		bool known = !c->done && direct_known(c);
		if (!c->done && !known && (c->in_data || c->out_data || time(NULL) - c->seen < 10)) return NULL; /* its verdict comes first */
		if (c->strat >= 0 && (c->won || known) && (!best || c->seen > best->seen)) best = c;
	}
	direct_no = "unknown";
	return best;
}

/* the same for the whole address: every connection opened without a bypass, answered, no failure */
static const oconn *direct_ready(const char *text, uint64_t ms)
{
	const oconn *best = NULL;
	oconn *c, *tmp;
	HASH_ITER(hh, conns, c, tmp)
	{
		if (strcmp(c->ip, text)) continue;
		if (c->strat < 0)
		{
			if (!c->done) return NULL;
			continue;   /* a call, a torrent, a tunnel: left alone */
		}
		if (!is_pass(c)) return NULL;
		if (c->lost_ms && ms - c->lost_ms < DIRECT_LOST_MS) return NULL;
		if (!c->in_data)
		{
			if (!c->done && time(NULL) - c->seen < 10) return NULL;
			continue;
		}
		/* its answer may still be cut: a new site on this address waits for its verdict, or a second and a half as before */
		if (!c->done && ms - c->t_in_ms < 1500 && !direct_known(c)) return NULL;
		if (!best || c->won || c->seen > best->seen) best = c;
	}
	return best;
}

/* does the engine leave every connection with this address alone? peer: a profile that leaves it alone (torrent_flow). A connection of
 * a few packets may still show its name and get a profile: it is waited for. 0 no, else how many connections */
static int idle_flows(const uint8_t ip[16], bool peer)
{
	static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
	const bool is4 = !memcmp(ip, v4, 12);
	struct timespec now;
	int n = 0;
	t_conntrack_pool *t, *tmp;
	if (clock_gettime(CLOCK_BOOT_OR_UPTIME, &now)) return 0; /* the clock of conntrack.c */
	HASH_ITER(hh, params.conntrack.pool, t, tmp)
	{
		/* whoever opened it: a peer of a torrent may have called this computer */
		if (is4 ? t->conn.l3proto != IPPROTO_IP || (memcmp(&t->conn.dst.ip, ip + 12, 4) && memcmp(&t->conn.src.ip, ip + 12, 4))
			: t->conn.l3proto != IPPROTO_IPV6 || (memcmp(&t->conn.dst.ip6, ip, 16) && memcmp(&t->conn.src.ip6, ip, 16))) continue;
		const t_ctrack *k = &t->track;
		if (!k->dp || (LIST_FIRST(&k->dp->lua_desync) && !peer)) return 0;
		if (k->pos.client.pcounter + k->pos.server.pcounter < IDLE_PACKETS && now.tv_sec - k->pos.t_last.tv_sec < 10) return 0;
		n++;
	}
	return n;
}

/* nothing on this address needs the engine: no strategy was ever chosen for it, no call or chat runs on it */
static bool direct_peer_ready(const uint8_t ip[16], const char *text, double now)
{
	oconn *c, *tmp;
	if (orch_proof_needed(&direct_proof, ip) || chat_on(text)) return false;
	if (!idle_flows(ip, orch_book_has(&direct_peers, ip, now, DIRECT_PEER_S))) return false;
	HASH_ITER(hh, conns, c, tmp)
		if (!strcmp(c->ip, text) && (c->strat >= 0 || !c->done)) return false;
	return true;
}

/* how long this address has been heavy without a break, ms */
static uint64_t hot_for(const uint8_t ip[16], uint64_t ms)
{
	static struct { uint8_t ip[16]; uint64_t from, last; } hot[8];
	int i, old = 0;
	for (i = 0; i < 8; i++)
	{
		if (hot[i].last && !memcmp(hot[i].ip, ip, 16)) break;
		if (hot[i].last < hot[old].last) old = i;
	}
	if (i == 8) { i = old; memcpy(hot[i].ip, ip, 16); hot[i].last = 0; }
	if (!hot[i].last || ms - hot[i].last > 3000) hot[i].from = ms;
	hot[i].last = ms;
	return ms - hot[i].from;
}

/* a heavy transfer stays in the engine: why, once in ten minutes for an address, when it has lasted for four seconds. Without this
 * line a speed test on port 8080 looked like any other load (owner's PC 2026-12-26) */
static void direct_no_say(const uint8_t ip[16], const char *text, unsigned rate, bool down, const char *why, uint64_t ms, double now)
{
	static orch_book said;
	if (hot_for(ip, ms) < 4000 || orch_book_has(&said, ip, now, DIRECT_SAY_S)) return;
	orch_book_note(&said, ip, now);
	const oconn *best = NULL;
	oconn *c, *tmp;
	HASH_ITER(hh, conns, c, tmp)
		if (!strcmp(c->ip, text) && (!best || c->seen > best->seen)) best = c;
	char host[ORCH_HOST_MAX * 2] = "", app[100] = "", line[1000];
	if (best) { json_str(host, sizeof(host), best->sni[0] ? best->sni : best->host); json_str(app, sizeof(app), best->app); }
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct_no\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%u,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\",\"down\":%d,\"why\":\"%s\"}",
		now, best && best->op && best->op->pool ? orch_pool_key(best->op->pool) : "", host, rate, text, best ? (unsigned)best->port : 0u, app, down, why);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* packets of ip went at rate a second for so many seconds in a row, down: they came from there */
static void direct_hot(const uint8_t ip[16], unsigned rate, int seconds, bool down)
{
	char text[INET6_ADDRSTRLEN];
	double now = now_wall();
	uint64_t ms = now_ms();
	oconn *c, *tmp;
	static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
	bool is4 = !memcmp(ip, v4, 12);
	orch_book_note(&direct_busy, ip, now);
	uint64_t waited = hot_for(ip, ms);
	(void)seconds;
	if (!(is4 ? inet_ntop(AF_INET, ip + 12, text, sizeof(text)) : inet_ntop(AF_INET6, ip, text, sizeof(text)))) return;
	if (is4 && wn_redirect_has(ip + 12)) { direct_no_say(ip, text, rate, down, "redirect", ms, now); return; }
	const oconn *best = orch_proof_ok(&direct_proof, ip) ? direct_ready(text, ms) : NULL;
	/* an upload: a bypass is or was needed here, or not enough is known yet */
	direct_no = "bypass";
	bool peer = !best && direct_peer_ready(ip, text, now);
	bool in_only = !best && !peer && down;
	if (in_only) best = direct_in_ready(text, ms);
	if (!best && !peer) { if (wn_direct_on()) direct_no_say(ip, text, rate, down, direct_no, ms, now); return; }
	/* a filter asked for while the processor of the network card is full gets in when the load is over, and the network of the whole
	 * computer stands meanwhile: pauses above 0.3 s in 6 of 40 runs, none in 20 without asking (win10 2026-12-26). Not everywhere: the
	 * owner's PC takes it at once at 90 %, and waiting for a calmer second cost it three. So only where Windows was slow once */
	if (wn_direct_slow_here() && wn_watch_full()) { direct_no_say(ip, text, rate, down, "busy", ms, now); return; }
	if (!wn_direct_ask(ip, in_only)) return;
	if (peer && orch_book_has(&direct_peers, ip, now, DIRECT_PEER_S)) orch_book_note(&direct_peers, ip, now);
	HASH_ITER(hh, conns, c, tmp)
		if (!strcmp(c->ip, text))
		{
			/* their packets are not seen any more: no silence of theirs may be judged */
			c->done = true;
			c->watch = c->hang = c->late_check = false;
		}
	if (orch_book_has(&direct_said, ip, now, DIRECT_SAY_S)) return;
	orch_book_note(&direct_said, ip, now);
	char host[ORCH_HOST_MAX * 2], app[100], line[900];
	json_str(host, sizeof(host), !best ? text : best->sni[0] ? best->sni : best->host);
	json_str(app, sizeof(app), best ? best->app : "");
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%u,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\",\"half\":%d,\"peer\":%d,\"after\":%llu}",
		now, best ? orch_pool_key(best->op->pool) : "unknown", host, rate, text, best ? (unsigned)best->port : 0u, app, in_only, peer, (unsigned long long)waited);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

static int light_n;
static uint64_t light_since;
/* from purge(): when all of them have left, no packet of theirs asks for it any more */
static void light_say(uint64_t ms)
{
	static uint64_t said;
	char line[260];
	if (!light_n || ms - light_since < 5000 || (said && ms - said < 300000)) return;
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct_light\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"away\":%u}", now_wall(), light_n, wn_direct_away());
	orch_events_put(line);
	said = ms;
	light_n = 0;
}

/* a light flow (exempt.c, HEAT_LIMIT_IDLE): past the engine only when it never touches it. No line per address, one for all in five minutes */
extern void (*wn_light_hook)(const uint8_t ip[16], unsigned rate);
static void direct_light(const uint8_t ip[16], unsigned rate)
{
	static orch_book no;
	static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
	char text[INET6_ADDRSTRLEN];
	double now = now_wall();
	uint64_t ms = now_ms();
	bool is4 = !memcmp(ip, v4, 12);
	(void)rate;
	if (!wn_direct_on() || wn_direct_slow_here() || orch_book_has(&no, ip, now, 20)) return;
	if (!(is4 ? inet_ntop(AF_INET, ip + 12, text, sizeof(text)) : inet_ntop(AF_INET6, ip, text, sizeof(text)))) return;
	if ((is4 && wn_redirect_has(ip + 12)) || !direct_peer_ready(ip, text, now)) { orch_book_note(&no, ip, now); return; }
	if (!wn_direct_ask(ip, false)) return;
	if (orch_book_has(&direct_peers, ip, now, DIRECT_PEER_S)) orch_book_note(&direct_peers, ip, now);
	if (!light_n++) light_since = ms;
}

/* from the thread of exempt.c. a line a minute at most, n = how many times an address came back since the last one */
static void direct_back(const uint8_t ip[16], double seconds, int why)
{
	static uint64_t said;
	static int n;
	static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
	char text[INET6_ADDRSTRLEN] = "", line[260];
	uint64_t ms = now_ms();
	n++;
	if (said && ms - said < 60000) return;
	if (!memcmp(ip, v4, 12)) inet_ntop(AF_INET, ip + 12, text, sizeof(text)); else inet_ntop(AF_INET6, ip, text, sizeof(text));
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct_over\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"sec\":%.0f,\"why\":\"%s\"}",
		now_wall(), n, text, seconds, why == ORCH_DIRECT_BY_CONNECT ? "connect" : why == ORCH_DIRECT_BY_TIME ? "time" : "others");
	orch_events_put(line);
	said = ms;
	n = 0;
}

/* from the thread of exempt.c. a line a minute at most */
static void direct_slow(const uint8_t ip[16], unsigned took, bool back, unsigned stood, bool care)
{
	static uint64_t said;
	static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
	char text[INET6_ADDRSTRLEN] = "", line[240];
	uint64_t ms = now_ms();
	static bool cared;
	if (said && ms - said < 60000 && care <= cared) return; /* the change is always told */
	said = ms;
	cared = care;
	if (!memcmp(ip, v4, 12)) inet_ntop(AF_INET, ip + 12, text, sizeof(text)); else inet_ntop(AF_INET6, ip, text, sizeof(text));
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct_slow\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":0,\"ip\":\"%s\",\"ms\":%u,\"back\":%d,\"stood\":%u,\"care\":%d}", now_wall(), text, took, back, stood, care);
	orch_events_put(line);
}

/* from the thread of exempt.c */
static void direct_off(unsigned long code)
{
	char line[200];
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"direct_off\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":0,\"code\":\"0x%lx\"}", now_wall(), code);
	orch_events_put(line);
}

static void conn_finish(oconn *c, bool success, const char *why)
{
	if (c->done || c->strat < 0 || !c->op || !c->op->pool) return;
	/* a frozen, cut or slow answer on a Russian service with no bypass is the service's own way, not the filter's:
	 * queuev4.vk.ru is VK's long polling, it holds the request open on purpose (xray and Brave on another user's PC
	 * 2026-12-20: 8 "frozen" failures of pass in 30 s, vk.ru lost "no bypass" and went to strategies). No strategy
	 * would change it: no verdict. Silence and resets before any answer still count */
	if (!success && home_pass(c) && (!strcmp(why, "stalled") || !strcmp(why, "cut") || !strcmp(why, "throttled")))
	{
		conn_drop(c);
		return;
	}
	/* a VPN has just taken over the traffic: connections opened before it may die of that */
	if (!success && c->t_out_ms && orch_tunnel_broke(&tunnels, now_wall() - (double)(now_ms() - c->t_out_ms) / 1000.0, now_wall()))
	{
		unjudged_say(c, "tunnel");
		c->done = true;
		return;
	}
	if (!success && blind_since(c->ip, c->t_out_ms))
	{
		unjudged_say(c, "past_engine");
		c->done = true;
		return;
	}
	if (success) { portal_good(c); orch_name_opened(c->op->pool, c->sni); }
	else if (c->rested || portal_fault(c, why))
	{
		c->done = true;
		return;
	}
	c->done = true;
	direct_verdict(c, success);
	if (c->quiet) return;
	{
		char key[ORCH_HOST_MAX + 24];
		orch_judged(judged_key(c, key, sizeof(key)));
	}
	/* the program never spoke here: the connection was joined in its middle (it was open before the engine started, or stood
	 * idle until its entry was forgotten). The strategy did nothing to it and the record count began at a random byte:
	 * bedrockservers.ru 2026-12-22, 155 "cut" answers of 48 bytes, the keep-alives of one old connection */
	if (!c->udp && c->in_data && !c->out_data) return;
	/* no answer at all from an address that is down now: logged, not counted against the strategy */
	bool silent = !success && !c->in_data && (!strcmp(why, "retrans") || !strcmp(why, "no_answer") || !strcmp(why, "silent"));
	bool down = silent && addr_down(c);
	if (silent && !down && line_witness(c)) line_note(c, true);
	else if (success && c->t_in_ms && c->t_out_ms && c->t_in_ms - c->t_out_ms < ORCH_LINE_LATE_MS / 2) line_note(c, false);
	/* nothing gets through the line now: no strategy is to blame */
	bool line_down = silent && !down && orch_line_down(&line_state, now_wall());
	if (line_down) { line_state.held++; down = true; }
	if (down) why = line_down ? "line_down" : "addr_down";
	report_why = why;
	report_in = c->in_bytes;
	report_conn = c;
	/* an answer past the volume cut proves the strategy carries big answers; a stream cut by volume
	 * proves it does not (the TSPU cuts foreign hosts after ~16 KB) */
	int proof = ORCH_PROOF_NONE;
	if (success && c->in_bytes >= CUT_MAX) proof = ORCH_PROOF_BIG;
	else if (!success && c->in_bytes >= THROTTLE_HEAD * 3 / 4 && (!strcmp(why, "cut") || !strcmp(why, "throttled")))
		proof = ORCH_PROOF_CUT;
	/* a request left with no answer when nothing came after the handshake: the filter let the handshake
	 * through and swallows the data. As final for this strategy as a cut (rutracker.org 2026-12-18: 4 KB of
	 * handshake, then nothing; a lock needed three such 11 s waits). A stall after real answers is only a
	 * strong proof in the volume cut zone: pages keep long requests open on purpose (long polling), and
	 * seven Google services "stalled" in one second on the owner's PC (e2e 2026-12-18 01:32:17) */
	else if (!success && !strcmp(why, "stalled") && (c->in_after_req < ANSWER_MIN || in_cut_zone(c)))
	{
		/* one stall of a strategy that has proven itself on this site is a normal failure, not a proof: the
		 * lock goes by unlock_fails, not at once (rutracker.org over IPv6 2026-12-18: 4 successes, one stall,
		 * and the next connections churned through strategies that reset or stalled, the page opened slowly) */
		double ok = 0, fail = 0;
		if (!orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) || ok < 2.5 || fail >= ok)
			proof = ORCH_PROOF_CUT;
	}
	else if (!success && !strcmp(why, "fake_reached"))
		proof = ORCH_PROOF_FAKE;
	/* a call whose voice server fell silent is as final as a broken connection: Discord tries again only a minute later */
	else if (!success && (!strcmp(why, "client_alert") || !strcmp(why, "client_alert_late") || !strcmp(why, "voice_cut") || !strcmp(why, "chat_cut")))
		proof = ORCH_PROOF_BROKEN;
	else if (!success && !strcmp(why, "dpi_redirect"))
		proof = ORCH_PROOF_REDIRECT;
	if (down) proof = ORCH_PROOF_HOLD;
	if (!down) conn_part(c, success, proof == ORCH_PROOF_BIG, proof);
	/* how the site is blocked: the pool learns strategies per kind of block, not only per site */
	if (!success && !down)
	{
		int kind = !strcmp(why, "retrans") || !strcmp(why, "no_answer") || !strcmp(why, "silent") || !strcmp(why, "dpi_redirect") ? ORCH_BLOCK_NAME
			: !strcmp(why, "rst") ? ORCH_BLOCK_RST : ORCH_BLOCK_NONE;
		orch_note_block(c->op->pool, c->host, kind, now_wall());
	}
	orch_server(c->op->pool, c->srv);
	report_refused = !success && c->rst_len && has_spare_servers(c) && (silent || (!strcmp(why, "stalled") && !c->in_after_req));
	orch_report_proof(c->op->pool, c->host, c->strat, success, silent && proof == ORCH_PROOF_NONE ? ORCH_PROOF_SILENT : proof, now_wall());
	if (report_refused) refuse(c);
	report_refused = false;
	c->hang_cut = !strcmp(why, "cut");
	c->hang = !success && c->tls_client && c->rst_len && (!strcmp(why, "cut") || (!strcmp(why, "stalled") && swallowed(c)));
	hang_check(c, now_ms());
	/* "no answer" is said after QUIET_S, but a slow server may still answer: keep listening, and if it does, the failure
	 * is taken back (owner 2026-12-19 «если сервер всё же ответил позже, неудача снимается»: a torrent tracker answered in
	 * 0.5-0.9 s most times and stayed silent past 4.5 s now and then, four such silences unlocked the fastest strategy) */
	c->late_check = !success && !down && !orch_server_held(c->op->pool) && proof == ORCH_PROOF_NONE && !c->udp &&
		(!strcmp(why, "silent") || !strcmp(why, "stalled") || !strcmp(why, "retrans") || !strcmp(why, "no_answer"));
	/* how fast it was (owner 2026-12-19: open as fast as possible): the first answer time, and the download speed
	 * over a big answer; the core prefers the fastest strategy that works here and moves a lock to a faster one */
	if (success && (!c->udp || c->quic))
	{
		double ttfb = c->t_in_ms && c->t_out_ms && c->t_in_ms >= c->t_out_ms ? (double)(c->t_in_ms - c->t_out_ms) : 0;
		uint64_t span = busy_ms(c);
		double kbs = c->in_new >= SPEED_BYTES && span >= 300 ? (double)c->in_new * 1000.0 / 1024.0 / (double)span : 0;
		orch_report_speed(c->op->pool, c->host, c->strat, ttfb, kbs, now_wall());
		if (ttfb > 0 && has_spare_servers(c))
		{
			double *mean = &video_first_ms[small_window(c)];
			*mean = *mean > 0 ? *mean * 0.9 + ttfb * 0.1 : ttfb;
		}
	}
	/* a failure kept for its server says nothing about the network either: one closed server of 74.125.0.0/16 sent all the video
	 * servers of that /16 away from the lock (win10 2026-12-22, a server that worked got a strange strategy and failed) */
	if (c->net[0] && !(!success && orch_server_held(c->op->pool))) orch_note_net(c->op->pool, c->net, c->strat, success, now_wall());
	if (c->net[0] && (proof == ORCH_PROOF_BIG || proof == ORCH_PROOF_CUT)) orch_note_net_big(c->op->pool, c->net, c->strat, proof == ORCH_PROOF_BIG);
	if (!success && !c->in_data && !down) addr_blocked_check(c, silent, !strcmp(why, "silent"));
	else if (c->in_data) addr_silence(c, false); /* the address answered: it is open */
	/* a small answer passes under the volume cut whatever the strategy, and the browser goes on using the
	 * connection (HTTP/2 keeps one connection for the whole page): keep watching it until it carries an
	 * answer past the cut, or freezes in the cut zone (discord.com 2026-12-18: 509 requests waiting,
	 * 15.5 KB transferred on one connection judged "complete" after its first 3 KB) */
	c->watch = success && proof == ORCH_PROOF_NONE && !c->quic && !c->st.off && c->ip[0];
	report_why = NULL;
	report_conn = NULL;
}

/* a named site whose requests never get an answer on one address, whatever the strategy: the provider closed
 * the address, not the name, and no trick helps (playtester.io on 216.150.1.1 2026-12-18: 12 strategies, all
 * "the request went out again and again with no answer"; other addresses of the same site worked). The GUI
 * looks for another address of the site (orchestra.address_fallback) */
#define ADDR_BLOCKED_STRATEGIES 6
/* the site works on its other servers and this address said nothing to that many different strategies: the program is asked
 * to check the address (googlevideo.com always "works" somewhere, its closed servers were tried with 20 strategies and more
 * and never checked, users' logs 2026-12-22) */
#define ADDR_SILENT_ANY 4
/* strategies in a row that got no answer at all from one address of a site (any answer clears it). When the strategy
 * that has proven itself on the site is among them, the address closed, not the trick: go.porno365x.fun 2026-12-19
 * opened 31 times with one strategy, then at 17:06 every strategy, that one too, got nothing, and the address did not
 * answer even another name over https - 20 strategies were tried in 3 minutes before anything was said */
#define SILENT_ROWS 64
#define SILENT_PROVEN_WITH 3   /* the proven one + two more */
static struct { char key[ORCH_HOST_MAX + 48]; int strat[8]; int n; bool proven; time_t t; } silent_rows[SILENT_ROWS];

static int silent_row(const char *key, bool create)
{
	time_t now = time(NULL);
	int free_i = -1, oldest = 0;
	for (int i = 0; i < SILENT_ROWS; i++)
	{
		if (silent_rows[i].t && now - silent_rows[i].t < 600 && !strcmp(silent_rows[i].key, key)) return i;
		if (free_i < 0 && (!silent_rows[i].t || now - silent_rows[i].t >= 600)) free_i = i;
		if (silent_rows[i].t < silent_rows[oldest].t) oldest = i;
	}
	if (!create) return -1;
	int i = free_i >= 0 ? free_i : oldest;
	memset(&silent_rows[i], 0, sizeof(silent_rows[i]));
	snprintf(silent_rows[i].key, sizeof(silent_rows[i].key), "%s", key);
	silent_rows[i].t = now;
	return i;
}

/* a connection got its verdict: count the strategies the address said nothing to; true when it closed */
static bool addr_silence(oconn *c, bool silent)
{
	char key[ORCH_HOST_MAX + 48];
	if (!c->sni[0] || !c->ip[0] || strchr(c->host, '/') || c->udp) return false;
	snprintf(key, sizeof(key), "%s|%s", c->sni, c->ip);
	if (!silent)
	{
		/* an answer from the address under any name proves it open: bt.t-ru.org, bt2, bt3 and bt4 share 104.21.0.111;
		 * on the owner's PC 2026-12-19 bt3 collected three silent strategies while bt4, bt2 and bt answered on the
		 * same address in between, "address closed" was said, and bt3 itself answered 5 s later */
		size_t tail = strlen(c->ip) + 1;
		for (int k = 0; k < SILENT_ROWS; k++)
		{
			size_t kl = strlen(silent_rows[k].key);
			if (silent_rows[k].t && kl > tail && silent_rows[k].key[kl - tail] == '|' && !strcmp(silent_rows[k].key + kl - tail + 1, c->ip))
				silent_rows[k].t = 0;
		}
		return false;
	}
	int i = silent_row(key, true);
	if (i < 0) return false;
	silent_rows[i].t = time(NULL);
	for (int k = 0; k < silent_rows[i].n; k++) if (silent_rows[i].strat[k] == c->strat) return false;
	if (silent_rows[i].n < 8) silent_rows[i].strat[silent_rows[i].n++] = c->strat;
	double ok = 0, fail = 0;
	if (orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) && ok >= 2.5) silent_rows[i].proven = true;
	return silent_rows[i].proven && silent_rows[i].n >= SILENT_PROVEN_WITH;
}

/* how many different strategies the address of this connection said nothing to */
static int silent_count(const oconn *c)
{
	char key[ORCH_HOST_MAX + 48];
	snprintf(key, sizeof(key), "%s|%s", c->sni, c->ip);
	int i = silent_row(key, false);
	return i >= 0 ? silent_rows[i].n : 0;
}

/* the address of this connection is down now: the proven strategy and two more got nothing from it */
static bool addr_down(const oconn *c)
{
	char key[ORCH_HOST_MAX + 48];
	if (!c->sni[0] || !c->ip[0] || strchr(c->host, '/') || c->udp) return false;
	snprintf(key, sizeof(key), "%s|%s", c->sni, c->ip);
	int i = silent_row(key, false);
	return i >= 0 && silent_rows[i].proven && silent_rows[i].n >= SILENT_PROVEN_WITH;
}

/* mute: the whole QUIET_S passed with not a byte and no resends counted as a drop, as a server with closed TLS behaves */
static void addr_blocked_check(oconn *c, bool silent, bool mute)
{
	static struct { char key[ORCH_HOST_MAX + 48]; time_t t; } said[32];
	static int said_next;
	bool worked, first = false;
	double ok = 0, fail = 0;
	if (!c->sni[0] || !c->ip[0] || strchr(c->host, '/') || c->udp) return;
	int n = orch_host_failed(c->op->pool, c->host, &worked);
	/* silence only: a reset is the filter's answer by name, not a closed address */
	if (silent && addr_silence(c, true)) n = n > SILENT_PROVEN_WITH ? n : SILENT_PROVEN_WITH;
	else if (silent && worked && silent_count(c) >= ADDR_SILENT_ANY) n = silent_count(c);
	/* a video server closed for TLS cost 10-30 s of tries before it was checked (ZAP-0488 2026-12-22: 5 servers in 7
	 * minutes). The strategy opens the other servers and this one says nothing: check the address at once */
	else if (mute && is_video_site(c->host) && orch_host_stat(c->op->pool, c->host, c->strat, now_wall(), &ok, &fail) &&
	         ok >= 2.5 && ok > 2 * fail) { n = 1; first = true; }
	else if (worked || n < ADDR_BLOCKED_STRATEGIES) return;
	char key[ORCH_HOST_MAX + 48];
	time_t now = time(NULL);
	snprintf(key, sizeof(key), "%s|%s", c->sni, c->ip);
	for (int i = 0; i < 32; i++) if (said[i].t && now - said[i].t < 600 && !strcmp(said[i].key, key)) return;
	snprintf(said[said_next].key, sizeof(said[said_next].key), "%s", key);
	said[said_next].t = now;
	said_next = (said_next + 1) % 32;
	char host[ORCH_HOST_MAX * 2], app[100], line[500];
	json_str(host, sizeof(host), c->sni);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"addr_blocked\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"%s}",
		now_wall(), orch_pool_key(c->op->pool), host, n, c->ip, (unsigned)c->port, app, first ? ",\"first\":1" : "");
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* a program that hammers a silent server (orch_storm_open): most of its connections go without a strategy */
static const char *storm_key(const oconn *c, char *key, size_t size)
{
	snprintf(key, size, "%s|%s", c->host, c->ip);
	return key;
}
static bool storm_skip(oconn *c)
{
	char key[ORCH_HOST_MAX + 48];
	int say = 0;
	if (!c->ip[0]) return false;
	bool skip = orch_storm_open(storm_key(c, key, sizeof(key)), now_wall(), &say);
	if (say && !c->quiet)
	{
		char host[ORCH_HOST_MAX * 2], app[100], line[500];
		json_str(host, sizeof(host), c->sni[0] ? c->sni : c->host);
		json_str(app, sizeof(app), c->app);
		snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"storm\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
			now_wall(), orch_pool_key(c->op->pool), host, say, c->ip, (unsigned)c->port, app);
		DLOG("orchestra: %s\n", line);
		orch_events_put(line);
	}
	return skip;
}

/* a connection between torrent peers: left without a strategy (owner 2026-12-22: «пускай торренты без обхода»). Every tenth
 * user's log was full of it: hundreds of peers, most of them switched off, each silence charged to a strategy and every peer
 * thrown fakes at. A provider filters sites, not these peers. Two signs, both only where no site name is known (a tracker over
 * HTTP(S) has one and keeps its bypass): the program is a torrent client, or the packet itself is of the torrent protocol */
static bool torrent_flow(const oconn *c, const struct dissect *dis)
{
	const char *pool = orch_pool_key(c->op->pool);
	if (!strchr(c->host, '/') || (strcmp(pool, "unknown") && strcmp(pool, "tcp_other"))) return false;
	bool by_app = app_in(torrent_apps, c->app);
	if (!by_app && !orch_torrent_packet(dis->data_payload, dis->len_payload, !dis->tcp)) return false;
	/* one line per program in ten minutes, with the number of connections since the last one */
	static struct { char app[64]; time_t t; int n; } said[8];
	time_t now = time(NULL);
	int i, old = 0;
	for (i = 0; i < 8 && !(said[i].t && !strcmp(said[i].app, c->app)); i++) if (said[i].t < said[old].t) old = i;
	if (i == 8)
	{
		i = old;
		memset(&said[i], 0, sizeof(said[i]));
		snprintf(said[i].app, sizeof(said[i].app), "%s", c->app);
	}
	said[i].n++;
	if (now - said[i].t < 600) return true;
	char host[ORCH_HOST_MAX * 2], app[140], line[600];
	json_str(host, sizeof(host), c->host);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"torrent\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"by\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), pool, host, said[i].n, by_app ? "app" : "packet", c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
	said[i].t = now;
	said[i].n = 0;
	return true;
}

/* no site name, UDP, not a call: the program may be asking strangers (orch_peer_silent) */
static bool peer_flow(const oconn *c)
{
	return c->udp && !c->quic && c->op && !c->op->voice && c->app[0] && c->ip[0] && strchr(c->host, '/');
}
static void rest_say(const oconn *c, const char *ev, int tried)
{
	char host[ORCH_HOST_MAX * 2], app[140], line[600];
	if (c->quiet) return;
	json_str(host, sizeof(host), c->host);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), ev, orch_pool_key(c->op->pool), host, tried, c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}
/* nothing ever opened this server (QUIC of a site too: the browser has TCP): it is left alone, and a real try is made ever more seldom (orch_core.h orch_rest) */
static bool rest_now(const oconn *c)
{
	int tried = 0, r = c->op && !c->op->voice && (strchr(c->host, '/') || !strcmp(orch_pool_key(c->op->pool), "quic")) ? orch_rest(c->op->pool, c->host, now_wall(), &tried) : ORCH_REST_NO;
	if (r == ORCH_REST_BEGINS) rest_say(c, "rest", tried);
	return r != ORCH_REST_NO;
}
/* the program is told at once that there is no QUIC, instead of waiting for an answer that is not going to come. Browsers only: they
 * have TCP beside QUIC, another program may take it for the end */
static void quic_refuse(const oconn *c, const struct dissect *dis)
{
	uint8_t no[110];
	unsigned idx, sub;
	if (!orch_app_browser(c->app) || !dis->data_pkt || !wn_out_if(&idx, &sub)) return;
	size_t n = wn_make_quic_no(dis->data_pkt, dis->len_pkt, no, sizeof(no));
	if (n) wn_send_in(no, n, idx, sub);
}
static void quic_dead_say(const oconn *c, int n)
{
	char host[ORCH_HOST_MAX * 2], app[140], line[600];
	json_str(host, sizeof(host), c->sni[0] ? c->sni : c->host);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"quic_dead\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"sec\":%.0f,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), orch_pool_key(c->op->pool), host, n, ORCH_QADDR_REFUSE_S, c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}
/* no answer to QUIC. Only while other servers are heard: when the whole line stands, every address is silent */
static void quic_silent(const oconn *c)
{
	int n;
	if (c->quic && !c->in_data && c->ip[0] && !c->quiet && c->strat != orch_pool_off(c->op->pool) && others_heard(c->ip, c->t_out_ms) &&
	    orch_qaddr_fail(c->ip, now_wall(), &n)) quic_dead_say(c, n);
}
/* A handshake that did not end is the filter's work only when the browser goes on and gets nothing. Reports of 23-31.12.2026: in 1696 of
 * 3306 "stuck" ones it had sent nothing at all after the server's answer: a spare connection it left itself (Firefox above all), and in
 * 70 % of these another QUIC connection of the site was working at that very moment. The strategy lost its lock for it, QUIC was turned
 * off. The same strategy at work here in the same seconds clears it too */
static bool quic_not_stuck(const oconn *c, uint64_t ms)
{
	if (!c->out_after_in) return true;
	oconn *o, *tmp;
	HASH_ITER(hh, conns, o, tmp)
		if (o != c && o->quic && o->op == c->op && o->strat == c->strat && o->t_quic_ok && ms - o->t_quic_ok <= 10000 && !strcmp(o->host, c->host)) return true;
	return false;
}
static bool peer_offline(const oconn *c)
{
	int say = 0;
	if (!peer_flow(c) || c->in_data || !orch_peer_silent(c->app, c->ip, c->port, now_wall(), &say)) return false;
	if (say && !c->quiet)
	{
		char host[ORCH_HOST_MAX * 2], app[140], line[600];
		json_str(host, sizeof(host), c->host);
		json_str(app, sizeof(app), c->app);
		snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"peers\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
			now_wall(), orch_pool_key(c->op->pool), host, say, c->ip, (unsigned)c->port, app);
		DLOG("orchestra: %s\n", line);
		orch_events_put(line);
	}
	return true;
}

/* a UDP flow got no answer: the failure is reported, and while rotations are left (rotate=, off by default)
 * the flow takes the next strategy for its next packets */
/* another address of the same UDP "site" answered a moment ago: this one is an offline peer, not a blocked one.
 * Peer-to-peer programs try many addresses of a peer and most never answer (tailscaled on the owner's PC 2026-12-19:
 * of 2a00:1370:8186::/48 one address answered in 3 ms, two others never did, 27 failures for 12 strategies; a filter
 * that blocks the protocol blocks every address of the peer alike) */
static bool udp_peer_offline(const oconn *c, uint64_t ms)
{
	if (!c->udp || c->quic || c->in_data || !c->ip[0]) return false;
	oconn *o, *tmp;
	HASH_ITER(hh, conns, o, tmp)
		if (o != c && o->udp && o->op == c->op && o->in_data && o->t_last_in_ms + 10000 >= ms &&
		    strcmp(o->ip, c->ip) && !strcmp(o->host, c->host))
			return true;
	return false;
}

/* another flow of the same UDP "site" (a peer's other address or port) is answering right now: this one went quiet
 * because the program moved to that path (Tailscale picks one of a peer's endpoints and keeps pinging the others a
 * little; owner's PC 2026-12-20: 2a00:1370:8186::/48 «udp_cut» twice while the peer answered on another path) */
static bool udp_other_path_alive(const oconn *c, uint64_t ms)
{
	oconn *o, *tmp;
	HASH_ITER(hh, conns, o, tmp)
		if (o != c && o->udp && o->op == c->op && o->t_last_in_ms + UDP_CUT_MS >= ms && !strcmp(o->host, c->host) &&
		    (strcmp(o->ip, c->ip) || o->port != c->port))
			return true;
	return false;
}

static void udp_fail_rotate(oconn *c, const char *why)
{
	if (c->rested) { c->done = true; return; }
	if (udp_peer_offline(c, now_ms())) { conn_drop(c); return; }
	if (peer_offline(c)) { c->done = true; return; }
	conn_finish(c, false, why);
	if (c->strat < 0 || !c->op || !c->op->pool || c->rotations >= c->op->rotate) return;
	int next = orch_choose(c->op->pool, c->host, now_wall());
	if (next < 0 || next == orch_pool_off(c->op->pool)) return;
	c->rotations++;
	c->strat = next;
	c->done = false;
	c->out_data = c->in_data = 0;
	c->out_bytes = c->in_bytes = 0;
	c->t_out_ms = c->t_in_ms = c->t_last_in_ms = 0;
}

/* a connection judged a success on a small answer froze later in the volume cut zone: the success was
 * an illusion, the strategy does not carry this site past the cut (a late failure with the cut proof) */
static void conn_late_fail(oconn *c, const char *why)
{
	c->watch = false;
	if (c->strat < 0 || !c->op || !c->op->pool || c->quiet) return;
	if (home_pass(c)) return; /* a Russian service with no bypass: its own long polls, not the filter (see conn_finish) */
	if (blind_since(c->ip, c->t_out_ms)) return;
	report_why = why;
	report_in = c->in_bytes;
	report_conn = c;
	int proof = !strcmp(why, "client_alert_late") ? ORCH_PROOF_BROKEN : ORCH_PROOF_CUT;
	conn_part(c, false, false, proof);
	orch_server(c->op->pool, c->srv);
	orch_report_proof(c->op->pool, c->host, c->strat, false, proof, now_wall());
	if (c->net[0] && proof == ORCH_PROOF_CUT) orch_note_net_big(c->op->pool, c->net, c->strat, false);
	if (c->net[0]) orch_note_net(c->op->pool, c->net, c->strat, false, now_wall());
	c->hang_cut = true;
	c->hang = !strcmp(why, "cut_late") && c->tls_client && c->rst_len;
	hang_check(c, now_ms());
	report_why = NULL;
	report_conn = NULL;
}

/* the cut zone of the TSPU volume block: it lets ~16 KB of an answer through */
static bool in_cut_zone(const oconn *c)
{
	return c->in_bytes >= THROTTLE_HEAD * 3 / 4 && c->in_bytes <= THROTTLE_HEAD + 8192;
}

/* new client data: a request once a burst after the server's words reaches REQ_MIN. Before the server said anything
 * the client's data is waited for as before (the hello, a plain HTTP request) */
static void client_burst(oconn *c, uint32_t len, uint64_t ms)
{
	if (!c->in_data)
	{
		if (!c->t_wait_ms) c->t_wait_ms = ms;
		return;
	}
	if (c->spoke_last)
	{
		c->burst = 0; c->spoke_last = false; c->burst_open = true; c->ask_open = true; c->t_ask_ms = ms;
		/* the answer was whole and the client broke the silence: it was the client's own pause */
		if (!tls_incomplete(c) && ms > c->t_last_in_ms) { c->idle_ms += ms - c->t_last_in_ms; c->t_idle_ms = ms; }
	}
	c->burst += len;
	if (c->burst_open && c->burst >= REQ_MIN)
	{
		c->burst_open = false;
		if (!c->reqs) c->t_req_ms = ms;
		c->reqs++;
		if (!c->t_wait_ms) c->t_wait_ms = ms;
	}
}

/* a packet of a watched connection (judged, still observed) */
static void watch_packet(oconn *c, const struct dissect *dis, bool in)
{
	if (!dis->tcp) { c->watch = false; return; }
	if (dis->tcp->th_flags & (TH_RST | TH_FIN)) { c->watch = false; return; }
	if (!dis->len_payload) return;
	uint64_t ms = now_ms();
	if (in)
	{
		c->in_bytes += dis->len_payload;
		c->t_last_in_ms = ms;
		if (in_fresh(c, ntohl(dis->tcp->th_seq), (uint32_t)dis->len_payload)) { c->t_wait_ms = 0; c->spoke_last = true; }
		tls_feed(c, ntohl(dis->tcp->th_seq), dis->data_payload, dis->len_payload);
		/* it carried the page past the cut: the strategy passes the volume block here */
		if (c->in_bytes >= CUT_MAX)
		{
			c->watch = false;
			conn_part(c, true, true, ORCH_PROOF_BIG);
			orch_note_big(c->op->pool, c->host, c->strat);
			if (c->net[0]) orch_note_net_big(c->op->pool, c->net, c->strat, true);
		}
	}
	else
	{
		uint32_t end = ntohl(dis->tcp->th_seq) + (uint32_t)dis->len_payload;
		if (!(c->out_end_set && (int32_t)(end - c->out_end) <= 0))
		{
			if (client_fatal_alert(dis->data_payload, dis->len_payload))
			{
				if (c->strat != orch_strategy_find(c->op->pool, "pass")) conn_late_fail(c, "client_alert_late");
				return;
			}
			c->out_end = end;
			c->out_end_set = true;
			c->t_last_out_ms = ms;
			c->ask_resent = 0;
			ask_note(c, dis);
			client_burst(c, (uint32_t)dis->len_payload, ms);
		}
		else c->ask_resent++;
	}
}

#define UNREACH_MS 2000
/* TCP connections whose SYN the server never answered: the address does not accept connections (a dead relay
 * from the hosts file, a server that is off, an address the provider closed). The engine's conntrack starts a
 * connection over on a repeated SYN, so they are counted here by address, port and client port: the OS repeats
 * a SYN only when no SYN-ACK came. Written to the log once per address and half a minute, with no learning
 * (owner 2026-12-18: gql.twitch.tv sat on three dead relays and the log said nothing) */
#define SYN_SLOTS 256
static void syn_key(char *dst, size_t size, const struct dissect *dis, bool in, char *ip, size_t ipsize, uint16_t *port);
static struct syn_slot { char key[72]; char ip[48]; uint16_t port; char pool[32]; uint64_t t0, tl; int n; bool ok, sent;
	/* the connection got a strategy that puts data into the SYN: no answer is its failure, not a closed address */
	orch_pool *syn_pool; int syn_strat; char syn_host[ORCH_HOST_MAX]; char syn_srv[64]; char syn_app[48]; char syn_sni[ORCH_HOST_MAX]; } syns[SYN_SLOTS];

/* addresses that answered a SYN lately: only on an address known to be alive is a SYN with the strategy's data that got
 * no answer the strategy's fault (the hosts relays 31.25.239.132 and others were dead for real, 2026-12-19) */
#define SYN_ALIVE_N 128
#define SYN_ALIVE_S 900
static struct { char ip[48]; time_t t; } syn_alive[SYN_ALIVE_N];
static int syn_alive_next;

static void syn_alive_note(const char *ip)
{
	time_t now = time(NULL);
	for (int i = 0; i < SYN_ALIVE_N; i++)
		if (syn_alive[i].t && !strcmp(syn_alive[i].ip, ip)) { syn_alive[i].t = now; return; }
	snprintf(syn_alive[syn_alive_next].ip, sizeof(syn_alive[0].ip), "%s", ip);
	syn_alive[syn_alive_next].t = now;
	syn_alive_next = (syn_alive_next + 1) % SYN_ALIVE_N;
}

static bool syn_alive_lately(const char *ip)
{
	time_t now = time(NULL);
	for (int i = 0; i < SYN_ALIVE_N; i++)
		if (syn_alive[i].t && now - syn_alive[i].t < SYN_ALIVE_S && !strcmp(syn_alive[i].ip, ip)) return true;
	return false;
}

/* the strategy chosen for this SYN puts data into it: mark its record */
static void syn_mark(const struct dissect *dis, const oconn *c)
{
	char key[72];
	if (!dis->tcp || !(dis->ip || dis->ip6)) return;
	syn_key(key, sizeof(key), dis, false, NULL, 0, NULL);
	for (int i = 0; i < SYN_SLOTS; i++)
		if (syns[i].t0 && !strcmp(syns[i].key, key))
		{
			syns[i].syn_pool = c->op->pool;
			syns[i].syn_strat = c->strat;
			snprintf(syns[i].syn_host, sizeof(syns[i].syn_host), "%s", c->host);
			snprintf(syns[i].syn_srv, sizeof(syns[i].syn_srv), "%s", c->srv);
			snprintf(syns[i].syn_app, sizeof(syns[i].syn_app), "%s", c->app);
			snprintf(syns[i].syn_sni, sizeof(syns[i].syn_sni), "%s", strcmp(c->sni, c->host) ? c->sni : "");
			return;
		}
}

static void syn_key(char *dst, size_t size, const struct dissect *dis, bool in, char *ip, size_t ipsize, uint16_t *port)
{
	char a[48] = "";
	uint16_t rport = 0, lport = 0;
	if (dis->ip) inet_ntop(AF_INET, in ? (const void *)&dis->ip->ip_src : (const void *)&dis->ip->ip_dst, a, sizeof(a));
	else if (dis->ip6) inet_ntop(AF_INET6, in ? (const void *)&dis->ip6->ip6_src : (const void *)&dis->ip6->ip6_dst, a, sizeof(a));
	rport = ntohs(in ? dis->tcp->th_sport : dis->tcp->th_dport);
	lport = ntohs(in ? dis->tcp->th_dport : dis->tcp->th_sport);
	snprintf(dst, size, "%s|%u|%u", a, (unsigned)rport, (unsigned)lport);
	if (ip) snprintf(ip, ipsize, "%s", a);
	if (port) *port = rport;
}

static void syn_note(const oprofile *op, const struct dissect *dis, bool in)
{
	char key[72], ip[48];
	uint16_t port;
	if (!dis->tcp || !(dis->ip || dis->ip6)) return;
	syn_key(key, sizeof(key), dis, in, ip, sizeof(ip), &port);
	uint64_t ms = now_ms();
	struct syn_slot *free_slot = NULL, *oldest = &syns[0];
	for (int i = 0; i < SYN_SLOTS; i++)
	{
		struct syn_slot *s = &syns[i];
		if (s->t0 && !strcmp(s->key, key))
		{
			if (in || dis->len_payload) { s->ok = true; if (in) syn_alive_note(s->ip); } /* an answer, or the client sends data: connected */
			/* the engine asks twice per packet: a repeat counts only after a pause */
			else if ((dis->tcp->th_flags & TH_SYN) && ms - s->tl >= 300) { s->n++; s->tl = ms; }
			return;
		}
		if (!s->t0 || ms - s->t0 > 30000) { if (!free_slot) free_slot = s; }
		else if (s->t0 < oldest->t0) oldest = s;
	}
	/* a new client connection: only a bare outgoing SYN opens a record */
	if (in || dis->len_payload || !(dis->tcp->th_flags & TH_SYN) || (dis->tcp->th_flags & TH_ACK)) return;
	struct syn_slot *s = free_slot ? free_slot : oldest;
	memset(s, 0, sizeof(*s));
	snprintf(s->key, sizeof(s->key), "%s", key);
	snprintf(s->ip, sizeof(s->ip), "%s", ip);
	snprintf(s->pool, sizeof(s->pool), "%s", op && op->pool ? orch_pool_key(op->pool) : "");
	s->port = port;
	s->t0 = s->tl = ms;
	s->n = 1;
}

static void syn_scan(void)
{
	static struct { char ip[48]; time_t t; } seen[64];
	static int next;
	uint64_t ms = now_ms();
	time_t now = time(NULL);
	for (int i = 0; i < SYN_SLOTS; i++)
	{
		struct syn_slot *s = &syns[i];
		if (!s->t0 || s->ok || s->sent || s->n < 2 || ms - s->t0 < UNREACH_MS) continue;
		s->sent = true;
		if (ip_closed(s->ip)) continue; /* already proven closed: said once by the program */
		if (blind_since(s->ip, s->t0)) continue; /* its answer may have gone past the engine */
		if (s->syn_pool && s->syn_strat >= 0 && syn_alive_lately(s->ip))
		{
			if (app_is_quiet(s->syn_app)) continue; /* the program's own check: never learned, never written */
			/* the SYN carried the strategy's data and got nothing: the strategy broke the connection here. Its
			 * failure, with the proof that sends it behind the others; the address says nothing (the GUI's own watch
			 * learns it from this line and does not look for another address either) */
			report_why = "syn_broken";
			report_in = 0;
			/* its own server: without this the failure went to the server of whatever connection was judged before (owner's log
			 * 2026-12-22 15:56:00: elementagames.com "does not open on" a YouTube address) */
			orch_server(s->syn_pool, s->syn_srv);
			report_syn_sni = s->syn_sni; report_syn_ip = s->ip; report_syn_app = s->syn_app; report_syn_port = s->port;
			orch_report_proof(s->syn_pool, s->syn_host, s->syn_strat, false, ORCH_PROOF_BROKEN, now_wall());
			report_syn_sni = report_syn_ip = report_syn_app = NULL;
			report_why = NULL;
			char host[ORCH_HOST_MAX * 2], app[100], sni[ORCH_HOST_MAX * 2], line[900];
			json_str(sni, sizeof(sni), s->syn_sni);
			json_str(host, sizeof(host), s->syn_host);
			json_str(app, sizeof(app), s->syn_app);
			snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"syn_broken\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"%s%s%s}",
				now_wall(), s->pool, host, orch_strategy_id(s->syn_pool, s->syn_strat), s->n, s->ip, (unsigned)s->port, app,
				*sni ? ",\"sni\":\"" : "", sni, *sni ? "\"" : "");
			DLOG("orchestra: %s\n", line);
			orch_events_put(line);
			continue;
		}
		bool dup = false;
		/* one line per address in 10 minutes, as the GUI's own watch (unanswered_watch.REPEAT_AFTER): every 30 s
		 * repeated the same two dead addresses 9 times in 20 minutes on the owner's PC 2026-12-19 */
		for (int k = 0; k < 64 && !dup; k++) dup = seen[k].t && now - seen[k].t < 600 && !strcmp(seen[k].ip, s->ip);
		if (dup) continue;
		snprintf(seen[next].ip, sizeof(seen[next].ip), "%s", s->ip);
		seen[next].t = now;
		next = (next + 1) % 64;
		char line[300];
		snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"unreach\",\"pool\":\"%s\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u}",
			now_wall(), s->pool, s->n, s->ip, (unsigned)s->port);
		DLOG("orchestra: %s\n", line);
		orch_events_put(line);
	}
}

/* Discord calls. The client pings its voice server every ~5 s with 8 bytes: 1337CAFE and a counter, the server answers
 * 1337F00D with the same counter; that is the ping Discord shows, 5000 ms when the answers stop. Before 2026-12-22 the
 * answer to the address discovery (the first packet) was the verdict "works". ZAP-0488-6022-4691: servers 104.29.x.x sent
 * 11-17 packets in the first second and nothing more, five "successes" locked the strategy, part of the streams in the
 * call did not work, and it helped only when the person banned four strategies by hand */
/* the same person's logs: a live socket got 1000+ packets, a dead one 11-17 and at most one answered ping, a spare one
 * only 3-5 answers to the discovery and no pings at all. Discord moves the call to a new socket once a minute */
#define VOICE_HOLD_MS 4000   /* the server still speaks this long after its first answer: the call works */
#define VOICE_MANY 60        /* ... or it has sent this much: a stream */
#define VOICE_DEAD_MS 6000   /* silent this long while the client pings: the call is dead */
#define VOICE_PING_MS 1500   /* how long a ping may stay unanswered */
#define PING_NONE 0
#define PING_OUT 1
#define PING_IN 2
static int voice_ping(const uint8_t *p, size_t len)
{
	if (len != 8 || p[0] != 0x13 || p[1] != 0x37) return PING_NONE;
	return p[2] == 0xCA && p[3] == 0xFE ? PING_OUT : p[2] == 0xF0 && p[3] == 0x0D ? PING_IN : PING_NONE;
}
static uint32_t voice_ping_id(const uint8_t *p) { return (uint32_t)p[4] | (uint32_t)p[5] << 8 | (uint32_t)p[6] << 16 | (uint32_t)p[7] << 24; }

/* a call of Discord seen from its middle: a ping, or voice packets (RTP version 2) to a voice port */
static bool call_under_way(const oconn *c, const uint8_t *p, size_t len)
{
	if (voice_ping(p, len) == PING_OUT) return true;
	return !strncasecmp(c->app, "discord", 7) && len >= 12 && (p[0] >> 6) == 2 &&
		((c->port >= 19294 && c->port <= 19344) || (c->port >= 50000 && c->port <= 50100));
}

/* calls judged a success, watched on for their pings by the packet hook (orch_voice_hook): the orchestra instance itself
 * sees only the first hundred packets of a call */
typedef struct { bool used, told; oconn c; } vcall;
#define VCALLS 16
#define VOICE_LOST 3         /* this many pings in a row unanswered: Discord shows 5000 ms */
static vcall vcalls[VCALLS];
static int nvcalls;
static uint64_t t_alive_ms;  /* the last answer of any other server: the computer is online */

static bool same_call(const oconn *c, uint16_t rport, uint16_t lport, const char *ip)
{
	return c->port == rport && c->vport == lport && !strcmp(c->ip, ip);
}

static void voice_watch(const oconn *c, uint64_t ms)
{
	int slot = 0;
	for (int i = 0; i < VCALLS; i++)
	{
		if (!vcalls[i].used || same_call(&vcalls[i].c, c->port, c->vport, c->ip)) { slot = i; break; }
		if (vcalls[i].c.t_last_in_ms < vcalls[slot].c.t_last_in_ms) slot = i;
	}
	if (!vcalls[slot].used) nvcalls++;
	vcalls[slot].used = true;
	vcalls[slot].told = false;
	vcalls[slot].c = *c;
	memset(&vcalls[slot].c.hh, 0, sizeof(vcalls[slot].c.hh));
	vcalls[slot].c.ct = NULL;
	vcalls[slot].c.vlost = 0;
	vcalls[slot].c.t_last_in_ms = ms;
}

static void voice_judge(oconn *c, uint64_t ms)
{
	if (!c->in_data || !c->t_last_in_ms) return;
	uint64_t quiet = ms - c->t_last_in_ms;
	if (c->vlost && quiet >= VOICE_DEAD_MS && ms - c->t_vping_ms >= VOICE_PING_MS) conn_finish(c, false, "voice_cut");
	/* only the address discovery: Discord opens a spare socket and leaves it */
	else if (!c->vping && !c->vin && quiet >= 2 * VOICE_DEAD_MS) conn_drop(c);
}

/* a packet of a call not judged yet; its pings are counted in orch_voice_hook */
static void voice_packet(oconn *c, const uint8_t *p, size_t len, bool in, uint64_t ms)
{
	if (!in) { voice_judge(c, ms); return; }
	if (len == 74 && p[0] == 0 && p[1] == 2) return; /* the answer to the address discovery proves nothing */
	c->vin++;
	if (c->vin >= VOICE_MANY || ms - c->t_in_ms >= VOICE_HOLD_MS)
	{
		conn_finish(c, true, "voice_ok");
		voice_watch(c, ms);
	}
}

/* ---- the service channel of a Discord call (orch_core.h orch_chat). Once the handshake is over the connection is copied here
 * and judged by every packet of it (orch_chat_hook): the orchestra instance sees only the first ten the client sends ---- */
typedef struct { bool used; orch_chat s; oconn c; } chat;
#define CHATS 16
static chat chats[CHATS];
static int nchats;
static struct { orch_pool *pool; int strat; uint64_t t; } chat_suspect;

static void chat_free(chat *h)
{
	if (h->used) nchats--;
	h->used = false;
}

static void chat_watch(oconn *c, const struct dissect *dis, uint64_t ms)
{
	uint16_t lport = ntohs(dis->tcp->th_sport);
	int slot = 0;
	for (int i = 0; i < CHATS; i++)
	{
		if (!chats[i].used || same_call(&chats[i].c, c->port, lport, c->ip)) { slot = i; break; }
		if (chats[i].s.t_start < chats[slot].s.t_start) slot = i;
	}
	chat *h = &chats[slot];
	if (!h->used) nchats++;
	memset(h, 0, sizeof(*h));
	h->used = true;
	h->c = *c;
	memset(&h->c.hh, 0, sizeof(h->c.hh));
	memset(&h->c.st, 0, sizeof(h->c.st)); /* its buffer stays with the connection itself */
	h->c.ct = NULL;
	h->c.vport = lport;
	h->s.t_start = c->t_out_ms ? c->t_out_ms : ms;
	h->s.t_in = c->t_last_in_ms ? c->t_last_in_ms : ms;
	h->s.in_next = c->in_hi;
	h->s.out_end = c->out_end;
	h->s.t_ask = ms;
	h->s.said = 1;
	conn_drop(c);
}

/* it ended before it could be judged: said in the log, or a channel that starts over and over would leave no trace */
static void chat_end_say(const chat *h, const char *who, uint64_t ms)
{
	char host[ORCH_HOST_MAX * 2], app[100], line[600];
	json_str(host, sizeof(host), h->c.sni[0] ? h->c.sni : h->c.host);
	json_str(app, sizeof(app), h->c.app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"chat_end\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":0,\"fail\":0,\"n\":0,\"by\":\"%s\",\"dur\":%llu,\"wait\":%lld,\"resent\":%d,\"in\":%llu,\"out\":%llu,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), orch_pool_key(h->c.op->pool), host, orch_strategy_id(h->c.op->pool, h->c.strat), who, (unsigned long long)(ms - h->s.t_start),
		h->s.t_ask ? (long long)(ms - h->s.t_ask) : -1LL, h->s.resent, (unsigned long long)h->c.in_bytes, (unsigned long long)h->c.out_bytes,
		h->c.ip, (unsigned)h->c.port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

/* silence while the engine itself stood, or while nothing at all came in, says nothing about the strategy */
static bool chat_deaf(uint64_t ms)
{
	return engine_behind() || ms - t_alive_ms > 8000;
}

static void chat_verdict(chat *h, int v, const char *who, uint64_t ms)
{
	if (v == ORCH_CHAT_GO) return;
	if ((v == ORCH_CHAT_CUT || v == ORCH_CHAT_SUSPECT) && chat_deaf(ms)) v = ORCH_CHAT_END;
	if (v == ORCH_CHAT_SUSPECT)
	{
		bool again = chat_suspect.t && chat_suspect.pool == h->c.op->pool && chat_suspect.strat == h->c.strat && ms - chat_suspect.t < 60000;
		chat_suspect.pool = h->c.op->pool;
		chat_suspect.strat = h->c.strat;
		chat_suspect.t = ms;
		v = again ? ORCH_CHAT_CUT : ORCH_CHAT_END;
	}
	h->c.t_last_in_ms = h->s.t_in;
	h->c.t_wait_ms = h->s.t_ask;
	h->c.done = false;
	if (v == ORCH_CHAT_OK) { conn_finish(&h->c, true, "chat_ok"); return; }
	if (v == ORCH_CHAT_CUT)
	{
		conn_finish(&h->c, false, ms - h->s.t_start < ORCH_CHAT_RST_MS ? "chat_cut" : "chat_late");
		/* Discord would wait for its next "I am here" to notice: with a reset it opens a new channel at once, with another strategy */
		uint8_t rst[60];
		size_t n = !who && h->c.rst_len ? wn_make_reset(h->c.rst, h->c.rst_len, h->s.in_next, h->s.out_end, rst, sizeof(rst)) : 0;
		if (n) wn_send_in(rst, n, h->c.rst_if, h->c.rst_sub);
	}
	else if (!h->s.ok && ms - h->s.t_start < 60000) chat_end_say(h, who ? who : "", ms);
	chat_free(h);
}

static void chat_tick(uint64_t ms)
{
	bool deaf = nchats && chat_deaf(ms);
	for (int i = 0; i < CHATS && nchats; i++)
	{
		chat *h = &chats[i];
		if (!h->used) continue;
		if (ms - (h->s.t_ask > h->s.t_in ? h->s.t_ask : h->s.t_in) > 300000) chat_free(h); /* gone without a word */
		else chat_verdict(h, orch_chat_tick(&h->s, deaf, ms), NULL, ms);
	}
}

static bool chat_on(const char *ip)
{
	for (int i = 0; i < CHATS; i++) if (chats[i].used && !strcmp(chats[i].c.ip, ip)) return true;
	return false;
}

/* every packet of the engine, before Lua (redirect.c) */
void orch_chat_hook(const uint8_t *pkt, size_t len, bool out)
{
	if (!nchats || len < 40) return;
	size_t hl, total;
	char ip[48];
	if ((pkt[0] >> 4) == 4)
	{
		hl = (size_t)(pkt[0] & 15) * 4;
		if (pkt[9] != 6) return;
		total = (size_t)pkt[2] << 8 | pkt[3];
	}
	else
	{
		hl = 40;
		if ((pkt[0] >> 4) != 6 || pkt[6] != 6) return;
		total = 40 + ((size_t)pkt[4] << 8 | pkt[5]);
	}
	if (total > len || len < hl + 20) return;
	const uint8_t *t = pkt + hl;
	uint16_t rport = (uint16_t)(out ? t[2] << 8 | t[3] : t[0] << 8 | t[1]), lport = (uint16_t)(out ? t[0] << 8 | t[1] : t[2] << 8 | t[3]);
	chat *h = NULL;
	for (int i = 0; i < CHATS && !h; i++)
	{
		if (!chats[i].used || chats[i].c.port != rport || chats[i].c.vport != lport) continue;
		if (hl == 40) inet_ntop(AF_INET6, pkt + (out ? 24 : 8), ip, sizeof(ip));
		else inet_ntop(AF_INET, pkt + (out ? 16 : 12), ip, sizeof(ip));
		if (!strcmp(chats[i].c.ip, ip)) h = &chats[i];
	}
	if (!h) return;
	size_t thl = (size_t)(t[12] >> 4) * 4;
	if (thl < 20 || hl + thl > total) return;
	uint32_t seq = (uint32_t)t[4] << 24 | (uint32_t)t[5] << 16 | (uint32_t)t[6] << 8 | t[7], n = (uint32_t)(total - hl - thl);
	uint64_t ms = now_ms();
	if (n && !(t[13] & TH_RST))
	{
		if (out) { orch_chat_out(&h->s, seq, n, ms); h->c.out_bytes += n; }
		else { t_alive_ms = ms; h->c.in_bytes += n; chat_verdict(h, orch_chat_in(&h->s, seq, n, ms), NULL, ms); }
	}
	if (h->used && (t[13] & (TH_FIN | TH_RST)))
		chat_verdict(h, orch_chat_close(&h->s, out, t[13] & TH_RST, ms), out ? "client" : t[13] & TH_RST ? "reset" : "server", ms);
}

static void ping_sent(oconn *c, uint32_t id, uint64_t ms)
{
	c->vping++;
	if (!c->vlost++) c->t_vping_ms = ms; /* since when the pings are unanswered */
	c->t_ping_ms = ms;
	c->vping_id = id;
}

static void ping_answered(oconn *c, uint32_t id, uint64_t ms)
{
	c->vpong++;
	if (id == c->vping_id && c->vlost) c->vrtt = (int)(ms - c->t_ping_ms);
	c->vlost = 0;
}

/* every packet of the engine, before Lua (redirect.c): the pings of Discord calls. The orchestra instance stops looking
 * after the first hundred packets, two seconds of speech, and a ping goes out every five */
void orch_voice_hook(const uint8_t *pkt, size_t len, bool out)
{
	if (len < 36) return;
	size_t hl;
	char ip[48];
	if ((pkt[0] >> 4) == 4)
	{
		hl = (size_t)(pkt[0] & 15) * 4;
		if (pkt[9] != 17 || len != hl + 16) return;
	}
	else
	{
		hl = 40;
		if ((pkt[0] >> 4) != 6 || pkt[6] != 17 || len != hl + 16) return;
	}
	const uint8_t *u = pkt + hl;
	int kind = voice_ping(u + 8, 8);
	if (kind != (out ? PING_OUT : PING_IN)) return;
	if (hl == 40) inet_ntop(AF_INET6, pkt + (out ? 24 : 8), ip, sizeof(ip));
	else inet_ntop(AF_INET, pkt + (out ? 16 : 12), ip, sizeof(ip));
	uint16_t rport = (uint16_t)(out ? u[2] << 8 | u[3] : u[0] << 8 | u[1]), lport = (uint16_t)(out ? u[0] << 8 | u[1] : u[2] << 8 | u[3]);
	uint32_t id = voice_ping_id(u + 8);
	uint64_t ms = now_ms();
	oconn *lc, *tmp;
	HASH_ITER(hh, conns, lc, tmp)
	{
		if (lc->done || lc->strat < 0 || !lc->op || !lc->op->voice || !same_call(lc, rport, lport, ip)) continue;
		if (out) { ping_sent(lc, id, ms); voice_judge(lc, ms); }
		else ping_answered(lc, id, ms);
		return;
	}
	for (int i = 0; i < nvcalls; i++)
	{
		oconn *c = &vcalls[i].c;
		if (!vcalls[i].used || !same_call(c, rport, lport, ip)) continue;
		if (!out)
		{
			ping_answered(c, id, ms);
			c->t_last_in_ms = t_alive_ms = ms;
			vcalls[i].told = false;
			return;
		}
		ping_sent(c, id, ms);
		/* one more than the lost ones: this ping has only just left. Not when the whole line is down */
		if (c->vlost > VOICE_LOST && !vcalls[i].told && ms - t_alive_ms < 5000)
		{
			vcalls[i].told = true;
			c->done = false;
			conn_finish(c, false, "voice_lost");
			c->done = true;
		}
		return;
	}
}

/* a site whose server takes the fakes for real: the browser went on after the server's words and the server answered it
 * again, so nothing broke the connection - that is the question here, whatever the size of the answer (iana.org: a
 * request of 101 bytes, a redirect of 515; REQ_MIN would not call it a request) */
static bool small_answer(const oconn *c)
{
	return c->tls_client && !c->st.off && c->out_after_in && c->dialog >= 1 && c->op->pool && orch_host_fakes_reach(c->op->pool, c->host);
}

/* the server has the request and had sent nothing when it was asked: the site thinks. A video server keeps its own limit */
static bool server_held(const oconn *c)
{
	return !is_video_site(c->host) && orch_ask_held(&c->ask, c->t_wait_ms);
}

static void held_say(oconn *c)
{
	bool done = c->done;
	c->done = false; /* a success before it stays, this request alone is not judged */
	unjudged_say(c, "server_held");
	c->done = done;
}

/* a silent video server is given up in time, not at the next whole second: that was half a second more on the average */
static void video_tick(void)
{
	static uint64_t last;
	oconn *c, *tmp;
	uint64_t ms = now_ms();
	if (ms - last < 100) return;
	last = ms;
	if (ms >= video_until) { video_until = 0; return; }
	if (engine_behind()) return;
	HASH_ITER(hh, conns, c, tmp)
		if (!c->done && !c->in_data && c->out_data && c->t_out_ms && c->strat >= 0 && c->op && has_spare_servers(c) && ms - c->t_out_ms >= silence_enough(c, ms))
			conn_finish(c, false, "silent");
}

static uint64_t purge_ms; /* the last look at the clock */
static void purge(time_t now)
{
	oconn *c, *tmp;
	purge_ms = now_ms();
	if (video_until) video_tick();
	if (now - last_snapshot >= 10)
	{
		last_snapshot = now;
		for (int i = 0; i < npools; i++) orch_store_snapshot(pools[i], now_wall());
	}
	if (now != last_scan)
	{
		last_scan = now;
		/* while the engine stood, the answers waited in its queue: that is no silence of the sites (engine_behind) */
		bool behind = engine_behind();
		if (!behind) { syn_scan(); line_tick(); }
		tunnel_tick();
		chat_tick(now_ms());
		light_say(now_ms());
		/* decisions that need time : once a second over the open connections */
		if (!behind) HASH_ITER(hh, conns, c, tmp)
		{
			if (c->strat < 0 || !c->op) continue;
			uint64_t ms = now_ms();
			if (!c->done || c->watch) ask_server(c, ms);
			if (c->done)
			{
				if (!c->watch) orch_stream_free(&c->st);
				hang_check(c, ms);
				if (!c->watch || !c->t_last_in_ms || ms - c->t_last_in_ms < QUIET_MS) continue;
				/* the answer stopped inside a TLS record, or the browser asked and got nothing, with the
				 * total in the cut zone: frozen by volume after the "success" */
				if (c->in_bytes >= THROTTLE_HEAD * 3 / 4 && c->in_bytes < CUT_MAX && tls_incomplete(c)) conn_late_fail(c, "cut_late");
				else if (in_cut_zone(c) && asked_in_vain(c, ms))
				{
					if (server_held(c)) { c->watch = false; held_say(c); }
					else conn_late_fail(c, "stalled_late");
				}
				else if (ms - c->t_last_in_ms >= 60000) c->watch = false; /* an idle keep-alive: nothing to judge */
				continue;
			}
			if (!c->in_data)
			{
				/* the request went out and nothing came back : dropped on the way */
				if (c->out_data && c->t_out_ms && ms - c->t_out_ms >= silence_enough(c, ms))
				{
					if (c->udp && !c->quic) udp_fail_rotate(c, "silent");
					else { quic_silent(c); conn_finish(c, false, "silent"); }
				}
			}
			else if (c->quic)
			{
				/* the server answered the Initial, but no 1-RTT packet came : the browser waits for the
				 * handshake and only then falls back to TCP, the page opens ~10 s late */
				if (ms - c->t_in_ms >= QUIC_HANDSHAKE_MS && quic_not_stuck(c, ms)) c->done = true;
				else if (ms - c->t_in_ms >= QUIC_HANDSHAKE_MS)
				{
					orch_server(c->op->pool, c->srv);
					/* not a whole hour off at once: a short window only when nothing else worked here */
					report_off = orch_quic_stuck(c->op->pool, c->host, c->strat, now_wall());
					conn_finish(c, false, "quic_stuck");
					report_off = 0;
				}
			}
			else if (c->udp && c->op->voice) voice_judge(c, ms);
			else if (c->udp && c->op->udp_hold)
			{
				/* answered, then silent while the program kept sending: the first packets passed, the flow was cut */
				if (c->out_since_in >= 2 && ms - c->t_last_in_ms >= UDP_CUT_MS)
				{
					if (udp_other_path_alive(c, ms)) conn_drop(c);
					else conn_finish(c, false, "udp_cut");
				}
				/* a short exchange that ended by itself (a query and its answer, nothing left unanswered) */
				else if (!c->out_since_in && ms - c->t_in_ms >= (uint64_t)c->op->udp_hold && ms - c->t_last_in_ms >= UDP_CUT_MS)
					conn_finish(c, true, "udp_answer");
			}
			else if (c->t_last_in_ms && ms - c->t_last_in_ms >= QUIET_MS)
			{
				/* the answer stopped. inside a TLS record : the stream was cut (the 16 KB block);
				 * on a record boundary : the server said what it had to say */
				if (c->st.off) continue;
				if (tls_incomplete(c)) conn_finish(c, false, "cut");
				/* the answer ended on a record boundary, then the browser asked for more and got nothing for
				 * QUIET_S: the stream froze (the TSPU volume block can stop right after a whole record;
				 * store.steampowered.com 2026-12-17 showed "complete" at 7-17 KB while the page never loaded) */
				else if (asked_in_vain(c, ms))
				{
					if (server_held(c)) { held_say(c); c->done = true; }
					else conn_finish(c, false, "stalled");
				}
				/* a minute, and the server still says that it thinks: nothing to judge here */
				else if (c->t_wait_ms && ms - c->t_wait_ms >= ORCH_ASK_GIVE_UP_MS - ORCH_ASK_FRESH_MS + 1000 && orch_ask_holds(&c->ask, c->t_wait_ms, ms))
				{
					unjudged_say(c, "server_slow");
					c->done = true;
				}
				/* the browser resent its hello after a whole answer: it did not take it (see fake_reached) */
				else if (c->tls_client && c->retrans_in && !c->out_after_in && c->strat != orch_strategy_find(c->op->pool, "pass"))
					conn_finish(c, false, "unheard");
				else if (!c->t_wait_ms && answered(c)) conn_finish(c, true, "complete");
				/* where fakes reach the server (iana.org) the question is only whether the browser got its answer, and
				 * a redirect of 300 bytes is one: without it nothing was ever learned from a page that opened */
				else if (!c->t_wait_ms && small_answer(c)) conn_finish(c, true, "small");
				/* only the handshake went both ways (a preconnect the browser never used, a client that gave
				 * up on its own): it proves nothing about the strategy */
				else if (!c->t_wait_ms) conn_drop(c);
			}
		}
	}
	if (now - last_purge < 30) return;
	last_purge = now;
	HASH_ITER(hh, conns, c, tmp)
		if (now - c->seen > 300)
		{
			/* data went out and nothing came back : the request was silently dropped */
			if (!c->done && c->out_data && !c->in_data) conn_finish(c, false, "silent");
			HASH_DEL(conns, c);
			conn_free(c);
		}
}

/* nothing comes: the decisions that need time are taken all the same. They were taken only when a packet came, so a person with one
 * stream open waited 4-6 s for a silent video server instead of 1.2-2.5 s, and a dead one was not even asked (win10 and reports of
 * 22.0.1.128-134, 27.12.2026: 140 of 854 waits of 15 s and more without a question). The upstream's wait ends every 50 ms
 * anyway. A long pause between two looks means that the computer slept or stood: that is no silence of the sites */
#define IDLE_LOOK_MS 100
static void idle_tick(void)
{
	uint64_t ms = now_ms(), gap = ms - purge_ms;
	if (idle_now || !conns || gap < IDLE_LOOK_MS) return;
	if (purge_ms && gap >= 2000 && judge_from_ms < ms + (gap < QUIET_MS ? gap : QUIET_MS)) judge_from_ms = ms + (gap < QUIET_MS ? gap : QUIET_MS);
	idle_now = true;
	purge(time(NULL));
	idle_now = false;
}

/* the server's address and port, for the log */
/* the network of a server address: the /16 of IPv4, the /32 of IPv6 (one CDN or provider) */
static void net_of(char *dst, size_t size, const char *ip)
{
	unsigned a, b;
	*dst = 0;
	if (strchr(ip, ':'))
	{
		const char *s = strchr(ip, ':');
		if (s && (s = strchr(s + 1, ':')) && s - ip < 20) snprintf(dst, size, "%.*s::/32", (int)(s - ip), ip);
	}
	else if (sscanf(ip, "%u.%u.", &a, &b) == 2)
		snprintf(dst, size, "%u.%u.0.0/16", a, b);
}

/* one server of a site for orch_server: the /24 of IPv4, the /64 of IPv6. A video server by its whole address: the provider
 * closes them one by one (74.125.104.201 answered, .198 and .233 beside it were silent, user log 2026-12-22) */
static void srv_of(char *dst, size_t size, const char *ip, const char *host)
{
	unsigned a, b, c;
	*dst = 0;
	if (is_video_site(host)) { snprintf(dst, size, "%s", ip); return; }
	if (strchr(ip, ':'))
	{
		struct in6_addr v6;
		char buf[INET6_ADDRSTRLEN];
		if (inet_pton(AF_INET6, ip, &v6) != 1) return;
		memset(v6.s6_addr + 8, 0, 8);
		if (inet_ntop(AF_INET6, &v6, buf, sizeof(buf))) snprintf(dst, size, "%s/64", buf);
	}
	else if (sscanf(ip, "%u.%u.%u.", &a, &b, &c) == 3) snprintf(dst, size, "%u.%u.%u.0/24", a, b, c);
}

static void conn_where(oconn *c, const struct dissect *dis)
{
	c->ip[0] = 0;
	if (dis->ip) inet_ntop(AF_INET, &dis->ip->ip_dst, c->ip, sizeof(c->ip));
	else if (dis->ip6) inet_ntop(AF_INET6, &dis->ip6->ip6_dst, c->ip, sizeof(c->ip));
	if (dis->tcp) c->port = ntohs(dis->tcp->th_dport);
	else if (dis->udp) c->port = ntohs(dis->udp->uh_dport);
}

/* the program's own check asks an address under a foreign name (example.com, orchestra.address_fallback), and the engine kept
 * that name for the address for hours: the next connections of the browser, Steam, games to it were started and logged as
 * «example.com» (63 people's logs, 2026-12-22). The name the address had before comes back, or none */
static void quiet_name_undo(const oconn *c, const struct dissect *dis)
{
	ip_cache_item *it = ipcacheFind(&params.ipcache, dis->ip ? &dis->ip->ip_dst : NULL, dis->ip6 ? &dis->ip6->ip6_dst : NULL, NULL);
	if (!it || !it->hostname) return;
	free(it->hostname);
	it->hostname = c->cached_name && c->sni[0] ? strdup(c->sni) : NULL;
	it->hostname_is_ip = false;
}

static oconn *conn_get(const t_ctrack *ct, oprofile *op)
{
	oconn *c;
	HASH_FIND_PTR(conns, &ct, c);
	if (c && (c->t_start.tv_sec != ct->t_start.tv_sec || c->t_start.tv_nsec != ct->t_start.tv_nsec || c->op != op))
	{
		HASH_DEL(conns, c);
		conn_free(c);
		c = NULL;
	}
	if (!c && (c = calloc(1, sizeof(*c))))
	{
		c->ct = ct;
		c->t_start = ct->t_start;
		c->op = op;
		c->strat = -1;
		HASH_ADD_PTR(conns, ct, c);
	}
	return c;
}

/* one packet of an orchestrated connection */
/* ---- DNS answers forged on the way ----
 * The provider answers plain DNS queries to public servers for blocked names itself, at once, with NXDOMAIN;
 * the real answer never comes. Seen when for one name one server says NXDOMAIN and another gives addresses
 * within a few seconds: the first one forges. Its server address gets the drop "lock" of the DNS pool (saved
 * like any lock), and from then on its NXDOMAIN answers are thrown away: Windows takes the answer of the other
 * server. A name that does not exist gets NXDOMAIN from the honest server too, nothing is lost */
#define DNS_SLOTS 128
#define DNS_WINDOW_MS 5000
static struct dns_seen { char name[96]; char server[48]; uint64_t t; bool positive; } dns_seen[DNS_SLOTS];
static int dns_next;
static const struct dissect *dns_drop_dis;   /* the packet the DNS drop instance throws away now */

static bool ip_is_private(const char *ip)
{
	unsigned a, b;
	if (strchr(ip, ':')) return !strncasecmp(ip, "fe80", 4) || !strncasecmp(ip, "fc", 2) || !strncasecmp(ip, "fd", 2) || !strcmp(ip, "::1");
	if (sscanf(ip, "%u.%u", &a, &b) != 2) return true;
	return a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
}

/* rcode, answers and the asked name of a DNS answer; false when it is not one */
static bool dns_answer(const uint8_t *d, size_t len, char *name, size_t nsize, int *rcode, int *an, bool *forged_look)
{
	if (len < 12 || !(d[2] & 0x80)) return false;
	*rcode = d[3] & 0x0F;
	*an = (d[6] << 8) | d[7];
	/* the provider's NXDOMAIN (owner's PC 2026-12-18, pktmon): «authoritative» from a public recursive server
	 * and no SOA in the authority section; a real NXDOMAIN of 1.1.1.1 has no AA flag and carries the SOA */
	*forged_look = *rcode == 3 && (d[2] & 0x04) && !((d[8] << 8) | d[9]);
	if (((d[4] << 8) | d[5]) != 1) return false;
	size_t i = 12, j = 0;
	while (i < len && d[i])
	{
		unsigned l = d[i++];
		if (l > 63 || i + l > len) return false;
		if (j && j + 1 < nsize) name[j++] = '.';
		for (unsigned k = 0; k < l && j + 1 < nsize; k++) name[j++] = (char)tolower(d[i + k]);
		i += l;
	}
	name[j] = 0;
	return j > 0;
}

static void dns_packet(oprofile *op, const struct dissect *dis, bool in)
{
	char name[96], server[48] = "";
	int rcode, an;
	bool forged_look;
	if (!in || !dis->udp || ntohs(dis->udp->uh_sport) != 53 || !op->dns_drop_n) return;
	if (!dns_answer(dis->data_payload, dis->len_payload, name, sizeof(name), &rcode, &an, &forged_look)) return;
	/* reverse lookups are no site: a provider does not forge them, and dropping a real «no such name» there made
	 * Windows wait for the timeout (owner's PC 2026-12-18: «DNS FORGED: …ip6.arpa») */
	size_t nl = strlen(name);
	if (nl >= 5 && !strcmp(name + nl - 5, ".arpa")) return;
	if (dis->ip) inet_ntop(AF_INET, &dis->ip->ip_src, server, sizeof(server));
	else if (dis->ip6) inet_ntop(AF_INET6, &dis->ip6->ip6_src, server, sizeof(server));
	bool positive = rcode == 0 && an > 0, negative = rcode == 3;
	if (!positive && !negative) return;
	int off = orch_pool_off(op->pool);
	uint64_t ms = now_ms();
	bool fresh = true;
	for (int i = 0; i < DNS_SLOTS; i++)
	{
		struct dns_seen *s = &dns_seen[i];
		if (!s->t || ms - s->t > DNS_WINDOW_MS || strcmp(s->name, name)) continue;
		if (!strcmp(s->server, server)) { if (s->positive == positive) fresh = false; continue; }
		/* one server said there is no such name, another gave its addresses: the first forges */
		if (positive && !s->positive && !ip_is_private(s->server)) orch_host_mark(op->pool, s->server, off);
		if (negative && s->positive && !ip_is_private(server)) orch_host_mark(op->pool, server, off);
	}
	if (fresh)
	{
		struct dns_seen *s = &dns_seen[dns_next];
		dns_next = (dns_next + 1) % DNS_SLOTS;
		snprintf(s->name, sizeof(s->name), "%s", name);
		snprintf(s->server, sizeof(s->server), "%s", server);
		s->t = ms;
		s->positive = positive;
	}
	/* the answer itself shows the forgery: the server is known as forged at once */
	if (forged_look && !ip_is_private(server)) orch_host_mark(op->pool, server, off);
	/* a real NXDOMAIN carries the SOA (a name that does not exist): it passes even from a known forger */
	bool has_soa = dis->len_payload >= 12 && ((dis->data_payload[8] << 8) | dis->data_payload[9]);
	if (negative && !has_soa && !ip_is_private(server) && orch_host_lock(op->pool, server) == off)
	{
		dns_drop_dis = dis;
		/* once per name and server and half a minute in the log */
		static struct { char key[150]; time_t t; } said[32];
		static int said_next;
		char key[150];
		time_t now = time(NULL);
		snprintf(key, sizeof(key), "%s|%s", server, name);
		for (int i = 0; i < 32; i++) if (said[i].t && now - said[i].t < 30 && !strcmp(said[i].key, key)) return;
		snprintf(said[said_next].key, sizeof(said[said_next].key), "%s", key);
		said[said_next].t = now;
		said_next = (said_next + 1) % 32;
		char host[200], line[400];
		json_str(host, sizeof(host), name);
		snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"dns_forged\",\"pool\":\"dns\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":0,\"ip\":\"%s\",\"port\":53}",
			now_wall(), host, server);
		DLOG("orchestra: %s\n", line);
		orch_events_put(line);
	}
}

/* a closed server refused to the player: one line per server in ten minutes */
static void refused_say(const oconn *c)
{
	static struct { char ip[48]; time_t t; int n; } said[32];
	static int next;
	time_t now = time(NULL);
	int i;
	for (i = 0; i < 32 && !(said[i].t && !strcmp(said[i].ip, c->ip)); i++);
	if (i == 32)
	{
		i = next;
		next = (next + 1) % 32;
		memset(&said[i], 0, sizeof(said[i]));
		snprintf(said[i].ip, sizeof(said[i].ip), "%s", c->ip);
	}
	said[i].n++;
	if (now - said[i].t < 600) return;
	char host[ORCH_HOST_MAX * 2], app[100], line[500];
	json_str(host, sizeof(host), c->sni[0] ? c->sni : c->host);
	json_str(app, sizeof(app), c->app);
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"refused\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), orch_pool_key(c->op->pool), host, said[i].n, c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
	said[i].t = now;
	said[i].n = 0;
}

/* the server refuses the connections itself (orch_alert_counts, "srv_refuses") or the browser refuses the answer of the site
 * whatever the strategy (orch_browser_refusal_counts, "browser_refuses"): one line per site in five minutes, with the number held */
static void alert_say(const oconn *c, int code, const char *ev)
{
	static struct said_t { char host[ORCH_HOST_MAX]; time_t t; int n; } all[2][16];
	static int nexts[2];
	int kind = !strcmp(ev, "browser_refuses");
	struct said_t *said = all[kind];
	int next = nexts[kind];
	time_t now = time(NULL);
	int i;
	for (i = 0; i < 16 && !(said[i].t && !strcmp(said[i].host, c->host)); i++);
	if (i == 16)
	{
		i = next;
		nexts[kind] = (next + 1) % 16;
		memset(&said[i], 0, sizeof(said[i]));
		snprintf(said[i].host, sizeof(said[i].host), "%s", c->host);
	}
	said[i].n++;
	if (now - said[i].t < 300) return;
	char host[ORCH_HOST_MAX * 2], sni[ORCH_HOST_MAX * 2], app[100], strat[ORCH_ID_MAX * 2], line[1000];
	json_str(host, sizeof(host), c->host);
	json_str(sni, sizeof(sni), c->sni); /* the name the certificate must be for: the site's name may be a group */
	json_str(app, sizeof(app), c->app);
	json_str(strat, sizeof(strat), orch_strategy_id(c->op->pool, c->strat));
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"%s\",\"pool\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":0,\"fail\":0,\"n\":%d,\"alert\":%d,\"sni\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"app\":\"%s\"}",
		now_wall(), ev, orch_pool_key(c->op->pool), host, strat, said[i].n, code, sni, c->ip, (unsigned)c->port, app);
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
	said[i].t = now;
	said[i].n = 0;
}

/* the engine is late: one line in ten seconds with the worst case since the last one. "busy" is the time spent on the bulk
 * here (the rest the packets waited in the driver or Windows gave no processor), "orch" the part of the choice itself */
static uint64_t orch_us;
static int orch_fresh;

static uint64_t now_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

bool wn_load_since(bool want, long *own, int *cpu); /* batch.c */
void wn_spent(long *send, long *files, long *names, long *net);
extern unsigned wn_page_faults;
long wn_look_longest(void); /* fast.c */

extern long wn_slept_ms; /* batch.c */
uint64_t wn_split_lost(void); /* split.c */

/* what the computer did in these seconds (load_watch.c): "drv" percent of one processor taken by drivers, "core" which one, "full" how
 * many processors had nothing left, "rx"/"tx" packets a second of the whole computer, "again" TCP segments sent again (tenths of a
 * percent), "top" the programs. Empty when nothing is known */
static const char *watch_json(char *dst, size_t size, unsigned secs)
{
	watch_sum w;
	*dst = 0;
	if (wn_watch_look(secs, &w))
		snprintf(dst, size, ",\"core\":%d,\"drv\":%d,\"drv_mean\":%d,\"core_busy\":%d,\"full\":%d,\"total\":%d,\"rx\":%u,\"tx\":%u,\"again\":%u,\"top\":\"%s\"",
			w.core, w.core_drv, w.drv_mean, w.core_busy, w.full, w.all, w.in, w.out, w.again10, w.top);
	return dst;
}

/* the longest wait of live packets of NEAR_LATE_MS and more that is too short for a line of its own: the line about the load says what it
 * went to (owner's journal 2026-12-29: 98 and 81 ms without a cause) */
#define NEAR_LATE_MS 50
static struct { long age, busy, orch, own, send, files, names, net; unsigned packets, faults; int fresh, cpu; } near_late;

/* the last long work on a bulk: the packets behind it wait for the same, and the time it went to is counted with it, not with them
 * (a user's report 2026-12-30: 250 ms for the name of a program, and the next line said that Windows gave no processor) */
static struct { uint64_t end; long own, send, files, names, net; unsigned faults; int cpu; } stuck;

static void engine_lag(long age, long busy, long before, unsigned packets, bool copy)
{
	static struct { long age, busy, before, orch, own, send, files, names, net; unsigned packets, faults; int fresh, times, cpu; bool copy; } worst;
	static uint64_t said;
	long orch = (long)(orch_us / 1000);
	int fresh = orch_fresh;
	orch_us = 0;
	orch_fresh = 0;
	uint64_t now = now_ms();
	long own = -1, send = 0, files = 0, names = 0, net = 0;
	int cpu = -1;
	unsigned faults = 0;
	bool small = !copy && age >= NEAR_LATE_MS && age < ENGINE_LATE_MS && age > near_late.age;
	if (wn_load_since(small || age >= ENGINE_LATE_MS || busy >= NEAR_LATE_MS, &own, &cpu)) { wn_spent(&send, &files, &names, &net); faults = wn_page_faults; }
	if (busy >= NEAR_LATE_MS)
	{
		stuck.end = now; stuck.own = own; stuck.send = send; stuck.files = files; stuck.names = names; stuck.net = net; stuck.faults = faults; stuck.cpu = cpu;
	}
	else if (before * 2 >= age && stuck.end && stuck.end + (uint64_t)age >= now)
	{
		own = own < 0 ? stuck.own : own + (stuck.own > 0 ? stuck.own : 0); send += stuck.send; files += stuck.files; names += stuck.names; net += stuck.net;
		faults += stuck.faults; cpu = stuck.cpu;
	}
	if (small)
	{
		near_late.age = age; near_late.busy = busy; near_late.orch = orch; near_late.own = own; near_late.send = send; near_late.files = files;
		near_late.names = names; near_late.net = net; near_late.packets = packets; near_late.faults = faults; near_late.fresh = fresh; near_late.cpu = cpu;
	}
	if (age >= 500 && judge_from_ms < now + (age < 4000 ? (uint64_t)age : 4000)) judge_from_ms = now + (age < 4000 ? (uint64_t)age : 4000);
	if (age >= ENGINE_LATE_MS && wn_slept_ms)
	{
		DLOG("orchestra: the computer slept for %ld ms\n", wn_slept_ms);
		age -= wn_slept_ms; /* what is left is a wait of the packets */
	}
	if (age >= ENGINE_LATE_MS)
	{
		/* a late copy of a download says little: the traffic itself went on. A packet that really waited goes first */
		bool worse = !worst.times || (copy == worst.copy ? age > worst.age : worst.copy);
		worst.times++;
		if (worse) { worst.age = age; worst.copy = copy; worst.busy = busy; worst.before = before; worst.orch = orch; worst.packets = packets; worst.fresh = fresh; worst.own = own; worst.cpu = cpu; worst.send = send; worst.files = files; worst.names = names; worst.net = net; worst.faults = faults; }
	}
	if (!worst.times || (said && now - said < 10000)) return;
	char line[1000], seen[360];
	/* "names": the search for the program of a connection, "net": the questions about network adapters,
	 * "disk": the longest look at a list file (a thread of its own waits for it), "ram": how full the memory is, percent,
	 * "faults": pages of the engine Windows had to give back meanwhile, "before": ms the engine still worked on earlier packets (what
	 * the time went to is theirs then) */
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"lag\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%d,\"ms\":%ld,\"busy\":%ld,\"before\":%ld,\"orch\":%ld,\"packets\":%u,\"fresh\":%d,\"own\":%ld,\"cpu\":%d,\"send\":%ld,\"files\":%ld,\"names\":%ld,\"net\":%ld,\"disk\":%ld,\"ram\":%u,\"faults\":%u,\"copy\":%d%s}",
		now_wall(), worst.times, worst.age, worst.busy, worst.before, worst.orch, worst.packets, worst.fresh, worst.own, worst.cpu, worst.send, worst.files, worst.names, worst.net,
		wn_look_longest(), wn_memory_load(), worst.faults, worst.copy ? 1 : 0, watch_json(seen, sizeof(seen), said && now - said < 20000 ? 10 : (unsigned)(worst.age / 1000) + 2));
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
	memset(&worst, 0, sizeof(worst));
	said = now;
}

bool orch_touched;
uint32_t orch_packets, orch_idle;
unsigned wn_heat_addresses(void);
unsigned wn_direct_away(void);
/* whose packets keep the engine busy: the programs of the connections that are alive now, by their mean rate. Owner 31.12.2026: the log has
 * to show such a thing by itself. For weeks it said "11 % of a core" and not that nine tenths of it were a torrent the engine never touches */
static void who_json(char *out, size_t size)
{
	struct { const char *name; double v; } top[24];
	int n = 0, len = 0;
	double all = 0;
	struct timespec now;
	t_conntrack_pool *t, *tmp;
	*out = 0;
	if (clock_gettime(CLOCK_BOOT_OR_UPTIME, &now)) return;
	HASH_ITER(hh, params.conntrack.pool, t, tmp)
	{
		const t_ctrack *k = &t->track;
		if (now.tv_sec - k->pos.t_last.tv_sec > 3) continue;
		double age = (double)(k->pos.t_last.tv_sec - k->t_start.tv_sec), v = (double)(k->pos.client.pcounter + k->pos.server.pcounter) / (age < 1 ? 1 : age);
		const char *name = k->process_name ? k->process_name : "?";
		int i = 0;
		while (i < n && strcasecmp(top[i].name, name)) i++;
		if (i == n) { if (n == 24) continue; top[n].name = name; top[n++].v = 0; }
		top[i].v += v;
		all += v;
	}
	for (int k = 0; k < 3 && all > 0; k++)
	{
		int best = -1;
		for (int i = 0; i < n; i++) if (top[i].v > 0 && (best < 0 || top[i].v > top[best].v)) best = i;
		if (best < 0 || top[best].v * 100 < all * 3) break;
		char name[140];
		json_str(name, sizeof(name), top[best].name);
		len += snprintf(out + len, size - (size_t)len, "%s%s %.0f %%", len ? ", " : "", name, top[best].v * 100 / all);
		top[best].v = 0;
		if ((size_t)len >= size) { *out = 0; return; }
	}
}

/* the engine under load: a line of its own, so that a report shows what the computer was doing when something was slow */
extern void (*wn_load_hook)(const load_line *l, const lane_stats *s, int engine_cpu, int all_cpu);
unsigned wn_send_cost(void); /* batch.c */
static void engine_load(const load_line *l, const lane_stats *s, int engine_cpu, int all_cpu)
{
	static uint64_t lost_was;
	uint64_t lost = wn_split_lost();
	char line[1700], seen[360], late[240] = "", who[300];
	static uint32_t packets_was, idle_was;
	uint32_t dp = orch_packets - packets_was, di = orch_idle - idle_was;
	packets_was = orch_packets;
	idle_was = orch_idle;
	who_json(who, sizeof(who));
	unsigned secs = l->secs ? l->secs : 1;
	if (near_late.age && l->late >= NEAR_LATE_MS && l->late < ENGINE_LATE_MS)
		snprintf(late, sizeof(late), ",\"late\":{\"ms\":%ld,\"busy\":%ld,\"orch\":%ld,\"own\":%ld,\"cpu\":%d,\"send\":%ld,\"files\":%ld,\"names\":%ld,\"net\":%ld,\"packets\":%u,\"fresh\":%d,\"faults\":%u}",
			near_late.age, near_late.busy, near_late.orch, near_late.own, near_late.cpu, near_late.send, near_late.files, near_late.names, near_late.net,
			near_late.packets, near_late.fresh, near_late.faults);
	memset(&near_late, 0, sizeof(near_late));
	snprintf(line, sizeof(line), "{\"t\":%.0f,\"ev\":\"load\",\"pool\":\"\",\"host\":\"\",\"strategy\":\"\",\"ok\":0,\"fail\":0,\"n\":%u,\"sec\":%u,\"over\":%d,\"mbit\":%.0f,\"packets\":%llu,\"copies\":%llu,"
		"\"ms\":%ld,\"engine\":%d,\"all\":%d,\"threads\":%u,\"by_threads\":%llu,\"queue\":%u,\"moved\":%llu,\"waits\":%llu,\"errors\":%llu,\"code\":%lu,\"ram\":%u,\"send10\":%u,\"lost\":%llu,\"idle\":%u,\"addrs\":%u,\"away\":%u,\"who\":\"%s\"%s%s}",
		now_wall(), l->bursts, l->secs, l->over ? 1 : 0, (double)l->bytes * 8 / 1e6 / secs, (unsigned long long)(l->sent / secs), (unsigned long long)(l->copies / secs),
		l->late, engine_cpu, all_cpu, s->lanes, (unsigned long long)(l->sent ? s->by_lanes * 100 / l->sent : 0), s->depth,
		(unsigned long long)s->moved, (unsigned long long)s->waits, (unsigned long long)s->errors, s->errors ? s->last_error : 0ul,
		wn_memory_load(), wn_send_cost(), (unsigned long long)(lost - lost_was), dp ? (unsigned)((uint64_t)di * 100 / dp) : 0u, wn_heat_addresses(), wn_direct_away(), who, watch_json(seen, sizeof(seen), secs + (l->over ? LOAD_CALM_S : 0)), late);
	lost_was = lost;
	DLOG("orchestra: %s\n", line);
	orch_events_put(line);
}

static void orch_packet(oprofile *op, const t_lua_desync_context *ctx)
{
	const t_ctrack *ct = ctx->ctrack;
	const struct dissect *dis = ctx->dis;
	bool in = ctx->incoming;
	if (!ct || !dis) return;
	if (dns_drop_dis && dns_drop_dis != dis) dns_drop_dis = NULL;
	if (op->dns_drop_n && dis->udp) dns_packet(op, dis, in);
	/* the SYN and the SYN-ACK only: the records of new connections (a scan of 256 slots on every packet, twice, cost the
	 * most of the engine's own time per packet) */
	if (dis->tcp && (dis->tcp->th_flags & TH_SYN) && (in || !by_tunnel(false))) syn_note(op, dis, in);
	oconn *c = conn_get(ct, op);
	if (!c) return;

	/* the engine asks twice per packet (search pass and call pass) : count each packet once */
	const t_ctrack_position *pos = (in ^ params.server) ? &ct->pos.server : &ct->pos.client;
	uint64_t *last = in ? &c->last_pc_in : &c->last_pc_out;
	if (*last == pos->pcounter)
	{
		/* the packets of a hello in several packets are held and replayed with one and the same counter: the second one is
		 * no repeat, the browser has sent it too (see orch_ack_extra) */
		if (!in && dis->tcp && dis->len_payload && c->out_end_set && !c->in_data)
		{
			uint32_t end = ntohl(dis->tcp->th_seq) + (uint32_t)dis->len_payload;
			if ((int32_t)(end - c->out_end) > 0) { c->out_bytes += end - c->out_end; c->out_end = end; }
		}
		return;
	}
	*last = pos->pcounter;
	c->seen = time(NULL);
#if HAS_APPLIST == 1
	/* Windows told the program too late for the first packet (applist_fast.c) */
	if (!c->app[0] && ct->process_name && c->host[0])
	{
		snprintf(c->app, sizeof(c->app), "%s", ct->process_name);
		if (app_is_quiet(c->app)) c->quiet = true;
	}
#endif
	if (in && dis->len_payload && !op->voice) t_alive_ms = now_ms();
	if (in && dis->len_payload && dis->tcp && !c->heard && c->host[0])
	{
		char key[ORCH_HOST_MAX + 48];
		c->heard = true;
		orch_storm_answer(storm_key(c, key, sizeof(key)));
	}

	if (in && dis->len_payload && dis->udp && !c->heard && (c->rested || peer_flow(c)))
	{
		c->heard = true;
		if (peer_flow(c)) orch_peer_answered(c->app, c->ip, c->port, now_wall());
		if (c->rested && c->strat < 0 && orch_rest_answered(op->pool, c->host, now_wall())) rest_say(c, "rest_over", 0);
	}

	if (c->strat < 0 && !in && remote_is_local(dis))
	{
		/* not an internet site : pass it as it is, no strategy, no learning */
		c->done = true;
		purge(time(NULL));
		return;
	}
	if (c->strat < 0 && !in && !c->left_alone)
	{
		char key[ORCH_HOST_MAX];
		bool syn_only = dis->tcp && (dis->tcp->th_flags & TH_SYN) && !dis->len_payload;
		flow_key(key, sizeof(key), ct, dis, op->nld);
		key_part(op->pool, key, sizeof(key), ct->hostname);
		/* a bare SYN without a known name waits for the first data packet, and so does any other packet without data: an old
		 * connection seen for the first time (the engine was restarted) is no choice by a name of the address cache */
		if (*key && (!dis->tcp || dis->len_payload || syn_only) && !(syn_only && !(ct->hostname && *ct->hostname)))
		{
			snprintf(c->host, sizeof(c->host), "%s", key);
			c->cached_name = syn_only && !strchr(key, '/');
			if (!strchr(key, '/')) snprintf(c->sni, sizeof(c->sni), "%s", ct->hostname);
			conn_where(c, dis);
			if (!strchr(c->host, '/'))
			{
				net_of(c->net, sizeof(c->net), c->ip);
				if (dis->tcp || is_video_site(c->host) || (dis->udp && orch_quic_initial(dis->data_payload, dis->len_payload))) srv_of(c->srv, sizeof(c->srv), c->ip, c->host);
			}
#if HAS_APPLIST == 1
			if (ct->process_name) snprintf(c->app, sizeof(c->app), "%s", ct->process_name);
#endif
			report_app = c->app;
			report_guess = c->cached_name;
			orch_fresh++;
			c->quiet = app_is_quiet(c->app);
			quiet_now = c->quiet;
			/* a server on a Russian service's network: a new site tries "no bypass" first (TCP only: QUIC and UDP
			 * protocols keep the usual choice) */
			files_refresh();
			/* TCP and QUIC (vkuserphoto.ru QUIC got a bypass strategy and "no answer", owner PC 2026-12-19) */
			if (by_tunnel(true))
			{
				/* a VPN tunnel: nothing to bypass there, and nothing to learn */
				c->strat = -1;
				c->done = true;
				c->left_alone = true;
			}
			else if (c->ip[0] && ip_closed(c->ip))
			{
				/* closed by IP, proven by the program: no strategy, no verdict, nothing learned */
				c->strat = -1;
				c->done = true;
				/* (the first packet with data: the name in it is the server's own, not one of the address cache) */
				if (dis->tcp && dis->len_payload)
				{
					refusal_note(c, dis);
					if (c->rst_len) { refuse(c); refused_say(c); c->left_alone = true; }
				}
			}
			else if (!op->voice && !in && dis->udp && call_under_way(c, dis->data_payload, dis->len_payload))
			{
				/* the engine was restarted in the middle of a call: the filter has already let it through or has not, a
				 * fake thrown into live voice changes nothing for the better, and the call says nothing about the
				 * strategies of other protocols (ZAP-0488 2026-12-22: 40 restarts, Discord servers learned as "unknown") */
				c->strat = -1;
				c->done = true;
				c->left_alone = true;
			}
			else if (torrent_flow(c, dis))
			{
				uint8_t peer[16];
				if (ip16_of(c->ip, peer)) orch_book_note(&direct_peers, peer, now_wall());
				c->strat = -1;
				c->done = true;
				c->left_alone = true;
			}
			else if (dis->tcp && storm_skip(c))
			{
				c->strat = -1;
				c->done = true;
				c->left_alone = true;
			}
			else if (dis->udp && orch_app_browser(c->app) && orch_quic_initial(dis->data_payload, dis->len_payload) && orch_qaddr_refused(c->ip, now_wall()) &&
			         (c->strat = orch_choose_dead(op->pool, c->host, now_wall())) >= 0)
				c->udp = c->done = true;
			/* (c->udp is set further down, with the first packet judged: dis says it already) */
			else if (dis->udp && rest_now(c))
			{
				c->udp = true;
				/* where the pool has "pass" an answer is judged as usual and its success ends the rest. The pools of nameless
				 * UDP have none (the rule never worked there until 2026-12-26): no strategy, see orch_rest_answered */
				c->strat = orch_strategy_find(op->pool, "pass");
				c->rested = true;
				if (c->strat < 0) c->done = c->left_alone = true;
			}
			else
			{
				signed char hintbuf[1024];
				int ns = orch_strategy_count(op->pool);
				const signed char *hint = ns <= (int)sizeof(hintbuf) && hints_for(op->pool, c->host, c->ip, hintbuf, ns) ? hintbuf : NULL;
				bool video = google_video(op, c->host, c->ip) && ns <= (int)sizeof(hintbuf) && video_hints(op->pool, c->host, c->ip, hintbuf, ns, hint != NULL);
				if (video) hint = hintbuf;
				orch_server(op->pool, c->srv);
				orch_server_hard(op->pool, video || (hint && hard_server(op->pool, c->host, c->ip)));
				/* one stranger more: the line of the program says it (peer_offline) */
				if (dis->udp && strchr(c->host, '/') && !op->voice && orch_peers_on(c->app, now_wall())) quiet_now = true;
				c->strat = (nhome4 || nhome6) && c->ip[0] && ip_home(c->ip)
					? orch_choose_home_hinted(op->pool, c->host, c->net, hint, now_wall())
					: orch_choose_hinted(op->pool, c->host, c->net, hint, now_wall());
			}
			quiet_now = false;
			report_app = NULL;
			report_guess = false;
			direct_chosen(c);
			/* QUIC is off for this site: its packets are dropped, there is nothing to judge */
			if (c->strat >= 0 && c->strat == orch_pool_off(op->pool)) c->done = true;
			else if (syn_only && c->strat >= 0 && op->syn_touch && c->strat < op->nsyn_touch && op->syn_touch[c->strat]) syn_mark(dis, c);
		}
	}
	if (c->quiet && !c->name_undone && !in && dis->len_payload) { c->name_undone = true; quiet_name_undo(c, dis); }
	/* the choice was made on a bare SYN by a name of the address cache: the first data says whose flow it really is
	 * (its own TLS/HTTP name, or a protocol without names: then its server subnet), and the verdict goes there */
	if (c->cached_name && !in && dis->len_payload && c->strat >= 0)
	{
		char key[ORCH_HOST_MAX];
		c->cached_name = false;
		flow_key(key, sizeof(key), ct, dis, op->nld);
		key_part(op->pool, key, sizeof(key), ct->hostname);
		if (*key && strcmp(key, c->host))
		{
			snprintf(c->host, sizeof(c->host), "%s", key);
			if (strchr(key, '/')) c->sni[0] = c->net[0] = c->srv[0] = 0;
			else
			{
				snprintf(c->sni, sizeof(c->sni), "%s", ct->hostname);
				net_of(c->net, sizeof(c->net), c->ip);
				srv_of(c->srv, sizeof(c->srv), c->ip, c->host);
			}
		}
		else if (*key && !strchr(key, '/')) snprintf(c->sni, sizeof(c->sni), "%s", ct->hostname);
	}
	/* another name of the same site: the site's key stays, but the name is the one the browser says itself, not the last one seen
	 * at this address (win10 2026-12-26: refusals of zws1.web.telegram.org were written down to web.telegram.org) */
	else if (!in && dis->tcp && dis->len_payload && c->strat >= 0 && !c->in_data && c->sni[0] && ct->hostname && *ct->hostname && strcmp(c->sni, ct->hostname))
	{
		char key[ORCH_HOST_MAX];
		flow_key(key, sizeof(key), ct, dis, op->nld);
		key_part(op->pool, key, sizeof(key), ct->hostname);
		if (!strcmp(key, c->host)) snprintf(c->sni, sizeof(c->sni), "%s", ct->hostname);
	}
	if (in && dis->tcp && dis->len_payload && c->ip[0]) heard_note(c->ip, now_ms());
	if (c->hang && dis->tcp)
	{
		if (!in && (dis->tcp->th_flags & (TH_FIN | TH_RST))) c->hang = false;
		else if (in && dis->len_payload && in_fresh(c, ntohl(dis->tcp->th_seq), (uint32_t)dis->len_payload)) { hang_say(c, true, now_ms()); c->hang = false; }
	}
	if (c->done && c->watch && c->strat >= 0) { watch_packet(c, dis, in); purge(time(NULL)); return; }
	if (c->done && c->late_check && in && dis->tcp && dis->len_payload && c->strat >= 0) late_answer(c);
	if (!in && dis->udp && c->strat >= 0 && c->strat == orch_pool_off(op->pool)) quic_refuse(c, dis);
	if (in && dis->udp && c->quic && !c->in_data && c->ip[0]) orch_qaddr_answered(c->ip, now_wall());
	if (c->done || c->strat < 0) { purge(time(NULL)); return; }

	if (dis->tcp)
	{
		if (in)
		{
			if (dis->tcp->th_flags & TH_RST)
			{
				/* refused before the program said a word: the strategy has done nothing yet, unless it puts data into the
				 * SYN. A closed port, a dead tracker or a closed address, the same for every strategy (users' logs
				 * 2026-12-22: 673 of 1343 "reset" failures, 100 of them on discord.com) */
				if (!c->udp && !c->in_data && !c->out_data && !ct->pos.client.pdcounter && !syn_touched(c))
				{
					unjudged_say(c, "refused");
					c->done = true;
					return;
				}
				/* no bypass to a Russian service's network, and the server had already answered: the provider's filter does
				 * not cut these, the server or the program closed it its own way; no strategy would change that (xray.exe
				 * going "direct" to yandex.net 2026-12-19: pass got 20 resets after a full handshake, Russian sites slow) */
				if (c->in_data && home_pass(c)) conn_drop(c);
				/* the answer came whole and nothing was asked since: this is how the server ends the connection (codex.exe
				 * and chatgpt.exe on the owner's PC 2026-12-22: 23 of 76 connections to chatgpt.com with the same 12 KB
				 * and 0.5 s as the successes were "reset by the filter"). Where a filter cuts by volume, or without TLS
				 * records to tell a whole answer from a cut one, only after the client has closed its side too */
				else if (c->in_data && !tls_incomplete(c) && !c->t_wait_ms && answered(c) &&
				         (c->client_fin || (!c->st.off && !in_cut_zone(c))))
					conn_finish(c, true, "closed");
				else if (c->client_fin && c->in_data && !tls_incomplete(c)) conn_drop(c);
				else conn_finish(c, false, "rst");
				return;
			}
			uint32_t got = fake_reached(c, dis->tcp);
			if (got)
			{
				if (c->strat == orch_strategy_find(c->op->pool, "pass")) { conn_drop(c); return; }
				c->in_data++; /* a bare ACK too: the server did answer, its address is open */
				c->in_bytes += dis->len_payload;
				c->t_last_in_ms = now_ms();
				if (!c->t_in_ms) c->t_in_ms = c->t_last_in_ms;
				/* the browser is told at once, and it opens the page anew with another strategy */
				wn_rst_want = true;
				wn_rst_seq = c->in_hi_set ? c->in_hi : ct->pos.server.seq0 + 1;
				wn_rst_ack = c->out_end;
				report_sent = c->out_end - c->out_first > c->hello ? c->out_end - c->out_first : c->hello;
				report_acked = got;
				conn_finish(c, false, "fake_reached");
				report_sent = report_acked = 0;
				return;
			}
			if (dis->len_payload)
			{
				uint64_t ms = now_ms();
				c->in_data++;
				c->in_bytes += dis->len_payload;
				c->last_in = time(NULL);
				if (!c->t_in_ms) c->t_in_ms = ms;
				/* nothing was missing and the last packet was not full: the server had nothing more to send then */
				/* the longest silence inside a record after which the answer went on: how long a cut has to be waited for */
				if (c->t_last_in_ms && tls_incomplete(c) && ms - c->t_last_in_ms > c->gap_ms) c->gap_ms = (uint32_t)(ms - c->t_last_in_ms);
				if (c->in_short && !tls_incomplete(c)) c->idle_ms += ms - (c->t_idle_ms > c->t_last_in_ms ? c->t_idle_ms : c->t_last_in_ms);
				c->t_last_in_ms = ms;
				if (!c->t_16k_ms && c->in_bytes >= THROTTLE_HEAD) { c->t_16k_ms = ms; c->idle_16k = c->idle_ms; }
				/* a retransmission of the server is no answer to a request */
				uint32_t fresh = in_fresh(c, ntohl(dis->tcp->th_seq), (uint32_t)dis->len_payload);
				c->in_new += fresh;
				c->in_short = fresh && dis->len_payload < ORCH_STREAM_SHORT;
				if (fresh)
				{
					if (c->reqs && c->t_wait_ms && ms - c->t_wait_ms > c->held_ms) c->held_ms = (uint32_t)(ms - c->t_wait_ms);
					c->t_wait_ms = 0;
					c->spoke_last = true;
					if (c->reqs) c->in_after_req += fresh;
					if (c->ask_open)
					{
						c->ask_open = false;
						if (ms - c->t_ask_ms <= DIALOG_REPLY_MS && c->dialog < 255) c->dialog++;
					}
				}
				tls_feed(c, ntohl(dis->tcp->th_seq), dis->data_payload, dis->len_payload);
				/* TLS alert record as the first answer : the server or the DPI refused the hello */
				if (c->in_data == 1 && dis->data_payload[0] == 0x15 && dis->len_payload >= 7)
				{
					/* a Russian server that refuses with no bypass refuses for itself: gost.stg.ozonru.me asks whether the browser
					 * knows the GOST ciphers and says no to every usual one (25.12.2026: 864 "failures", 191 of 192 people) */
					if (!home_pass(c) && orch_alert_counts(c->op->pool, c->host, c->strat, now_wall()))
					{
						report_alert = dis->data_payload[6];
						conn_finish(c, false, "alert");
						report_alert = 0;
					}
					else
					{
						alert_say(c, dis->data_payload[6], "srv_refuses");
						conn_drop(c);
					}
				}
				/* TLS 1.2: the server's plain fatal alert after the browser's key exchange and Finished - the server
				 * could not check the Finished, its transcript differs: a fake of the strategy reached it inside the
				 * hello (curl over schannel to google.com on win10 2026-12-21, tcp_ts fooling without TCP timestamps) */
				else if (c->tls_client && !answered(c) && client_fatal_alert(dis->data_payload, dis->len_payload))
				{
					if (c->strat == orch_strategy_find(c->op->pool, "pass")) conn_drop(c);
					else conn_finish(c, false, "alert");
				}
				/* an unknown protocol: the server answered the client's first data, the path is open (see start_only);
				 * what the connection does later is its own business, not the strategy's */
				else if (op->start_only && c->out_data && !chat_site(c))
				{
					conn_finish(c, true, "answered");
					c->watch = false;
				}
				/* the first answer to a plain HTTP request sends the browser to another site: the provider's stub page
				 * (http://blocked.mgts.ru/ for porno365.plus 2026-12-19 came in 3-5 ms and was taken for a success) */
				/* and it looks like the filter, not the server: tiny or instant (the stub of MGTS: 69 bytes in 4-6 ms; a
				 * site's own redirect came in 51-417 ms with 343-441 bytes) */
				/* not on a Russian service's network: its own redirect (http://vtb.ru to втб.рф, 2026-12-19) is no stub */
				else if (c->in_data == 1 && (dis->len_payload < 300 || (c->t_out_ms && ms - c->t_out_ms <= 30)) &&
					!((nhome4 || nhome6) && c->ip[0] && ip_home(c->ip)) &&
					orch_http_dpi_redirect(dis->data_payload, dis->len_payload, c->sni[0] ? c->sni : c->host, report_loc, sizeof(report_loc)))
				{
					portal_look(c);
					conn_finish(c, false, "dpi_redirect");
					report_loc[0] = 0;
				}
				/* much more than a DPI lets through before it cuts the stream; unless it came at a crawl */
				else if (c->in_bytes >= (uint64_t)op->success_bytes)
				{
					bool slow = busy_ms(c) >= THROTTLE_MS || busy_tail_ms(c) >= THROTTLE_TAIL_MS;
					conn_finish(c, !slow, slow ? "throttled" : "big");
				}
				/* a long-lived connection (DoH, a sync or VPN control channel, a gRPC stream) talks in small questions and
				 * answers for minutes: it is never quiet for QUIET_S and often stays under ANSWER_MIN, so it got no verdict
				 * at all (quad9.net in sing-box, syncthing.net, codeium.com on the owner's PC 2026-12-21). Several quick
				 * replies to the client, ending on a record boundary, are answers the strategy let through. A preconnect
				 * the browser never used has two such replies at most (its settings and their acknowledgement) */
				else if (fresh && c->dialog >= DIALOG_N && !c->st.off && !tls_incomplete(c) && !in_cut_zone(c))
					conn_finish(c, true, "dialogue");
			}
			/* the server closed after a complete answer */
			if (!c->done && c->in_data && server_closed(c, dis) && !tls_incomplete(c))
			{
				/* closed at once after the request with next to nothing: no server does that to a browser request;
				 * a fake of the strategy broke the request, or the filter closed it (ei.phncdn.com on another user's PC
				 * 2026-12-19: 28 "successes" of 5 KB in 0.1 s, the session tickets passed for an answer, the styles and
				 * images of rt.pornhub.org never loaded) */
				/* ... and the same bytes are an API's short answer and close: workers.dev for Telegram 2026-12-19 gave
				 * ↑2 KB ↓4 KB both as "complete" (kept open) and as closed at once, 72 false failures. Such an exchange
				 * proves nothing either way: no verdict */
				if (answered(c) && !c->st.off && c->in_after_req < EARLY_CLOSE_BYTES && c->t_req_ms &&
				    now_ms() - c->t_req_ms < EARLY_CLOSE_MS)
					conn_drop(c);
				else if (answered(c)) conn_finish(c, true, "closed");
				else if (small_answer(c)) conn_finish(c, true, "small");
				else conn_drop(c); /* closed right after the handshake: nothing was asked, nothing proven */
			}
		}
		else if (dis->tcp->th_flags & (TH_RST | TH_FIN))
		{
			if (dis->tcp->th_flags & TH_FIN) c->client_fin = true;
			/* the browser gave up on a hello nobody answered, while the server answered another connection */
			if (sibling_answered(c, now_ms())) conn_finish(c, false, "retrans");
			/* the browser closed before a complete answer : no verdict (see conn_drop) */
			else if (!c->in_data || tls_incomplete(c)) conn_drop(c);
			/* it has the whole answer, asks nothing more and leaves: that is a success, and nobody will say it later. The record
			 * lives as long as the engine's own connection entry, the next connection often gets the same one within the 4 s of
			 * silence, so launchers, updaters and curl taught the orchestrator nothing (owner's PC 2026-12-22: five pages of
			 * www.ncei.noaa.gov, 34 KB each, no verdict, five different strategies). Where the volume cut may
			 * come, a stream frozen at the end of a record looks the same, but there the program waits for the rest first */
			else if (!c->t_wait_ms && !c->st.off && answered(c) && (c->in_bytes < THROTTLE_HEAD * 3 / 4 || c->in_bytes >= CUT_MAX ||
			         now_ms() - c->t_last_in_ms < CLOSE_PROMPT_MS))
				conn_finish(c, true, "client_closed");
		}
		else if (dis->len_payload)
		{
			uint32_t seq = ntohl(dis->tcp->th_seq), end = seq + (uint32_t)dis->len_payload;
			refusal_note(c, dis);
			if (c->out_end_set && (int32_t)(end - c->out_end) <= 0)
			{
				c->retrans++;
				c->ask_resent++;
				if (c->in_data && !c->out_after_in && seq == c->out_first) c->retrans_in++;
			}
			else if ((c->in_data && client_fatal_alert(dis->data_payload, dis->len_payload)) ||
			         tls_handshake_abort(c, dis->data_payload, dis->len_payload))
			{
				/* with no bypass there is no fake that could reach the server: the browser refused for its own reasons
				 * (mdd.yandex.net, vtb.ru 2026-12-19 got "a fake broke the connection" on pass) - no verdict,
				 * and for an hour none for the other strategies either */
				bool pass = c->strat == orch_strategy_find(c->op->pool, "pass");
				if (pass) orch_browser_refused(c->op->pool, c->host, now_wall());
				/* the server's whole answer was here: a certificate is never shorter than CERT_MIN */
				bool foreign = !pass && c->sni[0] && c->in_bytes >= CERT_MIN && orch_name_refused(c->op->pool, c->sni, c->strat, now_wall());
				if (pass || foreign || !orch_browser_refusal_counts(c->op->pool, c->host, now_wall()))
				{
					alert_say(c, client_fatal_alert(dis->data_payload, dis->len_payload) ? dis->data_payload[6] : 0, "browser_refuses");
					c->done = true;
				}
				else conn_finish(c, false, "client_alert");
				return;
			}
			else
			{
				if (!c->out_data && dis->len_payload >= 3 && dis->data_payload[0] == 0x16 && dis->data_payload[1] == 0x03)
				{
					c->tls_client = true;
					refusal_note(c, dis); /* the hello may be all the client ever sends : a handshake cut half-way */
				}
				if (c->in_data) c->out_after_in = true;
				if (!c->out_end_set) { c->out_first = seq; c->hello = orch_hello_size(dis->data_payload, dis->len_payload); }
				c->out_end = end;
				c->out_end_set = true;
				c->out_data++;
				c->ask_resent = 0;
				c->out_bytes += dis->len_payload;
				if (!c->first_out) c->first_out = time(NULL);
				if (!c->t_out_ms)
				{
					c->t_out_ms = now_ms();
					if (has_spare_servers(c)) video_until = c->t_out_ms + QUIET_MS + 1000;
				}
				c->t_last_out_ms = now_ms();
				ask_note(c, dis);
				client_burst(c, (uint32_t)dis->len_payload, c->t_last_out_ms);
			}
			/* while the engine itself is late, the resends in its queue say nothing about the site: they waited here */
			bool gone = orch_resent_is_drop(c->retrans, op->retrans, now_ms() - c->t_out_ms, has_spare_servers(c)) && wn_batch_age_ms() < ENGINE_LATE_MS;
			if (!c->in_data && (gone || c->out_data >= op->tcp_out))
				conn_finish(c, false, gone ? "retrans" : "no_answer");
			/* the server speaks, and the browser still resends its hello: it does not take the answer */
			else if (c->tls_client && c->retrans_in >= 3 && c->strat != orch_strategy_find(c->op->pool, "pass"))
				conn_finish(c, false, "unheard");
			else if (!c->done && c->out_after_in && chat_site(c)) chat_watch(c, dis, now_ms());
		}
	}
	else
	{
		uint64_t ms = now_ms();
		c->udp = true;
		if (!in && !c->out_data && orch_quic_initial(dis->data_payload, dis->len_payload)) c->quic = true;
		if (op->voice && !c->vport) c->vport = ntohs(in ? dis->udp->uh_dport : dis->udp->uh_sport);
		if (in) { c->in_data++; c->in_bytes += dis->len_payload; if (!c->t_in_ms) c->t_in_ms = ms; c->t_last_in_ms = ms; c->out_since_in = 0; }
		else { c->out_data++; c->out_bytes += dis->len_payload; if (!c->t_out_ms) c->t_out_ms = ms; c->out_since_in++; }
		if (c->quic && !in && c->in_data) c->out_after_in = true;
		if (c->quic)
		{
			/* QUIC works when the server sends 1-RTT data; the first answer alone is only the handshake */
			if (in && orch_quic_short(dis->data_payload, dis->len_payload)) { c->t_quic_ok = ms; conn_finish(c, true, "quic_ok"); }
			/* no answer only after UDP_ANSWER_MS too: Chrome sends its Initial and the retries in one burst,
			 * udp_out packets went out before any server could answer (owner 2026-12-18: all 68 QUIC "no answer"
			 * of a session were judged at 0.0 s; gstatic.com 6 ok / 32 fail, false failures that turned QUIC off
			 * and moved sites to worse strategies, pages opened slowly) */
			else if (!c->in_data && c->out_data >= op->udp_out && ms - c->t_out_ms >= UDP_ANSWER_MS)
				{ quic_silent(c); conn_finish(c, false, "udp_no_answer"); }
		}
		else if (op->voice && c->in_data) voice_packet(c, dis->data_payload, dis->len_payload, in, ms);
		else if (c->in_data >= op->udp_in)
		{
			/* judged once, by the first answer. No watch for a call "going quiet" later: the voice server says nothing
			 * while nobody else speaks, 12 s of silence came in a call whose ping stayed at 40 ms (owner 2026-12-19,
			 * 22.0.1.31-32 "call cut" lines were all false) */
			if (!op->udp_hold) conn_finish(c, true, "udp_answer");
			else if (c->in_data >= UDP_HOLD_IN && ms - c->t_in_ms >= (uint64_t)op->udp_hold) conn_finish(c, true, "udp_sustained");
		}
		else if (c->out_data >= op->udp_out && ms - c->t_out_ms >= UDP_ANSWER_MS) udp_fail_rotate(c, "udp_no_answer");
	}
	purge(time(NULL));
}

/* The strategy function running right now: a Lua error names it. User reports of 2026-12-23 had «ip_ttl and ip6_ttl
 * require valid value» without a word about which of 800 strategies had failed and what it was given. */
static const t_lua_desync_context *run_ctx;

static bool runs(const t_lua_desync_context *ctx, bool cut)
{
	if (!cut && strcmp(ctx->func, "orchestra")) orch_touched = true;
	run_ctx = cut ? NULL : ctx;
	return cut;
}

/* the packet is done (redirect.c): an error after it comes from a timer, not from the last function */
void orch_call_end(void) { run_ctx = NULL; }

void __wrap_lua_dlog_error(void)
{
	static const struct func_list *last;
	static uint64_t last_ms;
	const t_lua_desync_context *ctx = run_ctx;
	const struct func_list *f = NULL;
	unsigned n = 0;

	run_ctx = NULL;
	size_t text_len = 0;
	const char *text = lua_isstring(params.L, -1) ? lua_tolstring(params.L, -1, &text_len) : NULL;
	if (text && text_len >= 9 && !strcmp(text + text_len - 9, "INTERRUPT"))
	{
		/* the engine was asked to stop while Lua ran (lua.c): an ordinary stop, it looked like a failure in every report */
		lua_pop(params.L, 1);
		return;
	}
	__real_lua_dlog_error();
	if (!ctx || !ctx->dp || !ctx->dis) return;
	LIST_FOREACH(f, &ctx->dp->lua_desync, next)
		if (++n == ctx->func_n) break;
	if (!f || (f == last && now_ms() - last_ms < 60000)) return;
	last = f;
	last_ms = now_ms();

	char line[700];
	size_t len = (size_t)snprintf(line, sizeof(line), "%s", f->func);
	const struct str2_list *a;
	LIST_FOREACH(a, &f->args, next)
		if (len < sizeof(line))
			len += (size_t)snprintf(line + len, sizeof(line) - len, ":%s%s%s", a->str1, a->str2 ? "=" : "", a->str2 ? a->str2 : "");
	DLOG_ERR("LUA ERROR in %s | %s ipv%c %s, headers %zu, data %zu\n", line, ctx->incoming ? "in" : "out", ctx->dis->ip6 ? '6' : '4',
		ctx->dis->tcp ? "tcp" : ctx->dis->udp ? "udp" : "other", ctx->dis->len_l3 + ctx->dis->len_l4, ctx->dis->len_payload);
}

bool __wrap_lua_instance_cutoff_check(lua_State *L, const t_lua_desync_context *ctx, bool bIn)
{
	oprofile *op = ctx->dp ? profile_get(ctx->dp) : NULL;
	if (!op || !op->orch_n || ctx->func_n < op->orch_n || ctx->func_n > op->nfunc)
		return runs(ctx, __real_lua_instance_cutoff_check(L, ctx, bIn));
	if (ctx->func_n == op->orch_n)
	{
		uint64_t t0 = now_us();
		wn_lag_hook = engine_lag;
		orch_packet(op, ctx);
		orch_us += now_us() - t0;
		return runs(ctx, __real_lua_instance_cutoff_check(L, ctx, bIn));
	}
	if (op->dns_drop_n && ctx->func_n == op->dns_drop_n)
		return runs(ctx, ctx->dis != dns_drop_dis || !dns_drop_dis ? true : __real_lua_instance_cutoff_check(L, ctx, bIn));
	int idx = op->strat_of[ctx->func_n];
	oconn *c = NULL;
	if (ctx->ctrack) HASH_FIND_PTR(conns, &ctx->ctrack, c);
	if (idx < 0 || !c || c->strat != idx) return true;
	return runs(ctx, __real_lua_instance_cutoff_check(L, ctx, bIn));
}

/* the step of the two loops of desync() (pre/desync.c.h): after "orchestra" only the functions of the strategy this connection has, and
 * of them only those that are not cut off. The others would be asked and refused one by one, which came to the same. With none left the
 * engine makes no tables of the packet for Lua */
void *wn_func_next(const void *func)
{
	t_lua_desync_context *ctx = params.desync_ctx_singleton;
	oprofile *op = ctx && ctx->dp ? profile_get(ctx->dp) : NULL;
	if (!op || !op->func_at) return LIST_NEXT((const struct func_list *)func, next);
	/* the loop has counted func_n on already */
	unsigned k = ctx->func_n - 1;
	oconn *c = NULL;
	if (ctx->ctrack) HASH_FIND_PTR(conns, &ctx->ctrack, c);
	if (k < 1 || k > op->nfunc || !c || c->strat < 0 || c->strat >= op->nstrat) return NULL;
	if (op->idle && c->strat < op->nsyn_touch && op->idle[c->strat]) return NULL; /* "pass" does nothing */
	k = k == op->orch_n ? op->first_of[c->strat] : op->strat_of[k] == c->strat ? op->same_next[k] : 0;
	for (; k; k = op->same_next[k])
	{
		static char instance[256];
		struct func_list *f = op->func_at[k];
		desync_instance(f->func, ctx->dp->n, k, instance, sizeof(instance));
		ctx->func = f->func;
		ctx->instance = instance;
		ctx->func_n = k;
		if (!__real_lua_instance_cutoff_check(params.L, ctx, ctx->incoming)) { orch_touched = true; return f; }
	}
	return NULL;
}

/* profiles and saved knowledge are loaded at start, not on the first packet of a profile */
bool __wrap_lua_init(void)
{
	if (!__real_lua_init()) return false;
	struct desync_profile_list *dpl;
	LIST_FOREACH(dpl, &params.desync_profiles, next) profile_get(&dpl->dp);
	files_start();
	own_refresh(); /* Windows lists the adapters in up to 800 ms: not on the first packets */
	net_start();
	wn_idle_hook = idle_tick;
	if (events_started) wn_load_hook = engine_load;
	wn_direct_off_hook = direct_off;
	wn_direct_back_hook = direct_back;
	wn_direct_slow_hook = direct_slow;
	wn_hot_hook = direct_hot;
	wn_light_hook = direct_light;
	return true;
}

void __wrap_lua_shutdown(void)
{
	oconn *c, *tmp;
	wn_load_hook = NULL;
	wn_hot_hook = NULL;
	wn_light_hook = NULL;
	wn_direct_back_hook = NULL;
	wn_direct_slow_hook = NULL;
	wn_direct_off_hook = NULL;
	for (int i = 0; i < npools; i++) orch_store_snapshot(pools[i], now_wall());
	orch_store_close(&counters, now_wall());
	memset(vcalls, 0, sizeof(vcalls));
	nvcalls = 0;
	memset(chats, 0, sizeof(chats)); /* they point into the pools destroyed below */
	nchats = 0;
	memset(&chat_suspect, 0, sizeof(chat_suspect));
	memset(&counters, 0, sizeof(counters));
	memset(pool_loaded, 0, sizeof(pool_loaded));
	HASH_ITER(hh, conns, c, tmp) { HASH_DEL(conns, c); conn_free(c); }
	for (int i = 0; i < nprofiles; i++)
	{
		free(profiles[i].strat_of);
		free(profiles[i].func_at);
		free(profiles[i].same_next);
		free(profiles[i].first_of);
		profiles[i].func_at = NULL;
	}
	nprofiles = 0;
	for (int i = 0; i < npools; i++) orch_pool_destroy(pools[i]);
	npools = 0;
	if (events_started) { orch_events_stop(); events_started = false; }
	__real_lua_shutdown();
}
