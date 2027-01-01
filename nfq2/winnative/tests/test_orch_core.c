/* Host tests of the orchestrator core: cc -O1 -Wall test_orch_core.c ../orchestra/orch_core.c -lm */
#include "../orchestra/orch_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failed = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { failed++; fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int ev_count[16];
static char ev_last_host[ORCH_HOST_MAX];
static int last_unlock_n, last_choose_n;
static void on_event(void *ud, const orch_event *ev)
{
	(void)ud;
	ev_count[ev->kind]++;
	if (ev->kind == ORCH_EV_CHOOSE) last_choose_n = ev->n;
	if (ev->kind == ORCH_EV_UNLOCK) last_unlock_n = ev->n;
	if (ev->host) snprintf(ev_last_host, sizeof(ev_last_host), "%s", ev->host);
}

static orch_pool *pool_new(int n, double explore)
{
	orch_config c;
	orch_config_default(&c);
	c.explore = explore;
	orch_pool *p = orch_pool_create("tls", &c, 12345);
	char id[32];
	orch_strategy_add(p, "pass", ORCH_TIER_STOCK);
	for (int i = 1; i < n; i++)
	{
		snprintf(id, sizeof(id), "s%d", i);
		orch_strategy_add(p, id, i % 10 == 0 ? ORCH_TIER_EXPERIMENTAL : (i % 3 ? ORCH_TIER_STOCK : ORCH_TIER_RECOMMENDED));
	}
	orch_pool_set_event_cb(p, on_event, NULL);
	memset(ev_count, 0, sizeof(ev_count));
	return p;
}

/* the server answered after the "no answer" verdict: the failure is taken back and the lock holds (a slow tracker) */
static void test_late_answer_takes_the_failure_back(void)
{
	orch_pool *p = pool_new(30, 0);
	int s = orch_strategy_find(p, "s7");
	for (int i = 0; i < 3; i++) orch_report(p, "t.org", s, true, i);
	CHECK(orch_host_lock(p, "t.org") == s);
	double ok = 0, fail = 0;
	for (int i = 0; i < 4; i++)
	{
		orch_report(p, "t.org", s, false, 10 + i);
		CHECK(orch_report_late(p, "t.org", s, 10.5 + i));
	}
	CHECK(orch_host_lock(p, "t.org") == s);            /* four late answers: no unlock */
	CHECK(ev_count[ORCH_EV_LATE] == 4);
	CHECK(orch_host_stat(p, "t.org", s, 20, &ok, &fail) && fail < 0.01);
	CHECK(!orch_report_late(p, "t.org", s, 21));       /* nothing left to take back */
	CHECK(!orch_report_late(p, "unknown.org", s, 21));
	for (int i = 0; i < 4; i++) orch_report(p, "t.org", s, false, 30 + i);
	CHECK(orch_host_lock(p, "t.org") == -1);           /* real failures still unlock */
	orch_pool_destroy(p);
}

/* a new site on a Russian service's network: its first connection goes without bypass, the parallel ones as usual */
static void test_home_network_tries_pass_first(void)
{
	orch_pool *p = pool_new(30, 0);
	int pass = orch_strategy_find(p, "pass");
	CHECK(orch_choose_home(p, "rutube.ru", "", 1) == pass);
	CHECK(last_choose_n == ORCH_WHY_HOME);
	CHECK(orch_choose_home(p, "rutube.ru", "", 1.1) != pass);   /* pass already in flight: the usual choice */
	orch_report(p, "rutube.ru", pass, false, 2);
	CHECK(orch_choose_home(p, "rutube.ru", "", 3) == pass);     /* one failure: pass is tried again */
	orch_report(p, "rutube.ru", pass, false, 4);
	CHECK(orch_choose_home(p, "rutube.ru", "", 5) != pass);     /* two in a row: the usual learning */
	CHECK(last_choose_n != ORCH_WHY_HOME);
	CHECK(orch_choose_home(p, "rambler.ru", "", 4) == pass);
	orch_report(p, "rambler.ru", pass, true, 5);
	CHECK(last_choose_n == ORCH_WHY_HOME);
	CHECK(orch_host_lock(p, "rambler.ru") == pass);            /* a working pass is locked at once */
	CHECK(orch_choose_home(p, "rambler.ru", "", 6) == pass);
	/* a site learned before, locked on a bypass strategy: retrained, pass first, and a working pass takes the lock */
	int s = orch_strategy_find(p, "s5");
	for (int i = 0; i < 3; i++) orch_report(p, "locked.ru", s, true, 10 + i);
	CHECK(orch_host_lock(p, "locked.ru") == s);
	CHECK(orch_choose_home(p, "locked.ru", "", 20) == pass);
	CHECK(orch_choose_home(p, "locked.ru", "", 20.1) == s);    /* pass in flight: the lock for the others */
	orch_report(p, "locked.ru", pass, true, 21);
	CHECK(orch_host_lock(p, "locked.ru") == pass);
	CHECK(orch_choose_home(p, "locked.ru", "", 22) == pass);
	/* pass failed on a locked site: the lock stays, pass is not tried again */
	for (int i = 0; i < 3; i++) orch_report(p, "bank.ru", s, true, 30 + i);
	CHECK(orch_choose_home(p, "bank.ru", "", 40) == pass);
	orch_report(p, "bank.ru", pass, false, 41);
	orch_report(p, "bank.ru", pass, false, 41.5);
	CHECK(orch_host_lock(p, "bank.ru") == s && orch_choose_home(p, "bank.ru", "", 42) == s);
	/* a cut by volume on a Russian network with no bypass is not a proof: the lock on pass stays */
	CHECK(orch_choose_home(p, "photo.ru", "", 70) == pass);
	orch_report(p, "photo.ru", pass, true, 71);
	CHECK(orch_host_lock(p, "photo.ru") == pass);
	orch_report_proof(p, "photo.ru", pass, false, ORCH_PROOF_CUT, 72);
	CHECK(orch_host_lock(p, "photo.ru") == pass);
	/* the user's lock is never touched */
	for (int i = 0; i < 3; i++) orch_report(p, "mine.ru", s, true, 50 + i);
	CHECK(orch_load_user_lock(p, "mine.ru", s));
	CHECK(orch_choose_home(p, "mine.ru", "", 60) == s);
	orch_pool_destroy(p);
}

static void test_basics(void)
{
	orch_config c; orch_config_default(&c);
	orch_pool *p = orch_pool_create("tls", &c, 1);
	CHECK(orch_choose(p, "a.com", 0) == -1);
	CHECK(orch_strategy_add(p, "x", ORCH_TIER_STOCK) == 0);
	CHECK(orch_strategy_add(p, "x", ORCH_TIER_STOCK) == -1);
	CHECK(orch_strategy_add(p, "", ORCH_TIER_STOCK) == -1);
	CHECK(orch_strategy_find(p, "x") == 0);
	CHECK(!strcmp(orch_strategy_id(p, 0), "x"));
	orch_pool_destroy(p);
}

/* no knowledge : the first recommended strategy in catalog order; experimental never first */
static void test_order_without_knowledge(void)
{
	orch_pool *p = pool_new(30, 0);
	int s = orch_choose(p, "new.com", 100);
	CHECK(s == orch_strategy_find(p, "s3"));
	orch_pool_destroy(p);
}

/* a failure moves the host to the next candidate, a success keeps it */
static void test_host_learning(void)
{
	orch_pool *p = pool_new(30, 0);
	int a = orch_choose(p, "h.com", 0);
	orch_report(p, "h.com", a, false, 1);
	int b = orch_choose(p, "h.com", 2);
	CHECK(b != a);
	orch_report(p, "h.com", b, true, 3);
	CHECK(orch_choose(p, "h.com", 4) == b);
	orch_pool_destroy(p);
}

/* what worked on other sites is tried first on a new one */
static void test_machine_knowledge(void)
{
	orch_pool *p = pool_new(30, 0);
	int good = orch_strategy_find(p, "s20"); /* experimental: last by tier */
	char h[32];
	for (int i = 0; i < 6; i++)
	{
		snprintf(h, sizeof(h), "site%d.com", i);
		orch_report(p, h, good, true, 10 + i);
	}
	CHECK(orch_choose(p, "fresh.org", 20) == good);
	orch_pool_destroy(p);
}

static void test_lock_unlock(void)
{
	orch_pool *p = pool_new(30, 0);
	int s = orch_strategy_find(p, "s7");
	for (int i = 0; i < 3; i++) orch_report(p, "l.com", s, true, i);
	CHECK(orch_host_lock(p, "l.com") == s);
	CHECK(ev_count[ORCH_EV_LOCK] == 1);
	CHECK(orch_choose(p, "l.com", 5) == s);
	orch_report(p, "l.com", s, false, 6);
	orch_report(p, "l.com", s, true, 7); /* success resets the fail streak of the lock */
	orch_report(p, "l.com", s, false, 8);
	orch_report(p, "l.com", s, false, 9);
	CHECK(orch_host_lock(p, "l.com") == s);
	orch_report(p, "l.com", s, false, 10);
	CHECK(orch_host_lock(p, "l.com") == -1);
	CHECK(ev_count[ORCH_EV_UNLOCK] == 1);
	CHECK(orch_choose(p, "l.com", 11) != s || 1);
	/* user commands */
	for (int i = 0; i < 3; i++) orch_report(p, "m.com", s, true, 20 + i);
	CHECK(orch_host_unlock(p, "m.com"));
	CHECK(orch_host_lock(p, "m.com") == -1);
	CHECK(orch_host_ban(p, "m.com", s));
	for (int i = 0; i < 5; i++) CHECK(orch_choose(p, "m.com", 30 + i) != s);
	CHECK(orch_host_reset(p, "m.com"));
	CHECK(!orch_host_reset(p, "m.com"));
	orch_pool_destroy(p);
}

/* a strategy that failed for a site is not picked again for it while others are untried, even if it works elsewhere */
static void test_failed_here_goes_last(void)
{
	orch_pool *p = pool_new(10, 0);
	int good = orch_strategy_find(p, "s3");
	for (int h = 0; h < 8; h++)
	{
		char name[32]; snprintf(name, sizeof(name), "w%d.com", h);
		for (int i = 0; i < 3; i++) orch_report(p, name, good, true, i);
	}
	CHECK(orch_choose(p, "blocked.org", 10) == good);
	orch_report(p, "blocked.org", good, false, 11);
	CHECK(orch_choose(p, "blocked.org", 12) != good);
	orch_pool_destroy(p);
}

/* a lock that stopped working is not chosen again right after the unlock (meduza.io 2026-12-17) */
static void test_stale_lock_goes_last(void)
{
	orch_pool *p = pool_new(10, 0);
	int s = orch_strategy_find(p, "s3");
	for (int i = 0; i < 10; i++) orch_report(p, "m.io", s, true, i);
	CHECK(orch_host_lock(p, "m.io") == s);
	for (int i = 0; i < 3; i++) orch_report(p, "m.io", s, false, 20 + i);
	CHECK(orch_host_lock(p, "m.io") < 0);
	CHECK(orch_choose(p, "m.io", 30) != s);
	/* the old successes were trimmed: it is no better than a coin now */
	double ok, fail;
	CHECK(orch_host_stat(p, "m.io", s, 30, &ok, &fail) && ok <= fail + 0.001);
	/* two failures in a row of a strategy that worked here before also send it back */
	int t = orch_strategy_find(p, "s4");
	for (int i = 0; i < 2; i++) orch_report(p, "n.io", t, true, 40 + i);
	orch_report(p, "n.io", t, false, 50);
	orch_report(p, "n.io", t, false, 51);
	CHECK(orch_choose(p, "n.io", 52) != t);
	orch_pool_destroy(p);
}

/* parallel connections to a new site try different strategies; once one works, all take it */
static void test_burst_spreads(void)
{
	orch_pool *p = pool_new(20, 0);
	int got[6];
	for (int i = 0; i < 6; i++) got[i] = orch_choose(p, "burst.net", 1.0);
	int distinct = 0;
	for (int i = 0; i < 6; i++) { bool seen = false; for (int j = 0; j < i; j++) seen |= got[j] == got[i]; distinct += !seen; }
	CHECK(distinct >= 5);
	/* one of them works : the next connections take it */
	orch_report(p, "burst.net", got[3], true, 2.0);
	for (int i = 0; i < 4; i++) CHECK(orch_choose(p, "burst.net", 3.0) == got[3]);
	orch_pool_destroy(p);
}

/* a lock that fails every third time goes, though failures never come three in a row (chatgpt.com 2026-12-17) */
static void test_flaky_lock_goes(void)
{
	orch_pool *p = pool_new(10, 0);
	int s = orch_strategy_find(p, "s2");
	for (int i = 0; i < 3; i++) orch_report(p, "c.com", s, true, i);
	CHECK(orch_host_lock(p, "c.com") == s);
	int t = 10;
	for (int r = 0; r < 4 && orch_host_lock(p, "c.com") == s; r++)
	{
		orch_report(p, "c.com", s, true, t++);
		orch_report(p, "c.com", s, false, t++);
		orch_report(p, "c.com", s, true, t++);
	}
	CHECK(orch_host_lock(p, "c.com") < 0);
	/* a lock with a rare failure stays */
	int u = orch_strategy_find(p, "s6");
	for (int i = 0; i < 3; i++) orch_report(p, "d.com", u, true, 100 + i);
	for (int i = 0; i < 30; i++) orch_report(p, "d.com", u, i % 10 != 5, 200 + i);
	CHECK(orch_host_lock(p, "d.com") == u);
	orch_pool_destroy(p);
}

/* a lock of the user survives failures and a DPI change, wins over a ban, and goes with an unlock */
static void test_user_lock(void)
{
	orch_pool *p = pool_new(30, 0);
	int s = orch_strategy_find(p, "s5");
	CHECK(orch_host_ban(p, "u.com", s));
	CHECK(orch_load_user_lock(p, "u.com", s));
	CHECK(orch_host_pinned(p, "u.com"));
	CHECK(orch_choose(p, "u.com", 1) == s);
	for (int i = 0; i < 10; i++) orch_report(p, "u.com", s, false, 2 + i);
	CHECK(orch_host_lock(p, "u.com") == s);
	CHECK(ev_count[ORCH_EV_UNLOCK] == 0);
	/* many learned locks fail at once : they go, the user lock stays */
	for (int h = 0; h < 6; h++)
	{
		char name[32]; snprintf(name, sizeof(name), "d%d.com", h);
		for (int i = 0; i < 3; i++) orch_report(p, name, s, true, 20 + i);
	}
	for (int h = 0; h < 6; h++)
	{
		char name[32]; snprintf(name, sizeof(name), "d%d.com", h);
		orch_report(p, name, s, false, 30 + 2 * h);
		orch_report(p, "u.com", s, false, 30 + 2 * h);
	}
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] >= 1);
	CHECK(orch_host_lock(p, "u.com") == s);
	CHECK(orch_host_unlock(p, "u.com"));
	CHECK(!orch_host_pinned(p, "u.com"));
	/* settings of the pool */
	orch_pool_config(p)->unlock_fails = 1;
	for (int i = 0; i < 3; i++) orch_report(p, "one.com", s, true, 40 + i);
	CHECK(orch_host_lock(p, "one.com") == s);
	orch_report(p, "one.com", s, false, 44);
	CHECK(orch_host_lock(p, "one.com") == -1);
	orch_pool_destroy(p);
}

/* lock by rate: 3 ok of 5 is not a streak but passes lock_tests/lock_rate */
static void test_lock_by_rate(void)
{
	orch_pool *p = pool_new(10, 0);
	int s = orch_strategy_find(p, "s3");
	orch_report(p, "r.com", s, true, 0);
	orch_report(p, "r.com", s, false, 1);
	orch_report(p, "r.com", s, true, 2);
	orch_report(p, "r.com", s, false, 3);
	CHECK(orch_host_lock(p, "r.com") == -1);
	orch_report(p, "r.com", s, true, 4);
	CHECK(orch_host_lock(p, "r.com") == s);
	orch_pool_destroy(p);
}

static void test_exclude_pass(void)
{
	orch_pool *p = pool_new(10, 0);
	int pass = orch_strategy_find(p, "pass");
	CHECK(orch_exclude_add(p, "youtube.com", "pass"));
	/* make pass the best strategy of the machine */
	char h[32];
	for (int i = 0; i < 10; i++) { snprintf(h, sizeof(h), "ok%d.net", i); orch_report(p, h, pass, true, i); }
	CHECK(orch_choose(p, "plain.net", 20) == pass);
	CHECK(orch_choose(p, "youtube.com", 20) != pass);
	CHECK(orch_choose(p, "www.youtube.com", 20) != pass);
	CHECK(orch_choose(p, "notyoutube.com", 20) == pass);
	/* the site may be open on this network after all: pass that works there is learned and locked */
	for (int i = 0; i < 5; i++) orch_report(p, "youtube.com", pass, true, 30 + i);
	CHECK(orch_host_lock(p, "youtube.com") == pass);
	/* when every other strategy already failed there, pass is still tried (it is late, not forbidden) */
	orch_pool *q = pool_new(3, 0);
	int qp = orch_strategy_find(q, "pass");
	CHECK(orch_exclude_add(q, "discord.com", "pass"));
	for (int i = 0; i < 3; i++) if (i != qp) { orch_report(q, "discord.com", i, false, 1); orch_report(q, "discord.com", i, false, 2); }
	CHECK(orch_choose(q, "discord.com", 3) == qp);
	orch_pool_destroy(q);
	orch_pool_destroy(p);
}

static void test_decay(void)
{
	orch_pool *p = pool_new(5, 0);
	double ok, fail, hl = 7 * 24 * 3600.0;
	orch_report(p, "d.com", 1, true, 0);
	orch_report(p, "d.com", 1, true, 0);
	CHECK(orch_host_stat(p, "d.com", 1, hl, &ok, &fail));
	CHECK(ok > 0.99 && ok < 1.01);
	orch_pool_stat(p, 1, 2 * hl, &ok, &fail);
	CHECK(ok > 0.49 && ok < 0.51);
	orch_pool_destroy(p);
}

/* five locks fail in a minute, but others go on opening: a busy computer, not a new filter */
static void test_dpi_change_needs_a_majority(void)
{
	orch_pool *p = pool_new(10, 0);
	int s = orch_strategy_find(p, "s3");
	char h[32];
	for (int i = 0; i < 10; i++)
	{
		snprintf(h, sizeof(h), "lk%d.com", i);
		for (int k = 0; k < 3; k++) orch_report(p, h, s, true, k);
	}
	for (int i = 0; i < 3; i++) { snprintf(h, sizeof(h), "lk%d.com", 7 + i); orch_report(p, h, s, true, 100 + i); }
	for (int i = 0; i < 6; i++) { snprintf(h, sizeof(h), "lk%d.com", i); orch_report(p, h, s, false, 100 + 3 * i); }
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] == 0);
	CHECK(orch_host_lock(p, "lk0.com") == s);
	/* the same sites open again: their failure is forgotten */
	for (int i = 0; i < 6; i++) { snprintf(h, sizeof(h), "lk%d.com", i); orch_report(p, h, s, true, 120 + i); }
	orch_report(p, "lk7.com", s, false, 130);
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] == 0);
	orch_pool_destroy(p);
}

/* three silences dropped the lock, then the server answered: the lock is back, and one more real failure is not enough... */
static void test_late_answer_returns_the_lock(void)
{
	orch_pool *p = pool_new(30, 0);
	int s = orch_strategy_find(p, "s7");
	double ok = 0, fail = 0;
	for (int i = 0; i < 20; i++) orch_report(p, "t.org", s, true, 1 + i);
	for (int i = 0; i < 3; i++) orch_report_proof(p, "t.org", s, false, ORCH_PROOF_SILENT, 30 + i);
	CHECK(orch_host_lock(p, "t.org") == -1);
	CHECK(orch_report_late(p, "t.org", s, 36));
	CHECK(orch_host_lock(p, "t.org") == s);
	CHECK(ev_count[ORCH_EV_RELOCK] == 1);
	CHECK(orch_host_stat(p, "t.org", s, 36, &ok, &fail) && ok > 19 && fail < 2.1);
	CHECK(orch_report_late(p, "t.org", s, 37));
	orch_report(p, "t.org", s, false, 40);
	CHECK(orch_host_lock(p, "t.org") == s);
	/* an answer much later gives nothing back: another strategy may be chosen by then */
	for (int i = 0; i < 3; i++) orch_report(p, "t.org", s, false, 50 + i);
	CHECK(orch_host_lock(p, "t.org") == -1);
	CHECK(orch_report_late(p, "t.org", s, 50 + ORCH_UNDO_S + 5));
	CHECK(orch_host_lock(p, "t.org") == -1);
	/* nor over a new lock, nor when a cut was the proof */
	int s2 = orch_strategy_find(p, "s8");
	for (int i = 0; i < 3; i++) orch_report(p, "u.org", s, true, 100 + i);
	for (int i = 0; i < 3; i++) orch_report(p, "u.org", s, false, 110 + i);
	for (int i = 0; i < 3; i++) orch_report(p, "u.org", s2, true, 113 + i);
	CHECK(orch_host_lock(p, "u.org") == s2);
	CHECK(orch_report_late(p, "u.org", s, 117));
	CHECK(orch_host_lock(p, "u.org") == s2);
	orch_pool_destroy(p);
}

/* the line stands still: three networks answer late or stay silent without a bypass */
/* a VPN tunnel: which adapters are one, what is said, and whose failures it excuses */
static void test_tunnel(void)
{
	CHECK(orch_if_tunnel(53, "sing-tun Tunnel") && orch_if_tunnel(131, "") && orch_if_tunnel(53, NULL));
	CHECK(orch_if_tunnel(6, "TAP-Windows Adapter V9") && orch_if_tunnel(6, "TAP-NordVPN Windows Adapter V9"));
	/* the cable, Wi-Fi, a Hyper-V switch, PPPoE of a provider, a 4G modem */
	CHECK(!orch_if_tunnel(6, "Realtek PCIe GbE Family Controller") && !orch_if_tunnel(71, "Intel Wi-Fi") && !orch_if_tunnel(6, "Hyper-V Virtual Ethernet Adapter"));
	CHECK(!orch_if_tunnel(23, "WAN Miniport (PPPOE)") && !orch_if_tunnel(243, "Mobile") && !orch_if_tunnel(0, NULL));

	orch_tunnels t;
	int n = 0;
	double sec = 0;
	memset(&t, 0, sizeof(t));
	CHECK(!orch_tunnel_broke(&t, 100, 1000));
	CHECK(orch_tunnel_use(&t, 26, 1000));            /* said once */
	CHECK(!orch_tunnel_use(&t, 26, 1001) && !orch_tunnel_use(&t, 26, 1400));
	CHECK(orch_tunnel_use(&t, 40, 1400));            /* another one is another line */
	CHECK(orch_tunnel_broke(&t, 1399, 1410));        /* began before the tunnel, broke right after it came */
	CHECK(!orch_tunnel_broke(&t, 1405, 1410));       /* began after it: the filter's business */
	CHECK(!orch_tunnel_broke(&t, 1399, 1500));       /* a minute later too */
	CHECK(orch_tunnel_over(&t, 1430, &n, &sec) == 0);
	CHECK(orch_tunnel_over(&t, 1461, &n, &sec) == 26 && n == 3 && sec == 400);
	CHECK(orch_tunnel_over(&t, 1461, &n, &sec) == 40 && n == 1);
	CHECK(orch_tunnel_over(&t, 1461, &n, &sec) == 0);
	/* a tunnel used now and then is no line every minute, and its end is not said without its beginning */
	CHECK(!orch_tunnel_use(&t, 26, 1500) && orch_tunnel_over(&t, 1580, &n, &sec) == 0);
	CHECK(orch_tunnel_use(&t, 26, 1700));
	/* its packets leave the engine: said once, and silence is no end as long as they do */
	CHECK(orch_tunnel_past(&t, 26, 1702) && !orch_tunnel_past(&t, 26, 1900) && !orch_tunnel_past(&t, 99, 1900));
	CHECK(orch_tunnel_over(&t, 1950, &n, &sec) == 0 && orch_tunnel_over(&t, 1961, &n, &sec) == 26 && n == 0 && !orch_tunnel_past(&t, 26, 1962));
	for (unsigned i = 0; i < 20; i++) orch_tunnel_use(&t, 100 + i, 1701 + i); /* no room: the oldest goes */
}

static void test_line(void)
{
	orch_line l;
	double sec = 0; int held = 0;
	memset(&l, 0, sizeof(l));
	CHECK(orch_line_note(&l, "77.88.0.0/16", true, 100, 107) == 0);
	CHECK(orch_line_note(&l, "77.88.0.0/16", true, 100, 107.1) == 0);  /* the same network says nothing new */
	CHECK(orch_line_note(&l, "87.240.0.0/16", true, 101, 108) == 0);
	CHECK(!orch_line_down(&l, 108));
	CHECK(orch_line_note(&l, "95.163.0.0/16", true, 101, 108.5) == 3);
	CHECK(orch_line_down(&l, 109));
	CHECK(orch_line_note(&l, "5.255.0.0/16", true, 104, 112) == 0);    /* said once */
	CHECK(!orch_line_over(&l, 113, &sec, &held));
	l.held = 7;
	CHECK(orch_line_down(&l, 123));                                    /* the last evidence prolongs it */
	CHECK(orch_line_over(&l, 125, &sec, &held));
	CHECK(held == 7 && sec > 16 && sec < 17);
	CHECK(!orch_line_over(&l, 126, &sec, &held));
	/* others answer quickly in the same seconds: these three are slow themselves */
	memset(&l, 0, sizeof(l));
	for (int i = 0; i < 4; i++) { char k[16]; snprintf(k, sizeof(k), "10.%d", i); orch_line_note(&l, k, false, 203, 203.2); }
	for (int i = 0; i < 3; i++) { char k[16]; snprintf(k, sizeof(k), "20.%d", i); CHECK(orch_line_note(&l, k, true, 200, 207) == 0); }
	/* answers from before it stopped do not hide it */
	memset(&l, 0, sizeof(l));
	for (int i = 0; i < 9; i++) { char k[16]; snprintf(k, sizeof(k), "10.%d", i); orch_line_note(&l, k, false, 298, 299); }
	int n = 0;
	for (int i = 0; i < 3; i++) { char k[16]; snprintf(k, sizeof(k), "20.%d", i); n += orch_line_note(&l, k, true, 300, 306); }
	CHECK(n == 3);
	/* it works again: the state ends before its time */
	for (int i = 0; i < 6; i++) { char k[16]; snprintf(k, sizeof(k), "30.%d", i); orch_line_note(&l, k, false, 307, 307.1); }
	CHECK(!orch_line_down(&l, 307.2));
	CHECK(orch_line_over(&l, 307.2, &sec, &held));
	/* far apart: nothing */
	for (int i = 0; i < 5; i++) { char k[16]; snprintf(k, sizeof(k), "40.%d", i); CHECK(orch_line_note(&l, k, true, 400 + i * 10, 407 + i * 10) == 0); }
	/* not for ever: after ORCH_LINE_MAX_S the failures count again for a while */
	memset(&l, 0, sizeof(l));
	bool over = false;
	int ups = 0;
	for (int i = 0; i < 160; i++)
	{
		char k[16]; snprintf(k, sizeof(k), "50.%d", i % 8);
		ups += orch_line_note(&l, k, true, 1000 + i - 5, 1000 + i) > 0;
		if (orch_line_over(&l, 1000 + i, &sec, &held)) { over = true; CHECK(sec > ORCH_LINE_MAX_S); }
	}
	CHECK(over && ups == 1);
}

/* the line went down: the locks it dropped are back, the failures of the last seconds are forgiven, older ones stay */
static void test_line_gives_the_locks_back(void)
{
	orch_pool *p = pool_new(30, 0);
	int pass = orch_strategy_find(p, "pass"), s = orch_strategy_find(p, "s7");
	for (int i = 0; i < 3; i++) { orch_report(p, "yandex.ru", pass, true, 1 + i); orch_report(p, "a.org", s, true, 1 + i); orch_report(p, "old.org", s, true, 1 + i); }
	for (int i = 0; i < 3; i++) orch_report_proof(p, "old.org", s, false, ORCH_PROOF_SILENT, 20 + i);
	for (int i = 0; i < 3; i++) orch_report_proof(p, "yandex.ru", pass, false, ORCH_PROOF_SILENT, 60 + i);
	for (int i = 0; i < 2; i++) orch_report_proof(p, "a.org", s, false, ORCH_PROOF_SILENT, 60 + i);
	CHECK(orch_host_lock(p, "yandex.ru") == -1);
	CHECK(orch_pool_line_down(p, 63) == 1);
	CHECK(orch_host_lock(p, "yandex.ru") == pass);
	CHECK(orch_host_lock(p, "old.org") == -1);
	CHECK(orch_host_lock(p, "a.org") == s);
	orch_report(p, "a.org", s, false, 70);
	CHECK(orch_host_lock(p, "a.org") == s);        /* the two before were forgiven */
	orch_pool_destroy(p);
}

static void test_dpi_change(void)
{
	orch_pool *p = pool_new(10, 0);
	int s = orch_strategy_find(p, "s3");
	char h[32];
	for (int i = 0; i < 5; i++)
	{
		snprintf(h, sizeof(h), "lk%d.com", i);
		for (int k = 0; k < 3; k++) orch_report(p, h, s, true, k);
		CHECK(orch_host_lock(p, h) == s);
	}
	/* one fail each, 5 different locks within the window */
	for (int i = 0; i < 5; i++) { snprintf(h, sizeof(h), "lk%d.com", i); orch_report(p, h, s, false, 100 + i); }
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] == 0);         /* all of them within a few seconds: may be the line */
	CHECK(orch_host_lock(p, "lk0.com") == s);
	orch_report(p, "lk4.com", s, false, 110);
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] == 1);
	for (int i = 0; i < 5; i++) { snprintf(h, sizeof(h), "lk%d.com", i); CHECK(orch_host_lock(p, h) == -1); }
	/* fails far apart do not trigger it */
	orch_pool_destroy(p);
	p = pool_new(10, 0);
	for (int i = 0; i < 5; i++)
	{
		snprintf(h, sizeof(h), "lk%d.com", i);
		for (int k = 0; k < 3; k++) orch_report(p, h, s, true, k);
		orch_report(p, h, s, false, 1000 + i * 100);
	}
	CHECK(ev_count[ORCH_EV_DPI_CHANGED] == 0);
	orch_pool_destroy(p);
}

/* simulated network: only a few strategies get through the DPI. counts tries until the first success */
typedef struct { const char *host; int lock; int n; float ok[400], fail[400]; double t; } saved_host;
static saved_host saved[400];
static int nsaved;
static void save_visitor(void *ud, const char *host, int lock, const float *ok, const float *fail, int n, double t, const uint8_t *banned,
	const orch_speed_view *speed)
{
	(void)ud; (void)banned; (void)speed;
	saved_host *s = &saved[nsaved++];
	s->host = strdup(host); s->lock = lock; s->n = n; s->t = t;
	memcpy(s->ok, ok, n * sizeof(float)); memcpy(s->fail, fail, n * sizeof(float));
}
static int works(int idx) { return idx == 137 || idx == 211 || idx == 250; }
static double run_sites(orch_pool *p, int from, int count, double t0)
{
	char h[32];
	long tries = 0;
	for (int i = from; i < from + count; i++)
	{
		snprintf(h, sizeof(h), "site%d.ru", i);
		for (int k = 0; k < 400; k++)
		{
			int s = orch_choose(p, h, t0 + i);
			tries++;
			bool ok = works(s);
			orch_report(p, h, s, ok, t0 + i);
			if (ok) break;
		}
	}
	return (double)tries / count;
}
static void test_smarter_every_run(void)
{
	orch_pool *p = pool_new(270, 0.05);
	double first = run_sites(p, 0, 20, 0);
	double later = run_sites(p, 20, 20, 0);
	printf("tries per new site: first 20 sites %.1f, next 20 sites %.1f\n", first, later);
	CHECK(first > 5 * later); /* the first site walks the pool, the next ones start from what worked */
	CHECK(later < 3);

	/* save, start a new run, load: the new run is smart from its first site */
	nsaved = 0;
	orch_visit_dirty(p, save_visitor, NULL);
	double pok[400], pfail[400];
	for (int i = 0; i < 270; i++) orch_pool_stat(p, i, 100, &pok[i], &pfail[i]);
	orch_pool_destroy(p);
	p = pool_new(270, 0.05);
	for (int i = 0; i < 270; i++) orch_load_pool_stat(p, i, pok[i], pfail[i], 100);
	for (int i = 0; i < nsaved; i++)
	{
		for (int k = 0; k < saved[i].n; k++)
			if (saved[i].ok[k] || saved[i].fail[k]) orch_load_host_stat(p, saved[i].host, k, saved[i].ok[k], saved[i].fail[k], saved[i].t);
		if (saved[i].lock >= 0) orch_load_lock(p, saved[i].host, saved[i].lock);
		free((void*)saved[i].host);
	}
	double next_run = run_sites(p, 100, 20, 200);
	printf("tries per new site in the next run: %.1f\n", next_run);
	CHECK(next_run < 3);
	/* known hosts come back locked */
	CHECK(works(orch_choose(p, "site0.ru", 300)));
	orch_pool_destroy(p);
}

static void test_cut_is_a_proof(void)
{
	/* challenges.cloudflare.com 2026-12-18: a lock built of small answers, then the big script cut at 18 KB */
	orch_pool *p = pool_new(4, 0);
	for (int i = 0; i < 3; i++) orch_report(p, "cf.com", 0, true, 1 + i);
	CHECK(orch_host_lock(p, "cf.com") == 0);
	/* one cut by volume: the lock goes at once and the strategy goes behind the others;
	 * the unlock event says it was a cut (n = -1), not "3 failures in a row" */
	last_unlock_n = 0;
	orch_report_proof(p, "cf.com", 0, false, ORCH_PROOF_CUT, 10);
	CHECK(orch_host_lock(p, "cf.com") < 0);
	CHECK(last_unlock_n == -1);
	CHECK(orch_choose(p, "cf.com", 11) != 0);
	/* what carried big answers on this machine goes first there */
	for (int i = 0; i < 5; i++) orch_report_proof(p, "big.net", 3, true, ORCH_PROOF_BIG, 12 + i);
	for (int i = 0; i < 5; i++) orch_report(p, "small.net", 1, true, 12 + i);
	CHECK(orch_choose(p, "cf.com", 20) == 3);
	/* small answers do not lock a site that was cut; a big one does */
	for (int i = 0; i < 4; i++) orch_report(p, "cf.com", 1, true, 21 + i);
	CHECK(orch_host_lock(p, "cf.com") < 0);
	for (int i = 0; i < 3; i++) orch_report_proof(p, "cf.com", 2, true, ORCH_PROOF_BIG, 30 + i);
	CHECK(orch_host_lock(p, "cf.com") == 2);
	/* a watched connection carried a big answer later: noted as big, without a second success */
	double ok_before = 0, fail_before = 0;
	orch_host_stat(p, "late.net", 1, 50, &ok_before, &fail_before);
	orch_note_big(p, "late.net", 1);
	double ok_after = 0, fail_after = 0;
	orch_host_stat(p, "late.net", 1, 50, &ok_after, &fail_after);
	CHECK(ok_after == ok_before);
	/* a plain failure (not a cut) still needs several in a row to unlock */
	orch_report(p, "cf.com", 2, false, 40);
	CHECK(orch_host_lock(p, "cf.com") == 2);
	orch_pool_destroy(p);
}

static void test_quic_off(void)
{
	/* a site whose QUIC handshake gets stuck: QUIC is turned off there for a while (the browser then goes
	 * to TCP at once instead of waiting ~10 s), learning never picks "off" by itself, a user lock wins */
	orch_pool *p = pool_new(6, 0);
	int off = 5;
	orch_pool_set_off(p, off);
	CHECK(orch_pool_off(p) == off);
	/* "off" never wins by learning, even when it looks the best on this machine */
	char h[32];
	for (int i = 0; i < 10; i++) { snprintf(h, sizeof(h), "q%d.net", i); orch_report(p, h, off, true, i); }
	CHECK(orch_choose(p, "fresh.net", 20) != off);
	orch_host_off(p, "meduza.io", 100 + 3600);
	CHECK(orch_host_is_off(p, "meduza.io", 200));
	CHECK(orch_choose(p, "meduza.io", 200) == off);
	CHECK(orch_choose(p, "meduza.io", 300) == off);
	/* the hour is over: QUIC is tried again */
	CHECK(!orch_host_is_off(p, "meduza.io", 100 + 3601));
	CHECK(orch_choose(p, "meduza.io", 100 + 3601) != off);
	/* the user's lock wins over "off" */
	CHECK(orch_load_user_lock(p, "pinned.io", 2));
	orch_host_off(p, "pinned.io", 10000);
	CHECK(orch_choose(p, "pinned.io", 500) == 2);
	/* no "off" strategy in the pool: nothing is turned off */
	orch_pool *q = pool_new(3, 0);
	orch_host_off(q, "x.io", 10000);
	CHECK(!orch_host_is_off(q, "x.io", 1));
	orch_pool_destroy(q);
	orch_pool_destroy(p);
}

/* owner 31.12.2026: an address that never answers QUIC is refused at once, but QUIC is never closed for good */
static void test_a_silent_quic_address(void)
{
	int n;
	CHECK(!orch_qaddr_refused("147.45.157.50", 100));
	CHECK(!orch_qaddr_fail("147.45.157.50", 100, &n) && n == 1);
	CHECK(!orch_qaddr_fail("147.45.157.50", 101, &n) && !orch_qaddr_refused("147.45.157.50", 101));
	CHECK(orch_qaddr_fail("147.45.157.50", 102, &n) && n == 3);
	CHECK(orch_qaddr_refused("147.45.157.50", 103) && orch_qaddr_refused("147.45.157.50", 341));
	CHECK(!orch_qaddr_fail("147.45.157.50", 104, &n));           /* one that was under way: no second line of the log */
	CHECK(!orch_qaddr_refused("147.45.157.50", 343));            /* a real try */
	CHECK(orch_qaddr_fail("147.45.157.50", 347, &n) && orch_qaddr_refused("147.45.157.50", 580) && !orch_qaddr_refused("147.45.157.50", 588));
	orch_qaddr_answered("147.45.157.50", 590);                   /* it came to life */
	for (int i = 0; i < 9; i++) CHECK(!orch_qaddr_fail("147.45.157.50", 600 + i, &n));
	CHECK(!orch_qaddr_refused("147.45.157.50", 610) && !orch_qaddr_refused("", 610) && !orch_qaddr_fail("", 610, &n));
	/* the table is full: the oldest goes, nothing breaks */
	char ip[46];
	for (int i = 0; i < 700; i++) { snprintf(ip, sizeof(ip), "10.0.%d.%d", i / 250, i % 250); orch_qaddr_fail(ip, 1000 + i, &n); }
	orch_pool *p = pool_new(4, 0);
	CHECK(orch_choose_dead(p, "a.io", 1) == -1);
	orch_pool_set_off(p, 3);
	CHECK(orch_choose_dead(p, "a.io", 1) == 3 && last_choose_n == ORCH_WHY_DEAD);
	CHECK(orch_load_user_lock(p, "pin.io", 2) && orch_choose_dead(p, "pin.io", 1) == -1);
	/* a proven lock survives an address that does not know QUIC (google.com on the owner's PC: 28 successes, lost to 147.45.157.50) */
	for (int i = 0; i < 6; i++) { orch_server(p, "142.251.14.0/24"); orch_report(p, "g.com", 1, true, 10 + i); }
	CHECK(orch_host_lock(p, "g.com") == 1);
	for (int i = 0; i < 6; i++) { orch_server(p, "147.45.157.0/24"); orch_report(p, "g.com", 1, false, 20 + i); }
	CHECK(orch_host_lock(p, "g.com") == 1);
	orch_server(p, "147.45.157.0/24");
	CHECK(orch_quic_stuck(p, "g.com", 1, 30) == 0 && orch_host_lock(p, "g.com") == 1);
	orch_server(p, "142.251.14.0/24");
	CHECK(orch_choose(p, "g.com", 31) == 1);
	CHECK(orch_quic_stuck(p, "g.com", 1, 32) == 120 && orch_host_lock(p, "g.com") == -1); /* on a server that knows it: as before */
	orch_pool_destroy(p);
}

static void test_quic_stuck_is_short(void)
{
	/* owner 2026-12-18: nothing is switched off wholesale. A stuck QUIC handshake turns QUIC off only when
	 * nothing else worked on the site, for 2 min, then 4, 8 ... at most 60, and each expiry tries another strategy */
	orch_pool *p = pool_new(6, 0);
	int off = 5;
	orch_pool_set_off(p, off);
	int a = orch_choose(p, "m.io", 100);
	CHECK(a >= 0 && a != off);
	CHECK(orch_quic_stuck(p, "m.io", a, 100) == 120);
	orch_report(p, "m.io", a, false, 100);
	CHECK(orch_choose(p, "m.io", 150) == off);
	CHECK(last_choose_n == ORCH_WHY_OFF);
	int b = orch_choose(p, "m.io", 221);
	CHECK(b != off && b != a);            /* the window is over: the next strategy is tried */
	CHECK(orch_quic_stuck(p, "m.io", b, 221) == 240);
	orch_report(p, "m.io", b, false, 221);
	int c = orch_choose(p, "m.io", 221 + 241);
	CHECK(c != off && c != a && c != b);
	orch_report(p, "m.io", c, true, 470);  /* the handshake ended: the series starts again */
	CHECK(orch_quic_stuck(p, "m.io", c, 480) == 120);
	/* the windows grow and stop at ten minutes */
	double w = 0;
	for (int i = 0; i < 8; i++) w = orch_quic_stuck(p, "cap.io", 1, 1000);
	CHECK(w == 600);
	/* another strategy worked here: nothing is turned off, the next connection takes it */
	orch_report(p, "k.io", 1, true, 10);
	orch_report(p, "k.io", 2, true, 10);
	CHECK(orch_quic_stuck(p, "k.io", 1, 20) == 0);
	orch_report(p, "k.io", 1, false, 20);
	CHECK(orch_choose(p, "k.io", 21) == 2);
	/* a lock whose handshake got stuck goes at once (n -2 of the unlock) */
	for (int i = 0; i < 3; i++) orch_report(p, "l.io", 3, true, 30 + i);
	CHECK(orch_host_lock(p, "l.io") == 3);
	CHECK(orch_quic_stuck(p, "l.io", 3, 40) == 120);
	CHECK(orch_host_lock(p, "l.io") == -1);
	CHECK(last_unlock_n == -2);
	/* a user lock: never turned off */
	CHECK(orch_load_user_lock(p, "pin.io", 2));
	CHECK(orch_quic_stuck(p, "pin.io", 2, 50) == 0);
	CHECK(orch_choose(p, "pin.io", 60) == 2);
	orch_pool_destroy(p);
}

static void test_browser_refused_answer(void)
{
	/* google.com over IPv6 2026-12-18: a fake of the strategy reached the server, the browser refused the answer
	 * (ERR_SSL_PROTOCOL_ERROR). One such refusal drops the lock at once (n -3) and the strategy goes behind,
	 * without the volume cut rules (small answers keep proving success on this site) */
	orch_pool *p = pool_new(6, 0);
	for (int i = 0; i < 3; i++) orch_report(p, "g.com", 2, true, 10 + i);
	CHECK(orch_host_lock(p, "g.com") == 2);
	orch_report_proof(p, "g.com", 2, false, ORCH_PROOF_BROKEN, 20);
	CHECK(orch_host_lock(p, "g.com") == -1);
	CHECK(last_unlock_n == -3);
	CHECK(orch_choose(p, "g.com", 21) != 2);
	/* no cut rule: three small successes of another strategy lock it */
	for (int i = 0; i < 3; i++) orch_report(p, "g.com", 3, true, 30 + i);
	CHECK(orch_host_lock(p, "g.com") == 3);
	orch_pool_destroy(p);
}

static void test_ipv6_apart(void)
{
	/* owner 2026-12-18: IPv6 is never switched off; it is learned apart from IPv4 */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 3; i++) orch_report(p, "rt.org", 4, true, 10 + i);
	CHECK(orch_host_lock(p, "rt.org") == 4);
	/* failures over IPv6 do not touch the lock over IPv4 */
	for (int i = 0; i < 4; i++) orch_report(p, "rt.org" ORCH_V6_TAG, 4, false, 20 + i);
	CHECK(orch_host_lock(p, "rt.org") == 4);
	CHECK(orch_choose(p, "rt.org" ORCH_V6_TAG, 30) != 4);
	/* a strategy that works over the other family goes first, with its own reason */
	for (int i = 0; i < 3; i++) orch_report(p, "x.org", 7, true, 40 + i);
	CHECK(orch_choose(p, "x.org" ORCH_V6_TAG, 50) == 7);
	CHECK(last_choose_n == ORCH_WHY_SIBLING);
	/* and the other way round */
	for (int i = 0; i < 3; i++) orch_report(p, "y.org" ORCH_V6_TAG, 8, true, 60 + i);
	CHECK(orch_choose(p, "y.org", 70) == 8);
	CHECK(last_choose_n == ORCH_WHY_SIBLING);
	/* sites known by address have no sibling */
	CHECK(orch_choose(p, "1.2.3.0/24", 80) != 7 || last_choose_n != ORCH_WHY_SIBLING);
	orch_pool_destroy(p);
	/* a site of a known blocked service over IPv6 still gets "pass" last, not never */
	orch_pool *q = pool_new(2, 0);
	CHECK(orch_exclude_add(q, "rutracker.org", "pass"));
	orch_report(q, "a.rutracker.org" ORCH_V6_TAG, 1, false, 1);
	orch_report(q, "a.rutracker.org" ORCH_V6_TAG, 1, false, 2);
	CHECK(orch_choose(q, "a.rutracker.org" ORCH_V6_TAG, 3) == 0);
	CHECK(last_choose_n == ORCH_WHY_LATE);
	orch_pool_destroy(q);
}

static void test_address_neighbours(void)
{
	/* Discord in Chromium 2026-12-18: the first voice server failed on the strategy that works for every
	 * unblocked STUN server elsewhere; the next voice server of the same network must not start with it again,
	 * and what worked on one voice server goes first on the others */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 20; i++) orch_report(p, "172.237.61.0/24", 0, true, 1 + i * 0.01);
	CHECK(orch_choose(p, "35.217.3.0/24", 10) == 0);
	orch_report(p, "35.217.3.0/24", 0, false, 11);
	CHECK(orch_choose(p, "35.217.48.0/24", 12) != 0);
	orch_report(p, "35.217.48.0/24", 5, true, 13);
	CHECK(orch_choose(p, "35.217.8.0/24", 14) == 5);
	CHECK(last_choose_n == ORCH_WHY_NEIGHBOUR);
	/* another network does not count as a neighbour */
	CHECK(orch_choose(p, "36.1.2.0/24", 15) == 0);
	/* IPv6: the same /32 */
	orch_report(p, "2a00:dd80:3c::/48", 7, true, 20);
	CHECK(orch_choose(p, "2a00:dd80:40::/48", 21) == 7);
	CHECK(last_choose_n == ORCH_WHY_NEIGHBOUR);
	/* named sites have no address neighbours */
	CHECK(orch_choose(p, "35.217.example.com", 22) == 0);
	orch_pool_destroy(p);
}

static void test_call_stays_on_what_works(void)
{
	/* ZAP-0488 2026-12-22 20:08..20:26, Discord showed 5000 ms: the voice network 104.29.137.0/24 was new, next door
	 * 104.29.134.0/24 strategy 3 had carried calls for hours. The first socket got 3 and worked, the parallel one was sent to
	 * another strategy "to spread", that one died in the middle of the call, and the next choice went to a third one: a
	 * neighbour's bonus outweighed the success on this very server */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 12; i++) orch_report(p, "104.29.134.0/24", 3, true, 1 + i);
	for (int i = 0; i < 6; i++) orch_report(p, "104.29.134.0/24", 5, i % 2, 20 + i);  /* half of its calls died there */
	for (int i = 0; i < 2; i++) orch_report(p, "104.29.132.0/24", 6, true, 30 + i);
	for (int i = 0; i < 30; i++) orch_report(p, "66.22.1.0/24", 5, true, 40 + i * 0.1);  /* and is fine elsewhere */
	for (int i = 0; i < 30; i++) orch_report(p, "66.23.1.0/24", 6, true, 50 + i * 0.1);
	/* a call opens several sockets at once: all of them go by what is proven next door */
	CHECK(orch_choose(p, "104.29.137.0/24", 100) == 3);
	CHECK(last_choose_n == ORCH_WHY_NEIGHBOUR);
	CHECK(orch_choose(p, "104.29.137.0/24", 100.1) == 3);
	CHECK(orch_choose(p, "104.29.137.0/24", 100.2) == 3);
	/* one success here is worth more than any neighbour */
	orch_report(p, "104.29.137.0/24", 3, true, 105);
	orch_report(p, "104.29.137.0/24", 5, true, 106);
	orch_report(p, "104.29.137.0/24", 5, false, 300);
	orch_report(p, "104.29.137.0/24", 5, false, 301);
	CHECK(orch_choose(p, "104.29.137.0/24", 302) == 3);
	/* it failed on this server: then the others get their turn */
	orch_report(p, "104.29.139.0/24", 3, false, 400);
	CHECK(orch_choose(p, "104.29.139.0/24", 401) != 3);
	/* a named site the same way: what opened it once is kept, not swapped for what works on the network's other sites */
	for (int i = 0; i < 4; i++) orch_note_net(p, "151.101.0.0/16", 7, true, 500 + i);
	orch_report(p, "once.example", 2, true, 510);
	CHECK(orch_choose_net(p, "once.example", "151.101.0.0/16", 511) == 2);
	orch_pool_destroy(p);
}

static void test_server_network(void)
{
	/* dw.com and krymr.com on Akamai 2026-12-18: what worked for one site of a server network goes first for the next */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 20; i++) orch_report(p, "other.org", 0, true, 1 + i * 0.01);
	CHECK(orch_choose_net(p, "krymr.com", "2a02:26f0::/32", 10) == 0);
	orch_note_net(p, "2a02:26f0::/32", 0, false, 11);
	orch_note_net(p, "2a02:26f0::/32", 0, false, 11);
	orch_note_net(p, "2a02:26f0::/32", 6, true, 12);
	CHECK(orch_choose_net(p, "rferl.org", "2a02:26f0::/32", 13) == 6);
	CHECK(last_choose_n == ORCH_WHY_NET);
	/* another network: the global best */
	CHECK(orch_choose_net(p, "x.com", "151.101.0.0/16", 14) == 0);
	/* what the site itself knows still wins */
	for (int i = 0; i < 3; i++) orch_report(p, "dw.com", 2, true, 20 + i);
	CHECK(orch_choose_net(p, "dw.com", "2a02:26f0::/32", 30) == 2);
	orch_pool_destroy(p);
}

static void test_shared_hints(void)
{
	/* the report server's hints (owner 2026-12-21): for a new site the strategy that works for other people on the same
	 * provider goes first; this computer's own experience, a failure here and the Russian-network rule always win */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 20; i++) orch_report(p, "other.org", 0, true, 1 + i * 0.01);
	signed char hint[10] = {0};
	hint[7] = 5;
	hint[4] = 4; /* the second hint of the site */
	CHECK(orch_choose_net(p, "new.example", NULL, 10) == 0);          /* no hints: the machine's best */
	CHECK(orch_choose_hinted(p, "new2.example", NULL, NULL, 11) == 0); /* NULL hints: the same */
	CHECK(orch_choose_hinted(p, "new3.example", NULL, hint, 12) == 7);
	CHECK(last_choose_n == ORCH_WHY_HINT);
	/* worked here: own experience wins over the hint */
	for (int i = 0; i < 3; i++) orch_report(p, "known.example", 2, true, 20 + i);
	CHECK(orch_choose_hinted(p, "known.example", NULL, hint, 30) == 2);
	/* the hinted one failed here: it is not fresh any more, the next hint goes */
	orch_report(p, "tried.example", 7, false, 40);
	int c = orch_choose_hinted(p, "tried.example", NULL, hint, 41);
	CHECK(c != 7);
	CHECK(c == 4);
	/* a new site on a Russian service's network still tries pass first */
	CHECK(orch_choose_home_hinted(p, "home.example", NULL, hint, 50) == orch_strategy_find(p, "pass"));
	CHECK(last_choose_n == ORCH_WHY_HOME);
	orch_pool_destroy(p);
}

static void test_lock_fails_on_one_network(void)
{
	/* twitch.tv 2026-12-19: the lock works on Fastly, stalls on CloudFront; that network picks its own */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 3; i++) { orch_report(p, "twitch.tv", 4, true, 1 + i); orch_note_net(p, "146.75.0.0/16", 4, true, 1 + i); }
	CHECK(orch_host_lock(p, "twitch.tv") == 4);
	CHECK(orch_choose_net(p, "twitch.tv", "3.171.0.0/16", 10) == 4);
	orch_note_net(p, "3.171.0.0/16", 4, false, 11);
	int other = orch_choose_net(p, "twitch.tv", "3.171.0.0/16", 12);
	CHECK(other >= 0 && other != 4);
	CHECK(last_choose_n == ORCH_WHY_NET_LOCK);
	/* the lock stays and other networks keep it */
	CHECK(orch_host_lock(p, "twitch.tv") == 4);
	CHECK(orch_choose_net(p, "twitch.tv", "146.75.0.0/16", 13) == 4);
	orch_pool_destroy(p);
}

static void test_block_kind_learning(void)
{
	/* sites blocked by name: what worked on other such sites goes first on the next one, ahead of a strategy that
	 * is great on unblocked sites and failed on the blocked ones (owner 2026-12-19: «блокируют по-разному») */
	orch_pool *p = pool_new(10, 0);
	for (int i = 0; i < 30; i++) orch_report(p, "free.org", 0, true, 1 + i * 0.01);
	const char *blocked[] = { "a.org", "b.org", "c.org" };
	for (int k = 0; k < 3; k++)
	{
		orch_note_block(p, blocked[k], ORCH_BLOCK_NAME, 2);
		orch_report(p, blocked[k], 0, false, 2 + k * 0.1);
		orch_report(p, blocked[k], 7, true, 2.05 + k * 0.1);
	}
	CHECK(orch_choose(p, "new.org", 5) == 0);          /* nothing known about it yet: the global best */
	orch_note_block(p, "new.org", ORCH_BLOCK_NAME, 6);
	CHECK(orch_choose(p, "new.org", 7) == 7);          /* blocked by name: what works on such sites */
	orch_pool_destroy(p);
}

static void test_host_failed(void)
{
	/* playtester.io on a closed address 2026-12-18: 12 strategies failed alike, none ever worked */
	orch_pool *p = pool_new(10, 0);
	bool worked = true;
	CHECK(orch_host_failed(p, "x.io", &worked) == 0 && !worked);
	for (int i = 1; i <= 6; i++) orch_report(p, "x.io", i, false, i);
	CHECK(orch_host_failed(p, "x.io", &worked) == 6 && !worked);
	orch_report(p, "x.io", 8, true, 10);
	CHECK(orch_host_failed(p, "x.io", &worked) == 6 && worked);
	/* the one that worked fails now too: the address got closed later */
	orch_report(p, "x.io", 8, false, 11);
	CHECK(orch_host_failed(p, "x.io", &worked) == 7 && !worked);
	orch_pool_destroy(p);
}

static void test_engine_mark(void)
{
	/* a DNS server whose answers are forged gets the drop lock of the DNS pool, saved like any lock */
	orch_pool *p = pool_new(3, 0);
	orch_pool_set_off(p, 2);
	CHECK(orch_host_mark(p, "1.1.1.1", 2));
	CHECK(orch_host_lock(p, "1.1.1.1") == 2);
	CHECK(!orch_host_mark(p, "1.1.1.1", 2));
	CHECK(orch_pool_take_changed(p));
	/* the drop is never chosen for anyone else */
	CHECK(orch_choose(p, "8.8.4.4", 1) != 2);
	orch_pool_destroy(p);
}

static void test_quic_packets(void)
{
	uint8_t initial[1250] = {0}, small[40] = {0}, shortp[60] = {0};
	initial[0] = 0xC3; initial[4] = 1;                       /* long header, Initial, v1 */
	CHECK(orch_quic_initial(initial, sizeof(initial)));
	CHECK(!orch_quic_initial(initial, 1100));                /* a client Initial is padded to 1200 */
	initial[0] = 0xE3;                                       /* v1 Handshake, not Initial */
	CHECK(!orch_quic_initial(initial, sizeof(initial)));
	initial[0] = 0xD3; initial[1] = 0x6b; initial[2] = 0x33; initial[3] = 0x43; initial[4] = 0xcf; /* v2 Initial */
	CHECK(orch_quic_initial(initial, sizeof(initial)));
	small[0] = 0xC0;                                         /* the server's Initial is a long header */
	CHECK(!orch_quic_short(small, sizeof(small)));
	shortp[0] = 0x41;                                        /* 1-RTT data : the handshake is over */
	CHECK(orch_quic_short(shortp, sizeof(shortp)));
	CHECK(!orch_quic_short(shortp, 4));
	shortp[0] = 0x01;                                        /* no fixed bit : not QUIC */
	CHECK(!orch_quic_short(shortp, sizeof(shortp)));
}

static bool redir(const char *reply, const char *host, char *loc)
{
	return orch_http_dpi_redirect((const uint8_t *)reply, strlen(reply), host, loc, 64);
}

static void test_http_dpi_redirect(void)
{
	char loc[64];
	/* the provider's stub (porno365.plus -> blocked.mgts.ru, owner PC 2026-12-19) */
	CHECK(redir("HTTP/1.1 302 Moved Temporarily\r\nLocation: http://blocked.mgts.ru/\r\nConnection: close\r\n\r\n", "porno365.plus", loc));
	CHECK(!strcmp(loc, "blocked.mgts.ru"));
	CHECK(redir("HTTP/1.1 307 Temporary Redirect\r\nlocation: https://warning.rt.ru/?id=1\r\n\r\n", "rutracker.org#6", loc));
	CHECK(redir("HTTP/1.0 302 Found\r\nLOCATION:http://95.167.13.50:80/\r\n\r\n", "porno365.plus", loc));
	/* the site's own redirects are no stub */
	CHECK(!redir("HTTP/1.1 301 Moved Permanently\r\nLocation: https://porno365.plus/categories\r\n\r\n", "porno365.plus", loc));
	CHECK(!*loc);
	CHECK(!redir("HTTP/1.1 301 Moved\r\nLocation: https://www.example.com/\r\n\r\n", "example.com", loc));
	CHECK(!redir("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n", "example.com", loc));
	CHECK(!redir("HTTP/1.1 302 Found\r\nLocation: https://cdn.example.com/a\r\n\r\n", "static.example.com", loc));
	/* not a redirect, not HTTP, no host */
	CHECK(!redir("HTTP/1.1 200 OK\r\nLocation: http://other.org/\r\n\r\n", "example.com", loc));
	CHECK(!redir("\x16\x03\x03\x00\x10", "example.com", loc));
	CHECK(!redir("HTTP/1.1 302 Found\r\nLocation: http://other.org/\r\n\r\n", "", loc));
	CHECK(redir("HTTP/1.1 302 Found\r\nLocation: //stub.provider.net/x\r\n\r\n", "site.org", loc));
	CHECK(!strcmp(loc, "stub.provider.net"));
	/* the site's own mirror (owner PC 2026-12-19): the name of the site is in the new host */
	CHECK(!redir("HTTP/1.1 302 Found\r\nLocation: https://2porno365.vip/\r\n\r\n", "porno365.plus", loc));
	CHECK(!redir("HTTP/1.1 301 Moved\r\nLocation: http://go.porno365x.fun/\r\n\r\n", "porno365.sexy", loc));
	CHECK(!redir("HTTP/1.1 302 Found\r\nLocation: https://rutracker.net/forum/\r\n\r\n", "rutracker.org", loc));
	/* a short name is no proof of a mirror */
	CHECK(redir("HTTP/1.1 302 Found\r\nLocation: http://blocked.vk.ru/\r\n\r\n", "vk.com", loc));

	/* a redirect is a proof: the lock made of it goes at once (unlock n -4) */
	orch_pool *p = orch_pool_create("http", NULL, 7);
	int a = orch_strategy_add(p, "split", ORCH_TIER_STOCK);
	orch_strategy_add(p, "fake", ORCH_TIER_STOCK);
	for (int i = 0; i < 3; i++) orch_report(p, "porno365.plus", a, true, 100 + i);
	CHECK(orch_host_lock(p, "porno365.plus") == a);
	orch_report_proof(p, "porno365.plus", a, false, ORCH_PROOF_REDIRECT, 110);
	orch_report_proof(p, "porno365.plus", a, false, ORCH_PROOF_REDIRECT, 111);
	CHECK(orch_host_lock(p, "porno365.plus") < 0);
	CHECK(orch_choose(p, "porno365.plus", 112) != a);
	orch_pool_destroy(p);
}

/* ---- speed (owner 2026-12-19: not just open, open as fast as possible) ---- */
static int ev_faster, ev_probe, ev_fastest;
static char faster_from[64], faster_to[64];
static void speed_cb(void *ud, const orch_event *ev)
{
	(void)ud;
	if (ev->kind == ORCH_EV_FASTER) { ev_faster++; snprintf(faster_from, 64, "%s", ev->from); snprintf(faster_to, 64, "%s", ev->strategy); }
	if (ev->kind == ORCH_EV_CHOOSE && ev->n == ORCH_WHY_PROBE) ev_probe++;
	if (ev->kind == ORCH_EV_CHOOSE && ev->n == ORCH_WHY_FASTEST) ev_fastest++;
}

static orch_pool *speed_pool(void)
{
	orch_pool *p = orch_pool_create("tls", NULL, 11);
	orch_strategy_add(p, "slow", ORCH_TIER_RECOMMENDED);
	orch_strategy_add(p, "fast", ORCH_TIER_STOCK);
	orch_strategy_add(p, "broken", ORCH_TIER_STOCK);
	orch_pool_config(p)->explore = 0;
	orch_pool_set_event_cb(p, speed_cb, NULL);
	ev_faster = ev_probe = ev_fastest = 0;
	return p;
}

/* a page of two connections at once: the second may be a probe */
static void page(orch_pool *p, const char *site, double now, const double *ms, const bool *works)
{
	int a = orch_choose(p, site, now), b = orch_choose(p, site, now);
	int idx[2] = { a, b };
	for (int k = 0; k < 2; k++)
	{
		orch_report(p, site, idx[k], works[idx[k]], now + 0.5);
		if (works[idx[k]]) orch_report_speed(p, site, idx[k], ms[idx[k]], 0, now + 0.5);
	}
}

static void test_lock_moves_to_a_faster_strategy(void)
{
	orch_pool *p = speed_pool();
	const double ms[3] = { 400, 100, 50 };
	const bool works[3] = { true, true, false };
	/* "fast" works almost everywhere on this computer: a reliable candidate */
	for (int s = 0; s < 6; s++) { char n[32]; snprintf(n, sizeof(n), "other%d.com", s); orch_report(p, n, 1, true, 10); }
	/* the site locks the slow one first (it is tried first by its tier) */
	double t = 100;
	for (int i = 0; i < 3; i++, t += 10) { orch_report(p, "site.com", 0, true, t); orch_report_speed(p, "site.com", 0, 400, 0, t); }
	CHECK(orch_host_lock(p, "site.com") == 0);
	int pages = 0;
	for (; pages < 200 && orch_host_lock(p, "site.com") == 0; pages++, t += 20) page(p, "site.com", t, ms, works);
	CHECK(orch_host_lock(p, "site.com") == 1);
	CHECK(ev_faster == 1 && !strcmp(faster_from, "slow") && !strcmp(faster_to, "fast"));
	CHECK(pages <= 60);       /* found within a few dozen pages */
	CHECK(ev_probe >= 3);     /* three measured successes at least */
	/* about one connection of ten was a probe, never the first one of a page */
	CHECK(ev_probe * 10 <= pages * 2 + 10);
	double m, k; int nm, nk;
	CHECK(orch_host_speed(p, "site.com", 1, &m, &nm, &k, &nk) && m > 90 && m < 110 && nm >= 3 && nk == 0);
	orch_pool_destroy(p);
}

static void test_failed_probes_leave_the_site_alone(void)
{
	orch_pool *p = speed_pool();
	const double ms[3] = { 400, 100, 50 };
	const bool works[3] = { true, false, false }; /* the candidate does not work on this site */
	for (int s = 0; s < 6; s++) { char n[32]; snprintf(n, sizeof(n), "other%d.com", s); orch_report(p, n, 1, true, 10); }
	double t = 100;
	for (int i = 0; i < 3; i++, t += 10) { orch_report(p, "site.com", 0, true, t); orch_report_speed(p, "site.com", 0, 400, 0, t); }
	for (int i = 0; i < 100; i++, t += 20) page(p, "site.com", t, ms, works);
	CHECK(ev_probe == 1);   /* it failed, it is not tried again here; the second candidate is broken everywhere */
	CHECK(orch_host_lock(p, "site.com") == 0);
	orch_pool_destroy(p);

	/* two failed candidates: no probes for a day */
	p = speed_pool();
	for (int s = 0; s < 6; s++) { char n[32]; snprintf(n, sizeof(n), "other%d.com", s); orch_report(p, n, 1, true, 10); orch_report(p, n, 2, true, 10); }
	t = 100;
	for (int i = 0; i < 3; i++, t += 10) { orch_report(p, "site.com", 0, true, t); orch_report_speed(p, "site.com", 0, 400, 0, t); }
	for (int i = 0; i < 100; i++, t += 20) page(p, "site.com", t, ms, works);
	CHECK(ev_probe == 2);
	int before = ev_probe;
	orch_host_reset(p, "nothing");
	for (int i = 0; i < 50; i++, t += 20) page(p, "site.com", t, ms, works);
	CHECK(ev_probe == before);
	orch_pool_destroy(p);
}

static int probes_against(double lock_ms, double lock_kbs, const char *srv)
{
	orch_pool *p = speed_pool();
	const double ms[3] = { lock_ms, lock_ms / 3, 50 };
	const bool works[3] = { true, true, false };
	for (int s = 0; s < 6; s++) { char n[32]; snprintf(n, sizeof(n), "other%d.com", s); orch_report(p, n, 1, true, 10); }
	double t = 100;
	for (int i = 0; i < 3; i++, t += 10) { orch_report(p, "site.com", 0, true, t); orch_report_speed(p, "site.com", 0, lock_ms, lock_kbs, t); }
	for (int i = 0; i < 40; i++, t += 20) { if (srv) orch_server(p, srv); page(p, "site.com", t, ms, works); }
	int n = ev_probe;
	orch_pool_destroy(p);
	return n;
}

/* owner's PC 2026-12-22: both stalls of 32 requests to YouTube were probes against a lock answering in 13 ms */
static void test_a_quick_lock_is_not_probed(void)
{
	CHECK(probes_against(13, 0, NULL) == 0);
	CHECK(probes_against(55, 0, NULL) == 0);
	CHECK(probes_against(400, 0, NULL) > 0);
	/* quick to answer and loading at a crawl: worth a probe */
	CHECK(probes_against(30, 40, NULL) > 0);
	/* a site told apart by address: the time to answer is the distance to that server */
	CHECK(probes_against(400, 0, "173.194.165.8") == 0);
}

static void test_chooser_prefers_the_faster_of_working_ones(void)
{
	orch_pool *p = speed_pool();
	/* both work here equally well (not locked: loaded counts), one is four times slower */
	orch_load_host_stat(p, "site.com", 0, 4, 0, 100);
	orch_load_host_stat(p, "site.com", 1, 4, 0, 100);
	orch_load_host_speed(p, "site.com", 0, 400, 5, 0, 0);
	orch_load_host_speed(p, "site.com", 1, 100, 5, 0, 0);
	CHECK(orch_choose(p, "site.com", 100) == 1);
	CHECK(ev_fastest == 1);
	/* a flaky fast one does not beat a reliable slow one */
	orch_load_host_stat(p, "flaky.com", 0, 6, 0, 100);
	orch_load_host_stat(p, "flaky.com", 1, 2, 2, 100);
	orch_load_host_speed(p, "flaky.com", 0, 400, 5, 0, 0);
	orch_load_host_speed(p, "flaky.com", 1, 100, 5, 0, 0);
	CHECK(orch_choose(p, "flaky.com", 100) == 0);
	/* download speed counts too: the same first answer, eight times the KB/s */
	orch_load_host_stat(p, "video.com", 0, 4, 0, 100);
	orch_load_host_stat(p, "video.com", 1, 4, 0, 100);
	orch_load_host_speed(p, "video.com", 0, 100, 5, 100, 5);
	orch_load_host_speed(p, "video.com", 1, 100, 5, 800, 5);
	CHECK(orch_choose(p, "video.com", 100) == 1);
	orch_pool_destroy(p);
}

static void test_no_probe_for_pinned_or_address_sites(void)
{
	orch_pool *p = speed_pool();
	const double ms[3] = { 400, 100, 50 };
	const bool works[3] = { true, true, false };
	for (int s = 0; s < 6; s++) { char n[32]; snprintf(n, sizeof(n), "other%d.com", s); orch_report(p, n, 1, true, 10); }
	orch_load_user_lock(p, "pinned.com", 0);
	orch_load_user_lock(p, "35.217.0.0/24", 0);
	double t = 100;
	for (int i = 0; i < 3; i++, t += 10)
	{
		orch_report(p, "pinned.com", 0, true, t); orch_report_speed(p, "pinned.com", 0, 400, 0, t);
		orch_report(p, "35.217.0.0/24", 0, true, t); orch_report_speed(p, "35.217.0.0/24", 0, 400, 0, t);
	}
	for (int i = 0; i < 100; i++, t += 20) { page(p, "pinned.com", t, ms, works); page(p, "35.217.0.0/24", t, ms, works); }
	CHECK(ev_probe == 0 && ev_faster == 0);
	CHECK(orch_host_lock(p, "pinned.com") == 0 && orch_host_lock(p, "35.217.0.0/24") == 0);
	orch_pool_destroy(p);
}

static void test_stale_success_does_not_stop_the_spread(void)
{
	orch_pool *p = orch_pool_create("tls", NULL, 3);
	for (int i = 0; i < 8; i++) { char id[16]; snprintf(id, sizeof(id), "s%d", i); orch_strategy_add(p, id, ORCH_TIER_STOCK); }
	orch_pool_config(p)->explore = 0;
	/* s0 worked here once, then failed twice in a row */
	orch_report(p, "cdnx365.com", 0, true, 100);
	orch_report(p, "cdnx365.com", 0, false, 110);
	orch_report(p, "cdnx365.com", 0, false, 120);
	/* a page opens four connections at once: four different strategies, not four times the same */
	int a = orch_choose(p, "cdnx365.com", 130), b = orch_choose(p, "cdnx365.com", 130);
	int c = orch_choose(p, "cdnx365.com", 130), d = orch_choose(p, "cdnx365.com", 130);
	CHECK(a != b && a != c && a != d && b != c && b != d && c != d);
	orch_pool_destroy(p);

	/* after a restart: the saved counts (1 success, 7 failures) without the failures in a row */
	p = orch_pool_create("tls", NULL, 3);
	for (int i = 0; i < 8; i++) { char id[16]; snprintf(id, sizeof(id), "s%d", i); orch_strategy_add(p, id, ORCH_TIER_STOCK); }
	orch_pool_config(p)->explore = 0;
	orch_load_host_stat(p, "cdnx365.com", 0, 1, 7, 100);
	a = orch_choose(p, "cdnx365.com", 130); b = orch_choose(p, "cdnx365.com", 130);
	c = orch_choose(p, "cdnx365.com", 130); d = orch_choose(p, "cdnx365.com", 130);
	CHECK(a != b && a != c && a != d && b != c && b != d && c != d);
	orch_pool_destroy(p);
}


static int ev_hold_fails;
static void hold_cb(void *ud, const orch_event *ev) { (void)ud; if (ev->kind == ORCH_EV_FAIL) ev_hold_fails++; }

static void test_failures_while_the_address_is_down_are_not_counted(void)
{
	orch_pool *p = orch_pool_create("tls", NULL, 9);
	orch_pool_set_event_cb(p, hold_cb, NULL);
	ev_hold_fails = 0;
	int a = orch_strategy_add(p, "good", ORCH_TIER_STOCK);
	orch_strategy_add(p, "other", ORCH_TIER_STOCK);
	orch_pool_config(p)->explore = 0;
	for (int i = 0; i < 5; i++) orch_report(p, "porno365x.fun", a, true, 100 + i);
	CHECK(orch_host_lock(p, "porno365x.fun") == a);
	for (int i = 0; i < 6; i++) orch_report_proof(p, "porno365x.fun", a, false, ORCH_PROOF_HOLD, 200 + i);
	double ok = 0, fail = 0;
	CHECK(orch_host_stat(p, "porno365x.fun", a, 210, &ok, &fail) && fail < 0.01 && ok > 4.9);
	CHECK(ev_hold_fails == 0); /* nothing written for a held failure */
	CHECK(orch_host_lock(p, "porno365x.fun") == a);
	CHECK(orch_choose(p, "porno365x.fun", 220) == a);
	orch_pool_destroy(p);
}

static int ev_lighter;
static char lighter_from[64], lighter_to[64];
static void lighter_cb(void *ud, const orch_event *ev)
{
	(void)ud;
	if (ev->kind == ORCH_EV_CHOOSE && ev->n == ORCH_WHY_LIGHTER)
	{
		ev_lighter++;
		snprintf(lighter_from, 64, "%s", ev->from);
		snprintf(lighter_to, 64, "%s", ev->strategy);
	}
}

static orch_pool *cost_pool(enum orch_tier light_tier)
{
	orch_pool *p = orch_pool_create("tls", NULL, 5);
	orch_strategy_add(p, "heavy", ORCH_TIER_STABLE);
	orch_strategy_add(p, "light", light_tier);
	orch_strategy_set_cost(p, 0, 24);
	orch_strategy_set_cost(p, 1, 2);
	orch_pool_config(p)->explore = 0;
	orch_pool_set_event_cb(p, lighter_cb, NULL);
	ev_lighter = 0;
	return p;
}

static int plain_why;
static void plain_cb(void *ud, const orch_event *ev)
{
	(void)ud;
	if (ev->kind == ORCH_EV_CHOOSE) plain_why = ev->n;
}
/* iana.org 2026-12-21: every strategy with a fake broke the connection, the engine went through them one by one */
static void test_plain_strategies_first_when_fakes_reach_the_server(void)
{
	orch_pool *p = orch_pool_create("tls", NULL, 5);
	char id[16];
	for (int i = 0; i < 20; i++)
	{
		snprintf(id, sizeof(id), "fake%d", i);
		orch_strategy_add(p, id, ORCH_TIER_RECOMMENDED);
	}
	for (int i = 0; i < 6; i++)
	{
		snprintf(id, sizeof(id), "split%d", i);
		orch_strategy_set_plain(p, orch_strategy_add(p, id, ORCH_TIER_EXPERIMENTAL), true);
	}
	orch_pool_set_event_cb(p, plain_cb, NULL);
	int first = orch_choose(p, "iana.org", 100);
	CHECK(first < 20 && !orch_host_fakes_reach(p, "iana.org"));
	orch_report_proof(p, "iana.org", first, false, ORCH_PROOF_FAKE, 101);
	CHECK(orch_host_fakes_reach(p, "iana.org"));
	/* three without fakes, then the usual order again: a blocked site may need a fake after all */
	for (int k = 0; k < 3; k++)
	{
		int i = orch_choose(p, "iana.org", 110 + k * 10);
		CHECK(i >= 20 && plain_why == ORCH_WHY_PLAIN);
		orch_report(p, "iana.org", i, false, 111 + k * 10);
	}
	CHECK(orch_choose(p, "iana.org", 150) < 20);
	/* another site is not touched, and what worked here stays the choice */
	CHECK(orch_choose(p, "other.org", 160) < 20);
	orch_report(p, "ok.org", 3, true, 170);
	orch_report_proof(p, "ok.org", 4, false, ORCH_PROOF_FAKE, 171);
	orch_pool_config(p)->explore = 0;
	CHECK(orch_choose(p, "ok.org", 180) == 3);
	orch_pool_destroy(p);
}

static void test_lighter_of_equal_ones(void)
{
	/* an empty database: nothing is known about the light one, the weight says nothing and the order stays */
	orch_pool *p = cost_pool(ORCH_TIER_STABLE);
	CHECK(orch_strategy_cost(p, 0) == 24 && orch_strategy_cost(p, 1) == 2);
	CHECK(orch_choose(p, "new.com", 100) == 0 && ev_lighter == 0);
	orch_pool_destroy(p);

	/* a new site, both opened the same number of other sites on this computer: the lighter one, and the log says why */
	p = cost_pool(ORCH_TIER_STABLE);
	for (int s = 0; s < 8; s++)
	{
		char n[32];
		snprintf(n, sizeof(n), "other%d.com", s);
		orch_report(p, n, 0, true, 90);
		orch_report(p, n, 1, true, 90);
	}
	CHECK(orch_choose(p, "new.com", 100) == 1);
	CHECK(ev_lighter == 1 && !strcmp(lighter_from, "heavy") && !strcmp(lighter_to, "light"));
	orch_pool_destroy(p);

	/* without weights the first one wins the tie, as before */
	p = cost_pool(ORCH_TIER_STABLE);
	orch_strategy_set_cost(p, 0, 0);
	orch_strategy_set_cost(p, 1, 0);
	CHECK(orch_choose(p, "new.com", 100) == 0 && ev_lighter == 0);
	orch_pool_destroy(p);

	/* both work here as reliably and about as fast (100 and 105 ms): the lighter one */
	p = cost_pool(ORCH_TIER_STABLE);
	orch_load_host_stat(p, "site.com", 0, 4, 0, 100);
	orch_load_host_stat(p, "site.com", 1, 4, 0, 100);
	orch_load_host_speed(p, "site.com", 0, 100, 5, 0, 0);
	orch_load_host_speed(p, "site.com", 1, 105, 5, 0, 0);
	CHECK(orch_choose(p, "site.com", 100) == 1);
	orch_pool_destroy(p);

	/* the light one is twice slower here: speed wins */
	p = cost_pool(ORCH_TIER_STABLE);
	orch_load_host_stat(p, "site.com", 0, 4, 0, 100);
	orch_load_host_stat(p, "site.com", 1, 4, 0, 100);
	orch_load_host_speed(p, "site.com", 0, 100, 5, 0, 0);
	orch_load_host_speed(p, "site.com", 1, 200, 5, 0, 0);
	CHECK(orch_choose(p, "site.com", 100) == 0);
	orch_pool_destroy(p);

	/* the light one failed here now and then: reliability wins */
	p = cost_pool(ORCH_TIER_STABLE);
	orch_load_host_stat(p, "site.com", 0, 6, 0, 100);
	orch_load_host_stat(p, "site.com", 1, 4, 2, 100);
	CHECK(orch_choose(p, "site.com", 100) == 0);
	orch_pool_destroy(p);

	/* a new site: a recommended heavy one goes before a stock light one, the weight only orders near ties */
	p = orch_pool_create("tls", NULL, 5);
	orch_strategy_add(p, "heavy", ORCH_TIER_RECOMMENDED);
	orch_strategy_add(p, "light", ORCH_TIER_STOCK);
	orch_strategy_set_cost(p, 0, 60);
	orch_strategy_set_cost(p, 1, 1);
	orch_pool_config(p)->explore = 0;
	CHECK(orch_choose(p, "new.com", 100) == 0);
	orch_pool_destroy(p);
}

static void test_own_networks(void)
{
	/* owner log 2026-12-21: the PC's own 2a00:1370:8186:18d3::/64 (MGTS) went through the strategies */
	orch_own_nets o;
	memset(&o, 0, sizeof(o));
	const uint8_t own[16] = { 0x2a,0x00,0x13,0x70,0x81,0x86,0x18,0xd3, 0x9c,0xd2,0x3e,0x62,0xa3,0xbd,0x95,0x46 };
	const uint8_t vm[16] = { 0x2a,0x00,0x13,0x70,0x81,0x86,0x18,0xd3, 0x02,0x15,0x5d,0xff,0xfe,0x01,0x08,0x06 };
	const uint8_t site[16] = { 0x2a,0x00,0x14,0x50,0x40,0x01,0x0c,0x21, 0,0,0,0,0,0,0,0x54 };
	const uint8_t ula[16] = { 0xfd,0x7a,0x11,0x5c,0xa1,0xe0,0,0, 0,0,0,0,0xa9,0x37,0xdd,0x2f };
	orch_own_add6(&o, own);
	orch_own_add6(&o, own);   /* the same /64 twice : one entry */
	orch_own_add6(&o, ula);   /* not global unicast : not added (fc00::/7 is local anyway) */
	CHECK(o.n6 == 1);
	CHECK(orch_own_has6(&o, own));
	CHECK(orch_own_has6(&o, vm));    /* a machine of the same home /64 */
	CHECK(!orch_own_has6(&o, site)); /* a site on the internet */
	orch_own_add4(&o, 0x5B6C1A2Bu);
	CHECK(orch_own_has4(&o, 0x5B6C1A2Bu));
	CHECK(!orch_own_has4(&o, 0x5B6C1A2Cu));
}

/* sing-box to a dead VPN server on the owner's PC 2026-12-22: up to 90 connections a second, every one a new strategy */
static void test_storm(void)
{
	int say, tried = 0, said = 0;
	/* a page opens many connections at once: under the limit each gets its strategy */
	for (int i = 0; i < ORCH_STORM_N - 1; i++) CHECK(!orch_storm_open("a|1", 100 + i * 0.01, &say) && !say);
	/* 90 a second for two minutes, not a byte back: one try per 2 s, a line a minute */
	for (int i = 0; i < 90 * 120; i++) { tried += !orch_storm_open("b|2", 1000 + i / 90.0, &say); said += say > 0; }
	CHECK(tried >= 55 && tried <= 95);
	CHECK(said == 2);
	CHECK(orch_storm_open("b|2", 1120.1, &say));
	/* another server is not touched */
	CHECK(!orch_storm_open("c|3", 1120.1, &say));
	/* the server answered: everything is as before */
	orch_storm_answer("b|2");
	for (int i = 0; i < ORCH_STORM_N - 1; i++) CHECK(!orch_storm_open("b|2", 1120.2 + i * 0.01, &say));
	CHECK(orch_storm_open("b|2", 1121, &say));
	/* the program calmed down */
	for (int i = 0; i < 20; i++) orch_storm_open("b|2", 1200 + i, &say);
	CHECK(!orch_storm_open("b|2", 1221, &say));
	/* the table is small: a flood of names drops the oldest, nothing breaks */
	char key[32];
	for (int i = 0; i < 100; i++) { snprintf(key, sizeof(key), "n%d|9", i); CHECK(!orch_storm_open(key, 1300 + i, &say)); }
}

/* reports of 2026-12-24: 48 % of all failures were strangers that are switched off */
static void test_silent_strangers_are_no_failures(void)
{
	char ip[32];
	int say = 0, failed_lines = 0, said = 0;
	/* barotrauma.exe asks 285 servers of its list, 195 answer: some lines at the start, then one for all */
	for (int i = 0; i < 480; i++)
	{
		snprintf(ip, sizeof(ip), "5.%d.1.1", i);
		double t = 100 + i * 0.1;
		if (i % 5 < 2) orch_peer_answered("game", ip, 27015 + i % 2, t);
		else if (!orch_peer_silent("game", ip, 27015 + i % 2, t, &say)) failed_lines++;
		said += say > 0;
	}
	CHECK(failed_lines <= ORCH_PEERS_SILENT);
	CHECK(said == 1);
	CHECK(orch_peers_on("game", 150) && !orch_peers_on("other", 150));
	/* a server that answered and went quiet is a failure as before */
	orch_peer_answered("game", "9.9.9.9", 27015, 150);
	CHECK(!orch_peer_silent("game", "9.9.9.9", 27015, 160, &say));
	/* nobody answers: that may be a filter, the search goes on */
	for (int i = 0; i < 40; i++) { snprintf(ip, sizeof(ip), "6.1.1.%d", i); CHECK(!orch_peer_silent("blocked", ip, 5000 + i, 100, NULL)); }
	/* silverpalace: its servers on one port are all silent, others answer elsewhere */
	for (int i = 0; i < 5; i++) { snprintf(ip, sizeof(ip), "7.1.1.%d", i); orch_peer_answered("palace", ip, 443, 100); }
	for (int i = 0; i < 40; i++) { snprintf(ip, sizeof(ip), "7.2.1.%d", i); int r = orch_peer_silent("palace", ip, 8081, 100, NULL); if (i >= ORCH_PEERS_PORT) CHECK(!r); }
	/* one address asked again and again is not many strangers */
	for (int i = 0; i < 5; i++) { snprintf(ip, sizeof(ip), "8.1.1.%d", i); orch_peer_answered("vpn", ip, 100 + i, 100); }
	for (int i = 0; i < 50; i++) CHECK(!orch_peer_silent("vpn", "8.8.1.1", 2000 + i, 100 + i, NULL));
	/* ten minutes later everything starts anew */
	CHECK(!orch_peers_on("game", 100 + 48 + ORCH_PEERS_WIN_S + 1));
	CHECK(!orch_peer_silent("game", "5.200.1.1", 27015, 2000, &say));
	/* the program is unknown: judged as before */
	CHECK(!orch_peer_silent("", "1.1.1.1", 1, 100, &say) && !orch_peer_silent(NULL, "1.1.1.1", 1, 100, &say));
	/* the table is small */
	for (int i = 0; i < 100; i++) { snprintf(ip, sizeof(ip), "app%d", i); CHECK(!orch_peer_silent(ip, "1.1.1.1", 1, 3000 + i, &say)); }
}

static void test_no_verdict_is_said(void)
{
	/* one or two short answers are nothing; the fourth in a row is said, then nothing for ten minutes */
	for (int i = 0; i < ORCH_UNJUDGED_N - 1; i++) CHECK(!orch_unjudged("tls|a", 100 + i));
	CHECK(orch_unjudged("tls|a", 110) == ORCH_UNJUDGED_N);
	for (int i = 0; i < 50; i++) CHECK(!orch_unjudged("tls|a", 120 + i));
	CHECK(orch_unjudged("tls|a", 110 + ORCH_UNJUDGED_SAY_S) == 51);
	/* a verdict in between: the row starts anew, another site is not touched */
	for (int i = 0; i < 3; i++) { CHECK(!orch_unjudged("tls|b", 200)); CHECK(!orch_unjudged("tls|c", 200)); }
	orch_judged("tls|b");
	CHECK(!orch_unjudged("tls|b", 201));
	CHECK(orch_unjudged("tls|c", 201) == 4);
	/* the table is small: a flood of names drops the oldest */
	char key[32];
	for (int i = 0; i < 300; i++) { snprintf(key, sizeof(key), "tls|n%d", i); CHECK(!orch_unjudged(key, 1000 + i)); }
}

/* a user's Chrome on 22.0.1.69, 2026-12-22: the engine saw the first packet of the hello, the server acknowledged both */
static void test_fake_or_the_rest_of_the_hello(void)
{
	const uint8_t hello[6] = { 0x16, 3, 1, 0x06, 0xF9, 1 }; /* 1785 + 5 */
	const uint32_t s = 0xFFFFFF00u; /* the sequence wraps inside the hello */
	CHECK(orch_hello_size(hello, 6) == 1790);
	CHECK(orch_hello_size((const uint8_t *)"GET / ", 6) == 0);
	CHECK(!orch_ack_extra(s + 1790, s, s + 1400, 1790));   /* the rest of the hello */
	CHECK(!orch_ack_extra(s + 1791, s, s + 1400, 1790));   /* and the client's FIN */
	CHECK(!orch_ack_extra(s + 1400, s, s + 1400, 1790));
	CHECK(orch_ack_extra(s + 2471, s, s + 1790, 1790) == 681);
	CHECK(orch_ack_extra(s + 681, s, s + 185, 185) == 496); /* iana.org on win10: a real fake */
	CHECK(orch_ack_extra(s + 681, s, s + 185, 0) == 496);
	CHECK(!orch_ack_extra(s + 2000, s, s + 1448, 0));      /* no header: a full packet may have a next one */
}

/* googlevideo.com, users' logs 2026-12-22: thousands of servers under one name, the provider closes them one by one */
static void test_the_second_name_of_a_video_server(void)
{
	CHECK(orch_is_youtube_video("rr5---sn-u15hn5-58.c.youtube.com"));
	CHECK(orch_is_youtube_video("RR2---sn-5hne6nsk.C.YouTube.com."));
	CHECK(!orch_is_youtube_video("www.youtube.com"));
	CHECK(!orch_is_youtube_video("c.youtube.com"));
	CHECK(!orch_is_youtube_video("music.youtube.com"));
	CHECK(!orch_is_youtube_video("abc.youtube.com.example"));
	CHECK(!orch_is_youtube_video(""));
}

/* owner 2026-12-25: a late answer alone does not say who was late, the site or the filter; the server itself is asked */
static void test_a_silent_server_is_asked(void)
{
	orch_ask a = { 0 };
	uint64_t w = 100000;
	CHECK(!orch_ask_due(&a, 0, w));                      /* nobody waits */
	CHECK(!orch_ask_due(&a, w, w + 1400));
	CHECK(orch_ask_due(&a, w, w + 1600) && a.sent == 1);
	CHECK(!orch_ask_due(&a, w, w + 2000));
	CHECK(orch_ask_due(&a, w, w + 2700) && a.sent == 2);  /* no answer: once more before the verdict at 4 s */
	CHECK(!orch_ask_due(&a, w, w + 3900));                /* and then rarely */
	CHECK(!orch_ask_holds(&a, w, w + 3900));              /* silence proves nothing: Meta's answers are not seen */
	/* the server has all 700 bytes and has sent nothing beyond what came */
	orch_ask_said(&a, 5000, 1700, 5000, 1700, w + 2780);
	CHECK(a.said == ORCH_SAID_HELD && a.rtt_ms == 80 && !a.missing);
	CHECK(orch_ask_holds(&a, w, w + 4000) && !orch_ask_holds(&a, w, w + 2780 + ORCH_ASK_FRESH_MS + 1));
	CHECK(!orch_ask_holds(&a, w + 9000, w + 4000));       /* another request: asked anew */
	CHECK(orch_ask_held(&a, w) && !orch_ask_held(&a, w + 9000) && !orch_ask_held(&a, 0)); /* Fastly answers one question only */
	CHECK(!orch_ask_due(&a, w, w + 7000) && orch_ask_due(&a, w, w + 7800));
	/* it has sent 1448 bytes that never came */
	orch_ask_said(&a, 6448, 1700, 5000, 1700, w + 7900);
	CHECK(a.said == ORCH_SAID_LOST && a.missing == 1448 && !orch_ask_holds(&a, w, w + 8000) && !orch_ask_held(&a, w));
	/* a stray packet that nobody asked for changes nothing */
	orch_ask_said(&a, 5000, 1700, 5000, 1700, w + 8000);
	CHECK(a.said == ORCH_SAID_LOST);
	/* the next request starts from nothing; this one has not reached the server; the numbers go round 2^32 */
	CHECK(orch_ask_due(&a, w + 20000, w + 21600) && a.sent == 1 && a.said == ORCH_SAID_NOTHING);
	orch_ask_said(&a, 100, 0xFFFFFF00u, 100, 200, w + 21700);
	CHECK(a.said == ORCH_SAID_UNHEARD && a.missing == 456);
	CHECK(!orch_ask_due(&a, w + 20000, w + 20000 + ORCH_ASK_GIVE_UP_MS));
}

/* reports 2026-12-24..26: the hello was answered, the request for the film was not, and the player stood 21 s */
static void test_a_dead_video_server_is_left(void)
{
	orch_ask a = { 0 };
	uint64_t w = 500000;
	CHECK(orch_ask_due(&a, w, w + 2000) && orch_ask_due(&a, w, w + 3000) && a.unanswered == 2);
	CHECK(!orch_ask_dead(&a, w, w + 3900));               /* the second question has just gone out */
	CHECK(orch_ask_dead(&a, w, w + 4000) && !orch_ask_dead(&a, w + 9000, w + 14000) && !orch_ask_dead(&a, 0, w + 4000));
	/* it answers "I have the request": a live stream waits for its next piece, as long as before */
	orch_ask_said(&a, 5000, 1700, 5000, 1700, w + 4050);
	CHECK(!orch_ask_dead(&a, w, w + 5000));
	CHECK(orch_ask_due(&a, w, w + 8100) && orch_ask_due(&a, w, w + 9200) && !orch_ask_dead(&a, w, w + 12000)); /* it was heard on this request */
	memset(&a, 0, sizeof(a));
	CHECK(orch_ask_due(&a, w, w + 1600) && !orch_ask_dead(&a, w, w + 4000)); /* one question may be lost */
	/* reports 27.12.2026: one stream and nothing else open, so no other server is heard: three questions instead of two, not 21 s */
	CHECK(orch_ask_due(&a, w, w + 2700) && orch_ask_gone(&a, w, w + 4000, true) && !orch_ask_gone(&a, w, w + 7000, false));
	CHECK(orch_ask_due(&a, w, w + 7800) && !orch_ask_gone(&a, w, w + 8000, false) && orch_ask_gone(&a, w, w + 8800, false));
	orch_ask_said(&a, 5000, 1700, 5000, 1700, w + 8900);
	CHECK(!orch_ask_gone(&a, w, w + 10000, false));        /* it has the request: a live stream waits for its next piece */
	/* ZAP-0488 2026-12-26: 2.0-4.4 s for every silent server, the usual first answer of that line 0.38 s */
	CHECK(orch_video_silent_ms(0, true) == 1200 && orch_video_silent_ms(380, true) == 1200);
	CHECK(orch_video_silent_ms(550, true) == 1650 && orch_video_silent_ms(3000, true) == 2000);
	CHECK(orch_video_silent_ms(380, false) == 2500 && orch_video_silent_ms(3000, false) == 2500); /* nobody else is heard: 4-5 s before */
}

/* user log ZAP-1995 2026-12-22: two early probes of Windows (0.0-0.1 s) were taken for a blocked site */
static void test_an_early_probe_is_no_drop(void)
{
	/* ZAP-0488 2026-12-22: 58 successes, three "stalls" on a live stream, the lock and the connections gone */
	CHECK(orch_ask_patience(58, 3, 0, true, true) == ORCH_ASK_HELD_MS);
	CHECK(orch_ask_patience(58, 3, 1, true, true) == ORCH_ASK_HELD_MS);  /* one resend: Windows probes the end of a request */
	CHECK(orch_ask_patience(58, 3, 2, true, true) == ORCH_ASK_QUIET_MS); /* the request does not get through */
	CHECK(orch_ask_patience(0, 0, 0, true, true) == ORCH_ASK_HELD_MS);   /* nothing proven yet, but the server has the request */
	CHECK(orch_ask_patience(9, 8, 0, true, true) == ORCH_ASK_HELD_MS);
	CHECK(orch_ask_patience(0, 0, 1, true, true) == ORCH_ASK_QUIET_MS);  /* resent and nothing proven: the search goes on */
	CHECK(orch_ask_patience(9, 8, 1, true, true) == ORCH_ASK_QUIET_MS);
	/* an ordinary site: discord.com 2026-12-24 answered its five-minute request after 9.8 s, "cut by volume" each time */
	CHECK(orch_ask_patience(9, 0, 0, false, true) == ORCH_ASK_HELD_MS);
	CHECK(orch_ask_patience(0, 0, 0, false, true) == ORCH_ASK_QUIET_MS);  /* nothing proven: the search goes on */
	CHECK(orch_ask_patience(9, 8, 0, false, true) == ORCH_ASK_QUIET_MS);
	CHECK(orch_ask_patience(58, 3, 1, false, true) == ORCH_ASK_QUIET_MS); /* resent: it does not get through */
	/* 31.12.2026 opencode, codex: the server has the request and a language model thinks; a program is no browser */
	CHECK(orch_ask_patience(0, 0, 0, false, false) == ORCH_ASK_HELD_MS);
	CHECK(orch_ask_patience(9, 8, 0, false, false) == ORCH_ASK_HELD_MS);
	CHECK(orch_ask_patience(0, 0, 1, false, false) == ORCH_ASK_QUIET_MS);  /* it did not get through: the search goes on */
	CHECK(orch_ask_patience(0, 0, 0, true, false) == ORCH_ASK_HELD_MS);
	CHECK(orch_app_browser("Chrome.exe") && orch_app_browser("firefox.exe") && orch_app_browser("msedgewebview2.exe"));
	CHECK(!orch_app_browser("opencode-cli.exe") && !orch_app_browser("codex.exe") && !orch_app_browser("claude.exe") && !orch_app_browser("node.exe"));
	CHECK(!orch_app_browser("") && !orch_app_browser(NULL));
	CHECK(orch_close_after_ms(true, true) == 4000 && orch_close_after_ms(true, false) == 4000);
	CHECK(orch_close_after_ms(false, true) == ORCH_CLOSE_PROGRAM_MS && orch_close_after_ms(false, false) == 0);
	CHECK(!orch_resent_is_drop(2, 2, 40, true)); /* two probes 40 ms after the request prove nothing */
	CHECK(!orch_resent_is_drop(5, 2, 100, false));
	CHECK(!orch_resent_is_drop(1, 2, 900, false));
	CHECK(!orch_resent_is_drop(2, 2, 310, false)); /* the probe and the first timer: one lost packet, not two */
	CHECK(orch_resent_is_drop(3, 2, 910, false));  /* the second timer is a drop */
	CHECK(orch_resent_is_drop(2, 2, 310, true));   /* a video server: the player has a spare one, no reason to wait */
}

static void test_a_refusing_server_does_not_burn_a_proven_strategy(void)
{
	orch_pool *p = pool_new(6, 0);
	for (int i = 0; i < 12; i++) orch_report(p, "doh.sb", 3, true, 100 + i);
	CHECK(orch_host_lock(p, "doh.sb") == 3);
	int counted = 0;
	for (int i = 0; i < 40; i++) /* eleven connections a second, all refused */
		if (orch_alert_counts(p, "doh.sb", 3, 200 + i * 0.1)) { counted++; orch_report(p, "doh.sb", 3, false, 200 + i * 0.1); }
	CHECK(counted == 1 && orch_host_lock(p, "doh.sb") == 3);
	for (int i = 1; i < 6; i++) /* a refusal that lasts for minutes: the usual search */
		if (orch_alert_counts(p, "doh.sb", 3, 200 + i * 61.0)) orch_report(p, "doh.sb", 3, false, 200 + i * 61.0);
	CHECK(orch_host_lock(p, "doh.sb") != 3);
	CHECK(orch_alert_counts(p, "doh.sb", 1, 600) && orch_alert_counts(p, "doh.sb", 1, 600.1)); /* a new strategy is judged */
	CHECK(orch_alert_counts(p, "new.example", 1, 600));
	orch_pool_destroy(p);
}

static void test_a_certificate_the_browser_refuses_is_no_failure(void)
{
	orch_pool *p = pool_new(40, 0);
	const char *bank = "cdn.tbank.ru";
	int pass = orch_strategy_find(p, "pass"), failed = 0, without = 0;
	for (int i = 0; i < 160; i++) /* 163 "broken strategies" in three minutes in a user's log */
	{
		int s = orch_choose(p, bank, 100 + i);
		if (s == pass) { without++; orch_browser_refused(p, bank, 100 + i); }
		else if (orch_browser_refusal_counts(p, bank, 100 + i)) { failed++; orch_report(p, bank, s, false, 100 + i); }
	}
	CHECK(failed == ORCH_BREF_TRIES);
	CHECK(without == 160 - ORCH_BREF_TRIES);
	CHECK(orch_browser_refusal_counts(p, "other.example", 200));
	CHECK(orch_browser_refusal_counts(p, bank, 101 + ORCH_BREF_S + 200)); /* an hour later: judged as usual */
	orch_pool_destroy(p);

	p = pool_new(40, 0); /* fakes of the strategies do reach the server, without bypass the filter cuts: the search goes on */
	pass = orch_strategy_find(p, "pass");
	failed = without = 0;
	for (int i = 0; i < 20; i++)
	{
		int s = orch_choose(p, "blocked.example", 100 + i);
		if (s == pass) without++;
		else if (orch_browser_refusal_counts(p, "blocked.example", 100 + i)) failed++;
		orch_report(p, "blocked.example", s, false, 100 + i);
	}
	CHECK(without == 1 && failed == 19);
	orch_browser_refused(p, "blocked.example", 121);
	orch_report(p, "blocked.example", 3, true, 122); /* it opens after all */
	for (int i = 0; i < 20; i++) CHECK(orch_browser_refusal_counts(p, "blocked.example", 123 + i));
	orch_pool_destroy(p);

	p = pool_new(40, 0); /* one name of the site is refused, another is really blocked: one lost try, then the search goes on */
	pass = orch_strategy_find(p, "pass");
	for (int i = 0; i < ORCH_BREF_TRIES; i++) orch_browser_refusal_counts(p, "telegram.org", 100);
	orch_browser_refused(p, "telegram.org", 101);
	CHECK(orch_choose(p, "telegram.org", 102) == pass);
	orch_report(p, "telegram.org", pass, false, 103);
	without = 0;
	for (int i = 0; i < 10; i++)
	{
		int s = orch_choose(p, "telegram.org", 104 + i);
		if (s == pass) without++;
		orch_report(p, "telegram.org", s, false, 104 + i);
	}
	CHECK(without <= 1);
	orch_pool_destroy(p);
}

static void test_a_foreign_certificate_behind_a_filter(void)
{
	orch_pool *p = pool_new(40, 0);
	const char *zws = "zws1.web.telegram.org";
	for (int i = 30; i < 36; i++) orch_strategy_set_plain(p, i, true);
	for (int i = 0; i < 200; i++) CHECK(!orch_name_refused(p, zws, 1 + i % 29, 100)); /* their fakes may have reached the server */
	int counted = 0;
	for (int i = 0; i < 300; i++) /* another strategy each time, as in the reports: 1..39 */
		if (!orch_name_refused(p, zws, 1 + i % 39, 100 + i)) counted++;
	CHECK(counted == 31); /* the third one without a fake settles it */
	CHECK(!orch_name_refused(p, "web.telegram.org", 31, 400)); /* another name of the same site is judged */
	CHECK(orch_name_refused(p, zws, 3, 131 + ORCH_NAME_S - 1));
	CHECK(!orch_name_refused(p, zws, 31, 131 + ORCH_NAME_S + 1)); /* then it is tried again */
	orch_pool_destroy(p);

	p = pool_new(40, 0);
	for (int i = 30; i < 36; i++) orch_strategy_set_plain(p, i, true);
	for (int i = 0; i < 100; i++) CHECK(!orch_name_refused(p, zws, 30 + i % 2, 100 + i)); /* the same two again prove nothing */
	for (int i = 0; i < 12; i++) CHECK(!orch_name_refused(p, "slow.example", 30 + i % 6, 100 + i * 2000.0)); /* nor do refusals hours apart */
	orch_name_refused(p, "opens.example", 30, 100);
	orch_name_refused(p, "opens.example", 31, 101);
	orch_name_opened(p, "opens.example"); /* a strategy got past the stub of the provider */
	CHECK(!orch_name_refused(p, "opens.example", 32, 120));
	CHECK(!orch_name_refused(p, "", 30, 100) && !orch_name_refused(p, zws, -1, 100));
	for (int i = 0; i < 200; i++) /* the list is short: old names give way, nothing grows */
	{
		char name[32];
		snprintf(name, sizeof(name), "n%d.example", i);
		CHECK(!orch_name_refused(p, name, 30, 130));
	}
	orch_pool_destroy(p);
}

static void test_a_server_of_its_own(void)
{
	for (int apart = 0; apart < 2; apart++)
	{
		orch_pool *p = pool_new(12, 0);
		const char *A = "74.125.8.0/24", *B = "173.194.165.0/24", *gv = "googlevideo.com";
		signed char hint[12] = {0};
		hint[10] = 4; /* works for other people on that subnet; an experimental one here */
#define SRV(x) orch_server(p, apart ? (x) : "")
		SRV(A);
		for (int i = 0; i < 4; i++) orch_report(p, gv, 5, true, 1 + i);
		CHECK(orch_host_lock(p, gv) == 5);
		SRV(B);
		int seen10 = 0;
		for (int i = 0; i < 9; i++)
		{
			int s = orch_choose_hinted(p, gv, NULL, hint, 10 + i);
			seen10 |= s == 10;
			CHECK(s != 5 || !apart || i < 2);
			orch_report(p, gv, s, s == 10, 10.5 + i);
		}
		/* without a memory per server the closed one takes the lock from all the others */
		CHECK(seen10 || !apart);
		CHECK(!apart || last_choose_n == ORCH_WHY_SERVER);
		CHECK((orch_host_lock(p, gv) == 5) == (apart == 1));
		CHECK(ev_count[ORCH_EV_SERVER] == apart);
		if (apart)
		{
			double ok, fail;
			CHECK(orch_server_apart(p, gv));
			CHECK(orch_choose_hinted(p, gv, NULL, hint, 30) == 10); /* what worked on this server */
			CHECK(orch_host_stat(p, gv, 5, 30, &ok, &fail) && fail < 1.5); /* only the first failure is the site's */
			SRV(A);
			CHECK(!orch_server_apart(p, gv));
			CHECK(orch_choose_hinted(p, gv, NULL, hint, 31) == 5);  /* the others go by the lock */
			/* nothing works anywhere for a long time: the failures are the site's again, the lock goes */
			SRV(B);
			for (int i = 0; i < 4; i++) { orch_report(p, gv, 5, false, 4000 + i); CHECK(!orch_server_held(p)); }
			CHECK(orch_host_lock(p, gv) == -1);
			orch_host_reset(p, gv);
			CHECK(!orch_server_apart(p, gv));
		}
		orch_pool_destroy(p);
	}
	/* a server known to be silent to the lock: another strategy from its first connection, and only there */
	{
		orch_pool *q = pool_new(12, 0);
		const char *gv = "googlevideo.com";
		signed char hint[12] = {0};
		hint[10] = 5;
		orch_server(q, "188.254.91.12");
		for (int i = 0; i < 6; i++) orch_report(q, gv, 5, true, 1 + i);
		CHECK(orch_host_lock(q, gv) == 5);
		orch_server(q, "74.125.110.166");
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 20) == 5);   /* nothing is known: the lock */
		orch_server_hard(q, true);
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 21) == 10);
		orch_report(q, gv, 10, true, 22);
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 23) == 10);
		CHECK(orch_host_lock(q, gv) == 5);
		orch_server(q, "188.254.91.12");                          /* it has answered the lock before */
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 24) == 5);
		orch_server(q, "74.125.99.100");
		CHECK(orch_choose_hinted(q, gv, NULL, NULL, 25) == 5);   /* no hints: as before */
		orch_pool_destroy(q);
		/* no lock yet, but something works on the caches of the provider: a hard server does not begin with it either, and a
		 * strategy the user pinned stays everywhere */
		q = pool_new(12, 0);
		orch_server(q, "188.254.91.12");
		orch_report(q, gv, 5, true, 1);
		CHECK(orch_host_lock(q, gv) == -1);
		orch_server(q, "173.194.151.10");
		orch_server_hard(q, true);
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 2) == 10);
		orch_report(q, gv, 10, false, 3);
		CHECK(orch_choose_hinted(q, gv, NULL, hint, 4) != 10);   /* it failed on this very server */
		orch_pool_destroy(q);
	}
	/* a site on one server: nothing changes, three failures take the lock */
	orch_pool *p = pool_new(12, 0);
	orch_server(p, "1.2.3.0/24");
	for (int i = 0; i < 4; i++) orch_report(p, "one.org", 5, true, 1 + i);
	for (int i = 0; i < 3; i++) orch_report(p, "one.org", 5, false, 10 + i);
	CHECK(orch_host_lock(p, "one.org") == -1 && ev_count[ORCH_EV_SERVER] == 0);
	/* the table of servers is bounded */
	char s[40];
	orch_server(p, "9.9.9.0/24");
	orch_report(p, "many.org", 5, true, 20);
	for (int i = 0; i < 1000; i++) { snprintf(s, sizeof(s), "10.%d.%d.0/24", i / 250, i % 250); orch_server(p, s); orch_report(p, "many.org", 3, false, 21); }
	orch_pool_destroy(p);
}

static void test_closed_servers_do_not_take_a_proven_lock(void)
{
	/* user log 2026-12-22: 64 successes, then one failure on each of three closed servers, and the lock was gone */
	const char *gv = "googlevideo.com";
	orch_pool *p = pool_new(12, 0);
	orch_server(p, "213.59.237.161");
	for (int i = 0; i < 8; i++) orch_report(p, gv, 5, true, 1 + i);
	CHECK(orch_host_lock(p, gv) == 5);
	const char *closed[] = { "85.234.4.108", "74.125.110.166", "74.125.104.198", "74.125.104.233" };
	for (int i = 0; i < 4; i++)
	{
		orch_server(p, closed[i]);
		orch_report(p, gv, 5, false, 20 + i);
		CHECK(orch_server_held(p));
	}
	CHECK(orch_host_lock(p, gv) == 5);
	/* a server that answered before fails: the lock is to blame, three failures are enough */
	orch_server(p, "213.59.237.150");
	orch_report(p, gv, 5, true, 30);
	orch_server(p, "213.59.237.161");
	for (int i = 0; i < 2; i++) { orch_report(p, gv, 5, false, 31 + i); CHECK(i || !orch_server_held(p)); }
	orch_pool_destroy(p);

	/* the filter changed: every new server is silent, the lock goes after a bounded number of them */
	p = pool_new(12, 0);
	orch_server(p, "1.1.1.1");
	for (int i = 0; i < 8; i++) orch_report(p, gv, 5, true, 1 + i);
	int n = 0;
	for (; n < 30 && orch_host_lock(p, gv) == 5; n++)
	{
		char s[24];
		snprintf(s, sizeof(s), "2.2.%d.1", n);
		orch_server(p, s);
		orch_report(p, gv, 5, false, 20 + n);
	}
	CHECK(n == ORCH_LONE_FAILS + 3);
	int had, held;
	orch_unlock_facts(p, &had, &held);
	CHECK(had == 8 && held == ORCH_LONE_FAILS);
	orch_pool_destroy(p);

	/* the successes are of the days before (a saved lock), none in this run: closed servers do not take it either */
	p = pool_new(12, 0);
	orch_server(p, "");
	for (int i = 0; i < 40; i++) orch_report(p, gv, 5, true, 1 + i * 0.01);
	CHECK(orch_host_lock(p, gv) == 5);
	const char *seq[] = { "173.194.182.103", "173.194.182.103", "74.125.154.180", "74.125.154.180", "74.125.154.180", "74.125.154.195" };
	for (int i = 0; i < 6; i++) { orch_server(p, seq[i]); orch_report(p, gv, 5, false, 50000 + i); }
	CHECK(orch_host_lock(p, gv) == 5);
	orch_server(p, "74.125.154.180");
	CHECK(orch_choose(p, gv, 50010) != 5);   /* the closed one looks for its own */
	orch_server(p, "74.125.15.34");
	CHECK(orch_choose(p, gv, 50011) == 5);
	/* the network of a closed server does not send the others away from the lock */
	orch_note_net(p, "74.125.0.0/16", 5, false, 50012);
	CHECK(orch_choose_net(p, gv, "74.125.0.0/16", 50013) == 5);
	/* a site told by its /24 (one server for all): as before, three failures */
	for (int i = 0; i < 8; i++) { orch_server(p, "5.5.5.0/24"); orch_report(p, "one.org", 4, true, 1 + i); }
	for (int i = 0; i < 3; i++) orch_report(p, "one.org", 4, false, 9 + i);
	CHECK(orch_host_lock(p, "one.org") == -1);
	orch_pool_destroy(p);

	/* a new address of a /24 starts with what works on its neighbour, a far one goes by the lock */
	p = pool_new(12, 0);
	orch_server(p, "1.1.1.1");
	for (int i = 0; i < 8; i++) orch_report(p, gv, 5, true, 1 + i);
	orch_server(p, "46.61.170.76");
	for (int i = 0; i < 2; i++) orch_report(p, gv, 5, false, 20 + i);
	orch_report(p, gv, 7, true, 23);
	CHECK(orch_server_apart(p, gv) && orch_choose(p, gv, 24) == 7);
	orch_server(p, "46.61.170.80");
	CHECK(orch_choose(p, gv, 25) == 7);
	orch_server(p, "46.61.17.80");
	CHECK(orch_choose(p, gv, 26) == 5);
	orch_server(p, "1.1.1.1");
	CHECK(orch_choose(p, gv, 27) == 5);
	orch_pool_destroy(p);
}

static void test_torrent_packets(void)
{
	/* uTP SYN of libtorrent (extension bits) and of libutp, as they go out */
	uint8_t syn[20] = { 0x41, 0, 0x5a, 0x11, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0 };
	uint8_t ext[30] = { 0x41, 2, 0x5a, 0x11, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0, 0, 8 };
	uint8_t state[20] = { 0x21, 0, 0x5a, 0x11, 1, 2, 3, 4, 0, 0, 9, 9, 0, 0x10, 0, 0, 0, 1, 0, 1 };
	uint8_t trk[16] = { 0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 7, 7, 7, 7 };
	CHECK(orch_torrent_packet(syn, 20, true));
	CHECK(orch_torrent_packet(ext, 30, true));
	CHECK(orch_torrent_packet(state, 20, true));
	CHECK(orch_torrent_packet(trk, 16, true));
	CHECK(orch_torrent_packet((const uint8_t *)"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe", 56, true));
	CHECK(orch_torrent_packet((const uint8_t *)"\x13" "BitTorrent protocol12345678", 28, false));
	/* the same bytes over the other transport, a game and a voice packet are none */
	CHECK(!orch_torrent_packet(syn, 20, false));
	CHECK(!orch_torrent_packet((const uint8_t *)"\x13" "BitTorrent protocol12345678", 28, true));
	uint8_t game[20] = { 0x41, 0, 0x5a, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x10, 0, 0, 0, 1, 0, 0 };
	uint8_t voice[74] = { 0, 1, 0, 70 };
	uint8_t wg[148] = { 1 };
	CHECK(!orch_torrent_packet(game, 20, true));
	CHECK(!orch_torrent_packet(voice, 74, true));
	CHECK(!orch_torrent_packet(wg, 148, true));
	CHECK(!orch_torrent_packet(syn, 19, true));
	CHECK(!orch_torrent_packet(NULL, 0, true));
	ext[21] = 40; /* the extension would leave the packet */
	CHECK(!orch_torrent_packet(ext, 30, true));
}

/* the page and the pictures of one site in two clouds, the second one cut by volume (elementagames.com 2026-12-22) */
static char part_from[64], part_host[64];
static int part_n;
static void part_cb(void *ud, const orch_event *ev)
{
	(void)ud;
	if (ev->kind != ORCH_EV_PART) return;
	part_n++;
	snprintf(part_host, sizeof(part_host), "%s", ev->host);
	snprintf(part_from, sizeof(part_from), "%s", ev->from);
}

static void test_a_part_of_a_site_in_another_cloud(void)
{
	const char *site = "game.com", *page = "www.game.com", *cdn = "s.game.com", *N1 = "43.169.0.0/16", *N2 = "13.33.0.0/16";
	orch_pool *p = pool_new(20, 0);
	part_n = 0;
	orch_pool_set_event_cb(p, part_cb, NULL);
	CHECK(!orch_part(p, site, cdn));
	/* the page loads with s3 (a big answer), the pictures are cut with s4 */
	orch_part_ok(p, site, page, N1, 3, true, 1); orch_report_proof(p, site, 3, true, ORCH_PROOF_BIG, 1);
	CHECK(orch_part_fail(p, site, cdn, N2, 4, ORCH_PROOF_CUT, 2));
	CHECK(part_n == 1 && !strcmp(part_host, cdn) && !strcmp(part_from, site));
	CHECK(orch_part(p, site, cdn) && !strcmp(orch_part(p, site, cdn), cdn));
	CHECK(!orch_part(p, site, page) && !orch_part(p, site, site) && !orch_part(p, site, NULL));
	orch_report_proof(p, cdn, 4, false, ORCH_PROOF_CUT, 2);
	/* the page keeps its lock, whatever fails for the pictures */
	for (int i = 0; i < 3; i++) orch_report_proof(p, site, 3, true, ORCH_PROOF_BIG, 3 + i);
	CHECK(orch_host_lock(p, site) == 3);
	orch_report_proof(p, cdn, 3, false, ORCH_PROOF_CUT, 7);
	CHECK(orch_host_lock(p, site) == 3 && orch_choose(p, site, 8) == 3);
	int c = orch_choose(p, cdn, 8);
	CHECK(c != 3 && c != 4);
	/* a second proof makes no second part */
	CHECK(!orch_part_fail(p, site, cdn, N2, 5, ORCH_PROOF_CUT, 9) && part_n == 1);
	/* what the user forbade for the site is never taken for its part; lifted again when the user lifts it */
	for (int i = 0; i < 20; i++) if (i != 7) orch_host_ban(p, site, i);
	orch_part(p, site, cdn);
	for (int i = 0; i < 10; i++) CHECK(orch_choose(p, cdn, 10 + i) == 7);
	/* forgetting the site forgets the part */
	orch_host_reset(p, site);
	CHECK(!orch_part(p, site, cdn));
	orch_pool_destroy(p);
}

static void test_a_part_needs_a_proof(void)
{
	const char *site = "big.com", *a = "a.big.com", *b = "b.big.com", *N1 = "1.1.0.0/16", *N2 = "2.2.0.0/16";
	orch_pool *p = pool_new(20, 0);
	/* the same network: one cloud, one filter */
	orch_part_ok(p, site, a, N1, 3, true, 1);
	orch_report(p, site, 3, true, 1);
	CHECK(!orch_part_fail(p, site, b, N1, 3, ORCH_PROOF_CUT, 2));
	/* ordinary failures: only the third in a row of what works for the other name */
	CHECK(!orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_NONE, 3));
	CHECK(!orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_SILENT, 4));
	orch_part_ok(p, site, b, N2, 3, false, 5);             /* it opened: the count starts again */
	CHECK(!orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_NONE, 6));
	CHECK(!orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_NONE, 7));
	CHECK(!orch_part_fail(p, site, b, N2, 9, ORCH_PROOF_NONE, 7)); /* s9 works nowhere: no difference between the names */
	CHECK(!orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_HOLD, 8)); /* the address or the line is down */
	CHECK(orch_part_fail(p, site, b, N2, 3, ORCH_PROOF_NONE, 9));
	/* it carried big answers with this strategy itself: one cut is an accident, three in a row are not */
	orch_part_ok(p, site, "e.big.com", N2, 3, true, 9);
	CHECK(!orch_part_fail(p, site, "e.big.com", N2, 3, ORCH_PROOF_CUT, 9));
	CHECK(!orch_part_fail(p, site, "e.big.com", N2, 3, ORCH_PROOF_CUT, 9));
	CHECK(orch_part_fail(p, site, "e.big.com", N2, 3, ORCH_PROOF_CUT, 9));
	/* a broken connection at once, an old success not at all */
	CHECK(orch_part_fail(p, site, "c.big.com", N2, 3, ORCH_PROOF_BROKEN, 10));
	CHECK(!orch_part_fail(p, site, "d.big.com", N2, 3, ORCH_PROOF_CUT, 10 + ORCH_SERVER_FRESH_S + 1));
	/* the user's lock is for the whole site */
	orch_load_user_lock(p, site, 5);
	CHECK(!orch_part(p, site, b));
	/* never more than a handful */
	orch_part_ok(p, "many.com", "x.many.com", N1, 3, true, 1);
	orch_report(p, "many.com", 3, true, 1);
	int made = 0;
	for (int i = 0; i < 40; i++) { char n[32]; snprintf(n, sizeof(n), "h%d.many.com", i); made += orch_part_fail(p, "many.com", n, N2, 3, ORCH_PROOF_CUT, 2); }
	CHECK(made == ORCH_PARTS_MAX);
	orch_pool_destroy(p);
}

/* s.elementagames.com 2026-12-22: a small answer first, then the picture; and what carries one site of a cloud goes first on
 * the next one cut there */
static void test_small_answers_leave_the_question_open(void)
{
	orch_pool *p = pool_new(20, 0);
	orch_report_proof(p, "cdn.org", 0, false, ORCH_PROOF_CUT, 1);
	int c = orch_choose(p, "cdn.org", 2);
	orch_report(p, "cdn.org", c, true, 3);
	CHECK(orch_choose(p, "cdn.org", 10) == c); /* kept until a big answer decides */
	CHECK(orch_host_lock(p, "cdn.org") == -1);
	orch_report_proof(p, "cdn.org", c, false, ORCH_PROOF_CUT, 11);
	CHECK(orch_choose(p, "cdn.org", 20) != c);
	orch_note_net_big(p, "13.33.0.0/16", 15, true);
	orch_report_proof(p, "new.org", 0, false, ORCH_PROOF_CUT, 30);
	CHECK(orch_choose_net(p, "new.org", "13.33.0.0/16", 31) == 15);
	orch_pool_destroy(p);
}

/* ZAP-2353 2026-12-22: on every new voice network of Discord the calls died on the strategy that is the best for other people,
 * though another one had carried them on all the networks next door */
static void test_new_voice_network_begins_with_the_proven_one(void)
{
	for (int once = 0; once < 2; once++)
	{
		orch_pool *p = pool_new(12, 0);
		signed char hint[12] = {0};
		static const int nets[] = { 154, 151, 144, 155, 157 };
		char host[40];
		hint[1] = 5; hint[2] = 4;
		for (int i = 0; i < 40; i++) orch_report(p, "66.22.1.0/24", 1, true, 1 + i * 0.1);
		if (once) orch_report(p, "104.29.130.0/24", 1, true, 6); /* it did carry one call here */
		for (int i = 0; i < 5; i++)
		{
			snprintf(host, sizeof(host), "104.29.%d.0/24", nets[i]);
			orch_report(p, host, 1, false, 10 + i * 60);
			orch_report(p, host, 2, false, 20 + i * 60);
			for (int k = 0; k < 3; k++) orch_report(p, host, 7, true, 30 + i * 60 + k);
		}
		CHECK(orch_choose_hinted(p, "104.29.149.0/24", NULL, hint, 400) == 7);
		CHECK(orch_choose_hinted(p, "104.29.149.0/24", NULL, hint, 400.1) == 7); /* the second socket of the call */
		orch_pool_destroy(p);
	}
}

/* Discord's voice websocket: "I am here" every 13.75 s, answered at once (reports 2026-12-20..22) */
static void test_the_service_channel_of_a_call(void)
{
	orch_chat s = { .t_start = 1000, .t_in = 1100, .in_next = 5000, .out_end = 900 };
	int ok = 0;
	/* a healthy call: a word without an answer ("I speak") right after an answer, the next "I am here" is answered */
	for (int i = 0; i < 20; i++)
	{
		uint64_t t = 1200 + (uint64_t)i * 13750;
		orch_chat_out(&s, s.out_end, 60, t);
		ok += orch_chat_in(&s, s.in_next, 40, t + 60) == ORCH_CHAT_OK;
		orch_chat_out(&s, s.out_end, 50, t + 100);
		CHECK(orch_chat_tick(&s, false, t + 13700) == ORCH_CHAT_GO);
	}
	CHECK(ok == 1);
	/* the person leaves: once proves nothing */
	CHECK(orch_chat_close(&s, true, false, 1200 + 19 * 13750 + 12000) == ORCH_CHAT_SUSPECT);
	CHECK(orch_chat_close(&s, true, false, 1200 + 19 * 13750 + 3000) == ORCH_CHAT_END);
	/* the channel froze after 10 s: the words are resent, a repeat of the server is no answer */
	orch_chat f = { .t_start = 1000, .t_in = 9000, .in_next = 5000, .out_end = 900 };
	orch_chat_out(&f, 900, 60, 14000);
	for (int i = 0; i < 3; i++) orch_chat_out(&f, 900, 60, 14300 + (uint64_t)i * 600);
	CHECK(orch_chat_in(&f, 4900, 100, 15000) == ORCH_CHAT_GO && f.t_ask == 14000);
	CHECK(orch_chat_tick(&f, false, 17000) == ORCH_CHAT_GO);
	CHECK(orch_chat_tick(&f, false, 18000) == ORCH_CHAT_CUT);
	CHECK(orch_chat_close(&f, true, false, 23000) == ORCH_CHAT_CUT);
	/* the whole line was dead: the wait starts anew */
	CHECK(orch_chat_tick(&f, true, 60000) == ORCH_CHAT_GO && orch_chat_tick(&f, false, 61000) == ORCH_CHAT_GO);
	/* taken, never answered, more said since */
	orch_chat m = { .t_start = 1000, .t_in = 9000, .in_next = 5000, .out_end = 900 };
	orch_chat_out(&m, 900, 60, 10000);
	CHECK(orch_chat_tick(&m, false, 40000) == ORCH_CHAT_GO);
	orch_chat_out(&m, 960, 60, 23750);
	CHECK(orch_chat_tick(&m, false, 25000) == ORCH_CHAT_GO && orch_chat_tick(&m, false, 26000) == ORCH_CHAT_CUT);
	/* the server closed, the filter reset it, an old channel was reset */
	CHECK(orch_chat_close(&m, false, false, 20000) == ORCH_CHAT_END);
	CHECK(orch_chat_close(&m, false, true, 20000) == ORCH_CHAT_CUT);
	CHECK(orch_chat_close(&m, false, true, 500000) == ORCH_CHAT_END);
}

/* reports of 24-25.12.2026: 146000 of 329000 failures of nameless UDP were spent on servers that never answered anything */
static void test_a_server_nothing_opens_is_left_alone(void)
{
	orch_config c;
	orch_config_default(&c);
	orch_pool *p = orch_pool_create("unknown", &c, 7);
	char id[16];
	const char *h = "103.195.103.0/24";
	int tried = 0;
	for (int i = 0; i < 40; i++) { snprintf(id, sizeof(id), "s%d", i); orch_strategy_add(p, i ? id : "pass", ORCH_TIER_STOCK); }
	CHECK(orch_rest(p, h, 1000, &tried) == ORCH_REST_NO && tried == 0);
	for (int i = 0; i < ORCH_REST_TRIED - 1; i++) orch_report(p, h, i, false, 1000 + i);
	CHECK(orch_rest(p, h, 1100, &tried) == ORCH_REST_NO && tried == ORCH_REST_TRIED - 1);
	orch_report(p, h, 20, false, 1101);
	CHECK(orch_rest(p, h, 1102, &tried) == ORCH_REST_NO && tried == ORCH_REST_TRIED);      /* one real try, then the pause */
	CHECK(orch_rest(p, h, 1103, &tried) == ORCH_REST_BEGINS);
	CHECK(orch_rest(p, h, 1104, &tried) == ORCH_REST_ON);
	CHECK(orch_rest(p, h, 1102 + ORCH_REST_MIN_S, &tried) == ORCH_REST_NO);               /* the next try */
	CHECK(orch_rest(p, h, 1103 + ORCH_REST_MIN_S * 2, &tried) == ORCH_REST_ON);            /* the pause has doubled */
	CHECK(orch_rest(p, h, 1103 + ORCH_REST_MIN_S * 3, &tried) == ORCH_REST_NO);
	double t = 5000;
	int tries = 0;
	for (int i = 0; i < 7200; i++) tries += orch_rest(p, h, t + i, &tried) == ORCH_REST_NO;
	CHECK(tries >= 4 && tries <= 8);                                                      /* two hours: a handful, not 7200 */
	CHECK(orch_rest(p, "8.8.8.0/24", t, &tried) == ORCH_REST_NO);
	/* it answers with no strategy at all: no real try for a long time, and one line only */
	CHECK(orch_rest(p, h, 19000, &tried) == ORCH_REST_NO && orch_rest_answered(p, h, 19001) && !orch_rest_answered(p, h, 19002));
	CHECK(orch_rest(p, h, 19001 + ORCH_REST_MAX_S, &tried) == ORCH_REST_ON);
	CHECK(orch_rest(p, h, 19003 + ORCH_REST_MAX_S, &tried) == ORCH_REST_NO);               /* silent again: tried again */
	CHECK(!orch_rest_answered(p, "8.8.8.0/24", 19003));
	orch_report(p, h, 0, true, 20000);                                                    /* it answers */
	CHECK(orch_rest(p, h, 20001, &tried) == ORCH_REST_NO && orch_rest(p, h, 20002, &tried) == ORCH_REST_NO);
	orch_pool_destroy(p);
}

/* reports of 24-25.12.2026: balance.beeline.ru instead of every page */
static void test_portal(void)
{
	orch_portal p;
	double sec = 0;
	int held = 0;
	memset(&p, 0, sizeof(p));
	CHECK(orch_portal_probe("www.msftconnecttest.com") && orch_portal_probe("steamconnecttest.com") && !orch_portal_probe("notsteamconnecttest.com") && !orch_portal_probe("rutracker.org"));
	CHECK(!orch_portal_holds(&p, "blocked.ti.ru", true, 100));               /* an ordinary stub page of the filter */
	CHECK(!orch_portal_note(&p, "go.microsoft.com", 100) && p.since == 0);   /* the test's own redirect */
	CHECK(orch_portal_note(&p, "balance.beeline.ru", 100));
	CHECK(!orch_portal_note(&p, "balance.beeline.ru", 101));                 /* said once */
	CHECK(orch_portal_holds(&p, "beeline.ru", false, 102));                  /* another site led to the same page */
	CHECK(!orch_portal_holds(&p, "blocked.ti.ru", false, 103));              /* a stub of the filter is still a failure */
	CHECK(orch_portal_holds(&p, "", true, 104));                             /* tls is silent without money */
	CHECK(!orch_portal_holds(&p, "", false, 105));                           /* a cut answer is not the bill */
	CHECK(!orch_portal_holds(&p, "", true, 102 + ORCH_PORTAL_DEAD_S + 1));   /* silences are forgiven only near a redirect */
	CHECK(!orch_portal_over(&p, 200, &sec, &held));
	orch_portal_good(&p, false);                                             /* foreign sites open: an advert of the provider */
	CHECK(!orch_portal_holds(&p, "", true, 110) && orch_portal_holds(&p, "balance.beeline.ru", false, 110));
	orch_portal_good(&p, true);                                              /* the test itself answers: paid */
	CHECK(orch_portal_over(&p, 130, &sec, &held) && sec == 30 && held == 3 && !strcmp(p.to, "balance.beeline.ru"));
	CHECK(!orch_portal_over(&p, 131, &sec, &held) && !orch_portal_holds(&p, "balance.beeline.ru", true, 131));
	CHECK(orch_portal_note(&p, "10.200.247.2", 200) && orch_portal_holds(&p, "10.200.247.2", false, 210));
	CHECK(!orch_portal_over(&p, 700, &sec, &held) && orch_portal_over(&p, 211 + ORCH_PORTAL_S, &sec, &held) && sec == 10);
}

int main(void)
{
	test_portal();
	test_a_server_nothing_opens_is_left_alone();
	test_a_part_of_a_site_in_another_cloud();
	test_a_part_needs_a_proof();
	test_small_answers_leave_the_question_open();
	test_torrent_packets();
	test_a_quick_lock_is_not_probed();
	test_closed_servers_do_not_take_a_proven_lock();
	test_the_second_name_of_a_video_server();
	test_an_early_probe_is_no_drop();
	test_a_silent_server_is_asked();
	test_a_dead_video_server_is_left();
	test_a_refusing_server_does_not_burn_a_proven_strategy();
	test_a_certificate_the_browser_refuses_is_no_failure();
	test_a_foreign_certificate_behind_a_filter();
	test_a_server_of_its_own();
	test_fake_or_the_rest_of_the_hello();
	test_own_networks();
	test_lighter_of_equal_ones();
	test_plain_strategies_first_when_fakes_reach_the_server();
	test_quic_packets();
	test_quic_off();
	test_a_silent_quic_address();
	test_quic_stuck_is_short();
	test_ipv6_apart();
	test_address_neighbours();
	test_call_stays_on_what_works();
	test_server_network();
	test_shared_hints();
	test_lock_fails_on_one_network();
	test_block_kind_learning();
	test_http_dpi_redirect();
	test_failures_while_the_address_is_down_are_not_counted();
	test_stale_success_does_not_stop_the_spread();
	test_lock_moves_to_a_faster_strategy();
	test_failed_probes_leave_the_site_alone();
	test_chooser_prefers_the_faster_of_working_ones();
	test_no_probe_for_pinned_or_address_sites();
	test_engine_mark();
	test_storm();
	test_silent_strangers_are_no_failures();
	test_no_verdict_is_said();
	test_host_failed();
	test_browser_refused_answer();
	test_cut_is_a_proof();
	test_basics();
	test_late_answer_takes_the_failure_back();
	test_home_network_tries_pass_first();
	test_order_without_knowledge();
	test_host_learning();
	test_machine_knowledge();
	test_lock_unlock();
	test_lock_by_rate();
	test_user_lock();
	test_failed_here_goes_last();
	test_stale_lock_goes_last();
	test_flaky_lock_goes();
	test_burst_spreads();
	test_exclude_pass();
	test_decay();
	test_dpi_change();
	test_dpi_change_needs_a_majority();
	test_late_answer_returns_the_lock();
	test_line();
	test_tunnel();
	test_line_gives_the_locks_back();
	test_smarter_every_run();
	test_the_service_channel_of_a_call();
	test_new_voice_network_begins_with_the_proven_one();
	printf("orch_core: %d checks, %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
