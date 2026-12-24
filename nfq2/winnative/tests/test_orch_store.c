/* Host tests of the orchestrator store: knowledge survives a restart */
#include "../orchestra/orch_store.h"
#include "sqlite3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failed = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { failed++; fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); } } while (0)

static orch_pool *mk(void)
{
	orch_config c; orch_config_default(&c); c.explore = 0;
	orch_pool *p = orch_pool_create("tls", &c, 7);
	orch_strategy_add(p, "pass", ORCH_TIER_STOCK);
	orch_strategy_add(p, "fake2", ORCH_TIER_RECOMMENDED);
	orch_strategy_add(p, "split1", ORCH_TIER_RECOMMENDED);
	orch_strategy_add(p, "split2", ORCH_TIER_EXPERIMENTAL);
	return p;
}

static long count(const char *path, const char *sql)
{
	sqlite3 *d; sqlite3_stmt *st; long n = -1;
	if (sqlite3_open_v2(path, &d, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) return -1;
	if (sqlite3_prepare_v2(d, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st); sqlite3_close(d);
	return n;
}

int main(void)
{
	char path[] = "/tmp/orch_store_testXXXXXX";
	int fd = mkstemp(path); close(fd); unlink(path);

	/* run 1 : learn, save */
	CHECK(orch_store_open(path, 1000));
	orch_pool *p = mk();
	CHECK(orch_store_load(p));
	int s = orch_strategy_find(p, "split2");
	for (int i = 0; i < 3; i++) { orch_report(p, "rutracker.org", s, true, 1000 + i); orch_report_speed(p, "rutracker.org", s, 160, i ? 900 : 0, 1000 + i); }
	orch_report(p, "ntc.party", orch_strategy_find(p, "fake2"), false, 1005);
	orch_host_ban(p, "youtube.com", orch_strategy_find(p, "pass"));
	CHECK(orch_host_lock(p, "rutracker.org") == s);
	orch_store_snapshot(p, 1010);
	/* the gui reads while the engine runs (WAL) */
	usleep(200000);
	CHECK(count(path, "SELECT count(*) FROM host_lock WHERE host='rutracker.org' AND id='split2'") == 1);
	orch_report(p, "temp.com", s, true, 1011);
	orch_store_snapshot(p, 1012);
	orch_host_reset(p, "temp.com");
	orch_store_forget(p, "temp.com");
	orch_run_counters rc = { 5, 4, 1, 1, 0, 0 };
	orch_store_close(&rc, 1020);
	orch_pool_destroy(p);

	CHECK(count(path, "SELECT count(*) FROM strategy WHERE pool='tls'") == 4);
	CHECK(count(path, "SELECT count(*) FROM host_stat WHERE host='temp.com'") == 0);
	CHECK(count(path, "SELECT count(*) FROM user_block WHERE host='youtube.com' AND id='pass'") == 1);
	CHECK(count(path, "SELECT locks FROM run WHERE ended=1020") == 1);
	CHECK(count(path, "SELECT CAST(ROUND(ok) AS INTEGER) FROM strategy_stat WHERE id='split2'") == 4);

	/* run 2 : a new process loads what run 1 learned */
	/* the program writes a lock of the user while the engine is stopped */
	{
		sqlite3 *d;
		CHECK(sqlite3_open(path, &d) == SQLITE_OK);
		CHECK(sqlite3_exec(d, "INSERT INTO user_lock VALUES('tls','ntc.party','fake2')", NULL, NULL, NULL) == SQLITE_OK);
		sqlite3_close(d);
	}
	CHECK(orch_store_open(path, 2000));
	p = mk();
	CHECK(orch_store_load(p));
	CHECK(orch_host_lock(p, "ntc.party") == orch_strategy_find(p, "fake2") && orch_host_pinned(p, "ntc.party"));
	CHECK(orch_host_lock(p, "rutracker.org") == s);
	/* the speed learned in run 1 is back (ms of the first answer, KB/s, sample counts) */
	{
		double ms = 0, kbs = 0; int nms = 0, nkbs = 0;
		CHECK(orch_host_speed(p, "rutracker.org", s, &ms, &nms, &kbs, &nkbs));
		CHECK(ms > 159 && ms < 161 && nms == 3 && kbs > 899 && kbs < 901 && nkbs == 2);
	}
	CHECK(orch_choose(p, "rutracker.org", 2001) == s);
	/* the machine level remembers split2 : a new site starts from it although it is experimental */
	CHECK(orch_choose(p, "new-site.org", 2002) == s);
	/* the ban is back */
	CHECK(orch_choose(p, "youtube.com", 2003) != orch_strategy_find(p, "pass"));
	double ok, fail;
	CHECK(orch_host_stat(p, "ntc.party", orch_strategy_find(p, "fake2"), 2004, &ok, &fail) && fail > 0.99);
	/* the load itself is not a change */
	orch_run_counters rc2 = { 0 };
	orch_store_close(&rc2, 2010);
	orch_pool_destroy(p);
	CHECK(count(path, "SELECT count(*) FROM run") == 2);

	/* a strategy removed from the catalog is skipped on load, not an error */
	CHECK(orch_store_open(path, 3000));
	orch_config c; orch_config_default(&c);
	p = orch_pool_create("tls", &c, 1);
	orch_strategy_add(p, "fake2", ORCH_TIER_RECOMMENDED);
	CHECK(orch_store_load(p));
	CHECK(orch_host_lock(p, "rutracker.org") == -1);
	orch_store_close(NULL, 3001);
	orch_pool_destroy(p);

	/* the false failures of 22.0.1.69 go once; older ones, other pools and the successes stay */
	{
		sqlite3 *d;
		CHECK(sqlite3_open(path, &d) == SQLITE_OK);
		CHECK(sqlite3_exec(d, "DELETE FROM meta WHERE key='false_fakes_69'; DELETE FROM host_stat;"
			"INSERT INTO host_stat(pool,host,id,ok,fail,t) VALUES('tls','new.com','fake2',2,5,1797891840),('tls','old.com','fake2',2,5,1797890640),('quic','new.com','fake2',2,5,1797891840)",
			NULL, NULL, NULL) == SQLITE_OK);
		sqlite3_close(d);
	}
	CHECK(orch_store_open(path, 4000));
	orch_store_close(NULL, 4001);
	CHECK(count(path, "SELECT fail FROM host_stat WHERE pool='tls' AND host='new.com'") == 0);
	CHECK(count(path, "SELECT ok FROM host_stat WHERE pool='tls' AND host='new.com'") == 2);
	CHECK(count(path, "SELECT fail FROM host_stat WHERE host='old.com'") == 5);
	CHECK(count(path, "SELECT fail FROM host_stat WHERE pool='quic'") == 5);
	{
		sqlite3 *d;
		CHECK(sqlite3_open(path, &d) == SQLITE_OK);
		CHECK(sqlite3_exec(d, "UPDATE host_stat SET fail=5", NULL, NULL, NULL) == SQLITE_OK);
		sqlite3_close(d);
	}
	CHECK(orch_store_open(path, 5000));
	orch_store_close(NULL, 5001);
	CHECK(count(path, "SELECT fail FROM host_stat WHERE pool='tls' AND host='new.com'") == 5);

	/* a snapshot writes only what changed : before 2026-12-24 every changed site and all strategies were written anew each
	 * 10 s, 40 MB in 35 minutes on the owner's PC */
	{
		sqlite3 *d;
		CHECK(sqlite3_open(path, &d) == SQLITE_OK);
		CHECK(sqlite3_exec(d, "DELETE FROM host_stat; DELETE FROM strategy_stat; DELETE FROM host_lock;", NULL, NULL, NULL) == SQLITE_OK);
		sqlite3_close(d);
	}
	CHECK(orch_store_open(path, 6000));
	p = mk();
	CHECK(orch_store_load(p));
	int a = orch_strategy_find(p, "fake2"), z = orch_strategy_find(p, "split1");
	orch_report(p, "many.org", a, false, 6000);
	orch_report(p, "many.org", z, false, 6001);
	orch_store_snapshot(p, 6002);
	usleep(200000);
	orch_report(p, "many.org", z, false, 6300);
	orch_store_snapshot(p, 6301);
	usleep(200000);
	CHECK(count(path, "SELECT CAST(t AS INTEGER) FROM host_stat WHERE host='many.org' AND id='fake2'") < 6100);
	CHECK(count(path, "SELECT CAST(t AS INTEGER) FROM host_stat WHERE host='many.org' AND id='split1'") == 6300);
	CHECK(count(path, "SELECT CAST(t AS INTEGER) FROM strategy_stat WHERE id='fake2'") < 6100);
	CHECK(count(path, "SELECT CAST(t AS INTEGER) FROM strategy_stat WHERE id='split1'") == 6301);
	/* a row that says nothing new is refreshed once a day */
	orch_report(p, "many.org", z, false, 6300 + 2 * 86400);
	orch_store_snapshot(p, 6301 + 2 * 86400);
	usleep(200000);
	CHECK(count(path, "SELECT count(*) FROM host_stat WHERE host='many.org' AND t>90000") == 2);
	/* unlocked : the lock leaves the file */
	for (int i = 0; i < 3; i++) orch_report(p, "locked.org", a, true, 200000 + i);
	orch_store_snapshot(p, 200010);
	usleep(200000);
	CHECK(count(path, "SELECT count(*) FROM host_lock WHERE host='locked.org' AND id='fake2'") == 1);
	CHECK(orch_host_unlock(p, "locked.org"));
	orch_store_snapshot(p, 200020);
	orch_store_close(NULL, 200030);
	CHECK(count(path, "SELECT count(*) FROM host_lock WHERE host='locked.org'") == 0);
	/* the counts read back are the counts in memory */
	CHECK(orch_store_open(path, 200040));
	orch_pool *p2 = mk();
	CHECK(orch_store_load(p2));
	for (int i = 0; i < 4; i++)
	{
		double o1 = 0, f1 = 0, o2 = 0, f2 = 0;
		orch_host_stat(p, "many.org", i, 200050, &o1, &f1);
		orch_host_stat(p2, "many.org", i, 200050, &o2, &f2);
		CHECK(o1 - o2 < 0.01 && o2 - o1 < 0.01 && f1 - f2 < 0.01 && f2 - f1 < 0.01);
	}
	orch_store_close(NULL, 200060);
	orch_pool_destroy(p); orch_pool_destroy(p2);

	unlink(path);
	char w[64]; snprintf(w, sizeof(w), "%s-wal", path); unlink(w);
	snprintf(w, sizeof(w), "%s-shm", path); unlink(w);
	printf("orch_store: %d checks, %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
