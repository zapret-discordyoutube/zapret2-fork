/* SQLite store of the native orchestrator. See orch_store.h */
#include "orch_store.h"
#include "sqlite3.h"
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	char host[ORCH_HOST_MAX];
	int lock, n;
	float *ok, *fail;
	uint8_t *banned;
	float *lat, *rate;          /* speed here, log2 of ms / KB/s, with sample counts (orch_report_speed) */
	uint8_t *nlat, *nrate;
	double t;
} hrec;

typedef struct batch {
	char pool[32];
	int nstrat;
	char (*ids)[ORCH_ID_MAX];
	double *gok, *gfail, gt;
	hrec *hosts;
	int nhosts, caphosts;
	char forget[ORCH_HOST_MAX];   /* forget request : only this field is used */
	struct batch *next;
} batch;

static sqlite3 *db;
static pthread_t th;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static batch *qhead, *qtail;
static bool running, stopping;
static sqlite3_int64 run_id;
/* one connection, two users (the store thread writes batches, the engine thread loads a pool once) :
   transactions of the two must not interleave */
static pthread_mutex_t dbm = PTHREAD_MUTEX_INITIALIZER;

static const char *schema =
	"PRAGMA journal_mode=WAL;"
	"PRAGMA synchronous=NORMAL;"
	"CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);"
	"CREATE TABLE IF NOT EXISTS strategy(pool TEXT, id TEXT, tier INTEGER, PRIMARY KEY(pool, id));"
	"CREATE TABLE IF NOT EXISTS strategy_stat(pool TEXT, id TEXT, ok REAL, fail REAL, t REAL, PRIMARY KEY(pool, id));"
	"CREATE TABLE IF NOT EXISTS host_stat(pool TEXT, host TEXT, id TEXT, ok REAL, fail REAL, t REAL, PRIMARY KEY(pool, host, id));"
	"CREATE TABLE IF NOT EXISTS host_lock(pool TEXT, host TEXT, id TEXT, t REAL, PRIMARY KEY(pool, host));"
	"CREATE TABLE IF NOT EXISTS user_block(pool TEXT, host TEXT, id TEXT, PRIMARY KEY(pool, host, id));"
	"CREATE TABLE IF NOT EXISTS user_lock(pool TEXT, host TEXT, id TEXT, PRIMARY KEY(pool, host));"
	"CREATE TABLE IF NOT EXISTS run(id INTEGER PRIMARY KEY, started REAL, ended REAL, chooses INTEGER, successes INTEGER,"
	" fails INTEGER, locks INTEGER, unlocks INTEGER, dpi_changes INTEGER);"
	"INSERT OR IGNORE INTO meta VALUES('schema_version', '1');";
/* speed of a strategy on a site (2026-12-19): added to existing databases, an error means the columns are there */
static const char *speed_columns[] = {
	"ALTER TABLE host_stat ADD COLUMN ms REAL", "ALTER TABLE host_stat ADD COLUMN nms INTEGER",
	"ALTER TABLE host_stat ADD COLUMN kbs REAL", "ALTER TABLE host_stat ADD COLUMN nkbs INTEGER" };

/* once per database: 22.0.1.69 (published 2026-12-22 01:15 MSK) reset good connections whose TLS hello takes two packets and
 * counted a failure of the strategy each time (orch_ack_extra). What failed on TLS sites since then proves nothing:
 * the failures are dropped, the successes stay */
static const char *fix_false_fakes =
	"UPDATE host_stat SET fail=0 WHERE pool='tls' AND t>=1797891240 AND NOT EXISTS(SELECT 1 FROM meta WHERE key='false_fakes_69');"
	"UPDATE strategy_stat SET fail=MIN(fail, ok) WHERE pool='tls' AND t>=1797891240 AND NOT EXISTS(SELECT 1 FROM meta WHERE key='false_fakes_69');"
	"INSERT OR IGNORE INTO meta VALUES('false_fakes_69', '1');";

static void batch_free(batch *b)
{
	if (!b) return;
	for (int i = 0; i < b->nhosts; i++)
	{
		hrec *r = &b->hosts[i];
		free(r->ok); free(r->fail); free(r->banned); free(r->lat); free(r->rate); free(r->nlat); free(r->nrate);
	}
	free(b->hosts); free(b->ids); free(b->gok); free(b->gfail); free(b);
}

static bool exec_sql(const char *sql)
{
	char *err = NULL;
	if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK)
	{
		fprintf(stderr, "orchestra store: %s\n", err ? err : "error");
		sqlite3_free(err);
		return false;
	}
	return true;
}

static void write_batch(batch *b)
{
	sqlite3_stmt *ss = NULL, *hs = NULL, *hd = NULL, *ls = NULL, *ld = NULL, *bs = NULL;
	exec_sql("BEGIN");
	if (*b->forget)
	{
		const char *q[] = { "DELETE FROM host_stat WHERE pool=?1 AND host=?2", "DELETE FROM host_lock WHERE pool=?1 AND host=?2",
			"DELETE FROM user_block WHERE pool=?1 AND host=?2" };
		for (int i = 0; i < 3; i++)
		{
			sqlite3_stmt *st;
			if (sqlite3_prepare_v2(db, q[i], -1, &st, NULL) == SQLITE_OK)
			{
				sqlite3_bind_text(st, 1, b->pool, -1, SQLITE_STATIC);
				sqlite3_bind_text(st, 2, b->forget, -1, SQLITE_STATIC);
				sqlite3_step(st);
				sqlite3_finalize(st);
			}
		}
		exec_sql("COMMIT");
		return;
	}
	sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO strategy_stat VALUES(?1, ?2, ?3, ?4, ?5)", -1, &ss, NULL);
	sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO host_stat(pool, host, id, ok, fail, t, ms, nms, kbs, nkbs) "
		"VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)", -1, &hs, NULL);
	/* a host's rows : cleared once, then only the strategies tried there are written
	 * (before : one statement for every strategy of the pool, ~50, per changed host) */
	sqlite3_prepare_v2(db, "DELETE FROM host_stat WHERE pool=?1 AND host=?2", -1, &hd, NULL);
	sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO host_lock VALUES(?1, ?2, ?3, ?4)", -1, &ls, NULL);
	sqlite3_prepare_v2(db, "DELETE FROM host_lock WHERE pool=?1 AND host=?2", -1, &ld, NULL);
	sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO user_block VALUES(?1, ?2, ?3)", -1, &bs, NULL);
	for (int i = 0; ss && i < b->nstrat; i++)
	{
		if (b->gok[i] < 1e-3 && b->gfail[i] < 1e-3) continue;
		sqlite3_bind_text(ss, 1, b->pool, -1, SQLITE_STATIC);
		sqlite3_bind_text(ss, 2, b->ids[i], -1, SQLITE_STATIC);
		sqlite3_bind_double(ss, 3, b->gok[i]);
		sqlite3_bind_double(ss, 4, b->gfail[i]);
		sqlite3_bind_double(ss, 5, b->gt);
		sqlite3_step(ss); sqlite3_reset(ss);
	}
	for (int h = 0; h < b->nhosts; h++)
	{
		hrec *r = &b->hosts[h];
		if (hd)
		{
			sqlite3_bind_text(hd, 1, b->pool, -1, SQLITE_STATIC);
			sqlite3_bind_text(hd, 2, r->host, -1, SQLITE_STATIC);
			sqlite3_step(hd); sqlite3_reset(hd);
		}
		for (int i = 0; i < r->n && i < b->nstrat; i++)
		{
			if (hs && (r->ok[i] >= 1e-3 || r->fail[i] >= 1e-3 || r->nlat[i] || r->nrate[i]))
			{
				sqlite3_bind_text(hs, 1, b->pool, -1, SQLITE_STATIC);
				sqlite3_bind_text(hs, 2, r->host, -1, SQLITE_STATIC);
				sqlite3_bind_text(hs, 3, b->ids[i], -1, SQLITE_STATIC);
				sqlite3_bind_double(hs, 4, r->ok[i]);
				sqlite3_bind_double(hs, 5, r->fail[i]);
				sqlite3_bind_double(hs, 6, r->t);
				if (r->nlat[i]) { sqlite3_bind_double(hs, 7, exp2(r->lat[i])); sqlite3_bind_int(hs, 8, r->nlat[i]); }
				else { sqlite3_bind_null(hs, 7); sqlite3_bind_null(hs, 8); }
				if (r->nrate[i]) { sqlite3_bind_double(hs, 9, exp2(r->rate[i])); sqlite3_bind_int(hs, 10, r->nrate[i]); }
				else { sqlite3_bind_null(hs, 9); sqlite3_bind_null(hs, 10); }
				sqlite3_step(hs); sqlite3_reset(hs);
			}
			if (r->banned[i] && bs)
			{
				sqlite3_bind_text(bs, 1, b->pool, -1, SQLITE_STATIC);
				sqlite3_bind_text(bs, 2, r->host, -1, SQLITE_STATIC);
				sqlite3_bind_text(bs, 3, b->ids[i], -1, SQLITE_STATIC);
				sqlite3_step(bs); sqlite3_reset(bs);
			}
		}
		sqlite3_stmt *st = (r->lock >= 0 && r->lock < b->nstrat) ? ls : ld;
		if (st)
		{
			sqlite3_bind_text(st, 1, b->pool, -1, SQLITE_STATIC);
			sqlite3_bind_text(st, 2, r->host, -1, SQLITE_STATIC);
			if (st == ls)
			{
				sqlite3_bind_text(st, 3, b->ids[r->lock], -1, SQLITE_STATIC);
				sqlite3_bind_double(st, 4, r->t);
			}
			sqlite3_step(st); sqlite3_reset(st);
		}
	}
	sqlite3_finalize(ss); sqlite3_finalize(hs); sqlite3_finalize(hd);
	sqlite3_finalize(ls); sqlite3_finalize(ld); sqlite3_finalize(bs);
	exec_sql("COMMIT");
}

static void *store_main(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&mtx);
	for (;;)
	{
		while (!qhead && !stopping) pthread_cond_wait(&cond, &mtx);
		if (!qhead && stopping) break;
		batch *b = qhead;
		qhead = b->next;
		if (!qhead) qtail = NULL;
		pthread_mutex_unlock(&mtx);
		pthread_mutex_lock(&dbm);
		write_batch(b);
		pthread_mutex_unlock(&dbm);
		batch_free(b);
		pthread_mutex_lock(&mtx);
	}
	pthread_mutex_unlock(&mtx);
	return NULL;
}

static void enqueue(batch *b)
{
	pthread_mutex_lock(&mtx);
	b->next = NULL;
	if (qtail) qtail->next = b; else qhead = b;
	qtail = b;
	pthread_cond_signal(&cond);
	pthread_mutex_unlock(&mtx);
}

bool orch_store_is_open(void) { return db != NULL; }

bool orch_store_open(const char *path, double now)
{
	if (db) return true;
	if (!path || !*path) return false;
	if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, NULL) != SQLITE_OK)
	{
		fprintf(stderr, "orchestra store: cannot open '%s': %s\n", path, db ? sqlite3_errmsg(db) : "no memory");
		sqlite3_close(db);
		db = NULL;
		return false;
	}
	sqlite3_busy_timeout(db, 5000);
	if (!exec_sql(schema)) { sqlite3_close(db); db = NULL; return false; }
	for (size_t i = 0; i < sizeof(speed_columns) / sizeof(speed_columns[0]); i++)
		sqlite3_exec(db, speed_columns[i], NULL, NULL, NULL); /* already there: an error, nothing to do */
	exec_sql(fix_false_fakes);
	sqlite3_stmt *st;
	if (sqlite3_prepare_v2(db, "INSERT INTO run(started) VALUES(?1)", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_double(st, 1, now);
		sqlite3_step(st);
		sqlite3_finalize(st);
		run_id = sqlite3_last_insert_rowid(db);
	}
	stopping = false;
	if (pthread_create(&th, NULL, store_main, NULL)) { sqlite3_close(db); db = NULL; return false; }
	running = true;
	return true;
}

bool orch_store_load(orch_pool *p)
{
	if (!db) return false;
	const char *key = orch_pool_key(p);
	sqlite3_stmt *st;
	int n = orch_strategy_count(p);
	pthread_mutex_lock(&dbm);
	exec_sql("BEGIN");
	if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO strategy VALUES(?1, ?2, 0)", -1, &st, NULL) == SQLITE_OK)
	{
		for (int i = 0; i < n; i++)
		{
			sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
			sqlite3_bind_text(st, 2, orch_strategy_id(p, i), -1, SQLITE_STATIC);
			sqlite3_step(st); sqlite3_reset(st);
		}
		sqlite3_finalize(st);
	}
	exec_sql("COMMIT");
	if (sqlite3_prepare_v2(db, "SELECT id, ok, fail, t FROM strategy_stat WHERE pool=?1", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW)
			orch_load_pool_stat(p, orch_strategy_find(p, (const char*)sqlite3_column_text(st, 0)),
				sqlite3_column_double(st, 1), sqlite3_column_double(st, 2), sqlite3_column_double(st, 3));
		sqlite3_finalize(st);
	}
	if (sqlite3_prepare_v2(db, "SELECT host, id, ok, fail, t, ms, nms, kbs, nkbs FROM host_stat WHERE pool=?1", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW)
		{
			const char *host = (const char*)sqlite3_column_text(st, 0);
			int idx = orch_strategy_find(p, (const char*)sqlite3_column_text(st, 1));
			orch_load_host_stat(p, host, idx, sqlite3_column_double(st, 2), sqlite3_column_double(st, 3), sqlite3_column_double(st, 4));
			if (sqlite3_column_type(st, 6) != SQLITE_NULL || sqlite3_column_type(st, 8) != SQLITE_NULL)
				orch_load_host_speed(p, host, idx, sqlite3_column_double(st, 5), sqlite3_column_int(st, 6),
					sqlite3_column_double(st, 7), sqlite3_column_int(st, 8));
		}
		sqlite3_finalize(st);
	}
	if (sqlite3_prepare_v2(db, "SELECT host, id FROM user_block WHERE pool=?1", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW)
			orch_host_ban(p, (const char*)sqlite3_column_text(st, 0), orch_strategy_find(p, (const char*)sqlite3_column_text(st, 1)));
		sqlite3_finalize(st);
	}
	if (sqlite3_prepare_v2(db, "SELECT host, id FROM host_lock WHERE pool=?1", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW)
			orch_load_lock(p, (const char*)sqlite3_column_text(st, 0), orch_strategy_find(p, (const char*)sqlite3_column_text(st, 1)));
		sqlite3_finalize(st);
	}
	/* locks of the user, written by the program while the engine is stopped. they win over learned locks and bans */
	if (sqlite3_prepare_v2(db, "SELECT host, id FROM user_lock WHERE pool=?1", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW)
			orch_load_user_lock(p, (const char*)sqlite3_column_text(st, 0), orch_strategy_find(p, (const char*)sqlite3_column_text(st, 1)));
		sqlite3_finalize(st);
	}
	pthread_mutex_unlock(&dbm);
	/* loading is not a change : nothing to write back */
	orch_clear_dirty(p);
	return true;
}

typedef struct { batch *b; bool fail; } snapctx;
static void snap_host(void *ud, const char *host, int lock, const float *ok, const float *fail, int n, double t, const uint8_t *banned,
	const orch_speed_view *sv)
{
	snapctx *c = ud;
	batch *b = c->b;
	if (c->fail) return;
	if (b->nhosts == b->caphosts)
	{
		int cap = b->caphosts ? b->caphosts * 2 : 16;
		hrec *h = realloc(b->hosts, cap * sizeof(hrec));
		if (!h) { c->fail = true; return; }
		b->hosts = h; b->caphosts = cap;
	}
	hrec *r = &b->hosts[b->nhosts];
	memset(r, 0, sizeof(*r));
	snprintf(r->host, sizeof(r->host), "%s", host);
	r->lock = lock; r->n = n; r->t = t;
	size_t m = n ? (size_t)n : 1;
	r->ok = malloc(m * sizeof(float)); r->fail = malloc(m * sizeof(float)); r->banned = malloc(m);
	r->lat = calloc(m, sizeof(float)); r->rate = calloc(m, sizeof(float)); r->nlat = calloc(m, 1); r->nrate = calloc(m, 1);
	if (!r->ok || !r->fail || !r->banned || !r->lat || !r->rate || !r->nlat || !r->nrate)
	{
		free(r->ok); free(r->fail); free(r->banned); free(r->lat); free(r->rate); free(r->nlat); free(r->nrate);
		c->fail = true;
		return;
	}
	memcpy(r->ok, ok, n * sizeof(float)); memcpy(r->fail, fail, n * sizeof(float)); memcpy(r->banned, banned, n);
	if (sv)
	{
		memcpy(r->lat, sv->lat, n * sizeof(float)); memcpy(r->rate, sv->rate, n * sizeof(float));
		memcpy(r->nlat, sv->nlat, n); memcpy(r->nrate, sv->nrate, n);
	}
	b->nhosts++;
}

void orch_store_snapshot(orch_pool *p, double now)
{
	if (!db || !running) return;
	if (!orch_pool_take_changed(p)) return; /* nothing new since the last snapshot : no write at all */
	int n = orch_strategy_count(p);
	batch *b = calloc(1, sizeof(*b));
	if (!b) return;
	snprintf(b->pool, sizeof(b->pool), "%s", orch_pool_key(p));
	b->nstrat = n;
	b->ids = malloc((n ? n : 1) * sizeof(*b->ids));
	b->gok = malloc((n ? n : 1) * sizeof(double));
	b->gfail = malloc((n ? n : 1) * sizeof(double));
	if (!b->ids || !b->gok || !b->gfail) { batch_free(b); return; }
	b->gt = now;
	for (int i = 0; i < n; i++)
	{
		snprintf(b->ids[i], ORCH_ID_MAX, "%s", orch_strategy_id(p, i));
		orch_pool_stat(p, i, now, &b->gok[i], &b->gfail[i]);
	}
	snapctx c = { b, false };
	orch_visit_dirty(p, snap_host, &c);
	enqueue(b);
}

void orch_store_forget(orch_pool *p, const char *host)
{
	if (!db || !running || !host) return;
	batch *b = calloc(1, sizeof(*b));
	if (!b) return;
	snprintf(b->pool, sizeof(b->pool), "%s", orch_pool_key(p));
	snprintf(b->forget, sizeof(b->forget), "%s", host);
	enqueue(b);
}

void orch_store_close(const orch_run_counters *rc, double now)
{
	if (!db) return;
	if (running)
	{
		pthread_mutex_lock(&mtx);
		stopping = true;
		pthread_cond_signal(&cond);
		pthread_mutex_unlock(&mtx);
		pthread_join(th, NULL);
		running = false;
	}
	sqlite3_stmt *st;
	if (run_id && sqlite3_prepare_v2(db, "UPDATE run SET ended=?1, chooses=?2, successes=?3, fails=?4, locks=?5, unlocks=?6, dpi_changes=?7 WHERE id=?8", -1, &st, NULL) == SQLITE_OK)
	{
		sqlite3_bind_double(st, 1, now);
		sqlite3_bind_int64(st, 2, rc ? rc->chooses : 0);
		sqlite3_bind_int64(st, 3, rc ? rc->successes : 0);
		sqlite3_bind_int64(st, 4, rc ? rc->fails : 0);
		sqlite3_bind_int64(st, 5, rc ? rc->locks : 0);
		sqlite3_bind_int64(st, 6, rc ? rc->unlocks : 0);
		sqlite3_bind_int64(st, 7, rc ? rc->dpi_changes : 0);
		sqlite3_bind_int64(st, 8, run_id);
		sqlite3_step(st);
		sqlite3_finalize(st);
	}
	sqlite3_close(db);
	db = NULL;
	run_id = 0;
}
