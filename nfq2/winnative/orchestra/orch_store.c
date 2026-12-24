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
	double *gok, *gfail, gt, half_life;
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

static int strategy_index(const batch *b, const char *id)
{
	for (int i = 0; id && i < b->nstrat; i++)
		if (!strcmp(b->ids[i], id)) return i;
	return -1;
}

/* the saved number still says the same: counts lose weight with time on load, so a row nobody touched needs no writing.
 * One row a day is refreshed anyway: the program shows the numbers as they lie in the file */
#define SAME_COUNT 0.004
#define REFRESH_S 86400.0
static bool same_count(const batch *b, double saved, double saved_t, double value, double t)
{
	double f = t > saved_t && b->half_life > 0 ? exp2(-(t - saved_t) / b->half_life) : 1.0;
	return fabs(saved * f - value) <= SAME_COUNT;
}
/* a mean speed that moved by less than a tenth decides nothing */
static bool same_speed(sqlite3_stmt *st, int col, float lg, int n)
{
	int had = sqlite3_column_type(st, col + 1) == SQLITE_NULL ? 0 : sqlite3_column_int(st, col + 1);
	if (!had || !n) return had == n;
	/* the sample count matters while it is small */
	if (had != n && (had < 8 || n - had >= 16 || n < had)) return false;
	double v = sqlite3_column_double(st, col);
	return v > 0 && fabs(log2(v) - lg) < 0.14;
}

static void step(sqlite3_stmt *st) { sqlite3_step(st); sqlite3_reset(st); }

typedef struct {
	sqlite3_stmt *sg, *su, *si;            /* strategy_stat : read, update, insert */
	sqlite3_stmt *hg, *hu, *hi, *hx;       /* host_stat : read, update, insert, delete */
	sqlite3_stmt *lg, *lw, *lx, *bw;       /* host_lock : read, write, delete ; user_block : write */
} stmts;

static void bind_host_row(sqlite3_stmt *st, const hrec *r, int i)
{
	sqlite3_bind_double(st, 1, r->ok[i]);
	sqlite3_bind_double(st, 2, r->fail[i]);
	sqlite3_bind_double(st, 3, r->t);
	if (r->nlat[i]) { sqlite3_bind_double(st, 4, exp2(r->lat[i])); sqlite3_bind_int(st, 5, r->nlat[i]); }
	else { sqlite3_bind_null(st, 4); sqlite3_bind_null(st, 5); }
	if (r->nrate[i]) { sqlite3_bind_double(st, 6, exp2(r->rate[i])); sqlite3_bind_int(st, 7, r->nrate[i]); }
	else { sqlite3_bind_null(st, 6); sqlite3_bind_null(st, 7); }
}

static bool host_row_used(const hrec *r, int i)
{
	return r->ok[i] >= 1e-3 || r->fail[i] >= 1e-3 || r->nlat[i] || r->nrate[i];
}

static void write_host(stmts *q, const batch *b, const hrec *r, uint8_t *seen)
{
	int n = r->n < b->nstrat ? r->n : b->nstrat;
	/* the rows of the file are compared first : before 2026-12-24 every changed site was deleted and written anew each
	 * 10 s together with all strategies of the pool, 40 MB in 35 minutes for 0.5 MB of events (owner's PC) */
	memset(seen, 0, n ? (size_t)n : 1);
	sqlite3_bind_text(q->hg, 1, b->pool, -1, SQLITE_STATIC);
	sqlite3_bind_text(q->hg, 2, r->host, -1, SQLITE_STATIC);
	while (sqlite3_step(q->hg) == SQLITE_ROW)
	{
		sqlite3_int64 row = sqlite3_column_int64(q->hg, 0);
		int i = strategy_index(b, (const char*)sqlite3_column_text(q->hg, 1));
		if (i < 0 || i >= n || !host_row_used(r, i))
		{
			sqlite3_bind_int64(q->hx, 1, row);
			step(q->hx);
			continue;
		}
		seen[i] = 1;
		double t = sqlite3_column_double(q->hg, 4);
		if (r->t - t < REFRESH_S && t <= r->t && same_count(b, sqlite3_column_double(q->hg, 2), t, r->ok[i], r->t) &&
			same_count(b, sqlite3_column_double(q->hg, 3), t, r->fail[i], r->t) &&
			same_speed(q->hg, 5, r->lat[i], r->nlat[i]) && same_speed(q->hg, 7, r->rate[i], r->nrate[i]))
			continue;
		bind_host_row(q->hu, r, i);
		sqlite3_bind_int64(q->hu, 8, row);
		step(q->hu);
	}
	sqlite3_reset(q->hg);
	for (int i = 0; i < n; i++)
	{
		if (!seen[i] && host_row_used(r, i))
		{
			bind_host_row(q->hi, r, i);
			sqlite3_bind_text(q->hi, 8, b->pool, -1, SQLITE_STATIC);
			sqlite3_bind_text(q->hi, 9, r->host, -1, SQLITE_STATIC);
			sqlite3_bind_text(q->hi, 10, b->ids[i], -1, SQLITE_STATIC);
			step(q->hi);
		}
		if (r->banned[i])
		{
			sqlite3_bind_text(q->bw, 1, b->pool, -1, SQLITE_STATIC);
			sqlite3_bind_text(q->bw, 2, r->host, -1, SQLITE_STATIC);
			sqlite3_bind_text(q->bw, 3, b->ids[i], -1, SQLITE_STATIC);
			step(q->bw);
		}
	}
	const char *lock = r->lock >= 0 && r->lock < b->nstrat ? b->ids[r->lock] : NULL;
	sqlite3_bind_text(q->lg, 1, b->pool, -1, SQLITE_STATIC);
	sqlite3_bind_text(q->lg, 2, r->host, -1, SQLITE_STATIC);
	bool have = sqlite3_step(q->lg) == SQLITE_ROW;
	bool same = have && lock && !strcmp((const char*)sqlite3_column_text(q->lg, 0), lock) &&
		fabs(r->t - sqlite3_column_double(q->lg, 1)) < REFRESH_S;
	sqlite3_reset(q->lg);
	if (lock && !same)
	{
		sqlite3_bind_text(q->lw, 1, b->pool, -1, SQLITE_STATIC);
		sqlite3_bind_text(q->lw, 2, r->host, -1, SQLITE_STATIC);
		sqlite3_bind_text(q->lw, 3, lock, -1, SQLITE_STATIC);
		sqlite3_bind_double(q->lw, 4, r->t);
		step(q->lw);
	}
	else if (!lock && have)
	{
		sqlite3_bind_text(q->lx, 1, b->pool, -1, SQLITE_STATIC);
		sqlite3_bind_text(q->lx, 2, r->host, -1, SQLITE_STATIC);
		step(q->lx);
	}
}

static void write_strategies(stmts *q, const batch *b, uint8_t *seen)
{
	memset(seen, 0, b->nstrat ? (size_t)b->nstrat : 1);
	sqlite3_bind_text(q->sg, 1, b->pool, -1, SQLITE_STATIC);
	while (sqlite3_step(q->sg) == SQLITE_ROW)
	{
		int i = strategy_index(b, (const char*)sqlite3_column_text(q->sg, 1));
		if (i < 0) continue; /* not in the catalog now : kept as before, it may come back */
		seen[i] = 1;
		double t = sqlite3_column_double(q->sg, 4);
		if (b->gt - t < REFRESH_S && t <= b->gt && same_count(b, sqlite3_column_double(q->sg, 2), t, b->gok[i], b->gt) &&
			same_count(b, sqlite3_column_double(q->sg, 3), t, b->gfail[i], b->gt))
			continue;
		sqlite3_bind_double(q->su, 1, b->gok[i]);
		sqlite3_bind_double(q->su, 2, b->gfail[i]);
		sqlite3_bind_double(q->su, 3, b->gt);
		sqlite3_bind_int64(q->su, 4, sqlite3_column_int64(q->sg, 0));
		step(q->su);
	}
	sqlite3_reset(q->sg);
	for (int i = 0; i < b->nstrat; i++)
	{
		if (seen[i] || (b->gok[i] < 1e-3 && b->gfail[i] < 1e-3)) continue;
		sqlite3_bind_text(q->si, 1, b->pool, -1, SQLITE_STATIC);
		sqlite3_bind_text(q->si, 2, b->ids[i], -1, SQLITE_STATIC);
		sqlite3_bind_double(q->si, 3, b->gok[i]);
		sqlite3_bind_double(q->si, 4, b->gfail[i]);
		sqlite3_bind_double(q->si, 5, b->gt);
		step(q->si);
	}
}

static void write_forget(const batch *b)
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
}

/* everything that waits goes into one transaction: the pools share their pages, and one commit is one trip to the disk */
static void write_batches(const batch *first)
{
	stmts q = { 0 };
	struct { sqlite3_stmt **st; const char *sql; } all[] = {
		{ &q.sg, "SELECT rowid, id, ok, fail, t FROM strategy_stat WHERE pool=?1" },
		{ &q.su, "UPDATE strategy_stat SET ok=?1, fail=?2, t=?3 WHERE rowid=?4" },
		{ &q.si, "INSERT OR REPLACE INTO strategy_stat VALUES(?1, ?2, ?3, ?4, ?5)" },
		{ &q.hg, "SELECT rowid, id, ok, fail, t, ms, nms, kbs, nkbs FROM host_stat WHERE pool=?1 AND host=?2" },
		{ &q.hu, "UPDATE host_stat SET ok=?1, fail=?2, t=?3, ms=?4, nms=?5, kbs=?6, nkbs=?7 WHERE rowid=?8" },
		{ &q.hi, "INSERT OR REPLACE INTO host_stat(ok, fail, t, ms, nms, kbs, nkbs, pool, host, id) "
			"VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)" },
		{ &q.hx, "DELETE FROM host_stat WHERE rowid=?1" },
		{ &q.lg, "SELECT id, t FROM host_lock WHERE pool=?1 AND host=?2" },
		{ &q.lw, "INSERT OR REPLACE INTO host_lock VALUES(?1, ?2, ?3, ?4)" },
		{ &q.lx, "DELETE FROM host_lock WHERE pool=?1 AND host=?2" },
		{ &q.bw, "INSERT OR IGNORE INTO user_block VALUES(?1, ?2, ?3)" } };
	bool ready = true;
	for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
		if (sqlite3_prepare_v2(db, all[i].sql, -1, all[i].st, NULL) != SQLITE_OK)
		{
			fprintf(stderr, "orchestra store: %s\n", sqlite3_errmsg(db));
			ready = false;
		}
	exec_sql("BEGIN");
	for (const batch *b = first; b; b = b->next)
	{
		if (*b->forget) { write_forget(b); continue; }
		uint8_t *seen = ready ? malloc(b->nstrat ? (size_t)b->nstrat : 1) : NULL;
		if (!seen) continue;
		write_strategies(&q, b, seen);
		for (int h = 0; h < b->nhosts; h++) write_host(&q, b, &b->hosts[h], seen);
		free(seen);
	}
	exec_sql("COMMIT");
	for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) sqlite3_finalize(*all[i].st);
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
		qhead = qtail = NULL;
		pthread_mutex_unlock(&mtx);
		pthread_mutex_lock(&dbm);
		write_batches(b);
		pthread_mutex_unlock(&dbm);
		while (b)
		{
			batch *next = b->next;
			batch_free(b);
			b = next;
		}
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
	b->half_life = orch_pool_half_life(p);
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
