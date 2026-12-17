/* SQLite store of the native orchestrator : what it learned survives restarts.
 * The packet thread only copies changed state into a batch (orch_store_snapshot, every few seconds);
 * a store thread owns the database and writes the batch in one transaction. WAL mode : the gui reads
 * the same file while the engine runs. The gui must not write it while the engine runs : commands
 * (reset, unlock, ban) go to the engine, the engine changes its state and the store follows. */
#pragma once
#include "orch_core.h"
#include <stdbool.h>

typedef struct {
	long chooses, successes, fails, locks, unlocks, dpi_changes;
} orch_run_counters;

bool orch_store_open(const char *path, double now);
bool orch_store_is_open(void);
/* registers the strategies of the pool in the database and loads what earlier runs learned */
bool orch_store_load(orch_pool *p);
/* packet thread : copy the changed state of the pool to the store thread. cheap, no IO */
void orch_store_snapshot(orch_pool *p, double now);
/* packet thread : a host was forgotten by a command */
void orch_store_forget(orch_pool *p, const char *host);
void orch_store_close(const orch_run_counters *rc, double now);
