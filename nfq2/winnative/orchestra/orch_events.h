/* Event channel of the native orchestrator: JSON lines from the packet thread to a file or a named pipe.
 * The packet thread only copies a line into a ring under a short lock; a writer thread does the IO.
 * When the reader is slow the ring fills and new lines are dropped and counted: packets never wait. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* path : a file (appended) or \\.\pipe\name that the gui created. NULL or "" : events are only counted */
bool orch_events_start(const char *path);
void orch_events_stop(void);
/* never blocks on IO. returns false if the line was dropped */
bool orch_events_put(const char *line);
uint64_t orch_events_dropped(void);
uint64_t orch_events_written(void);
