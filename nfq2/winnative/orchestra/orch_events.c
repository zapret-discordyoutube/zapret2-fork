/* Event channel of the native orchestrator. See orch_events.h */
#include "orch_events.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* lines are written in batches every FLUSH_MS, so a short ring is enough (was 4096 x 512 B = 2 MB) */
#define RING_LINES 1024
#define FLUSH_MS 250
/* an event line is built up to 1000 bytes (orch_engine.c on_event: sni, loc, from, app): a shorter slot cut it into
 * invalid JSON and the program lost the event */
#define LINE_MAX_LEN 1200

static char ring[RING_LINES][LINE_MAX_LEN];
static unsigned head, tail;   /* head : next to write by the producer, tail : next to read */
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_t writer;
static bool running, stopping;
static FILE *out;
static uint64_t dropped, written;
static char out_path[1024];

static void *writer_main(void *arg)
{
	(void)arg;
	char line[LINE_MAX_LEN];
	pthread_mutex_lock(&mtx);
	for (;;)
	{
		while (head == tail && !stopping) pthread_cond_wait(&cond, &mtx);
		if (head == tail && stopping) break;
		/* everything waiting goes out in one batch with one flush (was a flush per line) */
		if (!out && *out_path) { pthread_mutex_unlock(&mtx); out = fopen(out_path, "ab"); pthread_mutex_lock(&mtx); }
		bool failed = false;
		while (head != tail)
		{
			memcpy(line, ring[tail % RING_LINES], LINE_MAX_LEN);
			tail++;
			pthread_mutex_unlock(&mtx);
			if (out && !failed && (fputs(line, out) < 0 || fputc('\n', out) < 0)) failed = true;
			else if (out && !failed) written++;
			pthread_mutex_lock(&mtx);
		}
		pthread_mutex_unlock(&mtx);
		if (out && (failed || fflush(out))) { fclose(out); out = NULL; } /* reopened on the next batch */
		if (!stopping) usleep(FLUSH_MS * 1000);
		pthread_mutex_lock(&mtx);
	}
	pthread_mutex_unlock(&mtx);
	return NULL;
}

bool orch_events_start(const char *path)
{
	if (running) return true;
	snprintf(out_path, sizeof(out_path), "%s", path ? path : "");
	head = tail = 0;
	dropped = written = 0;
	stopping = false;
	if (pthread_create(&writer, NULL, writer_main, NULL)) return false;
	running = true;
	return true;
}

void orch_events_stop(void)
{
	if (!running) return;
	pthread_mutex_lock(&mtx);
	stopping = true;
	pthread_cond_signal(&cond);
	pthread_mutex_unlock(&mtx);
	pthread_join(writer, NULL);
	running = false;
	if (out) { fclose(out); out = NULL; }
}

bool orch_events_put(const char *line)
{
	bool ok = false;
	pthread_mutex_lock(&mtx);
	if (running && head - tail < RING_LINES)
	{
		snprintf(ring[head % RING_LINES], LINE_MAX_LEN, "%s", line);
		head++;
		ok = true;
		pthread_cond_signal(&cond);
	}
	else
		dropped++;
	pthread_mutex_unlock(&mtx);
	return ok;
}

uint64_t orch_events_dropped(void) { return dropped; }
uint64_t orch_events_written(void) { return written; }
