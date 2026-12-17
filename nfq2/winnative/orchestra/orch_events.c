/* Event channel of the native orchestrator. See orch_events.h */
#include "orch_events.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING_LINES 4096
#define LINE_MAX_LEN 512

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
		memcpy(line, ring[tail % RING_LINES], LINE_MAX_LEN);
		tail++;
		pthread_mutex_unlock(&mtx);
		/* IO outside the lock. a pipe that is not opened yet or broken is retried on the next line */
		if (!out && *out_path) out = fopen(out_path, "ab");
		if (out)
		{
			if (fputs(line, out) < 0 || fputc('\n', out) < 0 || fflush(out))
			{
				fclose(out);
				out = NULL;
			}
			else
				written++;
		}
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
