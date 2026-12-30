// winnative: the questions to Windows about the program of a connection, as a list (applist_fast.c asks them by a thread of its own
// and holds the lock). No Windows here: tests/test_ask.c runs it on the build machine.
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define ASKS 32
#define ASK_MS 10		// the engine waits so long for an answer
#define ASK_FILTER_MS 250	// where a profile depends on the program (--filter-applist): a wrong one costs more than a wait
#define ASK_CALM_MS 600000	// but once in so long: the whole network stands meanwhile, and with a busy disk many answers are slow (a user's report 2026-12-30: 25 lines about stops of 0.25 s in 40 minutes)
#define ASK_QUICK_MS 20		// Windows is quick again (GetTickCount64 has steps of 16 ms)
#define ASK_KEEP_MS 30000	// an answer nobody took is forgotten
#define ASK_RECENT_MS 300000	// a process named not longer ago hardly gave its number to another one: no long wait for it

typedef struct { uint8_t l3, l4; uint16_t sport, dport; uint8_t src[16], dst[16]; } ask_conn; // ports and addresses as in the packet

enum { ASK_FREE, ASK_ASKED, ASK_ASKING, ASK_ANSWERED };
typedef struct
{
	uint8_t state;
	bool left;		// the engine went on without the answer, the connection gets it later
	bool dead;		// nobody needs the answer any more
	ask_conn conn;
	uint32_t pid;
	uint64_t opened, at;	// at: asked, then answered
	uint64_t began;		// the thread asked Windows
	char *name;
} ask_item;

typedef struct
{
	ask_item a[ASKS];
	volatile unsigned left;	// connections that wait for their name
	volatile bool late;	// an answer did not come in time: no more waits until one comes quickly
	uint64_t slow_at;	// when Windows was slow last, 0 = never
	volatile unsigned longest;	// ms, the longest answer the engine did not wait for
	volatile unsigned gone;	// how many they were, since the journal asked last
} ask_list;

static inline void ask_conn_set(ask_conn *c, uint8_t l3, uint8_t l4, const void *src, const void *dst, uint16_t sport, uint16_t dport, size_t len)
{
	memset(c, 0, sizeof(*c));
	c->l3 = l3; c->l4 = l4; c->sport = sport; c->dport = dport;
	memcpy(c->src, src, len); memcpy(c->dst, dst, len);
}

static inline bool ask_same(const ask_conn *a, const ask_conn *b)
{
	return a->l3 == b->l3 && a->l4 == b->l4 && a->sport == b->sport && a->dport == b->dport && !memcmp(a->src, b->src, 16) && !memcmp(a->dst, b->dst, 16);
}

static inline void ask_forget(ask_list *l, int i)
{
	ask_item *q = &l->a[i];
	if (q->left) l->left--;
	q->left = false;
	if (q->state == ASK_ASKING) { q->dead = true; return; } // the thread is at it, ask_answer frees it
	free(q->name);
	memset(q, 0, sizeof(*q));
}

// -1: too many questions are open
static inline int ask_put(ask_list *l, const ask_conn *c, uint32_t pid, uint64_t opened, uint64_t now)
{
	int slot = -1;
	for (int i = 0; i < ASKS; i++)
	{
		ask_item *q = &l->a[i];
		// a connection with the same addresses and ports, begun anew: the old answer is not about it
		if (q->left && (ask_same(&q->conn, c) || (q->state == ASK_ANSWERED && now - q->at > ASK_KEEP_MS))) ask_forget(l, i);
		if (slot < 0 && q->state == ASK_FREE) slot = i;
	}
	if (slot < 0) return -1;
	ask_item *q = &l->a[slot];
	q->state = ASK_ASKED; q->conn = *c; q->pid = pid; q->opened = opened; q->at = now;
	return slot;
}

// the oldest question nobody has asked Windows yet, -1 = none
static inline int ask_next(ask_list *l, uint64_t now)
{
	int best = -1;
	for (int i = 0; i < ASKS; i++)
		if (l->a[i].state == ASK_ASKED && (best < 0 || l->a[i].at < l->a[best].at)) best = i;
	if (best >= 0) { l->a[best].state = ASK_ASKING; l->a[best].began = now; }
	return best;
}

// the list owns the name from here on. NULL = Windows knows none
static inline void ask_answer(ask_list *l, int i, char *name, uint64_t now)
{
	ask_item *q = &l->a[i];
	unsigned ms = now > q->at ? (unsigned)(now - q->at) : 0;
	if (now < q->began + ASK_QUICK_MS) l->late = false;
	if ((q->left || q->dead) && ms > l->longest) l->longest = ms;
	q->state = ASK_ANSWERED;
	q->name = name;
	q->at = now;
	if (q->dead || (q->left && !name)) ask_forget(l, i);
}

// the caller owns the name
static inline char *ask_take(ask_list *l, int i)
{
	char *name = l->a[i].name;
	l->a[i].name = NULL;
	ask_forget(l, i);
	return name;
}

// how long the engine waits for an answer. unknown: a profile depends on the program and nobody named it lately
static inline unsigned ask_limit(const ask_list *l, bool unknown, uint64_t now)
{
	return unknown && (!l->slow_at || now - l->slow_at >= ASK_CALM_MS) ? ASK_FILTER_MS : ASK_MS;
}

// Windows is slow: the next connections do not wait
static inline void ask_slow(ask_list *l, uint64_t now)
{
	l->late = true;
	l->slow_at = now;
}

// the engine goes on. wanted: the connection has no name, or an old one a profile depends on, and gets the answer later
static inline void ask_leave(ask_list *l, int i, bool wanted, uint64_t now)
{
	l->gone++;
	ask_slow(l, now);
	if (!wanted) { ask_forget(l, i); return; }
	l->a[i].left = true;
	l->left++;
}

// the answer for this connection, -1 = not there yet
static inline int ask_find(const ask_list *l, const ask_conn *c)
{
	for (int i = 0; i < ASKS; i++)
		if (l->a[i].left && l->a[i].state == ASK_ANSWERED && ask_same(&l->a[i].conn, c)) return i;
	return -1;
}

// for the journal, once an answer has come
static inline bool ask_told(ask_list *l, unsigned *ms, unsigned *n)
{
	if (!l->gone || !l->longest) return false;
	*ms = l->longest;
	*n = l->gone;
	l->longest = 0;
	l->gone = 0;
	return true;
}
