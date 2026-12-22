/* The server's answer as a chain of TLS records, read in order. A cut stream ends inside a record, a whole answer on its
 * edge. Segments that came early (one before them was lost or went another way) are kept until the missing one arrives:
 * they used to be thrown away, the chain stood where the hole had been, and a whole answer was called "cut" (users' logs
 * 2026-12-22: 1609 of 1959 such cuts below 12 KB, some on Russian sites with no bypass and on strategies with 105 successes). */
#ifndef ORCH_STREAM_H
#define ORCH_STREAM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* more than this waiting behind one hole: the chain is given up (off), nothing is said about the answer's end */
#define ORCH_STREAM_EARLY_MAX 65536
/* a segment shorter than this ends what the server had to say: with more to send it fills its packets */
#define ORCH_STREAM_SHORT 1000

typedef struct orch_early
{
	struct orch_early *next;
	uint32_t seq, len;
	uint8_t data[];
} orch_early;

typedef struct
{
	uint32_t next;       /* next expected seq */
	bool set, off;       /* off : not TLS, or the chain is lost */
	uint32_t left;       /* bytes still missing in the current record */
	uint8_t hdr[5], hdr_have;
	int records;
	int resent;          /* segments the server sent again after they had arrived */
	int holes;           /* times something came before its turn: a loss or another path */
	orch_early *early;   /* sorted by seq */
	uint32_t early_bytes;
} orch_stream;

void orch_stream_start(orch_stream *s, uint32_t seq);
void orch_stream_feed(orch_stream *s, uint32_t seq, const uint8_t *p, size_t len);
/* the answer is not whole: inside a record, or a piece before the last one is missing */
bool orch_stream_incomplete(const orch_stream *s);
/* drops the kept segments, the counters stay */
void orch_stream_free(orch_stream *s);
#endif
