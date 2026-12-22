#include "orch_stream.h"
#include <stdlib.h>
#include <string.h>

void orch_stream_start(orch_stream *s, uint32_t seq)
{
	s->next = seq;
	s->set = true;
}

void orch_stream_free(orch_stream *s)
{
	while (s->early)
	{
		orch_early *e = s->early;
		s->early = e->next;
		free(e);
	}
	s->early_bytes = 0;
}

bool orch_stream_incomplete(const orch_stream *s)
{
	return !s->off && (s->left || s->hdr_have || s->early);
}

static void give_up(orch_stream *s)
{
	s->off = true;
	orch_stream_free(s);
}

static void parse(orch_stream *s, const uint8_t *p, size_t len)
{
	while (len && !s->off)
	{
		if (s->left)
		{
			size_t take = len < s->left ? len : s->left;
			s->left -= (uint32_t)take; p += take; len -= take;
			continue;
		}
		s->hdr[s->hdr_have++] = *p++; len--;
		if (s->hdr_have == 1 && (s->hdr[0] < 0x14 || s->hdr[0] > 0x18)) { give_up(s); return; }
		if (s->hdr_have == 5)
		{
			s->left = ((uint32_t)s->hdr[3] << 8) | s->hdr[4];
			s->hdr_have = 0;
			s->records++;
		}
	}
}

/* the part of a segment that is new, taken in order; false: it is all known already */
static bool take(orch_stream *s, uint32_t seq, const uint8_t *p, size_t len)
{
	uint32_t old = s->next - seq;
	if (old >= len) return false;
	s->next = seq + (uint32_t)len;
	parse(s, p + old, len - old);
	return true;
}

static void keep(orch_stream *s, uint32_t seq, const uint8_t *p, size_t len)
{
	orch_early **at = &s->early, *e;
	while (*at && (int32_t)((*at)->seq - seq) < 0) at = &(*at)->next;
	if (*at && (*at)->seq == seq && (*at)->len >= len) { s->resent++; return; }
	if (s->early_bytes + len > ORCH_STREAM_EARLY_MAX || !(e = malloc(sizeof(*e) + len))) { give_up(s); return; }
	if (!s->early) s->holes++;
	e->seq = seq;
	e->len = (uint32_t)len;
	memcpy(e->data, p, len);
	e->next = *at;
	*at = e;
	s->early_bytes += e->len;
}

void orch_stream_feed(orch_stream *s, uint32_t seq, const uint8_t *p, size_t len)
{
	if (s->off || !len) return;
	if (!s->set) orch_stream_start(s, seq);
	if ((int32_t)(seq - s->next) > 0) { keep(s, seq, p, len); return; }
	if (!take(s, seq, p, len)) { s->resent++; return; }
	while (!s->off && s->early && (int32_t)(s->early->seq - s->next) <= 0)
	{
		orch_early *e = s->early;
		s->early = e->next;
		s->early_bytes -= e->len;
		take(s, e->seq, e->data, e->len);
		free(e);
	}
}
