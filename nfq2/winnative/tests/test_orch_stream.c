/* the record chain of the server's answer over lost, early and repeated segments */
#include "../orchestra/orch_stream.h"
#include <stdio.h>
#include <string.h>

static int checks, failed;
#define CHECK(x) do { checks++; if (!(x)) { failed++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); } } while (0)

static uint8_t a[70000];

/* records of the given body size, returns the total length */
static size_t answer(int n, unsigned body)
{
	size_t at = 0;
	memset(a, 0xEE, sizeof(a));
	for (int i = 0; i < n; i++)
	{
		a[at] = 0x17; a[at + 1] = 3; a[at + 2] = 3; a[at + 3] = (uint8_t)(body >> 8); a[at + 4] = (uint8_t)body;
		at += 5 + body;
	}
	return at;
}

int main(void)
{
	const uint32_t S = 0xFFFFF000u; /* the sequence wraps on the way */
	size_t len = answer(3, 3000);
	{	/* in order */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		orch_stream_feed(&s, S, a, 1400);
		CHECK(orch_stream_incomplete(&s));
		for (size_t i = 1400; i < len; i += 1400) orch_stream_feed(&s, S + (uint32_t)i, a + i, len - i < 1400 ? len - i : 1400);
		CHECK(!orch_stream_incomplete(&s) && s.records == 3 && !s.holes && !s.resent);
	}
	{	/* the second segment lost, sent again at the end: the whole answer is whole */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		for (size_t i = 0; i < len; i += 1400)
			if (i != 1400) orch_stream_feed(&s, S + (uint32_t)i, a + i, len - i < 1400 ? len - i : 1400);
		CHECK(orch_stream_incomplete(&s) && s.early);
		orch_stream_feed(&s, S + 1400, a + 1400, 1400);
		CHECK(!orch_stream_incomplete(&s) && s.records == 3 && s.holes == 1 && !s.early && !s.early_bytes);
	}
	{	/* all backwards, with every piece twice */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		for (int k = (int)((len - 1) / 700); k >= 0; k--)
			for (int twice = 0; twice < 2; twice++)
			{
				size_t i = (size_t)k * 700;
				orch_stream_feed(&s, S + (uint32_t)i, a + i, len - i < 700 ? len - i : 700);
			}
		CHECK(!orch_stream_incomplete(&s) && s.records == 3 && !s.off && !s.early && s.resent > 0);
	}
	{	/* a repeat that brings old and new bytes together */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		orch_stream_feed(&s, S, a, 1000);
		orch_stream_feed(&s, S + 500, a + 500, len - 500);
		CHECK(!orch_stream_incomplete(&s) && s.records == 3);
	}
	{	/* the hole at a record's edge never filled: not whole, though the last record read is */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		orch_stream_feed(&s, S, a, 3005);
		CHECK(!orch_stream_incomplete(&s));
		orch_stream_feed(&s, S + 6010, a + 6010, 3005);
		CHECK(orch_stream_incomplete(&s));
		orch_stream_free(&s);
		CHECK(!s.early && s.holes == 1);
	}
	{	/* a real cut inside a record */
		orch_stream s = {0};
		orch_stream_start(&s, S);
		orch_stream_feed(&s, S, a, 4000);
		orch_stream_feed(&s, S, a, 1400);
		CHECK(orch_stream_incomplete(&s) && s.resent == 1);
	}
	{	/* not TLS, and too much behind one hole */
		orch_stream s = {0};
		orch_stream_feed(&s, 5, (const uint8_t *)"HTTP/1.1", 8);
		CHECK(s.off && !orch_stream_incomplete(&s));
		orch_stream t = {0};
		orch_stream_start(&t, 0);
		answer(4, 16384);
		for (uint32_t i = 1; i < 60 && !t.off; i++) orch_stream_feed(&t, i * 1400, a, 1400);
		CHECK(t.off && !t.early && !orch_stream_incomplete(&t));
	}
	printf("orch_stream: %d checks, %d failed\n", checks, failed);
	return failed != 0;
}
