#include <stdio.h>
#include <string.h>
#include "../winfix.h"
static int bad;
#define CHECK(x) do { if (!(x)) { bad++; printf("test_winfix.c:%d: %s\n", __LINE__, #x); } } while (0)
static size_t pkt(uint8_t *p, int v6, uint16_t cport, uint8_t flags, uint16_t win, int scale, int data)
{
	size_t hl = v6 ? 40 : 20, o = scale >= 0 ? 4 : 0, len = hl + 20 + o + (size_t)data;
	memset(p, 0, len);
	if (v6) { p[0] = 0x60; p[4] = (uint8_t)((len - 40) >> 8); p[5] = (uint8_t)(len - 40); p[6] = 6; p[8] = 0xfd; p[24] = 0x2a; p[39] = 9; }
	else { p[0] = 0x45; p[2] = (uint8_t)(len >> 8); p[3] = (uint8_t)len; p[9] = 6; p[12] = 10; p[16] = 74; p[17] = 125; p[19] = 7; }
	uint8_t *h = p + hl;
	h[0] = (uint8_t)(cport >> 8); h[1] = (uint8_t)cport; h[2] = 1; h[3] = 187; h[12] = (uint8_t)((20 + o) << 2); h[13] = flags;
	h[14] = (uint8_t)(win >> 8); h[15] = (uint8_t)win;
	if (o) { h[20] = 1; h[21] = 3; h[22] = 3; h[23] = (uint8_t)scale; }
	for (int i = 0; i < data; i++) h[20 + o + (size_t)i] = (uint8_t)(i * 7);
	return len;
}
static uint16_t win_of(const uint8_t *p, int v6) { p += (v6 ? 40 : 20) + 14; return (uint16_t)((p[0] << 8) | p[1]); }
static int sum_ok(const uint8_t *p, size_t len, int v6)
{
	size_t hl = v6 ? 40 : 20, at = v6 ? 8 : 12, n = v6 ? 32 : 8; uint32_t s = 6 + (uint32_t)(len - hl);
	for (size_t i = 0; i < n; i += 2) s += (uint32_t)((p[at + i] << 8) | p[at + i + 1]);
	for (size_t i = hl; i < len; i += 2) s += (uint32_t)((p[i] << 8) | (i + 1 < len ? p[i + 1] : 0));
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	return s == 0xFFFF;
}
int main(void)
{
	uint8_t a[2000], m[2000]; size_t n, k;
	for (int v6 = 0; v6 < 2; v6++)
	{
		uint16_t c = (uint16_t)(50000 + v6);
#define STEP(st) (k = (st) == WINFIX_MODIFIED ? k : sizeof(m), wn_winfix(a, n, m, &k, sizeof(m), st, 10))
		n = pkt(a, v6, c, 2, 64240, 8, 0); k = pkt(m, v6, c, 2, 1, 1, 0);
		CHECK(!STEP(WINFIX_MODIFIED));                       /* the strategy lowered the scale from 8 to 1 */
		n = pkt(a, v6, c, 16, 1026, -1, 0); CHECK(!STEP(WINFIX_PASSED)); /* before the request the window stays small */
		n = pkt(a, v6, c, 24, 1026, -1, 517); CHECK(!STEP(WINFIX_DROPPED)); /* the request, cut by the strategy */
		n = pkt(a, v6, c, 16, 200, -1, 0); CHECK(STEP(WINFIX_PASSED));
		CHECK(k == n && win_of(m, v6) == 200 << 7 && sum_ok(m, k, v6));
		n = pkt(a, v6, c, 16, 1026, -1, 0); CHECK(STEP(WINFIX_PASSED) && win_of(m, v6) == 0xFFFF);
		n = pkt(a, v6, c, 24, 300, -1, 33); CHECK(STEP(WINFIX_PASSED) && win_of(m, v6) == 300 << 7 && sum_ok(m, k, v6));
		n = pkt(a, v6, c, 16, 300, -1, 0); k = pkt(m, v6, c, 16, 9000, -1, 0); CHECK(!STEP(WINFIX_MODIFIED)); /* wssize_fixer does it itself */
		n = pkt(a, v6, c, 16, 0, -1, 0); CHECK(!STEP(WINFIX_PASSED));    /* a closed window stays closed */
		n = pkt(a, v6, c + 100, 16, 300, -1, 0); CHECK(!STEP(WINFIX_PASSED)); /* another connection */
		n = pkt(a, v6, c, 2, 64240, 8, 0); CHECK(!STEP(WINFIX_PASSED));   /* the port again, without wssize */
		n = pkt(a, v6, c, 24, 300, -1, 5); CHECK(!STEP(WINFIX_PASSED));
		n = pkt(a, v6, c, 16, 300, -1, 0); CHECK(!STEP(WINFIX_PASSED));
	}
	for (int i = 0; i < 5000; i++) { n = pkt(a, 0, (uint16_t)i, 2, 64240, 8, 0); k = pkt(m, 0, (uint16_t)i, 2, 1, 1, 0); wn_winfix(a, n, m, &k, sizeof(m), WINFIX_MODIFIED, i); }
	for (size_t cut = 0; cut < 60; cut++) { k = sizeof(m); wn_winfix(a, cut, m, &k, sizeof(m), WINFIX_PASSED, 1); }
	char out[2000];
	const char *f = "!impostor and (!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0) and (outbound)";
	CHECK(wn_winfix_widen(f, out, sizeof(out)) == strlen(out) && strstr(out, "PayloadLength>0 or (outbound and tcp.DstPort==443") && strstr(out, "))) and (outbound)"));
	CHECK(!wn_winfix_widen("tcp", out, sizeof(out)) && !wn_winfix_widen(f, out, 50));
	printf("winfix: %s\n", bad ? "FAILED" : "ok");
	return bad != 0;
}
