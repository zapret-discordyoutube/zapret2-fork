// host test of redirect_core.c: the filter widening and the full checksums of a rewritten packet
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "../redirect_core.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static uint32_t ip4(const char *s) { uint32_t a; inet_pton(AF_INET, s, &a); return a; }

static unsigned verify(const uint8_t *p, size_t len, size_t from, uint32_t init)
{
	uint32_t s = init;
	for (size_t i = from; i + 1 < len; i += 2) s += (uint32_t)((p[i] << 8) | p[i + 1]);
	if ((len - from) & 1) s += (uint32_t)(p[len - 1] << 8);
	while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
	return s; /* 0xFFFF when the checksum inside is right */
}

static void test_widen(void)
{
	const char *f = "!impostor\nand !loopback\nand (!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)\nand\n(\n false or\n outbound and tcp.DstPort==443)";
	uint32_t bad[1] = { ip4("66.254.114.41") }, good[1] = { ip4("66.254.114.40") };
	char out[1024];
	size_t n = wn_redirect_widen(f, bad, good, 1, out, sizeof(out));
	CHECK(n == strlen(out), "length returned");
	CHECK(strstr(out, "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0 or ip.DstAddr==66.254.114.41 or ip.SrcAddr==66.254.114.40)") != NULL, "clause widened");
	CHECK(strstr(out, "outbound and tcp.DstPort==443)") != NULL, "rest kept");
	CHECK(!strncmp(out, f, strstr(f, "(!tcp") - f), "head kept");
	CHECK(wn_redirect_widen("!impostor and (tcp)", bad, good, 1, out, sizeof(out)) == 0, "no clause: unchanged");
	CHECK(wn_redirect_widen(f, bad, good, 1, out, 40) == 0, "too small: unchanged");
	CHECK(wn_redirect_widen(f, bad, good, 0, out, sizeof(out)) == 0, "no pairs: unchanged");
}

static void test_rewrite(void)
{
	/* a bare ACK with garbage checksums, as offload leaves them */
	uint8_t p[40] = { 0x45, 0, 0, 40, 0x12, 0x34, 0x40, 0, 128, 6, 0xDE, 0xAD, 192, 168, 1, 2, 66, 254, 114, 41,
		0x54, 0x21, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x10, 0xFF, 0xFF, 0xBE, 0xEF, 0, 0 };
	wn_redirect_rewrite(p, sizeof(p), 16, ip4("66.254.114.40"));
	CHECK(p[19] == 40, "destination rewritten");
	CHECK(verify(p, 20, 0, 0) == 0xFFFF, "ip checksum valid");
	uint32_t ph = ((192 << 8) | 168) + ((1 << 8) | 2) + ((66 << 8) | 254) + ((114 << 8) | 40) + 6 + 20;
	CHECK(verify(p, 40, 20, ph) == 0xFFFF, "tcp checksum valid");
	/* udp: a packet with a checksum gets a valid one, one without keeps zero */
	uint8_t u[30] = { 0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 66, 254, 114, 40, 192, 168, 1, 2,
		0x01, 0xBB, 0xC0, 0x01, 0, 10, 0x12, 0x34, 'h', 'i' };
	wn_redirect_rewrite(u, sizeof(u), 12, ip4("66.254.114.41"));
	uint32_t uph = ((66 << 8) | 254) + ((114 << 8) | 41) + ((192 << 8) | 168) + ((1 << 8) | 2) + 17 + 10;
	CHECK(verify(u, 30, 20, uph) == 0xFFFF, "udp checksum valid");
	u[26] = u[27] = 0;
	wn_redirect_rewrite(u, sizeof(u), 12, ip4("66.254.114.40"));
	CHECK(u[26] == 0 && u[27] == 0, "udp without checksum keeps none");
}

static void test_reset(void)
{
	/* the server's first data with a timestamp option: 66.254.114.40:443 -> 192.168.1.2:49153 */
	uint8_t p[60] = { 0x45, 0, 0, 60, 0x12, 0x34, 0x40, 0, 50, 6, 0, 0, 66, 254, 114, 40, 192, 168, 1, 2,
		0x01, 0xBB, 0xC0, 0x01, 0, 0, 0, 9, 0, 0, 2, 0xA9, 0x80, 0x18, 0xFF, 0xFF, 0xBE, 0xEF, 0, 0 };
	uint8_t r[60];
	CHECK(wn_make_reset(p, sizeof(p), 9, 185, r, sizeof(r)) == 40, "reset length");
	CHECK(r[0] == 0x45 && r[3] == 40 && !memcmp(r + 12, p + 12, 8) && !memcmp(r + 20, p + 20, 4), "reset goes the same way");
	CHECK(r[27] == 9 && r[31] == 185 && r[32] == 0x50 && r[33] == 0x14, "reset numbers and flags");
	CHECK(verify(r, 20, 0, 0) == 0xFFFF, "reset ip checksum");
	uint32_t ph = ((66 << 8) | 254) + ((114 << 8) | 40) + ((192 << 8) | 168) + ((1 << 8) | 2) + 6 + 20;
	CHECK(verify(r, 40, 20, ph) == 0xFFFF, "reset tcp checksum");
	uint8_t q[72] = { 0x60, 0, 0, 0, 0, 32, 6, 60, 0x20, 1, [23] = 1, [24] = 0xFD, [39] = 2, [40] = 1, 0xBB, 0xC0, 1 };
	CHECK(wn_make_reset(q, sizeof(q), 9, 185, r, sizeof(r)) == 60, "ipv6 reset length");
	uint32_t s6 = 6 + 20;
	for (int i = 8; i < 40; i += 2) s6 += (uint32_t)((r[i] << 8) | r[i + 1]);
	CHECK(r[5] == 20 && verify(r, 60, 40, s6) == 0xFFFF, "ipv6 reset checksum");
	CHECK(wn_make_reset(p, sizeof(p), 9, 185, r, 30) == 0, "reset: too small a buffer");
	/* the refusal of a server for a packet that goes out: 192.168.1.2 -> 66.254.114.40, 20 bytes of data after the options */
	uint8_t o[64] = { 0x45, 0, 0, 60, 0x12, 0x34, 0x40, 0, 128, 6, 0, 0, 192, 168, 1, 2, 66, 254, 114, 40,
		0xC0, 0x01, 0x01, 0xBB, 0, 0, 1, 0, 0, 0, 0, 9, 0x80, 0x18, 0xFF, 0xFF, 0, 0, 0, 0 };
	CHECK(wn_make_refusal(o, sizeof(o), r, sizeof(r)) == 40, "refusal length");
	CHECK(!memcmp(r + 12, o + 16, 4) && !memcmp(r + 16, o + 12, 4) && r[20] == 1 && r[21] == 0xBB && r[22] == 0xC0 && r[23] == 1, "refusal comes back");
	CHECK(r[27] == 9 && r[30] == 1 && r[31] == 8 && r[33] == 0x14, "refusal numbers: 256 + 8 bytes of data");
	CHECK(verify(r, 20, 0, 0) == 0xFFFF && verify(r, 40, 20, ph) == 0xFFFF, "refusal checksums");
	o[33] = 0x02; o[3] = 52;
	CHECK(wn_make_refusal(o, sizeof(o), r, sizeof(r)) == 40 && r[27] == 0 && r[30] == 1 && r[31] == 1, "refusal of a SYN");
	p[9] = 17;
	CHECK(wn_make_reset(p, sizeof(p), 9, 185, r, sizeof(r)) == 0, "reset: not tcp");
}

static void test_ask(void)
{
	/* a browser's request of 20 bytes with a timestamp: 192.168.1.2:49153 -> 66.254.114.40:443, seq 256..276 */
	uint8_t o[72] = { 0x45, 0, 0, 72, 0x12, 0x34, 0x40, 0, 128, 6, 0, 0, 192, 168, 1, 2, 66, 254, 114, 40,
		0xC0, 0x01, 0x01, 0xBB, 0, 0, 1, 0, 0, 0, 0, 9, 0x80, 0x18, 0x01, 0xFF, 0, 0, 0, 0, 1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, [71] = 'Z' };
	uint8_t r[128];
	uint32_t ph = ((192 << 8) | 168) + ((1 << 8) | 2) + ((66 << 8) | 254) + ((114 << 8) | 40) + 6 + 33;
	CHECK(wn_make_ask(o, 52, 276, 'Z', r, sizeof(r)) == 53, "ask length");
	CHECK(r[3] == 53 && r[26] == 1 && r[27] == 19 && r[31] == 9 && r[33] == 0x10 && r[52] == 'Z', "ask: the last byte once more");
	CHECK(!memcmp(r + 12, o + 12, 12) && !memcmp(r + 40, o + 40, 12), "ask: same way, same timestamp");
	CHECK(verify(r, 20, 0, 0) == 0xFFFF && verify(r, 53, 20, ph) == 0xFFFF, "ask checksums");
	CHECK(!wn_make_ask(o, 40, 276, 'Z', r, sizeof(r)) && !wn_make_ask(o, 52, 276, 'Z', r, 52), "ask: options cut, small buffer");
	uint8_t q[60] = { 0x60, 0, 0, 0, 0, 90, 6, 60, 0x20, 1, [23] = 1, [24] = 0xFD, [39] = 2, [40] = 0xC0, 1, 1, 0xBB, [52] = 0x50, 0x18 };
	CHECK(wn_make_ask(q, 60, 1000, 'q', r, sizeof(r)) == 61 && r[5] == 21, "ask ipv6");
	uint32_t s6 = 6 + 21;
	for (int i = 8; i < 40; i += 2) s6 += (uint32_t)((r[i] << 8) | r[i + 1]);
	CHECK(verify(r, 61, 40, s6) == 0xFFFF, "ask ipv6 checksum");
	/* discord.com 2026-12-25: an empty ACK, timestamps, a D-SACK of one byte */
	uint8_t a[64] = { 0x45, 0, 0, 64, 0, 0, 0x40, 0, 50, 6, 0, 0, 162, 159, 138, 232, 192, 168, 1, 2,
		0x01, 0xBB, 0xC0, 0x01, 0, 0, 0, 9, 0, 0, 1, 20, 0xB0, 0x10, 0, 9, 0, 0, 0, 0, 1, 1, 8, 10, 5, 6, 7, 8, 1, 2, 3, 4,
		1, 1, 5, 10, 0, 0, 1, 19, 0, 0, 1, 20 };
	CHECK(wn_ask_answer(a, sizeof(a)) == 20, "an answer");
	a[63] = 200; CHECK(!wn_ask_answer(a, sizeof(a)), "a loss of an upload is none"); a[63] = 20;
	a[33] = 0x11; CHECK(!wn_ask_answer(a, sizeof(a)), "FIN is none"); a[33] = 0x10;
	a[3] = 63; CHECK(!wn_ask_answer(a, sizeof(a)), "length"); a[3] = 64;
	a[55] = 40; CHECK(!wn_ask_answer(a, sizeof(a)), "a broken option"); a[55] = 10;
	a[32] = 0x80; a[3] = 52; CHECK(!wn_ask_answer(a, 52), "timestamps alone");
}

static void test_quic_no(void)
{
	uint8_t p[1300] = { 0x45, 0, 5, 20, 1, 2, 0x40, 0, 128, 17, 0, 0, 192, 168, 1, 2, 147, 45, 157, 50, 0xC0, 1, 1, 0xBB, 5, 0, 0, 0,
		0xC3, 0, 0, 0, 1, 8, 'd', 'e', 's', 't', 'c', 'i', 'd', '8', 3, 's', 'r', 'c', 0 }, r[110];
	size_t n = wn_make_quic_no(p, 1300, r, sizeof(r));
	CHECK(n == 20 + 8 + 5 + 1 + 3 + 1 + 8 + 4 && r[3] == n && r[9] == 17, "quic no v4");
	CHECK(!memcmp(r + 12, p + 16, 4) && !memcmp(r + 16, p + 12, 4) && !memcmp(r + 20, "\x01\xBB\xC0\x01", 4), "quic no: from the server");
	CHECK((r[28] & 0x80) && !r[29] && !r[30] && !r[31] && !r[32] && r[33] == 3 && !memcmp(r + 34, "src", 3) && r[37] == 8 && !memcmp(r + 38, "destcid8", 8) && r[46] == 0x1A, "quic no: ids swapped, version 0");
	CHECK(verify(r, 20, 0, 0) == 0xFFFF, "quic no ip checksum");
	uint32_t s4 = 17 + (uint32_t)(n - 20);
	for (int i = 12; i < 20; i += 2) s4 += (uint32_t)((r[i] << 8) | r[i + 1]);
	CHECK(verify(r, n, 20, s4) == 0xFFFF, "quic no udp checksum");
	CHECK(!wn_make_quic_no(p, 1300, r, 40), "small buffer");
	p[33] = 21; CHECK(!wn_make_quic_no(p, 1300, r, sizeof(r)), "a long id is none"); p[33] = 8;
	CHECK(!wn_make_quic_no(p, 40, r, sizeof(r)), "cut inside an id");
	p[28] = 0x43; CHECK(!wn_make_quic_no(p, 1300, r, sizeof(r)), "a short header is none"); p[28] = 0xC3;
	p[32] = 0; CHECK(!wn_make_quic_no(p, 1300, r, sizeof(r)), "version negotiation itself is none"); p[32] = 1;
	p[9] = 6; CHECK(!wn_make_quic_no(p, 1300, r, sizeof(r)), "TCP is none");
	uint8_t q[1300] = { 0x60, 0, 0, 0, 4, 236, 17, 60, 0x20, 1, [23] = 1, [24] = 0xFD, [39] = 2, [40] = 0xC0, 1, 1, 0xBB, 4, 236, [48] = 0xC3, 0, 0, 0, 1, 1, 'd', 0 };
	n = wn_make_quic_no(q, 1300, r, sizeof(r));
	CHECK(n == 40 + 8 + 5 + 1 + 1 + 1 + 4 && r[5] == n - 40 && r[6] == 17 && r[23] == 2 && r[24] == 0x20, "quic no v6");
	uint32_t s6 = 17 + (uint32_t)(n - 40);
	for (int i = 8; i < 40; i += 2) s6 += (uint32_t)((r[i] << 8) | r[i + 1]);
	CHECK(verify(r, n, 40, s6) == 0xFFFF, "quic no v6 checksum");
}

int main(void)
{
	test_quic_no();
	test_ask();
	test_reset();
	test_widen();
	test_rewrite();
	printf(fails ? "redirect: %d failed\n" : "redirect: all passed\n", fails);
	return fails != 0;
}
