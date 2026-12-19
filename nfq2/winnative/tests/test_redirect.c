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

int main(void)
{
	test_widen();
	test_rewrite();
	printf(fails ? "redirect: %d failed\n" : "redirect: all passed\n", fails);
	return fails != 0;
}
