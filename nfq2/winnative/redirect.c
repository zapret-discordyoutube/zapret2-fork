// winnative: a closed server address is replaced by a working one of the same operator, for every site on it.
//
// The provider sometimes closes one address of a site (pornhub 66.254.114.41, 2026-12-19) while a neighbour of the
// same operator serves the same sites (66.254.114.40). The program can write the working address into hosts only for
// names it knows, and a browser that asks DNS itself (DoH) never tells it rt.pornhub.org. So the engine rewrites the
// address itself: the browser connects to the closed address, the packet leaves for the working one, and the answers
// come back under the closed address. The pairs come from the program in WN_REDIRECT ("closed>working;…", IPv4),
// and its config adds a WinDivert filter part that captures both addresses whole.
//
// Linked with -Wl,--wrap=dpi_desync_packet (build.sh, winws2 only): upstream files are not edited.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

uint8_t __real_dpi_desync_packet(uint32_t fwmark, const char *ifin, const char *ifout, const uint8_t *data_pkt, size_t len_pkt, uint8_t *mod_pkt, size_t *len_mod_pkt);

#define V_PASS 0
#define V_MODIFY 1
#define V_DROP 2
#define V_MASK 3
#define PAIRS_MAX 32
#define FLOWS 512
#define FLOW_IDLE_MS 600000ULL
#define PKT_MAX 65536

static struct { uint32_t bad, good; } pairs[PAIRS_MAX];  /* network byte order */
static int npairs = -1;
static struct { uint32_t good, bad; uint16_t lport; uint8_t proto; uint64_t seen; } flows[FLOWS];
static uint8_t tmp[PKT_MAX];

static void load_pairs(void)
{
	char v[2048];
	npairs = 0;
	DWORD n = GetEnvironmentVariableA("WN_REDIRECT", v, sizeof(v));
	if (!n || n >= sizeof(v)) return;
	for (char *p = strtok(v, ";,"); p && npairs < PAIRS_MAX; p = strtok(NULL, ";,"))
	{
		unsigned a[4], b[4];
		if (sscanf(p, "%u.%u.%u.%u>%u.%u.%u.%u", &a[0], &a[1], &a[2], &a[3], &b[0], &b[1], &b[2], &b[3]) != 8) continue;
		if ((a[0] | a[1] | a[2] | a[3] | b[0] | b[1] | b[2] | b[3]) > 255) continue;
		uint8_t ab[4] = { (uint8_t)a[0], (uint8_t)a[1], (uint8_t)a[2], (uint8_t)a[3] };
		uint8_t bb[4] = { (uint8_t)b[0], (uint8_t)b[1], (uint8_t)b[2], (uint8_t)b[3] };
		memcpy(&pairs[npairs].bad, ab, 4);
		memcpy(&pairs[npairs].good, bb, 4);
		npairs++;
	}
}

/* RFC 1624: the checksum after a 32-bit field changed from old to new (all in network order) */
static void csum_fix(uint8_t *field, uint32_t old, uint32_t new_)
{
	uint16_t c = (uint16_t)((field[0] << 8) | field[1]);
	const uint8_t *o = (const uint8_t *)&old, *n = (const uint8_t *)&new_;
	uint32_t sum = (uint16_t)~c;
	sum += (uint16_t)~((o[0] << 8) | o[1]) + (uint16_t)~((o[2] << 8) | o[3]);
	sum += (uint32_t)((n[0] << 8) | n[1]) + (uint32_t)((n[2] << 8) | n[3]);
	while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
	c = (uint16_t)~sum;
	field[0] = (uint8_t)(c >> 8);
	field[1] = (uint8_t)c;
}

/* rewrite the source (at 12) or destination (at 16) address of an IPv4 packet, with the IP and L4 checksums */
static void rewrite(uint8_t *pkt, size_t len, int at, uint32_t to)
{
	size_t hl = (size_t)(pkt[0] & 0x0F) * 4;
	uint32_t from;
	memcpy(&from, pkt + at, 4);
	memcpy(pkt + at, &to, 4);
	csum_fix(pkt + 10, from, to);
	if (pkt[9] == 6 && len >= hl + 18) csum_fix(pkt + hl + 16, from, to);
	else if (pkt[9] == 17 && len >= hl + 8 && (pkt[hl + 6] | pkt[hl + 7])) csum_fix(pkt + hl + 6, from, to);
}

static int flow_find(uint8_t proto, uint16_t lport, uint32_t good)
{
	for (int i = 0; i < FLOWS; i++)
		if (flows[i].seen && flows[i].proto == proto && flows[i].lport == lport && flows[i].good == good) return i;
	return -1;
}

static void flow_put(uint8_t proto, uint16_t lport, uint32_t good, uint32_t bad, uint64_t now)
{
	int i = flow_find(proto, lport, good), oldest = 0;
	if (i < 0)
		for (i = 0; i < FLOWS; i++)
		{
			if (!flows[i].seen || now - flows[i].seen > FLOW_IDLE_MS) break;
			if (flows[i].seen < flows[oldest].seen) oldest = i;
		}
	if (i >= FLOWS) i = oldest;
	flows[i].proto = proto; flows[i].lport = lport; flows[i].good = good; flows[i].bad = bad; flows[i].seen = now;
}

uint8_t __wrap_dpi_desync_packet(uint32_t fwmark, const char *ifin, const char *ifout, const uint8_t *data_pkt, size_t len_pkt, uint8_t *mod_pkt, size_t *len_mod_pkt)
{
	if (npairs < 0) load_pairs();
	if (!npairs || len_pkt < 20 || len_pkt > PKT_MAX || (data_pkt[0] >> 4) != 4 || (data_pkt[9] != 6 && data_pkt[9] != 17))
		return __real_dpi_desync_packet(fwmark, ifin, ifout, data_pkt, len_pkt, mod_pkt, len_mod_pkt);
	size_t hl = (size_t)(data_pkt[0] & 0x0F) * 4;
	if (hl < 20 || len_pkt < hl + 4)
		return __real_dpi_desync_packet(fwmark, ifin, ifout, data_pkt, len_pkt, mod_pkt, len_mod_pkt);
	bool out = ifout && *ifout;
	uint8_t proto = data_pkt[9];
	uint32_t src, dst;
	memcpy(&src, data_pkt + 12, 4);
	memcpy(&dst, data_pkt + 16, 4);
	uint64_t now = GetTickCount64();
	if (out)
	{
		for (int k = 0; k < npairs; k++)
			if (pairs[k].bad == dst)
			{
				/* the closed address: the packet leaves for the working one, the engine sees the working one */
				memcpy(tmp, data_pkt, len_pkt);
				rewrite(tmp, len_pkt, 16, pairs[k].good);
				uint16_t lport = (uint16_t)((tmp[hl] << 8) | tmp[hl + 1]);
				flow_put(proto, lport, pairs[k].good, pairs[k].bad, now);
				size_t cap = *len_mod_pkt;
				uint8_t v = __real_dpi_desync_packet(fwmark, ifin, ifout, tmp, len_pkt, mod_pkt, len_mod_pkt);
				if ((v & V_MASK) == V_PASS)
				{
					if (len_pkt > cap) return v;
					memcpy(mod_pkt, tmp, len_pkt);
					*len_mod_pkt = len_pkt;
					return (uint8_t)((v & ~V_MASK) | V_MODIFY);
				}
				return v;
			}
		return __real_dpi_desync_packet(fwmark, ifin, ifout, data_pkt, len_pkt, mod_pkt, len_mod_pkt);
	}
	/* an answer of the working address on a rewritten flow goes back under the closed address */
	uint16_t lport = (uint16_t)((data_pkt[hl + 2] << 8) | data_pkt[hl + 3]);
	int f = flow_find(proto, lport, src);
	size_t cap = *len_mod_pkt;
	uint8_t v = __real_dpi_desync_packet(fwmark, ifin, ifout, data_pkt, len_pkt, mod_pkt, len_mod_pkt);
	if (f < 0 || (v & V_MASK) == V_DROP) return v;
	flows[f].seen = now;
	if ((v & V_MASK) == V_PASS)
	{
		if (len_pkt > cap) return v;
		memcpy(mod_pkt, data_pkt, len_pkt);
		*len_mod_pkt = len_pkt;
	}
	if (*len_mod_pkt >= 20 && (mod_pkt[0] >> 4) == 4) rewrite(mod_pkt, *len_mod_pkt, 12, flows[f].bad);
	return (uint8_t)((v & ~V_MASK) | V_MODIFY);
}
