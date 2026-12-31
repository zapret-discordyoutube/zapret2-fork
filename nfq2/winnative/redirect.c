// winnative: a closed server address is replaced by a working one of the same operator, for every site on it.
//
// The provider sometimes closes one address of a site (pornhub 66.254.114.41, 2026-12-19) while a neighbour of the
// same operator serves the same sites (66.254.114.40). The program can write the working address into hosts only for
// names it knows, and a browser that asks DNS itself (DoH) never tells it rt.pornhub.org. So the engine rewrites the
// address itself: the browser connects to the closed address, the packet leaves for the working one, and the answers
// come back under the closed address. The pairs come from the program in WN_REDIRECT ("closed>working;…", IPv4),
// and its config adds a WinDivert filter part that captures both addresses whole.
//
// The bare ACKs of the browser must reach the engine too, or they leave for the closed address and the working
// server stalls after its first window: wn_redirect_filter widens the WinDivert filter for these addresses only
// (redirect_core.c), called from the windivert_init wrap in applist_fast.c.
//
// Linked with -Wl,--wrap=dpi_desync_packet (build.sh, winws2 only): upstream files are not edited.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>

#include "windivert/windivert.h"
#include "redirect_core.h"
#include "winfix.h"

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

static uint8_t redirect_packet(uint32_t fwmark, const char *ifin, const char *ifout, const uint8_t *data_pkt, size_t len_pkt, uint8_t *mod_pkt, size_t *len_mod_pkt)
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
				wn_redirect_rewrite(tmp, len_pkt, 16, pairs[k].good);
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
	if (*len_mod_pkt >= 20 && (mod_pkt[0] >> 4) == 4) wn_redirect_rewrite(mod_pkt, *len_mod_pkt, 12, flows[f].bad);
	return (uint8_t)((v & ~V_MASK) | V_MODIFY);
}

/* a connection the strategy broke for good (a fake reached the server, orch_engine.c fake_reached): the browser gets a
 * reset at once instead of resending its hello for ~20 s. It goes in as an incoming packet of the server, under the
 * address the browser knows; the browser opens the page anew and another strategy takes the connection */
extern bool wn_rst_want;
extern uint32_t wn_rst_seq, wn_rst_ack;
bool windivert_send(const uint8_t *packet, size_t len, const WINDIVERT_ADDRESS *wa);

void orch_voice_hook(const uint8_t *pkt, size_t len, bool out);
void wn_heat_packet(const uint8_t *p, size_t len, bool out); /* exempt.c */
void orch_call_end(void);
extern bool orch_touched;                  /* a function of a strategy ran for this packet (orch_engine.c) */
extern uint32_t orch_packets, orch_idle;   /* for the line about the load: packets, and those the engine only let through */
void orch_chat_hook(const uint8_t *pkt, size_t len, bool out);
void orch_ask_hook(const uint8_t *pkt, size_t len, size_t hl);

static void send_reset(const char *ifin, const uint8_t *pkt, size_t len)
{
	uint8_t rst[60];
	WINDIVERT_ADDRESS wa;
	size_t n = wn_make_reset(pkt, len, wn_rst_seq, wn_rst_ack, rst, sizeof(rst));
	if (!n) return;
	memset(&wa, 0, sizeof(wa));
	unsigned idx, sub;
	if (!ifin || sscanf(ifin, "%u.%u", &idx, &sub) != 2) return;
	wa.Network.IfIdx = idx;
	wa.Network.SubIfIdx = sub;
	wa.IPv6 = (rst[0] >> 4) == 6;
	wa.IPChecksum = wa.TCPChecksum = wa.UDPChecksum = 1;
	windivert_send(rst, n, &wa);
}

/* the interface of the packet under way ("" for one that comes in), and a reset for the client's side made earlier */
static const char *out_if;
bool wn_out_if(unsigned *idx, unsigned *sub)
{
	return out_if && *out_if && sscanf(out_if, "%u.%u", idx, sub) == 2;
}
static void send_made(const uint8_t *pkt, size_t len, unsigned idx, unsigned sub, bool out)
{
	WINDIVERT_ADDRESS wa;
	memset(&wa, 0, sizeof(wa));
	wa.Outbound = out;
	wa.Network.IfIdx = idx;
	wa.Network.SubIfIdx = sub;
	wa.IPv6 = (pkt[0] >> 4) == 6;
	wa.IPChecksum = wa.TCPChecksum = wa.UDPChecksum = 1;
	windivert_send(pkt, len, &wa);
}
void wn_send_in(const uint8_t *pkt, size_t len, unsigned idx, unsigned sub) { send_made(pkt, len, idx, sub, false); }
void wn_send_out(const uint8_t *pkt, size_t len, unsigned idx, unsigned sub) { send_made(pkt, len, idx, sub, true); }

/* set by the program for the orchestrator (WN_WINDOW=1); an ordinary preset does exactly what is written in it */
static bool winfix_on(void)
{
	static int on = -1;
	if (on < 0) { const char *e = getenv("WN_WINDOW"); on = e && *e == '1'; }
	return on == 1;
}

uint8_t __wrap_dpi_desync_packet(uint32_t fwmark, const char *ifin, const char *ifout, const uint8_t *data_pkt, size_t len_pkt, uint8_t *mod_pkt, size_t *len_mod_pkt)
{
	wn_rst_want = false;
	out_if = ifout;
	wn_heat_packet(data_pkt, len_pkt, ifout && *ifout);
	orch_voice_hook(data_pkt, len_pkt, ifout && *ifout);
	orch_chat_hook(data_pkt, len_pkt, ifout && *ifout);
	/* the answer to a question of the engine: not for the engine's own connection table (it counts packets), but the packets of a
	 * redirected address still have to be rewritten */
	size_t ask = ifout && *ifout ? 0 : wn_ask_answer(data_pkt, len_pkt);
	if (ask)
	{
		orch_ask_hook(data_pkt, len_pkt, ask);
		if (npairs == 0) return V_PASS;
	}
	size_t cap = *len_mod_pkt;
	orch_touched = false;
	uint8_t v = redirect_packet(fwmark, ifin, ifout, data_pkt, len_pkt, mod_pkt, len_mod_pkt);
	orch_packets++;
	if (!orch_touched) orch_idle++;
	orch_call_end();
	if (ifout && *ifout && winfix_on())
	{
		uint8_t did = v & V_MASK;
		if (wn_winfix(data_pkt, len_pkt, mod_pkt, len_mod_pkt, cap, did == V_MODIFY ? WINFIX_MODIFIED : did == V_DROP ? WINFIX_DROPPED : WINFIX_PASSED,
			(double)GetTickCount64() / 1000)) v = (uint8_t)((v & ~V_MASK) | V_MODIFY);
	}
	if (wn_rst_want)
	{
		wn_rst_want = false;
		/* a redirected flow: the rewritten copy carries the address the browser knows */
		bool mod = (v & V_MASK) == V_MODIFY;
		send_reset(ifin, mod ? mod_pkt : data_pkt, mod ? *len_mod_pkt : len_pkt);
	}
	return v;
}

const char *wn_redirect_filter(const char *filter)
{
	static char *widened, *video;
	if (filter && winfix_on())
	{
		size_t need = strlen(filter) + 512;
		free(video);
		video = (char *)malloc(need);
		if (video && wn_winfix_widen(filter, video, need))
		{
			filter = video;
			printf("window: connections opened with wssize keep their real window, bare ACKs to video networks captured\n");
			fflush(stdout);
		}
	}
	if (npairs < 0) load_pairs();
	if (!npairs || !filter) return filter;
	uint32_t bad[PAIRS_MAX], good[PAIRS_MAX];
	for (int k = 0; k < npairs; k++) { bad[k] = pairs[k].bad; good[k] = pairs[k].good; }
	size_t cap = strlen(filter) + (size_t)npairs * 64 + 1;
	free(widened);
	widened = (char *)malloc(cap);
	if (!widened) return filter;
	if (!wn_redirect_widen(filter, bad, good, npairs, widened, cap)) return filter;
	printf("redirect: %d closed address(es) rewritten to working ones, their empty tcp packets captured too\n", npairs);
	fflush(stdout);
	return widened;
}

/* an address of a redirect: its packets are rewritten, it never goes past the engine (exempt.c) */
bool wn_redirect_has(const uint8_t ip4[4])
{
	if (npairs < 0) load_pairs();
	for (int k = 0; k < npairs; k++)
		if (!memcmp(&pairs[k].bad, ip4, 4) || !memcmp(&pairs[k].good, ip4, 4)) return true;
	return false;
}

/* " or ip.SrcAddr==…" for every working address of a redirect: their answers are rewritten, never only sniffed (split.c) */
const char *wn_redirect_keep(void)
{
	static char keep[PAIRS_MAX * 32 + 1];
	if (npairs < 0) load_pairs();
	keep[0] = 0;
	size_t used = 0;
	for (int k = 0; k < npairs; k++)
	{
		const uint8_t *b = (const uint8_t *)&pairs[k].good;
		int w = snprintf(keep + used, sizeof(keep) - used, " or ip.SrcAddr==%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
		if (w < 0 || (size_t)w >= sizeof(keep) - used) break;
		used += (size_t)w;
	}
	return keep;
}
