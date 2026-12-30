// winnative: the incoming data of every download no longer waits for the engine.
//
// winws2 diverts all traffic of its ports to user space and reinjects it, one thread for all packets. The orchestrator
// needs the server's data of every connection (answers, cuts, speed) and opens --wf-tcp-in/--wf-udp-in on all ports, so
// each packet of a download went down to winws2 and back: on the owner's PC 2026-12-19 a 50 MB download ran 48-61 MB/s
// with the orchestrator and 70-96 MB/s without Zapret, winws2 spent 0.64-0.83 s of CPU per 50 MB and the download waited
// for it. WinDivert itself was not the limit (one handle with a short filter: 60-78 MB/s).
//
// Here the incoming data packets (TCP with payload and no SYN/RST/FIN, UDP except DNS answers) leave the diverting
// handle for a second handle that only sniffs: Windows delivers them at once, the engine gets copies and judges the
// connections from them as before. Nothing is reinjected for a sniffed packet. What the engine may have to change or
// drop stays diverted: SYN/RST/FIN, every outgoing packet, DNS answers (forged ones are dropped), the addresses the
// redirect rewrites.
//
// The upstream receive loop knows one handle and one overlapped read. A thread reads the sniff handle into a queue;
// RecvEx hands out a queued batch first, and while the read of the diverting handle is pending the wait wakes for either
// (WaitForSingleObject/GetOverlappedResult/CancelIoEx of the upstream are redirected here by macros in compat.h).
// Set WINWS2_NO_SPLIT=1 to turn it off.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "windivert/windivert.h"

#undef WinDivertRecvEx
#undef WaitForSingleObject
#undef GetOverlappedResult
#undef CancelIoEx

/* the incoming packets that only need to be seen, and the rest (WinDivert takes "!" before a field, not before "( )") */
#define SNIFF_PRED "(inbound and ((tcp and tcp.PayloadLength>0 and !tcp.Syn and !tcp.Rst and !tcp.Fin) or (udp and udp.SrcPort!=53)))"
#define DIVERT_PRED "(outbound or (!tcp and !udp) or (tcp and (tcp.PayloadLength==0 or tcp.Syn or tcp.Rst or tcp.Fin)) or (udp and udp.SrcPort==53))"

/* 64 batches of ~100 KB: the engine's backlog of copies stays under ~7 MB (512 made winws2 54-63 MB on the owner's PC) */
#define Q_BATCHES 64
#define B_PKTS 64
#define B_BYTES (64 * 1500)

typedef struct { uint8_t data[B_BYTES]; WINDIVERT_ADDRESS addr[B_PKTS]; UINT len, n, off, idx; } sbatch;

static HANDLE h_main, h_sniff, ev_q, th;
static CRITICAL_SECTION q_cs;
static sbatch *q[Q_BATCHES];
static int q_head, q_tail, q_count;
static sbatch *free_list[Q_BATCHES];
static int free_count;
static volatile LONG stopping;
static uint64_t dropped_batches;

/* the read of the diverting handle the upstream is waiting for */
static bool pending;
static OVERLAPPED ovl_main;
static HANDLE ev_main;
static LPOVERLAPPED caller_ovl;
static uint8_t *caller_buf;
static UINT caller_len;
void wn_batch_handed(void); /* batch.c: when the engine got the packets it works on */
void wn_batch_wanted(void); /* batch.c: when it began to wait for them */
static WINDIVERT_ADDRESS *caller_addr;
static UINT *caller_alen;
static UINT caller_acap;

static UINT pkt_len(const uint8_t *p, UINT left)
{
	if (left < 20) return 0;
	UINT l = (p[0] >> 4) == 4 ? (UINT)((p[2] << 8) | p[3]) : (p[0] >> 4) == 6 && left >= 40 ? 40u + (UINT)((p[4] << 8) | p[5]) : 0;
	return l && l <= left ? l : 0;
}

static bool copy_needed(const uint8_t *p, UINT len);
void wn_heat_sniffed(const uint8_t *p, size_t len); /* exempt.c */

/* the answers to the questions of orch_engine.c (ask_server): empty ACKs with a SACK block. winws2 keeps empty packets out of
 * the engine, an upload has thousands of them; these are picked by the driver: the SACK option stands first or right after the
 * timestamps. The rest of them (losses of an upload) goes in copy_needed, before the engine sees it */
#define ASK_PRED "(inbound and !loopback and !impostor and tcp and tcp.PayloadLength==0 and tcp.Ack and !tcp.Syn and !tcp.Rst and !tcp.Fin and " \
	"((ip and (packet32[10]==0x0101050A or packet32[13]==0x0101050A)) or (ipv6 and (packet32[15]==0x0101050A or packet32[18]==0x0101050A))))"
bool wn_split_asks; /* the orchestrator runs (applist_fast.c) */
size_t wn_ask_answer(const uint8_t *pkt, size_t len);

static DWORD WINAPI sniff_thread(LPVOID arg)
{
	(void)arg;
	for (;;)
	{
		sbatch *b = NULL;
		EnterCriticalSection(&q_cs);
		if (free_count) b = free_list[--free_count];
		LeaveCriticalSection(&q_cs);
		if (!b && !(b = malloc(sizeof(*b)))) { Sleep(10); continue; }
		UINT alen = sizeof(b->addr), rl = 0;
		if (!WinDivertRecvEx(h_sniff, b->data, sizeof(b->data), &rl, 0, b->addr, &alen, NULL))
		{
			free(b);
			if (stopping || GetLastError() == ERROR_NO_DATA || GetLastError() == ERROR_INVALID_HANDLE) return 0;
			Sleep(1);
			continue;
		}
		/* keep only the copies the engine still needs; a batch with none is not queued (the queue's event must mean
		 * "a packet to hand out": an empty hand-out ended the upstream's receive loop with EIO) */
		{
			UINT n = alen / sizeof(WINDIVERT_ADDRESS), off = 0, keep_off = 0, keep_n = 0;
			for (UINT i = 0; i < n; i++)
			{
				UINT l = pkt_len(b->data + off, rl - off);
				if (!l) break;
				wn_heat_sniffed(b->data + off, l);
				if (copy_needed(b->data + off, l))
				{
					if (keep_off != off) memmove(b->data + keep_off, b->data + off, l);
					b->addr[keep_n++] = b->addr[i];
					keep_off += l;
				}
				off += l;
			}
			b->len = keep_off;
			b->n = keep_n;
			b->off = b->idx = 0;
		}
		if (!b->n)
		{
			EnterCriticalSection(&q_cs);
			if (free_count < Q_BATCHES) { free_list[free_count++] = b; b = NULL; }
			LeaveCriticalSection(&q_cs);
			free(b);
			continue;
		}
		EnterCriticalSection(&q_cs);
		if (q_count < Q_BATCHES)
		{
			q[q_tail] = b;
			q_tail = (q_tail + 1) % Q_BATCHES;
			q_count++;
			b = NULL;
			SetEvent(ev_q);
		}
		else dropped_batches++; /* the engine is far behind: these copies are lost, the traffic itself is not */
		if (b && free_count < Q_BATCHES) { free_list[free_count++] = b; b = NULL; }
		LeaveCriticalSection(&q_cs);
		free(b);
	}
}

/* Copies the engine still needs: the first packets of every incoming flow. Past them the engine has nothing to judge
 * (the profiles look at the first 1000 incoming data packets, --in-range=-d1000, and a verdict comes within the first
 * 64 KB), but each copy still went through conntrack, the dissector and the profile search: 1.0-1.5 s of CPU per 50 MB
 * on the owner's PC 2026-12-19. A flow is a hash of the addresses and ports; a slot is reused when another flow lands on
 * it, which only resets the count of that flow (it gets its first copies again, harmless) */
#define FLOW_SLOTS 8192
#define FLOW_COPIES 1100
static struct { uint32_t key; uint32_t n; } flows[FLOW_SLOTS];

static bool copy_needed(const uint8_t *p, UINT len)
{
	uint32_t h = 2166136261u;
	UINT hl, l4;
	uint8_t proto;
	if (len < 20) return true;
	if ((p[0] >> 4) == 4) { hl = (UINT)(p[0] & 15) * 4; proto = p[9]; for (int i = 12; i < 20; i++) h = (h ^ p[i]) * 16777619u; }
	else if ((p[0] >> 4) == 6 && len >= 40) { hl = 40; proto = p[6]; for (int i = 8; i < 40; i++) h = (h ^ p[i]) * 16777619u; }
	else return true;
	l4 = hl;
	if ((proto != 6 && proto != 17) || len < l4 + 4) return true;
	if (proto == 6 && len >= l4 + 20 && len == l4 + (UINT)(p[l4 + 12] >> 4) * 4) return wn_ask_answer(p, len) != 0;
	for (UINT i = l4; i < l4 + 4; i++) h = (h ^ p[i]) * 16777619u;
	h = (h ^ proto) * 16777619u;
	if (!h) h = 1;
	unsigned slot = h % FLOW_SLOTS;
	if (flows[slot].key != h) { flows[slot].key = h; flows[slot].n = 0; }
	/* the pings of a Discord call (1337F00D and a counter), one in five seconds: the engine watches them to the end */
	if (proto == 17 && len == hl + 16 && p[hl + 8] == 0x13 && p[hl + 9] == 0x37) return true;
	/* past the first copies one in 64 still goes: a call is watched for going silent mid-call (orch_engine uwatch) */
	return ++flows[slot].n <= FLOW_COPIES || !(flows[slot].n & 63);
}

/* copy queued sniffed packets into the caller's buffer; 0 when the queue is empty */
static UINT take_queued(uint8_t *buf, UINT cap, WINDIVERT_ADDRESS *addr, UINT acap, UINT *an)
{
	UINT used = 0, n = 0;
	EnterCriticalSection(&q_cs);
	while (q_count && n < acap)
	{
		sbatch *b = q[q_head];
		while (b->idx < b->n && n < acap)
		{
			UINT l = pkt_len(b->data + b->off, b->len - b->off);
			if (!l) { b->idx = b->n; break; }
			if (used + l > cap) goto out;
			memcpy(buf + used, b->data + b->off, l);
			addr[n++] = b->addr[b->idx];
			used += l;
			b->off += l;
			b->idx++;
		}
		if (b->idx >= b->n)
		{
			q_head = (q_head + 1) % Q_BATCHES;
			q_count--;
			if (free_count < Q_BATCHES) free_list[free_count++] = b; else free(b);
		}
	}
out:
	if (!q_count) ResetEvent(ev_q);
	LeaveCriticalSection(&q_cs);
	*an = n;
	return used;
}

static bool split_off(void)
{
	static int off = -1;
	if (off < 0) off = getenv("WINWS2_NO_SPLIT") != NULL;
	return off;
}

/* the filters of the two handles; NULL when splitting is off or the filter cannot be split */
/* keep: addresses whose packets the engine changes (the redirect's working addresses), " or ip.SrcAddr==a.b.c.d" items */
char *wn_split_filters(const char *filter, const char *keep, char **sniff)
{
	*sniff = NULL;
	if (split_off() || !filter || !*filter) return NULL;
	keep = keep ? keep : "";
	/* "not kept" for the sniffing handle: every " or ip.SrcAddr==" becomes " and ip.SrcAddr!=" (IPv6 packets pass) */
	size_t kl = strlen(keep);
	char *nk = malloc(kl * 2 + 64);
	if (!nk) return NULL;
	nk[0] = 0;
	for (const char *p = keep; (p = strstr(p, " or ip.SrcAddr==")); )
	{
		p += strlen(" or ip.SrcAddr==");
		size_t n = strcspn(p, " ");
		strcat(nk, " and ip.SrcAddr!=");
		strncat(nk, p, n);
		p += n;
	}
	size_t l = strlen(filter) + kl + strlen(nk) + 1024;
	char *m = malloc(l), *s = malloc(l);
	if (!m || !s) { free(m); free(s); free(nk); return NULL; }
	/* the short test first: the driver runs the filter for every packet on the processor of the network card, and a packet of a
	 * download is refused by the diverting handle after a few steps instead of the whole long filter */
	snprintf(m, l, "(%s%s) and (%s)", DIVERT_PRED, keep, filter);
	if (*nk) snprintf(s, l, "%s and (%s) and (ipv6 or (true%s))", SNIFF_PRED, filter, nk);
	else snprintf(s, l, "%s and (%s)", SNIFF_PRED, filter);
	free(nk);
	*sniff = s;
	return m;
}

/* the diverting handle is open: open the sniffing one next to it (before the sandbox closes the door). The diverting
 * handle itself is learned from the first overlapped receive (the upstream keeps it in a static) */
void wn_split_start(const char *sniff_filter, INT16 prio)
{
	if (!sniff_filter || h_sniff) return;
	HANDLE h = INVALID_HANDLE_VALUE;
	size_t l = strlen(sniff_filter) + sizeof(ASK_PRED) + 16;
	char *wide = wn_split_asks ? malloc(l) : NULL;
	wn_split_asks = false;
	if (wide)
	{
		snprintf(wide, l, "(%s) or %s", sniff_filter, ASK_PRED);
		h = WinDivertOpen(wide, WINDIVERT_LAYER_NETWORK, prio, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
		wn_split_asks = h != INVALID_HANDLE_VALUE;
		if (!wn_split_asks) printf("split: the answers of silent servers stay unseen (error %lu)\n", GetLastError());
		free(wide);
	}
	if (h == INVALID_HANDLE_VALUE) h = WinDivertOpen(sniff_filter, WINDIVERT_LAYER_NETWORK, prio, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
	if (h == INVALID_HANDLE_VALUE)
	{
		printf("split: sniffing handle not opened (error %lu), incoming data stays diverted\n", GetLastError());
		return;
	}
	WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_LENGTH_MAX);
	WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_SIZE_MAX);
	WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_TIME, 2000);
	InitializeCriticalSection(&q_cs);
	ev_q = CreateEventW(NULL, TRUE, FALSE, NULL);
	ev_main = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!ev_q || !ev_main) { WinDivertClose(h); return; }
	h_sniff = h;
	h_main = NULL;
	InterlockedExchange(&stopping, 0);
	th = CreateThread(NULL, 0, sniff_thread, NULL, 0, NULL);
	if (!th) { WinDivertClose(h); h_sniff = NULL; return; }
	printf("split: incoming data of downloads is sniffed, not diverted\n");
}

bool wn_split_on(void) { return h_sniff != NULL; }
/* bulks of copies the engine never saw since the start: it was too far behind */
uint64_t wn_split_lost(void) { return dropped_batches; }

/* the diverting handle closes (or winws2 opens it again): the sniffing one goes with it, the queue is emptied */
void wn_split_close(HANDLE handle)
{
	if (!h_sniff || (handle && h_main && handle != h_main)) return;
	if (pending && h_main) { CancelIoEx(h_main, &ovl_main); DWORD rd; GetOverlappedResult(h_main, &ovl_main, &rd, TRUE); }
	pending = false;
	InterlockedExchange(&stopping, 1);
	WinDivertShutdown(h_sniff, WINDIVERT_SHUTDOWN_BOTH);
	WinDivertClose(h_sniff);
	if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); th = NULL; }
	h_sniff = NULL;
	h_main = NULL;
	EnterCriticalSection(&q_cs);
	while (q_count) { free(q[q_head]); q_head = (q_head + 1) % Q_BATCHES; q_count--; }
	q_head = q_tail = 0;
	ResetEvent(ev_q);
	LeaveCriticalSection(&q_cs);
}

/* RecvEx of the diverting handle (after batch.c): a queued sniffed batch first, else the real read */
BOOL wn_split_recv(HANDLE handle, VOID *pPacket, UINT packetLen, UINT *pRecvLen, UINT64 flags, WINDIVERT_ADDRESS *pAddr, UINT *pAddrLen, LPOVERLAPPED lpOverlapped)
{
	if (h_sniff && !h_main && lpOverlapped) h_main = handle; /* the upstream's diverting handle: its reads are overlapped */
	if (!h_sniff || handle != h_main || !pAddr || !pAddrLen)
		return WinDivertRecvEx(handle, pPacket, packetLen, pRecvLen, flags, pAddr, pAddrLen, lpOverlapped);
	UINT acap = *pAddrLen / sizeof(WINDIVERT_ADDRESS), an = 0;
	UINT got = take_queued(pPacket, packetLen, pAddr, acap, &an);
	if (got)
	{
		if (pRecvLen) *pRecvLen = got;
		*pAddrLen = an * sizeof(WINDIVERT_ADDRESS);
		wn_batch_handed();
		return TRUE;
	}
	if (!lpOverlapped) return WinDivertRecvEx(handle, pPacket, packetLen, pRecvLen, flags, pAddr, pAddrLen, NULL);
	/* the real read goes on our own OVERLAPPED; the upstream waits on its event, which we answer */
	ZeroMemory(&ovl_main, sizeof(ovl_main));
	ResetEvent(ev_main);
	ovl_main.hEvent = ev_main;
	caller_ovl = lpOverlapped;
	caller_buf = pPacket;
	caller_len = packetLen;
	caller_addr = pAddr;
	caller_alen = pAddrLen;
	caller_acap = acap;
	if (WinDivertRecvEx(handle, pPacket, packetLen, pRecvLen, flags, pAddr, pAddrLen, &ovl_main)) { wn_batch_handed(); return TRUE; }
	if (GetLastError() != ERROR_IO_PENDING) return FALSE;
	pending = true;
	SetLastError(ERROR_IO_PENDING);
	return FALSE;
}

/* the wait for packets ran out: nothing comes. The orchestrator decides by time ("silent for 2.5 s"), and it looked at the clock only
 * when a packet came (orch_engine.c, idle_tick) */
void (*wn_idle_hook)(void);

DWORD wn_split_wait(HANDLE h, DWORD ms)
{
	if (pending && caller_ovl && h == caller_ovl->hEvent)
	{
		HANDLE hs[2] = { ev_main, ev_q };
		DWORD r = WaitForMultipleObjects(2, hs, FALSE, ms);
		if (r != WAIT_TIMEOUT) wn_batch_handed();
		else if (wn_idle_hook) { wn_idle_hook(); wn_batch_wanted(); }
		return r == WAIT_TIMEOUT ? WAIT_TIMEOUT : r == WAIT_FAILED ? WAIT_FAILED : WAIT_OBJECT_0;
	}
	return WaitForSingleObject(h, ms);
}

BOOL wn_GetOverlappedResult(HANDLE h, LPOVERLAPPED ovl, LPDWORD rd, BOOL wait)
{
	if (!(pending && ovl == caller_ovl && h == h_main)) return GetOverlappedResult(h, ovl, rd, wait);
	/* the real read finished */
	if (GetOverlappedResult(h_main, &ovl_main, rd, FALSE)) { pending = false; return TRUE; }
	if (GetLastError() != ERROR_IO_INCOMPLETE) { pending = false; return FALSE; }
	if (WaitForSingleObject(ev_q, 0) == WAIT_OBJECT_0)
	{
		/* sniffed packets wait: the pending read is cancelled; a packet that came meanwhile is handed out first */
		CancelIoEx(h_main, &ovl_main);
		BOOL ok = GetOverlappedResult(h_main, &ovl_main, rd, TRUE);
		pending = false;
		if (ok) return TRUE;
		UINT an = 0, got = take_queued(caller_buf, caller_len, caller_addr, caller_acap, &an);
		*caller_alen = an * sizeof(WINDIVERT_ADDRESS);
		*rd = got;
		if (got) return TRUE;
		SetLastError(ERROR_OPERATION_ABORTED);
		return FALSE;
	}
	if (!wait) { SetLastError(ERROR_IO_INCOMPLETE); return FALSE; }
	BOOL ok = GetOverlappedResult(h_main, &ovl_main, rd, TRUE);
	pending = false;
	return ok;
}

BOOL wn_CancelIoEx(HANDLE h, LPOVERLAPPED ovl)
{
	if (pending && ovl == caller_ovl && h == h_main) return CancelIoEx(h_main, &ovl_main);
	return CancelIoEx(h, ovl);
}

/* a sniffed copy is never sent back: Windows has delivered the original already */
bool wn_split_is_sniffed(const WINDIVERT_ADDRESS *a)
{
	return a && a->Sniffed && !a->Outbound;
}
