#pragma once
#include <stddef.h>
#include <stdint.h>

/* the filter with the redirected addresses (network order) let through the "no bare ACKs" clause of winws2;
   0 when the clause is absent or out is too small (the filter is then used as is) */
size_t wn_redirect_widen(const char *filter, const uint32_t *bad, const uint32_t *good, int n, char *out, size_t cap);
/* replace the source (at 12) or destination (at 16) address of an IPv4 packet; IP and TCP/UDP checksums in full */
void wn_redirect_rewrite(uint8_t *pkt, size_t len, int at, uint32_t to);
/* a bare TCP reset from the sender of this incoming packet (IPv4 or IPv6) to its receiver, no options, checksums in
   full; returns its length, 0 when the packet is not plain TCP or out is too small (60 bytes are enough) */
size_t wn_make_reset(const uint8_t *pkt, size_t len, uint32_t seq, uint32_t ack, uint8_t *out, size_t cap);
/* the server's refusal for a connection whose packet pkt goes out: a reset the client accepts, made of that packet with its
 * sides swapped (orch_engine.c, refuse). out holds at least 60 bytes; returns its length, 0 when pkt is not TCP */
size_t wn_make_refusal(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap);
/* the question to a silent server (orch_core.h orch_ask): the last byte of a request once more. head: the IP and TCP headers of
 * the client's packet that ended at end (with their options: a server drops a packet without the agreed timestamp), last: that
 * byte itself - a server that has not got the request keeps it. out holds head_len + 1; returns the length, 0 when not TCP */
size_t wn_make_ask(const uint8_t *head, size_t head_len, uint32_t end, uint8_t last, uint8_t *out, size_t cap);
/* an empty ACK whose first SACK block is one byte long: what such a question is answered with. The header length, 0 when not */
size_t wn_ask_answer(const uint8_t *pkt, size_t len);
/* the server's "none of your versions" for the first QUIC packet pkt that goes out (IPv4 or IPv6): a client has to give QUIC up at once
 * then (RFC 9000, 6.2), and Chromium and Firefox do. "Port unreachable" would say the same, but the Windows firewall drops it, a real
 * one too (win10 31.12.2026). out holds 110 bytes; returns the length, 0 when pkt is no long-header QUIC */
size_t wn_make_quic_no(const uint8_t *pkt, size_t len, uint8_t *out, size_t cap);
/* windows side (redirect.c): the filter winws2 opens WinDivert with, widened when redirects are set */
const char *wn_redirect_filter(const char *filter);
/* " or ip.SrcAddr==…" for the working addresses of the redirects (split.c keeps them diverted) */
const char *wn_redirect_keep(void);
