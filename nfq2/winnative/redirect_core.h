#pragma once
#include <stddef.h>
#include <stdint.h>

/* the filter with the redirected addresses (network order) let through the "no bare ACKs" clause of winws2;
   0 when the clause is absent or out is too small (the filter is then used as is) */
size_t wn_redirect_widen(const char *filter, const uint32_t *bad, const uint32_t *good, int n, char *out, size_t cap);
/* replace the source (at 12) or destination (at 16) address of an IPv4 packet; IP and TCP/UDP checksums in full */
void wn_redirect_rewrite(uint8_t *pkt, size_t len, int at, uint32_t to);
/* windows side (redirect.c): the filter winws2 opens WinDivert with, widened when redirects are set */
const char *wn_redirect_filter(const char *filter);
/* " or ip.SrcAddr==…" for the working addresses of the redirects (split.c keeps them diverted) */
const char *wn_redirect_keep(void);
