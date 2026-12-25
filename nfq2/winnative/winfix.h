#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef enum { WINFIX_PASSED, WINFIX_MODIFIED, WINFIX_DROPPED } winfix_state; /* what the engine did with the packet */
/* an outgoing packet after the engine: in as it came, mod as the engine left it. True: mod now holds the packet with the window
 * the program means (winfix.c) */
bool wn_winfix(const uint8_t *in, size_t in_len, uint8_t *mod, size_t *mod_len, size_t cap, winfix_state state, double now);
/* the filter that lets the bare ACKs to the video networks of Google in; 0: the clause is not there or cap is too small */
size_t wn_winfix_widen(const char *filter, char *out, size_t cap);
