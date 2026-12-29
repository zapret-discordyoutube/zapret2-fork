// winnative: force-included before upstream desync.c only (build.sh picks pre/<file>.h by name).
// desync() walks all functions of the profile twice for every packet, the copies of a download too. An orchestrated profile has hundreds
// of them (TLS 395, 2026-12-29), and a connection uses the one or two of its strategy: three quarters of the engine's time went there.
// The step to the next function goes straight to them (orch_engine.c, wn_func_next). tests/check_upstream.py watches the loops.
#pragma once
#include <sys/queue.h>
struct func_list;
void *wn_func_next(const void *func);
#undef LIST_FOREACH
#define LIST_FOREACH(var, head, field) \
	for ((var) = LIST_FIRST((head)); (var); (var) = _Generic((var), struct func_list *: wn_func_next(var), default: LIST_NEXT((var), field)))
