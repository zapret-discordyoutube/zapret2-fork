// winnative: one fact from the engine's parameters for applist_fast.c, which is compiled as plain Windows code
// and cannot include params.h. Compiled like the upstream files (compat.h), so the params layout is the same.
#include "params.h"

bool wn_applist_present(void)
{
#if HAS_APPLIST == 1
	return params.applist_present;
#else
	return false;
#endif
}
