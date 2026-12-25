// winnative: one fact from the engine's parameters for applist_fast.c, which is compiled as plain Windows code
// and cannot include params.h. Compiled like the upstream files (compat.h), so the params layout is the same.
#include <string.h>
#include "params.h"

/* the native orchestrator runs: a profile has its function */
bool wn_orchestra_present(void)
{
	const struct desync_profile_list *dpl;
	const struct func_list *f;
	LIST_FOREACH(dpl, &params.desync_profiles, next)
		LIST_FOREACH(f, &dpl->dp.lua_desync, next)
			if (!strcmp(f->func, "orchestra")) return true;
	return false;
}

bool wn_applist_present(void)
{
#if HAS_APPLIST == 1
	if (!params.applist_present)
	{
		/* the native orchestrator names the program of every connection in its log (owner 2026-12-19: «which
		 * program asked for this site»): the program lookup runs for it too, like for an app filter. Asked from
		 * windivert_init, before the sandbox, so the SOCKET layer can still be opened */
		const struct desync_profile_list *dpl;
		const struct func_list *f;
		LIST_FOREACH(dpl, &params.desync_profiles, next)
			LIST_FOREACH(f, &dpl->dp.lua_desync, next)
				if (!strcmp(f->func, "orchestra")) params.applist_present = true;
	}
	return params.applist_present;
#else
	return false;
#endif
}
