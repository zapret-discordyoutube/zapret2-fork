// winnative: one fact from the engine's parameters for applist_fast.c, which is compiled as plain Windows code
// and cannot include params.h. Compiled like the upstream files (compat.h), so the params layout is the same.
#include <string.h>
#include "params.h"
#include "ask.h"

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

/* a profile depends on the program. The orchestrator asks for names for its journal only */
bool wn_app_filters(void)
{
#if HAS_APPLIST == 1
	const struct desync_profile_list *dpl;
	LIST_FOREACH(dpl, &params.desync_profiles, next)
		if (!LIST_EMPTY(&dpl->dp.filter_applist) || dpl->dp.filter_app_status != APP_ANY) return true;
#endif
	return false;
}

/* a connection without the name of its program (named_too: or with one), as conntrack.c asked about it (the side that began it is "src") */
bool wn_track_asks(const void *ctrack, const void *d, bool reverse, bool named_too, ask_conn *c)
{
	const t_ctrack *t = ctrack;
	const struct dissect *dis = d;
	if ((t->process_name && !named_too) || (!dis->tcp && !dis->udp) || (!dis->ip && !dis->ip6)) return false;
	uint16_t sport = dis->tcp ? dis->tcp->th_sport : dis->udp->uh_sport, dport = dis->tcp ? dis->tcp->th_dport : dis->udp->uh_dport;
	const void *src = dis->ip ? (const void *)&dis->ip->ip_src : (const void *)&dis->ip6->ip6_src;
	const void *dst = dis->ip ? (const void *)&dis->ip->ip_dst : (const void *)&dis->ip6->ip6_dst;
	ask_conn_set(c, dis->ip ? IPPROTO_IP : IPPROTO_IPV6, dis->tcp ? IPPROTO_TCP : IPPROTO_UDP, reverse ? dst : src, reverse ? src : dst,
		reverse ? dport : sport, reverse ? sport : dport, dis->ip ? 4 : 16);
	return true;
}

/* choose_again: the profile was chosen without the name, or with the old one */
void wn_track_name(void *ctrack, char *name, bool choose_again)
{
	t_ctrack *t = ctrack;
	if (t->process_name && !strcmp(t->process_name, name)) { free(name); return; }
	free(t->process_name);
	t->process_name = name;
	if (choose_again) t->dp = NULL;
	DLOG("the program of the connection, told late: %s\n", name);
}
