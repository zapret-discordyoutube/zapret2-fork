#pragma once
// winnative: windows has no unix groups; getgrnam() always answers "no such group" (compat.c)
struct group { char *gr_name; char *gr_passwd; gid_t gr_gid; char **gr_mem; };
struct group *getgrnam(const char *name);
