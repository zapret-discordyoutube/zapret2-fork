#pragma once
// winnative: windows has no unix users; getpwnam() always answers "no such user" (compat.c)
struct passwd { char *pw_name; char *pw_passwd; uid_t pw_uid; gid_t pw_gid; char *pw_gecos; char *pw_dir; char *pw_shell; };
struct passwd *getpwnam(const char *name);
