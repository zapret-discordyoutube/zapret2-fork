// winnative: the POSIX surface the built-in Lua modules need (luaposix, linenoise; only in --interpreter mode).
// Calls that have a windows meaning are implemented in compat.c (waitpid/kill over process handles, pipe, fsync,
// glob, readlink/symlink/link, terminal attributes over the console). Calls that make no sense on windows
// (users, groups, process groups, fifos, file locks) fail with ENOSYS, as luaposix does on systems without them.
#pragma once

#ifndef ENOSYS
#define ENOSYS 40
#endif

// ---- fcntl
#ifndef F_DUPFD
#define F_DUPFD 0
#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4
#define F_GETLK 5
#define F_SETLK 6
#define F_SETLKW 7
#define F_SETOWN 8
#define F_GETOWN 9
#define F_RDLCK 0
#define F_WRLCK 1
#define F_UNLCK 2
#define FD_CLOEXEC 1
#endif
#ifndef O_SYNC
#define O_SYNC 0
#endif
struct flock { short l_type, l_whence; off_t l_start, l_len; pid_t l_pid; };
int fcntl(int fd, int cmd, ...);

// ---- stat
#ifndef S_IFLNK
#define S_IFLNK 0xA000
#endif
#ifndef S_IFSOCK
#define S_IFSOCK 0xC000
#endif
#ifndef S_ISLNK
#define S_ISLNK(m) (((m) & 0xF000) == S_IFLNK)
#endif
#ifndef S_ISSOCK
#define S_ISSOCK(m) (((m) & 0xF000) == S_IFSOCK)
#endif
#ifndef S_ISUID
#define S_ISUID 0
#define S_ISGID 0
#endif
int mkfifo(const char *path, mode_t mode);

// ---- unistd
int wn_pipe(int fds[2]);
int fsync(int fd);
void sync(void);
unsigned int alarm(unsigned int seconds);
int nice(int inc);
long pathconf(const char *path, int name);
long sysconf(int name);
char *ttyname(int fd);
pid_t tcgetpgrp(int fd);
int tcsetpgrp(int fd, pid_t pgrp);
uid_t geteuid(void);
gid_t getgid(void);
gid_t getegid(void);
int getgroups(int size, gid_t list[]);
char *getlogin(void);
pid_t getpgrp(void);
int setuid(uid_t uid);
int seteuid(uid_t uid);
int setgid(gid_t gid);
int setegid(gid_t gid);
int setpgid(pid_t pid, pid_t pgid);
int lchown(const char *path, uid_t owner, gid_t group);
ssize_t readlink(const char *path, char *buf, size_t size);
int symlink(const char *target, const char *path);
int link(const char *target, const char *path);
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
int linkat(int dirfd1, const char *target, int dirfd2, const char *path, int flags);
#define _PC_LINK_MAX 0
#define _PC_MAX_CANON 1
#define _PC_MAX_INPUT 2
#define _PC_NAME_MAX 3
#define _PC_PATH_MAX 4
#define _PC_PIPE_BUF 5
#define _PC_CHOWN_RESTRICTED 6
#define _PC_NO_TRUNC 7
#define _PC_VDISABLE 8
#ifndef _POSIX_PATH_MAX
#define _POSIX_PATH_MAX 256
#endif
#ifndef _SC_ARG_MAX
#define _SC_ARG_MAX 0
#define _SC_CHILD_MAX 1
#define _SC_CLK_TCK 2
#define _SC_NGROUPS_MAX 3
#define _SC_OPEN_MAX 4
#define _SC_PAGESIZE 5
#define _SC_JOB_CONTROL 6
#define _SC_SAVED_IDS 7
#define _SC_VERSION 8
#endif
#ifndef _SC_STREAM_MAX
#define _SC_STREAM_MAX 9
#define _SC_TZNAME_MAX 10
#endif

// ---- signals and processes
int kill(pid_t pid, int sig);
int killpg(pid_t pgrp, int sig);
#ifndef SIG_SETMASK
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#endif
int sigprocmask(int how, const sigset_t *set, sigset_t *oset);

// ---- stdio
#ifndef L_ctermid
#define L_ctermid 16
#endif
char *ctermid(char *s);

// ---- console reads for linenoise: raw mode reads go through ReadConsoleW (utf-8, escape sequences)
ssize_t wn_read(int fd, void *buf, size_t count);
