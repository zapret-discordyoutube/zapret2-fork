// winnative: POSIX poll() for luaposix (posix.poll), built over pipes and the console (compat.c). Not the one of winsock2.h, that is for sockets
#pragma once
#undef POLLIN
#undef POLLPRI
#undef POLLOUT
#undef POLLERR
#undef POLLHUP
#undef POLLNVAL
#define POLLIN   0x01
#define POLLPRI  0x02
#define POLLOUT  0x04
#define POLLERR  0x08
#define POLLHUP  0x10
#define POLLNVAL 0x20
#define pollfd wn_pollfd
#define poll wn_poll
struct pollfd { int fd; short events, revents; };
typedef unsigned long nfds_t;
int poll(struct pollfd *fds, nfds_t nfds, int timeout);
