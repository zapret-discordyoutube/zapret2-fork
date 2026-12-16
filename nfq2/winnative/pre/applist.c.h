// winnative: force-included before upstream applist.c only (build.sh picks pre/<file>.h by name).
// applist.c keeps winsock out (_WS2IPDEF_) and then includes iphlpapi.h, which needs SOCKET_ADDRESS from ws2def.h.
// under cygwin it comes from cygwin's own headers; here it is declared the same way upstream lua.c does it.
#pragma once
struct sockaddr;
typedef struct sockaddr *LPSOCKADDR;
typedef struct _SOCKET_ADDRESS {
	LPSOCKADDR lpSockaddr;
	int iSockaddrLength;
} SOCKET_ADDRESS, *PSOCKET_ADDRESS, *LPSOCKET_ADDRESS;
