// winnative: getifaddrs() as in unix, built on GetAdaptersAddresses (compat.c).
// upstream applist.c reads only ifa_next and ifa_addr (the local address cache of --filter-app*).
#pragma once
struct sockaddr;
struct ifaddrs
{
	struct ifaddrs *ifa_next;
	char *ifa_name;
	unsigned int ifa_flags;
	struct sockaddr *ifa_addr;
	struct sockaddr *ifa_netmask;
	struct sockaddr *ifa_dstaddr;
	void *ifa_data;
};
int getifaddrs(struct ifaddrs **ifap);
void freeifaddrs(struct ifaddrs *ifa);
