#pragma once
#include "xsconf.h"
#include <stdatomic.h>

struct packet_router {
    int tun, direct, proxy, stop;
    atomic_int mtu, failed, allow_direct, outage;
    uint32_t local;
    struct xs_peer peer;
};

void wake_router(int fd);
void *packet_loop(void *arg);
