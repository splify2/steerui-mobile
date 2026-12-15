#pragma once
#include "xsconf.h"
#include "awg.h"
#include <stdatomic.h>

struct packet_router {
    int tun, direct, proxy, stop;
    atomic_uint tun_failed;
    atomic_int mtu, failed, allow_direct, outage;
    uint32_t local;
    struct xs_peer peer;
    struct awg_conf *awg;
    atomic_llong tx, rx;
};

void wake_router(int fd);
int awg_dns_allowed(struct packet_router *m);
void *packet_loop(void *arg);
