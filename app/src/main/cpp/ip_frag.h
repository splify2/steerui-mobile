#pragma once
#include <stddef.h>
#include <stdint.h>

// Validate and classify the complete datagram, then replay its original
// fragments. This also covers a split TCP header and out-of-order DNS.
struct fragments;
struct datagram {
    uint8_t *ip;
    size_t len;
    struct fragments *parts;
};
struct fragment_cache;
struct fragment_cache *fragments_new(void);
void fragments_free(struct fragment_cache *cache);
int collect_ipv4(struct fragment_cache *, struct datagram *, int inbound);
int send_datagram_fd(int fd, const struct datagram *, size_t mtu);
