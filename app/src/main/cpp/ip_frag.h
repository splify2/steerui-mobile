#pragma once
#include <stdatomic.h>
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

// One time budget for the entire datagram, including fragment replay.
// Pass NULL for the nonblocking return path to TUN.
struct proxy_send {
    int stop;
    const atomic_int *mtu;
    int limit;          // MTU used for the last size check
    int64_t deadline;   // zero unless the writer encountered backpressure
};
enum datagram_result { DG_SENT, DG_DOWN, DG_QUEUE, DG_SIZE, DG_ERROR, DG_STOP };
enum datagram_result send_datagram_fd(int fd, const struct datagram *, struct proxy_send *);
