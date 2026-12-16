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

// Packets to the core that did not fit into the socket. The loop keeps
// servicing the core's replies and flushes this queue on POLLOUT instead
// of sleeping in the writer.
struct out_queue;
struct out_queue *out_queue_new(void);
void out_queue_free(struct out_queue *);
size_t out_queue_len(const struct out_queue *);
// Write queued packets in order. Returns the number dropped as too old,
// or -1 if the socket failed.
long out_queue_flush(struct out_queue *, int fd, int64_t now);
void out_queue_clear(struct out_queue *);

// Pass NULL for the nonblocking return path to TUN.
struct proxy_send {
    const atomic_int *mtu;
    int limit;              // MTU used for the last size check
    struct out_queue *queue;
};
enum datagram_result { DG_SENT, DG_DOWN, DG_QUEUE, DG_SIZE, DG_ERROR };
enum datagram_result send_datagram_fd(int fd, const struct datagram *, struct proxy_send *);
