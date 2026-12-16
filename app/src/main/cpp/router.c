#include "mobile.h"
#include "trace.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

atomic_llong uploaded, downloaded, blocked;
atomic_llong blocked_by[BLOCKED_REASONS];

void count_blocked(enum block_reason reason) {
    atomic_fetch_add(&blocked_by[reason],1);
    atomic_fetch_add(&blocked,1);
}

static pthread_mutex_t nodes = PTHREAD_MUTEX_INITIALIZER;
static struct endpoint *current;
static int inloop, direct_only;
static atomic_uint network_epoch;
static _Thread_local unsigned worker_epoch;

void router_network_changed(void) {
    atomic_fetch_add(&network_epoch,1);
    xm_network_changed();
    stack_nodes_changed();
}
static _Thread_local int direct_ep = -1;

// QUIC callbacks pass the address of hy straight back to stack_sess_*.
// It must be in the stack's own session slot, never a separate allocation.
struct session {
    struct hy2_flow hy;
    struct endpoint *node;
    const struct dialer_ops *ops;
    void *inner;
    struct flow_key key, original;
    unsigned epoch;
    int udp, fd, connecting, failed;
    uint8_t *pending;
    size_t off, len;
};

static int filter(void *ctx, const struct flow_key *key, int udp) {
    enum action act=lookup(key);
    trace_route(key,act);
    if (act != BLOCK) return 0;
    count_blocked(BLOCKED_RULE);
    return -1;
}

static void clear(void *p) {
    struct session *s = p;
    memset(s, 0, sizeof *s);
    s->fd = -1;
}

static void finish(void *p) {
    struct session *s = p;
    if (s->inner) {
        s->ops->close(s->inner);
        s->ops->clear(s->inner);
        if (!inloop) free(s->inner);
    }
    if (s->fd >= 0) close(s->fd);
    release_endpoint(s->node);
    free(s->pending);
    clear(p);
}

static int open_flow(const void *ctx, void *p, const struct flow_key *key, int udp) {
    struct session *s = p;
    s->original = s->key = *key;
    s->epoch = atomic_load(&network_epoch);
    s->udp = udp;
    if (direct_only) {
        if (key->dport==53) dns_target(&s->key);
        return 0;
    }
    switch (lookup(key)) {
    case DIRECT: return 0;
    case PROXY: break;
    default: return -1;
    }
    if (key->dport == 53) dns_target(&s->key);
    pthread_mutex_lock(&nodes);
    s->node = current;
    atomic_fetch_add(&current->refs, 1);
    pthread_mutex_unlock(&nodes);
    s->ops = s->node->dial.ops;
    s->inner = inloop ? &s->hy : calloc(1, s->ops->sess_size);
    if (!s->inner) return -1;
    s->ops->clear(s->inner);
    return s->ops->flow_open(s->node->dial.ctx, s->inner, &s->key, udp);
}

static int stale(const void *ctx, const void *p) {
    const struct session *s = p;
    pthread_mutex_lock(&nodes);
    int expired = (s->node && s->node != current) || s->epoch!=atomic_load(&network_epoch);
    pthread_mutex_unlock(&nodes);
    return expired;
}

// With DC_INLOOP even direct TCP connects must not block a QUIC worker.
// Watch a nested epoll through the same hook as the QUIC socket.
static int direct_async(struct session *s) {
    int family = s->key.v6 ? AF_INET6 : AF_INET;
    int fd = socket(family, (s->udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    s->fd = fd;
    if (fd < 0 || mobile_protect(NULL, fd)) return -1;
#ifdef TCP_SYNCNT
    int tries = 2;
    if (!s->udp) setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &tries, sizeof tries);
#endif
    struct sockaddr_in a = {.sin_family=AF_INET, .sin_port=htons(s->key.dport), .sin_addr.s_addr=s->key.dst};
    struct sockaddr_in6 b = {.sin6_family=AF_INET6, .sin6_port=a.sin_port};
    memcpy(&b.sin6_addr, s->key.dst6, 16);
    if (connect(fd, s->key.v6 ? (void *)&b : (void *)&a, s->key.v6 ? sizeof b : sizeof a)) {
        if (errno != EINPROGRESS) return -1;
        s->connecting = 1;
    }
    struct epoll_event ev = {.events=EPOLLIN|EPOLLOUT|EPOLLET, .data.ptr=s};
    if (epoll_ctl(direct_ep, EPOLL_CTL_ADD, fd, &ev)) return -1;
    if (!s->connecting) stack_sess_ready(s, 0);
    return 0;
}

static int connect_flow(const void *ctx, void *p, int timeout) {
    struct session *s = p;
    if (s->node) return s->ops->connect(s->node->dial.ctx, s->inner, timeout);
    if (inloop) return direct_async(s);
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(s->key.v6 ? AF_INET6 : AF_INET, flow_dst_bytes(&s->key), ip, sizeof ip)) return -1;
    s->fd = s->udp ? tr_dial_udp(ip, s->key.dport) : tr_dial(ip, s->key.dport, timeout);
    return s->fd < 0 ? -1 : 0;
}

static int dial(const void *ctx, void *p, int timeout) {
    struct session *s=p;
    trace_dial_id=trace_id(&s->original);
    trace_stage(trace_dial_id,"Установщик · начало");
    int rc=connect_flow(ctx,p,timeout);
    trace_stage(trace_dial_id,rc?"Транспорт · ошибка":inloop?"Открытие QUIC":"Транспорт · готово");
    trace_dial_id=0;
    return rc;
}

static int fd_of(const void *p) {
    const struct session *s = p;
    return s->inner ? s->ops->fd(s->inner) : s->fd;
}
static int has_data(const void *p) {
    const struct session *s = p;
    return s->inner && s->ops->has_data && s->ops->has_data(s->inner);
}
static int aux_fd(const void *p) {
    const struct session *s = p;
    return s->inner && s->ops->aux_fd ? s->ops->aux_fd(s->inner) : -1;
}
static int aux_drain(void *p) {
    struct session *s = p;
    return s->inner && s->ops->aux_drain ? s->ops->aux_drain(s->inner) : -1;
}
static size_t aux_pending(const void *p) {
    const struct session *s = p;
    return s->inner && s->ops->aux_pending ? s->ops->aux_pending(s->inner) : 0;
}
static void live(void *p) {
    struct session *s = p;
    if (s->inner && s->ops->live) s->ops->live(s->inner);
}
static long room(const void *ctx, void *p) {
    struct session *s = p;
    if (s->len) return 0;
    return s->inner && s->ops->room ? s->ops->room(s->node->dial.ctx, s->inner) : -1;
}
static size_t pending(const void *ctx, void *p) {
    struct session *s = p;
    return s->inner && s->ops->out_pending ? s->ops->out_pending(s->node->dial.ctx, s->inner) : s->len;
}
static int flush(const void *ctx, void *p) {
    struct session *s = p;
    if (s->inner && s->ops->out_flush) return s->ops->out_flush(s->node->dial.ctx, s->inner);
    while (s->len) {
        ssize_t w = send(s->fd, s->pending + s->off, s->len, MSG_NOSIGNAL|MSG_DONTWAIT);
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 1;
        if (w <= 0) return -1;
        s->off += w;
        s->len -= w;
    }
    return 0;
}

static int direct_send(struct session *s, const uint8_t *d, size_t n) {
    if (!s->udp && !n) return SEND_OK;
    if (s->len) return SEND_AGAIN;
    ssize_t w;
    do w = send(s->fd, d, n, MSG_DONTWAIT|MSG_NOSIGNAL); while (w < 0 && errno == EINTR);
    if (w == (ssize_t)n) return SEND_OK;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) w = 0;
    if (w < 0 || s->udp) return SEND_FATAL;
    uint8_t *buf = realloc(s->pending, n-w);
    if (!buf) return SEND_FATAL;
    s->pending = buf;
    s->off = 0;
    s->len = n-w;
    memcpy(buf, d+w, s->len);
    return SEND_OK;
}

// stack.c preserves each early datagram separately. Apply protocol framing
// only after the actual session (and thus the node) is known.
static size_t frame(const uint8_t *p, size_t n, uint8_t *out, size_t cap) {
    if (n > cap) return 0;
    memcpy(out, p, n);
    return n;
}
static int send_data(const void *ctx, void *p, const struct flow_key *key, int udp,
                     const uint8_t *d, size_t n) {
    struct session *s = p;
    size_t payload = n;
    int rc;
    if (!s->inner) rc = direct_send(s, d, n);
    else {
        static _Thread_local uint8_t buf[UDP_DGRAM_ABS + 64];
        if (udp) {
            n = s->ops->dgram_frame(d, n, buf, sizeof buf);
            if (!n) return SEND_FATAL;
            d = buf;
        }
        rc = s->ops->send(s->node->dial.ctx, s->inner, &s->key, udp, d, n);
    }
    if (rc == SEND_OK) {
        atomic_fetch_add(&uploaded, payload);
        if (!direct_only) trace_route(&s->original,s->inner?PROXY:DIRECT);
        if (payload) trace_sent(&s->original);
    }
    return rc;
}
static int read_data(void *p, uint8_t *buf, size_t cap, const uint8_t **data, size_t *got) {
    struct session *s = p;
    if (s->inner) return s->ops->read(s->inner, buf, cap, data, got);
    if (s->failed) return -1;
    static _Thread_local uint8_t big[UDP_DGRAM_ABS];
    if (s->udp) { buf = big; cap = sizeof big; }
    *data = buf;
    *got = 0;
    ssize_t n = recv(s->fd, buf, cap, MSG_DONTWAIT);
    if (n > 0) { *got = n; return 0; }
    if (n == 0) return s->udp ? 0 : -1;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    s->failed = 1;
    return -1;
}

struct sink { dialer_emit_fn emit; void *arg; int dns; const struct flow_key *key; };
static int receive(void *arg, const uint8_t *data, size_t n) {
    struct sink *sink = arg;
    if (sink->dns) dns_learn(data, n);
    int rc = sink->emit(sink->arg, data, n);
    if (!rc) {
        atomic_fetch_add(&downloaded, n);
        if (n) trace_result(sink->key,0);
    }
    return rc;
}
static int deliver(const void *ctx, void *p, int udp, const uint8_t *d, size_t n,
                   dialer_emit_fn emit, void *arg) {
    struct session *s = p;
    struct sink sink = {emit, arg, udp && s->key.dport == 53,&s->original};
    return s->inner ? s->ops->deliver(s->node->dial.ctx, s->inner, udp, d, n, receive, &sink)
                    : receive(&sink, d, n);
}

static void loop_start(int id, int total) {
    direct_ep = epoll_create1(EPOLL_CLOEXEC);
    if (direct_ep >= 0 && stack_loop_watch(direct_ep)) { close(direct_ep); direct_ep = -1; }
    worker_epoch=atomic_load(&network_epoch);
    hy2c_loop_start(id, total);
}
static void loop_poll(int ready) {
    unsigned epoch=atomic_load(&network_epoch);
    if (epoch!=worker_epoch) {
        worker_epoch=epoch;
        hy_network_changed();
    }
    hy2c_loop_poll(ready);
    if (!ready || direct_ep < 0) return;
    struct epoll_event events[64];
    int n = epoll_wait(direct_ep, events, 64, 0);
    for (int i = 0; i < n; ++i) {
        struct session *s = events[i].data.ptr;
        if (s->connecting) {
            int error;
            socklen_t len = sizeof error;
            s->connecting = 0;
            s->failed = getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &error, &len) || error;
            stack_sess_ready(s, s->failed ? -1 : 0);
        }
        if (events[i].events & EPOLLOUT) {
            if (flush(NULL, s) < 0) s->failed = 1;
            stack_sess_room(s);
        }
        if (s->failed || events[i].events & (EPOLLIN|EPOLLHUP|EPOLLERR)) stack_sess_rx(s);
    }
}
static void loop_stop(void) {
    if (direct_ep >= 0) close(direct_ep);
    hy2c_loop_stop();
}
static int aborted(const void *p) {
    const struct session *s = p;
    return s->inner ? hy2c_aborted(s->inner) : s->failed;
}

static const char *peer(const void *ctx) { return "SteerUI"; }
static const char *error_text(int rc) { return inloop ? hy2c_strerror(rc) : "ошибка соединения"; }
static void describe(const void *ctx, char *out, size_t n) { snprintf(out, n, "SteerUI Mobile"); }
static struct dialer_ops ops = {
    .name="mobile", .sess_size=sizeof(struct session), .peer=peer, .describe=describe, .strerror=error_text,
    .connect=dial, .close=finish, .clear=clear, .fd=fd_of, .has_data=has_data,
    .aux_fd=aux_fd, .aux_drain=aux_drain, .aux_pending=aux_pending, .flow_open=open_flow,
    .live=live, .room=room, .out_pending=pending, .out_flush=flush, .send=send_data,
    .dgram_frame=frame, .dgram_max=UDP_DGRAM_ABS, .read=read_data, .deliver=deliver,
    .stale=stale, .loop_start=loop_start, .loop_poll=loop_poll, .loop_wait=hy2c_loop_wait,
    .loop_stop=loop_stop, .aborted=aborted
};

int router_start(struct endpoint *node, int fd, stack_ready_fn ready) {
    current = node;
    direct_only = !node;
    if (node && node->dial.ops == &hy2_dialer) {
        inloop = 1;
        ops.caps = DC_INLOOP;
        if (hy2c_init(&node->hy)) return -1;
    }
    static const struct dialer router = {.ops=&ops, .silence_s=30};
    static const struct tun_out out = {.name="SteerUI", .device="Android"};
    stack_set_flow_filter(direct_only ? NULL : filter, NULL);
    return stack_run_fd(&out, &router, fd, ready, NULL);
}

int router_switch(struct endpoint *node) {
    // DC_INLOOP is fixed at stack startup, and HY2 owns process-wide QUIC state.
    if (!current || inloop || node->dial.ops == &hy2_dialer) return -1;
    pthread_mutex_lock(&nodes);
    struct endpoint *old = current;
    current = node;
    pthread_mutex_unlock(&nodes);
    release_endpoint(old);
    stack_nodes_changed();
    return 0;
}
