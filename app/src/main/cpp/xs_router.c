// The fd client speaks packets. Only direct flows go to the socket stack.
// One reader on each end, one writer to the real TUN. There is no direct
// fallback on congestion, an unsupported packet, or a disconnected xnode.
#include "mobile.h"
#include "xs_router.h"
#include "xsroute.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void wake_router(int fd) {
    while (write(fd,&(uint64_t){1},8) < 0 && errno == EINTR) {}
}

// Packet sockets and TUN are nonblocking. Under backpressure drop the
// complete packet. A partial datagram must never become a second packet.
static int forward(int fd, const uint8_t *p, size_t n) {
    ssize_t len;
    do len = write(fd,p,n); while (len < 0 && errno == EINTR);
    return len == (ssize_t)n;
}

#define BUCKETS 4096
#define WAYS 8
struct route {
    uint32_t address, original;
    uint16_t local, remote;
    uint8_t proto, action;
    time_t last;
    int closing;
};

// Keep a TCP flow on its original route even if a DNS answer expires.
// For DNS the lookup key uses the actual resolver, original is for reverse NAT.
static struct route *find_route(struct route *table, uint32_t address, uint16_t local,
                                uint16_t remote, uint8_t proto, int create) {
    unsigned hash = tun_mix32(address ^ ((unsigned)local << 16 | remote) ^ proto);
    struct route *base = table + (hash % BUCKETS) * WAYS, *empty = NULL;
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    for (int i=0; i<WAYS; ++i) {
        struct route *r = base+i;
        if (r->proto && time.tv_sec-r->last > (r->proto == 17 || r->closing ? 60 : 7200)) r->proto=0;
        if (!r->proto) empty = r;
        if (proto == r->proto && address == r->address && local == r->local && remote == r->remote) {
            r->last = time.tv_sec;
            return r;
        }
    }
    if (!create || !empty) return NULL;
    *empty = (struct route){.address=address, .local=local, .remote=remote, .proto=proto, .last=time.tv_sec};
    return empty;
}

static unsigned get16(const uint8_t *p) { return p[0]*256u+p[1]; }

// RFC 1624, updating the IPv4 checksum and the TCP/UDP pseudo-header.
static void adjust(uint8_t *sum, const uint8_t *old, const uint8_t *next, int udp) {
    if (udp && !get16(sum)) return;
    unsigned s = 65535-get16(sum);
    for (int i=0; i<4; i+=2) s += 65535-get16(old+i)+get16(next+i);
    while (s>>16) s=(s&65535)+(s>>16);
    s ^= 65535;
    if (!s && udp) s=65535;
    sum[0]=s>>8;
    sum[1]=s;
}

static void translate(uint8_t *p, int offset, uint32_t address) {
    const uint8_t *ip = (const uint8_t *)&address;
    if (!memcmp(p+offset, ip, 4)) return;
    int udp = p[9] == 17;
    adjust(p+10, p+offset, ip, 0);
    adjust(p+(p[0]&15)*4+(udp ? 6 : 16), p+offset, ip, udp);
    memcpy(p+offset, ip, 4);
}

static void reject(int tun, const struct flow_key *k, const uint8_t *p, size_t n, size_t off) {
    uint8_t reply[1500];
    size_t len;
    if (k->proto == 6) {
        if (k->tcp_flags & TCP_RST) return;
        uint32_t ack = k->seq + n-off + !!(k->tcp_flags&TCP_SYN) + !!(k->tcp_flags&TCP_FIN);
        len = tcp_build_af(reply,sizeof reply,k->v6,flow_dst_bytes(k),flow_src_bytes(k),
            k->dport,k->sport,(k->tcp_flags&TCP_ACK) ? k->ack : 0,ack,TCP_RST|TCP_ACK,
            NULL,0,0,0,-1,NULL);
    } else len = icmp_unreach_build(reply,sizeof reply,p,n);
    if (len) forward(tun,reply,len);
    atomic_fetch_add(&blocked,1);
}

static void outbound(struct packet_router *m, struct route *table, uint8_t *p, size_t n) {
    struct flow_key k = {0};
    size_t off;
    if (ip_parse(p,n,&k,&off) || k.frag) return;
    enum action act;
    if (k.v6) {
        // A spoke has only a provider-issued IPv4 address. Keep IPv6 captured.
        act = lookup(&k) == DIRECT ? DIRECT : BLOCK;
    } else {
        if (k.src != m->local) return;
        uint32_t original = k.dst;
        if (k.dport == 53) dns_target(&k);
        int syn = k.proto == 6 && (k.tcp_flags & TCP_SYN);
        struct route *r = find_route(table,k.dst,k.sport,k.dport,k.proto,syn || k.proto==17);
        if (!r || (r->action && r->original != original)) act = BLOCK;
        else {
            if (!r->action || syn) {
                r->original = original;
                r->action = lookup(&k);
                if (r->action == PROXY && !xs_src_ok(&m->peer, ntohl(k.dst))) r->action=BLOCK;
            }
            act = r->action;
            if (act == BLOCK || (k.tcp_flags & TCP_RST)) r->proto=0;
            else if (syn) r->closing=0;
            else if (k.tcp_flags & TCP_FIN) r->closing=1;
            if (act == PROXY) translate(p,16,k.dst);
        }
    }
    if (act == DIRECT) {
        forward(m->direct,p,n);
    } else if (act == PROXY) {
        int mtu = atomic_load(&m->mtu);
        if (mtu > 0 && n <= (size_t)mtu && forward(m->proxy,p,n))
            atomic_fetch_add(&uploaded,n-off);
    } else reject(m->tun,&k,p,n,off);
}

static void inbound(struct packet_router *m, struct route *table, uint8_t *p, size_t n) {
    struct flow_key k = {0};
    size_t off;
    if (ip_parse(p,n,&k,&off) || k.frag || k.v6 || k.dst != m->local) return;
    struct route *r = find_route(table,k.src,k.dport,k.sport,k.proto,0);
    if (!r || r->action != PROXY) return;
    if (k.tcp_flags & TCP_RST) r->proto=0;
    else if (k.tcp_flags & TCP_FIN) r->closing=1;
    if (k.sport == 53) {
        if (k.proto == 17) dns_learn(p+off,get16(p+off-4)-8);
        translate(p,12,r->original);
    }
    if (forward(m->tun,p,n)) atomic_fetch_add(&downloaded,n-off);
}

void *packet_loop(void *arg) {
    struct packet_router *m = arg;
    struct pollfd f[] = {{m->tun,POLLIN}, {m->direct,POLLIN}, {m->proxy,POLLIN}, {m->stop,POLLIN}};
    struct route *table = calloc(BUCKETS*WAYS, sizeof *table);
    uint8_t packet[65536];
    while (table) {
        int rc = poll(f,4,-1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) break;
        if (f[3].revents) { free(table); return NULL; }
        for (int i=0; i<3; ++i) {
            if (!f[i].revents) continue;
            if (f[i].revents & (POLLERR|POLLNVAL|POLLHUP)) goto failed;
            ssize_t n = read(f[i].fd,packet,sizeof packet);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n <= 0) goto failed;
            if (!i) outbound(m,table,packet,n);
            else if (i == 1) forward(m->tun,packet,n);
            else inbound(m,table,packet,n);
        }
    }
failed:
    free(table);
    atomic_store(&m->failed,1);
    wake_router(m->stop);
    return NULL;
}
