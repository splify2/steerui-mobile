// The fd client speaks packets. Only direct flows go to the socket stack.
// Only a confirmed path failure can enable the opt-in direct route.
#include "ip_frag.h"
#include "monotime.h"
#include "mobile.h"
#include "trace.h"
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
    uint8_t proto, action, fallback;
    time_t last;
    int closing;
};

// Keep a TCP flow on its original route even if a DNS answer expires.
// For DNS the lookup key uses the actual resolver, original is for reverse NAT.
static struct route *find_route(struct route *table, uint32_t address, uint16_t local,
                                uint16_t remote, uint8_t proto, int create) {
    unsigned hash = tun_mix32(address ^ ((unsigned)local << 16 | remote) ^ proto);
    struct route *base = table + (hash % BUCKETS) * WAYS, *empty = NULL;
    time_t now = steer_boot_ms()/1000;
    for (int i=0; i<WAYS; ++i) {
        struct route *r = base+i;
        if (r->action && now-r->last > (r->proto != 6 || r->closing ? 60 : 7200)) r->action=0;
        if (!r->action) { empty = r; continue; }
        if (proto == r->proto && address == r->address && local == r->local && remote == r->remote) {
            r->last = now;
            return r;
        }
    }
    if (!create || !empty) return NULL;
    *empty = (struct route){.address=address, .local=local, .remote=remote, .proto=proto, .last=now};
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
    if (k->proto==6) trace_result(k,1);
    atomic_fetch_add(&blocked,1);
}

// ip_parse is a TCP/UDP parser. Other IPv4 protocols have no ports in
// Steer policy. Never reinterpret an invalid TCP/UDP header as raw IP.
static int parse(const struct datagram *d, struct flow_key *k, size_t *off) {
    const uint8_t *p=d->ip;
    if (p[0]>>4==6 || p[9]==6 || p[9]==17) return !ip_parse(p,d->len,k,off) && !k->frag;
    k->proto=p[9];
    memcpy(&k->src,p+12,4);
    memcpy(&k->dst,p+16,4);
    *off=(p[0]&15)*4;
    return k->proto!=1 || d->len>=*off+8;
}

static void outbound(struct packet_router *m, struct route *table, struct datagram *d) {
    struct flow_key k = {0};
    size_t off;
    if (!parse(d,&k,&off)) return;
    uint8_t *p=d->ip;
    struct flow_key orig=k;
    trace_start(&orig,d->len-off);
    enum action act;
    if (k.v6) {
        // xs_conf (including AllowedIPs) and the hub support IPv4 only.
        act = lookup(&k) == DIRECT ? DIRECT : BLOCK;
    } else {
        if (k.src != m->local) return;
        uint32_t original = k.dst;
        if (k.dport == 53) dns_target(&k);
        int syn = k.proto == 6 && (k.tcp_flags & TCP_SYN);
        struct route *r = find_route(table,k.dst,k.sport,k.dport,k.proto,syn || k.proto!=6);
        if (!r || (r->action && r->original != original)) act = BLOCK;
        else {
            if (!r->action || syn || k.proto!=6) {
                r->original = original;
                r->action = lookup(&k);
                if (r->action == PROXY && !xs_src_ok(&m->peer, ntohl(k.dst))) r->action=BLOCK;
                r->fallback = r->action==PROXY && (k.proto==6 || k.proto==17) &&
                    atomic_load(&m->outage) && atomic_load(&m->allow_direct);
            }
            act = r->action;
            if (r->fallback) {
                act = atomic_load(&m->outage) && atomic_load(&m->allow_direct) ? DIRECT : BLOCK;
            }
            if (act == BLOCK || (k.tcp_flags & TCP_RST)) r->action=0;
            else if (syn) r->closing=0;
            else if (k.tcp_flags & TCP_FIN) r->closing=1;
            if (act == PROXY && k.dport==53) translate(p,16,k.dst);
        }
    }
    trace_route(&orig,act);
    if (act == DIRECT && (k.proto==6 || k.proto==17)) {
        // The socket stack needs one complete packet. It also maps DNS to
        // the configured resolver, keeping the original address for replies.
        forward(m->direct,p,d->len);
    } else if (act == PROXY) {
        int mtu = atomic_load(&m->mtu);
        if (mtu > 0 && send_datagram_fd(m->proxy,d,mtu)) {
            atomic_fetch_add(&uploaded,d->len-off);
            if (d->len>off) trace_sent(&orig);
        } else atomic_fetch_add(&blocked,1);
    } else if (k.proto==6 || k.proto==17) reject(m->tun,&k,p,d->len,off);
    else atomic_fetch_add(&blocked,1);
}

// ICMP errors can come from an intermediate router. Match the quoted
// outbound flow, including its ports, before admitting such a packet.
static struct route *quoted(struct route *table, const uint8_t *ip, size_t n, uint32_t local) {
    if (n<28 || ip[0]>>4!=4 || memcmp(ip+12,&local,4) || (get16(ip+6)&8191)) return NULL;
    unsigned hl=(ip[0]&15)*4;
    if (hl<20 || hl+8>n) return NULL;
    uint32_t dst;
    memcpy(&dst,ip+16,4);
    int ports=ip[9]==6 || ip[9]==17;
    return find_route(table,dst,ports?get16(ip+hl):0,ports?get16(ip+hl+2):0,ip[9],0);
}

static void inbound(struct packet_router *m, struct route *table, struct datagram *d) {
    struct flow_key k = {0};
    size_t off;
    uint8_t *p=d->ip;
    if (!parse(d,&k,&off) || k.v6 || k.dst!=m->local || !xs_src_ok(&m->peer,ntohl(k.src))) return;
    struct route *r;
    if (k.proto==1 && (p[off]==3 || p[off]==11 || p[off]==12))
        r=quoted(table,p+off+8,d->len-off-8,m->local);
    else r=find_route(table,k.src,k.dport,k.sport,k.proto,0);
    if (!r || r->action!=PROXY || r->fallback) return;
    if (k.tcp_flags & TCP_RST) r->action=0;
    else if (k.tcp_flags & TCP_FIN) r->closing=1;
    if (k.sport == 53) {
        if (k.proto == 17) dns_learn(p+off,get16(p+off-4)-8);
        translate(p,12,r->original);
    }
    if (send_datagram_fd(m->tun,d,65535)) {
        atomic_fetch_add(&downloaded,d->len-off);
        if (d->len>off || (k.tcp_flags&TCP_RST)) {
            struct flow_key orig={.src=m->local,.dst=r->original,.proto=k.proto,.sport=k.dport,.dport=k.sport};
            trace_result(&orig,k.tcp_flags&TCP_RST);
        }
    }
}

void *packet_loop(void *arg) {
    struct packet_router *m = arg;
    struct pollfd f[] = {{m->tun,POLLIN}, {m->direct,POLLIN}, {m->proxy,POLLIN}, {m->stop,POLLIN}};
    struct route *table = calloc(BUCKETS*WAYS, sizeof *table);
    uint8_t packet[65536];
    struct fragment_cache *cache=fragments_new();
    while (table && cache) {
        int rc = poll(f,4,-1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) break;
        if (f[3].revents) { free(table); fragments_free(cache); return NULL; }
        for (int i=0; i<3; ++i) {
            if (!f[i].revents) continue;
            if (f[i].revents & (POLLERR|POLLNVAL|POLLHUP)) goto failed;
            ssize_t n = read(f[i].fd,packet,sizeof packet);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n <= 0) goto failed;
            if (i==1) { forward(m->tun,packet,n); continue; }
            struct datagram d={.ip=packet,.len=n};
            if (packet[0]>>4!=6 && !collect_ipv4(cache,&d,i==2)) continue;
            if (!i) outbound(m,table,&d);
            else inbound(m,table,&d);
        }
    }
failed:
    fragments_free(cache);
    free(table);
    atomic_store(&m->failed,1);
    wake_router(m->stop);
    return NULL;
}
