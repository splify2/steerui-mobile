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
#include <fcntl.h>
#include <sys/socket.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void wake_router(int fd) {
    while (write(fd,&(uint64_t){1},8) < 0 && errno == EINTR) {}
}

// Direct traffic and locally generated TUN replies are nonblocking.
// A partial datagram must never become a second packet.
static int forward(int fd, const uint8_t *p, size_t n) {
    ssize_t len;
    do len = write(fd,p,n); while (len < 0 && errno == EINTR);
    return len == (ssize_t)n;
}

// Deferred packets to the core before TUN reads pause.
#define OUT_HIGH 256
#define BUCKETS 4096
#define WAYS 8
struct route {
    uint8_t address[16], source[16], original[16], v6;
    uint16_t local, remote;
    uint8_t proto, action, fallback;
    time_t last;
    int closing;
};

// Keep a TCP flow on its original route even if a DNS answer expires.
// For DNS the lookup key uses the actual resolver, original is for reverse NAT.
static struct route *find_route(struct route *table, const struct flow_key *k, int create) {
    size_t len=flow_alen(k);
    uint32_t hash=((unsigned)k->sport << 16 | k->dport) ^ k->proto;
    for (size_t i=0;i<len;i+=4) {
        uint32_t word;
        memcpy(&word,flow_dst_bytes(k)+i,4);
        hash=tun_mix32(hash^word);
    }
    struct route *base = table + (hash % BUCKETS) * WAYS, *empty = NULL;
    time_t now = steer_boot_ms()/1000;
    for (int i=0; i<WAYS; ++i) {
        struct route *r = base+i;
        if (r->action && now-r->last > (r->proto != 6 || r->closing ? 60 : 7200)) r->action=0;
        if (!r->action) { empty = r; continue; }
        if (k->proto==r->proto && k->v6==r->v6 && k->sport==r->local && k->dport==r->remote &&
            !memcmp(r->address,flow_dst_bytes(k),len) && !memcmp(r->source,flow_src_bytes(k),len)) {
            r->last = now;
            return r;
        }
    }
    if (!create || !empty) return NULL;
    *empty = (struct route){.v6=k->v6,.local=k->sport,.remote=k->dport,.proto=k->proto,.last=now};
    memcpy(empty->address,flow_dst_bytes(k),len);
    memcpy(empty->source,flow_src_bytes(k),len);
    return empty;
}

static unsigned get16(const uint8_t *p) { return p[0]*256u+p[1]; }

// RFC 1624, updating the IPv4 checksum and the TCP/UDP pseudo-header.
static void adjust(uint8_t *sum, const uint8_t *old, const uint8_t *next, int len, int udp) {
    if (udp && !get16(sum)) return;
    unsigned s = 65535-get16(sum);
    for (int i=0; i<len; i+=2) s += 65535-get16(old+i)+get16(next+i);
    while (s>>16) s=(s&65535)+(s>>16);
    s ^= 65535;
    if (!s && udp) s=65535;
    sum[0]=s>>8;
    sum[1]=s;
}

static void translate(uint8_t *p, int inbound, const uint8_t *ip, int udp) {
    int v6=p[0]>>4==6, len=v6?16:4;
    uint8_t *old=p+(v6?8:12)+(inbound?0:len);
    if (!memcmp(old,ip,len)) return;
    int hl=v6?40:(p[0]&15)*4;
    if (v6 && p[6]==44) hl+=8;
    if (!v6) adjust(p+10,old,ip,len,0);
    adjust(p+hl+(udp?6:16),old,ip,len,udp);
    memcpy(old,ip,len);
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
    count_blocked(BLOCKED_RULE);
    if (len) forward(tun,reply,len);
    if (k->proto==6) trace_result(k,1);
}

static void frag_needed(struct packet_router *m, const struct datagram *d, int mtu) {
    const uint8_t *p=d->ip;
    // We replay existing fragments but don't split new packets, even
    // with DF clear. Never quote a reassembled header or an ICMP error.
    if (d->parts || p[0]>>4!=4) return;
    if (p[9]==1) {
        unsigned type=p[(p[0]&15)*4];
        if (type==3 || type==4 || type==5 || type==11 || type==12) return;
    }
    // Keep the core's RFC 792 quote (including IPv4 options) and addresses.
    // Only the ICMP code and next-hop MTU change from port unreachable.
    uint8_t reply[20+8+60+8], before[8];
    size_t len=icmp_unreach_build(reply,sizeof reply,p,d->len);
    if (!len) return;
    memcpy(before,reply+20,8);
    reply[21]=4;
    reply[26]=mtu>>8;
    reply[27]=mtu;
    adjust(reply+22,before,reply+20,8,0);
    if (!forward(m->tun,reply,len)) atomic_fetch_add(&m->tun_failed,1);
}

// ip_parse is a TCP/UDP parser. Other IPv4 protocols have no ports in
// Steer policy. Never reinterpret an invalid TCP/UDP header as raw IP.
static int parse(const struct datagram *d, struct flow_key *k, size_t *off) {
    const uint8_t *p=d->ip;
    if (p[0]>>4==6 && d->len>=48 && p[6]==58 && get16(p+4)+40==d->len) {
        k->v6=1;
        k->proto=58;
        memcpy(k->src6,p+8,16);
        memcpy(k->dst6,p+24,16);
        *off=40;
        return 1;
    }
    if (p[0]>>4==6 || p[9]==6 || p[9]==17) return !ip_parse(p,d->len,k,off) && !k->frag;
    k->proto=p[9];
    memcpy(&k->src,p+12,4);
    memcpy(&k->dst,p+16,4);
    *off=(p[0]&15)*4;
    return k->proto!=1 || d->len>=*off+8;
}

// Do not count unrouteable packets as uploaded. Peer selection (longest
// prefix) and inbound source authentication are performed by awg_run_fd.
static int allowed(struct packet_router *m, const struct flow_key *k) {
    if (!m->awg) return !k->v6 && xs_src_ok(&m->peer,ntohl(k->dst));
    int family=k->v6?AF_INET6:AF_INET;
    const struct awg_conf *c=m->awg;
    size_t i=0;
    for (;i<c->addr_n;i++)
        if (c->addr[i].family==family && !memcmp(c->addr[i].addr,flow_src_bytes(k),flow_alen(k))) break;
    if (i==c->addr_n) return 0;
    const uint8_t *ip=flow_dst_bytes(k);
    for (i=0;i<c->aips_n;i++) {
        const struct awg_prefix *a=c->aips+i;
        unsigned n=a->cidr/8, bits=a->cidr%8;
        if (a->family==family && !memcmp(a->addr,ip,n) &&
            (!bits || !((a->addr[n]^ip[n])>>(8-bits)))) return 1;
    }
    return 0;
}

int awg_dns_allowed(struct packet_router *m) {
    struct flow_key k={0};
    dns_target(&k);
    for (size_t i=0;i<m->awg->addr_n;i++) {
        const struct awg_prefix *a=m->awg->addr+i;
        if (a->family!=(k.v6?AF_INET6:AF_INET)) continue;
        memcpy(k.src6,a->addr,flow_alen(&k));
        return allowed(m,&k);
    }
    return 0;
}

enum burst_action { BURST_NEXT, BURST_END };

static enum burst_action outbound(struct packet_router *m, struct route *table, struct out_queue *queue, struct datagram *d) {
    struct flow_key k = {0};
    size_t off;
    if (!parse(d,&k,&off)) return BURST_NEXT;
    uint8_t *p=d->ip;
    struct flow_key orig=k;
    trace_start(&orig,d->len-off);
    enum action act;
    if (k.v6 && !m->awg) {
        // xs_conf (including AllowedIPs) and the hub support IPv4 only.
        act = lookup(&k) == DIRECT ? DIRECT : BLOCK;
    } else {
        if (!m->awg && k.src != m->local) return BURST_NEXT;
        if (k.dport == 53) dns_target(&k);
        int syn = k.proto == 6 && (k.tcp_flags & TCP_SYN);
        struct route *r = k.v6==orig.v6 ? find_route(table,&k,syn || k.proto!=6) : NULL;
        if (!r || (r->action && memcmp(r->original,flow_dst_bytes(&orig),flow_alen(&orig)))) act = BLOCK;
        else {
            if (!r->action || syn || k.proto!=6) {
                memcpy(r->original,flow_dst_bytes(&orig),flow_alen(&orig));
                r->action = lookup(&k);
                if (r->action == PROXY && !allowed(m,&k)) r->action=BLOCK;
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
            if (act == PROXY && k.dport==53) translate(p,0,flow_dst_bytes(&k),k.proto==17);
        }
    }
    trace_route(&orig,act);
    if (act == DIRECT && (k.proto==6 || k.proto==17)) {
        // The socket stack needs one complete packet. It also maps DNS to
        // the configured resolver, keeping the original address for replies.
        forward(m->direct,p,d->len);
    } else if (act == PROXY) {
        struct proxy_send proxy={.mtu=&m->mtu,.queue=queue};
        switch (send_datagram_fd(m->proxy,d,&proxy)) {
        case DG_SENT:
            atomic_fetch_add(&uploaded,d->len-off);
            if (m->awg) atomic_fetch_add(&m->tx,d->len);
            if (d->len>off) trace_sent(&orig);
            break;
        case DG_DOWN: count_blocked(BLOCKED_DOWN); break;
        case DG_QUEUE: count_blocked(BLOCKED_QUEUE); break;
        case DG_SIZE:
            count_blocked(BLOCKED_SIZE);
            // Quote the client's DNS destination and transport checksum.
            if (k.dport==53) translate(p,0,flow_dst_bytes(&orig),k.proto==17);
            frag_needed(m,d,proxy.limit);
            break;
        case DG_ERROR: count_blocked(BLOCKED_OTHER); break;
        }
        // Stop reading TUN once the core lags; its replies keep flowing.
        if (out_queue_len(queue)>=OUT_HIGH) return BURST_END;
    } else if (k.proto==6 || k.proto==17) reject(m->tun,&orig,p,d->len,off);
    else count_blocked(BLOCKED_RULE);
    return BURST_NEXT;
}

// ICMP errors can come from an intermediate router. Match the quoted
// outbound flow, including its ports, before admitting such a packet.
static struct route *quoted(struct route *table, const uint8_t *ip, size_t n, const struct flow_key *outer) {
    struct flow_key k={.v6=outer->v6};
    if (k.v6) {
        if (n<48 || ip[0]>>4!=6) return NULL;
        k.proto=ip[6];
        memcpy(k.src6,ip+8,16);
        memcpy(k.dst6,ip+24,16);
    } else {
        if (n<28 || ip[0]>>4!=4 || (get16(ip+6)&8191)) return NULL;
        k.proto=ip[9];
        memcpy(&k.src,ip+12,4);
        memcpy(&k.dst,ip+16,4);
    }
    if (memcmp(flow_src_bytes(&k),flow_dst_bytes(outer),flow_alen(&k))) return NULL;
    unsigned hl=k.v6?40:(ip[0]&15)*4;
    if (hl<20 || hl+8>n) return NULL;
    if (k.proto==6 || k.proto==17) {
        k.sport=get16(ip+hl);
        k.dport=get16(ip+hl+2);
    }
    return find_route(table,&k,0);
}

static void inbound(struct packet_router *m, struct route *table, struct datagram *d) {
    struct flow_key k = {0};
    size_t off;
    uint8_t *p=d->ip;
    if (!parse(d,&k,&off)) return;
    if (!m->awg && (k.v6 || k.dst!=m->local || !xs_src_ok(&m->peer,ntohl(k.src)))) return;
    struct flow_key orig={.v6=k.v6,.proto=k.proto,.sport=k.dport,.dport=k.sport};
    memcpy(orig.src6,flow_dst_bytes(&k),flow_alen(&k));
    memcpy(orig.dst6,flow_src_bytes(&k),flow_alen(&k));
    struct route *r;
    if ((!k.v6 && k.proto==1 && (p[off]==3 || p[off]==11 || p[off]==12)) ||
        (k.v6 && k.proto==58 && p[off]<128))
        r=quoted(table,p+off+8,d->len-off-8,&k);
    else r=find_route(table,&orig,0);
    if (!r || r->action!=PROXY || r->fallback) return;
    if (k.tcp_flags & TCP_RST) r->action=0;
    else if (k.tcp_flags & TCP_FIN) r->closing=1;
    if (k.sport == 53) {
        if (k.proto == 17) dns_learn(p+off,get16(p+off-4)-8);
        translate(p,1,r->original,k.proto==17);
    }
    if (send_datagram_fd(m->tun,d,NULL)==DG_SENT) {
        atomic_fetch_add(&downloaded,d->len-off);
        if (m->awg) atomic_fetch_add(&m->rx,d->len);
        if (d->len>off || (k.tcp_flags&TCP_RST)) {
            memcpy(orig.dst6,r->original,flow_alen(&orig));
            trace_result(&orig,k.tcp_flags&TCP_RST);
        }
    } else atomic_fetch_add(&m->tun_failed,1);
}

void *packet_loop(void *arg) {
    struct packet_router *m = arg;
    struct pollfd f[] = {{m->tun,POLLIN}, {m->direct,POLLIN}, {m->proxy,POLLIN}, {m->stop,POLLIN}};
    // A VpnService TUN returns one packet per read. Drain a bounded burst
    // per poll, leaving blocking descriptors and the AWG path unchanged.
    int flags = fcntl(m->tun,F_GETFL);
    int burst = !m->awg && flags>=0 && (flags&O_NONBLOCK) ? 32 : 1;
    if (!m->awg) {
        // AF_UNIX datagram capacity is set on the sending end.
        int cap = 1<<20;
        (void)setsockopt(m->proxy,SOL_SOCKET,SO_SNDBUF,&cap,sizeof cap);
    }
    struct route *table = calloc(BUCKETS*WAYS, sizeof *table);
    uint8_t packet[65536];
    struct fragment_cache *cache=fragments_new();
    struct out_queue *queue=out_queue_new();
    while (table && cache && queue) {
        // Outbound backpressure never blocks this thread: the core's replies
        // (downloads) are read on every pass, while TUN waits until the
        // queue to the core drains below the high mark.
        size_t waiting=out_queue_len(queue);
        f[0].events = waiting>=OUT_HIGH ? 0 : POLLIN;
        f[2].events = POLLIN | (waiting ? POLLOUT : 0);
        int rc = poll(f,4,waiting ? 50 : -1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) break;
        if (f[3].revents) goto stopped;
        if (waiting) {
            long lost=out_queue_flush(queue,m->proxy,steer_mono_ms());
            if (lost<0) goto failed;
            while (lost-- > 0) count_blocked(BLOCKED_QUEUE);
        }
        if (atomic_load(&m->mtu)<=0 && out_queue_len(queue)) {
            for (size_t n=out_queue_len(queue); n; --n) count_blocked(BLOCKED_DOWN);
            out_queue_clear(queue);
        }
        for (int i=0; i<3; ++i) {
            if (!(f[i].revents & (f[i].events|POLLERR|POLLNVAL|POLLHUP))) continue;
            if (f[i].revents & (POLLERR|POLLNVAL|POLLHUP)) goto failed;
            if (!(f[i].revents & POLLIN)) continue;
            int budget = i==0 ? burst : i==2 ? 64 : 1;
            for (int j=0; j<budget; ++j) {
                ssize_t n;
                do n=read(f[i].fd,packet,sizeof packet); while (n<0 && errno==EINTR);
                if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) break;
                if (n<=0) goto failed;
                if (i==1) { forward(m->tun,packet,n); continue; }
                struct datagram d={.ip=packet,.len=n};
                if (packet[0]>>4!=6 && !collect_ipv4(cache,&d,i==2)) continue;
                if (!i) {
                    if (outbound(m,table,queue,&d)==BURST_END) break;
                } else inbound(m,table,&d);
            }
        }
    }
failed:
    atomic_store(&m->failed,1);
    wake_router(m->stop);
stopped:
    out_queue_free(queue);
    fragments_free(cache);
    free(table);
    return NULL;
}
