#include "ip_frag.h"
#include "monotime.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SLOTS 16
#define PIECES 128
// A deferred packet older than this is useless to TCP and stale for DNS.
#define QUEUE_AGE_MS 200
#define QUEUE_PACKETS 1024
#define QUEUE_BYTES (1u<<20)
struct piece {
    uint16_t start, size;
    uint8_t header[60];
};
struct fragments {
    int64_t until;
    unsigned count, bytes, end, highest;
    int inbound;
    uint8_t first[60];
    struct piece part[PIECES];
    uint8_t data[60 + 65535];
};
struct fragment_cache { struct fragments slots[SLOTS]; };

struct fragment_cache *fragments_new(void) { return calloc(1,sizeof(struct fragment_cache)); }
void fragments_free(struct fragment_cache *cache) { free(cache); }

static unsigned word(const uint8_t *p) { return p[0]*256u + p[1]; }
static size_t header(const uint8_t *p) { return (p[0]&15)*4; }
static void checksum(uint8_t *ip) {
    unsigned sum=0;
    ip[10]=ip[11]=0;
    for (size_t i=0;i<header(ip);i+=2) sum+=word(ip+i);
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    ip[10]=(~sum)>>8;
    ip[11]=~sum;
}

int collect_ipv4(struct fragment_cache *cache, struct datagram *d, int inbound) {
    uint8_t *ip=d->ip;
    size_t hl=header(ip);
    if (d->len<20 || ip[0]>>4!=4 || hl<20 || hl>d->len || word(ip+2)!=d->len) return 0;
    unsigned flags=word(ip+6);
    if (!(flags & 0x3fff)) return 1;
    unsigned off=(flags&8191)*8, more=flags&8192, size=d->len-hl, end=off+size;
    if (!size || (more && size%8) || end>65535-20 || (flags&0xc000)) return 0;
    int64_t now=steer_boot_ms();
    struct fragments *f=NULL, *oldest=cache->slots;
    for (int i=0;i<SLOTS;i++) {
        struct fragments *v=cache->slots+i;
        const uint8_t *h=v->part[0].header;
        if (v->until<oldest->until) oldest=v;
        if (v->until>now && v->inbound==inbound && h[9]==ip[9] &&
            word(h+4)==word(ip+4) && !memcmp(h+12,ip+12,8)) { f=v; break; }
    }
    if (!f) {
        f=oldest;
        f->count=f->end=f->bytes=f->highest=0;
        f->first[0]=0;
        f->inbound=inbound;
        f->until=now+30000;
    }
    // Never let two different headers decide ports and actual payload.
    if (f->count==PIECES || (f->end && (end>=f->end || !more)) ||
        (!more && end<=f->highest)) goto drop;
    for (unsigned i=0;i<f->count;i++) {
        struct piece *part=f->part+i;
        if (off<part->start+part->size && end>part->start) goto drop;
    }
    if (end>f->highest) f->highest=end;
    struct piece *part=f->part+f->count++;
    part->start=off;
    part->size=size;
    memcpy(part->header,ip,hl);
    memcpy(f->data+60+off,ip+hl,size);
    if (!off) memcpy(f->first,ip,hl);
    if (!more) f->end=end;
    f->bytes+=size;
    if (!f->end || f->bytes!=f->end) return 0;
    hl=header(f->first);
    if (!hl || hl+f->end>65535) goto drop;
    f->until=0; // the single reader finishes replay before the next collect
    d->parts=f;
    d->len=hl+f->end;
    d->ip=ip=f->data+60-hl;
    memcpy(ip,f->first,hl);
    ip[2]=d->len>>8;
    ip[3]=d->len;
    ip[6]=ip[7]=0;
    checksum(ip);
    return 1;
drop:
    f->until=0;
    return 0;
}

struct queued {
    struct queued *next;
    int64_t at;
    size_t n;
    uint8_t data[];
};
struct out_queue {
    struct queued *head, *tail;
    size_t count, bytes;
};

struct out_queue *out_queue_new(void) { return calloc(1,sizeof(struct out_queue)); }
size_t out_queue_len(const struct out_queue *q) { return q->count; }

static void pop(struct out_queue *q) {
    struct queued *e=q->head;
    q->head=e->next;
    if (!q->head) q->tail=NULL;
    q->count--;
    q->bytes-=e->n;
    free(e);
}
void out_queue_clear(struct out_queue *q) { while (q && q->head) pop(q); }
void out_queue_free(struct out_queue *q) { out_queue_clear(q); free(q); }

long out_queue_flush(struct out_queue *q, int fd, int64_t now) {
    long dropped=0;
    while (q->head) {
        struct queued *e=q->head;
        if (now-e->at>QUEUE_AGE_MS) { pop(q); dropped++; continue; }
        ssize_t len;
        do len=write(fd,e->data,e->n); while (len<0 && errno==EINTR);
        if (len<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==ENOBUFS)) break;
        if (len<0 && errno!=EMSGSIZE) return -1;
        if (len<0) dropped++;
        pop(q);
    }
    return dropped;
}

static enum datagram_result enqueue(struct out_queue *q, const uint8_t *p, size_t n) {
    if (q->count>=QUEUE_PACKETS || q->bytes+n>QUEUE_BYTES) return DG_QUEUE;
    struct queued *e=malloc(sizeof *e+n);
    if (!e) return DG_QUEUE;
    e->next=NULL;
    e->at=steer_mono_ms();
    e->n=n;
    memcpy(e->data,p,n);
    if (q->tail) q->tail->next=e; else q->head=e;
    q->tail=e;
    q->count++;
    q->bytes+=n;
    return DG_SENT;
}

static enum datagram_result packet_write(int fd, const uint8_t *p, size_t n, struct proxy_send *proxy) {
    if (proxy) {
        proxy->limit=atomic_load(proxy->mtu);
        if (proxy->limit<=0) return DG_DOWN;
        if (n>(size_t)proxy->limit) return DG_SIZE;
        // Never overtake packets that are already waiting.
        if (proxy->queue && proxy->queue->head) return enqueue(proxy->queue,p,n);
    }
    ssize_t len;
    do len=write(fd,p,n); while (len<0 && errno==EINTR);
    if (len>=0) return len==(ssize_t)n ? DG_SENT : DG_ERROR;
    if (proxy && proxy->queue && (errno==EAGAIN || errno==EWOULDBLOCK || errno==ENOBUFS))
        return enqueue(proxy->queue,p,n);
    if (proxy && (errno==EAGAIN || errno==EWOULDBLOCK || errno==ENOBUFS)) return DG_QUEUE;
    return DG_ERROR;
}

enum datagram_result send_datagram_fd(int fd, const struct datagram *d, struct proxy_send *proxy) {
    const struct fragments *f=d->parts;
    if (!f) return packet_write(fd,d->ip,d->len,proxy);
    if (proxy) {
        // Check every original fragment before sending the first one.
        proxy->limit=atomic_load(proxy->mtu);
        if (proxy->limit<=0) return DG_DOWN;
        for (unsigned i=0;i<f->count;i++)
            if (header(f->part[i].header)+f->part[i].size>(size_t)proxy->limit) return DG_SIZE;
    }
    for (unsigned i=0;i<f->count;i++) {
        const struct piece *part=f->part+i;
        uint8_t packet[65535];
        size_t hl=header(part->header);
        memcpy(packet,part->header,hl);
        memcpy(packet+12,d->ip+12,8); // DNS NAT applies to every fragment
        checksum(packet);
        memcpy(packet+hl,f->data+60+part->start,part->size);
        enum datagram_result result=packet_write(fd,packet,hl+part->size,proxy);
        if (result!=DG_SENT) return result;
    }
    return DG_SENT;
}
