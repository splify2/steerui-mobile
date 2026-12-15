// The pool has no public flush API. Compile the archived source here so
// its owner alone can retire old paths before accepting new requests.
// No external thread touches a connection or a borrowed descriptor.
#define _GNU_SOURCE
#include <poll.h>
#include <pthread.h>
#include "trxmux.h"
#include "trace.h"

struct session;
struct conn;
static void associate(const void *key, unsigned id);
static unsigned token(const void *key);
static void headers(struct session *s, struct conn *c);
static int owner_poll(struct pollfd *fds,nfds_t n,int ms);
static int acquire_lock(pthread_mutex_t *mutex,const char *caller);

// Carry the anonymous request number across the installer -> owner -> dial
// thread handoffs. The arguments of all core calls are passed unchanged.
#define xh_prepare(...) (associate(s,trace_dial_id), xh_prepare(__VA_ARGS__))
#define xh_copy_node(...) (associate(c,token(s)), xh_copy_node(__VA_ARGS__))
#define tr_link_open(...) (trace_dial_id=token(c), tr_link_open(__VA_ARGS__))
#define xh_headers(...) (headers(s,c), xh_headers(__VA_ARGS__))
#define poll owner_poll
#define pthread_mutex_lock(m) acquire_lock(m,__func__)
#include "trxmux.c"
#undef pthread_mutex_lock
#undef poll
#undef xh_headers
#undef tr_link_open
#undef xh_copy_node
#undef xh_prepare

static int retire;
void xm_network_changed(void) {
    pthread_mutex_lock(&lock);
    if (wake_fd>=0) {
        retire=1;
        wake();
    }
    pthread_mutex_unlock(&lock);
}

// owner takes lock immediately before draining incoming. A network change
// can race the return from poll. Consuming it at this boundary keeps the
// first fresh request off the retired pool even when both wakes coalesce.
static int acquire_lock(pthread_mutex_t *mutex,const char *caller) {
    int rc=pthread_mutex_lock(mutex);
    if (!rc && mutex==&lock && !strcmp(caller,"owner") && retire) {
        retire=0;
        for (struct conn *c=conns;c;c=c->next) {
            c->expiry=0;
            if (c->state!=DIAL) c->failure=TR_EIO;
        }
        // A dial thread may still own its link. Release the reservations
        // normally, let activate collect it, and never reuse it.
        for (struct session *s=sessions;s;s=s->next) s->error=TR_EIO;
    }
    return rc;
}

static struct association {
    uintptr_t key;
    unsigned id;
    int ping, retry;
    int64_t created;
} map[512];
static pthread_mutex_t map_lock=PTHREAD_MUTEX_INITIALIZER;

static struct association *entry(const void *key) {
    for (unsigned i=0;i<512;i++) if (map[i].key==(uintptr_t)key) return map+i;
    return NULL;
}

static void associate(const void *key,unsigned id) {
    if (!atomic_load(&tracing)) return;
    pthread_mutex_lock(&map_lock);
    static unsigned cursor;
    struct association *a=entry(key);
    if (!a) a=map+(cursor++%512);
    *a=(struct association){.key=(uintptr_t)key,.id=id,.created=now_ms()};
    pthread_mutex_unlock(&map_lock);
}

static unsigned token(const void *key) {
    if (!atomic_load(&tracing)) return 0;
    pthread_mutex_lock(&map_lock);
    struct association *a=entry(key);
    unsigned id=a?a->id:0;
    pthread_mutex_unlock(&map_lock);
    return id;
}

static void observe(struct session *s,struct conn *c,int ready) {
    if (!c) return;
    pthread_mutex_lock(&map_lock);
    struct association *a=entry(s);
    if (a && a->id) {
        if (s->retried && !a->retry) {
            trace_stage(a->id,"xmux · путь не ответил, повтор");
            a->retry=1;
            a->ping=0;
        }
        if (c->check_until && !a->ping) {
            char text[96];
            snprintf(text,sizeof text,"xmux · PING, простой %lld мс",(long long)(now_ms()-c->last_read));
            trace_stage(a->id,text);
            a->ping=1;
        }
        if (ready) {
            if (a->ping) trace_stage(a->id,"xmux · PING ACK");
            a->ping=0;
            struct association *link=entry(c);
            char text[128];
            if (link)
                snprintf(text,sizeof text,"xmux · %s соединение, возраст %lld мс",
                         c->last?"повторное":"новое",(long long)(now_ms()-link->created));
            else snprintf(text,sizeof text,"xmux · %s соединение",c->last?"повторное":"новое");
            trace_stage(a->id,text);
        }
    }
    pthread_mutex_unlock(&map_lock);
}

static void headers(struct session *s,struct conn *c) {
    if (atomic_load(&tracing) && !s->posts) observe(s,c,1);
}

static int owner_poll(struct pollfd *fds,nfds_t n,int ms) {
    if (atomic_load(&tracing)) {
        for (struct session *s=sessions;s;s=s->next) if (!s->opened) {
            observe(s,s->down,0);
            if (s->up!=s->down) observe(s,s->up,0);
        }
    }
    return poll(fds,n,ms);
}
