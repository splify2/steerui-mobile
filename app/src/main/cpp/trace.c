// Fixed-size, opt-in timeline. Addresses are used only for in-memory matching.
// Only literal stage names, sequence numbers and timings reach the journal.
#define _GNU_SOURCE
#include "jni_mobile.h"
#include "mobile.h"
#include "trace.h"
#include "monotime.h"
#include <netdb.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define FLOWS 512
#define LINES 200
#define WIDTH 224
#define IDLE_MS 25000
static struct sample {
    struct flow_key key;
    unsigned id;
    int64_t start, last;
    int done, routed, sent;
} flows[FLOWS];
static char lines[LINES][WIDTH];
static unsigned head, count, serial;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static const char *networks[]={"?","Wi-Fi","LTE/моб.","Ethernet","другая","нет"};
static unsigned network;
static int screen;
atomic_int tracing, xs_packets;
_Thread_local unsigned trace_dial_id;

static struct sample *slot(const struct flow_key *k) {
    unsigned h=tun_mix32(k->src^k->dst^((unsigned)k->sport<<16|k->dport)^k->proto);
    return flows+(h%FLOWS);
}

static int matches(const struct sample *s,const struct flow_key *k) {
    return s->id && k->proto==s->key.proto && k->v6==s->key.v6 &&
        k->sport==s->key.sport && k->dport==s->key.dport &&
        !memcmp(flow_src_bytes(k),flow_src_bytes(&s->key),flow_alen(k)) &&
        !memcmp(flow_dst_bytes(k),flow_dst_bytes(&s->key),flow_alen(k));
}

static void event(struct sample *s,const char *label) {
    int64_t now=steer_boot_ms();
    snprintf(lines[head],WIDTH,"#%u +%lld мс · %s · t=%lld u=%lld · %s · экран %s",
             s?s->id:0,(long long)(s?now-s->start:0),label,(long long)now,
             (long long)steer_mono_ms(),networks[network],screen?"вкл":"выкл");
    head=(head+1)%LINES;
    if (count<LINES) count++;
}

JNIEXPORT void JNICALL JNI(traceContext)(JNIEnv *env,jclass cls,jboolean enabled,jint net,jboolean on) {
    pthread_mutex_lock(&lock);
    int changed=atomic_exchange(&tracing,enabled)!=enabled;
    screen=on;
    network=net>=0 && net<6 ? net : 0;
    if (!enabled) {
        memset(flows,0,sizeof flows);
        count=head=0;
    } else event(NULL,changed?"Замер включён":"Состояние телефона");
    pthread_mutex_unlock(&lock);
}

JNIEXPORT jbyteArray JNICALL JNI(traceRead)(JNIEnv *env,jclass cls) {
    pthread_mutex_lock(&lock);
    char *text=count?malloc(count*(WIDTH+1)+1):NULL;
    if (text) {
        size_t used=0;
        while (count) {
            unsigned i=(head+LINES-count--)%LINES;
            size_t n=strlen(lines[i]);
            memcpy(text+used,lines[i],n);
            used+=n;
            text[used++]='\n';
        }
        text[used]=0;
    }
    pthread_mutex_unlock(&lock);
    jbyteArray result=text?bytes(env,text):NULL;
    free(text);
    return result;
}

void trace_start(const struct flow_key *k,size_t payload) {
    if (!atomic_load(&tracing)) return;
    if (k->proto==6 && !payload && !(k->tcp_flags&(TCP_SYN|TCP_RST))) return;
    pthread_mutex_lock(&lock);
    struct sample *s=slot(k);
    int64_t now=steer_boot_ms();
    if (!atomic_load(&tracing)) goto done;
    if (k->tcp_flags&TCP_RST) {
        if (matches(s,k)) { event(s,"RST приложения"); s->done=1; }
        goto done;
    }
    int same=matches(s,k);
    if (!same || now-s->last>=IDLE_MS || ((k->tcp_flags&TCP_SYN) && s->done)) {
        int64_t idle=same?now-s->last:0;
        *s=(struct sample){.key=*k,.start=now,.id=++serial};
        char label[96];
        snprintf(label,sizeof label,"TUN %s · пауза %lld мс",k->dport==53?"DNS":
                 k->proto==17?"UDP":k->proto!=6?"IP":(k->tcp_flags&TCP_SYN)?"SYN":"TCP",
                 (long long)idle);
        event(s,label);
    }
    s->last=now;
done:
    pthread_mutex_unlock(&lock);
}

unsigned trace_id(const struct flow_key *k) {
    if (!atomic_load(&tracing)) return 0;
    pthread_mutex_lock(&lock);
    struct sample *s=slot(k);
    unsigned id=matches(s,k) && !s->done ? s->id : 0;
    pthread_mutex_unlock(&lock);
    return id;
}

void trace_stage(unsigned id,const char *label) {
    if (!id || !atomic_load(&tracing)) return;
    pthread_mutex_lock(&lock);
    for (int i=0;i<FLOWS;i++) if (flows[i].id==id && !flows[i].done) {
        event(flows+i,label);
        break;
    }
    pthread_mutex_unlock(&lock);
}

void trace_route(const struct flow_key *k,int action) {
    if (!atomic_load(&tracing)) return;
    pthread_mutex_lock(&lock);
    struct sample *s=slot(k);
    if (matches(s,k) && !s->done && !s->routed) {
        event(s,action==PROXY?"Прокси":action==DIRECT?"Напрямую":"Блок");
        s->routed=1;
    }
    pthread_mutex_unlock(&lock);
}

void trace_sent(const struct flow_key *k) {
    if (!atomic_load(&tracing)) return;
    pthread_mutex_lock(&lock);
    struct sample *s=slot(k);
    if (matches(s,k) && !s->done && !s->sent) {
        event(s,k->dport==53?"Запрос DNS передан":"Данные переданы транспорту");
        s->sent=1;
    }
    pthread_mutex_unlock(&lock);
}

void trace_result(const struct flow_key *k,int rst) {
    if (!atomic_load(&tracing)) return;
    pthread_mutex_lock(&lock);
    struct sample *s=slot(k);
    if (matches(s,k) && (!s->done || rst)) {
        event(s,rst?"RST":k->dport==53?"Ответ DNS":"Первый ответ");
        s->done=1;
    }
    pthread_mutex_unlock(&lock);
}

ssize_t __real_tun_read_packet(struct tun_dev *,unsigned char *,size_t);
ssize_t __wrap_tun_read_packet(struct tun_dev *tun,unsigned char *p,size_t cap) {
    ssize_t n=__real_tun_read_packet(tun,p,cap);
    if (n>0 && atomic_load(&tracing) && !atomic_load(&xs_packets)) {
        struct flow_key k={0};
        size_t off;
        if (!ip_parse(p,n,&k,&off)) trace_start(&k,n-off);
    }
    return n;
}

static void check_reset(const uint8_t *p,size_t n) {
    if (!atomic_load(&tracing)) return;
    struct flow_key k={0};
    if (ip_parse(p,n,&k,NULL) || !(k.tcp_flags&TCP_RST)) return;
    struct flow_key orig={.v6=k.v6,.proto=6,.sport=k.dport,.dport=k.sport};
    memcpy(orig.src6,k.dst6,flow_alen(&k));
    memcpy(orig.dst6,k.src6,flow_alen(&k));
    trace_result(&orig,1);
}

void __real_tun_write_ip(const struct tun_dev *,const uint8_t *,size_t);
void __wrap_tun_write_ip(const struct tun_dev *tun,const uint8_t *p,size_t n) {
    check_reset(p,n);
    __real_tun_write_ip(tun,p,n);
}
void __real_tun_write_ctl(const struct tun_dev *,const uint8_t *,size_t);
void __wrap_tun_write_ctl(const struct tun_dev *tun,const uint8_t *p,size_t n) {
    check_reset(p,n);
    __real_tun_write_ctl(tun,p,n);
}

int __real_getaddrinfo(const char *,const char *,const struct addrinfo *,struct addrinfo **);
int __wrap_getaddrinfo(const char *host,const char *port,const struct addrinfo *h,struct addrinfo **out) {
    trace_stage(trace_dial_id,"Поиск адреса");
    int rc=__real_getaddrinfo(host,port,h,out);
    trace_stage(trace_dial_id,rc?"Адрес не найден":"Адрес получен");
    return rc;
}

#ifndef STEER_HOST_TESTS
int __real_tr_dial(const char *,uint16_t,int);
int __wrap_tr_dial(const char *host,uint16_t port,int timeout) {
    trace_stage(trace_dial_id,"TCP · начало");
    int fd=__real_tr_dial(host,port,timeout);
    trace_stage(trace_dial_id,fd<0?"TCP · ошибка":"TCP · готово");
    return fd;
}
#endif

int __real_tls13_handshake_auth(struct tls13 *,int,const uint8_t *,size_t,const uint8_t *,const struct tls13_auth *);
int __wrap_tls13_handshake_auth(struct tls13 *tls,int fd,const uint8_t *hello,size_t n,
                                const uint8_t *secret,const struct tls13_auth *auth) {
    trace_stage(trace_dial_id,auth && auth->reality_key?"REALITY · начало":"TLS · начало");
    int rc=__real_tls13_handshake_auth(tls,fd,hello,n,secret,auth);
    trace_stage(trace_dial_id,rc?"Рукопожатие · ошибка":"Рукопожатие · готово");
    return rc;
}
