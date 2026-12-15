// Adapted from Steer tests/vless-idle.c. Only CLOCK_BOOTTIME jumps.
// Exercise the mobile router and its actual xmux owner through Core.run.
#define _GNU_SOURCE
#include "mobile.h"
#include "trace.h"
#include <arpa/inet.h>
#include <assert.h>
#include <jni.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>

static int device;
static atomic_int dials, pings, lost, jump;
atomic_int idle_fixture;

int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    int rc=__real_clock_gettime(id,ts);
    if (!rc && id==CLOCK_BOOTTIME) ts->tv_sec+=atomic_load(&jump);
    return rc;
}

static int read_all(int fd,uint8_t *p,size_t n) {
    while (n) {
        ssize_t got=read(fd,p,n);
        if (got<=0) return 0;
        p+=got; n-=got;
    }
    return 1;
}

static void *peer(void *arg) {
    int first=(intptr_t)arg<0, fd=abs((int)(intptr_t)arg);
    uint8_t buf[16384], h[9];
    assert(read_all(fd,buf,24) && !memcmp(buf,"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",24));
    while (read_all(fd,h,9)) {
        size_t n=(h[0]<<16)+(h[1]<<8)+h[2];
        assert(n<=sizeof buf && read_all(fd,buf,n));
        int dead=first && atomic_load(&lost);
        if (h[3]==6) {
            assert(n==8);
            atomic_fetch_add(&pings,1);
            if (!dead) {
                h[4]=1;
                assert(write(fd,h,9)==9 && write(fd,buf,8)==8);
            }
        }
        if (h[3]==1) assert(!dead); // no HEADERS on the lost path
        if (h[3]!=0 || !n) continue;
        assert(!dead && n==27 && buf[18]==1 && buf[21]==1);
        uint8_t reply[]={0,0,1,1,4,0,0,0,0,0x88, 0,0,3,0,0,0,0,0,0,0,0,buf[26]};
        memcpy(reply+5,h+5,4);
        memcpy(reply+15,h+5,4);
        assert(write(fd,reply,sizeof reply)==sizeof reply);
    }
    close(fd);
    return NULL;
}

int idle_dial(void) {
    int fd[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));
    assert(!mobile_protect(NULL,fd[0]));
    pthread_t tid;
    int first=!atomic_fetch_add(&dials,1);
    assert(!pthread_create(&tid,NULL,peer,(void *)(intptr_t)(first?-fd[1]:fd[1])));
    pthread_detach(tid);
    return fd[0];
}

JNIEXPORT jint JNICALL Java_Idle_tun(JNIEnv *env,jclass cls) {
    atomic_store(&idle_fixture,1);
    int fd[2];
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,fd));
    device=fd[0];
    return fd[1];
}

static void segment(int port,uint32_t seq,uint32_t ack,int flags,uint8_t value) {
    uint8_t pkt[128];
    size_t n=tcp_build(pkt,sizeof pkt,inet_addr("192.0.2.1"),inet_addr("192.0.2.2"),
                       port,443,seq,ack,flags,&value,!!value,16384,flags==TCP_SYN?1200:0,-1);
    assert(n && write(device,pkt,n)==n);
}

JNIEXPORT void JNICALL Java_Idle_request(JNIEnv *env,jclass cls,jint seq,jint gap,jboolean drop,
                                         jint expected_dials,jint expected_pings) {
    atomic_store(&lost,drop);
    atomic_fetch_add(&jump,gap);
    int port=34000+seq;
    segment(port,1,0,TCP_SYN,0);
    for (;;) {
        struct pollfd f={device,POLLIN};
        assert(poll(&f,1,3000)==1);
        uint8_t pkt[1600];
        ssize_t n=read(device,pkt,sizeof pkt);
        struct flow_key k={0};
        size_t off;
        assert(n>0 && !ip_parse(pkt,n,&k,&off));
        if (k.dport!=port) continue;
        assert(!(k.tcp_flags&TCP_RST));
        if (k.tcp_flags&TCP_SYN) segment(port,2,k.seq+1,TCP_ACK,seq);
        else if (n>off) {
            assert(n==off+1 && pkt[off]==seq);
            segment(port,3,k.seq+1,TCP_RST,0);
            break;
        }
    }
    usleep(30000);
    fprintf(stderr,"XHTTP request %d sleep %ds dials %d pings %d\n",seq,gap,(int)dials,(int)pings);
    assert(dials==expected_dials && pings==expected_pings);
}
