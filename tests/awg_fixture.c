// Two unmodified awg_run_fd loops. Only the OS UDP boundary of awgfd.c
// is replaced. Both TUNs and the encrypted outer datagrams use socketpairs.
#define _GNU_SOURCE
#include "jni_mobile.h"
#include "awgfd.h"
#include "mobile.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <unistd.h>

static int wire[2][2], phone[2], remote[2], stop;
static pthread_t worker;
static _Thread_local int server;
static _Thread_local int unprotected=-1;
static atomic_int protected_sockets, bindings;

int aw_test_socket(int family, int type, int proto) {
    assert((family==AF_INET || family==AF_INET6) && (type&SOCK_DGRAM) && proto==IPPROTO_UDP);
    int fd=dup(wire[family==AF_INET6][server]);
    assert(fd>=0);
    if (!server) unprotected=fd;
    return fd;
}
JNIEXPORT void JNICALL Java_Amnezia_protectedSocket(JNIEnv *env,jclass cls,jint fd) {
    if (fd==unprotected) {
        unprotected=-1;
        atomic_fetch_add(&protected_sockets,1);
    }
}
int aw_test_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    assert(fd!=unprotected);
    if (!server) atomic_fetch_add(&bindings,1);
    return 0;
}
int aw_test_setsockopt(int fd,int level,int name,const void *arg,socklen_t len) {
    assert(fd!=unprotected && level==IPPROTO_IPV6 && name==IPV6_V6ONLY);
    return 0;
}
ssize_t aw_test_sendto(int fd,const void *data,size_t n,int flags,const struct sockaddr *addr,socklen_t len) {
    assert(fd!=unprotected && addr->sa_family==AF_INET);
    return write(fd,data,n);
}
ssize_t aw_test_recvfrom(int fd,void *buf,size_t cap,int flags,struct sockaddr *addr,socklen_t *len) {
    struct sockaddr_in source={.sin_family=AF_INET,.sin_port=htons(51820),
        .sin_addr.s_addr=inet_addr(server?"192.0.2.2":"192.0.2.1")};
    assert(*len>=sizeof source);
    memcpy(addr,&source,sizeof source);
    *len=sizeof source;
    return read(fd,buf,cap);
}

static void *peer(void *arg) {
    server=1;
    struct awg_fd_options o={.tun=remote[0],.stop=stop,.network=-1};
    assert(!awg_run_fd(&o,arg,strlen(arg)));
    free(arg);
    return NULL;
}
static void pair(int fd[2]) {
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fd));
}
JNIEXPORT jint JNICALL Java_Amnezia_startPeer(JNIEnv *env,jclass cls,jbyteArray profile) {
    pair(wire[0]); pair(wire[1]); pair(phone); pair(remote);
    stop=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    assert(stop>=0 && !pthread_create(&worker,NULL,peer,utf8(env,profile)));
    return phone[0];
}
JNIEXPORT void JNICALL Java_Amnezia_stopPeer(JNIEnv *env,jclass cls,jint expected) {
    assert(write(stop,&(uint64_t){1},8)==8 && !pthread_join(worker,NULL));
    assert(atomic_load(&bindings)==expected && atomic_load(&protected_sockets)==expected);
    for (int i=0;i<2;i++) {
        close(wire[i][0]); close(wire[i][1]); close(phone[i]); close(remote[i]);
    }
    close(stop);
}

static int read_packet(int fd,uint8_t *p) {
    struct pollfd f={fd,POLLIN};
    assert(poll(&f,1,3000)==1);
    return read(fd,p,1600);
}

void xs_direct_exchange(void);
JNIEXPORT void JNICALL Java_Amnezia_afterNetwork(JNIEnv *env,jclass cls) {
    struct tun_dev tun={.fd=phone[1]}, peer={.fd=remote[1]};
    uint32_t local=inet_addr("10.77.0.9"), dest=inet_addr("192.0.2.128");
    uint8_t buf[1600];
    assert(!udp_write_to_client(&tun,local,dest,40777,80,(const uint8_t *)"next",4,1));
    assert(read_packet(peer.fd,buf)==32 && !memcmp(buf+28,"next",4));
    assert(!udp_write_to_client(&peer,dest,local,80,40777,(const uint8_t *)"done",4,1));
    assert(read_packet(tun.fd,buf)==32 && !memcmp(buf+28,"done",4));
}

JNIEXPORT void JNICALL Java_Amnezia_packets(JNIEnv *env,jclass cls,jboolean dns6) {
    struct tun_dev tun={.fd=phone[1]}, peer={.fd=remote[1]};
    uint8_t buf[1600], local6[16], dst6[16], resolver6[16];
    uint32_t local=inet_addr("10.77.0.9"), dest=inet_addr("192.0.2.128"), dns=inet_addr("1.1.1.1");
    assert(inet_pton(AF_INET6,"fd00::9",local6)==1);
    assert(inet_pton(AF_INET6,"2001:db8::1",dst6)==1);
    assert(inet_pton(AF_INET6,"2001:db8::53",resolver6)==1);
    const uint8_t ping[]="ping", pong[]="pong";
    // A selected port uses the socket stack. Other ports in this subnet
    // are blocked by a list or go through the packet tunnel.
    assert(!udp_write_to_client(&tun,local,dest,40777,1234,ping,4,1));
    xs_direct_exchange();
    assert(read_packet(tun.fd,buf)==32 && !memcmp(buf+28,pong,4));
    assert(!udp_write_to_client(&tun,local,dest,40777,1235,ping,4,1));
    assert(read_packet(tun.fd,buf)>28 && buf[9]==1);
    // Outside AllowedIPs, even when the default policy is proxy.
    assert(!udp_write_to_client(&tun,local,inet_addr("203.0.113.1"),40777,80,ping,4,1));
    assert(read_packet(tun.fd,buf)>28 && buf[9]==1);
    assert(!udp_write_to_client(&tun,local,dest,40777,80,ping,4,1));
    assert(read_packet(peer.fd,buf)==32 && !memcmp(buf+28,ping,4));
    assert(!udp_write_to_client(&peer,dest,local,80,40777,pong,4,1));
    assert(read_packet(tun.fd,buf)==32 && !memcmp(buf+28,pong,4));
    // A different local port has no reverse route, even after authentication.
    assert(!udp_write_to_client(&peer,dest,local,80,40001,pong,4,1));
    assert(!udp_write_to_client6(&tun,local6,dst6,40778,443,ping,4,1));
    assert(read_packet(peer.fd,buf)==52 && !memcmp(buf+48,ping,4));
    assert(!udp_write_to_client6(&peer,dst6,local6,443,40778,pong,4,1));
    assert(read_packet(tun.fd,buf)==52 && !memcmp(buf+48,pong,4));

    uint8_t answer[]={0,1,129,128,0,1,0,1,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1,
                      192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,129};
    if (dns6) {
        assert(!udp_write_to_client6(&tun,local6,dst6,42000,53,answer,24,1));
        assert(read_packet(peer.fd,buf)==72 && !memcmp(buf+24,resolver6,16));
        assert(!udp_write_to_client6(&peer,resolver6,local6,53,42000,answer,sizeof answer,1));
        assert(read_packet(tun.fd,buf)==48+sizeof answer && !memcmp(buf+8,dst6,16));
    } else {
        assert(!udp_write_to_client(&tun,local,dest,42000,53,answer,24,1));
        assert(read_packet(peer.fd,buf)==52 && !memcmp(buf+16,&dns,4));
        assert(!udp_write_to_client(&peer,dns,local,53,42000,answer,sizeof answer,1));
        assert(read_packet(tun.fd,buf)==28+sizeof answer && !memcmp(buf+12,&dest,4));
    }
    assert(!udp_write_to_client(&tun,local,inet_addr("192.0.2.129"),40777,80,ping,4,1));
    assert(read_packet(tun.fd,buf)>28 && buf[9]==1);
}
