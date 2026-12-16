#include "dnsd_int.h"
#include "mobile.h"
#include "probe_policy.h"
#include "probe.h"
#include <pthread.h>
#include <jni.h>
#include <assert.h>
#include <poll.h>

static int pair[2];

JNIEXPORT jint JNICALL Java_Smoke_fixture(JNIEnv *env, jclass cls) {
    char bad[] = "proxy\ndirect cidr ::/129";
    assert(policy_init(bad, "1.1.1.1"));
    char rules[] = "proxy\nblock cidr 2001:db8::/33\ndirect domain a.test\nblock suffix test\nblock cidr 192.0.2.0/25";
    assert(!policy_init(rules, "1.1.1.1"));
    struct flow_key key = {.dst=inet_addr("192.0.2.1"), .dport=80};
    assert(lookup(&key) == BLOCK);
    key.dst = inet_addr("192.0.2.128");
    assert(lookup(&key) == PROXY);
    uint8_t answer[] = {0,1,129,128,0,1,0,1,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1,
                       192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,128};
    dns_learn(answer, sizeof answer);
    assert(lookup(&key) == DIRECT);
    answer[13]='b';
    dns_learn(answer, sizeof answer);
    assert(lookup(&key) == BLOCK);
    key.v6=1;
    inet_pton(AF_INET6, "2001:db8::1", key.dst6);
    assert(lookup(&key) == BLOCK);
    key.dport=53;
    assert(lookup(&key) == PROXY);
    dns_target(&key);
    assert(!key.v6 && key.dst == inet_addr("1.1.1.1"));
    const uint8_t ok[]="HTTP/1.1 204 No Content\r\n\r\n";
    const uint8_t bad204[]="HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n";
    assert(mcrf_probe_headers_204(ok, sizeof ok-1)==1);
    assert(mcrf_probe_headers_204(bad204, sizeof bad204-1)==-1);
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
    return pair[0];
}

JNIEXPORT void JNICALL Java_Smoke_packets(JNIEnv *env, jclass cls) {
    unsigned char pkt[1600];
    struct pollfd fd = {.fd=pair[1], .events=POLLIN};
    uint32_t src = inet_addr("10.89.0.2"), dst = inet_addr("192.0.2.8");
    size_t n=tcp_build(pkt,sizeof pkt,src,dst,30101,80,100,0,2,NULL,0,65535,1300,1);
    assert(n && write(fd.fd,pkt,n)==(ssize_t)n);
    assert(poll(&fd,1,3000)==1);
    ssize_t got = read(fd.fd,pkt,sizeof pkt);
    assert(got>=40 && pkt[9]==6 && (pkt[33]&4));
    struct tun_dev tun = {.fd=pair[1]};
    uint8_t a[16], b[16];
    inet_pton(AF_INET6,"fd00::2",a);
    inet_pton(AF_INET6,"2001:db8::1",b);
    assert(!udp_write_to_client6(&tun,a,b,30000,1234,(uint8_t *)"test",4,1));
    assert(poll(&fd,1,3000)==1);
    got=read(fd.fd,pkt,sizeof pkt);
    assert(got>48 && pkt[6]==58 && pkt[40]==1);
}

// Replace only the endpoint TCP and UDP sockets. All SOCKS5, DNS, policy,
// counters and TUN paths remain the production implementations.
static int testing_tls;
extern atomic_int idle_fixture;
int idle_dial(void);
static int control[2], relay[2], direct[2];
int __wrap_tr_dial(const char *host, uint16_t port, int timeout_s) {
    if (idle_fixture) {
        assert(!strcmp(host,"idle.invalid") && port==443);
        return idle_dial();
    }
    assert(!strcmp(host, "h.example") && port == 1080);
    if (!testing_tls) assert(!mobile_protect(NULL, control[0]));
    return control[0];
}
int __wrap_tr_dial_udp(const char *host, uint16_t port) {
    if (port == 1246) {
        assert(!strcmp(host,"2001:db8::1"));
        assert(!mobile_protect(NULL,control[0]));
        return control[0];
    }
    if (port == 53) {
        assert(!strcmp(host,"1.1.1.1"));
        assert(!mobile_protect(NULL,relay[0]));
        return relay[0];
    }
    if (port == 1234) {
        assert(!strcmp(host, "192.0.2.128"));
        assert(!mobile_protect(NULL, direct[0]));
        return direct[0];
    }
    assert(port == 1081);
    assert(!mobile_protect(NULL, relay[0]));
    return relay[0];
}

static void exchange(int fd, const uint8_t *in, size_t inlen, const uint8_t *out, size_t outlen) {
    uint8_t buf[1600];
    size_t off = 0;
    while (off < inlen) {
        struct pollfd event = {.fd=fd,.events=POLLIN};
        assert(poll(&event,1,3000)==1);
        ssize_t n=read(fd,buf+off,sizeof(buf)-off);
        assert(n>0);
        off+=n;
    }
    assert(off==inlen && !memcmp(buf,in,inlen));
    assert(write(fd,out,outlen)==(ssize_t)outlen);
}
static void expect_udp(const uint8_t *data, size_t n) {
    struct pollfd event = {.fd=pair[1], .events=POLLIN};
    uint8_t buf[1600];
    assert(poll(&event,1,3000)==1);
    assert(read(pair[1],buf,sizeof buf)==(ssize_t)(28+n));
    assert(buf[9]==17 && !memcmp(buf+28,data,n));
}
JNIEXPORT void JNICALL Java_Smoke_dns(JNIEnv *env, jclass cls) {
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,control));
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,relay));
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,direct));
    struct tun_dev tun = {.fd=pair[1]};
    uint32_t src = inet_addr("10.89.0.2");
    const uint8_t query[]={0,0,0,1,1,1,1,1,0,53,
        0,1,1,0,0,1,0,0,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1};
    const uint8_t answer[]={0,0,0,1,1,1,1,1,0,53,
        0,1,129,128,0,1,0,1,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1,
        192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,128};
    assert(!udp_write_to_client(&tun,src,inet_addr("8.8.8.8"),45001,53,query+10,sizeof query-10,1));
    exchange(control[1],(uint8_t[]){5,1,0},3,(uint8_t[]){5,0},2);
    exchange(control[1],(uint8_t[]){5,3,0,1,0,0,0,0,0,0},10,(uint8_t[]){5,0,0,1,0,0,0,0,4,57},10);
    exchange(relay[1],query,sizeof query,answer,sizeof answer);
    expect_udp(answer+10,sizeof answer-10);
    assert(!udp_write_to_client(&tun,src,inet_addr("192.0.2.128"),45002,1234,(uint8_t *)"ping",4,2));
    exchange(direct[1],(uint8_t *)"ping",4,(uint8_t *)"pong",4);
    expect_udp((uint8_t *)"pong",4);
}

// The offline fixture has only anonymous socket pairs. Use read/write
// for these descriptors in sandboxes without send/recv syscalls.
extern _Thread_local int legacy_stream;
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    assert(idle_fixture || testing_tls || fd==control[0] || fd==relay[0] || fd==direct[0] || fd==legacy_stream);
    if (idle_fixture) {
        struct iovec vec={(void *)buf,n};
        struct msghdr msg={.msg_iov=&vec,.msg_iovlen=1};
        return sendmsg(fd,&msg,flags);
    }
    return write(fd,buf,n);
}
ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags) {
    assert(idle_fixture || testing_tls || fd==control[0] || fd==relay[0] || fd==direct[0] || fd==legacy_stream);
    if (flags & MSG_DONTWAIT) assert(!fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)|O_NONBLOCK));
    return read(fd,buf,n);
}

static void segment(uint32_t seq, uint32_t ack, int flags, const char *data) {
    uint8_t pkt[1600];
    uint32_t src = inet_addr("10.89.0.2"), dst = inet_addr("203.0.113.1");
    struct tcp_sack sack = {.permitted=1};
    size_t n=tcp_build_af(pkt,sizeof pkt,0,(uint8_t *)&src,(uint8_t *)&dst,47001,443,seq,ack,
                        flags,(uint8_t *)data,strlen(data),65535,flags==2 ? 1400 : 0,-1,&sack);
    assert(n && write(pair[1],pkt,n)==(ssize_t)n);
}

static uint32_t expect_tcp(int phase) {
    struct pollfd event = {.fd=pair[1], .events=POLLIN};
    uint8_t buf[1600];
    for (int i=0; i<10; ++i) {
        assert(poll(&event,1,3000)==1);
        ssize_t n=read(pair[1],buf,sizeof buf);
        struct flow_key key;
        struct tcp_sack sack;
        size_t off;
        assert(n>0 && !ip_parse_sack(buf,n,&key,&off,&sack) && !(key.tcp_flags&4));
        if (phase==0) {
            assert(key.tcp_flags==18 && sack.permitted && key.ack==101);
            return key.seq+1;
        }
        if (phase==1 && sack.count) {
            assert(key.ack==101 && sack.block[0].left==103 && sack.block[0].right==105);
            return 0;
        }
        if (phase==2 && n>off) {
            assert(n==off+4 && !memcmp(buf+off,"pong",4));
            return key.seq+4;
        }
    }
    assert(0);
    return 0;
}

JNIEXPORT void JNICALL Java_Smoke_tcp(JNIEnv *env, jclass cls) {
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,control));
    segment(100,0,2,"");
    uint32_t ack=expect_tcp(0);
    exchange(control[1],(uint8_t[]){5,1,0},3,(uint8_t[]){5,0},2);
    exchange(control[1],(uint8_t[]){5,1,0,1,203,0,113,1,1,187},10,(uint8_t[]){5,0,0,1,0,0,0,0,4,57},10);
    segment(101,ack,16,"");
    segment(103,ack,24,"ng");
    expect_tcp(1);
    segment(101,ack,24,"pi");
    exchange(control[1],(uint8_t *)"ping",4,(uint8_t *)"pong",4);
    segment(105,expect_tcp(2),16,"");
}

int __real_setsockopt(int, int, int, const void *, socklen_t);
int __wrap_setsockopt(int fd, int level, int name, const void *value, socklen_t size) {
    // Overall test timeout is enforced by host.sh.
    if ((idle_fixture || testing_tls) && level==SOL_SOCKET && (name==SO_RCVTIMEO || name==SO_SNDTIMEO)) return 0;
    return __real_setsockopt(fd,level,name,value,size);
}
const char *__wrap_tls_cert_roots(void) { return getenv("TEST_ROOT"); }
void serve_tls(int fd, int redirect);
static void *peer(void *arg) {
    exchange(control[1],(uint8_t[]){5,1,0},3,(uint8_t[]){5,0},2);
    exchange(control[1],(uint8_t[]){5,1,0,1,192,0,2,1,1,187},10,(uint8_t[]){5,0,0,1,0,0,0,0,4,57},10);
    serve_tls(control[1], *(int *)arg);
    close(control[1]);
    return NULL;
}
JNIEXPORT void JNICALL Java_Smoke_https(JNIEnv *env, jclass cls) {
    struct endpoint *e=parse_endpoint("socks://h.example:1080");
    struct flow_key key={.proto=6,.src=inet_addr("10.89.0.2"),.dst=inet_addr("192.0.2.1"),.sport=43210,.dport=443};
    testing_tls=1;
    for (int redirect=0; redirect<=1; ++redirect) {
        pthread_t thread;
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,control));
        assert(!pthread_create(&thread,NULL,peer,&redirect));
        long t=steer_https_probe(&e->dial,&key,"peer.test","/generate_204",3000);
        assert(!pthread_join(thread,NULL));
        assert(redirect ? t==-1 : t>=0);
    }
    testing_tls=0;
    release_endpoint(e);
}

JNIEXPORT void JNICALL Java_Lists_order(JNIEnv *env, jclass cls, jbyteArray input) {
    jsize n = (*env)->GetArrayLength(env, input);
    char *lines = calloc(n+1, 1);
    (*env)->GetByteArrayRegion(env, input, 0, n, (jbyte *)lines);
    assert(!policy_init(lines, "1.1.1.1"));
    free(lines);
    struct flow_key key = {.dst=inet_addr("198.51.100.1"), .proto=17, .dport=51000};
    assert(lookup(&key) == BLOCK);
    key.proto=6;
    assert(lookup(&key) == PROXY);
    key.proto=17;
    key.dport=52000;
    assert(lookup(&key) == PROXY);
    key.dst=inet_addr("192.0.2.5");
    uint8_t answer[] = {0,1,129,128,0,1,0,1,0,0,0,0,1,'A',4,'t','e','s','t',0,0,1,0,1,
                       192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,5};
    dns_learn(answer, sizeof answer);
    key.dport=443;
    assert(lookup(&key) == BLOCK);
    key.proto=6;
    assert(lookup(&key) == DIRECT);
    key.dport=80;
    assert(lookup(&key) == BLOCK);
    key.v6=1;
    inet_pton(AF_INET6, "2001:db8::1", key.dst6);
    key.dport=443;
    assert(lookup(&key) == DIRECT);
    char first[]="block\nproxy cidr 192.0.2.1/24\ndirect list any\n+ suffix test -\n";
    assert(!policy_init(first, "1.1.1.1"));
    key.v6=0;
    key.dst=inet_addr("192.0.2.5");
    dns_learn(answer, sizeof answer);
    assert(lookup(&key) == PROXY);
    char domain[]="proxy\nblock list any\n+ child test -\n+ suffix b.test -\n";
    assert(!policy_init(domain, "1.1.1.1"));
    dns_learn(answer, sizeof answer);
    assert(lookup(&key) == BLOCK);
    answer[33] = 0; // zero TTL clears the old name
    dns_learn(answer, sizeof answer);
    assert(lookup(&key) == PROXY);
    uint8_t v6[] = {0,1,129,128,0,1,0,1,0,0,0,0,1,'b',4,'t','e','s','t',0,0,28,0,1,
                    192,12,0,28,0,1,0,0,0,60,0,16,32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1};
    key.v6=1;
    inet_pton(AF_INET6, "2001:db8::1", key.dst6);
    dns_learn(v6, sizeof v6);
    assert(lookup(&key) == BLOCK);
    char boundary[]="direct\nblock list any\n+ suffix est -\n+ child b.test -\n";
    assert(!policy_init(boundary, "1.1.1.1"));
    dns_learn(v6, sizeof v6);
    assert(lookup(&key) == DIRECT);
    char empty[]="proxy\nblock list any\n";
    assert(policy_init(empty, "1.1.1.1"));
}

// Reuse the same protected mock direct endpoint with the xsteer packet router.
JNIEXPORT jint JNICALL Java_XSteer_directSocket(JNIEnv *env,jclass cls) {
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,direct));
    return direct[0];
}
JNIEXPORT jint JNICALL Java_XSteer_dnsSocket(JNIEnv *env,jclass cls) {
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,relay));
    return relay[0];
}
JNIEXPORT jint JNICALL Java_XSteer_ipv6Socket(JNIEnv *env,jclass cls) {
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,control));
    return control[0];
}
void xs_ipv6_exchange(void) {
    exchange(control[1],(uint8_t *)"ping",4,(uint8_t *)"pong",4);
}
void xs_dns_exchange(void) {
    exchange(relay[1],(uint8_t *)"ping",4,(uint8_t *)"pong",4);
}
void xs_direct_exchange(void) {
    exchange(direct[1],(uint8_t *)"ping",4,(uint8_t *)"pong",4);
}

JNIEXPORT void JNICALL Java_Smoke_expectNetworkReset(JNIEnv *env,jclass cls) {
    struct pollfd event={pair[1],POLLIN};
    uint8_t pkt[1600];
    for (int i=0;i<8;i++) {
        assert(poll(&event,1,3000)==1);
        ssize_t n=read(pair[1],pkt,sizeof pkt);
        assert(n>0);
        if (n>=40 && pkt[9]==6 && (pkt[33]&TCP_RST)) return;
    }
    assert(!"old TCP not reset on network change");
}
