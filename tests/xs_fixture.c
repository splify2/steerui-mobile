// Only built into the offline Linux test library. Replace the peer at the
// HTTP and xlink message boundaries, keep certificate/CRL checks in Steer.
#define _GNU_SOURCE
#include "jni_mobile.h"
#include "xs_router.h"
#include "xsfd.h"
#include "xshake.h"
#include "mobile.h"
#include "httpc.h"
#include "xsinvite.h"
#include "xsmesh.h"
#include "xsquic.h"
#include "reality.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <unistd.h>

// The mock v2 hub never establishes a data channel. Supply a recovered
// snapshot separately, after the real client has stopped.
JNIEXPORT void JNICALL Java_XSteer_breakdown(JNIEnv *env,jclass cls) {
    struct xs_fd_stats v={.up=1,.resets=8,.dropped=1744,.drops={1,2,3,4,5,6,7,1716},
        .last_down_code=XS_DOWN_TIMEOUT,.last_down_conn=3,.last_down="Истекло время ожидания",
        .channel_until=2000000000};
    mobile_xs_snapshot(&v,2);
}

JNIEXPORT jboolean JNICALL Java_XSteer_vector(JNIEnv *env, jclass cls, jbyteArray link, jbyteArray pin) {
    char *text=utf8(env,link), *code=utf8(env,pin);
    uint8_t body[XS_PROFILE_PAD];
    size_t n=0;
    int ok=xs_invite_open(text,code,body,&n)==1 && n==102;
    for (size_t j=0;ok && j<n;j++) ok=body[j]==j+1;
    free(text);
    free(code);
    return ok;
}

static uint8_t https[8192], issue[2000], device[32], update[8000];
static size_t https_n, issue_n, update_n;
static int offline;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;

JNIEXPORT void JNICALL Java_XSteer_reply(JNIEnv *env, jclass cls, jint op, jbyteArray input) {
    pthread_mutex_lock(&lock);
    offline=1;
    size_t n=(*env)->GetArrayLength(env,input);
    uint8_t *buf;
    if (op==0) { assert(n<=sizeof https); buf=https; https_n=n; }
    else if (op==1) { assert(n<=sizeof issue); buf=issue; issue_n=n; }
    else { assert(n<=sizeof update); buf=update; update_n=n; }
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte *)buf);
    pthread_mutex_unlock(&lock);
}

JNIEXPORT jbyteArray JNICALL Java_XSteer_publicKey(JNIEnv *env, jclass cls) {
    jbyteArray b=(*env)->NewByteArray(env,32);
    (*env)->SetByteArrayRegion(env,b,0,32,(jbyte *)device);
    return b;
}

JNIEXPORT jbyteArray JNICALL Java_XSteer_exportDevice(JNIEnv *env,jclass cls,jbyteArray input) {
    struct xs_conf c;
    struct xs_secrets sec;
    char *profile=utf8(env,input), msg[256], link[XS_INVITE_MAX+1];
    assert(!xs_conf_parse(profile,strlen(profile),XS_ROLE_SPOKE,&c,&sec,msg,sizeof msg));
    assert(!xs_invite_export(&c,&sec,link));
    xs_conf_wipe(&sec);
    free(profile);
    return bytes(env,link);
}

int __wrap_http_get_prepared(const struct http_req *q,struct http_resp *r,char *why,
                             size_t n,int *sent,int (*prepare)(int,void *),void *arg) {
    assert(offline && https_n && !strcmp(q->url,"https://192.0.2.1:443/v2/bootstrap"));
    assert(!strcmp(q->method,"POST") && q->body_n==64 && q->max_redirects<0);
    assert(q->roots && !strncmp(q->roots,"sha256:",7));
    memcpy(device,(const uint8_t *)q->body+32,32);
    r->status=200;
    return q->body_cb(q->cb_arg,https,https_n);
}

// Steer 2.7.1 exits on the first legacy dial failure. Exercise stop/rebuild
// on an established v1 path, with a different negotiated MTU on each dial.
static atomic_int next_stream=-1;
static int hub=-1, previous_hub=-1;
_Thread_local int legacy_stream=-1;
JNIEXPORT jint JNICALL Java_XSteer_legacySocket(JNIEnv *env,jclass cls) {
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,pair));
    previous_hub=hub;
    hub=pair[1];
    atomic_store(&next_stream,pair[0]);
    return pair[0];
}

JNIEXPORT void JNICALL Java_XSteer_legacyHandshake(JNIEnv *env,jclass cls,jint mtu) {
    struct xs_secrets sec={.has_priv=1};
    memset(sec.priv,3,32);
    struct xs_hs hs={0};
    struct tls13_keys tx={0},rx={0};
    uint8_t buf[4096],pub[32];
    size_t len;
    ssize_t n=read(hub,buf,sizeof buf);
    assert(n>0 && !xs_hs_server_read(&hs,&sec,buf,n,pub));
    if (previous_hub>=0) close(previous_hub);
    assert(!xs_hs_server_write(&hs,mtu,buf,sizeof buf,&len,&tx,&rx));
    assert(write(hub,buf,len)==len);
    n=read(hub,buf,sizeof buf);
    assert(n>0 && !xs_hs_server_confirm(&hs,&rx,buf,n,&len) && len==n);
    xs_hs_wipe(&hs);
    tls13_keys_free(&tx);
    tls13_keys_free(&rx);
}

JNIEXPORT void JNICALL Java_XSteer_closeLegacy(JNIEnv *env,jclass cls) {
    close(hub);
}

int __real_getsockopt(int,int,int,void *,socklen_t *);
int __wrap_getsockopt(int fd,int level,int opt,void *value,socklen_t *len) {
    if (fd>=0 && fd==legacy_stream && level==SOL_SOCKET && opt==SO_ERROR) {
        *(int *)value=0; // the mocked connect below succeeded
        return 0;
    }
    return __real_getsockopt(fd,level,opt,value,len);
}

int __real_socket(int,int,int);
int __wrap_socket(int family,int type,int proto) {
    if (offline && family==AF_INET && type==SOCK_STREAM) {
        legacy_stream=atomic_exchange(&next_stream,-1);
        if (legacy_stream>=0) return legacy_stream;
    }
    if (offline && family==AF_INET) return open("/dev/null",O_RDWR|O_CLOEXEC);
    return __real_socket(family,type,proto);
}
int __wrap_connect(int fd,const struct sockaddr *addr,socklen_t len) {
    assert(offline && addr->sa_family==AF_INET);
    return 0;
}
static atomic_int quic;
int __wrap_xs_quic_profile(const struct xs_conf *c, struct qc_cfg *q, int *dg) {
    assert(!strcmp(c->trust.expected,"b.lab.xst"));
    atomic_fetch_add(&quic,1);
    return -1;
}
// Steer 2.7.1 also dials a selected path directly, with a timeout.
int __wrap_xs_quic_dial(const struct xs_conf *c, struct qc_cfg *q, int *dg, unsigned timeout_ms) {
    return __wrap_xs_quic_profile(c,q,dg);
}
JNIEXPORT jint JNICALL Java_XSteer_quicAttempts(JNIEnv *env,jclass cls) {
    return atomic_load(&quic);
}
int __wrap_xs_tcp_profile(const struct xs_conf *c,int fd) { return fd; }

int __wrap_xs_session_start(struct xs_session *s,int fd,const struct xs_conf *c,
                            const struct xs_secrets *sec,int server,uint16_t mask,uint8_t mode) {
    uint8_t pub[32];
    assert(!server && mask==XS_LINK && mode==1);
    assert(!xc_x25519_public(sec->priv,pub) && !memcmp(device,pub,32));
    // xs_service_client uses the negotiated mode to select enrollment.
    s->channel.mode=mode;
    return 0;
}
void __wrap_xs_session_stop(struct xs_session *s) {}
static _Thread_local int updating;
int __wrap_xs_session_send(struct xs_session *s,uint8_t op,uint32_t id,const void *p,size_t n) {
    assert(!id && !n && (op==1 || op==4 || op==14));
    updating=op==14;
    return 0;
}
int __wrap_xs_session_recv(struct xs_session *s,uint8_t *op,uint32_t *id,uint8_t **p,size_t *n) {
    static _Thread_local uint8_t packet[8000];
    pthread_mutex_lock(&lock);
    *id=0;
    *p=packet;
    *n=updating ? update_n : issue_n;
    *op=updating ? 34 : issue_n ? 3 : 2;
    memcpy(packet,updating ? update : issue,*n);
    pthread_mutex_unlock(&lock);
    return 1;
}
int __wrap_xp_dial(const struct xp_dial *d,const struct xp_path *p) {
    return open("/dev/null",O_RDWR|O_CLOEXEC);
}
int __wrap_xp_probe(const struct xp_dial *d,const struct xp_path *p,int mesh,
                    const struct xp_report *r,struct xp_quality *q) {
    assert(!strcmp(d->conf->trust.expected,"b.lab.xst") && p->transport==2);
    q->rate=42000;
    q->rtt=7300;
    return 0;
}

static int pair_fd(int *pair) {
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    return pair[0];
}

static int host[2];

JNIEXPORT jint JNICALL Java_XSteer_tun(JNIEnv *env, jclass cls) { return pair_fd(host); }

static int packet(int fd,uint8_t *buf) {
    struct pollfd f={fd,POLLIN};
    assert(poll(&f,1,1000)==1);
    int n=read(fd,buf,1600);
    assert(n>0);
    return n;
}

static void quiet(int fd) {
    struct pollfd event={fd,POLLIN};
    assert(poll(&event,1,40)==0);
}

static unsigned checksum(const uint8_t *p, size_t n) {
    unsigned sum=0;
    for (size_t i=0;i<n;i+=2) sum+=(p[i]<<8)+p[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return sum^65535;
}

static void expect_mtu(int tun,uint8_t *ip,size_t len,unsigned mtu) {
    uint8_t buf[1600];
    unsigned hl=(ip[0]&15)*4;
    ip[10]=ip[11]=0;
    unsigned sum=checksum(ip,hl);
    ip[10]=sum>>8;
    ip[11]=sum;
    assert(write(tun,ip,len)==len);
    int n=packet(tun,buf);
    assert(n==28+hl+8 && buf[0]==0x45 && buf[2]==0 && buf[3]==n && buf[9]==1);
    assert(!memcmp(buf+12,ip+16,4) && !memcmp(buf+16,ip+12,4));
    assert(buf[20]==3 && buf[21]==4 && !buf[24] && !buf[25]);
    assert(buf[26]*256+buf[27]==mtu && !memcmp(buf+28,ip,hl+8));
    assert(!checksum(buf,20) && !checksum(buf+20,n-20));
}

JNIEXPORT void JNICALL Java_XSteer_legacyPacket(JNIEnv *env,jclass cls) {
    uint8_t ip[1280]={0x45,0,5,0,1,3,0x40,0,64,1,0,0,10,77,0,2,10,77,0,1,8,0,0xf7,0xff};
    expect_mtu(host[1],ip,sizeof ip,1200);
}

static void path_mtu(int tun,int peer,struct packet_router *r) {
    uint8_t ip[1600], buf[1600], data[1240]={1,2,3,4};
    // Same TCP flow, unchanged TUN MTU. Only the core's MTU changes.
    size_t n=tcp_build(ip,sizeof ip,r->local,inet_addr("192.0.2.8"),42101,80,6,7,
                       TCP_ACK,data,sizeof data,2000,0,-1);
    assert(n==1280);
    ip[6]=0x40;
    atomic_store(&r->mtu,1200);
    expect_mtu(tun,ip,n,1200);
    atomic_store(&r->mtu,1280);
    assert(write(tun,ip,n)==n && packet(peer,buf)==n && !memcmp(buf,ip,n));

    // DF clear, IPv4 options, and the original DNS address/checksum in the quote.
    int u[2];
    struct tun_dev writer={.fd=pair_fd(u)};
    assert(!udp_write_to_client(&writer,r->local,inet_addr("9.9.9.9"),42003,53,data,1200,1));
    n=packet(u[1],ip);
    close(u[0]); close(u[1]);
    assert(n==1228 && !ip[6]);
    memmove(ip+24,ip+20,n-20);
    memset(ip+20,1,4);
    ip[0]=0x46;
    ip[3]+=4;
    atomic_store(&r->mtu,1220);
    expect_mtu(tun,ip,n+4,1220);
    quiet(peer);
    assert(atomic_load(&blocked_by[BLOCKED_SIZE])==2 && !r->tun_failed);
    atomic_store(&r->mtu,1280);
}

// Only ip_frag.c uses this hook. EAGAIN and poll are real.
static atomic_int drain_peer=-1, signal_stop=-1, write_error;
ssize_t xs_test_write(int fd,const void *buf,size_t n) {
    int error=atomic_exchange(&write_error,0);
    if (error) { errno=error; return -1; }
    ssize_t sent=write(fd,buf,n);
    if (sent>=0 || errno!=EAGAIN) return sent;
    int stop=atomic_exchange(&signal_stop,-1);
    if (stop>=0) wake_router(stop);
    int peer=atomic_exchange(&drain_peer,-1);
    if (peer>=0) {
        uint8_t pad[1600];
        while (read(peer,pad,sizeof pad)>0) assert(pad[0]==0);
        assert(errno==EAGAIN);
    }
    errno=EAGAIN;
    return -1;
}

static void fill_queue(int fd) {
    uint8_t pad[512]={0};
    int count=0;
    while (write(fd,pad,sizeof pad)==sizeof pad) count++;
    assert(count && errno==EAGAIN);
}

// The router must continue reading TUN after a stalled proxy write.
static void direct_barrier(int tun,int direct) {
    uint8_t src6[16]={0xfd}, dst6[16]={0x20,1,0x0d,0xb8}, buf[1600];
    struct tun_dev device={.fd=tun};
    assert(!udp_write_to_client6(&device,src6,dst6,42002,443,(uint8_t *)"next",4,1));
    assert(packet(direct,buf)==52 && !memcmp(buf+48,"next",4));
}

static void backpressure(int tun,int direct,int peer,struct packet_router *r) {
    int cap=1024;
    // Some sandboxes forbid setsockopt even on socketpairs. Fill the
    // default buffer to EAGAIN in that case, just like the small one.
    if (setsockopt(r->proxy,SOL_SOCKET,SO_SNDBUF,&cap,sizeof cap))
        assert(errno==EPERM || errno==EACCES);
    uint8_t buf[1600], ip[32]={0x45,0,0,32,1,3,0,0,64,47};
    uint32_t dst=inet_addr("192.0.2.9");
    memcpy(ip+12,&r->local,4);
    memcpy(ip+16,&dst,4);
    long long before=atomic_load(&uploaded);
    fill_queue(r->proxy);
    atomic_store(&drain_peer,peer);
    assert(write(tun,ip,32)==32);
    direct_barrier(tun,direct);
    assert(atomic_load(&drain_peer)==-1 && packet(peer,buf)==32 && !memcmp(buf,ip,32));
    assert(atomic_load(&uploaded)==before+12 && !atomic_load(&blocked_by[BLOCKED_QUEUE]));
    quiet(peer);

    atomic_store(&write_error,ENOBUFS);
    assert(write(tun,ip,32)==32 && packet(peer,buf)==32 && !memcmp(buf,ip,32));
    atomic_store(&write_error,EIO);
    assert(write(tun,ip,32)==32);
    direct_barrier(tun,direct);
    assert(atomic_load(&blocked_by[BLOCKED_OTHER])==1);

    fill_queue(r->proxy);
    // The core stops reading: our packet waits in order, and its replies
    // still reach TUN at once.
    uint8_t inbound[32];
    memcpy(inbound,ip,32);
    memcpy(inbound+12,ip+16,4);
    memcpy(inbound+16,ip+12,4);
    assert(write(tun,ip,32)==32);
    direct_barrier(tun,direct);
    for (int i=0;i<64;i++) {
        inbound[31]=i;
        assert(write(peer,inbound,32)==32);
    }
    for (int i=0;i<64;i++) assert(packet(tun,buf)==32 && buf[31]==i);
    assert(!atomic_load(&blocked_by[BLOCKED_QUEUE]) && atomic_load(&uploaded)==before+36);
    // After 200 ms it is dropped and counted once.
    usleep(300000);
    direct_barrier(tun,direct);
    assert(atomic_load(&blocked_by[BLOCKED_QUEUE])==1);
    uint8_t pad[1600];
    while (read(peer,pad,sizeof pad)>0) assert(pad[0]==0);
    assert(errno==EAGAIN);
    // A packet queued behind a full socket goes out once the core reads.
    fill_queue(r->proxy);
    ip[31]=7;
    assert(write(tun,ip,32)==32);
    direct_barrier(tun,direct);
    while (read(peer,pad,sizeof pad)==512) assert(pad[0]==0);
    assert(packet(peer,buf)==32 && buf[31]==7);
    ip[31]=0;
    // Stopping with a queued packet must neither count a drop nor drain the shared eventfd.
    fill_queue(r->proxy);
    atomic_store(&signal_stop,r->stop);
    assert(write(tun,ip,32)==32);
}

static void split(int fd,const uint8_t *ip,size_t len,int boundary) {
    uint8_t pkt[1600];
    assert(len>20+boundary && len<256 && !(boundary%8));
    memcpy(pkt,ip,20);
    pkt[2]=0;
    pkt[3]=len-boundary;
    pkt[6]=0;
    pkt[7]=boundary/8;
    memcpy(pkt+20,ip+20+boundary,len-20-boundary);
    assert(write(fd,pkt,len-boundary)==len-boundary);
    pkt[3]=20+boundary;
    pkt[6]=32;
    pkt[7]=0;
    memcpy(pkt+20,ip+20,boundary);
    assert(write(fd,pkt,20+boundary)==20+boundary);
}

static void l3(int *t,int *d,int *x,struct packet_router *r) {
    uint8_t ip[1600]={0x45,0,0,32,1,3,0,0,64,1}, buf[1600];
    uint32_t local=r->local, remote=inet_addr("192.0.2.9");
    memcpy(ip+12,&local,4);
    memcpy(ip+16,&remote,4);
    ip[20]=8;
    assert(write(t[1],ip,32)==32 && packet(x[1],buf)==32 && !memcmp(buf,ip,32));
    memcpy(ip+12,&remote,4);
    memcpy(ip+16,&local,4);
    ip[20]=0;
    assert(write(x[1],ip,32)==32 && packet(t[1],buf)==32 && !memcmp(buf,ip,32));
    ip[9]=47;
    assert(write(x[1],ip,32)==32);
    quiet(t[1]); // no prior GRE route
    memcpy(ip+12,&local,4);
    memcpy(ip+16,&remote,4);
    assert(write(t[1],ip,32)==32 && packet(x[1],buf)==32 && !memcmp(buf,ip,32));
    ip[9]=50;
    split(t[1],ip,32,8);
    assert(packet(x[1],buf)==24 && buf[7]==1 && buf[9]==50);
    assert(packet(x[1],buf)==28 && buf[6]==32);
    size_t n=tcp_build(ip,sizeof ip,local,remote,42010,443,5,0,TCP_SYN,NULL,0,2000,1100,0);
    split(t[1],ip,n,8);
    assert(packet(t[1],buf)>=40 && (buf[33]&TCP_RST));
    quiet(x[1]); // even a TCP header split at byte 8 cannot bypass the list
    n=tcp_build(ip,sizeof ip,local,remote,42010,80,5,0,TCP_SYN,NULL,0,2000,1100,0);
    split(t[1],ip,n,8);
    assert(packet(x[1],buf)==n-8 && buf[7]==1);
    assert(packet(x[1],buf)==28 && buf[6]==32);
    uint8_t quote[56]={0x45,0,0,56,1,1,0,0,64,1};
    uint32_t hop=inet_addr("192.0.2.10");
    memcpy(quote+12,&hop,4);
    memcpy(quote+16,&local,4);
    quote[20]=11;
    memcpy(quote+28,ip,28);
    assert(write(x[1],quote,56)==56 && packet(t[1],buf)==56);
    quote[50]=99;
    assert(write(x[1],quote,56)==56);
    quiet(t[1]);

    // Reassemble the full DNS message before learning, NAT all fragments.
    int u[2];
    struct tun_dev writer={.fd=pair_fd(u)};
    uint32_t original=inet_addr("9.9.9.9"), resolver=inet_addr("1.1.1.1");
    uint8_t answer[]={0,1,129,128,0,1,0,1,0,0,0,0,1,'z',4,'t','e','s','t',0,0,1,0,1,
                      192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,130};
    assert(!udp_write_to_client(&writer,local,original,44111,53,answer,24,1));
    n=packet(u[1],ip);
    split(t[1],ip,n,16);
    for (int i=0;i<2;i++) assert(packet(x[1],buf)>20 && !memcmp(buf+16,&resolver,4));
    assert(!udp_write_to_client(&writer,resolver,local,53,44111,answer,sizeof answer,1));
    n=packet(u[1],ip);
    split(x[1],ip,n,16);
    for (int i=0;i<2;i++) assert(packet(t[1],buf)>20 && !memcmp(buf+12,&original,4));
    assert(!udp_write_to_client(&writer,local,inet_addr("192.0.2.130"),44332,123,answer,24,1));
    n=packet(u[1],ip);
    split(t[1],ip,n,16);
    assert(packet(d[1],buf)==n && buf[6]==0);
    assert(!udp_write_to_client(&writer,local,remote,44333,123,answer,24,1));
    n=packet(u[1],ip);
    ip[3]=36; ip[6]=32; ip[7]=0;
    assert(write(t[1],ip,36)==36);
    ip[6]=0; ip[7]=1;
    assert(write(t[1],ip,36)==36);
    quiet(x[1]); quiet(d[1]); // overlapping fragments
    ip[3]=n; ip[7]=0;
    atomic_store(&r->mtu,0);
    atomic_store(&r->outage,1);
    assert(write(t[1],ip,n)==n);
    quiet(d[1]); quiet(x[1]); // drop is the default
    atomic_store(&r->allow_direct,1);
    assert(write(t[1],ip,n)==n && packet(d[1],buf)==n);
    uint32_t forbidden=inet_addr("198.51.100.2");
    memcpy(ip+16,&forbidden,4);
    assert(write(t[1],ip,n)==n && packet(t[1],buf)>28 && buf[9]==1);
    ip[9]=47; // raw IP blocked by AllowedIPs, no reject reply
    assert(write(t[1],ip,n)==n);
    quiet(d[1]); // AllowedIPs still apply during an outage
    n=tcp_build(ip,sizeof ip,local,remote,42014,443,5,0,TCP_SYN,NULL,0,2000,1100,0);
    assert(write(t[1],ip,n)==n && packet(t[1],buf)>=40 && (buf[33]&TCP_RST));
    quiet(d[1]); // block still wins
    atomic_store(&r->outage,0);
    atomic_store(&r->mtu,1280);
    assert(!udp_write_to_client(&writer,local,remote,44333,123,answer,24,1));
    n=packet(u[1],ip);
    assert(write(t[1],ip,n)==n && packet(x[1],buf)==n);
    quiet(d[1]); // recovered, same UDP tuple
    close(u[0]); close(u[1]);
}

JNIEXPORT void JNICALL Java_XSteer_routes(JNIEnv *env,jclass cls) {
    int t[2],d[2],x[2];
    uint32_t local=inet_addr("10.77.0.2"), remote=inet_addr("192.0.2.8");
    struct packet_router r={.tun=pair_fd(t),.direct=pair_fd(d),.proxy=pair_fd(x),
        .mtu=1280,.local=local,.stop=eventfd(0,EFD_NONBLOCK),.peer={.allowed_n=2,.allowed={{0xc0000200,0xffffff00,24},{0x01010101,0xffffffff,32}}}};
    char rules[]="proxy\nblock list tcp/443\n+ cidr 192.0.2.0/24 -\ndirect suffix test\ndirect cidr 2001:db8::/32";
    assert(!policy_init(rules,"1.1.1.1"));
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,packet_loop,&r));
    uint8_t buf[1600];
    size_t n=tcp_build(buf,sizeof buf,local,remote,42100,443,5,0,TCP_SYN,NULL,0,2000,1100,0);
    assert(n && write(t[1],buf,n)==n);
    assert(packet(t[1],buf)>=40 && (buf[33]&TCP_RST));
    n=tcp_build(buf,sizeof buf,local,remote,42101,80,5,0,TCP_SYN,NULL,0,2000,1100,0);
    assert(write(t[1],buf,n)==n && packet(x[1],buf)==n);
    n=tcp_build(buf,sizeof buf,remote,local,80,42101,6,6,TCP_SYN|TCP_ACK,NULL,0,2000,1100,0);
    assert(write(x[1],buf,n)==n && packet(t[1],buf)==n);

    struct tun_dev tun={.fd=t[1]}, proxy={.fd=x[1]};
    uint8_t answer[]={0,1,129,128,0,1,0,1,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1,
                      192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,128};
    uint32_t other=inet_addr("8.8.8.8"), resolver=inet_addr("1.1.1.1");
    assert(!udp_write_to_client(&tun,local,other,42000,53,answer,24,1));
    assert(packet(x[1],buf)==52 && !memcmp(buf+16,&resolver,4));
    assert(!udp_write_to_client(&proxy,resolver,local,53,42000,answer,sizeof answer,1));
    assert(packet(t[1],buf)==28+sizeof answer && !memcmp(buf+12,&other,4));
    assert(!udp_write_to_client(&tun,local,inet_addr("192.0.2.128"),42001,443,answer,24,1));
    assert(packet(d[1],buf)==52);
    uint8_t src6[16]={0xfd}, dst6[16]={0x20,1,0x0d,0xb8};
    assert(!udp_write_to_client6(&tun,src6,dst6,42002,443,answer,24,1));
    assert(packet(d[1],buf)==72);
    dst6[3]=0xb9;
    assert(!udp_write_to_client6(&tun,src6,dst6,42002,443,answer,24,1));
    assert(packet(t[1],buf)>48 && buf[6]==58);
    assert(atomic_load(&blocked)==2);
    l3(t,d,x,&r);
    assert(atomic_load(&blocked_by[BLOCKED_RULE])==6 && atomic_load(&blocked_by[BLOCKED_DOWN])==1);
    path_mtu(t[1],x[1],&r);
    backpressure(t[1],d[1],x[1],&r);
    pthread_join(thread,NULL);
    uint64_t event;
    assert(!r.failed && read(r.stop,&event,sizeof event)==8 && event==1);
    assert(atomic_load(&blocked)==11 && atomic_load(&blocked_by[BLOCKED_QUEUE])==1);
    for (int i=0;i<2;++i) { close(d[i]); close(x[i]); close(t[i]); }
    close(r.stop);
}

void xs_dns_exchange(void);
void xs_ipv6_exchange(void);
JNIEXPORT void JNICALL Java_XSteer_ipv6Packet(JNIEnv *env,jclass cls) {
    struct tun_dev t={.fd=host[1]};
    uint8_t src[16],dst[16],buf[1600];
    assert(inet_pton(AF_INET6,"fd59:57ee::2",src)==1);
    assert(inet_pton(AF_INET6,"2001:db8::1",dst)==1);
    assert(!udp_write_to_client6(&t,src,dst,40778,1246,(uint8_t *)"ping",4,1));
    xs_ipv6_exchange();
    assert(packet(t.fd,buf)==52 && !memcmp(buf+48,"pong",4));
    assert(!memcmp(buf+8,dst,16) && !memcmp(buf+24,src,16));
    dst[3]=0xb9;
    assert(!udp_write_to_client6(&t,src,dst,40778,1246,(uint8_t *)"ping",4,1));
    assert(packet(t.fd,buf)>48 && buf[6]==58);
}

JNIEXPORT void JNICALL Java_XSteer_fallbackDns(JNIEnv *env,jclass cls) {
    struct tun_dev t={.fd=host[1]};
    uint8_t buf[1600];
    uint32_t src=inet_addr("10.77.0.9"), dst=inet_addr("9.9.9.9");
    assert(!udp_write_to_client(&t,src,dst,40776,53,(uint8_t *)"ping",4,1));
    xs_dns_exchange();
    assert(packet(t.fd,buf)==32 && !memcmp(buf+28,"pong",4));
    assert(!memcmp(buf+12,&dst,4) && !memcmp(buf+16,&src,4) && buf[21]==53);
}

void xs_direct_exchange(void);
JNIEXPORT void JNICALL Java_XSteer_directPacket(JNIEnv *env,jclass cls) {
    struct tun_dev t={.fd=host[1]};
    uint8_t buf[1600];
    uint32_t src=inet_addr("10.77.0.9"), dst=inet_addr("192.0.2.128");
    assert(!udp_write_to_client(&t,src,dst,40777,1234,(uint8_t *)"ping",4,1));
    xs_direct_exchange();
    assert(packet(t.fd,buf)==32 && !memcmp(buf+28,"pong",4));
    assert(!udp_write_to_client(&t,src,dst,40777,1235,(uint8_t *)"ping",4,1));
    assert(packet(t.fd,buf)>28 && buf[9]==1);
}
