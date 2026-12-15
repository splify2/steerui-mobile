#define _GNU_SOURCE
#include "jni_mobile.h"
#include "mobile.h"
#include "trace.h"
#include "xs_router.h"
#include "xsfd.h"
#include "wipe.h"
#include <arpa/inet.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

// One session per :vpn process, like the existing stack_run_fd path.
static pthread_mutex_t control_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t stats_lock = PTHREAD_MUTEX_INITIALIZER;
static struct xs_fd_stats snapshot;
static uint64_t sample_ms, sample_rx;
static uint32_t receive_kbps;
static struct xs_fd_control *control;
static int stop_fd = -1, stopping, allow_direct;
static struct session *active;
static atomic_int last_error;
int mobile_xs_retrying(struct xs_fd_control *ctl);

struct session {
    JavaVM *vm;
    jobject owner;
    jmethodID save, changed;
    atomic_int protect_error;
    struct packet_router router;
    int legacy, restart;
    char *latest, mode[5], choice[254];
};

static void discard(char *p) {
    if (p) { steer_wipe(p,strlen(p)); free(p); }
}

static int protect_socket(void *arg, int fd) {
    int rc=mobile_protect(arg,fd);
    if (rc) atomic_store(&((struct session *)arg)->protect_error,1);
    return rc;
}

// The fd client publishes primary path callbacks on the xsRun thread.
// Notify Android only on transitions, even while the UI is backgrounded.
static void path_changed(struct session *s) {
    JNIEnv *env;
    if ((*s->vm)->GetEnv(s->vm,(void **)&env,JNI_VERSION_1_6)!=JNI_OK) return;
    (*env)->CallVoidMethod(env,s->owner,s->changed);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

static void state(void *arg, int mtu) {
    struct session *s = arg;
    if (mtu>0) atomic_store(&s->protect_error,0);
    if (mtu>0 && atomic_exchange(&s->router.outage,0) && atomic_load(&s->router.allow_direct))
        router_network_changed();
    atomic_store(&s->router.mtu,mtu);
    if (atomic_exchange(&running,mtu>0)!=(mtu>0)) path_changed(s);
}

static void stats(void *arg, const struct xs_fd_stats *values) {
    struct session *s=arg;
    // The core publishes a down snapshot after a failed attempt and also
    // on exit. Never release traffic during startup, stop or path changes.
    struct pollfd stop={.fd=s->router.stop,.events=POLLIN};
    int notify=0;
    if (!values->mtu && !mobile_xs_retrying(control)) {
        atomic_store(&s->router.outage,0);
        wake_router(s->router.stop);
    } else if (!values->up && !values->mtu && !poll(&stop,1,0)) {
        notify=!atomic_exchange(&s->router.outage,1);
        atomic_store(&last_error,atomic_exchange(&s->protect_error,0)?2:1);
    }
    pthread_mutex_lock(&stats_lock);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    uint64_t now = (uint64_t)ts.tv_sec*1000 + ts.tv_nsec/1000000;
    if (!values->up || !sample_ms || values->rx_bytes < sample_rx || now-sample_ms >= 500) {
        receive_kbps = values->up && sample_ms && values->rx_bytes >= sample_rx && now > sample_ms ?
            (values->rx_bytes-sample_rx)*8/(now-sample_ms) : 0;
        sample_ms = now;
        sample_rx = values->rx_bytes;
    }
    snapshot = *values;
    pthread_mutex_unlock(&stats_lock);
    if (notify) path_changed(s);
}

static int save(void *arg, const char *profile, size_t len) {
    struct session *s = arg;
    char *copy=strndup(profile,len);
    if (!copy) return -1;
    pthread_mutex_lock(&control_lock);
    discard(s->latest);
    s->latest=copy;
    pthread_mutex_unlock(&control_lock);
    JNIEnv *env;
    int attach = (*s->vm)->GetEnv(s->vm,(void **)&env,JNI_VERSION_1_6) != JNI_OK;
    if (attach && (*s->vm)->AttachCurrentThread(s->vm,(void *)&env,NULL) != JNI_OK) return -1;
    jbyteArray data = (*env)->NewByteArray(env,len);
    int ok = 0;
    if (data) {
        (*env)->SetByteArrayRegion(env,data,0,len,(const jbyte *)profile);
        if (!(*env)->ExceptionCheck(env)) ok = (*env)->CallBooleanMethod(env,s->owner,s->save,data);
        (*env)->DeleteLocalRef(env,data);
    }
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok=0; }
    if (attach) (*s->vm)->DetachCurrentThread(s->vm);
    if (!ok) atomic_store(&last_error,3);
    return ok ? 0 : -1;
}

JNIEXPORT jobjectArray JNICALL JNI(xsStats)(JNIEnv *env, jclass cls, jlongArray out) {
    if (!out || (*env)->GetArrayLength(env,out) < 8) return NULL;
    pthread_mutex_lock(&stats_lock);
    struct xs_fd_stats v = snapshot;
    // Older hubs and the first few intervals have no Delivery report.
    uint32_t kbps = v.delivered ? v.delivered : receive_kbps;
    pthread_mutex_unlock(&stats_lock);
    pthread_mutex_lock(&control_lock);
    int outage=active && atomic_load(&active->router.outage);
    int fallback=outage && allow_direct;
    pthread_mutex_unlock(&control_lock);
    jlong values[] = {v.up,v.quic,kbps,v.rtt_us,v.certificate_until,v.mtu,v.target,v.catalog_serial,
                      v.dropped,v.resets,v.queue_us,v.recovered,v.datagram,v.tx_bytes,v.rx_bytes,
                      atomic_load(&last_error),outage,fallback};
    jsize cap=(*env)->GetArrayLength(env,out);
    jsize count=sizeof values/sizeof values[0];
    (*env)->SetLongArrayRegion(env,out,0,cap<count?cap:count,values);
    jobjectArray names = (*env)->NewObjectArray(env,2,(*env)->FindClass(env,"java/lang/String"),NULL);
    if (names) {
        (*env)->SetObjectArrayElement(env,names,0,(*env)->NewStringUTF(env,v.node));
        (*env)->SetObjectArrayElement(env,names,1,(*env)->NewStringUTF(env,v.entry));
    }
    return names;
}

JNIEXPORT jboolean JNICALL JNI(xsSelect)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *choice = utf8(env, input);
    pthread_mutex_lock(&control_lock);
    int ok = choice && active && !active->restart && !stopping && !xs_fd_select(control,choice);
    pthread_mutex_unlock(&control_lock);
    free(choice);
    return ok;
}

JNIEXPORT jboolean JNICALL JNI(xsNetworkChanged)(JNIEnv *env, jclass cls) {
    pthread_mutex_lock(&control_lock);
    int ok = active && !stopping;
    if (ok && active->legacy) {
        // xsclient only observes the generation counter in adaptive (v2) mode.
        active->restart=1;
        wake_router(stop_fd);
    } else if (ok && !active->restart) ok=!xs_fd_network_changed(control);
    pthread_mutex_unlock(&control_lock);
    return ok;
}

JNIEXPORT void JNICALL JNI(xsFallback)(JNIEnv *env, jclass cls, jboolean enabled) {
    pthread_mutex_lock(&control_lock);
    int reset=active && allow_direct && !enabled && atomic_load(&active->router.outage);
    allow_direct=enabled;
    if (active) atomic_store(&active->router.allow_direct,enabled);
    pthread_mutex_unlock(&control_lock);
    if (reset) router_network_changed();
}

// fd_select can switch exits but cannot change the transport. Stop only
// the inner path, leaving the VpnService fd and socket stack in place.
JNIEXPORT jboolean JNICALL JNI(xsReconfigure)(JNIEnv *env, jclass cls, jbyteArray mode, jbyteArray selection) {
    char *transport=utf8(env,mode), *choice=utf8(env,selection);
    pthread_mutex_lock(&control_lock);
    int ok=0;
    if (active && !active->legacy && !stopping && transport && strlen(transport)<sizeof active->mode &&
        (!selection || (choice && strlen(choice)<sizeof active->choice))) {
        char *valid=configure_profile(active->latest,transport,choice);
        if (valid) {
            discard(valid);
            strcpy(active->mode,transport);
            strcpy(active->choice,choice?choice:"");
            active->restart=1;
            wake_router(stop_fd);
            ok=1;
        }
    }
    pthread_mutex_unlock(&control_lock);
    free(choice);
    free(transport);
    return ok;
}

JNIEXPORT jboolean JNICALL JNI(xsRefresh)(JNIEnv *env, jclass cls) {
    pthread_mutex_lock(&control_lock);
    int ok = !xs_fd_refresh(control);
    pthread_mutex_unlock(&control_lock);
    return ok;
}

static void signal_stop(void) {
    if (stop_fd >= 0) wake_router(stop_fd);
}

JNIEXPORT void JNICALL JNI(xsStop)(JNIEnv *env, jclass cls) {
    pthread_mutex_lock(&control_lock);
    stopping = 1;
    signal_stop();
    pthread_mutex_unlock(&control_lock);
}

static void *direct_stack(void *arg) {
    int fd = (int)(intptr_t)arg;
    router_start(NULL,fd,NULL);
    close(fd);
    pthread_mutex_lock(&control_lock);
    signal_stop();
    pthread_mutex_unlock(&control_lock);
    return NULL;
}

JNIEXPORT jint JNICALL JNI(xsRun)(JNIEnv *env, jclass cls, jobject owner, jint fd,
                                   jbyteArray input, jbyteArray policy, jbyteArray dns) {
    struct session s = {.router={.tun=fd, .stop=-1}};
    char *profile = utf8(env,input), error[256];
    struct xs_conf *c = malloc(sizeof *c);
    struct xs_secrets sec = {0};
    int proxy[2] = {-1,-1}, direct[2] = {-1,-1}, rc = 2;
    struct xs_fd_control *ctl = NULL;
    if (!profile || !c || xs_conf_parse(profile,strlen(profile),XS_ROLE_SPOKE,c,&sec,error,sizeof error)
        || *c->revoked_file || *c->tls_ca_file || *c->service_dir || prepare_vpn(env,owner,policy,dns)) goto end;
    xs_conf_wipe(&sec);
    atomic_store(&xs_packets,1);
    s.latest=strdup(profile);
    if (!s.latest) goto end;
    s.legacy=!c->trust.enabled;
    s.router.peer = c->peer[0];
    s.router.local = htonl(c->addr);
    (*env)->GetJavaVM(env,&s.vm);
    s.owner = (*env)->NewGlobalRef(env,owner);
    s.save = (*env)->GetMethodID(env,(*env)->GetObjectClass(env,owner),"saveProfile","([B)Z");
    if (!s.owner || !s.save) goto end;
    s.changed = (*env)->GetMethodID(env,(*env)->GetObjectClass(env,owner),"pathChanged","()V");
    if (!s.changed) goto end;
    rc = 1;
    ctl = xs_fd_new();
    s.router.stop = eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    int flags = SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC;
    if (!ctl || s.router.stop < 0 || socketpair(AF_UNIX,flags,0,proxy) ||
        socketpair(AF_UNIX,flags,0,direct)) goto end;
    s.router.direct = direct[0];
    s.router.proxy = proxy[0];
    pthread_t stack, packets;
    pthread_mutex_lock(&control_lock);
    control = ctl;
    active=&s;
    atomic_store(&s.router.allow_direct,allow_direct);
    stop_fd = s.router.stop;
    if (stopping) signal_stop();
    pthread_mutex_unlock(&control_lock);
    if (pthread_create(&stack,NULL,direct_stack,(void *)(intptr_t)direct[1])) goto end;
    direct[1] = -1;
    pthread_detach(stack); // stack_run_fd has no stop API. Dies with :vpn.
    struct xs_fd_events events = {.profile=save, .stats=stats};
    for (;;) {
        rc=1;
        if (pthread_create(&packets,NULL,packet_loop,&s.router)) break;
        struct xs_fd_options options = {.tun=proxy[1], .stop=s.router.stop, .arg=&s,
                                        .protect=protect_socket, .state=state};
        rc = xs_run_fd_ex(&options,profile,strlen(profile),ctl,&events);
        wake_router(s.router.stop);
        pthread_join(packets,NULL);
        if (!rc && atomic_load(&s.router.failed)) rc = 1;
        pthread_mutex_lock(&control_lock);
        // Signed revocation and stop take precedence over a queued restart.
        if (rc || !s.restart || stopping) {
            active=NULL;
            pthread_mutex_unlock(&control_lock);
            break;
        }
        char *next=s.legacy ? strdup(s.latest) :
            configure_profile(s.latest,s.mode,*s.choice?s.choice:NULL);
        s.restart=0;
        uint64_t event;
        ssize_t got;
        do got=read(s.router.stop,&event,sizeof event); while (got<0 && errno==EINTR);
        pthread_mutex_unlock(&control_lock);
        if (!next || got!=sizeof event) { discard(next); rc=2; break; }
        discard(profile);
        profile=next;
        if (atomic_exchange(&s.router.outage,0) && atomic_load(&s.router.allow_direct))
            router_network_changed();
        atomic_store(&s.router.mtu,0);
        path_changed(&s);
        pthread_mutex_lock(&stats_lock);
        snapshot=(struct xs_fd_stats){0};
        receive_kbps=sample_ms=sample_rx=0;
        pthread_mutex_unlock(&stats_lock);
        close(proxy[0]);
        close(proxy[1]);
        proxy[0]=proxy[1]=-1;
        if (socketpair(AF_UNIX,flags,0,proxy)) { rc=1; break; }
        s.router.proxy=proxy[0];
    }
end:
    pthread_mutex_lock(&control_lock);
    active=NULL;
    control = NULL;
    stop_fd = -1;
    pthread_mutex_unlock(&control_lock);
    xs_fd_free(ctl);
    atomic_store(&running,0);
    if (s.owner) (*env)->DeleteGlobalRef(env,s.owner);
    if (s.router.stop >= 0) close(s.router.stop);
    for (int i=0; i<2; ++i) {
        if (direct[i]>=0) close(direct[i]);
        if (proxy[i]>=0) close(proxy[i]);
    }
    xs_conf_wipe(&sec);
    discard(profile);
    discard(s.latest);
    free(c);
    return rc;
}
