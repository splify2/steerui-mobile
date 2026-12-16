#include "mobile.h"
#include "platform.h"
#include "quic.h"
#include "probe.h"
#include "srs.h"
#include "dnsd_int.h"
#include "err.h"
#include "wipe.h"
#include <jni.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include "jni_mobile.h"

static JavaVM *vm;
static jobject vpn;
static jmethodID protect;
atomic_int running;
static pthread_mutex_t hy2_probe_lock = PTHREAD_MUTEX_INITIALIZER;

int mobile_protect(void *ctx, int fd) {
    JNIEnv *env;
    int attach = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK;
    if (attach && (*vm)->AttachCurrentThread(vm, (void *)&env, NULL) != JNI_OK) return -1;
    int ok = (*env)->CallBooleanMethod(env, vpn, protect, fd);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
    if (attach) (*vm)->DetachCurrentThread(vm);
    return ok ? 0 : -1;
}

// Native parsers use standard UTF-8. Avoid JNI modified UTF-8 for node
// labels and credentials, particularly emoji in subscription fragments.
char *utf8(JNIEnv *env, jbyteArray input) {
    if (!input) return NULL;
    jsize n = (*env)->GetArrayLength(env, input);
    if (!n || n > 4*1024*1024) return NULL;
    char *s = malloc(n+1);
    if (!s) return NULL;
    (*env)->GetByteArrayRegion(env, input, 0, n, (jbyte *)s);
    s[n] = 0;
    if (memchr(s, 0, n)) { steer_wipe(s,n); free(s); return NULL; }
    return s;
}
jbyteArray bytes(JNIEnv *env, const char *s) {
    jsize n = strlen(s);
    jbyteArray a = (*env)->NewByteArray(env, n);
    if (a) (*env)->SetByteArrayRegion(env, a, 0, n, (const jbyte *)s);
    return a;
}
static struct endpoint *endpoint(JNIEnv *env, jbyteArray link) {
    char *url = utf8(env, link);
    if (!url) return NULL;
    struct endpoint *node = parse_endpoint(url);
    steer_wipe(url,strlen(url));
    free(url);
    return node;
}

JNIEXPORT void JNICALL JNI(init)(JNIEnv *env, jclass cls, jbyteArray path) {
    plat_select("android");
    steer_set_state_dir(utf8(env, path)); // process lifetime
}

JNIEXPORT jbyteArray JNICALL JNI(subscription)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *raw = utf8(env, input);
    if (!raw) return NULL;
    size_t n = strlen(raw);
    char *dec = calloc(n+1, 1);
    jbyteArray result = dec ? bytes(env, vless_sub_text(raw, n, dec, n+1)) : NULL;
    free(dec);
    free(raw);
    return result;
}
JNIEXPORT jobjectArray JNICALL JNI(inspect)(JNIEnv *env, jclass cls, jbyteArray link) {
    struct endpoint *e = endpoint(env, link);
    if (!e) return NULL;
    char port[12];
    snprintf(port, sizeof port, "%u", e->port);
    const char *fields[] = {e->scheme, e->name, e->host, port};
    jobjectArray result = (*env)->NewObjectArray(env, 4, (*env)->FindClass(env, "[B"), NULL);
    for (int i = 0; result && i < 4; ++i) {
        jbyteArray b = bytes(env, fields[i]);
        if (!b) break;
        (*env)->SetObjectArrayElement(env, result, i, b);
        (*env)->DeleteLocalRef(env, b);
    }
    release_endpoint(e);
    return result;
}

JNIEXPORT jlong JNICALL JNI(probe)(JNIEnv *env, jclass cls, jbyteArray link, jbyteArray address) {
    struct flow_key key = {.proto=6, .sport=41730, .dport=443};
    if (!address || (*env)->GetArrayLength(env, address) != 4) return -1;
    (*env)->GetByteArrayRegion(env, address, 0, 4, (jbyte *)&key.dst);
    key.src = htonl(0x0a590002);
    struct endpoint *e = endpoint(env, link);
    if (!e) return -1;
    int hy = e->dial.ops == &hy2_dialer;
    if (hy) {
        pthread_mutex_lock(&hy2_probe_lock);
        hy2c_init(&e->hy);
    }
    long t = steer_https_probe(&e->dial, &key, "connectivitycheck.gstatic.com", "/generate_204", 8000);
    if (hy) pthread_mutex_unlock(&hy2_probe_lock);
    release_endpoint(e);
    return t;
}

static void ready(void *arg, const char *device) { atomic_store(&running, 1); }

int prepare_vpn(JNIEnv *env, jobject owner, jbyteArray policy, jbyteArray dns) {
    char *rules = utf8(env, policy), *resolver = utf8(env, dns);
    int ok = rules && resolver && !policy_init(rules, resolver);
    free(rules);
    free(resolver);
    if (!ok) return 2;
    (*env)->GetJavaVM(env, &vm);
    vpn = (*env)->NewGlobalRef(env, owner);
    protect = (*env)->GetMethodID(env, (*env)->GetObjectClass(env, owner), "protect", "(I)Z");
    if (!vpn || !protect) return 4;
    transport_set_socket_prepare(mobile_protect, NULL);
    qc_set_socket_prepare(mobile_protect, NULL);
    setenv("STEER_TUN_THREADS", "2", 1);
    setenv("STEER_TUN_CONNECTORS", "12", 1);
    setenv("STEER_TUN_MEM_MB", "64", 1);
    return 0;
}

JNIEXPORT jint JNICALL JNI(run)(JNIEnv *env, jclass cls, jobject owner, jint fd,
                                 jbyteArray link, jbyteArray policy, jbyteArray dns) {
    int rc = prepare_vpn(env, owner, policy, dns);
    if (rc) return rc;
    struct endpoint *e = endpoint(env, link);
    if (!e) return 3;
    return router_start(e, fd, ready);
}

JNIEXPORT jboolean JNICALL JNI(change)(JNIEnv *env, jclass cls, jbyteArray link) {
    if (!atomic_load(&running)) return JNI_FALSE;
    struct endpoint *e = endpoint(env, link);
    if (!e || router_switch(e)) { release_endpoint(e); return JNI_FALSE; }
    return JNI_TRUE;
}

JNIEXPORT jlongArray JNICALL JNI(stats)(JNIEnv *env, jclass cls) {
    jlong values[4+BLOCKED_REASONS] = {atomic_load(&running), atomic_load(&uploaded), atomic_load(&downloaded)};
    // Sum this snapshot so concurrent drops never put the displayed total
    // out of sync with its breakdown.
    for (int i=0; i<BLOCKED_REASONS; ++i) {
        values[4+i] = atomic_load(&blocked_by[i]);
        values[3] += values[4+i];
    }
    jsize count = sizeof values / sizeof values[0];
    jlongArray a = (*env)->NewLongArray(env, count);
    if (a) (*env)->SetLongArrayRegion(env, a, 0, count, values);
    return a;
}

// Called serially by the UI process. Preserve each clause's narrowing,
// including when a single file mixes plain names and UDP-only subnets.
#define LIST_CAP (3*1024*1024)
struct list_output {
    const struct srs_set *set;
    char *data;
    size_t size, count;
};

static int emit_item(void *ctx, const struct srs_elem *el) {
    struct list_output *out = ctx;
    if (el->excl || ++out->count > 50000) return 1;
    const struct srs_clause *cl = srs_clause(out->set, el->clause);
    char condition[256], address[INET6_ADDRSTRLEN], cidr[64];
    l4_to_text(&cl->l4, condition, sizeof condition);
    const char *kind, *value;
    if (el->kind == SRS_EL_CIDR) {
        if (!inet_ntop(el->family == 6 ? AF_INET6 : AF_INET, el->addr, address, sizeof address)) return 1;
        snprintf(cidr, sizeof cidr, "%s/%d", address, el->plen);
        kind = "cidr";
        value = cidr;
    } else {
        value = el->str;
        if (el->len != strlen(value)) return 1;
        if (el->dom == SRS_DOM_EXACT) kind = "domain";
        else if (el->dom == SRS_DOM_SUFFIX) kind = "suffix";
        else if (el->dom == SRS_DOM_WILDCARD && *value == '.') {
            kind = "child";
            ++value;
        } else return 1;
        if (strlen(value) > 253 || !dns_name_ok(value)) return 1;
        for (const unsigned char *p = (const unsigned char *)value; *p; ++p)
            if (*p >= 128) return 1; // require A-labels on the DNS wire
    }
    int n = snprintf(out->data + out->size, LIST_CAP + 1 - out->size,
                     "+ %s %s %s\n", kind, value, condition);
    if (n < 0 || (size_t)n > LIST_CAP - out->size) return 1;
    out->size += n;
    return 0;
}

JNIEXPORT jbyteArray JNICALL JNI(readSrs)(JNIEnv *env, jclass cls, jbyteArray path) {
    char *file = utf8(env, path);
    struct list_output out = {0};
    struct err error = {0};
    jbyteArray result = NULL;
    if (!file || srs_open(file, &out.set, &error) || srs_skipped(out.set)) goto done;
    for (size_t i = 0; i < srs_clause_n(out.set); ++i) {
        const struct srs_clause *cl = srs_clause(out.set, i);
        if (cl->n_dom > 50000 || cl->n_v4 > 50000 || cl->n_v6 > 50000) goto done;
        if (cl->pkg_n || cl->src_n || cl->kind == SRS_C_ALL ||
            (cl->flags & (SRS_F_XDOM | SRS_F_XCIDR))) goto done;
    }
    out.data = malloc(LIST_CAP + 1);
    if (out.data && !srs_walk(out.set, SRS_EL_DOMAIN | SRS_EL_CIDR, NULL, emit_item, &out, &error)
        && out.size) result = bytes(env, out.data);
done:
    srs_release(out.set);
    srs_cache_drop();
    free(out.data);
    free(file);
    return result;
}

JNIEXPORT void JNICALL JNI(networkChanged)(JNIEnv *env, jclass cls) {
    router_network_changed();
}
