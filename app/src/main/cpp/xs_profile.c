#define _GNU_SOURCE
#include "jni_mobile.h"
#include "xsfd.h"
#include "xsinvite.h"
#include "xslink.h"
#include "xspath.h"
#include "wipe.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

// xs_fd_bootstrap and xs_fd_enroll each write one complete profile with
// open(O_EXCL), write, close. Keep even the provisional private key off disk.
// xs_io.h redirects only the empty path in these two translation units.
struct provision {
    const char *input, *pin;
    int resume, writer;
    char *output;
};
static _Thread_local struct provision *job;

int mobile_profile_output(int flags, ...) {
    if (!job || !(flags & O_EXCL) || !(flags & O_WRONLY)) return -1;
    int fd = job->writer;
    job->writer = -1;
    return fd;
}

int mobile_profile_load(const char *path, enum xs_role role, struct xs_conf *c,
                        struct xs_secrets *sec, char *error, size_t cap) {
    if (*path) return xs_conf_load(path, role, c, sec, error, cap);
    if (!job || !job->resume) return -1;
    return xs_conf_parse(job->input, strlen(job->input), role, c, sec, error, cap);
}

static void *provision(void *arg) {
    job = arg;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, pair)) return NULL;
    int size = 2 * XS_PROFILE_PAD;
    setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    job->writer = pair[1];
    // The app UID is excluded from the VPN, including all UI-process calls.
    int rc = job->resume ? xs_fd_enroll(NULL, "", "")
                         : xs_fd_bootstrap(NULL, job->input, job->pin, "");
    if (job->writer >= 0) close(job->writer);
    if (rc == 2 && job->resume) {
        job->output = strdup(job->input);
    } else if (rc == 0 || rc == 2) {
        char *data = calloc(1, XS_PROFILE_PAD);
        ssize_t n = data ? read(pair[0], data, XS_PROFILE_PAD) : -1;
        if (n > 0 && n <= XS_CONF_MAX && !memchr(data, 0, n)) job->output = data;
        else if (data) { steer_wipe(data, XS_PROFILE_PAD); free(data); }
    }
    close(pair[0]);
    return NULL;
}

static void discard(char *p) {
    if (p) { steer_wipe(p, strlen(p)); free(p); }
}

static int usable(const struct xs_conf *c) {
    // An invite cannot refer to other files in the application's sandbox.
    return !*c->revoked_file && !*c->tls_ca_file && !*c->service_dir;
}

static char *render(const struct xs_conf *c, const struct xs_secrets *sec) {
    char error[256];
    char *s = calloc(1, XS_PROFILE_PAD);
    if (s && xs_conf_render(c, sec, s, XS_CONF_MAX + 1, error, sizeof error)) {
        steer_wipe(s, XS_PROFILE_PAD);
        free(s);
        return NULL;
    }
    return s;
}

JNIEXPORT jbyteArray JNICALL JNI(xsImport)(JNIEnv *env, jclass cls, jbyteArray input,
                                          jbyteArray pin, jboolean resume) {
    char *source = utf8(env, input);
    char *code = utf8(env, pin);
    char error[256], name[XS_LINK_NAME_MAX+1];
    struct xs_conf *c = malloc(sizeof *c);
    struct xs_secrets sec = {0};
    struct provision work = {.input=source, .pin=code, .resume=resume};
    jbyteArray result = NULL;
    if (!source || !c || strlen(source)>XS_INVITE_MAX || (code && strlen(code)>128) ||
        (pin && (*env)->GetArrayLength(env, pin) && !code)) goto done;
    if (!resume && xs_is_link(source)) {
        if (code || xs_link_parse(source, XS_ROLE_SPOKE, c, &sec, name, sizeof name,
                                  error, sizeof error)) goto done;
        work.output = render(c, &sec);
        xs_conf_wipe(&sec);
    } else {
        if (resume && (xs_conf_parse(source, strlen(source), XS_ROLE_SPOKE, c, &sec,
                       error, sizeof error) || !usable(c) || !c->trust.enabled || c->trust.chain_n)) goto done;
        xs_conf_wipe(&sec);
        // Bootstrap can nest large catalogue, TLS and enrollment frames.
        pthread_attr_t attr;
        pthread_t thread;
        if (pthread_attr_init(&attr)) goto done;
        int failed = pthread_attr_setstacksize(&attr, 4*1024*1024) ||
                     pthread_create(&thread, &attr, provision, &work);
        pthread_attr_destroy(&attr);
        if (failed) goto done;
        pthread_join(thread, NULL);
    }
    if (work.output && !xs_conf_parse(work.output, strlen(work.output), XS_ROLE_SPOKE,
        c, &sec, error, sizeof error) && usable(c)) result = bytes(env, work.output);
done:
    xs_conf_wipe(&sec);
    discard(work.output);
    discard(source);
    discard(code);
    free(c);
    return result;
}

JNIEXPORT jlongArray JNICALL JNI(xsInfo)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *profile = utf8(env, input), error[256];
    struct xs_conf *c = malloc(sizeof *c);
    struct xs_secrets sec = {0};
    jlongArray result = NULL;
    if (!profile || !c || xs_conf_parse(profile, strlen(profile), XS_ROLE_SPOKE, c, &sec,
        error, sizeof error) || !usable(c)) goto done;
    const uint8_t *leaf = xs_leaf(&c->trust, NULL);
    uint64_t until = 0;
    if (leaf) for (int i=16; i<24; i++) until = (until << 8) | leaf[i];
    int full = 0;
    for (size_t i=0; i<c->peer->allowed_n; ++i) full |= !c->peer->allowed[i].plen;
    jlong fields[] = {c->addr, c->mtu > 0 && c->mtu < 1280 ? c->mtu : 1280,
                      c->trust.enabled ? 2 : 1, (jlong)until, full, c->nodes_n != 0};
    result = (*env)->NewLongArray(env, 6);
    if (result) (*env)->SetLongArrayRegion(env, result, 0, 6, fields);
done:
    xs_conf_wipe(&sec);
    discard(profile);
    free(c);
    return result;
}

struct listing {
    JNIEnv *env;
    jobjectArray rows;
    int count, modes, load;
    uint32_t rtt;
    char best[254];
};

static void visit(void *arg, const struct xs_fd_node *v) {
    struct listing *l = arg;
    if (l->env) {
        JNIEnv *env = l->env;
        if ((*env)->ExceptionCheck(env)) return;
        // Name, display and country have already passed xp_verify (no tabs).
        char row[600];
        snprintf(row, sizeof row, "%s\t%s\t%s\t%u\t%u\t%d\t%d\t%d", v->name,
                 v->display, v->country, v->kbps, v->rtt_us, v->modes, v->load, v->selected);
        jbyteArray data = bytes(env, row);
        if (!data) return;
        (*env)->SetObjectArrayElement(env, l->rows, l->count++, data);
        (*env)->DeleteLocalRef(env, data);
    } else if (*v->name && (v->modes & l->modes) &&
               (!*l->best || v->load < l->load || (v->load == l->load && v->rtt_us < l->rtt))) {
        strcpy(l->best, v->name);
        l->load = v->load;
        l->rtt = v->rtt_us;
    }
}

JNIEXPORT jobjectArray JNICALL JNI(xsNodes)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *profile = utf8(env, input);
    struct listing list = {.env=env};
    if (profile) {
        int n = xs_fd_nodes(profile, strlen(profile), NULL, NULL);
        if (n >= 0) {
            list.rows = (*env)->NewObjectArray(env, n, (*env)->FindClass(env, "[B"), NULL);
            if (list.rows && xs_fd_nodes(profile, strlen(profile), visit, &list) != n) list.rows = NULL;
        }
    }
    discard(profile);
    return list.rows;
}

// Called before startup and again after the previous path has published
// its final credential update. Return a separately owned secret buffer.
char *configure_profile(const char *profile, const char *transport, const char *choice) {
    struct xs_conf *c = malloc(sizeof *c);
    struct xs_secrets sec = {0};
    char error[256];
    char *result = NULL;
    if (!profile || !c || !transport ||
        xs_conf_parse(profile, strlen(profile), XS_ROLE_SPOKE, c, &sec, error, sizeof error) ||
        !usable(c)) goto done;
    int modes = !strcmp(transport,"tcp") ? 1 : !strcmp(transport,"quic") ? 2 :
                !strcmp(transport,"auto") ? 3 : 0;
    if (!modes) goto done;
    struct listing list = {.modes=modes};
    if (c->trust.enabled) {
        strcpy(c->transport, transport);
        if (!choice && c->nodes_n) {
            if (xs_fd_nodes(profile, strlen(profile), visit, &list) < 0) goto done;
            if (*list.best && xs_select_node(c, list.best)) goto done;
        }
        if ((choice && xs_select_node(c, choice)) || (c->node_modes && !(c->node_modes & modes))) goto done;
    } else if (choice || modes == 2) goto done;
    result = render(c, &sec);
done:
    xs_conf_wipe(&sec);
    free(c);
    return result;
}

JNIEXPORT jbyteArray JNICALL JNI(xsConfigure)(JNIEnv *env, jclass cls, jbyteArray input,
                                             jbyteArray mode, jbyteArray selection) {
    char *profile = utf8(env, input), *transport = utf8(env, mode), *choice = utf8(env, selection);
    char *configured = (selection && !choice) ? NULL : configure_profile(profile,transport,choice);
    jbyteArray result = configured ? bytes(env,configured) : NULL;
    discard(configured);
    discard(profile);
    free(transport);
    free(choice);
    return result;
}

JNIEXPORT jbyteArray JNICALL JNI(xsExport)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *profile=utf8(env,input), *link=calloc(1,XS_INVITE_MAX+1), error[256];
    struct xs_conf *c=malloc(sizeof *c);
    struct xs_secrets sec={0};
    jbyteArray result=NULL;
    if (profile && c && link &&
        !xs_conf_parse(profile,strlen(profile),XS_ROLE_SPOKE,c,&sec,error,sizeof error) && usable(c)) {
        int rc=c->trust.enabled ? xs_invite_export(c,&sec,link) :
            xs_link_render(c,&sec,NULL,link,XS_INVITE_MAX+1,error,sizeof error);
        if (!rc) result=bytes(env,link);
    }
    xs_conf_wipe(&sec);
    discard(profile);
    if (link) { steer_wipe(link,XS_INVITE_MAX+1); free(link); }
    free(c);
    return result;
}

JNIEXPORT jlongArray JNICALL JNI(xsProbe)(JNIEnv *env, jclass cls, jbyteArray input,
                                         jbyteArray selection) {
    char *profile = utf8(env, input), *choice = utf8(env, selection);
    uint32_t kbps, rtt;
    jlongArray result = NULL;
    if (profile && (!selection || choice) &&
        !xs_fd_probe(NULL, profile, strlen(profile), choice, &kbps, &rtt)) {
        jlong fields[] = {kbps, rtt};
        result = (*env)->NewLongArray(env, 2);
        if (result) (*env)->SetLongArrayRegion(env, result, 0, 2, fields);
    }
    discard(profile);
    free(choice);
    return result;
}
