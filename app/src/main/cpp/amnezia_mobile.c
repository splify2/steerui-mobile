#include "jni_mobile.h"
#include "amnezia.h"
#include "awgparams.h"
#include "mobile.h"
#include "wipe.h"
#include <arpa/inet.h>
#include <stdlib.h>

// Reparse the sealed profile on startup. The packet router only needs
// addresses and prefixes. Private and preshared keys stay with awg_run_fd.
struct awg_conf *mobile_awg_conf(const char *text) {
    if (!text || strlen(text)>256*1024) return NULL;
    struct awg_conf *c=calloc(1,sizeof *c);
    if (!c) return NULL;
    struct awg_secrets sec;
    char err[192];
    int bad=awg_conf_parse(text,strlen(text),c,&sec,err,sizeof err) ||
        aw_validate(c,&sec,err,sizeof err) || !c->addr_n || !c->aips_n;
    awg_secrets_wipe(&sec);
    for (size_t i=0;i<c->peer_n;i++)
        if (c->peer[i].aip_n && !c->peer[i].has_ep) bad=1;
    if (bad) { awg_conf_free(c); free(c); return NULL; }
    return c;
}

static int validate(struct amnezia_output *o, const char **scheme, char *error, size_t cap) {
    if (!strcmp(o->kind,"awg")) {
        *scheme="awg";
        struct awg_conf *c=mobile_awg_conf(o->text);
        if (!c) {
            snprintf(error,cap,"Для VPN нужны Address, AllowedIPs и Endpoint у пиров с маршрутами");
            return -1;
        }
        awg_conf_free(c);
        free(c);
        return 0;
    }
    int ss=!strcmp(o->protocol,"shadowsocks");
    *scheme=ss?"ss":"vless";
    // SIP002 export is one line. Xray JSON goes directly to vless_parse_sub.
    if (ss && o->len && o->text[o->len-1]=='\n') o->text[--o->len]=0;
    struct endpoint *e=parse_endpoint(o->text);
    if (!e || strcmp(e->scheme,ss?"shadowsocks":"vless")) {
        release_endpoint(e);
        snprintf(error,cap,"%s",ss?"Не поддерживаются параметры Shadowsocks":
                 "Не поддерживаются параметры VLESS. Проверьте транспорт и настройки Reality");
        return -1;
    }
    release_endpoint(e);
    return 0;
}

JNIEXPORT jobjectArray JNICALL JNI(amneziaImport)(JNIEnv *env, jclass cls, jbyteArray input) {
    struct amnezia_result result={0};
    char error[512]={0};
    jobjectArray out=NULL;
    jsize n=input?(*env)->GetArrayLength(env,input):0;
    char *data=NULL;
    if (n && n<=AMNEZIA_INPUT_MAX) {
        data=malloc(n);
        if (!data) return NULL;
        (*env)->GetByteArrayRegion(env,input,0,n,(jbyte *)data);
    }
    int bad=amnezia_import(data,n,&result,error,sizeof error);
    if (data) { steer_wipe(data,n); free(data); }
    const char *scheme[AMNEZIA_MAX_OUTPUTS];
    for (size_t i=0;!bad && i<result.count;i++)
        bad=validate(&result.output[i],&scheme[i],error,sizeof error);
    if (bad) {
        if (!(*env)->ExceptionCheck(env))
            (*env)->ThrowNew(env,(*env)->FindClass(env,"java/lang/IllegalArgumentException"),error);
        goto done;
    }
    out=(*env)->NewObjectArray(env,2*result.count,(*env)->FindClass(env,"[B"),NULL);
    for (size_t i=0;out && i<2*result.count;i++) {
        jbyteArray field=bytes(env,i%2?result.output[i/2].text:scheme[i/2]);
        if (!field) break;
        (*env)->SetObjectArrayElement(env,out,i,field);
        (*env)->DeleteLocalRef(env,field);
        if ((*env)->ExceptionCheck(env)) break;
    }
done:
    amnezia_free(&result);
    return out;
}

JNIEXPORT jobjectArray JNICALL JNI(awgInfo)(JNIEnv *env, jclass cls, jbyteArray input) {
    char *text=utf8(env,input);
    struct awg_conf *c=mobile_awg_conf(text);
    if (text) { steer_wipe(text,strlen(text)); free(text); }
    if (!c) return NULL;
    char mtu[12], peers[12], ip[INET6_ADDRSTRLEN];
    snprintf(mtu,sizeof mtu,"%d",c->mtu);
    snprintf(peers,sizeof peers,"%zu",c->peer_n);
    const char *fields[]={mtu,awg_conf_needs_awg(c)?"AmneziaWG":"WireGuard",peers};
    jobjectArray out=(*env)->NewObjectArray(env,3+c->addr_n,(*env)->FindClass(env,"java/lang/String"),NULL);
    for (size_t i=0;out && i<3+c->addr_n;i++) {
        const char *s=i<3?fields[i]:inet_ntop(c->addr[i-3].family,c->addr[i-3].addr,ip,sizeof ip);
        if (!s) { out=NULL; break; }
        jstring field=(*env)->NewStringUTF(env,s);
        if (!field) break;
        (*env)->SetObjectArrayElement(env,out,i,field);
        (*env)->DeleteLocalRef(env,field);
        if ((*env)->ExceptionCheck(env)) break;
    }
    awg_conf_free(c);
    free(c);
    return out;
}
