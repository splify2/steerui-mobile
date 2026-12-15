#include "mobile.h"
#include "wipe.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

// sl_intern owns process-wide storage. Serialize parser calls, not dials.
static pthread_mutex_t parser = PTHREAD_MUTEX_INITIALIZER;

struct endpoint *parse_endpoint(const char *url) {
    struct endpoint *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    atomic_init(&e->refs, 1);
    pthread_mutex_lock(&parser);
    if (*url=='{' || !strncmp(url, "vless://", 8)) {
        if (*url=='{') {
            if (vless_parse_sub(url,&e->vl,1,NULL)!=1) goto fail;
        } else if (vless_parse_url(url, &e->vl)) goto fail;
        e->dial = (struct dialer){&vless_dialer, &e->vl, 30};
        e->name = e->vl.name;
        e->host = e->vl.host;
        e->port = e->vl.port;
        e->scheme = "vless";
    } else if (!strncmp(url, "hy2://", 6) || !strncmp(url, "hysteria2://", 12)) {
        if (hy2_parse_url(url, &e->hy)) goto fail;
        e->dial = (struct dialer){&hy2_dialer, &e->hy, 30};
        e->name = e->hy.name;
        e->host = e->hy.host;
        e->port = e->hy.port;
        e->scheme = "hy2";
    } else {
        if (px_parse_url(url, &e->px, 0) || e->px.proto == PX_HTTP || e->px.socks_ver == 4) goto fail;
        e->dial = (struct dialer){px_dialer_for(e->px.proto), &e->px, 30};
        e->name = e->px.name;
        e->host = e->px.vn.host;
        e->port = e->px.vn.port;
        e->scheme = px_proto_name(e->px.proto);
    }
    pthread_mutex_unlock(&parser);
    return e;
fail:
    pthread_mutex_unlock(&parser);
    release_endpoint(e);
    return NULL;
}

void release_endpoint(struct endpoint *e) {
    if (e && atomic_fetch_sub(&e->refs, 1) == 1) {
        steer_wipe(e,sizeof *e);
        free(e);
    }
}

// Steer invokes the daemon's optional health watcher even for a single node.
void hy2_watch_seen(int rc) { (void)rc; }
