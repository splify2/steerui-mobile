#pragma once
#include "stack.h"
#include "hy2conn.h"
#include "hy2dial.h"
#include "vldial.h"
#include "pxdial.h"
#include <stdatomic.h>

struct endpoint {
    union { struct vless_node vl; struct px_node px; struct hy2_node hy; };
    struct dialer dial;
    const char *name, *host, *scheme;
    unsigned port;
    atomic_int refs;
};
struct endpoint *parse_endpoint(const char *url);
void release_endpoint(struct endpoint *e);

enum action { INVALID, PROXY, DIRECT, BLOCK };
int policy_init(char *lines, const char *resolver);
enum action lookup(const struct flow_key *key);
void dns_target(struct flow_key *key);
void dns_learn(const unsigned char *data, size_t n);

extern atomic_llong uploaded, downloaded, blocked;
int mobile_protect(void *ctx, int fd);
int router_start(struct endpoint *node, int fd, stack_ready_fn ready);
int router_switch(struct endpoint *node);
void router_network_changed(void);
