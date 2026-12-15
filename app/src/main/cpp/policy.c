#include "dnsd_int.h"
#include "mobile.h"
#include <pthread.h>

#define MAX_RULES 512
#define CACHE_SIZE 4096
#define WAYS 4
struct route {
    enum action act;
    char domain[MAX_HOSTNAME];
    int suffix, v6, bits;
    uint8_t ip[16];
};
static struct route rules[MAX_RULES];
static unsigned count;
static enum action fallback;
static struct flow_key dns;

// Save only the earliest matching domain rule. An earlier CIDR still wins.
struct answer {
    uint8_t addr[16];
    int len;
    unsigned rule;
    time_t expires;
};
static struct answer cache[CACHE_SIZE];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

// Four slots per bucket. Prefer reusing an existing address, otherwise
// evict the entry whose TTL ends first. Caller holds lock.
static struct answer *slot(const unsigned char *addr, int len) {
    unsigned hash = 0;
    for (int i = 0; i < len; ++i) hash = hash * 16777619u ^ addr[i];
    struct answer *base = cache + (hash % (CACHE_SIZE / WAYS)) * WAYS;
    struct answer *best = base;
    for (int i = 0; i < WAYS; ++i) {
        struct answer *a = base + i;
        if (len == a->len && !memcmp(addr, a->addr, len)) return a;
        if (a->expires < best->expires) best = a;
    }
    return best;
}

static time_t seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

static void learn(const void *ip, int len, unsigned rule, unsigned ttl) {
    struct answer *a = slot(ip, len);
    if (rule == count || !ttl) {
        if (len == a->len && !memcmp(ip, a->addr, len)) a->expires = 0;
        return;
    }
    memcpy(a->addr, ip, len);
    a->len = len;
    a->expires = seconds() + (ttl > 3600 ? 3600 : ttl);
    a->rule = rule;
}

void dns_learn(const unsigned char *data, size_t n) {
    if (n < 12 || !(data[2] & 128) || (data[3] & 15)) return;
    struct answer_ip a[32];
    struct answer_ip6 a6[32];
    int n6;
    size_t end;
    char name[MAX_HOSTNAME];
    uint16_t type;
    int n4 = parse_response(data, n, name, sizeof name, &type, &end, a, 32, a6, 32, &n6);
    if (n4 < 0) return;
    size_t length = strlen(name);
    unsigned i;
    for (i = 0; i < count; ++i) {
        struct route *r = rules + i;
        size_t m = strlen(r->domain);
        if (!m || m > length) continue;
        if (length != m && !(r->suffix && name[length-m-1] == '.')) continue;
        if (!strcasecmp(name + length-m, r->domain)) break;
    }
    pthread_mutex_lock(&lock);
    for (int j = 0; j < n4; ++j) learn(&a[j].addr, 4, i, a[j].ttl);
    for (int j = 0; j < n6; ++j) learn(a6[j].addr, 16, i, a6[j].ttl);
    pthread_mutex_unlock(&lock);
}

static enum action action_of(const char *s) {
    if (!s) return INVALID;
    if (!strcmp(s,"proxy")) return PROXY;
    if (!strcmp(s,"block")) return BLOCK;
    if (!strcmp(s,"direct")) return DIRECT;
    return INVALID;
}

// One immutable policy per VPN process. Never silently ignore an invalid rule.
int policy_init(char *lines, const char *resolver) {
    if (inet_pton(AF_INET, resolver, &dns.dst) != 1) return -1;
    count = 0;
    memset(cache, 0, sizeof cache);
    char *save, *line = strtok_r(lines, "\n", &save);
    fallback = action_of(line);
    if (!fallback) return -1;
    while ((line = strtok_r(NULL, "\n", &save))) {
        if (count == MAX_RULES) return -1;
        struct route *r = rules + count++;
        memset(r, 0, sizeof *r);
        char *kind = strchr(line, ' ');
        if (!kind) return -1;
        *kind++ = 0;
        char *value = strchr(kind, ' ');
        if (!value) return -1;
        *value++ = 0;
        r->act = action_of(line);
        if (!r->act || !*value) return -1;
        if (!strcmp(kind,"cidr")) {
            char *bits = strchr(value, '/'), *end;
            if (!bits || !bits[1]) return -1;
            *bits++ = 0;
            r->v6 = strchr(value, ':') != NULL;
            long prefix = strtol(bits, &end, 10);
            if (*end || prefix < 0 || prefix > (r->v6 ? 128 : 32) ||
                inet_pton(r->v6 ? AF_INET6 : AF_INET, value, r->ip) != 1) return -1;
            r->bits = (int)prefix;
        } else {
            r->suffix = !strcmp(kind,"suffix");
            if ((!r->suffix && strcmp(kind,"domain")) || strlen(value) > 253 ||
                !dns_name_ok(value)) return -1;
            strcpy(r->domain, value);
        }
    }
    return 0;
}

void dns_target(struct flow_key *key) {
    key->v6 = 0;
    key->dst = dns.dst;
}

enum action lookup(const struct flow_key *key) {
    if (key->dport == 53) return PROXY;
    const uint8_t *ip = flow_dst_bytes(key);
    int len = flow_alen(key);
    pthread_mutex_lock(&lock);
    struct answer a = *slot(ip, len);
    pthread_mutex_unlock(&lock);
    unsigned limit = (a.len == len && !memcmp(ip, a.addr, len) && a.expires > seconds())
                     ? a.rule : count;
    for (unsigned i = 0; i < limit; ++i) {
        struct route *r = rules + i;
        if (r->domain[0] || r->v6 != key->v6) continue;
        int b = r->bits / 8, rem = r->bits % 8;
        if (!memcmp(ip, r->ip, b) && (!rem || !((ip[b] ^ r->ip[b]) >> (8-rem)))) return r->act;
    }
    return limit == count ? fallback : rules[limit].act;
}
