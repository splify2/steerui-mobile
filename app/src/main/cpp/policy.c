#include "dnsd_int.h"
#include "mobile.h"
#include "monotime.h"
#include "srs.h"
#include <pthread.h>
#include <ctype.h>

#define MAX_RULES 512
#define MAX_ITEMS 50000
#define BUCKETS 65536
#define CACHE_SIZE 4096
#define WAYS 4

// One immutable table per VPN process. Index 0 is the end of a bucket chain.
// A list occupies one position regardless of the number of elements it owns.
enum match { NETWORK, EXACT, SUFFIX, CHILD };
struct route {
    struct l4match filter;
    unsigned next, order;
    enum match kind;
    int len, bits;
    union { char *name; uint8_t ip[16]; };
};
static struct route *items;
static char *storage;
static unsigned heads[BUCKETS], used;
static uint8_t prefixes[2][129];
static struct l4match filters[MAX_RULES];
static enum action actions[MAX_RULES], fallback;
static unsigned count;
static struct flow_key dns;

// Remember the question, not just its first matching rule. The same address
// can have different winners for TCP/443 and UDP/443.
struct answer {
    uint8_t addr[16];
    int len;
    char name[MAX_HOSTNAME];
    time_t expires;
};
static struct answer cache[CACHE_SIZE];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static unsigned hash(const uint8_t *p, size_t n) {
    unsigned h = 2166136261u;
    while (n--) h = (h ^ *p++) * 16777619u;
    return h;
}

static struct answer *slot(const uint8_t *ip, int len) {
    struct answer *base = cache + (hash(ip, len) % (CACHE_SIZE / WAYS)) * WAYS;
    struct answer *best = base;
    for (int i = 0; i < WAYS; ++i) {
        struct answer *a = base + i;
        if (len == a->len && !memcmp(ip, a->addr, len)) return a;
        if (a->expires < best->expires) best = a;
    }
    return best;
}

static time_t seconds(void) {
    return steer_boot_ms()/1000;
}

static void learn(const void *ip, int len, const char *name, unsigned ttl) {
    struct answer *a = slot(ip, len);
    if (!ttl) {
        if (len == a->len && !memcmp(ip, a->addr, len)) a->expires = 0;
        return;
    }
    memcpy(a->addr, ip, len);
    a->len = len;
    a->expires = seconds() + (ttl > 3600 ? 3600 : ttl);
    strcpy(a->name, name);
}

static void lower(char *s) {
    for (; *s; ++s) *s = (char)tolower((unsigned char)*s);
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
    lower(name);
    pthread_mutex_lock(&lock);
    for (int j = 0; j < n4; ++j) learn(&a[j].addr, 4, name, a[j].ttl);
    for (int j = 0; j < n6; ++j) learn(a6[j].addr, 16, name, a6[j].ttl);
    pthread_mutex_unlock(&lock);
}

static enum action action_of(const char *s) {
    if (!s) return INVALID;
    if (!strcmp(s,"proxy")) return PROXY;
    if (!strcmp(s,"block")) return BLOCK;
    if (!strcmp(s,"direct")) return DIRECT;
    return INVALID;
}

static unsigned network_key(uint8_t *dst, const uint8_t *ip, int len, int bits) {
    int b = bits / 8, rem = bits % 8;
    if (dst != ip) memcpy(dst, ip, len);
    if (rem) dst[b++] &= (uint8_t)(0xffu << (8-rem));
    memset(dst+b, 0, len-b);
    return (hash(dst, len) ^ bits) % BUCKETS;
}

static int insert(char *kind, char *value, char *condition) {
    if (used >= MAX_ITEMS || !*value) return -1;
    struct route *r = items + ++used;
    r->order = count-1;
    if (condition && l4_from_text(condition, strlen(condition), &r->filter)) return -1;
    unsigned bucket;
    if (!strcmp(kind,"cidr")) {
        char *bits = strchr(value, '/'), *end;
        if (!bits || !isdigit((unsigned char)bits[1])) return -1;
        *bits++ = 0;
        int v6 = strchr(value, ':') != NULL;
        long prefix = strtol(bits, &end, 10);
        if (*end || prefix < 0 || prefix > (v6 ? 128 : 32) ||
            inet_pton(v6 ? AF_INET6 : AF_INET, value, r->ip) != 1) return -1;
        r->bits = (int)prefix;
        r->len = v6 ? 16 : 4;
        prefixes[v6][prefix] = 1;
        bucket = network_key(r->ip, r->ip, r->len, r->bits);
    } else {
        if (!strcmp(kind,"domain")) r->kind = EXACT;
        else if (!strcmp(kind,"suffix")) r->kind = SUFFIX;
        else if (!strcmp(kind,"child")) r->kind = CHILD;
        else return -1;
        if (strlen(value) > 253 || !dns_name_ok(value)) return -1;
        lower(value);
        r->name = value;
        bucket = hash((uint8_t *)value, strlen(value)) % BUCKETS;
    }
    r->next = heads[bucket];
    heads[bucket] = used;
    return 0;
}

// Legacy "direct domain x" or "direct list udp/443" followed by one or
// more "+ suffix x -" lines. Per-element SRS and list filters are ANDed.
int policy_init(char *lines, const char *resolver) {
    dns.v6 = inet_pton(AF_INET, resolver, &dns.dst) != 1;
    if (dns.v6 && inet_pton(AF_INET6, resolver, dns.dst6) != 1) return -1;
    free(items);
    free(storage);
    size_t n = 1;
    for (char *p = lines; *p; ++p) if (*p == '\n') ++n;
    if (n > MAX_ITEMS + MAX_RULES + 2) { items = NULL; storage = NULL; return -1; }
    items = calloc(n+1, sizeof *items);
    storage = strdup(lines);
    if (!items || !storage) return -1;
    count = used = 0;
    memset(cache, 0, sizeof cache);
    memset(heads, 0, sizeof heads);
    memset(prefixes, 0, sizeof prefixes);
    memset(filters, 0, sizeof filters);
    char *save, *line = strtok_r(storage, "\n", &save);
    fallback = action_of(line);
    if (!fallback) return -1;
    int list = 0, empty = 0;
    while ((line = strtok_r(NULL, "\n", &save))) {
        char *kind = strchr(line, ' ');
        if (!kind) return -1;
        *kind++ = 0;
        char *value = strchr(kind, ' ');
        if (!value) return -1;
        *value++ = 0;
        if (!strcmp(line, "+")) {
            char *condition = strchr(value, ' ');
            if (!list || !condition) return -1;
            *condition++ = 0;
            if (insert(kind, value, condition)) return -1;
            empty = 0;
            continue;
        }
        if (empty || count >= MAX_RULES || !(actions[count] = action_of(line))) return -1;
        ++count;
        list = empty = !strcmp(kind, "list");
        if (list) {
            if (l4_from_text(value, strlen(value), &filters[count-1])) return -1;
        } else if (insert(kind, value, NULL)) return -1;
    }
    return empty ? -1 : 0;
}

void dns_target(struct flow_key *key) {
    key->v6 = dns.v6;
    memcpy(key->dst6,dns.dst6,flow_alen(&dns));
}

static int allows(const struct l4match *m, const struct flow_key *key) {
    if ((m->proto == CH_PROTO_UDP && key->proto != 17) ||
        (m->proto == CH_PROTO_TCP && key->proto != 6)) return 0;
    for (size_t i = 0; i < m->ports_n; ++i)
        if (m->ports[i].lo <= key->dport && key->dport <= m->ports[i].hi) return 1;
    return !m->ports_n;
}

static int matches(const struct route *r, const struct flow_key *key) {
    return allows(filters+r->order, key) && allows(&r->filter, key);
}

enum action lookup(const struct flow_key *key) {
    if (key->dport == 53) return PROXY;
    const uint8_t *ip = flow_dst_bytes(key);
    int len = flow_alen(key);
    pthread_mutex_lock(&lock);
    struct answer a = *slot(ip, len);
    pthread_mutex_unlock(&lock);
    unsigned best = count;
    if (a.len == len && !memcmp(ip, a.addr, len) && a.expires > seconds()) {
        for (char *p = a.name; p && best; ) {
            unsigned h = hash((uint8_t *)p, strlen(p)) % BUCKETS;
            for (unsigned i = heads[h]; i; i = items[i].next) {
                struct route *r = items+i;
                if (r->order >= best || r->kind == NETWORK ||
                    r->kind == (p == a.name ? CHILD : EXACT)) continue;
                if (!strcmp(r->name, p) && matches(r, key)) best = r->order;
            }
            p = strchr(p, '.');
            if (p) ++p;
        }
    }
    for (int b = 0; b <= len*8 && best; ++b) {
        if (!prefixes[len == 16][b]) continue;
        uint8_t net[16];
        unsigned h = network_key(net, ip, len, b);
        for (unsigned i = heads[h]; i; i = items[i].next) {
            struct route *r = items+i;
            if (r->order < best && r->len == len && r->bits == b &&
                !memcmp(net, r->ip, len) && matches(r, key)) best = r->order;
        }
    }
    return best == count ? fallback : actions[best];
}
