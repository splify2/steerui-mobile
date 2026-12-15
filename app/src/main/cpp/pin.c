#include <stdint.h>
#include <string.h>
#include <wolfssl/wolfcrypt/argon2.h>

// Private lookup table, scoped to xsinvite.c by CMake.
static int hash_raw(uint32_t time, uint32_t memory, uint32_t lanes, const void *password,
                    size_t n, const void *salt, size_t m, void *out, size_t len) {
    if (time != 3 || memory != 65536 || lanes != 1 || n > 128 || m != 16 || len != 32) return -1;
    return wc_Argon2(WC_ARGON2_ID, out, len, password, n, salt, m, lanes, memory, time);
}

static char handle;
void *pin_open(const char *name, int flags) {
    return !strcmp(name, "libargon2.so.1") ? &handle : NULL;
}
void *pin_symbol(void *lib, const char *name) {
    return lib == &handle && !strcmp(name, "argon2id_hash_raw") ? (void *)hash_raw : NULL;
}
int pin_close(void *lib) { return 0; }
