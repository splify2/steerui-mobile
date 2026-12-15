#ifndef MCRF_STEER_HTTPS_PROBE_H
#define MCRF_STEER_HTTPS_PROBE_H
#include "dialer.h"

/* Runs TLS over a native dialer on a private relay thread. The UI process
 * is excluded from capture. Returns elapsed milliseconds for a verified
 * HTTP 204, or -1. The endpoint must live until the thread joins. */
long steer_https_probe(const struct dialer *dialer,const struct flow_key *target,
                      const char *host,const char *path,int timeout_ms);
#endif
