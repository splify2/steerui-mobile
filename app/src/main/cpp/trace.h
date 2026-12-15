#pragma once
#include "tun.h"
#include <stdatomic.h>

extern atomic_int tracing, xs_packets;
extern _Thread_local unsigned trace_dial_id;
void trace_start(const struct flow_key *key, size_t payload);
unsigned trace_id(const struct flow_key *key);
void trace_stage(unsigned id, const char *event);
void trace_sent(const struct flow_key *key);
void trace_result(const struct flow_key *key, int rst);
void trace_route(const struct flow_key *key, int action);
void xm_network_changed(void);
void hy_network_changed(void);
