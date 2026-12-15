#pragma once
#include <jni.h>
#include <stdatomic.h>

#define JNI(name) Java_org_splify2_steerui_Core_##name
char *utf8(JNIEnv *, jbyteArray);
jbyteArray bytes(JNIEnv *, const char *);
int prepare_vpn(JNIEnv *, jobject, jbyteArray policy, jbyteArray dns);
extern atomic_int running;
char *configure_profile(const char *profile, const char *transport, const char *choice);
struct awg_conf *mobile_awg_conf(const char *text);
struct xs_fd_stats;
void mobile_xs_snapshot(const struct xs_fd_stats *values, unsigned failed);
