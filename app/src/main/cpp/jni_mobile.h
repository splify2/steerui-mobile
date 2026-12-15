#pragma once
#include <jni.h>
#include <stdatomic.h>

#define JNI(name) Java_org_splify2_steerui_Core_##name
char *utf8(JNIEnv *, jbyteArray);
jbyteArray bytes(JNIEnv *, const char *);
int prepare_vpn(JNIEnv *, jobject, jbyteArray policy, jbyteArray dns);
extern atomic_int running;
