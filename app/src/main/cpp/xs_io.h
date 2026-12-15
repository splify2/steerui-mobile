#pragma once
#define _GNU_SOURCE
#include <fcntl.h>
// Import runs on a private thread. Only the empty output name goes to
// its anonymous socket, other open calls retain the libc semantics.
int mobile_profile_output(int flags, ...);
#define open(name, ...) (*(name) ? open(name, __VA_ARGS__) : mobile_profile_output(__VA_ARGS__))
#define xs_conf_load mobile_profile_load
