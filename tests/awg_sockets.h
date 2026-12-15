// Redirect only awgfd.c, after libc has defined any fortified wrappers.
#define _GNU_SOURCE
#include <sys/socket.h>
int aw_test_socket(int, int, int);
int aw_test_bind(int, const struct sockaddr *, socklen_t);
int aw_test_setsockopt(int, int, int, const void *, socklen_t);
ssize_t aw_test_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
ssize_t aw_test_recvfrom(int, void *, size_t, int, struct sockaddr *, socklen_t *);
#define socket aw_test_socket
#define bind aw_test_bind
#define setsockopt aw_test_setsockopt
#define sendto aw_test_sendto
#define recvfrom aw_test_recvfrom
