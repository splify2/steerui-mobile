// The server uses OpenSSL independently of Steer's TLS client.
#include <openssl/ssl.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

void serve_tls(int fd, int redirect) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION));
    assert(SSL_CTX_use_certificate_file(ctx,getenv("TEST_LEAF"),SSL_FILETYPE_PEM)==1);
    assert(SSL_CTX_use_PrivateKey_file(ctx,getenv("TEST_KEY"),SSL_FILETYPE_PEM)==1);
    SSL *s = SSL_new(ctx);
    assert(s && SSL_set_fd(s,fd));
    assert(SSL_accept(s)==1);
    char request[1024]={0};
    int n = SSL_read(s,request,sizeof request-1);
    assert(n>0 && strstr(request,"GET /generate_204 HTTP/1.1\r\nHost: peer.test\r\n"));
    const char *response = redirect ? "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"
                                    : "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    assert(SSL_write(s,response,strlen(response))==(int)strlen(response));
    SSL_free(s);
    SSL_CTX_free(ctx);
}
