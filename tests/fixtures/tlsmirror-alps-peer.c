/* Test-only TLS 1.3 peer. Compile against AWS-LC with its SSL library. */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int select_h2(SSL *ssl, const unsigned char **selected,
                     unsigned char *selected_len, const unsigned char *offered,
                     unsigned int offered_len, void *arg) {
    static const unsigned char protocols[] = {2, 'h', '2'};
    unsigned char *protocol = NULL;
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto(&protocol, selected_len, protocols, sizeof(protocols),
                              offered, offered_len) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *selected = protocol;
    return SSL_TLSEXT_ERR_OK;
}

int main(int argc, char **argv) {
    /* HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS = 100. */
    static const unsigned char settings[] = {0, 3, 0, 0, 0, 100};
    const unsigned char *peer_settings = NULL;
    size_t peer_settings_len = 0;
    unsigned char buffer[4096];
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int result = EXIT_FAILURE;
    if (argc != 5 || (strcmp(argv[4], "old") && strcmp(argv[4], "new"))) {
        fprintf(stderr, "usage: %s ACCEPTED_FD CERT KEY old|new\n", argv[0]);
        return result;
    }

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_use_certificate_chain_file(ctx, argv[2]) ||
        !SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM)) {
        goto cleanup;
    }
    SSL_CTX_set_alpn_select_cb(ctx, select_h2, NULL);
    ssl = SSL_new(ctx);
    if (ssl == NULL || !SSL_set_fd(ssl, atoi(argv[1])) ||
        !SSL_add_application_settings(ssl, (const unsigned char *)"h2", 2,
                                      settings, sizeof(settings))) {
        goto cleanup;
    }
    SSL_set_alps_use_new_codepoint(ssl, strcmp(argv[4], "new") == 0);
    if (SSL_accept(ssl) != 1 || !SSL_has_application_settings(ssl)) {
        goto cleanup;
    }
    SSL_get0_peer_application_settings(ssl, &peer_settings, &peer_settings_len);
    if (peer_settings_len != 0) {
        fprintf(stderr, "unexpected client application settings: %zu bytes\n", peer_settings_len);
        goto cleanup;
    }
    puts("ALPS negotiated");
    fflush(stdout);
    int count;
    while ((count = SSL_read(ssl, buffer, sizeof(buffer))) > 0 &&
           SSL_write(ssl, buffer, count) == count) {
    }
    result = EXIT_SUCCESS;
cleanup:
    if (result != EXIT_SUCCESS) {
        ERR_print_errors_fp(stderr);
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return result;
}
