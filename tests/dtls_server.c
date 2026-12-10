/*
 * dtls_server.c - PC test peer shaped like webrtc's OpenSSLStreamAdapter (DTLS server side):
 * no cookie exchange (no HelloVerifyRequest), webrtc's cipher string, use_srtp, client cert
 * required but accepted by a callback that only looks at it. Built against the system libssl.
 *
 *   dtls_server PORT CERT KEY [GROUPS] [MTU]
 *
 * Prints: READY, CLIENT_FP <sha-256 of the client leaf>, PROFILE <srtp>, CIPHER, KM <hex 60>,
 * RX <text>, then sends "PONG-server\n", waits for close_notify, prints DONE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>

static int accept_any(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }

int main(int argc, char **argv)
{
    int fd, one = 1, i, n;
    struct sockaddr_in sa, peer;
    socklen_t pl = sizeof peer;
    char buf[2048];
    unsigned char km[60], md[32];
    unsigned int mdl;
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *bio;
    X509 *pc;
    struct timeval tv;
    if (argc < 4) { fprintf(stderr, "usage: dtls_server PORT CERT KEY [GROUPS] [MTU]\n"); return 2; }

    ctx = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, argv[2], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stdout);
        return 1;
    }
    SSL_CTX_set_cipher_list(ctx, "DEFAULT:!NULL:!aNULL:!SHA256:!SHA384:!aECDH:!AESGCM+AES256:!aPSK:!3DES");
    SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AES128_CM_SHA1_80:SRTP_AEAD_AES_128_GCM:SRTP_AEAD_AES_256_GCM");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_any);
    if (argc > 4 && argv[4][0]) SSL_CTX_set1_groups_list(ctx, argv[4]);
    SSL_CTX_set_read_ahead(ctx, 1);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[1]));
    sa.sin_addr.s_addr = htonl(0x7F000001);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("bind"); return 1; }
    printf("READY\n");
    fflush(stdout);
    tv.tv_sec = 15; tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (recvfrom(fd, buf, sizeof buf, MSG_PEEK, (struct sockaddr *)&peer, &pl) < 0) { printf("ERROR no client\n"); return 1; }
    connect(fd, (struct sockaddr *)&peer, pl);

    ssl = SSL_new(ctx);
    bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &peer);
    SSL_set_bio(ssl, bio, bio);
    if (argc > 5 && atoi(argv[5]) > 0) {
        SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
        SSL_set_mtu(ssl, atoi(argv[5]));
        DTLS_set_link_mtu(ssl, atoi(argv[5]));
    }
    if (SSL_accept(ssl) != 1) {
        printf("ERROR handshake\n");
        ERR_print_errors_fp(stdout);
        return 1;
    }
    pc = SSL_get1_peer_certificate(ssl);
    if (pc && X509_digest(pc, EVP_sha256(), md, &mdl)) {
        printf("CLIENT_FP ");
        for (i = 0; i < (int)mdl; i++) printf("%02X%s", md[i], i + 1 < (int)mdl ? ":" : "\n");
    }
    printf("PROFILE %s\n", SSL_get_selected_srtp_profile(ssl) ? SSL_get_selected_srtp_profile(ssl)->name : "none");
    printf("CIPHER %s\n", SSL_get_cipher_name(ssl));
    SSL_export_keying_material(ssl, km, 60, "EXTRACTOR-dtls_srtp", 19, NULL, 0, 0);
    printf("KM ");
    for (i = 0; i < 60; i++) printf("%02X", km[i]);
    printf("\n");
    fflush(stdout);
    n = SSL_read(ssl, buf, sizeof buf - 1);
    if (n > 0) {
        buf[n] = 0;
        for (i = 0; i < n; i++) if (buf[i] == '\n') buf[i] = ' ';
        printf("RX %s\n", buf);
    }
    SSL_write(ssl, "PONG-server\n", 12);
    fflush(stdout);
    n = SSL_read(ssl, buf, sizeof buf);
    printf("DONE close=%d\n", SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN ? 1 : 0);
    return 0;
}
