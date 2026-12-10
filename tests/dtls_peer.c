/*
 * dtls_peer.c - PC driver: runs the c7_dtls client over UDP against a DTLS server
 * (openssl s_server in tests/run_tests.py), with optional loss / reordering.
 *
 *   dtls_peer -p PORT -f FP [-s SEED] [-t UNIX] [-m MTU] [-S text] [-E text]
 *             [--drop-out 2,3] [--drop-in 1] [--reorder-in] [-c capture.bin] [-w ms]
 *
 * Prints: CERT_FP, HANDSHAKE OK ..., SRTP_KM <hex>, APP_RX <text>, RESULT PASS|FAIL <why>.
 * --drop-out/--drop-in: 1-based datagram numbers to drop (ours / the server's).
 * --reorder-in: every pair of received datagrams is delivered swapped.
 * -c: writes every received datagram (u16 BE length + bytes) for tests/fuzz_dtls.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <poll.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "../c7_dtls.h"

static c7_dtls D;
static c7_cert C;
static int got_app;
static const char *expect_text;

static c7_u32 now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (c7_u32)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static int in_list(const char *list, int n)
{
    const char *p = list;
    if (!list) return 0;
    while (*p) {
        if (atoi(p) == n) return 1;
        while (*p && *p != ',') p++;
        if (*p) p++;
    }
    return 0;
}

static void on_app(void *user, const c7_u8 *data, c7_u32 len)
{
    char buf[256];
    c7_u32 n = len < sizeof buf - 1 ? len : sizeof buf - 1, i;
    (void)user;
    memcpy(buf, data, n);
    buf[n] = 0;
    for (i = 0; i < n; i++) if (buf[i] == '\n' || buf[i] == '\r') buf[i] = ' ';
    printf("APP_RX %s\n", buf);
    fflush(stdout);
    if (!expect_text || strstr(buf, expect_text)) got_app = 1;
}

int main(int argc, char **argv)
{
    int port = 0, mtu = 0, i, fd, n_out = 0, n_in = 0, reorder = 0, wait_ms = 15000, done_seen = 0;
    int expect_fail = 0, st;
    const char *fp = NULL, *send_text = "PING-c7\n", *drop_out = NULL, *drop_in = NULL, *cap = NULL;
    unsigned seedv = 1;
    c7_u32 unix_t = 1796000000u, t0;
    c7_u8 seed[32], buf[2048], held[2048];
    int held_len = 0;
    struct sockaddr_in sa;
    FILE *capf = NULL;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "-p") && v) { port = atoi(v); i++; }
        else if (!strcmp(a, "-f") && v) { fp = v; i++; }
        else if (!strcmp(a, "-s") && v) { seedv = (unsigned)atoi(v); i++; }
        else if (!strcmp(a, "-t") && v) { unix_t = (c7_u32)strtoul(v, NULL, 10); i++; }
        else if (!strcmp(a, "-m") && v) { mtu = atoi(v); i++; }
        else if (!strcmp(a, "-S") && v) { send_text = v; i++; }
        else if (!strcmp(a, "-E") && v) { expect_text = v; i++; }
        else if (!strcmp(a, "-c") && v) { cap = v; i++; }
        else if (!strcmp(a, "-w") && v) { wait_ms = atoi(v); i++; }
        else if (!strcmp(a, "--drop-out") && v) { drop_out = v; i++; }
        else if (!strcmp(a, "--drop-in") && v) { drop_in = v; i++; }
        else if (!strcmp(a, "--reorder-in")) reorder = 1;
        else if (!strcmp(a, "--expect-fail")) expect_fail = 1;
        else { fprintf(stderr, "bad arg %s\n", a); return 2; }
    }
    if (!port || !fp) { fprintf(stderr, "need -p and -f\n"); return 2; }

    for (i = 0; i < 32; i++) seed[i] = (c7_u8)(seedv * 31 + i * 7 + 1);
    t0 = now_ms();
    if ((st = c7_cert_make(&C, seed, 32, unix_t)) != 0) { printf("RESULT FAIL cert %d\n", st); return 1; }
    printf("CERT_FP %s (%u bytes, %u ms)\n", C.fingerprint, C.der_len, now_ms() - t0);
    seed[0] ^= 0x55;
    if ((st = c7_dtls_init(&D, &C, fp, seed, 32, on_app, NULL)) != 0) {
        printf("RESULT FAIL init %d\n", st);
        return 1;
    }
    if (mtu) c7_dtls_set_mtu(&D, (c7_u32)mtu);
    if (cap) capf = fopen(cap, "wb");

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(0x7F000001);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("connect"); return 1; }

    t0 = now_ms();
    c7_dtls_start(&D, now_ms());
    for (;;) {
        struct pollfd pf;
        c7_u32 to, now;
        int r, n;
        while ((n = c7_dtls_pop(&D, buf, sizeof buf)) > 0) {
            n_out++;
            if (in_list(drop_out, n_out)) { printf("DROP_OUT #%d (%d bytes)\n", n_out, n); continue; }
            send(fd, buf, (size_t)n, 0);
        }
        now = now_ms();
        if (D.state == C7_ST_DONE && !done_seen) {
            c7_u8 km[60], rec[512];
            done_seen = 1;
            printf("HANDSHAKE OK %u ms suite=%04X group=%u srtp=%04X ems=%d hvr=%d rtx=%u drop=%u\n",
                   now - t0, D.suite, D.group, D.srtp_profile, D.ems, D.hvr_done, D.n_rtx, D.n_drop);
            c7_dtls_export_srtp(&D, km);
            printf("SRTP_KM ");
            for (i = 0; i < 60; i++) printf("%02X", km[i]);
            printf("\n");
            fflush(stdout);
            n = c7_dtls_send(&D, (const c7_u8 *)send_text, (c7_u32)strlen(send_text), rec, sizeof rec);
            if (n > 0) send(fd, rec, (size_t)n, 0);
        }
        if (D.state == C7_ST_FAILED || D.state == C7_ST_CLOSED) break;
        if (done_seen && got_app) break;
        if ((int)(now - t0) > wait_ms) break;
        to = c7_dtls_timeout(&D, now);
        if (to > 200) to = 200;
        pf.fd = fd;
        pf.events = POLLIN;
        r = poll(&pf, 1, (int)to);
        now = now_ms();
        if (r > 0) {
            n = (int)recv(fd, buf, sizeof buf, 0);
            if (n <= 0) continue;
            n_in++;
            if (capf) {
                fputc(n >> 8, capf); fputc(n & 255, capf);
                fwrite(buf, 1, (size_t)n, capf);
            }
            if (in_list(drop_in, n_in)) { printf("DROP_IN #%d (%d bytes)\n", n_in, n); continue; }
            if (reorder && !held_len) { memcpy(held, buf, (size_t)n); held_len = n; continue; }
            c7_dtls_input(&D, buf, (c7_u32)n, now);
            if (held_len) {
                c7_dtls_input(&D, held, (c7_u32)held_len, now);
                held_len = 0;
                if (reorder) printf("REORDERED #%d before #%d\n", n_in, n_in - 1);
            }
        } else if (held_len) {                  /* nothing else came: deliver what we held */
            c7_dtls_input(&D, held, (c7_u32)held_len, now);
            held_len = 0;
        }
        c7_dtls_tick(&D, now);
    }
    if (capf) fclose(capf);
    if (done_seen) {
        c7_u8 rec[64];
        int k;
        c7_dtls_close(&D);
        while ((k = c7_dtls_pop(&D, rec, sizeof rec)) > 0) send(fd, rec, (size_t)k, 0);
    }
    printf("FINAL state=%s error=%d (%s) alert_rx=%d alert_tx=%d rtx=%u drop=%u in=%d out=%d\n",
           c7_dtls_statename(D.state), D.error, c7_dtls_strerror(D.error), D.alert_rx, D.alert_tx,
           D.n_rtx, D.n_drop, n_in, n_out);
    if (expect_fail) {
        int ok = D.state == C7_ST_FAILED;
        printf("RESULT %s expected failure\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    if (done_seen && got_app) { printf("RESULT PASS\n"); return 0; }
    printf("RESULT FAIL %s\n", done_seen ? "no app data" : "no handshake");
    return 1;
}
