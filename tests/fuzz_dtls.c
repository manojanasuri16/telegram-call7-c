/*
 * fuzz_dtls.c - offline robustness test for c7_dtls (build with ASan/UBSan).
 *
 *   fuzz_dtls CAPTURE FP SEED ITER
 *
 * CAPTURE: the server's datagrams recorded by dtls_peer -c with the same seed (-s SEED) and
 * cert time. The client is deterministic for a given seed (client random, ECDHE key, cert,
 * RFC 6979 signatures), so replaying the capture completes the handshake offline (checked
 * first). Then ITER mutated replays (bit flips, truncation, garbage records, duplicates,
 * reordering, random record headers, timer ticks), plus pure garbage: no crash, no ASan
 * report, state always valid, outputs within the MTU.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../c7_dtls.h"

#define MAXD 64
static c7_u8 dg[MAXD][2048];
static int dl[MAXD], nd;
static c7_dtls D;
static c7_cert C;
static c7_u8 seed[32];
static const char *fp;
static unsigned long rs = 12345;

static unsigned rnd(void)
{
    rs = rs * 1103515245UL + 12345UL;
    return (unsigned)(rs >> 16) & 0x7FFF;
}

static void on_app(void *u, const c7_u8 *d, c7_u32 n) { (void)u; (void)d; (void)n; }

static int drain(void)
{
    c7_u8 out[C7_MTU_MAX];
    int n, cnt = 0;
    while ((n = c7_dtls_pop(&D, out, sizeof out)) > 0) {
        if (n > (int)D.mtu) { printf("FAIL: datagram %d > mtu\n", n); exit(1); }
        cnt++;
    }
    if (n < 0) { printf("FAIL: pop %d\n", n); exit(1); }
    return cnt;
}

static void fresh(void)
{
    c7_u8 s2[32];
    memcpy(s2, seed, 32);
    s2[0] ^= 0x55;
    if (c7_dtls_init(&D, &C, fp, s2, 32, on_app, NULL) != 0) { printf("FAIL init\n"); exit(1); }
    c7_dtls_start(&D, 0);
    drain();
}

static void check_state(void)
{
    if (D.state < C7_ST_IDLE || D.state > C7_ST_FAILED) { printf("FAIL: state %d\n", D.state); exit(1); }
}

int main(int argc, char **argv)
{
    FILE *f;
    int i, it, iters, counts[9];
    c7_u32 t;
    unsigned sv;
    if (argc < 5) { fprintf(stderr, "usage: fuzz_dtls CAPTURE FP SEED ITER\n"); return 2; }
    fp = argv[2];
    sv = (unsigned)atoi(argv[3]);
    iters = atoi(argv[4]);
    for (i = 0; i < 32; i++) seed[i] = (c7_u8)(sv * 31 + i * 7 + 1);
    if (c7_cert_make(&C, seed, 32, 1796000000u) != 0) { printf("FAIL cert\n"); return 1; }
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL: no capture %s\n", argv[1]); return 1; }
    for (nd = 0; nd < MAXD; nd++) {
        int a = fgetc(f), b = fgetc(f);
        if (a == EOF || b == EOF) break;
        dl[nd] = (a << 8) | b;
        if (dl[nd] > 2048 || fread(dg[nd], 1, (size_t)dl[nd], f) != (size_t)dl[nd]) break;
    }
    fclose(f);

    /* 1. clean replay must complete the handshake */
    fresh();
    for (i = 0; i < nd; i++) { c7_dtls_input(&D, dg[i], (c7_u32)dl[i], 10 + i); drain(); }
    printf("replay of %d captured datagrams: state %s (%s)\n", nd, c7_dtls_statename(D.state),
           c7_dtls_strerror(D.error));
    if (D.state != C7_ST_DONE && D.state != C7_ST_CLOSED) { printf("FAIL replay\n"); return 1; }

    /* 1b. replay with every datagram duplicated and in reverse pairs */
    fresh();
    for (i = 0; i < nd; i++) {
        int j = (i ^ 1) < nd ? (i ^ 1) : i;
        c7_dtls_input(&D, dg[j], (c7_u32)dl[j], 10 + i);
        c7_dtls_input(&D, dg[j], (c7_u32)dl[j], 10 + i);
        drain();
    }
    for (i = 0; i < nd; i++) { c7_dtls_input(&D, dg[i], (c7_u32)dl[i], 100 + i); drain(); }
    printf("duplicated+swapped replay: state %s\n", c7_dtls_statename(D.state));
    if (D.state != C7_ST_DONE && D.state != C7_ST_CLOSED) { printf("FAIL dup replay\n"); return 1; }

    /* 2. mutated replays */
    memset(counts, 0, sizeof counts);
    for (it = 0; it < iters; it++) {
        c7_u8 buf[2100];
        int nmut = 1 + (int)(rnd() % 4);
        fresh();
        t = 0;
        for (i = 0; i < nd; i++) {
            int len = dl[i], k, m;
            memcpy(buf, dg[i], (size_t)len);
            for (m = 0; m < nmut; m++) {
                if (rnd() % 3) continue;
                switch (rnd() % 7) {
                case 0: if (len) buf[rnd() % len] ^= (c7_u8)(1 << (rnd() % 8)); break;
                case 1: if (len) buf[rnd() % len] = (c7_u8)rnd(); break;
                case 2: len = len ? (int)(rnd() % len) : 0; break;              /* truncate */
                case 3: if (len > 13) { buf[11] = (c7_u8)rnd(); buf[12] = (c7_u8)rnd(); } break;
                case 4: for (k = 0; k < len; k++) if (rnd() % 16 == 0) buf[k] = (c7_u8)rnd(); break;
                case 5: if (len > 25) { buf[13 + rnd() % 12] = (c7_u8)rnd(); } break;  /* hs hdr */
                case 6: {                                                     /* append junk */
                    int add = (int)(rnd() % 64);
                    for (k = 0; k < add && len < 2048; k++) buf[len++] = (c7_u8)rnd();
                    break; }
                }
            }
            if (rnd() % 10 == 0) continue;                                    /* lose it */
            c7_dtls_input(&D, buf, (c7_u32)len, t);
            check_state();
            if (rnd() % 8 == 0) c7_dtls_input(&D, buf, (c7_u32)len, t);      /* duplicate */
            if (rnd() % 6 == 0) { t += 1500; c7_dtls_tick(&D, t); }
            t += 5;
            drain();
            if (D.state == C7_ST_DONE && rnd() % 4 == 0) {
                c7_u8 rec[128];
                int n = c7_dtls_send(&D, (const c7_u8 *)"x", 1, rec, sizeof rec);
                if (n != 38) { printf("FAIL send %d\n", n); return 1; }
                c7_dtls_input(&D, rec, (c7_u32)n, t);   /* our own record: wrong keys, dropped */
            }
        }
        counts[D.state]++;
        if (D.state == C7_ST_DONE) { c7_u8 km[60]; c7_dtls_export_srtp(&D, km); }
    }

    /* 3. pure garbage, also with plausible record headers */
    for (it = 0; it < iters; it++) {
        c7_u8 buf[1500];
        int len = (int)(rnd() % sizeof buf), k;
        if (it % 50 == 0) fresh();
        for (k = 0; k < len; k++) buf[k] = (c7_u8)rnd();
        if (len >= 13 && rnd() % 2) {
            buf[0] = (c7_u8)(20 + rnd() % 4); buf[1] = 0xFE; buf[2] = 0xFD;
            buf[3] = 0; buf[4] = (c7_u8)(rnd() % 2);
            buf[11] = (c7_u8)((len - 13) >> 8); buf[12] = (c7_u8)(len - 13);
            if (buf[0] == 22 && len >= 25) {        /* handshake header with sane-ish fields */
                buf[13] = (c7_u8)(rnd() % 21); buf[14] = 0; buf[15] = (c7_u8)(rnd() % 3);
                buf[17] = 0; buf[18] = (c7_u8)(rnd() % 4);
                buf[19] = 0; buf[20] = 0; buf[21] = (c7_u8)rnd();
                buf[22] = 0; buf[23] = 0; buf[24] = (c7_u8)rnd();
            }
        }
        c7_dtls_input(&D, buf, (c7_u32)len, (c7_u32)it * 300);
        c7_dtls_tick(&D, (c7_u32)it * 300);
        check_state();
        drain();
    }
    printf("mutated replays %d: DONE %d, FAILED %d, still waiting %d; garbage %d datagrams ok\n",
           iters, counts[C7_ST_DONE] + counts[C7_ST_CLOSED], counts[C7_ST_FAILED],
           iters - counts[C7_ST_DONE] - counts[C7_ST_CLOSED] - counts[C7_ST_FAILED], iters);
    printf("FUZZ PASS\n");
    return 0;
}
