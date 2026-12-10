/* test_srtp.c - c7_srtp against RFC 3711 appendix B.2 / B.3 and libsrtp2 (both directions,
 * sequence wrap, reorder, replay, tamper). Build: see ../build.sh (needs libsrtp2). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <srtp2/srtp.h>
#include "../c7_srtp.c"

static int fails;
#define CHECK(c, what) do { if (!(c)) { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } } while (0)

static void hex(const char *s, unsigned char *o)
{
    while (*s) { unsigned v; sscanf(s, "%2x", &v); *o++ = (unsigned char)v; s += 2; }
}

static void rfc_vectors(void)
{
    unsigned char k[16], salt[16], exp[48], pkt[60 + 10], out[20], mk[16], ms[14];
    c7_srtp s;
    /* B.2 AES-CM keystream: session key, salt, SSRC 0, ROC 0, SEQ 0 */
    hex("2B7E151628AED2A6ABF7158809CF4F3C", k);
    hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD", salt);
    hex("E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB41E95B3BB0A2E8DD477901E4FCA894C0", exp);
    memset(&s, 0, sizeof s);
    br_aes_ct_ctr_init(&s.aes, k, 16);
    memcpy(s.salt, salt, 14);
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 0x80;
    {
        unsigned char iv[16];
        make_iv(&s, 0, 0, 0, iv);
        aes_cm(&s.aes, iv, pkt + 12, 48);
    }
    CHECK(memcmp(pkt + 12, exp, 48) == 0, "RFC 3711 B.2 keystream");
    /* B.3 key derivation */
    hex("E1F97A0D3E018BE0D64FA32C06DE4139", mk);
    hex("0EC675AD498AFEEBB6960B3AABE6", ms);
    c7_srtp_kdf(mk, ms, 0, out, 16);
    hex("C61E7A93744F39EE10734AFE3FF7A087", exp);
    CHECK(memcmp(out, exp, 16) == 0, "RFC 3711 B.3 cipher key");
    c7_srtp_kdf(mk, ms, 2, out, 14);
    hex("30CBBC08863D8C85D49DB34A9AE1", exp);
    CHECK(memcmp(out, exp, 14) == 0, "RFC 3711 B.3 salt");
    c7_srtp_kdf(mk, ms, 1, out, 20);
    hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4", exp);
    CHECK(memcmp(out, exp, 20) == 0, "RFC 3711 B.3 auth key");
    printf("RFC 3711 B.2/B.3 vectors: %s\n", fails ? "FAIL" : "ok");
}

static srtp_t lib_session(const unsigned char *key30, int inbound)
{
    srtp_policy_t p;
    srtp_t s;
    memset(&p, 0, sizeof p);
    srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&p.rtp);
    srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&p.rtcp);
    p.ssrc.type = inbound ? ssrc_any_inbound : ssrc_any_outbound;
    p.key = (unsigned char *)key30;
    p.window_size = 128;
    if (srtp_create(&s, &p) != srtp_err_status_ok) { printf("srtp_create failed\n"); exit(1); }
    return s;
}

static int mk_rtp(unsigned char *b, unsigned seq, unsigned ts, unsigned ssrc, int plen, int variant)
{
    int i, h = 12;
    b[0] = 0x80; b[1] = 111;
    if (variant == 1) { b[0] = 0x90; }               /* one-byte header extension */
    if (variant == 2) { b[0] = 0x81; }               /* one CSRC */
    b[2] = (unsigned char)(seq >> 8); b[3] = (unsigned char)seq;
    b[4] = (unsigned char)(ts >> 24); b[5] = (unsigned char)(ts >> 16); b[6] = (unsigned char)(ts >> 8); b[7] = (unsigned char)ts;
    b[8] = (unsigned char)(ssrc >> 24); b[9] = (unsigned char)(ssrc >> 16); b[10] = (unsigned char)(ssrc >> 8); b[11] = (unsigned char)ssrc;
    if (variant == 1) { b[12] = 0xBE; b[13] = 0xDE; b[14] = 0; b[15] = 1; b[16] = 0x22; b[17] = 1; b[18] = 2; b[19] = 3; h = 20; }
    if (variant == 2) { b[12] = 1; b[13] = 2; b[14] = 3; b[15] = 4; h = 16; }
    for (i = 0; i < plen; i++) b[h + i] = (unsigned char)(seq * 7 + i);
    return h + plen;
}

static void interop(void)
{
    unsigned char km[60], keyc[30], keys[30];
    c7_srtp tx, rx;
    srtp_t lib_rx, lib_tx;
    unsigned char a[300], b[300];
    int i, n, m, len, ok_out = 0, ok_in = 0, bad = 0;
    unsigned seq0 = 65500, ssrc = 0x12345678;

    for (i = 0; i < 60; i++) km[i] = (unsigned char)(i * 13 + 5);
    c7_srtp_init_dtls(&tx, &rx, km);
    memcpy(keyc, km, 16); memcpy(keyc + 16, km + 32, 14);       /* client key | client salt */
    memcpy(keys, km + 16, 16); memcpy(keys + 16, km + 46, 14);  /* server key | server salt */
    lib_rx = lib_session(keyc, 1);     /* peer receiving what we (client) send */
    lib_tx = lib_session(keys, 0);     /* peer sending to us */

    /* ours -> libsrtp, across a sequence wrap (ROC 0 -> 1), three header variants */
    for (i = 0; i < 200; i++) {
        n = mk_rtp(a, (seq0 + i) & 0xFFFF, i * 2880, ssrc, 20 + i % 150, i % 3);
        memcpy(b, a, n);
        m = c7_srtp_protect(&tx, b, n, sizeof b);
        CHECK(m == n + 10, "protect length");
        len = m;
        if (srtp_unprotect(lib_rx, b, &len) == srtp_err_status_ok && len == n && memcmp(a, b, n) == 0) ok_out++;
    }
    CHECK(ok_out == 200, "libsrtp unprotects all of ours");
    CHECK(tx.roc == 1, "tx ROC after wrap");

    /* libsrtp -> ours, wrap, reorder (pairs swapped), replays, tampering */
    for (i = 0; i < 200; i++) {
        int j = (i % 2 == 0) ? i + 1 : i - 1;    /* swap neighbours */
        unsigned char c[300];
        n = mk_rtp(a, (seq0 + j) & 0xFFFF, j * 2880, 0xCAFEBABE, 30 + j % 120, j % 3);
        memcpy(b, a, n);
        len = n;
        if (srtp_protect(lib_tx, b, &len) != srtp_err_status_ok) { CHECK(0, "srtp_protect"); continue; }
        memcpy(c, b, len);
        /* one flipped bit in the payload first: auth failure, state unchanged */
        b[len - 11] ^= 1;
        if (c7_srtp_unprotect(&rx, b, (c7s_u32)len) != C7_SRTP_E_AUTH) bad++;
        memcpy(b, c, len);
        m = c7_srtp_unprotect(&rx, b, (c7s_u32)len);
        if (m == n && memcmp(a, b, n) == 0) ok_in++;
        /* the same packet again: replay */
        memcpy(b, c, len);
        if (c7_srtp_unprotect(&rx, b, (c7s_u32)len) != C7_SRTP_E_REPLAY) bad++;
    }
    CHECK(ok_in == 200, "we unprotect all of libsrtp's (reordered, wrap)");
    CHECK(bad == 0, "replays and tampered packets rejected");
    CHECK(rx.rx_roc == 1, "rx ROC after wrap");
    printf("libsrtp interop: ours->lib %d/200, lib->ours %d/200, replay/tamper rejects ok=%d, auth fails %u replays %u\n",
           ok_out, ok_in, bad == 0, (unsigned)rx.n_auth, (unsigned)rx.n_replay);
    srtp_dealloc(lib_rx);
    srtp_dealloc(lib_tx);
}

int main(void)
{
    srtp_init();
    rfc_vectors();
    interop();
    printf(fails ? "SRTP FAIL\n" : "SRTP PASS\n");
    return fails ? 1 : 0;
}
