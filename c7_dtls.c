/*
 * c7_dtls.c - DTLS 1.2 client (see c7_dtls.h, CALL-V7-SPEC.md, RetroTele docs/ 3.2).
 * RFC 6347 (DTLS 1.2), RFC 5246 (TLS 1.2), RFC 5288/5289 (GCM, ECDHE_ECDSA), RFC 7627 (EMS),
 * RFC 5764 (use_srtp), RFC 5705 (exporter), RFC 8422 (ECC, x25519).
 */
#include <string.h>
#include "c7_dtls.h"

/* handshake message types */
#define HS_HELLO_REQUEST 0
#define HS_SERVER_HELLO  2
#define HS_HVR           3
#define HS_CERTIFICATE   11
#define HS_SKE           12
#define HS_CERT_REQUEST  13
#define HS_SHD           14
#define HS_CERT_VERIFY   15
#define HS_CKE           16
#define HS_FINISHED      20

/* record types */
#define RT_CCS   20
#define RT_ALERT 21
#define RT_HS    22
#define RT_APP   23

/* alert descriptions */
#define AL_CLOSE_NOTIFY   0
#define AL_UNEXPECTED     10
#define AL_HS_FAILURE     40
#define AL_BAD_CERT       42
#define AL_UNSUPP_CERT    43
#define AL_ILLEGAL_PARAM  47
#define AL_DECODE_ERROR   50
#define AL_DECRYPT_ERROR  51
#define AL_PROTOCOL_VER   70
#define AL_INTERNAL       80

#define SUITE_ECDHE_ECDSA_AES128_GCM 0xC02B
#define GROUP_X25519 29
#define GROUP_P256   23
#define SIGALG_ECDSA_SHA256 0x0403
#define SRTP_AES128_CM_SHA1_80 0x0001

/* ClientHello tail: suites, compression, extensions (spec 3.2 flight 1) */
static const c7_u8 CH_TAIL[] = {
    0x00, 0x02, 0xC0, 0x2B,                         /* cipher suites */
    0x01, 0x00,                                     /* compression: null */
    0x00, 0x2A,                                     /* extensions length = 42 */
    0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1D, 0x00, 0x17, /* supported_groups x25519, P-256 */
    0x00, 0x0B, 0x00, 0x02, 0x01, 0x00,             /* ec_point_formats: uncompressed */
    0x00, 0x0D, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03, /* signature_algorithms: ecdsa_secp256r1_sha256 */
    0x00, 0x0E, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, /* use_srtp: AES128_CM_SHA1_80, no MKI */
    0x00, 0x17, 0x00, 0x00,                         /* extended_master_secret */
    0xFF, 0x01, 0x00, 0x01, 0x00                    /* renegotiation_info: empty */
};

/* ------------------------------------------------------------------ helpers */

static void put16(c7_u8 *p, c7_u32 v) { p[0] = (c7_u8)(v >> 8); p[1] = (c7_u8)v; }
static void put24(c7_u8 *p, c7_u32 v) { p[0] = (c7_u8)(v >> 16); p[1] = (c7_u8)(v >> 8); p[2] = (c7_u8)v; }
static c7_u32 get16(const c7_u8 *p) { return ((c7_u32)p[0] << 8) | p[1]; }
static c7_u32 get24(const c7_u8 *p) { return ((c7_u32)p[0] << 16) | ((c7_u32)p[1] << 8) | p[2]; }
static void put48(c7_u8 *p, c7_u64 v)
{
    int i;
    for (i = 5; i >= 0; i--) { p[i] = (c7_u8)v; v >>= 8; }
}
static c7_u64 get48(const c7_u8 *p)
{
    c7_u64 v = 0;
    int i;
    for (i = 0; i < 6; i++) v = (v << 8) | p[i];
    return v;
}
static int ct_eq(const c7_u8 *a, const c7_u8 *b, c7_u32 n)
{
    c7_u32 i;
    c7_u8 x = 0;
    for (i = 0; i < n; i++) x |= (c7_u8)(a[i] ^ b[i]);
    return x == 0;
}
static int after_eq(c7_u32 now, c7_u32 t) { return (int)(now - t) >= 0; }

static void prf(void *dst, c7_u32 len, const void *secret, c7_u32 slen, const char *label,
                const void *s1, c7_u32 l1, const void *s2, c7_u32 l2)
{
    br_tls_prf_seed_chunk ch[2];
    ch[0].data = s1; ch[0].len = l1;
    ch[1].data = s2; ch[1].len = l2;
    br_tls12_sha256_prf(dst, len, secret, slen, label, s2 ? 2 : 1, ch);
}

static void transcript_hash(const c7_dtls *d, c7_u8 out[32])
{
    br_sha256_context c;
    memcpy(&c, &d->transcript, sizeof c);   /* not a struct copy: no bare memcpy on Symbian */
    br_sha256_out(&c, out);
}

/* DTLS transcript entry: 12-byte header as one unfragmented message, then the body */
static void transcript_add(c7_dtls *d, int type, c7_u32 seq, const c7_u8 *body, c7_u32 len)
{
    c7_u8 h[12];
    h[0] = (c7_u8)type;
    put24(h + 1, len);
    put16(h + 4, seq);
    put24(h + 6, 0);
    put24(h + 9, len);
    br_sha256_update(&d->transcript, h, 12);
    br_sha256_update(&d->transcript, body, len);
}

/* AES-128-GCM on a record: nonce = iv4 || explicit8. enc: tag written; dec: returns 1 if ok */
static int gcm(br_aes_ct_ctr_keys *k, const c7_u8 iv4[4], const c7_u8 *expl, const c7_u8 aad[13],
               c7_u8 *data, c7_u32 len, int enc, c7_u8 *tag)
{
    br_gcm_context g;
    c7_u8 iv[12];
    memcpy(iv, iv4, 4);
    memcpy(iv + 4, expl, 8);
    br_gcm_init(&g, &k->vtable, br_ghash_ctmul);
    br_gcm_reset(&g, iv, 12);
    br_gcm_aad_inject(&g, aad, 13);
    br_gcm_flip(&g);
    if (enc) {
        br_gcm_run(&g, 1, data, len);
        br_gcm_get_tag(&g, tag);
        return 1;
    }
    /* data is a scratch copy: decrypted in place, discarded by the caller if the tag is wrong */
    br_gcm_run(&g, 0, data, len);
    return (int)br_gcm_check_tag(&g, tag);
}

/* ------------------------------------------------------------------ certificate */

static c7_u32 der_wrap(c7_u8 *p, c7_u8 tag, c7_u32 len)
{
    c7_u8 h[4];
    c7_u32 hl;
    h[0] = tag;
    if (len < 128) { h[1] = (c7_u8)len; hl = 2; }
    else if (len < 256) { h[1] = 0x81; h[2] = (c7_u8)len; hl = 3; }
    else { h[1] = 0x82; h[2] = (c7_u8)(len >> 8); h[3] = (c7_u8)len; hl = 4; }
    memmove(p + hl, p, len);
    memcpy(p, h, hl);
    return hl + len;
}

static void two(c7_u8 *o, c7_u32 v) { o[0] = (c7_u8)('0' + (v / 10) % 10); o[1] = (c7_u8)('0' + v % 10); }

/* UTCTime element (17 0D YYMMDDHHMMSSZ) for a Unix time (years 2000-2049) */
static void utc_time(c7_u8 *o, c7_u32 t)
{
    c7_u32 days = t / 86400, rem = t % 86400;
    c7_u32 z = days + 719468, era = z / 146097, doe = z - era * 146097;
    c7_u32 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    c7_u32 y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    c7_u32 mp = (5 * doy + 2) / 153, dd = doy - (153 * mp + 2) / 5 + 1;
    c7_u32 m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    o[0] = 0x17; o[1] = 13;
    two(o + 2, y % 100); two(o + 4, m); two(o + 6, dd);
    two(o + 8, rem / 3600); two(o + 10, (rem / 60) % 60); two(o + 12, rem % 60);
    o[14] = 'Z';
}

static const c7_u8 ALG_ECDSA_SHA256[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const c7_u8 NAME_WEBRTC[] = {
    0x30, 0x11, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x06, 'W', 'e', 'b', 'R', 'T', 'C' };
static const c7_u8 SPKI_P256_HEAD[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
static const char HEX[] = "0123456789ABCDEF";

int c7_cert_make(c7_cert *c, const c7_u8 *seed, c7_u32 seed_len, c7_u32 unix_now)
{
    br_hmac_drbg_context rng;
    br_ec_private_key sk;
    br_sha256_context h;
    c7_u8 hash[32], sig[80], *p;
    c7_u32 n, tbs_len, siglen, i;

    if (!c || !seed || seed_len < 32 || unix_now < 86400) return C7_E_PARAM;
    memset(c, 0, sizeof *c);
    br_hmac_drbg_init(&rng, &br_sha256_vtable, seed, seed_len);
    br_hmac_drbg_update(&rng, "c7 cert", 7);
    if (br_ec_keygen(&rng.vtable, &br_ec_p256_m31, &sk, c->sk, BR_EC_secp256r1) != 32)
        return C7_E_CRYPTO;
    if (br_ec_compute_pub(&br_ec_p256_m31, NULL, c->pk, &sk) != 65) return C7_E_CRYPTO;

    /* TBSCertificate content */
    p = c->der;
    n = 0;
    p[n++] = 0xA0; p[n++] = 3; p[n++] = 2; p[n++] = 1; p[n++] = 2;       /* v3 */
    p[n++] = 0x02; p[n++] = 8;                                           /* serial */
    br_hmac_drbg_generate(&rng, p + n, 8);
    p[n] = (c7_u8)((p[n] & 0x3F) | 0x40);
    n += 8;
    memcpy(p + n, ALG_ECDSA_SHA256, sizeof ALG_ECDSA_SHA256); n += sizeof ALG_ECDSA_SHA256;
    memcpy(p + n, NAME_WEBRTC, sizeof NAME_WEBRTC); n += sizeof NAME_WEBRTC;  /* issuer */
    p[n++] = 0x30; p[n++] = 30;                                          /* validity */
    utc_time(p + n, unix_now - 86400); n += 15;
    utc_time(p + n, unix_now + 30 * 86400); n += 15;
    memcpy(p + n, NAME_WEBRTC, sizeof NAME_WEBRTC); n += sizeof NAME_WEBRTC;  /* subject */
    memcpy(p + n, SPKI_P256_HEAD, sizeof SPKI_P256_HEAD); n += sizeof SPKI_P256_HEAD;
    memcpy(p + n, c->pk, 65); n += 65;
    tbs_len = der_wrap(p, 0x30, n);

    br_sha256_init(&h);
    br_sha256_update(&h, p, tbs_len);
    br_sha256_out(&h, hash);
    siglen = (c7_u32)br_ecdsa_i31_sign_asn1(&br_ec_p256_m31, &br_sha256_vtable, hash, &sk, sig);
    if (!siglen || siglen > 72) return C7_E_CRYPTO;

    n = tbs_len;
    memcpy(p + n, ALG_ECDSA_SHA256, sizeof ALG_ECDSA_SHA256); n += sizeof ALG_ECDSA_SHA256;
    p[n++] = 0x03; p[n++] = (c7_u8)(siglen + 1); p[n++] = 0;
    memcpy(p + n, sig, siglen); n += siglen;
    c->der_len = der_wrap(p, 0x30, n);

    br_sha256_init(&h);
    br_sha256_update(&h, c->der, c->der_len);
    br_sha256_out(&h, hash);
    for (i = 0; i < 32; i++) {
        c->fingerprint[i * 3] = HEX[hash[i] >> 4];
        c->fingerprint[i * 3 + 1] = HEX[hash[i] & 15];
        c->fingerprint[i * 3 + 2] = (char)(i < 31 ? ':' : 0);
    }
    return 0;
}

/* ------------------------------------------------------------------ output */

static int dg_new(c7_dtls *d)
{
    int idx;
    if (d->out_n >= C7_OUT_DGRAMS) return -1;
    idx = (d->out_head + d->out_n) % C7_OUT_DGRAMS;
    d->out_len[idx] = 0;
    d->out_n++;
    return idx;
}

/* appends one record (h|b payload) to datagram idx; returns 0 if it does not fit */
static int rec_write(c7_dtls *d, int idx, c7_u8 type, int epoch,
                     const c7_u8 *h, c7_u32 hl, const c7_u8 *b, c7_u32 bl)
{
    c7_u8 *dst = d->out[idx] + d->out_len[idx];
    c7_u32 len = hl + bl, need = 13 + len + (epoch ? 24 : 0);
    c7_u64 seq;
    if (d->out_len[idx] + need > d->mtu) return 0;
    seq = d->tx_seq[epoch]++;
    dst[0] = type; dst[1] = 0xFE; dst[2] = 0xFD;
    put16(dst + 3, (c7_u32)epoch);
    put48(dst + 5, seq);
    if (!epoch) {
        put16(dst + 11, len);
        if (hl) memcpy(dst + 13, h, hl);
        if (bl) memcpy(dst + 13 + hl, b, bl);
    } else {
        c7_u8 aad[13];
        put16(dst + 11, len + 24);
        memcpy(dst + 13, dst + 3, 8);              /* explicit nonce = epoch | seq */
        if (hl) memcpy(dst + 21, h, hl);
        if (bl) memcpy(dst + 21 + hl, b, bl);
        memcpy(aad, dst + 3, 8);
        aad[8] = type; aad[9] = 0xFE; aad[10] = 0xFD;
        put16(aad + 11, len);
        gcm(&d->tx_aes, d->tx_iv, dst + 13, aad, dst + 21, len, 1, dst + 21 + len);
    }
    d->out_len[idx] = (c7_u16)(d->out_len[idx] + need);
    return 1;
}

static void queue_alert(c7_dtls *d, int level, int desc)
{
    c7_u8 a[2];
    int idx = dg_new(d);
    if (idx < 0) return;
    a[0] = (c7_u8)level; a[1] = (c7_u8)desc;
    if (!rec_write(d, idx, RT_ALERT, d->tx_epoch, a, 2, NULL, 0)) d->out_n--;
    else d->alert_tx = (level << 8) | desc;
}

static int fail(c7_dtls *d, int err, int alert)
{
    if (d->state == C7_ST_FAILED) return err;
    d->state = C7_ST_FAILED;
    d->error = err;
    d->rtx_armed = 0;
    if (alert >= 0) queue_alert(d, 2, alert);
    return err;
}

/* (re)sends the whole current flight: fresh record sequence numbers, same message_seq */
static int flight_send(c7_dtls *d)
{
    int i, idx;
    d->out_n = 0;
    d->out_head = 0;
    idx = dg_new(d);
    for (i = 0; i < d->nfmsg; i++) {
        c7_fmsg *m = &d->fmsg[i];
        if (m->ccs) {
            static const c7_u8 one = 1;
            if (!rec_write(d, idx, RT_CCS, 0, &one, 1, NULL, 0)) {
                if ((idx = dg_new(d)) < 0 || !rec_write(d, idx, RT_CCS, 0, &one, 1, NULL, 0))
                    return C7_E_SPACE;
            }
        } else {
            c7_u32 off = 0, ovh = 13 + 12 + (m->epoch ? 24 : 0);
            do {
                c7_u8 h[12];
                c7_u32 room, frag;
                room = d->out_len[idx] + ovh < d->mtu ? d->mtu - d->out_len[idx] - ovh : 0;
                if (room < (c7_u32)(m->len - off) && room < 64 && d->out_len[idx] > 0) {
                    if ((idx = dg_new(d)) < 0) return C7_E_SPACE;
                    continue;
                }
                if (room == 0 && m->len > off) return C7_E_SPACE;
                frag = m->len - off < room ? m->len - off : room;
                h[0] = m->msg_type;
                put24(h + 1, m->len);
                put16(h + 4, m->msg_seq);
                put24(h + 6, off);
                put24(h + 9, frag);
                if (!rec_write(d, idx, RT_HS, m->epoch, h, 12, d->flight + m->off + off, frag))
                    return C7_E_SPACE;
                off += frag;
            } while (off < m->len);
        }
    }
    d->last_send = d->now;
    d->rtx_armed = 1;
    d->rtx_at = d->now + d->rtx_timeout;
    return 0;
}

static void flight_reset(c7_dtls *d)
{
    d->nfmsg = 0;
    d->flight_used = 0;
    d->rtx_timeout = C7_RTX_INITIAL;
    d->rtx_count = 0;
}

static c7_u8 *flight_alloc(c7_dtls *d, c7_u32 max)
{
    if (d->flight_used + max > C7_FLIGHT_BYTES || d->nfmsg >= C7_FLIGHT_MSGS) return NULL;
    return d->flight + d->flight_used;
}

/* commits len bytes at flight_alloc() as handshake message type; adds it to the transcript */
static void flight_commit(c7_dtls *d, int type, c7_u32 len, int epoch)
{
    c7_fmsg *m = &d->fmsg[d->nfmsg++];
    m->ccs = 0;
    m->msg_type = (c7_u8)type;
    m->epoch = (c7_u8)epoch;
    m->msg_seq = d->tx_msg_seq++;
    m->off = (c7_u16)d->flight_used;
    m->len = (c7_u16)len;
    transcript_add(d, type, m->msg_seq, d->flight + d->flight_used, len);
    d->flight_used += len;
}

static int build_client_hello(c7_dtls *d)
{
    c7_u8 *p = flight_alloc(d, 2 + 32 + 1 + 1 + d->cookie_len + sizeof CH_TAIL);
    c7_u32 n = 0;
    if (!p) return C7_E_SPACE;
    p[n++] = 0xFE; p[n++] = 0xFD;
    memcpy(p + n, d->client_random, 32); n += 32;
    p[n++] = 0;                                   /* session id */
    p[n++] = (c7_u8)d->cookie_len;
    memcpy(p + n, d->cookie, d->cookie_len); n += d->cookie_len;
    memcpy(p + n, CH_TAIL, sizeof CH_TAIL); n += sizeof CH_TAIL;
    flight_commit(d, 1, n, 0);
    return 0;
}

/* ------------------------------------------------------------------ server messages */

static int parse_hvr(c7_dtls *d, const c7_u8 *b, c7_u32 n)
{
    c7_u32 cl;
    if (n < 3 || b[0] != 0xFE) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    cl = b[2];
    if (n != 3 + cl || cl == 0) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    memcpy(d->cookie, b + 3, cl);
    d->cookie_len = cl;
    d->hvr_done = 1;
    /* the second ClientHello starts the transcript */
    br_sha256_init(&d->transcript);
    flight_reset(d);
    if (build_client_hello(d) < 0) return fail(d, C7_E_SPACE, AL_INTERNAL);
    return flight_send(d) < 0 ? fail(d, C7_E_SPACE, -1) : 0;
}

static int parse_server_hello(c7_dtls *d, const c7_u8 *b, c7_u32 n)
{
    c7_u32 i, sl, el;
    int reneg = 0;
    if (n < 38) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    if (b[0] != 0xFE || b[1] != 0xFD) return fail(d, C7_E_NEGOTIATION, AL_PROTOCOL_VER);
    memcpy(d->server_random, b + 2, 32);
    sl = b[34];
    if (sl > 32 || n < 35 + sl + 3) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    i = 35 + sl;
    d->suite = (c7_u16)get16(b + i);
    if (d->suite != SUITE_ECDHE_ECDSA_AES128_GCM || b[i + 2] != 0)
        return fail(d, C7_E_NEGOTIATION, AL_ILLEGAL_PARAM);
    i += 3;
    if (i < n) {
        if (n - i < 2) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
        el = get16(b + i);
        i += 2;
        if (el != n - i) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
        while (i < n) {
            c7_u32 t, l;
            const c7_u8 *e;
            if (n - i < 4) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
            t = get16(b + i); l = get16(b + i + 2);
            e = b + i + 4;
            if (l > n - i - 4) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
            if (t == 0xFF01) {                      /* renegotiation_info: must be empty */
                if (l != 1 || e[0] != 0) return fail(d, C7_E_NEGOTIATION, AL_HS_FAILURE);
                reneg = 1;
            } else if (t == 0x0017) {
                if (l != 0) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
                d->ems = 1;
            } else if (t == 0x000E) {               /* use_srtp: one profile, empty MKI */
                if (l != 5 || get16(e) != 2 || e[4] != 0)
                    return fail(d, C7_E_NEGOTIATION, AL_ILLEGAL_PARAM);
                d->srtp_profile = (c7_u16)get16(e + 2);
            }
            i += 4 + l;
        }
    }
    (void)reneg;
    if (d->srtp_profile != SRTP_AES128_CM_SHA1_80) return fail(d, C7_E_NEGOTIATION, AL_HS_FAILURE);
    return 0;
}

static int parse_certificate(c7_dtls *d, const c7_u8 *b, c7_u32 n)
{
    c7_u32 total, cl;
    c7_u8 hash[32];
    br_sha256_context h;
    const br_x509_pkey *pk;
    if (n < 6) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    total = get24(b);
    cl = get24(b + 3);
    if (total != n - 3 || cl == 0 || cl > total - 3) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    br_sha256_init(&h);
    br_sha256_update(&h, b + 6, cl);
    br_sha256_out(&h, hash);
    if (!ct_eq(hash, d->peer_fp, 32)) return fail(d, C7_E_FINGERPRINT, AL_BAD_CERT);
    br_x509_decoder_init(&d->x509, 0, 0);
    br_x509_decoder_push(&d->x509, b + 6, cl);
    pk = br_x509_decoder_get_pkey(&d->x509);
    if (!pk || pk->key_type != BR_KEYTYPE_EC || pk->key.ec.curve != BR_EC_secp256r1 ||
        pk->key.ec.qlen != 65 || pk->key.ec.q[0] != 4)
        return fail(d, C7_E_CERT, AL_UNSUPP_CERT);
    memcpy(d->peer_key, pk->key.ec.q, 65);
    return 0;
}

static int parse_ske(c7_dtls *d, const c7_u8 *b, c7_u32 n)
{
    c7_u32 plen, pend, sl;
    c7_u8 hash[32];
    br_sha256_context h;
    br_ec_public_key pk;
    if (n < 4 || b[0] != 3) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    d->group = (c7_u16)get16(b + 1);
    plen = b[3];
    if (d->group == GROUP_X25519) {
        if (plen != 32) return fail(d, C7_E_DECODE, AL_ILLEGAL_PARAM);
    } else if (d->group == GROUP_P256) {
        if (plen != 65) return fail(d, C7_E_DECODE, AL_ILLEGAL_PARAM);
    } else {
        return fail(d, C7_E_NEGOTIATION, AL_ILLEGAL_PARAM);
    }
    pend = 4 + plen;
    if (n < pend + 4) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    if (d->group == GROUP_P256 && b[4] != 4) return fail(d, C7_E_DECODE, AL_ILLEGAL_PARAM);
    if (get16(b + pend) != SIGALG_ECDSA_SHA256) return fail(d, C7_E_NEGOTIATION, AL_ILLEGAL_PARAM);
    sl = get16(b + pend + 2);
    if (sl != n - pend - 4) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
    memcpy(d->srv_point, b + 4, plen);
    d->srv_point_len = plen;
    br_sha256_init(&h);
    br_sha256_update(&h, d->client_random, 32);
    br_sha256_update(&h, d->server_random, 32);
    br_sha256_update(&h, b, pend);
    br_sha256_out(&h, hash);
    pk.curve = BR_EC_secp256r1;
    pk.q = d->peer_key;
    pk.qlen = 65;
    if (br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31, hash, 32, &pk, b + pend + 4, sl) != 1)
        return fail(d, C7_E_SIGNATURE, AL_DECRYPT_ERROR);
    return 0;
}

/* flight 3: [Certificate] ClientKeyExchange [CertificateVerify] CCS Finished */
static int send_flight3(c7_dtls *d)
{
    const br_ec_impl *impl = d->group == GROUP_X25519 ? &br_ec_c25519_m31 : &br_ec_p256_m31;
    int curve = d->group == GROUP_X25519 ? BR_EC_curve25519 : BR_EC_secp256r1;
    br_ec_private_key esk;
    c7_u8 eskb[32], shared[65], sess[32], kb[40], *p;
    c7_u32 eskl, publen, xoff, i;
    size_t xlen;
    c7_u8 nz;

    flight_reset(d);
    if (d->cert_req) {
        c7_u32 cl = d->cert->der_len;
        if (!(p = flight_alloc(d, cl + 6))) return fail(d, C7_E_SPACE, AL_INTERNAL);
        put24(p, cl + 3);
        put24(p + 3, cl);
        memcpy(p + 6, d->cert->der, cl);
        flight_commit(d, HS_CERTIFICATE, cl + 6, 0);
    }

    /* ECDHE */
    eskl = (c7_u32)br_ec_keygen(&d->rng.vtable, impl, &esk, eskb, curve);
    if (!eskl) return fail(d, C7_E_CRYPTO, AL_INTERNAL);
    if (!(p = flight_alloc(d, 66))) return fail(d, C7_E_SPACE, AL_INTERNAL);
    publen = (c7_u32)br_ec_compute_pub(impl, NULL, p + 1, &esk);
    if (publen != d->srv_point_len) return fail(d, C7_E_CRYPTO, AL_INTERNAL);
    p[0] = (c7_u8)publen;
    flight_commit(d, HS_CKE, publen + 1, 0);
    memcpy(shared, d->srv_point, d->srv_point_len);
    if (!impl->mul(shared, d->srv_point_len, eskb, eskl, curve))
        return fail(d, C7_E_CRYPTO, AL_ILLEGAL_PARAM);
    memset(eskb, 0, sizeof eskb);
    xoff = (c7_u32)impl->xoff(curve, &xlen);
    nz = 0;
    for (i = 0; i < xlen; i++) nz |= shared[xoff + i];
    if (!nz) return fail(d, C7_E_CRYPTO, AL_ILLEGAL_PARAM);   /* x25519 low-order point */

    /* master secret (RFC 7627 session_hash = transcript through ClientKeyExchange) */
    transcript_hash(d, sess);
    if (d->ems)
        prf(d->master, 48, shared + xoff, xlen, "extended master secret", sess, 32, NULL, 0);
    else
        prf(d->master, 48, shared + xoff, xlen, "master secret",
            d->client_random, 32, d->server_random, 32);
    memset(shared, 0, sizeof shared);
    prf(kb, 40, d->master, 48, "key expansion", d->server_random, 32, d->client_random, 32);
    br_aes_ct_ctr_init(&d->tx_aes, kb, 16);
    br_aes_ct_ctr_init(&d->rx_aes, kb + 16, 16);
    memcpy(d->tx_iv, kb + 32, 4);
    memcpy(d->rx_iv, kb + 36, 4);
    memset(kb, 0, sizeof kb);

    if (d->cert_req) {                /* CertificateVerify over the same transcript */
        br_ec_private_key csk;
        c7_u32 sl;
        if (!(p = flight_alloc(d, 4 + 72))) return fail(d, C7_E_SPACE, AL_INTERNAL);
        csk.curve = BR_EC_secp256r1;
        csk.x = (unsigned char *)d->cert->sk;
        csk.xlen = 32;
        sl = (c7_u32)br_ecdsa_i31_sign_asn1(&br_ec_p256_m31, &br_sha256_vtable, sess, &csk, p + 4);
        if (!sl || sl > 72) return fail(d, C7_E_CRYPTO, AL_INTERNAL);
        put16(p, SIGALG_ECDSA_SHA256);
        put16(p + 2, sl);
        flight_commit(d, HS_CERT_VERIFY, sl + 4, 0);
    }

    d->fmsg[d->nfmsg].ccs = 1;
    d->fmsg[d->nfmsg].epoch = 0;
    d->fmsg[d->nfmsg].len = 0;
    d->nfmsg++;

    if (!(p = flight_alloc(d, 12))) return fail(d, C7_E_SPACE, AL_INTERNAL);
    transcript_hash(d, sess);
    prf(p, 12, d->master, 48, "client finished", sess, 32, NULL, 0);
    flight_commit(d, HS_FINISHED, 12, 1);
    transcript_hash(d, sess);
    prf(d->srv_verify, 12, d->master, 48, "server finished", sess, 32, NULL, 0);

    d->keys_ready = 1;
    d->tx_epoch = 1;
    d->tx_seq[1] = 0;
    d->state = C7_ST_WAIT_FIN;
    return flight_send(d) < 0 ? fail(d, C7_E_SPACE, -1) : 0;
}

/* one complete, in-order handshake message from the server */
static int process_msg(c7_dtls *d, int type, c7_u32 seq, int epoch, const c7_u8 *b, c7_u32 n)
{
    int r;
    if (d->state == C7_ST_DONE || d->state == C7_ST_CLOSED) return 0;  /* HelloRequest etc. */
    if (epoch != 0 && type != HS_FINISHED) return fail(d, C7_E_UNEXPECTED, AL_UNEXPECTED);
    switch (d->state) {
    case C7_ST_WAIT_SH:
        if (type == HS_HVR && !d->hvr_done) return parse_hvr(d, b, n);
        if (type != HS_SERVER_HELLO) break;
        if ((r = parse_server_hello(d, b, n)) < 0) return r;
        transcript_add(d, type, seq, b, n);
        d->state = C7_ST_WAIT_CERT;
        return 0;
    case C7_ST_WAIT_CERT:
        if (type != HS_CERTIFICATE) break;
        if ((r = parse_certificate(d, b, n)) < 0) return r;
        transcript_add(d, type, seq, b, n);
        d->state = C7_ST_WAIT_SKE;
        return 0;
    case C7_ST_WAIT_SKE:
        if (type != HS_SKE) break;
        if ((r = parse_ske(d, b, n)) < 0) return r;
        transcript_add(d, type, seq, b, n);
        d->state = C7_ST_WAIT_SHD;
        return 0;
    case C7_ST_WAIT_SHD:
        if (type == HS_CERT_REQUEST && !d->cert_req) {
            if (n < 1) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
            transcript_add(d, type, seq, b, n);
            d->cert_req = 1;
            return 0;
        }
        if (type != HS_SHD) break;
        if (n != 0) return fail(d, C7_E_DECODE, AL_DECODE_ERROR);
        transcript_add(d, type, seq, b, n);
        return send_flight3(d);
    case C7_ST_WAIT_FIN:
        if (type != HS_FINISHED || epoch != 1) break;
        if (n != 12 || !ct_eq(b, d->srv_verify, 12)) return fail(d, C7_E_FINISHED, AL_DECRYPT_ERROR);
        d->state = C7_ST_DONE;
        d->rtx_armed = 0;
        return 0;
    default:
        return 0;
    }
    return fail(d, C7_E_UNEXPECTED, AL_UNEXPECTED);
}

/* ------------------------------------------------------------------ reassembly */

static void slots_reset(c7_dtls *d)
{
    int i;
    for (i = 0; i < C7_RX_SLOTS; i++) d->slot[i].used = 0;
    d->pool_used = 0;
}

static void hs_drain(c7_dtls *d)
{
    for (;;) {
        int i, any = 0;
        c7_rxslot *s = NULL;
        for (i = 0; i < C7_RX_SLOTS; i++) {
            if (!d->slot[i].used) continue;
            any = 1;
            if (d->slot[i].msg_seq == d->rx_msg_seq) s = &d->slot[i];
        }
        if (!any) { d->pool_used = 0; return; }
        if (!s || s->have != s->len) return;
        s->used = 0;
        d->rx_msg_seq++;
        if (s->msg_type == HS_HVR && d->state == C7_ST_WAIT_SH && !d->hvr_done) slots_reset(d);
        process_msg(d, s->msg_type, s->msg_seq, s->epoch, d->pool + s->off, s->len);
        if (d->state == C7_ST_FAILED) return;
    }
}

static void hs_fragment(c7_dtls *d, int epoch, int type, c7_u32 mlen, c7_u32 seq,
                        c7_u32 foff, const c7_u8 *data, c7_u32 flen)
{
    c7_rxslot *s = NULL;
    c7_u32 i;
    int k;

    /* RFC 6347 4.2.2: after HelloVerifyRequest the ServerHello may reuse message_seq 0 */
    if (seq + 1 == d->rx_msg_seq && type == HS_SERVER_HELLO && d->state == C7_ST_WAIT_SH &&
        d->hvr_done)
        d->rx_msg_seq = (c7_u16)seq;
    if (seq < d->rx_msg_seq) { d->peer_rtx = 1; return; }      /* the peer retransmitted */
    if (seq >= (c7_u32)d->rx_msg_seq + C7_RX_SLOTS || mlen > C7_MSG_MAX) { d->n_drop++; return; }
    for (k = 0; k < C7_RX_SLOTS; k++)
        if (d->slot[k].used && d->slot[k].msg_seq == seq) { s = &d->slot[k]; break; }
    if (!s) {
        if (d->pool_used + mlen > C7_RX_POOL) { d->n_drop++; return; }
        for (k = 0; k < C7_RX_SLOTS && d->slot[k].used; k++) {}
        if (k == C7_RX_SLOTS) { d->n_drop++; return; }
        s = &d->slot[k];
        s->used = 1;
        s->msg_type = (c7_u8)type;
        s->epoch = (c7_u8)epoch;
        s->msg_seq = (c7_u16)seq;
        s->len = mlen;
        s->off = d->pool_used;
        s->have = 0;
        d->pool_used += mlen;
        for (i = s->off; i < s->off + mlen; i++) d->map[i >> 3] &= (c7_u8)~(1 << (i & 7));
    }
    if (s->msg_type != type || s->len != mlen || s->epoch != epoch) { d->n_drop++; return; }
    memcpy(d->pool + s->off + foff, data, flen);
    for (i = s->off + foff; i < s->off + foff + flen; i++) {
        c7_u8 bit = (c7_u8)(1 << (i & 7));
        if (!(d->map[i >> 3] & bit)) { d->map[i >> 3] |= bit; s->have++; }
    }
}

static void hs_record(c7_dtls *d, int epoch, const c7_u8 *p, c7_u32 n)
{
    while (n >= 12 && d->state != C7_ST_FAILED) {
        c7_u32 mlen = get24(p + 1), seq = get16(p + 4), foff = get24(p + 6), flen = get24(p + 9);
        if (flen > n - 12) { d->n_drop++; return; }
        if (foff + flen > mlen || (flen == 0 && mlen != 0)) d->n_drop++;
        else hs_fragment(d, epoch, p[0], mlen, seq, foff, p + 12, flen);
        p += 12 + flen;
        n -= 12 + flen;
        hs_drain(d);
    }
}

/* ------------------------------------------------------------------ records in */

static void alert_in(c7_dtls *d, const c7_u8 *p, c7_u32 n)
{
    if (n != 2) { d->n_drop++; return; }
    d->alert_rx = (p[0] << 8) | p[1];
    if (p[1] == AL_CLOSE_NOTIFY) {
        if (d->state == C7_ST_DONE) { d->state = C7_ST_CLOSED; return; }
        fail(d, C7_E_ALERT, -1);
    } else if (p[0] == 2) {
        fail(d, C7_E_ALERT, -1);
    }
}

static int replay_ok(const c7_dtls *d, c7_u64 seq)
{
    c7_u64 diff;
    if (!d->rx_win || seq > d->rx_max) return 1;
    diff = d->rx_max - seq;
    if (diff >= 64) return 0;
    return !((d->rx_bits >> (int)diff) & 1);
}

static void replay_set(c7_dtls *d, c7_u64 seq)
{
    if (!d->rx_win) { d->rx_win = 1; d->rx_max = seq; d->rx_bits = 1; return; }
    if (seq > d->rx_max) {
        c7_u64 sh = seq - d->rx_max;
        d->rx_bits = sh >= 64 ? 1 : ((d->rx_bits << (int)sh) | 1);
        d->rx_max = seq;
    } else {
        d->rx_bits |= (c7_u64)1 << (int)(d->rx_max - seq);
    }
}

static void record_in(c7_dtls *d, const c7_u8 *hdr, const c7_u8 *p, c7_u32 n)
{
    int type = hdr[0];
    c7_u32 epoch = get16(hdr + 3);
    if (epoch == 0) {
        if (type == RT_HS) hs_record(d, 0, p, n);
        else if (type == RT_CCS && n == 1 && p[0] == 1) { /* keys switch when flight 3 is built */ }
        else if (type == RT_ALERT && d->state < C7_ST_DONE) alert_in(d, p, n);
        else d->n_drop++;
        return;
    }
    if (epoch == 1 && d->keys_ready && n >= 24 && n - 24 <= C7_REC_MAX) {
        c7_u64 seq = get48(hdr + 5);
        c7_u32 plen = n - 24;
        c7_u8 aad[13];
        if (!replay_ok(d, seq)) { d->n_drop++; return; }
        memcpy(aad, hdr + 3, 8);
        aad[8] = (c7_u8)type; aad[9] = hdr[1]; aad[10] = hdr[2];
        put16(aad + 11, plen);
        memcpy(d->rec, p + 8, plen);
        if (!gcm(&d->rx_aes, d->rx_iv, p, aad, d->rec, plen, 0, (c7_u8 *)p + 8 + plen)) {
            d->n_drop++;
            return;
        }
        replay_set(d, seq);
        if (type == RT_HS) hs_record(d, 1, d->rec, plen);
        else if (type == RT_ALERT) alert_in(d, d->rec, plen);
        else if (type == RT_APP && d->state == C7_ST_DONE) { if (d->on_app) d->on_app(d->user, d->rec, plen); }
        else if (type != RT_CCS) d->n_drop++;
        return;
    }
    d->n_drop++;
}

/* ------------------------------------------------------------------ API */

static int ret(const c7_dtls *d) { return d->state == C7_ST_FAILED ? d->error : d->state; }

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int c7_dtls_init(c7_dtls *d, const c7_cert *cert, const char *peer_fp,
                 const c7_u8 *seed, c7_u32 seed_len, c7_app_cb on_app, void *user)
{
    int n = 0, hi = -1;
    if (!d || !cert || !peer_fp || !seed || seed_len < 32 || !cert->der_len) return C7_E_PARAM;
    memset(d, 0, sizeof *d);
    if ((peer_fp[0] == 's' || peer_fp[0] == 'S') && (peer_fp[1] == 'h' || peer_fp[1] == 'H')) {
        while (*peer_fp && *peer_fp != ' ') peer_fp++;       /* "sha-256 AA:BB..." */
    }
    for (; *peer_fp; peer_fp++) {
        int v = hexval((unsigned char)*peer_fp);
        if (v < 0) {
            if (*peer_fp == ':' || *peer_fp == ' ') continue;
            return C7_E_PARAM;
        }
        if (hi < 0) { hi = v; continue; }
        if (n >= 32) return C7_E_PARAM;
        d->peer_fp[n++] = (c7_u8)((hi << 4) | v);
        hi = -1;
    }
    if (n != 32 || hi >= 0) return C7_E_PARAM;
    d->cert = cert;
    d->on_app = on_app;
    d->user = user;
    d->mtu = C7_MTU_DEFAULT;
    d->alert_rx = -1;
    d->alert_tx = -1;
    br_hmac_drbg_init(&d->rng, &br_sha256_vtable, seed, seed_len);
    br_hmac_drbg_generate(&d->rng, d->client_random, 32);
    return 0;
}

void c7_dtls_set_mtu(c7_dtls *d, c7_u32 mtu)
{
    if (mtu < 256) mtu = 256;
    if (mtu > C7_MTU_MAX) mtu = C7_MTU_MAX;
    d->mtu = mtu;
}

int c7_dtls_start(c7_dtls *d, c7_u32 now)
{
    if (d->state != C7_ST_IDLE) return C7_E_STATE;
    d->now = now;
    br_sha256_init(&d->transcript);
    flight_reset(d);
    if (build_client_hello(d) < 0) return fail(d, C7_E_SPACE, -1);
    d->state = C7_ST_WAIT_SH;
    if (flight_send(d) < 0) return fail(d, C7_E_SPACE, -1);
    return ret(d);
}

int c7_dtls_input(c7_dtls *d, const c7_u8 *dg, c7_u32 len, c7_u32 now)
{
    d->now = now;
    if (d->state == C7_ST_IDLE || d->state == C7_ST_FAILED || d->state == C7_ST_CLOSED)
        return ret(d);
    d->peer_rtx = 0;
    while (len >= 13 && d->state != C7_ST_FAILED && d->state != C7_ST_CLOSED) {
        c7_u32 rl = get16(dg + 11);
        if (dg[1] != 0xFE || rl > len - 13) { d->n_drop++; break; }
        record_in(d, dg, dg + 13, rl);
        dg += 13 + rl;
        len -= 13 + rl;
    }
    if (d->peer_rtx && (d->state == C7_ST_WAIT_FIN || d->state == C7_ST_WAIT_SH) &&
        after_eq(now, d->last_send + C7_RTX_MIN_GAP)) {
        /* RFC 6347 4.2.4: the peer resent its flight, so ours was probably lost */
        d->n_rtx++;
        flight_send(d);
    }
    return ret(d);
}

int c7_dtls_tick(c7_dtls *d, c7_u32 now)
{
    d->now = now;
    if (!d->rtx_armed || d->state == C7_ST_FAILED || d->state >= C7_ST_DONE) return ret(d);
    if (!after_eq(now, d->rtx_at)) return ret(d);
    if (++d->rtx_count > C7_RTX_LIMIT) return fail(d, C7_E_TIMEOUT, -1);
    d->rtx_timeout *= 2;
    if (d->rtx_timeout > C7_RTX_MAX) d->rtx_timeout = C7_RTX_MAX;
    d->n_rtx++;
    if (flight_send(d) < 0) return fail(d, C7_E_SPACE, -1);
    return ret(d);
}

int c7_dtls_close(c7_dtls *d)
{
    if (d->state == C7_ST_DONE) {
        queue_alert(d, 1, AL_CLOSE_NOTIFY);
        d->state = C7_ST_CLOSED;
    }
    return ret(d);
}

c7_u32 c7_dtls_timeout(const c7_dtls *d, c7_u32 now)
{
    if (!d->rtx_armed || d->state == C7_ST_FAILED || d->state >= C7_ST_DONE) return 0xFFFFFFFFu;
    if (after_eq(now, d->rtx_at)) return 0;
    return d->rtx_at - now;
}

int c7_dtls_pop(c7_dtls *d, c7_u8 *buf, c7_u32 cap)
{
    c7_u32 l;
    while (d->out_n > 0 && d->out_len[d->out_head] == 0) {
        d->out_head = (d->out_head + 1) % C7_OUT_DGRAMS;
        d->out_n--;
    }
    if (d->out_n == 0) return 0;
    l = d->out_len[d->out_head];
    if (l > cap) return C7_E_SPACE;
    memcpy(buf, d->out[d->out_head], l);
    d->out_head = (d->out_head + 1) % C7_OUT_DGRAMS;
    d->out_n--;
    return (int)l;
}

int c7_dtls_send(c7_dtls *d, const c7_u8 *data, c7_u32 len, c7_u8 *out, c7_u32 cap)
{
    c7_u8 *dst = out;
    c7_u8 aad[13];
    c7_u64 seq;
    if (d->state != C7_ST_DONE) return C7_E_STATE;
    if (cap < len + 37 || len > 16384) return C7_E_SPACE;
    memmove(dst + 21, data, len);                 /* first: out may alias data */
    seq = d->tx_seq[1]++;
    dst[0] = RT_APP; dst[1] = 0xFE; dst[2] = 0xFD;
    put16(dst + 3, 1);
    put48(dst + 5, seq);
    put16(dst + 11, len + 24);
    memcpy(dst + 13, dst + 3, 8);
    memcpy(aad, dst + 3, 8);
    aad[8] = RT_APP; aad[9] = 0xFE; aad[10] = 0xFD;
    put16(aad + 11, len);
    gcm(&d->tx_aes, d->tx_iv, dst + 13, aad, dst + 21, len, 1, dst + 21 + len);
    return (int)(len + 37);
}

int c7_dtls_export(const c7_dtls *d, const char *label, c7_u8 *out, c7_u32 len)
{
    if (d->state != C7_ST_DONE && d->state != C7_ST_CLOSED) return C7_E_STATE;
    prf(out, len, d->master, 48, label, d->client_random, 32, d->server_random, 32);
    return 0;
}

int c7_dtls_export_srtp(const c7_dtls *d, c7_u8 out[60])
{
    return c7_dtls_export(d, "EXTRACTOR-dtls_srtp", out, 60);
}

const char *c7_dtls_strerror(int e)
{
    switch (e) {
    case 0: return "ok";
    case C7_E_PARAM: return "bad parameter";
    case C7_E_STATE: return "wrong state";
    case C7_E_DECODE: return "malformed handshake message";
    case C7_E_UNEXPECTED: return "unexpected message";
    case C7_E_FINGERPRINT: return "server certificate fingerprint mismatch";
    case C7_E_CERT: return "server certificate not EC P-256";
    case C7_E_SIGNATURE: return "ServerKeyExchange signature invalid";
    case C7_E_NEGOTIATION: return "negotiation failed (version/suite/group/srtp)";
    case C7_E_FINISHED: return "server Finished invalid";
    case C7_E_ALERT: return "fatal alert from peer";
    case C7_E_TIMEOUT: return "handshake timeout";
    case C7_E_CRYPTO: return "crypto failure";
    case C7_E_SPACE: return "buffer too small";
    }
    return "?";
}

const char *c7_dtls_statename(int st)
{
    switch (st) {
    case C7_ST_IDLE: return "IDLE";
    case C7_ST_WAIT_SH: return "WAIT_SH";
    case C7_ST_WAIT_CERT: return "WAIT_CERT";
    case C7_ST_WAIT_SKE: return "WAIT_SKE";
    case C7_ST_WAIT_SHD: return "WAIT_SHD";
    case C7_ST_WAIT_FIN: return "WAIT_FIN";
    case C7_ST_DONE: return "DONE";
    case C7_ST_CLOSED: return "CLOSED";
    case C7_ST_FAILED: return "FAILED";
    }
    return "?";
}
