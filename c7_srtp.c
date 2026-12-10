/* c7_srtp.c - see c7_srtp.h. RFC 3711 sections 3.3, 4.1.1, 4.2, 4.3, appendix A. */
#include <string.h>
#include "c7_srtp.h"

static c7s_u32 be32(const c7s_u8 *p)
{
    return ((c7s_u32)p[0] << 24) | ((c7s_u32)p[1] << 16) | ((c7s_u32)p[2] << 8) | p[3];
}

/* AES-CM keystream XOR: iv16 = 128-bit IV whose low 16 bits are the block counter (0).
 * br_aes_ct_ctr_run uses iv[0..12) + a 32-bit counter = IV[12..16) as BE: the same 128-bit
 * sum as long as the 16-bit block counter does not carry (packets < 1 MB). */
static void aes_cm(const br_aes_ct_ctr_keys *k, const c7s_u8 *iv16, c7s_u8 *data, c7s_u32 n)
{
    if (n) br_aes_ct_ctr_run(k, iv16, be32(iv16 + 12), data, n);
}

void c7_srtp_kdf(const c7s_u8 *mkey16, const c7s_u8 *msalt14, int label, c7s_u8 *out, c7s_u32 n)
{
    br_aes_ct_ctr_keys k;
    c7s_u8 iv[16];
    /* x = key_id XOR master_salt, key_id = label << 48 (r = 0 for kdr 0); IV = x << 16 */
    memcpy(iv, msalt14, 14);
    iv[7] ^= (c7s_u8)label;
    iv[14] = 0; iv[15] = 0;
    br_aes_ct_ctr_init(&k, mkey16, 16);
    memset(out, 0, n);
    aes_cm(&k, iv, out, n);
    memset(&k, 0, sizeof k);
}

void c7_srtp_init(c7_srtp *s, const c7s_u8 *mkey16, const c7s_u8 *msalt14)
{
    c7s_u8 ke[16], ka[20];
    memset(s, 0, sizeof *s);
    c7_srtp_kdf(mkey16, msalt14, 0, ke, 16);
    c7_srtp_kdf(mkey16, msalt14, 1, ka, 20);
    c7_srtp_kdf(mkey16, msalt14, 2, s->salt, 14);
    br_aes_ct_ctr_init(&s->aes, ke, 16);
    br_hmac_key_init(&s->hk, &br_sha1_vtable, ka, 20);
    memset(ke, 0, sizeof ke);
    memset(ka, 0, sizeof ka);
}

void c7_srtp_init_dtls(c7_srtp *tx, c7_srtp *rx, const c7s_u8 *km60)
{
    /* client_key16 | server_key16 | client_salt14 | server_salt14 */
    c7_srtp_init(tx, km60, km60 + 32);
    c7_srtp_init(rx, km60 + 16, km60 + 46);
}

int c7_srtp_hdr_len(const c7s_u8 *p, c7s_u32 n)
{
    c7s_u32 h;
    if (n < 12 || (p[0] >> 6) != 2) return -1;
    h = 12 + 4 * (c7s_u32)(p[0] & 15);
    if (p[0] & 0x10) {
        if (n < h + 4) return -1;
        h += 4 + 4 * (((c7s_u32)p[h + 2] << 8) | p[h + 3]);
    }
    if (h > n) return -1;
    return (int)h;
}

static void make_iv(const c7_srtp *s, c7s_u32 ssrc, c7s_u32 roc, unsigned seq, c7s_u8 *iv)
{
    memcpy(iv, s->salt, 14);
    iv[14] = 0; iv[15] = 0;
    iv[4] ^= (c7s_u8)(ssrc >> 24); iv[5] ^= (c7s_u8)(ssrc >> 16);
    iv[6] ^= (c7s_u8)(ssrc >> 8);  iv[7] ^= (c7s_u8)ssrc;
    /* index (48 bit) = ROC << 16 | SEQ, at bytes 8..13 */
    iv[8] ^= (c7s_u8)(roc >> 24);  iv[9] ^= (c7s_u8)(roc >> 16);
    iv[10] ^= (c7s_u8)(roc >> 8);  iv[11] ^= (c7s_u8)roc;
    iv[12] ^= (c7s_u8)(seq >> 8);  iv[13] ^= (c7s_u8)seq;
}

static void auth_tag(const c7_srtp *s, const c7s_u8 *p, c7s_u32 n, c7s_u32 roc, c7s_u8 *out20)
{
    br_hmac_context h;
    c7s_u8 r[4];
    r[0] = (c7s_u8)(roc >> 24); r[1] = (c7s_u8)(roc >> 16); r[2] = (c7s_u8)(roc >> 8); r[3] = (c7s_u8)roc;
    br_hmac_init(&h, &s->hk, 0);
    br_hmac_update(&h, p, n);
    br_hmac_update(&h, r, 4);
    br_hmac_out(&h, out20);
}

int c7_srtp_protect(c7_srtp *s, c7s_u8 *pkt, c7s_u32 len, c7s_u32 cap)
{
    int h = c7_srtp_hdr_len(pkt, len);
    unsigned seq;
    c7s_u8 iv[16], tag[20];
    if (h < 0 || cap < len + C7_SRTP_TAG) return C7_SRTP_E_PARAM;
    seq = ((unsigned)pkt[2] << 8) | pkt[3];
    if (s->have_seq && seq < s->last_seq && s->last_seq - seq > 0x8000U) s->roc++;   /* wrapped */
    s->last_seq = (unsigned short)seq;
    s->have_seq = 1;
    make_iv(s, be32(pkt + 8), s->roc, seq, iv);
    aes_cm(&s->aes, iv, pkt + h, len - (c7s_u32)h);
    auth_tag(s, pkt, len, s->roc, tag);
    memcpy(pkt + len, tag, C7_SRTP_TAG);
    s->n_ok++;
    return (int)(len + C7_SRTP_TAG);
}

int c7_srtp_unprotect(c7_srtp *s, c7s_u8 *pkt, c7s_u32 len)
{
    int h;
    unsigned seq, diff = 0, i;
    c7s_u32 ssrc, v, n;
    long delta;
    c7s_u8 iv[16], tag[20];
    int fresh;

    if (len < 12 + C7_SRTP_TAG) { s->n_bad++; return C7_SRTP_E_PARAM; }
    n = len - C7_SRTP_TAG;
    h = c7_srtp_hdr_len(pkt, n);
    if (h < 0) { s->n_bad++; return C7_SRTP_E_PARAM; }
    seq = ((unsigned)pkt[2] << 8) | pkt[3];
    ssrc = be32(pkt + 8);
    fresh = !s->rx_started || ssrc != s->ssrc;
    /* ROC estimate (RFC 3711 3.3.1 / appendix A) */
    if (fresh) {
        v = 0;
        delta = 1;
    } else {
        v = s->rx_roc;
        if (s->s_l < 32768U) {
            if ((long)seq - (long)s->s_l > 32768L) v = s->rx_roc - 1;
        } else {
            if ((long)s->s_l - 32768L > (long)seq) v = s->rx_roc + 1;
        }
        delta = (long)seq - (long)s->s_l;
        if (v == s->rx_roc + 1) delta += 65536L;
        else if (v != s->rx_roc) delta -= 65536L;
        if (delta <= -64) { s->n_replay++; return C7_SRTP_E_REPLAY; }
        if (delta <= 0) {
            c7s_u32 k = (c7s_u32)(-delta);
            c7s_u32 bit = k < 32 ? (s->win_lo >> k) & 1 : (s->win_hi >> (k - 32)) & 1;
            if (bit) { s->n_replay++; return C7_SRTP_E_REPLAY; }
        }
    }
    auth_tag(s, pkt, n, v, tag);
    for (i = 0; i < C7_SRTP_TAG; i++) diff |= (unsigned)(tag[i] ^ pkt[n + i]);
    if (diff) { s->n_auth++; return C7_SRTP_E_AUTH; }
    make_iv(s, ssrc, v, seq, iv);
    aes_cm(&s->aes, iv, pkt + h, n - (c7s_u32)h);
    /* window update */
    if (fresh) {
        if (s->rx_started) s->n_ssrc_change++;
        s->rx_started = 1; s->ssrc = ssrc;
        s->rx_roc = v; s->s_l = (unsigned short)seq;
        s->win_lo = 1; s->win_hi = 0;
    } else if (delta > 0) {
        if (delta >= 64) { s->win_lo = 0; s->win_hi = 0; }
        else if (delta >= 32) { s->win_hi = s->win_lo << (delta - 32); s->win_lo = 0; }
        else { s->win_hi = (s->win_hi << delta) | (s->win_lo >> (32 - delta)); s->win_lo <<= delta; }
        s->win_lo |= 1;
        s->rx_roc = v; s->s_l = (unsigned short)seq;
    } else {
        c7s_u32 k = (c7s_u32)(-delta);
        if (k < 32) s->win_lo |= 1UL << k; else s->win_hi |= 1UL << (k - 32);
    }
    s->n_ok++;
    return (int)n;
}
