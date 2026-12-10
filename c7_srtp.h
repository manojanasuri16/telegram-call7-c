/*
 * c7_srtp.h - SRTP AES_CM_128_HMAC_SHA1_80 (RFC 3711) for Telegram call library 7.0.0
 * (CALL-V7-SPEC.md, RetroTele docs/ 3.3). RTP only: the peer's SRTCP is dropped and we send no RTCP
 * (spec 3.3), so no SRTCP code.
 *
 * One context per direction and per SSRC. Keys from the DTLS exporter (RFC 5764 4.2):
 *   c7_srtp_init_dtls(&tx, &rx, km60)   we are always the DTLS client: tx = client half.
 * Session keys (kdr = 0): AES-CM PRF, labels 0 (k_e 16), 1 (k_a 20), 2 (k_s 14).
 * Protect: IV = k_s<<16 ^ SSRC<<64 ^ index<<16, AES-128-CTR over the payload, tag =
 * HMAC-SHA1(k_a, header|ciphertext|ROC)[0..10). Unprotect: ROC estimate (RFC 3711 App. A),
 * constant-time tag check, 64-packet replay window, decrypt.
 *
 * Portable C (GCC 3.4.3, C89 style), no malloc, no writable static data. BearSSL v0.6
 * (aes_ct ctr, sha1, hmac).
 */
#ifndef C7_SRTP_H
#define C7_SRTP_H

#include "bearssl.h"

typedef unsigned char c7s_u8;
typedef unsigned int c7s_u32;

#define C7_SRTP_TAG      10
#define C7_SRTP_OK       0
#define C7_SRTP_E_PARAM  (-1)   /* not RTP v2 / truncated / no room for the tag */
#define C7_SRTP_E_AUTH   (-2)   /* tag mismatch */
#define C7_SRTP_E_REPLAY (-3)   /* index already seen or older than the window */

typedef struct {
    br_aes_ct_ctr_keys aes;
    br_hmac_key_context hk;
    c7s_u8 salt[14];
    /* sender: ROC of our stream */
    c7s_u32 roc;
    unsigned short last_seq;
    int have_seq;
    /* receiver: s_l / ROC of the highest authenticated index, 64-bit replay bitmap
     * (bit k = highest - k seen) */
    c7s_u32 ssrc;
    int rx_started;
    c7s_u32 rx_roc;
    unsigned short s_l;
    c7s_u32 win_lo, win_hi;
    /* counters */
    c7s_u32 n_ok, n_auth, n_replay, n_bad, n_ssrc_change;
} c7_srtp;

/* master key16 + salt14 -> session keys. */
void c7_srtp_init(c7_srtp *s, const c7s_u8 *mkey16, const c7s_u8 *msalt14);
/* km60 = c7_dtls_export_srtp output: tx gets the client key/salt, rx the server's. */
void c7_srtp_init_dtls(c7_srtp *tx, c7_srtp *rx, const c7s_u8 *km60);

/* Encrypt + append the 10-byte tag in place. pkt[0..len) is a plain RTP packet, cap the
 * buffer size (>= len + 10). Returns the new length or C7_SRTP_E_PARAM. */
int c7_srtp_protect(c7_srtp *s, c7s_u8 *pkt, c7s_u32 len, c7s_u32 cap);

/* Verify, replay-check and decrypt in place. Returns the plain RTP length (len - 10) or
 * C7_SRTP_E_*. State only changes for a packet that authenticates. */
int c7_srtp_unprotect(c7_srtp *s, c7s_u8 *pkt, c7s_u32 len);

/* RTP header length (12 + CSRCs + extension), or -1 if malformed. */
int c7_srtp_hdr_len(const c7s_u8 *pkt, c7s_u32 len);

/* RFC 3711 4.3.1 key derivation (kdr 0), exported for the test vectors (B.3). */
void c7_srtp_kdf(const c7s_u8 *mkey16, const c7s_u8 *msalt14, int label, c7s_u8 *out, c7s_u32 n);

#endif
