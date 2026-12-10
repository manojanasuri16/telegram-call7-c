/*
 * c7_dtls.h - DTLS 1.2 client for Telegram call library 7.0.0 (CALL-V7-SPEC.md, RetroTele docs/ 3.2).
 *
 * Client only ("setup: active"), one suite: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (C02B),
 * groups x25519 + secp256r1, use_srtp SRTP_AES128_CM_HMAC_SHA1_80, extended_master_secret,
 * HelloVerifyRequest cookies, fragmentation/reassembly, retransmission (1 s doubling, cap 4 s),
 * epoch-1 anti-replay window, RFC 5705/5764 SRTP key export.
 *
 * Portable C (GCC 3.4.3, C89 style), no malloc, no threads, no OS calls, no writable static
 * data. The caller owns the structs (c7_dtls is about 25 KB: put it on the heap), supplies
 * randomness (a seed) and time (ms, any origin, wrap-safe u32), and moves datagrams:
 *
 *   c7_cert_make(&cert, seed, 32, unix_now);        once per app start; cert.fingerprint
 *                                                    goes into our InitialSetup
 *   c7_dtls_init(&d, &cert, peer_fp, seed2, 32, on_app, user);
 *   c7_dtls_start(&d, now);
 *   loop: while ((n = c7_dtls_pop(&d, buf, sizeof buf)) > 0) send(buf, n);
 *         on datagram (first byte 20..63): c7_dtls_input(&d, p, n, now);
 *         on timer (c7_dtls_timeout(&d, now) ms): c7_dtls_tick(&d, now);
 *   d.state == C7_ST_DONE: c7_dtls_export_srtp(&d, km) -> SRTP keys.
 *
 * Crypto: BearSSL v0.6 (ec_p256_m31, ec_c25519_m31, ecdsa_i31, sha256, hmac_drbg,
 * tls12 PRF, aes_ct + GCM, x509 decoder).
 */
#ifndef C7_DTLS_H
#define C7_DTLS_H

#include "bearssl.h"

typedef unsigned char c7_u8;
typedef unsigned short c7_u16;
typedef unsigned int c7_u32;
typedef unsigned long long c7_u64;

#define C7_MTU_DEFAULT  1200   /* max datagram we emit (set with c7_dtls_set_mtu) */
#define C7_MTU_MAX      1400
#define C7_OUT_DGRAMS   6      /* queued outgoing datagrams */
#define C7_FLIGHT_BYTES 2048   /* bodies of our current flight */
#define C7_FLIGHT_MSGS  6
#define C7_RX_POOL      8192   /* reassembly buffer for the peer's flight */
#define C7_RX_SLOTS     8      /* messages of a flight buffered ahead */
#define C7_MSG_MAX      4096   /* largest handshake message accepted */
#define C7_REC_MAX      2048   /* largest epoch-1 record plaintext accepted */
#define C7_CERT_MAX     512
#define C7_RTX_INITIAL  1000   /* ms */
#define C7_RTX_MAX      4000   /* ms, cap of the doubling */
#define C7_RTX_LIMIT    10     /* retransmissions per flight before C7_E_TIMEOUT */
#define C7_RTX_MIN_GAP  200    /* ms between retransmits triggered by the peer's retransmits */

/* states */
#define C7_ST_IDLE      0
#define C7_ST_WAIT_SH   1      /* ClientHello sent (HelloVerifyRequest handled here) */
#define C7_ST_WAIT_CERT 2
#define C7_ST_WAIT_SKE  3
#define C7_ST_WAIT_SHD  4      /* CertificateRequest / ServerHelloDone */
#define C7_ST_WAIT_FIN  5      /* our flight 3 sent, waiting for CCS + Finished */
#define C7_ST_DONE      6      /* handshake complete: app data + key export */
#define C7_ST_CLOSED    7      /* close_notify received or sent */
#define C7_ST_FAILED    8      /* see d->error, d->alert_rx */

/* errors (negative) */
#define C7_E_PARAM       (-1)
#define C7_E_STATE       (-2)
#define C7_E_DECODE      (-3)   /* malformed handshake message */
#define C7_E_UNEXPECTED  (-4)   /* message out of order */
#define C7_E_FINGERPRINT (-5)   /* server leaf certificate != signalled fingerprint */
#define C7_E_CERT        (-6)   /* server certificate unusable (not EC P-256) */
#define C7_E_SIGNATURE   (-7)   /* ServerKeyExchange signature wrong */
#define C7_E_NEGOTIATION (-8)   /* suite / version / group / SRTP profile not ours */
#define C7_E_FINISHED    (-9)   /* server Finished wrong */
#define C7_E_ALERT       (-10)  /* fatal alert from the peer (d->alert_rx) */
#define C7_E_TIMEOUT     (-11)  /* C7_RTX_LIMIT retransmissions without answer */
#define C7_E_CRYPTO      (-12)  /* key generation / ECDH failed */
#define C7_E_SPACE       (-13)  /* buffer too small */

typedef struct {
    c7_u8 der[C7_CERT_MAX];
    c7_u32 der_len;
    c7_u8 sk[32];               /* ECDSA P-256 private key */
    c7_u8 pk[65];               /* uncompressed public point */
    char fingerprint[96];       /* "AA:BB:...", SHA-256 of der, NUL-terminated */
} c7_cert;

typedef void (*c7_app_cb)(void *user, const c7_u8 *data, c7_u32 len);

typedef struct { c7_u8 ccs, msg_type, epoch; c7_u16 msg_seq; c7_u16 off, len; } c7_fmsg;
typedef struct { c7_u8 used, msg_type, epoch; c7_u16 msg_seq; c7_u32 len, off, have; } c7_rxslot;

typedef struct {
    int state;
    int error;                  /* C7_E_* once FAILED */
    int alert_rx;               /* last alert received: level << 8 | description, -1 none */
    int alert_tx;               /* alert we sent, -1 none */
    /* negotiated (valid from WAIT_CERT) */
    c7_u16 suite, group, srtp_profile;
    int ems;
    /* counters */
    c7_u32 n_rtx;               /* our flight retransmissions */
    c7_u32 n_drop;              /* records dropped (malformed, replayed, bad tag, ...) */

    /* ---- private ---- */
    const c7_cert *cert;
    c7_u8 peer_fp[32];
    br_hmac_drbg_context rng;
    c7_app_cb on_app;
    void *user;
    c7_u32 mtu, now;

    c7_u8 client_random[32], server_random[32];
    c7_u8 cookie[255];
    c7_u32 cookie_len;
    c7_u16 tx_msg_seq, rx_msg_seq;
    int hvr_done, cert_req, keys_ready, peer_rtx;
    c7_u8 peer_key[65];         /* server certificate key (P-256) */
    c7_u8 srv_point[65];
    c7_u32 srv_point_len;
    br_sha256_context transcript;
    c7_u8 master[48];
    c7_u8 srv_verify[12];

    c7_u64 tx_seq[2];           /* per epoch */
    int tx_epoch;
    c7_u64 rx_max, rx_bits;     /* epoch-1 replay window */
    int rx_win;
    br_aes_ct_ctr_keys tx_aes, rx_aes;
    c7_u8 tx_iv[4], rx_iv[4];

    c7_u8 flight[C7_FLIGHT_BYTES];
    c7_u32 flight_used;
    c7_fmsg fmsg[C7_FLIGHT_MSGS];
    int nfmsg;
    int rtx_armed, rtx_count;
    c7_u32 rtx_at, rtx_timeout, last_send;

    c7_u8 out[C7_OUT_DGRAMS][C7_MTU_MAX];
    c7_u16 out_len[C7_OUT_DGRAMS];
    int out_head, out_n;

    c7_rxslot slot[C7_RX_SLOTS];
    c7_u32 pool_used;
    c7_u8 pool[C7_RX_POOL];
    c7_u8 map[C7_RX_POOL / 8];
    c7_u8 rec[C7_REC_MAX + 32];
    br_x509_decoder_context x509;
} c7_dtls;

/* Self-signed ECDSA P-256 certificate (CN=WebRTC, valid now-1 day .. now+30 days). seed: at
 * least 32 random bytes. Returns 0 or C7_E_*. */
int c7_cert_make(c7_cert *c, const c7_u8 *seed, c7_u32 seed_len, c7_u32 unix_now);

/* peer_fp: the peer's InitialSetup fingerprint, hex with or without colons, optional
 * "sha-256 " prefix. seed: >= 32 random bytes (client random, ECDHE key). on_app: decrypted
 * application data (may be NULL). Returns 0 or C7_E_PARAM. */
int c7_dtls_init(c7_dtls *d, const c7_cert *cert, const char *peer_fp,
                 const c7_u8 *seed, c7_u32 seed_len, c7_app_cb on_app, void *user);
void c7_dtls_set_mtu(c7_dtls *d, c7_u32 mtu);   /* before start; 256..C7_MTU_MAX */

/* All of these return the state (>= 0) or, once failed, the error (< 0). */
int c7_dtls_start(c7_dtls *d, c7_u32 now);
int c7_dtls_input(c7_dtls *d, const c7_u8 *dgram, c7_u32 len, c7_u32 now);
int c7_dtls_tick(c7_dtls *d, c7_u32 now);
int c7_dtls_close(c7_dtls *d);                   /* queues close_notify */

/* ms until c7_dtls_tick is due (0 = now), 0xFFFFFFFF = no timer */
c7_u32 c7_dtls_timeout(const c7_dtls *d, c7_u32 now);
/* next datagram to send: its length, 0 if none, C7_E_SPACE if cap is too small */
int c7_dtls_pop(c7_dtls *d, c7_u8 *buf, c7_u32 cap);
/* encrypts one application-data record into out: its length or C7_E_* (state, space) */
int c7_dtls_send(c7_dtls *d, const c7_u8 *data, c7_u32 len, c7_u8 *out, c7_u32 cap);

/* RFC 5705 exporter (no context), DONE/CLOSED only. 0 or C7_E_STATE. */
int c7_dtls_export(const c7_dtls *d, const char *label, c7_u8 *out, c7_u32 len);
/* RFC 5764: client_key16 | server_key16 | client_salt14 | server_salt14 (we send with client) */
int c7_dtls_export_srtp(const c7_dtls *d, c7_u8 out[60]);

/* RFC 7983 demux: first byte 20..63 is DTLS */
#define C7_IS_DTLS(b) ((b) >= 20 && (b) <= 63)

const char *c7_dtls_strerror(int e);
const char *c7_dtls_statename(int st);

#endif
