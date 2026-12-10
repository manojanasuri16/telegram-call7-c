/*
 * c7_session.h - call orchestrator for Telegram call library "7.0.0" (CALL-V7-SPEC.md, RetroTele docs/):
 * V1 signalling (msgKey | AES-CTR(seq | JSON)) with InitialSetup / NegotiateChannels /
 * Candidates, the call277 reflector + ICE agent, a DTLS 1.2 client (c7_dtls) and SRTP
 * (c7_srtp) carrying Opus RTP at 48 kHz.
 *
 * Same shape as c277_session: no sockets, no clock, no threads. The helper feeds datagrams
 * and signalling blobs with `now` (ms, wrap-safe), runs c7_session_tick every <= 20 ms and
 * drains the output queue (c277_out_item: C277_OUT_UDP datagrams to ip:port, C277_OUT_SIGNAL
 * blobs for phone.sendSignalingData). The struct is opaque (about 90 KB): allocate
 * c7_session_size() bytes on the heap. DTLS crypto runs inside c7_session_on_udp /
 * c7_session_tick (about 0.2 s once per call on the N79; needs ~8 KB of stack).
 *
 * Text log: every stage writes a line to an internal ring ("v7 t=<ms> ..."); drain it with
 * c7_session_log_take. Keys and peer IP addresses are never logged.
 */
#ifndef C7_SESSION_H
#define C7_SESSION_H

#include "c277_session.h"      /* u8/u32, c277_sess_conn, c277_out_item, C277_JB_* */

#define C7_SESS_RANDOM   56     /* random bytes required by init (expanded with HMAC-DRBG) */
#define C7_SESS_OK        0
#define C7_SESS_ERR_ARG  (-20)
#define C7_SESS_ERR_BUSY (-21)
#define C7_SESS_ERR_BIG  (-22)
#define C7_SESS_ERR_CERT (-23)

/* signalling receive results (c7_session_on_signaling) */
#define C7_SIG_OK        0
#define C7_SIG_SHORT    (-1)
#define C7_SIG_MAC      (-2)
#define C7_SIG_REPLAY   (-3)
#define C7_SIG_JSON     (-4)
#define C7_SIG_GZIP     (-5)

typedef struct c7_session c7_session;

typedef struct {
    int ice;                 /* C277_ICE_* */
    int refl_ready;
    int dtls;                /* C7_ST_* of c7_dtls, -1 not started */
    int dtls_error, dtls_alert;
    u32 dtls_ms;             /* handshake duration (start -> DONE), 0 until done */
    int srtp;                /* 1 once SRTP keys are in place */
    int peer_setup;          /* peer's InitialSetup received */
    int setup_sent, offer_sent, offer_answered, answers_sent, cands_sent;
    int peer_cands;          /* usable reflector candidates from the peer */
    int peer_pt;             /* opus payload type in the peer's offer, -1 unknown */
    u32 peer_ssrc, our_ssrc;
    u32 sig_rx, sig_tx, sig_bad;
    u32 rtp_tx, rtp_rx, srtp_auth_fail, srtp_replay, srtp_other, rtcp_drop, other_drop;
    u32 dtls_rx, dtls_tx, dtls_app_rx;
    u32 stun_rx;
} c7_stats;

u32 c7_session_size(void);

/* key256: the call key. rnd: C7_SESS_RANDOM random bytes. unix_now: wall clock (s) for our
 * certificate's validity. Makes the DTLS certificate (ECDSA P-256, ~70 ms on the N79).
 * Returns C7_SESS_OK, C7_SESS_ERR_ARG (no usable reflector) or C7_SESS_ERR_CERT. */
int c7_session_init(c7_session *s, const u8 *key256, int is_outgoing,
                    const c277_sess_conn *conns, u32 nconns, const u8 *rnd, u32 nrnd,
                    u32 unix_now, u32 now);

void c7_session_on_udp(c7_session *s, u32 ip, u32 port, const u8 *d, u32 n, u32 now);
/* payload of updatePhoneCallSignalingData: C7_SIG_* */
int  c7_session_on_signaling(c7_session *s, const u8 *d, u32 n, u32 now);
int  c7_session_tick(c7_session *s, u32 now);

/* One Opus packet (48 kHz RTP clock). C7_SESS_ERR_BUSY until SRTP is up / queue full. */
int  c7_session_send_opus(c7_session *s, const u8 *opus, u32 n, u32 now);
/* C277_JB_PACKET / C277_JB_LOST / C277_JB_EMPTY, as c277_session_poll_opus */
int  c7_session_poll_opus(c7_session *s, u8 *out, u32 cap, u32 *len);

int  c7_session_out_n(const c7_session *s);
c277_out_item *c7_session_out_item(c7_session *s, int i);
void c7_session_out_clear(c7_session *s);

/* copies up to cap bytes of pending log text and removes them */
u32  c7_session_log_take(c7_session *s, char *out, u32 cap);
u32  c7_session_log_pending(const c7_session *s);

void c7_session_stats(const c7_session *s, c7_stats *st);
int  c7_session_connected(const c7_session *s);                 /* ICE up and SRTP keys */
int  c7_session_media_flowing(const c7_session *s, u32 now);    /* SRTP audio within 2 s */

#endif
