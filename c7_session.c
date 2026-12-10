/* c7_session.c - see c7_session.h. Flow: CALL-V7-SPEC.md, RetroTele docs/ sec. 1-4, 11. */
#include <string.h>
#include "c7_session.h"
#include "c7_dtls.h"
#include "c7_srtp.h"
#include "c7_json.h"

#define LATER(a, b) (((int)((a) - (b))) >= 0)

#define C7_LOG_MAX    8192
#define C7_SIG_MAX    8192      /* largest signalling packet we decrypt */
#define C7_JS_MAX     1400      /* our JSON messages (an answer to a video+audio offer is < 600) */
#define C7_OPUS_PT    111

struct c7_session {
    int ok, is_outgoing;
    u8  K[256];
    u32 x_send, x_recv;
    u32 sig_ctr;
    u32 win_largest, win_lo, win_hi;
    int win_have;
    br_hmac_drbg_context rng;
    u32 t0;                     /* init time, log origin */

    /* reflector (as c277_session) */
    u32 r_ip, r_port, rank, own_rt;
    u8  tag16[16];
    int refl_ready, hello_started;
    u32 next_hello;

    c277_ice ice;
    int last_ice;

    /* signalling state */
    c7_initial_setup peer;
    int peer_setup, setup_due, setup_sent;
    u32 our_xid;
    int offer_due, offer_pending, offer_sent, offer_answered;
    int answer_due, answers_sent;
    char answer_js[C7_JS_MAX];
    u32 answer_len;
    int cands_due, cands_sent;
    int peer_cands;
    int peer_pt;
    u32 peer_ssrc, our_ssrc;
    u32 sig_rx, sig_tx, sig_bad;
    u32 n_gzip;

    /* DTLS / SRTP */
    c7_cert cert;
    u8  dtls_seed[32];
    int dtls_on;
    int dtls_last;
    u32 dtls_t0, dtls_ms;
    c7_dtls dtls;
    c7_srtp srtp_tx, srtp_rx;
    int srtp;
    u32 dtls_rx, dtls_tx, dtls_app_rx, dtls_early;

    /* media */
    c277_rtp_tx rtp;
    c277_jb jb;
    int audio_seen;
    u32 last_audio_rx;
    u32 rtp_tx, rtp_rx, auth_fail, replay, srtp_other, rtcp_drop, other_drop, stun_rx;
    int logged_rtp_in, logged_rtp_out, logged_pt, logged_ssrc;

    c277_outq out;
    u8  tmp[C277_OUT_MAX], pkt[C277_OUT_MAX];
    u8  sig[C7_SIG_MAX + 16];
    char js[C7_JS_MAX];
    c7j_doc doc;
    char lines[4][256];
    char ufrag[5], pwd[25];

    u32 log_len, log_drop;
    char log[C7_LOG_MAX];
};

u32 c7_session_size(void) { return (u32)sizeof(c7_session); }

/* ---------------------------------------------------------------- log ring */

static void lg_ch(c7_session *s, char c)
{
    if (s->log_len < C7_LOG_MAX) s->log[s->log_len++] = c;
    else s->log_drop++;
}
static void lg(c7_session *s, const char *t) { while (*t) lg_ch(s, *t++); }
static void lgn(c7_session *s, const char *t, u32 n) { u32 i; for (i = 0; i < n && t[i]; i++) lg_ch(s, t[i]); }
static void lgd(c7_session *s, u32 v)
{
    char b[12];
    int i = 12;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i < 12) lg_ch(s, b[i++]);
}
static void lgi(c7_session *s, int v) { if (v < 0) { lg_ch(s, '-'); lgd(s, (u32)(-v)); } else lgd(s, (u32)v); }
static void lgx(c7_session *s, u32 v, int digits)
{
    static const char hx[] = "0123456789abcdef";
    while (digits-- > 0) lg_ch(s, hx[(v >> (digits * 4)) & 15]);
}
static void lgt(c7_session *s, u32 now) { lg(s, "v7 t="); lgd(s, now - s->t0); lg_ch(s, ' '); }

u32 c7_session_log_take(c7_session *s, char *out, u32 cap)
{
    u32 n = s->log_len < cap ? s->log_len : cap;
    memcpy(out, s->log, n);
    memmove(s->log, s->log + n, s->log_len - n);
    s->log_len -= n;
    return n;
}
u32 c7_session_log_pending(const c7_session *s) { return s->log_len; }

/* ---------------------------------------------------------------- output queue */

static c277_out_item *push(c7_session *s, int kind)
{
    c277_out_item *it;
    if (s->out.n >= C277_OUTQ) return 0;
    it = &s->out.item[s->out.n++];
    it->kind = kind; it->ip = 0; it->port = 0; it->len = 0;
    return it;
}
static int have_room(const c7_session *s, int k) { return s->out.n + k <= C277_OUTQ; }

static int push_wrapped(c7_session *s, const u8 *p, u32 n)
{
    u32 peer;
    c277_out_item *it;
    int w;
    if (!c277_ice_peer_tag(&s->ice, &peer)) return -1;
    it = push(s, C277_OUT_UDP);
    if (!it) return -1;
    w = c277_refl_wrap(s->tag16, peer, s->own_rt, p, n, it->data, C277_OUT_MAX);
    if (w < 0) { s->out.n--; return -1; }
    it->len = (u32)w; it->ip = s->r_ip; it->port = s->r_port;
    return 0;
}

int c7_session_out_n(const c7_session *s) { return s->out.n; }
c277_out_item *c7_session_out_item(c7_session *s, int i) { return &s->out.item[i]; }
void c7_session_out_clear(c7_session *s) { s->out.n = 0; }

/* ---------------------------------------------------------------- init */

int c7_session_init(c7_session *s, const u8 *key256, int is_outgoing,
                    const c277_sess_conn *conns, u32 nconns, const u8 *rnd, u32 nrnd,
                    u32 unix_now, u32 now)
{
    c277_id64 ids[16];
    u32 i, n = 0, sel = 0, nsel = 0, have = 0;
    u8 r[64], seed[32];
    int e;
    memset(s, 0, sizeof *s);
    s->t0 = now;
    if (nrnd < C7_SESS_RANDOM || nconns == 0) return C7_SESS_ERR_ARG;
    for (i = 0; i < nconns && n < 16; i++) {
        if (conns[i].webrtc) continue;
        ids[n] = conns[i].id;
        if (!have && !conns[i].tcp) { have = 1; sel = i; nsel = n; }
        n++;
    }
    if (!have) return C7_SESS_ERR_ARG;
    br_hmac_drbg_init(&s->rng, &br_sha256_vtable, rnd, nrnd);
    r[0] = (u8)(now >> 24); r[1] = (u8)(now >> 16); r[2] = (u8)(now >> 8); r[3] = (u8)now;
    r[4] = (u8)(unix_now >> 24); r[5] = (u8)(unix_now >> 16); r[6] = (u8)(unix_now >> 8); r[7] = (u8)unix_now;
    br_hmac_drbg_update(&s->rng, r, 8);

    s->is_outgoing = is_outgoing != 0;
    memcpy(s->K, key256, 256);
    /* V1 framing: same KDF offsets as the 2.7.7 SIGNALING channel (spec 2.1, confirmed sec. 11) */
    s->x_send = 128 + (s->is_outgoing ? 0 : 8);
    s->x_recv = 128 + (s->is_outgoing ? 8 : 0);

    s->r_ip = conns[sel].ip; s->r_port = conns[sel].port;
    memcpy(s->tag16, conns[sel].peer_tag, 16);
    s->rank = c277_refl_rank(ids, n, nsel);
    br_hmac_drbg_generate(&s->rng, r, 64);
    s->own_rt = ((u32)r[44] << 24) | ((u32)r[45] << 16) | ((u32)r[46] << 8) | r[47];
    if (s->own_rt == 0) s->own_rt = 1;
    c277_ice_init(&s->ice, s->is_outgoing, r);                 /* uses r[0..44) */
    c277_ice_set_local(&s->ice, s->rank, s->own_rt, s->r_port, s->r_ip, s->r_port);
    s->last_ice = -1;
    memcpy(s->ufrag, s->ice.lufrag, 4); s->ufrag[4] = 0;
    memcpy(s->pwd, s->ice.lpwd, 24); s->pwd[24] = 0;
    c277_rtp_tx_init(&s->rtp, s->is_outgoing, r + 48);
    s->our_ssrc = ((u32)r[54] << 24) | ((u32)r[55] << 16) | ((u32)r[56] << 8) | r[57];
    if (s->our_ssrc == 0) s->our_ssrc = 0x10000001UL;
    s->rtp.ssrc = s->our_ssrc;
    s->our_xid = (((u32)r[58] << 24) | ((u32)r[59] << 16) | ((u32)r[60] << 8) | r[61]) & 0x7FFFFFFFUL;
    if (s->our_xid == 0) s->our_xid = 1;
    c277_jb_init(&s->jb);
    s->peer_pt = -1;
    s->dtls_last = -1;

    br_hmac_drbg_generate(&s->rng, seed, 32);
    br_hmac_drbg_generate(&s->rng, s->dtls_seed, 32);
    e = c7_cert_make(&s->cert, seed, 32, unix_now);
    memset(seed, 0, sizeof seed);
    memset(r, 0, sizeof r);
    lgt(s, now);
    lg(s, "init out="); lgd(s, (u32)s->is_outgoing);
    lg(s, " conns="); lgd(s, nconns); lg(s, " reflector rank="); lgd(s, s->rank);
    lg(s, " x_send="); lgd(s, s->x_send); lg(s, " x_recv="); lgd(s, s->x_recv);
    lg(s, " ssrc="); lgd(s, s->our_ssrc); lg(s, " cert="); lgi(s, e);
    lg(s, " fp="); lgn(s, s->cert.fingerprint, 11); lg(s, "...\n");
    if (e != 0) return C7_SESS_ERR_CERT;
    if (s->is_outgoing) { s->setup_due = 1; s->offer_due = 1; }
    s->cands_due = 1;          /* sent once the reflector answered */
    s->ok = 1;
    return C7_SESS_OK;
}

/* ---------------------------------------------------------------- signalling out */

/* seal one JSON message into an output item: msgKey16 | AES-CTR(seq BE | json) */
static int send_json(c7_session *s, const char *js, u32 n, u32 now, const char *what)
{
    c277_out_item *it;
    u8 *b;
    if (n + 4 + 16 > C277_OUT_MAX) { lgt(s, now); lg(s, "signal TOO BIG "); lg(s, what); lg_ch(s, '\n'); return 0; }
    it = push(s, C277_OUT_SIGNAL);
    if (!it) return -1;
    b = it->data + 16;
    s->sig_ctr++;
    b[0] = (u8)(s->sig_ctr >> 24); b[1] = (u8)(s->sig_ctr >> 16); b[2] = (u8)(s->sig_ctr >> 8); b[3] = (u8)s->sig_ctr;
    memcpy(b + 4, js, n);
    c277_seal(s->K, s->x_send, b, n + 4);
    it->len = n + 4 + 16;
    s->sig_tx++;
    lgt(s, now); lg(s, "signal out seq="); lgd(s, s->sig_ctr); lg(s, " "); lg(s, what);
    lg(s, " "); lgd(s, n); lg(s, " B: "); lgn(s, js, n > 400 ? 400 : n); lg_ch(s, '\n');
    return 0;
}

static void send_due(c7_session *s, u32 now)
{
    int n;
    /* InitialSetup: caller at once, callee after the peer's (spec 1.2) */
    if (s->setup_due && !s->setup_sent && have_room(s, 1)) {
        /* "active": the peer becomes the DTLS server, we are always the client (spec 2.2).
         * renomination: mirror the peer when we know it (callee), else false (spec 2.2). */
        int ren = s->peer_setup ? s->peer.renomination : 0;
        n = c7_build_initial_setup(s->js, C7_JS_MAX, s->ufrag, s->pwd, ren, s->cert.fingerprint, "active");
        if (n > 0 && send_json(s, s->js, (u32)n, now, "InitialSetup") == 0) { s->setup_sent = 1; s->setup_due = 0; }
    }
    if (!s->setup_sent) return;   /* nothing else before our InitialSetup */
    /* callee: answer the caller's offer first, then our own offer (caller-wins race rule) */
    if (s->answer_due && have_room(s, 1)) {
        if (send_json(s, s->answer_js, s->answer_len, now, "NegotiateChannels(answer)") == 0) {
            s->answer_due = 0; s->answers_sent++;
        }
    }
    if (s->offer_due && !s->answer_due && have_room(s, 1)) {
        n = c7_build_offer(s->js, C7_JS_MAX, s->our_xid, s->our_ssrc);
        if (n > 0 && send_json(s, s->js, (u32)n, now, "NegotiateChannels(offer)") == 0) {
            s->offer_due = 0; s->offer_pending = 1; s->offer_sent++;
        }
    }
    if (s->cands_due && !s->cands_sent && s->refl_ready && have_room(s, 1)) {
        char line[256];
        n = c277_sdp_cand_build(line, sizeof line - 1, (s->own_rt % 1000000UL) + 1, 41878272UL,
                                s->rank, s->own_rt, s->r_port, s->ufrag);
        if (n > 0) {
            line[n] = 0;
            n = c7_build_candidates(s->js, C7_JS_MAX, line);
            if (n > 0 && send_json(s, s->js, (u32)n, now, "Candidates") == 0) { s->cands_sent = 1; s->cands_due = 0; }
        }
    }
}

/* ---------------------------------------------------------------- signalling in */

static int win_check_add(c7_session *s, u32 c)
{
    u32 d;
    if (!s->win_have) { s->win_have = 1; s->win_largest = c; s->win_lo = 1; s->win_hi = 0; return 0; }
    if (c > s->win_largest) {
        d = c - s->win_largest;
        if (d >= 64) { s->win_lo = 0; s->win_hi = 0; }
        else if (d >= 32) { s->win_hi = s->win_lo << (d - 32); s->win_lo = 0; }
        else { s->win_hi = (s->win_hi << d) | (s->win_lo >> (32 - d)); s->win_lo <<= d; }
        s->win_lo |= 1; s->win_largest = c;
        return 0;
    }
    d = s->win_largest - c;
    if (d >= 64) return -1;
    if ((d < 32 ? (s->win_lo >> d) : (s->win_hi >> (d - 32))) & 1) return -1;
    if (d < 32) s->win_lo |= 1UL << d; else s->win_hi |= 1UL << (d - 32);
    return 0;
}

static int str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void on_initial_setup(c7_session *s, u32 now)
{
    c7_initial_setup is;
    if (c7_parse_initial_setup(&s->doc, &is) < 0) { lgt(s, now); lg(s, "InitialSetup PARSE FAILED\n"); return; }
    lgt(s, now);
    lg(s, "peer InitialSetup ufrag_len="); lgd(s, (u32)strlen(is.ufrag)); lg(s, " pwd_len="); lgd(s, (u32)strlen(is.pwd));
    lg(s, " renomination="); lgd(s, (u32)is.renomination); lg(s, " hash="); lg(s, is.hash);
    lg(s, " setup="); lg(s, is.setup); lg(s, " fp="); lgn(s, is.fingerprint, 11); lg(s, "...");
    if (s->peer_setup) { lg(s, " (repeat: ignored)\n"); return; }
    lg_ch(s, '\n');
    if (strlen(is.ufrag) < 4 || strlen(is.pwd) < 22 || strlen(is.ufrag) > C277_ICE_RMAX || strlen(is.pwd) > C277_ICE_RMAX) {
        lgt(s, now); lg(s, "peer ICE credentials unusable\n");
        return;
    }
    if (!str_eq(is.hash, "sha-256")) { lgt(s, now); lg(s, "peer fingerprint hash is not sha-256: DTLS will fail\n"); }
    s->peer = is;
    s->peer_setup = 1;
    memcpy(s->ice.rufrag, is.ufrag, strlen(is.ufrag)); s->ice.rufrag_len = (u32)strlen(is.ufrag);
    memcpy(s->ice.rpwd, is.pwd, strlen(is.pwd)); s->ice.rpwd_len = (u32)strlen(is.pwd);
    s->ice.have_creds = 1;
    if (!s->is_outgoing) s->setup_due = 1;
}

static void on_candidates(c7_session *s, u32 now)
{
    int n = c7_parse_candidates(&s->doc, s->lines, 4), i;
    c277_sdp_cand sd;
    for (i = 0; i < n; i++) {
        int ok = c277_sdp_cand_parse(s->lines[i], (u32)strlen(s->lines[i]), &sd) == 0;
        lgt(s, now); lg(s, "peer candidate ");
        if (!ok) { lg(s, "(not a reflector relay line, ignored)\n"); continue; }
        lg(s, "reflector id="); lgd(s, sd.id); lg(s, " port="); lgd(s, sd.port);
        if (sd.id != s->ice.l_id || sd.port != s->ice.l_port || sd.tag == 0) {
            lg(s, " (other reflector: ours is id "); lgd(s, s->ice.l_id); lg(s, ", ignored)\n");
            continue;
        }
        lg(s, " MATCHES our reflector\n");
        if (!s->ice.have_rtag) { s->ice.have_rtag = 1; s->ice.r_tag = sd.tag; }
        s->peer_cands++;
    }
    if (n < 0) { lgt(s, now); lg(s, "Candidates PARSE FAILED\n"); }
}

static void on_negotiate(c7_session *s, const char *js, u32 now)
{
    c7_negotiate ng;
    int i, n_ans = 0, len;
    if (c7_parse_negotiate(&s->doc, &ng) < 0) { lgt(s, now); lg(s, "NegotiateChannels PARSE FAILED\n"); return; }
    lgt(s, now);
    lg(s, "peer NegotiateChannels exchangeId="); lgd(s, ng.exchange_id); lg(s, " contents="); lgi(s, ng.n);
    for (i = 0; i < ng.n; i++) {
        lg(s, i ? "; " : " ["); lg(s, ng.c[i].is_audio ? "audio" : "video");
        lg(s, " ssrc="); lgd(s, ng.c[i].ssrc); lg(s, " pts="); lgi(s, ng.c[i].n_pt);
        lg(s, " opus="); lgi(s, ng.c[i].opus_pt);
        if (ng.c[i].opus_pt >= 0) { lg_ch(s, '/'); lgd(s, ng.c[i].opus_rate); lg_ch(s, '/'); lgd(s, ng.c[i].opus_channels); }
        lg(s, " ext="); lgi(s, ng.c[i].n_ext); lg(s, " fb="); lgi(s, ng.c[i].n_fb);
    }
    lg(s, ng.n ? "]\n" : "\n");
    if (s->offer_pending && ng.exchange_id == s->our_xid) {
        /* the answer to our offer: the peer now has a receive stream for our SSRC */
        s->offer_pending = 0; s->offer_answered = 1;
        lgt(s, now); lg(s, "our offer answered: ");
        for (i = 0; i < ng.n; i++) if (ng.c[i].ssrc == s->our_ssrc) break;
        if (i < ng.n) { lg(s, "our ssrc accepted, opus pt="); lgi(s, ng.c[i].opus_pt); lg_ch(s, '\n'); }
        else lg(s, "OUR SSRC MISSING (peer will not play our audio)\n");
        return;
    }
    /* an offer from the peer */
    if (s->offer_pending) {
        if (s->is_outgoing) {
            lgt(s, now); lg(s, "offers crossed: we are the caller, ignoring the peer's (it answers ours)\n");
            return;
        }
        lgt(s, now); lg(s, "offers crossed: we are the callee, dropping ours, re-offering after the answer\n");
        s->offer_pending = 0;
        s->our_xid = (s->our_xid + 1) & 0x7FFFFFFFUL;
        s->offer_due = 1;
    }
    for (i = 0; i < ng.n; i++) {
        if (ng.c[i].is_audio && ng.c[i].opus_pt >= 0) {
            if (s->peer_pt >= 0 && (s->peer_pt != ng.c[i].opus_pt || s->peer_ssrc != ng.c[i].ssrc)) {
                lgt(s, now); lg(s, "peer audio changed pt/ssrc\n");
            }
            s->peer_pt = ng.c[i].opus_pt;
            s->peer_ssrc = ng.c[i].ssrc;
            break;
        }
    }
    len = c7_build_answer(s->answer_js, C7_JS_MAX, &ng, js, &n_ans);
    if (len < 0) { lgt(s, now); lg(s, "answer TOO BIG\n"); return; }
    s->answer_len = (u32)len;
    s->answer_due = 1;
    lgt(s, now); lg(s, "answering with "); lgi(s, n_ans); lg(s, " audio content(s)");
    if (!n_ans) lg(s, " (NO OPUS AUDIO IN THE OFFER)");
    lg_ch(s, '\n');
    /* callee: our own offer goes out after the answer (spec 2.2 race rule) */
    if (!s->offer_answered && !s->offer_pending && !s->is_outgoing) s->offer_due = 1;
}

int c7_session_on_signaling(c7_session *s, const u8 *d, u32 n, u32 now)
{
    u32 seq, jl;
    const char *js;
    int t, r;
    if (!s->ok) return C7_SIG_SHORT;
    s->sig_rx++;
    if (n < 21 || n - 16 > C7_SIG_MAX) {
        s->sig_bad++; lgt(s, now); lg(s, "signal in: bad size "); lgd(s, n); lg_ch(s, '\n');
        return C7_SIG_SHORT;
    }
    if (c277_open(s->K, s->x_recv, d, d + 16, n - 16, s->sig) != 0) {
        s->sig_bad++; lgt(s, now); lg(s, "signal in: msgKey MISMATCH (x="); lgd(s, s->x_recv); lg(s, ") len "); lgd(s, n); lg_ch(s, '\n');
        return C7_SIG_MAC;
    }
    seq = ((u32)s->sig[0] << 24) | ((u32)s->sig[1] << 16) | ((u32)s->sig[2] << 8) | s->sig[3];
    if (win_check_add(s, seq & 0x3FFFFFFFUL) < 0) {
        lgt(s, now); lg(s, "signal in: replay seq="); lgd(s, seq); lg_ch(s, '\n');
        return C7_SIG_REPLAY;
    }
    js = (const char *)s->sig + 4;
    jl = n - 16 - 4;
    if (jl >= 2 && (u8)js[0] == 0x1F && (u8)js[1] == 0x8B) {
        s->n_gzip++; s->sig_bad++;
        lgt(s, now); lg(s, "signal in: GZIP payload (V3 framing?) unsupported, seq="); lgd(s, seq); lg_ch(s, '\n');
        return C7_SIG_GZIP;
    }
    lgt(s, now); lg(s, "signal in seq="); lgd(s, seq); lg(s, " "); lgd(s, jl); lg(s, " B: ");
    lgn(s, js, jl > 600 ? 600 : jl); lg_ch(s, '\n');
    r = c7j_parse(&s->doc, js, jl);
    if (r != 0) {
        s->sig_bad++; lgt(s, now); lg(s, "signal in: JSON parse error "); lgi(s, r); lg_ch(s, '\n');
        return C7_SIG_JSON;
    }
    t = c7_msg_type(&s->doc);
    if (t == C7_MSG_INITIALSETUP) on_initial_setup(s, now);
    else if (t == C7_MSG_CANDIDATES) on_candidates(s, now);
    else if (t == C7_MSG_NEGOTIATE) on_negotiate(s, js, now);
    else if (t == C7_MSG_MEDIASTATE) { lgt(s, now); lg(s, "peer MediaState (ignored)\n"); }
    else { lgt(s, now); lg(s, "unknown @type (ignored)\n"); }
    send_due(s, now);
    return C7_SIG_OK;
}

/* ---------------------------------------------------------------- DTLS */

static void on_app(void *user, const c7_u8 *data, c7_u32 len)
{
    c7_session *s = (c7_session *)user;
    (void)data;
    s->dtls_app_rx += len;      /* SCTP from the peer: not implemented (spec 3.4) */
}

/* one-line summary of the records in a DTLS datagram: type/epoch/len and handshake types */
static void log_dtls(c7_session *s, const char *dir, const u8 *p, u32 n, u32 now)
{
    u32 off = 0, k = 0;
    lgt(s, now); lg(s, "dtls "); lg(s, dir); lg_ch(s, ' '); lgd(s, n); lg(s, " B:");
    while (off + 13 <= n && k < 6) {
        u32 type = p[off], ep = ((u32)p[off + 3] << 8) | p[off + 4];
        u32 rl = ((u32)p[off + 11] << 8) | p[off + 12];
        lg_ch(s, ' ');
        if (type == 22) lg(s, "hs"); else if (type == 20) lg(s, "ccs"); else if (type == 21) lg(s, "alert");
        else if (type == 23) lg(s, "app"); else { lg(s, "t"); lgd(s, type); }
        lg(s, "/e"); lgd(s, ep);
        if (type == 22 && ep == 0 && off + 13 + 12 <= n) {
            u32 fo = ((u32)p[off + 19] << 16) | ((u32)p[off + 20] << 8) | p[off + 21];
            lg(s, "/m"); lgd(s, p[off + 13]);
            if (fo) { lg(s, "@"); lgd(s, fo); }
        }
        if (type == 21 && ep == 0 && off + 15 <= n) { lg(s, "/"); lgd(s, p[off + 13]); lg_ch(s, '.'); lgd(s, p[off + 14]); }
        lg_ch(s, ':'); lgd(s, rl);
        off += 13 + rl;
        k++;
    }
    if (off < n && k == 6) lg(s, " ...");
    lg_ch(s, '\n');
}

static void dtls_pump(c7_session *s, u32 now)
{
    int n;
    while (have_room(s, 1)) {
        n = c7_dtls_pop(&s->dtls, s->tmp, C277_OUT_MAX);
        if (n <= 0) break;
        log_dtls(s, "out", s->tmp, (u32)n, now);
        if (push_wrapped(s, s->tmp, (u32)n) < 0) { lgt(s, now); lg(s, "dtls out: no path (dropped)\n"); break; }
        s->dtls_tx++;
    }
}

static void dtls_state(c7_session *s, u32 now)
{
    int st = s->dtls.state;
    if (st == s->dtls_last) return;
    lgt(s, now); lg(s, "dtls state "); lg(s, s->dtls_last < 0 ? "-" : c7_dtls_statename(s->dtls_last));
    lg(s, " -> "); lg(s, c7_dtls_statename(st));
    lg(s, " ("); lgd(s, now - s->dtls_t0); lg(s, " ms since ClientHello, rtx "); lgd(s, s->dtls.n_rtx);
    lg(s, " drops "); lgd(s, s->dtls.n_drop); lg(s, ")\n");
    if (st >= C7_ST_WAIT_CERT && s->dtls_last < C7_ST_WAIT_CERT) {
        lgt(s, now); lg(s, "dtls ServerHello: suite "); lgx(s, s->dtls.suite, 4); lg(s, " group "); lgx(s, s->dtls.group, 4);
        lg(s, " srtp "); lgx(s, s->dtls.srtp_profile, 4); lg(s, " ems "); lgd(s, (u32)s->dtls.ems); lg_ch(s, '\n');
    }
    s->dtls_last = st;
    if (st == C7_ST_DONE && !s->srtp) {
        u8 km[60];
        if (c7_dtls_export_srtp(&s->dtls, km) == 0) {
            c7_srtp_init_dtls(&s->srtp_tx, &s->srtp_rx, km);
            s->srtp = 1;
            s->dtls_ms = now - s->dtls_t0;
            if (s->dtls_ms == 0) s->dtls_ms = 1;
            lgt(s, now); lg(s, "DTLS DONE in "); lgd(s, s->dtls_ms); lg(s, " ms: SRTP AES_CM_128_HMAC_SHA1_80 keys ready (we send with the client key)\n");
        } else {
            lgt(s, now); lg(s, "DTLS DONE but key export FAILED\n");
        }
        memset(km, 0, sizeof km);
    }
    if (st == C7_ST_FAILED) {
        lgt(s, now); lg(s, "DTLS FAILED: "); lg(s, c7_dtls_strerror(s->dtls.error));
        lg(s, " (error "); lgi(s, s->dtls.error); lg(s, ") alert_rx ");
        if (s->dtls.alert_rx >= 0) { lgd(s, (u32)s->dtls.alert_rx >> 8); lg_ch(s, '.'); lgd(s, (u32)s->dtls.alert_rx & 255); }
        else lg(s, "none");
        lg(s, " alert_tx ");
        if (s->dtls.alert_tx >= 0) lgi(s, s->dtls.alert_tx); else lg(s, "none");
        lg_ch(s, '\n');
    }
    if (st == C7_ST_CLOSED) { lgt(s, now); lg(s, "DTLS CLOSED (close_notify)\n"); }
}

static void dtls_maybe_start(c7_session *s, u32 now)
{
    if (s->dtls_on || !s->peer_setup || c277_ice_state(&s->ice) != C277_ICE_CONNECTED) return;
    if (c7_dtls_init(&s->dtls, &s->cert, s->peer.fingerprint, s->dtls_seed, 32, on_app, s) != 0) {
        lgt(s, now); lg(s, "dtls init FAILED (peer fingerprint unusable)\n");
        s->dtls_on = 1;      /* do not retry every tick */
        s->dtls.state = C7_ST_FAILED;
        s->dtls.error = C7_E_PARAM;
        s->dtls.alert_rx = -1; s->dtls.alert_tx = -1;
        dtls_state(s, now);
        return;
    }
    memset(s->dtls_seed, 0, sizeof s->dtls_seed);
    s->dtls_on = 1;
    s->dtls_t0 = now;
    lgt(s, now); lg(s, "ICE connected: starting DTLS client (setup active)\n");
    c7_dtls_start(&s->dtls, now);
    dtls_state(s, now);
    dtls_pump(s, now);
}

/* ---------------------------------------------------------------- receive */

static void on_srtp(c7_session *s, const u8 *p, u32 n, u32 now)
{
    c277_rtp_hdr h;
    int r;
    if (n > C277_OUT_MAX) { s->srtp_other++; return; }
    if (n >= 2 && p[1] >= 192 && p[1] <= 223) { s->rtcp_drop++; c277_ice_activity(&s->ice, now); return; }
    if (!s->srtp) { s->srtp_other++; return; }
    memcpy(s->pkt, p, n);
    r = c7_srtp_unprotect(&s->srtp_rx, s->pkt, n);
    if (r < 0) {
        if (r == C7_SRTP_E_AUTH) {
            s->auth_fail++;
            if (s->auth_fail <= 3 || (s->auth_fail & 255) == 0) {
                lgt(s, now); lg(s, "SRTP auth FAILED (#"); lgd(s, s->auth_fail); lg(s, ") len "); lgd(s, n); lg(s, " pt "); lgd(s, p[1] & 127);
                lg(s, " seq "); lgd(s, ((u32)p[2] << 8) | p[3]); lg_ch(s, '\n');
            }
        } else if (r == C7_SRTP_E_REPLAY) s->replay++;
        else s->srtp_other++;
        return;
    }
    c277_ice_activity(&s->ice, now);
    if (c277_rtp_parse(s->pkt, (u32)r, &h) < 0 || h.plen == 0) { s->srtp_other++; return; }
    if (!s->logged_rtp_in) {
        s->logged_rtp_in = 1;
        lgt(s, now); lg(s, "SRTP first packet IN: pt "); lgi(s, h.pt); lg(s, " ssrc "); lgd(s, h.ssrc);
        lg(s, " seq "); lgd(s, h.seq); lg(s, " payload "); lgd(s, h.plen); lg(s, " B, toc ");
        lgx(s, h.payload[0], 2); lg(s, " ("); lgd(s, c277_opus_samples48k(h.payload, h.plen)); lg(s, " samples@48k)\n");
    }
    if (h.pt != (s->peer_pt >= 0 ? s->peer_pt : C7_OPUS_PT)) {
        s->srtp_other++;
        if (!s->logged_pt) { s->logged_pt = 1; lgt(s, now); lg(s, "RTP with unexpected pt "); lgi(s, h.pt); lg(s, " dropped\n"); }
        return;
    }
    if (s->peer_ssrc && h.ssrc != s->peer_ssrc && !s->logged_ssrc) {
        s->logged_ssrc = 1; lgt(s, now); lg(s, "RTP ssrc differs from the offer (played anyway)\n");
    }
    s->rtp_rx++;
    s->audio_seen = 1;
    s->last_audio_rx = now;
    c277_jb_put(&s->jb, h.seq, h.ts, h.payload, h.plen);
}

void c7_session_on_udp(c7_session *s, u32 ip, u32 port, const u8 *d, u32 n, u32 now)
{
    c277_refl_rx rx;
    const u8 *p;
    u32 pl, peer;
    int r;
    if (!s->ok || ip != s->r_ip || port != s->r_port) return;
    c277_refl_parse(d, n, s->tag16, &rx);
    if (rx.kind == C277_REFL_NONE) return;
    if (!s->refl_ready) { s->refl_ready = 1; lgt(s, now); lg(s, "reflector answered HELLO\n"); send_due(s, now); }
    if (rx.kind != C277_REFL_DATA) return;
    p = rx.payload; pl = rx.payload_len;
    if (pl == 0) return;
    /* RFC 7983 demux */
    if (p[0] <= 3) {
        if (!c277_stun_is_stun(p, pl)) { s->other_drop++; return; }
        s->stun_rx++;
        r = c277_ice_rx(&s->ice, now, p, pl, rx.sender_tag, s->tmp, C277_OUT_MAX);
        if (r > 0 && have_room(s, 1)) {
            if (!c277_ice_peer_tag(&s->ice, &peer)) { /* answer to the sender's tag */
                c277_out_item *it = push(s, C277_OUT_UDP);
                int w;
                if (it) {
                    w = c277_refl_wrap(s->tag16, rx.sender_tag, s->own_rt, s->tmp, (u32)r, it->data, C277_OUT_MAX);
                    if (w < 0) s->out.n--; else { it->len = (u32)w; it->ip = s->r_ip; it->port = s->r_port; }
                }
            } else push_wrapped(s, s->tmp, (u32)r);
        }
    } else if (p[0] >= 20 && p[0] <= 63) {
        s->dtls_rx++;
        log_dtls(s, "in", p, pl, now);
        if (!s->dtls_on) {
            s->dtls_early++;
            lgt(s, now); lg(s, "dtls in before our ClientHello (dropped)\n");
            return;
        }
        c7_dtls_input(&s->dtls, p, pl, now);
        c277_ice_activity(&s->ice, now);
        dtls_state(s, now);
        dtls_pump(s, now);
    } else if (p[0] >= 128 && p[0] <= 191) {
        on_srtp(s, p, pl, now);
    } else {
        s->other_drop++;
    }
    dtls_maybe_start(s, now);
}

/* ---------------------------------------------------------------- timers */

int c7_session_tick(c7_session *s, u32 now)
{
    c277_out_item *it;
    int n, st;
    if (!s->ok) return 0;
    if (have_room(s, 1) && (!s->hello_started || LATER(now, s->next_hello))) {
        n = c277_refl_build_hello(s->tag16, s->own_rt, s->tmp, C277_OUT_MAX);
        if (n > 0 && (it = push(s, C277_OUT_UDP)) != 0) {
            memcpy(it->data, s->tmp, (u32)n);
            it->len = (u32)n; it->ip = s->r_ip; it->port = s->r_port;
            if (!s->hello_started) { lgt(s, now); lg(s, "reflector HELLO sent\n"); }
            s->hello_started = 1;
            s->next_hello = now + (s->refl_ready ? 10000UL : 500UL);
        }
    }
    send_due(s, now);
    if (s->refl_ready && have_room(s, 1)) {
        n = c277_ice_tick(&s->ice, now, s->tmp, C277_OUT_MAX);
        if (n > 0) push_wrapped(s, s->tmp, (u32)n);
    }
    st = c277_ice_state(&s->ice);
    if (st != s->last_ice) {
        lgt(s, now); lg(s, "ice ");
        lgi(s, s->last_ice); lg(s, " -> "); lgi(s, st);
        lg(s, st == C277_ICE_CHECKING ? " (checking)" : st == C277_ICE_CONNECTED ? " (connected)" :
              st == C277_ICE_FAILED ? " (failed: no valid STUN for a while)" : " (idle)");
        lg(s, " creds="); lgd(s, (u32)s->ice.have_creds); lg(s, " peer_tag="); lgd(s, (u32)s->ice.have_rtag);
        lg(s, " nominated="); lgd(s, (u32)s->ice.nominated); lg(s, " stun_rx="); lgd(s, s->stun_rx); lg_ch(s, '\n');
        s->last_ice = st;
    }
    dtls_maybe_start(s, now);
    if (s->dtls_on && s->dtls.state < C7_ST_FAILED) {
        u32 to = c7_dtls_timeout(&s->dtls, now);
        if (to == 0) {
            c7_dtls_tick(&s->dtls, now);
            dtls_state(s, now);
        }
        dtls_pump(s, now);
    }
    return s->out.n;
}

/* ---------------------------------------------------------------- media */

int c7_session_send_opus(c7_session *s, const u8 *opus, u32 n, u32 now)
{
    int r;
    u32 peer;
    if (!s->ok || !s->srtp || !c277_ice_peer_tag(&s->ice, &peer) || !have_room(s, 1)) return C7_SESS_ERR_BUSY;
    if (n == 0 || n > 1200) return C7_SESS_ERR_BIG;
    r = c277_rtp_tx_build(&s->rtp, opus, n, s->pkt, C277_OUT_MAX - 16);
    if (r < 0) return C7_SESS_ERR_BIG;
    r = c7_srtp_protect(&s->srtp_tx, s->pkt, (u32)r, C277_OUT_MAX - 16);
    if (r < 0) return C7_SESS_ERR_BIG;
    if (push_wrapped(s, s->pkt, (u32)r) < 0) return C7_SESS_ERR_BUSY;
    s->rtp_tx++;
    if (!s->logged_rtp_out) {
        s->logged_rtp_out = 1;
        lgt(s, now); lg(s, "SRTP first packet OUT: pt 111 ssrc "); lgd(s, s->our_ssrc); lg(s, " opus "); lgd(s, n);
        lg(s, " B, offer answered "); lgd(s, (u32)s->offer_answered); lg_ch(s, '\n');
    }
    return C7_SESS_OK;
}

int c7_session_poll_opus(c7_session *s, u8 *out, u32 cap, u32 *len)
{
    *len = 0;
    return c277_jb_get(&s->jb, out, cap, len, 0);
}

void c7_session_stats(const c7_session *s, c7_stats *t)
{
    memset(t, 0, sizeof *t);
    t->ice = c277_ice_state(&s->ice);
    t->refl_ready = s->refl_ready;
    t->dtls = s->dtls_on ? s->dtls.state : -1;
    t->dtls_error = s->dtls_on ? s->dtls.error : 0;
    t->dtls_alert = s->dtls_on ? s->dtls.alert_rx : -1;
    t->dtls_ms = s->dtls_ms;
    t->srtp = s->srtp;
    t->peer_setup = s->peer_setup;
    t->setup_sent = s->setup_sent; t->offer_sent = s->offer_sent; t->offer_answered = s->offer_answered;
    t->answers_sent = s->answers_sent; t->cands_sent = s->cands_sent; t->peer_cands = s->peer_cands;
    t->peer_pt = s->peer_pt; t->peer_ssrc = s->peer_ssrc; t->our_ssrc = s->our_ssrc;
    t->sig_rx = s->sig_rx; t->sig_tx = s->sig_tx; t->sig_bad = s->sig_bad;
    t->rtp_tx = s->rtp_tx; t->rtp_rx = s->rtp_rx;
    t->srtp_auth_fail = s->auth_fail; t->srtp_replay = s->replay; t->srtp_other = s->srtp_other;
    t->rtcp_drop = s->rtcp_drop; t->other_drop = s->other_drop;
    t->dtls_rx = s->dtls_rx; t->dtls_tx = s->dtls_tx; t->dtls_app_rx = s->dtls_app_rx;
    t->stun_rx = s->stun_rx;
}

int c7_session_connected(const c7_session *s)
{
    return s->ok && s->srtp && c277_ice_state(&s->ice) == C277_ICE_CONNECTED;
}

int c7_session_media_flowing(const c7_session *s, u32 now)
{
    return s->audio_seen && (u32)(now - s->last_audio_rx) < 2000UL;
}
