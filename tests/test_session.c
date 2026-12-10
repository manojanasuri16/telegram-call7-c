/*
 * test_session.c - c7_session end to end on the PC, against a simulated Telegram 7.0.0 peer:
 *   - signalling: V1 framing (msgKey | AES-CTR(seq | JSON), x = 128 / 136), JSON shaped like the
 *     captured Telegram Desktop 7.2.9 messages (CALL-V7-SPEC.md, RetroTele docs/ sec. 11), message order per
 *     role (the callee waits for the caller's InitialSetup), offer/answer both ways;
 *   - a reflector (HELLO/READY, data framing) and the peer's ICE agent (a second c277_ice);
 *   - DTLS: OpenSSL as the DTLS server (webrtc's cipher string, use_srtp, client certificate
 *     required, fingerprint checked against our InitialSetup) over an in-memory datagram pair;
 *   - SRTP: libsrtp2 on the peer side; Opus-like RTP both ways through c7_session.
 * Runs both call directions. Exit 0 = pass. Writes our JSON to build/pc/v7_json.txt.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <srtp2/srtp.h>
#include "../c7_session.h"
#include "../c7_json.h"

static int fails;
#define CHECK(c, what) do { if (!(c)) { printf("    FAIL %s (line %d)\n", what, __LINE__); fails++; } } while (0)

#define REFL_IP   0x0A000001UL
#define REFL_PORT 596
static FILE *jsonf;
static int drop_dtls;     /* drop this many of our first DTLS datagrams (retransmit test) */

typedef struct {
    int out;                        /* the peer is the caller */
    u8 K[256];
    u32 x_send, x_recv, ctr;
    u32 peer_rt, our_rt;            /* reflector random tags */
    u8 tag16[16];
    c277_ice ice;
    int got_setup, setup_sent, offer_sent, offer_answered, answered;
    u32 our_ssrc;
    /* DTLS server */
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *b_net;
    char fp[100];
    int hs_done;
    unsigned char km[60];
    srtp_t s_tx, s_rx;
    u32 rtp_ok, rtp_bad;
    unsigned seq;
    u32 ts;
    int peer_fp_ok;
    char our_fp[100];
    /* our side */
    c7_session *s;
    u32 now;
    u32 opus_rx, opus_lost;
} peer_t;

static int accept_any(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }

static void make_server(peer_t *p)
{
    EVP_PKEY *pk = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    X509_NAME *nm;
    unsigned char md[32];
    unsigned int mdl, i;
    BIO *b_ssl;
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 7);
    X509_gmtime_adj(X509_getm_notBefore(x), -86400);
    X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 30);
    X509_set_pubkey(x, pk);
    nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"WebRTC", -1, -1, 0);
    X509_set_issuer_name(x, nm);
    X509_sign(x, pk, EVP_sha256());
    X509_digest(x, EVP_sha256(), md, &mdl);
    for (i = 0; i < mdl; i++) sprintf(p->fp + 3 * i, "%02X%s", md[i], i + 1 < mdl ? ":" : "");

    p->ctx = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_set_min_proto_version(p->ctx, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(p->ctx, DTLS1_2_VERSION);
    SSL_CTX_use_certificate(p->ctx, x);
    SSL_CTX_use_PrivateKey(p->ctx, pk);
    SSL_CTX_set_cipher_list(p->ctx, "DEFAULT:!NULL:!aNULL:!SHA256:!SHA384:!aECDH:!AESGCM+AES256:!aPSK:!3DES");
    SSL_CTX_set_tlsext_use_srtp(p->ctx, "SRTP_AES128_CM_SHA1_80:SRTP_AEAD_AES_128_GCM:SRTP_AEAD_AES_256_GCM");
    SSL_CTX_set_verify(p->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_any);
    SSL_CTX_set_read_ahead(p->ctx, 1);
    p->ssl = SSL_new(p->ctx);
    if (!BIO_new_bio_dgram_pair(&b_ssl, 0, &p->b_net, 0)) { printf("no dgram pair\n"); exit(1); }
    SSL_set_bio(p->ssl, b_ssl, b_ssl);
    SSL_set_options(p->ssl, SSL_OP_NO_QUERY_MTU);
    SSL_set_mtu(p->ssl, 1100);
    DTLS_set_link_mtu(p->ssl, 1100);
    SSL_set_accept_state(p->ssl);
    X509_free(x);
    EVP_PKEY_free(pk);
}

/* peer -> us: a signalling blob */
static void peer_signal(peer_t *p, const char *js)
{
    u8 b[4096];
    u32 n = (u32)strlen(js);
    p->ctr++;
    b[16] = (u8)(p->ctr >> 24); b[17] = (u8)(p->ctr >> 16); b[18] = (u8)(p->ctr >> 8); b[19] = (u8)p->ctr;
    memcpy(b + 20, js, n);
    c277_seal(p->K, p->x_send, b + 16, n + 4);
    CHECK(c7_session_on_signaling(p->s, b, n + 20, p->now) == C7_SIG_OK, "our side accepts the peer's signal");
}

/* peer -> us: a payload through the reflector */
static void peer_udp(peer_t *p, const u8 *pl, u32 n)
{
    u8 b[1600];
    int w = c277_refl_wrap(p->tag16, p->our_rt, p->peer_rt, pl, n, b, sizeof b);
    if (w > 0) c7_session_on_udp(p->s, REFL_IP, REFL_PORT, b, (u32)w, p->now);
}

static void peer_send_setup(peer_t *p)
{
    char js[512];
    /* Telegram Desktop 7.2.9 shape (sec. 11): renomination true, actpass (caller) / passive (callee) */
    sprintf(js, "{\"@type\":\"InitialSetup\",\"fingerprints\":[{\"fingerprint\":\"%s\",\"hash\":\"sha-256\","
                "\"setup\":\"%s\"}],\"pwd\":\"%.*s\",\"renomination\":true,\"ufrag\":\"%.*s\"}",
            p->fp, p->out ? "actpass" : "passive", 24, (const char *)p->ice.lpwd, 4, (const char *)p->ice.lufrag);
    peer_signal(p, js);
    p->setup_sent = 1;
}

static void peer_send_offer(peer_t *p)
{
    /* like Desktop: opus 111 with transport-cc/abs-send-time, plus red/CN/telephone-event, a video
     * content too (camera on), and \/ escapes as json11 never writes them (robustness) */
    peer_signal(p, "{\"@type\":\"NegotiateChannels\",\"contents\":[{\"payloadTypes\":[{\"channels\":2,\"clockrate\":48000,"
        "\"feedbackTypes\":[{\"subtype\":\"\",\"type\":\"transport-cc\"}],\"id\":111,\"name\":\"opus\","
        "\"parameters\":{\"minptime\":\"10\",\"useinbandfec\":\"1\"}},{\"channels\":2,\"clockrate\":48000,"
        "\"feedbackTypes\":[],\"id\":63,\"name\":\"red\",\"parameters\":{\"\":\"111/111\"}},{\"channels\":1,"
        "\"clockrate\":8000,\"feedbackTypes\":[],\"id\":126,\"name\":\"telephone-event\",\"parameters\":{}}],"
        "\"rtpExtensions\":[{\"id\":2,\"uri\":\"http:\\/\\/www.webrtc.org\\/experiments\\/rtp-hdrext\\/abs-send-time\"},"
        "{\"id\":3,\"uri\":\"http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\"}],"
        "\"ssrc\":\"2826394123\",\"type\":\"audio\"},{\"payloadTypes\":[{\"channels\":0,\"clockrate\":90000,"
        "\"feedbackTypes\":[{\"subtype\":\"fir\",\"type\":\"ccm\"}],\"id\":100,\"name\":\"VP8\",\"parameters\":{}}],"
        "\"rtpExtensions\":[],\"ssrc\":\"171\",\"ssrcGroups\":[{\"semantics\":\"SIM\",\"ssrcs\":[\"171\",\"172\"]}],"
        "\"type\":\"video\"}],\"exchangeId\":\"3141592653\"}");
    p->offer_sent = 1;
}

static void peer_send_cands(peer_t *p)
{
    char js[700];
    sprintf(js, "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":\"candidate:1 1 udp 41878271 "
                "reflector-%u-%u.reflector %u typ relay raddr 0.0.0.0 rport 0 generation 0 ufrag %.*s "
                "network-id 1 network-cost 10\"}]}", (unsigned)p->ice.l_id, (unsigned)p->peer_rt, REFL_PORT,
            4, (const char *)p->ice.lufrag);
    peer_signal(p, js);
    /* a phoneConnectionWebrtc TURN line: must be ignored */
    peer_signal(p, "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":\"candidate:2 1 udp 41885439 "
                   "91.108.9.1 3478 typ relay raddr 1.2.3.4 rport 5555 generation 0 ufrag abcd network-id 1 network-cost 10\"}]}");
    /* a reflector candidate for another reflector id: ignored */
    sprintf(js, "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":\"candidate:3 1 udp 41878271 "
                "reflector-%u-77.reflector 597 typ relay generation 0 ufrag x network-id 1 network-cost 10\"}]}",
            (unsigned)p->ice.l_id + 1);
    peer_signal(p, js);
}

/* one of our signalling blobs arrived at the peer */
static void peer_on_signal(peer_t *p, const u8 *d, u32 n)
{
    u8 pt[4096];
    c7j_doc doc;
    int t;
    if (c277_open(p->K, p->x_recv, d, d + 16, n - 16, pt) != 0) { CHECK(0, "peer decrypts our signal"); return; }
    pt[n - 16] = 0;
    if (jsonf) fprintf(jsonf, "%s\n", (const char *)pt + 4);
    if (c7j_parse(&doc, (const char *)pt + 4, n - 20) != 0) { CHECK(0, "our JSON parses"); return; }
    t = c7_msg_type(&doc);
    if (t == C7_MSG_INITIALSETUP) {
        c7_initial_setup is;
        CHECK(c7_parse_initial_setup(&doc, &is) == 0, "our InitialSetup parses");
        CHECK(strcmp(is.setup, "active") == 0 && strcmp(is.hash, "sha-256") == 0, "setup active, sha-256");
        CHECK(strlen(is.ufrag) == 4 && strlen(is.pwd) == 24, "ufrag 4 / pwd 24");
        CHECK(!p->got_setup, "one InitialSetup");
        CHECK(is.renomination == (p->out ? 1 : 0), "renomination: mirrors the caller peer, false as caller");
        memcpy(p->ice.rufrag, is.ufrag, 4); p->ice.rufrag_len = 4;
        memcpy(p->ice.rpwd, is.pwd, 24); p->ice.rpwd_len = 24;
        p->ice.have_creds = 1;
        strcpy(p->our_fp, is.fingerprint);
        p->got_setup = 1;
        if (!p->out && !p->setup_sent) peer_send_setup(p);   /* the callee answers our InitialSetup */
    } else if (t == C7_MSG_CANDIDATES) {
        char lines[2][256];
        c277_sdp_cand sd;
        CHECK(c7_parse_candidates(&doc, lines, 2) == 1, "one candidate per message");
        CHECK(c277_sdp_cand_parse(lines[0], (u32)strlen(lines[0]), &sd) == 0, "our candidate is a reflector line");
        CHECK(sd.id == p->ice.l_id && sd.port == REFL_PORT, "candidate id/port");
        CHECK(p->got_setup, "Candidates after our InitialSetup");
        p->ice.have_rtag = 1; p->ice.r_tag = sd.tag;
        p->our_rt = sd.tag;
    } else if (t == C7_MSG_NEGOTIATE) {
        c7_negotiate ng;
        CHECK(c7_parse_negotiate(&doc, &ng) == 0, "our NegotiateChannels parses");
        CHECK(p->got_setup, "NegotiateChannels after InitialSetup");
        if (ng.exchange_id == 3141592653UL) {
            /* our answer to the peer's offer */
            CHECK(ng.n == 1 && ng.c[0].is_audio && ng.c[0].ssrc == 2826394123UL && ng.c[0].opus_pt == 111 &&
                  ng.c[0].n_ext == 0 && ng.c[0].n_fb == 0 && ng.c[0].opus_rate == 48000 && ng.c[0].opus_channels == 2,
                  "answer: peer audio ssrc, opus 111/48000/2, no ext/feedback, no video");
            CHECK(strstr((const char *)pt + 4, "\"parameters\":{\"minptime\":\"10\",\"useinbandfec\":\"1\"}") != 0,
                  "answer keeps the peer's opus parameters");
            p->answered = 1;
        } else {
            /* our offer: the peer answers (recv-only, our ssrc), then sends its own if it has not */
            char js[600];
            CHECK(ng.n == 1 && ng.c[0].is_audio && ng.c[0].opus_pt == 111 && ng.c[0].n_ext == 0, "offer: audio opus 111, no ext");
            CHECK(p->out == 0 || p->answered, "callee offers only after answering the caller");
            p->our_ssrc = ng.c[0].ssrc;
            sprintf(js, "{\"@type\":\"NegotiateChannels\",\"contents\":[{\"payloadTypes\":[{\"channels\":2,\"clockrate\":48000,"
                        "\"feedbackTypes\":[],\"id\":111,\"name\":\"opus\",\"parameters\":{\"minptime\":\"10\",\"useinbandfec\":\"1\"}}],"
                        "\"rtpExtensions\":[],\"ssrc\":\"%u\",\"type\":\"audio\"}],\"exchangeId\":\"%u\"}",
                    (unsigned)ng.c[0].ssrc, (unsigned)ng.exchange_id);
            peer_signal(p, js);
            p->offer_answered = 1;
            if (!p->offer_sent) peer_send_offer(p);
        }
    } else CHECK(0, "known @type");
}

static void peer_dtls_flush(peer_t *p)
{
    u8 b[1600];
    int n;
    while ((n = BIO_read(p->b_net, b, sizeof b)) > 0) peer_udp(p, b, (u32)n);
}

static void peer_dtls_step(peer_t *p)
{
    if (!p->hs_done) {
        int r = SSL_do_handshake(p->ssl);
        if (r == 1) {
            const SRTP_PROTECTION_PROFILE *pr = SSL_get_selected_srtp_profile(p->ssl);
            X509 *pc = SSL_get1_peer_certificate(p->ssl);
            unsigned char md[32];
            unsigned int mdl, i;
            char fp[100];
            srtp_policy_t pol;
            unsigned char key[30];
            p->hs_done = 1;
            CHECK(pr && strcmp(pr->name, "SRTP_AES128_CM_SHA1_80") == 0, "SRTP profile AES128_CM_SHA1_80");
            CHECK(strcmp(SSL_get_cipher_name(p->ssl), "ECDHE-ECDSA-AES128-GCM-SHA256") == 0, "cipher C02B");
            if (pc && X509_digest(pc, EVP_sha256(), md, &mdl)) {
                for (i = 0; i < mdl; i++) sprintf(fp + 3 * i, "%02X%s", md[i], i + 1 < mdl ? ":" : "");
                p->peer_fp_ok = strcmp(fp, p->our_fp) == 0;
            }
            X509_free(pc);
            CHECK(p->peer_fp_ok, "our DTLS certificate matches our signalled fingerprint");
            SSL_export_keying_material(p->ssl, p->km, 60, "EXTRACTOR-dtls_srtp", 19, NULL, 0, 0);
            /* server: sends with server key/salt, receives with client key/salt */
            memset(&pol, 0, sizeof pol);
            srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&pol.rtp);
            srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&pol.rtcp);
            pol.window_size = 128;
            memcpy(key, p->km + 16, 16); memcpy(key + 16, p->km + 46, 14);
            pol.ssrc.type = ssrc_any_outbound; pol.key = key;
            srtp_create(&p->s_tx, &pol);
            memcpy(key, p->km, 16); memcpy(key + 16, p->km + 32, 14);
            pol.ssrc.type = ssrc_any_inbound; pol.key = key;
            srtp_create(&p->s_rx, &pol);
            printf("    peer: DTLS done at t=%u ms (%s)\n", (unsigned)p->now, SSL_get_cipher_name(p->ssl));
        } else {
            int e = SSL_get_error(p->ssl, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                printf("    peer: DTLS error %d\n", e);
                ERR_print_errors_fp(stdout);
                CHECK(0, "peer DTLS handshake");
                p->hs_done = -1;
            }
        }
    } else if (p->hs_done == 1) {
        char b[256];
        SSL_read(p->ssl, b, sizeof b);   /* consumes anything (none expected) */
    }
    peer_dtls_flush(p);
}

/* our datagram reached the reflector */
static void refl_rx(peer_t *p, const c277_out_item *it)
{
    const u8 *d = it->data, *pl;
    u32 n = it->len, len;
    u8 out[1600];
    int r;
    CHECK(it->ip == REFL_IP && it->port == REFL_PORT, "sent to our reflector");
    if (n == 40 && d[16] == 0xFF && d[28] == 0xFE) {          /* HELLO -> READY */
        u8 ready[16];
        memcpy(ready, p->tag16, 12);
        ready[12] = 1; ready[13] = 2; ready[14] = 3; ready[15] = 4;
        c7_session_on_udp(p->s, REFL_IP, REFL_PORT, ready, 16, p->now);
        return;
    }
    if (n < 24) { CHECK(0, "reflector data frame"); return; }
    len = ((u32)d[20] << 24) | ((u32)d[21] << 16) | ((u32)d[22] << 8) | d[23];
    pl = d + 24;
    CHECK(len <= n - 24, "reflector length");
    if (pl[0] <= 3) {
        r = c277_ice_rx(&p->ice, p->now, pl, len, p->our_rt, out, sizeof out);
        if (r > 0) peer_udp(p, out, (u32)r);
    } else if (pl[0] >= 20 && pl[0] <= 63) {
        if (drop_dtls > 0) { drop_dtls--; printf("    (dropped one of our DTLS datagrams at t=%u)\n", (unsigned)p->now); return; }
        BIO_write(p->b_net, pl, (int)len);
        peer_dtls_step(p);
    } else if (pl[0] >= 128 && pl[0] <= 191) {
        u8 b[1600];
        int l = (int)len;
        memcpy(b, pl, len);
        if (p->hs_done == 1 && srtp_unprotect(p->s_rx, b, &l) == srtp_err_status_ok && b[1] == 111 &&
            ((u32)b[8] << 24 | (u32)b[9] << 16 | (u32)b[10] << 8 | b[11]) == p->our_ssrc && l > 12 && b[12] == 0x78)
            p->rtp_ok++;
        else p->rtp_bad++;
    } else CHECK(0, "demux class of our datagram");
}

static int run(int peer_is_caller)
{
    peer_t P, *p = &P;
    c277_sess_conn conn[2];
    u8 rnd[56], icernd[64];
    int i, f0 = fails;
    u32 last_audio = 0, our_audio = 0, connected_at = 0;
    c7_stats st;
    char logbuf[4096];
    FILE *logf;
    char lname[64];

    memset(p, 0, sizeof *p);
    p->out = peer_is_caller;
    for (i = 0; i < 256; i++) p->K[i] = (u8)(i * 7 + 3);
    p->x_send = 128 + (p->out ? 0 : 8);
    p->x_recv = 128 + (p->out ? 8 : 0);
    for (i = 0; i < 16; i++) p->tag16[i] = (u8)(0xA0 + i);
    p->peer_rt = 0x5EED0001UL;
    make_server(p);

    memset(conn, 0, sizeof conn);
    conn[0].id.hi = 0; conn[0].id.lo = 3; conn[0].ip = REFL_IP; conn[0].port = REFL_PORT;
    memcpy(conn[0].peer_tag, p->tag16, 16);
    conn[1].id.hi = 0; conn[1].id.lo = 9; conn[1].ip = 0x0A000002UL; conn[1].port = 3478; conn[1].webrtc = 1;
    for (i = 0; i < 56; i++) rnd[i] = (u8)(i * 31 + peer_is_caller);
    p->s = (c7_session *)calloc(1, c7_session_size());
    CHECK(c7_session_init(p->s, p->K, !peer_is_caller, conn, 2, rnd, 56, 1765000000UL, 1000) == C7_SESS_OK, "init");

    for (i = 0; i < 64; i++) icernd[i] = (u8)(200 - i);
    c277_ice_init(&p->ice, p->out, icernd);
    c277_ice_set_local(&p->ice, 1, p->peer_rt, REFL_PORT, REFL_IP, REFL_PORT);

    sprintf(lname, "build/pc/v7_session_%s.log", peer_is_caller ? "callee" : "caller");
    logf = fopen(lname, "w");
    printf("  we are the %s (peer = simulated Telegram Desktop 7.0.0)\n", peer_is_caller ? "callee" : "caller");
    for (p->now = 1000; p->now < 1000 + 15000; p->now += 10) {
        int k;
        if (p->out && p->now == 1100) {      /* the caller peer starts: InitialSetup + offer, candidates later */
            peer_send_setup(p);
            peer_send_offer(p);
        }
        if (p->now == 1300) peer_send_cands(p);     /* the callee's candidates may precede its InitialSetup */
        c7_session_tick(p->s, p->now);
        for (k = 0; k < c7_session_out_n(p->s); k++) {
            c277_out_item *it = c7_session_out_item(p->s, k);
            if (it->kind == C277_OUT_SIGNAL) peer_on_signal(p, it->data, it->len);
            else refl_rx(p, it);
        }
        c7_session_out_clear(p->s);
        /* the peer's ICE pings (it knows our tag from our candidate) */
        if (p->ice.have_creds && p->ice.have_rtag) {
            u8 b[600];
            int n = c277_ice_tick(&p->ice, p->now, b, sizeof b);
            if (n > 0) peer_udp(p, b, (u32)n);
        }
        if (p->now % 100 == 0) { DTLSv1_handle_timeout(p->ssl); peer_dtls_flush(p); }
        /* media: 60 ms Opus-like packets both ways once SRTP is up */
        if (p->hs_done == 1 && p->now - last_audio >= 60) {
            u8 b[300];
            int l;
            last_audio = p->now;
            b[0] = 0x80; b[1] = 111; b[2] = (u8)(p->seq >> 8); b[3] = (u8)p->seq;
            b[4] = (u8)(p->ts >> 24); b[5] = (u8)(p->ts >> 16); b[6] = (u8)(p->ts >> 8); b[7] = (u8)p->ts;
            b[8] = 0xA8; b[9] = 0x77; b[10] = 0x5A; b[11] = 0x0B;          /* 2826394123 */
            b[12] = 0x78;                                                  /* SILK-free CELT FB 20 ms? any TOC */
            for (l = 13; l < 92; l++) b[l] = (u8)(l + p->seq);
            l = 92;
            p->seq++; p->ts += 2880;
            srtp_protect(p->s_tx, b, &l);
            peer_udp(p, b, (u32)l);
        }
        if (c7_session_connected(p->s)) {
            u8 op[80];
            u32 len;
            int r;
            if (!connected_at) connected_at = p->now;
            if (p->now - our_audio >= 60) {
                our_audio = p->now;
                memset(op, 0x11, sizeof op); op[0] = 0x78;
                c7_session_send_opus(p->s, op, sizeof op, p->now);
            }
            while ((r = c7_session_poll_opus(p->s, op, sizeof op, &len)) != C277_JB_EMPTY) {
                if (r == C277_JB_PACKET) p->opus_rx++; else p->opus_lost++;
            }
            for (k = 0; k < c7_session_out_n(p->s); k++) refl_rx(p, c7_session_out_item(p->s, k));
            c7_session_out_clear(p->s);
        }
        while (c7_session_log_pending(p->s)) {
            u32 n = c7_session_log_take(p->s, logbuf, sizeof logbuf);
            if (logf) fwrite(logbuf, 1, n, logf);
        }
    }
    if (logf) fclose(logf);
    c7_session_stats(p->s, &st);
    printf("    ice %d dtls %d (%u ms) srtp %d offer_answered %d answers %d peer_pt %d | rtp tx %u rx %u, peer got %u ok %u bad | "
           "jb packets %u lost %u | auth_fail %u sig tx %u rx %u bad %u | log %s\n",
           st.ice, st.dtls, (unsigned)st.dtls_ms, st.srtp, st.offer_answered, st.answers_sent, st.peer_pt,
           (unsigned)st.rtp_tx, (unsigned)st.rtp_rx, (unsigned)p->rtp_ok, (unsigned)p->rtp_bad,
           (unsigned)p->opus_rx, (unsigned)p->opus_lost, (unsigned)st.srtp_auth_fail,
           (unsigned)st.sig_tx, (unsigned)st.sig_rx, (unsigned)st.sig_bad, lname);
    CHECK(st.ice == C277_ICE_CONNECTED, "ICE connected");
    CHECK(st.dtls == 6, "DTLS DONE");
    CHECK(p->hs_done == 1, "peer DTLS done");
    CHECK(st.srtp == 1, "SRTP up");
    CHECK(st.offer_answered && p->answered && p->offer_answered, "offer/answer both ways");
    CHECK(st.peer_pt == 111 && st.peer_ssrc == 2826394123UL, "peer audio pt/ssrc from its offer");
    CHECK(st.peer_cands == 1, "exactly one usable peer candidate");
    CHECK(p->rtp_ok > 100 && p->rtp_bad == 0, "the peer decrypts our SRTP");
    CHECK(st.rtp_rx > 100 && st.srtp_auth_fail == 0 && p->opus_rx > 100, "we decrypt and play the peer's SRTP");
    CHECK(st.sig_bad == 0, "no bad signalling");
    CHECK(st.srtp_other == 0 && st.other_drop == 0, "no unexpected packets");
    CHECK(connected_at && connected_at - 1000 < 5000, "connected well inside the peer's 20 s budget");
    srtp_dealloc(p->s_tx); srtp_dealloc(p->s_rx);
    SSL_free(p->ssl); SSL_CTX_free(p->ctx); BIO_free(p->b_net);
    free(p->s);
    return fails == f0;
}

/* captured-format messages (sec. 11) and edge cases for the parser */
static void json_cases(void)
{
    c7j_doc d;
    c7_initial_setup is;
    c7_negotiate ng;
    char lines[4][256];
    const char *a = "{\"@type\":\"InitialSetup\",\"fingerprints\":[{\"fingerprint\":\"8F:2A\",\"hash\":\"sha-256\",\"setup\":\"actpass\"}],"
                    "\"pwd\":\"abc\\/def+ghijklmnopqrstuvw\",\"renomination\":true,\"ufrag\":\"Ab+/\"}";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) == 0 && c7_msg_type(&d) == C7_MSG_INITIALSETUP, "InitialSetup tokenizes");
    CHECK(c7_parse_initial_setup(&d, &is) == 0 && strcmp(is.pwd, "abc/def+ghijklmnopqrstuvw") == 0 &&
          is.renomination == 1 && strcmp(is.setup, "actpass") == 0 && strcmp(is.ufrag, "Ab+/") == 0, "InitialSetup fields + \\/ unescape");
    a = "{\"@type\":\"InitialSetup\",\"pwd\":\"x\",\"ufrag\":\"y\"}";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) == 0 && c7_parse_initial_setup(&d, &is) < 0, "fingerprints required");
    a = "{\"@type\":\"NegotiateChannels\",\"exchangeId\":42,\"contents\":[{\"type\":\"audio\",\"ssrc\":7,"
        "\"payloadTypes\":[{\"id\":109,\"name\":\"OPUS\",\"clockrate\":48000}]}]}";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) == 0 && c7_parse_negotiate(&d, &ng) == 0 && ng.exchange_id == 42 &&
          ng.n == 1 && ng.c[0].ssrc == 7 && ng.c[0].opus_pt == 109 && ng.c[0].opus_channels == 1, "numbers accepted, no channels = 1");
    a = "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":\"a\"},{\"sdpString\":\"b\"}]}";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) == 0 && c7_parse_candidates(&d, lines, 4) == 2 && lines[1][0] == 'b', "candidates");
    a = "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":\"a\"},]}";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) != 0, "trailing comma rejected");
    a = "{\"@type\":\"Media";
    CHECK(c7j_parse(&d, a, (u32)strlen(a)) != 0, "truncated rejected");
    printf("  JSON cases: %s\n", fails ? "FAIL" : "ok");
}

int main(void)
{
    srtp_init();
    jsonf = fopen("build/pc/v7_json.txt", "w");
    json_cases();
    run(0);
    run(1);
    printf("  retransmit: our ClientHello and flight 3 lost once each\n");
    drop_dtls = 1;
    run(1);
    drop_dtls = 2;
    run(0);
    if (jsonf) fclose(jsonf);
    printf(fails ? "SESSION FAIL (%d)\n" : "SESSION PASS\n", fails);
    return fails ? 1 : 0;
}
