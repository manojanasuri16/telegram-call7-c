/*
 * c7_json.h - the JSON signalling of Telegram call library 7.0.0 (CALL-V7-SPEC.md, RetroTele docs/ 2.2;
 * tgcalls v2/Signaling.cpp). A small tokenizer (jsmn style) plus builders and parsers for
 * InitialSetup, Candidates, NegotiateChannels. Keys are emitted sorted, as json11 does.
 *
 * Portable C (GCC 3.4.3, C89 style), no malloc, no libc beyond memcpy/memcmp/strlen, no
 * writable static data.
 */
#ifndef C7_JSON_H
#define C7_JSON_H

typedef unsigned char c7j_u8;
typedef unsigned int c7j_u32;

/* ---------------------------------------------------------------- tokenizer */
#define C7J_OBJ  1
#define C7J_ARR  2
#define C7J_STR  3     /* start/end exclude the quotes */
#define C7J_PRIM 4     /* number, true, false, null */

#define C7J_MAXTOK 256

typedef struct { int type; c7j_u32 start, end, size; } c7j_tok;   /* size: children (pairs for objects) */

typedef struct {
    const char *js;
    c7j_u32 len;
    int ntok;
    c7j_tok tok[C7J_MAXTOK];
} c7j_doc;

/* 0 on success, -1 malformed, -2 too many tokens. Top level must be one object. */
int c7j_parse(c7j_doc *d, const char *js, c7j_u32 len);
/* index of the token after the subtree of t */
int c7j_skip(const c7j_doc *d, int t);
/* value token of key in object obj, or -1 */
int c7j_get(const c7j_doc *d, int obj, const char *key);
/* i-th element of an array, or -1 */
int c7j_at(const c7j_doc *d, int arr, c7j_u32 i);
/* 1 if token t is a string equal to s */
int c7j_streq(const c7j_doc *d, int t, const char *s);
/* string (unescaped) or primitive text into out (NUL terminated). Returns length or -1. */
int c7j_str(const c7j_doc *d, int t, char *out, c7j_u32 cap);
/* unsigned decimal from a string or number token; 0 ok, -1 otherwise */
int c7j_u32val(const c7j_doc *d, int t, c7j_u32 *v);

/* ---------------------------------------------------------------- messages */
#define C7_MSG_UNKNOWN      0
#define C7_MSG_INITIALSETUP 1
#define C7_MSG_CANDIDATES   2
#define C7_MSG_NEGOTIATE    3
#define C7_MSG_MEDIASTATE   4

/* message type from "@type" (C7_MSG_UNKNOWN if absent or other) */
int c7_msg_type(const c7j_doc *d);

typedef struct {
    char ufrag[68], pwd[68];
    int renomination;
    char hash[16], setup[16];
    char fingerprint[100];
} c7_initial_setup;

/* -1 when a required field is missing (fingerprints is required, as in tgcalls) */
int c7_parse_initial_setup(const c7j_doc *d, c7_initial_setup *o);

/* up to max candidate sdpStrings, copied into lines[i] (cap each). Returns the count, -1. */
int c7_parse_candidates(const c7j_doc *d, char lines[][256], int max);

#define C7_MAX_CONTENTS 4
typedef struct {
    int is_audio;           /* type "audio" (else video) */
    c7j_u32 ssrc;
    int opus_pt;            /* -1 if the content has no opus payload type */
    c7j_u32 opus_rate, opus_channels;
    c7j_u32 params_off, params_len;   /* raw JSON text of the opus "parameters" object */
    int n_pt, n_ext, n_fb;            /* counts, for the log */
} c7_content;

typedef struct {
    c7j_u32 exchange_id;
    int n;
    c7_content c[C7_MAX_CONTENTS];
} c7_negotiate;

int c7_parse_negotiate(const c7j_doc *d, c7_negotiate *o);

/* Builders: write JSON into out (no NUL counted), return its length or -1 if cap is too small. */
int c7_build_initial_setup(char *out, c7j_u32 cap, const char *ufrag, const char *pwd,
                           int renomination, const char *fingerprint, const char *setup);
int c7_build_candidates(char *out, c7j_u32 cap, const char *sdp_line);
/* our offer: one send-only audio content, opus pt 111 48000/2 minptime 10 useinbandfec 1 */
int c7_build_offer(char *out, c7j_u32 cap, c7j_u32 exchange_id, c7j_u32 ssrc);
/* answer to the peer's offer: its audio contents that have opus, with the peer's opus id/rate/
 * channels/parameters, no feedback types, no rtp extensions. js = text the offer was parsed
 * from (for the raw parameters). n_out gets the number of answered contents. */
int c7_build_answer(char *out, c7j_u32 cap, const c7_negotiate *offer, const char *js, int *n_out);

#endif
