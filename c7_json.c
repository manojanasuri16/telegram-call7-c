/* c7_json.c - see c7_json.h. Field names and rules: tgcalls v2/Signaling.cpp (pin 545f5ae). */
#include <string.h>
#include "c7_json.h"

/* ---------------------------------------------------------------- tokenizer */

static int is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

static int add_tok(c7j_doc *d, int type, c7j_u32 s, c7j_u32 e)
{
    c7j_tok *t;
    if (d->ntok >= C7J_MAXTOK) return -1;
    t = &d->tok[d->ntok];
    t->type = type; t->start = s; t->end = e; t->size = 0;
    return d->ntok++;
}

/* recursive descent; depth bounded by the token budget and an explicit limit */
static int parse_value(c7j_doc *d, c7j_u32 *pos, int depth);

static int parse_string(c7j_doc *d, c7j_u32 *pos)
{
    const char *js = d->js;
    c7j_u32 i = *pos + 1, s = i;
    while (i < d->len) {
        char c = js[i];
        if (c == '"') { *pos = i + 1; return add_tok(d, C7J_STR, s, i) < 0 ? -2 : 0; }
        if ((unsigned char)c < 0x20) return -1;
        if (c == '\\') {
            i++;
            if (i >= d->len) return -1;
            if (js[i] == 'u') { if (i + 4 >= d->len) return -1; i += 4; }
        }
        i++;
    }
    return -1;
}

static int parse_value(c7j_doc *d, c7j_u32 *pos, int depth)
{
    const char *js = d->js;
    c7j_u32 i;
    int me, r;
    if (depth > 16) return -1;
    while (*pos < d->len && is_ws(js[*pos])) (*pos)++;
    if (*pos >= d->len) return -1;
    i = *pos;
    if (js[i] == '"') return parse_string(d, pos);
    if (js[i] == '{' || js[i] == '[') {
        int obj = js[i] == '{';
        char close = obj ? '}' : ']';
        me = add_tok(d, obj ? C7J_OBJ : C7J_ARR, i, 0);
        if (me < 0) return -2;
        (*pos)++;
        for (;;) {
            while (*pos < d->len && is_ws(js[*pos])) (*pos)++;
            if (*pos >= d->len) return -1;
            if (js[*pos] == close && d->tok[me].size == 0) { (*pos)++; break; }
            if (obj) {
                if (js[*pos] != '"') return -1;
                if ((r = parse_string(d, pos)) != 0) return r;
                while (*pos < d->len && is_ws(js[*pos])) (*pos)++;
                if (*pos >= d->len || js[*pos] != ':') return -1;
                (*pos)++;
            }
            if ((r = parse_value(d, pos, depth + 1)) != 0) return r;
            d->tok[me].size++;
            while (*pos < d->len && is_ws(js[*pos])) (*pos)++;
            if (*pos >= d->len) return -1;
            if (js[*pos] == ',') { (*pos)++; continue; }
            if (js[*pos] == close) { (*pos)++; break; }
            return -1;
        }
        d->tok[me].end = *pos;
        return 0;
    }
    /* primitive */
    while (*pos < d->len && !is_ws(js[*pos]) && js[*pos] != ',' && js[*pos] != '}' && js[*pos] != ']') {
        char c = js[*pos];
        if (!((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' ||
              (c >= 'a' && c <= 'z')))
            return -1;
        (*pos)++;
    }
    if (*pos == i) return -1;
    return add_tok(d, C7J_PRIM, i, *pos) < 0 ? -2 : 0;
}

int c7j_parse(c7j_doc *d, const char *js, c7j_u32 len)
{
    c7j_u32 pos = 0;
    int r;
    d->js = js; d->len = len; d->ntok = 0;
    while (pos < len && is_ws(js[pos])) pos++;
    if (pos >= len || js[pos] != '{') return -1;
    r = parse_value(d, &pos, 0);
    if (r != 0) return r;
    while (pos < len && (is_ws(js[pos]) || js[pos] == 0)) pos++;
    return pos == len ? 0 : -1;
}

int c7j_skip(const c7j_doc *d, int t)
{
    int j = t + 1;
    while (j < d->ntok && d->tok[j].start < d->tok[t].end) j++;
    /* strings/prims: following tokens start after end, so j = t + 1 */
    return j;
}

int c7j_get(const c7j_doc *d, int obj, const char *key)
{
    c7j_u32 i, kl = (c7j_u32)strlen(key);
    int t;
    if (obj < 0 || obj >= d->ntok || d->tok[obj].type != C7J_OBJ) return -1;
    t = obj + 1;
    for (i = 0; i < d->tok[obj].size && t < d->ntok; i++) {
        const c7j_tok *k = &d->tok[t];
        int v = t + 1;
        if (v >= d->ntok) return -1;
        if (k->type == C7J_STR && k->end - k->start == kl && memcmp(d->js + k->start, key, kl) == 0) return v;
        t = c7j_skip(d, v);
    }
    return -1;
}

int c7j_at(const c7j_doc *d, int arr, c7j_u32 i)
{
    c7j_u32 k;
    int t;
    if (arr < 0 || arr >= d->ntok || d->tok[arr].type != C7J_ARR || i >= d->tok[arr].size) return -1;
    t = arr + 1;
    for (k = 0; k < i; k++) t = c7j_skip(d, t);
    return t < d->ntok ? t : -1;
}

int c7j_streq(const c7j_doc *d, int t, const char *s)
{
    c7j_u32 n = (c7j_u32)strlen(s);
    if (t < 0 || d->tok[t].type != C7J_STR) return 0;
    return d->tok[t].end - d->tok[t].start == n && memcmp(d->js + d->tok[t].start, s, n) == 0;
}

static int hexv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int c7j_str(const c7j_doc *d, int t, char *out, c7j_u32 cap)
{
    c7j_u32 i, o = 0;
    const c7j_tok *k;
    if (t < 0 || cap == 0) return -1;
    k = &d->tok[t];
    if (k->type != C7J_STR && k->type != C7J_PRIM) return -1;
    for (i = k->start; i < k->end; i++) {
        char c = d->js[i];
        if (c == '\\' && k->type == C7J_STR) {
            i++;
            c = d->js[i];
            if (c == 'n') c = '\n'; else if (c == 't') c = '\t'; else if (c == 'r') c = '\r';
            else if (c == 'b') c = '\b'; else if (c == 'f') c = '\f';
            else if (c == 'u') {
                int a = hexv(d->js[i + 1]), b = hexv(d->js[i + 2]), e = hexv(d->js[i + 3]), f = hexv(d->js[i + 4]);
                unsigned v;
                if (a < 0 || b < 0 || e < 0 || f < 0) return -1;
                v = (unsigned)((a << 12) | (b << 8) | (e << 4) | f);
                i += 4;
                c = v < 0x80 ? (char)v : '?';   /* signalling is ASCII */
            }
        }
        if (o + 1 >= cap) return -1;
        out[o++] = c;
    }
    out[o] = 0;
    return (int)o;
}

int c7j_u32val(const c7j_doc *d, int t, c7j_u32 *v)
{
    c7j_u32 i, n = 0, digits = 0;
    const c7j_tok *k;
    if (t < 0) return -1;
    k = &d->tok[t];
    if (k->type != C7J_STR && k->type != C7J_PRIM) return -1;
    for (i = k->start; i < k->end; i++) {
        char c = d->js[i];
        if (c == '.') break;              /* json11 numbers are doubles: "123.0" never seen, but cut */
        if (c < '0' || c > '9') return -1;
        if (n > 429496729UL || (n == 429496729UL && c > '5')) return -1;
        n = n * 10 + (c7j_u32)(c - '0');
        digits++;
    }
    if (!digits) return -1;
    *v = n;
    return 0;
}

/* ---------------------------------------------------------------- messages */

int c7_msg_type(const c7j_doc *d)
{
    int t = c7j_get(d, 0, "@type");
    if (c7j_streq(d, t, "InitialSetup")) return C7_MSG_INITIALSETUP;
    if (c7j_streq(d, t, "Candidates")) return C7_MSG_CANDIDATES;
    if (c7j_streq(d, t, "NegotiateChannels")) return C7_MSG_NEGOTIATE;
    if (c7j_streq(d, t, "MediaState")) return C7_MSG_MEDIASTATE;
    return C7_MSG_UNKNOWN;
}

int c7_parse_initial_setup(const c7j_doc *d, c7_initial_setup *o)
{
    int t, fp, f0;
    memset(o, 0, sizeof *o);
    if (c7j_str(d, c7j_get(d, 0, "ufrag"), o->ufrag, sizeof o->ufrag) < 0) return -1;
    if (c7j_str(d, c7j_get(d, 0, "pwd"), o->pwd, sizeof o->pwd) < 0) return -1;
    t = c7j_get(d, 0, "renomination");
    o->renomination = t >= 0 && d->tok[t].type == C7J_PRIM && d->js[d->tok[t].start] == 't';
    fp = c7j_get(d, 0, "fingerprints");
    if (fp < 0 || d->tok[fp].type != C7J_ARR) return -1;
    f0 = c7j_at(d, fp, 0);
    if (f0 < 0) return -1;
    if (c7j_str(d, c7j_get(d, f0, "hash"), o->hash, sizeof o->hash) < 0) return -1;
    if (c7j_str(d, c7j_get(d, f0, "setup"), o->setup, sizeof o->setup) < 0) return -1;
    if (c7j_str(d, c7j_get(d, f0, "fingerprint"), o->fingerprint, sizeof o->fingerprint) < 0) return -1;
    return 0;
}

int c7_parse_candidates(const c7j_doc *d, char lines[][256], int max)
{
    int arr = c7j_get(d, 0, "candidates"), n = 0;
    c7j_u32 i;
    if (arr < 0 || d->tok[arr].type != C7J_ARR) return -1;
    for (i = 0; i < d->tok[arr].size && n < max; i++) {
        int c = c7j_at(d, arr, i);
        if (c7j_str(d, c7j_get(d, c, "sdpString"), lines[n], 256) >= 0) n++;
    }
    return n;
}

int c7_parse_negotiate(const c7j_doc *d, c7_negotiate *o)
{
    int arr, c, pts, p;
    c7j_u32 i, k;
    memset(o, 0, sizeof *o);
    if (c7j_u32val(d, c7j_get(d, 0, "exchangeId"), &o->exchange_id) < 0) return -1;
    arr = c7j_get(d, 0, "contents");
    if (arr < 0) return 0;
    if (d->tok[arr].type != C7J_ARR) return -1;
    for (i = 0; i < d->tok[arr].size && o->n < C7_MAX_CONTENTS; i++) {
        c7_content *ct = &o->c[o->n];
        int t;
        c = c7j_at(d, arr, i);
        if (c < 0 || d->tok[c].type != C7J_OBJ) return -1;
        t = c7j_get(d, c, "type");
        if (!c7j_streq(d, t, "audio") && !c7j_streq(d, t, "video")) return -1;
        ct->is_audio = c7j_streq(d, t, "audio");
        if (c7j_u32val(d, c7j_get(d, c, "ssrc"), &ct->ssrc) < 0) return -1;
        ct->opus_pt = -1;
        t = c7j_get(d, c, "rtpExtensions");
        if (t >= 0 && d->tok[t].type == C7J_ARR) ct->n_ext = (int)d->tok[t].size;
        pts = c7j_get(d, c, "payloadTypes");
        if (pts >= 0 && d->tok[pts].type == C7J_ARR) {
            ct->n_pt = (int)d->tok[pts].size;
            for (k = 0; k < d->tok[pts].size; k++) {
                c7j_u32 id, rate, ch = 1;
                char name[16];
                p = c7j_at(d, pts, k);
                if (c7j_str(d, c7j_get(d, p, "name"), name, sizeof name) < 0) continue;
                if (c7j_u32val(d, c7j_get(d, p, "id"), &id) < 0 || id > 127) continue;
                if (c7j_u32val(d, c7j_get(d, p, "clockrate"), &rate) < 0) continue;
                c7j_u32val(d, c7j_get(d, p, "channels"), &ch);
                if ((name[0] | 0x20) == 'o' && (name[1] | 0x20) == 'p' && (name[2] | 0x20) == 'u' &&
                    (name[3] | 0x20) == 's' && name[4] == 0 && ct->opus_pt < 0) {
                    ct->opus_pt = (int)id; ct->opus_rate = rate; ct->opus_channels = ch;
                    t = c7j_get(d, p, "parameters");
                    if (t >= 0 && d->tok[t].type == C7J_OBJ) {
                        ct->params_off = d->tok[t].start;
                        ct->params_len = d->tok[t].end - d->tok[t].start;
                    }
                    t = c7j_get(d, p, "feedbackTypes");
                    if (t >= 0 && d->tok[t].type == C7J_ARR) ct->n_fb = (int)d->tok[t].size;
                }
            }
        }
        o->n++;
    }
    return 0;
}

/* ---------------------------------------------------------------- builders */

typedef struct { char *p; c7j_u32 cap, n; int err; } wbuf;

static void put(wbuf *w, const char *s, c7j_u32 n)
{
    if (w->err || w->n + n > w->cap) { w->err = 1; return; }
    memcpy(w->p + w->n, s, n);
    w->n += n;
}
static void puts_(wbuf *w, const char *s) { put(w, s, (c7j_u32)strlen(s)); }
static void putdec(wbuf *w, c7j_u32 v)
{
    char b[12];
    int i = 12;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(w, b + i, (c7j_u32)(12 - i));
}
static void putqstr(wbuf *w, const char *s)
{
    static const char hx[] = "0123456789abcdef";
    put(w, "\"", 1);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { char e[2]; e[0] = '\\'; e[1] = (char)c; put(w, e, 2); }
        else if (c < 0x20) { char e[6]; e[0] = '\\'; e[1] = 'u'; e[2] = '0'; e[3] = '0'; e[4] = hx[c >> 4]; e[5] = hx[c & 15]; put(w, e, 6); }
        else put(w, (const char *)&c, 1);
    }
    put(w, "\"", 1);
}
static void putqdec(wbuf *w, c7j_u32 v) { put(w, "\"", 1); putdec(w, v); put(w, "\"", 1); }
static int fin(wbuf *w) { return w->err ? -1 : (int)w->n; }

int c7_build_initial_setup(char *out, c7j_u32 cap, const char *ufrag, const char *pwd,
                           int renomination, const char *fingerprint, const char *setup)
{
    wbuf w;
    w.p = out; w.cap = cap; w.n = 0; w.err = 0;
    puts_(&w, "{\"@type\":\"InitialSetup\",\"fingerprints\":[{\"fingerprint\":");
    putqstr(&w, fingerprint);
    puts_(&w, ",\"hash\":\"sha-256\",\"setup\":");
    putqstr(&w, setup);
    puts_(&w, "}],\"pwd\":");
    putqstr(&w, pwd);
    puts_(&w, renomination ? ",\"renomination\":true,\"ufrag\":" : ",\"renomination\":false,\"ufrag\":");
    putqstr(&w, ufrag);
    puts_(&w, "}");
    return fin(&w);
}

int c7_build_candidates(char *out, c7j_u32 cap, const char *sdp_line)
{
    wbuf w;
    w.p = out; w.cap = cap; w.n = 0; w.err = 0;
    puts_(&w, "{\"@type\":\"Candidates\",\"candidates\":[{\"sdpString\":");
    putqstr(&w, sdp_line);
    puts_(&w, "}]}");
    return fin(&w);
}

int c7_build_offer(char *out, c7j_u32 cap, c7j_u32 exchange_id, c7j_u32 ssrc)
{
    wbuf w;
    w.p = out; w.cap = cap; w.n = 0; w.err = 0;
    puts_(&w, "{\"@type\":\"NegotiateChannels\",\"contents\":[{\"payloadTypes\":[{\"channels\":2,"
              "\"clockrate\":48000,\"feedbackTypes\":[],\"id\":111,\"name\":\"opus\","
              "\"parameters\":{\"minptime\":\"10\",\"useinbandfec\":\"1\"}}],\"rtpExtensions\":[],\"ssrc\":");
    putqdec(&w, ssrc);
    puts_(&w, ",\"type\":\"audio\"}],\"exchangeId\":");
    putqdec(&w, exchange_id);
    puts_(&w, "}");
    return fin(&w);
}

int c7_build_answer(char *out, c7j_u32 cap, const c7_negotiate *offer, const char *js, int *n_out)
{
    wbuf w;
    int i, n = 0;
    w.p = out; w.cap = cap; w.n = 0; w.err = 0;
    puts_(&w, "{\"@type\":\"NegotiateChannels\",\"contents\":[");
    for (i = 0; i < offer->n; i++) {
        const c7_content *c = &offer->c[i];
        if (!c->is_audio || c->opus_pt < 0) continue;
        if (n++) puts_(&w, ",");
        puts_(&w, "{\"payloadTypes\":[{\"channels\":");
        putdec(&w, c->opus_channels);
        puts_(&w, ",\"clockrate\":");
        putdec(&w, c->opus_rate);
        puts_(&w, ",\"feedbackTypes\":[],\"id\":");
        putdec(&w, (c7j_u32)c->opus_pt);
        puts_(&w, ",\"name\":\"opus\",\"parameters\":");
        if (c->params_len >= 2) put(&w, js + c->params_off, c->params_len);
        else puts_(&w, "{}");
        puts_(&w, "}],\"rtpExtensions\":[],\"ssrc\":");
        putqdec(&w, c->ssrc);
        puts_(&w, ",\"type\":\"audio\"}");
    }
    puts_(&w, "],\"exchangeId\":");
    putqdec(&w, offer->exchange_id);
    puts_(&w, "}");
    if (n_out) *n_out = n;
    return fin(&w);
}
