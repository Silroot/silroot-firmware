#include "canonical.h"

#include "digest.h"

/* A bounded append cursor over a fixed output buffer. Every write is length
 * checked; on overflow we set `ok = false` and stop touching the buffer. */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     ok;
} cursor_t;

static void put(cursor_t *c, uint8_t b) {
    if (!c->ok) return;
    if (c->len >= c->cap) { c->ok = false; return; }
    c->buf[c->len++] = b;
}

static void put_raw(cursor_t *c, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) put(c, (uint8_t)s[i]);
}

/* Emit a JSON string (with surrounding quotes), escaping exactly as Python
 * json.dumps(ensure_ascii=False) does. */
static void put_json_string(cursor_t *c, const char *s, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    put(c, '"');
    for (size_t i = 0; i < n; i++) {
        uint8_t ch = (uint8_t)s[i];
        switch (ch) {
            case '"':  put(c, '\\'); put(c, '"');  break;
            case '\\': put(c, '\\'); put(c, '\\'); break;
            case '\b': put(c, '\\'); put(c, 'b');  break;
            case '\f': put(c, '\\'); put(c, 'f');  break;
            case '\n': put(c, '\\'); put(c, 'n');  break;
            case '\r': put(c, '\\'); put(c, 'r');  break;
            case '\t': put(c, '\\'); put(c, 't');  break;
            default:
                if (ch < 0x20) {
                    put(c, '\\'); put(c, 'u'); put(c, '0'); put(c, '0');
                    put(c, (uint8_t)HEX[ch >> 4]);
                    put(c, (uint8_t)HEX[ch & 0x0f]);
                } else {
                    /* >= 0x20, including raw UTF-8 multibyte, passes through. */
                    put(c, ch);
                }
        }
    }
    put(c, '"');
}

/* Emit a bare decimal integer (no quotes), matching Python's int repr. */
static void put_amount(cursor_t *c, sr_amount_t a) {
    char tmp[20]; /* UINT64_MAX is 20 digits */
    int n = 0;
    uint64_t v = a.magnitude;
    if (v == 0) {
        put(c, '0');
        return;
    }
    if (a.negative) put(c, '-');
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) put(c, (uint8_t)tmp[--n]);
}

sr_status_t sr_canonical_serialize(const sr_signing_payload_t *p,
                                   uint8_t *out, size_t cap, size_t *out_len) {
    cursor_t c = { out, cap, 0, true };

    /* Keys in lexicographic order: amount, signer, skill, to. */
    put(&c, '{');
    put_raw(&c, "\"amount\":", 9);
    put_amount(&c, p->amount);
    put_raw(&c, ",\"signer\":", 10);
    put_json_string(&c, p->signer, p->signer_len);
    put_raw(&c, ",\"skill\":", 9);
    put_json_string(&c, p->skill, p->skill_len);
    put_raw(&c, ",\"to\":", 6);
    put_json_string(&c, p->to, p->to_len);
    put(&c, '}');

    if (!c.ok) return SR_ERR_PARSE;
    if (c.len < c.cap) c.buf[c.len] = '\0'; /* convenience NUL when room */
    if (out_len) *out_len = c.len;
    return SR_OK;
}

sr_status_t sr_request_hash(const sr_signing_payload_t *p,
                            char out_hex[SR_HASH_HEX_LEN + 1]) {
    uint8_t buf[SR_CANONICAL_MAX];
    size_t len = 0;
    sr_status_t st = sr_canonical_serialize(p, buf, sizeof(buf), &len);
    if (st != SR_OK) return st;
    sr_sha256_hex(buf, len, out_hex);
    return SR_OK;
}
