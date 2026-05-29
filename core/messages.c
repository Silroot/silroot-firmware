#include "messages.h"

#include "digest.h"
#include <string.h>

const char *sr_decision_str(sr_decision_t d) {
    switch (d) {
        case SR_ALLOW:    return "ALLOW";
        case SR_ESCALATE: return "ESCALATE";
        case SR_REJECT:   return "REJECT";
        default:          return "?";
    }
}

/* ---- sr_str / amount helpers -------------------------------------------- */

bool sr_str_eq(const sr_str_t *a, const sr_str_t *b) {
    return a->len == b->len && memcmp(a->buf, b->buf, a->len) == 0;
}

sr_status_t sr_str_set(sr_str_t *s, const char *src, size_t len) {
    if (len > SR_ADDR_MAX) return SR_ERR_PARSE;
    memcpy(s->buf, src, len);
    s->buf[len] = '\0';
    s->len = len;
    return SR_OK;
}

sr_status_t sr_amount_parse(const char *s, size_t len, sr_amount_t *out) {
    if (len == 0) return SR_ERR_PARSE;
    size_t i = 0;
    bool negative = false;
    if (s[0] == '-') { negative = true; i = 1; }
    if (i >= len) return SR_ERR_PARSE; /* "-" with no digits */

    uint64_t mag = 0;
    for (; i < len; i++) {
        char c = s[i];
        if (c < '0' || c > '9') return SR_ERR_PARSE;
        unsigned d = (unsigned)(c - '0');
        /* overflow check: mag*10 + d must fit in uint64 */
        if (mag > (UINT64_MAX - d) / 10u) return SR_ERR_RANGE;
        mag = mag * 10u + d;
    }
    if (mag == 0) negative = false; /* normalize "-0" */
    out->negative = negative;
    out->magnitude = mag;
    return SR_OK;
}

size_t sr_amount_to_str(sr_amount_t a, char out[SR_AMOUNT_STR_MAX + 1]) {
    char tmp[20];
    int n = 0;
    uint64_t v = a.magnitude;
    size_t pos = 0;
    if (v == 0) {
        out[pos++] = '0';
        out[pos] = '\0';
        return pos;
    }
    if (a.negative) out[pos++] = '-';
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) out[pos++] = tmp[--n];
    out[pos] = '\0';
    return pos;
}

/* ---- Minimal bounded JSON scanner (no allocation) ----------------------- */
/*
 * Tailored to the two flat wire objects (REQUEST, APPROVAL). Not a general JSON
 * library: it parses only top-level {"key":value,...} with string and integer
 * values. Every read is bounded by `end`; output buffers are capacity checked.
 */
typedef struct {
    const char *p;
    const char *end;
} scan_t;

static void skip_ws(scan_t *s) {
    while (s->p < s->end) {
        char c = *s->p;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') s->p++;
        else break;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Encode a Unicode code point as UTF-8 into out (capacity-checked). */
static sr_status_t utf8_put(uint32_t cp, char *out, size_t cap, size_t *pos) {
    if (cp < 0x80) {
        if (*pos + 1 > cap) return SR_ERR_PARSE;
        out[(*pos)++] = (char)cp;
    } else if (cp < 0x800) {
        if (*pos + 2 > cap) return SR_ERR_PARSE;
        out[(*pos)++] = (char)(0xC0 | (cp >> 6));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        if (*pos + 3 > cap) return SR_ERR_PARSE;
        out[(*pos)++] = (char)(0xE0 | (cp >> 12));
        out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    } else {
        if (*pos + 4 > cap) return SR_ERR_PARSE;
        out[(*pos)++] = (char)(0xF0 | (cp >> 18));
        out[(*pos)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    }
    return SR_OK;
}

/* Read a 4-hex-digit \u escape value; advances past the 4 digits. */
static sr_status_t read_u4(scan_t *s, uint32_t *out) {
    if (s->end - s->p < 4) return SR_ERR_PARSE;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(s->p[i]);
        if (h < 0) return SR_ERR_PARSE;
        v = (v << 4) | (uint32_t)h;
    }
    s->p += 4;
    *out = v;
    return SR_OK;
}

/* Parse a JSON string at the cursor into `out`; writes length to *out_len.
 * Rejects raw control chars; handles \" \\ \/ \b \f \n \r \t \uXXXX and
 * surrogate pairs. */
static sr_status_t parse_string(scan_t *s, char *out, size_t cap, size_t *out_len) {
    skip_ws(s);
    if (s->p >= s->end || *s->p != '"') return SR_ERR_PARSE;
    s->p++;
    size_t pos = 0;
    while (s->p < s->end) {
        unsigned char c = (unsigned char)*s->p++;
        if (c == '"') { *out_len = pos; return SR_OK; }
        if (c == '\\') {
            if (s->p >= s->end) return SR_ERR_PARSE;
            char e = *s->p++;
            char lit;
            switch (e) {
                case '"':  lit = '"';  break;
                case '\\': lit = '\\'; break;
                case '/':  lit = '/';  break;
                case 'b':  lit = '\b'; break;
                case 'f':  lit = '\f'; break;
                case 'n':  lit = '\n'; break;
                case 'r':  lit = '\r'; break;
                case 't':  lit = '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (read_u4(s, &cp) != SR_OK) return SR_ERR_PARSE;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        /* high surrogate: require a low surrogate */
                        if (s->end - s->p < 2 || s->p[0] != '\\' || s->p[1] != 'u')
                            return SR_ERR_PARSE;
                        s->p += 2;
                        uint32_t lo;
                        if (read_u4(s, &lo) != SR_OK) return SR_ERR_PARSE;
                        if (lo < 0xDC00 || lo > 0xDFFF) return SR_ERR_PARSE;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return SR_ERR_PARSE; /* lone low surrogate */
                    }
                    if (utf8_put(cp, out, cap, &pos) != SR_OK) return SR_ERR_PARSE;
                    continue;
                }
                default: return SR_ERR_PARSE;
            }
            if (pos + 1 > cap) return SR_ERR_PARSE;
            out[pos++] = lit;
        } else if (c < 0x20) {
            return SR_ERR_PARSE; /* raw control char in a JSON string */
        } else {
            if (pos + 1 > cap) return SR_ERR_PARSE;
            out[pos++] = (char)c;
        }
    }
    return SR_ERR_PARSE; /* unterminated */
}

/* Parse a non-negative integer JSON number into uint64 (no sign/fraction). */
static sr_status_t parse_u64(scan_t *s, uint64_t *out) {
    skip_ws(s);
    if (s->p >= s->end || *s->p < '0' || *s->p > '9') return SR_ERR_PARSE;
    uint64_t v = 0;
    while (s->p < s->end && *s->p >= '0' && *s->p <= '9') {
        unsigned d = (unsigned)(*s->p - '0');
        if (v > (UINT64_MAX - d) / 10u) return SR_ERR_RANGE;
        v = v * 10u + d;
        s->p++;
    }
    *out = v;
    return SR_OK;
}

static bool expect(scan_t *s, char c) {
    skip_ws(s);
    if (s->p < s->end && *s->p == c) { s->p++; return true; }
    return false;
}

/* ---- REQUEST ------------------------------------------------------------ */

sr_status_t sr_request_parse(const uint8_t *json, size_t len, sr_request_t *out) {
    scan_t s = { (const char *)json, (const char *)json + len };
    char key[16];
    size_t klen;
    bool seen_to = false, seen_amount = false, seen_skill = false, seen_ts = false;

    memset(out, 0, sizeof(*out));
    if (!expect(&s, '{')) return SR_ERR_PARSE;
    skip_ws(&s);
    if (s.p < s.end && *s.p == '}') { s.p++; return SR_ERR_PARSE; } /* empty obj */

    for (;;) {
        if (parse_string(&s, key, sizeof(key) - 1, &klen) != SR_OK) return SR_ERR_PARSE;
        key[klen] = '\0';
        if (!expect(&s, ':')) return SR_ERR_PARSE;

        if (strcmp(key, "to") == 0) {
            if (seen_to) return SR_ERR_PARSE;
            char tmp[SR_ADDR_MAX + 1]; size_t n;
            if (parse_string(&s, tmp, SR_ADDR_MAX, &n) != SR_OK) return SR_ERR_PARSE;
            if (sr_str_set(&out->to, tmp, n) != SR_OK) return SR_ERR_PARSE;
            seen_to = true;
        } else if (strcmp(key, "amount") == 0) {
            if (seen_amount) return SR_ERR_PARSE;
            /* invariant #2: amount is a STRING on the wire. */
            char tmp[SR_AMOUNT_STR_MAX + 1]; size_t n;
            if (parse_string(&s, tmp, SR_AMOUNT_STR_MAX, &n) != SR_OK) return SR_ERR_PARSE;
            sr_status_t st = sr_amount_parse(tmp, n, &out->amount);
            if (st != SR_OK) return st;
            seen_amount = true;
        } else if (strcmp(key, "skill") == 0) {
            if (seen_skill) return SR_ERR_PARSE;
            char tmp[SR_SKILL_MAX + 1]; size_t n;
            if (parse_string(&s, tmp, SR_SKILL_MAX, &n) != SR_OK) return SR_ERR_PARSE;
            if (sr_str_set(&out->skill, tmp, n) != SR_OK) return SR_ERR_PARSE;
            seen_skill = true;
        } else if (strcmp(key, "ts") == 0) {
            if (seen_ts) return SR_ERR_PARSE;
            if (parse_u64(&s, &out->ts) != SR_OK) return SR_ERR_PARSE;
            seen_ts = true;
        } else {
            return SR_ERR_PARSE; /* unknown key (additionalProperties: false) */
        }

        skip_ws(&s);
        if (expect(&s, ',')) continue;
        if (expect(&s, '}')) break;
        return SR_ERR_PARSE;
    }
    skip_ws(&s);
    if (s.p != s.end) return SR_ERR_PARSE; /* trailing garbage */
    if (!(seen_to && seen_amount && seen_skill && seen_ts)) return SR_ERR_PARSE;
    return SR_OK;
}

/* ---- APPROVAL ----------------------------------------------------------- */

sr_status_t sr_approval_parse(const uint8_t *json, size_t len, sr_approval_t *out) {
    scan_t s = { (const char *)json, (const char *)json + len };
    char key[16];
    size_t klen;
    bool seen_hash = false, seen_sig = false;

    memset(out, 0, sizeof(*out));
    if (!expect(&s, '{')) return SR_ERR_PARSE;

    for (;;) {
        if (parse_string(&s, key, sizeof(key) - 1, &klen) != SR_OK) return SR_ERR_PARSE;
        key[klen] = '\0';
        if (!expect(&s, ':')) return SR_ERR_PARSE;

        if (strcmp(key, "request_hash") == 0) {
            if (seen_hash) return SR_ERR_PARSE;
            char tmp[SR_HASH_HEX_LEN + 1]; size_t n;
            if (parse_string(&s, tmp, SR_HASH_HEX_LEN, &n) != SR_OK) return SR_ERR_PARSE;
            if (n != SR_HASH_HEX_LEN) return SR_ERR_PARSE;
            uint8_t raw[SR_SHA256_LEN]; /* validates lowercase-hex shape */
            if (sr_from_hex(tmp, n, raw, SR_SHA256_LEN) != SR_OK) return SR_ERR_PARSE;
            memcpy(out->request_hash, tmp, SR_HASH_HEX_LEN);
            out->request_hash[SR_HASH_HEX_LEN] = '\0';
            seen_hash = true;
        } else if (strcmp(key, "owner_sig") == 0) {
            if (seen_sig) return SR_ERR_PARSE;
            char tmp[SR_SIG_LEN * 2 + 1]; size_t n;
            if (parse_string(&s, tmp, SR_SIG_LEN * 2, &n) != SR_OK) return SR_ERR_PARSE;
            if (n != SR_SIG_LEN * 2) return SR_ERR_PARSE;
            if (sr_from_hex(tmp, n, out->owner_sig, SR_SIG_LEN) != SR_OK) return SR_ERR_PARSE;
            seen_sig = true;
        } else {
            return SR_ERR_PARSE;
        }

        skip_ws(&s);
        if (expect(&s, ',')) continue;
        if (expect(&s, '}')) break;
        return SR_ERR_PARSE;
    }
    skip_ws(&s);
    if (s.p != s.end) return SR_ERR_PARSE;
    if (!(seen_hash && seen_sig)) return SR_ERR_PARSE;
    return SR_OK;
}
