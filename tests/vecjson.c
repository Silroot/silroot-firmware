#include "vecjson.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const char *p; const char *end; bool ok; } P;

static void skipws(P *p) {
    while (p->p < p->end) {
        char c = *p->p;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->p++;
        else break;
    }
}

static vj_value *value(P *p);

static vj_value *alloc_val(vj_type t) {
    vj_value *v = calloc(1, sizeof(*v));
    if (v) v->type = t;
    return v;
}

static int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void utf8(uint32_t cp, char *out, size_t *pos) {
    if (cp < 0x80) out[(*pos)++] = (char)cp;
    else if (cp < 0x800) {
        out[(*pos)++] = (char)(0xC0 | (cp >> 6));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out[(*pos)++] = (char)(0xE0 | (cp >> 12));
        out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    } else {
        out[(*pos)++] = (char)(0xF0 | (cp >> 18));
        out[(*pos)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
    }
}

/* Parse a JSON string starting at the opening quote; returns malloc'd decoded
 * bytes (NUL-terminated) and sets *out_len. NULL on error. */
static char *parse_str(P *p, size_t *out_len) {
    if (p->p >= p->end || *p->p != '"') { p->ok = false; return NULL; }
    p->p++;
    char *out = malloc((size_t)(p->end - p->p) + 1); /* decoded <= remaining */
    if (!out) { p->ok = false; return NULL; }
    size_t pos = 0;
    while (p->p < p->end) {
        unsigned char c = (unsigned char)*p->p++;
        if (c == '"') { out[pos] = '\0'; if (out_len) *out_len = pos; return out; }
        if (c == '\\') {
            if (p->p >= p->end) break;
            char e = *p->p++;
            switch (e) {
                case '"': out[pos++] = '"'; break;
                case '\\': out[pos++] = '\\'; break;
                case '/': out[pos++] = '/'; break;
                case 'b': out[pos++] = '\b'; break;
                case 'f': out[pos++] = '\f'; break;
                case 'n': out[pos++] = '\n'; break;
                case 'r': out[pos++] = '\r'; break;
                case 't': out[pos++] = '\t'; break;
                case 'u': {
                    if (p->end - p->p < 4) goto fail;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; i++) { int h = hexv(p->p[i]); if (h < 0) goto fail; cp = (cp << 4) | (uint32_t)h; }
                    p->p += 4;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (p->end - p->p < 6 || p->p[0] != '\\' || p->p[1] != 'u') goto fail;
                        p->p += 2;
                        uint32_t lo = 0;
                        for (int i = 0; i < 4; i++) { int h = hexv(p->p[i]); if (h < 0) goto fail; lo = (lo << 4) | (uint32_t)h; }
                        p->p += 4;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    }
                    utf8(cp, out, &pos);
                    break;
                }
                default: goto fail;
            }
        } else {
            out[pos++] = (char)c;
        }
    }
fail:
    free(out);
    p->ok = false;
    return NULL;
}

static vj_value *parse_number(P *p) {
    const char *start = p->p;
    if (p->p < p->end && (*p->p == '-' || *p->p == '+')) p->p++;
    while (p->p < p->end && ((*p->p >= '0' && *p->p <= '9') || *p->p == '.' ||
           *p->p == 'e' || *p->p == 'E' || *p->p == '+' || *p->p == '-')) {
        p->p++;
    }
    size_t n = (size_t)(p->p - start);
    vj_value *v = alloc_val(VJ_NUM);
    if (!v) { p->ok = false; return NULL; }
    v->str = malloc(n + 1);
    if (!v->str) { free(v); p->ok = false; return NULL; }
    memcpy(v->str, start, n);
    v->str[n] = '\0';
    v->i64 = (int64_t)strtoll(v->str, NULL, 10);
    return v;
}

static bool lit(P *p, const char *s) {
    size_t n = strlen(s);
    if ((size_t)(p->end - p->p) < n || memcmp(p->p, s, n) != 0) return false;
    p->p += n;
    return true;
}

static vj_value *parse_array(P *p) {
    p->p++; /* [ */
    vj_value *v = alloc_val(VJ_ARR);
    if (!v) { p->ok = false; return NULL; }
    skipws(p);
    if (p->p < p->end && *p->p == ']') { p->p++; return v; }
    for (;;) {
        vj_value *item = value(p);
        if (!p->ok) return v;
        vj_value **grown = realloc(v->items, (v->count + 1) * sizeof(*grown));
        if (!grown) { p->ok = false; return v; }
        v->items = grown;
        v->items[v->count++] = item;
        skipws(p);
        if (p->p < p->end && *p->p == ',') { p->p++; continue; }
        if (p->p < p->end && *p->p == ']') { p->p++; break; }
        p->ok = false; return v;
    }
    return v;
}

static vj_value *parse_object(P *p) {
    p->p++; /* { */
    vj_value *v = alloc_val(VJ_OBJ);
    if (!v) { p->ok = false; return NULL; }
    skipws(p);
    if (p->p < p->end && *p->p == '}') { p->p++; return v; }
    for (;;) {
        skipws(p);
        size_t klen;
        char *key = parse_str(p, &klen);
        if (!p->ok) return v;
        skipws(p);
        if (p->p >= p->end || *p->p != ':') { free(key); p->ok = false; return v; }
        p->p++;
        vj_value *val = value(p);
        if (!p->ok) { free(key); return v; }
        char **gk = realloc(v->keys, (v->n + 1) * sizeof(*gk));
        vj_value **gv = realloc(v->vals, (v->n + 1) * sizeof(*gv));
        if (!gk || !gv) { free(key); p->ok = false; return v; }
        v->keys = gk; v->vals = gv;
        v->keys[v->n] = key; v->vals[v->n] = val; v->n++;
        skipws(p);
        if (p->p < p->end && *p->p == ',') { p->p++; continue; }
        if (p->p < p->end && *p->p == '}') { p->p++; break; }
        p->ok = false; return v;
    }
    return v;
}

static vj_value *value(P *p) {
    skipws(p);
    if (p->p >= p->end) { p->ok = false; return NULL; }
    char c = *p->p;
    if (c == '{') return parse_object(p);
    if (c == '[') return parse_array(p);
    if (c == '"') {
        size_t len;
        char *s = parse_str(p, &len);
        if (!p->ok) return NULL;
        vj_value *v = alloc_val(VJ_STR);
        if (!v) { free(s); p->ok = false; return NULL; }
        v->str = s; v->str_len = len;
        return v;
    }
    if (c == 't') { if (lit(p, "true")) { vj_value *v = alloc_val(VJ_BOOL); v->b = true; return v; } p->ok = false; return NULL; }
    if (c == 'f') { if (lit(p, "false")) { vj_value *v = alloc_val(VJ_BOOL); v->b = false; return v; } p->ok = false; return NULL; }
    if (c == 'n') { if (lit(p, "null")) return alloc_val(VJ_NULL); p->ok = false; return NULL; }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p);
    p->ok = false;
    return NULL;
}

vj_value *vj_parse(const char *text, size_t len) {
    P p = { text, text + len, true };
    vj_value *v = value(&p);
    skipws(&p);
    if (!p.ok) { vj_free(v); return NULL; }
    return v;
}

void vj_free(vj_value *v) {
    if (!v) return;
    switch (v->type) {
        case VJ_STR: case VJ_NUM: free(v->str); break;
        case VJ_ARR:
            for (size_t i = 0; i < v->count; i++) vj_free(v->items[i]);
            free(v->items);
            break;
        case VJ_OBJ:
            for (size_t i = 0; i < v->n; i++) { free(v->keys[i]); vj_free(v->vals[i]); }
            free(v->keys); free(v->vals);
            break;
        default: break;
    }
    free(v);
}

vj_value *vj_get(const vj_value *obj, const char *key) {
    if (!obj || obj->type != VJ_OBJ) return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (strcmp(obj->keys[i], key) == 0) return obj->vals[i];
    return NULL;
}

vj_value *vj_at(const vj_value *arr, size_t i) {
    if (!arr || arr->type != VJ_ARR || i >= arr->count) return NULL;
    return arr->items[i];
}

const char *vj_str(const vj_value *v) { return (v && v->type == VJ_STR) ? v->str : NULL; }
int64_t vj_i64(const vj_value *v) { return (v && v->type == VJ_NUM) ? v->i64 : 0; }
bool vj_bool(const vj_value *v) { return (v && v->type == VJ_BOOL) ? v->b : false; }
bool vj_is(const vj_value *v, vj_type t) { return v && v->type == t; }

char *vj_read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    if (len) *len = rd;
    return buf;
}
