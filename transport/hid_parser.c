#include "hid_parser.h"

#include "../core/digest.h"
#include "../core/messages.h"
#include <string.h>

/* ---- Framing ------------------------------------------------------------ */

sr_status_t sr_hid_parse_frame(const uint8_t *buf, size_t buf_len, sr_frame_t *out) {
    if (buf_len < SR_HID_HEADER_LEN) return SR_ERR_PARSE;
    uint16_t length = (uint16_t)(buf[1] | ((uint16_t)buf[2] << 8)); /* LE */
    if (length > SR_HID_MAX_PAYLOAD) return SR_ERR_PARSE;
    if (buf_len < (size_t)SR_HID_HEADER_LEN + length) return SR_ERR_PARSE;
    out->cmd = buf[0];
    out->length = length;
    out->payload = buf + SR_HID_HEADER_LEN;
    return SR_OK;
}

size_t sr_hid_build_frame(uint8_t code, const uint8_t *payload, uint16_t plen,
                          uint8_t *out, size_t out_cap) {
    if ((size_t)SR_HID_HEADER_LEN + plen > out_cap) return 0;
    out[0] = code;
    out[1] = (uint8_t)(plen & 0xff);
    out[2] = (uint8_t)((plen >> 8) & 0xff);
    if (plen) memcpy(out + SR_HID_HEADER_LEN, payload, plen);
    return (size_t)SR_HID_HEADER_LEN + plen;
}

/* ---- Bounded JSON payload builder --------------------------------------- */

typedef struct { char *buf; size_t cap; size_t len; bool ok; } jb_t;

static void jb_c(jb_t *j, char c) {
    if (!j->ok) return;
    if (j->len >= j->cap) { j->ok = false; return; }
    j->buf[j->len++] = c;
}
static void jb_s(jb_t *j, const char *s) { while (*s) jb_c(j, *s++); }

/* Emit a JSON string value (with quotes), escaping like the canonical form. */
static void jb_jstr(jb_t *j, const char *s, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    jb_c(j, '"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  jb_s(j, "\\\""); break;
            case '\\': jb_s(j, "\\\\"); break;
            case '\b': jb_s(j, "\\b");  break;
            case '\f': jb_s(j, "\\f");  break;
            case '\n': jb_s(j, "\\n");  break;
            case '\r': jb_s(j, "\\r");  break;
            case '\t': jb_s(j, "\\t");  break;
            default:
                if (c < 0x20) {
                    jb_s(j, "\\u00");
                    jb_c(j, HEX[c >> 4]); jb_c(j, HEX[c & 0xf]);
                } else jb_c(j, (char)c);
        }
    }
    jb_c(j, '"');
}
static void jb_kstr(jb_t *j, const char *key, const char *val, size_t vlen) {
    jb_s(j, key); jb_jstr(j, val, vlen);
}
static void jb_khex(jb_t *j, const char *key, const uint8_t *raw, size_t n) {
    char hex[SR_SIG_LEN * 2 + 1];
    sr_to_hex(raw, n, hex);
    jb_s(j, key); jb_jstr(j, hex, n * 2);
}

/* ---- Response payload formatting ---------------------------------------- */

static void fmt_response(jb_t *j, const sr_response_t *r) {
    switch (r->kind) {
        case SR_RESP_SIGNED:
            jb_c(j, '{');
            jb_khex(j, "\"sig\":", r->signature, SR_SIG_LEN);
            jb_kstr(j, ",\"signer\":", r->signer, strlen(r->signer));
            jb_kstr(j, ",\"request_hash\":", r->request_hash, SR_HASH_HEX_LEN);
            jb_c(j, '}');
            break;
        case SR_RESP_ESCALATED: {
            char amt[SR_AMOUNT_STR_MAX + 1];
            size_t alen = sr_amount_to_str(r->review.amount, amt);
            jb_c(j, '{');
            jb_kstr(j, "\"escalation_id\":", r->request_hash, SR_HASH_HEX_LEN);
            jb_kstr(j, ",\"request_hash\":", r->request_hash, SR_HASH_HEX_LEN);
            jb_s(j, ",\"review\":{");
            jb_kstr(j, "\"amount\":", amt, alen); /* STRING on the wire (#2) */
            jb_kstr(j, ",\"signer\":", r->signer, strlen(r->signer));
            jb_kstr(j, ",\"skill\":", r->review.skill.buf, r->review.skill.len);
            jb_kstr(j, ",\"to\":", r->review.to.buf, r->review.to.len);
            jb_c(j, '}');
            jb_kstr(j, ",\"reason\":", r->reason, strlen(r->reason));
            jb_c(j, '}');
            break;
        }
        case SR_RESP_REJECTED:
        case SR_RESP_BUSY:
            jb_c(j, '{');
            jb_kstr(j, "\"reason\":", r->reason, strlen(r->reason));
            jb_c(j, '}');
            break;
        case SR_RESP_ERROR:
        default: {
            char code[8]; int n = 0; int v = (int)r->error;
            if (v == 0) code[n++] = '0';
            else { char t[8]; int m = 0; while (v) { t[m++] = (char)('0' + v % 10); v /= 10; } while (m) code[n++] = t[--m]; }
            code[n] = '\0';
            jb_c(j, '{');
            jb_s(j, "\"code\":"); jb_s(j, code);
            jb_kstr(j, ",\"reason\":", r->reason ? r->reason : "error",
                    strlen(r->reason ? r->reason : "error"));
            jb_c(j, '}');
            break;
        }
    }
}

static uint8_t rc_for(sr_response_kind_t k) {
    switch (k) {
        case SR_RESP_SIGNED:    return SR_RC_SIGNED;
        case SR_RESP_ESCALATED: return SR_RC_ESCALATED;
        case SR_RESP_REJECTED:  return SR_RC_REJECTED;
        case SR_RESP_BUSY:      return SR_RC_BUSY;
        default:                return SR_RC_ERROR;
    }
}

/* ---- Dispatch ----------------------------------------------------------- */

static size_t build(uint8_t code, const char *payload, size_t plen,
                    uint8_t *out, size_t out_cap) {
    return sr_hid_build_frame(code, (const uint8_t *)payload, (uint16_t)plen, out, out_cap);
}

sr_status_t sr_hid_handle(sr_module_t *m, const uint8_t *frame, size_t frame_len,
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    char pl[SR_HID_MAX_PAYLOAD];
    jb_t j = { pl, sizeof(pl), 0, true };

    sr_frame_t f;
    if (sr_hid_parse_frame(frame, frame_len, &f) != SR_OK) {
        sr_response_t e = { .kind = SR_RESP_ERROR, .error = SR_ERR_PARSE, .reason = "malformed frame" };
        fmt_response(&j, &e);
        *out_len = build(SR_RC_ERROR, pl, j.len, out, out_cap);
        return j.ok ? SR_OK : SR_ERR_PARSE;
    }

    uint8_t rc = SR_RC_ERROR;
    switch (f.cmd) {
        case SR_CMD_REQUEST: {
            sr_request_t req;
            if (sr_request_parse(f.payload, f.length, &req) != SR_OK) {
                sr_response_t e = { .kind = SR_RESP_ERROR, .error = SR_ERR_PARSE, .reason = "invalid request" };
                fmt_response(&j, &e); rc = SR_RC_ERROR;
            } else {
                sr_response_t r = sr_module_handle(m, &req);
                fmt_response(&j, &r); rc = rc_for(r.kind);
            }
            break;
        }
        case SR_CMD_APPLY_APPROVAL: {
            sr_approval_t ap;
            if (sr_approval_parse(f.payload, f.length, &ap) != SR_OK) {
                sr_response_t e = { .kind = SR_RESP_ERROR, .error = SR_ERR_PARSE, .reason = "invalid approval" };
                fmt_response(&j, &e); rc = SR_RC_ERROR;
            } else {
                sr_response_t r = sr_module_approve(m, &ap);
                fmt_response(&j, &r); rc = rc_for(r.kind);
            }
            break;
        }
        case SR_CMD_GET_STATUS: {
            const char *signer = sr_module_identity(m);
            char amt[SR_AMOUNT_STR_MAX + 1];
            sr_amount_t st = { false, m->engine.spent_today };
            size_t alen = sr_amount_to_str(st, amt);
            char pend[8]; int n = 0; size_t pc = sr_esc_count(&m->pending);
            if (pc == 0) pend[n++] = '0';
            else { char t[8]; int mm = 0; while (pc) { t[mm++] = (char)('0' + pc % 10); pc /= 10; } while (mm) pend[n++] = t[--mm]; }
            pend[n] = '\0';
            jb_c(&j, '{');
            jb_s(&j, "\"kill_switch\":"); jb_s(&j, m->engine.kill_switch ? "true" : "false");
            jb_s(&j, ",\"pending\":"); jb_s(&j, pend);
            jb_kstr(&j, ",\"spent_today\":", amt, alen);
            jb_kstr(&j, ",\"signer\":", signer, strlen(signer));
            jb_c(&j, '}');
            rc = SR_RC_STATUS;
            break;
        }
        case SR_CMD_GET_IDENTITY: {
            const char *signer = sr_module_identity(m);
            jb_c(&j, '{');
            jb_kstr(&j, "\"signer\":", signer, strlen(signer));
            jb_c(&j, '}');
            rc = SR_RC_IDENTITY;
            break;
        }
        case SR_CMD_TRIP_KILL_SWITCH:
            sr_module_trip_kill_switch(m);
            jb_s(&j, "{\"ok\":true,\"kill_switch\":true}");
            rc = SR_RC_OK;
            break;
        case SR_CMD_FACTORY_RESET: {
            sr_status_t st = sr_module_factory_reset(m);
            if (st == SR_OK) { jb_s(&j, "{\"ok\":true}"); rc = SR_RC_OK; }
            else {
                sr_response_t e = { .kind = SR_RESP_ERROR, .error = st, .reason = "factory reset unavailable" };
                fmt_response(&j, &e); rc = SR_RC_ERROR;
            }
            break;
        }
        default: {
            sr_response_t e = { .kind = SR_RESP_ERROR, .error = SR_ERR_PARSE, .reason = "unknown command" };
            fmt_response(&j, &e); rc = SR_RC_ERROR;
            break;
        }
    }

    if (!j.ok) return SR_ERR_PARSE;
    *out_len = build(rc, pl, j.len, out, out_cap);
    return *out_len ? SR_OK : SR_ERR_PARSE;
}
