/* Protocol message structs and strict, allocation-free wire parsers.
 *
 * Mirrors ../silroot-spec/schemas and spec/03-messages.md. All host input is
 * parsed here through length-checked, no-allocation extractors. There is no
 * general JSON library: each message shape has a dedicated parser, and every
 * field is bounded by the SR_*_MAX limits in types.h (security invariant #5).
 */
#ifndef SILROOT_MESSAGES_H
#define SILROOT_MESSAGES_H

#include "types.h"

#define SR_MAX_LIST 16 /* max entries in allowlist/denylist/skills */

/* A bounded byte string (recipient id or skill name). Stored with an explicit
 * length so embedded control chars survive byte-exactly into the canonical
 * form; a convenience NUL is always present at buf[len]. */
typedef struct {
    char   buf[SR_ADDR_MAX + 1];
    size_t len;
} sr_str_t;

/* Request: what the agent asks the module to authorize. Note `ts` is parsed
 * (it is part of the wire Request) but is NEVER used as the policy clock and is
 * NOT part of the digest — see rtc_iface.h and canonical.h. */
typedef struct {
    sr_str_t    to;
    sr_amount_t amount; /* parsed from a wire STRING (invariant #2) */
    sr_str_t    skill;
    uint64_t    ts;     /* host-supplied, untrusted; advisory only */
} sr_request_t;

/* Owner approval of a held escalation. */
typedef struct {
    char    request_hash[SR_HASH_HEX_LEN + 1]; /* 64 lowercase hex + NUL */
    uint8_t owner_sig[SR_SIG_LEN];             /* raw secp256k1 r||s */
} sr_approval_t;

/* Owner-defined policy. */
typedef struct {
    uint64_t per_tx_cap;
    uint64_t daily_cap;
    sr_str_t allowlist[SR_MAX_LIST]; size_t allowlist_count;
    sr_str_t denylist[SR_MAX_LIST];  size_t denylist_count;
    bool     allowlist_required;
    uint64_t max_actions;
    uint64_t window_seconds;
    bool     has_active_hours;
    int      active_start; /* UTC hour [0,23] */
    int      active_end;   /* UTC hour [0,23], half-open [start,end) */
    sr_str_t skills[SR_MAX_LIST]; size_t skills_count;
} sr_policy_t;

/* ---- Helpers ------------------------------------------------------------ */

/* True iff a == b byte-for-byte. */
bool sr_str_eq(const sr_str_t *a, const sr_str_t *b);

/* Set s to a NUL-terminated C string, bounded by SR_ADDR_MAX.
 * Returns SR_ERR_PARSE if too long. */
sr_status_t sr_str_set(sr_str_t *s, const char *src, size_t len);

/* Parse a wire amount STRING matching ^-?[0-9]+$ (invariant #2). Rejects empty,
 * non-digit, and magnitude overflow (> UINT64_MAX). "-0" normalizes to 0. */
sr_status_t sr_amount_parse(const char *s, size_t len, sr_amount_t *out);

/* Format an amount as a decimal string (with leading '-' if negative) into
 * `out` (SR_AMOUNT_STR_MAX + 1 bytes). Returns the length (excluding NUL). */
size_t sr_amount_to_str(sr_amount_t a, char out[SR_AMOUNT_STR_MAX + 1]);

/* ---- Wire parsers (host is untrusted) ----------------------------------- */

/* Parse a REQUEST JSON payload {to, amount(string), skill, ts}. */
sr_status_t sr_request_parse(const uint8_t *json, size_t len, sr_request_t *out);

/* Parse an APPLY_APPROVAL JSON payload {request_hash(hex), owner_sig(hex)}. */
sr_status_t sr_approval_parse(const uint8_t *json, size_t len, sr_approval_t *out);

#endif /* SILROOT_MESSAGES_H */
