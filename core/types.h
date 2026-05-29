/* Silroot firmware — shared core types and limits.
 *
 * Portable C11. No platform dependencies, no dynamic allocation. Every buffer
 * size the host can influence is a compile-time constant defined here so the
 * parsers in messages.c and hid_parser.c can bound every read (security
 * invariant #5: treat the host as an attacker).
 */
#ifndef SILROOT_TYPES_H
#define SILROOT_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Status codes ------------------------------------------------------- */

typedef enum {
    SR_OK = 0,
    SR_ERR_PARSE,          /* malformed / oversized host input            */
    SR_ERR_RANGE,          /* numeric overflow / out of supported range   */
    SR_ERR_FULL,           /* pending-escalation list at MAX_PENDING       */
    SR_ERR_NOT_FOUND,      /* no held escalation matches a hash            */
    SR_ERR_BAD_SIG,        /* owner signature failed verification          */
    SR_ERR_HASH_MISMATCH,  /* approval.request_hash != held hash           */
    SR_ERR_SE,             /* secure-element failure                       */
    SR_ERR_NOT_IMPLEMENTED /* hardware stub (TODO(hardware))               */
} sr_status_t;

/* ---- The three verdicts ------------------------------------------------- */

typedef enum {
    SR_ALLOW = 0,
    SR_ESCALATE,
    SR_REJECT
} sr_decision_t;

const char *sr_decision_str(sr_decision_t d); /* "ALLOW" | "ESCALATE" | "REJECT" */

/* ---- Amount ------------------------------------------------------------- */
/*
 * On the wire an amount is a STRING (security invariant #2). Inside the
 * canonical digest preimage it is a bare ASCII decimal integer. We model it as
 * sign + magnitude so the full wire grammar `^-?[0-9]+$` is representable:
 * v0 supports a magnitude up to UINT64_MAX and any sign. Negative and zero
 * amounts are rejected by policy step 6, but are still representable and
 * serializable (e.g. for a rejected-request log hash).
 *
 * TODO(bignum): if amounts ever exceed UINT64_MAX, replace this with a
 * big-integer type; the canonical serializer and policy comparisons are the
 * only call sites.
 */
typedef struct {
    bool     negative;  /* normalized: false when magnitude == 0           */
    uint64_t magnitude; /* absolute value                                  */
} sr_amount_t;

/* True iff the amount is <= 0 (policy step 6). */
static inline bool sr_amount_is_nonpositive(sr_amount_t a) {
    return a.negative || a.magnitude == 0;
}

/* ---- Bounds the host can touch ------------------------------------------ */

#define SR_ADDR_MAX        128   /* recipient identifier, bytes (no NUL)     */
#define SR_SKILL_MAX        64   /* skill name, bytes (no NUL)               */
#define SR_REASON_MAX       64   /* verdict reason text                      */
#define SR_AMOUNT_STR_MAX   21   /* "-" + 20 digits of UINT64_MAX            */

#define SR_SHA256_LEN       32                 /* raw digest bytes           */
#define SR_HASH_HEX_LEN     (SR_SHA256_LEN*2)  /* 64 lowercase hex chars     */
#define SR_SIG_LEN          64                 /* raw secp256k1 r||s         */
#define SR_PUBKEY_COMP_LEN  33                 /* compressed point bytes     */
#define SR_PUBKEY_HEX_LEN   (SR_PUBKEY_COMP_LEN*2) /* 66 hex chars           */

/* Upper bound on canonical bytes of {amount,signer,skill,to}. Worst case has
 * every byte of `to`/`skill` escaped to \uXXXX (6 chars each). */
#define SR_CANONICAL_MAX    2048

/* Max simultaneously-held escalations (security invariant #4). When full, a
 * new ESCALATE verdict yields BUSY instead of holding another. */
#ifndef SR_MAX_PENDING
#define SR_MAX_PENDING       4
#endif

/* Capacity of the rolling velocity-window timestamp ring. Must comfortably
 * exceed any sane policy.max_actions; entries older than the window are pruned
 * on each evaluation. */
#ifndef SR_VELOCITY_CAP
#define SR_VELOCITY_CAP    256
#endif

#endif /* SILROOT_TYPES_H */
