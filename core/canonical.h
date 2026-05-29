/* Deterministic canonical serialization of the signing payload.
 *
 * Byte-for-byte identical to the reference (../silroot-spec, canonical.py):
 *   - JSON object {amount, signer, skill, to}, keys in lexicographic order:
 *     amount, signer, skill, to.
 *   - No insignificant whitespace; separators "," and ":".
 *   - amount is a bare ASCII decimal integer (no quotes).
 *   - signer/skill/to are JSON strings escaping \" \\ \b \f \n \r \t and other
 *     control chars (< 0x20) as \u00XX; all other bytes (including UTF-8
 *     multibyte) pass through raw, matching Python json.dumps(ensure_ascii=
 *     False). v0 vectors are ASCII.
 *
 * This is a TYPED serializer for exactly one object shape — deliberately not a
 * general JSON library (spec/05-signing.md).
 */
#ifndef SILROOT_CANONICAL_H
#define SILROOT_CANONICAL_H

#include "types.h"

/* The four logical fields hashed and signed (note: signer, not ts). */
typedef struct {
    const char *to;     size_t to_len;
    sr_amount_t amount;
    const char *skill;  size_t skill_len;
    const char *signer; size_t signer_len;
} sr_signing_payload_t;

/* Serialize the canonical bytes of `p` into `out` (capacity `cap`).
 * On success writes the byte count to *out_len (no trailing NUL is required by
 * callers, but one is written if it fits). Returns SR_ERR_PARSE if it would
 * overflow `cap`. */
sr_status_t sr_canonical_serialize(const sr_signing_payload_t *p,
                                   uint8_t *out, size_t cap, size_t *out_len);

/* Convenience: canonical bytes -> SHA-256 -> lowercase hex request_hash. */
sr_status_t sr_request_hash(const sr_signing_payload_t *p,
                            char out_hex[SR_HASH_HEX_LEN + 1]);

#endif /* SILROOT_CANONICAL_H */
