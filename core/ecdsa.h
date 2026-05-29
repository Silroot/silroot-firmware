/* secp256k1 ECDSA-over-SHA256 verify, used to authenticate owner approvals
 * against the registered owner public key (spec/05-signing.md).
 *
 * Backed by micro-ecc (core/vendor/micro-ecc). Signatures are raw 64-byte
 * r||s, and the message is hashed with SHA-256 before verification (matching
 * the reference's ECDSA(SHA256)). ECDSA is non-deterministic, so signature
 * bytes are never compared for equality — only verified.
 */
#ifndef SILROOT_ECDSA_H
#define SILROOT_ECDSA_H

#include "types.h"

/* Verify that `sig` (raw r||s, 64 bytes) is a valid secp256k1/ECDSA-SHA256
 * signature of `data` under the compressed-point public key `pubkey_hex`
 * (SR_PUBKEY_HEX_LEN lowercase-hex chars). Returns true iff valid. */
bool sr_ecdsa_verify(const char *pubkey_hex, const uint8_t sig[SR_SIG_LEN],
                     const uint8_t *data, size_t len);

#endif /* SILROOT_ECDSA_H */
