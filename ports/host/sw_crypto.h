/* Host-only software crypto: a software secure element and a software owner key
 * for the native test backend. NOT FOR PRODUCTION — the real module signing key
 * lives in the OPTIGA secure element and never exists in host memory.
 */
#ifndef SILROOT_SW_CRYPTO_H
#define SILROOT_SW_CRYPTO_H

#include "../../core/se_iface.h"

/* Create a software secure element. If `priv32` is NULL a fixed deterministic
 * test key is used (stable `signer`). Returns NULL on failure. Free with
 * sw_se_destroy. */
sr_se_t *sw_se_create(const uint8_t *priv32);
void     sw_se_destroy(sr_se_t *se);

/* Software owner key (the human's root of authority), modeled for tests. */
typedef struct {
    uint8_t priv[32];
    char    pubkey_hex[SR_PUBKEY_HEX_LEN + 1]; /* compressed-point lowercase hex */
} sw_owner_t;

/* Initialize from a 32-byte private key (deterministic test key if NULL). */
sr_status_t sw_owner_init(sw_owner_t *o, const uint8_t *priv32);

/* Sign a request_hash (64 hex chars) the way OwnerKey.approve does: ECDSA over
 * SHA-256 of the request_hash ASCII bytes. Writes raw r||s to `sig`. */
sr_status_t sw_owner_sign(const sw_owner_t *o, const char *request_hash_hex,
                          uint8_t sig[SR_SIG_LEN]);

#endif /* SILROOT_SW_CRYPTO_H */
