/* Secure-element abstraction.
 *
 * Models the module signing key, which lives inside the secure element:
 * non-extractable, no export path, no seed phrase (spec/02-trust-model.md).
 * There is deliberately NO function that returns the private key. The firmware
 * never reads, derives, or transmits the module private key. Period.
 *
 * Bindings:
 *   - Production (ESP32-S3): ports/esp32s3/se_optiga.c -> OPTIGA Trust M
 *     (currently TODO(hardware) stubs returning SR_ERR_NOT_IMPLEMENTED).
 *   - Host tests:            ports/host/se_software.c -> software secp256k1
 *     (micro-ecc). NOT for production.
 *
 * `sr_se_t` is an opaque handle; each port defines the concrete type.
 */
#ifndef SILROOT_SE_IFACE_H
#define SILROOT_SE_IFACE_H

#include "types.h"

typedef struct sr_se sr_se_t;

/* Sign `len` bytes on-device with the module key (ECDSA over SHA-256).
 * Writes a raw 64-byte secp256k1 signature (r||s) to `sig`. The element hashes
 * the message internally; callers pass the canonical bytes, not a digest. */
sr_status_t sr_se_sign(sr_se_t *se, const uint8_t *data, size_t len,
                       uint8_t sig[SR_SIG_LEN]);

/* Stable public identity of the signing key: compressed-point lowercase hex,
 * NUL-terminated (SR_PUBKEY_HEX_LEN chars). This is the `signer` field. */
const char *sr_se_signer(sr_se_t *se);

/* Wipe device state. Loses no funds (funds live in a smart account; the owner
 * key re-enrolls a replacement module). */
sr_status_t sr_se_factory_reset(sr_se_t *se);

#endif /* SILROOT_SE_IFACE_H */
