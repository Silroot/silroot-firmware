/* SHA-256 digest helpers: raw bytes -> lowercase hex, as used for the
 * canonical request_hash (spec/05-signing.md). */
#ifndef SILROOT_DIGEST_H
#define SILROOT_DIGEST_H

#include "types.h"

/* Write the lowercase hex of `len` bytes into `out` (2*len chars + NUL).
 * `out` must hold at least 2*len + 1 bytes. */
void sr_to_hex(const uint8_t *in, size_t len, char *out);

/* Parse `2*len` lowercase-hex chars into `out` (len bytes).
 * Returns SR_OK, or SR_ERR_PARSE on a non-hex char / wrong length. */
sr_status_t sr_from_hex(const char *in, size_t in_len, uint8_t *out, size_t len);

/* SHA-256(data) as lowercase hex into `out_hex` (SR_HASH_HEX_LEN + 1 bytes). */
void sr_sha256_hex(const uint8_t *data, size_t len, char out_hex[SR_HASH_HEX_LEN + 1]);

#endif /* SILROOT_DIGEST_H */
