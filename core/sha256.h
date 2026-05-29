/* SHA-256 (FIPS 180-4). Small, dependency-free, used in both the host and
 * ESP32-S3 builds so the canonical digest is byte-identical on every target.
 */
#ifndef SILROOT_SHA256_H
#define SILROOT_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SR_SHA256_DIGEST_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} sr_sha256_ctx;

void sr_sha256_init(sr_sha256_ctx *ctx);
void sr_sha256_update(sr_sha256_ctx *ctx, const uint8_t *data, size_t len);
void sr_sha256_final(sr_sha256_ctx *ctx, uint8_t out[SR_SHA256_DIGEST_LEN]);

/* One-shot convenience. */
void sr_sha256(const uint8_t *data, size_t len, uint8_t out[SR_SHA256_DIGEST_LEN]);

#endif /* SILROOT_SHA256_H */
