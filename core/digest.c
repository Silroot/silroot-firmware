#include "digest.h"

#include "sha256.h"

static const char HEX[] = "0123456789abcdef";

void sr_to_hex(const uint8_t *in, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = HEX[in[i] >> 4];
        out[i * 2 + 1] = HEX[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1; /* uppercase is rejected: spec digests are lowercase hex */
}

sr_status_t sr_from_hex(const char *in, size_t in_len, uint8_t *out, size_t len) {
    if (in_len != len * 2) return SR_ERR_PARSE;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_nibble(in[i * 2]);
        int lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) return SR_ERR_PARSE;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return SR_OK;
}

void sr_sha256_hex(const uint8_t *data, size_t len, char out_hex[SR_HASH_HEX_LEN + 1]) {
    uint8_t raw[SR_SHA256_LEN];
    sr_sha256(data, len, raw);
    sr_to_hex(raw, SR_SHA256_LEN, out_hex);
}
