#include "ecdsa.h"

#include "digest.h"
#include "sha256.h"
#include "vendor/micro-ecc/uECC.h"

bool sr_ecdsa_verify(const char *pubkey_hex, const uint8_t sig[SR_SIG_LEN],
                     const uint8_t *data, size_t len) {
    /* Decode the compressed public key (33 bytes) and decompress to the 64-byte
     * uncompressed (x||y) form micro-ecc verifies against. */
    uint8_t compressed[SR_PUBKEY_COMP_LEN];
    if (sr_from_hex(pubkey_hex, SR_PUBKEY_HEX_LEN, compressed, SR_PUBKEY_COMP_LEN) != SR_OK)
        return false;
    if (compressed[0] != 0x02 && compressed[0] != 0x03)
        return false; /* not a valid compressed-point prefix */

    uECC_Curve curve = uECC_secp256k1();
    uint8_t pub[64];
    uECC_decompress(compressed, pub, curve);

    uint8_t hash[SR_SHA256_LEN];
    sr_sha256(data, len, hash);

    return uECC_verify(pub, hash, SR_SHA256_LEN, sig, curve) == 1;
}
