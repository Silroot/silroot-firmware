/* Software secure element + software owner key for the host test backend.
 *
 * NOT FOR PRODUCTION. The real module signing key is non-extractable inside the
 * OPTIGA secure element; here we keep a software secp256k1 key (micro-ecc) so
 * the portable core can be exercised on a PC. Even so, this file is the only
 * place a private key exists, and the core never asks for it.
 */
#include "sw_crypto.h"

#include "../../core/digest.h"
#include "../../core/sha256.h"
#include "../../core/vendor/micro-ecc/uECC.h"

#include <stdlib.h>
#include <string.h>

/* Fixed, deterministic test keys (valid secp256k1 scalars, well below n).
 * Distinct so SE `signer` and owner key never collide. */
static const uint8_t DEFAULT_SE_PRIV[32] = {
    0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
    0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33, 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44
};
static const uint8_t DEFAULT_OWNER_PRIV[32] = {
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa, 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,
    0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc, 0xdd,0xdd,0xdd,0xdd,0xdd,0xdd,0xdd,0xdd
};

struct sr_se {
    uint8_t priv[32];
    char    signer_hex[SR_PUBKEY_HEX_LEN + 1];
};

static void compressed_hex(const uint8_t pub[64], char out[SR_PUBKEY_HEX_LEN + 1]) {
    uint8_t comp[SR_PUBKEY_COMP_LEN];
    uECC_compress(pub, comp, uECC_secp256k1());
    sr_to_hex(comp, SR_PUBKEY_COMP_LEN, out);
}

sr_se_t *sw_se_create(const uint8_t *priv32) {
    sr_se_t *se = calloc(1, sizeof(*se));
    if (!se) return NULL;
    memcpy(se->priv, priv32 ? priv32 : DEFAULT_SE_PRIV, 32);
    uint8_t pub[64];
    if (!uECC_compute_public_key(se->priv, pub, uECC_secp256k1())) {
        free(se);
        return NULL;
    }
    compressed_hex(pub, se->signer_hex);
    return se;
}

void sw_se_destroy(sr_se_t *se) { free(se); }

/* ---- se_iface implementation -------------------------------------------- */

sr_status_t sr_se_sign(sr_se_t *se, const uint8_t *data, size_t len,
                       uint8_t sig[SR_SIG_LEN]) {
    uint8_t hash[SR_SHA256_LEN];
    sr_sha256(data, len, hash);
    if (!uECC_sign(se->priv, hash, SR_SHA256_LEN, sig, uECC_secp256k1()))
        return SR_ERR_SE;
    return SR_OK;
}

const char *sr_se_signer(sr_se_t *se) { return se->signer_hex; }

sr_status_t sr_se_factory_reset(sr_se_t *se) {
    (void)se; /* software key is stable across resets in the host backend */
    return SR_OK;
}

/* ---- software owner key ------------------------------------------------- */

sr_status_t sw_owner_init(sw_owner_t *o, const uint8_t *priv32) {
    memcpy(o->priv, priv32 ? priv32 : DEFAULT_OWNER_PRIV, 32);
    uint8_t pub[64];
    if (!uECC_compute_public_key(o->priv, pub, uECC_secp256k1())) return SR_ERR_SE;
    compressed_hex(pub, o->pubkey_hex);
    return SR_OK;
}

sr_status_t sw_owner_sign(const sw_owner_t *o, const char *request_hash_hex,
                          uint8_t sig[SR_SIG_LEN]) {
    uint8_t hash[SR_SHA256_LEN];
    sr_sha256((const uint8_t *)request_hash_hex, SR_HASH_HEX_LEN, hash);
    if (!uECC_sign(o->priv, hash, SR_SHA256_LEN, sig, uECC_secp256k1()))
        return SR_ERR_SE;
    return SR_OK;
}
