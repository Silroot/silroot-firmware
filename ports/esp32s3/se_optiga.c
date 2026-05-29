/* OPTIGA Trust M secure-element binding for the ESP32-S3 port.
 *
 * TODO(hardware): wire these to the Infineon OPTIGA Trust M driver over I2C.
 * The portable core and transport are complete; only this file and usb_hid.c
 * need real driver glue on hardware.
 *
 * Integration steps for the human:
 *   1. Add the optiga-trust-m component and init the I2C/PAL layer at boot.
 *   2. On first provisioning, generate an EC NIST/secp256k1 key in a data
 *      object (NON-EXTRACTABLE — no export, no seed phrase). Persist only its
 *      public key identity (compressed-point hex) into `g_se.signer_hex`.
 *   3. sr_se_sign: call optiga_crypt_ecdsa_sign over SHA-256(data); convert the
 *      returned ASN.1/DER (r,s) to the raw 64-byte r||s this core expects.
 *      (Hash with optiga_crypt_hash or the bundled mbedtls — must be SHA-256.)
 *   4. sr_se_factory_reset: erase the key data object and re-provision.
 *
 * Until then every entry point returns SR_ERR_NOT_IMPLEMENTED so the firmware
 * fails closed: it will never emit a bogus signature.
 */
#include "../../core/se_iface.h"

#include <string.h>

struct sr_se {
    /* Public identity only. The private key NEVER leaves the OPTIGA element and
     * is never represented in this struct (security: no export path). */
    char signer_hex[SR_PUBKEY_HEX_LEN + 1];
};

/* Single device-wide secure element instance (no dynamic allocation). */
static struct sr_se g_se = {
    /* TODO(hardware): populate from the OPTIGA public key at provisioning.
     * Placeholder identity so GET_IDENTITY has something well-formed to return
     * before the driver is wired. */
    .signer_hex = "02""0000000000000000000000000000000000000000000000000000000000000000"
};

sr_se_t *se_optiga_instance(void) {
    return &g_se;
}

sr_status_t sr_se_sign(sr_se_t *se, const uint8_t *data, size_t len,
                       uint8_t sig[SR_SIG_LEN]) {
    (void)se; (void)data; (void)len; (void)sig;
    /* TODO(hardware): optiga_crypt_hash(SHA-256) + optiga_crypt_ecdsa_sign,
     * then DER -> raw r||s into sig. */
    return SR_ERR_NOT_IMPLEMENTED;
}

const char *sr_se_signer(sr_se_t *se) {
    return se->signer_hex;
}

sr_status_t sr_se_factory_reset(sr_se_t *se) {
    (void)se;
    /* TODO(hardware): erase and re-provision the OPTIGA key data object. */
    return SR_ERR_NOT_IMPLEMENTED;
}
