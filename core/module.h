/* The Silroot module: request -> verdict -> sign / hold / reject, plus the
 * owner-approval path. Ties together the secure element, the policy engine, the
 * registered owner public key, and the bounded escalation store.
 *
 * The host is untrusted. The only trusted inputs are the secure element (which
 * never exports its key) and a signature from the registered owner public key.
 */
#ifndef SILROOT_MODULE_H
#define SILROOT_MODULE_H

#include "escalation.h"
#include "policy.h"
#include "se_iface.h"

#define SR_REJECT_LOG_MAX 8

/* Maps to the wire responses in transport/hid_protocol.h. */
typedef enum {
    SR_RESP_SIGNED = 0, /* ALLOW: signature + signer + request_hash      */
    SR_RESP_ESCALATED,  /* ESCALATE held: escalation_id/request_hash/... */
    SR_RESP_REJECTED,   /* REJECT: reason (logged on-device)             */
    SR_RESP_BUSY,       /* ESCALATE but pending list full (invariant #4) */
    SR_RESP_ERROR       /* malformed input / internal error              */
} sr_response_kind_t;

typedef struct {
    sr_response_kind_t kind;
    char         request_hash[SR_HASH_HEX_LEN + 1];
    uint8_t      signature[SR_SIG_LEN]; /* valid iff kind == SR_RESP_SIGNED */
    const char  *signer;                /* SE public identity (compressed hex) */
    const char  *reason;                /* verdict / error explanation */
    sr_request_t review;                /* {to, amount, skill}; +signer above */
    sr_status_t  error;                 /* set iff kind == SR_RESP_ERROR */
} sr_response_t;

typedef struct {
    char        request_hash[SR_HASH_HEX_LEN + 1];
    const char *reason;
} sr_reject_entry_t;

typedef struct {
    sr_se_t           *se;
    sr_policy_engine_t engine;
    char               owner_pubkey_hex[SR_PUBKEY_HEX_LEN + 1];
    sr_esc_store_t     pending;
    sr_reject_entry_t  reject_log[SR_REJECT_LOG_MAX];
    size_t             reject_log_count; /* total rejects (ring wraps)     */
} sr_module_t;

sr_status_t sr_module_init(sr_module_t *m, sr_se_t *se, const sr_policy_t *policy,
                           const char *owner_pubkey_hex, bool kill_switch);

/* Handle a request: evaluate against the trusted clock (rtc_now()), then sign,
 * hold, or reject. */
sr_response_t sr_module_handle(sr_module_t *m, const sr_request_t *req);

/* Apply an owner approval to a held escalation (escalation binding,
 * invariant #3). */
sr_response_t sr_module_approve(sr_module_t *m, const sr_approval_t *ap);

void sr_module_trip_kill_switch(sr_module_t *m);

/* SE public identity (the `signer`). */
const char *sr_module_identity(sr_module_t *m);

/* Wipe held state and the secure element. */
sr_status_t sr_module_factory_reset(sr_module_t *m);

#endif /* SILROOT_MODULE_H */
