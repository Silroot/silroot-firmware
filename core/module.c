#include "module.h"

#include "canonical.h"
#include "ecdsa.h"
#include "rtc_iface.h"
#include <string.h>

static void payload_of(const sr_module_t *m, const sr_request_t *req,
                       sr_signing_payload_t *p) {
    const char *signer = sr_se_signer(m->se);
    p->to = req->to.buf;        p->to_len = req->to.len;
    p->amount = req->amount;
    p->skill = req->skill.buf;  p->skill_len = req->skill.len;
    p->signer = signer;         p->signer_len = strlen(signer);
}

static sr_response_t err(sr_status_t st, const char *reason) {
    sr_response_t r;
    memset(&r, 0, sizeof(r));
    r.kind = SR_RESP_ERROR;
    r.error = st;
    r.reason = reason;
    return r;
}

sr_status_t sr_module_init(sr_module_t *m, sr_se_t *se, const sr_policy_t *policy,
                           const char *owner_pubkey_hex, bool kill_switch) {
    if (!m || !se || !policy || !owner_pubkey_hex) return SR_ERR_PARSE;
    if (strlen(owner_pubkey_hex) != SR_PUBKEY_HEX_LEN) return SR_ERR_PARSE;

    memset(m, 0, sizeof(*m));
    m->se = se;
    sr_engine_init(&m->engine, policy, kill_switch);
    memcpy(m->owner_pubkey_hex, owner_pubkey_hex, SR_PUBKEY_HEX_LEN);
    m->owner_pubkey_hex[SR_PUBKEY_HEX_LEN] = '\0';
    sr_esc_init(&m->pending);
    m->reject_log_count = 0;
    return SR_OK;
}

const char *sr_module_identity(sr_module_t *m) {
    return sr_se_signer(m->se);
}

void sr_module_trip_kill_switch(sr_module_t *m) {
    m->engine.kill_switch = true;
}

static void log_reject(sr_module_t *m, const char *hash, const char *reason) {
    size_t slot = m->reject_log_count % SR_REJECT_LOG_MAX;
    memcpy(m->reject_log[slot].request_hash, hash, SR_HASH_HEX_LEN + 1);
    m->reject_log[slot].reason = reason;
    m->reject_log_count++;
}

sr_response_t sr_module_handle(sr_module_t *m, const sr_request_t *req) {
    /* SECURITY INVARIANT #1: the evaluation clock is the trusted RTC, never
     * request.ts. */
    uint64_t now = rtc_now();
    sr_verdict_t verdict = sr_engine_evaluate(&m->engine, req, now);

    sr_signing_payload_t payload;
    payload_of(m, req, &payload);

    sr_response_t r;
    memset(&r, 0, sizeof(r));
    r.signer = payload.signer;
    r.reason = verdict.reason;
    r.review = *req;

    if (sr_request_hash(&payload, r.request_hash) != SR_OK)
        return err(SR_ERR_PARSE, "request too large to canonicalize");

    switch (verdict.decision) {
        case SR_ALLOW: {
            uint8_t canon[SR_CANONICAL_MAX];
            size_t clen = 0;
            if (sr_canonical_serialize(&payload, canon, sizeof(canon), &clen) != SR_OK)
                return err(SR_ERR_PARSE, "canonicalization failed");
            if (sr_se_sign(m->se, canon, clen, r.signature) != SR_OK)
                return err(SR_ERR_SE, "secure element sign failed");
            r.kind = SR_RESP_SIGNED;
            return r;
        }
        case SR_ESCALATE: {
            sr_status_t st = sr_esc_add(&m->pending, r.request_hash, req, verdict.reason);
            if (st == SR_ERR_FULL) {
                r.kind = SR_RESP_BUSY;
                r.reason = "pending escalation list full";
                return r;
            }
            r.kind = SR_RESP_ESCALATED;
            return r;
        }
        case SR_REJECT:
        default:
            /* Refuse on-device, never escalate, log. */
            log_reject(m, r.request_hash, verdict.reason);
            r.kind = SR_RESP_REJECTED;
            return r;
    }
}

sr_response_t sr_module_approve(sr_module_t *m, const sr_approval_t *ap) {
    sr_response_t r;
    memset(&r, 0, sizeof(r));
    r.signer = sr_se_signer(m->se);
    memcpy(r.request_hash, ap->request_hash, SR_HASH_HEX_LEN + 1);

    /* Binding check (b): approval.request_hash must byte-equal a HELD hash.
     * Looking the hold up by that hash IS that check; a swapped hash misses. */
    sr_held_t *held = sr_esc_find(&m->pending, ap->request_hash);
    if (!held) {
        r.kind = SR_RESP_REJECTED;
        r.reason = "no held request matches hash";
        log_reject(m, ap->request_hash, r.reason);
        return r;
    }

    /* Binding check (a): owner_sig must verify against the registered owner
     * public key over exactly those request_hash bytes. */
    if (!sr_ecdsa_verify(m->owner_pubkey_hex, ap->owner_sig,
                         (const uint8_t *)ap->request_hash, SR_HASH_HEX_LEN)) {
        r.kind = SR_RESP_REJECTED;
        r.reason = "owner signature invalid";
        log_reject(m, ap->request_hash, r.reason);
        return r;
    }

    /* Approved: re-derive the held payload and sign on-device, then release. */
    sr_signing_payload_t payload;
    payload_of(m, &held->request, &payload);
    r.review = held->request;

    uint8_t canon[SR_CANONICAL_MAX];
    size_t clen = 0;
    if (sr_canonical_serialize(&payload, canon, sizeof(canon), &clen) != SR_OK)
        return err(SR_ERR_PARSE, "canonicalization failed");
    if (sr_se_sign(m->se, canon, clen, r.signature) != SR_OK)
        return err(SR_ERR_SE, "secure element sign failed");

    sr_esc_remove(&m->pending, ap->request_hash);
    r.kind = SR_RESP_SIGNED;
    r.reason = "approved by owner";
    return r;
}

sr_status_t sr_module_factory_reset(sr_module_t *m) {
    sr_esc_init(&m->pending);
    m->reject_log_count = 0;
    m->engine.spent_today = 0;
    m->engine.has_day = false;
    m->engine.action_count = 0;
    return sr_se_factory_reset(m->se);
}
