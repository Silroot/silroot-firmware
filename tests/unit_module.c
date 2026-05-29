/* Unit tests: the module state machine and escalation binding (invariant #3),
 * MAX_PENDING overflow -> BUSY (invariant #4), and the trusted-clock seam. */
#include "../core/module.h"
#include "../core/rtc_iface.h"
#include "../ports/host/rtc_mock.h"
#include "../ports/host/sw_crypto.h"
#include "test.h"

#include <stdio.h>
#include <string.h>

static void mk_str(sr_str_t *s, const char *v) { sr_str_set(s, v, strlen(v)); }

static void open_policy(sr_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->per_tx_cap = 100;
    p->daily_cap = 100000;
    p->allowlist_required = false;
    p->max_actions = 100;
    p->window_seconds = 3600;
    p->has_active_hours = false;
    mk_str(&p->skills[0], "payments");
    p->skills_count = 1;
}

static sr_request_t mk_req(const char *to, uint64_t amount, const char *skill) {
    sr_request_t r;
    memset(&r, 0, sizeof(r));
    mk_str(&r.to, to);
    r.amount.negative = false;
    r.amount.magnitude = amount;
    mk_str(&r.skill, skill);
    r.ts = 1700000000;
    return r;
}

int main(void) {
    rtc_mock_set(1700000000);

    sr_se_t *se = sw_se_create(NULL);
    sw_owner_t owner, attacker;
    sw_owner_init(&owner, NULL);
    /* A distinct attacker owner key. */
    uint8_t apriv[32];
    memset(apriv, 0x5e, sizeof(apriv));
    sw_owner_init(&attacker, apriv);

    sr_policy_t policy;
    open_policy(&policy);

    sr_module_t m;
    CHECK(sr_module_init(&m, se, &policy, owner.pubkey_hex, false) == SR_OK);

    /* ALLOW signs on-device. */
    sr_request_t small = mk_req("0xshop", 50, "payments");
    sr_response_t r = sr_module_handle(&m, &small);
    CHECK(r.kind == SR_RESP_SIGNED);
    CHECK(r.request_hash[0] != '\0');

    /* Over per-tx cap escalates and is held. */
    sr_request_t big = mk_req("0xshop", 500, "payments");
    sr_response_t esc = sr_module_handle(&m, &big);
    CHECK(esc.kind == SR_RESP_ESCALATED);
    CHECK(sr_esc_count(&m.pending) == 1);

    /* Valid owner approval releases a signature. */
    sr_approval_t ap;
    memset(&ap, 0, sizeof(ap));
    memcpy(ap.request_hash, esc.request_hash, SR_HASH_HEX_LEN + 1);
    CHECK(sw_owner_sign(&owner, esc.request_hash, ap.owner_sig) == SR_OK);
    sr_response_t approved = sr_module_approve(&m, &ap);
    CHECK(approved.kind == SR_RESP_SIGNED);
    CHECK(sr_esc_count(&m.pending) == 0); /* hold released */

    /* Forged owner signature (attacker key over the right hash) is REJECTED. */
    sr_response_t esc2 = sr_module_handle(&m, &big);
    CHECK(esc2.kind == SR_RESP_ESCALATED);
    sr_approval_t forged;
    memset(&forged, 0, sizeof(forged));
    memcpy(forged.request_hash, esc2.request_hash, SR_HASH_HEX_LEN + 1);
    CHECK(sw_owner_sign(&attacker, esc2.request_hash, forged.owner_sig) == SR_OK);
    sr_response_t fr = sr_module_approve(&m, &forged);
    CHECK(fr.kind == SR_RESP_REJECTED);
    CHECK(sr_esc_count(&m.pending) == 1); /* still held, not signed */

    /* Request-swap: owner validly signs a DIFFERENT (not held) hash -> REJECT. */
    const char *other = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef0";
    sr_approval_t swap;
    memset(&swap, 0, sizeof(swap));
    memcpy(swap.request_hash, other, SR_HASH_HEX_LEN + 1);
    CHECK(sw_owner_sign(&owner, other, swap.owner_sig) == SR_OK);
    sr_response_t sr = sr_module_approve(&m, &swap);
    CHECK(sr.kind == SR_RESP_REJECTED);

    /* MAX_PENDING overflow -> BUSY (invariant #4). One escalation is already
     * held (esc2); fill the rest with distinct recipients, then overflow. */
    char to[32];
    size_t want_more = SR_MAX_PENDING - sr_esc_count(&m.pending);
    for (size_t i = 0; i < want_more; i++) {
        snprintf(to, sizeof(to), "0xpending%zu", i);
        sr_request_t pr = mk_req(to, 500, "payments");
        sr_response_t e = sr_module_handle(&m, &pr);
        CHECK(e.kind == SR_RESP_ESCALATED);
    }
    CHECK(sr_esc_count(&m.pending) == SR_MAX_PENDING);
    sr_request_t over = mk_req("0xoneTooMany", 500, "payments");
    sr_response_t busy = sr_module_handle(&m, &over);
    CHECK(busy.kind == SR_RESP_BUSY);
    CHECK(sr_esc_count(&m.pending) == SR_MAX_PENDING); /* not held */

    /* Kill switch: every request REJECTs. */
    sr_module_trip_kill_switch(&m);
    sr_request_t ksr = mk_req("0xshop", 10, "payments");
    sr_response_t ks = sr_module_handle(&m, &ksr);
    CHECK(ks.kind == SR_RESP_REJECTED);

    sw_se_destroy(se);
    TEST_DONE();
}
