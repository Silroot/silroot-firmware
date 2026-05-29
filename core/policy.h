/* The policy engine: deterministic, ordered, first-match-wins verdict
 * evaluation (spec/04-policy.md). Ported 1:1 from the reference
 * (../silroot-spec/reference/src/silroot/policy.py), with one deliberate
 * difference required by security invariant #1: the evaluation clock `now` is
 * the TRUSTED clock supplied by the caller (from rtc_now()), never request.ts.
 *
 *   1.  kill switch active             -> REJECT
 *   2.  skill not in policy.skills     -> REJECT
 *   3.  to in denylist                 -> REJECT
 *   4.  active_hours set & now outside -> ESCALATE
 *   5.  actions in window >= max       -> ESCALATE
 *   6.  amount <= 0                    -> REJECT
 *   7.  amount > per_tx_cap            -> ESCALATE
 *   8.  spent_today + amount > daily   -> ESCALATE
 *   9.  to in allowlist                -> ALLOW
 *   10. allowlist_required is true     -> ESCALATE
 *   11. otherwise                      -> ALLOW
 *
 * spent_today and the velocity window count ONLY ALLOW verdicts. spent_today
 * resets at the UTC day boundary (now / 86400). Velocity is a rolling window.
 * Integer-only math, no floats anywhere.
 */
#ifndef SILROOT_POLICY_H
#define SILROOT_POLICY_H

#include "messages.h"

typedef struct {
    sr_decision_t decision;
    const char   *reason; /* static string; matches the reference text */
} sr_verdict_t;

typedef struct {
    const sr_policy_t *policy;
    bool     kill_switch;
    uint64_t spent_today;
    bool     has_day;
    uint64_t current_utc_day;
    uint64_t action_ts[SR_VELOCITY_CAP];
    size_t   action_count;
} sr_policy_engine_t;

void sr_engine_init(sr_policy_engine_t *e, const sr_policy_t *policy, bool kill_switch);

/* Evaluate `req` at trusted time `now` (seconds, UTC). Updates spent_today and
 * the velocity window iff the verdict is ALLOW. */
sr_verdict_t sr_engine_evaluate(sr_policy_engine_t *e, const sr_request_t *req, uint64_t now);

#endif /* SILROOT_POLICY_H */
