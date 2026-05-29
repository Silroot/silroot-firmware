#include "policy.h"

#define SECONDS_PER_DAY 86400u

static bool in_list(const sr_str_t *list, size_t count, const sr_str_t *needle) {
    for (size_t i = 0; i < count; i++) {
        if (sr_str_eq(&list[i], needle)) return true;
    }
    return false;
}

static bool within_active_hours(const sr_policy_t *p, uint64_t now) {
    int hour = (int)((now / 3600u) % 24u);
    int start = p->active_start, end = p->active_end;
    if (start <= end) {
        return start <= hour && hour < end;
    }
    /* Wrap-around window, e.g. [22, 6] is active 22:00..23:59 and 00:00..05:59. */
    return hour >= start || hour < end;
}

/* Drop velocity entries that can no longer fall inside the rolling window for
 * this or any later (non-decreasing) `now`: those with t + window <= now.
 * Counting uses addition to avoid unsigned underflow when window > now. */
static size_t prune_and_count(sr_policy_engine_t *e, uint64_t now, uint64_t window) {
    size_t w = 0;
    for (size_t r = 0; r < e->action_count; r++) {
        uint64_t t = e->action_ts[r];
        if (t + window > now) {           /* still inside the window */
            e->action_ts[w++] = t;
        }
    }
    e->action_count = w;
    return w; /* all remaining entries are in-window */
}

void sr_engine_init(sr_policy_engine_t *e, const sr_policy_t *policy, bool kill_switch) {
    e->policy = policy;
    e->kill_switch = kill_switch;
    e->spent_today = 0;
    e->has_day = false;
    e->current_utc_day = 0;
    e->action_count = 0;
}

static sr_verdict_t resolve(sr_policy_engine_t *e, sr_decision_t d, const char *reason,
                            const sr_request_t *req, uint64_t now) {
    if (d == SR_ALLOW) {
        e->spent_today += req->amount.magnitude; /* positive: passed step 6 */
        if (e->action_count >= SR_VELOCITY_CAP) {
            /* Ring is full; drop the oldest. Only reachable if max_actions
             * approaches SR_VELOCITY_CAP. */
            for (size_t i = 1; i < e->action_count; i++) {
                e->action_ts[i - 1] = e->action_ts[i];
            }
            e->action_count--;
        }
        e->action_ts[e->action_count++] = now;
    }
    sr_verdict_t v = { d, reason };
    return v;
}

sr_verdict_t sr_engine_evaluate(sr_policy_engine_t *e, const sr_request_t *req, uint64_t now) {
    const sr_policy_t *p = e->policy;

    /* Reset the daily total at the UTC day boundary before evaluating. */
    uint64_t day = now / SECONDS_PER_DAY;
    if (!e->has_day || e->current_utc_day != day) {
        e->has_day = true;
        e->current_utc_day = day;
        e->spent_today = 0;
    }

    size_t actions_in_window = prune_and_count(e, now, p->window_seconds);

    if (e->kill_switch)
        return resolve(e, SR_REJECT, "kill switch active", req, now);
    if (!in_list(p->skills, p->skills_count, &req->skill))
        return resolve(e, SR_REJECT, "skill not enabled by policy", req, now);
    if (in_list(p->denylist, p->denylist_count, &req->to))
        return resolve(e, SR_REJECT, "recipient is denylisted", req, now);
    if (p->has_active_hours && !within_active_hours(p, now))
        return resolve(e, SR_ESCALATE, "outside active hours", req, now);
    if (actions_in_window >= p->max_actions)
        return resolve(e, SR_ESCALATE, "velocity limit reached", req, now);
    if (sr_amount_is_nonpositive(req->amount))
        return resolve(e, SR_REJECT, "amount must be positive", req, now);
    if (req->amount.magnitude > p->per_tx_cap)
        return resolve(e, SR_ESCALATE, "exceeds per-transaction cap", req, now);
    /* spent_today + amount > daily_cap, overflow-safe. */
    if (req->amount.magnitude > p->daily_cap ||
        e->spent_today > p->daily_cap - req->amount.magnitude)
        return resolve(e, SR_ESCALATE, "exceeds daily cap", req, now);
    if (in_list(p->allowlist, p->allowlist_count, &req->to))
        return resolve(e, SR_ALLOW, "recipient on allowlist", req, now);
    if (p->allowlist_required)
        return resolve(e, SR_ESCALATE, "recipient not on allowlist", req, now);
    return resolve(e, SR_ALLOW, "within policy", req, now);
}
