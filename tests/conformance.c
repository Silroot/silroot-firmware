/* Conformance harness: replays every vector in ../silroot-spec/vectors through
 * the C engine and asserts byte-identical results against the reference oracle.
 *
 *   - policy_eval vectors : the verdict sequence must match expected_verdicts.
 *     Each request's ts is injected into the MOCK clock (rtc_mock_set) purely so
 *     the vectors stay deterministic — this is the ONLY place ts feeds the
 *     clock, and only in tests. Production reads rtc_now() from the RTC and
 *     never touches request.ts.
 *   - digest vectors      : canonical bytes and SHA-256 must match exactly.
 *
 * The vectors directory is argv[1], else the compile-time SR_VECTORS_DIR.
 */
#include "../core/canonical.h"
#include "../core/digest.h"
#include "../core/messages.h"
#include "../core/policy.h"
#include "../core/rtc_iface.h"
#include "../ports/host/rtc_mock.h"
#include "test.h"
#include "vecjson.h"

#include <dirent.h>
#include <stdlib.h>
#include <string.h>

#ifndef SR_VECTORS_DIR
#define SR_VECTORS_DIR "../silroot-spec/vectors"
#endif

static void set_strlist(const vj_value *arr, sr_str_t *out, size_t *count, size_t cap) {
    *count = 0;
    if (!vj_is(arr, VJ_ARR)) return;
    for (size_t i = 0; i < arr->count && *count < cap; i++) {
        const char *s = vj_str(vj_at(arr, i));
        if (s) { sr_str_set(&out[*count], s, strlen(s)); (*count)++; }
    }
}

static void build_policy(const vj_value *pj, sr_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->per_tx_cap = (uint64_t)vj_i64(vj_get(pj, "per_tx_cap"));
    p->daily_cap = (uint64_t)vj_i64(vj_get(pj, "daily_cap"));
    set_strlist(vj_get(pj, "allowlist"), p->allowlist, &p->allowlist_count, SR_MAX_LIST);
    set_strlist(vj_get(pj, "denylist"), p->denylist, &p->denylist_count, SR_MAX_LIST);
    p->allowlist_required = vj_bool(vj_get(pj, "allowlist_required"));
    p->max_actions = (uint64_t)vj_i64(vj_get(pj, "max_actions"));
    p->window_seconds = (uint64_t)vj_i64(vj_get(pj, "window_seconds"));
    const vj_value *ah = vj_get(pj, "active_hours");
    if (vj_is(ah, VJ_ARR) && ah->count == 2) {
        p->has_active_hours = true;
        p->active_start = (int)vj_i64(vj_at(ah, 0));
        p->active_end = (int)vj_i64(vj_at(ah, 1));
    } else {
        p->has_active_hours = false;
    }
    set_strlist(vj_get(pj, "skills"), p->skills, &p->skills_count, SR_MAX_LIST);
}

/* Build a request from a vector entry. Vector amounts are JSON numbers; we feed
 * the raw token through sr_amount_parse (it accepts ^-?[0-9]+$, incl. negatives). */
static bool build_request(const vj_value *rj, sr_request_t *req) {
    memset(req, 0, sizeof(*req));
    const char *to = vj_str(vj_get(rj, "to"));
    const char *skill = vj_str(vj_get(rj, "skill"));
    const vj_value *amt = vj_get(rj, "amount");
    const vj_value *ts = vj_get(rj, "ts");
    if (!to || !skill || !vj_is(amt, VJ_NUM) || !vj_is(ts, VJ_NUM)) return false;
    if (sr_str_set(&req->to, to, strlen(to)) != SR_OK) return false;
    if (sr_str_set(&req->skill, skill, strlen(skill)) != SR_OK) return false;
    if (sr_amount_parse(amt->str, strlen(amt->str), &req->amount) != SR_OK) return false;
    req->ts = (uint64_t)ts->i64;
    return true;
}

static int run_policy_file(const char *path) {
    int fails = 0;
    size_t len;
    char *text = vj_read_file(path, &len);
    if (!text) { printf("  FAIL cannot read %s\n", path); return 1; }
    vj_value *v = vj_parse(text, len);
    if (!v) { printf("  FAIL cannot parse %s\n", path); free(text); return 1; }

    sr_policy_t policy;
    build_policy(vj_get(v, "policy"), &policy);
    sr_policy_engine_t engine;
    sr_engine_init(&engine, &policy, vj_bool(vj_get(v, "kill_switch")));

    const vj_value *reqs = vj_get(v, "requests");
    const vj_value *exp = vj_get(v, "expected_verdicts");
    if (!vj_is(reqs, VJ_ARR) || !vj_is(exp, VJ_ARR) || reqs->count != exp->count) {
        printf("  FAIL %s: malformed vector\n", path);
        vj_free(v); free(text); return 1;
    }

    for (size_t i = 0; i < reqs->count; i++) {
        sr_request_t req;
        if (!build_request(vj_at(reqs, i), &req)) {
            printf("  FAIL %s req %zu: bad request\n", path, i);
            fails++; continue;
        }
        /* Inject the request ts into the mock clock (tests only). */
        rtc_mock_set(req.ts);
        sr_verdict_t verdict = sr_engine_evaluate(&engine, &req, rtc_now());
        const char *got = sr_decision_str(verdict.decision);
        const char *want = vj_str(vj_at(exp, i));
        g_checks++;
        if (!want || strcmp(got, want) != 0) {
            fails++;
            printf("  FAIL %s req %zu: got %s want %s\n", path, i, got, want ? want : "?");
        }
    }
    vj_free(v); free(text);
    return fails;
}

static int run_digest_file(const char *path) {
    int fails = 0;
    size_t len;
    char *text = vj_read_file(path, &len);
    if (!text) { printf("  FAIL cannot read %s\n", path); return 1; }
    vj_value *v = vj_parse(text, len);
    if (!v) { printf("  FAIL cannot parse %s\n", path); free(text); return 1; }

    const vj_value *msg = vj_get(v, "message");
    const char *to = vj_str(vj_get(msg, "to"));
    const char *skill = vj_str(vj_get(msg, "skill"));
    const char *signer = vj_str(vj_get(msg, "signer"));
    const vj_value *amt = vj_get(msg, "amount");
    const char *want_canon = vj_str(vj_get(v, "canonical"));
    size_t want_canon_len = vj_get(v, "canonical") ? vj_get(v, "canonical")->str_len : 0;
    const char *want_sha = vj_str(vj_get(v, "sha256"));

    sr_amount_t amount = {0};
    if (!to || !skill || !signer || !vj_is(amt, VJ_NUM) || !want_canon || !want_sha ||
        sr_amount_parse(amt->str, strlen(amt->str), &amount) != SR_OK) {
        printf("  FAIL %s: malformed digest vector\n", path);
        vj_free(v); free(text); return 1;
    }

    sr_signing_payload_t p = {
        to, strlen(to), amount, skill, strlen(skill), signer, strlen(signer)
    };
    uint8_t buf[SR_CANONICAL_MAX];
    size_t clen = 0;
    sr_canonical_serialize(&p, buf, sizeof(buf), &clen);
    char hash[SR_HASH_HEX_LEN + 1];
    sr_request_hash(&p, hash);

    g_checks++;
    if (clen != want_canon_len || memcmp(buf, want_canon, clen) != 0) {
        fails++;
        printf("  FAIL %s: canonical mismatch\n    got : %.*s\n    want: %s\n",
               path, (int)clen, (const char *)buf, want_canon);
    }
    g_checks++;
    if (strcmp(hash, want_sha) != 0) {
        fails++;
        printf("  FAIL %s: sha256 mismatch got %s want %s\n", path, hash, want_sha);
    }

    vj_free(v); free(text);
    return fails;
}

typedef int (*runner_fn)(const char *path);

static int run_dir(const char *dir, runner_fn fn, const char *label) {
    DIR *d = opendir(dir);
    if (!d) { printf("  FAIL cannot open %s (%s)\n", dir, label); return 1; }
    int fails = 0, files = 0;
    struct dirent *e;
    char path[1024];
    while ((e = readdir(d)) != NULL) {
        const char *name = e->d_name;
        size_t nl = strlen(name);
        if (nl < 6 || strcmp(name + nl - 5, ".json") != 0) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, name);
        fails += fn(path);
        files++;
    }
    closedir(d);
    if (files == 0) { printf("  FAIL no %s vectors in %s\n", label, dir); return 1; }
    printf("  %s: %d files\n", label, files);
    return fails;
}

int main(int argc, char **argv) {
    const char *base = (argc >= 2) ? argv[1] : SR_VECTORS_DIR;
    char policy_dir[1024], digest_dir[1024];
    snprintf(policy_dir, sizeof(policy_dir), "%s/policy_eval", base);
    snprintf(digest_dir, sizeof(digest_dir), "%s/digests", base);

    printf("conformance vectors: %s\n", base);
    g_fail += run_dir(policy_dir, run_policy_file, "policy_eval");
    g_fail += run_dir(digest_dir, run_digest_file, "digests");

    TEST_DONE();
}
