/* Unit tests: strict wire parsing (REQUEST/APPROVAL), including bounds, the
 * string-amount invariant (#2), and a no-crash fuzz pass over random bytes. */
#include "../core/messages.h"
#include "test.h"

#include <string.h>

static sr_status_t req(const char *json, sr_request_t *out) {
    return sr_request_parse((const uint8_t *)json, strlen(json), out);
}
static sr_status_t apr(const char *json, sr_approval_t *out) {
    return sr_approval_parse((const uint8_t *)json, strlen(json), out);
}

int main(void) {
    sr_request_t r;

    /* Valid request: amount is a STRING on the wire (invariant #2). */
    CHECK(req("{\"to\":\"0xshop\",\"amount\":\"1000\",\"skill\":\"payments\",\"ts\":1700000000}", &r) == SR_OK);
    CHECK(r.amount.magnitude == 1000 && !r.amount.negative);
    CHECK(strcmp(r.to.buf, "0xshop") == 0 && strcmp(r.skill.buf, "payments") == 0);
    CHECK(r.ts == 1700000000ULL);

    /* Field order independence + negative amount string. */
    CHECK(req("{\"ts\":5,\"skill\":\"s\",\"amount\":\"-7\",\"to\":\"a\"}", &r) == SR_OK);
    CHECK(r.amount.negative && r.amount.magnitude == 7);

    /* amount as a bare NUMBER is rejected (must be a string). */
    CHECK(req("{\"to\":\"a\",\"amount\":1000,\"skill\":\"s\",\"ts\":1}", &r) == SR_ERR_PARSE);

    /* amount string that isn't ^-?[0-9]+$ is rejected. */
    CHECK(req("{\"to\":\"a\",\"amount\":\"1f\",\"skill\":\"s\",\"ts\":1}", &r) == SR_ERR_PARSE);

    /* Unknown key (additionalProperties: false). */
    CHECK(req("{\"to\":\"a\",\"amount\":\"1\",\"skill\":\"s\",\"ts\":1,\"x\":2}", &r) == SR_ERR_PARSE);

    /* Missing required field. */
    CHECK(req("{\"to\":\"a\",\"amount\":\"1\",\"skill\":\"s\"}", &r) == SR_ERR_PARSE);

    /* Duplicate key. */
    CHECK(req("{\"to\":\"a\",\"to\":\"b\",\"amount\":\"1\",\"skill\":\"s\",\"ts\":1}", &r) == SR_ERR_PARSE);

    /* Trailing garbage. */
    CHECK(req("{\"to\":\"a\",\"amount\":\"1\",\"skill\":\"s\",\"ts\":1}XYZ", &r) == SR_ERR_PARSE);

    /* Truncated input must not crash and must error. */
    CHECK(req("{", &r) == SR_ERR_PARSE);
    CHECK(req("{\"to\":", &r) == SR_ERR_PARSE);
    CHECK(req("", &r) == SR_ERR_PARSE);

    /* Oversized recipient (> SR_ADDR_MAX) is rejected, not overflowed. */
    {
        char big[SR_ADDR_MAX + 64];
        int n = 0;
        const char *head = "{\"to\":\"";
        memcpy(big + n, head, strlen(head)); n += (int)strlen(head);
        for (int i = 0; i < SR_ADDR_MAX + 10; i++) big[n++] = 'x';
        const char *tail = "\",\"amount\":\"1\",\"skill\":\"s\",\"ts\":1}";
        memcpy(big + n, tail, strlen(tail)); n += (int)strlen(tail);
        big[n] = '\0';
        CHECK(sr_request_parse((const uint8_t *)big, (size_t)n, &r) == SR_ERR_PARSE);
    }

    /* ---- APPROVAL ---- */
    sr_approval_t a;
    const char *h64 = "0000000000000000000000000000000000000000000000000000000000000000";
    char ok[300];
    int on = snprintf(ok, sizeof(ok), "{\"request_hash\":\"%s\",\"owner_sig\":\"", h64);
    for (int i = 0; i < SR_SIG_LEN * 2; i++) ok[on++] = '0';
    ok[on++] = '"'; ok[on++] = '}'; ok[on] = '\0';
    CHECK(apr(ok, &a) == SR_OK);
    CHECK(memcmp(a.request_hash, h64, SR_HASH_HEX_LEN) == 0);

    /* request_hash wrong length / non-hex. */
    CHECK(apr("{\"request_hash\":\"abc\",\"owner_sig\":\"00\"}", &a) == SR_ERR_PARSE);
    CHECK(apr("{\"request_hash\":\"000000000000000000000000000000000000000000000000000000000000000g\",\"owner_sig\":\"00\"}", &a) == SR_ERR_PARSE);

    /* ---- Fuzz: random bytes must never crash; always returns a status. ---- */
    uint32_t seed = 0x12345678u;
    for (int iter = 0; iter < 20000; iter++) {
        uint8_t fuzz[64];
        size_t flen = (size_t)(seed % sizeof(fuzz));
        for (size_t i = 0; i < flen; i++) {
            seed = seed * 1103515245u + 12345u;
            fuzz[i] = (uint8_t)(seed >> 16);
        }
        (void)sr_request_parse(fuzz, flen, &r);
        (void)sr_approval_parse(fuzz, flen, &a);
        seed = seed * 1103515245u + 12345u;
    }
    CHECK(true); /* reaching here without ASan abort is the fuzz assertion */

    TEST_DONE();
}
