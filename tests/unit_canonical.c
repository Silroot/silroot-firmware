/* Unit tests: canonical serialization edges and amount parse/format. */
#include "../core/canonical.h"
#include "../core/messages.h"
#include "test.h"

static void canon(const char *to, sr_amount_t amt, const char *skill,
                  const char *signer, char *out, size_t *len) {
    sr_signing_payload_t p = { to, strlen(to), amt, skill, strlen(skill),
                               signer, strlen(signer) };
    sr_canonical_serialize(&p, (uint8_t *)out, SR_CANONICAL_MAX, len);
}

int main(void) {
    char buf[SR_CANONICAL_MAX];
    size_t len;

    /* Key order is amount, signer, skill, to; amount bare; no whitespace. */
    canon("0xshop", (sr_amount_t){false, 1000}, "payments", "02ab", buf, &len);
    CHECK_STR_EQ(buf, "{\"amount\":1000,\"signer\":\"02ab\",\"skill\":\"payments\",\"to\":\"0xshop\"}");

    /* Zero amount. */
    canon("a", (sr_amount_t){false, 0}, "s", "k", buf, &len);
    CHECK_STR_EQ(buf, "{\"amount\":0,\"signer\":\"k\",\"skill\":\"s\",\"to\":\"a\"}");

    /* UINT64_MAX boundary. */
    canon("a", (sr_amount_t){false, 18446744073709551615ULL}, "s", "k", buf, &len);
    CHECK_STR_EQ(buf, "{\"amount\":18446744073709551615,\"signer\":\"k\",\"skill\":\"s\",\"to\":\"a\"}");

    /* Quote and backslash escaping in a string field. */
    canon("a\"b\\c", (sr_amount_t){false, 1}, "s", "k", buf, &len);
    CHECK_STR_EQ(buf, "{\"amount\":1,\"signer\":\"k\",\"skill\":\"s\",\"to\":\"a\\\"b\\\\c\"}");

    /* Short escapes \b \t \n \f \r. */
    canon("\b\t\n\f\r", (sr_amount_t){false, 1}, "s", "k", buf, &len);
    CHECK_STR_EQ(buf, "{\"amount\":1,\"signer\":\"k\",\"skill\":\"s\",\"to\":\"\\b\\t\\n\\f\\r\"}");

    /* Other control chars (< 0x20) become \u00XX; 0x7f passes through raw. */
    {
        char ctl[4] = { 0x01, 0x1f, 0x7f, 0 };
        canon(ctl, (sr_amount_t){false, 1}, "s", "k", buf, &len);
        CHECK_STR_EQ(buf, "{\"amount\":1,\"signer\":\"k\",\"skill\":\"s\",\"to\":\"\\u0001\\u001f\x7f\"}");
    }

    /* ---- amount parse ---- */
    sr_amount_t a;
    CHECK(sr_amount_parse("123", 3, &a) == SR_OK && !a.negative && a.magnitude == 123);
    CHECK(sr_amount_parse("0", 1, &a) == SR_OK && !a.negative && a.magnitude == 0);
    CHECK(sr_amount_parse("-5", 2, &a) == SR_OK && a.negative && a.magnitude == 5);
    CHECK(sr_amount_parse("-0", 2, &a) == SR_OK && !a.negative && a.magnitude == 0); /* normalized */
    CHECK(sr_amount_parse("18446744073709551615", 20, &a) == SR_OK && a.magnitude == 18446744073709551615ULL);
    CHECK(sr_amount_parse("18446744073709551616", 20, &a) == SR_ERR_RANGE); /* UINT64_MAX + 1 */
    CHECK(sr_amount_parse("99999999999999999999999", 23, &a) == SR_ERR_RANGE);
    CHECK(sr_amount_parse("", 0, &a) == SR_ERR_PARSE);
    CHECK(sr_amount_parse("-", 1, &a) == SR_ERR_PARSE);
    CHECK(sr_amount_parse("12a", 3, &a) == SR_ERR_PARSE);
    CHECK(sr_amount_parse("1.5", 3, &a) == SR_ERR_PARSE);
    CHECK(sr_amount_parse("+5", 2, &a) == SR_ERR_PARSE);

    /* ---- amount format round-trip ---- */
    char s[SR_AMOUNT_STR_MAX + 1];
    CHECK(sr_amount_to_str((sr_amount_t){false, 0}, s) == 1); CHECK_STR_EQ(s, "0");
    sr_amount_to_str((sr_amount_t){true, 5}, s); CHECK_STR_EQ(s, "-5");
    sr_amount_to_str((sr_amount_t){false, 18446744073709551615ULL}, s);
    CHECK_STR_EQ(s, "18446744073709551615");

    TEST_DONE();
}
