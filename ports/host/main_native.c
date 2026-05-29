/* Native CLI backend: drives the portable core through the HID dispatch path on
 * a PC. Useful for manual testing and demos. Vectors are exercised by the
 * conformance test target (tests/conformance.c); this binary is a thin REPL.
 *
 * Usage:
 *   silroot_native                 # scripted demo
 *   silroot_native identity        # print module identity
 *   silroot_native status          # print status
 *   silroot_native request <JSON>  # handle one Request (amount is a STRING)
 *
 * The trusted clock is the mock clock set to the host wall time, so active_hours
 * behave naturally. Production binds rtc_now() to the ESP32 RTC instead.
 */
#include "../../transport/hid_parser.h"
#include "../../transport/hid_protocol.h"
#include "rtc_mock.h"
#include "sw_crypto.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static void set_str(sr_str_t *s, const char *v) { sr_str_set(s, v, strlen(v)); }

static void demo_policy(sr_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->per_tx_cap = 1000;
    p->daily_cap = 100000;
    p->allowlist_required = false;
    p->max_actions = 100;
    p->window_seconds = 3600;
    p->has_active_hours = false;
    set_str(&p->skills[0], "payments");
    p->skills_count = 1;
}

/* Send one already-built command frame and print the response frame's payload. */
static void run_frame(sr_module_t *m, uint8_t cmd, const char *payload) {
    uint8_t frame[SR_HID_MAX_FRAME];
    size_t plen = payload ? strlen(payload) : 0;
    size_t flen = sr_hid_build_frame(cmd, (const uint8_t *)payload, (uint16_t)plen,
                                     frame, sizeof(frame));
    uint8_t resp[SR_HID_MAX_FRAME];
    size_t rlen = 0;
    if (sr_hid_handle(m, frame, flen, resp, sizeof(resp), &rlen) != SR_OK || rlen < SR_HID_HEADER_LEN) {
        printf("  <dispatch error>\n");
        return;
    }
    printf("  [code 0x%02x] %.*s\n", resp[0], (int)(rlen - SR_HID_HEADER_LEN),
           (const char *)resp + SR_HID_HEADER_LEN);
}

int main(int argc, char **argv) {
    sr_se_t *se = sw_se_create(NULL);
    sw_owner_t owner;
    sw_owner_init(&owner, NULL);
    sr_policy_t policy;
    demo_policy(&policy);

    sr_module_t m;
    if (sr_module_init(&m, se, &policy, owner.pubkey_hex, false) != SR_OK) {
        fprintf(stderr, "module init failed\n");
        return 1;
    }
    rtc_mock_set((uint64_t)time(NULL));

    if (argc >= 2 && strcmp(argv[1], "identity") == 0) {
        run_frame(&m, SR_CMD_GET_IDENTITY, NULL);
    } else if (argc >= 2 && strcmp(argv[1], "status") == 0) {
        run_frame(&m, SR_CMD_GET_STATUS, NULL);
    } else if (argc >= 3 && strcmp(argv[1], "request") == 0) {
        run_frame(&m, SR_CMD_REQUEST, argv[2]);
    } else {
        printf("silroot native demo (signer = %s)\n", sr_module_identity(&m));
        printf("identity:\n");
        run_frame(&m, SR_CMD_GET_IDENTITY, NULL);
        printf("in-policy payment (ALLOW):\n");
        run_frame(&m, SR_CMD_REQUEST, "{\"to\":\"0xshop\",\"amount\":\"100\",\"skill\":\"payments\",\"ts\":1700000000}");
        printf("over per-tx cap (ESCALATE):\n");
        run_frame(&m, SR_CMD_REQUEST, "{\"to\":\"0xshop\",\"amount\":\"5000\",\"skill\":\"payments\",\"ts\":1700000001}");
        printf("disabled skill (REJECT):\n");
        run_frame(&m, SR_CMD_REQUEST, "{\"to\":\"0xshop\",\"amount\":\"10\",\"skill\":\"trading\",\"ts\":1700000002}");
        printf("status:\n");
        run_frame(&m, SR_CMD_GET_STATUS, NULL);
    }

    sw_se_destroy(se);
    return 0;
}
