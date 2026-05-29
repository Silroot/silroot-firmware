/* ESP32-S3 application entry: wire the secure element, trusted RTC, and USB-HID
 * transport to the portable Silroot core.
 *
 * The portable core (policy engine, canonical digest, escalation binding) and
 * the HID framing/dispatch are fully implemented and platform-independent. This
 * file only wires the platform seams. With the current TODO(hardware) stubs the
 * device boots, exposes its (placeholder) identity, and fails closed on signing
 * until the OPTIGA and USB-HID drivers are wired (see se_optiga.c, usb_hid.c).
 */
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"

#include "../../../core/module.h"
#include "../../../transport/hid_parser.h"
#include "../../../transport/hid_protocol.h"
#include "../usb_hid.h"

static const char *TAG = "silroot";

/* Defined in se_optiga.c. */
sr_se_t *se_optiga_instance(void);

/* TODO(hardware): these are provisioned at manufacture / first-boot enrollment.
 * The owner public key is written ONCE at provisioning and is the root of
 * authority for escalation approvals. */
static const char OWNER_PUBKEY_HEX[] =
    "02""0000000000000000000000000000000000000000000000000000000000000000";

static void provision_policy(sr_policy_t *p) {
    /* TODO(hardware): load the owner-defined policy from secure storage (NVS).
     * Conservative defaults shown here. */
    memset(p, 0, sizeof(*p));
    p->per_tx_cap = 1000;
    p->daily_cap = 100000;
    p->allowlist_required = true;   /* off-allowlist escalates by default */
    p->max_actions = 50;
    p->window_seconds = 3600;
    p->has_active_hours = false;
    sr_str_set(&p->skills[0], "payments", 8);
    p->skills_count = 1;
}

void app_main(void) {
    ESP_LOGI(TAG, "Silroot firmware booting");

    static sr_policy_t policy;
    provision_policy(&policy);

    static sr_module_t module;
    if (sr_module_init(&module, se_optiga_instance(), &policy, OWNER_PUBKEY_HEX, false) != SR_OK) {
        ESP_LOGE(TAG, "module init failed");
        return;
    }
    ESP_LOGI(TAG, "module identity (signer): %s", sr_module_identity(&module));

    if (usb_hid_init() != SR_OK) {
        ESP_LOGW(TAG, "USB-HID not implemented yet (TODO(hardware)); idling");
    }

    static uint8_t frame[SR_HID_MAX_FRAME];
    static uint8_t resp[SR_HID_MAX_FRAME];

    for (;;) {
        size_t flen = 0;
        if (usb_hid_recv(frame, sizeof(frame), &flen) == SR_OK && flen > 0) {
            size_t rlen = 0;
            if (sr_hid_handle(&module, frame, flen, resp, sizeof(resp), &rlen) == SR_OK) {
                usb_hid_send(resp, rlen);
            }
        } else {
            /* No transport yet; yield. */
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }
}
