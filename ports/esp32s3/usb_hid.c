/* USB-HID device-class glue for the ESP32-S3 port.
 *
 * TODO(hardware): initialize ESP-IDF's TinyUSB HID device class and move bytes
 * to/from the host. The frame format ([u8 code][u16 len][payload]) and all
 * parsing/formatting are already implemented in transport/hid_parser.c and are
 * reused unchanged — this file only needs to deliver raw report bytes.
 *
 * Integration steps for the human:
 *   1. Add the `esp_tinyusb` component; configure a vendor/raw-HID interface
 *      with a report large enough for SR_HID_MAX_FRAME.
 *   2. usb_hid_init: tinyusb_driver_install + tusb HID descriptors.
 *   3. usb_hid_recv: block on a queue fed by tud_hid_set_report_cb (OUT reports).
 *   4. usb_hid_send: tud_hid_report() with the response frame (IN reports),
 *      chunking across reports if larger than the endpoint size.
 */
#include "usb_hid.h"

sr_status_t usb_hid_init(void) {
    /* TODO(hardware): tinyusb_driver_install(...) + HID descriptors. */
    return SR_ERR_NOT_IMPLEMENTED;
}

sr_status_t usb_hid_recv(uint8_t *buf, size_t cap, size_t *out_len) {
    (void)buf; (void)cap;
    if (out_len) *out_len = 0;
    /* TODO(hardware): block until an OUT report frame is available. */
    return SR_ERR_NOT_IMPLEMENTED;
}

sr_status_t usb_hid_send(const uint8_t *buf, size_t len) {
    (void)buf; (void)len;
    /* TODO(hardware): tud_hid_report(...) the response frame. */
    return SR_ERR_NOT_IMPLEMENTED;
}
