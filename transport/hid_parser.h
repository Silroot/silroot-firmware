/* Platform-independent USB-HID framing, parsing, and command dispatch.
 *
 * The same code runs on the host test backend and on the ESP32-S3 device; the
 * device port only supplies the USB transport that hands raw frame bytes in and
 * writes raw response bytes out (ports/esp32s3/usb_hid.c). All input is bounded
 * and allocation-free (security invariant #5).
 */
#ifndef SILROOT_HID_PARSER_H
#define SILROOT_HID_PARSER_H

#include "../core/module.h"
#include "hid_protocol.h"

typedef struct {
    uint8_t        cmd;
    uint16_t       length;
    const uint8_t *payload; /* points into the caller's input buffer */
} sr_frame_t;

/* Parse one frame from `buf`. Validates the header, the declared length against
 * SR_HID_MAX_PAYLOAD, and that the full payload is present. */
sr_status_t sr_hid_parse_frame(const uint8_t *buf, size_t buf_len, sr_frame_t *out);

/* Build a response frame [code][u16 len LE][payload] into `out`.
 * Returns total bytes written, or 0 if it would not fit `out_cap`. */
size_t sr_hid_build_frame(uint8_t code, const uint8_t *payload, uint16_t plen,
                          uint8_t *out, size_t out_cap);

/* Parse a full request frame, dispatch it to the module, and build the response
 * frame into `out`. Writes the response length to *out_len. Malformed frames
 * produce an ERROR response frame (never a crash). */
sr_status_t sr_hid_handle(sr_module_t *m, const uint8_t *frame, size_t frame_len,
                          uint8_t *out, size_t out_cap, size_t *out_len);

#endif /* SILROOT_HID_PARSER_H */
