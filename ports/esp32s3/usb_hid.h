/* USB-HID device transport seam for the ESP32-S3 port.
 *
 * Framing and parsing are platform-independent and live in transport/hid_parser.
 * This header is only the raw byte in/out the device class provides. */
#ifndef SILROOT_USB_HID_H
#define SILROOT_USB_HID_H

#include "../../core/types.h"

/* Initialize the USB-HID device class. TODO(hardware). */
sr_status_t usb_hid_init(void);

/* Block until one HID OUT report (a command frame) arrives; copy up to `cap`
 * bytes into `buf` and write the length to *out_len. TODO(hardware). */
sr_status_t usb_hid_recv(uint8_t *buf, size_t cap, size_t *out_len);

/* Send a response frame as a HID IN report. TODO(hardware). */
sr_status_t usb_hid_send(const uint8_t *buf, size_t len);

#endif /* SILROOT_USB_HID_H */
