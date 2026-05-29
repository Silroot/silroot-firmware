/* Trusted clock abstraction (SECURITY INVARIANT #1).
 *
 * Time-based policy predicates (active_hours, velocity window, daily reset)
 * MUST be evaluated against the device's local trusted clock, NEVER against
 * request.ts. request.ts is host-supplied and untrusted; it is not even part
 * of the canonical digest. The policy engine obtains `now` exclusively from
 * rtc_now().
 *
 * Bindings:
 *   - Production (ESP32-S3): ports/esp32s3/rtc_esp32.c -> the on-chip RTC.
 *   - Host tests:            ports/host/rtc_mock.c -> an injectable mock clock
 *     so conformance vectors stay deterministic. Tests set the mock to each
 *     request's ts before evaluating; PRODUCTION NEVER DOES THIS.
 */
#ifndef SILROOT_RTC_IFACE_H
#define SILROOT_RTC_IFACE_H

#include <stdint.h>

/* Current trusted time: Unix seconds, UTC. Provided by the active port. */
uint64_t rtc_now(void);

#endif /* SILROOT_RTC_IFACE_H */
