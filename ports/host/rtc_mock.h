/* Injectable mock clock for the host build. Lets conformance vectors drive the
 * trusted clock deterministically. PRODUCTION NEVER USES THIS (see rtc_esp32.c).
 */
#ifndef SILROOT_RTC_MOCK_H
#define SILROOT_RTC_MOCK_H

#include <stdint.h>

/* Set the value rtc_now() will return. Tests set this to each request's ts
 * before evaluating — the one place ts feeds the clock, and only in tests. */
void rtc_mock_set(uint64_t now);
uint64_t rtc_mock_get(void);

#endif /* SILROOT_RTC_MOCK_H */
