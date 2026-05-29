/* ESP32-S3 trusted-clock binding of rtc_iface.h (security invariant #1).
 *
 * Returns the device's local wall-clock UTC seconds. ESP-IDF's newlib provides
 * time() backed by the on-chip RTC. This is the trusted clock used for all
 * time-based policy predicates — request.ts is never consulted.
 *
 * TODO(hardware): ensure the RTC is initialized to real UTC at boot (SNTP when
 * networked, or an owner-signed time-set command offline). An unsynced RTC
 * should be treated as "outside active hours" so requests escalate rather than
 * auto-sign — fail safe.
 */
#include "../../core/rtc_iface.h"

#include <time.h>

uint64_t rtc_now(void) {
    return (uint64_t)time(NULL);
}
