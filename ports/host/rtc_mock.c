/* Host mock-clock binding of rtc_iface.h. */
#include "rtc_mock.h"

#include "../../core/rtc_iface.h"

static uint64_t g_now = 0;

void rtc_mock_set(uint64_t now) { g_now = now; }
uint64_t rtc_mock_get(void) { return g_now; }

uint64_t rtc_now(void) { return g_now; }
