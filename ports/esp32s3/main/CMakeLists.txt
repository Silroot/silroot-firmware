# The `main` component bundles the platform glue plus the portable core and
# transport sources (compiled directly — they have no platform dependencies).
set(SILROOT_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../..")

idf_component_register(
    SRCS
        "main.c"
        "../se_optiga.c"
        "../usb_hid.c"
        "../rtc_esp32.c"
        # Portable core
        "${SILROOT_ROOT}/core/sha256.c"
        "${SILROOT_ROOT}/core/digest.c"
        "${SILROOT_ROOT}/core/canonical.c"
        "${SILROOT_ROOT}/core/messages.c"
        "${SILROOT_ROOT}/core/policy.c"
        "${SILROOT_ROOT}/core/ecdsa.c"
        "${SILROOT_ROOT}/core/escalation.c"
        "${SILROOT_ROOT}/core/module.c"
        "${SILROOT_ROOT}/core/vendor/micro-ecc/uECC.c"
        # Transport
        "${SILROOT_ROOT}/transport/hid_parser.c"
    INCLUDE_DIRS
        "."
        "${SILROOT_ROOT}/core"
        "${SILROOT_ROOT}/transport"
    REQUIRES
        freertos
        esp_timer
    # TODO(hardware): add `esp_tinyusb` (USB-HID) and the OPTIGA Trust M
    # component to REQUIRES once the drivers are wired.
)
