/* USB-HID wire protocol — frame format and command/response codes.
 * Full spec: docs/HID_PROTOCOL.md.
 *
 * Frame (little-endian length):
 *
 *     +------+------------------+-----------------------+
 *     | u8   | u16              | payload[length]       |
 *     | code | length (LE)      | JSON bytes            |
 *     +------+------------------+-----------------------+
 *
 * Payloads are JSON (length-prefixed). Per security invariant #2, every `amount`
 * on this wire is a STRING (both in requests and in escalation reviews).
 */
#ifndef SILROOT_HID_PROTOCOL_H
#define SILROOT_HID_PROTOCOL_H

#include <stdint.h>

#define SR_HID_HEADER_LEN   3      /* u8 code + u16 length */
#define SR_HID_MAX_PAYLOAD  1024   /* bounds host input (invariant #5) */
#define SR_HID_MAX_FRAME    (SR_HID_HEADER_LEN + SR_HID_MAX_PAYLOAD)

/* Host -> module commands. */
typedef enum {
    SR_CMD_REQUEST          = 0x01, /* payload: Request JSON               */
    SR_CMD_GET_STATUS       = 0x02, /* payload: none                       */
    SR_CMD_APPLY_APPROVAL   = 0x03, /* payload: Approval JSON              */
    SR_CMD_GET_IDENTITY     = 0x04, /* payload: none                       */
    SR_CMD_TRIP_KILL_SWITCH = 0x05, /* payload: none                       */
    SR_CMD_FACTORY_RESET    = 0x06  /* payload: none                       */
} sr_hid_cmd_t;

/* Module -> host responses (high bit set to separate from commands). */
typedef enum {
    SR_RC_SIGNED    = 0x81, /* {sig, signer, request_hash}                 */
    SR_RC_ESCALATED = 0x82, /* {escalation_id, request_hash, review, reason} */
    SR_RC_REJECTED  = 0x83, /* {reason}                                    */
    SR_RC_BUSY      = 0x84, /* {reason}                                    */
    SR_RC_ERROR     = 0x85, /* {code, reason}                              */
    SR_RC_STATUS    = 0x86, /* {kill_switch, pending, spent_today, signer} */
    SR_RC_IDENTITY  = 0x87, /* {signer}                                    */
    SR_RC_OK        = 0x88  /* {ok:true, ...}                              */
} sr_hid_rc_t;

#endif /* SILROOT_HID_PROTOCOL_H */
