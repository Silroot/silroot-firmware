# Silroot USB-HID Protocol

The module speaks a simple length-prefixed binary framing over USB-HID. The host
is untrusted; every field is bounded and parsed without allocation
(`transport/hid_parser.c`). Framing and dispatch are platform-independent and
shared by the host test backend and the ESP32-S3 device.

## Frame format

```
+--------+------------------+-------------------------+
| u8     | u16 (LE)         | payload[length]         |
| code   | length           | JSON bytes              |
+--------+------------------+-------------------------+
```

- `code` — a command code (host→module) or response code (module→host).
- `length` — payload length in bytes, **little-endian**, `0 … SR_HID_MAX_PAYLOAD`
  (1024). Frames declaring a larger length are rejected.
- `payload` — UTF-8 JSON (may be empty for commands that take no body).

`SR_HID_MAX_FRAME = 3 + 1024`. On a real HID endpoint a frame larger than one
report is chunked across reports by the transport layer; the framing here is
report-size-agnostic.

## Amounts on the wire

Per security invariant #2, **every `amount` on this wire is a JSON string**,
both in a `REQUEST` and in an escalation `review`. The firmware parses the
string (`^-?[0-9]+$`, ≤ `UINT64_MAX`) and, for the canonical digest only, emits
it as a bare integer. This keeps large values safe from JSON number/float
ambiguity across host languages.

## Commands (host → module)

| Code   | Command            | Payload                                   |
|--------|--------------------|-------------------------------------------|
| `0x01` | `REQUEST`          | `{"to","amount","skill","ts"}` (Request)  |
| `0x02` | `GET_STATUS`       | none                                      |
| `0x03` | `APPLY_APPROVAL`   | `{"request_hash","owner_sig"}` (Approval) |
| `0x04` | `GET_IDENTITY`     | none                                      |
| `0x05` | `TRIP_KILL_SWITCH` | none                                      |
| `0x06` | `FACTORY_RESET`    | none                                      |

### Request payload

```json
{"to":"0xshop","amount":"1000","skill":"payments","ts":1700000000}
```

`ts` is accepted but **advisory only**: it is host-supplied, never used as the
policy clock (the trusted RTC is), and not part of the digest.

### Approval payload

```json
{"request_hash":"<64 lowercase hex>","owner_sig":"<128 lowercase hex>"}
```

`owner_sig` is the raw secp256k1 `r||s` (64 bytes) ECDSA-SHA256 signature by the
owner key over the `request_hash` ASCII bytes.

## Responses (module → host)

| Code   | Response    | Payload                                                        |
|--------|-------------|----------------------------------------------------------------|
| `0x81` | `SIGNED`    | `{"sig","signer","request_hash"}`                              |
| `0x82` | `ESCALATED` | `{"escalation_id","request_hash","review":{...},"reason"}`     |
| `0x83` | `REJECTED`  | `{"reason"}`                                                   |
| `0x84` | `BUSY`      | `{"reason"}` (pending list full, invariant #4)                 |
| `0x85` | `ERROR`     | `{"code","reason"}` (`code` is an `sr_status_t`)               |
| `0x86` | `STATUS`    | `{"kill_switch","pending","spent_today","signer"}`             |
| `0x87` | `IDENTITY`  | `{"signer"}`                                                   |
| `0x88` | `OK`        | `{"ok":true,...}` (kill switch / factory reset)                |

`sig` is the raw secp256k1 `r||s` (128 hex). `signer` is the module signing
key's compressed-point public identity (66 hex). The escalation `review` is
`{"amount"(string),"signer","skill","to"}` — what the owner reviews before
approving; the relay reconstructs the spec `Escalation` for the owner app.

## Examples

```
REQUEST  -> SIGNED       in-policy payment, signed on-device
REQUEST  -> ESCALATED    over a cap / outside hours; held for the owner
REQUEST  -> REJECTED     kill switch / disabled skill / denylist / amount<=0
REQUEST  -> BUSY         SR_MAX_PENDING escalations already held
APPLY_APPROVAL -> SIGNED valid owner approval of a held escalation
APPLY_APPROVAL -> REJECTED  forged signature or request-hash mismatch
```
