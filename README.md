# silroot-firmware

Embedded C firmware for the **Silroot** module — a hardware root-of-trust /
secure-signing device that lets autonomous AI agents transact within
hardware-enforced policy limits. Routine actions are signed on-device, risky
ones are held for the owner, forbidden ones are refused outright.

- **Portable C11 core** (no platform deps, no dynamic allocation) implementing
  the policy engine, the deterministic canonical digest, escalation binding, and
  the module state machine.
- **ESP32-S3 (ESP-IDF)** device port targeting the **OPTIGA Trust M** secure
  element. The OPTIGA driver and USB-HID class init are clearly marked
  `TODO(hardware)` for wiring on real hardware; everything else is complete.
- Conformed byte-for-byte against the **single source of truth**,
  [`silroot-spec`](../silroot-spec), and its language-neutral vectors.

The protocol, schemas, Python reference oracle, and vectors live in
`silroot-spec`. The TS/Python SDK lives in `silroot-sdk`; the ERC-4337 account
contracts in `silroot-contracts`. This repo is the firmware only.

## Trust model in one breath

The host (PC/agent) and transport are **UNTRUSTED**. The only trusted things are
the module's secure element and a signature from the registered owner key. The
module signing key is generated inside the SE, **non-extractable**, with no
export path and no seed phrase — a revocable session key on a smart account, so
losing or wiping the module loses no funds (the owner key re-enrolls a
replacement). **The firmware never reads, derives, or transmits the module
private key.** See [CLAUDE.md](CLAUDE.md) for the five non-negotiable security
invariants enforced in code.

## Layout

```
core/                portable C11 core
  policy.{c,h}        11-step engine + state (clock from rtc_iface, NOT ts)
  canonical.{c,h}     typed canonical JSON serializer (no general parser)
  digest.{c,h}        SHA-256 -> lowercase hex
  sha256.{c,h}        vendored SHA-256 (identical on host + device)
  ecdsa.{c,h}         secp256k1 ECDSA-SHA256 verify (micro-ecc)
  escalation.{c,h}    bounded pending list (MAX_PENDING -> BUSY)
  module.{c,h}        request -> verdict -> sign / hold / reject; owner approve
  messages.{c,h}      strict, allocation-free wire parsers
  se_iface.h          secure-element abstraction (no private-key export)
  rtc_iface.h         trusted clock abstraction
  vendor/micro-ecc/   secp256k1 (BSD-2)
transport/
  hid_protocol.h      frame format + command/response codes
  hid_parser.{c,h}    platform-independent framing, parsing, dispatch
ports/
  host/               native test backend (software SE, mock clock, CLI)
  esp32s3/            ESP-IDF device port (OPTIGA + USB-HID = TODO(hardware))
tests/                conformance vector runner + unit tests
docs/HID_PROTOCOL.md  wire format spec
```

## Build & test (host)

Requires a C11 compiler and CMake.

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

`ctest` runs:
- **conformance** — replays every `policy_eval` and `digest` vector from
  `../silroot-spec/vectors` and asserts identical verdicts and byte-identical
  canonical bytes + SHA-256.
- **unit_canonical / unit_parser / unit_module** — canonical escaping edges,
  strict-parser bounds + a fuzz pass, and the escalation binding (forged-approval
  rejection, request-hash mismatch, `MAX_PENDING` overflow → BUSY).

The conformance runner finds the spec at `../silroot-spec` automatically (same
sibling pattern as silroot-sdk) or takes the vectors directory as an argument:

```bash
./build/silroot_conformance /path/to/silroot-spec/vectors
```

Try the native CLI:

```bash
./build/silroot_native                  # scripted demo
./build/silroot_native request '{"to":"0xshop","amount":"100","skill":"payments","ts":1700000000}'
```

## Build (ESP32-S3 device)

Requires [ESP-IDF](https://docs.espressif.com/projects/esp-idf/) v5.x.

```bash
cd ports/esp32s3
idf.py set-target esp32s3
idf.py build
```

The portable core and transport compile into the `main` component unchanged.
With the current stubs the device boots, exposes its (placeholder) identity, and
**fails closed** on signing until the drivers are wired.

### Hardware integration points (`TODO(hardware)`)

1. **`ports/esp32s3/se_optiga.c`** — OPTIGA Trust M glue. Provision a
   non-extractable secp256k1 key, populate `signer_hex` from its public key, and
   implement `sr_se_sign` (SHA-256 + `optiga_crypt_ecdsa_sign`, DER → raw
   `r||s`) and `sr_se_factory_reset`. Until then signing returns
   `SR_ERR_NOT_IMPLEMENTED`.
2. **`ports/esp32s3/usb_hid.c`** — ESP-IDF TinyUSB HID device class. Implement
   `usb_hid_init/recv/send`; the frame format and all parsing/formatting are
   already done in `transport/hid_parser.c` and reused unchanged.
3. **`ports/esp32s3/rtc_esp32.c`** — already binds `rtc_now()` to the on-chip
   RTC; ensure the RTC is synced to real UTC at boot (fail safe to "escalate"
   when unsynced).

## Conformance & invariants

- ✅ Every spec **policy** and **digest** vector passes byte-identically
  (`tests/conformance.c`).
- ✅ The **trusted-clock** invariant is enforced: the policy engine takes `now`
  only from `rtc_iface.h` `rtc_now()`, never `request.ts`.
- ✅ The **wire-format string-amount** invariant is enforced in
  `core/messages.c` (`sr_amount_parse`, `^-?[0-9]+$`, uint64 overflow check).
- ✅ Hardware integration points are clearly marked `TODO(hardware)` and fail
  closed.

## Scope (v0)

Not in v0: the real OPTIGA driver (stub only), full USB stack internals beyond
the framing seam, BLE transport (USB-HID first), and ERC-4337 `userOp` signing.
The firmware signs the spec's SHA-256 digest as the decision artifact; the SE's
`sign` primitive already signs arbitrary 32-byte digests, so adding `userOpHash`
signing later needs no architecture change.

## License

Apache-2.0 ([LICENSE](LICENSE)). Vendored micro-ecc is BSD-2
([core/vendor/micro-ecc/uECC_LICENSE.txt](core/vendor/micro-ecc/uECC_LICENSE.txt)).
