# Secure Bootloader — Dual-Bank Update with Rollback

A host-testable C model of an automotive/industrial firmware bootloader:
image verification with CRC32 + SHA-256, dual-bank (A/B) updates, trial
boot, confirmation, and automatic rollback.

> Personal portfolio project by Sai Hema Lingam. Original code written for
> demonstration — no employer code or confidential material.

## Overview

```
 stage update ─▶ verify ─▶ PENDING ─▶ reboot ─▶ TRIAL boot (attempts++)
                    │                                  │
              CRC/hash fail                     app confirms healthy
                    ▼                                  ▼
                 ERROR                          CONFIRMED (new active)
                                                       │
                              attempts exhausted ─▶ ROLLBACK to old bank
```

The update is always written to the **inactive** bank, so a power loss or a
bad image can never brick the device: the confirmed image stays bootable
until the new one proves itself.

## Features

- **Image format** — header with magic, monotonic version, payload length,
  CRC32, SHA-256 digest, and entry offset (`bl_image_header_t`).
- **Verification** — magic/length sanity, CRC32 (fast corruption check),
  then SHA-256 (integrity). Distinct error codes per failure.
- **Anti-rollback** — an image older than the confirmed version is refused.
- **Dual-bank A/B logic** — stage → pending → trial → confirm; the previous
  image is retained as a valid fallback.
- **Trial boot with budget** — up to `BL_MAX_TRIAL_BOOTS` (3) unconfirmed
  boots, then automatic rollback and the bad bank is marked invalid.
- **State machine** — `IDLE, RECEIVING, VERIFYING, PENDING, TRIAL,
  CONFIRMED, ROLLBACK, ERROR`, exposed via `bl_state_name()` for logging.
- **Crypto from spec** — table-driven CRC-32 (IEEE) and a compact SHA-256
  written from FIPS 180-4, both verified against known test vectors
  (`crc32("123456789") = 0xCBF43926`, `SHA-256("abc")`, empty string,
  multi-block streaming).

> Note: SHA-256 here proves integrity of the image as built. A production
> secure-boot chain would additionally verify a digital signature
> (e.g. ECDSA) over the header/digest with a fused public key, and use the
> MCU's hardware crypto where available — the interface is shaped so that
> step drops into `bl_verify_image()`.

## Architecture

| File | Responsibility |
|---|---|
| `src/crc32.h/.c` | CRC-32, one-shot + incremental |
| `src/sha256.h/.c` | SHA-256 init/update/final + one-shot |
| `src/bootloader.h/.c` | Image build/verify, bank management, state machine |
| `tests/test_bootloader.c` | Known-vector tests + confirm/rollback/reject flows |

Flash is modeled with RAM buffers so all logic runs on a host PC; on target
the bank storage moves behind a flash HAL (erase/write/swap) without
changing the update logic.

## Build & run

```sh
make test     # gcc -std=c11 -Wall -Wextra -Werror, then run unit tests
```

## What it demonstrates

- Safe firmware-update design: never overwrite the running image
- Layered verification (CRC for speed, hash for integrity, version policy)
- State-machine-driven boot logic with bounded trial attempts and rollback
- Implementing and validating cryptographic primitives against test vectors
