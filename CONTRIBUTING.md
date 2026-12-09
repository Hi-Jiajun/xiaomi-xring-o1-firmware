**English** | [简体中文](CONTRIBUTING.zh-CN.md)

# Contributing to XRING O1 Open Firmware

Thank you for your interest in contributing. Every contribution is gated by strict legal, licensing, security, and hardware-safety rules.

## Mandatory Hard Redlines

1. **Tier 4-5 Firmware: Zero Effort Policy**
   - Do **not** submit code, scripts, reverse-engineered blobs, keys, or proposals targeting Tier 4-5 hardware-signed or encrypted firmware (`XRING_CONT` containers, encrypted MiTEE `.ta` trusted apps, T800 5G baseband, MT6639 wireless firmware, UWB, NFC, or touch controller firmware).
   - Only Tier 1 verified plaintext, unverified-signature firmware windows (`F-1` Cirrus DSP tooling, future `F-2` VDSP plugins, future `F-3` isolated ISP R82 research) are accepted. See [`docs/FIRMWARE-TIERS.md`](docs/FIRMWARE-TIERS.md).

2. **Tier 1 Zero Vendor Binary Policy**
   - Even for plaintext Tier 1 firmware, **zero** OEM `.wmfw`, `.bin`, `.fw`, `.elf`, `.img`, `.so`, `.ko`, `.ta`, or `.mbn` files may be committed.
   - Do **not** embed extracted vendor DSP instructions, proprietary tuning parameters, factory device calibration dumps, or large hardcoded hexadecimal arrays (`uint8_t`/`uint16_t`/`uint32_t`/`uint64_t` arrays with 16+ hex literals) in source code or tests.
   - All independent presets must be authored from first-principles mathematics (e.g., standard RBJ audio biquad formulas, Hann/Gaussian envelopes) and stored as plain declarative text files.

3. **Independent Interoperability Only**
   - Do **not** copy-paste code verbatim from `GPL-2.0-only` kernel drivers or proprietary vendor SDKs into this `Apache-2.0 OR MIT` repository.
   - Only interoperability wire-format facts (magic numbers, struct sizes, field offsets, byte order, documented register addresses) may be referenced, with clear citations in `docs/`.

4. **Dual Permissive Licensing & 100% SPDX**
   - All source files (`.c`, `.h`, `.py`, `.sh`, `Makefile`, `.conf`) must include an SPDX header within the first 5 lines:
     `SPDX-License-Identifier: Apache-2.0 OR MIT`
   - GPL-licensed headers or code are prohibited in this repository.

5. **Developer Certificate of Origin (DCO 1.1)**
   - Every commit **must** be signed off with your real name or maintainer identity and email:
     ```
     Signed-off-by: Your Name <you@example.com>
     ```
   - Use `git commit -s` when committing. By signing off, you certify compliance with DCO 1.1 (<https://developercertificate.org/>).

6. **Privacy, Path, and Typography Hygiene**
   - Zero absolute host user-directory paths (such as personal home prefixes).
   - Zero device serial numbers, IMEI/IMSI/ICCID, credentials, tokens, or private keys.
   - Zero Unicode middle-dot characters (`U+00B7`) in code, docs, presets, or commit messages.
   - Zero `chmod`/`fchmod`/`fchmodat` calls in production C sources.

## Required Pre-Submission Checks

Before proposing changes, ensure all offline gates pass locally:

```sh
make hygiene-selftest
make verify
```

Do not weaken safety bounds (especially `VBST <= 64%`, `gain <= 0.0 dB`, or parser strictness) to satisfy a test case.
