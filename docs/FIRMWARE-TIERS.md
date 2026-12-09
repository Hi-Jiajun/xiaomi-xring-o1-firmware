**English** | [简体中文](FIRMWARE-TIERS.zh-CN.md)

# XRING O1 Firmware 5-Tier Verification Matrix

This document summarizes the verified security classification of on-device firmware components on the Xiaomi XRING O1 platform (covering Xiaomi 15S Pro and Xiaomi Pad 7 Ultra) and defines which tiers are in scope for independent open-source replacement.

## Security Tier Classification

| Tier | Verification Status | Representative Components | Repository Policy |
| :---: | :--- | :--- | :--- |
| **Tier 1** | Plaintext, zero hardware/TEE signature check | Cirrus Logic `CS35L43` / `CS40L26A` `.wmfw`/`.bin` (`F-1`), VDSP Xtensa `{sram,srom0,dram0}.bin` and `vdsp_LUT3D.so` (`F-2`), normal-boot `/vendor/firmware/isp_firmware` (fallback `/odm/firmware/isp_firmware`) dual Cortex-R82 (`F-3`), `NuVolta NU1652` (factory MTP-resident), ToF/OIS configs, `mali_csffw.bin` (unverified plaintext but closed ARM microcode) | **In scope for independent source tooling (`F-1` to `F-3`)**. Extracted vendor binaries are **still strictly forbidden** in git. |
| **Tier 2** | Plaintext declarative calibration / text tables | Wireless regulatory/text configs, per-unit factory calibration parameters stored in device persist partitions | User/device-local only; never commit factory device data or serial numbers. |
| **Tier 3** | Plaintext reference RTOS firmware (read-only analysis only) | `/odm/firmware/npu_fw.bin` (NuttX reference blueprint, `411,084 B`) | Read-only local protocol study for RPMSG framing (`F-2`). Never copied into git; never redistributed. |
| **Tier 4** | Hardware-signed plaintext or container-wrapped firmware | `XRING_CONT` plaintext-signed parameter container (e.g., `ddr_param` header at offset `0x10`) and ROM/BL2-verified boot descriptors | **ABSOLUTE ZERO-EFFORT REDLINE.** Permanently untouched, read-only on device. |
| **Tier 5** | Hardware-encrypted and cryptographically verified firmware | 19 encrypted `XRING_CONT` containers (including L2 boot chain `xloader`/`bl2`/`uefi`/`tee`), 24-25 encrypted MiTEE `.ta` applets, MediaTek T800 5G baseband, MT6639 wireless firmware, UWB, NFC, and touch controller encrypted images | **ABSOLUTE ZERO-EFFORT REDLINE.** Permanently untouched, read-only on device. L2 corruption has no public BROM recovery path (`DL_AUTH`). |

## Staged Track Queue (`F-1` -> `F-3`)

Progress follows strict dependency order (no calendar estimates):

1. **`F-1` (Active)**: Repository initialization + pure C11 Cirrus Logic `CS35L43` and `CS40L26A` `WMFW`/`WMDR` tooling (`cirrus-csdsp/`), with hardcoded `VBST <= 64%` (`<= 7040 mV`) and transducer safety guardrails.
2. **`F-2` (Active)**: Independent VDSP (Xtensa) pluggable algorithm toolchain (`vdsp-xrp/`), 8x8 Tile `64x64x64` Square 3D LUT / `.cube` engine and floating/fixed-point reference interpolators, ELF32/ELF64 & `"XVDP"` plugin safety validators, portable plugin C templates, and NPU RPMSG 16-byte header / `"XRPM"` anti-replay protocol stack (`docs/VDSP-XRP-PLUGIN-PROTOCOL.md`, `docs/NPU-RPMSG-PROTOCOL.md`), bounded strictly to unprivileged `hpc_xrp_hw_boot` power/reset transitions with zero EL2/L2 touch and stock base firmware coexistence.
3. **`F-3` (Active -- Coexistence + Isolated Research)**: Independent additive imaging overlay toolchain (`isp-overlay/`: `384 B` `"XISO"` v1 CRC-32 + SHA-256 package format, strict `.conf`/`.json`/`.cube` parsers, UTF-8 anti-injection watermark validation, `V1_7::SetColorCube` `786,432 B` RGB24 exporter, and dual-path read-only stock firmware discovery) layered strictly on top of stock read-only `/vendor/firmware/isp_firmware` (primary L4 on-device path, `3,678,208 B` plaintext flat binary; fallback `/odm/firmware/isp_firmware`) and `RCam`/`MIVI`, plus an isolated dual Cortex-R82 `XRISP_NORMAL_BOOT` static `ELFCLASS64` / `248 B` `.resource_table` security auditor, zero-poisoning handshake state machine, and minimal freestanding `-mcpu=cortex-r82` WFI research stub (`docs/ISP-OVERLAY-AND-R82-BOOT.md`). Never replaces primary daily-driver camera firmware on persistent read-only partitions.

## Zero-Binary Commit Rule

Regardless of tier:

- **0 vendor `.wmfw` / `.bin` / `.ta` / `.mbn` / `.elf` / `.img` / `.so` / `.ko` files** may ever enter this repository.
- Automated verification (`scripts/check_repo_hygiene.py`) rejects forbidden extensions, NUL bytes, non-UTF-8 files, and suspicious hardcoded hexadecimal dump arrays (`>= 16` hex literals) before any commit or release.
