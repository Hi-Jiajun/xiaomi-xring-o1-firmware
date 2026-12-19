**English** | [简体中文](README.zh-CN.md)

# XRING O1 Open Firmware

[![CI](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/Hi-Jiajun/xiaomi-xring-o1-firmware?include_prereleases&label=Release)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/releases) [![License: Apache-2.0 OR MIT](https://img.shields.io/badge/License-Apache--2.0_OR_MIT-23644C)](#5-license-contributing-and-security) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)

> **Official Documentation**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Open Firmware Track — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)  
> **Zero Vendor Binaries**: Pure-source firmware tooling, safety validators, and declarative presets only; zero extracted `.wmfw`/`.bin`/`.ta`/`.mbn`/`.elf` payloads.

Independent, OS-neutral open-source firmware tooling, safety validators, protocol documentation, and plaintext coprocessor build scripts for the Xiaomi XRING O1 platform (covering Xiaomi 15S Pro and Xiaomi Pad 7 Ultra).

Dual-licensed under **Apache-2.0 OR MIT** ([`LICENSE-APACHE`](LICENSE-APACHE), [`LICENSE-MIT`](LICENSE-MIT)).

---

## 1. Repository Layout

| Path | Status | License | Scope |
| :--- | :---: | :---: | :--- |
| [`cirrus-csdsp/`](cirrus-csdsp/) | Active (`F-1`) | `Apache-2.0 OR MIT` | Pure C11 zero-`libm` `libxring_csdsp` library and `xring-csdsp-ctl` CLI for `WMFW` v1/v2/v3 and `WMDR` v1/v2 inspection, validation, `CS35L43` RBJ biquad safe tuning synthesis, and `CS40L26A` LRA waveform synthesis |
| [`vdsp-xrp/`](vdsp-xrp/) | Active (`F-2`) | `Apache-2.0 OR MIT` | Pure C11 zero-`libm` `libxring_vdsp_xrp` library, `xring-vdsp-ctl` CLI, and freestanding plugin templates (`lut3d_plugin.c`, `denoise_3x3_plugin.c`) for 8x8 Tile `64x64x64` Square 3D LUT / `.cube` interchange, float vs Q0.16 tetrahedral/trilinear interpolation, ELF32/ELF64 & `"XVDP"` safety validation, and NPU RPMSG 16B / `"XRPM"` anti-replay framing |
| [`isp-overlay/`](isp-overlay/) | Active (`F-3`) | `Apache-2.0 OR MIT` | Pure C11 zero-`libm` `libxring_isp_ovl` library, `xring-isp-ovl-ctl` CLI, and isolated `-mcpu=cortex-r82` WFI research stub (`r82_stub/`) for `"XISO"` v1 CRC-32 + SHA-256 overlay packages, strict `.conf`/`.json`/`.cube` parsing, `V1_7::SetColorCube` `786,432 B` RGB24 export, `ELFCLASS64` + `248 B` `.resource_table` security audit, and zero-poisoning `XRISP_NORMAL_BOOT` FSM |
| [`docs/FIRMWARE-TIERS.md`](docs/FIRMWARE-TIERS.md) | Active | `Apache-2.0 OR MIT` | XRING O1 5-tier firmware verification boundary matrix (`F-1` to `F-3` roadmap and Tier 4-5 redlines) |
| [`docs/CIRRUS-CS-DSP-FORMAT.md`](docs/CIRRUS-CS-DSP-FORMAT.md) | Active | `Apache-2.0 OR MIT` | Byte-accurate `WMFW`/`WMDR` wire format specification (`F-1`) |
| [`docs/VDSP-XRP-PLUGIN-PROTOCOL.md`](docs/VDSP-XRP-PLUGIN-PROTOCOL.md) | Active | `Apache-2.0 OR MIT` | XRING O1 VDSP (`hpc_xrp_hw_boot`) power/reset/SMMU boundary, XRP queue & IOVA map, `"XVDP"` plugin manifest, and 8x8 Tile `64x64x64` 3D LUT specification (`F-2`) |
| [`docs/NPU-RPMSG-PROTOCOL.md`](docs/NPU-RPMSG-PROTOCOL.md) | Active | `Apache-2.0 OR MIT` | Verified VirtIO-RPMSG transport layout, 16-byte `npu_msg_header` wire contract, and `"XRPM"` anti-replay framing (`F-2`) |
| [`docs/ISP-OVERLAY-AND-R82-BOOT.md`](docs/ISP-OVERLAY-AND-R82-BOOT.md) | Active | `Apache-2.0 OR MIT` | `"XISO"` v1 overlay spec, `V1_7::SetColorCube` `786,432 B` contract, and verified dual Cortex-R82 `XRISP_NORMAL_BOOT` / `248 B` `.resource_table` research specification (`F-3`) |
| [`scripts/check_repo_hygiene.py`](scripts/check_repo_hygiene.py) | Active | `Apache-2.0 OR MIT` | Automated hygiene & DCO gate (`--check-dco`, 100% SPDX, zero binaries, zero hex/float dump arrays, zero host paths/PII, zero `U+00B7`, plus 37 negative mutation self-tests) |

---

## 2. Strict Scope, Safety & Verification Tiers (`F-1`, `F-2` & `F-3`)

This repository strictly contains **source code, declarative text presets, and documentation**:

1. **Zero Vendor Binaries (Absolute Rule)**: No proprietary or extracted firmware blobs (`.wmfw`, `.bin`, `.ta`, `.mbn`, `.elf`, `.img`, `.so`, `.ko`, `.png`), no DSP instruction dumps, and no vendor tuning, waveform, or commercial LUT coefficient arrays are permitted in git history, including plaintext Tier 1/3 files.
2. **Stock Base Firmware + Open Overlay Coexistence**: Daily-driver devices preserve stock read-only firmware bases (Cirrus speaker protection `.wmfw`, VDSP `{sram,srom0,dram0}.bin`, ISP `/vendor/firmware/isp_firmware` with `/odm/firmware/isp_firmware` fallback + `RCam`/`MIVI`) untouched while layering open-source tuning overlays (`F-1`), pluggable VDSP algorithms (`F-2`, `op_id >= 0x80000000`), and user-space imaging overlays (`F-3`, `"XISO"` + `V1_7::SetColorCube`). The Cortex-R82 stub in `F-3` is strictly an isolated chip-research artifact and never replaces stock persistent camera firmware.
3. **Tier 4-5 Hard Wall (Zero Effort Rule)**: Signed and encrypted platform firmware (`XRING_CONT` containers, encrypted MiTEE `.ta` applets, production `npu.img`, T800 baseband, MT6639 wireless, UWB, NFC, and touch firmware) is permanently out of scope and untouched. See [`docs/FIRMWARE-TIERS.md`](docs/FIRMWARE-TIERS.md).
4. **Hardware Safety First**:
   - **`F-1` (`cirrus-csdsp/`)**: Fail-closed **`VBST <= 64%`** (`<= 7040 mV`) boost ceiling, `<= 0.0 dB` speaker EQ/master gain limits, speaker thermal/RMS/DC-resistance windows, and LRA excursion, duty-cycle, duration, F0, and DC-offset guardrails.
   - **`F-2` (`vdsp-xrp/`)**: Fail-closed ELF32/ELF64 bounds/alignment/W^X/MMIO/IOVA boundary guardrails (`0xE9000000..0xE9FFFFFF`, stock SRAM/SROM/COMM/MDR/DTS reserves), `"XVDP"` CRC-32 plugin manifests, strict `[0.0, 1.0]` finite 3D LUT validation, and `"XRPM"` CRC-32 + 64-slot sliding-window anti-replay RPMSG framing.
   - **`F-3` (`isp-overlay/`)**: Fail-closed `"XISO"` v1 (`384 B`, CRC-32 + FIPS 180-4 SHA-256) overlay validation (finite photometric limits, CCM row-sum `[0.25, 2.00]` and determinant `[0.10, 4.00]`, monotonic `[0, 1]` 1D tone curves, RFC 3629 UTF-8 watermark anti-injection blocking C0/C1/BiDi overrides), `V1_7::SetColorCube` `786,432 B` RGB24 export, isolated Cortex-R82 `ELFCLASS64` / `248 B` `.resource_table` auditor (strict `< 0x85C00000` `rproc-boot-da`, `W^X`, MMIO & `XRING_CONT` block), and zero-poisoning `XRISP_NORMAL_BOOT` state machine rejecting Tier 5 TEE scenes.

- **L1 (Host Logic & Memory Safety)**: 5-mode unit and concurrency test suites (`normal`, `asan_ubsan_lsan` with `-ftrivial-auto-var-init=pattern`, `tsan` + 5x stress reruns, `fortify3_clang`, `fortify3_gcc`, plus 20,000-round deterministic fuzzing in `F-3`) and standalone `Makefile` verification across `cirrus-csdsp`, `vdsp-xrp`, and `isp-overlay`.
- **L2 (Deterministic Cross-Build & Audits)**: Dual-pass reproducible builds (`Clean R1 == R2`) for `ohos-aarch64` (musl + BTI/PAC), `linux-aarch64` (glibc FORTIFY=3), and `linux-x86_64` (glibc FORTIFY=3), covering `.a`, `.so` (strictly exporting `xring_csdsp_*`, `xring_vdsp_*`/`xring_rpmsg_*`, or `xring_isp_*`), PIE CLIs, freestanding plugin templates, the isolated `xring_r82_research_stub.elf` (`-mcpu=cortex-r82`), and deterministic generated examples, with full ELF security audit (`FULL RELRO`, `BIND_NOW`, `TEXTREL=0`, `R?WE=0`, `fchmod=0`, `chmod=0`, `emutls=0`, `obj_abort=0`, `home_path_leak=0`, `DT_NEEDED=[libc.so]` / `[libc.so.6]`).
- **L3 (End-to-End CLI & Negative Fuzzing)**: Static, dynamic `.so`, and ASan CLI end-to-end replay covering deterministic generation/conversion, `SetColorCube` `786,432 B` export, single-byte tamper interception, malformed inputs, strict `rc=2` argument diagnostics, `NAME_MAX (255)` atomic write, FIFO/symlink rejection, `kernfs` streaming reads, plugin runtime checks, and optional read-only header compatibility inspection against locally mounted stock files.

---

## 3. Quick Start (Host Quick Tests vs Full Cross-Arch Verification)

```sh
# 1. Host quick verification (zero external OHOS SDK required; matches CI)
make hygiene-selftest
make host test

# 2. Full F-1 + F-2 + F-3 L1-L3 cross-arch verification pipeline
# Requires local aarch64-linux-ohos sysroot, LLVM toolchain/builtins, and writable .build_tmp/out.
make verify
```

---

## 4. Upstream & Downstream Ecosystem

- **Official Documentation Portal**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Guide](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)
- **PaeoniaOS BSP Consumers**: [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) (`common/audio-bt-dac/`, `common/camera-daemon/`)
- **Companion Kernel & Userspace Drivers**: [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers), [`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules), [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)

---

## 5. License, Contributing and Security

- Dual-licensed under **`Apache-2.0 OR MIT`** ([`LICENSE-APACHE`](LICENSE-APACHE), [`LICENSE-MIT`](LICENSE-MIT)).
- All commits must include a Developer Certificate of Origin sign-off (`Signed-off-by: Name <email>`). See [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Hardware safety flaws and parser security issues should follow [`SECURITY.md`](SECURITY.md).
