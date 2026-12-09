**English** | [简体中文](README.zh-CN.md)

# `isp-overlay/` -- XRING O1 Additive ISP Overlay (`XISO`) & Isolated Cortex-R82 Research Toolkit (`F-3`)

Dual-licensed under **`Apache-2.0 OR MIT`**. Pure C11, zero `libm` dependency on production binaries (`DT_NEEDED` contains only `libc.so` / `libc.so.6`).

## Coexistence Rule

- **Primary Daily-Driver Path**: Read-only stock `/vendor/firmware/isp_firmware` (primary L4 on-device path, `3,678,208 B` flat binary; fallback `/odm/firmware/isp_firmware`) and `RCam`/`MIVI` remain **100% untouched**. Open customization runs in user space via `.xiso` overlay packages and `V1_7::SetColorCube` (`786,432 B` RGB24).
- **Isolated Research Path**: `r82-audit`, `r82-sim`, and `r82_stub/` carry the banner **`[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]`**.

## Components

- **`libxring_isp_ovl`** (`.a` / `.so`, `DT_SONAME=libxring_isp_ovl.so.1`, strictly exporting `xring_isp_*` symbols):
  - `xring_isp_io.{h,c}`: Segmented `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK)` file I/O (with Linux ABI `O_PATH=010000000` fallback and `/proc/self/fd` inode-pinned `O_RDONLY` reopening against `renameat2` FIFO TOCTOU), dual-path stock firmware discovery and atomic fd-pinned read (`xring_isp_locate_firmware()`, `xring_isp_read_located_firmware()`, preferring `/vendor/firmware/isp_firmware` then `/odm/firmware/isp_firmware`), symlink parent/leaf & FIFO rejection, `kernfs`/`procfs`/`sysfs` bounded streaming read, `NAME_MAX (255)`-safe atomic `renameat` write (zero `chmod`/`fchmod`), bitwise CRC-32, zero-table FIPS 180-4 SHA-256 (exact integer cube-root `K[64]`), strict RFC 3629 UTF-8 anti-injection checker (blocks C0/DEL/C1/BiDi/LSEP/PSEP/BOM), strict POSIX-C `strtod_l` numeric parsers, pure-C11 `exp2_f64`.
  - `xring_isp_preset.{h,c}`: Fixed `384 B` `"XISO"` v1 binary container (CRC-32 + SHA-256), declarative `.conf` & strict RFC 8259 `.json` recipe parsers, streaming Adobe `.cube` 1.0 importer, ICC 6-tetrahedron 3D LUT interpolator, `512x512` 8x8 Tile `64x64x64` <-> packed cube64 overlap-safe converters, and `V1_7::SetColorCube` `786,432 B` RGB24 exporter.
  - `xring_isp_r82.{h,c}`: Dual Cortex-R82 `ELFCLASS64` `EM_AARCH64` static security auditor (`rproc-boot-da` strict `< 0x85C00000`, `p_vaddr`/`p_paddr` 64-bit wraparound, `e_shnum==0` extended section trap, `SHN_XINDEX`/`PN_XNUM`, strict W^X, MMIO guard, `XRING_CONT` Tier 4/5 block, read-only `--allow-raw-bin` flat image check), byte-exact `248 B` `.resource_table` verifier, and zero-poisoning `XRISP_NORMAL_BOOT` handshake state machine.
- **`xring-isp-ovl-ctl`**: CLI supporting `preset-build`, `preset-validate`, `preset-inspect`, `export-colorcube`, `fw-locate`, `r82-audit` (`--in` or `--auto [--sysroot]`), `r82-sim`, and `selftest` (all with `--json` and strict `rc=2` diagnostics).
- **`r82_stub/`**: Minimal freestanding `-mcpu=cortex-r82` stub (`start.S`, `main.c`, `r82_stub.ld`, `build_r82_stub.py`) with zero MMIO writes and zero `smc`/`hvc` instructions.
- **`presets/`**: Independent analytical sample recipes (`open_neutral_baseline.conf`, `open_warm_editorial.conf`, `open_cool_cinema.json`).

## Build & Verify

```sh
make host test
python3 -B scripts/build_and_verify_isp_ovl.py --out-dir ../.build_tmp/out/f3
```

See [`../docs/ISP-OVERLAY-AND-R82-BOOT.md`](../docs/ISP-OVERLAY-AND-R82-BOOT.md) for the complete specification.
