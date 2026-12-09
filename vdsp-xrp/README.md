**English** | [简体中文](README.zh-CN.md)

# `vdsp-xrp` -- Independent VDSP Plugin, 3D LUT & NPU RPMSG Toolkit (`F-2`)

Dual-licensed under **Apache-2.0 OR MIT**. Zero proprietary firmware binaries, zero vendor LUT tables, zero `libm` dependency in production binaries.

## Components

- **`libxring_vdsp_xrp`** (`.a` / `.so`, `DT_SONAME=libxring_vdsp_xrp.so.1`, strictly exporting `xring_vdsp_*` and `xring_rpmsg_*` symbols):
  - **3D LUT Engine (`xring_vdsp_lut3d.h`)**: Strict Adobe `.cube` 1.0 parser/emitter, `512x512` 8x8 Tile `64x64x64` Square 3D LUT interchange (`tile_x = b & 7`, `tile_y = b >> 3`), `"XL3D"` CRC-32 binary container, high-precision double & pure-integer Q0.16 trilinear/tetrahedral interpolators, and quantitative PSNR evaluator.
  - **VDSP Plugin & XRP Boundary Validator (`xring_vdsp_plugin.h`)**: Overflow-safe ELF32/ELF64 section/program-header verifier, strict W^X check plus stock `sram.bin` 4-PHDR `xtlib` compatibility checker (`xring_vdsp_elf_check_sram_xtlib_compat`, `XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT`), XRING O1 VDSP 32-bit IOVA / MMIO forbidden-region guard (`0x10000000..0x102FFFFF`, `0x50000000..0x50FFFFFF`, `0x80000000..0x80000FFF`, `0xD0000000..0xFFFFFFFF` including `0xE9000000..0xE9FFFFFF`), memory pool quota cap, `"XVDP"` CRC-32 plugin pack/verify, and XRP task descriptor validation.
  - **VDSP `/dev/xvp_queue` UAPI, Device Probe, Handshake & PIL Lifecycle (`xring_vdsp_uapi.h`, `xring_vdsp_dev.h`)**: Compile-time `_Static_assert`-locked LP64 UAPI structs and ioctl numbers (`XRP_IOCTL_ENQUEUE=0xCDF85801`, `XRP_IOCTL_CANCEL=0xC00C5802`, `XRP_IOCTL_WAIT=0xCDF85803`, `VDSP_IOCTL_MAP=0xC0185804`, `VDSP_IOCTL_UNMAP=0xC0185805`, Linux `DMA_HEAP_IOCTL_ALLOC=0xC0184800` with strict `ad.fd == 0` and `ad.heap_flags == 0` input UAPI compliance, `DMA_BUF_IOCTL_SYNC=0x40086200`, plus optional `/dev/xrp-mdr` `VDSP_QUERY_STATUS=0xC0085602`), silicon-verified `sram.bin` `cmd_type` constants (`0x21`/`0x22`/`0x31`/`0x41`/`0x51`), deterministic `256 B` (`XRING_VDSP_PREFETCH_GUARD_BYTES`) Vision Q8 SMMU tail-page prefetch guard (`align_up(req_len + 256, page_size)` with zero-filled tail and exact logical `buffer[].size`), injectable POSIX/Mock device backend with `O_PATH`/`O_NOFOLLOW`/`S_ISCHR` verification, `/proc/self/fd` inode pinning, bounded `EINTR` retries, zero-mutation Fail-Closed hardware probing, `xring_vdsp_handshake()` (`0x21 -> 0x22`), full `xring_vdsp_pil_run()` (`0x21 -> 0x31 -> 0x41 -> 0x51` with local 4-PHDR precheck, 20-byte `--kernel-args W,H,S,P0,P1`, optional 3rd `--aux` DMA-BUF including CRC-verified `.xl3d` auto-unpacking, and SMMU-safe deferred release), and `xring_vdsp_submit_and_wait()`.
  - **NPU RPMSG Codec (`xring_rpmsg.h`)**: Verified 16-byte `npu_msg_header` wire codec (`16..496 B`, `NPU_IPC_CMD_CANCEL_PID=100` 4B enforcement), independent `"XRPM"` CRC-32 transport frame codec, and fail-closed 64-slot sliding-window anti-replay tracker.
- **`xring-vdsp-ctl` CLI**: `lut-validate`, `lut-convert`, `lut-apply`, `rpmsg-inspect`, `rpmsg-encode`, `plugin-check` (`--xtensa-xtlib-compat`), `plugin-pack` (`--xtensa-xtlib-compat`), `probe-dev`, `handshake`, `pil-run` (`--kernel-args W,H,S,P0,P1`, `--aux <file>`), `submit-xrp`, `selftest` (all supporting `--json`, `O_NOFOLLOW | O_NONBLOCK` safe I/O, zero `chmod`/`fchmod`).
- **`plugin_templates/`**: Portable pure-integer C11/Xtensa independent plugin kernels (`lut3d_plugin.c` Q0.16 tetrahedral 8x8 Tile 3D LUT, `denoise_3x3_plugin.c` 3x3 edge-preserving denoise, `pil_smoke_plugin.c` minimal real-silicon PIL probe) plus Xtensa Vision Q8 scalar PIL startup bridge (`pil_entry_xtensa.c`, `vdsp_plugin_xtensa.ld`) and 4-target cross-build verifier (`build_plugin_templates.py`).

## Quick Build & Test

```sh
make host test
python3 -B scripts/build_and_verify_vdsp_xrp.py --out-dir ../.build_tmp/f2_out
```
