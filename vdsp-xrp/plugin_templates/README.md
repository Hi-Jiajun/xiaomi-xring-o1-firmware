**English** | [简体中文](README.zh-CN.md)

# Independent VDSP Pluggable Algorithm Templates

Dual-licensed under **Apache-2.0 OR MIT**.

This directory provides freestanding, zero-libc, zero-FPU C11 reference kernels designed for XRING O1 VDSP open plugin development and cross-architecture validation:

- `include/xring_vdsp_plugin_abi.h`: Independent VDSP plugin descriptor and execution ABI (`op_id >= 0x80000000`, non-colliding with stock firmware).
- `include/xring_vdsp_pil_abi.h`: Silicon-verified XRING O1 VDSP PIL registration (`pil_start` / `xring_vdsp_pil_func_table_t`) and 440-byte `xring_vdsp_pil_cmd_t` wire ABI with fail-closed IOVA boundary guard.
- `pil_entry_xtensa.c`: Freestanding Xtensa PIL startup (`_pil_init`, `_pil_fini`, `pil_start`) and XRP dispatch bridge for portable kernels (zero libc, zero libgcc).
- `vdsp_plugin_xtensa.ld`: ELF32 linker script aligned with XRING O1 stock `sram.bin` `validate_dynamic_splitload` (`0x01000000` `R E` text, `0x02000000` `RWE` data PHDR with strictly non-W+X section headers, `p_align = 0x80`).
- `lut3d_plugin.c`: Integer Q0.16 tetrahedral 8x8 Tile `64x64x64` Square 3D LUT kernel (`op_id = 0x80000001`).
- `denoise_3x3_plugin.c`: Integer 3x3 edge-preserving bilateral/threshold luma denoise kernel (`op_id = 0x80000002`).
- `pil_smoke_plugin.c`: Minimal scalar PIL bring-up smoke kernel (`op_id = 0x80000003`, dual portable + direct Xtensa PIL entry returning `"XVPS"` proof tag).
- `build_plugin_templates.py`: Auto-detects the isolated XRING O1 Xtensa scalar toolchain (`~/.local/opt/xtensa-xring-vdsp/bin/xtensa-xring-vdsp-gcc`, or honestly reports `XTENSA_TC=NOT_INSTALLED` when absent), runs unequal-length-path dual-pass `Clean R1 == R2` freestanding cross-compilation for `ohos-aarch64`, `linux-aarch64`, `linux-x86_64`, and `xtensa`, synthesizes silicon-verified 4-PHDR `sram.bin` `xtlib` Xtensa ELFs (`PH[0]=R E`, `PH[1]=RWE`, `PH[2]=WE` covering `DT_RELA`, `PH[3]=PT_DYNAMIC RW`, zero W+X section headers) with exact `sram.bin` relocation simulation and strict scalar disassembly whitelist auditing, and validates every ELF and `"XVDP"` package with `xring-vdsp-ctl`.
