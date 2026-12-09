**English** | [简体中文](README.zh-CN.md)

# Minimal Isolated Cortex-R82 Stub (`r82_stub/`)

> **`[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]`**
>
> Daily-driver devices MUST keep stock read-only `/vendor/firmware/isp_firmware` (and fallback `/odm/firmware/isp_firmware`) untouched. This minimal freestanding AArch64 (`-mcpu=cortex-r82`) stub exists solely as a independent compiler/linker/resource-table verification artifact for the `xring-isp-ovl-ctl r82-audit` static security gate and optional ephemeral chip research under `XRISP_NORMAL_BOOT`.

## Properties

- **License**: `Apache-2.0 OR MIT` (100% independent, zero vendor code).
- **Target**: `aarch64-none-elf`, `-mcpu=cortex-r82`, `ELFCLASS64`, `ET_EXEC`, `EM_AARCH64`.
- **Entry & Load Window**: `0x80000000` (`XRISP_RPROC_BOOT_ADDR`), inside `rproc-boot-da` (`0x80000000..0x85BFFFFF`).
- **Strict W^X Separation**: Three `4 KiB`-aligned `PT_LOAD` segments (`RX` `.text`, `R` `.rodata` + `.resource_table`, `RW` `.data` + `.bss` + `16 KiB` stack).
- **Resource Table**: Byte-exact `248`-byte `.resource_table` section matching open-source `cam_rproc/xrisp_rproc_rsc.c` (`XRISP_RSC_VENDOR_RAMLOG=128` + `XRISP_RSC_VENDOR_VDEV=129`).
- **Zero Hardware Side Effects**: Masks DAIF, parks core 1 (`Aff0 != 0`) immediately in `wfi`, clears `.bss` on core 0, runs a pure-RAM structure check, and enters a low-power `wfi` loop. Contains **0** MMIO writes and **0** `smc`/`hvc` instructions.
