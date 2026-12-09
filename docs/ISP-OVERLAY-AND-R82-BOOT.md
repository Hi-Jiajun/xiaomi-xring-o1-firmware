**English** | [简体中文](ISP-OVERLAY-AND-R82-BOOT.zh-CN.md)

# XRING O1 ISP Additive Overlay (`XISO`) & Isolated Dual Cortex-R82 Boot Specification

This document defines the independent additive imaging customization specification (`"XISO"` v1 and `V1_7::SetColorCube` `786,432 B` RGB24 interchange) together with the isolated dual Cortex-R82 `XRISP_NORMAL_BOOT` chip-research specification for the Xiaomi XRING O1 platform (`F-3`).

Every technical claim is tagged by evidence provenance:

- **[VERIFIED: XRING OSS Kernel]** -- verified directly against the open-source XRING O1 Linux camera remoteproc driver (`drivers/camera/cam_rproc/{xrisp_rproc.c,xrisp_rproc.h,xrisp_rproc_rsc.c,xrisp_rproc_vdev.c,xrisp_rproc_virtio.c,xrisp_rproc_ipc.c,xrisp_rpmsg_epts.c,xrisp_rproc_subdev_ramlog.c,xrisp_rproc_debugfs.c}`, `drivers/camera/include/{xrisp_rproc_api.h,xrisp_address_map.h}`, `platform/O1/{xrisp.h,isp_mcu_ctl.h,media2_crg.h,fcm_acpu_address_map.h,dfx_memory_layout.h,ipc_resource.h,common/smc_id/bl31_smc_id.h}`), `O1_camera.dtsi`, and reconstructed OS4.0.5.0 `base.dts`.
- **[VERIFIED: Local Read-Only Stock Metadata]** -- verified purely from read-only header/size inspection of on-device `/vendor/firmware/isp_firmware` (L4 real-silicon verified) and locally mounted OS4.0.5.0 `odm.img:/firmware/isp_firmware` fallback (zero vendor bytes, instructions, or commercial LUT coefficients stored in this repository).
- **[INDEPENDENT: `xiaomi-xring-o1-firmware`]** -- original `Apache-2.0 OR MIT` container format, validators, CLI, and freestanding Cortex-R82 research stub in `isp-overlay/`.

---

## 1. Coexistence Principle: Preserve Stock Base + Layer Open Customization

> **Architectural Rule (Primary Path vs Isolated Research)**:
>
> 1. **Daily-Driver Imaging Base (100% Read-Only Stock)**: Production devices retain read-only `/vendor/firmware/isp_firmware` (primary L4 on-device path, `3,678,208 B` / `0x382000`, plaintext unsigned flat binary; fallback `/odm/firmware/isp_firmware`) and the stock `RCam`/`MIVI` computational photography base completely untouched. No persistent system/vendor/odm camera firmware is overwritten.
> 2. **Open User-Space Overlay (`XISO` + `V1_7::SetColorCube`)**: Custom color grading, 8x8 Tile `64x64x64` 3D LUTs, bounded photometric tuning (EV, WB gains, 3x3 CCM, contrast, saturation, sharpness, denoise, vignette, 1D tone curve), and UTF-8 anti-injection watermark descriptors are delivered as hot-switchable user-space `.xiso` overlay packages layered on top of the stock imaging pipeline.
> 3. **Cortex-R82 `XRISP_NORMAL_BOOT` Stub (Isolated Research Only)**: Rewriting dual Cortex-R82 firmware is strictly downgraded to an optional, physically isolated chip-research path (`[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]`). Re-entry into the isolated research slot is gated by a verified read-only stock fallback and automatic fail-closed rollback on audit failure, boot failure, or watchdog timeout.
> 4. **Tier 4-5 Hard Wall**: Secure TEE attach boot scenes (`XRISP_SAFE_FACE_BOOT = 1`, `XRISP_SAFE_AON_BOOT = 2`) and signed/encrypted `XRING_CONT` firmware containers are permanently rejected (`-EPERM`).

---

## 2. Independent `"XISO"` v1 Overlay Package Specification [INDEPENDENT]

An `.xiso` file consists of a fixed **`384`-byte (`0x180`)** naturally aligned little-endian header (`xring_isp_xiso_hdr_t`, zero padding holes) immediately followed by optional embedded RGB8 3D LUT bytes (`lut_payload_bytes`) and optional UTF-8 watermark text bytes (`watermark_bytes`, without trailing NUL on disk). Maximum total file size is **`2 MiB`** (`2,097,152 B`).

### 2.1 Header Wire Layout (`384 B` / `0x180`)

| Offset | Size | Type | Field | Constraints & Semantics |
| :---: | :---: | :--- | :--- | :--- |
| `0x000` | 4 | `u8[4]` | `magic` | ASCII `"XISO"` (`0x58 0x49 0x53 0x4F`) |
| `0x004` | 2 | `le16` | `version` | Must be `1` |
| `0x006` | 2 | `le16` | `flags` | Bit0=`HAS_LUT`, Bit1=`HAS_WATERMARK`, Bit2=`CCM_ACTIVE`, Bit3=`TONE_ACTIVE`, Bit4=`RAW_BYPASS_HINT`; Bits5..15 must be `0` |
| `0x008` | 4 | `le32` | `profile_id` | Open namespace `[0x80000000, 0xFFFFFFFE]` (`0xFFFFFFFF` reserved) |
| `0x00C` | 4 | `le32` | `hdr_size` | Must be `384` (`0x180`) |
| `0x010` | 48 | `char[48]` | `name` | Non-empty printable ASCII (`0x20..0x7E`, no `"` or `\`), NUL-terminated, contiguous zero suffix |
| `0x040` | 32 | `char[32]` | `author` | Printable ASCII (`0x20..0x7E`, no `"` or `\`), NUL-terminated, contiguous zero suffix |
| `0x060` | 4 | `le32(f32)` | `exposure_ev_f32` | Finite canonical float32 in `[-4.0, +4.0]` (`-0.0f` forbidden on wire) |
| `0x064` | 4 | `le32(f32)` | `contrast_f32` | `[0.25, 2.50]` |
| `0x068` | 4 | `le32(f32)` | `saturation_f32` | `[0.0, 2.50]` |
| `0x06C` | 4 | `le32(f32)` | `sharpness_f32` | `[0.0, 2.00]` |
| `0x070` | 4 | `le32(f32)` | `denoise_f32` | `[0.0, 1.00]` |
| `0x074` | 4 | `le32(f32)` | `vignette_f32` | `[-1.0, +1.0]` |
| `0x078` | 12 | `le32[3]` | `wb_gain_f32` | `(R, G, B)` each in `[0.50, 2.50]` |
| `0x084` | 36 | `le32[9]` | `ccm_f32` | 3x3 row-major matrix; each entry in `[-4.0, +4.0]`, each row sum in `[0.25, 2.00]`, `det(ccm)` in `[0.10, 4.00]`. Non-identity matrix requires `CCM_ACTIVE` |
| `0x0A8` | 4 | `le32(f32)` | `lut_strength_f32` | `[0.0, 1.0]` (`0.0` when `HAS_LUT` is clear) |
| `0x0AC` | 4 | `le32` | `tone_curve_points` | `0` (with `TONE_ACTIVE=0`) or `[2..33]` (with `TONE_ACTIVE=1`) |
| `0x0B0` | 132 | `le32[33]` | `tone_curve_f32` | Active `[0..pts-1]` finite in `[0.0, 1.0]` and monotonically non-decreasing (`y[i] <= y[i+1]`); inactive slots MUST be `+0.0f` |
| `0x134` | 2 | `le16` | `lut_dim` | `0` if none, `64` for `TILE_8X8_64`, `[2..65]` for `CUBE_PACKED` |
| `0x136` | 2 | `le16` | `lut_layout` | `0=NONE`, `1=CUBE_PACKED`, `2=TILE_8X8_64` |
| `0x138` | 2 | `le16` | `lut_sample_fmt` | `0=NONE`, `1=RGB8_U8` |
| `0x13A` | 2 | `le16` | `watermark_pos` | `0=NONE`, `1=BOTTOM_LEFT`, `2=BOTTOM_CENTER`, `3=BOTTOM_RIGHT`, `4=FRAME_BAR` |
| `0x13C` | 4 | `le32` | `lut_payload_bytes` | `0` or exact `lut_dim^3 * 3` (`786,432` for `64^3`) |
| `0x140` | 4 | `le32` | `watermark_bytes` | `0` or `[1..128]` |
| `0x144` | 4 | `le32(f32)` | `watermark_opacity_f32` | `[0.0, 1.0]` (`0.0` when `HAS_WATERMARK` is clear) |
| `0x148` | 4 | `le32(f32)` | `watermark_scale_f32` | `[0.50, 2.00]` |
| `0x14C` | 4 | `le32` | `payload_crc32` | IEEE 802.3 CRC-32 over `[0x180 .. 0x180 + lut_payload_bytes + watermark_bytes)` |
| `0x150` | 4 | `le32` | `header_crc32` | IEEE 802.3 CRC-32 over `[0x000 .. 0x180)` with `header_crc32` and `package_sha256` zeroed |
| `0x154` | 12 | `le32[3]` | `reserved` | Must be all `0` |
| `0x160` | 32 | `u8[32]` | `package_sha256` | FIPS 180-4 SHA-256 over `[0x000 .. total_bytes)` with `package_sha256` zeroed (computed after `header_crc32` is written) |

### 2.2 Safety & Anti-Injection Rules

- **Non-finite / non-canonical floats**: `NaN`, `+Inf`, `-Inf`, and wire `-0.0f` (`0x80000000`) are rejected fail-closed (`-ERANGE` / `-EBADMSG`). Encoders canonicalize `-0.0f -> +0.0f`.
- **Watermark text anti-injection**: Validated strictly per RFC 3629 UTF-8. Rejects NUL bytes, overlong encodings, UTF-16 surrogates (`U+D800..U+DFFF`), codepoints `> U+10FFFF`, C0 controls (`0x00..0x1F`), DEL (`0x7F`), C1 controls (`U+0080..U+009F`), BiDi override/isolate spoofing controls (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`), Unicode line/paragraph separators (`U+2028..U+2029`), and BOM (`U+FEFF`).
- **Dual integrity verification**: Decoding checks `header_crc32`, `payload_crc32`, and constant-time full-package `package_sha256`. Any single-bit mutation in header or payload returns `-EBADMSG`.
- **Strict declarative recipes**: Both key-value `.conf` and strict RFC 8259 `.json` recipes reject duplicate keys, unknown keys, trailing commas, leading zeros, `NaN`/`Infinity`, control escapes (`\n`, `\r`, `\t`), lone surrogates, and NUL bytes.

### 2.3 `V1_7::SetColorCube` Compatibility Contract (`786,432 B` RGB24)

Aligned directly with HarmonyOS camera daemon `V1_7::ICameraDevice::SetColorCube(int32_t fd, uint32_t byte_size, bool enable)` (`hald8_color_lut_pipeline.cpp:656-680, 1064-1120`):

- **`CUBE_PACKED` (`--layout cube`, default for `export-colorcube`)**: Exact `64 * 64 * 64 * 3 = 786,432` bytes, `R`-fastest order:
  - `offset = ((b * 64 + g) * 64 + r) * 3 + channel`
  - Passed **directly** to `SetColorCube(fd, 786432, true)` without further transcoding.
- **`TILE_8X8_64` (`--layout tile8x8`)**: Exact `512 * 512 * 3 = 786,432` bytes Square 3D LUT arranged as `8 x 8` tiles of `64 x 64` pixels (fixing the historical Hald-8 indexing misinterpretation):
  - `tile_x = b & 7`, `tile_y = b >> 3`
  - `px = tile_x * 64 + r`, `py = tile_y * 64 + g`
  - `offset = (py * 512 + px) * 3 + channel`
- **Photometric bake order (`--bake-params`)**: Input `(r, g, b) = (ri/63, gi/63, bi/63)` -> `EV (2^ev) * WB_gain` -> optional 3x3 `CCM` -> clamp `[0,1]` -> `contrast` about `0.5` -> Rec.709 `saturation` (`Y = 0.2126 R + 0.7152 G + 0.0722 B`) -> optional 1D piecewise-linear `tone_curve` -> optional ICC 6-tetrahedron 3D LUT blended by `lut_strength` -> clamp `[0,1]` -> round to `uint8_t [0..255]`.

---

## 3. Isolated Dual Cortex-R82 `XRISP_NORMAL_BOOT` Research Specification

### 3.1 Firmware Format & Observed Stock Metadata

- **`xrisp_rproc_sanity_check()` (`xrisp_rproc.c:2150-2175`) [VERIFIED: XRING OSS Kernel]**:
  - Checks `memcmp(fw->data, "\x7fELF", 4)`.
  - **ELF path (`ELFCLASS64`, `EM_AARCH64`)**: Validates via `rproc_elf_sanity_check()`, loads `PT_LOAD` segments via `rproc_elf_load_segments()`, obtains `bootaddr = rproc_elf_get_boot_addr()`.
  - **Flat binary path (`ELFCLASSNONE`, `EM_NONE`)**: Copies `fw->data[0..fw->size)` directly to `XRISP_RPROC_BOOT_ADDR` (`0x80000000`) and sets `bootaddr = 0x80000000`.
- **Observed stock OS4.0.5.0 / L4 `/vendor/firmware/isp_firmware` (fallback `/odm/firmware/isp_firmware`) [VERIFIED: Local Read-Only Stock Metadata]**:
  - Primary L4 on-device path: **`/vendor/firmware/isp_firmware`** (`vendor.img` / HarmonyOS `/vendor`), with **`/odm/firmware/isp_firmware`** as legacy/OS4 `odm.img` fallback.
  - Safe dual-path discovery & atomic read: `xring_isp_locate_firmware()` and `xring_isp_read_located_firmware()` (used by CLI `fw-locate` and `r82-audit --auto`) probe `/vendor/firmware/isp_firmware` first, then `/odm/firmware/isp_firmware`, strictly using `O_PATH` (with Linux ABI `010000000` fallback) + `O_NOFOLLOW` + `O_NONBLOCK` + `S_ISREG` verification and `/proc/self/fd` inode-pinned reopening so `r82-audit --auto` reads directly from the verified file descriptor with zero locate-to-read or FIFO `renameat2` TOCTOU window. If `/vendor` or its leaf is a symlink, probing fails closed on that candidate (`-ELOOP`) and safely falls back to `/odm`; dual symlinks, directories, FIFOs, and zero-byte files are unconditionally rejected fail-closed.
  - File size: **`3,678,208` bytes (`0x382000`, `4 KiB`-aligned)**, fits well inside `rproc-boot-da` (`0x5C00000` = `92 MiB`).
  - Format: **Flat raw binary (`ELFCLASSNONE`)**, NOT an `ELF` image and NOT an `XRING_CONT` container (zero hardware/TEE signature check under `XRISP_NORMAL_BOOT`).
  - `xring-isp-ovl-ctl r82-audit` enforces strict `ELFCLASS64` `ET_EXEC` `EM_AARCH64` by default (rejecting flat images with `-ENOTSUP`), and provides explicit read-only `--allow-raw-bin` to verify alignment, bounds, and non-`XRING_CONT` classification of flat images.

### 3.2 Boot Scenes (`platform/O1/xrisp.h:239-246`) [VERIFIED: XRING OSS Kernel]

| Scene Enum | Value | DTS Name | Boot Mode | Open Research Policy |
| :--- | :---: | :---: | :--- | :--- |
| `XRISP_NORMAL_BOOT` | `0` | `norm` | Normal unsigned `request_firmware("isp_firmware")` | **Allowed** (isolated slot only) |
| `XRISP_SAFE_FACE_BOOT` | `1` | `face` | TEE attach (`xrisp_sec_fw_load()`, MiTEE TA) | **FORBIDDEN (`-EPERM`, Tier 5)** |
| `XRISP_SAFE_AON_BOOT` | `2` | `aon` | TEE attach (`xrisp_sec_fw_load()`, MiTEE TA) | **FORBIDDEN (`-EPERM`, Tier 5)** |
| `XRISP_SHAKE_BOOT` | `3` | `shake` | Normal unsigned (`crg_mask = 0`) | **Allowed** (isolated slot only) |
| `XRISP_NSAFE_FACE_BOOT` | `4` | `nsface` | Normal unsigned | **Allowed** (isolated slot only) |

### 3.3 Dual-Core Control Registers & BL31 SMC FIDs [VERIFIED: XRING OSS Kernel]

- **DTS node**: `xrisp_rproc@E508A0000` (vendor unit-name double-zero typo; actual register base `0xE508A000`), `iommus = <&media2_smmu 0x3 0x7>`, `iova-reserve = <0x0 0x100000000>`.
- **BL31 SMC FIDs** (`bl31_smc_id.h:49,85,216-218`, `OEM_BASE = 0xC3`, `BL31_ISP_GROUP = 0x0F`):
  - `FID_BL31_ISP_READ_REG = 0xC3000F00`
  - `FID_BL31_ISP_WRITE_REG = 0xC3000F01`
  - `FID_BL31_ISP_DMA_RESET = 0xC3000F02`
- **`ISP_MCU_CTL` (`0xE508A000`, `4 KiB`, ATF SMC gated)**:
  - `CPU_HALT0` (`+0x0000`, bit 0) / `CPU_HALT1` (`+0x0004`, bit 0): `1` = halted, `0` = released.
  - `CFG_RV_BARADDR0_LOW` (`+0x000C`) / `CFG_RV_BARADDR1_LOW` (`+0x0014`): written with `(uint32_t)bootaddr >> 2` (`0x20000000` for `0x80000000`; `bootaddr` MUST be 4-byte aligned!).
  - `CFG_RV_BARADDR0_HIGH` (`+0x0010`) / `CFG_RV_BARADDR1_HIGH` (`+0x0018`): 6-bit mask `0x3F`, written with `(uint32_t)(bootaddr >> 32)`.
- **`M2_CRG` (`0xE5609000`, `4 KiB`, direct MMIO `is_atf_ctl=0`)**:
  - `MEDIA2_CRG_RST1_W1S` (`+0x0270`): `0x80` (bit 7, `IP_RST_ISP_MCU_N` dereset), `0x80000000` (bit 31, MCU DMA dereset).
  - `MEDIA2_CRG_RST1_W1C` (`+0x0274`): `0x80` (R82 reset), `0x80000000` (MCU DMA reset).
- **MCU clock rates (`xrisp_mcu_clk` in OS4.0.5.0 `base.dts:3910-3914`, matched by `xrisp_bdinfo_dts_parse`)**:
  - `mcu-clock-rate-1200M`: `clk_isp_mcu` (idx 0) = `1,200,000,000 Hz` (`0x47868C00`), `pclk_isp_uart` (idx 8) = `200,000,000 Hz` (`0x0BEBC200`), `clk_isp_timer` (idx 16) = `19,200,000 Hz` (`0x0124F800`).
  - `mcu-clock-rate-557M`: `clk_isp_mcu` (idx 0) = `557,100,000 Hz` (`0x2134ABE0`), `pclk_isp_uart` (idx 8) = `92,900,000 Hz` (`0x05898AA0`), `clk_isp_timer` (idx 16) = `19,200,000 Hz` (`0x0124F800`).

### 3.4 Cortex-R82 Device Address (IOVA) Map & Forbidden MMIO [VERIFIED: XRING OSS Kernel]

| Region Name | DTS `iova-region` | Base DA | Size | End DA (Exclusive) | IOMMU Exec | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| Low null guard | -- | `0x00000000` | `0x00100000` (`1 MiB`) | `0x00100000` | Forbidden | `XRISP_RESERVE_IOVA_BASE1` |
| Secure / AON comment | -- | `0x00100000` | `0x3FF00000` | `0x40000000` | Forbidden | DTS reserved comment |
| DMA pool low | -- | `0x40000000` | `0x40000000` (`1 GiB`) | `0x80000000` | Forbidden | `XRISP_RESERVE_IOVA_BASE2` starts here |
| **`rproc-boot-da`** (`boot_buf`) | `4` | **`0x80000000`** | **`0x05C00000` (`92 MiB`)** | **`0x85C00000`** | **RWX-capable** | **ONLY executable region** (`xrisp_rproc.c:1209`). DTS comment says `64 MB`, actual `reg` in 6.6 OSS & OS4.0.5.0 is `0x5C00000` (`92 MiB`). **Off-by-one kernel check**: `xrisp_rproc_da_to_va()` tests `da + len < base + size` (strict `<`), so valid segment end MUST be `<= 0x85BFFFFF` |
| `ramlog-da` (`ramlog`) | `8` | `0x86000000` | `0x00300000` (`3 MiB`) | `0x86300000` | `NOEXEC` | Firmware trace log (DTS comment says `12 MB`, actual `reg` is `3 MiB`) |
| `rproc-dfx-isp-mem-da` | `9` | `0x86C00000` | `0x00040000` (`256 KiB`) | `0x86C40000` | `NOEXEC` | `PA = DFX_MEM_ISP_ADDR = 0x4370C000` (`dfx_memory_layout.h`) |
| `vdev0buffer-da` | `1` | `0x87800000` | `0x00100000` (`1 MiB`) | `0x87900000` | `NOEXEC` | First `4 KiB` (`0x87800000..0x87800FFF`) is `XRISP_RPROC_RSC_ADDR` |
| `vdev0vring0-da` | `2` | `0x87900000` | `0x00080000` (`512 KiB`) | `0x87980000` | `NOEXEC` | VirtIO vring 0 (`num=128, align=64`) |
| `vdev0vring1-da` | `3` | `0x87980000` | `0x00080000` (`512 KiB`) | `0x87A00000` | `NOEXEC` | VirtIO vring 1 (`num=128, align=64`) |
| `rproc-fw-buf-da` (`fw_buf`) | `5` | `0x88000000` | `0x20000000` (`512 MiB`) | `0xA8000000` | `NOEXEC` | Defined in `cam_iommu_group`, omitted from `xrisp_rproc` phandle list |
| `npu_ocm` (extra) | `6` | `0xA8000000` | `0x00440000` (`4.25 MiB`) | `0xA8440000` | `NOEXEC` | `PA = 0xE9820000`, `r82pa = 0x840000000` |
| `iram` (extra) | `7` | `0xF0000000` | `0x00080000` (`512 KiB`) | `0xF0080000` | Forbidden | `PA = 0xE50C0000` |

**Forbidden SoC MMIO Guard Windows (`xring_isp_r82_is_forbidden_mmio`)**:

- `[0xE0000000, 0x100000000)`: encompasses `ACPU_LPIS_ACTRL` (`0xE1508000`, `4 KiB`), `ACPU_ISP_SC` (`0xE5000000`, `4 KiB`), `ACPU_ISP_CRG` (`0xE5001000`, `4 KiB`), `ACPU_ISP_MCU_CTRL` (`0xE508A000`, `4 KiB`), `IRAM` (`0xE50C0000`, `512 KiB`), `ACPU_CMD_DMA` (`0xE5100000`, `1 MiB` header / `128 KiB` DTS), `ACPU_M2_CRG` (`0xE5609000`, `4 KiB`), `ACPU_M2_CTRL` (`0xE5800000`, `32 KiB`), HPC/VDSP (`0xE9000000..0xE9FFFFFF`), `ACPU_PERI_CRG` (`0xEC001000`, `4 KiB`), `ACPU_PCTRL` (`0xEC002000`, `8 KiB`), and `IRAM_DADDR` (`0xF0000000`).
- `[0x43480000, 0x43E80000)`: SoC DFX reserved physical memory window (`DFX_RESERVED_MEM_ADDR`, `10 MiB`).
- `[0x840000000, 0x840440000)`: R82 high NPU OCM physical alias.

### 3.5 Exact `struct xrisp_rproc_rsc_table` Layout (`248 B` / `0xF8`) [VERIFIED: XRING OSS Kernel]

Note that `xrisp_rproc_parse_fw()` (`xrisp_rproc.c:2009-2024`) duplicates the kernel driver's built-in `rproc_rsc_table` (`xrisp_rproc_rsc.c:10-55`) into `rproc->cached_table`, and `xrisp_rproc_load_rsc_table()` (`xrisp_rproc.c:1954-1972`, invoked by `xrisp_rproc_load()`) copies it into `XRISP_RPROC_RSC_ADDR` (`0x87800000`, `XRISP_RPROC_RSC_SIZE = 0x1000`). Our isolated research ELF stub embeds the byte-identical table in `.resource_table` for compile-time & static audit verification.

| Offset | Size | Struct / Type | Default Value / Role |
| :---: | :---: | :--- | :--- |
| `0x00` | 16 | `struct resource_table` | `ver = 1`, `num = 2`, `reserved[2] = {0, 0}` |
| `0x10` | 8 | `uint32_t offset[2]` | `{ 0x18 (24), 0x48 (72) }` |
| `0x18` | 4 | `struct fw_rsc_hdr` (`log_trace_hdr`) | `type = XRISP_RSC_VENDOR_RAMLOG (128)` |
| `0x1C` | 44 | `struct fw_rsc_trace` (`log_trace`) | `da = 0xFFFFFFFF`, `len = 0`, `reserved = 0`, `name = "ramlog"` (populated by `xrisp_rproc_handle_ramlog`) |
| `0x48` | 4 | `struct fw_rsc_hdr` (`rpmsg_vdev_hdr`) | `type = XRISP_RSC_VENDOR_VDEV (129)` (rewritten to `RSC_VDEV = 3` in `xrisp_rproc_handle_vdev:334`) |
| `0x4C` | 24 | `struct fw_rsc_vdev` (`rpmsg_vdev`) | `id = 7 (VIRTIO_ID_RPMSG)`, `notifyid = 31`, `dfeatures = 1 (VIRTIO_RPMSG_F_NS)`, `config_len = 8`, `num_of_vrings = 2`, `reserved[2] = {0, 0}` |
| `0x64` | 20 | `struct fw_rsc_vdev_vring` (`vring0`) | `da = 0xFFFFFFFF`, `align = 64`, `num = 128`, `notifyid = 0xFFFFFFFF`, `pa = 0` |
| `0x78` | 20 | `struct fw_rsc_vdev_vring` (`vring1`) | `da = 0xFFFFFFFF`, `align = 64`, `num = 128`, `notifyid = 0xFFFFFFFF`, `pa = 0` |
| `0x8C` | 64 | `struct fw_rsc_config` (`__packed`) | `h2r_buf_size`, `r2h_buf_size`, `reserved[14]` |
| `0xCC` | 20 | `struct fw_rsc_vdev_buffer` (`__packed`) | `da = 0xFFFFFFFF`, `pa = 0xFFFFFFFF`, `len = 0`, `reserved[2] = {0, 0}` (filled in `xrisp_rproc_vdev_do_prepare`) |
| `0xE0` | 20 | `struct fw_rsc_bd_info` (`__packed`) | `mcu_clock`, `uart_clock`, `timer_clock`, `uint64_t time_offset` (filled in `xrisp_rproc_handle_bdinfo` + `xrisp_time_sync_init`) |
| `0xF4` | 4 | Tail alignment pad (`__aligned(8)`) | Zero padding (`sizeof = 248 B = 0xF8`) |

`RSC_DEVMEM (1)` entries are unconditionally rejected (`-EPERM`) by `libxring_isp_ovl` so research firmware cannot request arbitrary peripheral MMIO mappings.

### 3.6 IPC Mailbox, RPMSG Channel & Handshake State Machine

- **IPC virtual channel**: `IPC_VC_PERI_NS_AP_ISP_CAMERA = 6` (`MBOX_MAX_DATA_REG = 15`, `60 B` max).
- **Mailbox message IDs** (`xrisp_rproc_api.h:13-23`): `1=BOOT_DONE`, `2=BOOT_FAIL`, `3=KICK` (`{3, vqid}`), `4=SET_MUP_REGION`, `5=SET_MUP_REGION_DONE`, `6=SET_WFI` (`{6}`), `7=TIME_SYNC` (periodic `180,000 ms`).
- **VirtIO-RPMSG transport**: `MAX_RPMSG_NUM_BUFS = 512`, `MAX_RPMSG_BUF_SIZE = 512` (`xrisp_rproc_virtio.c:33-34`); endpoint channel name **`"rpmsg-isp"`** (`xrisp_rpmsg_epts.c:196`, `announce = true`).
- **Timeouts**: `boot_timeout_ms = 1000 ms`, `ISP_RPSMG_WAIT_TIME_MS = 1000 ms`, `ISP_SERVICE_WAIT_TIME_MS = 800 ms`.
- **State machine (`xring_isp_r82_fsm_t`)**:
  `OFF -> POWER_ON -> ELF_VALIDATED -> RPROC_STARTED -> (MBOX_BOOT_DONE) -> RPMSG_READY -> STOP_DRAIN -> OFF`
  - **Zero-poisoning invariant**: Every rejected event (invalid state, TEE scene `face`/`aon`, backward timestamp, `UINT64_MAX` timestamp on illegal step, timeout overrun, missing `BOOT_DONE`) returns a negative errno and leaves the entire `xring_isp_r82_fsm_t` struct **byte-for-byte unchanged** (including `last_ts_ms`).
  - **Reversible hot-switch & zero-pollution rollback**: Switching to `research_isolated` is permitted ONLY in `OFF` when `stock_ro_fallback_ready == true` and `rollback_latched == false`. Any `ELF_AUDIT_FAIL`, `MBOX_BOOT_FAIL`, or `WATCHDOG_TMO` while on `research_isolated` immediately reverts `active_slot` to `stock_ro` and sets `rollback_latched = true`, blocking further research boot attempts until an explicit operator `ROLLBACK_STOCK` acknowledgement in `OFF`. Persistent `/vendor/firmware/isp_firmware` (and fallback `/odm/firmware/isp_firmware`) is never mutated; testing on hardware must use an ephemeral non-persistent `firmware_class.path` overlay cleared on reboot.
