**English** | [简体中文](CIRRUS-CS-DSP-FORMAT.zh-CN.md)

# Cirrus Logic CS-DSP (`WMFW` / `WMDR`) Binary Format Specification

This specification documents the on-disk binary wire format parsed and emitted by `libxring_csdsp` (`cirrus-csdsp/`). Every section explicitly marks whether each field is:

- **[VERIFIED: Linux `cs_dsp`]** -- verified against mainline Linux 6.18 `include/linux/firmware/cirrus/wmfw.h` and `drivers/firmware/cirrus/cs_dsp.c` (plus cross-checked against Cirrus `cl_dsp.c` used by `cs40l26`).
- **[INDEPENDENT: `xiaomi-xring-o1-firmware`]** -- original open-source payload or metadata convention defined strictly inside standard ignored/opaque `WMDR` blocks (`INFO_TEXT` `0xFF00` and independent `XM` `0x0005` payloads).

> **Note on `wmfw_adsp2_sizes` vs. HALO v3**: Mainline Linux `include/linux/firmware/cirrus/wmfw.h` does **not** define a separate `struct wmfw_v3_adsp_sizes`. HALO DSP (`core = 4`, `ver = 3`) reuses the 16-byte `struct wmfw_adsp2_sizes` (`xm`, `ym`, `pm`, `zm`) via `cs_dsp_adsp2_parse_sizes()`, yielding a total header size of `12 + 16 + 12 = 40` bytes. The `v3`-specific structure in `wmfw.h` is `struct wmfw_v3_id_hdr` (20 bytes, embedded inside `struct wmfw_halo_id_hdr`, 40 bytes). Verified against real `cs35l43` and `cs40l26` v3 `.wmfw` headers (`hlen = 40`).

---

## 1. `WMFW` Firmware Container [VERIFIED: Linux `cs_dsp`]

A `WMFW` file starts with a fixed header sequence (`header` + `sizes` + `footer`), immediately followed by zero or more variable-length `region` blocks until EOF.

### 1.1 File Header (`xring_wmfw_header_t`, 12 bytes)

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `char[4]` | `magic` | ASCII `"WMFW"` (`0x57 0x4D 0x46 0x57`) |
| `0x04` | 4 | `le32` | `len` | Total header size in bytes (`36` for `ADSP1`, `40` for `ADSP2`/`HALO`) |
| `0x08` | 2 | `le16` | `rev` | API revision (e.g., `0x0300` for HALO v3) |
| `0x0A` | 1 | `u8` | `core` | Target core: `1` = `ADSP1`, `2` = `ADSP2`, `4` = `HALO` |
| `0x0B` | 1 | `u8` | `ver` | File format version: `1` or `2` (`ADSP1`/`ADSP2`), `3` (`HALO`) |

Note: Linux `cs_dsp_validate_version()` marks format `0` deprecated; `libxring_csdsp` requires `ver in {1, 2}` for `ADSP1`/`ADSP2` and `ver == 3` for `HALO`.

### 1.2 Memory Sizes Block

- **`ADSP1` (`xring_wmfw_adsp1_sizes_t`, 12 bytes at `0x0C`)**: `le32 dm`, `le32 pm`, `le32 zm`.
- **`ADSP2` / `HALO` (`xring_wmfw_adsp2_sizes_t`, 16 bytes at `0x0C`)**: `le32 xm`, `le32 ym`, `le32 pm`, `le32 zm`.

### 1.3 Header Footer (`xring_wmfw_footer_t`, 12 bytes)

Placed at offset `0x18` (`ADSP1`) or `0x1C` (`ADSP2`/`HALO`), immediately before the first region block:

| Offset (rel) | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 8 | `le64` | `timestamp` | UNIX build timestamp (`0` or `SOURCE_DATE_EPOCH` for reproducible builds) |
| `0x08` | 4 | `le32` | `checksum` | Mainline `cs_dsp.c` does not verify this field (stock files set `0`). **[INDEPENDENT]**: `libxring_csdsp` writes IEEE CRC-32 over `[0..csum_off) || [csum_off+4..eof)` when generating `.wmfw` files, and verifies it whenever `checksum != 0`. |

### 1.4 Region Block (`xring_wmfw_region_hdr_t`, 8 bytes + `len`)

Regions are walked with `pos += 8 + len` (no implicit padding rounding in `cs_dsp_load()`).

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `le32` | `offset_and_type` | Low 24 bits (`le32 & 0x00FFFFFF`): DSP word offset (`ABSOLUTE`: register offset). High 8 bits (`byte[3] == be32 & 0xFF`): region `type`. |
| `0x04` | 4 | `le32` | `len` | Payload length in bytes (4-byte aligned for all generated files and stock memory regions). |
| `0x08` | `len` | `u8[]` | `data` | Region payload. |

Standard region `type` values [VERIFIED: Linux `wmfw.h`]:

- `0x02`: `PM` (`ADSP1` / `ADSP2`)
- `0x03`: `DM` (`ADSP1`)
- `0x04`: `ZM` (`ADSP1` / `ADSP2`)
- `0x05`: `XM` (`ADSP2` / `HALO` unpacked)
- `0x06`: `YM` (`ADSP2` / `HALO` unpacked)
- `0x10`: `HALO_PM_PACKED` (5 bytes/word)
- `0x11`: `HALO_XM_PACKED` (3 bytes/word, 4B-aligned reg base)
- `0x12`: `HALO_YM_PACKED` (3 bytes/word, 4B-aligned reg base)
- `0xF0`: `ABSOLUTE` (direct register write)
- `0xF2`: `ALGORITHM_DATA` (algorithm and control descriptor table)
- `0xFC`: `METADATA`
- `0xFE`: `NAME_TEXT`
- `0xFF`: `INFO_TEXT`

### 1.5 `WMFW_ALGORITHM_DATA` (`0xF2`) [VERIFIED: Linux `cs_dsp.c`]

- **Format `v1`**: Fixed `520`-byte algorithm header (`le32 id`, `u8 name[256]`, `u8 descr[256]`, `le32 ncoeff`) followed by `ncoeff` coefficient blocks (`xring_wmfw_adsp_coeff_hdr_t` 8B + fixed `name[256]`, `descr[256]`, `le16 ctl_type`, `le16 flags`, `le32 len` = `528`B minimum; each advances by `8 + hdr.size`).
- **Format `v2` / `v3`**: Packed length-prefixed, 4-byte-aligned strings:
  - Algorithm header: `le32 id`, short string `name` (`u8 len` + bytes, rounded up to 4B including length prefix), long string `descr` (`le16 len` + bytes, rounded up to 4B including prefix), `le32 ncoeff`.
  - Each of `ncoeff` blocks: `hdr` (`le16 offset`, `le16 type`, `le32 size`), containing within `size`: short string `name` (`u8`), short string `fullname` (`u8`), long string `descr` (`le16`), `le16 ctl_type`, `le16 flags`, `le32 len`.
  - Valid `ctl_type` and required `flags` match Linux `cs_dsp_parse_coeff()`:
    - `0x0004` (`BYTES`): any flags
    - `0x1000` (`ACKED`): ignored if `SYS (0x8000)`; else requires `VOLATILE|WRITEABLE|READABLE (0x0007)`
    - `0x1001` (`HOSTEVENT`), `0x1004` (`FWEVENT`): requires `SYS|VOLATILE|WRITEABLE|READABLE (0x8007)`
    - `0x1002` (`HOST_BUFFER`): requires `SYS|VOLATILE|READABLE (0x8005)`

### 1.6 DSP Memory ID & Algorithm Header Structs [VERIFIED: Linux `wmfw.h`]

Verified via compile-time `_Static_assert` in `xring_csdsp_format.h` (all big-endian fields inside DSP RAM):
`wmfw_id_hdr` (16B), `wmfw_v3_id_hdr` (20B), `wmfw_adsp1_id_hdr` (28B), `wmfw_adsp2_id_hdr` (32B), `wmfw_halo_id_hdr` (40B), `wmfw_alg_hdr` (8B), `wmfw_adsp1_alg_hdr` (16B), `wmfw_adsp2_alg_hdr` (20B), `wmfw_halo_alg_hdr` (24B).

---

## 2. `WMDR` Coefficient / Tuning / Wavetable Container (`.bin`) [VERIFIED: Linux `cs_dsp`]

### 2.1 File Header (`xring_wmdr_hdr_t`, 16 bytes)

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | ASCII `"WMDR"` (`0x57 0x4D 0x44 0x52`) |
| `0x04` | 4 | `le32` | `len` | Header length in bytes (standard `16`) |
| `0x08` | 4 | `le32/be32` | `ver_rev` | Bytes `[0..2]` LE: 24-bit FW version `(maj<<16)\|(min<<8)\|patch`. Byte `[3]` (`be32 & 0xFF`): file format rev (`1` or `2`). |
| `0x0C` | 4 | `le32/be32` | `core_ver_id` | Bytes `[0..2]` LE: 24-bit API revision (e.g., `0x030000` for HALO, `0x000500` for ADSP2). Byte `[3]` (`be32 & 0xFF`): target core (`1`/`2`/`4`). |

### 2.2 Coefficient Item Block (`xring_wmdr_item_hdr_t`, 20 bytes + `len` + 0..3 pad)

Block walk follows `cs_dsp_load_coeff()`: `pos += (20 + len + 3) & ~3`.

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 2 | `le16` | `offset` | Byte/register offset within algorithm region (or register address for `ABSOLUTE`) |
| `0x02` | 2 | `le16` | `type` | Memory region type (`0x0003`..`0x0012`) or shifted tag (`0xF000` `ABSOLUTE`, `0xFC00` `METADATA`, `0xFE00` `NAME_TEXT`, `0xFF00` `INFO_TEXT`) |
| `0x04` | 4 | `le32` | `id` | Target algorithm ID |
| `0x08` | 4 | `le32` | `ver` | Target algorithm version shifted left by 8 (`alg_ver << 8`) |
| `0x0C` | 4 | `le32` | `sr` | Sample rate or rate bitmask |
| `0x10` | 4 | `le32` | `len` | Payload length in bytes |
| `0x14` | `len` | `u8[]` | `data` | Payload bytes (zero-padded up to 4-byte boundary in file) |

**Alignment note**: In real vendor `WMDR` files, memory blocks are always 4-byte aligned while text/metadata blocks (`0xFC00`/`0xFE00`/`0xFF00`) may record an unrounded string `len` followed by 0..3 padding bytes. `libxring_csdsp` always **emits** strictly 4-byte-aligned block lengths (NUL-padded text). `validate` defaults to strict 4-byte alignment across all blocks (use `--allow-unaligned-text` for stock compatibility); `inspect` accepts 4-byte-padded text/metadata blocks by default (use `--strict-align` to reject them). Memory/register blocks always require strict 4-byte alignment in both modes.

---

## 3. Independent Hardware Constants & Open-Firmware Payloads

### 3.1 Verified Driver Register & Algorithm ID Facts

- **`CS35L43`** (from GPL kernel header documentation reference only, no copied code):
  - `VBST_CTL_1` = `0x0003800` (low 8 bits `0xFF`, big-endian 32-bit); `2550..11000 mV`, step `100 mV`, `code = ((mv - 2550) / 100) + 1`, `0x00` = follow VP.
  - `VBST_CTL_2` = `0x0003804` (`BST_CTL_SEL` bits `[1:0]`, `BST_CTL_LIM_EN` bit `2` `0x04`, `BST_CTL_EXT_EN` bit `8` `0x100`). Any `ABSOLUTE` write disabling `BST_CTL_LIM_EN` or setting `BST_CTL_EXT_EN`/reserved bits is rejected with `-ERANGE`.
  - **`VBST <= 64%` hard cap**: `floor(0.64 * 11000) = 7040 mV` -> `code <= 0x2D` (`6950 mV`, since `0x2E = 7050 mV > 7040 mV`).
  - `CS35L43_ALG_ID_PROTECT_LITE` = `0x0005F210`; `DEFAULT_CALR` = `9790` (`7.0 Ohm * 8192 / 5.85714`).
- **`CS40L26A`**:
  - `VBST_CTL_1` = `0x0003800` (low 8 bits `0xFF`, big-endian 32-bit); `2500..11000 mV`, step `50 mV`, `code = (uv - 2500000) / 50000`, `0xAA` = `11000 mV`, `0x00` = follow VP. Note: `23%` (`2530 mV`) maps to code `0x01` (`2550 mV`, `23.18%`) to stay distinct from `0x00` follow-VP.
  - `VBST_CTL_2` = `0x0003804` (`BST_CTL_SEL` bits `[1:0]`, `BST_CTL_LIM_EN` bit `2` `0x04`). Any `ABSOLUTE` write disabling `BST_CTL_LIM_EN` or setting upper reserved bits is rejected with `-ERANGE`.
  - **`VBST <= 64%` hard cap**: `7040 mV` -> `code <= 0x5A` (`7000 mV`, since `0x5B = 7050 mV > 7040 mV`).
  - `AMP_VOL_PCM_MAX` = `0x07FF` (12-bit signed); `64%` max code = `0x051E` (`1310`).
  - `CS40L26_FW_ID` = `0x001800D4`, `CS40L26_VIBEGEN_ALGO_ID` = `0x000100BD`, `WT_TYPE_V6_PCM_F0_REDC` = `8`.

### 3.2 `INFO_TEXT` (`0xFF00`) Safety & Integrity Trailer [INDEPENDENT]

Both mainline `cs_dsp.c` and Cirrus `cl_dsp.c` safely ignore `INFO_TEXT` (`0xFF00`) without requiring algorithm-table registration. Every `WMDR` `.bin` emitted by `libxring_csdsp` includes a 4B NUL-padded ASCII trailer:

```text
XRING_CSDSP_V1;target=<cs35l43|cs40l26>;vbst_pct=<0..64>;vbst_mv=<0..7040>;vbst_reg=0x<hex>;crc32=0x<8-hex>
```

`crc32` is IEEE 802.3 CRC-32 computed over the entire `.bin` file with the 8 hex characters after `crc32=0x` substituted with `00000000`. Any single-byte flip anywhere in the file fails validation.

### 3.3 `CS35L43` Independent Tuning Payload (`"X35T"`) [INDEPENDENT]

Stored inside a `WMDR` `XM` (`0x0005`) block (algorithm ID `0x0005F210` `PROTECT_LITE` at independent logical offset `0x0000`, clearly distinct from proprietary vendor XM symbol addresses):

- **`xring_cs35l43_open_hdr_t` (64 bytes)**: magic `"X35T"`, `version=1`, `vbst_pct`, `vbst_mv`, `vbst_reg_code`, `sample_rate_hz`, `master_gain_mdb`, `calr_raw`, `calr_mohm`, `max_temp_mc`, `rms_limit_mw`, `peak_limit_mdb`, `drc_thresh_mdb`, `drc_ratio_x100`, `drc_attack_us`, `drc_release_us`, `band_count`, `flags`, `payload_crc32`.
- **`band_count` x `xring_cs35l43_open_band_t` (40 bytes each)**: `filter_type`, `freq_mhz`, `q_x1000`, `gain_mdb`, plus 5 signed 24-bit **Q2.21** fixed-point RBJ biquad coefficients (`b0, b1, b2, a1, a2`, scale `2^21 = 2,097,152`, range `[-4.0, +3.9999995]`, zero overflow for `|a1|, |b1| <= 2.0`), followed by `reserved`. Parameters are canonicalized to wire resolution prior to synthesis, and validators verify both exact `d|H(cos w)|^2/dw = 0` combined magnitude (`<= 0.0 dB`) and RBJ reconstruction parity (`<= 1 LSB`).
- Optional `--emit-vbst-reg` adds a `WMFW_ABSOLUTE` (`0xF000`) register block at `offset = 0x3800` writing the 4-byte big-endian `VBST_CTL_1` code (`<= 0x2D`), bidirectionally coupled with `flags & 1`.

### 3.4 `CS40L26A` Independent Wavetable Payload (`"X40W"`) [INDEPENDENT]

Stored inside a `WMDR` `XM` (`0x0005`) block (algorithm ID `0x000100BD` `VIBEGEN` at independent logical offset `0x0000`):

- **`xring_cs40l26_open_hdr_t` (48 bytes)**: magic `"X40W"`, `version=1`, `wt_type=8` (`WT_TYPE_V6_PCM_F0_REDC`), `sample_rate_hz`, `vbst_pct`, `vbst_mv`, `vbst_reg_code`, `max_amp_pct`, `f0_mhz`, `redc_mohm`, `wave_count`, `total_samples`, `flags`, `payload_crc32`.
- **`wave_count` x `xring_cs40l26_open_wave_desc_t` (40 bytes each)**: `wave_id`, `kind` (`click`/`double-click`/`tick`/`heavy-thud`), `amplitude_pct`, `duty_cycle_pct`, `duration_ms`, `gap_ms`, `brake_ms`, `f0_mhz`, `sample_offset`, `sample_count`, `peak_abs_q15`, `rms_pct_x100`, `dc_mean_x1000`.
- Contiguous signed `int16_t` (LE) Q1.15 samples (zero-padded to a 4-byte boundary), guaranteed zero clipping (`|s| <= floor(amplitude_pct * 32767 / 100) <= 20970`), zero endpoints (including `double-click` silent gap and inner pulse boundaries), exact timing-derived `sample_count`, and `|mean(s)| <= 0.5 LSB`.
