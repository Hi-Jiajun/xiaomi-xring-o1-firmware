**English** | [简体中文](SECURITY.zh-CN.md)

# Security and Hardware Safety Policy

## Physical Hardware Protection Guarantees

Because this project generates configuration and waveform containers intended for smart speaker amplifiers (`CS35L43`) and linear resonant actuator (LRA) drivers (`CS40L26A`), safety bugs can risk thermal or mechanical damage to physical transducers.

The following invariants are treated as **security-critical, non-overridable fail-closed boundaries**:

1. **Boost Voltage Ceiling (`VBST <= 64%`)**:
   - Maximum permitted boost ratio is strictly **64%** of the 11.0 V nominal rail (**`7040 mV`**).
   - `CS35L43` `VBST_CTL_1` (`0x3800`): register code `0x00` (follow VP) or `0x01..0x2D` (`2550..6950 mV`, strictly `<= 7040 mV`). Any code `> 0x2D` or non-zero upper bits are rejected with `-ERANGE` / CLI exit code `2`.
   - `CS40L26A` `VBST_CTL_1` (`0x3800`): register code `0x00` (follow VP) or `0x01..0x5A` (`2550..7000 mV`, strictly `<= 7040 mV`). Any code `> 0x5A` or non-zero upper bits are rejected with `-ERANGE` / CLI exit code `2`.
   - `VBST_CTL_2` (`0x3804`): any `ABSOLUTE` register write that clears `BST_CTL_LIM_EN` (bit 2, `0x04`), sets `BST_CTL_EXT_EN` (bit 8, `0x100`) or upper reserved bits, or overlaps `0x3800`/`0x3804` unaligned is rejected with `-ERANGE`.
2. **Speaker Voice-Coil Protection (`CS35L43`)**:
   - Master gain and every per-band EQ gain must be `<= 0.0 dB` (no positive boost).
   - Combined discrete-time magnitude response across the audible spectrum is verified against `<= 0.0 dB` (+0.004 dB numerical rounding tolerance).
   - Every quantized fixed-point biquad section must satisfy the Jury stability criterion with all poles strictly inside the unit circle.
   - `calr` DC resistance must remain within `[2.0, 32.0]` Ohm (`raw [2797, 44756]`); zero is strictly rejected.
   - Continuous RMS limit `<= 2500 mW`, voice-coil temperature limit `<= 110.0 C`.
3. **LRA Coil and Mechanical Excursion Protection (`CS40L26A`)**:
   - Peak waveform amplitude `<= 64%` full scale (`|s| <= 20970` in Q1.15, `<= 0x051E` in 12-bit signed code) and `<= vbst_pct` when explicit boost is selected.
   - Average rectified/RMS duty cycle `<= 64%`.
   - Single-segment continuous drive duration `<= 250 ms`.
   - Resonant frequency `F0` strictly within `[80.0, 320.0] Hz`.
   - Synthesized waveforms are DC-balanced (`|mean| <= 0.5 LSB`) and zero-endpoint tapered.

## Parser and File I/O Security Policy

- All binary `WMFW`/`WMDR` inputs are treated as **untrusted**. Parsers enforce overflow-safe arithmetic, strict bounds checking, zero trailing bytes, non-overlapping address spans, 4-byte alignment checks, printable ASCII checks for text blocks, and IEEE CRC-32 integrity checks when present.
- Input reading uses `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK` paired with segmented parent-directory `openat(O_DIRECTORY | O_NOFOLLOW)` and `S_ISREG` verification to prevent FIFO blocking stalls and symlink traversal.
- Output writing uses segmented parent-directory `openat(O_DIRECTORY | O_NOFOLLOW)` (normalizing `ENOTDIR` on symlink components to `-ELOOP`), exclusive temp-file creation (`O_CREAT | O_EXCL | O_NOFOLLOW`), and atomic `renameat`. Runtime `chmod`/`fchmod`/`fchmodat` calls are forbidden.

## Out-of-Scope Firmware (Tier 4-5 Hard Wall)

This repository **never** attempts to tamper with, bypass, resign, decrypt, or redistribute Tier 4-5 signed or encrypted firmware (`XRING_CONT`, MiTEE `.ta`, baseband, Wi-Fi/BT, UWB, NFC, or touch controller images). Issues or pull requests involving Tier 4-5 firmware will be closed immediately.

## Reporting a Vulnerability

Please report parser memory-safety bugs, symlink/TOCTOU issues, or hardware safety guardrail bypasses privately to the repository maintainers before public disclosure, including a minimal independent reproduction config or synthetically constructed test vector (never attach proprietary vendor binaries).
