**English** | [简体中文](README.zh-CN.md)

# `cirrus-csdsp`: `libxring_csdsp` and `xring-csdsp-ctl`

Independent, zero-`libm`, pure C11 library and CLI tool for Cirrus Logic `cs_dsp` (`WMFW` v1/v2/v3 and `WMDR` v1/v2) binary containers, targeting:

- **`CS35L43`** dual smart speaker amplifiers (subtractive RBJ biquad EQ, DRC/limiter, thermal & `calr` windows, hardcoded `VBST <= 64%`).
- **`CS40L26A`** linear resonant actuator (LRA) haptic driver (Hann/Gaussian resonant waveform synthesis, zero-clipping & DC-balanced Q1.15 PCM wavetables, hardcoded `VBST <= 64%`).

Dual-licensed under `Apache-2.0 OR MIT`. Strictly **zero** vendor `.wmfw`/`.bin` files or coefficient tables are stored here; `presets/` holds declarative text configurations only.

## CLI Subcommands

```sh
xring-csdsp-ctl --version | --help
xring-csdsp-ctl limits [--json]
xring-csdsp-ctl gen-cs35l43 --config <cfg.conf|cfg.json> --out <out.bin> [--emit-vbst-reg] [--json]
xring-csdsp-ctl gen-cs40l26 --config <cfg.conf|cfg.json> --out <out.bin> [--emit-vbst-reg] [--json]
xring-csdsp-ctl gen-wmfw --core <adsp1|adsp2|halo> --ver <1|2|3> --name <text> \
                         [--info <text>] [--alg-id <hex>] [--alg-name <text>] \
                         [--timestamp <u64>] [--no-crc] --out <out.wmfw> [--json]
xring-csdsp-ctl validate --in <file.wmfw|file.bin> [--target <auto|cs35l43|cs40l26>] \
                         [--allow-unaligned-text] [--require-open-meta] [--json]
xring-csdsp-ctl inspect --in <file.wmfw|file.bin> [--target <auto|cs35l43|cs40l26>] \
                        [--strict-align] [--json]
```

## Exit Codes

- `0`: Success.
- `2`: Invalid CLI usage, malformed config, container format violation, tampering / CRC-32 mismatch, or physical safety guardrail violation (e.g., `VBST > 64%`, `gain > 0.0 dB`, invalid `calr` or `f0`). Always prints a diagnostic to `stderr`.
- `1`: Filesystem, memory, or I/O security error (e.g., missing file, FIFO/non-regular file rejected without blocking, symlink rejected with `ELOOP`).

## Hardcoded Transducer Safety Limits

- **`VBST`**: `<= 64%` (`<= 7040 mV` of 11.0 V rail); `CS35L43` reg `<= 0x2D` (`6950 mV`), `CS40L26A` reg `<= 0x5A` (`7000 mV`).
- **`CS35L43`**: master gain `<= 0.0 dB`, per-band EQ gain `<= 0.0 dB`, combined magnitude `<= 0.0 dB`, quantized Q2.21 Jury stability required, `calr` in `[2000, 32000] mOhm` (`[2797, 44756]` raw), coil temp `<= 110 C`, RMS limit `<= 2500 mW`.
- **`CS40L26A`**: amplitude `<= 64%` (`<= 20970` Q1.15, `<= 0x051E` 12-bit), duty cycle `<= 64%`, single-segment duration in `[1, 250] ms`, `F0` in `[80, 320] Hz`, `ReDC` in `[3000, 32000] mOhm`, `|DC mean| <= 0.5 LSB`.

## Presets (`presets/`)

- `cs35l43_safe_flat.conf`: Neutral reference response with subsonic excursion HPF (95 Hz) and HF roll-off LPF (18.5 kHz).
- `cs35l43_safe_voice.conf`: Subtractive speech-clarity contour (zero positive EQ boost).
- `cs40l26a_safe_ui_clicks.conf`: Synthesized `click`, `double-click`, `tick`, and `heavy-thud` LRA waveforms centered at 130 Hz.
