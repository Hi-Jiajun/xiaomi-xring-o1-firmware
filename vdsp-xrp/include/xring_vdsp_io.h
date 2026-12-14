/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_io.h - Hardened file I/O (O_NOFOLLOW | O_NONBLOCK bounded read,
 * segmented openat(O_NOFOLLOW) atomic renameat write, zero chmod/fchmod),
 * IEEE CRC-32, strict ASCII/numeric parsers, and pure-C11 math primitives.
 */
#ifndef XRING_VDSP_IO_H
#define XRING_VDSP_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_VDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_API __attribute__((visibility("default")))
#else
#define XRING_VDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Bounded regular-file read refusing symlinks (leaf and parent segments),
 * directories, FIFOs, sockets, device nodes, zero-byte files, and concurrent
 * file growth. Caller frees *out_buf with free(). */
XRING_VDSP_API int xring_vdsp_read_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len);

/* Output path protection flags for xring_vdsp_write_file_safe(). */
#define XRING_VDSP_WRITE_FLAG_FORCE (1u << 0)

typedef struct {
    uint32_t           flags;
    const char *const *protected_inputs;
    size_t             protected_input_count;
} xring_vdsp_write_opts_t;

/* Atomic file write using segmented openat(O_NOFOLLOW), O_CREAT|O_EXCL temp
 * file (mode 0644), and renameat(). Never invokes chmod/fchmod/fchmodat. */
XRING_VDSP_API int xring_vdsp_write_file_atomic(
    const char *path,
    const uint8_t *data,
    size_t len);

/* Hardened output writer that refuses:
 *   - symlink leaf/parents, directories, FIFOs, and non-regular files;
 *   - colliding with any protected input path (canonical parent+base or st_dev/st_ino);
 *   - overwriting any existing regular file unless XRING_VDSP_WRITE_FLAG_FORCE is set;
 *   - overwriting protected base firmware files (.wmfw, .mbn, .ta, .fw, .ko, .so, .elf,
 *     isp_firmware, npu_fw.bin, sram.bin, or existing files carrying WMFW/XRING_CONT/ELF
 *     headers) EVEN WHEN XRING_VDSP_WRITE_FLAG_FORCE is set. */
XRING_VDSP_API int xring_vdsp_write_file_safe(
    const char *path,
    const uint8_t *data,
    size_t len,
    const xring_vdsp_write_opts_t *opts);

/* IEEE 802.3 CRC-32 (bitwise, zero large lookup tables, thread-safe). */
XRING_VDSP_API uint32_t xring_vdsp_crc32_update(
    uint32_t seed,
    const uint8_t *data,
    size_t len);

XRING_VDSP_API uint32_t xring_vdsp_crc32(
    const uint8_t *data,
    size_t len);

/* Validate printable ASCII text (optional trailing NUL padding only). */
XRING_VDSP_API bool xring_vdsp_is_valid_ascii(
    const uint8_t *data,
    size_t len,
    bool allow_trailing_nul);

/* Strict locale-independent numeric parsers (reject leading spaces, NaN/Inf,
 * trailing garbage, and out-of-range values). */
XRING_VDSP_API int xring_vdsp_parse_u32_strict(
    const char *s,
    uint32_t min_val,
    uint32_t max_val,
    bool allow_hex,
    uint32_t *out);

XRING_VDSP_API int xring_vdsp_parse_u64_strict(
    const char *s,
    uint64_t min_val,
    uint64_t max_val,
    bool allow_hex,
    uint64_t *out);

XRING_VDSP_API int xring_vdsp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out);

/* Pure-C11 math primitives (zero libm dependency). */
XRING_VDSP_API bool xring_vdsp_isfinite_f64(double x);
XRING_VDSP_API bool xring_vdsp_isfinite_f32(float x);
XRING_VDSP_API double xring_vdsp_sqrt(double x);
XRING_VDSP_API double xring_vdsp_log10(double x);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_IO_H */
