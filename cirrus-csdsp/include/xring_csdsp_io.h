/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_io.h - Hardened file I/O (non-blocking O_NOFOLLOW bounded read,
 * segmented openat(O_NOFOLLOW) atomic renameat write, zero chmod/fchmod) and
 * strict text/numeric parsers.
 */
#ifndef XRING_CSDSP_IO_H
#define XRING_CSDSP_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_CSDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_CSDSP_API __attribute__((visibility("default")))
#else
#define XRING_CSDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

XRING_CSDSP_API int xring_csdsp_read_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len);

/* Output path protection flags for xring_csdsp_write_file_safe(). */
#define XRING_CSDSP_WRITE_FLAG_FORCE          (1u << 0)
#define XRING_CSDSP_WRITE_FLAG_ALLOW_NEW_WMFW (1u << 1)

typedef struct {
    uint32_t           flags;
    const char *const *protected_inputs;
    size_t             protected_input_count;
} xring_csdsp_write_opts_t;

XRING_CSDSP_API int xring_csdsp_write_file_atomic(
    const char *path,
    const uint8_t *data,
    size_t len);

/* Hardened output writer that refuses:
 *   - symlink leaf/parents, directories, FIFOs, and non-regular files;
 *   - colliding with any protected input path (canonical parent+base or st_dev/st_ino);
 *   - overwriting any existing regular file unless XRING_CSDSP_WRITE_FLAG_FORCE is set;
 *   - overwriting protected base firmware files (.wmfw, .mbn, .ta, .fw, .ko, .so, .elf,
 *     isp_firmware, npu_fw.bin, sram.bin, or existing files carrying WMFW/XRING_CONT/ELF
 *     headers) EVEN WHEN XRING_CSDSP_WRITE_FLAG_FORCE is set.
 * When XRING_CSDSP_WRITE_FLAG_ALLOW_NEW_WMFW is set (e.g. gen-wmfw), creating a brand-new
 * .wmfw file is permitted atomically via RENAME_NOREPLACE while existing .wmfw files stay
 * strictly protected against overwrite. */
XRING_CSDSP_API int xring_csdsp_write_file_safe(
    const char *path,
    const uint8_t *data,
    size_t len,
    const xring_csdsp_write_opts_t *opts);

XRING_CSDSP_API bool xring_csdsp_is_valid_ascii_text(
    const uint8_t *data,
    size_t len,
    bool allow_trailing_nul);

XRING_CSDSP_API int xring_csdsp_parse_u32_strict(
    const char *s,
    uint32_t min_val,
    uint32_t max_val,
    bool allow_hex,
    uint32_t *out);

XRING_CSDSP_API int xring_csdsp_parse_i32_strict(
    const char *s,
    int32_t min_val,
    int32_t max_val,
    int32_t *out);

XRING_CSDSP_API int xring_csdsp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_IO_H */
