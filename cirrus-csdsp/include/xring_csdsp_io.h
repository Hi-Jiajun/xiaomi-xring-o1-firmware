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

XRING_CSDSP_API int xring_csdsp_write_file_atomic(
    const char *path,
    const uint8_t *data,
    size_t len);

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
