/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_io.h - Hardened file I/O (segmented openat(O_NOFOLLOW), FIFO and
 * symlink parent/leaf rejection, kernfs/procfs/sysfs bounded streaming read,
 * NAME_MAX-safe atomic renameat write, zero chmod/fchmod), IEEE CRC-32,
 * zero-table FIPS 180-4 SHA-256, strict ASCII/UTF-8 anti-injection checks,
 * strict numeric parsers, and pure-C11 math primitives (zero libm).
 */
#ifndef XRING_ISP_IO_H
#define XRING_ISP_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_ISP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_ISP_API __attribute__((visibility("default")))
#else
#define XRING_ISP_API
#endif
#endif

#define XRING_ISP_SHA256_BYTES 32u
#define XRING_ISP_SHA256_HEX_LEN 64u

/* Real-silicon L4 dual-path stock ISP firmware discovery locations.
 * Daily-driver coexistence rule: read-only discovery only; never mutate. */
#define XRING_ISP_STOCK_FW_PRIMARY_PATH  "/vendor/firmware/isp_firmware"
#define XRING_ISP_STOCK_FW_FALLBACK_PATH "/odm/firmware/isp_firmware"
#define XRING_ISP_STOCK_FW_EXPECTED_SIZE 3678208ULL /* 0x382000 */

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    XRING_ISP_FW_LOC_NONE           = 0,
    XRING_ISP_FW_LOC_VENDOR_PRIMARY = 1, /* /vendor/firmware/isp_firmware */
    XRING_ISP_FW_LOC_ODM_FALLBACK   = 2  /* /odm/firmware/isp_firmware */
} xring_isp_fw_loc_source_t;

typedef struct {
    xring_isp_fw_loc_source_t source;
    uint64_t                  file_size;
    int                       primary_rc;  /* 0 when selected, else negative errno */
    int                       fallback_rc; /* 0 when selected or skipped, else negative errno */
    char                      logical_path[64];
} xring_isp_fw_locate_info_t;

typedef struct {
    uint32_t state[8];
    uint64_t bit_len_lo;
    uint64_t bit_len_hi;
    uint8_t  buf[64];
    size_t   buf_len;
} xring_isp_sha256_ctx_t;

/* Bounded regular-file read refusing symlinks (leaf and any parent directory),
 * directories, FIFOs, sockets, device nodes, and files exceeding max_bytes.
 * Supports kernfs/sysfs/procfs/debugfs/tracefs streaming reads (including
 * regular virtual files whose fstat() reports st_size == 0 or PAGE_SIZE).
 * Normal disk files additionally detect concurrent shrink/growth (-EIO).
 * Empty readable files (0 actual bytes) return -EBADMSG.
 * Caller frees *out_buf with free(). */
XRING_ISP_API int xring_isp_read_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len);

/* Output path protection flags for xring_isp_write_file_safe(). */
#define XRING_ISP_WRITE_FLAG_FORCE (1u << 0)

typedef struct {
    uint32_t           flags;
    const char *const *protected_inputs;
    size_t             protected_input_count;
} xring_isp_write_opts_t;

/* Atomic file write using segmented openat(O_NOFOLLOW), short NAME_MAX-safe
 * O_CREAT|O_EXCL temporary file (mode 0644), and renameat().
 * Supports leaf filenames up to NAME_MAX (255) bytes while rejecting >255 with
 * -ENAMETOOLONG. Refuses symlink leaf/parents, directories, FIFOs, devices.
 * Never calls chmod/fchmod/fchmodat. */
XRING_ISP_API int xring_isp_write_file_atomic(
    const char *path,
    const uint8_t *data,
    size_t len);

/* Hardened output writer that refuses:
 *   - symlink leaf/parents, directories, FIFOs, and non-regular files;
 *   - colliding with any protected input path (canonical parent+base or st_dev/st_ino);
 *   - overwriting any existing regular file unless XRING_ISP_WRITE_FLAG_FORCE is set;
 *   - overwriting protected base firmware files (.wmfw, .mbn, .ta, .fw, .ko, .so, .elf,
 *     isp_firmware, npu_fw.bin, sram.bin, or existing files carrying WMFW/XRING_CONT/ELF
 *     headers) EVEN WHEN XRING_ISP_WRITE_FLAG_FORCE is set. */
XRING_ISP_API int xring_isp_write_file_safe(
    const char *path,
    const uint8_t *data,
    size_t len,
    const xring_isp_write_opts_t *opts);

/* Safe dual-path stock ISP firmware discovery:
 *   1. Primary:  <sysroot>/vendor/firmware/isp_firmware (L4 silicon path)
 *   2. Fallback: <sysroot>/odm/firmware/isp_firmware (legacy/OS4 odm.img path)
 * Strictly traverses via O_PATH (with Linux 010000000 fallback) + O_DIRECTORY
 * + O_NOFOLLOW + O_NONBLOCK and verifies S_ISREG, non-empty size, and readable
 * regular-file identity. If /vendor (or its leaf) is a symlink/FIFO/directory,
 * probing safely falls back to /odm. Dual symlinks, directories, FIFOs, empty
 * files, and sysroot ".." escape attempts are rejected fail-closed.
 * sysroot may be NULL, "", or "/" for the real filesystem root.
 * out_path may be NULL when out_cap == 0 to query out_info only. */
XRING_ISP_API int xring_isp_locate_firmware(
    const char *sysroot,
    char *out_path,
    size_t out_cap,
    xring_isp_fw_locate_info_t *out_info);

/* Atomic fd-backed dual-path stock ISP firmware discovery + bounded read:
 * locates /vendor/firmware/isp_firmware (fallback /odm/firmware/isp_firmware)
 * via O_PATH + O_NOFOLLOW + /proc/self/fd pin and reads directly from the
 * already-verified regular-file descriptor (zero locate-to-read TOCTOU
 * window). Caller frees *out_buf with free().
 * out_path may be NULL when out_cap == 0; out_info may be NULL. */
XRING_ISP_API int xring_isp_read_located_firmware(
    const char *sysroot,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len,
    char *out_path,
    size_t out_cap,
    xring_isp_fw_locate_info_t *out_info);

/* IEEE 802.3 CRC-32 (bitwise, zero lookup table, thread-safe). */
XRING_ISP_API uint32_t xring_isp_crc32_update(
    uint32_t seed,
    const uint8_t *data,
    size_t len);

XRING_ISP_API uint32_t xring_isp_crc32(
    const uint8_t *data,
    size_t len);

/* FIPS 180-4 SHA-256 (pure C11, round constants derived via exact integer
 * cube roots on first use via pthread_once; zero hardcoded hex tables). */
XRING_ISP_API void xring_isp_sha256_init(xring_isp_sha256_ctx_t *ctx);
XRING_ISP_API void xring_isp_sha256_update(
    xring_isp_sha256_ctx_t *ctx,
    const uint8_t *data,
    size_t len);
XRING_ISP_API void xring_isp_sha256_final(
    xring_isp_sha256_ctx_t *ctx,
    uint8_t out_digest[XRING_ISP_SHA256_BYTES]);
XRING_ISP_API void xring_isp_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t out_digest[XRING_ISP_SHA256_BYTES]);
XRING_ISP_API void xring_isp_sha256_to_hex(
    const uint8_t digest[XRING_ISP_SHA256_BYTES],
    char out_hex[XRING_ISP_SHA256_HEX_LEN + 1]);

/* Strict printable ASCII validation for identifiers/headers (0x20..0x7E only;
 * no tabs, newlines, or control characters). If allow_trailing_nul is true,
 * zero padding is permitted only as a contiguous suffix. */
XRING_ISP_API bool xring_isp_is_safe_ascii_field(
    const uint8_t *data,
    size_t len,
    bool allow_trailing_nul,
    bool forbid_quotes);

/* Strict RFC 3629 UTF-8 watermark text validator: rejects NUL, overlong forms,
 * UTF-16 surrogates, >U+10FFFF, C0 controls (0x00..0x1F), DEL (0x7F), C1
 * controls (U+0080..U+009F), BiDi override/isolate spoofing codepoints
 * (U+061C, U+200E..U+200F, U+202A..U+202E, U+2066..U+2069), line/paragraph
 * separators (U+2028..U+2029), and BOM (U+FEFF). */
XRING_ISP_API bool xring_isp_is_safe_utf8_text(
    const uint8_t *data,
    size_t len);

/* Strict numeric parsers (reject leading whitespace, NaN/Inf, trailing junk,
 * overflow, and out-of-range values; floating-point parsing uses a cached
 * POSIX "C" locale via strtod_l() so decimal-point handling is independent of
 * the caller's LC_NUMERIC). */
XRING_ISP_API int xring_isp_parse_u64_strict(
    const char *s,
    uint64_t min_val,
    uint64_t max_val,
    bool allow_hex,
    uint64_t *out);

XRING_ISP_API int xring_isp_parse_u32_strict(
    const char *s,
    uint32_t min_val,
    uint32_t max_val,
    bool allow_hex,
    uint32_t *out);

XRING_ISP_API int xring_isp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out);

/* Pure-C11 math primitives (zero libm dependency). */
XRING_ISP_API bool   xring_isp_isfinite_f64(double x);
XRING_ISP_API bool   xring_isp_isfinite_f32(float x);
XRING_ISP_API float  xring_isp_canon_f32(float x);
XRING_ISP_API double xring_isp_exp2_f64(double x);

/* Helper to check whether two non-empty byte buffers overlap at all (including
 * identical base addresses or partial overlap). */
XRING_ISP_API bool xring_isp_ranges_overlap(
    const void *a, size_t a_len,
    const void *b, size_t b_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_ISP_IO_H */
