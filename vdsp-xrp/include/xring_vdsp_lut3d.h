/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_lut3d.h - Independent 3D LUT (.cube, 512x512 8x8 Tile 64x64x64
 * Square CLUT, and XL3D integrity-checked binary container) parser, validator,
 * converter, float/Q0.16 fixed-point trilinear & tetrahedral interpolators,
 * and quantitative PSNR evaluator.
 */
#ifndef XRING_VDSP_LUT3D_H
#define XRING_VDSP_LUT3D_H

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

#define XRING_VDSP_LUT_MIN_DIM           2u
#define XRING_VDSP_LUT_MAX_DIM           65u
#define XRING_VDSP_LUT_TILE8X8_DIM       64u
#define XRING_VDSP_LUT_TILE8X8_WIDTH     512u
#define XRING_VDSP_LUT_TILE8X8_HEIGHT    512u
#define XRING_VDSP_LUT_TILE8X8_BYTES     (512u * 512u * 3u) /* 786,432 B */
#define XRING_VDSP_LUT_TITLE_MAX         64u

#define XRING_VDSP_LUT_BIN_MAGIC_0       'X'
#define XRING_VDSP_LUT_BIN_MAGIC_1       'L'
#define XRING_VDSP_LUT_BIN_MAGIC_2       '3'
#define XRING_VDSP_LUT_BIN_MAGIC_3       'D'
#define XRING_VDSP_LUT_BIN_VERSION       1u
#define XRING_VDSP_LUT_BIN_HDR_SIZE      64u
#define XRING_VDSP_LUT_BIN_FLAG_UNIT     0x00000001u /* Output RGB verified in [0.0, 1.0] */
#define XRING_VDSP_LUT_BIN_FLAG_DOM_UNIT 0x00000002u /* Input domain is [0.0, 1.0]^3 */
#define XRING_VDSP_LUT_BIN_VALID_FLAGS   (XRING_VDSP_LUT_BIN_FLAG_UNIT | \
                                          XRING_VDSP_LUT_BIN_FLAG_DOM_UNIT)

typedef enum {
    XRING_LUT_LAYOUT_CUBE_PACKED = 1, /* R fastest: ((b * dim + g) * dim + r) * 3 */
    XRING_LUT_LAYOUT_TILE_8X8_64 = 2  /* 512x512 RGB: tile_x=b&7, tile_y=b>>3 */
} xring_vdsp_lut_layout_t;

typedef enum {
    XRING_LUT_FMT_RGB8_U8  = 1,
    XRING_LUT_FMT_RGB16_U16 = 2,
    XRING_LUT_FMT_RGB32_F32 = 3
} xring_vdsp_lut_sample_fmt_t;

typedef enum {
    XRING_LUT_INTERP_TRILINEAR   = 0,
    XRING_LUT_INTERP_TETRAHEDRAL = 1
} xring_vdsp_lut_interp_t;

typedef enum {
    XRING_LUT_PRESET_IDENTITY    = 0,
    XRING_LUT_PRESET_WARM_FILMIC = 1,
    XRING_LUT_PRESET_COOL_SLATE  = 2,
    XRING_LUT_PRESET_MONO_REC709 = 3
} xring_vdsp_lut_preset_t;

/* On-disk XL3D little-endian header (64 bytes). */
typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t layout;
    uint16_t dim;
    uint16_t sample_fmt;
    uint32_t flags;
    uint32_t domain_min_f32[3];
    uint32_t domain_max_f32[3];
    uint32_t payload_bytes;
    uint32_t payload_crc32;
    uint32_t header_crc32;
    uint32_t reserved[3];
} xring_vdsp_lut_bin_hdr_t;

_Static_assert(sizeof(xring_vdsp_lut_bin_hdr_t) == XRING_VDSP_LUT_BIN_HDR_SIZE,
               "xring_vdsp_lut_bin_hdr_t must be 64 bytes");

typedef struct {
    uint32_t dim;
    float    domain_min[3];
    float    domain_max[3];
    char     title[XRING_VDSP_LUT_TITLE_MAX];
    float   *rgb; /* dim * dim * dim * 3 entries, R-fastest */
} xring_vdsp_lut3d_t;

/* Integer Q0.16 fixed-point lattice representation (zero floating-point ops
 * during evaluation, suitable for Xtensa VDSP kernels and integer pipelines). */
typedef struct {
    uint32_t  dim;
    uint16_t *rgb_q16; /* dim * dim * dim * 3 values in [0, 65535] */
} xring_vdsp_lut3d_q16_t;

typedef struct {
    uint32_t line_no;
    char     message[128];
} xring_vdsp_lut_diag_t;

typedef struct {
    uint32_t dim;
    uint32_t entries;
    uint16_t layout;
    uint16_t sample_fmt;
    float    min_val;
    float    max_val;
    uint32_t payload_crc32;
    bool     has_crc32;
    bool     unit_domain;
} xring_vdsp_lut_info_t;

typedef struct {
    uint64_t pixel_count;
    uint32_t max_abs_err;
    double   mae;
    double   mse;
    double   rmse;
    double   psnr_db;
    bool     exact_match;
} xring_vdsp_lut_metrics_t;

XRING_VDSP_API void xring_vdsp_lut3d_init(xring_vdsp_lut3d_t *lut);
XRING_VDSP_API void xring_vdsp_lut3d_free(xring_vdsp_lut3d_t *lut);
XRING_VDSP_API int  xring_vdsp_lut3d_alloc(xring_vdsp_lut3d_t *lut, uint32_t dim);

XRING_VDSP_API void xring_vdsp_lut3d_q16_init(xring_vdsp_lut3d_q16_t *q);
XRING_VDSP_API void xring_vdsp_lut3d_q16_free(xring_vdsp_lut3d_q16_t *q);
XRING_VDSP_API int  xring_vdsp_lut3d_prepare_q16(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut3d_q16_t *out_q16);

/* Validate in-memory 3D LUT invariants (dim in [2..65], finite values,
 * output range [0.0, 1.0], valid domain_min < domain_max). */
XRING_VDSP_API int xring_vdsp_lut3d_validate(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_info_t *out_info);

/* Independent analytical LUT generator (pure math, zero vendor tables). */
XRING_VDSP_API int xring_vdsp_lut3d_generate_preset(
    xring_vdsp_lut_preset_t preset,
    uint32_t dim,
    xring_vdsp_lut3d_t *out_lut);

/* Strict Adobe/Iridas .cube 1.0 parser and deterministic canonical emitter. */
XRING_VDSP_API int xring_vdsp_lut3d_parse_cube(
    const uint8_t *data,
    size_t len,
    xring_vdsp_lut3d_t *out_lut,
    xring_vdsp_lut_diag_t *out_diag);

XRING_VDSP_API int xring_vdsp_lut3d_emit_cube(
    const xring_vdsp_lut3d_t *lut,
    uint8_t **out_buf,
    size_t *out_len);

/* 8x8 Tile 64x64x64 Square RGB24 (512x512x3 = 786,432 B) interchange.
 * If lut->dim != 64 or domain is non-unit, deterministically resamples onto
 * the uniform 64x64x64 lattice using double-precision tetrahedral interp. */
XRING_VDSP_API int xring_vdsp_lut3d_to_tile8x8_rgb8(
    const xring_vdsp_lut3d_t *lut,
    uint8_t *out_rgb512,
    size_t out_cap);

XRING_VDSP_API int xring_vdsp_lut3d_from_tile8x8_rgb8(
    const uint8_t *rgb512,
    size_t len,
    xring_vdsp_lut3d_t *out_lut);

/* Resample any valid 3D LUT to target_dim in [2..65] via tetrahedral interp. */
XRING_VDSP_API int xring_vdsp_lut3d_resample(
    const xring_vdsp_lut3d_t *src,
    uint32_t target_dim,
    xring_vdsp_lut_interp_t mode,
    xring_vdsp_lut3d_t *out_dst);

/* Integrity-checked XL3D binary container encode / decode. */
XRING_VDSP_API int xring_vdsp_lut3d_encode_bin(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_layout_t layout,
    xring_vdsp_lut_sample_fmt_t sample_fmt,
    uint8_t **out_buf,
    size_t *out_len);

XRING_VDSP_API int xring_vdsp_lut3d_decode_bin(
    const uint8_t *data,
    size_t len,
    xring_vdsp_lut3d_t *out_lut,
    xring_vdsp_lut_info_t *out_info);

/* High-precision double evaluation (Trilinear / Tetrahedral). */
XRING_VDSP_API int xring_vdsp_lut3d_eval_f64(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_interp_t mode,
    const double in_rgb[3],
    double out_rgb[3]);

/* Pure-integer Q0.16 fixed-point evaluation (8-bit RGB & 16-bit RGB). */
XRING_VDSP_API int xring_vdsp_lut3d_eval_q16_u8(
    const xring_vdsp_lut3d_q16_t *q16,
    xring_vdsp_lut_interp_t mode,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b);

XRING_VDSP_API int xring_vdsp_lut3d_eval_q16_u16(
    const xring_vdsp_lut3d_q16_t *q16,
    xring_vdsp_lut_interp_t mode,
    uint16_t r,
    uint16_t g,
    uint16_t b,
    uint16_t *out_r,
    uint16_t *out_g,
    uint16_t *out_b);

/* Batch RGB8 frame application and quantitative PSNR / error comparison. */
XRING_VDSP_API int xring_vdsp_lut3d_apply_rgb8(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_interp_t mode,
    bool use_fixed_q16,
    const uint8_t *in_rgb8,
    uint8_t *out_rgb8,
    size_t pixel_count);

XRING_VDSP_API int xring_vdsp_lut3d_compare_rgb8(
    const uint8_t *ref_rgb8,
    const uint8_t *test_rgb8,
    size_t pixel_count,
    xring_vdsp_lut_metrics_t *out_metrics);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_LUT3D_H */
