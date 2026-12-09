/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_preset.h - Independent XRING O1 additive ISP customization overlay
 * package ("XISO" v1), declarative .conf and strict JSON recipe parsers,
 * 8x8 Tile 64x64x64 Square 3D LUT / .cube / V1_7::SetColorCube (786,432 B
 * RGB24) exporter, and photometric parameter safety validator.
 */
#ifndef XRING_ISP_PRESET_H
#define XRING_ISP_PRESET_H

#include "xring_isp_io.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_ISP_XISO_MAGIC_0          'X'
#define XRING_ISP_XISO_MAGIC_1          'I'
#define XRING_ISP_XISO_MAGIC_2          'S'
#define XRING_ISP_XISO_MAGIC_3          'O'
#define XRING_ISP_XISO_VERSION          1u
#define XRING_ISP_XISO_HDR_SIZE         384u

#define XRING_ISP_PROFILE_ID_OPEN_MIN   0x80000000u
#define XRING_ISP_PROFILE_ID_INVALID    0xFFFFFFFFu

#define XRING_ISP_NAME_MAX              48u
#define XRING_ISP_AUTHOR_MAX            32u
#define XRING_ISP_TONE_CURVE_MIN_PTS    2u
#define XRING_ISP_TONE_CURVE_MAX_PTS    33u
#define XRING_ISP_WATERMARK_MAX_BYTES   128u

#define XRING_ISP_LUT_MIN_DIM           2u
#define XRING_ISP_LUT_MAX_DIM           65u
#define XRING_ISP_LUT_COLORCUBE_DIM     64u
#define XRING_ISP_LUT_TILE8X8_W         512u
#define XRING_ISP_LUT_TILE8X8_H         512u
#define XRING_ISP_LUT_COLORCUBE_BYTES   (64u * 64u * 64u * 3u) /* 786,432 B */
#define XRING_ISP_XISO_MAX_FILE_BYTES   (2u * 1024u * 1024u)

/* XISO header flags. */
#define XRING_ISP_XISO_FLAG_HAS_LUT         0x0001u
#define XRING_ISP_XISO_FLAG_HAS_WATERMARK   0x0002u
#define XRING_ISP_XISO_FLAG_CCM_ACTIVE      0x0004u
#define XRING_ISP_XISO_FLAG_TONE_ACTIVE     0x0008u
#define XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT 0x0010u
#define XRING_ISP_XISO_VALID_FLAGS          (XRING_ISP_XISO_FLAG_HAS_LUT | \
                                             XRING_ISP_XISO_FLAG_HAS_WATERMARK | \
                                             XRING_ISP_XISO_FLAG_CCM_ACTIVE | \
                                             XRING_ISP_XISO_FLAG_TONE_ACTIVE | \
                                             XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT)

/* Photometric safety ceilings (fail-closed, non-finite always rejected). */
#define XRING_ISP_EV_MIN                (-4.0f)
#define XRING_ISP_EV_MAX                (4.0f)
#define XRING_ISP_CONTRAST_MIN          (0.25f)
#define XRING_ISP_CONTRAST_MAX          (2.50f)
#define XRING_ISP_SATURATION_MIN        (0.0f)
#define XRING_ISP_SATURATION_MAX        (2.50f)
#define XRING_ISP_SHARPNESS_MIN         (0.0f)
#define XRING_ISP_SHARPNESS_MAX         (2.00f)
#define XRING_ISP_DENOISE_MIN           (0.0f)
#define XRING_ISP_DENOISE_MAX           (1.00f)
#define XRING_ISP_VIGNETTE_MIN          (-1.0f)
#define XRING_ISP_VIGNETTE_MAX          (1.0f)
#define XRING_ISP_WB_GAIN_MIN           (0.50f)
#define XRING_ISP_WB_GAIN_MAX           (2.50f)
#define XRING_ISP_CCM_ENTRY_MIN         (-4.0f)
#define XRING_ISP_CCM_ENTRY_MAX         (4.0f)
#define XRING_ISP_CCM_ROWSUM_MIN        (0.25)
#define XRING_ISP_CCM_ROWSUM_MAX        (2.00)
#define XRING_ISP_CCM_DET_MIN           (0.10)
#define XRING_ISP_CCM_DET_MAX           (4.00)
#define XRING_ISP_WM_OPACITY_MIN        (0.0f)
#define XRING_ISP_WM_OPACITY_MAX        (1.0f)
#define XRING_ISP_WM_SCALE_MIN          (0.50f)
#define XRING_ISP_WM_SCALE_MAX          (2.00f)

typedef enum {
    XRING_ISP_LUT_LAYOUT_NONE        = 0,
    XRING_ISP_LUT_LAYOUT_CUBE_PACKED = 1, /* R fastest: ((b*dim+g)*dim+r)*3 */
    XRING_ISP_LUT_LAYOUT_TILE_8X8_64 = 2  /* 512x512 RGB24: tile_x=b&7, tile_y=b>>3 */
} xring_isp_lut_layout_t;

typedef enum {
    XRING_ISP_LUT_FMT_NONE    = 0,
    XRING_ISP_LUT_FMT_RGB8_U8 = 1
} xring_isp_lut_fmt_t;

typedef enum {
    XRING_ISP_LUT_PRESET_NONE        = 0,
    XRING_ISP_LUT_PRESET_IDENTITY    = 1,
    XRING_ISP_LUT_PRESET_WARM_FILMIC = 2,
    XRING_ISP_LUT_PRESET_COOL_SLATE  = 3,
    XRING_ISP_LUT_PRESET_MONO_REC709 = 4
} xring_isp_lut_preset_t;

typedef enum {
    XRING_ISP_WM_POS_NONE          = 0,
    XRING_ISP_WM_POS_BOTTOM_LEFT   = 1,
    XRING_ISP_WM_POS_BOTTOM_CENTER = 2,
    XRING_ISP_WM_POS_BOTTOM_RIGHT  = 3,
    XRING_ISP_WM_POS_FRAME_BAR     = 4
} xring_isp_wm_pos_t;

/* Fixed 384-byte little-endian on-disk XISO v1 header (zero padding holes). */
typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t flags;
    uint32_t profile_id;
    uint32_t hdr_size;
    char     name[XRING_ISP_NAME_MAX];
    char     author[XRING_ISP_AUTHOR_MAX];
    uint32_t exposure_ev_f32;
    uint32_t contrast_f32;
    uint32_t saturation_f32;
    uint32_t sharpness_f32;
    uint32_t denoise_f32;
    uint32_t vignette_f32;
    uint32_t wb_gain_f32[3];
    uint32_t ccm_f32[9];
    uint32_t lut_strength_f32;
    uint32_t tone_curve_points;
    uint32_t tone_curve_f32[XRING_ISP_TONE_CURVE_MAX_PTS];
    uint16_t lut_dim;
    uint16_t lut_layout;
    uint16_t lut_sample_fmt;
    uint16_t watermark_pos;
    uint32_t lut_payload_bytes;
    uint32_t watermark_bytes;
    uint32_t watermark_opacity_f32;
    uint32_t watermark_scale_f32;
    uint32_t payload_crc32;
    uint32_t header_crc32;
    uint32_t reserved[3];
    uint8_t  package_sha256[XRING_ISP_SHA256_BYTES];
} xring_isp_xiso_hdr_t;

_Static_assert(sizeof(xring_isp_xiso_hdr_t) == XRING_ISP_XISO_HDR_SIZE,
               "xring_isp_xiso_hdr_t must be exactly 384 bytes");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, exposure_ev_f32) == 0x60u,
               "exposure_ev_f32 offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, ccm_f32) == 0x84u,
               "ccm_f32 offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, tone_curve_f32) == 0xB0u,
               "tone_curve_f32 offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, lut_dim) == 0x134u,
               "lut_dim offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, payload_crc32) == 0x14Cu,
               "payload_crc32 offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, header_crc32) == 0x150u,
               "header_crc32 offset mismatch");
_Static_assert(offsetof(xring_isp_xiso_hdr_t, package_sha256) == 0x160u,
               "package_sha256 offset mismatch");

/* In-memory overlay preset object. Always initialize with
 * xring_isp_preset_init() and release with xring_isp_preset_free(). */
typedef struct {
    uint32_t profile_id;
    uint16_t flags;
    char     name[XRING_ISP_NAME_MAX];
    char     author[XRING_ISP_AUTHOR_MAX];
    float    exposure_ev;
    float    contrast;
    float    saturation;
    float    sharpness;
    float    denoise_strength;
    float    vignette_strength;
    float    wb_gain[3];
    float    ccm[9];
    float    lut_strength;
    uint32_t tone_curve_points;
    float    tone_curve[XRING_ISP_TONE_CURVE_MAX_PTS];
    uint16_t lut_dim;
    uint16_t lut_layout;
    uint16_t lut_sample_fmt;
    uint32_t lut_bytes;
    uint8_t *lut_rgb8; /* Owned heap buffer of length lut_bytes (or NULL). */
    uint16_t watermark_pos;
    float    watermark_opacity;
    float    watermark_scale;
    uint32_t watermark_len;
    char     watermark_text[XRING_ISP_WATERMARK_MAX_BYTES + 1u];
} xring_isp_preset_t;

typedef struct {
    uint32_t line_no;
    char     message[128];
} xring_isp_diag_t;

typedef struct {
    uint32_t profile_id;
    uint16_t version;
    uint16_t flags;
    double   ccm_det;
    double   ccm_row_sum[3];
    uint16_t lut_dim;
    uint16_t lut_layout;
    uint32_t lut_bytes;
    uint32_t watermark_bytes;
    uint32_t total_bytes;
    uint32_t header_crc32;
    uint32_t payload_crc32;
    bool     header_crc_ok;
    bool     payload_crc_ok;
    bool     sha256_ok;
    uint8_t  package_sha256[XRING_ISP_SHA256_BYTES];
} xring_isp_preset_info_t;

XRING_ISP_API void xring_isp_preset_init(xring_isp_preset_t *preset);
XRING_ISP_API void xring_isp_preset_free(xring_isp_preset_t *preset);

/* Validate all numeric bounds, finiteness, CCM row sums/determinant, tone
 * curve monotonicity, watermark UTF-8 anti-injection, and LUT invariants. */
XRING_ISP_API int xring_isp_preset_validate(
    const xring_isp_preset_t *preset,
    xring_isp_preset_info_t *out_info,
    xring_isp_diag_t *out_diag);

/* Attach an analytical independent 3D LUT (zero vendor tables). */
XRING_ISP_API int xring_isp_preset_attach_analytical_lut(
    xring_isp_preset_t *preset,
    xring_isp_lut_preset_t lut_preset,
    uint16_t dim,
    xring_isp_lut_layout_t layout,
    float strength);

/* Attach a raw RGB8 LUT buffer (either CUBE_PACKED dim^3*3 or TILE_8X8_64 786,432 B). */
XRING_ISP_API int xring_isp_preset_attach_lut_rgb8(
    xring_isp_preset_t *preset,
    const uint8_t *rgb8,
    size_t len,
    uint16_t dim,
    xring_isp_lut_layout_t layout,
    float strength);

/* Parse a strict Adobe/Iridas .cube 1.0 3D LUT and attach as RGB8 (optionally
 * resampling to 64x64x64 8x8 Tile when target_layout == TILE_8X8_64). */
XRING_ISP_API int xring_isp_preset_attach_cube_text(
    xring_isp_preset_t *preset,
    const uint8_t *cube_data,
    size_t cube_len,
    xring_isp_lut_layout_t target_layout,
    float strength,
    xring_isp_diag_t *out_diag);

/* Parse declarative key=value .conf recipe or strict RFC 8259 .json recipe. */
XRING_ISP_API int xring_isp_preset_parse_conf(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_diag_t *out_diag);

XRING_ISP_API int xring_isp_preset_parse_json(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_diag_t *out_diag);

/* Encode / decode canonical integrity-checked "XISO" v1 binary package.
 * Decode verifies header_crc32, payload_crc32, AND full-package SHA-256
 * before returning success. Caller frees *out_buf with free(). */
XRING_ISP_API int xring_isp_preset_encode_xiso(
    const xring_isp_preset_t *preset,
    uint8_t **out_buf,
    size_t *out_len,
    xring_isp_preset_info_t *out_info);

XRING_ISP_API int xring_isp_preset_decode_xiso(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_preset_info_t *out_info,
    xring_isp_diag_t *out_diag);

/* Deterministic conversion between 512x512 RGB24 8x8 Tile (tile_x=b&7,
 * tile_y=b>>3, px=tile_x*64+r, py=tile_y*64+g) and packed 64x64x64 RGB24
 * ((b*64+g)*64+r)*3. Rejects any overlapping src/dst buffers (-EINVAL). */
XRING_ISP_API int xring_isp_lut_tile8x8_to_cube64(
    const uint8_t *tile512_rgb8,
    size_t tile_len,
    uint8_t *out_cube64_rgb8,
    size_t out_cap);

XRING_ISP_API int xring_isp_lut_cube64_to_tile8x8(
    const uint8_t *cube64_rgb8,
    size_t cube_len,
    uint8_t *out_tile512_rgb8,
    size_t out_cap);

/* Export a V1_7::SetColorCube compatible 786,432-byte RGB24 64x64x64
 * LUT payload in either CUBE_PACKED (direct SetColorCube(fd, 786432, true))
 * or TILE_8X8_64 (512x512 Square CLUT).
 * When bake_params is true, bakes EV (2^ev), WB gain, 3x3 CCM, contrast,
 * Rec.709 saturation, 1D tone curve, and tetrahedral 3D LUT blending.
 * When bake_params is false, exports the embedded 3D LUT (or identity if none)
 * blended by lut_strength onto the 64x64x64 lattice. */
XRING_ISP_API int xring_isp_preset_export_colorcube(
    const xring_isp_preset_t *preset,
    xring_isp_lut_layout_t out_layout,
    bool bake_params,
    uint8_t *out_rgb24,
    size_t out_cap,
    uint8_t out_sha256[XRING_ISP_SHA256_BYTES]);

/* Evaluate one normalized RGB triplet in [0.0, 1.0] through the preset. */
XRING_ISP_API int xring_isp_preset_eval_rgb_f64(
    const xring_isp_preset_t *preset,
    bool apply_params,
    const double in_rgb[3],
    double out_rgb[3]);

#ifdef __cplusplus
}
#endif

#endif /* XRING_ISP_PRESET_H */
