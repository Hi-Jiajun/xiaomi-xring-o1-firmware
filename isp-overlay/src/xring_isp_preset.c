/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_preset.c - Independent XRING O1 additive ISP customization overlay
 * package ("XISO" v1), declarative .conf and strict RFC 8259 .json recipe
 * parsers, Adobe .cube 1.0 importer, ICC 6-tetrahedron 3D LUT interpolator,
 * and V1_7::SetColorCube (786,432 B RGB24) exporter.
 */
#include "xring_isp_ovl.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline uint16_t rd_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void wr_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void wr_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint32_t f32_to_canon_bits(float v)
{
    float c = xring_isp_canon_f32(v);
    uint32_t bits = 0u;
    memcpy(&bits, &c, sizeof(bits));
    return bits;
}

static inline bool bits_to_f32_strict(uint32_t bits, float *out)
{
    float v = 0.0f;
    if (bits == 0x80000000u)
        return false; /* Reject non-canonical -0.0f on wire */
    if (((bits >> 23) & 0xFFu) == 0xFFu)
        return false; /* Reject NaN / +/-Inf */
    memcpy(&v, &bits, sizeof(v));
    *out = v;
    return true;
}

static inline double clamp01_f64(double x)
{
    if (!(x > 0.0))
        return 0.0;
    if (x >= 1.0)
        return 1.0;
    return x;
}

static inline uint8_t f64_to_u8(double x)
{
    double c = clamp01_f64(x) * 255.0 + 0.5;
    if (c >= 255.0)
        return 255u;
    return (uint8_t)c;
}

static void set_diag(xring_isp_diag_t *diag, uint32_t line, const char *msg)
{
    if (!diag)
        return;
    diag->line_no = line;
    (void)snprintf(diag->message, sizeof(diag->message), "%s", msg ? msg : "");
}

static bool ccm_is_identity(const float m[9])
{
    static const float kId[9] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f
    };
    unsigned i;
    for (i = 0u; i < 9u; ++i) {
        if (m[i] != kId[i])
            return false;
    }
    return true;
}

static double ccm_det_f64(const float m[9])
{
    double a00 = m[0], a01 = m[1], a02 = m[2];
    double a10 = m[3], a11 = m[4], a12 = m[5];
    double a20 = m[6], a21 = m[7], a22 = m[8];
    return a00 * (a11 * a22 - a12 * a21) -
           a01 * (a10 * a22 - a12 * a20) +
           a02 * (a10 * a21 - a11 * a20);
}

static bool ct_memeq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < n; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static bool check_f32_range(float v, float lo, float hi)
{
    if (!xring_isp_isfinite_f32(v))
        return false;
    return (v >= lo && v <= hi);
}

static bool check_fixed_str(const char *s, size_t cap, bool require_nonempty)
{
    if (s[cap - 1u] != '\0')
        return false;
    if (require_nonempty && s[0] == '\0')
        return false;
    return xring_isp_is_safe_ascii_field((const uint8_t *)s, cap, true, true);
}

static void copy_fixed_str(char *dst, size_t cap, const char *src, size_t slen)
{
    memset(dst, 0, cap);
    if (slen >= cap)
        slen = cap - 1u;
    if (slen > 0u)
        memcpy(dst, src, slen);
}

XRING_ISP_API void xring_isp_preset_init(xring_isp_preset_t *preset)
{
    if (!preset)
        return;
    memset(preset, 0, sizeof(*preset));
    preset->profile_id = XRING_ISP_PROFILE_ID_OPEN_MIN;
    copy_fixed_str(preset->name, sizeof(preset->name), "open_default", 12u);
    copy_fixed_str(preset->author, sizeof(preset->author), "xring-o1-open-firmware", 22u);
    preset->exposure_ev = 0.0f;
    preset->contrast = 1.0f;
    preset->saturation = 1.0f;
    preset->sharpness = 0.0f;
    preset->denoise_strength = 0.0f;
    preset->vignette_strength = 0.0f;
    preset->wb_gain[0] = 1.0f;
    preset->wb_gain[1] = 1.0f;
    preset->wb_gain[2] = 1.0f;
    preset->ccm[0] = 1.0f;
    preset->ccm[4] = 1.0f;
    preset->ccm[8] = 1.0f;
    preset->lut_strength = 0.0f;
    preset->watermark_scale = 1.0f;
}

XRING_ISP_API void xring_isp_preset_free(xring_isp_preset_t *preset)
{
    if (!preset)
        return;
    free(preset->lut_rgb8);
    preset->lut_rgb8 = NULL;
    xring_isp_preset_init(preset);
}

static void move_preset_into(xring_isp_preset_t *dst, xring_isp_preset_t *src)
{
    if (dst == src)
        return;
    free(dst->lut_rgb8);
    *dst = *src;
    src->lut_rgb8 = NULL;
    src->lut_bytes = 0u;
}

XRING_ISP_API int xring_isp_preset_validate(
    const xring_isp_preset_t *preset,
    xring_isp_preset_info_t *out_info,
    xring_isp_diag_t *out_diag)
{
    xring_isp_preset_info_t info;
    unsigned i;
    double det;
    uint64_t total_sz;
    bool has_lut, has_wm, tone_active, ccm_active;

    memset(&info, 0, sizeof(info));
    if (out_info)
        *out_info = info;
    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));

    if (!preset) {
        set_diag(out_diag, 0u, "preset pointer is NULL");
        return -EINVAL;
    }

    if (preset->profile_id < XRING_ISP_PROFILE_ID_OPEN_MIN ||
        preset->profile_id == XRING_ISP_PROFILE_ID_INVALID) {
        set_diag(out_diag, 0u, "profile_id must be in [0x80000000, 0xFFFFFFFE]");
        return -ERANGE;
    }
    if ((preset->flags & ~XRING_ISP_XISO_VALID_FLAGS) != 0u) {
        set_diag(out_diag, 0u, "unknown XISO header flags bit set");
        return -EINVAL;
    }
    if (!check_fixed_str(preset->name, sizeof(preset->name), true)) {
        set_diag(out_diag, 0u, "invalid name (must be non-empty safe ASCII, NUL-padded)");
        return -EBADMSG;
    }
    if (!check_fixed_str(preset->author, sizeof(preset->author), false)) {
        set_diag(out_diag, 0u, "invalid author (must be safe ASCII, NUL-padded)");
        return -EBADMSG;
    }

    if (!check_f32_range(preset->exposure_ev, XRING_ISP_EV_MIN, XRING_ISP_EV_MAX)) {
        set_diag(out_diag, 0u, "exposure_ev out of [-4.0, +4.0] or non-finite");
        return -ERANGE;
    }
    if (!check_f32_range(preset->contrast, XRING_ISP_CONTRAST_MIN, XRING_ISP_CONTRAST_MAX)) {
        set_diag(out_diag, 0u, "contrast out of [0.25, 2.50] or non-finite");
        return -ERANGE;
    }
    if (!check_f32_range(preset->saturation, XRING_ISP_SATURATION_MIN, XRING_ISP_SATURATION_MAX)) {
        set_diag(out_diag, 0u, "saturation out of [0.0, 2.50] or non-finite");
        return -ERANGE;
    }
    if (!check_f32_range(preset->sharpness, XRING_ISP_SHARPNESS_MIN, XRING_ISP_SHARPNESS_MAX)) {
        set_diag(out_diag, 0u, "sharpness out of [0.0, 2.00] or non-finite");
        return -ERANGE;
    }
    if (!check_f32_range(preset->denoise_strength, XRING_ISP_DENOISE_MIN, XRING_ISP_DENOISE_MAX)) {
        set_diag(out_diag, 0u, "denoise_strength out of [0.0, 1.00] or non-finite");
        return -ERANGE;
    }
    if (!check_f32_range(preset->vignette_strength, XRING_ISP_VIGNETTE_MIN, XRING_ISP_VIGNETTE_MAX)) {
        set_diag(out_diag, 0u, "vignette_strength out of [-1.0, +1.0] or non-finite");
        return -ERANGE;
    }
    for (i = 0u; i < 3u; ++i) {
        if (!check_f32_range(preset->wb_gain[i], XRING_ISP_WB_GAIN_MIN, XRING_ISP_WB_GAIN_MAX)) {
            set_diag(out_diag, 0u, "wb_gain component out of [0.50, 2.50] or non-finite");
            return -ERANGE;
        }
    }

    for (i = 0u; i < 9u; ++i) {
        if (!check_f32_range(preset->ccm[i], XRING_ISP_CCM_ENTRY_MIN, XRING_ISP_CCM_ENTRY_MAX)) {
            set_diag(out_diag, 0u, "ccm entry out of [-4.0, +4.0] or non-finite");
            return -ERANGE;
        }
    }
    for (i = 0u; i < 3u; ++i) {
        double rs = (double)preset->ccm[i * 3u] +
                    (double)preset->ccm[i * 3u + 1u] +
                    (double)preset->ccm[i * 3u + 2u];
        info.ccm_row_sum[i] = rs;
        if (!xring_isp_isfinite_f64(rs) ||
            rs < XRING_ISP_CCM_ROWSUM_MIN ||
            rs > XRING_ISP_CCM_ROWSUM_MAX) {
            set_diag(out_diag, 0u, "ccm row sum outside safe [0.25, 2.00] luminance bound");
            return -ERANGE;
        }
    }
    det = ccm_det_f64(preset->ccm);
    info.ccm_det = det;
    if (!xring_isp_isfinite_f64(det) ||
        det < XRING_ISP_CCM_DET_MIN ||
        det > XRING_ISP_CCM_DET_MAX) {
        set_diag(out_diag, 0u, "ccm determinant outside safe [0.10, 4.00] gamut bound");
        return -ERANGE;
    }

    ccm_active = (preset->flags & XRING_ISP_XISO_FLAG_CCM_ACTIVE) != 0u;
    if (!ccm_is_identity(preset->ccm) && !ccm_active) {
        set_diag(out_diag, 0u, "non-identity CCM requires CCM_ACTIVE flag");
        return -EBADMSG;
    }

    tone_active = (preset->flags & XRING_ISP_XISO_FLAG_TONE_ACTIVE) != 0u;
    if (preset->tone_curve_points == 0u) {
        if (tone_active) {
            set_diag(out_diag, 0u, "TONE_ACTIVE flag set with tone_curve_points == 0");
            return -EBADMSG;
        }
        for (i = 0u; i < XRING_ISP_TONE_CURVE_MAX_PTS; ++i) {
            if (!xring_isp_isfinite_f32(preset->tone_curve[i]) ||
                preset->tone_curve[i] != 0.0f) {
                set_diag(out_diag, 0u, "inactive tone_curve slot must be 0.0");
                return -EBADMSG;
            }
        }
    } else {
        if (!tone_active) {
            set_diag(out_diag, 0u, "tone_curve_points > 0 requires TONE_ACTIVE flag");
            return -EBADMSG;
        }
        if (preset->tone_curve_points < XRING_ISP_TONE_CURVE_MIN_PTS ||
            preset->tone_curve_points > XRING_ISP_TONE_CURVE_MAX_PTS) {
            set_diag(out_diag, 0u, "tone_curve_points must be 0 or in [2..33]");
            return -ERANGE;
        }
        for (i = 0u; i < preset->tone_curve_points; ++i) {
            if (!check_f32_range(preset->tone_curve[i], 0.0f, 1.0f)) {
                set_diag(out_diag, 0u, "tone_curve value out of [0.0, 1.0] or non-finite");
                return -ERANGE;
            }
            if (i > 0u && preset->tone_curve[i] < preset->tone_curve[i - 1u]) {
                set_diag(out_diag, 0u, "tone_curve must be monotonically non-decreasing");
                return -ERANGE;
            }
        }
        for (i = preset->tone_curve_points; i < XRING_ISP_TONE_CURVE_MAX_PTS; ++i) {
            if (!xring_isp_isfinite_f32(preset->tone_curve[i]) ||
                preset->tone_curve[i] != 0.0f) {
                set_diag(out_diag, 0u, "trailing unused tone_curve slot must be 0.0");
                return -EBADMSG;
            }
        }
    }

    has_lut = (preset->flags & XRING_ISP_XISO_FLAG_HAS_LUT) != 0u;
    if (!has_lut) {
        if (preset->lut_dim != 0u || preset->lut_layout != XRING_ISP_LUT_LAYOUT_NONE ||
            preset->lut_sample_fmt != XRING_ISP_LUT_FMT_NONE ||
            preset->lut_bytes != 0u || preset->lut_rgb8 != NULL ||
            !xring_isp_isfinite_f32(preset->lut_strength) || preset->lut_strength != 0.0f) {
            set_diag(out_diag, 0u, "LUT fields must be zero when HAS_LUT flag is clear");
            return -EBADMSG;
        }
    } else {
        uint64_t expected;
        if (!check_f32_range(preset->lut_strength, 0.0f, 1.0f)) {
            set_diag(out_diag, 0u, "lut_strength out of [0.0, 1.0] or non-finite");
            return -ERANGE;
        }
        if (preset->lut_sample_fmt != XRING_ISP_LUT_FMT_RGB8_U8) {
            set_diag(out_diag, 0u, "unsupported LUT sample format (expected RGB8_U8)");
            return -ENOTSUP;
        }
        if (preset->lut_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
            if (preset->lut_dim != XRING_ISP_LUT_COLORCUBE_DIM) {
                set_diag(out_diag, 0u, "TILE_8X8_64 layout requires lut_dim == 64");
                return -EINVAL;
            }
        } else if (preset->lut_layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED) {
            if (preset->lut_dim < XRING_ISP_LUT_MIN_DIM ||
                preset->lut_dim > XRING_ISP_LUT_MAX_DIM) {
                set_diag(out_diag, 0u, "CUBE_PACKED lut_dim must be in [2..65]");
                return -ERANGE;
            }
        } else {
            set_diag(out_diag, 0u, "invalid lut_layout");
            return -ENOTSUP;
        }
        expected = (uint64_t)preset->lut_dim * (uint64_t)preset->lut_dim *
                   (uint64_t)preset->lut_dim * 3ULL;
        if ((uint64_t)preset->lut_bytes != expected || !preset->lut_rgb8) {
            set_diag(out_diag, 0u, "LUT buffer NULL or byte length mismatch");
            return -EBADMSG;
        }
    }

    has_wm = (preset->flags & XRING_ISP_XISO_FLAG_HAS_WATERMARK) != 0u;
    if (!has_wm) {
        if (preset->watermark_pos != XRING_ISP_WM_POS_NONE ||
            preset->watermark_len != 0u ||
            !xring_isp_isfinite_f32(preset->watermark_opacity) ||
            preset->watermark_opacity != 0.0f ||
            !check_f32_range(preset->watermark_scale, XRING_ISP_WM_SCALE_MIN, XRING_ISP_WM_SCALE_MAX) ||
            preset->watermark_text[0] != '\0') {
            set_diag(out_diag, 0u, "watermark fields invalid when HAS_WATERMARK flag is clear");
            return -EBADMSG;
        }
    } else {
        if (preset->watermark_pos < XRING_ISP_WM_POS_BOTTOM_LEFT ||
            preset->watermark_pos > XRING_ISP_WM_POS_FRAME_BAR) {
            set_diag(out_diag, 0u, "invalid watermark position");
            return -EINVAL;
        }
        if (preset->watermark_len == 0u ||
            preset->watermark_len > XRING_ISP_WATERMARK_MAX_BYTES) {
            set_diag(out_diag, 0u, "watermark_len must be in [1..128]");
            return -ERANGE;
        }
        if (!check_f32_range(preset->watermark_opacity, XRING_ISP_WM_OPACITY_MIN, XRING_ISP_WM_OPACITY_MAX)) {
            set_diag(out_diag, 0u, "watermark_opacity out of [0.0, 1.0] or non-finite");
            return -ERANGE;
        }
        if (!check_f32_range(preset->watermark_scale, XRING_ISP_WM_SCALE_MIN, XRING_ISP_WM_SCALE_MAX)) {
            set_diag(out_diag, 0u, "watermark_scale out of [0.5, 2.0] or non-finite");
            return -ERANGE;
        }
        if (preset->watermark_text[preset->watermark_len] != '\0') {
            set_diag(out_diag, 0u, "watermark_text missing NUL terminator at watermark_len");
            return -EBADMSG;
        }
        if (!xring_isp_is_safe_utf8_text((const uint8_t *)preset->watermark_text,
                                         (size_t)preset->watermark_len)) {
            set_diag(out_diag, 0u, "watermark_text failed strict UTF-8 / control / BiDi safety check");
            return -EBADMSG;
        }
    }

    total_sz = (uint64_t)XRING_ISP_XISO_HDR_SIZE +
               (uint64_t)preset->lut_bytes +
               (uint64_t)preset->watermark_len;
    if (total_sz > (uint64_t)XRING_ISP_XISO_MAX_FILE_BYTES) {
        set_diag(out_diag, 0u, "total XISO package exceeds 2 MiB ceiling");
        return -EFBIG;
    }

    info.profile_id = preset->profile_id;
    info.version = XRING_ISP_XISO_VERSION;
    info.flags = preset->flags;
    info.lut_dim = preset->lut_dim;
    info.lut_layout = preset->lut_layout;
    info.lut_bytes = preset->lut_bytes;
    info.watermark_bytes = preset->watermark_len;
    info.total_bytes = (uint32_t)total_sz;

    if (out_info)
        *out_info = info;
    return 0;
}

/* ---------------- ICC 6-Tetrahedron 3D LUT Interpolation ---------------- */

static void fetch_lut_node_rgb8(
    const uint8_t *buf,
    uint32_t dim,
    uint16_t layout,
    uint32_t r,
    uint32_t g,
    uint32_t b,
    double out[3])
{
    size_t off;
    if (layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
        uint32_t tx = b & 7u;
        uint32_t ty = b >> 3;
        uint32_t px = tx * 64u + r;
        uint32_t py = ty * 64u + g;
        off = ((size_t)py * 512u + (size_t)px) * 3u;
    } else {
        off = (((size_t)b * (size_t)dim + (size_t)g) * (size_t)dim + (size_t)r) * 3u;
    }
    out[0] = (double)buf[off + 0u] / 255.0;
    out[1] = (double)buf[off + 1u] / 255.0;
    out[2] = (double)buf[off + 2u] / 255.0;
}

static void fetch_lut_node_f32(
    const float *buf,
    uint32_t dim,
    uint32_t r,
    uint32_t g,
    uint32_t b,
    double out[3])
{
    size_t off = (((size_t)b * (size_t)dim + (size_t)g) * (size_t)dim + (size_t)r) * 3u;
    out[0] = (double)buf[off + 0u];
    out[1] = (double)buf[off + 1u];
    out[2] = (double)buf[off + 2u];
}

static void tetra_blend_corners(
    const double c000[3], const double c100[3], const double c010[3], const double c110[3],
    const double c001[3], const double c101[3], const double c011[3], const double c111[3],
    double dr, double dg, double db,
    double out[3])
{
    unsigned ch;
    for (ch = 0u; ch < 3u; ++ch) {
        double v;
        if (dg >= dr) {
            if (dr >= db) {
                v = (1.0 - dg) * c000[ch] + (dg - dr) * c010[ch] +
                    (dr - db) * c110[ch] + db * c111[ch];
            } else if (dg >= db) {
                v = (1.0 - dg) * c000[ch] + (dg - db) * c010[ch] +
                    (db - dr) * c011[ch] + dr * c111[ch];
            } else {
                v = (1.0 - db) * c000[ch] + (db - dg) * c001[ch] +
                    (dg - dr) * c011[ch] + dr * c111[ch];
            }
        } else {
            if (db >= dr) {
                v = (1.0 - db) * c000[ch] + (db - dr) * c001[ch] +
                    (dr - dg) * c101[ch] + dg * c111[ch];
            } else if (db >= dg) {
                v = (1.0 - dr) * c000[ch] + (dr - db) * c100[ch] +
                    (db - dg) * c101[ch] + dg * c111[ch];
            } else {
                v = (1.0 - dr) * c000[ch] + (dr - dg) * c100[ch] +
                    (dg - db) * c110[ch] + db * c111[ch];
            }
        }
        out[ch] = clamp01_f64(v);
    }
}

static void eval_tetra_rgb8(
    const uint8_t *buf, uint32_t dim, uint16_t layout,
    const double in_rgb[3], double out_rgb[3])
{
    double scale = (double)(dim - 1u);
    double sr = clamp01_f64(in_rgb[0]) * scale;
    double sg = clamp01_f64(in_rgb[1]) * scale;
    double sb = clamp01_f64(in_rgb[2]) * scale;
    uint32_t r0 = (sr >= scale) ? (dim - 1u) : (uint32_t)sr;
    uint32_t g0 = (sg >= scale) ? (dim - 1u) : (uint32_t)sg;
    uint32_t b0 = (sb >= scale) ? (dim - 1u) : (uint32_t)sb;
    uint32_t r1 = (r0 + 1u < dim) ? (r0 + 1u) : r0;
    uint32_t g1 = (g0 + 1u < dim) ? (g0 + 1u) : g0;
    uint32_t b1 = (b0 + 1u < dim) ? (b0 + 1u) : b0;
    double c000[3], c100[3], c010[3], c110[3], c001[3], c101[3], c011[3], c111[3];

    fetch_lut_node_rgb8(buf, dim, layout, r0, g0, b0, c000);
    fetch_lut_node_rgb8(buf, dim, layout, r1, g0, b0, c100);
    fetch_lut_node_rgb8(buf, dim, layout, r0, g1, b0, c010);
    fetch_lut_node_rgb8(buf, dim, layout, r1, g1, b0, c110);
    fetch_lut_node_rgb8(buf, dim, layout, r0, g0, b1, c001);
    fetch_lut_node_rgb8(buf, dim, layout, r1, g0, b1, c101);
    fetch_lut_node_rgb8(buf, dim, layout, r0, g1, b1, c011);
    fetch_lut_node_rgb8(buf, dim, layout, r1, g1, b1, c111);

    tetra_blend_corners(c000, c100, c010, c110, c001, c101, c011, c111,
                        sr - (double)r0, sg - (double)g0, sb - (double)b0, out_rgb);
}

static void eval_tetra_f32_domain(
    const float *buf, uint32_t dim,
    const double dom_min[3], const double dom_max[3],
    const double in_rgb[3], double out_rgb[3])
{
    double u[3];
    unsigned ch;
    for (ch = 0u; ch < 3u; ++ch) {
        double span = dom_max[ch] - dom_min[ch];
        u[ch] = clamp01_f64((in_rgb[ch] - dom_min[ch]) / span);
    }
    double scale = (double)(dim - 1u);
    double sr = u[0] * scale;
    double sg = u[1] * scale;
    double sb = u[2] * scale;
    uint32_t r0 = (sr >= scale) ? (dim - 1u) : (uint32_t)sr;
    uint32_t g0 = (sg >= scale) ? (dim - 1u) : (uint32_t)sg;
    uint32_t b0 = (sb >= scale) ? (dim - 1u) : (uint32_t)sb;
    uint32_t r1 = (r0 + 1u < dim) ? (r0 + 1u) : r0;
    uint32_t g1 = (g0 + 1u < dim) ? (g0 + 1u) : g0;
    uint32_t b1 = (b0 + 1u < dim) ? (b0 + 1u) : b0;
    double c000[3], c100[3], c010[3], c110[3], c001[3], c101[3], c011[3], c111[3];

    fetch_lut_node_f32(buf, dim, r0, g0, b0, c000);
    fetch_lut_node_f32(buf, dim, r1, g0, b0, c100);
    fetch_lut_node_f32(buf, dim, r0, g1, b0, c010);
    fetch_lut_node_f32(buf, dim, r1, g1, b0, c110);
    fetch_lut_node_f32(buf, dim, r0, g0, b1, c001);
    fetch_lut_node_f32(buf, dim, r1, g0, b1, c101);
    fetch_lut_node_f32(buf, dim, r0, g1, b1, c011);
    fetch_lut_node_f32(buf, dim, r1, g1, b1, c111);

    tetra_blend_corners(c000, c100, c010, c110, c001, c101, c011, c111,
                        sr - (double)r0, sg - (double)g0, sb - (double)b0, out_rgb);
}

static double eval_tone_curve(const float *pts, uint32_t n, double x)
{
    double cx = clamp01_f64(x);
    double s;
    uint32_t i0, i1;
    double t;

    if (n < 2u)
        return cx;
    s = cx * (double)(n - 1u);
    i0 = (s >= (double)(n - 1u)) ? (n - 1u) : (uint32_t)s;
    i1 = (i0 + 1u < n) ? (i0 + 1u) : i0;
    t = s - (double)i0;
    return clamp01_f64((double)pts[i0] * (1.0 - t) + (double)pts[i1] * t);
}

static void eval_preset_unchecked(
    const xring_isp_preset_t *p,
    bool apply_params,
    const double in_rgb[3],
    double out_rgb[3])
{
    double r = clamp01_f64(in_rgb[0]);
    double g = clamp01_f64(in_rgb[1]);
    double b = clamp01_f64(in_rgb[2]);

    if (apply_params) {
        double ev_gain = (p->exposure_ev == 0.0f)
            ? 1.0
            : xring_isp_exp2_f64((double)p->exposure_ev);
        double rr = r * ev_gain * (double)p->wb_gain[0];
        double gg = g * ev_gain * (double)p->wb_gain[1];
        double bb = b * ev_gain * (double)p->wb_gain[2];

        if ((p->flags & XRING_ISP_XISO_FLAG_CCM_ACTIVE) != 0u) {
            double mr = (double)p->ccm[0] * rr + (double)p->ccm[1] * gg + (double)p->ccm[2] * bb;
            double mg = (double)p->ccm[3] * rr + (double)p->ccm[4] * gg + (double)p->ccm[5] * bb;
            double mb = (double)p->ccm[6] * rr + (double)p->ccm[7] * gg + (double)p->ccm[8] * bb;
            rr = mr;
            gg = mg;
            bb = mb;
        }

        rr = clamp01_f64(rr);
        gg = clamp01_f64(gg);
        bb = clamp01_f64(bb);

        if (p->contrast != 1.0f) {
            double c = (double)p->contrast;
            rr = clamp01_f64((rr - 0.5) * c + 0.5);
            gg = clamp01_f64((gg - 0.5) * c + 0.5);
            bb = clamp01_f64((bb - 0.5) * c + 0.5);
        }

        if (p->saturation != 1.0f) {
            double s = (double)p->saturation;
            double y = 0.2126 * rr + 0.7152 * gg + 0.0722 * bb;
            rr = clamp01_f64(y + (rr - y) * s);
            gg = clamp01_f64(y + (gg - y) * s);
            bb = clamp01_f64(y + (bb - y) * s);
        }

        if ((p->flags & XRING_ISP_XISO_FLAG_TONE_ACTIVE) != 0u &&
            p->tone_curve_points >= 2u) {
            rr = eval_tone_curve(p->tone_curve, p->tone_curve_points, rr);
            gg = eval_tone_curve(p->tone_curve, p->tone_curve_points, gg);
            bb = eval_tone_curve(p->tone_curve, p->tone_curve_points, bb);
        }
        r = rr;
        g = gg;
        b = bb;
    }

    if ((p->flags & XRING_ISP_XISO_FLAG_HAS_LUT) != 0u &&
        p->lut_rgb8 != NULL && p->lut_strength > 0.0f) {
        double cur[3] = { r, g, b };
        double lout[3] = { r, g, b };
        double a = (double)p->lut_strength;
        eval_tetra_rgb8(p->lut_rgb8, p->lut_dim, p->lut_layout, cur, lout);
        r = clamp01_f64(r * (1.0 - a) + lout[0] * a);
        g = clamp01_f64(g * (1.0 - a) + lout[1] * a);
        b = clamp01_f64(b * (1.0 - a) + lout[2] * a);
    }

    out_rgb[0] = r;
    out_rgb[1] = g;
    out_rgb[2] = b;
}

XRING_ISP_API int xring_isp_preset_eval_rgb_f64(
    const xring_isp_preset_t *preset,
    bool apply_params,
    const double in_rgb[3],
    double out_rgb[3])
{
    int rc;
    double tmp[3];

    if (!preset || !in_rgb || !out_rgb)
        return -EINVAL;
    if (!xring_isp_isfinite_f64(in_rgb[0]) ||
        !xring_isp_isfinite_f64(in_rgb[1]) ||
        !xring_isp_isfinite_f64(in_rgb[2]))
        return -EINVAL;

    rc = xring_isp_preset_validate(preset, NULL, NULL);
    if (rc != 0)
        return rc;

    /* Copy via local buffer so in_rgb == out_rgb aliasing is always safe. */
    eval_preset_unchecked(preset, apply_params, in_rgb, tmp);
    out_rgb[0] = tmp[0];
    out_rgb[1] = tmp[1];
    out_rgb[2] = tmp[2];
    return 0;
}

/* ---------------- Analytical Independent 3D LUT Attachment --------------- */

static void analytical_lut_sample(xring_isp_lut_preset_t kind,
                                  double r, double g, double b,
                                  double out[3])
{
    double y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    switch (kind) {
    case XRING_ISP_LUT_PRESET_WARM_FILMIC: {
        /* Gentle smooth S-curve + warm midtone lift (pure analytical formula). */
        double sr = r + 0.06 * r * (1.0 - r);
        double sg = g + 0.015 * g * (1.0 - g);
        double sb = b - 0.055 * b * (1.0 - b);
        double sc = 0.08 * (y - 0.5) * y * (1.0 - y);
        out[0] = clamp01_f64(sr + sc);
        out[1] = clamp01_f64(sg + sc);
        out[2] = clamp01_f64(sb + sc);
        break;
    }
    case XRING_ISP_LUT_PRESET_COOL_SLATE: {
        double sr = r - 0.045 * r * (1.0 - r);
        double sg = g + 0.01 * g * (1.0 - g);
        double sb = b + 0.06 * b * (1.0 - b);
        out[0] = clamp01_f64(y + (sr - y) * 0.90);
        out[1] = clamp01_f64(y + (sg - y) * 0.92);
        out[2] = clamp01_f64(y + (sb - y) * 0.96);
        break;
    }
    case XRING_ISP_LUT_PRESET_MONO_REC709: {
        double m = clamp01_f64(y);
        out[0] = m;
        out[1] = m;
        out[2] = m;
        break;
    }
    case XRING_ISP_LUT_PRESET_IDENTITY:
    default:
        out[0] = r;
        out[1] = g;
        out[2] = b;
        break;
    }
}

XRING_ISP_API int xring_isp_preset_attach_analytical_lut(
    xring_isp_preset_t *preset,
    xring_isp_lut_preset_t lut_preset,
    uint16_t dim,
    xring_isp_lut_layout_t layout,
    float strength)
{
    uint64_t bytes;
    uint8_t *buf;
    uint32_t b, g, r;
    double inv;

    if (!preset)
        return -EINVAL;
    if (lut_preset == XRING_ISP_LUT_PRESET_NONE) {
        free(preset->lut_rgb8);
        preset->lut_rgb8 = NULL;
        preset->lut_bytes = 0u;
        preset->lut_dim = 0u;
        preset->lut_layout = XRING_ISP_LUT_LAYOUT_NONE;
        preset->lut_sample_fmt = XRING_ISP_LUT_FMT_NONE;
        preset->lut_strength = 0.0f;
        preset->flags = (uint16_t)(preset->flags & ~XRING_ISP_XISO_FLAG_HAS_LUT);
        return 0;
    }
    if (lut_preset < XRING_ISP_LUT_PRESET_IDENTITY ||
        lut_preset > XRING_ISP_LUT_PRESET_MONO_REC709)
        return -EINVAL;
    if (!check_f32_range(strength, 0.0f, 1.0f))
        return -ERANGE;

    if (layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
        if (dim != XRING_ISP_LUT_COLORCUBE_DIM)
            return -EINVAL;
    } else if (layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED) {
        if (dim < XRING_ISP_LUT_MIN_DIM || dim > XRING_ISP_LUT_MAX_DIM)
            return -ERANGE;
    } else {
        return -ENOTSUP;
    }

    bytes = (uint64_t)dim * (uint64_t)dim * (uint64_t)dim * 3ULL;
    buf = (uint8_t *)malloc((size_t)bytes);
    if (!buf)
        return -ENOMEM;

    inv = 1.0 / (double)(dim - 1u);
    for (b = 0u; b < dim; ++b) {
        double fb = (double)b * inv;
        for (g = 0u; g < dim; ++g) {
            double fg = (double)g * inv;
            for (r = 0u; r < dim; ++r) {
                double fr = (double)r * inv;
                double s[3];
                size_t off;
                analytical_lut_sample(lut_preset, fr, fg, fb, s);
                if (layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
                    uint32_t px = (b & 7u) * 64u + r;
                    uint32_t py = (b >> 3) * 64u + g;
                    off = ((size_t)py * 512u + (size_t)px) * 3u;
                } else {
                    off = (((size_t)b * (size_t)dim + (size_t)g) * (size_t)dim + (size_t)r) * 3u;
                }
                buf[off + 0u] = f64_to_u8(s[0]);
                buf[off + 1u] = f64_to_u8(s[1]);
                buf[off + 2u] = f64_to_u8(s[2]);
            }
        }
    }

    free(preset->lut_rgb8);
    preset->lut_rgb8 = buf;
    preset->lut_bytes = (uint32_t)bytes;
    preset->lut_dim = dim;
    preset->lut_layout = (uint16_t)layout;
    preset->lut_sample_fmt = XRING_ISP_LUT_FMT_RGB8_U8;
    preset->lut_strength = xring_isp_canon_f32(strength);
    preset->flags |= XRING_ISP_XISO_FLAG_HAS_LUT;
    return 0;
}

XRING_ISP_API int xring_isp_preset_attach_lut_rgb8(
    xring_isp_preset_t *preset,
    const uint8_t *rgb8,
    size_t len,
    uint16_t dim,
    xring_isp_lut_layout_t layout,
    float strength)
{
    uint64_t expected;
    uint8_t *copy;

    if (!preset || !rgb8)
        return -EINVAL;
    if (!check_f32_range(strength, 0.0f, 1.0f))
        return -ERANGE;
    if (layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
        if (dim != XRING_ISP_LUT_COLORCUBE_DIM)
            return -EINVAL;
    } else if (layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED) {
        if (dim < XRING_ISP_LUT_MIN_DIM || dim > XRING_ISP_LUT_MAX_DIM)
            return -ERANGE;
    } else {
        return -ENOTSUP;
    }

    expected = (uint64_t)dim * (uint64_t)dim * (uint64_t)dim * 3ULL;
    if ((uint64_t)len != expected)
        return -EBADMSG;

    copy = (uint8_t *)malloc(len);
    if (!copy)
        return -ENOMEM;
    memcpy(copy, rgb8, len);

    free(preset->lut_rgb8);
    preset->lut_rgb8 = copy;
    preset->lut_bytes = (uint32_t)len;
    preset->lut_dim = dim;
    preset->lut_layout = (uint16_t)layout;
    preset->lut_sample_fmt = XRING_ISP_LUT_FMT_RGB8_U8;
    preset->lut_strength = xring_isp_canon_f32(strength);
    preset->flags |= XRING_ISP_XISO_FLAG_HAS_LUT;
    return 0;
}

/* ---------------- Strict Adobe/Iridas .cube 1.0 Importer ---------------- */

static bool is_ascii_ws(uint8_t c)
{
    return c == ' ' || c == '\t';
}

XRING_ISP_API int xring_isp_preset_attach_cube_text(
    xring_isp_preset_t *preset,
    const uint8_t *cube_data,
    size_t cube_len,
    xring_isp_lut_layout_t target_layout,
    float strength,
    xring_isp_diag_t *out_diag)
{
    size_t pos = 0u;
    uint32_t line_no = 0u;
    bool has_size = false, has_title = false, has_dmin = false, has_dmax = false;
    uint32_t dim = 0u;
    double dmin[3] = { 0.0, 0.0, 0.0 };
    double dmax[3] = { 1.0, 1.0, 1.0 };
    uint64_t total_entries = 0ULL;
    uint64_t got_entries = 0ULL;
    float *lattice = NULL;
    uint8_t *out_rgb = NULL;
    uint16_t out_dim;
    size_t out_bytes;
    int rc = 0;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (!preset || !cube_data || cube_len == 0u) {
        set_diag(out_diag, 0u, "invalid .cube arguments");
        return -EINVAL;
    }
    if (target_layout != XRING_ISP_LUT_LAYOUT_CUBE_PACKED &&
        target_layout != XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
        set_diag(out_diag, 0u, "unsupported target LUT layout");
        return -ENOTSUP;
    }
    if (!check_f32_range(strength, 0.0f, 1.0f)) {
        set_diag(out_diag, 0u, "lut_strength out of [0.0, 1.0]");
        return -ERANGE;
    }

    while (pos < cube_len) {
        size_t lstart = pos;
        size_t lend;
        bool had_lf = false;
        char lbuf[256];
        size_t llen;
        size_t k;

        ++line_no;
        while (pos < cube_len && cube_data[pos] != '\n') {
            uint8_t c = cube_data[pos];
            if (c == 0u || (c < 0x20u && c != '\t' && c != '\r') || c > 0x7Eu) {
                set_diag(out_diag, line_no, "non-ASCII or control byte in .cube");
                rc = -EBADMSG;
                goto fail;
            }
            ++pos;
        }
        lend = pos;
        if (pos < cube_len && cube_data[pos] == '\n') {
            had_lf = true;
            ++pos;
        }
        if (had_lf && lend > lstart && cube_data[lend - 1u] == '\r')
            --lend;
        if (lend > lstart && memchr(cube_data + lstart, '\r', lend - lstart) != NULL) {
            set_diag(out_diag, line_no, "bare CR character rejected in .cube");
            rc = -EBADMSG;
            goto fail;
        }

        while (lstart < lend && is_ascii_ws(cube_data[lstart]))
            ++lstart;
        if (lstart == lend || cube_data[lstart] == '#')
            continue; /* Stream-skip arbitrarily long comments */

        while (lend > lstart && is_ascii_ws(cube_data[lend - 1u]))
            --lend;
        llen = lend - lstart;
        if (llen >= sizeof(lbuf)) {
            set_diag(out_diag, line_no, ".cube directive/data line too long");
            rc = -EBADMSG;
            goto fail;
        }
        memcpy(lbuf, cube_data + lstart, llen);
        lbuf[llen] = '\0';

        if (strncmp(lbuf, "LUT_1D_SIZE", 11u) == 0 &&
            (lbuf[11u] == '\0' || is_ascii_ws((uint8_t)lbuf[11u]))) {
            set_diag(out_diag, line_no, "1D .cube LUTs are not supported");
            rc = -ENOTSUP;
            goto fail;
        }
        if (strncmp(lbuf, "TITLE", 5u) == 0 &&
            (lbuf[5u] == ' ' || lbuf[5u] == '\t')) {
            const char *p = lbuf + 5u;
            size_t tlen;
            if (has_title || got_entries > 0ULL) {
                set_diag(out_diag, line_no, "duplicate or misplaced TITLE directive");
                rc = -EBADMSG;
                goto fail;
            }
            while (is_ascii_ws((uint8_t)*p))
                ++p;
            tlen = strlen(p);
            if (tlen < 2u || p[0] != '"' || p[tlen - 1u] != '"') {
                set_diag(out_diag, line_no, "TITLE must be double-quoted ASCII");
                rc = -EBADMSG;
                goto fail;
            }
            for (k = 1u; k + 1u < tlen; ++k) {
                if (p[k] == '"' || p[k] == '\\' || (uint8_t)p[k] < 0x20u) {
                    set_diag(out_diag, line_no, "forbidden quote/escape/control in TITLE");
                    rc = -EBADMSG;
                    goto fail;
                }
            }
            has_title = true;
            continue;
        }
        if (strncmp(lbuf, "LUT_3D_SIZE", 11u) == 0 &&
            (lbuf[11u] == ' ' || lbuf[11u] == '\t')) {
            const char *p = lbuf + 11u;
            uint32_t d = 0u;
            if (has_size || got_entries > 0ULL) {
                set_diag(out_diag, line_no, "duplicate or misplaced LUT_3D_SIZE");
                rc = -EBADMSG;
                goto fail;
            }
            while (is_ascii_ws((uint8_t)*p))
                ++p;
            rc = xring_isp_parse_u32_strict(p, XRING_ISP_LUT_MIN_DIM,
                                            XRING_ISP_LUT_MAX_DIM, false, &d);
            if (rc != 0) {
                set_diag(out_diag, line_no, "LUT_3D_SIZE must be integer in [2..65]");
                goto fail;
            }
            dim = d;
            has_size = true;
            total_entries = (uint64_t)dim * (uint64_t)dim * (uint64_t)dim;
            lattice = (float *)malloc((size_t)(total_entries * 3ULL * sizeof(float)));
            if (!lattice) {
                rc = -ENOMEM;
                goto fail;
            }
            continue;
        }
        if ((strncmp(lbuf, "DOMAIN_MIN", 10u) == 0 ||
             strncmp(lbuf, "DOMAIN_MAX", 10u) == 0) &&
            (lbuf[10u] == ' ' || lbuf[10u] == '\t')) {
            bool is_min = (lbuf[7u] == 'M' && lbuf[8u] == 'I');
            char *p = lbuf + 10u;
            double *dst = is_min ? dmin : dmax;
            unsigned c;
            if ((is_min && has_dmin) || (!is_min && has_dmax) || got_entries > 0ULL) {
                set_diag(out_diag, line_no, "duplicate or misplaced DOMAIN directive");
                rc = -EBADMSG;
                goto fail;
            }
            for (c = 0u; c < 3u; ++c) {
                char *tok;
                while (is_ascii_ws((uint8_t)*p))
                    ++p;
                tok = p;
                while (*p != '\0' && !is_ascii_ws((uint8_t)*p))
                    ++p;
                if (tok == p) {
                    set_diag(out_diag, line_no, "DOMAIN directive requires 3 floats");
                    rc = -EBADMSG;
                    goto fail;
                }
                if (*p != '\0')
                    *p++ = '\0';
                rc = xring_isp_parse_f64_strict(tok, -1.0e6, 1.0e6, &dst[c]);
                if (rc != 0) {
                    set_diag(out_diag, line_no, "DOMAIN float invalid or outside [-1e6, 1e6]");
                    goto fail;
                }
            }
            while (is_ascii_ws((uint8_t)*p))
                ++p;
            if (*p != '\0') {
                set_diag(out_diag, line_no, "trailing tokens on DOMAIN line");
                rc = -EBADMSG;
                goto fail;
            }
            if (is_min)
                has_dmin = true;
            else
                has_dmax = true;
            continue;
        }

        if (!has_size) {
            set_diag(out_diag, line_no, "unexpected directive or data before LUT_3D_SIZE");
            rc = -EBADMSG;
            goto fail;
        }
        if (got_entries >= total_entries) {
            set_diag(out_diag, line_no, "extra RGB entries beyond LUT_3D_SIZE^3");
            rc = -EBADMSG;
            goto fail;
        }

        {
            char *p = lbuf;
            unsigned c;
            for (c = 0u; c < 3u; ++c) {
                char *tok;
                double v = 0.0;
                while (is_ascii_ws((uint8_t)*p))
                    ++p;
                tok = p;
                while (*p != '\0' && !is_ascii_ws((uint8_t)*p))
                    ++p;
                if (tok == p) {
                    set_diag(out_diag, line_no, "RGB triplet requires 3 values");
                    rc = -EBADMSG;
                    goto fail;
                }
                if (*p != '\0')
                    *p++ = '\0';
                rc = xring_isp_parse_f64_strict(tok, 0.0, 1.0, &v);
                if (rc != 0) {
                    set_diag(out_diag, line_no, "RGB triplet value invalid or outside [0.0, 1.0]");
                    goto fail;
                }
                lattice[got_entries * 3ULL + c] = xring_isp_canon_f32((float)v);
            }
            while (is_ascii_ws((uint8_t)*p))
                ++p;
            if (*p != '\0') {
                set_diag(out_diag, line_no, "trailing token after RGB triplet");
                rc = -EBADMSG;
                goto fail;
            }
            ++got_entries;
        }
    }

    if (!has_size || got_entries != total_entries) {
        set_diag(out_diag, line_no, "missing LUT_3D_SIZE or truncated .cube entries");
        rc = -EBADMSG;
        goto fail;
    }
    if (!(dmin[0] < dmax[0] && dmin[1] < dmax[1] && dmin[2] < dmax[2])) {
        set_diag(out_diag, 0u, "inverted or degenerate DOMAIN_MIN/DOMAIN_MAX");
        rc = -ERANGE;
        goto fail;
    }

    {
        bool unit_dom = (dmin[0] == 0.0 && dmin[1] == 0.0 && dmin[2] == 0.0 &&
                         dmax[0] == 1.0 && dmax[1] == 1.0 && dmax[2] == 1.0);
        uint32_t b, g, r;

        out_dim = (target_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64)
            ? (uint16_t)XRING_ISP_LUT_COLORCUBE_DIM
            : (uint16_t)dim;
        out_bytes = (size_t)out_dim * (size_t)out_dim * (size_t)out_dim * 3u;
        out_rgb = (uint8_t *)malloc(out_bytes);
        if (!out_rgb) {
            rc = -ENOMEM;
            goto fail;
        }

        for (b = 0u; b < out_dim; ++b) {
            for (g = 0u; g < out_dim; ++g) {
                for (r = 0u; r < out_dim; ++r) {
                    double rgb[3];
                    size_t dst_off;
                    if (unit_dom && out_dim == dim) {
                        fetch_lut_node_f32(lattice, dim, r, g, b, rgb);
                    } else {
                        double in_rgb[3] = {
                            (double)r / (double)(out_dim - 1u),
                            (double)g / (double)(out_dim - 1u),
                            (double)b / (double)(out_dim - 1u)
                        };
                        eval_tetra_f32_domain(lattice, dim, dmin, dmax, in_rgb, rgb);
                    }
                    if (target_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
                        uint32_t px = (b & 7u) * 64u + r;
                        uint32_t py = (b >> 3) * 64u + g;
                        dst_off = ((size_t)py * 512u + (size_t)px) * 3u;
                    } else {
                        dst_off = (((size_t)b * (size_t)out_dim + (size_t)g) * (size_t)out_dim + (size_t)r) * 3u;
                    }
                    out_rgb[dst_off + 0u] = f64_to_u8(rgb[0]);
                    out_rgb[dst_off + 1u] = f64_to_u8(rgb[1]);
                    out_rgb[dst_off + 2u] = f64_to_u8(rgb[2]);
                }
            }
        }
    }

    free(lattice);
    free(preset->lut_rgb8);
    preset->lut_rgb8 = out_rgb;
    preset->lut_bytes = (uint32_t)out_bytes;
    preset->lut_dim = out_dim;
    preset->lut_layout = (uint16_t)target_layout;
    preset->lut_sample_fmt = XRING_ISP_LUT_FMT_RGB8_U8;
    preset->lut_strength = xring_isp_canon_f32(strength);
    preset->flags |= XRING_ISP_XISO_FLAG_HAS_LUT;
    return 0;

fail:
    free(lattice);
    free(out_rgb);
    return rc;
}

/* ---------------- Shared Enum String Helpers ---------------------------- */

static int parse_lut_preset_str(const char *s, xring_isp_lut_preset_t *out)
{
    if (strcmp(s, "none") == 0)     { *out = XRING_ISP_LUT_PRESET_NONE; return 0; }
    if (strcmp(s, "identity") == 0) { *out = XRING_ISP_LUT_PRESET_IDENTITY; return 0; }
    if (strcmp(s, "warm") == 0)     { *out = XRING_ISP_LUT_PRESET_WARM_FILMIC; return 0; }
    if (strcmp(s, "cool") == 0)     { *out = XRING_ISP_LUT_PRESET_COOL_SLATE; return 0; }
    if (strcmp(s, "mono") == 0)     { *out = XRING_ISP_LUT_PRESET_MONO_REC709; return 0; }
    return -EINVAL;
}

static int parse_lut_layout_str(const char *s, xring_isp_lut_layout_t *out)
{
    if (strcmp(s, "cube") == 0 || strcmp(s, "cube_packed") == 0) {
        *out = XRING_ISP_LUT_LAYOUT_CUBE_PACKED;
        return 0;
    }
    if (strcmp(s, "tile8x8") == 0 || strcmp(s, "tile_8x8_64") == 0) {
        *out = XRING_ISP_LUT_LAYOUT_TILE_8X8_64;
        return 0;
    }
    return -EINVAL;
}

static int parse_wm_pos_str(const char *s, xring_isp_wm_pos_t *out)
{
    if (strcmp(s, "none") == 0)          { *out = XRING_ISP_WM_POS_NONE; return 0; }
    if (strcmp(s, "bottom_left") == 0)   { *out = XRING_ISP_WM_POS_BOTTOM_LEFT; return 0; }
    if (strcmp(s, "bottom_center") == 0) { *out = XRING_ISP_WM_POS_BOTTOM_CENTER; return 0; }
    if (strcmp(s, "bottom_right") == 0)  { *out = XRING_ISP_WM_POS_BOTTOM_RIGHT; return 0; }
    if (strcmp(s, "frame_bar") == 0)     { *out = XRING_ISP_WM_POS_FRAME_BAR; return 0; }
    return -EINVAL;
}

/* ---------------- Declarative .conf Recipe Parser ----------------------- */

static int parse_float_list(const char *s, size_t min_n, size_t max_n,
                            double lo, double hi, float *out, size_t *out_n)
{
    const char *p = s;
    size_t cnt = 0u;

    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == '\0' || *p == ',')
        return -EBADMSG; /* Reject empty list or leading comma */

    for (;;) {
        char tok[64];
        size_t tlen = 0u;
        double val = 0.0;
        bool saw_comma = false;
        int rc;

        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != ',') {
            if (tlen + 1u >= sizeof(tok))
                return -EBADMSG;
            tok[tlen++] = *p++;
        }
        if (tlen == 0u)
            return -EBADMSG;
        tok[tlen] = '\0';
        if (cnt >= max_n)
            return -ERANGE;
        rc = xring_isp_parse_f64_strict(tok, lo, hi, &val);
        if (rc != 0)
            return rc;
        out[cnt++] = xring_isp_canon_f32((float)val);

        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0')
            break;
        if (*p == ',') {
            saw_comma = true;
            ++p;
            while (*p == ' ' || *p == '\t')
                ++p;
        }
        if (*p == '\0' || (saw_comma && *p == ','))
            return -EBADMSG; /* Reject trailing or consecutive commas */
    }
    if (cnt < min_n)
        return -EBADMSG;
    *out_n = cnt;
    return 0;
}

static int unquote_conf_value(const char *val, size_t vlen,
                              char *out, size_t out_cap, size_t *out_len)
{
    size_t i = 0u, o = 0u;
    if (vlen >= 1u && val[0] == '"') {
        if (vlen < 2u || val[vlen - 1u] != '"')
            return -EBADMSG;
        for (i = 1u; i + 1u < vlen; ++i) {
            char c = val[i];
            if (c == '\\') {
                if (i + 2u >= vlen)
                    return -EBADMSG;
                char n = val[++i];
                if (n != '"' && n != '\\')
                    return -EBADMSG;
                c = n;
            } else if (c == '"') {
                return -EBADMSG;
            }
            if (o + 1u >= out_cap)
                return -ERANGE;
            out[o++] = c;
        }
        out[o] = '\0';
        *out_len = o;
        return 0;
    }
    if (vlen >= out_cap)
        return -ERANGE;
    if (vlen > 0u)
        memcpy(out, val, vlen);
    out[vlen] = '\0';
    *out_len = vlen;
    return 0;
}

enum {
    CK_PROFILE_ID = 0, CK_NAME, CK_AUTHOR, CK_EV, CK_CONTRAST, CK_SAT,
    CK_SHARP, CK_DENOISE, CK_VIGNETTE, CK_WB, CK_CCM, CK_TONE, CK_RAW_BYPASS,
    CK_LUT_PRESET, CK_LUT_DIM, CK_LUT_LAYOUT, CK_LUT_STRENGTH,
    CK_WM_POS, CK_WM_OPACITY, CK_WM_SCALE, CK_WM_TEXT
};

XRING_ISP_API int xring_isp_preset_parse_conf(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_diag_t *out_diag)
{
    xring_isp_preset_t tmp;
    uint32_t seen_mask = 0u;
    size_t pos = 0u;
    uint32_t line_no = 0u;
    xring_isp_lut_preset_t lut_preset = XRING_ISP_LUT_PRESET_NONE;
    uint16_t lut_dim = XRING_ISP_LUT_COLORCUBE_DIM;
    xring_isp_lut_layout_t lut_layout = XRING_ISP_LUT_LAYOUT_TILE_8X8_64;
    float lut_strength = 1.0f;
    bool has_lut_strength = false;
    bool has_lut_dim = false;
    bool has_lut_layout = false;
    int rc = 0;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (!data || len == 0u || !out_preset) {
        set_diag(out_diag, 0u, "invalid .conf arguments");
        return -EINVAL;
    }

    xring_isp_preset_init(&tmp);

    while (pos < len) {
        size_t lstart = pos;
        size_t lend;
        bool had_lf = false;
        const uint8_t *eq;
        char key[48];
        char val[512];
        size_t kstart, kend, vstart, vend, klen, vlen;

        ++line_no;
        while (pos < len && data[pos] != '\n') {
            if (data[pos] == 0u) {
                set_diag(out_diag, line_no, "NUL byte rejected in .conf");
                rc = -EBADMSG;
                goto fail;
            }
            ++pos;
        }
        lend = pos;
        if (pos < len && data[pos] == '\n') {
            had_lf = true;
            ++pos;
        }
        if (had_lf && lend > lstart && data[lend - 1u] == '\r')
            --lend;
        if (lend > lstart && memchr(data + lstart, '\r', lend - lstart) != NULL) {
            set_diag(out_diag, line_no, "bare CR character rejected in .conf");
            rc = -EBADMSG;
            goto fail;
        }

        while (lstart < lend && is_ascii_ws(data[lstart]))
            ++lstart;
        if (lstart == lend || data[lstart] == '#')
            continue;

        while (lend > lstart && is_ascii_ws(data[lend - 1u]))
            --lend;

        eq = (const uint8_t *)memchr(data + lstart, '=', lend - lstart);
        if (!eq) {
            set_diag(out_diag, line_no, "expected 'key = value' line in .conf");
            rc = -EBADMSG;
            goto fail;
        }
        kstart = lstart;
        kend = (size_t)(eq - data);
        while (kend > kstart && is_ascii_ws(data[kend - 1u]))
            --kend;
        klen = kend - kstart;
        if (klen == 0u || klen >= sizeof(key)) {
            set_diag(out_diag, line_no, "empty or overly long key in .conf");
            rc = -EBADMSG;
            goto fail;
        }
        if (!xring_isp_is_safe_ascii_field(data + kstart, klen, false, true)) {
            set_diag(out_diag, line_no, "non-ASCII key in .conf");
            rc = -EBADMSG;
            goto fail;
        }
        memcpy(key, data + kstart, klen);
        key[klen] = '\0';

        vstart = (size_t)(eq - data) + 1u;
        while (vstart < lend && is_ascii_ws(data[vstart]))
            ++vstart;
        vend = lend;
        vlen = vend - vstart;
        if (vlen >= sizeof(val)) {
            set_diag(out_diag, line_no, "value too long in .conf");
            rc = -EBADMSG;
            goto fail;
        }
        memcpy(val, data + vstart, vlen);
        val[vlen] = '\0';

#define MARK_KEY(bit) do { \
    if ((seen_mask & (1u << (bit))) != 0u) { \
        set_diag(out_diag, line_no, "duplicate key in .conf"); \
        rc = -EBADMSG; goto fail; \
    } \
    seen_mask |= (1u << (bit)); \
} while (0)

        if (strcmp(key, "profile_id") == 0) {
            MARK_KEY(CK_PROFILE_ID);
            rc = xring_isp_parse_u32_strict(val, XRING_ISP_PROFILE_ID_OPEN_MIN,
                                            XRING_ISP_PROFILE_ID_INVALID - 1u, true,
                                            &tmp.profile_id);
        } else if (strcmp(key, "name") == 0) {
            char u[XRING_ISP_NAME_MAX];
            size_t ulen = 0u;
            MARK_KEY(CK_NAME);
            rc = unquote_conf_value(val, vlen, u, sizeof(u), &ulen);
            if (rc == 0 && (ulen == 0u || !xring_isp_is_safe_ascii_field((const uint8_t *)u, ulen, false, true)))
                rc = -EBADMSG;
            if (rc == 0)
                copy_fixed_str(tmp.name, sizeof(tmp.name), u, ulen);
        } else if (strcmp(key, "author") == 0) {
            char u[XRING_ISP_AUTHOR_MAX];
            size_t ulen = 0u;
            MARK_KEY(CK_AUTHOR);
            rc = unquote_conf_value(val, vlen, u, sizeof(u), &ulen);
            if (rc == 0 && !xring_isp_is_safe_ascii_field((const uint8_t *)u, ulen, false, true))
                rc = -EBADMSG;
            if (rc == 0)
                copy_fixed_str(tmp.author, sizeof(tmp.author), u, ulen);
        } else if (strcmp(key, "exposure_ev") == 0) {
            double d = 0.0;
            MARK_KEY(CK_EV);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_EV_MIN, XRING_ISP_EV_MAX, &d);
            if (rc == 0) tmp.exposure_ev = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "contrast") == 0) {
            double d = 0.0;
            MARK_KEY(CK_CONTRAST);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_CONTRAST_MIN, XRING_ISP_CONTRAST_MAX, &d);
            if (rc == 0) tmp.contrast = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "saturation") == 0) {
            double d = 0.0;
            MARK_KEY(CK_SAT);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_SATURATION_MIN, XRING_ISP_SATURATION_MAX, &d);
            if (rc == 0) tmp.saturation = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "sharpness") == 0) {
            double d = 0.0;
            MARK_KEY(CK_SHARP);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_SHARPNESS_MIN, XRING_ISP_SHARPNESS_MAX, &d);
            if (rc == 0) tmp.sharpness = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "denoise_strength") == 0) {
            double d = 0.0;
            MARK_KEY(CK_DENOISE);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_DENOISE_MIN, XRING_ISP_DENOISE_MAX, &d);
            if (rc == 0) tmp.denoise_strength = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "vignette_strength") == 0) {
            double d = 0.0;
            MARK_KEY(CK_VIGNETTE);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_VIGNETTE_MIN, XRING_ISP_VIGNETTE_MAX, &d);
            if (rc == 0) tmp.vignette_strength = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "wb_gain") == 0) {
            size_t n = 0u;
            MARK_KEY(CK_WB);
            rc = parse_float_list(val, 3u, 3u, XRING_ISP_WB_GAIN_MIN, XRING_ISP_WB_GAIN_MAX,
                                  tmp.wb_gain, &n);
        } else if (strcmp(key, "ccm") == 0) {
            size_t n = 0u;
            MARK_KEY(CK_CCM);
            rc = parse_float_list(val, 9u, 9u, XRING_ISP_CCM_ENTRY_MIN, XRING_ISP_CCM_ENTRY_MAX,
                                  tmp.ccm, &n);
            if (rc == 0 && !ccm_is_identity(tmp.ccm))
                tmp.flags |= XRING_ISP_XISO_FLAG_CCM_ACTIVE;
        } else if (strcmp(key, "tone_curve") == 0) {
            size_t n = 0u;
            MARK_KEY(CK_TONE);
            memset(tmp.tone_curve, 0, sizeof(tmp.tone_curve));
            rc = parse_float_list(val, XRING_ISP_TONE_CURVE_MIN_PTS,
                                  XRING_ISP_TONE_CURVE_MAX_PTS, 0.0, 1.0,
                                  tmp.tone_curve, &n);
            if (rc == 0) {
                tmp.tone_curve_points = (uint32_t)n;
                tmp.flags |= XRING_ISP_XISO_FLAG_TONE_ACTIVE;
            }
        } else if (strcmp(key, "raw_bypass_hint") == 0) {
            MARK_KEY(CK_RAW_BYPASS);
            if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0)
                tmp.flags |= XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT;
            else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0)
                tmp.flags = (uint16_t)(tmp.flags & ~XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT);
            else
                rc = -EINVAL;
        } else if (strcmp(key, "lut_preset") == 0) {
            MARK_KEY(CK_LUT_PRESET);
            rc = parse_lut_preset_str(val, &lut_preset);
        } else if (strcmp(key, "lut_dim") == 0) {
            uint32_t d = 0u;
            MARK_KEY(CK_LUT_DIM);
            rc = xring_isp_parse_u32_strict(val, XRING_ISP_LUT_MIN_DIM,
                                            XRING_ISP_LUT_MAX_DIM, false, &d);
            if (rc == 0) {
                lut_dim = (uint16_t)d;
                has_lut_dim = true;
            }
        } else if (strcmp(key, "lut_layout") == 0) {
            MARK_KEY(CK_LUT_LAYOUT);
            rc = parse_lut_layout_str(val, &lut_layout);
            if (rc == 0) has_lut_layout = true;
        } else if (strcmp(key, "lut_strength") == 0) {
            double d = 0.0;
            MARK_KEY(CK_LUT_STRENGTH);
            rc = xring_isp_parse_f64_strict(val, 0.0, 1.0, &d);
            if (rc == 0) {
                lut_strength = xring_isp_canon_f32((float)d);
                has_lut_strength = true;
            }
        } else if (strcmp(key, "watermark_pos") == 0) {
            xring_isp_wm_pos_t wp = XRING_ISP_WM_POS_NONE;
            MARK_KEY(CK_WM_POS);
            rc = parse_wm_pos_str(val, &wp);
            if (rc == 0) tmp.watermark_pos = (uint16_t)wp;
        } else if (strcmp(key, "watermark_opacity") == 0) {
            double d = 0.0;
            MARK_KEY(CK_WM_OPACITY);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_WM_OPACITY_MIN,
                                            XRING_ISP_WM_OPACITY_MAX, &d);
            if (rc == 0) tmp.watermark_opacity = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "watermark_scale") == 0) {
            double d = 0.0;
            MARK_KEY(CK_WM_SCALE);
            rc = xring_isp_parse_f64_strict(val, XRING_ISP_WM_SCALE_MIN,
                                            XRING_ISP_WM_SCALE_MAX, &d);
            if (rc == 0) tmp.watermark_scale = xring_isp_canon_f32((float)d);
        } else if (strcmp(key, "watermark_text") == 0) {
            size_t ulen = 0u;
            MARK_KEY(CK_WM_TEXT);
            rc = unquote_conf_value(val, vlen, tmp.watermark_text,
                                    sizeof(tmp.watermark_text), &ulen);
            if (rc == 0)
                tmp.watermark_len = (uint32_t)ulen;
        } else {
            set_diag(out_diag, line_no, "unknown key in .conf");
            rc = -EINVAL;
            goto fail;
        }
#undef MARK_KEY

        if (rc != 0) {
            set_diag(out_diag, line_no, "invalid value for .conf key");
            goto fail;
        }
    }

    if (lut_preset != XRING_ISP_LUT_PRESET_NONE) {
        if (lut_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64 && !has_lut_dim)
            lut_dim = XRING_ISP_LUT_COLORCUBE_DIM;
        if (has_lut_dim && !has_lut_layout && lut_dim != XRING_ISP_LUT_COLORCUBE_DIM)
            lut_layout = XRING_ISP_LUT_LAYOUT_CUBE_PACKED;
        rc = xring_isp_preset_attach_analytical_lut(&tmp, lut_preset, lut_dim,
                                                    lut_layout, lut_strength);
        if (rc != 0) {
            set_diag(out_diag, 0u, "failed to attach analytical LUT from .conf");
            goto fail;
        }
    } else if (has_lut_dim || has_lut_layout || (has_lut_strength && lut_strength != 0.0f)) {
        set_diag(out_diag, 0u, "lut_dim/lut_layout/lut_strength set without lut_preset");
        rc = -EINVAL;
        goto fail;
    }

    if ((seen_mask & (1u << CK_WM_TEXT)) != 0u && tmp.watermark_len == 0u) {
        set_diag(out_diag, 0u, "watermark_text must not be empty when specified");
        rc = -EINVAL;
        goto fail;
    }
    if ((seen_mask & (1u << CK_WM_POS)) != 0u &&
        tmp.watermark_pos == XRING_ISP_WM_POS_NONE &&
        tmp.watermark_len > 0u) {
        set_diag(out_diag, 0u, "watermark_pos=none conflicts with watermark_text");
        rc = -EINVAL;
        goto fail;
    }

    if (tmp.watermark_len > 0u || tmp.watermark_pos != XRING_ISP_WM_POS_NONE) {
        if (tmp.watermark_pos == XRING_ISP_WM_POS_NONE)
            tmp.watermark_pos = XRING_ISP_WM_POS_BOTTOM_RIGHT;
        if ((seen_mask & (1u << CK_WM_OPACITY)) == 0u)
            tmp.watermark_opacity = 0.85f;
        tmp.flags |= XRING_ISP_XISO_FLAG_HAS_WATERMARK;
    }

    rc = xring_isp_preset_validate(&tmp, NULL, out_diag);
    if (rc != 0)
        goto fail;

    move_preset_into(out_preset, &tmp);
    return 0;

fail:
    xring_isp_preset_free(&tmp);
    return rc;
}

/* ---------------- Strict RFC 8259 JSON Recipe Parser -------------------- */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    uint32_t       line;
    xring_isp_diag_t *diag;
} jcur_t;

static void jskip_ws(jcur_t *c)
{
    while (c->pos < c->len) {
        uint8_t ch = c->buf[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r') {
            c->pos++;
        } else if (ch == '\n') {
            c->pos++;
            c->line++;
        } else {
            break;
        }
    }
}

static int jhex4(const uint8_t *p, uint32_t *out)
{
    uint32_t v = 0u;
    unsigned i;
    for (i = 0u; i < 4u; ++i) {
        uint8_t ch = p[i];
        v <<= 4;
        if (ch >= '0' && ch <= '9')      v |= (uint32_t)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v |= (uint32_t)(ch - 'a' + 10u);
        else if (ch >= 'A' && ch <= 'F') v |= (uint32_t)(ch - 'A' + 10u);
        else return -EBADMSG;
    }
    *out = v;
    return 0;
}

static int append_utf8_cp(uint32_t cp, char *out, size_t cap, size_t *olen)
{
    uint8_t tmp[4];
    size_t n;
    if (cp == 0u || (cp >= 0xD800u && cp <= 0xDFFFu) || cp > 0x10FFFFu)
        return -EBADMSG;
    if (cp < 0x80u) {
        tmp[0] = (uint8_t)cp;
        n = 1u;
    } else if (cp < 0x800u) {
        tmp[0] = (uint8_t)(0xC0u | (cp >> 6));
        tmp[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 2u;
    } else if (cp < 0x10000u) {
        tmp[0] = (uint8_t)(0xE0u | (cp >> 12));
        tmp[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 3u;
    } else {
        tmp[0] = (uint8_t)(0xF0u | (cp >> 18));
        tmp[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        tmp[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 4u;
    }
    if (*olen + n >= cap)
        return -ERANGE;
    memcpy(out + *olen, tmp, n);
    *olen += n;
    return 0;
}

static int jparse_string(jcur_t *c, char *out, size_t cap, size_t *out_len)
{
    size_t o = 0u;
    if (!out || cap == 0u)
        return -EINVAL;
    jskip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != '"') {
        set_diag(c->diag, c->line, "expected JSON string");
        return -EBADMSG;
    }
    c->pos++;
    while (c->pos < c->len) {
        uint8_t ch = c->buf[c->pos++];
        if (ch == '"') {
            out[o] = '\0';
            if (out_len)
                *out_len = o;
            return 0;
        }
        if (ch < 0x20u) {
            set_diag(c->diag, c->line, "unescaped control character in JSON string");
            return -EBADMSG;
        }
        if (ch == '\\') {
            uint8_t esc;
            if (c->pos >= c->len) {
                set_diag(c->diag, c->line, "truncated escape in JSON string");
                return -EBADMSG;
            }
            esc = c->buf[c->pos++];
            if (esc == '"' || esc == '\\' || esc == '/') {
                if (o + 1u >= cap) return -ERANGE;
                out[o++] = (char)esc;
            } else if (esc == 'u') {
                uint32_t cp = 0u;
                int rc;
                if (c->len - c->pos < 4u)
                    return -EBADMSG;
                rc = jhex4(c->buf + c->pos, &cp);
                if (rc != 0)
                    return rc;
                c->pos += 4u;
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    uint32_t lo = 0u;
                    if (c->len - c->pos < 6u ||
                        c->buf[c->pos] != '\\' || c->buf[c->pos + 1u] != 'u')
                        return -EBADMSG;
                    rc = jhex4(c->buf + c->pos + 2u, &lo);
                    if (rc != 0 || lo < 0xDC00u || lo > 0xDFFFu)
                        return -EBADMSG;
                    c->pos += 6u;
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    return -EBADMSG; /* Lone low surrogate */
                }
                rc = append_utf8_cp(cp, out, cap, &o);
                if (rc != 0)
                    return rc;
            } else {
                /* Reject \b \f \n \r \t control escapes for overlay identifiers/watermarks. */
                set_diag(c->diag, c->line, "forbidden or invalid escape sequence in JSON string");
                return -EBADMSG;
            }
        } else {
            if (o + 1u >= cap)
                return -ERANGE;
            out[o++] = (char)ch;
        }
    }
    set_diag(c->diag, c->line, "unterminated JSON string");
    return -EBADMSG;
}

static int jparse_number_token(jcur_t *c, char tok[64])
{
    size_t start, n;
    jskip_ws(c);
    start = c->pos;
    if (c->pos < c->len && c->buf[c->pos] == '-')
        c->pos++;
    if (c->pos >= c->len)
        return -EBADMSG;
    if (c->buf[c->pos] == '0') {
        c->pos++;
        if (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
            return -EBADMSG; /* RFC 8259 forbids leading zeros */
    } else if (c->buf[c->pos] >= '1' && c->buf[c->pos] <= '9') {
        while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
            c->pos++;
    } else {
        return -EBADMSG;
    }
    if (c->pos < c->len && c->buf[c->pos] == '.') {
        c->pos++;
        if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
            return -EBADMSG;
        while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
            c->pos++;
    }
    if (c->pos < c->len && (c->buf[c->pos] == 'e' || c->buf[c->pos] == 'E')) {
        c->pos++;
        if (c->pos < c->len && (c->buf[c->pos] == '+' || c->buf[c->pos] == '-'))
            c->pos++;
        if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
            return -EBADMSG;
        while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
            c->pos++;
    }
    n = c->pos - start;
    if (n == 0u || n >= 64u)
        return -EBADMSG;
    memcpy(tok, c->buf + start, n);
    tok[n] = '\0';
    return 0;
}

static int jparse_f64(jcur_t *c, double lo, double hi, float *out)
{
    char tok[64];
    double v = 0.0;
    int rc = jparse_number_token(c, tok);
    if (rc != 0)
        return rc;
    rc = xring_isp_parse_f64_strict(tok, lo, hi, &v);
    if (rc != 0)
        return rc;
    *out = xring_isp_canon_f32((float)v);
    return 0;
}

static int jparse_bool(jcur_t *c, bool *out)
{
    jskip_ws(c);
    if (c->len - c->pos >= 4u && memcmp(c->buf + c->pos, "true", 4u) == 0) {
        c->pos += 4u;
        *out = true;
        return 0;
    }
    if (c->len - c->pos >= 5u && memcmp(c->buf + c->pos, "false", 5u) == 0) {
        c->pos += 5u;
        *out = false;
        return 0;
    }
    return -EBADMSG;
}

static int jparse_float_array(jcur_t *c, size_t min_n, size_t max_n,
                              double lo, double hi, float *out, size_t *out_n)
{
    size_t cnt = 0u;
    jskip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != '[')
        return -EBADMSG;
    c->pos++;
    jskip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == ']') {
        c->pos++;
        if (min_n > 0u)
            return -EBADMSG;
        *out_n = 0u;
        return 0;
    }
    for (;;) {
        int rc;
        if (cnt >= max_n)
            return -ERANGE;
        rc = jparse_f64(c, lo, hi, &out[cnt]);
        if (rc != 0)
            return rc;
        cnt++;
        jskip_ws(c);
        if (c->pos >= c->len)
            return -EBADMSG;
        if (c->buf[c->pos] == ']') {
            c->pos++;
            break;
        }
        if (c->buf[c->pos] != ',')
            return -EBADMSG;
        c->pos++;
    }
    if (cnt < min_n)
        return -EBADMSG;
    *out_n = cnt;
    return 0;
}

static int jexpect_char(jcur_t *c, uint8_t expected)
{
    jskip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != expected)
        return -EBADMSG;
    c->pos++;
    return 0;
}

XRING_ISP_API int xring_isp_preset_parse_json(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_diag_t *out_diag)
{
    jcur_t c;
    xring_isp_preset_t tmp;
    uint32_t seen_top = 0u;
    xring_isp_lut_preset_t lut_preset = XRING_ISP_LUT_PRESET_NONE;
    uint16_t lut_dim = XRING_ISP_LUT_COLORCUBE_DIM;
    xring_isp_lut_layout_t lut_layout = XRING_ISP_LUT_LAYOUT_TILE_8X8_64;
    float lut_strength = 1.0f;
    bool has_lut_obj = false, has_lut_dim = false, has_lut_layout = false, has_lut_strength = false;
    bool has_wm_pos = false, has_wm_opacity = false, has_wm_text = false;
    size_t i;
    int rc = 0;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (!data || len == 0u || !out_preset) {
        set_diag(out_diag, 0u, "invalid JSON arguments");
        return -EINVAL;
    }
    for (i = 0u; i < len; ++i) {
        if (data[i] == 0u) {
            set_diag(out_diag, 0u, "NUL byte rejected in JSON");
            return -EBADMSG;
        }
    }

    c.buf = data;
    c.len = len;
    c.pos = 0u;
    c.line = 1u;
    c.diag = out_diag;

    xring_isp_preset_init(&tmp);

    if (jexpect_char(&c, '{') != 0) {
        set_diag(out_diag, c.line, "expected root JSON object '{'");
        rc = -EBADMSG;
        goto fail;
    }

    jskip_ws(&c);
    if (c.pos < c.len && c.buf[c.pos] == '}') {
        c.pos++;
    } else {
        for (;;) {
            char key[48];
            rc = jparse_string(&c, key, sizeof(key), NULL);
            if (rc != 0) goto fail;
            if (jexpect_char(&c, ':') != 0) {
                set_diag(out_diag, c.line, "expected ':' after JSON key");
                rc = -EBADMSG;
                goto fail;
            }

#define JMARK(mask, bit) do { \
    if (((mask) & (1u << (bit))) != 0u) { \
        set_diag(out_diag, c.line, "duplicate JSON key rejected"); \
        rc = -EBADMSG; goto fail; \
    } \
    (mask) |= (1u << (bit)); \
} while (0)

            if (strcmp(key, "profile_id") == 0) {
                JMARK(seen_top, 0);
                jskip_ws(&c);
                if (c.pos < c.len && c.buf[c.pos] == '"') {
                    char s[32];
                    rc = jparse_string(&c, s, sizeof(s), NULL);
                    if (rc == 0)
                        rc = xring_isp_parse_u32_strict(s, XRING_ISP_PROFILE_ID_OPEN_MIN,
                                                        XRING_ISP_PROFILE_ID_INVALID - 1u,
                                                        true, &tmp.profile_id);
                } else {
                    char tok[64];
                    rc = jparse_number_token(&c, tok);
                    if (rc == 0)
                        rc = xring_isp_parse_u32_strict(tok, XRING_ISP_PROFILE_ID_OPEN_MIN,
                                                        XRING_ISP_PROFILE_ID_INVALID - 1u,
                                                        false, &tmp.profile_id);
                }
            } else if (strcmp(key, "name") == 0) {
                char s[XRING_ISP_NAME_MAX];
                size_t slen = 0u;
                JMARK(seen_top, 1);
                rc = jparse_string(&c, s, sizeof(s), &slen);
                if (rc == 0 && (slen == 0u || !xring_isp_is_safe_ascii_field((const uint8_t *)s, slen, false, true)))
                    rc = -EBADMSG;
                if (rc == 0) copy_fixed_str(tmp.name, sizeof(tmp.name), s, slen);
            } else if (strcmp(key, "author") == 0) {
                char s[XRING_ISP_AUTHOR_MAX];
                size_t slen = 0u;
                JMARK(seen_top, 2);
                rc = jparse_string(&c, s, sizeof(s), &slen);
                if (rc == 0 && !xring_isp_is_safe_ascii_field((const uint8_t *)s, slen, false, true))
                    rc = -EBADMSG;
                if (rc == 0) copy_fixed_str(tmp.author, sizeof(tmp.author), s, slen);
            } else if (strcmp(key, "exposure_ev") == 0) {
                JMARK(seen_top, 3);
                rc = jparse_f64(&c, XRING_ISP_EV_MIN, XRING_ISP_EV_MAX, &tmp.exposure_ev);
            } else if (strcmp(key, "contrast") == 0) {
                JMARK(seen_top, 4);
                rc = jparse_f64(&c, XRING_ISP_CONTRAST_MIN, XRING_ISP_CONTRAST_MAX, &tmp.contrast);
            } else if (strcmp(key, "saturation") == 0) {
                JMARK(seen_top, 5);
                rc = jparse_f64(&c, XRING_ISP_SATURATION_MIN, XRING_ISP_SATURATION_MAX, &tmp.saturation);
            } else if (strcmp(key, "sharpness") == 0) {
                JMARK(seen_top, 6);
                rc = jparse_f64(&c, XRING_ISP_SHARPNESS_MIN, XRING_ISP_SHARPNESS_MAX, &tmp.sharpness);
            } else if (strcmp(key, "denoise_strength") == 0) {
                JMARK(seen_top, 7);
                rc = jparse_f64(&c, XRING_ISP_DENOISE_MIN, XRING_ISP_DENOISE_MAX, &tmp.denoise_strength);
            } else if (strcmp(key, "vignette_strength") == 0) {
                JMARK(seen_top, 8);
                rc = jparse_f64(&c, XRING_ISP_VIGNETTE_MIN, XRING_ISP_VIGNETTE_MAX, &tmp.vignette_strength);
            } else if (strcmp(key, "raw_bypass_hint") == 0) {
                bool bval = false;
                JMARK(seen_top, 9);
                rc = jparse_bool(&c, &bval);
                if (rc == 0) {
                    if (bval) tmp.flags |= XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT;
                    else tmp.flags = (uint16_t)(tmp.flags & ~XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT);
                }
            } else if (strcmp(key, "wb_gain") == 0) {
                size_t n = 0u;
                JMARK(seen_top, 10);
                rc = jparse_float_array(&c, 3u, 3u, XRING_ISP_WB_GAIN_MIN,
                                        XRING_ISP_WB_GAIN_MAX, tmp.wb_gain, &n);
            } else if (strcmp(key, "ccm") == 0) {
                size_t n = 0u;
                JMARK(seen_top, 11);
                rc = jparse_float_array(&c, 9u, 9u, XRING_ISP_CCM_ENTRY_MIN,
                                        XRING_ISP_CCM_ENTRY_MAX, tmp.ccm, &n);
                if (rc == 0 && !ccm_is_identity(tmp.ccm))
                    tmp.flags |= XRING_ISP_XISO_FLAG_CCM_ACTIVE;
            } else if (strcmp(key, "tone_curve") == 0) {
                size_t n = 0u;
                JMARK(seen_top, 12);
                memset(tmp.tone_curve, 0, sizeof(tmp.tone_curve));
                rc = jparse_float_array(&c, XRING_ISP_TONE_CURVE_MIN_PTS,
                                        XRING_ISP_TONE_CURVE_MAX_PTS, 0.0, 1.0,
                                        tmp.tone_curve, &n);
                if (rc == 0) {
                    tmp.tone_curve_points = (uint32_t)n;
                    tmp.flags |= XRING_ISP_XISO_FLAG_TONE_ACTIVE;
                }
            } else if (strcmp(key, "lut") == 0) {
                uint32_t seen_lut = 0u;
                JMARK(seen_top, 13);
                has_lut_obj = true;
                if (jexpect_char(&c, '{') != 0) { rc = -EBADMSG; goto fail; }
                jskip_ws(&c);
                if (c.pos < c.len && c.buf[c.pos] == '}') {
                    c.pos++;
                } else {
                    for (;;) {
                        char lk[32];
                        rc = jparse_string(&c, lk, sizeof(lk), NULL);
                        if (rc != 0) goto fail;
                        if (jexpect_char(&c, ':') != 0) { rc = -EBADMSG; goto fail; }
                        if (strcmp(lk, "preset") == 0) {
                            char ps[24];
                            JMARK(seen_lut, 0);
                            rc = jparse_string(&c, ps, sizeof(ps), NULL);
                            if (rc == 0) rc = parse_lut_preset_str(ps, &lut_preset);
                        } else if (strcmp(lk, "dim") == 0) {
                            char tok[64];
                            uint32_t d = 0u;
                            JMARK(seen_lut, 1);
                            rc = jparse_number_token(&c, tok);
                            if (rc == 0)
                                rc = xring_isp_parse_u32_strict(tok, XRING_ISP_LUT_MIN_DIM,
                                                                XRING_ISP_LUT_MAX_DIM, false, &d);
                            if (rc == 0) { lut_dim = (uint16_t)d; has_lut_dim = true; }
                        } else if (strcmp(lk, "layout") == 0) {
                            char ls[24];
                            JMARK(seen_lut, 2);
                            rc = jparse_string(&c, ls, sizeof(ls), NULL);
                            if (rc == 0) rc = parse_lut_layout_str(ls, &lut_layout);
                            if (rc == 0) has_lut_layout = true;
                        } else if (strcmp(lk, "strength") == 0) {
                            JMARK(seen_lut, 3);
                            rc = jparse_f64(&c, 0.0, 1.0, &lut_strength);
                            if (rc == 0) has_lut_strength = true;
                        } else {
                            set_diag(out_diag, c.line, "unknown key in JSON 'lut' object");
                            rc = -EINVAL;
                            goto fail;
                        }
                        if (rc != 0) goto fail;
                        jskip_ws(&c);
                        if (c.pos >= c.len) { rc = -EBADMSG; goto fail; }
                        if (c.buf[c.pos] == '}') { c.pos++; break; }
                        if (c.buf[c.pos] != ',') { rc = -EBADMSG; goto fail; }
                        c.pos++;
                    }
                }
            } else if (strcmp(key, "watermark") == 0) {
                uint32_t seen_wm = 0u;
                JMARK(seen_top, 14);
                if (jexpect_char(&c, '{') != 0) { rc = -EBADMSG; goto fail; }
                jskip_ws(&c);
                if (c.pos < c.len && c.buf[c.pos] == '}') {
                    c.pos++;
                } else {
                    for (;;) {
                        char wk[32];
                        rc = jparse_string(&c, wk, sizeof(wk), NULL);
                        if (rc != 0) goto fail;
                        if (jexpect_char(&c, ':') != 0) { rc = -EBADMSG; goto fail; }
                        if (strcmp(wk, "position") == 0) {
                            char ps[24];
                            xring_isp_wm_pos_t wp = XRING_ISP_WM_POS_NONE;
                            JMARK(seen_wm, 0);
                            rc = jparse_string(&c, ps, sizeof(ps), NULL);
                            if (rc == 0) rc = parse_wm_pos_str(ps, &wp);
                            if (rc == 0) {
                                tmp.watermark_pos = (uint16_t)wp;
                                has_wm_pos = true;
                            }
                        } else if (strcmp(wk, "opacity") == 0) {
                            JMARK(seen_wm, 1);
                            rc = jparse_f64(&c, XRING_ISP_WM_OPACITY_MIN,
                                            XRING_ISP_WM_OPACITY_MAX, &tmp.watermark_opacity);
                            if (rc == 0) has_wm_opacity = true;
                        } else if (strcmp(wk, "scale") == 0) {
                            JMARK(seen_wm, 2);
                            rc = jparse_f64(&c, XRING_ISP_WM_SCALE_MIN,
                                            XRING_ISP_WM_SCALE_MAX, &tmp.watermark_scale);
                        } else if (strcmp(wk, "text") == 0) {
                            size_t tlen = 0u;
                            JMARK(seen_wm, 3);
                            rc = jparse_string(&c, tmp.watermark_text,
                                               sizeof(tmp.watermark_text), &tlen);
                            if (rc == 0) {
                                tmp.watermark_len = (uint32_t)tlen;
                                has_wm_text = true;
                            }
                        } else {
                            set_diag(out_diag, c.line, "unknown key in JSON 'watermark' object");
                            rc = -EINVAL;
                            goto fail;
                        }
                        if (rc != 0) goto fail;
                        jskip_ws(&c);
                        if (c.pos >= c.len) { rc = -EBADMSG; goto fail; }
                        if (c.buf[c.pos] == '}') { c.pos++; break; }
                        if (c.buf[c.pos] != ',') { rc = -EBADMSG; goto fail; }
                        c.pos++;
                    }
                }
            } else {
                set_diag(out_diag, c.line, "unknown top-level JSON key");
                rc = -EINVAL;
                goto fail;
            }
#undef JMARK

            if (rc != 0) {
                if (out_diag && out_diag->message[0] == '\0')
                    set_diag(out_diag, c.line, "invalid JSON value");
                goto fail;
            }
            jskip_ws(&c);
            if (c.pos >= c.len) {
                set_diag(out_diag, c.line, "unterminated JSON object");
                rc = -EBADMSG;
                goto fail;
            }
            if (c.buf[c.pos] == '}') {
                c.pos++;
                break;
            }
            if (c.buf[c.pos] != ',') {
                set_diag(out_diag, c.line, "expected ',' or '}' in JSON object");
                rc = -EBADMSG;
                goto fail;
            }
            c.pos++;
        }
    }

    jskip_ws(&c);
    if (c.pos != c.len) {
        set_diag(out_diag, c.line, "trailing content after root JSON object");
        rc = -EBADMSG;
        goto fail;
    }

    if (has_lut_obj) {
        if (lut_preset != XRING_ISP_LUT_PRESET_NONE) {
            if (lut_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64 && !has_lut_dim)
                lut_dim = XRING_ISP_LUT_COLORCUBE_DIM;
            if (has_lut_dim && !has_lut_layout && lut_dim != XRING_ISP_LUT_COLORCUBE_DIM)
                lut_layout = XRING_ISP_LUT_LAYOUT_CUBE_PACKED;
            rc = xring_isp_preset_attach_analytical_lut(&tmp, lut_preset, lut_dim,
                                                        lut_layout, lut_strength);
            if (rc != 0) {
                set_diag(out_diag, 0u, "failed to attach analytical LUT from JSON");
                goto fail;
            }
        } else if (has_lut_dim || has_lut_layout || (has_lut_strength && lut_strength != 0.0f)) {
            set_diag(out_diag, 0u, "JSON 'lut' options set without 'preset'");
            rc = -EINVAL;
            goto fail;
        }
    }

    if (has_wm_text && tmp.watermark_len == 0u) {
        set_diag(out_diag, 0u, "JSON watermark.text must not be empty when specified");
        rc = -EINVAL;
        goto fail;
    }
    if (has_wm_pos &&
        tmp.watermark_pos == XRING_ISP_WM_POS_NONE &&
        tmp.watermark_len > 0u) {
        set_diag(out_diag, 0u, "JSON watermark.position='none' conflicts with watermark.text");
        rc = -EINVAL;
        goto fail;
    }

    if (tmp.watermark_len > 0u || tmp.watermark_pos != XRING_ISP_WM_POS_NONE) {
        if (tmp.watermark_pos == XRING_ISP_WM_POS_NONE)
            tmp.watermark_pos = XRING_ISP_WM_POS_BOTTOM_RIGHT;
        if (!has_wm_opacity)
            tmp.watermark_opacity = 0.85f;
        tmp.flags |= XRING_ISP_XISO_FLAG_HAS_WATERMARK;
    }

    rc = xring_isp_preset_validate(&tmp, NULL, out_diag);
    if (rc != 0)
        goto fail;

    move_preset_into(out_preset, &tmp);
    return 0;

fail:
    if (out_diag && out_diag->message[0] == '\0')
        set_diag(out_diag, c.line, "malformed JSON recipe");
    xring_isp_preset_free(&tmp);
    return rc;
}

/* ---------------- XISO v1 Binary Container Encode / Decode -------------- */

XRING_ISP_API int xring_isp_preset_encode_xiso(
    const xring_isp_preset_t *preset,
    uint8_t **out_buf,
    size_t *out_len,
    xring_isp_preset_info_t *out_info)
{
    xring_isp_preset_info_t info;
    size_t total_len;
    size_t payload_len;
    uint8_t *buf;
    uint32_t pcrc, hcrc;
    unsigned i;
    int rc;

    if (!preset || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = xring_isp_preset_validate(preset, &info, NULL);
    if (rc != 0)
        return rc;

    payload_len = (size_t)preset->lut_bytes + (size_t)preset->watermark_len;
    total_len = (size_t)XRING_ISP_XISO_HDR_SIZE + payload_len;
    buf = (uint8_t *)calloc(1u, total_len);
    if (!buf)
        return -ENOMEM;

    buf[0] = XRING_ISP_XISO_MAGIC_0;
    buf[1] = XRING_ISP_XISO_MAGIC_1;
    buf[2] = XRING_ISP_XISO_MAGIC_2;
    buf[3] = XRING_ISP_XISO_MAGIC_3;
    wr_u16_le(buf + 0x04u, XRING_ISP_XISO_VERSION);
    wr_u16_le(buf + 0x06u, preset->flags);
    wr_u32_le(buf + 0x08u, preset->profile_id);
    wr_u32_le(buf + 0x0Cu, XRING_ISP_XISO_HDR_SIZE);
    memcpy(buf + 0x10u, preset->name, XRING_ISP_NAME_MAX);
    memcpy(buf + 0x40u, preset->author, XRING_ISP_AUTHOR_MAX);

    wr_u32_le(buf + 0x60u, f32_to_canon_bits(preset->exposure_ev));
    wr_u32_le(buf + 0x64u, f32_to_canon_bits(preset->contrast));
    wr_u32_le(buf + 0x68u, f32_to_canon_bits(preset->saturation));
    wr_u32_le(buf + 0x6Cu, f32_to_canon_bits(preset->sharpness));
    wr_u32_le(buf + 0x70u, f32_to_canon_bits(preset->denoise_strength));
    wr_u32_le(buf + 0x74u, f32_to_canon_bits(preset->vignette_strength));
    for (i = 0u; i < 3u; ++i)
        wr_u32_le(buf + 0x78u + i * 4u, f32_to_canon_bits(preset->wb_gain[i]));
    for (i = 0u; i < 9u; ++i)
        wr_u32_le(buf + 0x84u + i * 4u, f32_to_canon_bits(preset->ccm[i]));
    wr_u32_le(buf + 0xA8u, f32_to_canon_bits(preset->lut_strength));
    wr_u32_le(buf + 0xACu, preset->tone_curve_points);
    for (i = 0u; i < XRING_ISP_TONE_CURVE_MAX_PTS; ++i)
        wr_u32_le(buf + 0xB0u + i * 4u, f32_to_canon_bits(preset->tone_curve[i]));

    wr_u16_le(buf + 0x134u, preset->lut_dim);
    wr_u16_le(buf + 0x136u, preset->lut_layout);
    wr_u16_le(buf + 0x138u, preset->lut_sample_fmt);
    wr_u16_le(buf + 0x13Au, preset->watermark_pos);
    wr_u32_le(buf + 0x13Cu, preset->lut_bytes);
    wr_u32_le(buf + 0x140u, preset->watermark_len);
    wr_u32_le(buf + 0x144u, f32_to_canon_bits(preset->watermark_opacity));
    wr_u32_le(buf + 0x148u, f32_to_canon_bits(preset->watermark_scale));

    if (preset->lut_bytes > 0u)
        memcpy(buf + XRING_ISP_XISO_HDR_SIZE, preset->lut_rgb8, preset->lut_bytes);
    if (preset->watermark_len > 0u)
        memcpy(buf + XRING_ISP_XISO_HDR_SIZE + preset->lut_bytes,
               preset->watermark_text, preset->watermark_len);

    pcrc = xring_isp_crc32(buf + XRING_ISP_XISO_HDR_SIZE, payload_len);
    wr_u32_le(buf + 0x14Cu, pcrc);

    /* header_crc32 covers [0..0x180) with header_crc32 and package_sha256 zeroed. */
    hcrc = xring_isp_crc32(buf, XRING_ISP_XISO_HDR_SIZE);
    wr_u32_le(buf + 0x150u, hcrc);

    /* package_sha256 covers [0..total_len) with package_sha256 field zeroed. */
    xring_isp_sha256(buf, total_len, info.package_sha256);
    memcpy(buf + 0x160u, info.package_sha256, XRING_ISP_SHA256_BYTES);

    info.header_crc32 = hcrc;
    info.payload_crc32 = pcrc;
    info.header_crc_ok = true;
    info.payload_crc_ok = true;
    info.sha256_ok = true;

    if (out_info)
        *out_info = info;
    *out_buf = buf;
    *out_len = total_len;
    return 0;
}

XRING_ISP_API int xring_isp_preset_decode_xiso(
    const uint8_t *data,
    size_t len,
    xring_isp_preset_t *out_preset,
    xring_isp_preset_info_t *out_info,
    xring_isp_diag_t *out_diag)
{
    uint8_t hdr_copy[XRING_ISP_XISO_HDR_SIZE];
    xring_isp_preset_t tmp;
    xring_isp_preset_info_t info;
    uint16_t ver, flags;
    uint32_t hdr_sz, lut_bytes, wm_bytes, stored_pcrc, stored_hcrc;
    uint32_t calc_pcrc, calc_hcrc;
    uint64_t expected_len;
    uint8_t calc_sha[XRING_ISP_SHA256_BYTES];
    xring_isp_sha256_ctx_t sctx;
    unsigned i;
    int rc;

    memset(&info, 0, sizeof(info));
    if (out_info)
        *out_info = info;
    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (!data || !out_preset) {
        set_diag(out_diag, 0u, "invalid decode_xiso arguments");
        return -EINVAL;
    }
    if (len < XRING_ISP_XISO_HDR_SIZE) {
        set_diag(out_diag, 0u, "XISO buffer truncated (< 384 bytes)");
        return -EBADMSG;
    }
    if (len > XRING_ISP_XISO_MAX_FILE_BYTES) {
        set_diag(out_diag, 0u, "XISO buffer exceeds 2 MiB ceiling");
        return -EFBIG;
    }
    if (data[0] != XRING_ISP_XISO_MAGIC_0 || data[1] != XRING_ISP_XISO_MAGIC_1 ||
        data[2] != XRING_ISP_XISO_MAGIC_2 || data[3] != XRING_ISP_XISO_MAGIC_3) {
        set_diag(out_diag, 0u, "bad XISO magic");
        return -EBADMSG;
    }

    ver = rd_u16_le(data + 0x04u);
    flags = rd_u16_le(data + 0x06u);
    hdr_sz = rd_u32_le(data + 0x0Cu);
    if (ver != XRING_ISP_XISO_VERSION || hdr_sz != XRING_ISP_XISO_HDR_SIZE) {
        set_diag(out_diag, 0u, "unsupported XISO version or header size");
        return -ENOTSUP;
    }

    if (rd_u32_le(data + 0x154u) != 0u ||
        rd_u32_le(data + 0x158u) != 0u ||
        rd_u32_le(data + 0x15Cu) != 0u) {
        set_diag(out_diag, 0u, "non-zero reserved words in XISO header");
        return -EBADMSG;
    }

    lut_bytes = rd_u32_le(data + 0x13Cu);
    wm_bytes = rd_u32_le(data + 0x140u);
    expected_len = (uint64_t)XRING_ISP_XISO_HDR_SIZE +
                   (uint64_t)lut_bytes +
                   (uint64_t)wm_bytes;
    if (expected_len != (uint64_t)len) {
        set_diag(out_diag, 0u, "XISO file length does not match header payload sizes");
        return -EBADMSG;
    }

    stored_pcrc = rd_u32_le(data + 0x14Cu);
    stored_hcrc = rd_u32_le(data + 0x150u);

    memcpy(hdr_copy, data, XRING_ISP_XISO_HDR_SIZE);
    memset(hdr_copy + 0x150u, 0, 4u);
    memset(hdr_copy + 0x160u, 0, XRING_ISP_SHA256_BYTES);
    calc_hcrc = xring_isp_crc32(hdr_copy, XRING_ISP_XISO_HDR_SIZE);

    calc_pcrc = xring_isp_crc32(data + XRING_ISP_XISO_HDR_SIZE,
                                len - XRING_ISP_XISO_HDR_SIZE);

    memcpy(hdr_copy + 0x150u, data + 0x150u, 4u); /* restore header_crc32; sha256 stays 0 */
    xring_isp_sha256_init(&sctx);
    xring_isp_sha256_update(&sctx, hdr_copy, XRING_ISP_XISO_HDR_SIZE);
    if (len > XRING_ISP_XISO_HDR_SIZE)
        xring_isp_sha256_update(&sctx, data + XRING_ISP_XISO_HDR_SIZE,
                                len - XRING_ISP_XISO_HDR_SIZE);
    xring_isp_sha256_final(&sctx, calc_sha);

    info.version = ver;
    info.flags = flags;
    info.header_crc32 = stored_hcrc;
    info.payload_crc32 = stored_pcrc;
    info.header_crc_ok = (calc_hcrc == stored_hcrc);
    info.payload_crc_ok = (calc_pcrc == stored_pcrc);
    info.sha256_ok = ct_memeq(calc_sha, data + 0x160u, XRING_ISP_SHA256_BYTES);
    memcpy(info.package_sha256, data + 0x160u, XRING_ISP_SHA256_BYTES);

    if (!info.header_crc_ok) {
        set_diag(out_diag, 0u, "XISO header CRC-32 mismatch (tampered header)");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (!info.payload_crc_ok) {
        set_diag(out_diag, 0u, "XISO payload CRC-32 mismatch (tampered payload)");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (!info.sha256_ok) {
        set_diag(out_diag, 0u, "XISO package SHA-256 mismatch (tampered image)");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }

    xring_isp_preset_init(&tmp);
    tmp.flags = flags;
    tmp.profile_id = rd_u32_le(data + 0x08u);
    memcpy(tmp.name, data + 0x10u, XRING_ISP_NAME_MAX);
    memcpy(tmp.author, data + 0x40u, XRING_ISP_AUTHOR_MAX);

    if (!bits_to_f32_strict(rd_u32_le(data + 0x60u), &tmp.exposure_ev) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x64u), &tmp.contrast) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x68u), &tmp.saturation) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x6Cu), &tmp.sharpness) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x70u), &tmp.denoise_strength) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x74u), &tmp.vignette_strength) ||
        !bits_to_f32_strict(rd_u32_le(data + 0xA8u), &tmp.lut_strength) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x144u), &tmp.watermark_opacity) ||
        !bits_to_f32_strict(rd_u32_le(data + 0x148u), &tmp.watermark_scale)) {
        set_diag(out_diag, 0u, "non-finite or non-canonical (-0.0) float in XISO header");
        rc = -EBADMSG;
        goto fail;
    }
    for (i = 0u; i < 3u; ++i) {
        if (!bits_to_f32_strict(rd_u32_le(data + 0x78u + i * 4u), &tmp.wb_gain[i])) {
            set_diag(out_diag, 0u, "invalid wb_gain float bits in XISO header");
            rc = -EBADMSG;
            goto fail;
        }
    }
    for (i = 0u; i < 9u; ++i) {
        if (!bits_to_f32_strict(rd_u32_le(data + 0x84u + i * 4u), &tmp.ccm[i])) {
            set_diag(out_diag, 0u, "invalid ccm float bits in XISO header");
            rc = -EBADMSG;
            goto fail;
        }
    }
    tmp.tone_curve_points = rd_u32_le(data + 0xACu);
    for (i = 0u; i < XRING_ISP_TONE_CURVE_MAX_PTS; ++i) {
        if (!bits_to_f32_strict(rd_u32_le(data + 0xB0u + i * 4u), &tmp.tone_curve[i])) {
            set_diag(out_diag, 0u, "invalid tone_curve float bits in XISO header");
            rc = -EBADMSG;
            goto fail;
        }
    }

    tmp.lut_dim = rd_u16_le(data + 0x134u);
    tmp.lut_layout = rd_u16_le(data + 0x136u);
    tmp.lut_sample_fmt = rd_u16_le(data + 0x138u);
    tmp.watermark_pos = rd_u16_le(data + 0x13Au);
    tmp.lut_bytes = lut_bytes;
    tmp.watermark_len = wm_bytes;

    if (wm_bytes > XRING_ISP_WATERMARK_MAX_BYTES) {
        set_diag(out_diag, 0u, "watermark_bytes exceeds 128-byte limit");
        rc = -ERANGE;
        goto fail;
    }
    if (lut_bytes > 0u) {
        tmp.lut_rgb8 = (uint8_t *)malloc(lut_bytes);
        if (!tmp.lut_rgb8) {
            rc = -ENOMEM;
            goto fail;
        }
        memcpy(tmp.lut_rgb8, data + XRING_ISP_XISO_HDR_SIZE, lut_bytes);
    }
    if (wm_bytes > 0u) {
        memcpy(tmp.watermark_text, data + XRING_ISP_XISO_HDR_SIZE + lut_bytes, wm_bytes);
        tmp.watermark_text[wm_bytes] = '\0';
    }

    {
        xring_isp_preset_info_t vinfo;
        rc = xring_isp_preset_validate(&tmp, &vinfo, out_diag);
        if (rc != 0)
            goto fail;
        vinfo.header_crc32 = stored_hcrc;
        vinfo.payload_crc32 = stored_pcrc;
        vinfo.header_crc_ok = true;
        vinfo.payload_crc_ok = true;
        vinfo.sha256_ok = true;
        memcpy(vinfo.package_sha256, calc_sha, XRING_ISP_SHA256_BYTES);
        if (out_info)
            *out_info = vinfo;
    }

    move_preset_into(out_preset, &tmp);
    return 0;

fail:
    if (out_info)
        *out_info = info;
    xring_isp_preset_free(&tmp);
    return rc;
}

/* ---------------- 8x8 Tile <-> Packed 64x64x64 & SetColorCube ----------- */

XRING_ISP_API int xring_isp_lut_tile8x8_to_cube64(
    const uint8_t *tile512_rgb8,
    size_t tile_len,
    uint8_t *out_cube64_rgb8,
    size_t out_cap)
{
    uint32_t b, g;
    if (!tile512_rgb8 || !out_cube64_rgb8)
        return -EINVAL;
    if (tile_len != XRING_ISP_LUT_COLORCUBE_BYTES)
        return -EBADMSG;
    if (out_cap < XRING_ISP_LUT_COLORCUBE_BYTES)
        return -ENOSPC;
    if (xring_isp_ranges_overlap(tile512_rgb8, XRING_ISP_LUT_COLORCUBE_BYTES,
                                 out_cube64_rgb8, XRING_ISP_LUT_COLORCUBE_BYTES))
        return -EINVAL;

    for (b = 0u; b < 64u; ++b) {
        uint32_t tx = b & 7u;
        uint32_t ty = b >> 3;
        for (g = 0u; g < 64u; ++g) {
            uint32_t py = ty * 64u + g;
            const uint8_t *src = tile512_rgb8 + ((size_t)py * 512u + (size_t)tx * 64u) * 3u;
            uint8_t *dst = out_cube64_rgb8 + ((size_t)b * 64u + (size_t)g) * 64u * 3u;
            memcpy(dst, src, 64u * 3u);
        }
    }
    return 0;
}

XRING_ISP_API int xring_isp_lut_cube64_to_tile8x8(
    const uint8_t *cube64_rgb8,
    size_t cube_len,
    uint8_t *out_tile512_rgb8,
    size_t out_cap)
{
    uint32_t b, g;
    if (!cube64_rgb8 || !out_tile512_rgb8)
        return -EINVAL;
    if (cube_len != XRING_ISP_LUT_COLORCUBE_BYTES)
        return -EBADMSG;
    if (out_cap < XRING_ISP_LUT_COLORCUBE_BYTES)
        return -ENOSPC;
    if (xring_isp_ranges_overlap(cube64_rgb8, XRING_ISP_LUT_COLORCUBE_BYTES,
                                 out_tile512_rgb8, XRING_ISP_LUT_COLORCUBE_BYTES))
        return -EINVAL;

    for (b = 0u; b < 64u; ++b) {
        uint32_t tx = b & 7u;
        uint32_t ty = b >> 3;
        for (g = 0u; g < 64u; ++g) {
            uint32_t py = ty * 64u + g;
            const uint8_t *src = cube64_rgb8 + ((size_t)b * 64u + (size_t)g) * 64u * 3u;
            uint8_t *dst = out_tile512_rgb8 + ((size_t)py * 512u + (size_t)tx * 64u) * 3u;
            memcpy(dst, src, 64u * 3u);
        }
    }
    return 0;
}

XRING_ISP_API int xring_isp_preset_export_colorcube(
    const xring_isp_preset_t *preset,
    xring_isp_lut_layout_t out_layout,
    bool bake_params,
    uint8_t *out_rgb24,
    size_t out_cap,
    uint8_t out_sha256[XRING_ISP_SHA256_BYTES])
{
    int rc;
    uint32_t b, g, r;

    if (!preset || !out_rgb24)
        return -EINVAL;
    if (out_layout != XRING_ISP_LUT_LAYOUT_CUBE_PACKED &&
        out_layout != XRING_ISP_LUT_LAYOUT_TILE_8X8_64)
        return -ENOTSUP;
    if (out_cap < XRING_ISP_LUT_COLORCUBE_BYTES)
        return -ENOSPC;

    rc = xring_isp_preset_validate(preset, NULL, NULL);
    if (rc != 0)
        return rc;

    if (preset->lut_rgb8 &&
        xring_isp_ranges_overlap(preset->lut_rgb8, preset->lut_bytes,
                                 out_rgb24, XRING_ISP_LUT_COLORCUBE_BYTES))
        return -EINVAL;
    if (out_sha256 &&
        xring_isp_ranges_overlap(out_sha256, XRING_ISP_SHA256_BYTES,
                                 out_rgb24, XRING_ISP_LUT_COLORCUBE_BYTES))
        return -EINVAL;

    /* Exact bit-preserving fast path when exporting an unmodified 64^3 LUT. */
    if (!bake_params &&
        (preset->flags & XRING_ISP_XISO_FLAG_HAS_LUT) != 0u &&
        preset->lut_dim == XRING_ISP_LUT_COLORCUBE_DIM &&
        preset->lut_strength == 1.0f) {
        if (preset->lut_layout == (uint16_t)out_layout) {
            memcpy(out_rgb24, preset->lut_rgb8, XRING_ISP_LUT_COLORCUBE_BYTES);
        } else if (out_layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED) {
            rc = xring_isp_lut_tile8x8_to_cube64(preset->lut_rgb8, preset->lut_bytes,
                                                 out_rgb24, out_cap);
            if (rc != 0)
                return rc;
        } else {
            rc = xring_isp_lut_cube64_to_tile8x8(preset->lut_rgb8, preset->lut_bytes,
                                                 out_rgb24, out_cap);
            if (rc != 0)
                return rc;
        }
        if (out_sha256)
            xring_isp_sha256(out_rgb24, XRING_ISP_LUT_COLORCUBE_BYTES, out_sha256);
        return 0;
    }

    for (b = 0u; b < 64u; ++b) {
        double fb = (double)b / 63.0;
        for (g = 0u; g < 64u; ++g) {
            double fg = (double)g / 63.0;
            for (r = 0u; r < 64u; ++r) {
                double in_rgb[3] = { (double)r / 63.0, fg, fb };
                double out_f[3];
                size_t off;
                eval_preset_unchecked(preset, bake_params, in_rgb, out_f);
                if (out_layout == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) {
                    uint32_t px = (b & 7u) * 64u + r;
                    uint32_t py = (b >> 3) * 64u + g;
                    off = ((size_t)py * 512u + (size_t)px) * 3u;
                } else {
                    off = (((size_t)b * 64u + (size_t)g) * 64u + (size_t)r) * 3u;
                }
                out_rgb24[off + 0u] = f64_to_u8(out_f[0]);
                out_rgb24[off + 1u] = f64_to_u8(out_f[1]);
                out_rgb24[off + 2u] = f64_to_u8(out_f[2]);
            }
        }
    }

    if (out_sha256)
        xring_isp_sha256(out_rgb24, XRING_ISP_LUT_COLORCUBE_BYTES, out_sha256);
    return 0;
}
