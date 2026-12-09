/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_lut3d.c - Independent 3D LUT (.cube, 512x512 8x8 Tile 64x64x64
 * Square CLUT, XL3D binary container), double-precision and pure-integer Q0.16
 * trilinear & tetrahedral interpolators, and quantitative PSNR evaluation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vdsp_lut3d.h"
#include "xring_vdsp_io.h"

#include <errno.h>
#include <locale.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_once_t g_lut_c_loc_once = PTHREAD_ONCE_INIT;
static locale_t g_lut_c_locale = (locale_t)0;

static void init_lut_c_locale(void)
{
    g_lut_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}

static void fallback_comma_to_dot(char *s)
{
    for (; *s != '\0'; ++s) {
        if (*s == ',')
            *s = '.';
    }
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static float canon_zero_f32(float v)
{
    return (v == 0.0f) ? 0.0f : v;
}

static double canon_zero_f64(double v)
{
    return (v == 0.0) ? 0.0 : v;
}

static bool is_valid_lut_title(const char title[XRING_VDSP_LUT_TITLE_MAX])
{
    size_t i;
    const char *nul = (const char *)memchr(title, '\0', XRING_VDSP_LUT_TITLE_MAX);
    if (!nul)
        return false;
    for (i = 0u; i < (size_t)(nul - title); ++i) {
        unsigned char c = (unsigned char)title[i];
        /* Disallow control chars (\n, \r, \t, etc.) and '"' to guarantee
         * unambiguous, injection-free Adobe .cube TITLE "..." round-trip. */
        if (c < 0x20u || c > 0x7Eu || c == '"')
            return false;
    }
    return true;
}

static uint32_t f32_to_u32(float v)
{
    uint32_t u = 0u;
    v = canon_zero_f32(v);
    memcpy(&u, &v, sizeof(u));
    return u;
}

static float u32_to_f32(uint32_t u)
{
    float v = 0.0f;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static double clamp01_f64(double x)
{
    if (x < 0.0)
        return 0.0;
    if (x > 1.0)
        return 1.0;
    return x;
}

static uint8_t round_f64_to_u8(double x)
{
    double c = clamp01_f64(x) * 255.0 + 0.5;
    int v = (int)c;
    if (v < 0)
        return 0u;
    if (v > 255)
        return 255u;
    return (uint8_t)v;
}

static uint16_t round_f64_to_u16(double x)
{
    double c = clamp01_f64(x) * 65535.0 + 0.5;
    long v = (long)c;
    if (v < 0)
        return 0u;
    if (v > 65535)
        return 65535u;
    return (uint16_t)v;
}

static void set_diag(xring_vdsp_lut_diag_t *diag, uint32_t line_no, const char *msg)
{
    if (!diag)
        return;
    diag->line_no = line_no;
    if (msg) {
        size_t n = strlen(msg);
        if (n >= sizeof(diag->message))
            n = sizeof(diag->message) - 1u;
        memcpy(diag->message, msg, n);
        diag->message[n] = '\0';
    } else {
        diag->message[0] = '\0';
    }
}

static size_t cube_entry_count(uint32_t dim)
{
    return (size_t)dim * (size_t)dim * (size_t)dim;
}

static size_t cube_idx(uint32_t dim, uint32_t r, uint32_t g, uint32_t b)
{
    return (((size_t)b * (size_t)dim + (size_t)g) * (size_t)dim + (size_t)r) * 3u;
}

XRING_VDSP_API void xring_vdsp_lut3d_init(xring_vdsp_lut3d_t *lut)
{
    if (!lut)
        return;
    memset(lut, 0, sizeof(*lut));
    lut->domain_min[0] = 0.0f;
    lut->domain_min[1] = 0.0f;
    lut->domain_min[2] = 0.0f;
    lut->domain_max[0] = 1.0f;
    lut->domain_max[1] = 1.0f;
    lut->domain_max[2] = 1.0f;
}

XRING_VDSP_API void xring_vdsp_lut3d_free(xring_vdsp_lut3d_t *lut)
{
    if (!lut)
        return;
    free(lut->rgb);
    xring_vdsp_lut3d_init(lut);
}

XRING_VDSP_API int xring_vdsp_lut3d_alloc(xring_vdsp_lut3d_t *lut, uint32_t dim)
{
    size_t floats;
    float *buf;

    if (!lut)
        return -EINVAL;
    if (dim < XRING_VDSP_LUT_MIN_DIM || dim > XRING_VDSP_LUT_MAX_DIM)
        return -ERANGE;

    floats = cube_entry_count(dim) * 3u;
    buf = (float *)calloc(floats, sizeof(float));
    if (!buf)
        return -ENOMEM;

    xring_vdsp_lut3d_free(lut);
    lut->dim = dim;
    lut->rgb = buf;
    return 0;
}

XRING_VDSP_API void xring_vdsp_lut3d_q16_init(xring_vdsp_lut3d_q16_t *q)
{
    if (!q)
        return;
    q->dim = 0u;
    q->rgb_q16 = NULL;
}

XRING_VDSP_API void xring_vdsp_lut3d_q16_free(xring_vdsp_lut3d_q16_t *q)
{
    if (!q)
        return;
    free(q->rgb_q16);
    q->dim = 0u;
    q->rgb_q16 = NULL;
}

XRING_VDSP_API int xring_vdsp_lut3d_validate(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_info_t *out_info)
{
    size_t total_floats, i;
    float min_v = 1.0f;
    float max_v = 0.0f;
    bool unit_dom = true;
    int c;

    if (!lut || !lut->rgb)
        return -EINVAL;
    if (lut->dim < XRING_VDSP_LUT_MIN_DIM || lut->dim > XRING_VDSP_LUT_MAX_DIM)
        return -ERANGE;

    for (c = 0; c < 3; ++c) {
        if (!xring_vdsp_isfinite_f32(lut->domain_min[c]) ||
            !xring_vdsp_isfinite_f32(lut->domain_max[c]))
            return -EBADMSG;
        if (lut->domain_min[c] < -1e6f || lut->domain_max[c] > 1e6f)
            return -ERANGE;
        if (!(lut->domain_min[c] < lut->domain_max[c]))
            return -ERANGE;
        if (lut->domain_min[c] != 0.0f || lut->domain_max[c] != 1.0f)
            unit_dom = false;
    }

    if (lut->title[0] != '\0') {
        if (!is_valid_lut_title(lut->title))
            return -EBADMSG;
    }

    total_floats = cube_entry_count(lut->dim) * 3u;
    for (i = 0u; i < total_floats; ++i) {
        float v = lut->rgb[i];
        if (!xring_vdsp_isfinite_f32(v))
            return -EBADMSG;
        if (v < 0.0f || v > 1.0f)
            return -ERANGE;
        if (v < min_v)
            min_v = v;
        if (v > max_v)
            max_v = v;
    }

    if (out_info) {
        memset(out_info, 0, sizeof(*out_info));
        out_info->dim = lut->dim;
        out_info->entries = (uint32_t)cube_entry_count(lut->dim);
        out_info->layout = (uint16_t)XRING_LUT_LAYOUT_CUBE_PACKED;
        out_info->sample_fmt = (uint16_t)XRING_LUT_FMT_RGB32_F32;
        out_info->min_val = min_v;
        out_info->max_val = max_v;
        out_info->unit_domain = unit_dom;
    }
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_prepare_q16(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut3d_q16_t *out_q16)
{
    xring_vdsp_lut_info_t info;
    size_t total_floats, i;
    uint16_t *qbuf;
    int rc;

    if (!lut || !out_q16)
        return -EINVAL;

    rc = xring_vdsp_lut3d_validate(lut, &info);
    if (rc != 0)
        return rc;
    if (!info.unit_domain)
        return -ERANGE; /* Q0.16 integer table expects normalized [0.0, 1.0] domain. */

    total_floats = cube_entry_count(lut->dim) * 3u;
    qbuf = (uint16_t *)malloc(total_floats * sizeof(uint16_t));
    if (!qbuf)
        return -ENOMEM;

    for (i = 0u; i < total_floats; ++i)
        qbuf[i] = round_f64_to_u16((double)lut->rgb[i]);

    xring_vdsp_lut3d_q16_free(out_q16);
    out_q16->dim = lut->dim;
    out_q16->rgb_q16 = qbuf;
    return 0;
}

/* Smoothstep S-curve in pure C11 (zero libm) for independent analytical presets. */
static double smooth_s_curve(double x, double strength)
{
    double s = x * x * (3.0 - 2.0 * x);
    return clamp01_f64(x + strength * (s - x));
}

XRING_VDSP_API int xring_vdsp_lut3d_generate_preset(
    xring_vdsp_lut_preset_t preset,
    uint32_t dim,
    xring_vdsp_lut3d_t *out_lut)
{
    uint32_t r, g, b;
    double inv;
    int rc;
    const char *title = NULL;

    if (!out_lut)
        return -EINVAL;

    switch (preset) {
    case XRING_LUT_PRESET_IDENTITY:    title = "XRING_OPEN_IDENTITY"; break;
    case XRING_LUT_PRESET_WARM_FILMIC: title = "XRING_OPEN_WARM_FILMIC"; break;
    case XRING_LUT_PRESET_COOL_SLATE:  title = "XRING_OPEN_COOL_SLATE"; break;
    case XRING_LUT_PRESET_MONO_REC709: title = "XRING_OPEN_MONO_REC709"; break;
    default: return -EINVAL;
    }

    rc = xring_vdsp_lut3d_alloc(out_lut, dim);
    if (rc != 0)
        return rc;

    memcpy(out_lut->title, title, strlen(title) + 1u);
    inv = 1.0 / (double)(dim - 1u);

    for (b = 0u; b < dim; ++b) {
        double bf = (double)b * inv;
        for (g = 0u; g < dim; ++g) {
            double gf = (double)g * inv;
            for (r = 0u; r < dim; ++r) {
                double rf = (double)r * inv;
                double out_r = rf, out_g = gf, out_b = bf;
                size_t idx = cube_idx(dim, r, g, b);

                if (preset == XRING_LUT_PRESET_WARM_FILMIC) {
                    /* Independent analytical warm contrast curve (zero vendor data). */
                    double cr = smooth_s_curve(rf, 0.25);
                    double cg = smooth_s_curve(gf, 0.22);
                    double cb = smooth_s_curve(bf, 0.20);
                    double mid_r = cr * (1.0 - cr);
                    double mid_b = cb * (1.0 - cb);
                    out_r = clamp01_f64(cr + 0.14 * mid_r);
                    out_g = clamp01_f64(cg + 0.04 * (cg * (1.0 - cg)));
                    out_b = clamp01_f64(cb - 0.12 * mid_b);
                } else if (preset == XRING_LUT_PRESET_COOL_SLATE) {
                    double cr = smooth_s_curve(rf, 0.18);
                    double cg = smooth_s_curve(gf, 0.20);
                    double cb = smooth_s_curve(bf, 0.24);
                    out_r = clamp01_f64(cr - 0.10 * (cr * (1.0 - cr)));
                    out_g = clamp01_f64(cg + 0.02 * (cg * (1.0 - cg)));
                    out_b = clamp01_f64(cb + 0.12 * (cb * (1.0 - cb)));
                } else if (preset == XRING_LUT_PRESET_MONO_REC709) {
                    double luma = 0.2126 * rf + 0.7152 * gf + 0.0722 * bf;
                    double c = smooth_s_curve(luma, 0.30);
                    out_r = c;
                    out_g = c;
                    out_b = c;
                }

                out_lut->rgb[idx + 0u] = (float)out_r;
                out_lut->rgb[idx + 1u] = (float)out_g;
                out_lut->rgb[idx + 2u] = (float)out_b;
            }
        }
    }
    return 0;
}

static bool is_space_char(char c)
{
    return c == ' ' || c == '\t';
}

static int split_ws_tokens(char *line, char *toks[], int max_toks)
{
    int count = 0;
    char *p = line;

    while (*p != '\0') {
        while (*p != '\0' && is_space_char(*p))
            ++p;
        if (*p == '\0')
            break;
        if (count >= max_toks)
            return -E2BIG;
        toks[count++] = p;
        while (*p != '\0' && !is_space_char(*p))
            ++p;
        if (*p != '\0')
            *p++ = '\0';
    }
    return count;
}

XRING_VDSP_API int xring_vdsp_lut3d_parse_cube(
    const uint8_t *data,
    size_t len,
    xring_vdsp_lut3d_t *out_lut,
    xring_vdsp_lut_diag_t *out_diag)
{
    xring_vdsp_lut3d_t tmp;
    size_t pos = 0u;
    uint32_t line_no = 0u;
    bool seen_size = false;
    bool seen_title = false;
    bool seen_dmin = false;
    bool seen_dmax = false;
    bool seen_data = false;
    size_t expected_entries = 0u;
    size_t got_entries = 0u;
    int rc;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (!data || len == 0u || !out_lut) {
        set_diag(out_diag, 0u, "null or empty input");
        return -EINVAL;
    }
    if (!xring_vdsp_is_valid_ascii(data, len, false)) {
        set_diag(out_diag, 0u, "non-ASCII or NUL byte in .cube file");
        return -EBADMSG;
    }

    xring_vdsp_lut3d_init(&tmp);

    while (pos < len) {
        size_t line_start = pos;
        size_t line_len;
        bool had_lf = false;
        char line_buf[256];
        char *p;

        ++line_no;
        while (pos < len && data[pos] != '\n')
            ++pos;
        line_len = pos - line_start;
        if (pos < len && data[pos] == '\n') {
            had_lf = true;
            ++pos;
        }
        if (had_lf && line_len > 0u && data[line_start + line_len - 1u] == '\r')
            --line_len;
        if (line_len > 0u && memchr(data + line_start, '\r', line_len) != NULL) {
            set_diag(out_diag, line_no, "bare CR character rejected in .cube");
            rc = -EBADMSG;
            goto fail;
        }

        {
            /* Skip arbitrarily long blank or '#' comment lines without hitting
             * the 255-byte directive/triplet buffer cap (ASCII already verified). */
            size_t lead = 0u;
            while (lead < line_len && is_space_char((char)data[line_start + lead]))
                ++lead;
            if (lead == line_len || data[line_start + lead] == '#')
                continue;
            line_start += lead;
            line_len -= lead;
            while (line_len > 0u && is_space_char((char)data[line_start + line_len - 1u]))
                --line_len;
        }

        if (line_len >= sizeof(line_buf)) {
            set_diag(out_diag, line_no, "line exceeds 255-byte limit");
            rc = -EBADMSG;
            goto fail;
        }
        memcpy(line_buf, data + line_start, line_len);
        line_buf[line_len] = '\0';

        p = line_buf;

        if (strncmp(p, "TITLE", 5u) == 0 && (p[5] == ' ' || p[5] == '\t')) {
            char *q1 = p + 5;
            char *q2;
            size_t tlen;
            if (seen_data || seen_title) {
                set_diag(out_diag, line_no, "duplicate TITLE or TITLE after data entries");
                rc = -EBADMSG;
                goto fail;
            }
            seen_title = true;
            while (*q1 != '\0' && is_space_char(*q1))
                ++q1;
            if (*q1 != '"') {
                set_diag(out_diag, line_no, "TITLE must be double-quoted");
                rc = -EBADMSG;
                goto fail;
            }
            ++q1;
            q2 = strchr(q1, '"');
            if (!q2 || q2[1] != '\0') {
                set_diag(out_diag, line_no, "malformed TITLE quotes or trailing characters");
                rc = -EBADMSG;
                goto fail;
            }
            tlen = (size_t)(q2 - q1);
            if (tlen >= sizeof(tmp.title)) {
                set_diag(out_diag, line_no, "TITLE exceeds 63 characters");
                rc = -ERANGE;
                goto fail;
            }
            memcpy(tmp.title, q1, tlen);
            tmp.title[tlen] = '\0';
            continue;
        }

        if (strncmp(p, "LUT_1D_SIZE", 11u) == 0 &&
            (p[11] == '\0' || is_space_char(p[11]))) {
            set_diag(out_diag, line_no, "1D LUT not supported (expected LUT_3D_SIZE)");
            rc = -ENOTSUP;
            goto fail;
        }

        if (strncmp(p, "LUT_3D_SIZE", 11u) == 0 &&
            (p[11] == ' ' || p[11] == '\t')) {
            char *toks[4];
            uint32_t dim = 0u;
            int nt;
            if (seen_size || seen_data) {
                set_diag(out_diag, line_no, "duplicate or misplaced LUT_3D_SIZE");
                rc = -EBADMSG;
                goto fail;
            }
            nt = split_ws_tokens(p, toks, 4);
            if (nt != 2) {
                set_diag(out_diag, line_no, "LUT_3D_SIZE expects exactly one integer");
                rc = -EBADMSG;
                goto fail;
            }
            rc = xring_vdsp_parse_u32_strict(
                toks[1], XRING_VDSP_LUT_MIN_DIM, XRING_VDSP_LUT_MAX_DIM, false, &dim);
            if (rc != 0) {
                set_diag(out_diag, line_no, "LUT_3D_SIZE out of range [2..65]");
                goto fail;
            }
            {
                /* Preserve title & domain bounds parsed before LUT_3D_SIZE. */
                float dmin[3], dmax[3];
                char title_save[XRING_VDSP_LUT_TITLE_MAX];
                memcpy(dmin, tmp.domain_min, sizeof(dmin));
                memcpy(dmax, tmp.domain_max, sizeof(dmax));
                memcpy(title_save, tmp.title, sizeof(title_save));
                rc = xring_vdsp_lut3d_alloc(&tmp, dim);
                if (rc != 0) {
                    set_diag(out_diag, line_no, "LUT allocation failed");
                    goto fail;
                }
                memcpy(tmp.domain_min, dmin, sizeof(dmin));
                memcpy(tmp.domain_max, dmax, sizeof(dmax));
                memcpy(tmp.title, title_save, sizeof(title_save));
            }
            seen_size = true;
            expected_entries = cube_entry_count(dim);
            continue;
        }

        if ((strncmp(p, "DOMAIN_MIN", 10u) == 0 || strncmp(p, "DOMAIN_MAX", 10u) == 0) &&
            (p[10] == ' ' || p[10] == '\t')) {
            bool is_min = (strncmp(p, "DOMAIN_MIN", 10u) == 0);
            char *toks[5];
            int nt, c;
            if (seen_data || (is_min ? seen_dmin : seen_dmax)) {
                set_diag(out_diag, line_no, "duplicate or misplaced DOMAIN_MIN/MAX");
                rc = -EBADMSG;
                goto fail;
            }
            nt = split_ws_tokens(p, toks, 5);
            if (nt != 4) {
                set_diag(out_diag, line_no, "DOMAIN_MIN/MAX expects 3 floats");
                rc = -EBADMSG;
                goto fail;
            }
            for (c = 0; c < 3; ++c) {
                double dv = 0.0;
                rc = xring_vdsp_parse_f64_strict(toks[c + 1], -1e6, 1e6, &dv);
                if (rc != 0) {
                    set_diag(out_diag, line_no, "invalid float in DOMAIN_MIN/MAX");
                    goto fail;
                }
                if (dv == 0.0)
                    dv = 0.0; /* Canonicalize -0.0 -> +0.0 */
                if (is_min)
                    tmp.domain_min[c] = (float)dv;
                else
                    tmp.domain_max[c] = (float)dv;
            }
            if (is_min)
                seen_dmin = true;
            else
                seen_dmax = true;
            continue;
        }

        /* Otherwise must be a numeric RGB triplet line. */
        if (!seen_size) {
            set_diag(out_diag, line_no, "unexpected token or data before LUT_3D_SIZE");
            rc = -EBADMSG;
            goto fail;
        }
        {
            char *toks[4];
            double vals[3];
            int nt, c;
            nt = split_ws_tokens(p, toks, 4);
            if (nt != 3) {
                set_diag(out_diag, line_no, "expected 3 RGB floats per data line");
                rc = -EBADMSG;
                goto fail;
            }
            if (got_entries >= expected_entries) {
                set_diag(out_diag, line_no, "extra data entries beyond LUT_3D_SIZE^3");
                rc = -EBADMSG;
                goto fail;
            }
            for (c = 0; c < 3; ++c) {
                rc = xring_vdsp_parse_f64_strict(toks[c], 0.0, 1.0, &vals[c]);
                if (rc != 0) {
                    set_diag(out_diag, line_no, "RGB value out of [0.0, 1.0] or non-finite");
                    goto fail;
                }
                if (vals[c] == 0.0)
                    vals[c] = 0.0; /* Canonicalize -0.0 -> +0.0 */
            }
            tmp.rgb[got_entries * 3u + 0u] = (float)vals[0];
            tmp.rgb[got_entries * 3u + 1u] = (float)vals[1];
            tmp.rgb[got_entries * 3u + 2u] = (float)vals[2];
            ++got_entries;
            seen_data = true;
        }
    }

    if (!seen_size) {
        set_diag(out_diag, line_no, "missing LUT_3D_SIZE");
        rc = -EBADMSG;
        goto fail;
    }
    if (got_entries != expected_entries) {
        set_diag(out_diag, line_no, "truncated .cube entry count");
        rc = -EBADMSG;
        goto fail;
    }

    rc = xring_vdsp_lut3d_validate(&tmp, NULL);
    if (rc != 0) {
        set_diag(out_diag, line_no, "invalid LUT domain or values");
        goto fail;
    }

    xring_vdsp_lut3d_free(out_lut);
    *out_lut = tmp;
    return 0;

fail:
    xring_vdsp_lut3d_free(&tmp);
    return rc;
}

XRING_VDSP_API int xring_vdsp_lut3d_emit_cube(
    const xring_vdsp_lut3d_t *lut,
    uint8_t **out_buf,
    size_t *out_len)
{
    size_t entries, i;
    size_t cap, pos = 0u;
    char *buf;
    int n, rc;

    if (out_buf)
        *out_buf = NULL;
    if (out_len)
        *out_len = 0u;
    if (!lut || !out_buf || !out_len)
        return -EINVAL;

    rc = xring_vdsp_lut3d_validate(lut, NULL);
    if (rc != 0)
        return rc;

    entries = cube_entry_count(lut->dim);
    /* Each triplet line "0.000000 0.000000 0.000000\n" is at most 32 bytes. */
    cap = 1024u + entries * 36u;
    buf = (char *)malloc(cap);
    if (!buf)
        return -ENOMEM;

    {
        char dmin_s[3][32], dmax_s[3][32];
        int c;
        locale_t prev_loc = (locale_t)0;
        bool need_fallback_dot = true;

        (void)pthread_once(&g_lut_c_loc_once, init_lut_c_locale);
        if (g_lut_c_locale != (locale_t)0) {
            prev_loc = uselocale(g_lut_c_locale);
            if (prev_loc != (locale_t)0)
                need_fallback_dot = false;
        }

        rc = 0;
        for (c = 0; c < 3; ++c) {
            double lo = canon_zero_f64((double)lut->domain_min[c]);
            double hi = canon_zero_f64((double)lut->domain_max[c]);
            double alo = (lo < 0.0) ? -lo : lo;
            double ahi = (hi < 0.0) ? -hi : hi;
            bool need_hi_prec = ((hi - lo) < 1e-4) ||
                                (alo > 0.0 && alo < 1e-4) ||
                                (ahi > 0.0 && ahi < 1e-4);
            int n1 = need_hi_prec
                ? snprintf(dmin_s[c], sizeof(dmin_s[c]), "%.9g", lo)
                : snprintf(dmin_s[c], sizeof(dmin_s[c]), "%.6f", lo);
            int n2 = need_hi_prec
                ? snprintf(dmax_s[c], sizeof(dmax_s[c]), "%.9g", hi)
                : snprintf(dmax_s[c], sizeof(dmax_s[c]), "%.6f", hi);
            if (n1 <= 0 || (size_t)n1 >= sizeof(dmin_s[c]) ||
                n2 <= 0 || (size_t)n2 >= sizeof(dmax_s[c])) {
                rc = -ENOSPC;
                break;
            }
            if (need_fallback_dot) {
                fallback_comma_to_dot(dmin_s[c]);
                fallback_comma_to_dot(dmax_s[c]);
            }
        }
        if (rc == 0) {
            n = snprintf(buf + pos, cap - pos,
                         "# Generated by libxring_vdsp_xrp (independent deterministic)\n"
                         "TITLE \"%s\"\n"
                         "DOMAIN_MIN %s %s %s\n"
                         "DOMAIN_MAX %s %s %s\n"
                         "LUT_3D_SIZE %u\n",
                         lut->title[0] ? lut->title : "XRING_OPEN_LUT3D",
                         dmin_s[0], dmin_s[1], dmin_s[2],
                         dmax_s[0], dmax_s[1], dmax_s[2],
                         lut->dim);
            if (n <= 0 || (size_t)n >= cap - pos) {
                rc = -ENOSPC;
            } else {
                pos += (size_t)n;
            }
        }
        for (i = 0u; rc == 0 && i < entries; ++i) {
            size_t line_start = pos;
            n = snprintf(buf + pos, cap - pos, "%.6f %.6f %.6f\n",
                         canon_zero_f64((double)lut->rgb[i * 3u + 0u]),
                         canon_zero_f64((double)lut->rgb[i * 3u + 1u]),
                         canon_zero_f64((double)lut->rgb[i * 3u + 2u]));
            if (n <= 0 || (size_t)n >= cap - pos) {
                rc = -ENOSPC;
                break;
            }
            if (need_fallback_dot)
                fallback_comma_to_dot(buf + line_start);
            pos += (size_t)n;
        }
        if (prev_loc != (locale_t)0)
            (void)uselocale(prev_loc);
        if (rc != 0) {
            free(buf);
            return rc;
        }
    }

    *out_buf = (uint8_t *)buf;
    *out_len = pos;
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_eval_f64(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_interp_t mode,
    const double in_rgb[3],
    double out_rgb[3])
{
    uint32_t dim, r0, g0, b0, r1, g1, b1;
    double sr, sg, sb, fr, fg, fb;
    const float *c000, *c100, *c010, *c110, *c001, *c101, *c011, *c111;
    int c;

    if (!lut || !lut->rgb || !in_rgb || !out_rgb)
        return -EINVAL;
    if (lut->dim < XRING_VDSP_LUT_MIN_DIM || lut->dim > XRING_VDSP_LUT_MAX_DIM)
        return -ERANGE;
    if (mode != XRING_LUT_INTERP_TRILINEAR && mode != XRING_LUT_INTERP_TETRAHEDRAL)
        return -EINVAL;

    for (c = 0; c < 3; ++c) {
        if (!xring_vdsp_isfinite_f64(in_rgb[c]))
            return -EINVAL;
        if (!xring_vdsp_isfinite_f32(lut->domain_min[c]) ||
            !xring_vdsp_isfinite_f32(lut->domain_max[c]))
            return -EBADMSG;
        if (!(lut->domain_min[c] < lut->domain_max[c]))
            return -ERANGE;
    }

    dim = lut->dim;
    {
        double u[3];
        for (c = 0; c < 3; ++c) {
            double span = (double)lut->domain_max[c] - (double)lut->domain_min[c];
            double norm;
            if (!xring_vdsp_isfinite_f64(span) || !(span > 0.0))
                return -EBADMSG;
            norm = (in_rgb[c] - (double)lut->domain_min[c]) / span;
            if (!xring_vdsp_isfinite_f64(norm))
                return -EBADMSG;
            u[c] = clamp01_f64(norm);
        }
        sr = u[0] * (double)(dim - 1u);
        sg = u[1] * (double)(dim - 1u);
        sb = u[2] * (double)(dim - 1u);
    }

    r0 = (uint32_t)sr;
    g0 = (uint32_t)sg;
    b0 = (uint32_t)sb;
    if (r0 >= dim - 1u) { r0 = dim - 1u; r1 = dim - 1u; fr = 0.0; } else { r1 = r0 + 1u; fr = sr - (double)r0; }
    if (g0 >= dim - 1u) { g0 = dim - 1u; g1 = dim - 1u; fg = 0.0; } else { g1 = g0 + 1u; fg = sg - (double)g0; }
    if (b0 >= dim - 1u) { b0 = dim - 1u; b1 = dim - 1u; fb = 0.0; } else { b1 = b0 + 1u; fb = sb - (double)b0; }

    c000 = lut->rgb + cube_idx(dim, r0, g0, b0);
    c100 = lut->rgb + cube_idx(dim, r1, g0, b0);
    c010 = lut->rgb + cube_idx(dim, r0, g1, b0);
    c110 = lut->rgb + cube_idx(dim, r1, g1, b0);
    c001 = lut->rgb + cube_idx(dim, r0, g0, b1);
    c101 = lut->rgb + cube_idx(dim, r1, g0, b1);
    c011 = lut->rgb + cube_idx(dim, r0, g1, b1);
    c111 = lut->rgb + cube_idx(dim, r1, g1, b1);

    if (mode == XRING_LUT_INTERP_TRILINEAR) {
        for (c = 0; c < 3; ++c) {
            double c00 = (double)c000[c] + fr * ((double)c100[c] - (double)c000[c]);
            double c10 = (double)c010[c] + fr * ((double)c110[c] - (double)c010[c]);
            double c01 = (double)c001[c] + fr * ((double)c101[c] - (double)c001[c]);
            double c11 = (double)c011[c] + fr * ((double)c111[c] - (double)c011[c]);
            double c0 = c00 + fg * (c10 - c00);
            double c1 = c01 + fg * (c11 - c01);
            double res = c0 + fb * (c1 - c0);
            if (!xring_vdsp_isfinite_f64(res))
                return -EBADMSG;
            out_rgb[c] = clamp01_f64(res);
        }
    } else {
        /* Standard ICC / Sakamoto 6-tetrahedra decomposition. */
        for (c = 0; c < 3; ++c) {
            double v000 = (double)c000[c];
            double v;
            if (fr >= fg) {
                if (fg >= fb) {
                    v = v000 + fr * ((double)c100[c] - v000)
                             + fg * ((double)c110[c] - (double)c100[c])
                             + fb * ((double)c111[c] - (double)c110[c]);
                } else if (fr >= fb) {
                    v = v000 + fr * ((double)c100[c] - v000)
                             + fb * ((double)c101[c] - (double)c100[c])
                             + fg * ((double)c111[c] - (double)c101[c]);
                } else {
                    v = v000 + fb * ((double)c001[c] - v000)
                             + fr * ((double)c101[c] - (double)c001[c])
                             + fg * ((double)c111[c] - (double)c101[c]);
                }
            } else {
                if (fb > fg) {
                    v = v000 + fb * ((double)c001[c] - v000)
                             + fg * ((double)c011[c] - (double)c001[c])
                             + fr * ((double)c111[c] - (double)c011[c]);
                } else if (fb > fr) {
                    v = v000 + fg * ((double)c010[c] - v000)
                             + fb * ((double)c011[c] - (double)c010[c])
                             + fr * ((double)c111[c] - (double)c011[c]);
                } else {
                    v = v000 + fg * ((double)c010[c] - v000)
                             + fr * ((double)c110[c] - (double)c010[c])
                             + fb * ((double)c111[c] - (double)c110[c]);
                }
            }
            if (!xring_vdsp_isfinite_f64(v))
                return -EBADMSG;
            out_rgb[c] = clamp01_f64(v);
        }
    }
    return 0;
}

static uint16_t clamp_i64_to_u16(int64_t v)
{
    if (v <= 0)
        return 0u;
    if (v >= 65535)
        return 65535u;
    return (uint16_t)v;
}

XRING_VDSP_API int xring_vdsp_lut3d_eval_q16_u16(
    const xring_vdsp_lut3d_q16_t *q16,
    xring_vdsp_lut_interp_t mode,
    uint16_t r,
    uint16_t g,
    uint16_t b,
    uint16_t *out_r,
    uint16_t *out_g,
    uint16_t *out_b)
{
    uint32_t dim, r0, g0, b0, r1, g1, b1;
    uint64_t sr, sg, sb;
    int64_t fr, fg, fb;
    const uint16_t *c000, *c100, *c010, *c110, *c001, *c101, *c011, *c111;
    uint16_t out[3];
    int c;

    if (!q16 || !q16->rgb_q16 || !out_r || !out_g || !out_b)
        return -EINVAL;
    if (q16->dim < XRING_VDSP_LUT_MIN_DIM || q16->dim > XRING_VDSP_LUT_MAX_DIM)
        return -ERANGE;
    if (mode != XRING_LUT_INTERP_TRILINEAR && mode != XRING_LUT_INTERP_TETRAHEDRAL)
        return -EINVAL;

    dim = q16->dim;
    sr = ((uint64_t)r * (uint64_t)(dim - 1u) * 65536ULL + 32767ULL) / 65535ULL;
    sg = ((uint64_t)g * (uint64_t)(dim - 1u) * 65536ULL + 32767ULL) / 65535ULL;
    sb = ((uint64_t)b * (uint64_t)(dim - 1u) * 65536ULL + 32767ULL) / 65535ULL;

    r0 = (uint32_t)(sr >> 16);
    g0 = (uint32_t)(sg >> 16);
    b0 = (uint32_t)(sb >> 16);
    if (r0 >= dim - 1u) { r0 = dim - 1u; r1 = dim - 1u; fr = 0; } else { r1 = r0 + 1u; fr = (int64_t)(sr & 0xFFFFu); }
    if (g0 >= dim - 1u) { g0 = dim - 1u; g1 = dim - 1u; fg = 0; } else { g1 = g0 + 1u; fg = (int64_t)(sg & 0xFFFFu); }
    if (b0 >= dim - 1u) { b0 = dim - 1u; b1 = dim - 1u; fb = 0; } else { b1 = b0 + 1u; fb = (int64_t)(sb & 0xFFFFu); }

    c000 = q16->rgb_q16 + cube_idx(dim, r0, g0, b0);
    c100 = q16->rgb_q16 + cube_idx(dim, r1, g0, b0);
    c010 = q16->rgb_q16 + cube_idx(dim, r0, g1, b0);
    c110 = q16->rgb_q16 + cube_idx(dim, r1, g1, b0);
    c001 = q16->rgb_q16 + cube_idx(dim, r0, g0, b1);
    c101 = q16->rgb_q16 + cube_idx(dim, r1, g0, b1);
    c011 = q16->rgb_q16 + cube_idx(dim, r0, g1, b1);
    c111 = q16->rgb_q16 + cube_idx(dim, r1, g1, b1);

    if (mode == XRING_LUT_INTERP_TRILINEAR) {
        for (c = 0; c < 3; ++c) {
            int64_t c00 = ((int64_t)c000[c] << 16) + fr * ((int64_t)c100[c] - (int64_t)c000[c]);
            int64_t c10 = ((int64_t)c010[c] << 16) + fr * ((int64_t)c110[c] - (int64_t)c010[c]);
            int64_t c01 = ((int64_t)c001[c] << 16) + fr * ((int64_t)c101[c] - (int64_t)c001[c]);
            int64_t c11 = ((int64_t)c011[c] << 16) + fr * ((int64_t)c111[c] - (int64_t)c011[c]);
            int64_t y0 = (c00 + 32768) >> 16;
            int64_t y1 = (c10 + 32768) >> 16;
            int64_t y2 = (c01 + 32768) >> 16;
            int64_t y3 = (c11 + 32768) >> 16;
            int64_t g0_val = ((y0 << 16) + fg * (y1 - y0) + 32768) >> 16;
            int64_t g1_val = ((y2 << 16) + fg * (y3 - y2) + 32768) >> 16;
            int64_t res = ((g0_val << 16) + fb * (g1_val - g0_val) + 32768) >> 16;
            out[c] = clamp_i64_to_u16(res);
        }
    } else {
        for (c = 0; c < 3; ++c) {
            int64_t v000 = (int64_t)c000[c];
            int64_t acc;
            if (fr >= fg) {
                if (fg >= fb) {
                    acc = (v000 << 16) + fr * ((int64_t)c100[c] - v000)
                                       + fg * ((int64_t)c110[c] - (int64_t)c100[c])
                                       + fb * ((int64_t)c111[c] - (int64_t)c110[c]);
                } else if (fr >= fb) {
                    acc = (v000 << 16) + fr * ((int64_t)c100[c] - v000)
                                       + fb * ((int64_t)c101[c] - (int64_t)c100[c])
                                       + fg * ((int64_t)c111[c] - (int64_t)c101[c]);
                } else {
                    acc = (v000 << 16) + fb * ((int64_t)c001[c] - v000)
                                       + fr * ((int64_t)c101[c] - (int64_t)c001[c])
                                       + fg * ((int64_t)c111[c] - (int64_t)c101[c]);
                }
            } else {
                if (fb > fg) {
                    acc = (v000 << 16) + fb * ((int64_t)c001[c] - v000)
                                       + fg * ((int64_t)c011[c] - (int64_t)c001[c])
                                       + fr * ((int64_t)c111[c] - (int64_t)c011[c]);
                } else if (fb > fr) {
                    acc = (v000 << 16) + fg * ((int64_t)c010[c] - v000)
                                       + fb * ((int64_t)c011[c] - (int64_t)c010[c])
                                       + fr * ((int64_t)c111[c] - (int64_t)c011[c]);
                } else {
                    acc = (v000 << 16) + fg * ((int64_t)c010[c] - v000)
                                       + fr * ((int64_t)c110[c] - (int64_t)c010[c])
                                       + fb * ((int64_t)c111[c] - (int64_t)c110[c]);
                }
            }
            out[c] = clamp_i64_to_u16((acc + 32768) >> 16);
        }
    }

    *out_r = out[0];
    *out_g = out[1];
    *out_b = out[2];
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_eval_q16_u8(
    const xring_vdsp_lut3d_q16_t *q16,
    xring_vdsp_lut_interp_t mode,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    uint16_t or16 = 0u, og16 = 0u, ob16 = 0u;
    int rc;

    if (!out_r || !out_g || !out_b)
        return -EINVAL;

    rc = xring_vdsp_lut3d_eval_q16_u16(
        q16, mode,
        (uint16_t)((uint32_t)r * 257u),
        (uint16_t)((uint32_t)g * 257u),
        (uint16_t)((uint32_t)b * 257u),
        &or16, &og16, &ob16);
    if (rc != 0)
        return rc;

    *out_r = (uint8_t)(((uint32_t)or16 * 255u + 32767u) / 65535u);
    *out_g = (uint8_t)(((uint32_t)og16 * 255u + 32767u) / 65535u);
    *out_b = (uint8_t)(((uint32_t)ob16 * 255u + 32767u) / 65535u);
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_resample(
    const xring_vdsp_lut3d_t *src,
    uint32_t target_dim,
    xring_vdsp_lut_interp_t mode,
    xring_vdsp_lut3d_t *out_dst)
{
    xring_vdsp_lut3d_t tmp;
    uint32_t r, g, b;
    double inv;
    int rc;

    if (!src || !out_dst)
        return -EINVAL;
    rc = xring_vdsp_lut3d_validate(src, NULL);
    if (rc != 0)
        return rc;

    xring_vdsp_lut3d_init(&tmp);
    rc = xring_vdsp_lut3d_alloc(&tmp, target_dim);
    if (rc != 0)
        return rc;
    memcpy(tmp.title, src->title, sizeof(tmp.title));

    inv = 1.0 / (double)(target_dim - 1u);
    for (b = 0u; b < target_dim; ++b) {
        for (g = 0u; g < target_dim; ++g) {
            for (r = 0u; r < target_dim; ++r) {
                double in_rgb[3], out_rgb[3];
                size_t idx = cube_idx(target_dim, r, g, b);
                in_rgb[0] = (double)r * inv;
                in_rgb[1] = (double)g * inv;
                in_rgb[2] = (double)b * inv;
                rc = xring_vdsp_lut3d_eval_f64(src, mode, in_rgb, out_rgb);
                if (rc != 0) {
                    xring_vdsp_lut3d_free(&tmp);
                    return rc;
                }
                tmp.rgb[idx + 0u] = (float)out_rgb[0];
                tmp.rgb[idx + 1u] = (float)out_rgb[1];
                tmp.rgb[idx + 2u] = (float)out_rgb[2];
            }
        }
    }

    xring_vdsp_lut3d_free(out_dst);
    *out_dst = tmp;
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_to_tile8x8_rgb8(
    const xring_vdsp_lut3d_t *lut,
    uint8_t *out_rgb512,
    size_t out_cap)
{
    xring_vdsp_lut_info_t info;
    xring_vdsp_lut3d_t resampled;
    const xring_vdsp_lut3d_t *src = lut;
    uint32_t r, g, b;
    int rc;

    if (!lut || !out_rgb512)
        return -EINVAL;
    if (out_cap < XRING_VDSP_LUT_TILE8X8_BYTES)
        return -ENOSPC;

    rc = xring_vdsp_lut3d_validate(lut, &info);
    if (rc != 0)
        return rc;

    xring_vdsp_lut3d_init(&resampled);
    if (lut->dim != XRING_VDSP_LUT_TILE8X8_DIM || !info.unit_domain) {
        rc = xring_vdsp_lut3d_resample(
            lut, XRING_VDSP_LUT_TILE8X8_DIM, XRING_LUT_INTERP_TETRAHEDRAL, &resampled);
        if (rc != 0)
            return rc;
        src = &resampled;
    }

    /* Verified OS4 / 8x8 Tile layout:
     *   tile_x = b & 7, tile_y = b >> 3
     *   px = tile_x * 64 + r, py = tile_y * 64 + g */
    for (b = 0u; b < 64u; ++b) {
        uint32_t tile_x = b & 7u;
        uint32_t tile_y = b >> 3;
        for (g = 0u; g < 64u; ++g) {
            uint32_t py = tile_y * 64u + g;
            for (r = 0u; r < 64u; ++r) {
                uint32_t px = tile_x * 64u + r;
                size_t dst_off = ((size_t)py * 512u + (size_t)px) * 3u;
                size_t src_off = cube_idx(64u, r, g, b);
                out_rgb512[dst_off + 0u] = round_f64_to_u8((double)src->rgb[src_off + 0u]);
                out_rgb512[dst_off + 1u] = round_f64_to_u8((double)src->rgb[src_off + 1u]);
                out_rgb512[dst_off + 2u] = round_f64_to_u8((double)src->rgb[src_off + 2u]);
            }
        }
    }

    xring_vdsp_lut3d_free(&resampled);
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_from_tile8x8_rgb8(
    const uint8_t *rgb512,
    size_t len,
    xring_vdsp_lut3d_t *out_lut)
{
    xring_vdsp_lut3d_t tmp;
    uint32_t r, g, b;
    int rc;

    if (!rgb512 || !out_lut)
        return -EINVAL;
    if (len != XRING_VDSP_LUT_TILE8X8_BYTES)
        return -EBADMSG;

    xring_vdsp_lut3d_init(&tmp);
    rc = xring_vdsp_lut3d_alloc(&tmp, XRING_VDSP_LUT_TILE8X8_DIM);
    if (rc != 0)
        return rc;
    memcpy(tmp.title, "XRING_TILE8X8_64", 17u);

    for (b = 0u; b < 64u; ++b) {
        uint32_t tile_x = b & 7u;
        uint32_t tile_y = b >> 3;
        for (g = 0u; g < 64u; ++g) {
            uint32_t py = tile_y * 64u + g;
            for (r = 0u; r < 64u; ++r) {
                uint32_t px = tile_x * 64u + r;
                size_t src_off = ((size_t)py * 512u + (size_t)px) * 3u;
                size_t dst_off = cube_idx(64u, r, g, b);
                tmp.rgb[dst_off + 0u] = (float)((double)rgb512[src_off + 0u] / 255.0);
                tmp.rgb[dst_off + 1u] = (float)((double)rgb512[src_off + 1u] / 255.0);
                tmp.rgb[dst_off + 2u] = (float)((double)rgb512[src_off + 2u] / 255.0);
            }
        }
    }

    xring_vdsp_lut3d_free(out_lut);
    *out_lut = tmp;
    return 0;
}

static size_t sample_fmt_bytes(xring_vdsp_lut_sample_fmt_t fmt)
{
    switch (fmt) {
    case XRING_LUT_FMT_RGB8_U8:   return 1u;
    case XRING_LUT_FMT_RGB16_U16: return 2u;
    case XRING_LUT_FMT_RGB32_F32: return 4u;
    default: return 0u;
    }
}

static uint32_t compute_lut_hdr_crc32(const uint8_t hdr[XRING_VDSP_LUT_BIN_HDR_SIZE])
{
    const uint8_t zero4[4] = {0u, 0u, 0u, 0u};
    uint32_t crc;
    /* header_crc32 is at offset 0x30 (48..51). */
    crc = xring_vdsp_crc32_update(0u, hdr, 48u);
    crc = xring_vdsp_crc32_update(crc, zero4, 4u);
    crc = xring_vdsp_crc32_update(crc, hdr + 52u, 12u);
    return crc;
}

XRING_VDSP_API int xring_vdsp_lut3d_encode_bin(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_layout_t layout,
    xring_vdsp_lut_sample_fmt_t sample_fmt,
    uint8_t **out_buf,
    size_t *out_len)
{
    size_t elem_sz, entries, payload_bytes, total_bytes;
    uint8_t *buf;
    uint8_t *payload;
    uint32_t pcrc, hcrc;
    xring_vdsp_lut_info_t vinfo;
    uint32_t bin_flags;
    int rc, c;

    if (out_buf)
        *out_buf = NULL;
    if (out_len)
        *out_len = 0u;
    if (!lut || !out_buf || !out_len)
        return -EINVAL;

    rc = xring_vdsp_lut3d_validate(lut, &vinfo);
    if (rc != 0)
        return rc;
    bin_flags = XRING_VDSP_LUT_BIN_FLAG_UNIT |
                (vinfo.unit_domain ? XRING_VDSP_LUT_BIN_FLAG_DOM_UNIT : 0u);

    elem_sz = sample_fmt_bytes(sample_fmt);
    if (elem_sz == 0u)
        return -EINVAL;
    if (layout != XRING_LUT_LAYOUT_CUBE_PACKED && layout != XRING_LUT_LAYOUT_TILE_8X8_64)
        return -EINVAL;
    if (layout == XRING_LUT_LAYOUT_TILE_8X8_64 && lut->dim != XRING_VDSP_LUT_TILE8X8_DIM)
        return -EINVAL;

    entries = cube_entry_count(lut->dim);
    payload_bytes = entries * 3u * elem_sz;
    total_bytes = XRING_VDSP_LUT_BIN_HDR_SIZE + payload_bytes;

    buf = (uint8_t *)calloc(1u, total_bytes);
    if (!buf)
        return -ENOMEM;
    payload = buf + XRING_VDSP_LUT_BIN_HDR_SIZE;

    if (layout == XRING_LUT_LAYOUT_CUBE_PACKED) {
        size_t i, nvals = entries * 3u;
        for (i = 0u; i < nvals; ++i) {
            if (sample_fmt == XRING_LUT_FMT_RGB8_U8) {
                payload[i] = round_f64_to_u8((double)lut->rgb[i]);
            } else if (sample_fmt == XRING_LUT_FMT_RGB16_U16) {
                wr_le16(payload + i * 2u, round_f64_to_u16((double)lut->rgb[i]));
            } else {
                wr_le32(payload + i * 4u, f32_to_u32(lut->rgb[i]));
            }
        }
    } else {
        uint32_t r, g, b;
        for (b = 0u; b < 64u; ++b) {
            uint32_t tx = b & 7u;
            uint32_t ty = b >> 3;
            for (g = 0u; g < 64u; ++g) {
                uint32_t py = ty * 64u + g;
                for (r = 0u; r < 64u; ++r) {
                    uint32_t px = tx * 64u + r;
                    size_t src_off = cube_idx(64u, r, g, b);
                    size_t dst_pix = ((size_t)py * 512u + (size_t)px) * 3u;
                    for (c = 0; c < 3; ++c) {
                        float fv = lut->rgb[src_off + (size_t)c];
                        if (sample_fmt == XRING_LUT_FMT_RGB8_U8) {
                            payload[dst_pix + (size_t)c] = round_f64_to_u8((double)fv);
                        } else if (sample_fmt == XRING_LUT_FMT_RGB16_U16) {
                            wr_le16(payload + (dst_pix + (size_t)c) * 2u, round_f64_to_u16((double)fv));
                        } else {
                            wr_le32(payload + (dst_pix + (size_t)c) * 4u, f32_to_u32(fv));
                        }
                    }
                }
            }
        }
    }

    pcrc = xring_vdsp_crc32(payload, payload_bytes);

    buf[0] = (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_0;
    buf[1] = (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_1;
    buf[2] = (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_2;
    buf[3] = (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_3;
    wr_le16(buf + 4u, XRING_VDSP_LUT_BIN_VERSION);
    wr_le16(buf + 6u, (uint16_t)layout);
    wr_le16(buf + 8u, (uint16_t)lut->dim);
    wr_le16(buf + 10u, (uint16_t)sample_fmt);
    wr_le32(buf + 12u, bin_flags);
    for (c = 0; c < 3; ++c) {
        wr_le32(buf + 16u + (size_t)c * 4u, f32_to_u32(lut->domain_min[c]));
        wr_le32(buf + 28u + (size_t)c * 4u, f32_to_u32(lut->domain_max[c]));
    }
    wr_le32(buf + 40u, (uint32_t)payload_bytes);
    wr_le32(buf + 44u, pcrc);
    wr_le32(buf + 48u, 0u);
    hcrc = compute_lut_hdr_crc32(buf);
    wr_le32(buf + 48u, hcrc);

    *out_buf = buf;
    *out_len = total_bytes;
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_decode_bin(
    const uint8_t *data,
    size_t len,
    xring_vdsp_lut3d_t *out_lut,
    xring_vdsp_lut_info_t *out_info)
{
    uint16_t version, layout, dim, sample_fmt;
    uint32_t flags, payload_bytes, payload_crc, header_crc;
    size_t elem_sz, expected_bytes;
    xring_vdsp_lut3d_t tmp;
    xring_vdsp_lut_info_t info;
    const uint8_t *payload;
    int rc, c;

    if (!data || !out_lut)
        return -EINVAL;
    if (len < XRING_VDSP_LUT_BIN_HDR_SIZE)
        return -EBADMSG;

    if (data[0] != (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_0 ||
        data[1] != (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_1 ||
        data[2] != (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_2 ||
        data[3] != (uint8_t)XRING_VDSP_LUT_BIN_MAGIC_3)
        return -EBADMSG;

    version       = rd_le16(data + 4u);
    layout        = rd_le16(data + 6u);
    dim           = rd_le16(data + 8u);
    sample_fmt    = rd_le16(data + 10u);
    flags         = rd_le32(data + 12u);
    payload_bytes = rd_le32(data + 40u);
    payload_crc   = rd_le32(data + 44u);
    header_crc    = rd_le32(data + 48u);

    if (rd_le32(data + 52u) != 0u || rd_le32(data + 56u) != 0u || rd_le32(data + 60u) != 0u)
        return -EBADMSG;
    if (compute_lut_hdr_crc32(data) != header_crc)
        return -EBADMSG;
    if (version != XRING_VDSP_LUT_BIN_VERSION)
        return -ENOTSUP;
    if ((flags & ~XRING_VDSP_LUT_BIN_VALID_FLAGS) != 0u ||
        (flags & XRING_VDSP_LUT_BIN_FLAG_UNIT) == 0u)
        return -EBADMSG;
    if (dim < XRING_VDSP_LUT_MIN_DIM || dim > XRING_VDSP_LUT_MAX_DIM)
        return -ERANGE;
    if (layout != XRING_LUT_LAYOUT_CUBE_PACKED && layout != XRING_LUT_LAYOUT_TILE_8X8_64)
        return -EBADMSG;
    if (layout == XRING_LUT_LAYOUT_TILE_8X8_64 && dim != XRING_VDSP_LUT_TILE8X8_DIM)
        return -EBADMSG;

    elem_sz = sample_fmt_bytes((xring_vdsp_lut_sample_fmt_t)sample_fmt);
    if (elem_sz == 0u)
        return -EBADMSG;

    expected_bytes = cube_entry_count(dim) * 3u * elem_sz;
    if ((size_t)payload_bytes != expected_bytes ||
        len != XRING_VDSP_LUT_BIN_HDR_SIZE + expected_bytes)
        return -EBADMSG;

    payload = data + XRING_VDSP_LUT_BIN_HDR_SIZE;
    if (xring_vdsp_crc32(payload, expected_bytes) != payload_crc)
        return -EBADMSG;

    xring_vdsp_lut3d_init(&tmp);
    rc = xring_vdsp_lut3d_alloc(&tmp, dim);
    if (rc != 0)
        return rc;

    for (c = 0; c < 3; ++c) {
        tmp.domain_min[c] = canon_zero_f32(u32_to_f32(rd_le32(data + 16u + (size_t)c * 4u)));
        tmp.domain_max[c] = canon_zero_f32(u32_to_f32(rd_le32(data + 28u + (size_t)c * 4u)));
    }
    memcpy(tmp.title, "XRING_XL3D_BIN", 15u);

    if (layout == XRING_LUT_LAYOUT_CUBE_PACKED) {
        size_t i, nvals = cube_entry_count(dim) * 3u;
        for (i = 0u; i < nvals; ++i) {
            if (sample_fmt == XRING_LUT_FMT_RGB8_U8) {
                tmp.rgb[i] = (float)((double)payload[i] / 255.0);
            } else if (sample_fmt == XRING_LUT_FMT_RGB16_U16) {
                tmp.rgb[i] = (float)((double)rd_le16(payload + i * 2u) / 65535.0);
            } else {
                tmp.rgb[i] = canon_zero_f32(u32_to_f32(rd_le32(payload + i * 4u)));
            }
        }
    } else {
        uint32_t r, g, b;
        for (b = 0u; b < 64u; ++b) {
            uint32_t tx = b & 7u;
            uint32_t ty = b >> 3;
            for (g = 0u; g < 64u; ++g) {
                uint32_t py = ty * 64u + g;
                for (r = 0u; r < 64u; ++r) {
                    uint32_t px = tx * 64u + r;
                    size_t dst_off = cube_idx(64u, r, g, b);
                    size_t src_pix = ((size_t)py * 512u + (size_t)px) * 3u;
                    for (c = 0; c < 3; ++c) {
                        if (sample_fmt == XRING_LUT_FMT_RGB8_U8) {
                            tmp.rgb[dst_off + (size_t)c] = (float)((double)payload[src_pix + (size_t)c] / 255.0);
                        } else if (sample_fmt == XRING_LUT_FMT_RGB16_U16) {
                            tmp.rgb[dst_off + (size_t)c] =
                                (float)((double)rd_le16(payload + (src_pix + (size_t)c) * 2u) / 65535.0);
                        } else {
                            tmp.rgb[dst_off + (size_t)c] =
                                canon_zero_f32(u32_to_f32(rd_le32(payload + (src_pix + (size_t)c) * 4u)));
                        }
                    }
                }
            }
        }
    }

    rc = xring_vdsp_lut3d_validate(&tmp, &info);
    if (rc != 0) {
        xring_vdsp_lut3d_free(&tmp);
        return rc;
    }
    if (((flags & XRING_VDSP_LUT_BIN_FLAG_DOM_UNIT) != 0u) != info.unit_domain) {
        xring_vdsp_lut3d_free(&tmp);
        return -EBADMSG;
    }

    if (out_info) {
        info.layout = layout;
        info.sample_fmt = sample_fmt;
        info.payload_crc32 = payload_crc;
        info.has_crc32 = true;
        *out_info = info;
    }

    xring_vdsp_lut3d_free(out_lut);
    *out_lut = tmp;
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_apply_rgb8(
    const xring_vdsp_lut3d_t *lut,
    xring_vdsp_lut_interp_t mode,
    bool use_fixed_q16,
    const uint8_t *in_rgb8,
    uint8_t *out_rgb8,
    size_t pixel_count)
{
    size_t i;
    int rc;

    if (!lut || !in_rgb8 || !out_rgb8 || pixel_count == 0u)
        return -EINVAL;
    if (pixel_count > (SIZE_MAX / 3u))
        return -EOVERFLOW;
    /* Permit exact in-place (in_rgb8 == out_rgb8) or strictly disjoint buffers;
     * reject partial byte-shifted overlap that corrupts unread pixels. */
    if (in_rgb8 != out_rgb8) {
        size_t nbytes = pixel_count * 3u;
        uintptr_t ia = (uintptr_t)in_rgb8;
        uintptr_t oa = (uintptr_t)out_rgb8;
        if ((ia < oa && oa - ia < nbytes) || (oa < ia && ia - oa < nbytes))
            return -EINVAL;
    }
    rc = xring_vdsp_lut3d_validate(lut, NULL);
    if (rc != 0)
        return rc;

    if (use_fixed_q16) {
        xring_vdsp_lut3d_q16_t q16;
        xring_vdsp_lut3d_q16_init(&q16);
        rc = xring_vdsp_lut3d_prepare_q16(lut, &q16);
        if (rc != 0)
            return rc;
        for (i = 0u; i < pixel_count; ++i) {
            size_t o = i * 3u;
            rc = xring_vdsp_lut3d_eval_q16_u8(
                &q16, mode,
                in_rgb8[o + 0u], in_rgb8[o + 1u], in_rgb8[o + 2u],
                &out_rgb8[o + 0u], &out_rgb8[o + 1u], &out_rgb8[o + 2u]);
            if (rc != 0) {
                xring_vdsp_lut3d_q16_free(&q16);
                return rc;
            }
        }
        xring_vdsp_lut3d_q16_free(&q16);
    } else {
        for (i = 0u; i < pixel_count; ++i) {
            double in_d[3], out_d[3];
            size_t o = i * 3u;
            in_d[0] = (double)in_rgb8[o + 0u] / 255.0;
            in_d[1] = (double)in_rgb8[o + 1u] / 255.0;
            in_d[2] = (double)in_rgb8[o + 2u] / 255.0;
            rc = xring_vdsp_lut3d_eval_f64(lut, mode, in_d, out_d);
            if (rc != 0)
                return rc;
            out_rgb8[o + 0u] = round_f64_to_u8(out_d[0]);
            out_rgb8[o + 1u] = round_f64_to_u8(out_d[1]);
            out_rgb8[o + 2u] = round_f64_to_u8(out_d[2]);
        }
    }
    return 0;
}

XRING_VDSP_API int xring_vdsp_lut3d_compare_rgb8(
    const uint8_t *ref_rgb8,
    const uint8_t *test_rgb8,
    size_t pixel_count,
    xring_vdsp_lut_metrics_t *out_metrics)
{
    size_t i, n;
    uint64_t sum_abs = 0u;
    uint64_t sum_sq = 0u;
    uint32_t max_e = 0u;

    if (!ref_rgb8 || !test_rgb8 || pixel_count == 0u || !out_metrics)
        return -EINVAL;
    if (pixel_count > (SIZE_MAX / 3u))
        return -EOVERFLOW;

    n = pixel_count * 3u;
    for (i = 0u; i < n; ++i) {
        int diff = (int)ref_rgb8[i] - (int)test_rgb8[i];
        uint32_t ad = (diff < 0) ? (uint32_t)(-diff) : (uint32_t)diff;
        if (ad > max_e)
            max_e = ad;
        sum_abs += (uint64_t)ad;
        sum_sq += (uint64_t)ad * (uint64_t)ad;
    }

    memset(out_metrics, 0, sizeof(*out_metrics));
    out_metrics->pixel_count = (uint64_t)pixel_count;
    out_metrics->max_abs_err = max_e;
    out_metrics->mae = (double)sum_abs / (double)n;
    out_metrics->mse = (double)sum_sq / (double)n;
    out_metrics->rmse = xring_vdsp_sqrt(out_metrics->mse);
    if (sum_sq == 0u) {
        out_metrics->exact_match = true;
        out_metrics->psnr_db = 999.999; /* Finite JSON-safe sentinel for infinite PSNR */
    } else {
        out_metrics->exact_match = false;
        out_metrics->psnr_db = 10.0 * xring_vdsp_log10((255.0 * 255.0) / out_metrics->mse);
    }
    return 0;
}
