/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_cs35l43.c - Independent CS35L43 speaker safe tuning parser
 * (KV .conf and minimal bounded JSON), RBJ biquad WMDR builder, and
 * fail-closed hardware safety validator (VBST <= 64%, gain <= 0.0 dB).
 */
#include "xring_csdsp.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    if (!buf || cap == 0u)
        return;
    va_start(ap, fmt);
    (void)vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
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

static int32_t rd_le32s(const uint8_t *p)
{
    uint32_t u = rd_le32(p);
    int32_t s = 0;
    memcpy(&s, &u, sizeof(s));
    return s;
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

static void wr_le32s(uint8_t *p, int32_t s)
{
    uint32_t u = 0u;
    memcpy(&u, &s, sizeof(u));
    wr_le32(p, u);
}

static bool is_supported_sr(uint32_t sr)
{
    return sr == 44100u || sr == 48000u || sr == 96000u || sr == 192000u;
}

static bool is_valid_profile_name(const char *s)
{
    size_t i, n;
    if (!s || s[0] == '\0')
        return false;
    n = strlen(s);
    if (n >= 64u)
        return false;
    for (i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

static bool f64_is_finite_local(double v)
{
    uint64_t bits = 0u;
    memcpy(&bits, &v, sizeof(bits));
    return ((bits >> 52) & 0x7FFu) != 0x7FFu;
}

static int canonicalize_band_params(const xring_cs35l43_band_cfg_t *b, uint32_t sr,
                                    uint32_t *out_fmhz, uint32_t *out_qx,
                                    int32_t *out_gmdb, uint32_t idx,
                                    char *err_buf, size_t err_cap)
{
    int32_t gmdb;
    if (!f64_is_finite_local(b->freq_hz) || !f64_is_finite_local(b->q) ||
        !f64_is_finite_local(b->gain_db)) {
        set_err(err_buf, err_cap, "CS35L43 band[%u] contains non-finite float parameter", idx);
        return -EINVAL;
    }
    if (b->type < XRING_BIQUAD_FLAT || b->type > XRING_BIQUAD_ALLPASS) {
        set_err(err_buf, err_cap, "CS35L43 band[%u] unknown filter type %d", idx, (int)b->type);
        return -EINVAL;
    }
    if (b->gain_db > 0.0 || b->gain_db < -24.0) {
        set_err(err_buf, err_cap,
                "CS35L43 band[%u] gain_db %.3f violates safe range [-24.0, 0.0] dB",
                idx, b->gain_db);
        return -ERANGE;
    }
    {
        double gm = b->gain_db * 1000.0;
        gmdb = (gm >= 0.0) ? (int32_t)(gm + 0.5) : (int32_t)(gm - 0.5);
        if (gmdb < XRING_CS35L43_BAND_GAIN_MIN_MDB)
            gmdb = XRING_CS35L43_BAND_GAIN_MIN_MDB;
        if (gmdb > XRING_CS35L43_BAND_GAIN_MAX_MDB)
            gmdb = XRING_CS35L43_BAND_GAIN_MAX_MDB;
    }
    if (b->type == XRING_BIQUAD_FLAT) {
        *out_fmhz = 0u;
        *out_qx = 0u;
        *out_gmdb = gmdb;
        return 0;
    }
    if (b->freq_hz < 20.0 || b->freq_hz > 0.48 * (double)sr) {
        set_err(err_buf, err_cap,
                "CS35L43 band[%u] freq_hz %.2f outside [20, %.1f] Hz",
                idx, b->freq_hz, 0.48 * (double)sr);
        return -ERANGE;
    }
    if (b->q < 0.1 || b->q > 24.0) {
        set_err(err_buf, err_cap,
                "CS35L43 band[%u] q %.3f outside [0.1, 24.0]", idx, b->q);
        return -ERANGE;
    }
    {
        uint32_t fmhz = (uint32_t)(b->freq_hz * 1000.0 + 0.5);
        uint32_t max_fmhz = 480u * sr;
        uint32_t qx = (uint32_t)(b->q * 1000.0 + 0.5);
        if (fmhz < 20000u) fmhz = 20000u;
        if (fmhz > max_fmhz) fmhz = max_fmhz;
        if (qx < 100u) qx = 100u;
        if (qx > 24000u) qx = 24000u;
        *out_fmhz = fmhz;
        *out_qx = qx;
        *out_gmdb = gmdb;
    }
    return 0;
}

static bool is_valid_json_number_token(const char *s, bool allow_float)
{
    const char *p = s;
    if (!p || *p == '\0')
        return false;
    if (*p == '-')
        ++p;
    if (*p == '0') {
        ++p;
        if (*p >= '0' && *p <= '9')
            return false;
    } else if (*p >= '1' && *p <= '9') {
        while (*p >= '0' && *p <= '9')
            ++p;
    } else {
        return false;
    }
    if (*p == '.') {
        if (!allow_float)
            return false;
        ++p;
        if (*p < '0' || *p > '9')
            return false;
        while (*p >= '0' && *p <= '9')
            ++p;
    }
    if (*p == 'e' || *p == 'E') {
        if (!allow_float)
            return false;
        ++p;
        if (*p == '+' || *p == '-')
            ++p;
        if (*p < '0' || *p > '9')
            return false;
        while (*p >= '0' && *p <= '9')
            ++p;
    }
    return *p == '\0';
}

static int parse_bool_strict(const char *s, bool *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "true") == 0 || strcmp(s, "1") == 0) {
        *out = true;
        return 0;
    }
    if (strcmp(s, "false") == 0 || strcmp(s, "0") == 0) {
        *out = false;
        return 0;
    }
    return -EINVAL;
}

static double biquad_mag_sq_cs(const xring_biquad_f64_t *bq, double c1, double s1)
{
    double c2 = c1 * c1 - s1 * s1;
    double s2 = 2.0 * s1 * c1;
    double nr = bq->b0 + bq->b1 * c1 + bq->b2 * c2;
    double ni = -(bq->b1 * s1 + bq->b2 * s2);
    double dr = 1.0 + bq->a1 * c1 + bq->a2 * c2;
    double di = -(bq->a1 * s1 + bq->a2 * s2);
    double den = dr * dr + di * di;
    if (den < 1.0e-30)
        return 1.0e30;
    return (nr * nr + ni * ni) / den;
}

static int eval_cascade_cs(double master_sq, const xring_biquad_f64_t *bqs,
                           uint32_t band_count, double c1, double s1,
                           double max_mag_sq, const char *label,
                           char *err_buf, size_t err_cap)
{
    double mag_sq = master_sq;
    uint32_t b;
    for (b = 0u; b < band_count; ++b) {
        double h2 = biquad_mag_sq_cs(&bqs[b], c1, s1);
        if (!(h2 >= 0.0) || h2 > 1.0e6) {
            set_err(err_buf, err_cap, "CS35L43 biquad[%u] unstable magnitude (%s)", b, label);
            return -ERANGE;
        }
        mag_sq *= h2;
    }
    if (mag_sq > max_mag_sq) {
        set_err(err_buf, err_cap,
                "CS35L43 combined EQ response exceeds 0.0 dB ceiling (%s, |H|^2=%.4f)",
                label, mag_sq);
        return -ERANGE;
    }
    return 0;
}

static int check_combined_response(uint32_t sr, int32_t master_gain_mdb,
                                   const xring_biquad_f64_t *bqs,
                                   const double *band_freqs,
                                   uint32_t band_count,
                                   char *err_buf, size_t err_cap)
{
    /* Allow +0.004 dB (mag_sq <= 1.001) rounding margin for Q2.21 quantization. */
    static const double MAX_MAG_SQ = 1.001;
    double master_lin = xring_csdsp_db_to_linear((double)master_gain_mdb / 1000.0);
    double master_sq = master_lin * master_lin;
    double f_min = 10.0;
    double f_max = 0.495 * (double)sr;
    uint32_t i, b;
    int rc;

    /* Check DC (omega=0) and Nyquist (omega=pi) directly. */
    if ((rc = eval_cascade_cs(master_sq, bqs, band_count, 1.0, 0.0, MAX_MAG_SQ, "DC", err_buf, err_cap)) != 0 ||
        (rc = eval_cascade_cs(master_sq, bqs, band_count, -1.0, 0.0, MAX_MAG_SQ, "Nyquist", err_buf, err_cap)) != 0)
        return rc;

    /* Check each band's analytical denominator minimum c* and exact d|H(c)|^2/dc = 0 roots. */
    for (b = 0u; b < band_count; ++b) {
        const xring_biquad_f64_t *bq = &bqs[b];
        double p0 = bq->b0 * bq->b0 + bq->b1 * bq->b1 + bq->b2 * bq->b2 - 2.0 * bq->b0 * bq->b2;
        double p1 = 2.0 * bq->b1 * (bq->b0 + bq->b2);
        double p2 = 4.0 * bq->b0 * bq->b2;
        double q0 = 1.0 + bq->a1 * bq->a1 + bq->a2 * bq->a2 - 2.0 * bq->a2;
        double q1 = 2.0 * bq->a1 * (1.0 + bq->a2);
        double q2 = 4.0 * bq->a2;
        double ca = p2 * q1 - p1 * q2;
        double cb = 2.0 * (p2 * q0 - p0 * q2);
        double cc = p1 * q0 - p0 * q1;
        double cands[3];
        size_t ncand = 0u, ci;

        if (bq->a2 > 1.0e-12)
            cands[ncand++] = -(bq->a1 * (1.0 + bq->a2)) / (4.0 * bq->a2);
        if (ca > 1.0e-18 || ca < -1.0e-18) {
            double disc = cb * cb - 4.0 * ca * cc;
            if (disc >= 0.0) {
                double sd = xring_csdsp_sqrt(disc);
                double qv = -0.5 * (cb + ((cb >= 0.0) ? sd : -sd));
                cands[ncand++] = qv / ca;
                if (qv > 1.0e-30 || qv < -1.0e-30)
                    cands[ncand++] = cc / qv;
            }
        } else if (cb > 1.0e-18 || cb < -1.0e-18) {
            cands[ncand++] = -cc / cb;
        }
        for (ci = 0u; ci < ncand; ++ci) {
            double c_star = cands[ci];
            if (c_star > -1.0 && c_star < 1.0) {
                double s_star = xring_csdsp_sqrt(1.0 - c_star * c_star);
                rc = eval_cascade_cs(master_sq, bqs, band_count, c_star, s_star,
                                     MAX_MAG_SQ, "pole_peak", err_buf, err_cap);
                if (rc != 0)
                    return rc;
            }
        }
    }

    /* 256 log-spaced (scaled to full sr Nyquist) + 256 linear-spaced + exact band centers. */
    {
        double log_span = (sr <= 48000u) ? 3.38 : ((sr <= 96000u) ? 3.68 : 3.98);
        for (i = 0u; i < 512u + band_count; ++i) {
            double f, omega;
            if (i < 256u) {
                double t = (double)i / 255.0;
                f = f_min * xring_csdsp_pow10(t * log_span);
                if (f > f_max) f = f_max;
            } else if (i < 512u) {
                double t = (double)(i - 256u) / 255.0;
                f = f_min + t * (f_max - f_min);
            } else {
                f = band_freqs[i - 512u];
                if (f < f_min) f = f_min;
                if (f > f_max) f = f_max;
            }
            omega = 2.0 * XRING_CSDSP_PI * f / (double)sr;
            rc = eval_cascade_cs(master_sq, bqs, band_count,
                                 xring_csdsp_cos(omega), xring_csdsp_sin(omega),
                                 MAX_MAG_SQ, "freq_grid", err_buf, err_cap);
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

XRING_CSDSP_API void xring_csdsp_cs35l43_cfg_init_safe(xring_cs35l43_cfg_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->profile_name, sizeof(cfg->profile_name), "%s", "cs35l43_safe_default");
    cfg->sample_rate_hz = 48000u;
    cfg->fw_ver = XRING_CS35L43_FW_VER_DEFAULT;
    cfg->vbst_pct = 50u;
    cfg->master_gain_mdb = -1500;
    cfg->calr_mohm = XRING_CS35L43_CALR_DEFAULT_MOHM;
    cfg->max_temp_mc = 95000u;
    cfg->rms_limit_mw = 1800u;
    cfg->peak_limit_mdb = -1500;
    cfg->drc_thresh_mdb = -12000;
    cfg->drc_ratio_x100 = 300u;
    cfg->drc_attack_us = 1500u;
    cfg->drc_release_us = 120000u;
    cfg->emit_vbst_reg = true;
    cfg->band_count = 0u;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_vbst_pct_to_reg(
    uint32_t vbst_pct, uint16_t *out_mv, uint8_t *out_reg)
{
    uint32_t mv, reg;

    if (!out_mv || !out_reg)
        return -EINVAL;
    if (vbst_pct == 0u) {
        *out_mv = 0u;
        *out_reg = 0u; /* Follow VP (bypass boost override) */
        return 0;
    }
    if (vbst_pct > XRING_CS35L43_VBST_MAX_SAFE_PCT)
        return -ERANGE;
    if (vbst_pct < XRING_CS35L43_VBST_MIN_ACTIVE_PCT)
        return -ERANGE;

    mv = (vbst_pct * XRING_CS35L43_VBST_MAX_HW_MV) / 100u;
    if (mv < XRING_CS35L43_VBST_MIN_MV || mv > XRING_CS35L43_VBST_MAX_SAFE_MV)
        return -ERANGE;

    /* cs35l43.c: reg = ((mv - 2550) / 100) + 1 */
    reg = ((mv - XRING_CS35L43_VBST_MIN_MV) / XRING_CS35L43_VBST_STEP_MV) + 1u;
    if (reg == 0u || reg > XRING_CS35L43_VBST_MAX_SAFE_REG)
        return -ERANGE;

    *out_mv = (uint16_t)mv;
    *out_reg = (uint8_t)reg;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_calr_mohm_to_raw(
    uint32_t mohm, uint32_t *out_raw)
{
    double raw_d;
    uint32_t raw;

    if (!out_raw)
        return -EINVAL;
    if (mohm < XRING_CS35L43_CALR_MIN_MOHM || mohm > XRING_CS35L43_CALR_MAX_MOHM)
        return -ERANGE;
    /* cs35l43.c: DEFAULT_CALR = 9790 ~= 7.0 * 8192 / 5.85714 */
    raw_d = ((double)mohm / 1000.0) * 8192.0 / 5.85714;
    raw = (uint32_t)(raw_d + 0.5);
    if (raw < XRING_CS35L43_CALR_MIN_RAW || raw > XRING_CS35L43_CALR_MAX_RAW)
        return -ERANGE;
    *out_raw = raw;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_validate_cfg(
    const xring_cs35l43_cfg_t *cfg, char *err_buf, size_t err_cap)
{
    uint16_t vbst_mv = 0u;
    uint8_t vbst_reg = 0u;
    uint32_t calr_raw = 0u;
    xring_biquad_f64_t q_bqs[XRING_CS35L43_MAX_BANDS] = {{0}};
    double freqs[XRING_CS35L43_MAX_BANDS] = {0};
    uint32_t i;
    int rc;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!cfg) {
        set_err(err_buf, err_cap, "NULL CS35L43 configuration");
        return -EINVAL;
    }
    if (!is_valid_profile_name(cfg->profile_name)) {
        set_err(err_buf, err_cap, "invalid CS35L43 profile_name (ASCII [A-Za-z0-9_.-] only)");
        return -EINVAL;
    }
    if (!is_supported_sr(cfg->sample_rate_hz)) {
        set_err(err_buf, err_cap, "unsupported CS35L43 sample_rate_hz %u", cfg->sample_rate_hz);
        return -EINVAL;
    }
    if (cfg->fw_ver == 0u || cfg->fw_ver > 0x00FFFFFFu) {
        set_err(err_buf, err_cap, "invalid CS35L43 fw_ver 0x%x", cfg->fw_ver);
        return -ERANGE;
    }
    if (cfg->vbst_pct > XRING_CS35L43_VBST_MAX_SAFE_PCT) {
        set_err(err_buf, err_cap,
                "CS35L43 vbst_pct %u%% exceeds hard safety ceiling 64%% (7040 mV / reg 0x2D)",
                cfg->vbst_pct);
        return -ERANGE;
    }
    rc = xring_csdsp_cs35l43_vbst_pct_to_reg(cfg->vbst_pct, &vbst_mv, &vbst_reg);
    if (rc != 0) {
        set_err(err_buf, err_cap,
                "CS35L43 vbst_pct %u%% outside valid hardware range (0 or 24..64)",
                cfg->vbst_pct);
        return rc;
    }
    if (cfg->master_gain_mdb < XRING_CS35L43_GAIN_MIN_MDB ||
        cfg->master_gain_mdb > XRING_CS35L43_GAIN_MAX_MDB) {
        set_err(err_buf, err_cap,
                "CS35L43 master_gain_mdb %d outside safe range [-96000, 0] (<= 0.0 dB)",
                cfg->master_gain_mdb);
        return -ERANGE;
    }
    rc = xring_csdsp_cs35l43_calr_mohm_to_raw(cfg->calr_mohm, &calr_raw);
    if (rc != 0) {
        set_err(err_buf, err_cap,
                "CS35L43 calr_mohm %u outside safe speaker window [2000, 32000] mOhm",
                cfg->calr_mohm);
        return rc;
    }
    if (cfg->max_temp_mc < XRING_CS35L43_TEMP_MIN_MC ||
        cfg->max_temp_mc > XRING_CS35L43_TEMP_MAX_MC) {
        set_err(err_buf, err_cap,
                "CS35L43 max_temp_mc %u outside safe range [40000, 110000] mC",
                cfg->max_temp_mc);
        return -ERANGE;
    }
    if (cfg->rms_limit_mw < XRING_CS35L43_RMS_MIN_MW ||
        cfg->rms_limit_mw > XRING_CS35L43_RMS_MAX_MW) {
        set_err(err_buf, err_cap,
                "CS35L43 rms_limit_mw %u outside safe range [100, 2500] mW",
                cfg->rms_limit_mw);
        return -ERANGE;
    }
    if (cfg->peak_limit_mdb < XRING_CS35L43_PEAK_MIN_MDB ||
        cfg->peak_limit_mdb > XRING_CS35L43_PEAK_MAX_MDB) {
        set_err(err_buf, err_cap,
                "CS35L43 peak_limit_mdb %d outside safe range [-24000, 0]",
                cfg->peak_limit_mdb);
        return -ERANGE;
    }
    if (cfg->drc_thresh_mdb < XRING_CS35L43_DRC_THRESH_MIN_MDB ||
        cfg->drc_thresh_mdb > XRING_CS35L43_DRC_THRESH_MAX_MDB) {
        set_err(err_buf, err_cap, "CS35L43 drc_thresh_mdb %d out of range", cfg->drc_thresh_mdb);
        return -ERANGE;
    }
    if (cfg->drc_ratio_x100 < XRING_CS35L43_DRC_RATIO_MIN_X100 ||
        cfg->drc_ratio_x100 > XRING_CS35L43_DRC_RATIO_MAX_X100) {
        set_err(err_buf, err_cap, "CS35L43 drc_ratio_x100 %u out of range", cfg->drc_ratio_x100);
        return -ERANGE;
    }
    if (cfg->drc_attack_us < XRING_CS35L43_DRC_ATTACK_MIN_US ||
        cfg->drc_attack_us > XRING_CS35L43_DRC_ATTACK_MAX_US ||
        cfg->drc_release_us < XRING_CS35L43_DRC_RELEASE_MIN_US ||
        cfg->drc_release_us > XRING_CS35L43_DRC_RELEASE_MAX_US) {
        set_err(err_buf, err_cap, "CS35L43 DRC attack/release time out of range");
        return -ERANGE;
    }
    if (cfg->band_count > XRING_CS35L43_MAX_BANDS) {
        set_err(err_buf, err_cap, "CS35L43 band_count %u exceeds max %u",
                cfg->band_count, XRING_CS35L43_MAX_BANDS);
        return -ERANGE;
    }

    for (i = 0u; i < cfg->band_count; ++i) {
        const xring_cs35l43_band_cfg_t *b = &cfg->bands[i];
        uint32_t fmhz = 0u, qx = 0u;
        int32_t gmdb = 0;
        xring_biquad_f64_t bq;
        xring_biquad_q21_t q21;

        rc = canonicalize_band_params(b, cfg->sample_rate_hz, &fmhz, &qx, &gmdb,
                                      i, err_buf, err_cap);
        if (rc != 0)
            return rc;
        rc = xring_csdsp_biquad_design_rbj(b->type, cfg->sample_rate_hz,
                                           (double)fmhz / 1000.0,
                                           (double)qx / 1000.0,
                                           (double)gmdb / 1000.0, &bq);
        if (rc != 0) {
            set_err(err_buf, err_cap, "CS35L43 band[%u] RBJ design failed (%d)", i, rc);
            return rc;
        }
        rc = xring_csdsp_biquad_quantize_q21(&bq, &q21);
        if (rc != 0) {
            set_err(err_buf, err_cap,
                    "CS35L43 band[%u] Q2.21 quantization failed or unstable pole (%d)", i, rc);
            return rc;
        }
        q_bqs[i].b0 = (double)q21.b0 / XRING_CSDSP_Q21_SCALE;
        q_bqs[i].b1 = (double)q21.b1 / XRING_CSDSP_Q21_SCALE;
        q_bqs[i].b2 = (double)q21.b2 / XRING_CSDSP_Q21_SCALE;
        q_bqs[i].a1 = (double)q21.a1 / XRING_CSDSP_Q21_SCALE;
        q_bqs[i].a2 = (double)q21.a2 / XRING_CSDSP_Q21_SCALE;
        freqs[i] = (b->type == XRING_BIQUAD_FLAT) ? 1000.0 : ((double)fmhz / 1000.0);
    }

    return check_combined_response(cfg->sample_rate_hz, cfg->master_gain_mdb,
                                   q_bqs, freqs, cfg->band_count, err_buf, err_cap);
}

static int apply_top_kv(xring_cs35l43_cfg_t *cfg, const char *key, const char *val,
                        uint32_t *seen_mask, char *err_buf, size_t err_cap)
{
    uint32_t bit = 0u;
    int rc = 0;

    if (strcmp(key, "profile_name") == 0)         bit = 1u << 0;
    else if (strcmp(key, "sample_rate_hz") == 0)  bit = 1u << 1;
    else if (strcmp(key, "fw_ver") == 0)          bit = 1u << 2;
    else if (strcmp(key, "vbst_pct") == 0)        bit = 1u << 3;
    else if (strcmp(key, "master_gain_mdb") == 0) bit = 1u << 4;
    else if (strcmp(key, "master_gain_db") == 0)  bit = 1u << 4;
    else if (strcmp(key, "calr_mohm") == 0)       bit = 1u << 5;
    else if (strcmp(key, "max_temp_mc") == 0)     bit = 1u << 6;
    else if (strcmp(key, "rms_limit_mw") == 0)    bit = 1u << 7;
    else if (strcmp(key, "peak_limit_mdb") == 0)  bit = 1u << 8;
    else if (strcmp(key, "drc_thresh_mdb") == 0)  bit = 1u << 9;
    else if (strcmp(key, "drc_ratio_x100") == 0)  bit = 1u << 10;
    else if (strcmp(key, "drc_attack_us") == 0)   bit = 1u << 11;
    else if (strcmp(key, "drc_release_us") == 0)  bit = 1u << 12;
    else if (strcmp(key, "emit_vbst_reg") == 0)   bit = 1u << 13;
    else {
        set_err(err_buf, err_cap, "unknown CS35L43 config key '%s'", key);
        return -EINVAL;
    }

    if ((*seen_mask) & bit) {
        set_err(err_buf, err_cap, "duplicate CS35L43 config key '%s'", key);
        return -EINVAL;
    }
    *seen_mask |= bit;

    if (strcmp(key, "profile_name") == 0) {
        if (!is_valid_profile_name(val)) {
            set_err(err_buf, err_cap, "invalid profile_name '%s'", val);
            return -EINVAL;
        }
        snprintf(cfg->profile_name, sizeof(cfg->profile_name), "%s", val);
    } else if (strcmp(key, "sample_rate_hz") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 8000u, 384000u, false, &cfg->sample_rate_hz);
    } else if (strcmp(key, "fw_ver") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 1u, 0x00FFFFFFu, true, &cfg->fw_ver);
    } else if (strcmp(key, "vbst_pct") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000u, false, &cfg->vbst_pct);
    } else if (strcmp(key, "master_gain_mdb") == 0) {
        rc = xring_csdsp_parse_i32_strict(val, -200000, 200000, &cfg->master_gain_mdb);
    } else if (strcmp(key, "master_gain_db") == 0) {
        double g = 0.0;
        rc = xring_csdsp_parse_f64_strict(val, -200.0, 200.0, &g);
        if (rc == 0) {
            double m = g * 1000.0;
            cfg->master_gain_mdb = (m >= 0.0) ? (int32_t)(m + 0.5) : (int32_t)(m - 0.5);
            if (g > 0.0 && cfg->master_gain_mdb == 0)
                cfg->master_gain_mdb = 1; /* Preserve tiny positive boost so validator rejects */
        }
    } else if (strcmp(key, "calr_mohm") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000000u, false, &cfg->calr_mohm);
    } else if (strcmp(key, "max_temp_mc") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 500000u, false, &cfg->max_temp_mc);
    } else if (strcmp(key, "rms_limit_mw") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 100000u, false, &cfg->rms_limit_mw);
    } else if (strcmp(key, "peak_limit_mdb") == 0) {
        rc = xring_csdsp_parse_i32_strict(val, -200000, 200000, &cfg->peak_limit_mdb);
    } else if (strcmp(key, "drc_thresh_mdb") == 0) {
        rc = xring_csdsp_parse_i32_strict(val, -200000, 200000, &cfg->drc_thresh_mdb);
    } else if (strcmp(key, "drc_ratio_x100") == 0) {
        uint32_t v = 0u;
        rc = xring_csdsp_parse_u32_strict(val, 0u, 65535u, false, &v);
        if (rc == 0) cfg->drc_ratio_x100 = (uint16_t)v;
    } else if (strcmp(key, "drc_attack_us") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 10000000u, false, &cfg->drc_attack_us);
    } else if (strcmp(key, "drc_release_us") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 10000000u, false, &cfg->drc_release_us);
    } else if (strcmp(key, "emit_vbst_reg") == 0) {
        rc = parse_bool_strict(val, &cfg->emit_vbst_reg);
    }

    if (rc != 0)
        set_err(err_buf, err_cap, "invalid value '%s' for CS35L43 key '%s'", val, key);
    return rc;
}

static int apply_band_kv(xring_cs35l43_band_cfg_t *b, const char *key, const char *val,
                         uint32_t *seen_mask, char *err_buf, size_t err_cap)
{
    uint32_t bit = 0u;
    int rc = 0;

    if (strcmp(key, "type") == 0)         bit = 1u << 0;
    else if (strcmp(key, "freq_hz") == 0) bit = 1u << 1;
    else if (strcmp(key, "q") == 0)       bit = 1u << 2;
    else if (strcmp(key, "gain_db") == 0) bit = 1u << 3;
    else {
        set_err(err_buf, err_cap, "unknown CS35L43 [band] key '%s'", key);
        return -EINVAL;
    }

    if ((*seen_mask) & bit) {
        set_err(err_buf, err_cap, "duplicate CS35L43 [band] key '%s'", key);
        return -EINVAL;
    }
    *seen_mask |= bit;

    if (strcmp(key, "type") == 0) {
        rc = xring_csdsp_biquad_type_parse(val, &b->type);
    } else if (strcmp(key, "freq_hz") == 0) {
        rc = xring_csdsp_parse_f64_strict(val, 0.0, 500000.0, &b->freq_hz);
    } else if (strcmp(key, "q") == 0) {
        rc = xring_csdsp_parse_f64_strict(val, 0.0, 1000.0, &b->q);
    } else if (strcmp(key, "gain_db") == 0) {
        rc = xring_csdsp_parse_f64_strict(val, -200.0, 200.0, &b->gain_db);
    }
    if (rc != 0)
        set_err(err_buf, err_cap, "invalid value '%s' for CS35L43 band key '%s'", val, key);
    return rc;
}

static void skip_ws(const char *s, size_t len, size_t *pos)
{
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' ||
                          s[*pos] == '\r' || s[*pos] == '\n'))
        (*pos)++;
}

static int json_read_string(const char *s, size_t len, size_t *pos,
                            char *out, size_t cap)
{
    size_t n = 0u;
    if (*pos >= len || s[*pos] != '"')
        return -EINVAL;
    (*pos)++;
    while (*pos < len && s[*pos] != '"') {
        unsigned char c = (unsigned char)s[*pos];
        if (c == '\\' || c < 0x20u || c > 0x7Eu)
            return -EINVAL;
        if (n + 1u >= cap)
            return -ENAMETOOLONG;
        out[n++] = (char)c;
        (*pos)++;
    }
    if (*pos >= len || s[*pos] != '"')
        return -EINVAL;
    (*pos)++;
    out[n] = '\0';
    return 0;
}

static int json_read_scalar(const char *s, size_t len, size_t *pos,
                            char *out, size_t cap, bool *out_is_string)
{
    size_t n = 0u;
    skip_ws(s, len, pos);
    if (*pos >= len)
        return -EINVAL;
    if (s[*pos] == '"') {
        *out_is_string = true;
        return json_read_string(s, len, pos, out, cap);
    }
    *out_is_string = false;
    while (*pos < len) {
        char c = s[*pos];
        if (c == ',' || c == '}' || c == ']' ||
            c == ' ' || c == '\t' || c == '\r' || c == '\n')
            break;
        if ((unsigned char)c < 0x21u || (unsigned char)c > 0x7Eu)
            return -EINVAL;
        if (n + 1u >= cap)
            return -ENAMETOOLONG;
        out[n++] = c;
        (*pos)++;
    }
    if (n == 0u)
        return -EINVAL;
    out[n] = '\0';
    return 0;
}

static int parse_cs35l43_json(const char *s, size_t len, xring_cs35l43_cfg_t *cfg,
                              char *err_buf, size_t err_cap)
{
    size_t pos = 0u;
    uint32_t top_seen = 0u;
    bool seen_bands = false;

    skip_ws(s, len, &pos);
    if (pos >= len || s[pos] != '{')
        return -EINVAL;
    pos++;
    skip_ws(s, len, &pos);
    if (pos < len && s[pos] == '}') {
        pos++;
        skip_ws(s, len, &pos);
        return (pos == len) ? 0 : -EINVAL;
    }

    for (;;) {
        char key[64];
        int rc;
        skip_ws(s, len, &pos);
        rc = json_read_string(s, len, &pos, key, sizeof(key));
        if (rc != 0) {
            set_err(err_buf, err_cap, "expected JSON string key in CS35L43 config");
            return rc;
        }
        skip_ws(s, len, &pos);
        if (pos >= len || s[pos] != ':') {
            set_err(err_buf, err_cap, "expected ':' after JSON key '%s'", key);
            return -EINVAL;
        }
        pos++;
        skip_ws(s, len, &pos);

        if (strcmp(key, "bands") == 0) {
            if (seen_bands) {
                set_err(err_buf, err_cap, "duplicate JSON 'bands' array");
                return -EINVAL;
            }
            seen_bands = true;
            if (pos >= len || s[pos] != '[') {
                set_err(err_buf, err_cap, "expected '[' for JSON 'bands'");
                return -EINVAL;
            }
            pos++;
            skip_ws(s, len, &pos);
            if (pos < len && s[pos] == ']') {
                pos++;
            } else {
                for (;;) {
                    xring_cs35l43_band_cfg_t b;
                    uint32_t bseen = 0u;
                    if (cfg->band_count >= XRING_CS35L43_MAX_BANDS) {
                        set_err(err_buf, err_cap, "CS35L43 band count exceeds %u",
                                XRING_CS35L43_MAX_BANDS);
                        return -ERANGE;
                    }
                    b.type = XRING_BIQUAD_FLAT;
                    b.freq_hz = 1000.0;
                    b.q = 0.707;
                    b.gain_db = 0.0;

                    skip_ws(s, len, &pos);
                    if (pos >= len || s[pos] != '{') {
                        set_err(err_buf, err_cap, "expected '{' in JSON band element");
                        return -EINVAL;
                    }
                    pos++;
                    skip_ws(s, len, &pos);
                    if (pos < len && s[pos] == '}') {
                        pos++;
                    } else {
                        for (;;) {
                            char bk[32], bv[64];
                            bool is_str = false;
                            skip_ws(s, len, &pos);
                            rc = json_read_string(s, len, &pos, bk, sizeof(bk));
                            if (rc != 0) {
                                set_err(err_buf, err_cap, "expected JSON string key in band object");
                                return rc;
                            }
                            skip_ws(s, len, &pos);
                            if (pos >= len || s[pos] != ':') {
                                set_err(err_buf, err_cap, "expected ':' after JSON band key '%s'", bk);
                                return -EINVAL;
                            }
                            pos++;
                            rc = json_read_scalar(s, len, &pos, bv, sizeof(bv), &is_str);
                            if (rc != 0) {
                                set_err(err_buf, err_cap, "invalid JSON scalar for band key '%s'", bk);
                                return rc;
                            }
                            if (strcmp(bk, "type") == 0) {
                                if (!is_str) {
                                    set_err(err_buf, err_cap, "JSON type mismatch for band key 'type'");
                                    return -EINVAL;
                                }
                            } else if (is_str || !is_valid_json_number_token(bv, true)) {
                                set_err(err_buf, err_cap, "invalid JSON number for band key '%s'", bk);
                                return -EINVAL;
                            }
                            rc = apply_band_kv(&b, bk, bv, &bseen, err_buf, err_cap);
                            if (rc != 0) return rc;
                            skip_ws(s, len, &pos);
                            if (pos < len && s[pos] == ',') { pos++; continue; }
                            if (pos < len && s[pos] == '}') { pos++; break; }
                            set_err(err_buf, err_cap, "malformed JSON band object");
                            return -EINVAL;
                        }
                    }
                    cfg->bands[cfg->band_count++] = b;
                    skip_ws(s, len, &pos);
                    if (pos < len && s[pos] == ',') { pos++; continue; }
                    if (pos < len && s[pos] == ']') { pos++; break; }
                    set_err(err_buf, err_cap, "malformed JSON 'bands' array");
                    return -EINVAL;
                }
            }
        } else {
            char val[128];
            bool is_str = false;
            rc = json_read_scalar(s, len, &pos, val, sizeof(val), &is_str);
            if (rc != 0) {
                set_err(err_buf, err_cap, "invalid JSON scalar for key '%s'", key);
                return rc;
            }
            if (strcmp(key, "profile_name") == 0) {
                if (!is_str) {
                    set_err(err_buf, err_cap, "JSON type mismatch for key 'profile_name'");
                    return -EINVAL;
                }
            } else if (strcmp(key, "emit_vbst_reg") == 0) {
                if (is_str || (strcmp(val, "true") != 0 && strcmp(val, "false") != 0)) {
                    set_err(err_buf, err_cap, "JSON key 'emit_vbst_reg' must be boolean true/false");
                    return -EINVAL;
                }
            } else if (strcmp(key, "fw_ver") == 0) {
                if (!is_str && !is_valid_json_number_token(val, false)) {
                    set_err(err_buf, err_cap, "JSON key 'fw_ver' must be integer or hex string");
                    return -EINVAL;
                }
            } else if (strcmp(key, "master_gain_db") == 0) {
                if (is_str || !is_valid_json_number_token(val, true)) {
                    set_err(err_buf, err_cap, "invalid JSON number for key 'master_gain_db'");
                    return -EINVAL;
                }
            } else if (is_str || !is_valid_json_number_token(val, false)) {
                set_err(err_buf, err_cap, "invalid JSON integer for key '%s'", key);
                return -EINVAL;
            }
            rc = apply_top_kv(cfg, key, val, &top_seen, err_buf, err_cap);
            if (rc != 0)
                return rc;
        }

        skip_ws(s, len, &pos);
        if (pos < len && s[pos] == ',') {
            pos++;
            continue;
        }
        if (pos < len && s[pos] == '}') {
            pos++;
            break;
        }
        set_err(err_buf, err_cap, "expected ',' or '}' in CS35L43 JSON config");
        return -EINVAL;
    }

    skip_ws(s, len, &pos);
    if (pos != len) {
        set_err(err_buf, err_cap, "trailing data after CS35L43 JSON object");
        return -EINVAL;
    }
    return 0;
}

static char *trim_ascii(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t')
        s++;
    n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t'))
        s[--n] = '\0';
    return s;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_parse_config(
    const char *text, size_t len,
    xring_cs35l43_cfg_t *out_cfg,
    char *err_buf, size_t err_cap)
{
    xring_cs35l43_cfg_t cfg;
    size_t pos = 0u, line_no = 0u;
    uint32_t top_seen = 0u;
    uint32_t band_seen = 0u;
    bool in_band = false;
    int rc;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!text || len == 0u || !out_cfg) {
        set_err(err_buf, err_cap, "empty CS35L43 config input");
        return -EINVAL;
    }
    if (!xring_csdsp_is_valid_ascii_text((const uint8_t *)text, len, false)) {
        set_err(err_buf, err_cap, "CS35L43 config contains non-ASCII or NUL byte");
        return -EBADMSG;
    }

    xring_csdsp_cs35l43_cfg_init_safe(&cfg);
    skip_ws(text, len, &pos);
    if (pos < len && text[pos] == '{') {
        rc = parse_cs35l43_json(text, len, &cfg, err_buf, err_cap);
        if (rc != 0)
            return rc;
        rc = xring_csdsp_cs35l43_validate_cfg(&cfg, err_buf, err_cap);
        if (rc == 0)
            *out_cfg = cfg;
        return rc;
    }

    pos = 0u;
    while (pos < len) {
        size_t start = pos;
        size_t llen;
        bool had_lf = false;
        char line[256];
        char *t, *eq, *k, *v;

        line_no++;
        while (pos < len && text[pos] != '\n')
            pos++;
        llen = pos - start;
        if (pos < len && text[pos] == '\n') {
            had_lf = true;
            pos++;
        }
        if (had_lf && llen > 0u && text[start + llen - 1u] == '\r')
            llen--;
        if (llen > 0u && memchr(text + start, '\r', llen) != NULL) {
            set_err(err_buf, err_cap, "bare CR character rejected on CS35L43 config line %zu", line_no);
            return -EBADMSG;
        }
        if (llen >= sizeof(line)) {
            set_err(err_buf, err_cap, "CS35L43 config line %zu too long", line_no);
            return -EINVAL;
        }
        memcpy(line, text + start, llen);
        line[llen] = '\0';

        t = trim_ascii(line);
        if (t[0] == '\0' || t[0] == '#')
            continue;
        if (t[0] == '[') {
            if (strcmp(t, "[band]") != 0) {
                set_err(err_buf, err_cap, "unknown section '%s' on line %zu", t, line_no);
                return -EINVAL;
            }
            if (cfg.band_count >= XRING_CS35L43_MAX_BANDS) {
                set_err(err_buf, err_cap, "too many [band] sections (max %u)",
                        XRING_CS35L43_MAX_BANDS);
                return -ERANGE;
            }
            in_band = true;
            band_seen = 0u;
            cfg.bands[cfg.band_count].type = XRING_BIQUAD_FLAT;
            cfg.bands[cfg.band_count].freq_hz = 1000.0;
            cfg.bands[cfg.band_count].q = 0.707;
            cfg.bands[cfg.band_count].gain_db = 0.0;
            cfg.band_count++;
            continue;
        }

        eq = strchr(t, '=');
        if (!eq) {
            set_err(err_buf, err_cap, "missing '=' on CS35L43 config line %zu", line_no);
            return -EINVAL;
        }
        *eq = '\0';
        k = trim_ascii(t);
        v = trim_ascii(eq + 1);
        if (k[0] == '\0' || v[0] == '\0') {
            set_err(err_buf, err_cap, "empty key or value on line %zu", line_no);
            return -EINVAL;
        }

        if (in_band)
            rc = apply_band_kv(&cfg.bands[cfg.band_count - 1u], k, v,
                               &band_seen, err_buf, err_cap);
        else
            rc = apply_top_kv(&cfg, k, v, &top_seen, err_buf, err_cap);
        if (rc != 0)
            return rc;
    }

    rc = xring_csdsp_cs35l43_validate_cfg(&cfg, err_buf, err_cap);
    if (rc == 0)
        *out_cfg = cfg;
    return rc;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_build_wmdr(
    const xring_cs35l43_cfg_t *cfg,
    uint8_t **out_buf, size_t *out_len,
    char *err_buf, size_t err_cap)
{
    uint16_t vbst_mv = 0u;
    uint8_t vbst_reg = 0u;
    uint32_t calr_raw = 0u;
    size_t pay_len;
    uint8_t *pay = NULL;
    uint8_t vbst_be[4];
    char meta[192];
    int mlen;
    xring_wmdr_block_spec_t blks[4];
    size_t nblks = 0u;
    xring_wmdr_build_spec_t bspec;
    uint8_t *wmdr = NULL;
    size_t wmdr_len = 0u;
    uint32_t i;
    int rc;

    if (!out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = xring_csdsp_cs35l43_validate_cfg(cfg, err_buf, err_cap);
    if (rc != 0)
        return rc;

    (void)xring_csdsp_cs35l43_vbst_pct_to_reg(cfg->vbst_pct, &vbst_mv, &vbst_reg);
    (void)xring_csdsp_cs35l43_calr_mohm_to_raw(cfg->calr_mohm, &calr_raw);

    pay_len = sizeof(xring_cs35l43_open_hdr_t) +
              (size_t)cfg->band_count * sizeof(xring_cs35l43_open_band_t);
    pay = (uint8_t *)calloc(1u, pay_len);
    if (!pay)
        return -ENOMEM;

    memcpy(pay, XRING_CS35L43_OPEN_MAGIC, 4u);
    wr_le16(pay + 4u, XRING_CS35L43_OPEN_VERSION);
    wr_le16(pay + 6u, (uint16_t)cfg->band_count);
    pay[8] = (uint8_t)cfg->vbst_pct;
    pay[9] = vbst_reg;
    wr_le16(pay + 10u, vbst_mv);
    wr_le32(pay + 12u, cfg->sample_rate_hz);
    wr_le32s(pay + 16u, cfg->master_gain_mdb);
    wr_le32(pay + 20u, calr_raw);
    wr_le32(pay + 24u, cfg->calr_mohm);
    wr_le32(pay + 28u, cfg->max_temp_mc);
    wr_le32(pay + 32u, cfg->rms_limit_mw);
    wr_le32s(pay + 36u, cfg->peak_limit_mdb);
    wr_le32s(pay + 40u, cfg->drc_thresh_mdb);
    wr_le16(pay + 44u, cfg->drc_ratio_x100);
    wr_le16(pay + 46u, cfg->emit_vbst_reg ? 1u : 0u);
    wr_le32(pay + 48u, cfg->drc_attack_us);
    wr_le32(pay + 52u, cfg->drc_release_us);
    wr_le32(pay + 56u, 0u);
    wr_le32(pay + 60u, 0u);

    for (i = 0u; i < cfg->band_count; ++i) {
        const xring_cs35l43_band_cfg_t *b = &cfg->bands[i];
        uint32_t fmhz = 0u, qx = 0u;
        int32_t gmdb = 0;
        xring_biquad_f64_t bq;
        xring_biquad_q21_t q21;
        uint8_t *bp = pay + sizeof(xring_cs35l43_open_hdr_t) +
                      (size_t)i * sizeof(xring_cs35l43_open_band_t);

        rc = canonicalize_band_params(b, cfg->sample_rate_hz, &fmhz, &qx, &gmdb,
                                      i, err_buf, err_cap);
        if (rc == 0)
            rc = xring_csdsp_biquad_design_rbj(b->type, cfg->sample_rate_hz,
                                               (double)fmhz / 1000.0,
                                               (double)qx / 1000.0,
                                               (double)gmdb / 1000.0, &bq);
        if (rc == 0)
            rc = xring_csdsp_biquad_quantize_q21(&bq, &q21);
        if (rc != 0) {
            free(pay);
            return rc;
        }
        wr_le32(bp + 0u, (uint32_t)b->type);
        wr_le32(bp + 4u, fmhz);
        wr_le32(bp + 8u, qx);
        wr_le32s(bp + 12u, gmdb);
        wr_le32s(bp + 16u, q21.b0);
        wr_le32s(bp + 20u, q21.b1);
        wr_le32s(bp + 24u, q21.b2);
        wr_le32s(bp + 28u, q21.a1);
        wr_le32s(bp + 32u, q21.a2);
        wr_le32(bp + 36u, 0u);
    }

    {
        uint32_t pcrc = xring_csdsp_crc32_update(0u, pay, 60u);
        pcrc = xring_csdsp_crc32_update(pcrc, pay + 64u, pay_len - 64u);
        wr_le32(pay + 60u, pcrc);
    }

    mlen = snprintf(meta, sizeof(meta),
                    "XRING_CSDSP_V1;target=cs35l43;vbst_pct=%u;vbst_mv=%u;vbst_reg=0x%02x;crc32=0x00000000",
                    cfg->vbst_pct, (unsigned)vbst_mv, (unsigned)vbst_reg);
    if (mlen <= 0 || (size_t)mlen >= sizeof(meta)) {
        free(pay);
        return -EINVAL;
    }

    memset(blks, 0, sizeof(blks));
    blks[nblks].type = XRING_WMDR_TYPE_NAME_TEXT;
    blks[nblks].data = (const uint8_t *)cfg->profile_name;
    blks[nblks].len = strlen(cfg->profile_name);
    nblks++;

    blks[nblks].type = XRING_WMFW_ADSP2_XM;
    blks[nblks].offset = 0u;
    blks[nblks].alg_id = XRING_CS35L43_ALG_ID_PROTECT_LITE;
    blks[nblks].alg_ver = cfg->fw_ver;
    blks[nblks].sr = cfg->sample_rate_hz;
    blks[nblks].data = pay;
    blks[nblks].len = pay_len;
    nblks++;

    if (cfg->emit_vbst_reg) {
        vbst_be[0] = 0u;
        vbst_be[1] = 0u;
        vbst_be[2] = 0u;
        vbst_be[3] = vbst_reg;
        blks[nblks].type = XRING_WMDR_TYPE_ABSOLUTE;
        blks[nblks].offset = XRING_CIRRUS_REG_VBST_CTL_1;
        blks[nblks].alg_id = XRING_CS35L43_ALG_ID_PROTECT_LITE;
        blks[nblks].alg_ver = cfg->fw_ver;
        blks[nblks].sr = cfg->sample_rate_hz;
        blks[nblks].data = vbst_be;
        blks[nblks].len = 4u;
        nblks++;
    }

    blks[nblks].type = XRING_WMDR_TYPE_INFO_TEXT;
    blks[nblks].data = (const uint8_t *)meta;
    blks[nblks].len = (size_t)mlen;
    nblks++;

    bspec.rev = 1u;
    bspec.fw_ver = cfg->fw_ver;
    bspec.core = XRING_WMFW_CORE_HALO;
    bspec.api_rev = XRING_WMDR_API_REV_HALO;
    bspec.blocks = blks;
    bspec.block_count = nblks;

    rc = xring_csdsp_build_wmdr(&bspec, &wmdr, &wmdr_len);
    free(pay);
    if (rc != 0)
        return rc;

    /* Patch whole-file IEEE CRC-32 into the trailing XRING_CSDSP_V1 INFO_TEXT block. */
    {
        size_t meta_aligned = ((size_t)mlen + 3u) & ~(size_t)3u;
        size_t crc_off = wmdr_len - meta_aligned + (size_t)mlen - 8u;
        uint32_t fcrc = xring_csdsp_crc32(wmdr, wmdr_len);
        char hex[9];
        snprintf(hex, sizeof(hex), "%08x", fcrc);
        memcpy(wmdr + crc_off, hex, 8u);
    }

    /* Fail-closed round-trip verification before returning artifact. */
    rc = xring_csdsp_parse_wmdr(wmdr, wmdr_len, XRING_CSDSP_TARGET_CS35L43,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                NULL, err_buf, err_cap);
    if (rc != 0) {
        free(wmdr);
        return rc;
    }

    *out_buf = wmdr;
    *out_len = wmdr_len;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_cs35l43_validate_open_payload(
    const uint8_t *payload, size_t len,
    uint8_t *out_vbst_pct, uint16_t *out_vbst_mv, uint8_t *out_vbst_reg,
    uint32_t *out_band_count,
    char *err_buf, size_t err_cap)
{
    uint16_t ver, bcnt, vbst_mv, exp_mv = 0u, drc_ratio, flags;
    uint8_t vbst_pct, vbst_reg, exp_reg = 0u;
    uint32_t sr, calr_raw, calr_mohm, exp_calr = 0u, max_temp, rms_mw;
    uint32_t drc_atk, drc_rel, stored_crc, calc_crc, reserved;
    int32_t master_mdb, peak_mdb, drc_thr;
    size_t expected_len;
    xring_biquad_f64_t bqs[XRING_CS35L43_MAX_BANDS] = {{0}};
    double freqs[XRING_CS35L43_MAX_BANDS] = {0};
    uint16_t i;
    int rc;

    if (!payload || len < sizeof(xring_cs35l43_open_hdr_t)) {
        set_err(err_buf, err_cap, "X35T payload truncated (%zu < 64)", len);
        return -EOVERFLOW;
    }
    if (memcmp(payload, XRING_CS35L43_OPEN_MAGIC, 4u) != 0) {
        set_err(err_buf, err_cap, "invalid X35T payload magic");
        return -EBADMSG;
    }

    ver = rd_le16(payload + 4u);
    bcnt = rd_le16(payload + 6u);
    if (ver != XRING_CS35L43_OPEN_VERSION) {
        set_err(err_buf, err_cap, "unsupported X35T version %u", ver);
        return -EINVAL;
    }
    if (bcnt > XRING_CS35L43_MAX_BANDS) {
        set_err(err_buf, err_cap, "X35T band_count %u exceeds max %u",
                bcnt, XRING_CS35L43_MAX_BANDS);
        return -ERANGE;
    }
    expected_len = sizeof(xring_cs35l43_open_hdr_t) +
                   (size_t)bcnt * sizeof(xring_cs35l43_open_band_t);
    if (len != expected_len) {
        set_err(err_buf, err_cap, "X35T payload size %zu != expected %zu", len, expected_len);
        return -EOVERFLOW;
    }

    stored_crc = rd_le32(payload + 60u);
    calc_crc = xring_csdsp_crc32_update(0u, payload, 60u);
    calc_crc = xring_csdsp_crc32_update(calc_crc, payload + 64u, len - 64u);
    if (calc_crc != stored_crc) {
        set_err(err_buf, err_cap, "X35T payload CRC-32 mismatch");
        return -EBADMSG;
    }

    vbst_pct = payload[8];
    vbst_reg = payload[9];
    vbst_mv = rd_le16(payload + 10u);
    sr = rd_le32(payload + 12u);
    master_mdb = rd_le32s(payload + 16u);
    calr_raw = rd_le32(payload + 20u);
    calr_mohm = rd_le32(payload + 24u);
    max_temp = rd_le32(payload + 28u);
    rms_mw = rd_le32(payload + 32u);
    peak_mdb = rd_le32s(payload + 36u);
    drc_thr = rd_le32s(payload + 40u);
    drc_ratio = rd_le16(payload + 44u);
    flags = rd_le16(payload + 46u);
    drc_atk = rd_le32(payload + 48u);
    drc_rel = rd_le32(payload + 52u);
    reserved = rd_le32(payload + 56u);

    if ((flags & ~1u) != 0u || reserved != 0u) {
        set_err(err_buf, err_cap, "X35T non-zero reserved/flag field");
        return -EBADMSG;
    }
    rc = xring_csdsp_cs35l43_vbst_pct_to_reg(vbst_pct, &exp_mv, &exp_reg);
    if (rc != 0 || vbst_mv != exp_mv || vbst_reg != exp_reg) {
        set_err(err_buf, err_cap,
                "X35T VBST %u%% (%u mV / 0x%02x) violates <= 64%% safe rail policy",
                (unsigned)vbst_pct, (unsigned)vbst_mv, (unsigned)vbst_reg);
        return -ERANGE;
    }
    if (!is_supported_sr(sr)) {
        set_err(err_buf, err_cap, "X35T unsupported sample rate %u", sr);
        return -EINVAL;
    }
    if (master_mdb < XRING_CS35L43_GAIN_MIN_MDB || master_mdb > XRING_CS35L43_GAIN_MAX_MDB) {
        set_err(err_buf, err_cap, "X35T master_gain_mdb %d exceeds 0.0 dB cap", master_mdb);
        return -ERANGE;
    }
    rc = xring_csdsp_cs35l43_calr_mohm_to_raw(calr_mohm, &exp_calr);
    if (rc != 0 || calr_raw == 0u || calr_raw != exp_calr) {
        set_err(err_buf, err_cap, "X35T calr %u mOhm (raw %u) invalid", calr_mohm, calr_raw);
        return -ERANGE;
    }
    if (max_temp < XRING_CS35L43_TEMP_MIN_MC || max_temp > XRING_CS35L43_TEMP_MAX_MC ||
        rms_mw < XRING_CS35L43_RMS_MIN_MW || rms_mw > XRING_CS35L43_RMS_MAX_MW ||
        peak_mdb < XRING_CS35L43_PEAK_MIN_MDB || peak_mdb > XRING_CS35L43_PEAK_MAX_MDB ||
        drc_thr < XRING_CS35L43_DRC_THRESH_MIN_MDB || drc_thr > XRING_CS35L43_DRC_THRESH_MAX_MDB ||
        drc_ratio < XRING_CS35L43_DRC_RATIO_MIN_X100 || drc_ratio > XRING_CS35L43_DRC_RATIO_MAX_X100 ||
        drc_atk < XRING_CS35L43_DRC_ATTACK_MIN_US || drc_atk > XRING_CS35L43_DRC_ATTACK_MAX_US ||
        drc_rel < XRING_CS35L43_DRC_RELEASE_MIN_US || drc_rel > XRING_CS35L43_DRC_RELEASE_MAX_US) {
        set_err(err_buf, err_cap, "X35T thermal/RMS/DRC parameter out of safe range");
        return -ERANGE;
    }

    for (i = 0u; i < bcnt; ++i) {
        const uint8_t *bp = payload + sizeof(xring_cs35l43_open_hdr_t) +
                            (size_t)i * sizeof(xring_cs35l43_open_band_t);
        uint32_t ftype = rd_le32(bp + 0u);
        uint32_t fmhz = rd_le32(bp + 4u);
        uint32_t qx = rd_le32(bp + 8u);
        int32_t gmdb = rd_le32s(bp + 12u);
        int32_t b0 = rd_le32s(bp + 16u);
        int32_t b1 = rd_le32s(bp + 20u);
        int32_t b2 = rd_le32s(bp + 24u);
        int32_t a1 = rd_le32s(bp + 28u);
        int32_t a2 = rd_le32s(bp + 32u);
        uint32_t bres = rd_le32(bp + 36u);

        if (ftype > (uint32_t)XRING_BIQUAD_ALLPASS || bres != 0u) {
            set_err(err_buf, err_cap, "X35T band[%u] invalid type or reserved word", i);
            return -EBADMSG;
        }
        if (gmdb < XRING_CS35L43_BAND_GAIN_MIN_MDB || gmdb > XRING_CS35L43_BAND_GAIN_MAX_MDB) {
            set_err(err_buf, err_cap, "X35T band[%u] gain_mdb %d exceeds 0.0 dB", i, gmdb);
            return -ERANGE;
        }
        if (ftype == (uint32_t)XRING_BIQUAD_FLAT) {
            if (fmhz != 0u || qx != 0u) {
                set_err(err_buf, err_cap, "X35T flat band[%u] must have canonical 0 freq/Q", i);
                return -EBADMSG;
            }
        } else if (fmhz < 20000u || (double)fmhz > 480.0 * (double)sr || qx < 100u || qx > 24000u) {
            set_err(err_buf, err_cap, "X35T band[%u] freq/Q out of bounds", i);
            return -ERANGE;
        }
        if (b0 < XRING_CSDSP_I24_MIN || b0 > XRING_CSDSP_I24_MAX ||
            b1 < XRING_CSDSP_I24_MIN || b1 > XRING_CSDSP_I24_MAX ||
            b2 < XRING_CSDSP_I24_MIN || b2 > XRING_CSDSP_I24_MAX ||
            a1 < XRING_CSDSP_I24_MIN || a1 > XRING_CSDSP_I24_MAX ||
            a2 < XRING_CSDSP_I24_MIN || a2 > XRING_CSDSP_I24_MAX) {
            set_err(err_buf, err_cap, "X35T band[%u] Q2.21 coefficient exceeds 24-bit signed", i);
            return -ERANGE;
        }
        bqs[i].b0 = (double)b0 / XRING_CSDSP_Q21_SCALE;
        bqs[i].b1 = (double)b1 / XRING_CSDSP_Q21_SCALE;
        bqs[i].b2 = (double)b2 / XRING_CSDSP_Q21_SCALE;
        bqs[i].a1 = (double)a1 / XRING_CSDSP_Q21_SCALE;
        bqs[i].a2 = (double)a2 / XRING_CSDSP_Q21_SCALE;
        if (!xring_csdsp_biquad_is_stable(bqs[i].a1, bqs[i].a2)) {
            set_err(err_buf, err_cap, "X35T band[%u] pole outside unit circle", i);
            return -ERANGE;
        }
        freqs[i] = (ftype == (uint32_t)XRING_BIQUAD_FLAT) ? 1000.0 : ((double)fmhz / 1000.0);
    }

    rc = check_combined_response(sr, master_mdb, bqs, freqs, bcnt, err_buf, err_cap);
    if (rc != 0)
        return rc;

    /* Recompute RBJ Q2.21 coefficients from wire parameters to defeat forged/arbitrary biquads. */
    for (i = 0u; i < bcnt; ++i) {
        const uint8_t *bp = payload + sizeof(xring_cs35l43_open_hdr_t) +
                            (size_t)i * sizeof(xring_cs35l43_open_band_t);
        uint32_t ftype = rd_le32(bp + 0u);
        uint32_t fmhz = rd_le32(bp + 4u);
        uint32_t qx = rd_le32(bp + 8u);
        int32_t gmdb = rd_le32s(bp + 12u);
        int32_t sb[5];
        int32_t eb[5];
        xring_biquad_f64_t rbq;
        xring_biquad_q21_t rq;
        int k;

        sb[0] = rd_le32s(bp + 16u);
        sb[1] = rd_le32s(bp + 20u);
        sb[2] = rd_le32s(bp + 24u);
        sb[3] = rd_le32s(bp + 28u);
        sb[4] = rd_le32s(bp + 32u);
        rc = xring_csdsp_biquad_design_rbj((xring_biquad_type_t)ftype, sr,
                                           (double)fmhz / 1000.0,
                                           (double)qx / 1000.0,
                                           (double)gmdb / 1000.0, &rbq);
        if (rc == 0)
            rc = xring_csdsp_biquad_quantize_q21(&rbq, &rq);
        if (rc != 0) {
            set_err(err_buf, err_cap, "X35T band[%u] wire params fail RBJ reconstruction", i);
            return -EBADMSG;
        }
        eb[0] = rq.b0; eb[1] = rq.b1; eb[2] = rq.b2; eb[3] = rq.a1; eb[4] = rq.a2;
        for (k = 0; k < 5; ++k) {
            int64_t diff = (int64_t)sb[k] - (int64_t)eb[k];
            if (diff < -1 || diff > 1) {
                set_err(err_buf, err_cap,
                        "X35T band[%u] Q2.21 coeff[%d] mismatch (stored=%d expected=%d)",
                        i, k, sb[k], eb[k]);
                return -EBADMSG;
            }
        }
    }

    if (out_vbst_pct) *out_vbst_pct = vbst_pct;
    if (out_vbst_mv) *out_vbst_mv = vbst_mv;
    if (out_vbst_reg) *out_vbst_reg = vbst_reg;
    if (out_band_count) *out_band_count = bcnt;
    return 0;
}
