/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_cs40l26.c - Independent CS40L26A LRA haptic waveform synthesizer,
 * declarative KV/JSON config parser, WMDR wavetable builder, and fail-closed
 * safety validator (VBST <= 64%, duty <= 64%, duration <= 250 ms, zero DC).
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

static int16_t rd_le16s(const uint8_t *p)
{
    uint16_t u = rd_le16(p);
    int16_t s = 0;
    memcpy(&s, &u, sizeof(s));
    return s;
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

static void wr_le16s(uint8_t *p, int16_t s)
{
    uint16_t u = 0u;
    memcpy(&u, &s, sizeof(u));
    wr_le16(p, u);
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

static bool is_supported_haptic_sr(uint32_t sr)
{
    return sr == 4000u || sr == 8000u || sr == 16000u || sr == 24000u || sr == 48000u;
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

XRING_CSDSP_API void xring_csdsp_cs40l26_cfg_init_safe(xring_cs40l26_cfg_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->profile_name, sizeof(cfg->profile_name), "%s", "cs40l26a_safe_default");
    cfg->sample_rate_hz = 8000u;
    cfg->fw_ver = XRING_CS40L26_FW_VER_DEFAULT;
    cfg->vbst_pct = 58u;
    cfg->f0_hz = 130.0;
    cfg->redc_mohm = 8600u;
    cfg->emit_vbst_reg = false;
    cfg->wave_count = 0u;
}

XRING_CSDSP_API int xring_csdsp_cs40l26_vbst_pct_to_reg(
    uint32_t vbst_pct, uint16_t *out_mv, uint8_t *out_reg)
{
    uint32_t mv, reg;

    if (!out_mv || !out_reg)
        return -EINVAL;
    if (vbst_pct == 0u) {
        *out_mv = 0u;
        *out_reg = 0u; /* CS40L26_BST_CTL_VP */
        return 0;
    }
    if (vbst_pct > XRING_CS40L26_VBST_MAX_SAFE_PCT)
        return -ERANGE;
    if (vbst_pct < XRING_CS40L26_VBST_MIN_ACTIVE_PCT)
        return -ERANGE;

    mv = (vbst_pct * XRING_CS40L26_VBST_MAX_HW_MV) / 100u;
    if (mv < XRING_CS40L26_VBST_MIN_MV || mv > XRING_CS40L26_VBST_MAX_SAFE_MV)
        return -ERANGE;

    /* cs40l26.h: 2500..11000 mV, 50 mV step, 0xAA = 11.0V, 0x5A = 7.0V (<= 7.04V). */
    reg = (mv - XRING_CS40L26_VBST_MIN_MV) / XRING_CS40L26_VBST_STEP_MV;
    if (reg > XRING_CS40L26_VBST_MAX_SAFE_REG)
        return -ERANGE;
    if (reg == 0u)
        reg = 1u; /* Distinguish active 2530 mV boost from 0x00 follow-VP sentinel */

    *out_mv = (uint16_t)mv;
    *out_reg = (uint8_t)reg;
    return 0;
}

XRING_CSDSP_API const char *xring_csdsp_wave_kind_name(xring_haptic_wave_kind_t kind)
{
    switch (kind) {
    case XRING_WAVE_CLICK:        return "click";
    case XRING_WAVE_DOUBLE_CLICK: return "double-click";
    case XRING_WAVE_TICK:         return "tick";
    case XRING_WAVE_HEAVY_THUD:   return "heavy-thud";
    default:                      return "unknown";
    }
}

XRING_CSDSP_API int xring_csdsp_wave_kind_parse(const char *s, xring_haptic_wave_kind_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "click") == 0)        { *out = XRING_WAVE_CLICK; return 0; }
    if (strcmp(s, "double-click") == 0) { *out = XRING_WAVE_DOUBLE_CLICK; return 0; }
    if (strcmp(s, "tick") == 0)         { *out = XRING_WAVE_TICK; return 0; }
    if (strcmp(s, "heavy-thud") == 0)   { *out = XRING_WAVE_HEAVY_THUD; return 0; }
    return -EINVAL;
}

static size_t calc_wave_sample_count(const xring_cs40l26_wave_cfg_t *w, uint32_t sr)
{
    size_t dur_n = (size_t)(((uint64_t)w->duration_ms * (uint64_t)sr) / 1000ULL);
    size_t brk_n = (size_t)(((uint64_t)w->brake_ms * (uint64_t)sr) / 1000ULL);
    size_t gap_n = (w->kind == XRING_WAVE_DOUBLE_CLICK)
                       ? (size_t)(((uint64_t)w->gap_ms * (uint64_t)sr) / 1000ULL)
                       : 0u;
    if (dur_n < 4u)
        dur_n = 4u;
    if (w->kind == XRING_WAVE_DOUBLE_CLICK)
        return (dur_n + brk_n) * 2u + gap_n;
    return dur_n + brk_n;
}

XRING_CSDSP_API int xring_csdsp_cs40l26_validate_cfg(
    const xring_cs40l26_cfg_t *cfg, char *err_buf, size_t err_cap)
{
    uint16_t vbst_mv = 0u;
    uint8_t vbst_reg = 0u;
    uint64_t total_samples = 0u;
    uint32_t i, j;
    int rc;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!cfg) {
        set_err(err_buf, err_cap, "NULL CS40L26A configuration");
        return -EINVAL;
    }
    if (!is_valid_profile_name(cfg->profile_name)) {
        set_err(err_buf, err_cap, "invalid CS40L26A profile_name");
        return -EINVAL;
    }
    if (!is_supported_haptic_sr(cfg->sample_rate_hz)) {
        set_err(err_buf, err_cap, "unsupported CS40L26A sample_rate_hz %u", cfg->sample_rate_hz);
        return -EINVAL;
    }
    if (cfg->fw_ver == 0u || cfg->fw_ver > 0x00FFFFFFu) {
        set_err(err_buf, err_cap, "invalid CS40L26A fw_ver 0x%x", cfg->fw_ver);
        return -ERANGE;
    }
    if (cfg->vbst_pct > XRING_CS40L26_VBST_MAX_SAFE_PCT) {
        set_err(err_buf, err_cap,
                "CS40L26A vbst_pct %u%% exceeds hard safety ceiling 64%% (7040 mV / reg 0x5A)",
                cfg->vbst_pct);
        return -ERANGE;
    }
    rc = xring_csdsp_cs40l26_vbst_pct_to_reg(cfg->vbst_pct, &vbst_mv, &vbst_reg);
    if (rc != 0) {
        set_err(err_buf, err_cap,
                "CS40L26A vbst_pct %u%% outside valid hardware range (0 or 23..64)",
                cfg->vbst_pct);
        return rc;
    }
    if (!(cfg->f0_hz >= XRING_CS40L26_F0_MIN_HZ && cfg->f0_hz <= XRING_CS40L26_F0_MAX_HZ)) {
        set_err(err_buf, err_cap,
                "CS40L26A f0_hz %.2f outside safe LRA window [80.0, 320.0] Hz", cfg->f0_hz);
        return -ERANGE;
    }
    if (cfg->redc_mohm < XRING_CS40L26_REDC_MIN_MOHM ||
        cfg->redc_mohm > XRING_CS40L26_REDC_MAX_MOHM) {
        set_err(err_buf, err_cap,
                "CS40L26A redc_mohm %u outside safe window [3000, 32000] mOhm", cfg->redc_mohm);
        return -ERANGE;
    }
    if (cfg->wave_count == 0u || cfg->wave_count > XRING_CS40L26_MAX_WAVES) {
        set_err(err_buf, err_cap,
                "CS40L26A wave_count %u must be within [1, %u]",
                cfg->wave_count, XRING_CS40L26_MAX_WAVES);
        return (cfg->wave_count == 0u) ? -EINVAL : -ERANGE;
    }

    for (i = 0u; i < cfg->wave_count; ++i) {
        const xring_cs40l26_wave_cfg_t *w = &cfg->waves[i];
        /* Inherit global f0_hz ONLY when explicitly 0.0; reject negative or NaN values. */
        double f0 = (w->f0_hz == 0.0) ? cfg->f0_hz : w->f0_hz;
        uint32_t active_ms;

        if (w->kind < XRING_WAVE_CLICK || w->kind > XRING_WAVE_HEAVY_THUD) {
            set_err(err_buf, err_cap, "CS40L26A wave[%u] unknown kind %u", i, (unsigned)w->kind);
            return -EINVAL;
        }
        for (j = 0u; j < i; ++j) {
            if (cfg->waves[j].wave_id == w->wave_id) {
                set_err(err_buf, err_cap, "duplicate CS40L26A wave id %u", (unsigned)w->wave_id);
                return -EEXIST;
            }
        }
        if (w->amplitude_pct == 0u || w->amplitude_pct > XRING_CS40L26_AMP_MAX_SAFE_PCT) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] amplitude_pct %u%% outside safe [1, 64]%%",
                    i, w->amplitude_pct);
            return -ERANGE;
        }
        if (cfg->vbst_pct > 0u && w->amplitude_pct > cfg->vbst_pct) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] amplitude_pct %u%% exceeds configured vbst_pct %u%%",
                    i, w->amplitude_pct, cfg->vbst_pct);
            return -ERANGE;
        }
        if (w->duty_cycle_pct == 0u || w->duty_cycle_pct > XRING_CS40L26_DUTY_MAX_SAFE_PCT) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] duty_cycle_pct %u%% outside safe [1, 64]%%",
                    i, w->duty_cycle_pct);
            return -ERANGE;
        }
        if (w->duration_ms < XRING_CS40L26_DUR_MIN_MS ||
            w->duration_ms > XRING_CS40L26_DUR_MAX_MS) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] duration_ms %u outside safe [1, 250] ms",
                    i, w->duration_ms);
            return -ERANGE;
        }
        if (w->brake_ms > XRING_CS40L26_BRAKE_MAX_MS) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] brake_ms %u exceeds max %u ms",
                    i, w->brake_ms, XRING_CS40L26_BRAKE_MAX_MS);
            return -ERANGE;
        }
        if (w->kind == XRING_WAVE_DOUBLE_CLICK) {
            if (w->gap_ms == 0u || w->gap_ms > XRING_CS40L26_GAP_MAX_MS) {
                set_err(err_buf, err_cap,
                        "CS40L26A wave[%u] double-click gap_ms %u outside [1, 200] ms",
                        i, w->gap_ms);
                return -ERANGE;
            }
            active_ms = (w->duration_ms + w->brake_ms) * 2u;
        } else {
            if (w->gap_ms != 0u) {
                set_err(err_buf, err_cap,
                        "CS40L26A wave[%u] gap_ms only allowed for double-click", i);
                return -EINVAL;
            }
            active_ms = w->duration_ms + w->brake_ms;
        }
        if (active_ms > XRING_CS40L26_DUR_MAX_MS) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] total active drive %u ms exceeds 250 ms limit",
                    i, active_ms);
            return -ERANGE;
        }
        if (!(f0 >= XRING_CS40L26_F0_MIN_HZ && f0 <= XRING_CS40L26_F0_MAX_HZ)) {
            set_err(err_buf, err_cap,
                    "CS40L26A wave[%u] f0_hz %.2f outside safe [80.0, 320.0] Hz", i, f0);
            return -ERANGE;
        }
        total_samples += (uint64_t)calc_wave_sample_count(w, cfg->sample_rate_hz);
        if (total_samples > XRING_CS40L26_MAX_TOTAL_SAMPLES) {
            set_err(err_buf, err_cap, "CS40L26A total wavetable samples exceed limit");
            return -EFBIG;
        }
    }
    return 0;
}

static void fill_single_pulse(double *dst, size_t dur_n, size_t brk_n,
                              xring_haptic_wave_kind_t kind,
                              uint32_t sr, double f0_hz)
{
    size_t i;
    double g_edge = xring_csdsp_exp(-0.5 * (0.5 / 0.17) * (0.5 / 0.17));
    double g_norm = 1.0 - g_edge;

    for (i = 0u; i < dur_n; ++i) {
        double u = (dur_n > 1u) ? ((double)i / (double)(dur_n - 1u)) : 0.0;
        double t = (double)i / (double)sr;
        double carrier = xring_csdsp_sin(2.0 * XRING_CSDSP_PI * f0_hz * t);
        double env = 0.0;

        if (kind == XRING_WAVE_CLICK || kind == XRING_WAVE_DOUBLE_CLICK) {
            env = 0.5 * (1.0 - xring_csdsp_cos(2.0 * XRING_CSDSP_PI * u));
        } else if (kind == XRING_WAVE_TICK) {
            double z = (u - 0.5) / 0.17;
            env = (xring_csdsp_exp(-0.5 * z * z) - g_edge) / g_norm;
            if (env < 0.0) env = 0.0;
        } else {
            /* heavy-thud: smooth cosine rise (15%), damped exponential decay, Hann fade-out */
            if (u < 0.15) {
                env = 0.5 * (1.0 - xring_csdsp_cos(XRING_CSDSP_PI * (u / 0.15)));
            } else {
                double decay = xring_csdsp_exp(-2.4 * (u - 0.15));
                double tail = (u > 0.80)
                                  ? 0.5 * (1.0 + xring_csdsp_cos(XRING_CSDSP_PI * ((u - 0.80) / 0.20)))
                                  : 1.0;
                env = decay * tail;
            }
        }
        dst[i] = env * carrier;
    }

    for (i = 0u; i < brk_n; ++i) {
        double u = (brk_n > 1u) ? ((double)i / (double)(brk_n - 1u)) : 1.0;
        double t = (double)(dur_n + i) / (double)sr;
        double env = 0.28 * 0.5 * (1.0 - xring_csdsp_cos(2.0 * XRING_CSDSP_PI * u)) *
                     xring_csdsp_exp(-2.0 * u);
        dst[dur_n + i] = -env * xring_csdsp_sin(2.0 * XRING_CSDSP_PI * f0_hz * t);
    }

    if (dur_n + brk_n >= 2u) {
        size_t pn = dur_n + brk_n;
        double sum = 0.0;
        dst[0] = 0.0;
        dst[pn - 1u] = 0.0;
        if (pn > 2u) {
            for (i = 1u; i + 1u < pn; ++i)
                sum += dst[i];
            sum /= (double)(pn - 2u);
            for (i = 1u; i + 1u < pn; ++i)
                dst[i] -= sum;
        }
    }
}

XRING_CSDSP_API int xring_csdsp_cs40l26_synth_wave(
    const xring_cs40l26_wave_cfg_t *wave,
    uint32_t sample_rate_hz,
    double default_f0_hz,
    int16_t **out_samples,
    size_t *out_count,
    uint32_t *out_peak_abs,
    uint32_t *out_rms_pct_x100,
    int32_t *out_dc_mean_x1000)
{
    double f0;
    size_t dur_n, brk_n, gap_n, total_n, i;
    double *raw = NULL;
    int16_t *pcm = NULL;
    double max_abs = 0.0;
    uint32_t max_code;
    double scale;
    int64_t sum_s = 0;
    uint64_t sum_sq = 0u;
    uint32_t peak_abs = 0u;
    double rms_pct;

    if (!wave || !out_samples || !out_count)
        return -EINVAL;
    *out_samples = NULL;
    *out_count = 0u;
    if (!is_supported_haptic_sr(sample_rate_hz))
        return -EINVAL;
    if (wave->kind < XRING_WAVE_CLICK || wave->kind > XRING_WAVE_HEAVY_THUD)
        return -EINVAL;
    if (wave->amplitude_pct == 0u || wave->amplitude_pct > XRING_CS40L26_AMP_MAX_SAFE_PCT ||
        wave->duty_cycle_pct == 0u || wave->duty_cycle_pct > XRING_CS40L26_DUTY_MAX_SAFE_PCT ||
        wave->duration_ms < XRING_CS40L26_DUR_MIN_MS ||
        wave->duration_ms > XRING_CS40L26_DUR_MAX_MS ||
        wave->brake_ms > XRING_CS40L26_BRAKE_MAX_MS)
        return -ERANGE;
    if (wave->kind == XRING_WAVE_DOUBLE_CLICK) {
        if (wave->gap_ms == 0u || wave->gap_ms > XRING_CS40L26_GAP_MAX_MS ||
            (wave->duration_ms + wave->brake_ms) * 2u > XRING_CS40L26_DUR_MAX_MS)
            return -ERANGE;
    } else {
        if (wave->gap_ms != 0u)
            return -EINVAL;
        if (wave->duration_ms + wave->brake_ms > XRING_CS40L26_DUR_MAX_MS)
            return -ERANGE;
    }

    /* Inherit default_f0_hz ONLY when explicitly 0.0; reject negative or NaN values. */
    f0 = (wave->f0_hz == 0.0) ? default_f0_hz : wave->f0_hz;
    if (!(f0 >= XRING_CS40L26_F0_MIN_HZ && f0 <= XRING_CS40L26_F0_MAX_HZ))
        return -ERANGE;

    dur_n = (size_t)(((uint64_t)wave->duration_ms * (uint64_t)sample_rate_hz) / 1000ULL);
    if (dur_n < 4u)
        dur_n = 4u;
    brk_n = (size_t)(((uint64_t)wave->brake_ms * (uint64_t)sample_rate_hz) / 1000ULL);
    gap_n = (wave->kind == XRING_WAVE_DOUBLE_CLICK)
                ? (size_t)(((uint64_t)wave->gap_ms * (uint64_t)sample_rate_hz) / 1000ULL)
                : 0u;
    total_n = calc_wave_sample_count(wave, sample_rate_hz);
    if (total_n < 4u || total_n > XRING_CS40L26_MAX_TOTAL_SAMPLES)
        return -ERANGE;

    raw = (double *)calloc(total_n, sizeof(double));
    pcm = (int16_t *)calloc(total_n, sizeof(int16_t));
    if (!raw || !pcm) {
        free(raw);
        free(pcm);
        return -ENOMEM;
    }

    fill_single_pulse(raw, dur_n, brk_n, wave->kind, sample_rate_hz, f0);
    if (wave->kind == XRING_WAVE_DOUBLE_CLICK) {
        size_t second_off = dur_n + brk_n + gap_n;
        fill_single_pulse(raw + second_off, dur_n, brk_n, wave->kind, sample_rate_hz, f0);
    }

    for (i = 0u; i < total_n; ++i) {
        double a = (raw[i] < 0.0) ? -raw[i] : raw[i];
        if (a > max_abs)
            max_abs = a;
    }

    max_code = (wave->amplitude_pct * XRING_CS40L26_Q15_FULL_SCALE) / 100u;
    if (max_code > XRING_CS40L26_Q15_MAX_SAFE)
        max_code = XRING_CS40L26_Q15_MAX_SAFE;

    scale = (max_abs > 1.0e-12) ? (((double)max_code * 0.995) / max_abs) : 0.0;

    /* Enforce RMS duty-cycle ceiling <= wave->duty_cycle_pct (<= 64%). */
    {
        double f_sq = 0.0;
        double f_rms_pct;
        for (i = 0u; i < total_n; ++i) {
            double v = raw[i] * scale;
            f_sq += v * v;
        }
        f_rms_pct = (xring_csdsp_sqrt(f_sq / (double)total_n) /
                     (double)XRING_CS40L26_Q15_FULL_SCALE) * 100.0;
        if (f_rms_pct > (double)wave->duty_cycle_pct * 0.99 && f_rms_pct > 1.0e-12)
            scale *= ((double)wave->duty_cycle_pct * 0.99) / f_rms_pct;
    }

    for (i = 0u; i < total_n; ++i) {
        double v = raw[i] * scale;
        int32_t q = (v >= 0.0) ? (int32_t)(v + 0.5) : (int32_t)(v - 0.5);
        if (q > (int32_t)max_code) q = (int32_t)max_code;
        if (q < -(int32_t)max_code) q = -(int32_t)max_code;
        pcm[i] = (int16_t)q;
    }
    pcm[0] = 0;
    pcm[total_n - 1u] = 0;

    /* Cancel residual integer rounding DC bias across interior samples. */
    for (i = 0u; i < total_n; ++i)
        sum_s += (int64_t)pcm[i];
    if (total_n > 2u && sum_s != 0) {
        int32_t step = (sum_s > 0) ? -1 : 1;
        size_t pass;
        for (pass = 0u; pass < 4u && sum_s != 0; ++pass) {
            for (i = 1u; i + 1u < total_n && sum_s != 0; ++i) {
                int32_t cur = (int32_t)pcm[i];
                int32_t nxt = cur + step;
                /* Preserve silence inside double-click gap and inner pulse zero endpoints. */
                if (wave->kind == XRING_WAVE_DOUBLE_CLICK &&
                    i >= dur_n + brk_n - 1u && i <= dur_n + brk_n + gap_n)
                    continue;
                if (nxt >= -(int32_t)max_code && nxt <= (int32_t)max_code) {
                    pcm[i] = (int16_t)nxt;
                    sum_s += (int64_t)step;
                }
            }
        }
    }

    sum_s = 0;
    for (i = 0u; i < total_n; ++i) {
        int32_t v = (int32_t)pcm[i];
        uint32_t av = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
        if (av > peak_abs)
            peak_abs = av;
        sum_s += (int64_t)v;
        sum_sq += (uint64_t)av * (uint64_t)av;
    }
    rms_pct = (xring_csdsp_sqrt((double)sum_sq / (double)total_n) /
               (double)XRING_CS40L26_Q15_FULL_SCALE) * 100.0;

    free(raw);

    if (peak_abs > max_code || peak_abs > XRING_CS40L26_Q15_MAX_SAFE ||
        rms_pct > (double)wave->duty_cycle_pct + 0.01 ||
        ((sum_s < 0 ? -sum_s : sum_s) * 2 > (int64_t)total_n)) {
        free(pcm);
        return -ERANGE;
    }

    *out_samples = pcm;
    *out_count = total_n;
    if (out_peak_abs) *out_peak_abs = peak_abs;
    if (out_rms_pct_x100) *out_rms_pct_x100 = (uint32_t)(rms_pct * 100.0 + 0.5);
    if (out_dc_mean_x1000) {
        double mean_m = ((double)sum_s * 1000.0) / (double)total_n;
        *out_dc_mean_x1000 = (mean_m >= 0.0) ? (int32_t)(mean_m + 0.5)
                                             : (int32_t)(mean_m - 0.5);
    }
    return 0;
}

static int apply_top_kv(xring_cs40l26_cfg_t *cfg, const char *key, const char *val,
                        uint32_t *seen_mask, char *err_buf, size_t err_cap)
{
    uint32_t bit = 0u;
    int rc = 0;

    if (strcmp(key, "profile_name") == 0)        bit = 1u << 0;
    else if (strcmp(key, "sample_rate_hz") == 0) bit = 1u << 1;
    else if (strcmp(key, "fw_ver") == 0)         bit = 1u << 2;
    else if (strcmp(key, "vbst_pct") == 0)       bit = 1u << 3;
    else if (strcmp(key, "f0_hz") == 0)          bit = 1u << 4;
    else if (strcmp(key, "redc_mohm") == 0)      bit = 1u << 5;
    else if (strcmp(key, "emit_vbst_reg") == 0)  bit = 1u << 6;
    else {
        set_err(err_buf, err_cap, "unknown CS40L26A config key '%s'", key);
        return -EINVAL;
    }

    if ((*seen_mask) & bit) {
        set_err(err_buf, err_cap, "duplicate CS40L26A config key '%s'", key);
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
        rc = xring_csdsp_parse_u32_strict(val, 1000u, 192000u, false, &cfg->sample_rate_hz);
    } else if (strcmp(key, "fw_ver") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 1u, 0x00FFFFFFu, true, &cfg->fw_ver);
    } else if (strcmp(key, "vbst_pct") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000u, false, &cfg->vbst_pct);
    } else if (strcmp(key, "f0_hz") == 0) {
        rc = xring_csdsp_parse_f64_strict(val, 0.0, 10000.0, &cfg->f0_hz);
    } else if (strcmp(key, "redc_mohm") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000000u, false, &cfg->redc_mohm);
    } else if (strcmp(key, "emit_vbst_reg") == 0) {
        rc = parse_bool_strict(val, &cfg->emit_vbst_reg);
    }
    if (rc != 0)
        set_err(err_buf, err_cap, "invalid value '%s' for CS40L26A key '%s'", val, key);
    return rc;
}

static int apply_wave_kv(xring_cs40l26_wave_cfg_t *w, const char *key, const char *val,
                         uint32_t *seen_mask, char *err_buf, size_t err_cap)
{
    uint32_t bit = 0u;
    int rc = 0;

    if (strcmp(key, "id") == 0)                  bit = 1u << 0;
    else if (strcmp(key, "kind") == 0)           bit = 1u << 1;
    else if (strcmp(key, "amplitude_pct") == 0)  bit = 1u << 2;
    else if (strcmp(key, "duty_cycle_pct") == 0) bit = 1u << 3;
    else if (strcmp(key, "duration_ms") == 0)    bit = 1u << 4;
    else if (strcmp(key, "gap_ms") == 0)         bit = 1u << 5;
    else if (strcmp(key, "brake_ms") == 0)       bit = 1u << 6;
    else if (strcmp(key, "f0_hz") == 0)          bit = 1u << 7;
    else {
        set_err(err_buf, err_cap, "unknown CS40L26A [wave] key '%s'", key);
        return -EINVAL;
    }

    if ((*seen_mask) & bit) {
        set_err(err_buf, err_cap, "duplicate CS40L26A [wave] key '%s'", key);
        return -EINVAL;
    }
    *seen_mask |= bit;

    if (strcmp(key, "id") == 0) {
        uint32_t v = 0u;
        rc = xring_csdsp_parse_u32_strict(val, 0u, 65535u, false, &v);
        if (rc == 0) w->wave_id = (uint16_t)v;
    } else if (strcmp(key, "kind") == 0) {
        rc = xring_csdsp_wave_kind_parse(val, &w->kind);
    } else if (strcmp(key, "amplitude_pct") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000u, false, &w->amplitude_pct);
    } else if (strcmp(key, "duty_cycle_pct") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 1000u, false, &w->duty_cycle_pct);
    } else if (strcmp(key, "duration_ms") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 60000u, false, &w->duration_ms);
    } else if (strcmp(key, "gap_ms") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 60000u, false, &w->gap_ms);
    } else if (strcmp(key, "brake_ms") == 0) {
        rc = xring_csdsp_parse_u32_strict(val, 0u, 60000u, false, &w->brake_ms);
    } else if (strcmp(key, "f0_hz") == 0) {
        rc = xring_csdsp_parse_f64_strict(val, 0.0, 10000.0, &w->f0_hz);
    }
    if (rc != 0)
        set_err(err_buf, err_cap, "invalid value '%s' for CS40L26A wave key '%s'", val, key);
    return rc;
}

static void skip_ws(const char *s, size_t len, size_t *pos)
{
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' ||
                          s[*pos] == '\r' || s[*pos] == '\n'))
        (*pos)++;
}

static int json_read_string(const char *s, size_t len, size_t *pos, char *out, size_t cap)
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

static int parse_cs40l26_json(const char *s, size_t len, xring_cs40l26_cfg_t *cfg,
                              char *err_buf, size_t err_cap)
{
    size_t pos = 0u;
    uint32_t top_seen = 0u;
    bool seen_waves = false;

    skip_ws(s, len, &pos);
    if (pos >= len || s[pos] != '{')
        return -EINVAL;
    pos++;
    skip_ws(s, len, &pos);
    if (pos < len && s[pos] == '}') {
        set_err(err_buf, err_cap,
                "empty CS40L26A JSON config (explicit waveform parameters required)");
        return -EINVAL;
    }

    for (;;) {
        char key[64];
        int rc;
        skip_ws(s, len, &pos);
        rc = json_read_string(s, len, &pos, key, sizeof(key));
        if (rc != 0) {
            set_err(err_buf, err_cap, "expected JSON string key in CS40L26A config");
            return rc;
        }
        skip_ws(s, len, &pos);
        if (pos >= len || s[pos] != ':') {
            set_err(err_buf, err_cap, "expected ':' after JSON key '%s'", key);
            return -EINVAL;
        }
        pos++;
        skip_ws(s, len, &pos);

        if (strcmp(key, "waves") == 0) {
            if (seen_waves) {
                set_err(err_buf, err_cap, "duplicate JSON 'waves' array");
                return -EINVAL;
            }
            seen_waves = true;
            if (pos >= len || s[pos] != '[') {
                set_err(err_buf, err_cap, "expected '[' for JSON 'waves'");
                return -EINVAL;
            }
            pos++;
            skip_ws(s, len, &pos);
            if (pos < len && s[pos] == ']') {
                pos++;
            } else {
                for (;;) {
                    xring_cs40l26_wave_cfg_t w;
                    uint32_t wseen = 0u;
                    if (cfg->wave_count >= XRING_CS40L26_MAX_WAVES) {
                        set_err(err_buf, err_cap, "CS40L26A wave count exceeds %u",
                                XRING_CS40L26_MAX_WAVES);
                        return -ERANGE;
                    }
                    memset(&w, 0, sizeof(w));
                    w.wave_id = (uint16_t)cfg->wave_count;

                    skip_ws(s, len, &pos);
                    if (pos >= len || s[pos] != '{') {
                        set_err(err_buf, err_cap, "expected '{' in JSON wave element");
                        return -EINVAL;
                    }
                    pos++;
                    skip_ws(s, len, &pos);
                    if (pos < len && s[pos] == '}') {
                        set_err(err_buf, err_cap,
                                "empty CS40L26A JSON wave object (explicit wave parameters required)");
                        return -EINVAL;
                    } else {
                        for (;;) {
                            char wk[32], wv[64];
                            bool is_str = false;
                            skip_ws(s, len, &pos);
                            rc = json_read_string(s, len, &pos, wk, sizeof(wk));
                            if (rc != 0) {
                                set_err(err_buf, err_cap, "expected JSON string key in wave object");
                                return rc;
                            }
                            skip_ws(s, len, &pos);
                            if (pos >= len || s[pos] != ':') {
                                set_err(err_buf, err_cap, "expected ':' after JSON wave key '%s'", wk);
                                return -EINVAL;
                            }
                            pos++;
                            rc = json_read_scalar(s, len, &pos, wv, sizeof(wv), &is_str);
                            if (rc != 0) {
                                set_err(err_buf, err_cap, "invalid JSON scalar for wave key '%s'", wk);
                                return rc;
                            }
                            if (strcmp(wk, "kind") == 0) {
                                if (!is_str) {
                                    set_err(err_buf, err_cap, "JSON type mismatch for wave key 'kind'");
                                    return -EINVAL;
                                }
                            } else if (strcmp(wk, "f0_hz") == 0) {
                                if (is_str || !is_valid_json_number_token(wv, true)) {
                                    set_err(err_buf, err_cap, "invalid JSON number for wave key 'f0_hz'");
                                    return -EINVAL;
                                }
                            } else if (is_str || !is_valid_json_number_token(wv, false)) {
                                set_err(err_buf, err_cap, "invalid JSON integer for wave key '%s'", wk);
                                return -EINVAL;
                            }
                            rc = apply_wave_kv(&w, wk, wv, &wseen, err_buf, err_cap);
                            if (rc != 0) return rc;
                            skip_ws(s, len, &pos);
                            if (pos < len && s[pos] == ',') { pos++; continue; }
                            if (pos < len && s[pos] == '}') { pos++; break; }
                            set_err(err_buf, err_cap, "malformed JSON wave object");
                            return -EINVAL;
                        }
                    }
                    {
                        const uint32_t req_wave_mask = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4);
                        if ((wseen & req_wave_mask) != req_wave_mask) {
                            set_err(err_buf, err_cap,
                                    "CS40L26A JSON wave[%u] missing required parameter (kind, amplitude_pct, duty_cycle_pct, duration_ms)",
                                    cfg->wave_count);
                            return -EINVAL;
                        }
                    }
                    cfg->waves[cfg->wave_count++] = w;
                    skip_ws(s, len, &pos);
                    if (pos < len && s[pos] == ',') { pos++; continue; }
                    if (pos < len && s[pos] == ']') { pos++; break; }
                    set_err(err_buf, err_cap, "malformed JSON 'waves' array");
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
            } else if (strcmp(key, "f0_hz") == 0) {
                if (is_str || !is_valid_json_number_token(val, true)) {
                    set_err(err_buf, err_cap, "invalid JSON number for key 'f0_hz'");
                    return -EINVAL;
                }
            } else if (is_str || !is_valid_json_number_token(val, false)) {
                set_err(err_buf, err_cap, "invalid JSON integer for key '%s'", key);
                return -EINVAL;
            }
            rc = apply_top_kv(cfg, key, val, &top_seen, err_buf, err_cap);
            if (rc != 0) return rc;
        }

        skip_ws(s, len, &pos);
        if (pos < len && s[pos] == ',') { pos++; continue; }
        if (pos < len && s[pos] == '}') { pos++; break; }
        set_err(err_buf, err_cap, "expected ',' or '}' in CS40L26A JSON config");
        return -EINVAL;
    }

    skip_ws(s, len, &pos);
    if (pos != len) {
        set_err(err_buf, err_cap, "trailing data after CS40L26A JSON object");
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

XRING_CSDSP_API int xring_csdsp_cs40l26_parse_config(
    const char *text, size_t len,
    xring_cs40l26_cfg_t *out_cfg,
    char *err_buf, size_t err_cap)
{
    xring_cs40l26_cfg_t cfg;
    size_t pos = 0u, line_no = 0u;
    uint32_t top_seen = 0u;
    uint32_t wave_seen = 0u;
    bool in_wave = false;
    int rc;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!text || len == 0u || !out_cfg) {
        set_err(err_buf, err_cap, "empty CS40L26A config input");
        return -EINVAL;
    }
    if (!xring_csdsp_is_valid_ascii_text((const uint8_t *)text, len, false)) {
        set_err(err_buf, err_cap, "CS40L26A config contains non-ASCII or NUL byte");
        return -EBADMSG;
    }

    xring_csdsp_cs40l26_cfg_init_safe(&cfg);
    skip_ws(text, len, &pos);
    if (pos < len && text[pos] == '{') {
        rc = parse_cs40l26_json(text, len, &cfg, err_buf, err_cap);
        if (rc != 0)
            return rc;
        rc = xring_csdsp_cs40l26_validate_cfg(&cfg, err_buf, err_cap);
        if (rc == 0)
            *out_cfg = cfg;
        return rc;
    }

    pos = 0u;
    while (pos < len) {
        size_t start = pos, llen;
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
            set_err(err_buf, err_cap, "bare CR character rejected on CS40L26A config line %zu", line_no);
            return -EBADMSG;
        }
        if (llen >= sizeof(line)) {
            set_err(err_buf, err_cap, "CS40L26A config line %zu too long", line_no);
            return -EINVAL;
        }
        memcpy(line, text + start, llen);
        line[llen] = '\0';

        t = trim_ascii(line);
        if (t[0] == '\0' || t[0] == '#')
            continue;
        if (t[0] == '[') {
            if (strcmp(t, "[wave]") != 0) {
                set_err(err_buf, err_cap, "unknown section '%s' on line %zu", t, line_no);
                return -EINVAL;
            }
            if (in_wave) {
                const uint32_t req_wave_mask = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4);
                if (wave_seen == 0u) {
                    set_err(err_buf, err_cap,
                            "empty CS40L26A [wave] section without parameters (explicit wave parameters required)");
                    return -EINVAL;
                }
                if ((wave_seen & req_wave_mask) != req_wave_mask) {
                    set_err(err_buf, err_cap,
                            "CS40L26A [wave] section missing required parameter (kind, amplitude_pct, duty_cycle_pct, duration_ms)");
                    return -EINVAL;
                }
            }
            if (cfg.wave_count >= XRING_CS40L26_MAX_WAVES) {
                set_err(err_buf, err_cap, "too many [wave] sections (max %u)",
                        XRING_CS40L26_MAX_WAVES);
                return -ERANGE;
            }
            in_wave = true;
            wave_seen = 0u;
            memset(&cfg.waves[cfg.wave_count], 0, sizeof(cfg.waves[0]));
            cfg.waves[cfg.wave_count].wave_id = (uint16_t)cfg.wave_count;
            cfg.wave_count++;
            continue;
        }

        eq = strchr(t, '=');
        if (!eq) {
            set_err(err_buf, err_cap, "missing '=' on CS40L26A config line %zu", line_no);
            return -EINVAL;
        }
        *eq = '\0';
        k = trim_ascii(t);
        v = trim_ascii(eq + 1);
        if (k[0] == '\0' || v[0] == '\0') {
            set_err(err_buf, err_cap, "empty key or value on line %zu", line_no);
            return -EINVAL;
        }

        if (in_wave)
            rc = apply_wave_kv(&cfg.waves[cfg.wave_count - 1u], k, v,
                               &wave_seen, err_buf, err_cap);
        else
            rc = apply_top_kv(&cfg, k, v, &top_seen, err_buf, err_cap);
        if (rc != 0)
            return rc;
    }

    if (in_wave) {
        const uint32_t req_wave_mask = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4);
        if (wave_seen == 0u) {
            set_err(err_buf, err_cap,
                    "empty CS40L26A [wave] section without parameters (explicit wave parameters required)");
            return -EINVAL;
        }
        if ((wave_seen & req_wave_mask) != req_wave_mask) {
            set_err(err_buf, err_cap,
                    "CS40L26A [wave] section missing required parameter (kind, amplitude_pct, duty_cycle_pct, duration_ms)");
            return -EINVAL;
        }
    }
    if (top_seen == 0u && cfg.wave_count == 0u) {
        set_err(err_buf, err_cap,
                "empty CS40L26A config (whitespace or comments only; explicit waveform config required)");
        return -EINVAL;
    }

    rc = xring_csdsp_cs40l26_validate_cfg(&cfg, err_buf, err_cap);
    if (rc == 0)
        *out_cfg = cfg;
    return rc;
}

XRING_CSDSP_API int xring_csdsp_cs40l26_build_wmdr(
    const xring_cs40l26_cfg_t *cfg,
    uint8_t **out_buf, size_t *out_len,
    char *err_buf, size_t err_cap)
{
    uint16_t vbst_mv = 0u;
    uint8_t vbst_reg = 0u;
    int16_t *wave_pcm[XRING_CS40L26_MAX_WAVES] = {NULL};
    size_t wave_len[XRING_CS40L26_MAX_WAVES] = {0};
    uint32_t wave_peak[XRING_CS40L26_MAX_WAVES] = {0};
    uint32_t wave_rms[XRING_CS40L26_MAX_WAVES] = {0};
    int32_t wave_dc[XRING_CS40L26_MAX_WAVES] = {0};
    size_t total_samples = 0u, pcm_bytes_aligned, pay_len, sample_cursor = 0u;
    uint32_t max_amp = 0u, max_dur = 0u, i;
    uint8_t *pay = NULL;
    uint8_t vbst_be[4];
    char meta[192];
    int mlen;
    xring_wmdr_block_spec_t blks[4];
    size_t nblks = 0u;
    xring_wmdr_build_spec_t bspec;
    uint8_t *wmdr = NULL;
    size_t wmdr_len = 0u;
    int rc = 0;

    if (!out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = xring_csdsp_cs40l26_validate_cfg(cfg, err_buf, err_cap);
    if (rc != 0)
        return rc;

    (void)xring_csdsp_cs40l26_vbst_pct_to_reg(cfg->vbst_pct, &vbst_mv, &vbst_reg);

    for (i = 0u; i < cfg->wave_count; ++i) {
        const xring_cs40l26_wave_cfg_t *w = &cfg->waves[i];
        rc = xring_csdsp_cs40l26_synth_wave(w, cfg->sample_rate_hz, cfg->f0_hz,
                                            &wave_pcm[i], &wave_len[i],
                                            &wave_peak[i], &wave_rms[i], &wave_dc[i]);
        if (rc != 0) {
            set_err(err_buf, err_cap, "CS40L26A wave[%u] synthesis failed (%d)", i, rc);
            goto cleanup;
        }
        total_samples += wave_len[i];
        if (w->amplitude_pct > max_amp)
            max_amp = w->amplitude_pct;
        if (w->duration_ms > max_dur)
            max_dur = w->duration_ms;
    }

    pcm_bytes_aligned = ((total_samples * 2u) + 3u) & ~(size_t)3u;
    pay_len = sizeof(xring_cs40l26_open_hdr_t) +
              (size_t)cfg->wave_count * sizeof(xring_cs40l26_open_wave_desc_t) +
              pcm_bytes_aligned;
    pay = (uint8_t *)calloc(1u, pay_len);
    if (!pay) {
        rc = -ENOMEM;
        goto cleanup;
    }

    memcpy(pay, XRING_CS40L26_OPEN_MAGIC, 4u);
    wr_le16(pay + 4u, XRING_CS40L26_OPEN_VERSION);
    wr_le16(pay + 6u, XRING_CS40L26_WT_TYPE_V6_PCM);
    wr_le32(pay + 8u, cfg->sample_rate_hz);
    pay[12] = (uint8_t)cfg->vbst_pct;
    pay[13] = vbst_reg;
    wr_le16(pay + 14u, vbst_mv);
    wr_le32(pay + 16u, max_amp);
    wr_le32(pay + 20u, (uint32_t)(cfg->f0_hz * 1000.0 + 0.5));
    wr_le32(pay + 24u, cfg->redc_mohm);
    wr_le16(pay + 28u, (uint16_t)cfg->wave_count);
    wr_le16(pay + 30u, cfg->emit_vbst_reg ? 1u : 0u);
    wr_le32(pay + 32u, (uint32_t)total_samples);
    wr_le32(pay + 36u, max_dur);
    wr_le32(pay + 40u, 0u);
    wr_le32(pay + 44u, 0u);

    {
        uint8_t *pcm_base = pay + sizeof(xring_cs40l26_open_hdr_t) +
                            (size_t)cfg->wave_count * sizeof(xring_cs40l26_open_wave_desc_t);
        for (i = 0u; i < cfg->wave_count; ++i) {
            const xring_cs40l26_wave_cfg_t *w = &cfg->waves[i];
            double f0 = (w->f0_hz == 0.0) ? cfg->f0_hz : w->f0_hz;
            uint8_t *dp = pay + sizeof(xring_cs40l26_open_hdr_t) +
                          (size_t)i * sizeof(xring_cs40l26_open_wave_desc_t);
            size_t s;

            wr_le16(dp + 0u, w->wave_id);
            wr_le16(dp + 2u, (uint16_t)w->kind);
            dp[4] = (uint8_t)w->amplitude_pct;
            dp[5] = (uint8_t)w->duty_cycle_pct;
            wr_le16(dp + 6u, (uint16_t)w->duration_ms);
            wr_le16(dp + 8u, (uint16_t)w->gap_ms);
            wr_le16(dp + 10u, (uint16_t)w->brake_ms);
            wr_le32(dp + 12u, (uint32_t)(f0 * 1000.0 + 0.5));
            wr_le32(dp + 16u, (uint32_t)sample_cursor);
            wr_le32(dp + 20u, (uint32_t)wave_len[i]);
            wr_le32(dp + 24u, wave_peak[i]);
            wr_le32(dp + 28u, wave_rms[i]);
            wr_le32s(dp + 32u, wave_dc[i]);
            wr_le32(dp + 36u, 0u);

            for (s = 0u; s < wave_len[i]; ++s)
                wr_le16s(pcm_base + (sample_cursor + s) * 2u, wave_pcm[i][s]);
            sample_cursor += wave_len[i];
        }
    }

    {
        uint32_t pcrc = xring_csdsp_crc32_update(0u, pay, 44u);
        pcrc = xring_csdsp_crc32_update(pcrc, pay + 48u, pay_len - 48u);
        wr_le32(pay + 44u, pcrc);
    }

    mlen = snprintf(meta, sizeof(meta),
                    "XRING_CSDSP_V1;target=cs40l26;vbst_pct=%u;vbst_mv=%u;vbst_reg=0x%02x;crc32=0x00000000",
                    cfg->vbst_pct, (unsigned)vbst_mv, (unsigned)vbst_reg);
    if (mlen <= 0 || (size_t)mlen >= sizeof(meta)) {
        rc = -EINVAL;
        goto cleanup;
    }

    memset(blks, 0, sizeof(blks));
    blks[nblks].type = XRING_WMDR_TYPE_NAME_TEXT;
    blks[nblks].data = (const uint8_t *)cfg->profile_name;
    blks[nblks].len = strlen(cfg->profile_name);
    nblks++;

    blks[nblks].type = XRING_WMFW_ADSP2_XM;
    blks[nblks].offset = 0u;
    blks[nblks].alg_id = XRING_CS40L26_ALG_ID_VIBEGEN;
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
        blks[nblks].alg_id = XRING_CS40L26_ALG_ID_VIBEGEN;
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
    if (rc != 0)
        goto cleanup;

    {
        size_t meta_aligned = ((size_t)mlen + 3u) & ~(size_t)3u;
        size_t crc_off = wmdr_len - meta_aligned + (size_t)mlen - 8u;
        uint32_t fcrc = xring_csdsp_crc32(wmdr, wmdr_len);
        char hex[9];
        snprintf(hex, sizeof(hex), "%08x", fcrc);
        memcpy(wmdr + crc_off, hex, 8u);
    }

    rc = xring_csdsp_parse_wmdr(wmdr, wmdr_len, XRING_CSDSP_TARGET_CS40L26,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                NULL, err_buf, err_cap);
    if (rc != 0) {
        free(wmdr);
        wmdr = NULL;
        goto cleanup;
    }

    *out_buf = wmdr;
    *out_len = wmdr_len;
    rc = 0;

cleanup:
    free(pay);
    for (i = 0u; i < XRING_CS40L26_MAX_WAVES; ++i)
        free(wave_pcm[i]);
    return rc;
}

XRING_CSDSP_API int xring_csdsp_cs40l26_validate_open_payload(
    const uint8_t *payload, size_t len,
    uint8_t *out_vbst_pct, uint16_t *out_vbst_mv, uint8_t *out_vbst_reg,
    uint32_t *out_wave_count,
    char *err_buf, size_t err_cap)
{
    uint16_t ver, wt_type, vbst_mv, exp_mv = 0u, wcnt, flags;
    uint8_t vbst_pct, vbst_reg, exp_reg = 0u;
    uint32_t sr, max_amp, f0_mhz, redc_mohm, total_samples, max_dur, reserved;
    uint32_t stored_crc, calc_crc;
    size_t desc_bytes, pcm_bytes_aligned, expected_len, cursor = 0u;
    const uint8_t *pcm_base;
    uint16_t seen_ids[XRING_CS40L26_MAX_WAVES];
    uint32_t obs_max_amp = 0u, obs_max_dur = 0u;
    uint16_t i, j;
    int rc;

    if (!payload || len < sizeof(xring_cs40l26_open_hdr_t)) {
        set_err(err_buf, err_cap, "X40W payload truncated (%zu < 48)", len);
        return -EOVERFLOW;
    }
    if (memcmp(payload, XRING_CS40L26_OPEN_MAGIC, 4u) != 0) {
        set_err(err_buf, err_cap, "invalid X40W payload magic");
        return -EBADMSG;
    }

    ver = rd_le16(payload + 4u);
    wt_type = rd_le16(payload + 6u);
    sr = rd_le32(payload + 8u);
    vbst_pct = payload[12];
    vbst_reg = payload[13];
    vbst_mv = rd_le16(payload + 14u);
    max_amp = rd_le32(payload + 16u);
    f0_mhz = rd_le32(payload + 20u);
    redc_mohm = rd_le32(payload + 24u);
    wcnt = rd_le16(payload + 28u);
    flags = rd_le16(payload + 30u);
    total_samples = rd_le32(payload + 32u);
    max_dur = rd_le32(payload + 36u);
    reserved = rd_le32(payload + 40u);
    stored_crc = rd_le32(payload + 44u);

    if (ver != XRING_CS40L26_OPEN_VERSION || wt_type != XRING_CS40L26_WT_TYPE_V6_PCM) {
        set_err(err_buf, err_cap, "unsupported X40W version/wt_type (%u/%u)", ver, wt_type);
        return -EINVAL;
    }
    if (wcnt == 0u || wcnt > XRING_CS40L26_MAX_WAVES) {
        set_err(err_buf, err_cap, "X40W wave_count %u out of range", wcnt);
        return -ERANGE;
    }
    if (total_samples == 0u || total_samples > XRING_CS40L26_MAX_TOTAL_SAMPLES) {
        set_err(err_buf, err_cap, "X40W total_samples %u out of range", total_samples);
        return -ERANGE;
    }

    desc_bytes = (size_t)wcnt * sizeof(xring_cs40l26_open_wave_desc_t);
    pcm_bytes_aligned = (((size_t)total_samples * 2u) + 3u) & ~(size_t)3u;
    expected_len = sizeof(xring_cs40l26_open_hdr_t) + desc_bytes + pcm_bytes_aligned;
    if (len != expected_len) {
        set_err(err_buf, err_cap, "X40W payload size %zu != expected %zu", len, expected_len);
        return -EOVERFLOW;
    }

    calc_crc = xring_csdsp_crc32_update(0u, payload, 44u);
    calc_crc = xring_csdsp_crc32_update(calc_crc, payload + 48u, len - 48u);
    if (calc_crc != stored_crc) {
        set_err(err_buf, err_cap, "X40W payload CRC-32 mismatch");
        return -EBADMSG;
    }

    if ((flags & ~1u) != 0u || reserved != 0u) {
        set_err(err_buf, err_cap, "X40W non-zero reserved/flag field");
        return -EBADMSG;
    }
    if (!is_supported_haptic_sr(sr)) {
        set_err(err_buf, err_cap, "X40W unsupported sample_rate_hz %u", sr);
        return -EINVAL;
    }
    rc = xring_csdsp_cs40l26_vbst_pct_to_reg(vbst_pct, &exp_mv, &exp_reg);
    if (rc != 0 || vbst_mv != exp_mv || vbst_reg != exp_reg) {
        set_err(err_buf, err_cap,
                "X40W VBST %u%% (%u mV / 0x%02x) violates <= 64%% safe ceiling",
                (unsigned)vbst_pct, (unsigned)vbst_mv, (unsigned)vbst_reg);
        return -ERANGE;
    }
    if (max_amp == 0u || max_amp > XRING_CS40L26_AMP_MAX_SAFE_PCT ||
        (vbst_pct > 0u && max_amp > vbst_pct)) {
        set_err(err_buf, err_cap, "X40W max_amp_pct %u%% exceeds safe cap", max_amp);
        return -ERANGE;
    }
    if (f0_mhz < XRING_CS40L26_F0_MIN_MHZ || f0_mhz > XRING_CS40L26_F0_MAX_MHZ ||
        redc_mohm < XRING_CS40L26_REDC_MIN_MOHM || redc_mohm > XRING_CS40L26_REDC_MAX_MOHM ||
        max_dur < XRING_CS40L26_DUR_MIN_MS || max_dur > XRING_CS40L26_DUR_MAX_MS) {
        set_err(err_buf, err_cap, "X40W F0/ReDC/duration outside safe LRA bounds");
        return -ERANGE;
    }

    pcm_base = payload + sizeof(xring_cs40l26_open_hdr_t) + desc_bytes;
    for (i = 0u; i < wcnt; ++i) {
        const uint8_t *dp = payload + sizeof(xring_cs40l26_open_hdr_t) +
                            (size_t)i * sizeof(xring_cs40l26_open_wave_desc_t);
        uint16_t wid = rd_le16(dp + 0u);
        uint16_t kind = rd_le16(dp + 2u);
        uint8_t amp = dp[4];
        uint8_t duty = dp[5];
        uint16_t dur = rd_le16(dp + 6u);
        uint16_t gap = rd_le16(dp + 8u);
        uint16_t brk = rd_le16(dp + 10u);
        uint32_t wf0 = rd_le32(dp + 12u);
        uint32_t soff = rd_le32(dp + 16u);
        uint32_t scnt = rd_le32(dp + 20u);
        uint32_t stored_peak = rd_le32(dp + 24u);
        uint32_t stored_rms = rd_le32(dp + 28u);
        int32_t stored_dc = rd_le32s(dp + 32u);
        uint32_t wres = rd_le32(dp + 36u);
        uint32_t max_code, obs_peak = 0u, obs_rms_x100;
        int32_t obs_dc_x1000;
        uint64_t sum_sq = 0u;
        int64_t sum_s = 0;
        double rms_pct, mean_m;
        size_t s;

        if (kind < (uint16_t)XRING_WAVE_CLICK || kind > (uint16_t)XRING_WAVE_HEAVY_THUD || wres != 0u) {
            set_err(err_buf, err_cap, "X40W wave[%u] invalid kind or reserved word", i);
            return -EBADMSG;
        }
        for (j = 0u; j < i; ++j) {
            if (seen_ids[j] == wid) {
                set_err(err_buf, err_cap, "X40W duplicate wave_id %u", wid);
                return -EEXIST;
            }
        }
        seen_ids[i] = wid;

        if (amp == 0u || amp > XRING_CS40L26_AMP_MAX_SAFE_PCT || amp > max_amp ||
            duty == 0u || duty > XRING_CS40L26_DUTY_MAX_SAFE_PCT ||
            dur < XRING_CS40L26_DUR_MIN_MS || dur > XRING_CS40L26_DUR_MAX_MS ||
            brk > XRING_CS40L26_BRAKE_MAX_MS ||
            wf0 < XRING_CS40L26_F0_MIN_MHZ || wf0 > XRING_CS40L26_F0_MAX_MHZ) {
            set_err(err_buf, err_cap, "X40W wave[%u] parameter violates safety limit", i);
            return -ERANGE;
        }
        if (kind == (uint16_t)XRING_WAVE_DOUBLE_CLICK) {
            if (gap == 0u || gap > XRING_CS40L26_GAP_MAX_MS ||
                ((uint32_t)dur + (uint32_t)brk) * 2u > XRING_CS40L26_DUR_MAX_MS) {
                set_err(err_buf, err_cap, "X40W wave[%u] double-click timing invalid", i);
                return -ERANGE;
            }
        } else if (gap != 0u || (uint32_t)dur + (uint32_t)brk > XRING_CS40L26_DUR_MAX_MS) {
            set_err(err_buf, err_cap, "X40W wave[%u] active duration invalid", i);
            return -ERANGE;
        }
        if ((size_t)soff != cursor || scnt < 4u || (size_t)scnt > (size_t)total_samples - cursor) {
            set_err(err_buf, err_cap, "X40W wave[%u] non-contiguous or OOB sample range", i);
            return -EOVERFLOW;
        }
        {
            xring_cs40l26_wave_cfg_t tw;
            size_t exp_scnt, dur_n, brk_n, gap_n;
            memset(&tw, 0, sizeof(tw));
            tw.kind = (xring_haptic_wave_kind_t)kind;
            tw.duration_ms = dur;
            tw.gap_ms = gap;
            tw.brake_ms = brk;
            exp_scnt = calc_wave_sample_count(&tw, sr);
            if ((size_t)scnt != exp_scnt) {
                set_err(err_buf, err_cap,
                        "X40W wave[%u] sample_count %u disagrees with timing-derived %zu (duration limit bypass)",
                        i, scnt, exp_scnt);
                return -ERANGE;
            }
            if (kind == (uint16_t)XRING_WAVE_DOUBLE_CLICK) {
                dur_n = (size_t)(((uint64_t)dur * (uint64_t)sr) / 1000ULL);
                if (dur_n < 4u) dur_n = 4u;
                brk_n = (size_t)(((uint64_t)brk * (uint64_t)sr) / 1000ULL);
                gap_n = (size_t)(((uint64_t)gap * (uint64_t)sr) / 1000ULL);
                for (s = dur_n + brk_n - 1u; s <= dur_n + brk_n + gap_n; ++s) {
                    if (rd_le16s(pcm_base + (cursor + s) * 2u) != 0) {
                        set_err(err_buf, err_cap,
                                "X40W wave[%u] double-click silent gap/inner endpoint is non-zero", i);
                        return -ERANGE;
                    }
                }
            }
        }
        if ((uint32_t)amp > obs_max_amp) obs_max_amp = (uint32_t)amp;
        if ((uint32_t)dur > obs_max_dur) obs_max_dur = (uint32_t)dur;

        max_code = ((uint32_t)amp * XRING_CS40L26_Q15_FULL_SCALE) / 100u;
        if (max_code > XRING_CS40L26_Q15_MAX_SAFE)
            max_code = XRING_CS40L26_Q15_MAX_SAFE;

        for (s = 0u; s < (size_t)scnt; ++s) {
            int16_t sv = rd_le16s(pcm_base + (cursor + s) * 2u);
            int32_t v = (int32_t)sv;
            uint32_t av = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
            if (av > obs_peak) obs_peak = av;
            sum_s += (int64_t)v;
            sum_sq += (uint64_t)av * (uint64_t)av;
        }
        if (rd_le16s(pcm_base + cursor * 2u) != 0 ||
            rd_le16s(pcm_base + (cursor + scnt - 1u) * 2u) != 0) {
            set_err(err_buf, err_cap, "X40W wave[%u] non-zero boundary sample", i);
            return -ERANGE;
        }
        if (obs_peak > max_code || obs_peak > XRING_CS40L26_Q15_MAX_SAFE) {
            set_err(err_buf, err_cap,
                    "X40W wave[%u] sample peak %u exceeds 64%%/amp cap %u",
                    i, obs_peak, max_code);
            return -ERANGE;
        }
        rms_pct = (xring_csdsp_sqrt((double)sum_sq / (double)scnt) /
                   (double)XRING_CS40L26_Q15_FULL_SCALE) * 100.0;
        if (rms_pct > (double)duty + 0.01) {
            set_err(err_buf, err_cap, "X40W wave[%u] RMS %.2f%% exceeds duty limit %u%%",
                    i, rms_pct, (unsigned)duty);
            return -ERANGE;
        }
        if ((sum_s < 0 ? -sum_s : sum_s) * 2 > (int64_t)scnt) {
            set_err(err_buf, err_cap, "X40W wave[%u] DC offset exceeds 0.5 LSB", i);
            return -ERANGE;
        }
        obs_rms_x100 = (uint32_t)(rms_pct * 100.0 + 0.5);
        mean_m = ((double)sum_s * 1000.0) / (double)scnt;
        obs_dc_x1000 = (mean_m >= 0.0) ? (int32_t)(mean_m + 0.5)
                                       : (int32_t)(mean_m - 0.5);
        if (stored_peak != obs_peak || stored_rms != obs_rms_x100 || stored_dc != obs_dc_x1000) {
            set_err(err_buf, err_cap,
                    "X40W wave[%u] descriptor stats mismatch PCM samples", i);
            return -EBADMSG;
        }
        cursor += (size_t)scnt;
    }

    if (obs_max_amp != max_amp || obs_max_dur != max_dur) {
        set_err(err_buf, err_cap,
                "X40W header max_amp/max_dur (%u/%u) disagrees with wave descriptors (%u/%u)",
                max_amp, max_dur, obs_max_amp, obs_max_dur);
        return -EBADMSG;
    }
    if (cursor != (size_t)total_samples) {
        set_err(err_buf, err_cap, "X40W trailing unreferenced sample data");
        return -EBADMSG;
    }
    /* Verify trailing alignment padding (if total_samples is odd) is zero. */
    if ((total_samples & 1u) != 0u && rd_le16(pcm_base + (size_t)total_samples * 2u) != 0u) {
        set_err(err_buf, err_cap, "X40W non-zero PCM tail padding");
        return -EBADMSG;
    }

    if (out_vbst_pct) *out_vbst_pct = vbst_pct;
    if (out_vbst_mv) *out_vbst_mv = vbst_mv;
    if (out_vbst_reg) *out_vbst_reg = vbst_reg;
    if (out_wave_count) *out_wave_count = wcnt;
    return 0;
}
