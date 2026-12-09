/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_cs40l26.h - Independent CS40L26A LRA haptic waveform synthesizer,
 * WMDR wavetable generator, and validator with hardcoded VBST <= 64% guardrails.
 */
#ifndef XRING_CSDSP_CS40L26_H
#define XRING_CSDSP_CS40L26_H

#include "xring_csdsp_format.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified hardware algorithm IDs and wavetable type constants. */
#define XRING_CS40L26_FW_ID                0x001800D4u
#define XRING_CS40L26_FW_VER_DEFAULT       0x07024Eu
#define XRING_CS40L26_ALG_ID_VIBEGEN       0x000100BDu
#define XRING_CS40L26_ALG_ID_F0_EST        0x0001F20Cu
#define XRING_CS40L26_ALG_ID_SVC           0x0001F207u
#define XRING_CS40L26_ALG_ID_DVL           0x00040140u
#define XRING_CS40L26_WT_TYPE_V6_PCM       8u
#define XRING_CS40L26_WT_TYPE_V6_PWLE      12u

/* Verified boost rail parameters (2500..11000 mV, 50 mV step, 0xAA = 11.0V). */
#define XRING_CS40L26_VBST_MIN_MV          2500u
#define XRING_CS40L26_VBST_MAX_HW_MV       11000u
#define XRING_CS40L26_VBST_STEP_MV         50u
#define XRING_CS40L26_VBST_MAX_SAFE_PCT    64u
#define XRING_CS40L26_VBST_MIN_ACTIVE_PCT  23u /* 23% * 11000 = 2530 mV >= 2500 mV */
#define XRING_CS40L26_VBST_MAX_SAFE_MV     7040u
/* (7040 - 2500) / 50 = 90 = 0x5A (7000 mV; 0x5B = 7050 mV > 7040 mV). */
#define XRING_CS40L26_VBST_MAX_SAFE_REG    0x5Au

/* Signed amplitude limits (64% hard cap). */
#define XRING_CS40L26_AMP12_FULL_SCALE     0x07FFu
#define XRING_CS40L26_AMP12_MAX_SAFE       0x051Eu /* floor(64 * 2047 / 100) = 1310 */
#define XRING_CS40L26_Q15_FULL_SCALE       32767u
#define XRING_CS40L26_Q15_MAX_SAFE         20970u  /* floor(64 * 32767 / 100) */
#define XRING_CS40L26_AMP_MAX_SAFE_PCT     64u
#define XRING_CS40L26_DUTY_MAX_SAFE_PCT    64u

/* LRA resonance, DC resistance, and continuous drive duration bounds. */
#define XRING_CS40L26_F0_MIN_HZ            80.0
#define XRING_CS40L26_F0_MAX_HZ            320.0
#define XRING_CS40L26_F0_MIN_MHZ           80000u
#define XRING_CS40L26_F0_MAX_MHZ           320000u
#define XRING_CS40L26_REDC_MIN_MOHM        3000u
#define XRING_CS40L26_REDC_MAX_MOHM        32000u
#define XRING_CS40L26_DUR_MIN_MS           1u
#define XRING_CS40L26_DUR_MAX_MS           250u
#define XRING_CS40L26_GAP_MAX_MS           200u
#define XRING_CS40L26_BRAKE_MAX_MS         40u
#define XRING_CS40L26_MAX_WAVES            32u
#define XRING_CS40L26_MAX_TOTAL_SAMPLES    262144u

#define XRING_CS40L26_OPEN_MAGIC           "X40W"
#define XRING_CS40L26_OPEN_VERSION         1u

typedef enum {
    XRING_WAVE_CLICK        = 1,
    XRING_WAVE_DOUBLE_CLICK = 2,
    XRING_WAVE_TICK         = 3,
    XRING_WAVE_HEAVY_THUD   = 4
} xring_haptic_wave_kind_t;

typedef struct XRING_CSDSP_PACKED {
    char     magic[4];
    uint16_t version;
    uint16_t wt_type;
    uint32_t sample_rate_hz;
    uint8_t  vbst_pct;
    uint8_t  vbst_reg_code;
    uint16_t vbst_mv;
    uint32_t max_amp_pct;
    uint32_t f0_mhz;
    uint32_t redc_mohm;
    uint16_t wave_count;
    uint16_t flags;
    uint32_t total_samples;
    uint32_t max_duration_ms;
    uint32_t reserved;
    uint32_t payload_crc32;
} xring_cs40l26_open_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint16_t wave_id;
    uint16_t kind;
    uint8_t  amplitude_pct;
    uint8_t  duty_cycle_pct;
    uint16_t duration_ms;
    uint16_t gap_ms;
    uint16_t brake_ms;
    uint32_t f0_mhz;
    uint32_t sample_offset;
    uint32_t sample_count;
    uint32_t peak_abs_q15;
    uint32_t rms_pct_x100;
    int32_t  dc_mean_x1000;
    uint32_t reserved;
} xring_cs40l26_open_wave_desc_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(xring_cs40l26_open_hdr_t) == 48u, "cs40l26_open_hdr size mismatch");
_Static_assert(offsetof(xring_cs40l26_open_hdr_t, vbst_pct) == 12u, "x40w.vbst_pct");
_Static_assert(offsetof(xring_cs40l26_open_hdr_t, payload_crc32) == 44u, "x40w.payload_crc32");
_Static_assert(sizeof(xring_cs40l26_open_wave_desc_t) == 40u, "cs40l26_wave_desc size mismatch");
_Static_assert(offsetof(xring_cs40l26_open_wave_desc_t, sample_offset) == 16u, "wave.sample_offset");
#endif

typedef struct {
    uint16_t                 wave_id;
    xring_haptic_wave_kind_t kind;
    uint32_t                 amplitude_pct;
    uint32_t                 duty_cycle_pct;
    uint32_t                 duration_ms;
    uint32_t                 gap_ms;
    uint32_t                 brake_ms;
    double                   f0_hz; /* 0.0 inherits global f0_hz */
} xring_cs40l26_wave_cfg_t;

typedef struct {
    char                     profile_name[64];
    uint32_t                 sample_rate_hz;
    uint32_t                 fw_ver;
    uint32_t                 vbst_pct;
    double                   f0_hz;
    uint32_t                 redc_mohm;
    bool                     emit_vbst_reg;
    uint32_t                 wave_count;
    xring_cs40l26_wave_cfg_t waves[XRING_CS40L26_MAX_WAVES];
} xring_cs40l26_cfg_t;

XRING_CSDSP_API void xring_csdsp_cs40l26_cfg_init_safe(xring_cs40l26_cfg_t *cfg);
XRING_CSDSP_API int xring_csdsp_cs40l26_vbst_pct_to_reg(
    uint32_t vbst_pct, uint16_t *out_mv, uint8_t *out_reg);
XRING_CSDSP_API const char *xring_csdsp_wave_kind_name(xring_haptic_wave_kind_t kind);
XRING_CSDSP_API int xring_csdsp_wave_kind_parse(const char *s, xring_haptic_wave_kind_t *out);
XRING_CSDSP_API int xring_csdsp_cs40l26_validate_cfg(
    const xring_cs40l26_cfg_t *cfg, char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs40l26_parse_config(
    const char *text, size_t len,
    xring_cs40l26_cfg_t *out_cfg,
    char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs40l26_synth_wave(
    const xring_cs40l26_wave_cfg_t *wave,
    uint32_t sample_rate_hz,
    double default_f0_hz,
    int16_t **out_samples,
    size_t *out_count,
    uint32_t *out_peak_abs,
    uint32_t *out_rms_pct_x100,
    int32_t *out_dc_mean_x1000);
XRING_CSDSP_API int xring_csdsp_cs40l26_build_wmdr(
    const xring_cs40l26_cfg_t *cfg,
    uint8_t **out_buf, size_t *out_len,
    char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs40l26_validate_open_payload(
    const uint8_t *payload, size_t len,
    uint8_t *out_vbst_pct, uint16_t *out_vbst_mv, uint8_t *out_vbst_reg,
    uint32_t *out_wave_count,
    char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_CS40L26_H */
