/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_cs35l43.h - Independent CS35L43 speaker safe tuning generator
 * and validator with hardcoded physical voice-coil and VBST <= 64% guardrails.
 */
#ifndef XRING_CSDSP_CS35L43_H
#define XRING_CSDSP_CS35L43_H

#include "xring_csdsp_format.h"
#include "xring_csdsp_math.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified hardware algorithm IDs and boost voltage conversion parameters. */
#define XRING_CS35L43_ALG_ID_MAILBOX       0x0005F203u
#define XRING_CS35L43_ALG_ID_PM            0x0005F206u
#define XRING_CS35L43_ALG_ID_PROTECT_LITE  0x0005F210u
#define XRING_CS35L43_FW_VER_DEFAULT       0x071602u

#define XRING_CS35L43_VBST_MIN_MV          2550u
#define XRING_CS35L43_VBST_MAX_HW_MV       11000u
#define XRING_CS35L43_VBST_STEP_MV         100u
#define XRING_CS35L43_VBST_MAX_SAFE_PCT    64u
#define XRING_CS35L43_VBST_MIN_ACTIVE_PCT  24u /* 24% * 11000 = 2640 mV >= 2550 mV */
#define XRING_CS35L43_VBST_MAX_SAFE_MV     7040u
/* ((7040 - 2550) / 100) + 1 = 45 = 0x2D (6950 mV; 0x2E = 7050 mV > 7040 mV). */
#define XRING_CS35L43_VBST_MAX_SAFE_REG    0x2Du

/* Speaker protection hard limits. */
#define XRING_CS35L43_GAIN_MIN_MDB         (-96000)
#define XRING_CS35L43_GAIN_MAX_MDB         0 /* Strict <= 0.0 dB ceiling */
#define XRING_CS35L43_BAND_GAIN_MIN_MDB    (-24000)
#define XRING_CS35L43_BAND_GAIN_MAX_MDB    0 /* Strict <= 0.0 dB ceiling */
#define XRING_CS35L43_MAX_BANDS            16u

/* DC resistance (calr) window: 2.0..32.0 Ohm; raw = round(ohm * 8192 / 5.85714). */
#define XRING_CS35L43_CALR_MIN_MOHM        2000u
#define XRING_CS35L43_CALR_MAX_MOHM        32000u
#define XRING_CS35L43_CALR_DEFAULT_MOHM    7000u
#define XRING_CS35L43_CALR_DEFAULT_RAW     9790u
#define XRING_CS35L43_CALR_MIN_RAW         2797u
#define XRING_CS35L43_CALR_MAX_RAW         44756u

#define XRING_CS35L43_TEMP_MIN_MC          40000u
#define XRING_CS35L43_TEMP_MAX_MC          110000u
#define XRING_CS35L43_RMS_MIN_MW           100u
#define XRING_CS35L43_RMS_MAX_MW           2500u
#define XRING_CS35L43_PEAK_MIN_MDB         (-24000)
#define XRING_CS35L43_PEAK_MAX_MDB         0
#define XRING_CS35L43_DRC_THRESH_MIN_MDB   (-60000)
#define XRING_CS35L43_DRC_THRESH_MAX_MDB   0
#define XRING_CS35L43_DRC_RATIO_MIN_X100   100u
#define XRING_CS35L43_DRC_RATIO_MAX_X100   2000u
#define XRING_CS35L43_DRC_ATTACK_MIN_US    100u
#define XRING_CS35L43_DRC_ATTACK_MAX_US    200000u
#define XRING_CS35L43_DRC_RELEASE_MIN_US   5000u
#define XRING_CS35L43_DRC_RELEASE_MAX_US   2000000u

#define XRING_CS35L43_OPEN_MAGIC           "X35T"
#define XRING_CS35L43_OPEN_VERSION         1u

typedef struct XRING_CSDSP_PACKED {
    char     magic[4];
    uint16_t version;
    uint16_t band_count;
    uint8_t  vbst_pct;
    uint8_t  vbst_reg_code;
    uint16_t vbst_mv;
    uint32_t sample_rate_hz;
    int32_t  master_gain_mdb;
    uint32_t calr_raw;
    uint32_t calr_mohm;
    uint32_t max_temp_mc;
    uint32_t rms_limit_mw;
    int32_t  peak_limit_mdb;
    int32_t  drc_thresh_mdb;
    uint16_t drc_ratio_x100;
    uint16_t flags;
    uint32_t drc_attack_us;
    uint32_t drc_release_us;
    uint32_t reserved;
    uint32_t payload_crc32;
} xring_cs35l43_open_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t filter_type;
    uint32_t freq_mhz;
    uint32_t q_x1000;
    int32_t  gain_mdb;
    int32_t  b0_q21;
    int32_t  b1_q21;
    int32_t  b2_q21;
    int32_t  a1_q21;
    int32_t  a2_q21;
    uint32_t reserved;
} xring_cs35l43_open_band_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(xring_cs35l43_open_hdr_t) == 64u, "cs35l43_open_hdr size mismatch");
_Static_assert(offsetof(xring_cs35l43_open_hdr_t, vbst_pct) == 8u, "open_hdr.vbst_pct");
_Static_assert(offsetof(xring_cs35l43_open_hdr_t, payload_crc32) == 60u, "open_hdr.payload_crc32");
_Static_assert(sizeof(xring_cs35l43_open_band_t) == 40u, "cs35l43_open_band size mismatch");
_Static_assert(offsetof(xring_cs35l43_open_band_t, b0_q21) == 16u, "open_band.b0_q21");
#endif

typedef struct {
    xring_biquad_type_t type;
    double              freq_hz;
    double              q;
    double              gain_db;
} xring_cs35l43_band_cfg_t;

typedef struct {
    char                     profile_name[64];
    uint32_t                 sample_rate_hz;
    uint32_t                 fw_ver;
    uint32_t                 vbst_pct;
    int32_t                  master_gain_mdb;
    uint32_t                 calr_mohm;
    uint32_t                 max_temp_mc;
    uint32_t                 rms_limit_mw;
    int32_t                  peak_limit_mdb;
    int32_t                  drc_thresh_mdb;
    uint16_t                 drc_ratio_x100;
    uint32_t                 drc_attack_us;
    uint32_t                 drc_release_us;
    bool                     emit_vbst_reg;
    uint32_t                 band_count;
    xring_cs35l43_band_cfg_t bands[XRING_CS35L43_MAX_BANDS];
} xring_cs35l43_cfg_t;

XRING_CSDSP_API void xring_csdsp_cs35l43_cfg_init_safe(xring_cs35l43_cfg_t *cfg);
XRING_CSDSP_API int xring_csdsp_cs35l43_vbst_pct_to_reg(
    uint32_t vbst_pct, uint16_t *out_mv, uint8_t *out_reg);
XRING_CSDSP_API int xring_csdsp_cs35l43_calr_mohm_to_raw(
    uint32_t mohm, uint32_t *out_raw);
XRING_CSDSP_API int xring_csdsp_cs35l43_validate_cfg(
    const xring_cs35l43_cfg_t *cfg, char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs35l43_parse_config(
    const char *text, size_t len,
    xring_cs35l43_cfg_t *out_cfg,
    char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs35l43_build_wmdr(
    const xring_cs35l43_cfg_t *cfg,
    uint8_t **out_buf, size_t *out_len,
    char *err_buf, size_t err_cap);
XRING_CSDSP_API int xring_csdsp_cs35l43_validate_open_payload(
    const uint8_t *payload, size_t len,
    uint8_t *out_vbst_pct, uint16_t *out_vbst_mv, uint8_t *out_vbst_reg,
    uint32_t *out_band_count,
    char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_CS35L43_H */
