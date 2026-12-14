/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_ctl_main.c - Standalone independent CLI for Cirrus Logic CS-DSP
 * (WMFW/WMDR) inspection, validation, CS35L43 speaker safe tuning generation,
 * and CS40L26A LRA haptic waveform table generation.
 *
 * Exit codes:
 *   0 = success
 *   1 = filesystem / I/O security / OS failure (missing file, symlink, FIFO)
 *   2 = invalid CLI usage, bad config, format error, tamper/CRC mismatch, or
 *       hardware safety guardrail rejection (e.g. VBST > 64%, gain > 0.0 dB)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_csdsp.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CONFIG_FILE_BYTES (256u * 1024u)

static void print_usage(FILE *fp)
{
    fprintf(fp,
            "xring-csdsp-ctl %s (XRING O1 independent Cirrus CS-DSP WMFW/WMDR CLI)\n"
            "Usage:\n"
            "  xring-csdsp-ctl --version | --help\n"
            "  xring-csdsp-ctl limits [--json]\n"
            "  xring-csdsp-ctl gen-cs35l43 (--config <cfg.conf|cfg.json> | --default-safe)\n"
            "                              --out <out.bin> [--emit-vbst-reg | --no-vbst-reg]\n"
            "                              [--force] [--json]\n"
            "  xring-csdsp-ctl gen-cs40l26 --config <cfg.conf|cfg.json> --out <out.bin>\n"
            "                              [--emit-vbst-reg | --no-vbst-reg] [--force] [--json]\n"
            "  xring-csdsp-ctl gen-wmfw --core <adsp1|adsp2|halo> --ver <1|2|3>\n"
            "                           --name <ascii> [--info <ascii>]\n"
            "                           [--alg-id <hex>] [--alg-name <ascii>]\n"
            "                           [--timestamp <u64>] [--no-crc]\n"
            "                           --out <out.wmfw> [--force] [--json]\n"
            "  xring-csdsp-ctl validate --in <file.wmfw|file.bin>\n"
            "                           [--target <auto|cs35l43|cs40l26>]\n"
            "                           [--allow-unaligned-text] [--require-open-meta]\n"
            "                           [--json]\n"
            "  xring-csdsp-ctl inspect --in <file.wmfw|file.bin>\n"
            "                          [--target <auto|cs35l43|cs40l26>]\n"
            "                          [--strict-align] [--json]\n",
            xring_csdsp_version_str());
}

static void print_json_escaped(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    putchar('"');
    while (*p) {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar((int)c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c < 0x20u || c > 0x7Eu) {
            printf("\\u%04x", (unsigned)c);
        } else {
            putchar((int)c);
        }
    }
    putchar('"');
}

static int parse_target_opt(const char *s, xring_csdsp_target_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "auto") == 0)    { *out = XRING_CSDSP_TARGET_AUTO; return 0; }
    if (strcmp(s, "cs35l43") == 0) { *out = XRING_CSDSP_TARGET_CS35L43; return 0; }
    if (strcmp(s, "cs40l26") == 0) { *out = XRING_CSDSP_TARGET_CS40L26; return 0; }
    return -EINVAL;
}

static int parse_u64_strict(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;
    if (!s || s[0] < '0' || s[0] > '9' || !out)
        return -EINVAL;
    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno == ERANGE)
        return -ERANGE;
    if (!end || *end != '\0')
        return -EINVAL;
    *out = (uint64_t)v;
    return 0;
}

static int err_to_exit_code(int rc)
{
    unsigned int e = (rc < 0) ? (0u - (unsigned int)rc) : (unsigned int)rc;
    switch (e) {
    case 0:
        return 0;
    case ENOENT:
    case EACCES:
    case EPERM:
    case EEXIST:
    case ELOOP:
    case EISDIR:
    case EIO:
    case ENOMEM:
    case EFBIG:
    case ENOSPC:
    case ENAMETOOLONG:
    case ENOTDIR:
        return 1;
    default:
        return 2;
    }
}

static void print_summary_json(const xring_csdsp_summary_t *s, const char *mode)
{
    printf("{\"mode\":\"%s\",\"valid\":true,\"container\":\"%s\",\"target\":\"%s\","
           "\"file_size\":%u,\"header_len\":%u,\"format_ver\":%u,"
           "\"api_rev\":\"0x%06x\",\"fw_ver\":\"0x%06x\","
           "\"core\":\"%s\",\"core_id\":%u,\"timestamp\":%" PRIu64 ","
           "\"checksum_present\":%s,\"checksum_valid\":%s,\"checksum\":\"0x%08x\","
           "\"sizes\":{\"dm\":%u,\"xm\":%u,\"ym\":%u,\"pm\":%u,\"zm\":%u},"
           "\"block_count\":%u,\"alg_count\":%u,\"coeff_count\":%u,"
           "\"text_block_count\":%u,\"unaligned_text_blocks\":%u,"
           "\"vbst_reg_writes\":%u,\"max_vbst_reg_code\":\"0x%02x\","
           "\"has_open_meta\":%s,\"open_vbst_pct\":%u,\"open_vbst_mv\":%u,"
           "\"open_vbst_reg\":\"0x%02x\","
           "\"has_open_tuning\":%s,\"has_open_wavetable\":%s,"
           "\"open_item_count\":%u,\"name\":",
           mode,
           (s->kind == XRING_CSDSP_CONTAINER_WMFW) ? "WMFW" : "WMDR",
           xring_csdsp_target_name(s->detected_target),
           s->file_size, s->header_len, s->format_ver,
           s->api_rev, s->fw_ver,
           xring_csdsp_core_name(s->core), (unsigned)s->core, s->timestamp,
           s->checksum_present ? "true" : "false",
           s->checksum_valid ? "true" : "false",
           s->checksum,
           s->size_dm, s->size_xm, s->size_ym, s->size_pm, s->size_zm,
           s->block_count, s->alg_count, s->coeff_count,
           s->text_block_count, s->unaligned_text_blocks,
           s->vbst_reg_writes, s->max_vbst_reg_code,
           s->has_open_meta ? "true" : "false",
           s->open_vbst_pct, s->open_vbst_mv, s->open_vbst_reg,
           s->has_open_tuning ? "true" : "false",
           s->has_open_wavetable ? "true" : "false",
           s->open_band_or_wave_count);
    print_json_escaped(s->name);
    puts("}");
}

static void print_summary_text(const xring_csdsp_summary_t *s, const char *mode)
{
    printf("%s: OK (%s, core=%s(%u), fmt_ver=%u, size=%u B, hdr=%u B, blocks=%u",
           mode,
           (s->kind == XRING_CSDSP_CONTAINER_WMFW) ? "WMFW" : "WMDR",
           xring_csdsp_core_name(s->core), (unsigned)s->core,
           s->format_ver, s->file_size, s->header_len, s->block_count);
    if (s->kind == XRING_CSDSP_CONTAINER_WMFW)
        printf(", algs=%u, coeffs=%u, api_rev=0x%04x", s->alg_count, s->coeff_count, s->api_rev);
    else
        printf(", fw_ver=0x%06x, api_rev=0x%06x", s->fw_ver, s->api_rev);
    if (s->has_open_meta)
        printf(", target=%s, vbst=%u%% (%u mV, reg=0x%02x)",
               xring_csdsp_target_name(s->detected_target),
               s->open_vbst_pct, s->open_vbst_mv, s->open_vbst_reg);
    if (s->checksum_present)
        printf(", crc32=0x%08x(%s)", s->checksum, s->checksum_valid ? "ok" : "bad");
    if (s->name[0] != '\0')
        printf(", name=%s", s->name);
    puts(")");
}

static int cmd_limits(int argc, char **argv)
{
    bool as_json = false;
    int i;
    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0)
            as_json = true;
        else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (as_json) {
        printf("{\"vbst_rail_mv\":%u,\"vbst_max_pct\":%u,\"vbst_max_mv\":%u,"
               "\"cs35l43\":{\"vbst_min_active_pct\":%u,\"vbst_max_reg\":\"0x%02x\","
               "\"gain_max_mdb\":%d,\"band_gain_max_mdb\":%d,"
               "\"calr_min_mohm\":%u,\"calr_max_mohm\":%u,"
               "\"calr_min_raw\":%u,\"calr_max_raw\":%u,"
               "\"max_temp_mc\":%u,\"rms_max_mw\":%u,\"max_bands\":%u},"
               "\"cs40l26\":{\"vbst_min_active_pct\":%u,\"vbst_max_reg\":\"0x%02x\","
               "\"amp_max_pct\":%u,\"amp12_max\":\"0x%04x\",\"q15_max\":%u,"
               "\"duty_max_pct\":%u,\"dur_max_ms\":%u,"
               "\"f0_min_hz\":80.0,\"f0_max_hz\":320.0,"
               "\"redc_min_mohm\":%u,\"redc_max_mohm\":%u,\"max_waves\":%u}}\n",
               XRING_CSDSP_VBST_RAIL_MV, XRING_CSDSP_VBST_MAX_PCT, XRING_CSDSP_VBST_MAX_MV,
               XRING_CS35L43_VBST_MIN_ACTIVE_PCT, XRING_CS35L43_VBST_MAX_SAFE_REG,
               XRING_CS35L43_GAIN_MAX_MDB, XRING_CS35L43_BAND_GAIN_MAX_MDB,
               XRING_CS35L43_CALR_MIN_MOHM, XRING_CS35L43_CALR_MAX_MOHM,
               XRING_CS35L43_CALR_MIN_RAW, XRING_CS35L43_CALR_MAX_RAW,
               XRING_CS35L43_TEMP_MAX_MC, XRING_CS35L43_RMS_MAX_MW, XRING_CS35L43_MAX_BANDS,
               XRING_CS40L26_VBST_MIN_ACTIVE_PCT, XRING_CS40L26_VBST_MAX_SAFE_REG,
               XRING_CS40L26_AMP_MAX_SAFE_PCT, XRING_CS40L26_AMP12_MAX_SAFE,
               XRING_CS40L26_Q15_MAX_SAFE, XRING_CS40L26_DUTY_MAX_SAFE_PCT,
               XRING_CS40L26_DUR_MAX_MS,
               XRING_CS40L26_REDC_MIN_MOHM, XRING_CS40L26_REDC_MAX_MOHM,
               XRING_CS40L26_MAX_WAVES);
    } else {
        printf("Hardcoded physical safety guardrails (xring-csdsp-ctl %s):\n"
               "  Global VBST ceiling : <= %u%% (%u mV of %u mV rail)\n"
               "  CS35L43 VBST_CTL_1  : 0x00 (VP) or 0x01..0x%02x (24..64%%)\n"
               "  CS35L43 gain ceiling: <= 0.0 dB (master & per-band & combined |H|)\n"
               "  CS35L43 calr window : %u..%u mOhm (raw %u..%u)\n"
               "  CS35L43 thermal/RMS : <= %u mC, <= %u mW\n"
               "  CS40L26A VBST_CTL_1 : 0x00 (VP) or 0x01..0x%02x (23..64%%)\n"
               "  CS40L26A amp / duty : <= %u%% (12-bit 0x%04x, Q1.15 %u), duty <= %u%%\n"
               "  CS40L26A drive/F0   : 1..%u ms active, F0 80..320 Hz, ReDC %u..%u mOhm\n",
               xring_csdsp_version_str(),
               XRING_CSDSP_VBST_MAX_PCT, XRING_CSDSP_VBST_MAX_MV, XRING_CSDSP_VBST_RAIL_MV,
               XRING_CS35L43_VBST_MAX_SAFE_REG,
               XRING_CS35L43_CALR_MIN_MOHM, XRING_CS35L43_CALR_MAX_MOHM,
               XRING_CS35L43_CALR_MIN_RAW, XRING_CS35L43_CALR_MAX_RAW,
               XRING_CS35L43_TEMP_MAX_MC, XRING_CS35L43_RMS_MAX_MW,
               XRING_CS40L26_VBST_MAX_SAFE_REG,
               XRING_CS40L26_AMP_MAX_SAFE_PCT, XRING_CS40L26_AMP12_MAX_SAFE,
               XRING_CS40L26_Q15_MAX_SAFE, XRING_CS40L26_DUTY_MAX_SAFE_PCT,
               XRING_CS40L26_DUR_MAX_MS,
               XRING_CS40L26_REDC_MIN_MOHM, XRING_CS40L26_REDC_MAX_MOHM);
    }
    return 0;
}

static int cmd_gen_cs35l43(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *out_path = NULL;
    bool use_default_safe = false;
    int emit_reg_override = -1;
    bool force_overwrite = false;
    bool as_json = false;
    uint8_t *cfg_raw = NULL, *wmdr = NULL;
    size_t cfg_len = 0u, wmdr_len = 0u;
    xring_cs35l43_cfg_t cfg;
    xring_csdsp_summary_t sum;
    xring_csdsp_write_opts_t wopts;
    const char *prot_inputs[1];
    char err[256] = {0};
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            if (cfg_path) { fprintf(stderr, "error: duplicate --config\n"); return 2; }
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--default-safe") == 0) {
            if (use_default_safe) { fprintf(stderr, "error: duplicate --default-safe\n"); return 2; }
            use_default_safe = true;
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-vbst-reg") == 0) {
            if (emit_reg_override != -1) {
                fprintf(stderr, "error: duplicate or conflicting --emit-vbst-reg/--no-vbst-reg\n");
                return 2;
            }
            emit_reg_override = 1;
        } else if (strcmp(argv[i], "--no-vbst-reg") == 0) {
            if (emit_reg_override != -1) {
                fprintf(stderr, "error: duplicate or conflicting --emit-vbst-reg/--no-vbst-reg\n");
                return 2;
            }
            emit_reg_override = 0;
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (use_default_safe && cfg_path) {
        fprintf(stderr, "error: --default-safe and --config are mutually exclusive\n");
        return 2;
    }
    if ((!cfg_path || cfg_path[0] == '\0') && !use_default_safe) {
        fprintf(stderr, "error: gen-cs35l43 requires --config or --default-safe, and --out\n");
        return 2;
    }
    if (!out_path || out_path[0] == '\0') {
        fprintf(stderr, "error: gen-cs35l43 requires --out\n");
        return 2;
    }

    if (use_default_safe) {
        xring_csdsp_cs35l43_cfg_init_safe(&cfg);
    } else {
        rc = xring_csdsp_read_file_bounded(cfg_path, MAX_CONFIG_FILE_BYTES, &cfg_raw, &cfg_len);
        if (rc != 0) {
            fprintf(stderr, "error: failed to read config '%s': %s (%d)\n",
                    cfg_path, xring_csdsp_strerror(rc), rc);
            if (rc == -EINVAL)
                return 1;
            if (rc == -EBADMSG)
                return 2; /* Empty 0-byte config file is malformed */
            return err_to_exit_code(rc);
        }

        rc = xring_csdsp_cs35l43_parse_config((const char *)cfg_raw, cfg_len, &cfg, err, sizeof(err));
        free(cfg_raw);
        if (rc != 0) {
            fprintf(stderr, "error: %s (%s, %d)\n",
                    err[0] ? err : "invalid CS35L43 config", xring_csdsp_strerror(rc), rc);
            return 2;
        }
    }
    if (emit_reg_override >= 0)
        cfg.emit_vbst_reg = (emit_reg_override != 0);

    rc = xring_csdsp_cs35l43_build_wmdr(&cfg, &wmdr, &wmdr_len, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "error: %s (%s, %d)\n",
                err[0] ? err : "failed to build CS35L43 WMDR", xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    /* Validate and prepare summary BEFORE atomic file commit so no artifact is written on failure. */
    memset(&sum, 0, sizeof(sum));
    rc = xring_csdsp_parse_wmdr(wmdr, wmdr_len, XRING_CSDSP_TARGET_CS35L43,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                &sum, err, sizeof(err));
    if (rc != 0) {
        free(wmdr);
        fprintf(stderr, "error: internal pre-write summary parse failed: %s (%d)\n",
                err[0] ? err : xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_CSDSP_WRITE_FLAG_FORCE : 0u;
    if (cfg_path) {
        prot_inputs[0] = cfg_path;
        wopts.protected_inputs = prot_inputs;
        wopts.protected_input_count = 1u;
    }

    rc = xring_csdsp_write_file_safe(out_path, wmdr, wmdr_len, &wopts);
    free(wmdr);
    if (rc != 0) {
        fprintf(stderr, "error: failed to write '%s': %s (%d)\n",
                out_path, xring_csdsp_strerror(rc), rc);
        return 1;
    }

    if (as_json)
        print_summary_json(&sum, "gen-cs35l43");
    else
        print_summary_text(&sum, "gen-cs35l43");
    return 0;
}

static int cmd_gen_cs40l26(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *out_path = NULL;
    int emit_reg_override = -1;
    bool force_overwrite = false;
    bool as_json = false;
    uint8_t *cfg_raw = NULL, *wmdr = NULL;
    size_t cfg_len = 0u, wmdr_len = 0u;
    xring_cs40l26_cfg_t cfg;
    xring_csdsp_summary_t sum;
    xring_csdsp_write_opts_t wopts;
    const char *prot_inputs[1];
    char err[256] = {0};
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            if (cfg_path) { fprintf(stderr, "error: duplicate --config\n"); return 2; }
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-vbst-reg") == 0) {
            if (emit_reg_override != -1) {
                fprintf(stderr, "error: duplicate or conflicting --emit-vbst-reg/--no-vbst-reg\n");
                return 2;
            }
            emit_reg_override = 1;
        } else if (strcmp(argv[i], "--no-vbst-reg") == 0) {
            if (emit_reg_override != -1) {
                fprintf(stderr, "error: duplicate or conflicting --emit-vbst-reg/--no-vbst-reg\n");
                return 2;
            }
            emit_reg_override = 0;
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!cfg_path || cfg_path[0] == '\0' || !out_path || out_path[0] == '\0') {
        fprintf(stderr, "error: gen-cs40l26 requires --config and --out\n");
        return 2;
    }

    rc = xring_csdsp_read_file_bounded(cfg_path, MAX_CONFIG_FILE_BYTES, &cfg_raw, &cfg_len);
    if (rc != 0) {
        fprintf(stderr, "error: failed to read config '%s': %s (%d)\n",
                cfg_path, xring_csdsp_strerror(rc), rc);
        if (rc == -EINVAL)
            return 1;
        if (rc == -EBADMSG)
            return 2; /* Empty 0-byte config file is malformed */
        return err_to_exit_code(rc);
    }

    rc = xring_csdsp_cs40l26_parse_config((const char *)cfg_raw, cfg_len, &cfg, err, sizeof(err));
    free(cfg_raw);
    if (rc != 0) {
        fprintf(stderr, "error: %s (%s, %d)\n",
                err[0] ? err : "invalid CS40L26A config", xring_csdsp_strerror(rc), rc);
        return 2;
    }
    if (emit_reg_override >= 0)
        cfg.emit_vbst_reg = (emit_reg_override != 0);

    rc = xring_csdsp_cs40l26_build_wmdr(&cfg, &wmdr, &wmdr_len, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "error: %s (%s, %d)\n",
                err[0] ? err : "failed to build CS40L26A WMDR", xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    /* Validate and prepare summary BEFORE atomic file commit so no artifact is written on failure. */
    memset(&sum, 0, sizeof(sum));
    rc = xring_csdsp_parse_wmdr(wmdr, wmdr_len, XRING_CSDSP_TARGET_CS40L26,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                &sum, err, sizeof(err));
    if (rc != 0) {
        free(wmdr);
        fprintf(stderr, "error: internal pre-write summary parse failed: %s (%d)\n",
                err[0] ? err : xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    prot_inputs[0] = cfg_path;
    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_CSDSP_WRITE_FLAG_FORCE : 0u;
    wopts.protected_inputs = prot_inputs;
    wopts.protected_input_count = 1u;

    rc = xring_csdsp_write_file_safe(out_path, wmdr, wmdr_len, &wopts);
    free(wmdr);
    if (rc != 0) {
        fprintf(stderr, "error: failed to write '%s': %s (%d)\n",
                out_path, xring_csdsp_strerror(rc), rc);
        return 1;
    }

    if (as_json)
        print_summary_json(&sum, "gen-cs40l26");
    else
        print_summary_text(&sum, "gen-cs40l26");
    return 0;
}

static int cmd_gen_wmfw(int argc, char **argv)
{
    uint8_t core = 0u, ver = 0u;
    const char *name = NULL;
    const char *info = "xring-o1-open-firmware independent scaffold";
    const char *alg_name = "OPEN_SAFE_STUB";
    const char *out_path = NULL;
    uint32_t alg_id = 0u;
    bool has_alg = false, has_info = false, has_alg_name = false, has_ts = false;
    uint64_t ts = 0u;
    bool write_crc = true;
    bool force_overwrite = false;
    bool as_json = false;
    uint8_t *alg_buf = NULL, *wmfw = NULL;
    size_t alg_len = 0u, wmfw_len = 0u;
    xring_wmfw_region_spec_t regs[3];
    size_t nregs = 0u;
    xring_wmfw_build_spec_t bspec;
    xring_csdsp_summary_t sum;
    xring_csdsp_write_opts_t wopts;
    char err[256] = {0};
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--core") == 0 && i + 1 < argc) {
            const char *c = argv[++i];
            if (core != 0u) { fprintf(stderr, "error: duplicate --core\n"); return 2; }
            if (strcmp(c, "adsp1") == 0) core = XRING_WMFW_CORE_ADSP1;
            else if (strcmp(c, "adsp2") == 0) core = XRING_WMFW_CORE_ADSP2;
            else if (strcmp(c, "halo") == 0) core = XRING_WMFW_CORE_HALO;
            else { fprintf(stderr, "error: invalid --core '%s'\n", c); return 2; }
        } else if (strcmp(argv[i], "--ver") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (ver != 0u) { fprintf(stderr, "error: duplicate --ver\n"); return 2; }
            if (xring_csdsp_parse_u32_strict(argv[++i], 1u, 3u, false, &v) != 0) {
                fprintf(stderr, "error: invalid --ver (expected 1, 2, or 3)\n");
                return 2;
            }
            ver = (uint8_t)v;
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            if (name) { fprintf(stderr, "error: duplicate --name\n"); return 2; }
            name = argv[++i];
        } else if (strcmp(argv[i], "--info") == 0 && i + 1 < argc) {
            if (has_info) { fprintf(stderr, "error: duplicate --info\n"); return 2; }
            info = argv[++i];
            has_info = true;
        } else if (strcmp(argv[i], "--alg-id") == 0 && i + 1 < argc) {
            if (has_alg) { fprintf(stderr, "error: duplicate --alg-id\n"); return 2; }
            if (xring_csdsp_parse_u32_strict(argv[++i], 1u, 0x00FFFFFFu, true, &alg_id) != 0) {
                fprintf(stderr, "error: invalid --alg-id\n");
                return 2;
            }
            has_alg = true;
        } else if (strcmp(argv[i], "--alg-name") == 0 && i + 1 < argc) {
            if (has_alg_name) { fprintf(stderr, "error: duplicate --alg-name\n"); return 2; }
            alg_name = argv[++i];
            has_alg_name = true;
        } else if (strcmp(argv[i], "--timestamp") == 0 && i + 1 < argc) {
            if (has_ts) { fprintf(stderr, "error: duplicate --timestamp\n"); return 2; }
            if (parse_u64_strict(argv[++i], &ts) != 0) {
                fprintf(stderr, "error: invalid --timestamp\n");
                return 2;
            }
            has_ts = true;
        } else if (strcmp(argv[i], "--no-crc") == 0) {
            write_crc = false;
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            if (out_path) { fprintf(stderr, "error: duplicate --out\n"); return 2; }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (core == 0u || ver == 0u || !name || name[0] == '\0' || !out_path || out_path[0] == '\0') {
        fprintf(stderr, "error: gen-wmfw requires --core, --ver, --name, and --out\n");
        return 2;
    }

    memset(regs, 0, sizeof(regs));
    regs[nregs].type = XRING_WMFW_NAME_TEXT;
    regs[nregs].data = (const uint8_t *)name;
    regs[nregs].len = strlen(name);
    nregs++;

    if (info && info[0] != '\0') {
        regs[nregs].type = XRING_WMFW_INFO_TEXT;
        regs[nregs].data = (const uint8_t *)info;
        regs[nregs].len = strlen(info);
        nregs++;
    }

    if (has_alg) {
        xring_wmfw_coeff_spec_t ctl;
        xring_wmfw_alg_spec_t aspec;
        memset(&ctl, 0, sizeof(ctl));
        ctl.offset = 0u;
        ctl.mem_type = (core == XRING_WMFW_CORE_ADSP1)
                           ? XRING_WMFW_ADSP1_DM
                           : XRING_WMFW_ADSP2_XM;
        ctl.name = "SAFE_STATUS";
        ctl.fullname = "Open Safe Status";
        ctl.descr = "Read-only independent status register";
        ctl.ctl_type = XRING_WMFW_CTL_TYPE_BYTES;
        ctl.flags = XRING_WMFW_CTL_FLAG_READABLE;
        ctl.len = 4u;

        aspec.alg_id = alg_id;
        aspec.name = alg_name;
        aspec.descr = "Independent scaffold algorithm metadata";
        aspec.coeffs = &ctl;
        aspec.coeff_count = 1u;

        rc = xring_csdsp_encode_wmfw_alg_data(ver, &aspec, &alg_buf, &alg_len);
        if (rc != 0) {
            fprintf(stderr, "error: failed to encode algorithm block: %s (%d)\n",
                    xring_csdsp_strerror(rc), rc);
            return (rc == -ENOMEM) ? 1 : 2;
        }
        regs[nregs].type = XRING_WMFW_ALGORITHM_DATA;
        regs[nregs].data = alg_buf;
        regs[nregs].len = alg_len;
        nregs++;
    }

    memset(&bspec, 0, sizeof(bspec));
    bspec.core = core;
    bspec.ver = ver;
    bspec.api_rev = (core == XRING_WMFW_CORE_HALO) ? XRING_WMFW_API_REV_HALO : 0x0100u;
    bspec.timestamp = ts;
    bspec.write_crc32 = write_crc;
    bspec.regions = regs;
    bspec.region_count = nregs;

    rc = xring_csdsp_build_wmfw(&bspec, &wmfw, &wmfw_len);
    free(alg_buf);
    if (rc != 0) {
        fprintf(stderr, "error: failed to build WMFW (core/ver/text mismatch): %s (%d)\n",
                xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    /* Validate and prepare summary BEFORE atomic file commit so no artifact is written on failure. */
    memset(&sum, 0, sizeof(sum));
    rc = xring_csdsp_parse_wmfw(wmfw, wmfw_len, XRING_CSDSP_TARGET_AUTO,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE, &sum, err, sizeof(err));
    if (rc != 0) {
        free(wmfw);
        fprintf(stderr, "error: internal pre-write summary parse failed: %s (%d)\n",
                err[0] ? err : xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = XRING_CSDSP_WRITE_FLAG_ALLOW_NEW_WMFW |
                  (force_overwrite ? XRING_CSDSP_WRITE_FLAG_FORCE : 0u);

    rc = xring_csdsp_write_file_safe(out_path, wmfw, wmfw_len, &wopts);
    free(wmfw);
    if (rc != 0) {
        fprintf(stderr, "error: failed to write '%s': %s (%d)\n",
                out_path, xring_csdsp_strerror(rc), rc);
        return 1;
    }

    if (as_json)
        print_summary_json(&sum, "gen-wmfw");
    else
        print_summary_text(&sum, "gen-wmfw");
    return 0;
}

static int cmd_inspect_or_validate(int argc, char **argv, bool is_validate)
{
    const char *in_path = NULL;
    xring_csdsp_target_t target = XRING_CSDSP_TARGET_AUTO;
    bool has_target = false;
    uint32_t flags = is_validate ? XRING_CSDSP_VAL_DEFAULT_VALIDATE
                                 : XRING_CSDSP_VAL_DEFAULT_INSPECT;
    bool as_json = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    xring_csdsp_summary_t sum;
    char err[256] = {0};
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            if (in_path) { fprintf(stderr, "error: duplicate --in\n"); return 2; }
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            if (has_target) { fprintf(stderr, "error: duplicate --target\n"); return 2; }
            if (parse_target_opt(argv[++i], &target) != 0) {
                fprintf(stderr, "error: invalid --target (expected auto|cs35l43|cs40l26)\n");
                return 2;
            }
            has_target = true;
        } else if (strcmp(argv[i], "--allow-unaligned-text") == 0 && is_validate) {
            flags &= ~XRING_CSDSP_VAL_STRICT_ALIGN;
        } else if (strcmp(argv[i], "--require-open-meta") == 0 && is_validate) {
            flags |= XRING_CSDSP_VAL_REQUIRE_OPEN_META;
        } else if (strcmp(argv[i], "--strict-align") == 0 && !is_validate) {
            flags |= XRING_CSDSP_VAL_STRICT_ALIGN;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path || in_path[0] == '\0') {
        fprintf(stderr, "error: %s requires --in <path>\n", is_validate ? "validate" : "inspect");
        return 2;
    }

    rc = xring_csdsp_read_file_bounded(in_path, XRING_CSDSP_MAX_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: failed to read '%s': %s (%d)\n",
                in_path, xring_csdsp_strerror(rc), rc);
        /* Non-regular file (FIFO/device) returns -EINVAL -> exit 1 (I/O security rejection). */
        if (rc == -EINVAL)
            return 1;
        if (rc == -EBADMSG)
            return 2; /* Empty 0-byte firmware file is malformed */
        return err_to_exit_code(rc);
    }

    rc = xring_csdsp_inspect_auto(buf, len, target, flags, &sum, err, sizeof(err));
    free(buf);
    if (rc != 0) {
        fprintf(stderr, "error: %s failed for '%s': %s (%s, %d)\n",
                is_validate ? "validate" : "inspect",
                in_path,
                err[0] ? err : "invalid container",
                xring_csdsp_strerror(rc), rc);
        return (rc == -ENOMEM) ? 1 : 2;
    }

    if (as_json)
        print_summary_json(&sum, is_validate ? "validate" : "inspect");
    else
        print_summary_text(&sum, is_validate ? "validate" : "inspect");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("xring-csdsp-ctl %s\n", xring_csdsp_version_str());
        return 0;
    }
    if (strcmp(argv[1], "limits") == 0)
        return cmd_limits(argc - 2, argv + 2);
    if (strcmp(argv[1], "gen-cs35l43") == 0)
        return cmd_gen_cs35l43(argc - 2, argv + 2);
    if (strcmp(argv[1], "gen-cs40l26") == 0)
        return cmd_gen_cs40l26(argc - 2, argv + 2);
    if (strcmp(argv[1], "gen-wmfw") == 0)
        return cmd_gen_wmfw(argc - 2, argv + 2);
    if (strcmp(argv[1], "validate") == 0)
        return cmd_inspect_or_validate(argc - 2, argv + 2, true);
    if (strcmp(argv[1], "inspect") == 0)
        return cmd_inspect_or_validate(argc - 2, argv + 2, false);

    fprintf(stderr, "error: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr);
    return 2;
}
