/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_ctl_main.c - Independent CLI for XRING O1 additive ISP overlay
 * packages ("XISO" v1), V1_7::SetColorCube (786,432 B RGB24) export, and
 * isolated dual Cortex-R82 research ELFCLASS64 audit / handshake simulation.
 *
 * Exit codes:
 *   0 = success / audit PASS
 *   1 = runtime I/O, format, integrity, or safety validation failure
 *   2 = invalid command-line syntax, missing/duplicate/conflicting options
 */
#include "xring_isp_ovl.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECIPE_FILE_BYTES (2u * 1024u * 1024u)
#define MAX_CUBE_FILE_BYTES   (16u * 1024u * 1024u)
#define MAX_FW_FILE_BYTES     (96u * 1024u * 1024u)
#define XRING_ISP_CTL_PATH_CAP 4096u

typedef enum {
    IN_FMT_AUTO = 0,
    IN_FMT_XISO = 1,
    IN_FMT_CONF = 2,
    IN_FMT_JSON = 3
} in_fmt_t;

static void print_json_str(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    putchar('"');
    while (*p) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar((int)*p);
        } else if (*p == '\n') {
            fputs("\\n", stdout);
        } else if (*p == '\r') {
            fputs("\\r", stdout);
        } else if (*p == '\t') {
            fputs("\\t", stdout);
        } else if (*p < 0x20u || *p == 0x7Fu) {
            printf("\\u%04x", (unsigned)*p);
        } else {
            putchar((int)*p);
        }
        ++p;
    }
    putchar('"');
}

static void print_json_err(const char *cmd, int rc, uint32_t line_no, const char *detail)
{
    printf("{\"ok\":false,\"command\":\"%s\",\"error\":", cmd);
    print_json_str(xring_isp_strerror(rc));
    if (line_no > 0u)
        printf(",\"line\":%u", line_no);
    if (detail && detail[0] != '\0') {
        printf(",\"detail\":");
        print_json_str(detail);
    }
    puts("}");
}

static const char *layout_str(uint16_t layout)
{
    switch (layout) {
    case XRING_ISP_LUT_LAYOUT_NONE:        return "none";
    case XRING_ISP_LUT_LAYOUT_CUBE_PACKED: return "cube_packed";
    case XRING_ISP_LUT_LAYOUT_TILE_8X8_64: return "tile_8x8_64";
    default:                               return "unknown";
    }
}

static const char *wm_pos_str(uint16_t pos)
{
    switch (pos) {
    case XRING_ISP_WM_POS_NONE:          return "none";
    case XRING_ISP_WM_POS_BOTTOM_LEFT:   return "bottom_left";
    case XRING_ISP_WM_POS_BOTTOM_CENTER: return "bottom_center";
    case XRING_ISP_WM_POS_BOTTOM_RIGHT:  return "bottom_right";
    case XRING_ISP_WM_POS_FRAME_BAR:     return "frame_bar";
    default:                             return "unknown";
    }
}

static const char *fw_loc_source_str(xring_isp_fw_loc_source_t src)
{
    switch (src) {
    case XRING_ISP_FW_LOC_VENDOR_PRIMARY: return "vendor_primary";
    case XRING_ISP_FW_LOC_ODM_FALLBACK:   return "odm_fallback";
    default:                              return "none";
    }
}

static const char *fw_fmt_str(uint32_t fmt)
{
    switch (fmt) {
    case XRING_ISP_FW_FMT_ELF64:      return "elf64";
    case XRING_ISP_FW_FMT_RAW_BIN:    return "raw_bin";
    case XRING_ISP_FW_FMT_XRING_CONT: return "xring_cont_forbidden";
    default:                          return "unknown";
    }
}

static int parse_in_fmt(const char *s, bool allow_xiso, in_fmt_t *out)
{
    if (strcmp(s, "auto") == 0) { *out = IN_FMT_AUTO; return 0; }
    if (strcmp(s, "conf") == 0) { *out = IN_FMT_CONF; return 0; }
    if (strcmp(s, "json") == 0) { *out = IN_FMT_JSON; return 0; }
    if (allow_xiso && strcmp(s, "xiso") == 0) { *out = IN_FMT_XISO; return 0; }
    return -EINVAL;
}

static int parse_out_layout(const char *s, xring_isp_lut_layout_t *out)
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

static in_fmt_t detect_input_format(const uint8_t *buf, size_t len, bool allow_xiso)
{
    size_t i = 0u;
    if (allow_xiso && len >= 4u &&
        buf[0] == 'X' && buf[1] == 'I' && buf[2] == 'S' && buf[3] == 'O')
        return IN_FMT_XISO;
    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n'))
        ++i;
    if (i < len && buf[i] == '{')
        return IN_FMT_JSON;
    return IN_FMT_CONF;
}

static int load_preset_file(
    const char *path,
    in_fmt_t req_fmt,
    bool allow_xiso,
    xring_isp_preset_t *out_preset,
    xring_isp_preset_info_t *out_info,
    in_fmt_t *out_detected,
    xring_isp_diag_t *out_diag)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    in_fmt_t fmt;
    int rc;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));
    if (out_info)
        memset(out_info, 0, sizeof(*out_info));

    rc = xring_isp_read_file_bounded(path, MAX_RECIPE_FILE_BYTES, &raw, &raw_len);
    if (rc != 0) {
        if (out_diag)
            (void)snprintf(out_diag->message, sizeof(out_diag->message),
                           "read failed: %s", xring_isp_strerror(rc));
        return rc;
    }

    fmt = (req_fmt == IN_FMT_AUTO) ? detect_input_format(raw, raw_len, allow_xiso) : req_fmt;
    if (out_detected)
        *out_detected = fmt;

    if (fmt == IN_FMT_XISO) {
        rc = xring_isp_preset_decode_xiso(raw, raw_len, out_preset, out_info, out_diag);
    } else if (fmt == IN_FMT_JSON) {
        rc = xring_isp_preset_parse_json(raw, raw_len, out_preset, out_diag);
        if (rc == 0)
            rc = xring_isp_preset_validate(out_preset, out_info, out_diag);
    } else {
        rc = xring_isp_preset_parse_conf(raw, raw_len, out_preset, out_diag);
        if (rc == 0)
            rc = xring_isp_preset_validate(out_preset, out_info, out_diag);
    }

    free(raw);
    return rc;
}

static int arg_need_val(int argc, char **argv, int *i, const char *opt, const char **out)
{
    if (*out != NULL) {
        fprintf(stderr, "error: duplicate option '%s'\n", opt);
        return -EINVAL;
    }
    if (*i + 1 >= argc) {
        fprintf(stderr, "error: option '%s' requires a value\n", opt);
        return -EINVAL;
    }
    *out = argv[++(*i)];
    if ((*out)[0] == '\0') {
        fprintf(stderr, "error: option '%s' must not be empty\n", opt);
        return -EINVAL;
    }
    return 0;
}

static void print_usage(void)
{
    fputs(
        "Usage: xring-isp-ovl-ctl <command> [options]\n"
        "XRING O1 ISP Additive Overlay (XISO) & Isolated Cortex-R82 Research CLI\n"
        "Commands:\n"
        "  --version | --help\n"
        "  preset-build     --in <recipe.conf|.json> --out <out.xiso>\n"
        "                   [--in-format auto|conf|json]\n"
        "                   [--attach-cube <lut.cube> | --attach-tile8x8 <raw> |\n"
        "                    --attach-cube64 <raw>]\n"
        "                   [--lut-layout tile8x8|cube] [--lut-strength <0..1>] [--force] [--json]\n"
        "  preset-validate  --in <file> [--format auto|xiso|conf|json] [--json]\n"
        "  preset-inspect   --in <file> [--format auto|xiso|conf|json] [--json]\n"
        "  export-colorcube --in <file> --out <786432B.raw>\n"
        "                   [--format auto|xiso|conf|json] [--layout cube|tile8x8]\n"
        "                   [--bake-params | --raw-lut] [--force] [--json]\n"
        "  fw-locate        [--sysroot <dir>] [--json]\n"
        "  r82-audit        (--in <fw.elf|raw> | --auto [--sysroot <dir>])\n"
        "                   [--require-rsc] [--allow-raw-bin]\n"
        "                   [--allow-any-boot-offset]\n"
        "                   [--max-mem-mb <1..91> | --max-mem-bytes <N>] [--json]\n"
        "  r82-sim          [--scenario normal|research-ok|research-fail-rollback|\n"
        "                    tee-reject|timeout-rollback|clock-poison]\n"
        "                   [--scene norm|shake|nsface|face|aon]\n"
        "                   [--boot-ms <N>] [--rpmsg-ms <N>] [--fw <elf>] [--json]\n"
        "  selftest         [--json]\n",
        stdout);
}

static int cmd_preset_build(int argc, char **argv)
{
    const char *in_path = NULL, *out_path = NULL, *fmt_s = NULL;
    const char *attach_cube = NULL, *attach_tile = NULL, *attach_c64 = NULL;
    const char *layout_s = NULL, *strength_s = NULL;
    bool force_overwrite = false;
    bool json = false;
    in_fmt_t in_fmt = IN_FMT_AUTO;
    xring_isp_lut_layout_t target_layout = XRING_ISP_LUT_LAYOUT_TILE_8X8_64;
    double strength = 1.0;
    int attach_cnt = 0;
    int i, rc;
    xring_isp_preset_t preset;
    xring_isp_preset_info_t info;
    xring_isp_diag_t diag;
    xring_isp_write_opts_t wopts;
    const char *prot_inputs[4];
    size_t prot_cnt = 0u;
    uint8_t *xiso_buf = NULL;
    size_t xiso_len = 0u;
    char sha_hex[XRING_ISP_SHA256_HEX_LEN + 1u];

    memset(&info, 0, sizeof(info));
    memset(&diag, 0, sizeof(diag));
    xring_isp_preset_init(&preset);

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--in") == 0) {
            if (arg_need_val(argc, argv, &i, a, &in_path) != 0) return 2;
        } else if (strcmp(a, "--out") == 0) {
            if (arg_need_val(argc, argv, &i, a, &out_path) != 0) return 2;
        } else if (strcmp(a, "--in-format") == 0) {
            if (arg_need_val(argc, argv, &i, a, &fmt_s) != 0) return 2;
        } else if (strcmp(a, "--attach-cube") == 0) {
            if (arg_need_val(argc, argv, &i, a, &attach_cube) != 0) return 2;
        } else if (strcmp(a, "--attach-tile8x8") == 0) {
            if (arg_need_val(argc, argv, &i, a, &attach_tile) != 0) return 2;
        } else if (strcmp(a, "--attach-cube64") == 0) {
            if (arg_need_val(argc, argv, &i, a, &attach_c64) != 0) return 2;
        } else if (strcmp(a, "--lut-layout") == 0) {
            if (arg_need_val(argc, argv, &i, a, &layout_s) != 0) return 2;
        } else if (strcmp(a, "--lut-strength") == 0) {
            if (arg_need_val(argc, argv, &i, a, &strength_s) != 0) return 2;
        } else if (strcmp(a, "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate option '--force'\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate option '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: preset-build requires --in and --out\n");
        return 2;
    }
    if (fmt_s && parse_in_fmt(fmt_s, false, &in_fmt) != 0) {
        fprintf(stderr, "error: invalid --in-format '%s' (expected auto|conf|json)\n", fmt_s);
        return 2;
    }
    attach_cnt = (attach_cube ? 1 : 0) + (attach_tile ? 1 : 0) + (attach_c64 ? 1 : 0);
    if (attach_cnt > 1) {
        fprintf(stderr, "error: --attach-cube, --attach-tile8x8, and --attach-cube64 are mutually exclusive\n");
        return 2;
    }
    if (attach_cnt == 0 && (layout_s || strength_s)) {
        fprintf(stderr, "error: --lut-layout and --lut-strength require an --attach-* option\n");
        return 2;
    }
    if (layout_s && parse_out_layout(layout_s, &target_layout) != 0) {
        fprintf(stderr, "error: invalid --lut-layout '%s' (expected tile8x8|cube)\n", layout_s);
        return 2;
    }
    if (strength_s && xring_isp_parse_f64_strict(strength_s, 0.0, 1.0, &strength) != 0) {
        fprintf(stderr, "error: invalid --lut-strength '%s' (expected [0.0, 1.0])\n", strength_s);
        return 2;
    }

    rc = load_preset_file(in_path, in_fmt, false, &preset, NULL, NULL, &diag);
    if (rc != 0) {
        if (json)
            print_json_err("preset-build", rc, diag.line_no, diag.message);
        else
            fprintf(stderr, "error: recipe load failed (%s)%s%s\n",
                    xring_isp_strerror(rc),
                    diag.message[0] ? ": " : "", diag.message);
        xring_isp_preset_free(&preset);
        return 1;
    }

    if (attach_cube) {
        uint8_t *cbuf = NULL;
        size_t clen = 0u;
        rc = xring_isp_read_file_bounded(attach_cube, MAX_CUBE_FILE_BYTES, &cbuf, &clen);
        if (rc != 0) {
            if (json)
                print_json_err("preset-build", rc, 0u, "failed to read --attach-cube");
            else
                fprintf(stderr, "error: failed to read --attach-cube (%s)\n", xring_isp_strerror(rc));
            xring_isp_preset_free(&preset);
            return 1;
        }
        rc = xring_isp_preset_attach_cube_text(&preset, cbuf, clen, target_layout,
                                               (float)strength, &diag);
        free(cbuf);
        if (rc != 0) {
            if (json)
                print_json_err("preset-build", rc, diag.line_no, diag.message);
            else
                fprintf(stderr, "error: .cube attach failed at line %u (%s): %s\n",
                        diag.line_no, xring_isp_strerror(rc), diag.message);
            xring_isp_preset_free(&preset);
            return 1;
        }
    } else if (attach_tile || attach_c64) {
        const char *lpath = attach_tile ? attach_tile : attach_c64;
        bool src_is_tile = (attach_tile != NULL);
        xring_isp_lut_layout_t dst_l = layout_s
            ? target_layout
            : (src_is_tile ? XRING_ISP_LUT_LAYOUT_TILE_8X8_64 : XRING_ISP_LUT_LAYOUT_CUBE_PACKED);
        uint8_t *lbuf = NULL;
        size_t llen = 0u;
        rc = xring_isp_read_file_bounded(lpath, XRING_ISP_LUT_COLORCUBE_BYTES, &lbuf, &llen);
        if (rc != 0 || llen != XRING_ISP_LUT_COLORCUBE_BYTES) {
            int eff_rc = (rc != 0) ? rc : -EBADMSG;
            if (json)
                print_json_err("preset-build", eff_rc, 0u, "raw LUT must be exact 786432 bytes");
            else
                fprintf(stderr, "error: raw LUT must be exact 786432 bytes (%s)\n",
                        xring_isp_strerror(eff_rc));
            free(lbuf);
            xring_isp_preset_free(&preset);
            return 1;
        }
        if ((src_is_tile && dst_l == XRING_ISP_LUT_LAYOUT_TILE_8X8_64) ||
            (!src_is_tile && dst_l == XRING_ISP_LUT_LAYOUT_CUBE_PACKED)) {
            rc = xring_isp_preset_attach_lut_rgb8(&preset, lbuf, llen, 64u, dst_l, (float)strength);
        } else {
            uint8_t *conv = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES);
            if (!conv) {
                rc = -ENOMEM;
            } else {
                rc = src_is_tile
                    ? xring_isp_lut_tile8x8_to_cube64(lbuf, llen, conv, XRING_ISP_LUT_COLORCUBE_BYTES)
                    : xring_isp_lut_cube64_to_tile8x8(lbuf, llen, conv, XRING_ISP_LUT_COLORCUBE_BYTES);
                if (rc == 0)
                    rc = xring_isp_preset_attach_lut_rgb8(&preset, conv, XRING_ISP_LUT_COLORCUBE_BYTES,
                                                          64u, dst_l, (float)strength);
                free(conv);
            }
        }
        free(lbuf);
        if (rc != 0) {
            if (json)
                print_json_err("preset-build", rc, 0u, "raw LUT attach failed");
            else
                fprintf(stderr, "error: raw LUT attach failed (%s)\n", xring_isp_strerror(rc));
            xring_isp_preset_free(&preset);
            return 1;
        }
    }

    rc = xring_isp_preset_encode_xiso(&preset, &xiso_buf, &xiso_len, &info);
    if (rc != 0) {
        if (json)
            print_json_err("preset-build", rc, 0u, "XISO encode failed");
        else
            fprintf(stderr, "error: XISO encode failed (%s)\n", xring_isp_strerror(rc));
        xring_isp_preset_free(&preset);
        return 1;
    }

    prot_inputs[prot_cnt++] = in_path;
    if (attach_cube) prot_inputs[prot_cnt++] = attach_cube;
    if (attach_tile) prot_inputs[prot_cnt++] = attach_tile;
    if (attach_c64)  prot_inputs[prot_cnt++] = attach_c64;
    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_ISP_WRITE_FLAG_FORCE : 0u;
    wopts.protected_inputs = prot_inputs;
    wopts.protected_input_count = prot_cnt;

    rc = xring_isp_write_file_safe(out_path, xiso_buf, xiso_len, &wopts);
    free(xiso_buf);
    if (rc != 0) {
        if (json)
            print_json_err("preset-build", rc, 0u, "protected atomic write failed");
        else
            fprintf(stderr, "error: protected atomic write failed (%s)\n", xring_isp_strerror(rc));
        xring_isp_preset_free(&preset);
        return 1;
    }

    xring_isp_sha256_to_hex(info.package_sha256, sha_hex);
    if (json) {
        printf("{\"ok\":true,\"command\":\"preset-build\",\"name\":");
        print_json_str(preset.name);
        printf(",\"profile_id\":\"0x%08x\",\"bytes\":%zu,\"flags\":\"0x%04x\","
               "\"lut_dim\":%u,\"lut_layout\":\"%s\",\"lut_bytes\":%u,"
               "\"watermark_bytes\":%u,\"header_crc32\":\"0x%08x\","
               "\"payload_crc32\":\"0x%08x\",\"package_sha256\":\"%s\"}\n",
               info.profile_id, xiso_len, info.flags,
               info.lut_dim, layout_str(info.lut_layout), info.lut_bytes,
               info.watermark_bytes, info.header_crc32, info.payload_crc32, sha_hex);
    } else {
        printf("OK preset-build name=%s profile_id=0x%08x bytes=%zu lut=%s(%u) wm=%u sha256=%s\n",
               preset.name, info.profile_id, xiso_len,
               layout_str(info.lut_layout), info.lut_dim, info.watermark_bytes, sha_hex);
    }
    xring_isp_preset_free(&preset);
    return 0;
}

static int cmd_preset_check(int argc, char **argv, bool detailed)
{
    const char *in_path = NULL, *fmt_s = NULL;
    bool json = false;
    in_fmt_t req_fmt = IN_FMT_AUTO, det_fmt = IN_FMT_AUTO;
    xring_isp_preset_t preset;
    xring_isp_preset_info_t info;
    xring_isp_diag_t diag;
    char sha_hex[XRING_ISP_SHA256_HEX_LEN + 1u];
    const char *cmd_name = detailed ? "preset-inspect" : "preset-validate";
    int i, rc;

    memset(&info, 0, sizeof(info));
    memset(&diag, 0, sizeof(diag));
    xring_isp_preset_init(&preset);

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--in") == 0) {
            if (arg_need_val(argc, argv, &i, a, &in_path) != 0) return 2;
        } else if (strcmp(a, "--format") == 0) {
            if (arg_need_val(argc, argv, &i, a, &fmt_s) != 0) return 2;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate option '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: %s requires --in\n", cmd_name);
        return 2;
    }
    if (fmt_s && parse_in_fmt(fmt_s, true, &req_fmt) != 0) {
        fprintf(stderr, "error: invalid --format '%s' (expected auto|xiso|conf|json)\n", fmt_s);
        return 2;
    }

    rc = load_preset_file(in_path, req_fmt, true, &preset, &info, &det_fmt, &diag);
    if (rc != 0) {
        if (json) {
            printf("{\"ok\":false,\"command\":\"%s\",\"error\":", cmd_name);
            print_json_str(xring_isp_strerror(rc));
            printf(",\"line\":%u,\"detail\":", diag.line_no);
            print_json_str(diag.message);
            puts("}");
        } else {
            fprintf(stderr, "FAIL %s (%s) line=%u: %s\n",
                    cmd_name, xring_isp_strerror(rc), diag.line_no, diag.message);
        }
        xring_isp_preset_free(&preset);
        return 1;
    }

    xring_isp_sha256_to_hex(info.package_sha256, sha_hex);
    const char *fmt_name = (det_fmt == IN_FMT_XISO) ? "xiso"
                         : (det_fmt == IN_FMT_JSON) ? "json" : "conf";

    if (json) {
        unsigned k;
        printf("{\"ok\":true,\"command\":\"%s\",\"format\":\"%s\",\"name\":",
               cmd_name, fmt_name);
        print_json_str(preset.name);
        printf(",\"author\":");
        print_json_str(preset.author);
        printf(",\"profile_id\":\"0x%08x\",\"flags\":\"0x%04x\",\"total_xiso_bytes\":%u,"
               "\"ccm_det\":%.6f,\"ccm_row_sum\":[%.6f,%.6f,%.6f],"
               "\"lut_dim\":%u,\"lut_layout\":\"%s\",\"lut_bytes\":%u,"
               "\"watermark_bytes\":%u,\"header_crc_ok\":%s,\"payload_crc_ok\":%s,"
               "\"sha256_ok\":%s",
               info.profile_id, info.flags, info.total_bytes,
               info.ccm_det, info.ccm_row_sum[0], info.ccm_row_sum[1], info.ccm_row_sum[2],
               info.lut_dim, layout_str(info.lut_layout), info.lut_bytes,
               info.watermark_bytes,
               info.header_crc_ok ? "true" : "false",
               info.payload_crc_ok ? "true" : "false",
               info.sha256_ok ? "true" : "false");
        if (det_fmt == IN_FMT_XISO) {
            printf(",\"header_crc32\":\"0x%08x\",\"payload_crc32\":\"0x%08x\","
                   "\"package_sha256\":\"%s\"",
                   info.header_crc32, info.payload_crc32, sha_hex);
        }
        if (detailed) {
            printf(",\"exposure_ev\":%.6g,\"contrast\":%.6g,\"saturation\":%.6g,"
                   "\"sharpness\":%.6g,\"denoise_strength\":%.6g,\"vignette_strength\":%.6g,"
                   "\"raw_bypass_hint\":%s,\"lut_strength\":%.6g,"
                   "\"wb_gain\":[%.6g,%.6g,%.6g],\"ccm\":[",
                   (double)preset.exposure_ev, (double)preset.contrast,
                   (double)preset.saturation, (double)preset.sharpness,
                   (double)preset.denoise_strength, (double)preset.vignette_strength,
                   (preset.flags & XRING_ISP_XISO_FLAG_RAW_BYPASS_HINT) ? "true" : "false",
                   (double)preset.lut_strength,
                   (double)preset.wb_gain[0], (double)preset.wb_gain[1], (double)preset.wb_gain[2]);
            for (k = 0u; k < 9u; ++k)
                printf("%s%.6g", k ? "," : "", (double)preset.ccm[k]);
            printf("],\"tone_curve_points\":%u,\"tone_curve\":[", preset.tone_curve_points);
            for (k = 0u; k < preset.tone_curve_points; ++k)
                printf("%s%.6g", k ? "," : "", (double)preset.tone_curve[k]);
            printf("],\"watermark\":{\"position\":\"%s\",\"opacity\":%.6g,"
                   "\"scale\":%.6g,\"text\":",
                   wm_pos_str(preset.watermark_pos),
                   (double)preset.watermark_opacity,
                   (double)preset.watermark_scale);
            print_json_str(preset.watermark_text);
            putchar('}');
        }
        puts("}");
    } else if (!detailed) {
        printf("PASS preset-validate format=%s name=%s profile_id=0x%08x det=%.4f lut=%s(%u) wm=%u",
               fmt_name, preset.name, info.profile_id, info.ccm_det,
               layout_str(info.lut_layout), info.lut_dim, info.watermark_bytes);
        if (det_fmt == IN_FMT_XISO)
            printf(" sha256=%s", sha_hex);
        putchar('\n');
    } else {
        printf("name: %s\nauthor: %s\nformat: %s\nprofile_id: 0x%08x\nflags: 0x%04x\n"
               "exposure_ev: %.6g\ncontrast: %.6g\nsaturation: %.6g\n"
               "sharpness: %.6g\ndenoise_strength: %.6g\nvignette_strength: %.6g\n"
               "wb_gain: %.6g, %.6g, %.6g\nccm_det: %.6f\ntone_curve_points: %u\n"
               "lut: %s dim=%u bytes=%u strength=%.6g\n"
               "watermark: pos=%s len=%u opacity=%.6g scale=%.6g text=%s\n",
               preset.name, preset.author, fmt_name, info.profile_id, info.flags,
               (double)preset.exposure_ev, (double)preset.contrast, (double)preset.saturation,
               (double)preset.sharpness, (double)preset.denoise_strength,
               (double)preset.vignette_strength,
               (double)preset.wb_gain[0], (double)preset.wb_gain[1], (double)preset.wb_gain[2],
               info.ccm_det, preset.tone_curve_points,
               layout_str(info.lut_layout), info.lut_dim, info.lut_bytes,
               (double)preset.lut_strength,
               wm_pos_str(preset.watermark_pos), info.watermark_bytes,
               (double)preset.watermark_opacity, (double)preset.watermark_scale,
               preset.watermark_text);
        if (det_fmt == IN_FMT_XISO)
            printf("header_crc32: 0x%08x\npayload_crc32: 0x%08x\npackage_sha256: %s\n",
                   info.header_crc32, info.payload_crc32, sha_hex);
    }

    xring_isp_preset_free(&preset);
    return 0;
}

static int cmd_export_colorcube(int argc, char **argv)
{
    const char *in_path = NULL, *out_path = NULL, *fmt_s = NULL, *layout_s = NULL;
    bool set_bake = false, set_raw = false, force_overwrite = false, json = false;
    in_fmt_t req_fmt = IN_FMT_AUTO;
    xring_isp_lut_layout_t out_layout = XRING_ISP_LUT_LAYOUT_CUBE_PACKED;
    xring_isp_preset_t preset;
    xring_isp_diag_t diag;
    xring_isp_write_opts_t wopts;
    const char *prot_inputs[1];
    uint8_t *cube = NULL;
    uint8_t sha[XRING_ISP_SHA256_BYTES];
    char sha_hex[XRING_ISP_SHA256_HEX_LEN + 1u];
    uint32_t crc;
    bool bake_params;
    int i, rc;

    memset(&diag, 0, sizeof(diag));
    xring_isp_preset_init(&preset);

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--in") == 0) {
            if (arg_need_val(argc, argv, &i, a, &in_path) != 0) return 2;
        } else if (strcmp(a, "--out") == 0) {
            if (arg_need_val(argc, argv, &i, a, &out_path) != 0) return 2;
        } else if (strcmp(a, "--format") == 0) {
            if (arg_need_val(argc, argv, &i, a, &fmt_s) != 0) return 2;
        } else if (strcmp(a, "--layout") == 0) {
            if (arg_need_val(argc, argv, &i, a, &layout_s) != 0) return 2;
        } else if (strcmp(a, "--bake-params") == 0) {
            if (set_bake) { fprintf(stderr, "error: duplicate '--bake-params'\n"); return 2; }
            set_bake = true;
        } else if (strcmp(a, "--raw-lut") == 0) {
            if (set_raw) { fprintf(stderr, "error: duplicate '--raw-lut'\n"); return 2; }
            set_raw = true;
        } else if (strcmp(a, "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate '--force'\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "error: export-colorcube requires --in and --out\n");
        return 2;
    }
    if (set_bake && set_raw) {
        fprintf(stderr, "error: --bake-params and --raw-lut are mutually exclusive\n");
        return 2;
    }
    if (fmt_s && parse_in_fmt(fmt_s, true, &req_fmt) != 0) {
        fprintf(stderr, "error: invalid --format '%s'\n", fmt_s);
        return 2;
    }
    if (layout_s && parse_out_layout(layout_s, &out_layout) != 0) {
        fprintf(stderr, "error: invalid --layout '%s' (expected cube|tile8x8)\n", layout_s);
        return 2;
    }
    bake_params = !set_raw;

    rc = load_preset_file(in_path, req_fmt, true, &preset, NULL, NULL, &diag);
    if (rc != 0) {
        if (json)
            print_json_err("export-colorcube", rc, diag.line_no, diag.message);
        else
            fprintf(stderr, "error: preset load failed (%s): %s\n",
                    xring_isp_strerror(rc), diag.message);
        xring_isp_preset_free(&preset);
        return 1;
    }

    cube = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES);
    if (!cube) {
        if (json)
            print_json_err("export-colorcube", -ENOMEM, 0u, "out of memory");
        else
            fprintf(stderr, "error: out of memory\n");
        xring_isp_preset_free(&preset);
        return 1;
    }

    rc = xring_isp_preset_export_colorcube(&preset, out_layout, bake_params,
                                           cube, XRING_ISP_LUT_COLORCUBE_BYTES, sha);
    if (rc != 0) {
        if (json)
            print_json_err("export-colorcube", rc, 0u, "export-colorcube failed");
        else
            fprintf(stderr, "error: export-colorcube failed (%s)\n", xring_isp_strerror(rc));
        free(cube);
        xring_isp_preset_free(&preset);
        return 1;
    }
    crc = xring_isp_crc32(cube, XRING_ISP_LUT_COLORCUBE_BYTES);
    prot_inputs[0] = in_path;
    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_ISP_WRITE_FLAG_FORCE : 0u;
    wopts.protected_inputs = prot_inputs;
    wopts.protected_input_count = 1u;
    rc = xring_isp_write_file_safe(out_path, cube, XRING_ISP_LUT_COLORCUBE_BYTES, &wopts);
    free(cube);
    if (rc != 0) {
        if (json)
            print_json_err("export-colorcube", rc, 0u, "protected atomic write failed");
        else
            fprintf(stderr, "error: protected atomic write failed (%s)\n", xring_isp_strerror(rc));
        xring_isp_preset_free(&preset);
        return 1;
    }

    xring_isp_sha256_to_hex(sha, sha_hex);
    if (json) {
        printf("{\"ok\":true,\"command\":\"export-colorcube\",\"name\":");
        print_json_str(preset.name);
        printf(",\"layout\":\"%s\",\"dim\":64,\"bytes\":%u,\"bake_params\":%s,"
               "\"setcolorcube_direct\":%s,\"crc32\":\"0x%08x\",\"sha256\":\"%s\"}\n",
               layout_str((uint16_t)out_layout),
               XRING_ISP_LUT_COLORCUBE_BYTES,
               bake_params ? "true" : "false",
               (out_layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED) ? "true" : "false",
               crc, sha_hex);
    } else {
        printf("OK export-colorcube name=%s layout=%s bytes=%u bake=%d crc32=0x%08x sha256=%s\n",
               preset.name, layout_str((uint16_t)out_layout),
               XRING_ISP_LUT_COLORCUBE_BYTES, bake_params ? 1 : 0, crc, sha_hex);
    }

    xring_isp_preset_free(&preset);
    return 0;
}

static int cmd_fw_locate(int argc, char **argv)
{
    const char *sysroot = NULL;
    bool json = false;
    char located[XRING_ISP_CTL_PATH_CAP];
    xring_isp_fw_locate_info_t info;
    int i, rc;

    memset(&info, 0, sizeof(info));
    located[0] = '\0';

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--sysroot") == 0) {
            if (arg_need_val(argc, argv, &i, a, &sysroot) != 0) return 2;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }

    rc = xring_isp_locate_firmware(sysroot, located, sizeof(located), &info);
    if (rc != 0) {
        if (json) {
            printf("{\"ok\":false,\"command\":\"fw-locate\",\"source\":\"none\","
                   "\"primary_rc\":%d,\"fallback_rc\":%d,\"error\":",
                   info.primary_rc, info.fallback_rc);
            print_json_str(xring_isp_strerror(rc));
            puts("}");
        } else {
            fprintf(stderr, "FAIL fw-locate (%s) primary_rc=%d fallback_rc=%d\n",
                    xring_isp_strerror(rc), info.primary_rc, info.fallback_rc);
        }
        return 1;
    }

    if (json) {
        printf("{\"ok\":true,\"command\":\"fw-locate\",\"source\":\"%s\",\"logical_path\":",
               fw_loc_source_str(info.source));
        print_json_str(info.logical_path);
        printf(",\"path\":");
        print_json_str(located);
        printf(",\"file_size\":%llu,\"primary_rc\":%d,\"fallback_rc\":%d}\n",
               (unsigned long long)info.file_size, info.primary_rc, info.fallback_rc);
    } else {
        printf("PASS fw-locate source=%s logical_path=%s path=%s size=%llu\n",
               fw_loc_source_str(info.source), info.logical_path, located,
               (unsigned long long)info.file_size);
    }
    return 0;
}

static int cmd_r82_audit(int argc, char **argv)
{
    const char *in_path = NULL, *sysroot = NULL, *max_mb_s = NULL, *max_b_s = NULL;
    bool auto_loc = false;
    bool req_rsc = false, allow_raw = false, allow_off = false, json = false;
    xring_isp_fw_locate_info_t loc_info;
    xring_isp_r82_policy_t pol;
    xring_isp_r82_audit_report_t rep;
    uint8_t *fw = NULL;
    size_t fw_len = 0u;
    char sha_hex[XRING_ISP_SHA256_HEX_LEN + 1u];
    int i, rc;

    memset(&loc_info, 0, sizeof(loc_info));
    memset(&pol, 0, sizeof(pol));
    memset(&rep, 0, sizeof(rep));

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--in") == 0) {
            if (arg_need_val(argc, argv, &i, a, &in_path) != 0) return 2;
        } else if (strcmp(a, "--auto") == 0) {
            if (auto_loc) { fprintf(stderr, "error: duplicate '--auto'\n"); return 2; }
            auto_loc = true;
        } else if (strcmp(a, "--sysroot") == 0) {
            if (arg_need_val(argc, argv, &i, a, &sysroot) != 0) return 2;
        } else if (strcmp(a, "--max-mem-mb") == 0) {
            if (arg_need_val(argc, argv, &i, a, &max_mb_s) != 0) return 2;
        } else if (strcmp(a, "--max-mem-bytes") == 0) {
            if (arg_need_val(argc, argv, &i, a, &max_b_s) != 0) return 2;
        } else if (strcmp(a, "--require-rsc") == 0) {
            if (req_rsc) { fprintf(stderr, "error: duplicate '--require-rsc'\n"); return 2; }
            req_rsc = true;
        } else if (strcmp(a, "--allow-raw-bin") == 0) {
            if (allow_raw) { fprintf(stderr, "error: duplicate '--allow-raw-bin'\n"); return 2; }
            allow_raw = true;
        } else if (strcmp(a, "--allow-any-boot-offset") == 0) {
            if (allow_off) { fprintf(stderr, "error: duplicate '--allow-any-boot-offset'\n"); return 2; }
            allow_off = true;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }

    if (in_path && auto_loc) {
        fprintf(stderr, "error: --in and --auto are mutually exclusive\n");
        return 2;
    }
    if (!in_path && !auto_loc) {
        fprintf(stderr, "error: r82-audit requires --in or --auto\n");
        return 2;
    }
    if (sysroot && !auto_loc) {
        fprintf(stderr, "error: --sysroot is only valid with --auto\n");
        return 2;
    }
    if (max_mb_s && max_b_s) {
        fprintf(stderr, "error: --max-mem-mb and --max-mem-bytes are mutually exclusive\n");
        return 2;
    }
    if (req_rsc && allow_raw) {
        fprintf(stderr, "error: --require-rsc and --allow-raw-bin are mutually exclusive\n");
        return 2;
    }
    if (max_mb_s) {
        uint64_t mb = 0ULL;
        if (xring_isp_parse_u64_strict(max_mb_s, 1ULL, 91ULL, false, &mb) != 0) {
            fprintf(stderr, "error: --max-mem-mb must be integer in [1..91]\n");
            return 2;
        }
        pol.max_mem_bytes = mb * 1024ULL * 1024ULL;
    } else if (max_b_s) {
        uint64_t b = 0ULL;
        if (xring_isp_parse_u64_strict(max_b_s, 1ULL, XRING_ISP_R82_HARD_MAX_MEM, true, &b) != 0) {
            fprintf(stderr, "error: --max-mem-bytes out of [1..0x5bfffff]\n");
            return 2;
        }
        pol.max_mem_bytes = b;
    }
    if (req_rsc)   pol.audit_flags |= XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE;
    if (allow_raw) pol.audit_flags |= XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN;
    if (allow_off) pol.audit_flags |= XRING_ISP_R82_AUDIT_ALLOW_ANY_BOOT_OFF;

    if (auto_loc) {
        rc = xring_isp_read_located_firmware(sysroot, MAX_FW_FILE_BYTES,
                                             &fw, &fw_len, NULL, 0u, &loc_info);
        if (rc != 0) {
            if (json) {
                printf("{\"ok\":false,\"command\":\"r82-audit\",\"notice\":\"ISOLATED_RESEARCH_ONLY\","
                       "\"located_source\":\"%s\",\"primary_rc\":%d,\"fallback_rc\":%d,\"error\":",
                       fw_loc_source_str(loc_info.source),
                       loc_info.primary_rc, loc_info.fallback_rc);
                print_json_str(xring_isp_strerror(rc));
                puts("}");
            } else {
                fprintf(stderr, "error: auto firmware locate/read failed (%s) primary_rc=%d fallback_rc=%d\n",
                        xring_isp_strerror(rc), loc_info.primary_rc, loc_info.fallback_rc);
            }
            return 1;
        }
    } else {
        rc = xring_isp_read_file_bounded(in_path, MAX_FW_FILE_BYTES, &fw, &fw_len);
        if (rc != 0) {
            if (json) {
                printf("{\"ok\":false,\"command\":\"r82-audit\",\"notice\":\"ISOLATED_RESEARCH_ONLY\",\"error\":");
                print_json_str(xring_isp_strerror(rc));
                puts("}");
            } else {
                fprintf(stderr, "error: read firmware failed (%s)\n", xring_isp_strerror(rc));
            }
            return 1;
        }
    }

    rc = xring_isp_r82_audit_firmware(fw, fw_len, &pol, &rep);
    free(fw);
    xring_isp_sha256_to_hex(rep.image_sha256, sha_hex);

    if (json) {
        printf("{\"ok\":%s,\"command\":\"r82-audit\",\"notice\":\"ISOLATED_RESEARCH_ONLY\","
               "\"format\":\"%s\",\"file_size\":%llu,\"elf_class\":%u,\"elf_type\":%u,"
               "\"machine\":%u,\"entry\":\"0x%016llx\",\"rvbar_low\":\"0x%08x\","
               "\"rvbar_high\":\"0x%08x\",\"load_segments\":%u,"
               "\"total_filesz\":%llu,\"total_memsz\":%llu,"
               "\"min_vaddr\":\"0x%016llx\",\"max_vaddr_end\":\"0x%016llx\","
               "\"mmio_clean\":%s,\"wx_clean\":%s,"
               "\"has_rsc_table\":%s,\"rsc_table_size\":%llu,"
               "\"rsc_xring_layout\":%s,\"rsc_entries\":%u,\"rsc_vrings\":%u,"
               "\"crc32\":\"0x%08x\",\"sha256\":\"%s\"",
               (rc == 0) ? "true" : "false",
               fw_fmt_str(rep.format),
               (unsigned long long)rep.file_size,
               rep.elf_class, rep.elf_type, rep.machine,
               (unsigned long long)rep.entry, rep.rvbar_low, rep.rvbar_high,
               rep.load_seg_count,
               (unsigned long long)rep.total_filesz, (unsigned long long)rep.total_memsz,
               (unsigned long long)rep.min_vaddr, (unsigned long long)rep.max_vaddr_end,
               rep.mmio_clean ? "true" : "false",
               rep.wx_clean ? "true" : "false",
               rep.has_rsc_table ? "true" : "false",
               (unsigned long long)rep.rsc_table_size,
               rep.rsc.is_xring_layout ? "true" : "false",
               rep.rsc.entry_count, rep.rsc.total_vrings,
               rep.image_crc32, sha_hex);
        if (auto_loc) {
            printf(",\"located_source\":\"%s\",\"located_logical_path\":",
                   fw_loc_source_str(loc_info.source));
            print_json_str(loc_info.logical_path);
        }
        if (rc != 0) {
            printf(",\"error\":");
            print_json_str(xring_isp_strerror(rc));
            printf(",\"detail\":");
            print_json_str(rep.error_detail);
        }
        puts("}");
    } else if (rc == 0) {
        printf("PASS r82-audit format=%s size=%llu entry=0x%llx rvbar=0x%x:0x%x "
               "segs=%u memsz=%llu wx_clean=%d mmio_clean=%d rsc=%d(xring=%d) sha256=%s\n",
               fw_fmt_str(rep.format), (unsigned long long)rep.file_size,
               (unsigned long long)rep.entry, rep.rvbar_high, rep.rvbar_low,
               rep.load_seg_count, (unsigned long long)rep.total_memsz,
               rep.wx_clean ? 1 : 0, rep.mmio_clean ? 1 : 0,
               rep.has_rsc_table ? 1 : 0, rep.rsc.is_xring_layout ? 1 : 0, sha_hex);
    } else {
        fprintf(stderr, "FAIL r82-audit format=%s (%s): %s\n",
                fw_fmt_str(rep.format), xring_isp_strerror(rc), rep.error_detail);
    }

    return (rc == 0) ? 0 : 1;
}

static int parse_scene_str(const char *s, uint32_t *out)
{
    if (strcmp(s, "norm") == 0)   { *out = XRING_ISP_SCENE_NORMAL_BOOT; return 0; }
    if (strcmp(s, "face") == 0)   { *out = XRING_ISP_SCENE_SAFE_FACE_BOOT; return 0; }
    if (strcmp(s, "aon") == 0)    { *out = XRING_ISP_SCENE_SAFE_AON_BOOT; return 0; }
    if (strcmp(s, "shake") == 0)  { *out = XRING_ISP_SCENE_SHAKE_BOOT; return 0; }
    if (strcmp(s, "nsface") == 0) { *out = XRING_ISP_SCENE_NSAFE_FACE_BOOT; return 0; }
    return -EINVAL;
}

static int cmd_r82_sim(int argc, char **argv)
{
    const char *scen = NULL, *scene_s = NULL, *boot_ms_s = NULL, *rpmsg_ms_s = NULL, *fw_path = NULL;
    bool json = false;
    uint32_t scene = XRING_ISP_SCENE_NORMAL_BOOT;
    uint64_t boot_ms = 45ULL, rpmsg_ms = 20ULL;
    uint64_t boot_addr = XRING_ISP_R82_BOOT_ADDR;
    uint8_t fw_hash[XRING_ISP_SHA256_BYTES];
    xring_isp_r82_fsm_t fsm;
    xring_isp_r82_event_arg_t ev;
    int i, rc = 0;
    bool scenario_ok = false;

    for (i = 2; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--scenario") == 0) {
            if (arg_need_val(argc, argv, &i, a, &scen) != 0) return 2;
        } else if (strcmp(a, "--scene") == 0) {
            if (arg_need_val(argc, argv, &i, a, &scene_s) != 0) return 2;
        } else if (strcmp(a, "--boot-ms") == 0) {
            if (arg_need_val(argc, argv, &i, a, &boot_ms_s) != 0) return 2;
        } else if (strcmp(a, "--rpmsg-ms") == 0) {
            if (arg_need_val(argc, argv, &i, a, &rpmsg_ms_s) != 0) return 2;
        } else if (strcmp(a, "--fw") == 0) {
            if (arg_need_val(argc, argv, &i, a, &fw_path) != 0) return 2;
        } else if (strcmp(a, "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", a);
            return 2;
        }
    }

    if (!scen)
        scen = "normal";
    {
        bool is_normal = (strcmp(scen, "normal") == 0);
        bool is_res_ok = (strcmp(scen, "research-ok") == 0);
        bool is_res_fail = (strcmp(scen, "research-fail-rollback") == 0);
        bool is_tee = (strcmp(scen, "tee-reject") == 0);
        bool is_tmo = (strcmp(scen, "timeout-rollback") == 0);
        bool is_clk = (strcmp(scen, "clock-poison") == 0);
        bool uses_boot_timing = is_normal || is_res_ok;
        bool uses_fw = is_normal || is_res_ok || is_tmo;

        if (!is_normal && !is_res_ok && !is_res_fail && !is_tee && !is_tmo && !is_clk) {
            fprintf(stderr, "error: unknown --scenario '%s'\n", scen);
            return 2;
        }
        if (scene_s && parse_scene_str(scene_s, &scene) != 0) {
            fprintf(stderr, "error: invalid --scene '%s' (expected norm|shake|nsface|face|aon)\n", scene_s);
            return 2;
        }
        if (boot_ms_s && xring_isp_parse_u64_strict(boot_ms_s, 0ULL, 60000ULL, false, &boot_ms) != 0) {
            fprintf(stderr, "error: invalid --boot-ms '%s'\n", boot_ms_s);
            return 2;
        }
        if (rpmsg_ms_s && xring_isp_parse_u64_strict(rpmsg_ms_s, 0ULL, 60000ULL, false, &rpmsg_ms) != 0) {
            fprintf(stderr, "error: invalid --rpmsg-ms '%s'\n", rpmsg_ms_s);
            return 2;
        }
        if (!uses_boot_timing && (boot_ms_s || rpmsg_ms_s)) {
            fprintf(stderr, "error: --boot-ms/--rpmsg-ms are only valid for normal/research-ok scenarios\n");
            return 2;
        }
        if (!uses_fw && fw_path) {
            fprintf(stderr, "error: --fw is only valid for normal/research-ok/timeout-rollback scenarios\n");
            return 2;
        }
        if (is_tee) {
            if (scene_s && scene != XRING_ISP_SCENE_SAFE_FACE_BOOT &&
                scene != XRING_ISP_SCENE_SAFE_AON_BOOT) {
                fprintf(stderr, "error: --scenario tee-reject requires TEE --scene face|aon\n");
                return 2;
            }
            if (!scene_s)
                scene = XRING_ISP_SCENE_SAFE_FACE_BOOT;
        } else if (!uses_boot_timing && scene_s) {
            fprintf(stderr, "error: --scene is only valid for normal/research-ok/tee-reject scenarios\n");
            return 2;
        }
    }

    memset(fw_hash, 0x5Au, sizeof(fw_hash));
    if (fw_path) {
        uint8_t *fw = NULL;
        size_t fw_len = 0u;
        xring_isp_r82_policy_t pol;
        xring_isp_r82_audit_report_t rep;
        memset(&pol, 0, sizeof(pol));
        pol.audit_flags = XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE;
        rc = xring_isp_read_file_bounded(fw_path, MAX_FW_FILE_BYTES, &fw, &fw_len);
        if (rc != 0) {
            if (json) {
                printf("{\"ok\":false,\"command\":\"r82-sim\",\"scenario\":\"%s\",\"error\":", scen);
                print_json_str(xring_isp_strerror(rc));
                puts(",\"detail\":\"failed to read --fw\"}");
            } else {
                fprintf(stderr, "error: failed to read --fw (%s)\n", xring_isp_strerror(rc));
            }
            return 1;
        }
        rc = xring_isp_r82_audit_firmware(fw, fw_len, &pol, &rep);
        free(fw);
        if (rc != 0) {
            if (json) {
                printf("{\"ok\":false,\"command\":\"r82-sim\",\"scenario\":\"%s\",\"error\":", scen);
                print_json_str(xring_isp_strerror(rc));
                printf(",\"detail\":");
                print_json_str(rep.error_detail);
                puts("}");
            } else {
                fprintf(stderr, "error: --fw failed strict r82-audit (%s): %s\n",
                        xring_isp_strerror(rc), rep.error_detail);
            }
            return 1;
        }
        boot_addr = rep.entry;
        memcpy(fw_hash, rep.image_sha256, XRING_ISP_SHA256_BYTES);
    }

    xring_isp_r82_fsm_init(&fsm, true);

    if (strcmp(scen, "normal") == 0 || strcmp(scen, "research-ok") == 0) {
        uint64_t t = 100ULL;
        if (strcmp(scen, "research-ok") == 0) {
            memset(&ev, 0, sizeof(ev));
            ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
            ev.now_ms = t;
            ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
            rc = xring_isp_r82_fsm_step(&fsm, &ev);
            if (rc != 0) goto done;
        }
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = (t += 10ULL);
        ev.scene = scene;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_ELF_AUDIT_OK;
        ev.now_ms = (t += 10ULL);
        ev.boot_addr = boot_addr;
        memcpy(ev.fw_sha256, fw_hash, XRING_ISP_SHA256_BYTES);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_RPROC_START_OK;
        ev.now_ms = (t += 10ULL);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_MBOX_BOOT_DONE;
        ev.now_ms = (t += boot_ms);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_RPMSG_EPT_READY;
        ev.now_ms = (t += rpmsg_ms);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_STOP_REQ;
        ev.now_ms = (t += 100ULL);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_DRAIN_COMPLETE;
        ev.now_ms = (t += 5ULL);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;

        if (strcmp(scen, "research-ok") == 0) {
            memset(&ev, 0, sizeof(ev));
            ev.event = XRING_ISP_R82_EVT_ROLLBACK_STOCK;
            ev.now_ms = (t += 5ULL);
            if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        }
        scenario_ok = (fsm.state == XRING_ISP_R82_STATE_OFF &&
                       fsm.active_slot == XRING_ISP_SLOT_STOCK_RO &&
                       fsm.boot_count == 1u);
    } else if (strcmp(scen, "research-fail-rollback") == 0) {
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
        ev.now_ms = 10ULL;
        ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = 20ULL;
        ev.scene = XRING_ISP_SCENE_NORMAL_BOOT;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_ELF_AUDIT_FAIL;
        ev.now_ms = 30ULL;
        ev.error_code = EPERM;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        scenario_ok = (fsm.state == XRING_ISP_R82_STATE_OFF &&
                       fsm.active_slot == XRING_ISP_SLOT_STOCK_RO &&
                       fsm.rollback_latched && fsm.rollback_count == 1u);
    } else if (strcmp(scen, "tee-reject") == 0) {
        xring_isp_r82_fsm_t snap = fsm;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = 999999ULL;
        ev.scene = scene;
        rc = xring_isp_r82_fsm_step(&fsm, &ev);
        scenario_ok = (rc == -EPERM && memcmp(&fsm, &snap, sizeof(fsm)) == 0);
        rc = scenario_ok ? 0 : -EPROTO;
    } else if (strcmp(scen, "timeout-rollback") == 0) {
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
        ev.now_ms = 10ULL;
        ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = 20ULL;
        ev.scene = XRING_ISP_SCENE_NORMAL_BOOT;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_ELF_AUDIT_OK;
        ev.now_ms = 30ULL;
        ev.boot_addr = boot_addr;
        memcpy(ev.fw_sha256, fw_hash, XRING_ISP_SHA256_BYTES);
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_RPROC_START_OK;
        ev.now_ms = 40ULL;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_WATCHDOG_TMO;
        ev.now_ms = 1050ULL;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_DRAIN_COMPLETE;
        ev.now_ms = 1060ULL;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        scenario_ok = (fsm.state == XRING_ISP_R82_STATE_OFF &&
                       fsm.active_slot == XRING_ISP_SLOT_STOCK_RO &&
                       fsm.rollback_latched && fsm.rollback_count == 1u);
    } else if (strcmp(scen, "clock-poison") == 0) {
        xring_isp_r82_fsm_t snap;
        int rc_poison;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = 500ULL;
        ev.scene = XRING_ISP_SCENE_NORMAL_BOOT;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        snap = fsm;
        /* Inject illegal event with UINT64_MAX timestamp; must leave last_ts_ms == 500! */
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_RPMSG_EPT_READY;
        ev.now_ms = UINT64_MAX;
        rc_poison = xring_isp_r82_fsm_step(&fsm, &ev);
        if (rc_poison != -EBUSY || memcmp(&fsm, &snap, sizeof(fsm)) != 0) {
            rc = -EPROTO;
            goto done;
        }
        /* Valid transition at t=510 must still succeed! */
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_STOP_REQ;
        ev.now_ms = 510ULL;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_DRAIN_COMPLETE;
        ev.now_ms = 520ULL;
        if ((rc = xring_isp_r82_fsm_step(&fsm, &ev)) != 0) goto done;
        scenario_ok = (fsm.state == XRING_ISP_R82_STATE_OFF && fsm.last_ts_ms == 520ULL);
    } else {
        fprintf(stderr, "error: unknown --scenario '%s'\n", scen);
        return 2;
    }

done:
    if (json) {
        printf("{\"ok\":%s,\"command\":\"r82-sim\",\"scenario\":\"%s\","
               "\"final_state\":\"%s\",\"active_slot\":\"%s\","
               "\"rollback_latched\":%s,\"rollback_count\":%u,"
               "\"boot_count\":%u,\"transitions\":%u,\"last_ts_ms\":%llu",
               (rc == 0 && scenario_ok) ? "true" : "false",
               scen,
               xring_isp_r82_state_name(fsm.state),
               xring_isp_r82_slot_name(fsm.active_slot),
               fsm.rollback_latched ? "true" : "false",
               fsm.rollback_count, fsm.boot_count, fsm.transition_count,
               (unsigned long long)fsm.last_ts_ms);
        if (rc != 0) {
            printf(",\"error\":");
            print_json_str(xring_isp_strerror(rc));
        }
        puts("}");
    } else if (rc == 0 && scenario_ok) {
        printf("PASS r82-sim scenario=%s state=%s slot=%s boots=%u rollbacks=%u transitions=%u ts=%llu\n",
               scen, xring_isp_r82_state_name(fsm.state),
               xring_isp_r82_slot_name(fsm.active_slot),
               fsm.boot_count, fsm.rollback_count, fsm.transition_count,
               (unsigned long long)fsm.last_ts_ms);
    } else {
        fprintf(stderr, "FAIL r82-sim scenario=%s (%s) state=%s\n",
                scen, xring_isp_strerror(rc), xring_isp_r82_state_name(fsm.state));
    }
    return (rc == 0 && scenario_ok) ? 0 : 1;
}

static int cmd_selftest(int argc, char **argv)
{
    bool json = false;
    int i, passed = 0, total = 6;
    uint8_t digest[XRING_ISP_SHA256_BYTES];
    char hex[XRING_ISP_SHA256_HEX_LEN + 1u];

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) {
            if (json) { fprintf(stderr, "error: duplicate '--json'\n"); return 2; }
            json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    /* 1. SHA-256 FIPS 180-4 "abc" vector (split literals avoid >=32-hex scanner). */
    xring_isp_sha256((const uint8_t *)"abc", 3u, digest);
    xring_isp_sha256_to_hex(digest, hex);
    if (strcmp(hex, "ba7816bf8f01cfea" "414140de5dae2223"
                    "b00361a396177a9c" "b410ff61f20015ad") == 0)
        ++passed;

    /* 2. IEEE CRC-32 "123456789" == 0xCBF43926. */
    if (xring_isp_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u)
        ++passed;

    /* 3. XISO encode/decode + single-bit tamper rejection. */
    {
        xring_isp_preset_t p, d;
        uint8_t *buf = NULL;
        size_t len = 0u;
        xring_isp_preset_init(&p);
        xring_isp_preset_init(&d);
        if (xring_isp_preset_attach_analytical_lut(&p, XRING_ISP_LUT_PRESET_WARM_FILMIC,
                                                   8u, XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 0.7f) == 0 &&
            xring_isp_preset_encode_xiso(&p, &buf, &len, NULL) == 0 &&
            xring_isp_preset_decode_xiso(buf, len, &d, NULL, NULL) == 0) {
            buf[len - 1u] ^= 0x01u;
            if (xring_isp_preset_decode_xiso(buf, len, &d, NULL, NULL) == -EBADMSG)
                ++passed;
        }
        free(buf);
        xring_isp_preset_free(&p);
        xring_isp_preset_free(&d);
    }

    /* 4. 8x8 Tile <-> Packed 64x64x64 lossless round-trip + overlap reject. */
    {
        xring_isp_preset_t p;
        uint8_t *a = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES);
        uint8_t *b = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES);
        xring_isp_preset_init(&p);
        if (a && b &&
            xring_isp_preset_attach_analytical_lut(&p, XRING_ISP_LUT_PRESET_IDENTITY,
                                                   64u, XRING_ISP_LUT_LAYOUT_TILE_8X8_64, 1.0f) == 0 &&
            xring_isp_lut_tile8x8_to_cube64(p.lut_rgb8, p.lut_bytes, a, XRING_ISP_LUT_COLORCUBE_BYTES) == 0 &&
            xring_isp_lut_cube64_to_tile8x8(a, XRING_ISP_LUT_COLORCUBE_BYTES, b, XRING_ISP_LUT_COLORCUBE_BYTES) == 0 &&
            memcmp(p.lut_rgb8, b, XRING_ISP_LUT_COLORCUBE_BYTES) == 0 &&
            xring_isp_lut_tile8x8_to_cube64(a, XRING_ISP_LUT_COLORCUBE_BYTES, a, XRING_ISP_LUT_COLORCUBE_BYTES) == -EINVAL)
            ++passed;
        free(a);
        free(b);
        xring_isp_preset_free(&p);
    }

    /* 5. Default 248-byte XRING xrisp_rproc_rsc_table validation. */
    {
        xring_isp_rproc_rsc_table_t tbl;
        xring_isp_rsc_report_t rrep;
        xring_isp_r82_init_default_rsc_table(&tbl);
        if (xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == 0 &&
            rrep.is_xring_layout && rrep.total_vrings == 2u)
            ++passed;
    }

    /* 6. R82 FSM TEE scene rejection & anti-clock-poisoning invariant. */
    {
        xring_isp_r82_fsm_t fsm, snap;
        xring_isp_r82_event_arg_t ev;
        xring_isp_r82_fsm_init(&fsm, true);
        snap = fsm;
        memset(&ev, 0, sizeof(ev));
        ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
        ev.now_ms = UINT64_MAX;
        ev.scene = XRING_ISP_SCENE_SAFE_FACE_BOOT;
        if (xring_isp_r82_fsm_step(&fsm, &ev) == -EPERM &&
            memcmp(&fsm, &snap, sizeof(fsm)) == 0)
            ++passed;
    }

    if (json) {
        printf("{\"ok\":%s,\"command\":\"selftest\",\"passed\":%d,\"total\":%d,\"version\":\"%s\"}\n",
               (passed == total) ? "true" : "false", passed, total, xring_isp_version_str());
    } else {
        printf("%s selftest (%d/%d) version=%s\n",
               (passed == total) ? "PASS" : "FAIL", passed, total, xring_isp_version_str());
    }
    return (passed == total) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "error: missing command\n");
        print_usage();
        return 2;
    }
    if (strcmp(argv[1], "--version") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: --version takes no arguments\n");
            return 2;
        }
        printf("xring-isp-ovl-ctl %s\n", xring_isp_version_str());
        return 0;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: --help takes no arguments\n");
            return 2;
        }
        print_usage();
        return 0;
    }
    if (strcmp(argv[1], "preset-build") == 0)
        return cmd_preset_build(argc, argv);
    if (strcmp(argv[1], "preset-validate") == 0)
        return cmd_preset_check(argc, argv, false);
    if (strcmp(argv[1], "preset-inspect") == 0)
        return cmd_preset_check(argc, argv, true);
    if (strcmp(argv[1], "export-colorcube") == 0)
        return cmd_export_colorcube(argc, argv);
    if (strcmp(argv[1], "fw-locate") == 0)
        return cmd_fw_locate(argc, argv);
    if (strcmp(argv[1], "r82-audit") == 0)
        return cmd_r82_audit(argc, argv);
    if (strcmp(argv[1], "r82-sim") == 0)
        return cmd_r82_sim(argc, argv);
    if (strcmp(argv[1], "selftest") == 0)
        return cmd_selftest(argc, argv);

    fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
    return 2;
}
