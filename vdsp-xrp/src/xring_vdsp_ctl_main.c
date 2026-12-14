/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_ctl_main.c - Independent CLI for XRING O1 VDSP 3D LUT interchange,
 * float/fixed-point interpolation & PSNR audit, ELF/XVDP plugin validation,
 * and NPU RPMSG frame inspection/encoding.
 */
#include "xring_vdsp_xrp.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LUT_FILE_BYTES    (16u * 1024u * 1024u)
#define MAX_FRAME_FILE_BYTES  (32u * 1024u * 1024u)
#define MAX_PLUGIN_FILE_BYTES (16u * 1024u * 1024u)
#define MAX_RPMSG_FILE_BYTES  (4096u)

static void print_json_escaped(const char *s)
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
        } else if (*p < 0x20u) {
            printf("\\u%04x", (unsigned)*p);
        } else {
            putchar((int)*p);
        }
        ++p;
    }
    putchar('"');
}

static const char *machine_name(uint16_t m)
{
    switch (m) {
    case XRING_VDSP_EM_XTENSA:  return "xtensa";
    case XRING_VDSP_EM_AARCH64: return "aarch64";
    case XRING_VDSP_EM_X86_64:  return "x86_64";
    default:                    return "unknown";
    }
}

static const char *layout_name(uint16_t l)
{
    switch (l) {
    case XRING_LUT_LAYOUT_CUBE_PACKED: return "cube_packed";
    case XRING_LUT_LAYOUT_TILE_8X8_64: return "tile_8x8_64";
    default:                           return "unknown";
    }
}

static const char *sample_fmt_name(uint16_t f)
{
    switch (f) {
    case XRING_LUT_FMT_RGB8_U8:   return "u8";
    case XRING_LUT_FMT_RGB16_U16: return "u16";
    case XRING_LUT_FMT_RGB32_F32: return "f32";
    default:                      return "unknown";
    }
}

static void print_usage(void)
{
    fputs(
        "Usage: xring-vdsp-ctl <command> [options]\n"
        "Commands:\n"
        "  --version | --help\n"
        "  lut-validate --in <file> [--format auto|cube|tile8x8|bin] [--json]\n"
        "  lut-convert  (--in <file> [--in-format auto|cube|tile8x8|bin] |\n"
        "                --gen-preset identity|warm|cool|mono [--src-dim N])\n"
        "               --out <file> --out-format cube|tile8x8|bin\n"
        "               [--dim N] [--layout cube|tile8x8] [--sample-fmt u8|u16|f32]\n"
        "               [--interp trilinear|tetrahedral] [--force] [--json]\n"
        "  lut-apply    --lut <file> [--lut-format auto|cube|tile8x8|bin]\n"
        "               (--in <rgb8_raw> | --gen-test-frame WxH)\n"
        "               --out <rgb8_raw> [--interp trilinear|tetrahedral]\n"
        "               [--fixed] [--ref <rgb8_raw>] [--compare-fixed] [--force] [--json]\n"
        "  rpmsg-inspect --in <file> [--format auto|wire16|frame] [--json]\n"
        "  rpmsg-encode  --out <file> [--format frame|wire16] [--channel 0..15]\n"
        "                [--seq N] [--dir req|resp] --pid P --tid T --cmd C\n"
        "                --msg-id M [--payload-hex HEX] [--force] [--json]\n"
        "  plugin-check  --in <file> [--format auto|elf|pkg]\n"
        "                [--arch any|xtensa|aarch64|x86_64] [--max-pool-kb N]\n"
        "                [--allow-xtensa-legacy-wx] [--xtensa-xtlib-compat] [--json]\n"
        "  plugin-pack   --in <elf> --out <pkg> --op-id <hex> --name <id>\n"
        "                [--arch xtensa|aarch64|x86_64] [--max-scratch-kb N]\n"
        "                [--max-pool-kb N] [--cap-lut3d] [--cap-denoise]\n"
        "                [--xtensa-xtlib-compat] [--force] [--json]\n"
        "  probe-dev     [--dev <path>] [--mdr-dev <path>] [--mock] [--json]\n"
        "  handshake     [--dev <path>] [--priority <0..3>] [--timeout-ms <ms>]\n"
        "                [--mock [--mock-timeout [--mock-cancel-busy]]] [--json]\n"
        "  pil-run       --elf <file> [--entry-name <id>] [--dev <path>] [--heap <path>]\n"
        "                [--priority <0..3>] [--timeout-ms <ms>]\n"
        "                [--seed <u32> | --kernel-args <W,H,S,P0,P1>]\n"
        "                [--in <file>] [--out <file>] [--out-size <bytes>] [--aux <file>]\n"
        "                [--skip-handshake] [--no-exec] [--no-unload] [--skip-precheck]\n"
        "                [--force] [--mock [--mock-timeout]] [--json]\n"
        "  submit-xrp    [--dev <path>] [--heap <path>] [--nsid <hex16>]\n"
        "                --in <file> [--out <file>] [--out-size <bytes>]\n"
        "                [--priority <0..3>] [--op-id <hex>] [--cmd-type 0x00]\n"
        "                [--timeout-ms <ms>] [--open-diag-backend] [--force]\n"
        "                [--mock [--mock-timeout [--mock-cancel-busy]] [--mock-strict-sram]]\n"
        "                [--json]\n"
        "                (open-diagnostic loopback only; use handshake/pil-run for stock sram.bin)\n"
        "  selftest      [--json]\n",
        stdout);
}

static int parse_lut_format_str(const char *s)
{
    if (strcmp(s, "auto") == 0)    return 0;
    if (strcmp(s, "cube") == 0)    return 1;
    if (strcmp(s, "tile8x8") == 0) return 2;
    if (strcmp(s, "bin") == 0)     return 3;
    return -EINVAL;
}

static bool mem_contains_ascii(const uint8_t *buf, size_t len, const char *needle)
{
    size_t nlen = strlen(needle);
    size_t i;
    if (nlen == 0u || len < nlen)
        return false;
    for (i = 0u; i <= len - nlen; ++i) {
        if (buf[i] == (uint8_t)needle[0] && memcmp(buf + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

static bool looks_like_xl3d_header(const uint8_t *buf, size_t len)
{
    uint16_t ver, layout, dim;
    if (len < 10u)
        return false;
    ver    = (uint16_t)((uint16_t)buf[4] | ((uint16_t)buf[5] << 8));
    layout = (uint16_t)((uint16_t)buf[6] | ((uint16_t)buf[7] << 8));
    dim    = (uint16_t)((uint16_t)buf[8] | ((uint16_t)buf[9] << 8));
    return (ver == XRING_VDSP_LUT_BIN_VERSION) &&
           (layout == XRING_LUT_LAYOUT_CUBE_PACKED || layout == XRING_LUT_LAYOUT_TILE_8X8_64) &&
           (dim >= XRING_VDSP_LUT_MIN_DIM && dim <= XRING_VDSP_LUT_MAX_DIM);
}

static int load_lut_buffer(
    const uint8_t *buf,
    size_t len,
    int fmt,
    xring_vdsp_lut3d_t *out_lut,
    xring_vdsp_lut_info_t *out_info,
    const char **out_detected,
    xring_vdsp_lut_diag_t *out_diag)
{
    int rc;

    if (out_diag)
        memset(out_diag, 0, sizeof(*out_diag));

    if (fmt == 0) {
        bool has_xl3d_magic = (len >= 4u && buf[0] == 'X' && buf[1] == 'L' &&
                               buf[2] == '3' && buf[3] == 'D');
        /* No valid XL3D container can be exactly 786,432 B ((786432 - 64) % 3 == 2).
         * Still route truncated XL3D files (valid magic + header prefix) to bin so
         * they fail closed, while raw RGB8 tile8x8 files starting with pixels
         * (88,76,51),(68,...) auto-detect as tile8x8. */
        if (has_xl3d_magic &&
            (len != XRING_VDSP_LUT_TILE8X8_BYTES || looks_like_xl3d_header(buf, len))) {
            fmt = 3;
        } else if (len == XRING_VDSP_LUT_TILE8X8_BYTES &&
                   (!xring_vdsp_is_valid_ascii(buf, len, false) ||
                    (!mem_contains_ascii(buf, len, "LUT_3D_SIZE") &&
                     !mem_contains_ascii(buf, len, "LUT_1D_SIZE")))) {
            fmt = 2;
        } else {
            fmt = 1;
        }
    }

    if (fmt == 1) {
        if (out_detected) *out_detected = "cube";
        rc = xring_vdsp_lut3d_parse_cube(buf, len, out_lut, out_diag);
        if (rc != 0)
            return rc;
        return xring_vdsp_lut3d_validate(out_lut, out_info);
    }
    if (fmt == 2) {
        if (out_detected) *out_detected = "tile8x8";
        rc = xring_vdsp_lut3d_from_tile8x8_rgb8(buf, len, out_lut);
        if (rc != 0)
            return rc;
        rc = xring_vdsp_lut3d_validate(out_lut, out_info);
        if (rc == 0 && out_info) {
            out_info->layout = (uint16_t)XRING_LUT_LAYOUT_TILE_8X8_64;
            out_info->sample_fmt = (uint16_t)XRING_LUT_FMT_RGB8_U8;
        }
        return rc;
    }
    if (fmt == 3) {
        if (out_detected) *out_detected = "bin";
        return xring_vdsp_lut3d_decode_bin(buf, len, out_lut, out_info);
    }
    return -EINVAL;
}

static int parse_interp(const char *s, xring_vdsp_lut_interp_t *out)
{
    if (strcmp(s, "trilinear") == 0) {
        *out = XRING_LUT_INTERP_TRILINEAR;
        return 0;
    }
    if (strcmp(s, "tetrahedral") == 0) {
        *out = XRING_LUT_INTERP_TETRAHEDRAL;
        return 0;
    }
    return -EINVAL;
}

static int parse_arch(const char *s, uint16_t *out)
{
    if (strcmp(s, "any") == 0)     { *out = XRING_VDSP_EM_ANY;     return 0; }
    if (strcmp(s, "xtensa") == 0)  { *out = XRING_VDSP_EM_XTENSA;  return 0; }
    if (strcmp(s, "aarch64") == 0) { *out = XRING_VDSP_EM_AARCH64; return 0; }
    if (strcmp(s, "x86_64") == 0)  { *out = XRING_VDSP_EM_X86_64;  return 0; }
    return -EINVAL;
}

static int cmd_lut_validate(int argc, char **argv)
{
    const char *in_path = NULL;
    int fmt = 0;
    bool json_out = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    xring_vdsp_lut3d_t lut;
    xring_vdsp_lut_info_t info;
    xring_vdsp_lut_diag_t diag;
    const char *detected = "unknown";
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            fmt = parse_lut_format_str(argv[++i]);
            if (fmt < 0) {
                fprintf(stderr, "error: invalid --format\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: lut-validate requires --in <file>\n");
        return 2;
    }

    rc = xring_vdsp_read_file_bounded(in_path, MAX_LUT_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s\n", in_path, xring_vdsp_strerror(rc));
        return 2;
    }

    xring_vdsp_lut3d_init(&lut);
    memset(&info, 0, sizeof(info));
    memset(&diag, 0, sizeof(diag));
    rc = load_lut_buffer(buf, len, fmt, &lut, &info, &detected, &diag);
    free(buf);

    if (rc != 0) {
        if (diag.message[0])
            fprintf(stderr, "error: LUT validation failed (line %u): %s (%s)\n",
                    diag.line_no, diag.message, xring_vdsp_strerror(rc));
        else
            fprintf(stderr, "error: LUT validation failed: %s\n", xring_vdsp_strerror(rc));
        xring_vdsp_lut3d_free(&lut);
        return 1;
    }

    if (json_out) {
        printf("{\"valid\":true,\"format\":\"%s\",\"dim\":%u,\"entries\":%u,"
               "\"layout\":\"%s\",\"sample_fmt\":\"%s\",\"unit_domain\":%s,"
               "\"min_val\":%.6f,\"max_val\":%.6f,\"has_crc32\":%s,\"payload_crc32\":\"0x%08x\","
               "\"title\":",
               detected, info.dim, info.entries, layout_name(info.layout),
               sample_fmt_name(info.sample_fmt), info.unit_domain ? "true" : "false",
               (double)info.min_val, (double)info.max_val,
               info.has_crc32 ? "true" : "false", info.payload_crc32);
        print_json_escaped(lut.title);
        fputs("}\n", stdout);
    } else {
        printf("VALID format=%s dim=%u entries=%u layout=%s fmt=%s range=[%.6f,%.6f]\n",
               detected, info.dim, info.entries, layout_name(info.layout),
               sample_fmt_name(info.sample_fmt), (double)info.min_val, (double)info.max_val);
    }

    xring_vdsp_lut3d_free(&lut);
    return 0;
}

static int cmd_lut_convert(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *gen_preset = NULL;
    int in_fmt = 0;
    int out_fmt = -1;
    uint32_t src_dim = 17u;
    uint32_t target_dim = 0u;
    xring_vdsp_lut_layout_t bin_layout = XRING_LUT_LAYOUT_TILE_8X8_64;
    xring_vdsp_lut_sample_fmt_t sfmt = XRING_LUT_FMT_RGB16_U16;
    xring_vdsp_lut_interp_t interp = XRING_LUT_INTERP_TETRAHEDRAL;
    bool force_overwrite = false;
    bool json_out = false;
    xring_vdsp_lut3d_t lut, work_lut;
    xring_vdsp_lut_info_t src_info;
    const xring_vdsp_lut3d_t *emit_src = NULL;
    xring_vdsp_write_opts_t wopts;
    const char *prot_inputs[1];
    uint8_t *out_buf = NULL;
    size_t out_len = 0u;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--gen-preset") == 0 && i + 1 < argc) {
            gen_preset = argv[++i];
        } else if (strcmp(argv[i], "--in-format") == 0 && i + 1 < argc) {
            in_fmt = parse_lut_format_str(argv[++i]);
            if (in_fmt < 0) { fprintf(stderr, "error: invalid --in-format\n"); return 2; }
        } else if (strcmp(argv[i], "--out-format") == 0 && i + 1 < argc) {
            out_fmt = parse_lut_format_str(argv[++i]);
            if (out_fmt <= 0) { fprintf(stderr, "error: invalid --out-format\n"); return 2; }
        } else if (strcmp(argv[i], "--src-dim") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 2u, 65u, false, &src_dim) != 0) {
                fprintf(stderr, "error: invalid --src-dim\n"); return 2;
            }
        } else if (strcmp(argv[i], "--dim") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 2u, 65u, false, &target_dim) != 0) {
                fprintf(stderr, "error: invalid --dim\n"); return 2;
            }
        } else if (strcmp(argv[i], "--layout") == 0 && i + 1 < argc) {
            const char *ls = argv[++i];
            if (strcmp(ls, "cube") == 0) bin_layout = XRING_LUT_LAYOUT_CUBE_PACKED;
            else if (strcmp(ls, "tile8x8") == 0) bin_layout = XRING_LUT_LAYOUT_TILE_8X8_64;
            else { fprintf(stderr, "error: invalid --layout\n"); return 2; }
        } else if (strcmp(argv[i], "--sample-fmt") == 0 && i + 1 < argc) {
            const char *fs = argv[++i];
            if (strcmp(fs, "u8") == 0) sfmt = XRING_LUT_FMT_RGB8_U8;
            else if (strcmp(fs, "u16") == 0) sfmt = XRING_LUT_FMT_RGB16_U16;
            else if (strcmp(fs, "f32") == 0) sfmt = XRING_LUT_FMT_RGB32_F32;
            else { fprintf(stderr, "error: invalid --sample-fmt\n"); return 2; }
        } else if (strcmp(argv[i], "--interp") == 0 && i + 1 < argc) {
            if (parse_interp(argv[++i], &interp) != 0) {
                fprintf(stderr, "error: invalid --interp\n"); return 2;
            }
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!out_path || out_fmt <= 0 || ((in_path != NULL) == (gen_preset != NULL))) {
        fprintf(stderr, "error: lut-convert requires (--in XOR --gen-preset), --out, and --out-format\n");
        return 2;
    }

    if (out_fmt == 2 && target_dim != 0u && target_dim != XRING_VDSP_LUT_TILE8X8_DIM) {
        fprintf(stderr, "error: --out-format tile8x8 requires --dim 64 (got %u)\n", target_dim);
        return 2;
    }
    if (out_fmt == 3 && bin_layout == XRING_LUT_LAYOUT_TILE_8X8_64 &&
        target_dim != 0u && target_dim != XRING_VDSP_LUT_TILE8X8_DIM) {
        fprintf(stderr, "error: --layout tile8x8 requires --dim 64 (got %u)\n", target_dim);
        return 2;
    }

    xring_vdsp_lut3d_init(&lut);
    xring_vdsp_lut3d_init(&work_lut);
    memset(&src_info, 0, sizeof(src_info));
    src_info.unit_domain = true;

    if (gen_preset) {
        xring_vdsp_lut_preset_t p;
        if (strcmp(gen_preset, "identity") == 0) p = XRING_LUT_PRESET_IDENTITY;
        else if (strcmp(gen_preset, "warm") == 0) p = XRING_LUT_PRESET_WARM_FILMIC;
        else if (strcmp(gen_preset, "cool") == 0) p = XRING_LUT_PRESET_COOL_SLATE;
        else if (strcmp(gen_preset, "mono") == 0) p = XRING_LUT_PRESET_MONO_REC709;
        else { fprintf(stderr, "error: unknown preset '%s'\n", gen_preset); return 2; }
        rc = xring_vdsp_lut3d_generate_preset(p, src_dim, &lut);
        if (rc != 0) {
            fprintf(stderr, "error: preset generation failed: %s\n", xring_vdsp_strerror(rc));
            return 1;
        }
    } else {
        uint8_t *ibuf = NULL;
        size_t ilen = 0u;
        xring_vdsp_lut_diag_t diag;
        memset(&diag, 0, sizeof(diag));
        rc = xring_vdsp_read_file_bounded(in_path, MAX_LUT_FILE_BYTES, &ibuf, &ilen);
        if (rc != 0) {
            fprintf(stderr, "error: read '%s' failed: %s\n", in_path, xring_vdsp_strerror(rc));
            return 2;
        }
        rc = load_lut_buffer(ibuf, ilen, in_fmt, &lut, &src_info, NULL, &diag);
        free(ibuf);
        if (rc != 0) {
            fprintf(stderr, "error: input LUT invalid: %s\n",
                    diag.message[0] ? diag.message : xring_vdsp_strerror(rc));
            return 1;
        }
    }

    if (out_fmt == 2) {
        target_dim = XRING_VDSP_LUT_TILE8X8_DIM;
    } else if (out_fmt == 3 && bin_layout == XRING_LUT_LAYOUT_TILE_8X8_64 && target_dim == 0u) {
        target_dim = XRING_VDSP_LUT_TILE8X8_DIM;
    }

    /* Resample when changing dimension OR baking a non-unit input domain into raw tile8x8
     * so user-selected --interp (trilinear vs tetrahedral) is always honored. */
    if (target_dim != 0u &&
        (target_dim != lut.dim || (out_fmt == 2 && !src_info.unit_domain))) {
        rc = xring_vdsp_lut3d_resample(&lut, target_dim, interp, &work_lut);
        if (rc != 0) {
            fprintf(stderr, "error: resample failed: %s\n", xring_vdsp_strerror(rc));
            xring_vdsp_lut3d_free(&lut);
            return 1;
        }
        emit_src = &work_lut;
    } else {
        emit_src = &lut;
    }

    if (out_fmt == 1) {
        rc = xring_vdsp_lut3d_emit_cube(emit_src, &out_buf, &out_len);
    } else if (out_fmt == 2) {
        out_len = XRING_VDSP_LUT_TILE8X8_BYTES;
        out_buf = (uint8_t *)malloc(out_len);
        if (!out_buf)
            rc = -ENOMEM;
        else
            rc = xring_vdsp_lut3d_to_tile8x8_rgb8(emit_src, out_buf, out_len);
    } else {
        rc = xring_vdsp_lut3d_encode_bin(emit_src, bin_layout, sfmt, &out_buf, &out_len);
    }

    if (rc != 0) {
        fprintf(stderr, "error: encode failed: %s\n", xring_vdsp_strerror(rc));
        free(out_buf);
        xring_vdsp_lut3d_free(&work_lut);
        xring_vdsp_lut3d_free(&lut);
        return 1;
    }

    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;
    if (in_path) {
        prot_inputs[0] = in_path;
        wopts.protected_inputs = prot_inputs;
        wopts.protected_input_count = 1u;
    }

    rc = xring_vdsp_write_file_safe(out_path, out_buf, out_len, &wopts);
    if (rc != 0) {
        fprintf(stderr, "error: write '%s' failed: %s\n", out_path, xring_vdsp_strerror(rc));
        free(out_buf);
        xring_vdsp_lut3d_free(&work_lut);
        xring_vdsp_lut3d_free(&lut);
        return 2;
    }

    {
        uint32_t out_crc = xring_vdsp_crc32(out_buf, out_len);
        if (json_out) {
            printf("{\"ok\":true,\"src_dim\":%u,\"out_dim\":%u,\"out_bytes\":%zu,"
                   "\"out_crc32\":\"0x%08x\"}\n",
                   lut.dim, emit_src->dim, out_len, out_crc);
        } else {
            printf("OK src_dim=%u out_dim=%u bytes=%zu crc32=0x%08x\n",
                   lut.dim, emit_src->dim, out_len, out_crc);
        }
    }

    free(out_buf);
    xring_vdsp_lut3d_free(&work_lut);
    xring_vdsp_lut3d_free(&lut);
    return 0;
}

static int parse_wxh(const char *s, uint32_t *out_w, uint32_t *out_h)
{
    const char *x = strchr(s, 'x');
    char wbuf[32];
    size_t wlen;
    if (!x)
        return -EINVAL;
    wlen = (size_t)(x - s);
    if (wlen == 0u || wlen >= sizeof(wbuf))
        return -EINVAL;
    memcpy(wbuf, s, wlen);
    wbuf[wlen] = '\0';
    if (xring_vdsp_parse_u32_strict(wbuf, 1u, 4096u, false, out_w) != 0)
        return -EINVAL;
    if (xring_vdsp_parse_u32_strict(x + 1, 1u, 4096u, false, out_h) != 0)
        return -EINVAL;
    return 0;
}

static void fill_deterministic_test_frame(uint8_t *rgb, uint32_t w, uint32_t h)
{
    uint32_t y, x;
    for (y = 0u; y < h; ++y) {
        for (x = 0u; x < w; ++x) {
            size_t o = ((size_t)y * (size_t)w + (size_t)x) * 3u;
            uint32_t r = (w > 1u) ? ((x * 255u) / (w - 1u)) : 128u;
            uint32_t g = (h > 1u) ? ((y * 255u) / (h - 1u)) : 128u;
            uint32_t b = ((x * 3u + y * 5u) & 0xFFu);
            rgb[o + 0u] = (uint8_t)r;
            rgb[o + 1u] = (uint8_t)g;
            rgb[o + 2u] = (uint8_t)b;
        }
    }
}

static int cmd_lut_apply(int argc, char **argv)
{
    const char *lut_path = NULL;
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *ref_path = NULL;
    int lut_fmt = 0;
    uint32_t gen_w = 0u, gen_h = 0u;
    xring_vdsp_lut_interp_t interp = XRING_LUT_INTERP_TETRAHEDRAL;
    bool use_fixed = false;
    bool compare_fixed = false;
    bool force_overwrite = false;
    bool json_out = false;
    uint8_t *lbuf = NULL, *in_rgb = NULL, *out_rgb = NULL, *ref_rgb = NULL;
    size_t llen = 0u, in_len = 0u, ref_len = 0u, pixels = 0u;
    xring_vdsp_lut3d_t lut;
    xring_vdsp_lut_metrics_t metrics;
    xring_vdsp_write_opts_t wopts;
    const char *prot_inputs[3];
    size_t prot_cnt = 0u;
    bool has_metrics = false;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--lut") == 0 && i + 1 < argc) {
            lut_path = argv[++i];
        } else if (strcmp(argv[i], "--lut-format") == 0 && i + 1 < argc) {
            lut_fmt = parse_lut_format_str(argv[++i]);
            if (lut_fmt < 0) { fprintf(stderr, "error: invalid --lut-format\n"); return 2; }
        } else if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) {
            ref_path = argv[++i];
        } else if (strcmp(argv[i], "--gen-test-frame") == 0 && i + 1 < argc) {
            if (parse_wxh(argv[++i], &gen_w, &gen_h) != 0) {
                fprintf(stderr, "error: invalid --gen-test-frame (expected WxH)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--interp") == 0 && i + 1 < argc) {
            if (parse_interp(argv[++i], &interp) != 0) {
                fprintf(stderr, "error: invalid --interp\n"); return 2;
            }
        } else if (strcmp(argv[i], "--fixed") == 0) {
            use_fixed = true;
        } else if (strcmp(argv[i], "--compare-fixed") == 0) {
            compare_fixed = true;
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!lut_path || !out_path || ((in_path != NULL) == (gen_w > 0u))) {
        fprintf(stderr, "error: lut-apply requires --lut, --out, and (--in XOR --gen-test-frame)\n");
        return 2;
    }
    if (compare_fixed && ref_path) {
        fprintf(stderr, "error: --compare-fixed and --ref are mutually exclusive\n");
        return 2;
    }

    rc = xring_vdsp_read_file_bounded(lut_path, MAX_LUT_FILE_BYTES, &lbuf, &llen);
    if (rc != 0) {
        fprintf(stderr, "error: read LUT failed: %s\n", xring_vdsp_strerror(rc));
        return 2;
    }

    xring_vdsp_lut3d_init(&lut);
    rc = load_lut_buffer(lbuf, llen, lut_fmt, &lut, NULL, NULL, NULL);
    free(lbuf);
    if (rc != 0) {
        fprintf(stderr, "error: LUT invalid: %s\n", xring_vdsp_strerror(rc));
        return 1;
    }

    if (in_path) {
        rc = xring_vdsp_read_file_bounded(in_path, MAX_FRAME_FILE_BYTES, &in_rgb, &in_len);
        if (rc != 0) {
            fprintf(stderr, "error: read input frame failed: %s\n", xring_vdsp_strerror(rc));
            xring_vdsp_lut3d_free(&lut);
            return 2;
        }
        if ((in_len % 3u) != 0u) {
            fprintf(stderr, "error: input RGB8 length not multiple of 3\n");
            free(in_rgb);
            xring_vdsp_lut3d_free(&lut);
            return 1;
        }
        pixels = in_len / 3u;
    } else {
        pixels = (size_t)gen_w * (size_t)gen_h;
        in_len = pixels * 3u;
        if (in_len > MAX_FRAME_FILE_BYTES) {
            fprintf(stderr, "error: generated test frame exceeds 32 MiB limit\n");
            xring_vdsp_lut3d_free(&lut);
            return 2;
        }
        in_rgb = (uint8_t *)malloc(in_len);
        if (!in_rgb) {
            xring_vdsp_lut3d_free(&lut);
            return 2;
        }
        fill_deterministic_test_frame(in_rgb, gen_w, gen_h);
    }

    out_rgb = (uint8_t *)malloc(in_len);
    if (!out_rgb) {
        free(in_rgb);
        xring_vdsp_lut3d_free(&lut);
        return 2;
    }

    rc = xring_vdsp_lut3d_apply_rgb8(&lut, interp, use_fixed, in_rgb, out_rgb, pixels);
    if (rc != 0) {
        fprintf(stderr, "error: lut apply failed: %s\n", xring_vdsp_strerror(rc));
        free(out_rgb);
        free(in_rgb);
        xring_vdsp_lut3d_free(&lut);
        return 1;
    }

    if (compare_fixed) {
        ref_rgb = (uint8_t *)malloc(in_len);
        if (!ref_rgb) {
            free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut); return 2;
        }
        rc = xring_vdsp_lut3d_apply_rgb8(&lut, interp, !use_fixed, in_rgb, ref_rgb, pixels);
        if (rc != 0) {
            fprintf(stderr, "error: --compare-fixed counterpart apply failed: %s\n",
                    xring_vdsp_strerror(rc));
            free(ref_rgb); free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut);
            return 1;
        }
        rc = xring_vdsp_lut3d_compare_rgb8(
            use_fixed ? ref_rgb : out_rgb,
            use_fixed ? out_rgb : ref_rgb,
            pixels, &metrics);
        free(ref_rgb);
        ref_rgb = NULL;
        if (rc != 0) {
            fprintf(stderr, "error: --compare-fixed metric compare failed: %s\n",
                    xring_vdsp_strerror(rc));
            free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut);
            return 1;
        }
        has_metrics = true;
    } else if (ref_path) {
        rc = xring_vdsp_read_file_bounded(ref_path, MAX_FRAME_FILE_BYTES, &ref_rgb, &ref_len);
        if (rc != 0 || ref_len != in_len) {
            fprintf(stderr, "error: reference frame read/size mismatch\n");
            free(ref_rgb); free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut);
            return 2;
        }
        rc = xring_vdsp_lut3d_compare_rgb8(ref_rgb, out_rgb, pixels, &metrics);
        free(ref_rgb);
        ref_rgb = NULL;
        if (rc != 0) {
            fprintf(stderr, "error: reference metric compare failed: %s\n",
                    xring_vdsp_strerror(rc));
            free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut);
            return 1;
        }
        has_metrics = true;
    }

    prot_inputs[prot_cnt++] = lut_path;
    if (in_path)  prot_inputs[prot_cnt++] = in_path;
    if (ref_path) prot_inputs[prot_cnt++] = ref_path;
    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;
    wopts.protected_inputs = prot_inputs;
    wopts.protected_input_count = prot_cnt;

    rc = xring_vdsp_write_file_safe(out_path, out_rgb, in_len, &wopts);
    if (rc != 0) {
        fprintf(stderr, "error: write output frame failed: %s\n", xring_vdsp_strerror(rc));
        free(out_rgb); free(in_rgb); xring_vdsp_lut3d_free(&lut);
        return 2;
    }

    {
        uint32_t ocrc = xring_vdsp_crc32(out_rgb, in_len);
        if (json_out) {
            printf("{\"ok\":true,\"pixels\":%zu,\"interp\":\"%s\",\"engine\":\"%s\","
                   "\"out_crc32\":\"0x%08x\"",
                   pixels,
                   interp == XRING_LUT_INTERP_TETRAHEDRAL ? "tetrahedral" : "trilinear",
                   use_fixed ? "fixed_q16" : "float_f64",
                   ocrc);
            if (has_metrics) {
                printf(",\"max_abs_err\":%u,\"mae\":%.6f,\"rmse\":%.6f,"
                       "\"psnr_db\":%.3f,\"exact_match\":%s",
                       metrics.max_abs_err, metrics.mae, metrics.rmse,
                       metrics.psnr_db, metrics.exact_match ? "true" : "false");
            }
            fputs("}\n", stdout);
        } else {
            printf("OK pixels=%zu engine=%s crc32=0x%08x",
                   pixels, use_fixed ? "fixed_q16" : "float_f64", ocrc);
            if (has_metrics) {
                printf(" max_abs_err=%u psnr_db=%.3f", metrics.max_abs_err, metrics.psnr_db);
            }
            putchar('\n');
        }
    }

    free(out_rgb);
    free(in_rgb);
    xring_vdsp_lut3d_free(&lut);
    return 0;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t slen = strlen(hex);
    size_t i;
    if ((slen & 1u) != 0u || (slen / 2u) > cap)
        return -EINVAL;
    for (i = 0u; i < slen / 2u; ++i) {
        unsigned v = 0u;
        int k;
        for (k = 0; k < 2; ++k) {
            char c = hex[i * 2u + (size_t)k];
            unsigned nib;
            if (c >= '0' && c <= '9') nib = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') nib = 10u + (unsigned)(c - 'a');
            else if (c >= 'A' && c <= 'F') nib = 10u + (unsigned)(c - 'A');
            else return -EINVAL;
            v = (v << 4) | nib;
        }
        out[i] = (uint8_t)v;
    }
    *out_len = slen / 2u;
    return 0;
}

static int cmd_rpmsg_inspect(int argc, char **argv)
{
    const char *in_path = NULL;
    int fmt = 0; /* 0=auto, 1=wire16, 2=frame */
    bool json_out = false;
    uint8_t *buf = NULL;
    size_t len = 0u, plen = 0u;
    uint8_t payload[XRING_RPMSG_MAX_PAYLOAD_BYTES];
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *fs = argv[++i];
            if (strcmp(fs, "auto") == 0) fmt = 0;
            else if (strcmp(fs, "wire16") == 0) fmt = 1;
            else if (strcmp(fs, "frame") == 0) fmt = 2;
            else { fprintf(stderr, "error: invalid --format\n"); return 2; }
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: rpmsg-inspect requires --in <file>\n");
        return 2;
    }

    rc = xring_vdsp_read_file_bounded(in_path, MAX_RPMSG_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s\n", in_path, xring_vdsp_strerror(rc));
        return 2;
    }

    if (fmt == 0) {
        fmt = (len >= 4u && buf[0] == 'X' && buf[1] == 'R' && buf[2] == 'P' && buf[3] == 'M') ? 2 : 1;
    }

    if (fmt == 2) {
        xring_rpmsg_frame_hdr_t fhdr;
        xring_rpmsg_npu_hdr_t nhdr;
        rc = xring_rpmsg_decode_frame(buf, len, NULL, &fhdr, &nhdr, payload, sizeof(payload), &plen);
        free(buf);
        if (rc != 0) {
            fprintf(stderr, "error: RPMSG XRPM frame invalid: %s\n", xring_vdsp_strerror(rc));
            return 1;
        }
        if (json_out) {
            printf("{\"valid\":true,\"format\":\"frame\",\"version\":%u,\"channel_id\":%u,"
                   "\"flags\":\"0x%x\",\"seq_no\":%llu,\"frame_crc32\":\"0x%08x\","
                   "\"process_id\":%u,\"thread_id\":%u,\"cmd\":%u,\"msg_id\":%u,"
                   "\"payload_len\":%zu}\n",
                   fhdr.version, fhdr.channel_id, fhdr.flags,
                   (unsigned long long)fhdr.seq_no, fhdr.frame_crc32,
                   nhdr.process_id, nhdr.thread_id, nhdr.cmd, nhdr.msg_id, plen);
        } else {
            printf("VALID format=frame ch=%u seq=%llu pid=%u tid=%u cmd=%u msg_id=%u payload=%zu crc32=0x%08x\n",
                   fhdr.channel_id, (unsigned long long)fhdr.seq_no,
                   nhdr.process_id, nhdr.thread_id, nhdr.cmd, nhdr.msg_id, plen, fhdr.frame_crc32);
        }
    } else {
        xring_rpmsg_npu_hdr_t nhdr;
        rc = xring_rpmsg_decode_wire16(buf, len, &nhdr, payload, sizeof(payload), &plen);
        free(buf);
        if (rc != 0) {
            fprintf(stderr, "error: RPMSG wire16 invalid: %s\n", xring_vdsp_strerror(rc));
            return 1;
        }
        if (json_out) {
            printf("{\"valid\":true,\"format\":\"wire16\",\"process_id\":%u,"
                   "\"thread_id\":%u,\"cmd\":%u,\"msg_id\":%u,\"payload_len\":%zu}\n",
                   nhdr.process_id, nhdr.thread_id, nhdr.cmd, nhdr.msg_id, plen);
        } else {
            printf("VALID format=wire16 pid=%u tid=%u cmd=%u msg_id=%u payload=%zu\n",
                   nhdr.process_id, nhdr.thread_id, nhdr.cmd, nhdr.msg_id, plen);
        }
    }
    return 0;
}

static int cmd_rpmsg_encode(int argc, char **argv)
{
    const char *out_path = NULL;
    bool is_frame = true;
    uint32_t channel = 0u, pid = 0u, tid = 0u, cmd_id = 0u, msg_id = 0u;
    uint64_t seq = 1u;
    uint32_t dir_flag = XRING_RPMSG_FLAG_REQUEST;
    uint8_t payload[XRING_RPMSG_MAX_PAYLOAD_BYTES];
    size_t plen = 0u;
    bool has_pid = false, has_tid = false, has_cmd = false, has_mid = false;
    bool force_overwrite = false;
    bool json_out = false;
    uint8_t out_buf[XRING_RPMSG_FRAME_MAX_BYTES];
    size_t out_len = 0u;
    xring_rpmsg_npu_hdr_t nhdr;
    xring_vdsp_write_opts_t wopts;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *fs = argv[++i];
            if (strcmp(fs, "frame") == 0) is_frame = true;
            else if (strcmp(fs, "wire16") == 0) is_frame = false;
            else { fprintf(stderr, "error: invalid --format\n"); return 2; }
        } else if (strcmp(argv[i], "--channel") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, 15u, false, &channel) != 0) {
                fprintf(stderr, "error: invalid --channel (expected 0..15)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--seq") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u64_strict(argv[++i], 1u, UINT64_MAX, false, &seq) != 0) {
                fprintf(stderr, "error: invalid --seq (expected >= 1)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            const char *ds = argv[++i];
            if (strcmp(ds, "req") == 0) dir_flag = XRING_RPMSG_FLAG_REQUEST;
            else if (strcmp(ds, "resp") == 0) dir_flag = XRING_RPMSG_FLAG_RESPONSE;
            else { fprintf(stderr, "error: invalid --dir (expected req|resp)\n"); return 2; }
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &pid) != 0) {
                fprintf(stderr, "error: invalid --pid\n"); return 2;
            }
            has_pid = true;
        } else if (strcmp(argv[i], "--tid") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &tid) != 0) {
                fprintf(stderr, "error: invalid --tid\n"); return 2;
            }
            has_tid = true;
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &cmd_id) != 0) {
                fprintf(stderr, "error: invalid --cmd\n"); return 2;
            }
            has_cmd = true;
        } else if (strcmp(argv[i], "--msg-id") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &msg_id) != 0) {
                fprintf(stderr, "error: invalid --msg-id\n"); return 2;
            }
            has_mid = true;
        } else if (strcmp(argv[i], "--payload-hex") == 0 && i + 1 < argc) {
            if (parse_hex_bytes(argv[++i], payload, sizeof(payload), &plen) != 0) {
                fprintf(stderr, "error: invalid --payload-hex\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!out_path || !has_pid || !has_tid || !has_cmd || !has_mid) {
        fprintf(stderr, "error: rpmsg-encode requires --out --pid --tid --cmd --msg-id\n");
        return 2;
    }

    nhdr.process_id = pid;
    nhdr.thread_id = tid;
    nhdr.cmd = cmd_id;
    nhdr.msg_id = msg_id;

    if (is_frame) {
        rc = xring_rpmsg_encode_frame(
            (uint16_t)channel, dir_flag | XRING_RPMSG_FLAG_CRC32_REQUIRED,
            seq, &nhdr, payload, plen, out_buf, sizeof(out_buf), &out_len);
    } else {
        rc = xring_rpmsg_encode_wire16(&nhdr, payload, plen, out_buf, sizeof(out_buf), &out_len);
    }
    if (rc != 0) {
        fprintf(stderr, "error: rpmsg encode failed: %s\n", xring_vdsp_strerror(rc));
        return 1;
    }

    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;

    rc = xring_vdsp_write_file_safe(out_path, out_buf, out_len, &wopts);
    if (rc != 0) {
        fprintf(stderr, "error: write failed: %s\n", xring_vdsp_strerror(rc));
        return 2;
    }

    if (json_out) {
        printf("{\"ok\":true,\"format\":\"%s\",\"bytes\":%zu,\"crc32\":\"0x%08x\"}\n",
               is_frame ? "frame" : "wire16", out_len, xring_vdsp_crc32(out_buf, out_len));
    } else {
        printf("OK format=%s bytes=%zu\n", is_frame ? "frame" : "wire16", out_len);
    }
    return 0;
}

static int cmd_plugin_check(int argc, char **argv)
{
    const char *in_path = NULL;
    int fmt = 0; /* 0=auto, 1=elf, 2=pkg */
    xring_vdsp_elf_policy_t pol;
    bool json_out = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    int i, rc;

    memset(&pol, 0, sizeof(pol));
    pol.expected_machine = XRING_VDSP_EM_ANY;
    pol.max_mem_pool_bytes = XRING_VDSP_DEFAULT_POOL_MAX;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *fs = argv[++i];
            if (strcmp(fs, "auto") == 0) fmt = 0;
            else if (strcmp(fs, "elf") == 0) fmt = 1;
            else if (strcmp(fs, "pkg") == 0) fmt = 2;
            else { fprintf(stderr, "error: invalid --format (expected auto|elf|pkg)\n"); return 2; }
        } else if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            if (parse_arch(argv[++i], &pol.expected_machine) != 0) {
                fprintf(stderr, "error: invalid --arch\n"); return 2;
            }
        } else if (strcmp(argv[i], "--max-pool-kb") == 0 && i + 1 < argc) {
            uint32_t kb = 0u;
            if (xring_vdsp_parse_u32_strict(argv[++i], 1u, 65536u, false, &kb) != 0) {
                fprintf(stderr, "error: invalid --max-pool-kb (expected 1..65536)\n"); return 2;
            }
            pol.max_mem_pool_bytes = kb * 1024u;
        } else if (strcmp(argv[i], "--allow-xtensa-legacy-wx") == 0) {
            pol.audit_flags |= XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX;
        } else if (strcmp(argv[i], "--xtensa-xtlib-compat") == 0) {
            pol.audit_flags |= XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path) {
        fprintf(stderr, "error: plugin-check requires --in <file>\n");
        return 2;
    }
    if ((pol.audit_flags & (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX |
                            XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) ==
        (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) {
        fprintf(stderr, "error: --allow-xtensa-legacy-wx and --xtensa-xtlib-compat are mutually exclusive\n");
        return 2;
    }

    rc = xring_vdsp_read_file_bounded(in_path, MAX_PLUGIN_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s\n", in_path, xring_vdsp_strerror(rc));
        return 2;
    }

    if (fmt == 0) {
        fmt = (len >= 4u && buf[0] == 'X' && buf[1] == 'V' && buf[2] == 'D' && buf[3] == 'P') ? 2 : 1;
    }

    if (fmt == 2) {
        xring_vdsp_pkg_report_t prep;
        rc = xring_vdsp_pkg_validate(buf, len, &pol, &prep);
        free(buf);
        if (rc != 0) {
            fprintf(stderr, "error: XVDP plugin check failed: %s (%s)\n",
                    prep.elf.error_detail[0] ? prep.elf.error_detail : "manifest/crc error",
                    xring_vdsp_strerror(rc));
            return 1;
        }
        if (json_out) {
            printf("{\"valid\":true,\"format\":\"pkg\",\"name\":");
            print_json_escaped(prep.hdr.name);
            printf(",\"op_id\":\"0x%08x\",\"arch\":\"%s\",\"elf_class\":%u,"
                   "\"load_segs\":%u,\"total_memsz\":%llu,\"wx_segs\":%u,"
                   "\"sram_xtlib_compat\":%s,\"mmio_clean\":%s,\"iova_clean\":%s,"
                   "\"header_crc_ok\":true,\"elf_crc_ok\":true,\"elf_crc32\":\"0x%08x\"}\n",
                   prep.hdr.op_id, machine_name(prep.hdr.target_arch),
                   prep.elf.elf_class, prep.elf.load_seg_count,
                   (unsigned long long)prep.elf.total_memsz, prep.elf.wx_segment_count,
                   prep.elf.sram_xtlib_compat ? "true" : "false",
                   prep.elf.mmio_clean ? "true" : "false",
                   prep.elf.iova_clean ? "true" : "false",
                   prep.hdr.elf_crc32);
        } else {
            printf("VALID pkg name=%s op_id=0x%08x arch=%s mem=%llu wx=%u\n",
                   prep.hdr.name, prep.hdr.op_id, machine_name(prep.hdr.target_arch),
                   (unsigned long long)prep.elf.total_memsz, prep.elf.wx_segment_count);
        }
    } else {
        xring_vdsp_elf_report_t erep;
        rc = xring_vdsp_elf_validate(buf, len, &pol, &erep);
        free(buf);
        if (rc != 0) {
            fprintf(stderr, "error: ELF plugin check failed: %s (%s)\n",
                    erep.error_detail[0] ? erep.error_detail : "invalid ELF",
                    xring_vdsp_strerror(rc));
            return 1;
        }
        if (json_out) {
            printf("{\"valid\":true,\"format\":\"elf\",\"elf_class\":%u,\"elf_type\":%u,"
                   "\"arch\":\"%s\",\"machine\":%u,\"elf_flags\":\"0x%x\","
                   "\"entry\":\"0x%llx\",\"load_segs\":%u,\"total_filesz\":%llu,"
                   "\"total_memsz\":%llu,\"wx_segs\":%u,\"sram_xtlib_compat\":%s,"
                   "\"mmio_clean\":%s,\"iova_clean\":%s}\n",
                   erep.elf_class, erep.elf_type, machine_name(erep.machine),
                   erep.machine, erep.elf_flags, (unsigned long long)erep.entry,
                   erep.load_seg_count, (unsigned long long)erep.total_filesz,
                   (unsigned long long)erep.total_memsz, erep.wx_segment_count,
                   erep.sram_xtlib_compat ? "true" : "false",
                   erep.mmio_clean ? "true" : "false", erep.iova_clean ? "true" : "false");
        } else {
            printf("VALID elf class=%u arch=%s loads=%u mem=%llu wx=%u\n",
                   erep.elf_class, machine_name(erep.machine),
                   erep.load_seg_count, (unsigned long long)erep.total_memsz,
                   erep.wx_segment_count);
        }
    }
    return 0;
}

static int cmd_plugin_pack(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *name = NULL;
    uint32_t op_id = 0u;
    bool has_op = false;
    uint16_t arch = XRING_VDSP_EM_ANY;
    uint32_t scratch_kb = 256u;
    uint32_t pool_kb = 4096u;
    uint16_t flags = XRING_VDSP_PKG_FLAG_STRICT_WX;
    bool xtensa_xtlib_compat = false;
    bool force_overwrite = false;
    bool json_out = false;
    uint8_t *elf_buf = NULL, *pkg_buf = NULL;
    size_t elf_len = 0u, pkg_len = 0u;
    xring_vdsp_elf_report_t erep;
    xring_vdsp_pkg_spec_t spec;
    xring_vdsp_write_opts_t wopts;
    const char *prot_inputs[1];
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            name = argv[++i];
        } else if (strcmp(argv[i], "--op-id") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &op_id) != 0) {
                fprintf(stderr, "error: invalid --op-id\n"); return 2;
            }
            has_op = true;
        } else if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            if (parse_arch(argv[++i], &arch) != 0) {
                fprintf(stderr, "error: invalid --arch\n"); return 2;
            }
        } else if (strcmp(argv[i], "--max-scratch-kb") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 0u, 16384u, false, &scratch_kb) != 0) {
                fprintf(stderr, "error: invalid --max-scratch-kb (expected 0..16384)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--max-pool-kb") == 0 && i + 1 < argc) {
            if (xring_vdsp_parse_u32_strict(argv[++i], 1u, 65536u, false, &pool_kb) != 0) {
                fprintf(stderr, "error: invalid --max-pool-kb (expected 1..65536)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--cap-lut3d") == 0) {
            flags |= XRING_VDSP_PKG_FLAG_CAP_LUT3D;
        } else if (strcmp(argv[i], "--cap-denoise") == 0) {
            flags |= XRING_VDSP_PKG_FLAG_CAP_DENOISE;
        } else if (strcmp(argv[i], "--xtensa-xtlib-compat") == 0) {
            xtensa_xtlib_compat = true;
        } else if (strcmp(argv[i], "--force") == 0) {
            if (force_overwrite) { fprintf(stderr, "error: duplicate --force\n"); return 2; }
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path || !name || !has_op) {
        fprintf(stderr, "error: plugin-pack requires --in --out --op-id --name\n");
        return 2;
    }
    if (strlen(name) >= XRING_VDSP_PKG_NAME_MAX) {
        fprintf(stderr, "error: --name must be < %u chars\n", XRING_VDSP_PKG_NAME_MAX);
        return 2;
    }

    rc = xring_vdsp_read_file_bounded(in_path, MAX_PLUGIN_FILE_BYTES, &elf_buf, &elf_len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s\n", in_path, xring_vdsp_strerror(rc));
        return 2;
    }

    if (xtensa_xtlib_compat) {
        flags &= (uint16_t)~XRING_VDSP_PKG_FLAG_STRICT_WX;
        flags |= XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT;
    }

    if (arch == XRING_VDSP_EM_ANY) {
        xring_vdsp_elf_policy_t pre_pol;
        memset(&pre_pol, 0, sizeof(pre_pol));
        pre_pol.expected_machine = XRING_VDSP_EM_ANY;
        pre_pol.max_mem_pool_bytes = pool_kb * 1024u;
        pre_pol.audit_flags = xtensa_xtlib_compat
            ? XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB
            : XRING_VDSP_ELF_AUDIT_STRICT;
        rc = xring_vdsp_elf_validate(elf_buf, elf_len, &pre_pol, &erep);
        if (rc != 0) {
            fprintf(stderr, "error: ELF pre-check failed: %s\n", erep.error_detail);
            free(elf_buf);
            return 1;
        }
        arch = erep.machine;
    }

    memset(&spec, 0, sizeof(spec));
    spec.op_id = op_id;
    spec.target_arch = arch;
    spec.flags = flags;
    spec.max_scratch_bytes = scratch_kb * 1024u;
    spec.max_dma_pool_bytes = pool_kb * 1024u;
    spec.max_inline_in_bytes = XRING_VDSP_INLINE_INDATA_MAX;
    spec.max_inline_out_bytes = XRING_VDSP_INLINE_OUTDATA_MAX;
    spec.max_buffers = XRING_VDSP_INLINE_BUF_MAX;
    memcpy(spec.name, name, strlen(name) + 1u);

    rc = xring_vdsp_pkg_pack(&spec, elf_buf, elf_len, &pkg_buf, &pkg_len);
    free(elf_buf);
    if (rc != 0) {
        fprintf(stderr, "error: plugin-pack failed: %s\n", xring_vdsp_strerror(rc));
        return 1;
    }

    prot_inputs[0] = in_path;
    memset(&wopts, 0, sizeof(wopts));
    wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;
    wopts.protected_inputs = prot_inputs;
    wopts.protected_input_count = 1u;

    rc = xring_vdsp_write_file_safe(out_path, pkg_buf, pkg_len, &wopts);
    if (rc != 0) {
        fprintf(stderr, "error: write '%s' failed: %s\n", out_path, xring_vdsp_strerror(rc));
        free(pkg_buf);
        return 2;
    }

    if (json_out) {
        printf("{\"ok\":true,\"op_id\":\"0x%08x\",\"arch\":\"%s\",\"pkg_bytes\":%zu,"
               "\"pkg_crc32\":\"0x%08x\"}\n",
               op_id, machine_name(arch), pkg_len, xring_vdsp_crc32(pkg_buf, pkg_len));
    } else {
        printf("OK packed op_id=0x%08x arch=%s bytes=%zu\n", op_id, machine_name(arch), pkg_len);
    }
    free(pkg_buf);
    return 0;
}

static void print_probe_dev_json(const char *dev_path, const xring_vdsp_probe_report_t *rep)
{
    int pos_errno = (rep->error_code < 0) ? -rep->error_code : rep->error_code;

    printf("{\"ok\":%s,\"probed\":%s,\"dev\":",
           rep->probed_ok ? "true" : "false",
           rep->probed_ok ? "true" : "false");
    print_json_escaped(dev_path);
    printf(",\"mock\":%s,\"errno\":%d,\"neg_errno\":%d,\"error\":",
           rep->used_mock ? "true" : "false",
           pos_errno, rep->error_code);
    print_json_escaped(xring_vdsp_strerror(rep->error_code));
    printf(",\"stage\":");
    print_json_escaped(rep->stage);
    printf(",\"node\":{\"exists\":%s,\"is_chr\":%s,\"is_symlink\":%s,"
           "\"major\":%u,\"minor\":%u,\"mode\":\"%04o\",\"uid\":%u,\"gid\":%u},"
           "\"device_opened\":%s,"
           "\"ioctls\":{\"unmap_noop_cmd\":\"0x%08x\",\"unmap_noop_attempted\":%s,"
           "\"unmap_noop_ok\":%s,\"unmap_noop_rc\":",
           rep->node.exists ? "true" : "false",
           rep->node.is_chr ? "true" : "false",
           rep->node.is_symlink ? "true" : "false",
           rep->node.major, rep->node.minor, rep->node.mode,
           rep->node.uid, rep->node.gid,
           rep->device_opened ? "true" : "false",
           XRING_VDSP_IOC_UNMAP,
           rep->unmap_noop_attempted ? "true" : "false",
           rep->unmap_noop_ok ? "true" : "false");
    if (rep->unmap_noop_attempted)
        printf("%d", rep->unmap_noop_rc);
    else
        fputs("null", stdout);
    printf(",\"cancel_bounds_cmd\":\"0x%08x\",\"cancel_bounds_attempted\":%s,"
           "\"cancel_bounds_ok\":%s,\"cancel_bounds_rc\":",
           XRING_VDSP_IOC_CANCEL,
           rep->cancel_bounds_attempted ? "true" : "false",
           rep->cancel_bounds_ok ? "true" : "false");
    if (rep->cancel_bounds_attempted)
        printf("%d", rep->cancel_bounds_rc);
    else
        fputs("null", stdout);
    printf("},"
           "\"queue_state\":{\"detected_queues\":%u,\"max_priority\":%u,"
           "\"exception_active\":%s,\"eintr_retries\":%u},"
           "\"limits\":{\"cmd_max_num\":%u,\"inline_indata_max\":%u,"
           "\"inline_outdata_max\":%u,\"inline_buf_max\":%u,\"open_op_id_min\":\"0x%08x\"}",
           rep->detected_queues,
           rep->max_priority,
           rep->exception_active ? "true" : "false",
           rep->eintr_retries,
           rep->cmd_max_num,
           rep->inline_indata_max,
           rep->inline_outdata_max,
           rep->inline_buf_max,
           rep->open_op_id_min);
    if (rep->mdr_checked) {
        printf(",\"mdr\":{\"checked\":true,\"present\":%s,\"query_cmd\":\"0x%08x\","
               "\"rc\":%d,\"status\":\"%s\",\"status_code\":%u}",
               rep->mdr_present ? "true" : "false",
               XRING_VDSP_MDR_IOC_QUERY_STATUS,
               rep->mdr_rc,
               xring_vdsp_mdr_status_name(rep->mdr_status),
               rep->mdr_status);
    }
    fputs("}\n", stdout);
}

static int cmd_probe_dev(int argc, char **argv)
{
    const char *dev_path = NULL;
    const char *mdr_path = NULL;
    bool use_mock = false;
    bool json_out = false;
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    xring_vdsp_probe_opts_t popts;
    xring_vdsp_probe_report_t rep;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --dev\n");
                return 2;
            }
            dev_path = argv[++i];
            if (dev_path[0] == '\0') {
                fprintf(stderr, "error: --dev path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--mdr-dev") == 0) {
            if (mdr_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --mdr-dev\n");
                return 2;
            }
            mdr_path = argv[++i];
            if (mdr_path[0] == '\0') {
                fprintf(stderr, "error: --mdr-dev path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--mock") == 0 && !use_mock) {
            use_mock = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json_out) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!dev_path)
        dev_path = XRING_VDSP_XVP_QUEUE_DEV_PATH;

    memset(&popts, 0, sizeof(popts));
    popts.mdr_path = mdr_path;

    if (use_mock) {
        rc = xring_vdsp_mock_dev_init(&mock);
        if (rc != 0) {
            fprintf(stderr, "error: mock device init failed (%d: %s)\n",
                    rc, xring_vdsp_strerror(rc));
            return 1;
        }
        if (mdr_path && strcmp(mdr_path, dev_path) != 0)
            mock.mdr_path = mdr_path;
        mock.readonly_probe_only = true;
        xring_vdsp_mock_dev_ops(&mock, &mops);
        popts.ops = &mops;
    }

    memset(&rep, 0, sizeof(rep));
    rc = xring_vdsp_probe_xvp_queue(dev_path, &popts, &rep);

    if (use_mock) {
        bool clean = (mock.open_queue_fds == 0 && mock.open_mdr_fds == 0 &&
                      mock.forbidden_mutating_calls == 0u);
        xring_vdsp_mock_dev_destroy(&mock);
        if (!clean && rc == 0) {
            rc = -EIO;
            rep.probed_ok = false;
            rep.error_code = rc;
            memcpy(rep.stage, "mock_audit", sizeof("mock_audit"));
        }
    }

    if (json_out) {
        print_probe_dev_json(dev_path, &rep);
    } else if (rc == 0) {
        printf("OK dev=%s mock=%d chr=%u:%u mode=%04o queues=%u max_prio=%u "
               "unmap_noop_rc=%d cancel_bounds_rc=%d",
               dev_path, rep.used_mock ? 1 : 0,
               rep.node.major, rep.node.minor, rep.node.mode,
               rep.detected_queues, rep.max_priority,
               rep.unmap_noop_rc, rep.cancel_bounds_rc);
        if (rep.mdr_checked) {
            printf(" mdr_present=%d mdr_status=%s",
                   rep.mdr_present ? 1 : 0,
                   xring_vdsp_mdr_status_name(rep.mdr_status));
        }
        putchar('\n');
    }

    if (rc != 0) {
        fprintf(stderr, "error: probe-dev '%s' failed at %s (%d: %s)\n",
                dev_path, rep.stage[0] ? rep.stage : "probe",
                rc, xring_vdsp_strerror(rc));
        return 1;
    }
    return 0;
}

static void format_nsid_hex(const uint8_t nsid[XRING_VDSP_XRP_NSID_SIZE], char out[33])
{
    static const char k_hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0u; i < XRING_VDSP_XRP_NSID_SIZE; ++i) {
        out[i * 2u] = k_hex[(nsid[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = k_hex[nsid[i] & 0xFu];
    }
    out[32] = '\0';
}

static void format_bytes_hex(const uint8_t *buf, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0u; i < len; ++i) {
        out[i * 2u] = k_hex[(buf[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = k_hex[buf[i] & 0xFu];
    }
    out[len * 2u] = '\0';
}

static void print_submit_xrp_json(
    const char *dev_path,
    const char *heap_path,
    const uint8_t nsid[XRING_VDSP_XRP_NSID_SIZE],
    const xring_vdsp_submit_report_t *rep)
{
    int pos_errno = (rep->error_code < 0) ? -rep->error_code : rep->error_code;
    char nsid_hex[33];
    char inline_hex[XRING_VDSP_XVP_INLINE_OUTDATA_SZ * 2u + 1u];
    uint32_t inline_sz = rep->inline_out_size;

    if (inline_sz > XRING_VDSP_XVP_INLINE_OUTDATA_SZ)
        inline_sz = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
    format_nsid_hex(nsid, nsid_hex);
    format_bytes_hex(rep->inline_out, (size_t)inline_sz, inline_hex);
    printf("{\"ok\":%s,\"submitted\":%s,\"dev\":",
           rep->submitted_ok ? "true" : "false",
           rep->submitted_ok ? "true" : "false");
    print_json_escaped(dev_path);
    printf(",\"heap\":");
    print_json_escaped(heap_path);
    printf(",\"mock\":%s,\"errno\":%d,\"neg_errno\":%d,\"error\":",
           rep->used_mock ? "true" : "false",
           pos_errno, rep->error_code);
    print_json_escaped(xring_vdsp_strerror(rep->error_code));
    printf(",\"stage\":");
    print_json_escaped(rep->stage[0] ? rep->stage : "submit");
    printf(",\"node\":{\"exists\":%s,\"is_chr\":%s,\"is_symlink\":%s,"
           "\"major\":%u,\"minor\":%u,\"mode\":\"%04o\",\"uid\":%u,\"gid\":%u},"
           "\"nsid\":\"%s\",\"priority\":%u,\"op_id\":\"0x%08x\","
           "\"cmd_type\":%u,\"timeout_ms\":%u,\"msg_id\":%u,"
           "\"total_cycle\":%u,\"cmd_status\":%u,"
           "\"inline_out_size\":%u,\"inline_out_hex\":\"%s\","
           "\"dmabuf\":{\"in_bytes\":%zu,\"in_aligned_size\":%u,"
           "\"in_iova\":\"0x%08x\",\"in_crc32\":\"0x%08x\","
           "\"out_bytes\":%zu,\"out_aligned_size\":%u,"
           "\"out_iova\":\"0x%08x\",\"out_crc32\":\"0x%08x\","
           "\"map_count\":%u,\"unmap_count\":%u,\"sync_count\":%u,\"prefetch_guard_bytes\":%u},"
           "\"lifecycle\":{\"enqueued\":%s,\"wait_completed\":%s,"
           "\"timed_out\":%s,\"cancel_attempted\":%s,\"cancel_rc\":",
           rep->node.exists ? "true" : "false",
           rep->node.is_chr ? "true" : "false",
           rep->node.is_symlink ? "true" : "false",
           rep->node.major, rep->node.minor, rep->node.mode,
           rep->node.uid, rep->node.gid,
           nsid_hex, rep->priority, rep->op_id,
           rep->cmd_type, rep->timeout_ms, rep->msg_id,
           rep->total_cycle, rep->cmd_status,
           inline_sz, inline_hex,
           rep->in_bytes, rep->in_aligned_size,
           rep->in_iova, rep->in_crc32,
           rep->out_bytes, rep->out_aligned_size,
           rep->out_iova, rep->out_crc32,
           rep->map_count, rep->unmap_count, rep->sync_count,
           rep->prefetch_guard_bytes ? rep->prefetch_guard_bytes : XRING_VDSP_PREFETCH_GUARD_BYTES,
           rep->enqueued ? "true" : "false",
           rep->wait_completed ? "true" : "false",
           rep->timed_out ? "true" : "false",
           rep->cancel_attempted ? "true" : "false");
    if (rep->cancel_attempted)
        printf("%d", rep->cancel_rc);
    else
        fputs("null", stdout);
    printf(",\"cancel_status\":%u,\"cancel_busy\":%s,\"drain_completed\":%s,"
           "\"unmap_deferred_to_release\":%s,\"deferred_release_pending\":%s,"
           "\"deferred_pending_count\":%u,\"cleanup_error_code\":%d,\"cleanup_stage\":",
           rep->cancel_status,
           rep->cancel_busy ? "true" : "false",
           rep->drain_completed ? "true" : "false",
           rep->unmap_deferred_to_release ? "true" : "false",
           rep->deferred_release_pending ? "true" : "false",
           rep->deferred_pending_count,
           rep->cleanup_error_code);
    print_json_escaped(rep->cleanup_stage[0] ? rep->cleanup_stage : "none");
    printf(",\"exception_active\":%s,\"eintr_retries\":%u},"
           "\"ioctls\":{\"heap_alloc_cmd\":\"0x%08x\",\"dmabuf_sync_cmd\":\"0x%08x\","
           "\"map_cmd\":\"0x%08x\",\"unmap_cmd\":\"0x%08x\","
           "\"enqueue_cmd\":\"0x%08x\",\"wait_cmd\":\"0x%08x\",\"cancel_cmd\":\"0x%08x\"}}\n",
           rep->exception_active ? "true" : "false",
           rep->eintr_retries,
           XRING_VDSP_DMA_HEAP_IOC_ALLOC,
           XRING_VDSP_DMA_BUF_IOC_SYNC,
           XRING_VDSP_IOC_MAP,
           XRING_VDSP_IOC_UNMAP,
           XRING_VDSP_IOC_ENQUEUE,
           XRING_VDSP_IOC_WAIT,
           XRING_VDSP_IOC_CANCEL);
}

static int cmd_submit_xrp(int argc, char **argv)
{
    const char *dev_path = NULL;
    const char *heap_path = NULL;
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *nsid_str = NULL;
    uint8_t nsid[XRING_VDSP_XRP_NSID_SIZE];
    uint32_t priority = 0u;
    uint32_t op_id = XRING_VDSP_OP_OPEN_DIAG_LOOPBACK;
    uint32_t cmd_type = 0u;
    uint32_t timeout_ms = XRING_VDSP_XRP_DEFAULT_TIMEOUT_MS;
    uint32_t out_size_opt = 0u;
    bool has_priority = false, has_op_id = false, has_cmd_type = false;
    bool has_timeout = false, has_out_size = false;
    bool force_overwrite = false;
    bool allow_open_diag_backend = false;
    bool use_mock = false, mock_timeout = false, mock_cancel_busy = false;
    bool mock_strict_sram = false, json_out = false;
    uint8_t *in_buf = NULL;
    uint8_t *out_buf = NULL;
    size_t in_len = 0u, out_cap = 0u;
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    xring_vdsp_submit_req_t sreq;
    xring_vdsp_submit_report_t srep;
    xring_vdsp_write_opts_t wopts;
    const char *prot_inputs[1];
    int i, rc;

    memset(nsid, 0, sizeof(nsid));
    memset(&sreq, 0, sizeof(sreq));
    memset(&srep, 0, sizeof(srep));

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --dev\n");
                return 2;
            }
            dev_path = argv[++i];
            if (dev_path[0] == '\0') {
                fprintf(stderr, "error: --dev path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --heap\n");
                return 2;
            }
            heap_path = argv[++i];
            if (heap_path[0] == '\0') {
                fprintf(stderr, "error: --heap path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--nsid") == 0) {
            if (nsid_str || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --nsid\n");
                return 2;
            }
            nsid_str = argv[++i];
            if (xring_vdsp_parse_nsid_hex(nsid_str, nsid) != 0) {
                fprintf(stderr, "error: invalid --nsid (expected 16-byte / 32-hex-digit ID)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--in") == 0) {
            if (in_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --in\n");
                return 2;
            }
            in_path = argv[++i];
            if (in_path[0] == '\0') {
                fprintf(stderr, "error: --in path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --out\n");
                return 2;
            }
            out_path = argv[++i];
            if (out_path[0] == '\0') {
                fprintf(stderr, "error: --out path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out-size") == 0) {
            if (has_out_size || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, XRING_VDSP_MAX_GUARDED_BUF_BYTES, false,
                                            &out_size_opt) != 0) {
                fprintf(stderr, "error: invalid or duplicate --out-size (max %u)\n",
                        XRING_VDSP_MAX_GUARDED_BUF_BYTES);
                return 2;
            }
            has_out_size = true;
        } else if (strcmp(argv[i], "--priority") == 0) {
            if (has_priority || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, false, &priority) != 0) {
                fprintf(stderr, "error: invalid or duplicate --priority\n");
                return 2;
            }
            has_priority = true;
        } else if (strcmp(argv[i], "--op-id") == 0) {
            if (has_op_id || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, UINT32_MAX, true, &op_id) != 0) {
                fprintf(stderr, "error: invalid or duplicate --op-id\n");
                return 2;
            }
            has_op_id = true;
        } else if (strcmp(argv[i], "--cmd-type") == 0) {
            if (has_cmd_type || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &cmd_type) != 0) {
                fprintf(stderr, "error: invalid or duplicate --cmd-type\n");
                return 2;
            }
            has_cmd_type = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            if (has_timeout || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, XRING_VDSP_XVP_MAX_WAIT_TIME_MS,
                                            false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid or duplicate --timeout-ms (1..100000)\n");
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !use_mock) {
            use_mock = true;
        } else if (strcmp(argv[i], "--mock-timeout") == 0 && !mock_timeout) {
            mock_timeout = true;
        } else if (strcmp(argv[i], "--mock-cancel-busy") == 0 && !mock_cancel_busy) {
            mock_cancel_busy = true;
        } else if (strcmp(argv[i], "--mock-strict-sram") == 0 && !mock_strict_sram) {
            mock_strict_sram = true;
        } else if (strcmp(argv[i], "--open-diag-backend") == 0 && !allow_open_diag_backend) {
            allow_open_diag_backend = true;
        } else if (strcmp(argv[i], "--force") == 0 && !force_overwrite) {
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json_out) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path) {
        fprintf(stderr, "error: submit-xrp requires --in <file>\n");
        return 2;
    }
    if (mock_timeout && !use_mock) {
        fprintf(stderr, "error: --mock-timeout requires --mock\n");
        return 2;
    }
    if (mock_cancel_busy && (!use_mock || !mock_timeout)) {
        fprintf(stderr, "error: --mock-cancel-busy requires --mock and --mock-timeout\n");
        return 2;
    }
    if (mock_strict_sram && !use_mock) {
        fprintf(stderr, "error: --mock-strict-sram requires --mock\n");
        return 2;
    }
    if (XRING_VDSP_CMD_TYPE_IS_STOCK_SRAM(cmd_type)) {
        fprintf(stderr,
                "error: submit-xrp is restricted to independent open-diagnostic protocol (cmd_type=0x00); "
                "stock sram.bin cmd_type 0x%02x must use '%s'\n",
                cmd_type,
                (cmd_type == XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ ||
                 cmd_type == XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP)
                    ? "xring-vdsp-ctl handshake"
                    : "xring-vdsp-ctl pil-run");
        return 2;
    }
    if (cmd_type != XRING_VDSP_CMD_TYPE_OPEN_DIAG) {
        fprintf(stderr,
                "error: submit-xrp only supports independent open-diagnostic cmd_type=0x00 (got 0x%02x); "
                "use 'handshake' or 'pil-run' for stock sram.bin protocol\n",
                cmd_type);
        return 2;
    }

    if (!dev_path)
        dev_path = XRING_VDSP_XVP_QUEUE_DEV_PATH;
    if (!heap_path)
        heap_path = XRING_VDSP_DMA_HEAP_SYSTEM_PATH;

    rc = xring_vdsp_read_file_bounded(in_path, XRING_VDSP_MAX_GUARDED_BUF_BYTES, &in_buf, &in_len);
    if (rc != 0) {
        srep.error_code = rc;
        srep.used_mock = use_mock;
        srep.priority = priority;
        srep.op_id = op_id;
        srep.cmd_type = cmd_type;
        srep.timeout_ms = timeout_ms;
        memcpy(srep.stage, "read_in", sizeof("read_in"));
        if (json_out)
            print_submit_xrp_json(dev_path, heap_path, nsid, &srep);
        fprintf(stderr, "error: submit-xrp failed reading '%s' (%d: %s)\n",
                in_path, rc, xring_vdsp_strerror(rc));
        return 1;
    }

    out_cap = has_out_size ? (size_t)out_size_opt : in_len;
    out_buf = (uint8_t *)calloc(1u, out_cap);
    if (!out_buf) {
        free(in_buf);
        fprintf(stderr, "error: out of memory allocating output buffer (%zu bytes)\n", out_cap);
        return 1;
    }

    sreq.dev_path = dev_path;
    sreq.heap_path = heap_path;
    memcpy(sreq.nsid, nsid, XRING_VDSP_XRP_NSID_SIZE);
    sreq.priority = priority;
    sreq.op_id = op_id;
    sreq.cmd_type = cmd_type;
    sreq.timeout_ms = timeout_ms;
    sreq.allow_stock_op_id = false;
    sreq.allow_open_diag_on_posix = allow_open_diag_backend;
    sreq.in_data = in_buf;
    sreq.in_len = in_len;
    sreq.out_data = out_buf;
    sreq.out_cap = out_cap;

    if (use_mock) {
        rc = xring_vdsp_mock_dev_init(&mock);
        if (rc != 0) {
            free(out_buf);
            free(in_buf);
            fprintf(stderr, "error: mock device init failed (%d: %s)\n",
                    rc, xring_vdsp_strerror(rc));
            return 1;
        }
        if (strcmp(heap_path, dev_path) != 0)
            mock.heap_path = heap_path;
        mock.inject_timeout = mock_timeout;
        mock.inject_cancel_busy = mock_cancel_busy;
        mock.strict_sram_cmd_dispatch = mock_strict_sram;
        mock.inject_dirty_dmabuf_byte = 0xA5u;
        xring_vdsp_mock_dev_ops(&mock, &mops);
        sreq.ops = &mops;
    }

    rc = xring_vdsp_submit_and_wait(&sreq, &srep);

    if (use_mock) {
        bool unmap_clean = (srep.map_count == srep.unmap_count) ||
                           (srep.unmap_deferred_to_release &&
                            mock.mapped_dmabufs == 0 &&
                            (uint64_t)srep.unmap_count + mock.kernel_release_unmaps >=
                                (uint64_t)srep.map_count);
        bool clean = (mock.open_queue_fds == 0 &&
                      mock.open_mdr_fds == 0 &&
                      mock.open_heap_fds == 0 &&
                      mock.open_dmabuf_fds == 0 &&
                      mock.mapped_dmabufs == 0 &&
                      mock.cpu_mapped_dmabufs == 0 &&
                      mock.active_tasks == 0 &&
                      mock.deferred_reclaim_pending == 0 &&
                      mock.sync_before_map_violations == 0u &&
                      mock.close_while_mapped_violations == 0u &&
                      mock.close_while_cpu_mapped_violations == 0u &&
                      mock.unmap_while_pil_loaded_violations == 0u &&
                      mock.smmu_prefetch_guard_violations == 0u &&
                      mock.tail_guard_nonzero_violations == 0u &&
                      unmap_clean);
        xring_vdsp_mock_dev_destroy(&mock);
        if (!clean) {
            rc = -EIO;
            srep.submitted_ok = false;
            srep.error_code = rc;
            memcpy(srep.stage, "mock_audit", sizeof("mock_audit"));
        }
    }

    if (rc == 0 && out_path && srep.out_bytes > 0u) {
        int wrc;
        prot_inputs[0] = in_path;
        memset(&wopts, 0, sizeof(wopts));
        wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;
        wopts.protected_inputs = prot_inputs;
        wopts.protected_input_count = 1u;
        wrc = xring_vdsp_write_file_safe(out_path, out_buf, srep.out_bytes, &wopts);
        if (wrc != 0) {
            rc = wrc;
            srep.submitted_ok = false;
            srep.error_code = wrc;
            memcpy(srep.stage, "write_out", sizeof("write_out"));
        }
    }

    if (json_out) {
        print_submit_xrp_json(dev_path, heap_path, nsid, &srep);
    } else if (rc == 0) {
        char nsid_hex[33];
        format_nsid_hex(nsid, nsid_hex);
        printf("OK dev=%s mock=%d msg_id=%u prio=%u op_id=0x%08x nsid=%s "
               "in=%zu out=%zu map=%u unmap=%u sync=%u cycles=%u cmd_status=%u\n",
               dev_path, srep.used_mock ? 1 : 0,
               srep.msg_id, srep.priority, srep.op_id, nsid_hex,
               srep.in_bytes, srep.out_bytes,
               srep.map_count, srep.unmap_count, srep.sync_count,
               srep.total_cycle, srep.cmd_status);
    }

    free(out_buf);
    free(in_buf);

    if (rc != 0) {
        if (rc == -EOPNOTSUPP && strcmp(srep.stage, "backend_compat") == 0) {
            fprintf(stderr,
                    "error: submit-xrp '%s' refused incompatible stock/unconfirmed backend at %s (%d: %s); "
                    "use 'handshake' or 'pil-run' for stock sram.bin, or pass --open-diag-backend only for "
                    "compatible open-diagnostic firmware\n",
                    dev_path, srep.stage, rc, xring_vdsp_strerror(rc));
        } else {
            fprintf(stderr, "error: submit-xrp '%s' failed at %s (%d: %s)\n",
                    dev_path, srep.stage[0] ? srep.stage : "submit",
                    rc, xring_vdsp_strerror(rc));
        }
        return 1;
    }
    return 0;
}

static void print_handshake_json(const char *dev_path, const xring_vdsp_handshake_report_t *rep)
{
    int pos_errno = (rep->error_code < 0) ? -rep->error_code : rep->error_code;

    printf("{\"ok\":%s,\"handshake\":%s,\"dev\":",
           rep->handshake_ok ? "true" : "false",
           rep->handshake_ok ? "true" : "false");
    print_json_escaped(dev_path);
    printf(",\"mock\":%s,\"errno\":%d,\"neg_errno\":%d,\"error\":",
           rep->used_mock ? "true" : "false",
           pos_errno, rep->error_code);
    print_json_escaped(xring_vdsp_strerror(rep->error_code));
    printf(",\"stage\":");
    print_json_escaped(rep->stage[0] ? rep->stage : "handshake");
    printf(",\"priority\":%u,\"timeout_ms\":%u,\"msg_id\":%u,"
           "\"req_cmd_type\":\"0x%02x\",\"resp_cmd_type\":\"0x%02x\","
           "\"total_cycle\":%u,"
           "\"lifecycle\":{\"enqueued\":%s,\"wait_completed\":%s,\"timed_out\":%s,"
           "\"cancel_attempted\":%s,\"cancel_rc\":",
           rep->priority, rep->timeout_ms, rep->msg_id,
           rep->req_cmd_type, rep->resp_cmd_type, rep->total_cycle,
           rep->enqueued ? "true" : "false",
           rep->wait_completed ? "true" : "false",
           rep->timed_out ? "true" : "false",
           rep->cancel_attempted ? "true" : "false");
    if (rep->cancel_attempted)
        printf("%d", rep->cancel_rc);
    else
        fputs("null", stdout);
    printf(",\"cancel_status\":%u,\"cancel_busy\":%s,\"drain_completed\":%s,"
           "\"exception_active\":%s,\"eintr_retries\":%u}}\n",
           rep->cancel_status,
           rep->cancel_busy ? "true" : "false",
           rep->drain_completed ? "true" : "false",
           rep->exception_active ? "true" : "false",
           rep->eintr_retries);
}

static int cmd_handshake(int argc, char **argv)
{
    const char *dev_path = NULL;
    uint32_t priority = 0u;
    uint32_t timeout_ms = XRING_VDSP_PIL_DEFAULT_TIMEOUT_MS;
    bool has_priority = false, has_timeout = false;
    bool use_mock = false, mock_timeout = false, mock_cancel_busy = false, json_out = false;
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    xring_vdsp_handshake_req_t hreq;
    xring_vdsp_handshake_report_t hrep;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --dev\n");
                return 2;
            }
            dev_path = argv[++i];
            if (dev_path[0] == '\0') {
                fprintf(stderr, "error: --dev path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--priority") == 0) {
            if (has_priority || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, false, &priority) != 0) {
                fprintf(stderr, "error: invalid or duplicate --priority\n");
                return 2;
            }
            has_priority = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            if (has_timeout || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, XRING_VDSP_XVP_MAX_WAIT_TIME_MS,
                                            false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid or duplicate --timeout-ms (1..100000)\n");
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !use_mock) {
            use_mock = true;
        } else if (strcmp(argv[i], "--mock-timeout") == 0 && !mock_timeout) {
            mock_timeout = true;
        } else if (strcmp(argv[i], "--mock-cancel-busy") == 0 && !mock_cancel_busy) {
            mock_cancel_busy = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json_out) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (mock_timeout && !use_mock) {
        fprintf(stderr, "error: --mock-timeout requires --mock\n");
        return 2;
    }
    if (mock_cancel_busy && (!use_mock || !mock_timeout)) {
        fprintf(stderr, "error: --mock-cancel-busy requires --mock and --mock-timeout\n");
        return 2;
    }
    if (!dev_path)
        dev_path = XRING_VDSP_XVP_QUEUE_DEV_PATH;

    memset(&hreq, 0, sizeof(hreq));
    hreq.dev_path = dev_path;
    hreq.priority = priority;
    hreq.timeout_ms = timeout_ms;

    if (use_mock) {
        rc = xring_vdsp_mock_dev_init(&mock);
        if (rc != 0) {
            fprintf(stderr, "error: mock device init failed (%d: %s)\n",
                    rc, xring_vdsp_strerror(rc));
            return 1;
        }
        mock.strict_sram_cmd_dispatch = true;
        mock.inject_timeout = mock_timeout;
        mock.inject_cancel_busy = mock_cancel_busy;
        xring_vdsp_mock_dev_ops(&mock, &mops);
        hreq.ops = &mops;
    }

    rc = xring_vdsp_handshake(&hreq, &hrep);

    if (use_mock) {
        bool clean = (mock.open_queue_fds == 0 && mock.active_tasks == 0 &&
                      mock.mapped_dmabufs == 0 && mock.loaded_pil_slots == 0);
        xring_vdsp_mock_dev_destroy(&mock);
        if (!clean) {
            rc = -EIO;
            hrep.handshake_ok = false;
            hrep.error_code = rc;
            memcpy(hrep.stage, "mock_audit", sizeof("mock_audit"));
        }
    }

    if (json_out) {
        print_handshake_json(dev_path, &hrep);
    } else if (rc == 0) {
        printf("OK dev=%s mock=%d msg_id=%u prio=%u req=0x%02x resp=0x%02x cycles=%u\n",
               dev_path, hrep.used_mock ? 1 : 0, hrep.msg_id, hrep.priority,
               hrep.req_cmd_type, hrep.resp_cmd_type, hrep.total_cycle);
    }

    if (rc != 0) {
        fprintf(stderr, "error: handshake '%s' failed at %s (%d: %s)\n",
                dev_path, hrep.stage[0] ? hrep.stage : "handshake",
                rc, xring_vdsp_strerror(rc));
        return 1;
    }
    return 0;
}

static void print_pil_run_json(
    const char *dev_path,
    const char *heap_path,
    const char *entry_name,
    const char *aux_format,
    size_t elf_bytes,
    const xring_vdsp_pil_run_report_t *rep)
{
    int pos_errno = (rep->error_code < 0) ? -rep->error_code : rep->error_code;
    char inline_hex[XRING_VDSP_XVP_INLINE_OUTDATA_SZ * 2u + 1u];
    uint32_t inline_sz = rep->exec_inline_out_size;
    bool xvps_ok = false;
    uint32_t out_op_id = 0u;
    int32_t out_rc = 0;

    if (inline_sz > XRING_VDSP_XVP_INLINE_OUTDATA_SZ)
        inline_sz = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
    format_bytes_hex(rep->exec_inline_out, (size_t)inline_sz, inline_hex);
    if (inline_sz >= 4u) {
        uint32_t m = ((uint32_t)rep->exec_inline_out[0]) |
                     ((uint32_t)rep->exec_inline_out[1] << 8) |
                     ((uint32_t)rep->exec_inline_out[2] << 16) |
                     ((uint32_t)rep->exec_inline_out[3] << 24);
        xvps_ok = (m == XRING_VDSP_PIL_SMOKE_MAGIC);
        if (rep->used_kernel_args && !xvps_ok && inline_sz >= 8u) {
            uint32_t rc_u32 = ((uint32_t)rep->exec_inline_out[4]) |
                              ((uint32_t)rep->exec_inline_out[5] << 8) |
                              ((uint32_t)rep->exec_inline_out[6] << 16) |
                              ((uint32_t)rep->exec_inline_out[7] << 24);
            out_op_id = m;
            out_rc = (int32_t)rc_u32;
        }
    }

    printf("{\"ok\":%s,\"dev\":", rep->run_ok ? "true" : "false");
    print_json_escaped(dev_path);
    printf(",\"heap\":");
    print_json_escaped(heap_path);
    printf(",\"entry_name\":");
    print_json_escaped(entry_name);
    printf(",\"mock\":%s,\"errno\":%d,\"neg_errno\":%d,\"error\":",
           rep->used_mock ? "true" : "false", pos_errno, rep->error_code);
    print_json_escaped(xring_vdsp_strerror(rep->error_code));
    printf(",\"stage\":");
    print_json_escaped(rep->stage[0] ? rep->stage : "pil_run");
    printf(",\"detail\":");
    print_json_escaped(rep->detail);
    printf(",\"elf_bytes\":%zu,\"elf_precheck_passed\":%s,"
           "\"xtlib\":{\"compat_ok\":%s,\"worst_code_bytes\":%u,\"worst_data_bytes\":%u,"
           "\"min_pil_buf_bytes\":%u,\"rela_count\":%u,"
           "\"entry_vaddr\":\"0x%08x\",\"init_vaddr\":\"0x%08x\",\"fini_vaddr\":\"0x%08x\"},"
           "\"handshake\":{\"attempted\":%s,\"ok\":%s,\"msg_id\":%u,\"resp_cmd_type\":\"0x%02x\"},"
           "\"register\":{\"attempted\":%s,\"ok\":%s,\"msg_id\":%u,\"resp_cmd_type\":\"0x%02x\","
           "\"cmd_status\":%u,\"func_id\":%u,\"pil_buf_iova\":\"0x%08x\","
           "\"pil_buf_bytes\":%u,\"pil_buf_aligned_size\":%u},"
           "\"exec\":{\"attempted\":%s,\"ok\":%s,\"msg_id\":%u,\"resp_cmd_type\":\"0x%02x\","
           "\"cmd_status\":%u,\"total_cycle\":%u,\"inline_out_size\":%u,"
           "\"inline_out_hex\":\"%s\",\"xvps_magic_ok\":%s,"
           "\"used_kernel_args\":%s,\"kernel_args\":[%u,%u,%u,%u,%u],"
           "\"out_op_id\":\"0x%08x\",\"out_rc\":%d,"
           "\"in_iova\":\"0x%08x\",\"out_iova\":\"0x%08x\",\"aux_iova\":\"0x%08x\","
           "\"in_bytes\":%zu,\"in_aligned_size\":%u,"
           "\"out_bytes\":%zu,\"out_aligned_size\":%u,"
           "\"aux_bytes\":%zu,\"aux_aligned_size\":%u,"
           "\"in_crc32\":\"0x%08x\",\"out_crc32\":\"0x%08x\",\"aux_crc32\":\"0x%08x\",\"aux_format\":",
           elf_bytes, rep->elf_precheck_passed ? "true" : "false",
           rep->xtlib_info.compat_ok ? "true" : "false",
           rep->xtlib_info.worst_code_bytes, rep->xtlib_info.worst_data_bytes,
           rep->xtlib_info.min_pil_buf_bytes, rep->xtlib_info.rela_count,
           rep->xtlib_info.entry_vaddr, rep->xtlib_info.init_vaddr, rep->xtlib_info.fini_vaddr,
           rep->handshake_attempted ? "true" : "false",
           rep->handshake_ok ? "true" : "false",
           rep->handshake_msg_id, rep->handshake_resp_cmd_type,
           rep->register_attempted ? "true" : "false",
           rep->register_ok ? "true" : "false",
           rep->register_msg_id, rep->register_resp_cmd_type,
           rep->register_cmd_status, rep->assigned_func_id,
           rep->pil_buf_iova, rep->pil_buf_bytes, rep->pil_buf_aligned_size,
           rep->exec_attempted ? "true" : "false",
           rep->exec_ok ? "true" : "false",
           rep->exec_msg_id, rep->exec_resp_cmd_type,
           rep->exec_cmd_status, rep->exec_total_cycle,
           inline_sz, inline_hex, xvps_ok ? "true" : "false",
           rep->used_kernel_args ? "true" : "false",
           rep->kernel_args[0], rep->kernel_args[1], rep->kernel_args[2],
           rep->kernel_args[3], rep->kernel_args[4],
           out_op_id, (int)out_rc,
           rep->in_iova, rep->out_iova, rep->aux_iova,
           rep->in_bytes, rep->in_aligned_size,
           rep->out_bytes, rep->out_aligned_size,
           rep->aux_bytes, rep->aux_aligned_size,
           rep->in_crc32, rep->out_crc32, rep->aux_crc32);
    print_json_escaped(aux_format ? aux_format : "none");
    printf("},\"unload\":{\"attempted\":%s,\"ok\":%s,\"rc\":%d,\"msg_id\":%u,\"cmd_status\":%u},"
           "\"dmabuf\":{\"map_count\":%u,\"unmap_count\":%u,\"sync_count\":%u,\"prefetch_guard_bytes\":%u},"
           "\"lifecycle\":{\"timed_out\":%s,\"cancel_attempted\":%s,\"cancel_rc\":",
           rep->unload_attempted ? "true" : "false",
           rep->unload_ok ? "true" : "false",
           rep->unload_rc, rep->unload_msg_id, rep->unload_cmd_status,
           rep->map_count, rep->unmap_count, rep->sync_count,
           rep->prefetch_guard_bytes ? rep->prefetch_guard_bytes : XRING_VDSP_PREFETCH_GUARD_BYTES,
           rep->timed_out ? "true" : "false",
           rep->cancel_attempted ? "true" : "false");
    if (rep->cancel_attempted)
        printf("%d", rep->cancel_rc);
    else
        fputs("null", stdout);
    printf(",\"cancel_status\":%u,\"cancel_busy\":%s,\"drain_completed\":%s,"
           "\"unmap_deferred_to_release\":%s,\"deferred_release_pending\":%s,"
           "\"deferred_pending_count\":%u,\"cleanup_error_code\":%d,\"cleanup_stage\":",
           rep->cancel_status,
           rep->cancel_busy ? "true" : "false",
           rep->drain_completed ? "true" : "false",
           rep->unmap_deferred_to_release ? "true" : "false",
           rep->deferred_release_pending ? "true" : "false",
           rep->deferred_pending_count,
           rep->cleanup_error_code);
    print_json_escaped(rep->cleanup_stage[0] ? rep->cleanup_stage : "none");
    printf(",\"exception_active\":%s,\"eintr_retries\":%u}}\n",
           rep->exception_active ? "true" : "false",
           rep->eintr_retries);
}

static int cmd_pil_run(int argc, char **argv)
{
    const char *elf_path = NULL;
    const char *entry_name = "open_pil_smoke";
    const char *dev_path = NULL;
    const char *heap_path = NULL;
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *aux_path = NULL;
    const char *aux_format = "none";
    uint32_t priority = 0u;
    uint32_t timeout_ms = XRING_VDSP_PIL_DEFAULT_TIMEOUT_MS;
    uint32_t seed = XRING_VDSP_PIL_SMOKE_DEFAULT_SEED;
    uint32_t kernel_args[XRING_VDSP_PIL_KERNEL_ARGS_COUNT] = {0u, 0u, 0u, 0u, 0u};
    uint32_t out_size_opt = 0u;
    bool has_entry = false, has_priority = false, has_timeout = false;
    bool has_seed = false, has_kernel_args = false, has_out_size = false;
    bool skip_handshake = false, skip_exec = false, skip_unload = false, skip_precheck = false;
    bool force_overwrite = false;
    bool use_mock = false, mock_timeout = false, json_out = false;
    uint8_t *elf_buf = NULL, *in_buf = NULL, *out_buf = NULL, *aux_buf = NULL;
    size_t elf_len = 0u, in_len = 0u, out_cap = 0u, aux_len = 0u;
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    xring_vdsp_pil_run_req_t preq;
    xring_vdsp_pil_run_report_t prep;
    xring_vdsp_write_opts_t wopts;
    const char *prot_inputs[3];
    size_t prot_cnt = 0u;
    int i, rc;

    memset(&preq, 0, sizeof(preq));
    memset(&prep, 0, sizeof(prep));

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--elf") == 0) {
            if (elf_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --elf\n");
                return 2;
            }
            elf_path = argv[++i];
            if (elf_path[0] == '\0') {
                fprintf(stderr, "error: --elf path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--entry-name") == 0) {
            if (has_entry || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --entry-name\n");
                return 2;
            }
            entry_name = argv[++i];
            if (entry_name[0] == '\0') {
                fprintf(stderr, "error: --entry-name must not be empty\n");
                return 2;
            }
            has_entry = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (dev_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --dev\n");
                return 2;
            }
            dev_path = argv[++i];
            if (dev_path[0] == '\0') {
                fprintf(stderr, "error: --dev path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--heap") == 0) {
            if (heap_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --heap\n");
                return 2;
            }
            heap_path = argv[++i];
            if (heap_path[0] == '\0') {
                fprintf(stderr, "error: --heap path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--in") == 0) {
            if (in_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --in\n");
                return 2;
            }
            in_path = argv[++i];
            if (in_path[0] == '\0') {
                fprintf(stderr, "error: --in path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --out\n");
                return 2;
            }
            out_path = argv[++i];
            if (out_path[0] == '\0') {
                fprintf(stderr, "error: --out path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--aux") == 0) {
            if (aux_path || i + 1 >= argc) {
                fprintf(stderr, "error: duplicate or missing value for --aux\n");
                return 2;
            }
            aux_path = argv[++i];
            if (aux_path[0] == '\0') {
                fprintf(stderr, "error: --aux path must not be empty\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out-size") == 0) {
            if (has_out_size || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, XRING_VDSP_MAX_GUARDED_BUF_BYTES, false,
                                            &out_size_opt) != 0) {
                fprintf(stderr, "error: invalid or duplicate --out-size (max %u)\n",
                        XRING_VDSP_MAX_GUARDED_BUF_BYTES);
                return 2;
            }
            has_out_size = true;
        } else if (strcmp(argv[i], "--priority") == 0) {
            if (has_priority || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, false, &priority) != 0) {
                fprintf(stderr, "error: invalid or duplicate --priority\n");
                return 2;
            }
            has_priority = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            if (has_timeout || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 1u, XRING_VDSP_XVP_MAX_WAIT_TIME_MS,
                                            false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid or duplicate --timeout-ms (1..100000)\n");
                return 2;
            }
            has_timeout = true;
        } else if (strcmp(argv[i], "--seed") == 0) {
            if (has_seed || i + 1 >= argc ||
                xring_vdsp_parse_u32_strict(argv[++i], 0u, UINT32_MAX, true, &seed) != 0) {
                fprintf(stderr, "error: invalid or duplicate --seed\n");
                return 2;
            }
            has_seed = true;
        } else if (strcmp(argv[i], "--kernel-args") == 0) {
            if (has_kernel_args || i + 1 >= argc ||
                xring_vdsp_parse_kernel_args(argv[++i], kernel_args) != 0) {
                fprintf(stderr, "error: invalid or duplicate --kernel-args (expected W,H,S,P0,P1 u32)\n");
                return 2;
            }
            has_kernel_args = true;
        } else if (strcmp(argv[i], "--skip-handshake") == 0 && !skip_handshake) {
            skip_handshake = true;
        } else if (strcmp(argv[i], "--no-exec") == 0 && !skip_exec) {
            skip_exec = true;
        } else if (strcmp(argv[i], "--no-unload") == 0 && !skip_unload) {
            skip_unload = true;
        } else if (strcmp(argv[i], "--skip-precheck") == 0 && !skip_precheck) {
            skip_precheck = true;
        } else if (strcmp(argv[i], "--mock") == 0 && !use_mock) {
            use_mock = true;
        } else if (strcmp(argv[i], "--mock-timeout") == 0 && !mock_timeout) {
            mock_timeout = true;
        } else if (strcmp(argv[i], "--force") == 0 && !force_overwrite) {
            force_overwrite = true;
        } else if (strcmp(argv[i], "--json") == 0 && !json_out) {
            json_out = true;
        } else {
            fprintf(stderr, "error: unknown or duplicate option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!elf_path) {
        fprintf(stderr, "error: pil-run requires --elf <file>\n");
        return 2;
    }
    if (mock_timeout && !use_mock) {
        fprintf(stderr, "error: --mock-timeout requires --mock\n");
        return 2;
    }
    if (has_kernel_args && has_seed) {
        fprintf(stderr, "error: --kernel-args and --seed are mutually exclusive\n");
        return 2;
    }
    if (aux_path && !in_path) {
        fprintf(stderr, "error: --aux requires --in (buffer[0]=in, buffer[1]=out, buffer[2]=aux)\n");
        return 2;
    }
    if (out_path && !in_path && !has_out_size) {
        fprintf(stderr, "error: --out requires --in or --out-size\n");
        return 2;
    }
    if (!dev_path)
        dev_path = XRING_VDSP_XVP_QUEUE_DEV_PATH;
    if (!heap_path)
        heap_path = XRING_VDSP_DMA_HEAP_SYSTEM_PATH;

    rc = xring_vdsp_read_file_bounded(elf_path, MAX_PLUGIN_FILE_BYTES, &elf_buf, &elf_len);
    if (rc != 0) {
        prep.error_code = rc;
        prep.used_mock = use_mock;
        memcpy(prep.stage, "read_elf", sizeof("read_elf"));
        if (json_out)
            print_pil_run_json(dev_path, heap_path, entry_name, aux_format, 0u, &prep);
        fprintf(stderr, "error: pil-run failed reading ELF '%s' (%d: %s)\n",
                elf_path, rc, xring_vdsp_strerror(rc));
        return 1;
    }

    if (in_path) {
        rc = xring_vdsp_read_file_bounded(in_path, XRING_VDSP_MAX_GUARDED_BUF_BYTES, &in_buf, &in_len);
        if (rc != 0) {
            free(elf_buf);
            prep.error_code = rc;
            prep.used_mock = use_mock;
            memcpy(prep.stage, "read_in", sizeof("read_in"));
            if (json_out)
                print_pil_run_json(dev_path, heap_path, entry_name, aux_format, elf_len, &prep);
            fprintf(stderr, "error: pil-run failed reading input '%s' (%d: %s)\n",
                    in_path, rc, xring_vdsp_strerror(rc));
            return 1;
        }
    }

    if (aux_path) {
        uint8_t *aux_raw = NULL;
        size_t aux_raw_len = 0u;
        bool has_xl3d_magic;

        rc = xring_vdsp_read_file_bounded(aux_path, XRING_VDSP_MAX_GUARDED_BUF_BYTES, &aux_raw, &aux_raw_len);
        if (rc != 0) {
            free(in_buf);
            free(elf_buf);
            prep.error_code = rc;
            prep.used_mock = use_mock;
            memcpy(prep.stage, "read_aux", sizeof("read_aux"));
            if (json_out)
                print_pil_run_json(dev_path, heap_path, entry_name, aux_format, elf_len, &prep);
            fprintf(stderr, "error: pil-run failed reading aux '%s' (%d: %s)\n",
                    aux_path, rc, xring_vdsp_strerror(rc));
            return 1;
        }

        has_xl3d_magic = (aux_raw_len >= 4u &&
                          aux_raw[0] == 'X' && aux_raw[1] == 'L' &&
                          aux_raw[2] == '3' && aux_raw[3] == 'D');
        if (has_xl3d_magic &&
            (aux_raw_len != XRING_VDSP_LUT_TILE8X8_BYTES ||
             looks_like_xl3d_header(aux_raw, aux_raw_len))) {
            xring_vdsp_lut3d_t aux_lut;
            xring_vdsp_lut3d_init(&aux_lut);
            rc = xring_vdsp_lut3d_decode_bin(aux_raw, aux_raw_len, &aux_lut, NULL);
            if (rc == 0) {
                aux_buf = (uint8_t *)malloc(XRING_VDSP_LUT_TILE8X8_BYTES);
                if (!aux_buf) {
                    rc = -ENOMEM;
                } else {
                    rc = xring_vdsp_lut3d_to_tile8x8_rgb8(&aux_lut, aux_buf,
                                                          XRING_VDSP_LUT_TILE8X8_BYTES);
                    if (rc == 0) {
                        aux_len = XRING_VDSP_LUT_TILE8X8_BYTES;
                        aux_format = "xl3d_decoded_tile8x8";
                    } else {
                        free(aux_buf);
                        aux_buf = NULL;
                    }
                }
            }
            xring_vdsp_lut3d_free(&aux_lut);
            free(aux_raw);
            if (rc != 0) {
                free(in_buf);
                free(elf_buf);
                prep.error_code = rc;
                prep.used_mock = use_mock;
                memcpy(prep.stage, "decode_aux_xl3d", sizeof("decode_aux_xl3d"));
                if (json_out)
                    print_pil_run_json(dev_path, heap_path, entry_name, aux_format, elf_len, &prep);
                fprintf(stderr, "error: pil-run failed decoding XL3D aux '%s' (%d: %s)\n",
                        aux_path, rc, xring_vdsp_strerror(rc));
                return 1;
            }
        } else {
            aux_buf = aux_raw;
            aux_len = aux_raw_len;
            aux_format = "raw";
        }
    }

    out_cap = has_out_size ? (size_t)out_size_opt : in_len;
    if (out_cap > 0u) {
        out_buf = (uint8_t *)calloc(1u, out_cap);
        if (!out_buf) {
            free(aux_buf);
            free(in_buf);
            free(elf_buf);
            fprintf(stderr, "error: out of memory allocating output buffer (%zu bytes)\n", out_cap);
            return 1;
        }
    }

    preq.dev_path = dev_path;
    preq.heap_path = heap_path;
    preq.elf_data = elf_buf;
    preq.elf_len = elf_len;
    preq.entry_name = entry_name;
    preq.priority = priority;
    preq.timeout_ms = timeout_ms;
    preq.seed = has_kernel_args ? 0u : seed;
    preq.has_seed = has_seed;
    preq.has_kernel_args = has_kernel_args;
    if (has_kernel_args)
        memcpy(preq.kernel_args, kernel_args, sizeof(preq.kernel_args));
    preq.in_data = in_buf;
    preq.in_len = in_len;
    preq.out_data = out_buf;
    preq.out_cap = out_cap;
    preq.aux_data = aux_buf;
    preq.aux_len = aux_len;
    preq.skip_handshake = skip_handshake;
    preq.skip_exec = skip_exec;
    preq.skip_unload = skip_unload;
    preq.skip_elf_precheck = skip_precheck;

    if (use_mock) {
        rc = xring_vdsp_mock_dev_init(&mock);
        if (rc != 0) {
            free(out_buf);
            free(aux_buf);
            free(in_buf);
            free(elf_buf);
            fprintf(stderr, "error: mock device init failed (%d: %s)\n",
                    rc, xring_vdsp_strerror(rc));
            return 1;
        }
        if (strcmp(heap_path, dev_path) != 0)
            mock.heap_path = heap_path;
        mock.strict_sram_cmd_dispatch = true;
        mock.inject_pil_reg_timeout = mock_timeout;
        mock.inject_dirty_dmabuf_byte = 0xA5u;
        xring_vdsp_mock_dev_ops(&mock, &mops);
        preq.ops = &mops;
    }

    rc = xring_vdsp_pil_run(&preq, &prep);

    if (use_mock) {
        bool unmap_clean = (prep.map_count == prep.unmap_count) ||
                           (prep.unmap_deferred_to_release &&
                            mock.mapped_dmabufs == 0 &&
                            (uint64_t)prep.unmap_count + mock.kernel_release_unmaps >=
                                (uint64_t)prep.map_count);
        bool clean = (mock.open_queue_fds == 0 &&
                      mock.open_mdr_fds == 0 &&
                      mock.open_heap_fds == 0 &&
                      mock.open_dmabuf_fds == 0 &&
                      mock.mapped_dmabufs == 0 &&
                      mock.cpu_mapped_dmabufs == 0 &&
                      mock.active_tasks == 0 &&
                      mock.loaded_pil_slots == 0 &&
                      mock.deferred_reclaim_pending == 0 &&
                      mock.sync_before_map_violations == 0u &&
                      mock.close_while_mapped_violations == 0u &&
                      mock.close_while_cpu_mapped_violations == 0u &&
                      mock.unmap_while_pil_loaded_violations == 0u &&
                      mock.smmu_prefetch_guard_violations == 0u &&
                      mock.tail_guard_nonzero_violations == 0u &&
                      unmap_clean);
        xring_vdsp_mock_dev_destroy(&mock);
        if (!clean) {
            rc = -EIO;
            prep.run_ok = false;
            prep.error_code = rc;
            memcpy(prep.stage, "mock_audit", sizeof("mock_audit"));
        }
    }

    if (rc == 0 && out_path && prep.out_bytes > 0u) {
        int wrc;
        prot_inputs[prot_cnt++] = elf_path;
        if (in_path)  prot_inputs[prot_cnt++] = in_path;
        if (aux_path) prot_inputs[prot_cnt++] = aux_path;
        memset(&wopts, 0, sizeof(wopts));
        wopts.flags = force_overwrite ? XRING_VDSP_WRITE_FLAG_FORCE : 0u;
        wopts.protected_inputs = prot_inputs;
        wopts.protected_input_count = prot_cnt;
        wrc = xring_vdsp_write_file_safe(out_path, out_buf, prep.out_bytes, &wopts);
        if (wrc != 0) {
            rc = wrc;
            prep.run_ok = false;
            prep.error_code = wrc;
            memcpy(prep.stage, "write_out", sizeof("write_out"));
        }
    }

    if (json_out) {
        print_pil_run_json(dev_path, heap_path, entry_name, aux_format, elf_len, &prep);
    } else if (rc == 0) {
        printf("OK dev=%s mock=%d hs=0x%02x func_id=%u exec_ok=%d unload_ok=%d "
               "map=%u unmap=%u sync=%u guard=%u cycles=%u\n",
               dev_path, prep.used_mock ? 1 : 0, prep.handshake_resp_cmd_type,
               prep.assigned_func_id, prep.exec_ok ? 1 : 0, prep.unload_ok ? 1 : 0,
               prep.map_count, prep.unmap_count, prep.sync_count,
               prep.prefetch_guard_bytes, prep.exec_total_cycle);
    }

    free(out_buf);
    free(aux_buf);
    free(in_buf);
    free(elf_buf);

    if (rc != 0) {
        fprintf(stderr, "error: pil-run '%s' failed at %s (%d: %s)%s%s\n",
                dev_path, prep.stage[0] ? prep.stage : "pil_run",
                rc, xring_vdsp_strerror(rc),
                prep.detail[0] ? ": " : "",
                prep.detail[0] ? prep.detail : "");
        return 1;
    }
    return 0;
}

static int cmd_selftest(int argc, char **argv)
{
    bool json_out = false;
    xring_vdsp_lut3d_t lut, lut_rt;
    uint8_t *tile = NULL, *cube_buf = NULL, *bin_buf = NULL;
    size_t cube_len = 0u, bin_len = 0u;
    uint8_t frame_in[192], frame_f64[192], frame_q16[192];
    xring_vdsp_lut_metrics_t metrics;
    xring_rpmsg_npu_hdr_t nhdr;
    xring_rpmsg_frame_hdr_t fhdr;
    xring_rpmsg_replay_win_t rwin;
    uint8_t rp_buf[XRING_RPMSG_FRAME_MAX_BYTES];
    uint8_t rp_pay[4] = {0x39u, 0x05u, 0x00u, 0x00u};
    uint8_t rp_out[16];
    size_t rp_len = 0u, rp_olen = 0u;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) json_out = true;
        else { fprintf(stderr, "error: unknown option '%s'\n", argv[i]); return 2; }
    }

    xring_vdsp_lut3d_init(&lut);
    xring_vdsp_lut3d_init(&lut_rt);

    rc = xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_WARM_FILMIC, 17u, &lut);
    if (rc != 0) goto fail;

    rc = xring_vdsp_lut3d_emit_cube(&lut, &cube_buf, &cube_len);
    if (rc != 0) goto fail;
    rc = xring_vdsp_lut3d_parse_cube(cube_buf, cube_len, &lut_rt, NULL);
    if (rc != 0) goto fail;

    tile = (uint8_t *)malloc(XRING_VDSP_LUT_TILE8X8_BYTES);
    if (!tile) { rc = -ENOMEM; goto fail; }
    rc = xring_vdsp_lut3d_to_tile8x8_rgb8(&lut_rt, tile, XRING_VDSP_LUT_TILE8X8_BYTES);
    if (rc != 0) goto fail;
    rc = xring_vdsp_lut3d_from_tile8x8_rgb8(tile, XRING_VDSP_LUT_TILE8X8_BYTES, &lut_rt);
    if (rc != 0) goto fail;

    rc = xring_vdsp_lut3d_encode_bin(
        &lut_rt, XRING_LUT_LAYOUT_TILE_8X8_64, XRING_LUT_FMT_RGB16_U16, &bin_buf, &bin_len);
    if (rc != 0) goto fail;
    rc = xring_vdsp_lut3d_decode_bin(bin_buf, bin_len, &lut_rt, NULL);
    if (rc != 0) goto fail;
    /* Flip one byte and assert tamper interception. */
    bin_buf[bin_len - 1u] ^= 0x01u;
    if (xring_vdsp_lut3d_decode_bin(bin_buf, bin_len, &lut_rt, NULL) == 0) {
        rc = -EFAULT;
        goto fail;
    }

    fill_deterministic_test_frame(frame_in, 8u, 8u);
    rc = xring_vdsp_lut3d_apply_rgb8(&lut_rt, XRING_LUT_INTERP_TETRAHEDRAL, false, frame_in, frame_f64, 64u);
    if (rc != 0) goto fail;
    rc = xring_vdsp_lut3d_apply_rgb8(&lut_rt, XRING_LUT_INTERP_TETRAHEDRAL, true, frame_in, frame_q16, 64u);
    if (rc != 0) goto fail;
    rc = xring_vdsp_lut3d_compare_rgb8(frame_f64, frame_q16, 64u, &metrics);
    if (rc != 0 || metrics.max_abs_err > 1u || metrics.psnr_db < 55.0) {
        rc = -ERANGE;
        goto fail;
    }

    /* RPMSG frame round-trip + tamper + replay interception. */
    nhdr.process_id = 1337u;
    nhdr.thread_id = 1337u;
    nhdr.cmd = XRING_RPMSG_CMD_CANCEL_PID;
    nhdr.msg_id = XRING_RPMSG_CANCEL_MSGID;
    rc = xring_rpmsg_encode_frame(
        0u, XRING_RPMSG_FLAG_REQUEST | XRING_RPMSG_FLAG_CRC32_REQUIRED,
        1u, &nhdr, rp_pay, sizeof(rp_pay), rp_buf, sizeof(rp_buf), &rp_len);
    if (rc != 0) goto fail;
    rc = xring_rpmsg_replay_init(&rwin, 0u);
    if (rc != 0) goto fail;
    rc = xring_rpmsg_decode_frame(rp_buf, rp_len, &rwin, &fhdr, &nhdr, rp_out, sizeof(rp_out), &rp_olen);
    if (rc != 0 || rp_olen != 4u) goto fail;
    if (xring_rpmsg_decode_frame(rp_buf, rp_len, &rwin, &fhdr, &nhdr, rp_out, sizeof(rp_out), &rp_olen) != -EALREADY) {
        rc = -EFAULT;
        goto fail;
    }

    /* IOVA boundary guard check (must reject MMIO & stock SRAM, accept 0x01000000). */
    if (xring_vdsp_check_iova_range(0x01000000u, 0x10000u) != 0 ||
        xring_vdsp_check_iova_range(XRING_VDSP_MMIO_HPC_START, 0x1000u) == 0 ||
        xring_vdsp_check_iova_range(XRING_VDSP_SRAM_ADDR, 0x1000u) == 0) {
        rc = -EFAULT;
        goto fail;
    }

    /* Non-destructive /dev/xvp_queue mock probe check. */
    {
        xring_vdsp_mock_xvp_dev_t mock;
        xring_vdsp_dev_ops_t mops;
        xring_vdsp_probe_opts_t popts;
        xring_vdsp_probe_report_t prep;

        rc = xring_vdsp_mock_dev_init(&mock);
        if (rc != 0) goto fail;
        mock.readonly_probe_only = true;
        xring_vdsp_mock_dev_ops(&mock, &mops);
        memset(&popts, 0, sizeof(popts));
        popts.ops = &mops;
        rc = xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &prep);
        if (rc != 0 || !prep.probed_ok ||
            prep.detected_queues != XRING_VDSP_XVP_DEFAULT_QUEUES ||
            mock.open_queue_fds != 0 || mock.forbidden_mutating_calls != 0u) {
            xring_vdsp_mock_dev_destroy(&mock);
            rc = (rc != 0) ? rc : -EFAULT;
            goto fail;
        }
        /* Mock XRP submit loopback + timeout-cancel self-check. */
        {
            const uint8_t ping[16] = {
                'X', 'R', 'P', 'S', 'E', 'L', 'F', 'T',
                'E', 'S', 'T', '0', '1', '2', '3', '4'
            };
            uint8_t pong[16];
            xring_vdsp_submit_req_t sreq;
            xring_vdsp_submit_report_t srep;

            mock.readonly_probe_only = false;
            memset(pong, 0, sizeof(pong));
            memset(&sreq, 0, sizeof(sreq));
            sreq.ops = &mops;
            sreq.in_data = ping;
            sreq.in_len = sizeof(ping);
            sreq.out_data = pong;
            sreq.out_cap = sizeof(pong);
            sreq.timeout_ms = 250u;
            rc = xring_vdsp_submit_and_wait(&sreq, &srep);
            if (rc != 0 || !srep.submitted_ok ||
                memcmp(ping, pong, sizeof(ping)) != 0 ||
                srep.total_cycle == 0u ||
                srep.map_count != 2u || srep.unmap_count != 2u ||
                mock.open_queue_fds != 0 || mock.open_dmabuf_fds != 0 ||
                mock.mapped_dmabufs != 0 || mock.sync_before_map_violations != 0u) {
                xring_vdsp_mock_dev_destroy(&mock);
                rc = (rc != 0) ? rc : -EFAULT;
                goto fail;
            }
            mock.inject_timeout = true;
            rc = xring_vdsp_submit_and_wait(&sreq, &srep);
            if (rc != -ETIMEDOUT || !srep.timed_out || !srep.cancel_attempted ||
                srep.cancel_rc != 0 || srep.map_count != srep.unmap_count ||
                mock.active_tasks != 0 || mock.mapped_dmabufs != 0 ||
                mock.open_dmabuf_fds != 0 || mock.open_queue_fds != 0) {
                xring_vdsp_mock_dev_destroy(&mock);
                rc = -EFAULT;
                goto fail;
            }
            mock.inject_timeout = false;

            /* Mock sram.bin 0x21 -> 0x22 handshake + strict cmd_type=0 hang check. */
            {
                xring_vdsp_handshake_req_t hreq;
                xring_vdsp_handshake_report_t hrep;
                mock.strict_sram_cmd_dispatch = true;
                memset(&hreq, 0, sizeof(hreq));
                hreq.ops = &mops;
                hreq.timeout_ms = 250u;
                rc = xring_vdsp_handshake(&hreq, &hrep);
                if (rc != 0 || !hrep.handshake_ok ||
                    hrep.resp_cmd_type != XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP ||
                    mock.open_queue_fds != 0 || mock.active_tasks != 0) {
                    xring_vdsp_mock_dev_destroy(&mock);
                    rc = (rc != 0) ? rc : -EFAULT;
                    goto fail;
                }
                mock.strict_sram_cmd_dispatch = false;
            }
        }
        xring_vdsp_mock_dev_destroy(&mock);
    }

    /* 256B SMMU prefetch tail-guard alignment & --kernel-args parser self-check. */
    {
        uint32_t al4k = 0u, al3840 = 0u, al_ovf = 0u;
        uint32_t ka[XRING_VDSP_PIL_KERNEL_ARGS_COUNT];
        if (xring_vdsp_dmabuf_aligned_size(4096u, 4096u, &al4k) != 0 || al4k != 8192u ||
            xring_vdsp_dmabuf_aligned_size(3840u, 4096u, &al3840) != 0 || al3840 != 4096u ||
            xring_vdsp_dmabuf_aligned_size(SIZE_MAX - 100u, 4096u, &al_ovf) != -EOVERFLOW ||
            xring_vdsp_parse_kernel_args("128,128,128,24,0", ka) != 0 ||
            ka[0] != 128u || ka[3] != 24u ||
            xring_vdsp_parse_kernel_args("4294967296,1,1,0,0", ka) == 0) {
            rc = -EFAULT;
            goto fail;
        }
    }

    if (json_out) {
        printf("{\"selftest\":\"PASS\",\"version\":\"%s\",\"lut_max_abs_err\":%u,"
               "\"lut_psnr_db\":%.3f,\"rpmsg_replay_drops\":%u,\"xvp_mock_queues\":%u,"
               "\"xvp_mock_submit_ok\":true,\"xvp_mock_handshake_ok\":true}\n",
               xring_vdsp_version_str(), metrics.max_abs_err, metrics.psnr_db,
               rwin.replay_drops, XRING_VDSP_XVP_DEFAULT_QUEUES);
    } else {
        printf("SELFTEST PASS version=%s lut_max_err=%u psnr=%.3f replay_drops=%u xvp_mock_queues=%u xvp_mock_submit=1 xvp_mock_handshake=1\n",
               xring_vdsp_version_str(), metrics.max_abs_err, metrics.psnr_db,
               rwin.replay_drops, XRING_VDSP_XVP_DEFAULT_QUEUES);
    }

    free(bin_buf);
    free(cube_buf);
    free(tile);
    xring_vdsp_lut3d_free(&lut_rt);
    xring_vdsp_lut3d_free(&lut);
    return 0;

fail:
    fprintf(stderr, "error: selftest failed: %s\n", xring_vdsp_strerror(rc));
    free(bin_buf);
    free(cube_buf);
    free(tile);
    xring_vdsp_lut3d_free(&lut_rt);
    xring_vdsp_lut3d_free(&lut);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage();
        return 2;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("xring-vdsp-ctl %s\n", xring_vdsp_version_str());
        return 0;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(argv[1], "lut-validate") == 0)
        return cmd_lut_validate(argc - 2, argv + 2);
    if (strcmp(argv[1], "lut-convert") == 0)
        return cmd_lut_convert(argc - 2, argv + 2);
    if (strcmp(argv[1], "lut-apply") == 0)
        return cmd_lut_apply(argc - 2, argv + 2);
    if (strcmp(argv[1], "rpmsg-inspect") == 0)
        return cmd_rpmsg_inspect(argc - 2, argv + 2);
    if (strcmp(argv[1], "rpmsg-encode") == 0)
        return cmd_rpmsg_encode(argc - 2, argv + 2);
    if (strcmp(argv[1], "plugin-check") == 0)
        return cmd_plugin_check(argc - 2, argv + 2);
    if (strcmp(argv[1], "plugin-pack") == 0)
        return cmd_plugin_pack(argc - 2, argv + 2);
    if (strcmp(argv[1], "probe-dev") == 0)
        return cmd_probe_dev(argc - 2, argv + 2);
    if (strcmp(argv[1], "handshake") == 0)
        return cmd_handshake(argc - 2, argv + 2);
    if (strcmp(argv[1], "pil-run") == 0)
        return cmd_pil_run(argc - 2, argv + 2);
    if (strcmp(argv[1], "submit-xrp") == 0)
        return cmd_submit_xrp(argc - 2, argv + 2);
    if (strcmp(argv[1], "selftest") == 0)
        return cmd_selftest(argc - 2, argv + 2);

    fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
    print_usage();
    return 2;
}
