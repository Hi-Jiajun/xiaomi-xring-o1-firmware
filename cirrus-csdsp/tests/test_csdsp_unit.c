/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_csdsp_unit.c - L1 unit, boundary, adversarial parser, I/O security,
 * and multi-threaded TSan concurrency test suite for libxring_csdsp.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_csdsp.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

static int g_checks = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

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

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void patch_open_meta_crc(uint8_t *buf, size_t len)
{
    const char *needle = "crc32=0x";
    size_t i;
    for (i = 0u; i + 16u <= len; ++i) {
        if (memcmp(buf + i, needle, 8u) == 0) {
            size_t hex_off = i + 8u;
            uint32_t c;
            char hex[9];
            memcpy(buf + hex_off, "00000000", 8u);
            c = xring_csdsp_crc32(buf, len);
            snprintf(hex, sizeof(hex), "%08x", c);
            memcpy(buf + hex_off, hex, 8u);
            return;
        }
    }
    CHECK(0 && "crc32=0x trailer not found");
}

static void test_math_and_crc(void)
{
    int i;
    double max_sin = 0.0, max_cos = 0.0, max_exp = 0.0, max_sqrt = 0.0;
    const char *vec = "123456789";
    uint32_t c1, c2;

    for (i = -1000; i <= 1000; ++i) {
        double x = (double)i * 0.037;
        double es = fabs(xring_csdsp_sin(x) - sin(x));
        double ec = fabs(xring_csdsp_cos(x) - cos(x));
        if (es > max_sin) max_sin = es;
        if (ec > max_cos) max_cos = ec;
    }
    CHECK(max_sin < 1.0e-12);
    CHECK(max_cos < 1.0e-12);

    /* Large argument trig check (multi-second haptic carrier phase). */
    for (i = 1; i <= 20; ++i) {
        double x = (double)i * 1234.5678;
        CHECK(fabs(xring_csdsp_sin(x) - sin(x)) < 1.0e-11);
        CHECK(fabs(xring_csdsp_cos(x) - cos(x)) < 1.0e-11);
    }

    for (i = -200; i <= 200; ++i) {
        double x = (double)i * 0.1;
        double ref = exp(x);
        double got = xring_csdsp_exp(x);
        double rel = fabs(got - ref) / (ref > 1.0e-300 ? ref : 1.0);
        if (rel > max_exp) max_exp = rel;
    }
    CHECK(max_exp < 1.0e-12);
    CHECK(xring_csdsp_exp(-800.0) == 0.0);
    CHECK(isinf(xring_csdsp_exp(800.0)));
    CHECK(isnan(xring_csdsp_sin(NAN)));
    CHECK(isnan(xring_csdsp_cos(INFINITY)));
    CHECK(isnan(xring_csdsp_sqrt(-1.0)));
    CHECK(xring_csdsp_sqrt(0.0) == 0.0);

    for (i = -40; i <= 40; ++i) {
        double x = pow(1.73, (double)i);
        double ref = sqrt(x);
        double rel = fabs(xring_csdsp_sqrt(x) - ref) / ref;
        if (rel > max_sqrt) max_sqrt = rel;
    }
    CHECK(max_sqrt < 1.0e-14);
    /* Subnormal sqrt check */
    CHECK(fabs(xring_csdsp_sqrt(1.0e-314) - sqrt(1.0e-314)) < 1.0e-170);

    CHECK(fabs(xring_csdsp_db_to_linear(0.0) - 1.0) < 1.0e-14);
    CHECK(fabs(xring_csdsp_db_to_linear(-6.0) - pow(10.0, -0.3)) < 1.0e-13);
    CHECK(fabs(xring_csdsp_db_to_linear(-20.0) - 0.1) < 1.0e-14);

    c1 = xring_csdsp_crc32((const uint8_t *)vec, 9u);
    CHECK(c1 == 0xCBF43926u);
    c2 = xring_csdsp_crc32_update(0u, (const uint8_t *)vec, 4u);
    c2 = xring_csdsp_crc32_update(c2, (const uint8_t *)vec + 4u, 5u);
    CHECK(c2 == c1);
    CHECK(strcmp(xring_csdsp_version_str(), XRING_CSDSP_VERSION_STR) == 0);

    /* Extreme finite trig arguments must converge without stalling, and strerror(INT_MIN) must not UB. */
    {
        double s_big = xring_csdsp_sin(1.0e200);
        double c_big = xring_csdsp_cos(-1.0e300);
        double snz = xring_csdsp_sqrt(-0.0);
        double fv = 0.0;
        CHECK(isfinite(s_big) && s_big >= -1.0 && s_big <= 1.0);
        CHECK(isfinite(c_big) && c_big >= -1.0 && c_big <= 1.0);
        CHECK(snz == 0.0 && signbit(snz));
        CHECK(strcmp(xring_csdsp_strerror(INT_MIN), "runtime error") == 0);
        CHECK(xring_csdsp_parse_f64_strict("999.0", NAN, NAN, &fv) == -EINVAL);
        CHECK(xring_csdsp_parse_f64_strict("999.0", 0.0, NAN, &fv) == -EINVAL);
        CHECK(xring_csdsp_parse_f64_strict("0,707", 0.0, 2.0, &fv) == -EINVAL);
        /* Finite subnormal & underflow parity (matches vdsp-xrp & isp-overlay); overflow still -ERANGE */
        CHECK(xring_csdsp_parse_f64_strict("-1e-320", -24.0, 0.0, &fv) == 0 && fv <= 0.0);
        CHECK(xring_csdsp_parse_f64_strict("1e-320", -24.0, 0.0, &fv) == -ERANGE);
        CHECK(xring_csdsp_parse_f64_strict("1e-400", 0.0, 1.0, &fv) == 0 && fv == 0.0 && !signbit(fv));
        CHECK(xring_csdsp_parse_f64_strict("-1e-400", -1.0, 1.0, &fv) == 0 && fv == 0.0 && !signbit(fv));
        CHECK(xring_csdsp_parse_f64_strict("1e400", -1.0e300, 1.0e300, &fv) == -ERANGE);
    }
}

static void test_rbj_biquad(void)
{
    xring_biquad_f64_t bq;
    xring_biquad_q21_t q21;
    int t;

    for (t = XRING_BIQUAD_FLAT; t <= XRING_BIQUAD_ALLPASS; ++t) {
        double g = (t == XRING_BIQUAD_PEAKING || t == XRING_BIQUAD_LOWSHELF ||
                    t == XRING_BIQUAD_HIGHSHELF) ? -6.0 : 0.0;
        CHECK(xring_csdsp_biquad_design_rbj((xring_biquad_type_t)t, 48000u,
                                            1000.0, 0.7071, g, &bq) == 0);
        CHECK(xring_csdsp_biquad_is_stable(bq.a1, bq.a2));
        CHECK(xring_csdsp_biquad_quantize_q21(&bq, &q21) == 0);
        CHECK(xring_csdsp_biquad_is_stable((double)q21.a1 / XRING_CSDSP_Q21_SCALE,
                                           (double)q21.a2 / XRING_CSDSP_Q21_SCALE));
    }

    /* Peaking -6 dB at 1 kHz yields |H|^2 ~= 0.25119 at center, ~= 1.0 at DC. */
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_PEAKING, 48000u,
                                        1000.0, 1.5, -6.0, &bq) == 0);
    {
        double m_center = xring_csdsp_biquad_mag_sq(&bq, 2.0 * XRING_CSDSP_PI * 1000.0 / 48000.0);
        double m_dc = xring_csdsp_biquad_mag_sq(&bq, 0.0);
        CHECK(fabs(m_center - pow(10.0, -0.6)) < 1.0e-10);
        CHECK(fabs(m_dc - 1.0) < 1.0e-12);
    }

    /* Notch at 2 kHz zeroes response at 2 kHz. */
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_NOTCH, 48000u,
                                        2000.0, 4.0, 0.0, &bq) == 0);
    CHECK(xring_csdsp_biquad_mag_sq(&bq, 2.0 * XRING_CSDSP_PI * 2000.0 / 48000.0) < 1.0e-20);

    /* Strict rejection of positive gain (> 0.0 dB), Nyquist, NaN, unstable poles. */
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_PEAKING, 48000u, 1000.0, 1.0, 0.001, &bq) == -ERANGE);
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_FLAT, 48000u, 1000.0, 1.0, 0.1, &bq) == -ERANGE);
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, 23900.0, 0.707, 0.0, &bq) == -ERANGE);
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, 1000.0, 0.05, 0.0, &bq) == -ERANGE);
    CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, NAN, 0.707, 0.0, &bq) == -EINVAL);
    CHECK(!xring_csdsp_biquad_is_stable(-2.0, 1.0));
    CHECK(!xring_csdsp_biquad_is_stable(0.0, 1.0));
    CHECK(xring_csdsp_biquad_is_stable(1.9, 0.95));
    CHECK(!xring_csdsp_biquad_is_stable(1.96, 0.95));
    CHECK(!xring_csdsp_biquad_is_stable(-1.96, 0.95));
    CHECK(!xring_csdsp_biquad_is_stable(NAN, 0.0));
}

static void test_wmfw_v1_v2_v3_roundtrip_and_neg(void)
{
    const uint8_t cores[3] = {XRING_WMFW_CORE_ADSP1, XRING_WMFW_CORE_ADSP2, XRING_WMFW_CORE_HALO};
    const uint8_t vers[3]  = {XRING_WMFW_VER_1, XRING_WMFW_VER_2, XRING_WMFW_VER_3};
    int k;

    for (k = 0; k < 3; ++k) {
        xring_wmfw_coeff_spec_t ctls[3];
        xring_wmfw_alg_spec_t aspec;
        uint8_t *alg_buf = NULL, *fw = NULL;
        size_t alg_len = 0u, fw_len = 0u;
        uint8_t mem_words[8] = {0, 1, 2, 3, 4, 5, 6, 7};
        uint8_t vbst_ok[4] = {0, 0, 0, 0x2Du};
        xring_wmfw_region_spec_t regs[4];
        xring_wmfw_build_spec_t bspec;
        xring_csdsp_summary_t sum;
        char err[256];

        memset(ctls, 0, sizeof(ctls));
        ctls[0].offset = 0u;
        ctls[0].mem_type = (cores[k] == XRING_WMFW_CORE_ADSP1) ? XRING_WMFW_ADSP1_DM : XRING_WMFW_ADSP2_XM;
        ctls[0].name = "CTRL_A";
        ctls[0].descr = "Byte control";
        ctls[0].ctl_type = XRING_WMFW_CTL_TYPE_BYTES;
        ctls[0].flags = XRING_WMFW_CTL_FLAG_READABLE | XRING_WMFW_CTL_FLAG_WRITEABLE;
        ctls[0].len = 4u;

        ctls[1].offset = 4u;
        ctls[1].mem_type = ctls[0].mem_type;
        ctls[1].name = "EVT_B";
        ctls[1].descr = "Host event";
        ctls[1].ctl_type = XRING_WMFW_CTL_TYPE_HOSTEVENT;
        ctls[1].flags = XRING_WMFW_CTL_FLAG_SYS | XRING_WMFW_CTL_FLAG_VOLATILE |
                        XRING_WMFW_CTL_FLAG_READABLE | XRING_WMFW_CTL_FLAG_WRITEABLE;
        ctls[1].len = 4u;

        ctls[2].offset = 8u;
        ctls[2].mem_type = ctls[0].mem_type;
        ctls[2].name = "ACK_C";
        ctls[2].descr = "Acked control";
        ctls[2].ctl_type = XRING_WMFW_CTL_TYPE_ACKED;
        ctls[2].flags = XRING_WMFW_CTL_FLAG_VOLATILE | XRING_WMFW_CTL_FLAG_READABLE |
                        XRING_WMFW_CTL_FLAG_WRITEABLE;
        ctls[2].len = 4u;

        aspec.alg_id = XRING_CS35L43_ALG_ID_PROTECT_LITE;
        aspec.name = "SAFE_ALG";
        aspec.descr = "Independent unit test alg";
        aspec.coeffs = ctls;
        aspec.coeff_count = 3u;

        CHECK(xring_csdsp_encode_wmfw_alg_data(vers[k], &aspec, &alg_buf, &alg_len) == 0);

        memset(regs, 0, sizeof(regs));
        regs[0].type = XRING_WMFW_NAME_TEXT;
        regs[0].data = (const uint8_t *)"unit_fw";
        regs[0].len = 7u;
        regs[1].type = XRING_WMFW_ALGORITHM_DATA;
        regs[1].data = alg_buf;
        regs[1].len = alg_len;
        regs[2].type = (cores[k] == XRING_WMFW_CORE_ADSP1) ? XRING_WMFW_ADSP1_DM : XRING_WMFW_ADSP2_XM;
        regs[2].offset = 16u;
        regs[2].data = mem_words;
        regs[2].len = sizeof(mem_words);
        regs[3].type = XRING_WMFW_ABSOLUTE;
        regs[3].offset = XRING_CIRRUS_REG_VBST_CTL_1;
        regs[3].data = vbst_ok;
        regs[3].len = 4u;

        memset(&bspec, 0, sizeof(bspec));
        bspec.core = cores[k];
        bspec.ver = vers[k];
        bspec.api_rev = (cores[k] == XRING_WMFW_CORE_HALO) ? 0x0300u : 0x0100u;
        bspec.xm = 64u;
        bspec.dm = 64u;
        bspec.timestamp = 1764806400ULL;
        bspec.write_crc32 = true;
        bspec.regions = regs;
        bspec.region_count = 4u;

        CHECK(xring_csdsp_build_wmfw(&bspec, &fw, &fw_len) == 0);
        CHECK(xring_csdsp_inspect_auto(fw, fw_len, XRING_CSDSP_TARGET_CS35L43,
                                       XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                       &sum, err, sizeof(err)) == 0);
        CHECK(sum.kind == XRING_CSDSP_CONTAINER_WMFW);
        CHECK(sum.core == cores[k]);
        CHECK(sum.format_ver == vers[k]);
        CHECK(sum.header_len == ((cores[k] == XRING_WMFW_CORE_ADSP1) ? 36u : 40u));
        CHECK(sum.alg_count == 1u);
        CHECK(sum.coeff_count == 3u);
        CHECK(sum.checksum_present && sum.checksum_valid);
        CHECK(strcmp(sum.name, "unit_fw") == 0);

        /* Flip every single byte of HALO v3 WMFW and assert rejection! */
        if (k == 2) {
            size_t b;
            for (b = 0u; b < fw_len; ++b) {
                fw[b] ^= 0x01u;
                CHECK(xring_csdsp_parse_wmfw(fw, fw_len, XRING_CSDSP_TARGET_AUTO,
                                             XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                             NULL, err, sizeof(err)) != 0);
                fw[b] ^= 0x01u;
            }
        }

        /* Truncation check */
        CHECK(xring_csdsp_parse_wmfw(fw, fw_len - 1u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW ||
              xring_csdsp_parse_wmfw(fw, fw_len - 1u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        CHECK(xring_csdsp_parse_wmfw(fw, 8u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);

        /* VBST_CTL_1 > 64% (0x2E) in WMFW rejected even without CRC */
        free(fw);
        fw = NULL;
        vbst_ok[3] = 0x2Eu;
        bspec.write_crc32 = false;
        CHECK(xring_csdsp_build_wmfw(&bspec, &fw, &fw_len) == -ERANGE);

        /* Overlapping memory regions rejected */
        vbst_ok[3] = 0x2Du;
        regs[3].type = regs[2].type;
        regs[3].offset = 17u; /* 1 word later, overlaps 2-word region at 16 */
        regs[3].len = 4u;
        CHECK(xring_csdsp_build_wmfw(&bspec, &fw, &fw_len) == -EEXIST);

        free(alg_buf);
    }

    /* Core/version mismatches and bad header lengths. */
    {
        uint8_t bad[48];
        memset(bad, 0, sizeof(bad));
        memcpy(bad, "NOPE", 4u);
        CHECK(xring_csdsp_inspect_auto(bad, sizeof(bad), XRING_CSDSP_TARGET_AUTO,
                                       XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        memcpy(bad, "WMFW", 4u);
        wr_le32(bad + 4u, 40u);
        bad[10] = XRING_WMFW_CORE_HALO;
        bad[11] = 2u; /* HALO requires v3 */
        CHECK(xring_csdsp_parse_wmfw(bad, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        bad[11] = 3u;
        wr_le32(bad + 4u, 44u); /* Header len mismatch */
        CHECK(xring_csdsp_parse_wmfw(bad, 44u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        /* Integer overflow region len = 0xFFFFFFFF */
        wr_le32(bad + 4u, 40u);
        wr_le32(bad + 40u, (uint32_t)XRING_WMFW_INFO_TEXT << 24);
        wr_le32(bad + 44u, 0xFFFFFFFFu);
        CHECK(xring_csdsp_parse_wmfw(bad, 48u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
    }

    /* Mixed CS40L26 + CS35L43 alg IDs in WMFW cannot hijack VBST ceiling from 0x2D to 0x5A. */
    {
        xring_wmfw_alg_spec_t a40 = {XRING_CS40L26_ALG_ID_VIBEGEN, "A", "D", NULL, 0u};
        xring_wmfw_alg_spec_t a35 = {XRING_CS35L43_ALG_ID_PROTECT_LITE, "B", "D", NULL, 0u};
        uint8_t *b40 = NULL, *b35 = NULL, *fw = NULL;
        size_t l40 = 0u, l35 = 0u, fl = 0u;
        uint8_t v5a[4] = {0, 0, 0, 0x5Au};
        xring_wmfw_region_spec_t regs[3];
        xring_wmfw_build_spec_t bsp;
        CHECK(xring_csdsp_encode_wmfw_alg_data(3u, &a40, &b40, &l40) == 0);
        CHECK(xring_csdsp_encode_wmfw_alg_data(3u, &a35, &b35, &l35) == 0);
        memset(regs, 0, sizeof(regs));
        regs[0].type = XRING_WMFW_ALGORITHM_DATA; regs[0].data = b40; regs[0].len = l40;
        regs[1].type = XRING_WMFW_ALGORITHM_DATA; regs[1].data = b35; regs[1].len = l35;
        regs[2].type = XRING_WMFW_ABSOLUTE; regs[2].offset = XRING_CIRRUS_REG_VBST_CTL_1;
        regs[2].data = v5a; regs[2].len = 4u;
        memset(&bsp, 0, sizeof(bsp));
        bsp.core = XRING_WMFW_CORE_HALO; bsp.ver = 3u; bsp.api_rev = 0x0300u;
        bsp.regions = regs; bsp.region_count = 3u;
        CHECK(xring_csdsp_build_wmfw(&bsp, &fw, &fl) == -EINVAL);
        free(b40);
        free(b35);
    }

    /* WMFW zeroed CRC rejected when XRING_CSDSP_VAL_REQUIRE_OPEN_META is set; coeff trailing garbage rejected. */
    {
        uint8_t raw[96];
        size_t pos = 40u;
        memset(raw, 0, sizeof(raw));
        memcpy(raw, "WMFW", 4u);
        wr_le32(raw + 4u, 40u);
        wr_le16(raw + 8u, 0x0300u);
        raw[10] = XRING_WMFW_CORE_HALO;
        raw[11] = 3u;
        CHECK(xring_csdsp_parse_wmfw(raw, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                     NULL, NULL, 0u) == -EBADMSG);
        /* Build v3 alg region with 1 coeff having 4 trailing garbage bytes inside blk_size. */
        wr_le32(raw + pos, (uint32_t)XRING_WMFW_ALGORITHM_DATA << 24);
        wr_le32(raw + pos + 4u, 48u);
        wr_le32(raw + pos + 8u, XRING_CS35L43_ALG_ID_PROTECT_LITE);
        raw[pos + 12u] = 1u; raw[pos + 13u] = 'A';
        wr_le16(raw + pos + 16u, 0u);
        wr_le32(raw + pos + 20u, 1u); /* ncoeff = 1 */
        wr_le16(raw + pos + 24u, 0u);
        wr_le16(raw + pos + 26u, XRING_WMFW_ADSP2_XM);
        wr_le32(raw + pos + 28u, 24u); /* 4+4+4+8 = 20 expected, 24 has 4 garbage bytes */
        raw[pos + 32u] = 1u; raw[pos + 33u] = 'C';
        raw[pos + 36u] = 1u; raw[pos + 37u] = 'C';
        wr_le16(raw + pos + 40u, 0u);
        wr_le16(raw + pos + 44u, XRING_WMFW_CTL_TYPE_BYTES);
        wr_le16(raw + pos + 46u, XRING_WMFW_CTL_FLAG_READABLE);
        wr_le32(raw + pos + 48u, 4u);
        wr_le32(raw + pos + 52u, 0xDEADBEEFu);
        CHECK(xring_csdsp_parse_wmfw(raw, 96u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        /* Fix coeff size to 20, but inject non-zero packed-string pad byte -> still -EBADMSG. */
        wr_le32(raw + pos + 4u, 44u);
        wr_le32(raw + pos + 28u, 20u);
        raw[pos + 15u] = 0xAAu;
        CHECK(xring_csdsp_parse_wmfw(raw, 92u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        raw[pos + 15u] = 0u;
        CHECK(xring_csdsp_parse_wmfw(raw, 92u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == 0);
    }
}

static void test_cs35l43_safety_and_roundtrip(void)
{
    xring_cs35l43_cfg_t cfg, cfg_kv, cfg_json;
    uint16_t mv = 0u;
    uint8_t reg = 0u;
    uint32_t raw = 0u;
    uint8_t *b1 = NULL, *b2 = NULL, *bj = NULL;
    size_t l1 = 0u, l2 = 0u, lj = 0u, i;
    xring_csdsp_summary_t sum;
    char err[256];

    /* VBST boundary matrix: 0, 24, 64 PASS; 1, 23, 65, 100 FAIL (-ERANGE). */
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(0u, &mv, &reg) == 0 && mv == 0u && reg == 0u);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(24u, &mv, &reg) == 0 && mv == 2640u && reg == 1u);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(64u, &mv, &reg) == 0 && mv == 7040u && reg == 0x2Du);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(1u, &mv, &reg) == -ERANGE);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(23u, &mv, &reg) == -ERANGE);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(65u, &mv, &reg) == -ERANGE);
    CHECK(xring_csdsp_cs35l43_vbst_pct_to_reg(100u, &mv, &reg) == -ERANGE);

    /* calr window & exact 7.0 Ohm == 9790 check. */
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(7000u, &raw) == 0 && raw == 9790u);
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(2000u, &raw) == 0);
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(32000u, &raw) == 0);
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(0u, &raw) == -ERANGE);
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(1999u, &raw) == -ERANGE);
    CHECK(xring_csdsp_cs35l43_calr_mohm_to_raw(32001u, &raw) == -ERANGE);

    /* Boundary VBST=64% builds cleanly; VBST=65% rejected. */
    xring_csdsp_cs35l43_cfg_init_safe(&cfg);
    cfg.vbst_pct = 64u;
    cfg.master_gain_mdb = 0;
    cfg.band_count = 2u;
    cfg.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_HIGHPASS, 100.0, 0.707, 0.0};
    cfg.bands[1] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_PEAKING, 400.0, 1.2, -3.0};
    CHECK(xring_csdsp_cs35l43_build_wmdr(&cfg, &b1, &l1, err, sizeof(err)) == 0);
    CHECK(xring_csdsp_cs35l43_build_wmdr(&cfg, &b2, &l2, err, sizeof(err)) == 0);
    CHECK(l1 == l2 && memcmp(b1, b2, l1) == 0); /* Determinism R1 == R2 */
    CHECK(xring_csdsp_parse_wmdr(b1, l1, XRING_CSDSP_TARGET_CS35L43,
                                 XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                 &sum, err, sizeof(err)) == 0);
    CHECK(sum.open_vbst_pct == 64u && sum.open_vbst_mv == 7040u && sum.open_vbst_reg == 0x2Du);
    CHECK(sum.has_open_tuning && sum.open_band_or_wave_count == 2u);

    /* Flip EVERY single byte in b1 and verify validate catches 100% of positions! */
    for (i = 0u; i < l1; ++i) {
        b1[i] ^= 0x01u;
        CHECK(xring_csdsp_parse_wmdr(b1, l1, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                     NULL, err, sizeof(err)) != 0);
        b1[i] ^= 0x01u;
    }

    /* Re-signed CRC-32 attack raising VBST from 64% to 65% in X35T + meta + reg! */
    {
        uint8_t *atk = (uint8_t *)malloc(l1);
        size_t pos = 0u;
        CHECK(atk != NULL);
        memcpy(atk, b1, l1);
        for (pos = 0u; pos + 64u <= l1; ++pos) {
            if (memcmp(atk + pos, "X35T", 4u) == 0) {
                uint32_t pcrc;
                size_t plen = 64u + 2u * 40u;
                atk[pos + 8u] = 65u;
                atk[pos + 9u] = 0x2Eu;
                wr_le16(atk + pos + 10u, 7150u);
                pcrc = xring_csdsp_crc32_update(0u, atk + pos, 60u);
                pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 64u, plen - 64u);
                wr_le32(atk + pos + 60u, pcrc);
                break;
            }
        }
        patch_open_meta_crc(atk, l1);
        CHECK(xring_csdsp_parse_wmdr(atk, l1, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                     NULL, err, sizeof(err)) == -ERANGE);
        free(atk);
    }

    /* Reject VBST=65%, >0 dB master/band gain, resonant Q peak >0 dB, bad calr/temp/rms. */
    cfg.vbst_pct = 65u;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.vbst_pct = 64u;
    cfg.master_gain_mdb = 1;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.master_gain_mdb = 0;
    cfg.bands[1].gain_db = 0.05;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.bands[1].gain_db = 0.0;
    cfg.bands[0].q = 4.0; /* High-Q resonant HPF boosts > 0 dB without master attenuation */
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.master_gain_mdb = -13000; /* Now net response stays <= 0 dB */
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == 0);
    cfg.calr_mohm = 0u;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.calr_mohm = 7000u;
    cfg.max_temp_mc = 110001u;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.max_temp_mc = 95000u;
    cfg.rms_limit_mw = 2501u;
    CHECK(xring_csdsp_cs35l43_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);

    /* KV vs JSON equivalence produces bit-for-bit identical WMDR .bin. */
    {
        const char *kv =
            "profile_name = eq_test\n"
            "vbst_pct = 50\n"
            "master_gain_mdb = -2000\n"
            "calr_mohm = 7000\n"
            "[band]\n"
            "type = peaking\n"
            "freq_hz = 500.0\n"
            "q = 1.25\n"
            "gain_db = -3.0\n";
        const char *js =
            "{\"profile_name\":\"eq_test\",\"vbst_pct\":50,"
            "\"master_gain_mdb\":-2000,\"calr_mohm\":7000,"
            "\"bands\":[{\"type\":\"peaking\",\"freq_hz\":500.0,"
            "\"q\":1.25,\"gain_db\":-3.0}]}";
        uint8_t *bk = NULL;
        size_t lk = 0u;
        CHECK(xring_csdsp_cs35l43_parse_config(kv, strlen(kv), &cfg_kv, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs35l43_parse_config(js, strlen(js), &cfg_json, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cfg_kv, &bk, &lk, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cfg_json, &bj, &lj, err, sizeof(err)) == 0);
        CHECK(lk == lj && memcmp(bk, bj, lk) == 0);
        free(bk);
        free(bj);
    }

        /* Tiny positive float master_gain_db rejected; duplicate/unknown/non-ASCII/bad-JSON rejected. */
    {
        const char *tiny_pos = "master_gain_db = 0.0001\n";
        const char *dup_key = "vbst_pct = 50\nvbst_pct = 50\n";
        const char *unk_key = "bogus = 1\n";
        const char bad_utf[16] = "vbst_pct = \x80\n";
        const char *bad_js_unq = "{\"profile_name\": flat}";
        const char *bad_js_str = "{\"vbst_pct\": \"50\"}";
        CHECK(xring_csdsp_cs35l43_parse_config(tiny_pos, strlen(tiny_pos), &cfg_kv, err, sizeof(err)) == -ERANGE);
        CHECK(xring_csdsp_cs35l43_parse_config(dup_key, strlen(dup_key), &cfg_kv, err, sizeof(err)) == -EINVAL);
        CHECK(xring_csdsp_cs35l43_parse_config(unk_key, strlen(unk_key), &cfg_kv, err, sizeof(err)) == -EINVAL);
        CHECK(xring_csdsp_cs35l43_parse_config(bad_utf, strlen(bad_utf), &cfg_kv, err, sizeof(err)) == -EBADMSG);
        /* Subnormal non-positive gain accepted, subnormal positive gain rejected; bare CR rejected, CRLF ok */
        {
            const char *sub_neg = "profile_name = sub_neg\n[band]\ntype = peaking\nfreq_hz = 500.0\nq = 1.0\ngain_db = -1e-320\n";
            const char *sub_pos = "profile_name = sub_pos\n[band]\ntype = peaking\nfreq_hz = 500.0\nq = 1.0\ngain_db = 1e-320\n";
            const char *cr_lead = "\rvbst_pct = 50\n";
            const char *cr_mid  = "vbst_pct\r = \r50\n";
            const char *cr_eof  = "vbst_pct = 50\r";
            const char *cr_cmt  = "# cmt\r\nvbst_pct = 50\r";
            const char *crlf_ok = "# cmt\r\nvbst_pct = 50\r\n";
            const char *c40_crlf_ok =
                "# cmt\r\nvbst_pct = 50\r\n[wave]\r\nkind = click\r\n"
                "amplitude_pct = 40\r\nduty_cycle_pct = 40\r\nduration_ms = 10\r\n";
            xring_cs40l26_cfg_t c40_cr;
            CHECK(xring_csdsp_cs35l43_parse_config(sub_neg, strlen(sub_neg), &cfg_kv, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_cs35l43_parse_config(sub_pos, strlen(sub_pos), &cfg_kv, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_cs35l43_parse_config(cr_lead, strlen(cr_lead), &cfg_kv, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs35l43_parse_config(cr_mid, strlen(cr_mid), &cfg_kv, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs35l43_parse_config(cr_eof, strlen(cr_eof), &cfg_kv, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs35l43_parse_config(cr_cmt, strlen(cr_cmt), &cfg_kv, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs35l43_parse_config(crlf_ok, strlen(crlf_ok), &cfg_kv, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_cs40l26_parse_config(cr_lead, strlen(cr_lead), &c40_cr, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs40l26_parse_config(cr_mid, strlen(cr_mid), &c40_cr, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs40l26_parse_config(cr_eof, strlen(cr_eof), &c40_cr, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_cs40l26_parse_config(c40_crlf_ok, strlen(c40_crlf_ok), &c40_cr, err, sizeof(err)) == 0);
        }
        CHECK(xring_csdsp_cs35l43_parse_config(bad_js_unq, strlen(bad_js_unq), &cfg_kv, err, sizeof(err)) == -EINVAL);
        CHECK(xring_csdsp_cs35l43_parse_config(bad_js_str, strlen(bad_js_str), &cfg_kv, err, sizeof(err)) == -EINVAL);
        {
            const char *bad_js_cases[] = {
                "{\"emit_vbst_reg\": 1}",
                "{\"emit_vbst_reg\": 0}",
                "{\"vbst_pct\": 050}",
                "{\"master_gain_mdb\": +0}",
                "{\"fw_ver\": 0x071602}",
                "{\"bands\": [{\"type\": \"peaking\", \"freq_hz\": .5}]}",
                "{\"bands\": [{bad}]}",
            };
            size_t bi;
            for (bi = 0u; bi < sizeof(bad_js_cases) / sizeof(bad_js_cases[0]); ++bi) {
                err[0] = '\0';
                CHECK(xring_csdsp_cs35l43_parse_config(bad_js_cases[bi], strlen(bad_js_cases[bi]),
                                                       &cfg_kv, err, sizeof(err)) == -EINVAL);
                CHECK(err[0] != '\0');
            }
        }
    }

    /* Sub-milli Q/freq input canonicalizes consistently so round-trip RBJ reconstruction passes. */
    {
        xring_cs35l43_cfg_t cm;
        uint8_t *bm = NULL;
        size_t lm = 0u;
        xring_csdsp_cs35l43_cfg_init_safe(&cm);
        cm.sample_rate_hz = 192000u;
        cm.band_count = 1u;
        cm.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_PEAKING, 42123.4567, 0.10049, -6.00049};
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cm, &bm, &lm, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_parse_wmdr(bm, lm, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                     NULL, err, sizeof(err)) == 0);
        free(bm);
        /* 192 kHz high-band resonant spike caught (> 22.4 kHz). */
        cm.master_gain_mdb = 0;
        cm.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_HIGHPASS, 65000.0, 2.5, 0.0};
        CHECK(xring_csdsp_cs35l43_validate_cfg(&cm, err, sizeof(err)) == -ERANGE);
    }

    /* Forged <= 0 dB coefficients inside FLAT band caught by RBJ reconstruction parity (-EBADMSG). */
    {
        uint8_t *atk = (uint8_t *)malloc(l1);
        size_t pos;
        CHECK(atk != NULL);
        memcpy(atk, b1, l1);
        for (pos = 0u; pos + 64u + 40u <= l1; ++pos) {
            if (memcmp(atk + pos, "X35T", 4u) == 0) {
                uint8_t *bp = atk + pos + 64u;
                uint32_t pcrc;
                size_t plen = 64u + 2u * 40u;
                wr_le32(bp + 0u, XRING_BIQUAD_FLAT);
                wr_le32(bp + 4u, 0u);
                wr_le32(bp + 8u, 0u);
                wr_le32(bp + 12u, 0u);
                pcrc = xring_csdsp_crc32_update(0u, atk + pos, 60u);
                pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 64u, plen - 64u);
                wr_le32(atk + pos + 60u, pcrc);
                break;
            }
        }
        patch_open_meta_crc(atk, l1);
        CHECK(xring_csdsp_parse_wmdr(atk, l1, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                     NULL, err, sizeof(err)) == -EBADMSG);
        free(atk);
    }

    /* Re-signed attack stripping ABSOLUTE 0x3800 while X35T.flags emit_vbst_reg=1 rejected (-ERANGE). */
    {
        uint8_t *stripped = (uint8_t *)malloc(l1);
        size_t pos = 16u, wpos = 16u;
        CHECK(stripped != NULL);
        memcpy(stripped, b1, 16u);
        while (pos < l1) {
            uint16_t bt = (uint16_t)(b1[pos + 2u] | ((uint16_t)b1[pos + 3u] << 8));
            uint32_t bl = rd_le32(b1 + pos + 16u);
            size_t step = 20u + (((size_t)bl + 3u) & ~(size_t)3u);
            if (bt != XRING_WMDR_TYPE_ABSOLUTE) {
                memcpy(stripped + wpos, b1 + pos, step);
                wpos += step;
            }
            pos += step;
        }
        patch_open_meta_crc(stripped, wpos);
        CHECK(xring_csdsp_parse_wmdr(stripped, wpos, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                     NULL, err, sizeof(err)) == -ERANGE);
        free(stripped);
    }

    /* FLAT band with huge finite freq_hz/q must canonicalize to 0 without float-cast UB. */
    {
        xring_cs35l43_cfg_t cf;
        uint8_t *bf = NULL;
        size_t lf = 0u;
        xring_csdsp_cs35l43_cfg_init_safe(&cf);
        cf.band_count = 1u;
        cf.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_FLAT, 1.0e20, 1.0e15, 0.0};
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cf, &bf, &lf, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_parse_wmdr(bf, lf, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == 0);
        free(bf);
    }

    /* High-Q lowshelf overshoot & re-signed narrow Q=22 resonant spike caught by analytical pole peak. */
    {
        xring_cs35l43_cfg_t cs;
        xring_biquad_f64_t spike;
        xring_biquad_q21_t sq;
        uint8_t *bs = NULL;
        size_t ls = 0u, pos;
        xring_csdsp_cs35l43_cfg_init_safe(&cs);
        cs.master_gain_mdb = 0;
        cs.band_count = 1u;
        cs.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_LOWSHELF, 1234.56, 10.0, -6.0};
        CHECK(xring_csdsp_cs35l43_validate_cfg(&cs, err, sizeof(err)) == -ERANGE);

        cs.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_PEAKING, 1000.0, 1.0, -6.0};
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cs, &bs, &ls, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, 1337.42, 22.0, 0.0, &spike) == 0);
        CHECK(xring_csdsp_biquad_quantize_q21(&spike, &sq) == 0);
        for (pos = 0u; pos + 64u + 40u <= ls; ++pos) {
            if (memcmp(bs + pos, "X35T", 4u) == 0) {
                uint8_t *bp = bs + pos + 64u;
                uint32_t pcrc;
                wr_le32(bp + 16u, (uint32_t)sq.b0);
                wr_le32(bp + 20u, (uint32_t)sq.b1);
                wr_le32(bp + 24u, (uint32_t)sq.b2);
                wr_le32(bp + 28u, (uint32_t)sq.a1);
                wr_le32(bp + 32u, (uint32_t)sq.a2);
                pcrc = xring_csdsp_crc32_update(0u, bs + pos, 60u);
                pcrc = xring_csdsp_crc32_update(pcrc, bs + pos + 64u, 40u);
                wr_le32(bs + pos + 60u, pcrc);
                break;
            }
        }
        patch_open_meta_crc(bs, ls);
        CHECK(xring_csdsp_parse_wmdr(bs, ls, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -ERANGE);
        free(bs);
    }

    /* ALL-P0-08 regression: cascaded high-Q inter-pole peak (fs=48000 Hz, two Q=24 LPFs at
     * 970 Hz & 1000 Hz, band gain 0 dB, master gain -51 dB -> +0.49255 dB at ~982.75 Hz)
     * MUST be rejected on config parse, validate_cfg, build_wmdr, AND re-signed WMDR readback,
     * while the safely attenuated -52 dB variant (-0.51 dB peak) MUST pass end-to-end. */
    {
        xring_cs35l43_cfg_t cc;
        xring_biquad_f64_t bq0, bq1, qbqs[2];
        xring_biquad_q21_t q0, q1;
        double peak_sq = 0.0, peak_omega = 0.0, peak_hz = 0.0, peak_db = 0.0;
        double master51 = xring_csdsp_db_to_linear(-51.0);
        uint8_t *w_ok = NULL, *w_bad = NULL;
        size_t l_ok = 0u, l_bad = 0u, pos = 0u;
        const char *bad_kv =
            "profile_name = cascade_interpole_ce\n"
            "sample_rate_hz = 48000\n"
            "vbst_pct = 50\n"
            "master_gain_mdb = -51000\n"
            "calr_mohm = 7000\n"
            "[band]\n"
            "type = lowpass\n"
            "freq_hz = 970.0\n"
            "q = 24.0\n"
            "gain_db = 0.0\n"
            "[band]\n"
            "type = lowpass\n"
            "freq_hz = 1000.0\n"
            "q = 24.0\n"
            "gain_db = 0.0\n";
        const char *bad_json =
            "{\"profile_name\":\"cascade_interpole_ce\",\"sample_rate_hz\":48000,"
            "\"vbst_pct\":50,\"master_gain_mdb\":-51000,\"calr_mohm\":7000,"
            "\"bands\":["
            "{\"type\":\"lowpass\",\"freq_hz\":970.0,\"q\":24.0,\"gain_db\":0.0},"
            "{\"type\":\"lowpass\",\"freq_hz\":1000.0,\"q\":24.0,\"gain_db\":0.0}]}";

        /* Direct quantized cascade upper-bound verification around 982.75 Hz. */
        CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, 970.0, 24.0, 0.0, &bq0) == 0);
        CHECK(xring_csdsp_biquad_design_rbj(XRING_BIQUAD_LOWPASS, 48000u, 1000.0, 24.0, 0.0, &bq1) == 0);
        CHECK(xring_csdsp_biquad_quantize_q21(&bq0, &q0) == 0);
        CHECK(xring_csdsp_biquad_quantize_q21(&bq1, &q1) == 0);
        qbqs[0] = (xring_biquad_f64_t){
            (double)q0.b0 / XRING_CSDSP_Q21_SCALE, (double)q0.b1 / XRING_CSDSP_Q21_SCALE,
            (double)q0.b2 / XRING_CSDSP_Q21_SCALE, (double)q0.a1 / XRING_CSDSP_Q21_SCALE,
            (double)q0.a2 / XRING_CSDSP_Q21_SCALE
        };
        qbqs[1] = (xring_biquad_f64_t){
            (double)q1.b0 / XRING_CSDSP_Q21_SCALE, (double)q1.b1 / XRING_CSDSP_Q21_SCALE,
            (double)q1.b2 / XRING_CSDSP_Q21_SCALE, (double)q1.a1 / XRING_CSDSP_Q21_SCALE,
            (double)q1.a2 / XRING_CSDSP_Q21_SCALE
        };
        CHECK(xring_csdsp_biquad_cascade_max_mag_sq(qbqs, 2u, master51 * master51, 1.0,
                                                    &peak_sq, &peak_omega) == -ERANGE);
        peak_hz = peak_omega * 48000.0 / (2.0 * XRING_CSDSP_PI);
        peak_db = 10.0 * log10(peak_sq);
        CHECK(peak_sq > 1.0 && peak_db > 0.05 && peak_hz > 970.0 && peak_hz < 1000.0);

        /* Verify exact 982.75 Hz magnitude matches Codex +0.49255 dB counterexample. */
        {
            double om982 = 2.0 * XRING_CSDSP_PI * 982.75 / 48000.0;
            double h982 = master51 * master51 *
                          xring_csdsp_biquad_mag_sq(&qbqs[0], om982) *
                          xring_csdsp_biquad_mag_sq(&qbqs[1], om982);
            double db982 = 10.0 * log10(h982);
            CHECK(db982 > 0.45 && db982 < 0.55);
        }

        /* Generation path: parse_config (KV + JSON), validate_cfg, and build_wmdr MUST reject. */
        CHECK(xring_csdsp_cs35l43_parse_config(bad_kv, strlen(bad_kv), &cc, err, sizeof(err)) == -ERANGE);
        CHECK(xring_csdsp_cs35l43_parse_config(bad_json, strlen(bad_json), &cc, err, sizeof(err)) == -ERANGE);

        xring_csdsp_cs35l43_cfg_init_safe(&cc);
        cc.sample_rate_hz = 48000u;
        cc.master_gain_mdb = -51000;
        cc.band_count = 2u;
        cc.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_LOWPASS, 970.0, 24.0, 0.0};
        cc.bands[1] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_LOWPASS, 1000.0, 24.0, 0.0};
        CHECK(xring_csdsp_cs35l43_validate_cfg(&cc, err, sizeof(err)) == -ERANGE);
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cc, &w_bad, &l_bad, err, sizeof(err)) == -ERANGE);
        CHECK(w_bad == NULL && l_bad == 0u);

        /* Safely attenuated -52 dB variant (-0.51 dB peak) MUST build and validate cleanly. */
        cc.master_gain_mdb = -52000;
        CHECK(xring_csdsp_cs35l43_validate_cfg(&cc, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs35l43_build_wmdr(&cc, &w_ok, &l_ok, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_parse_wmdr(w_ok, l_ok, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                     NULL, err, sizeof(err)) == 0);

        /* Readback path: forge a valid-CRC WMDR raising master_gain_mdb to -51000 -> MUST reject! */
        {
            uint8_t *atk = (uint8_t *)malloc(l_ok);
            bool found = false;
            CHECK(atk != NULL);
            memcpy(atk, w_ok, l_ok);
            for (pos = 0u; pos + 64u + 2u * 40u <= l_ok; ++pos) {
                if (memcmp(atk + pos, "X35T", 4u) == 0) {
                    size_t plen = 64u + 2u * 40u;
                    int32_t m51 = -51000;
                    uint32_t u51 = 0u, pcrc;
                    memcpy(&u51, &m51, sizeof(u51));
                    wr_le32(atk + pos + 16u, u51);
                    pcrc = xring_csdsp_crc32_update(0u, atk + pos, 60u);
                    pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 64u, plen - 64u);
                    wr_le32(atk + pos + 60u, pcrc);
                    found = true;
                    break;
                }
            }
            CHECK(found);
            patch_open_meta_crc(atk, l_ok);
            CHECK(xring_csdsp_cs35l43_validate_open_payload(
                      atk + pos, 64u + 2u * 40u, NULL, NULL, NULL, NULL, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_parse_wmdr(atk, l_ok, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                         NULL, err, sizeof(err)) == -ERANGE);
            free(atk);
        }
        free(w_ok);

        /* Direct cascade checker negative & edge checks: unstable pole, 0-band, strict 1.0 ceiling,
         * and millidecibel Codex boundary (-51.489 dB / -51.492 dB reject vs -51.493 dB pass). */
        {
            xring_biquad_f64_t unst = {1.0, 0.0, 0.0, 0.0, 1.0};
            xring_biquad_f64_t flat0 = {1.0, 0.0, 0.0, 0.0, 0.0};
            double m_edge = xring_csdsp_db_to_linear(-51.48);
            double m_rej = xring_csdsp_db_to_linear(-51.489);
            double m_rej_tight = xring_csdsp_db_to_linear(-51.492);
            double m_ok = xring_csdsp_db_to_linear(-51.493);
            double pk_mdb = 0.0, om_mdb = 0.0, db_mdb = 0.0;
            uint8_t *w_mdb = NULL;
            size_t l_mdb = 0u;
            xring_cs35l43_cfg_t c_zero;
            uint8_t *w_zero = NULL;
            size_t l_zero = 0u;
            const char *mdb_rej_kv =
                "profile_name = cascade_mdb_rej\n"
                "sample_rate_hz = 48000\n"
                "vbst_pct = 50\n"
                "master_gain_mdb = -51489\n"
                "calr_mohm = 7000\n"
                "[band]\ntype = lowpass\nfreq_hz = 970.0\nq = 24.0\ngain_db = 0.0\n"
                "[band]\ntype = lowpass\nfreq_hz = 1000.0\nq = 24.0\ngain_db = 0.0\n";
            const char *mdb_rej_tight_kv =
                "profile_name = cascade_mdb_rej_51492\n"
                "sample_rate_hz = 48000\n"
                "vbst_pct = 50\n"
                "master_gain_mdb = -51492\n"
                "calr_mohm = 7000\n"
                "[band]\ntype = lowpass\nfreq_hz = 970.0\nq = 24.0\ngain_db = 0.0\n"
                "[band]\ntype = lowpass\nfreq_hz = 1000.0\nq = 24.0\ngain_db = 0.0\n";
            const char *mdb_ok_kv =
                "profile_name = cascade_mdb_ok\n"
                "sample_rate_hz = 48000\n"
                "vbst_pct = 50\n"
                "master_gain_mdb = -51493\n"
                "calr_mohm = 7000\n"
                "[band]\ntype = lowpass\nfreq_hz = 970.0\nq = 24.0\ngain_db = 0.0\n"
                "[band]\ntype = lowpass\nfreq_hz = 1000.0\nq = 24.0\ngain_db = 0.0\n";

            const char *mdb_rej_json =
                "{\"profile_name\":\"cascade_mdb_rej\",\"sample_rate_hz\":48000,"
                "\"vbst_pct\":50,\"master_gain_db\":-51.489,\"calr_mohm\":7000,"
                "\"bands\":["
                "{\"type\":\"lowpass\",\"freq_hz\":970.0,\"q\":24.0,\"gain_db\":0.0},"
                "{\"type\":\"lowpass\",\"freq_hz\":1000.0,\"q\":24.0,\"gain_db\":0.0}]}";
            const char *mdb_rej_tight_json =
                "{\"profile_name\":\"cascade_mdb_rej_51492\",\"sample_rate_hz\":48000,"
                "\"vbst_pct\":50,\"master_gain_db\":-51.492,\"calr_mohm\":7000,"
                "\"bands\":["
                "{\"type\":\"lowpass\",\"freq_hz\":970.0,\"q\":24.0,\"gain_db\":0.0},"
                "{\"type\":\"lowpass\",\"freq_hz\":1000.0,\"q\":24.0,\"gain_db\":0.0}]}";
            const char *mdb_ok_json =
                "{\"profile_name\":\"cascade_mdb_ok\",\"sample_rate_hz\":48000,"
                "\"vbst_pct\":50,\"master_gain_db\":-51.493,\"calr_mohm\":7000,"
                "\"bands\":["
                "{\"type\":\"lowpass\",\"freq_hz\":970.0,\"q\":24.0,\"gain_db\":0.0},"
                "{\"type\":\"lowpass\",\"freq_hz\":1000.0,\"q\":24.0,\"gain_db\":0.0}]}";

            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(&unst, 1u, 1.0, 1.0, NULL, NULL) == -ERANGE);
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(NULL, 0u, 1.0, 1.0, NULL, NULL) == 0);
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(NULL, 0u, 1.0001, 1.0, NULL, NULL) == -ERANGE);
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(&flat0, 1u, 1.0, 1.0, &pk_mdb, NULL) == 0);
            CHECK(pk_mdb <= 1.0);
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(qbqs, 2u, m_edge * m_edge, 1.0,
                                                        &peak_sq, &peak_omega) == -ERANGE);

            /* Exact 0.0 dB configs (0-band, FLAT, ALLPASS) pass strict <= 1.0; tiny Q2.21 overshoot rejected. */
            xring_csdsp_cs35l43_cfg_init_safe(&c_zero);
            c_zero.master_gain_mdb = 0;
            c_zero.band_count = 0u;
            CHECK(xring_csdsp_cs35l43_build_wmdr(&c_zero, &w_zero, &l_zero, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_parse_wmdr(w_zero, l_zero, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                         NULL, err, sizeof(err)) == 0);
            free(w_zero); w_zero = NULL; l_zero = 0u;

            c_zero.band_count = 1u;
            c_zero.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_FLAT, 0.0, 0.0, 0.0};
            CHECK(xring_csdsp_cs35l43_build_wmdr(&c_zero, &w_zero, &l_zero, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_parse_wmdr(w_zero, l_zero, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                         NULL, err, sizeof(err)) == 0);
            free(w_zero); w_zero = NULL; l_zero = 0u;

            c_zero.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_ALLPASS, 1000.0, 0.707, 0.0};
            CHECK(xring_csdsp_cs35l43_build_wmdr(&c_zero, &w_zero, &l_zero, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_parse_wmdr(w_zero, l_zero, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                         NULL, err, sizeof(err)) == 0);
            free(w_zero); w_zero = NULL; l_zero = 0u;

            /* Quantized LP 1kHz Q=0.707 at 0 dB has +0.000264 dB Q2.21 overshoot -> strictly rejected. */
            c_zero.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_LOWPASS, 1000.0, 0.707, 0.0};
            CHECK(xring_csdsp_cs35l43_validate_cfg(&c_zero, err, sizeof(err)) == -ERANGE);

            /* Codex millidecibel boundary: -51.489 dB (+0.003545 dB peak) MUST reject on gen & readback. */
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(qbqs, 2u, m_rej * m_rej, 1.0,
                                                        &pk_mdb, &om_mdb) == -ERANGE);
            CHECK(pk_mdb > 1.0);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_rej_kv, strlen(mdb_rej_kv),
                                                   &cc, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_rej_json, strlen(mdb_rej_json),
                                                   &cc, err, sizeof(err)) == -ERANGE);
            cc.master_gain_mdb = -51489;
            CHECK(xring_csdsp_cs35l43_validate_cfg(&cc, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_cs35l43_build_wmdr(&cc, &w_bad, &l_bad, err, sizeof(err)) == -ERANGE);
            CHECK(w_bad == NULL && l_bad == 0u);

            /* Tighter 1-millidecibel boundary: -51.492 dB (+0.000545 dB peak) MUST also reject (-ERANGE). */
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(qbqs, 2u, m_rej_tight * m_rej_tight, 1.0,
                                                        &pk_mdb, &om_mdb) == -ERANGE);
            CHECK(pk_mdb > 1.0);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_rej_tight_kv, strlen(mdb_rej_tight_kv),
                                                   &cc, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_rej_tight_json, strlen(mdb_rej_tight_json),
                                                   &cc, err, sizeof(err)) == -ERANGE);
            cc.master_gain_mdb = -51492;
            CHECK(xring_csdsp_cs35l43_validate_cfg(&cc, err, sizeof(err)) == -ERANGE);
            CHECK(xring_csdsp_cs35l43_build_wmdr(&cc, &w_bad, &l_bad, err, sizeof(err)) == -ERANGE);
            CHECK(w_bad == NULL && l_bad == 0u);

            /* Codex millidecibel boundary: -51.493 dB (-0.000455 dB peak) MUST pass on gen & readback. */
            CHECK(xring_csdsp_biquad_cascade_max_mag_sq(qbqs, 2u, m_ok * m_ok, 1.0,
                                                        &pk_mdb, &om_mdb) == 0);
            db_mdb = 10.0 * log10(pk_mdb);
            CHECK(pk_mdb <= 1.0 && db_mdb > -0.001 && db_mdb < 0.0);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_ok_kv, strlen(mdb_ok_kv),
                                                   &cc, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_cs35l43_parse_config(mdb_ok_json, strlen(mdb_ok_json),
                                                   &cc, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_cs35l43_validate_cfg(&cc, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_cs35l43_build_wmdr(&cc, &w_mdb, &l_mdb, err, sizeof(err)) == 0);
            CHECK(xring_csdsp_parse_wmdr(w_mdb, l_mdb, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                         NULL, err, sizeof(err)) == 0);

            /* Forged valid-CRC WMDR readback raising master_gain_mdb from -51493 to -51489 or -51492 -> -ERANGE. */
            {
                const int32_t forged_gains[2] = {-51489, -51492};
                size_t fg;
                for (fg = 0u; fg < 2u; ++fg) {
                    uint8_t *atk_mdb = (uint8_t *)malloc(l_mdb);
                    bool found_mdb = false;
                    size_t p_mdb = 0u;
                    CHECK(atk_mdb != NULL);
                    memcpy(atk_mdb, w_mdb, l_mdb);
                    for (p_mdb = 0u; p_mdb + 64u + 2u * 40u <= l_mdb; ++p_mdb) {
                        if (memcmp(atk_mdb + p_mdb, "X35T", 4u) == 0) {
                            size_t plen = 64u + 2u * 40u;
                            int32_t m_b = forged_gains[fg];
                            uint32_t u_b = 0u, pcrc;
                            memcpy(&u_b, &m_b, sizeof(u_b));
                            wr_le32(atk_mdb + p_mdb + 16u, u_b);
                            pcrc = xring_csdsp_crc32_update(0u, atk_mdb + p_mdb, 60u);
                            pcrc = xring_csdsp_crc32_update(pcrc, atk_mdb + p_mdb + 64u, plen - 64u);
                            wr_le32(atk_mdb + p_mdb + 60u, pcrc);
                            found_mdb = true;
                            break;
                        }
                    }
                    CHECK(found_mdb);
                    patch_open_meta_crc(atk_mdb, l_mdb);
                    CHECK(xring_csdsp_cs35l43_validate_open_payload(
                              atk_mdb + p_mdb, 64u + 2u * 40u, NULL, NULL, NULL, NULL,
                              err, sizeof(err)) == -ERANGE);
                    CHECK(xring_csdsp_parse_wmdr(
                              atk_mdb, l_mdb, XRING_CSDSP_TARGET_CS35L43,
                              XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                              NULL, err, sizeof(err)) == -ERANGE);
                    free(atk_mdb);
                }
            }
            free(w_mdb);
        }
    }

    free(b1);
    free(b2);
}

static void test_cs40l26_safety_and_waves(void)
{
    xring_cs40l26_cfg_t cfg, cfg_kv, cfg_js;
    uint16_t mv = 0u;
    uint8_t reg = 0u;
    uint8_t *b1 = NULL, *b2 = NULL;
    size_t l1 = 0u, l2 = 0u;
    xring_csdsp_summary_t sum;
    char err[256];
    int k;

    /* VBST boundary matrix: 0, 23, 64 PASS; 22, 65, 100 FAIL (-ERANGE). */
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(0u, &mv, &reg) == 0 && mv == 0u && reg == 0u);
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(23u, &mv, &reg) == 0 && mv == 2530u && reg == 1u);
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(64u, &mv, &reg) == 0 && mv == 7040u && reg == 0x5Au);
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(22u, &mv, &reg) == -ERANGE);
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(65u, &mv, &reg) == -ERANGE);
    CHECK(xring_csdsp_cs40l26_vbst_pct_to_reg(100u, &mv, &reg) == -ERANGE);

    /* Synthesize all 4 kinds at maximum safe 64% boundary. */
    xring_csdsp_cs40l26_cfg_init_safe(&cfg);
    cfg.vbst_pct = 64u;
    cfg.emit_vbst_reg = true;
    cfg.wave_count = 4u;
    for (k = 0; k < 4; ++k) {
        int16_t *pcm = NULL;
        size_t n = 0u, s;
        uint32_t peak = 0u, rms = 0u;
        int32_t dc = 0;
        int64_t sum_s = 0;

        cfg.waves[k].wave_id = (uint16_t)k;
        cfg.waves[k].kind = (xring_haptic_wave_kind_t)(k + 1);
        cfg.waves[k].amplitude_pct = 64u;
        cfg.waves[k].duty_cycle_pct = 64u;
        cfg.waves[k].duration_ms = 14u;
        cfg.waves[k].gap_ms = (cfg.waves[k].kind == XRING_WAVE_DOUBLE_CLICK) ? 25u : 0u;
        cfg.waves[k].brake_ms = 4u;
        cfg.waves[k].f0_hz = 130.0;

        CHECK(xring_csdsp_cs40l26_synth_wave(&cfg.waves[k], 8000u, 130.0,
                                             &pcm, &n, &peak, &rms, &dc) == 0);
        CHECK(n > 16u);
        CHECK(pcm[0] == 0 && pcm[n - 1u] == 0);
        CHECK(peak > 0u && peak <= XRING_CS40L26_Q15_MAX_SAFE);
        CHECK(rms <= 6400u);
        for (s = 0u; s < n; ++s) sum_s += (int64_t)pcm[s];
        CHECK((sum_s < 0 ? -sum_s : sum_s) * 2 <= (int64_t)n); /* |DC mean| <= 0.5 LSB */
        free(pcm);
    }

    CHECK(xring_csdsp_cs40l26_build_wmdr(&cfg, &b1, &l1, err, sizeof(err)) == 0);
    CHECK(xring_csdsp_cs40l26_build_wmdr(&cfg, &b2, &l2, err, sizeof(err)) == 0);
    CHECK(l1 == l2 && memcmp(b1, b2, l1) == 0);
    CHECK(xring_csdsp_parse_wmdr(b1, l1, XRING_CSDSP_TARGET_CS40L26,
                                 XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                 &sum, err, sizeof(err)) == 0);
    CHECK(sum.open_vbst_pct == 64u && sum.open_vbst_reg == 0x5Au);
    CHECK(sum.has_open_wavetable && sum.open_band_or_wave_count == 4u);

    /* Re-signed attack injecting single PCM sample 20971 (> 64% Q1.15 max 20970) rejected! */
    {
        uint8_t *atk = (uint8_t *)malloc(l1);
        size_t pos;
        CHECK(atk != NULL);
        memcpy(atk, b1, l1);
        for (pos = 0u; pos + 48u <= l1; ++pos) {
            if (memcmp(atk + pos, "X40W", 4u) == 0) {
                uint32_t total_s = rd_le32(atk + pos + 32u);
                size_t plen = 48u + 4u * 40u + (((size_t)total_s * 2u + 3u) & ~(size_t)3u);
                size_t sample_off = pos + 48u + 4u * 40u + 4u; /* interior sample #2 */
                uint32_t pcrc;
                wr_le16(atk + sample_off, 20971u);
                pcrc = xring_csdsp_crc32_update(0u, atk + pos, 44u);
                pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 48u, plen - 48u);
                wr_le32(atk + pos + 44u, pcrc);
                break;
            }
        }
        patch_open_meta_crc(atk, l1);
        CHECK(xring_csdsp_parse_wmdr(atk, l1, XRING_CSDSP_TARGET_CS40L26,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                     NULL, err, sizeof(err)) == -ERANGE);
        free(atk);
    }

    /* Negative guardrail cases */
    cfg.vbst_pct = 65u;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.vbst_pct = 50u; /* amplitude 64 > vbst 50 rejected */
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.vbst_pct = 64u;
    cfg.waves[0].amplitude_pct = 65u;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.waves[0].amplitude_pct = 50u;
    cfg.waves[0].duty_cycle_pct = 65u;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.waves[0].duty_cycle_pct = 50u;
    cfg.waves[0].duration_ms = 251u;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.waves[0].duration_ms = 14u;
    cfg.waves[1].duration_ms = 122u; /* (122+4)*2 = 252 > 250 ms */
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.waves[1].duration_ms = 14u;
    cfg.f0_hz = 79.9;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.f0_hz = 320.1;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.f0_hz = 130.0;
    cfg.redc_mohm = 0u;
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -ERANGE);
    cfg.redc_mohm = 8600u;
    cfg.waves[1].wave_id = 0u; /* duplicate ID */
    CHECK(xring_csdsp_cs40l26_validate_cfg(&cfg, err, sizeof(err)) == -EEXIST);

    /* KV vs JSON equivalence */
    {
        const char *kv =
            "profile_name = vib_test\nvbst_pct = 54\nf0_hz = 130.0\nredc_mohm = 8600\n"
            "[wave]\nid = 0\nkind = tick\namplitude_pct = 30\nduty_cycle_pct = 30\nduration_ms = 8\n";
        const char *js =
            "{\"profile_name\":\"vib_test\",\"vbst_pct\":54,\"f0_hz\":130.0,\"redc_mohm\":8600,"
            "\"waves\":[{\"id\":0,\"kind\":\"tick\",\"amplitude_pct\":30,\"duty_cycle_pct\":30,\"duration_ms\":8}]}";
        uint8_t *bk = NULL, *bj = NULL;
        size_t lk = 0u, lj = 0u;
        CHECK(xring_csdsp_cs40l26_parse_config(kv, strlen(kv), &cfg_kv, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs40l26_parse_config(js, strlen(js), &cfg_js, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs40l26_build_wmdr(&cfg_kv, &bk, &lk, err, sizeof(err)) == 0);
        CHECK(xring_csdsp_cs40l26_build_wmdr(&cfg_js, &bj, &lj, err, sizeof(err)) == 0);
        CHECK(lk == lj && memcmp(bk, bj, lk) == 0);
        free(bk);
        free(bj);
    }

    /* Corner-box sweep across sample rates, durations, F0, amp, duty, and all 4 wave kinds. */
    {
        const uint32_t srs[3] = {4000u, 8000u, 16000u};
        const uint32_t durs[3] = {1u, 2u, 60u};
        const double f0s[3] = {80.0, 130.0, 320.0};
        size_t si, di, fi;
        for (si = 0u; si < 3u; ++si) {
            for (di = 0u; di < 3u; ++di) {
                for (fi = 0u; fi < 3u; ++fi) {
                    xring_cs40l26_wave_cfg_t w;
                    int16_t *pcm = NULL;
                    size_t n = 0u;
                    uint32_t pk = 0u, rms = 0u;
                    int32_t dc = 0;
                    memset(&w, 0, sizeof(w));
                    w.kind = (xring_haptic_wave_kind_t)(((si + di + fi) % 4u) + 1u);
                    w.amplitude_pct = (di == 0u) ? 1u : 64u;
                    w.duty_cycle_pct = (fi == 0u) ? 1u : 64u;
                    w.duration_ms = durs[di];
                    w.gap_ms = (w.kind == XRING_WAVE_DOUBLE_CLICK) ? 5u : 0u;
                    w.brake_ms = (di == 2u) ? 10u : 0u;
                    w.f0_hz = f0s[fi];
                    CHECK(xring_csdsp_cs40l26_synth_wave(&w, srs[si], 130.0,
                                                         &pcm, &n, &pk, &rms, &dc) == 0);
                    CHECK(pcm[0] == 0 && pcm[n - 1u] == 0);
                    CHECK(pk <= XRING_CS40L26_Q15_MAX_SAFE);
                    CHECK(rms <= w.duty_cycle_pct * 100u + 1u);
                    CHECK(dc >= -500 && dc <= 500);
                    free(pcm);
                }
            }
        }
    }

    /* Strict JSON typing, negative/NaN wave f0_hz, and non-double-click gap_ms checks. */
    {
        const char *bad_js_cases[] = {
            "{\"profile_name\": bare, \"waves\":[]}",
            "{\"emit_vbst_reg\": 1, \"waves\":[]}",
            "{\"vbst_pct\": 058, \"waves\":[]}",
            "{\"fw_ver\": 0x07024e, \"waves\":[]}",
            "{\"waves\": [{\"kind\": \"click\", \"f0_hz\": +130.0}]}",
        };
        size_t bi;
        xring_cs40l26_cfg_t cf_bad;
        int16_t *pcm = NULL;
        size_t pn = 0u;
        for (bi = 0u; bi < sizeof(bad_js_cases) / sizeof(bad_js_cases[0]); ++bi) {
            err[0] = '\0';
            CHECK(xring_csdsp_cs40l26_parse_config(bad_js_cases[bi], strlen(bad_js_cases[bi]),
                                                   &cfg_js, err, sizeof(err)) == -EINVAL);
            CHECK(err[0] != '\0');
        }
        xring_csdsp_cs40l26_cfg_init_safe(&cf_bad);
        cf_bad.wave_count = 1u;
        cf_bad.waves[0] = (xring_cs40l26_wave_cfg_t){0u, XRING_WAVE_CLICK, 40u, 40u, 10u, 0u, 0u, -50.0};
        CHECK(xring_csdsp_cs40l26_validate_cfg(&cf_bad, err, sizeof(err)) == -ERANGE);
        CHECK(xring_csdsp_cs40l26_synth_wave(&cf_bad.waves[0], 8000u, 130.0,
                                             &pcm, &pn, NULL, NULL, NULL) == -ERANGE);
        cf_bad.waves[0].f0_hz = NAN;
        CHECK(xring_csdsp_cs40l26_validate_cfg(&cf_bad, err, sizeof(err)) == -ERANGE);
        CHECK(xring_csdsp_cs40l26_synth_wave(&cf_bad.waves[0], 8000u, 130.0,
                                             &pcm, &pn, NULL, NULL, NULL) == -ERANGE);
        cf_bad.waves[0].f0_hz = 130.0;
        cf_bad.waves[0].gap_ms = 10u;
        CHECK(xring_csdsp_cs40l26_synth_wave(&cf_bad.waves[0], 8000u, 130.0,
                                             &pcm, &pn, NULL, NULL, NULL) == -EINVAL);
        /* Explicit 0.0 inherits default f0_hz. */
        cf_bad.waves[0].gap_ms = 0u;
        cf_bad.waves[0].f0_hz = 0.0;
        CHECK(xring_csdsp_cs40l26_synth_wave(&cf_bad.waves[0], 8000u, 130.0,
                                             &pcm, &pn, NULL, NULL, NULL) == 0);
        free(pcm);
    }

    /* Re-signed X40W attacks: forged sample_count > duration_ms, active double-click gap, forged max_dur. */
    {
        uint8_t *pay = NULL;
        uint32_t sr = 4000u, scnt = 4000u, s; /* 1000 ms claimed as 1 ms */
        size_t plen = 48u + 40u + (size_t)scnt * 2u;
        uint64_t sum_sq = 0u;
        uint32_t rms_x100, pcrc;
        pay = (uint8_t *)calloc(1u, plen);
        CHECK(pay != NULL);
        memcpy(pay, "X40W", 4u);
        wr_le16(pay + 4u, 1u);
        wr_le16(pay + 6u, XRING_CS40L26_WT_TYPE_V6_PCM);
        wr_le32(pay + 8u, sr);
        pay[12] = 64u; pay[13] = 0x5Au; wr_le16(pay + 14u, 7040u);
        wr_le32(pay + 16u, 64u);
        wr_le32(pay + 20u, 130000u);
        wr_le32(pay + 24u, 8600u);
        wr_le16(pay + 28u, 1u);
        wr_le16(pay + 30u, 0u);
        wr_le32(pay + 32u, scnt);
        wr_le32(pay + 36u, 1u);
        for (s = 1u; s + 1u < scnt; ++s) {
            int16_t v = (s & 1u) ? 10000 : -10000;
            uint16_t u;
            memcpy(&u, &v, 2u);
            wr_le16(pay + 88u + (size_t)s * 2u, u);
            sum_sq += 10000ULL * 10000ULL;
        }
        rms_x100 = (uint32_t)((sqrt((double)sum_sq / (double)scnt) / 32767.0) * 10000.0 + 0.5);
        wr_le16(pay + 48u, 0u);
        wr_le16(pay + 50u, XRING_WAVE_CLICK);
        pay[52] = 64u; pay[53] = 64u;
        wr_le16(pay + 54u, 1u); /* claims 1 ms while scnt=4000 (1000 ms) */
        wr_le32(pay + 60u, 130000u);
        wr_le32(pay + 64u, 0u);
        wr_le32(pay + 68u, scnt);
        wr_le32(pay + 72u, 10000u);
        wr_le32(pay + 76u, rms_x100);
        pcrc = xring_csdsp_crc32_update(0u, pay, 44u);
        pcrc = xring_csdsp_crc32_update(pcrc, pay + 48u, plen - 48u);
        wr_le32(pay + 44u, pcrc);
        CHECK(xring_csdsp_cs40l26_validate_open_payload(pay, plen, NULL, NULL, NULL, NULL,
                                                        err, sizeof(err)) == -ERANGE);
        free(pay);

        /* Active non-zero sample pair inside double-click silent gap -> -ERANGE. */
        {
            uint8_t *atk = (uint8_t *)malloc(l1);
            size_t pos;
            CHECK(atk != NULL);
            memcpy(atk, b1, l1);
            for (pos = 0u; pos + 48u <= l1; ++pos) {
                if (memcmp(atk + pos, "X40W", 4u) == 0) {
                    uint32_t total_s = rd_le32(atk + pos + 32u);
                    size_t xlen = 48u + 4u * 40u + (((size_t)total_s * 2u + 3u) & ~(size_t)3u);
                    const uint8_t *d1 = atk + pos + 48u + 40u; /* wave[1] is double-click */
                    uint32_t off1 = rd_le32(d1 + 16u);
                    uint8_t *pcm1 = atk + pos + 48u + 4u * 40u + (size_t)off1 * 2u;
                    /* dur=14ms (112) + brk=4ms (32) = 144; gap is [144..344). */
                    wr_le16(pcm1 + 160u * 2u, 100u);
                    wr_le16(pcm1 + 161u * 2u, (uint16_t)(int16_t)-100);
                    pcrc = xring_csdsp_crc32_update(0u, atk + pos, 44u);
                    pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 48u, xlen - 48u);
                    wr_le32(atk + pos + 44u, pcrc);
                    break;
                }
            }
            patch_open_meta_crc(atk, l1);
            CHECK(xring_csdsp_parse_wmdr(atk, l1, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                         NULL, err, sizeof(err)) == -ERANGE);
            free(atk);
        }

        /* Header max_dur lowered below wave duration -> -EBADMSG. */
        {
            uint8_t *atk = (uint8_t *)malloc(l1);
            size_t pos;
            CHECK(atk != NULL);
            memcpy(atk, b1, l1);
            for (pos = 0u; pos + 48u <= l1; ++pos) {
                if (memcmp(atk + pos, "X40W", 4u) == 0) {
                    uint32_t total_s = rd_le32(atk + pos + 32u);
                    size_t xlen = 48u + 4u * 40u + (((size_t)total_s * 2u + 3u) & ~(size_t)3u);
                    wr_le32(atk + pos + 36u, 1u);
                    pcrc = xring_csdsp_crc32_update(0u, atk + pos, 44u);
                    pcrc = xring_csdsp_crc32_update(pcrc, atk + pos + 48u, xlen - 48u);
                    wr_le32(atk + pos + 44u, pcrc);
                    break;
                }
            }
            patch_open_meta_crc(atk, l1);
            CHECK(xring_csdsp_parse_wmdr(atk, l1, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE,
                                         NULL, err, sizeof(err)) == -EBADMSG);
            free(atk);
        }
    }

    free(b1);
    free(b2);
}

static void test_wmdr_adversarial(void)
{
    /* Unaligned text block rejected under STRICT_ALIGN, accepted under INSPECT. */
    uint8_t raw[16u + 20u + 8u];
    xring_csdsp_summary_t sum;
    memset(raw, 0, sizeof(raw));
    memcpy(raw, "WMDR", 4u);
    wr_le32(raw + 4u, 16u);
    wr_le32(raw + 8u, 0x0107024Eu); /* rev=1 */
    wr_le32(raw + 12u, 0x04030000u); /* core=HALO */
    wr_le16(raw + 18u, XRING_WMDR_TYPE_NAME_TEXT);
    wr_le32(raw + 32u, 5u); /* unaligned text length 5, padded to 8 */
    memcpy(raw + 36u, "hello", 5u);

    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw), XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw), XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, &sum, NULL, 0u) == 0);
    CHECK(sum.unaligned_text_blocks == 1u && strcmp(sum.name, "hello") == 0);
    /* Truncated padding byte rejected; non-zero padding byte rejected. */
    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw) - 1u, XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EOVERFLOW);
    raw[43] = 0x01u;
    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw), XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EBADMSG);
    raw[43] = 0x00u;

    /* Non-ASCII text rejected */
    raw[37] = 0xE2u;
    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw), XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EBADMSG);
    raw[37] = 'e';

    /* Unaligned memory block ALWAYS rejected even in inspect mode */
    wr_le16(raw + 18u, XRING_WMFW_ADSP2_XM);
    CHECK(xring_csdsp_parse_wmdr(raw, sizeof(raw), XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EINVAL);

    /* Invalid WMDR rev=3 rejected */
    wr_le32(raw + 8u, 0x0307024Eu);
    wr_le32(raw + 32u, 4u);
    CHECK(xring_csdsp_parse_wmdr(raw, 40u, XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EINVAL);

    /* Overlapping WMDR blocks rejected by BOTH build_wmdr (fail-closed) and parse_wmdr. */
    {
        uint8_t d[8] = {1,2,3,4,5,6,7,8};
        xring_wmdr_block_spec_t blks[2];
        xring_wmdr_build_spec_t sp;
        uint8_t *out = NULL;
        size_t olen = 0u;
        uint8_t wire[16u + 20u + 8u + 20u + 4u];
        memset(blks, 0, sizeof(blks));
        blks[0].type = XRING_WMFW_ADSP2_XM;
        blks[0].offset = 0x10u;
        blks[0].alg_id = 0x1234u;
        blks[0].sr = 48000u;
        blks[0].data = d;
        blks[0].len = 8u;
        blks[1] = blks[0];
        blks[1].offset = 0x14u;
        blks[1].len = 4u;
        sp.rev = 2u;
        sp.fw_ver = 0x010203u;
        sp.core = XRING_WMFW_CORE_ADSP2;
        sp.api_rev = XRING_WMDR_API_REV_ADSP2;
        sp.blocks = blks;
        sp.block_count = 2u;
        CHECK(xring_csdsp_build_wmdr(&sp, &out, &olen) == -EEXIST);
        sp.block_count = 0u;
        CHECK(xring_csdsp_build_wmdr(&sp, &out, &olen) == -EINVAL);

        memset(wire, 0, sizeof(wire));
        memcpy(wire, "WMDR", 4u);
        wr_le32(wire + 4u, 16u);
        wr_le32(wire + 8u, 0x02010203u);
        wr_le32(wire + 12u, 0x02000500u);
        wr_le16(wire + 16u, 0x10u); wr_le16(wire + 18u, XRING_WMFW_ADSP2_XM);
        wr_le32(wire + 20u, 0x1234u); wr_le32(wire + 28u, 48000u); wr_le32(wire + 32u, 8u);
        wr_le16(wire + 44u, 0x14u); wr_le16(wire + 46u, XRING_WMFW_ADSP2_XM);
        wr_le32(wire + 48u, 0x1234u); wr_le32(wire + 56u, 96000u); wr_le32(wire + 60u, 4u);
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EEXIST);

        /* Core/type incompatibility: ADSP1 with HALO_PM_PACKED rejected. */
        wr_le32(wire + 12u, 0x01000100u);
        wr_le16(wire + 18u, XRING_WMFW_HALO_PM_PACKED);
        CHECK(xring_csdsp_parse_wmdr(wire, 44u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);

        /* ABSOLUTE overlap across different alg_id rejected (cs_dsp ignores alg_id for reg=offset). */
        wr_le32(wire + 12u, 0x04030000u);
        wr_le16(wire + 16u, 0x3800u); wr_le16(wire + 18u, XRING_WMDR_TYPE_ABSOLUTE);
        wr_le32(wire + 20u, 0x1111u); wr_le32(wire + 32u, 4u);
        wire[39] = 0x10u;
        wr_le16(wire + 40u, 0x3800u); wr_le16(wire + 42u, XRING_WMDR_TYPE_ABSOLUTE);
        wr_le32(wire + 44u, 0x2222u); wr_le32(wire + 56u, 4u);
        wire[63] = 0x2Du;
        CHECK(xring_csdsp_parse_wmdr(wire, 64u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EEXIST);
    }

    /* Raw ABSOLUTE VBST_CTL_1 0x5A allowed for CS40L26, rejected for CS35L43 (max 0x2D). */
    {
        uint8_t reg_val[4] = {0, 0, 0, 0x5Au};
        xring_wmdr_block_spec_t blk;
        xring_wmdr_build_spec_t sp;
        uint8_t *out = NULL;
        size_t olen = 0u;
        memset(&blk, 0, sizeof(blk));
        blk.type = XRING_WMDR_TYPE_ABSOLUTE;
        blk.offset = XRING_CIRRUS_REG_VBST_CTL_1;
        blk.alg_id = XRING_CS40L26_ALG_ID_VIBEGEN;
        blk.data = reg_val;
        blk.len = 4u;
        sp.rev = 1u;
        sp.fw_ver = XRING_CS40L26_FW_VER_DEFAULT;
        sp.core = XRING_WMFW_CORE_HALO;
        sp.api_rev = XRING_WMDR_API_REV_HALO;
        sp.blocks = &blk;
        sp.block_count = 1u;
        CHECK(xring_csdsp_build_wmdr(&sp, &out, &olen) == 0);
        CHECK(xring_csdsp_parse_wmdr(out, olen, XRING_CSDSP_TARGET_CS40L26,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == 0);
        out[olen - 1u] = 0x5Bu; /* > 64% (7050 mV > 7040 mV) */
        CHECK(xring_csdsp_parse_wmdr(out, olen, XRING_CSDSP_TARGET_CS40L26,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
        free(out);
    }

    /* Empty 16-byte header-only WMDR rejected (matches Linux cs_dsp.c:2215). */
    CHECK(xring_csdsp_parse_wmdr(raw, 16u, XRING_CSDSP_TARGET_AUTO,
                                 XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, NULL, 0u) == -EOVERFLOW);

    /* Unaligned ABSOLUTE write at 0x37FE overlapping VBST_CTL_1 (0x3800) rejected. */
    {
        uint8_t d8[8] = {0, 0, 0, 0x10, 0, 0, 0xFF, 0};
        uint8_t wire[16u + 20u + 8u];
        xring_wmdr_block_spec_t blk;
        xring_wmdr_build_spec_t sp;
        uint8_t *out = NULL;
        size_t olen = 0u;
        memset(&blk, 0, sizeof(blk));
        blk.type = XRING_WMDR_TYPE_ABSOLUTE;
        blk.offset = 0x37FEu;
        blk.alg_id = XRING_CS35L43_ALG_ID_PROTECT_LITE;
        blk.data = d8;
        blk.len = 8u;
        sp.rev = 1u;
        sp.fw_ver = XRING_CS35L43_FW_VER_DEFAULT;
        sp.core = XRING_WMFW_CORE_HALO;
        sp.api_rev = XRING_WMDR_API_REV_HALO;
        sp.blocks = &blk;
        sp.block_count = 1u;
        CHECK(xring_csdsp_build_wmdr(&sp, &out, &olen) == -ERANGE);

        memset(wire, 0, sizeof(wire));
        memcpy(wire, "WMDR", 4u);
        wr_le32(wire + 4u, 16u);
        wr_le32(wire + 8u, 0x01071602u);
        wr_le32(wire + 12u, 0x04030000u);
        wr_le16(wire + 16u, 0x37FEu);
        wr_le16(wire + 18u, XRING_WMDR_TYPE_ABSOLUTE);
        wr_le32(wire + 20u, XRING_CS35L43_ALG_ID_PROTECT_LITE);
        wr_le32(wire + 32u, 8u);
        memcpy(wire + 36u, d8, 8u);
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
    }

    /* VBST_CTL_1 (0x3800) non-zero upper bits / LE-swapped value rejected; VBST_CTL_2 (0x3804) audited. */
    {
        uint8_t wire[16u + 20u + 4u];
        uint8_t upper_bits[4] = {0x00, 0x00, 0x01, 0x2Du};
        xring_wmdr_block_spec_t blk;
        xring_wmdr_build_spec_t sp;
        uint8_t *out = NULL;
        size_t olen = 0u;
        memset(&blk, 0, sizeof(blk));
        blk.type = XRING_WMDR_TYPE_ABSOLUTE;
        blk.offset = XRING_CIRRUS_REG_VBST_CTL_1;
        blk.alg_id = XRING_CS35L43_ALG_ID_PROTECT_LITE;
        blk.data = upper_bits;
        blk.len = 4u;
        sp.rev = 1u;
        sp.fw_ver = XRING_CS35L43_FW_VER_DEFAULT;
        sp.core = XRING_WMFW_CORE_HALO;
        sp.api_rev = XRING_WMDR_API_REV_HALO;
        sp.blocks = &blk;
        sp.block_count = 1u;
        CHECK(xring_csdsp_build_wmdr(&sp, &out, &olen) == -ERANGE);

        memset(wire, 0, sizeof(wire));
        memcpy(wire, "WMDR", 4u);
        wr_le32(wire + 4u, 16u);
        wr_le32(wire + 8u, 0x01071602u);
        wr_le32(wire + 12u, 0x04030000u);
        wr_le16(wire + 16u, XRING_CIRRUS_REG_VBST_CTL_1);
        wr_le16(wire + 18u, XRING_WMDR_TYPE_ABSOLUTE);
        wr_le32(wire + 20u, XRING_CS35L43_ALG_ID_PROTECT_LITE);
        wr_le32(wire + 32u, 4u);
        memcpy(wire + 36u, upper_bits, 4u);
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
        wire[36] = 0x2Eu; wire[38] = 0x00u; wire[39] = 0x00u;
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);

        /* VBST_CTL_2 (0x3804): clearing BST_CTL_LIM_EN (0x04) or setting BST_CTL_EXT_EN (0x100) rejected. */
        wr_le16(wire + 16u, XRING_CIRRUS_REG_VBST_CTL_2);
        wire[36] = 0x00u; wire[37] = 0x00u; wire[38] = 0x00u; wire[39] = 0x00u; /* LIM_EN=0 */
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
        wire[38] = 0x01u; wire[39] = 0x04u; /* EXT_EN=1, LIM_EN=1 */
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
        wire[38] = 0x00u; wire[39] = 0x04u; /* LIM_EN=1, EXT_EN=0 -> allowed */
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == 0);
        /* Unaligned overlap of VBST_CTL_2 at 0x3806 rejected. */
        wr_le16(wire + 16u, 0x3806u);
        CHECK(xring_csdsp_parse_wmdr(wire, sizeof(wire), XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -ERANGE);
    }

    /* XRING_CSDSP_V1 trailer without matching X35T/X40W payload rejected (-EBADMSG). */
    {
        const char *meta = "XRING_CSDSP_V1;target=cs35l43;vbst_pct=50;vbst_mv=5500;vbst_reg=0x1e;crc32=0x00000000";
        size_t mlen = strlen(meta);
        size_t mpad = (mlen + 3u) & ~(size_t)3u;
        size_t wlen = 16u + 20u + mpad;
        uint8_t *w = (uint8_t *)calloc(1u, wlen);
        CHECK(w != NULL);
        memcpy(w, "WMDR", 4u);
        wr_le32(w + 4u, 16u);
        wr_le32(w + 8u, 0x01071602u);
        wr_le32(w + 12u, 0x04030000u);
        wr_le16(w + 18u, XRING_WMDR_TYPE_INFO_TEXT);
        wr_le32(w + 32u, (uint32_t)mpad);
        memcpy(w + 36u, meta, mlen);
        patch_open_meta_crc(w, wlen);
        CHECK(xring_csdsp_parse_wmdr(w, wlen, XRING_CSDSP_TARGET_CS35L43,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE | XRING_CSDSP_VAL_REQUIRE_OPEN_META,
                                     NULL, NULL, 0u) == -EBADMSG);
        free(w);
    }

    /* WMFW 0xF2 ALGORITHM_DATA region with 4 trailing garbage bytes rejected. */
    {
        xring_wmfw_alg_spec_t aspec = {XRING_CS35L43_ALG_ID_PROTECT_LITE, "A", "B", NULL, 0u};
        uint8_t *ab = NULL, *ab_pad = NULL, *fw = NULL;
        size_t al = 0u, fl = 0u;
        xring_wmfw_region_spec_t reg;
        xring_wmfw_build_spec_t bsp;
        CHECK(xring_csdsp_encode_wmfw_alg_data(3u, &aspec, &ab, &al) == 0);
        ab_pad = (uint8_t *)calloc(1u, al + 4u);
        CHECK(ab_pad != NULL);
        memcpy(ab_pad, ab, al);
        memset(&reg, 0, sizeof(reg));
        reg.type = XRING_WMFW_ALGORITHM_DATA;
        reg.data = ab_pad;
        reg.len = al + 4u;
        memset(&bsp, 0, sizeof(bsp));
        bsp.core = XRING_WMFW_CORE_HALO;
        bsp.ver = 3u;
        bsp.api_rev = 0x0300u;
        bsp.regions = &reg;
        bsp.region_count = 1u;
        CHECK(xring_csdsp_build_wmfw(&bsp, &fw, &fl) == -EBADMSG);
        free(ab);
        free(ab_pad);
    }

    /* Additional adversarial malformed/truncated WMFW & WMDR headers and overflowing block lengths */
    {
        uint8_t wbuf[64];
        size_t tlen;
        memset(wbuf, 0, sizeof(wbuf));
        /* Truncated WMFW headers: 0B, 1B, 4B, 11B, 12B, 35B (ADSP1), 39B (HALO) */
        memcpy(wbuf, "WMFW", 4u);
        wr_le32(wbuf + 4u, 40u);
        wbuf[10] = XRING_WMFW_CORE_HALO;
        wbuf[11] = 3u;
        for (tlen = 0u; tlen < 40u; ++tlen) {
            if (tlen == 0u || tlen == 1u || tlen == 4u || tlen == 11u ||
                tlen == 12u || tlen == 35u || tlen == 39u) {
                CHECK(xring_csdsp_parse_wmfw(wbuf, tlen, XRING_CSDSP_TARGET_AUTO,
                                             XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
            }
        }
        /* Invalid WMFW core=99 and mismatched ADSP1/v3, ADSP2/v3, HALO/v1 */
        wbuf[10] = 99u; wbuf[11] = 3u;
        CHECK(xring_csdsp_parse_wmfw(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        wbuf[10] = XRING_WMFW_CORE_ADSP1; wbuf[11] = 3u;
        CHECK(xring_csdsp_parse_wmfw(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        wbuf[10] = XRING_WMFW_CORE_ADSP2; wbuf[11] = 3u;
        CHECK(xring_csdsp_parse_wmfw(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        wbuf[10] = XRING_WMFW_CORE_HALO; wbuf[11] = 1u;
        CHECK(xring_csdsp_parse_wmfw(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        /* WMFW region length 0x80000000 and 1-byte-past-EOF */
        wbuf[11] = 3u;
        wr_le32(wbuf + 40u, (uint32_t)XRING_WMFW_ADSP2_XM << 24);
        wr_le32(wbuf + 44u, 0x80000000u);
        CHECK(xring_csdsp_parse_wmfw(wbuf, 52u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
        wr_le32(wbuf + 44u, 8u); /* only 4 bytes remain after 48B */
        CHECK(xring_csdsp_parse_wmfw(wbuf, 52u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);

        /* Truncated & malformed WMDR headers + overflowing block lengths */
        memset(wbuf, 0, sizeof(wbuf));
        memcpy(wbuf, "WMDR", 4u);
        wr_le32(wbuf + 4u, 16u);
        wr_le32(wbuf + 8u, 0x01071602u);
        wr_le32(wbuf + 12u, 0x04030000u);
        for (tlen = 0u; tlen <= 16u; tlen += 4u) {
            CHECK(xring_csdsp_parse_wmdr(wbuf, tlen, XRING_CSDSP_TARGET_AUTO,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
        }
        /* Truncated 20-byte item header (file len 24 = 16 + 8 < 36) */
        CHECK(xring_csdsp_parse_wmdr(wbuf, 24u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
        /* Bad WMDR hdr_len (0 and 0xFFFFFFFF) */
        wr_le32(wbuf + 4u, 0u);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        wr_le32(wbuf + 4u, 0xFFFFFFFFu);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EBADMSG);
        wr_le32(wbuf + 4u, 16u);
        /* Invalid WMDR core=99 */
        wr_le32(wbuf + 12u, 0x63030000u);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EINVAL);
        wr_le32(wbuf + 12u, 0x04030000u);
        /* WMDR overflowing block len: 0xFFFFFFFF, 0x7FFFFFFF, and 8 when only 4B follow */
        wr_le16(wbuf + 18u, XRING_WMDR_TYPE_NAME_TEXT);
        wr_le32(wbuf + 32u, 0xFFFFFFFFu);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
        wr_le32(wbuf + 32u, 0x7FFFFFFFu);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
        wr_le32(wbuf + 32u, 8u);
        CHECK(xring_csdsp_parse_wmdr(wbuf, 40u, XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) == -EOVERFLOW);
    }

    /* Non-POSIX LC_NUMERIC=de_DE.UTF-8 thread-local invariance for CS35L43/CS40L26 parsers */
    {
        const char *req_de = getenv("XRING_REQUIRE_DE_LOCALE");
        locale_t de_loc = newlocale(LC_NUMERIC_MASK, "de_DE.UTF-8", (locale_t)0);
        locale_t prev_loc = (locale_t)0;
        double fv = 0.0;
        xring_cs35l43_cfg_t c35;
        xring_cs40l26_cfg_t c40;
        const char *conf35 =
            "profile_name = de_loc_35\nvbst_pct = 52\ncalr_mohm = 7000\n"
            "[band]\ntype = peaking\nfreq_hz = 1234.5\nq = 0.707\ngain_db = -1.25\n";
        const char *conf35_comma =
            "profile_name = de_bad\n[band]\ntype = peaking\nfreq_hz = 1234,5\nq = 0.707\ngain_db = -1.25\n";
        const char *conf40 =
            "profile_name = de_loc_40\nvbst_pct = 58\nf0_hz = 132.5\nredc_mohm = 8600\n"
            "[wave]\nid = 0\nkind = click\namplitude_pct = 45\nduty_cycle_pct = 45\nduration_ms = 10\nf0_hz = 132.5\n";
        if (req_de && req_de[0] == '1')
            CHECK(de_loc != (locale_t)0);
        if (de_loc != (locale_t)0)
            prev_loc = uselocale(de_loc);
        CHECK(xring_csdsp_parse_f64_strict("0.707", 0.0, 2.0, &fv) == 0 && fabs(fv - 0.707) < 1e-12);
        CHECK(xring_csdsp_parse_f64_strict("0,707", 0.0, 2.0, &fv) == -EINVAL);
        CHECK(xring_csdsp_parse_f64_strict("0.5", -INFINITY, 1.0, &fv) == -EINVAL);
        CHECK(xring_csdsp_parse_f64_strict("0.5", 0.0, INFINITY, &fv) == -EINVAL);
        CHECK(xring_csdsp_cs35l43_parse_config(conf35, strlen(conf35), &c35, NULL, 0u) == 0);
        CHECK(fabs(c35.bands[0].freq_hz - 1234.5) < 1e-9 && fabs(c35.bands[0].gain_db + 1.25) < 1e-9);
        CHECK(xring_csdsp_cs35l43_parse_config(conf35_comma, strlen(conf35_comma), &c35, NULL, 0u) != 0);
        CHECK(xring_csdsp_cs40l26_parse_config(conf40, strlen(conf40), &c40, NULL, 0u) == 0);
        CHECK(fabs(c40.f0_hz - 132.5) < 1e-9);
        if (prev_loc != (locale_t)0)
            (void)uselocale(prev_loc);
        if (de_loc != (locale_t)0)
            freelocale(de_loc);
    }
}

static void test_io_security(const char *tmp_root)
{
    char real_dir[512], link_dir[512], file_p[600], link_f[600], via_link[600];
    char fifo_p[600], empty_p[600];
    const uint8_t payload[6] = {'O', 'K', '1', '2', '3', '4'};
    uint8_t *rd = NULL;
    size_t rlen = 0u;

    (void)mkdir(tmp_root, 0755);
    snprintf(real_dir, sizeof(real_dir), "%s/real_sub", tmp_root);
    snprintf(link_dir, sizeof(link_dir), "%s/sym_sub", tmp_root);
    snprintf(file_p, sizeof(file_p), "%s/data.bin", real_dir);
    snprintf(link_f, sizeof(link_f), "%s/leaf_sym.bin", real_dir);
    snprintf(via_link, sizeof(via_link), "%s/data.bin", link_dir);
    snprintf(fifo_p, sizeof(fifo_p), "%s/pipe.fifo", real_dir);
    snprintf(empty_p, sizeof(empty_p), "%s/empty.bin", real_dir);

    (void)unlink(link_f);
    (void)unlink(fifo_p);
    (void)unlink(empty_p);
    (void)unlink(file_p);
    (void)unlink(link_dir);
    (void)mkdir(real_dir, 0755);

    /* Atomic write + read round-trip + overwrite */
    CHECK(xring_csdsp_write_file_atomic(file_p, payload, sizeof(payload)) == 0);
    CHECK(xring_csdsp_read_file_bounded(file_p, 1024u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
    free(rd);
    rd = NULL;
    CHECK(xring_csdsp_read_file_bounded(file_p, 4u, &rd, &rlen) == -EFBIG);

    /* Leaf symlink rejected with -ELOOP */
    CHECK(symlink(file_p, link_f) == 0);
    CHECK(xring_csdsp_read_file_bounded(link_f, 1024u, &rd, &rlen) == -ELOOP);
    CHECK(xring_csdsp_write_file_atomic(link_f, payload, sizeof(payload)) == -ELOOP);

    /* Parent directory symlink (including sym//file and sym/./file) rejected with -ELOOP */
    CHECK(symlink(real_dir, link_dir) == 0);
    CHECK(xring_csdsp_read_file_bounded(via_link, 1024u, &rd, &rlen) == -ELOOP);
    CHECK(xring_csdsp_write_file_atomic(via_link, payload, sizeof(payload)) == -ELOOP);
    {
        char via_dbl[640], via_dot[640], trail_f[640];
        CHECK(snprintf(via_dbl, sizeof(via_dbl), "%s//data.bin", link_dir) < (int)sizeof(via_dbl));
        CHECK(snprintf(via_dot, sizeof(via_dot), "%s/./data.bin", link_dir) < (int)sizeof(via_dot));
        CHECK(snprintf(trail_f, sizeof(trail_f), "%s/", file_p) < (int)sizeof(trail_f));
        CHECK(xring_csdsp_read_file_bounded(via_dbl, 1024u, &rd, &rlen) == -ELOOP);
        CHECK(xring_csdsp_read_file_bounded(via_dot, 1024u, &rd, &rlen) == -ELOOP);
        CHECK(xring_csdsp_write_file_atomic(via_dbl, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_csdsp_write_file_atomic(via_dot, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_csdsp_read_file_bounded(trail_f, 1024u, &rd, &rlen) == -EISDIR);
        CHECK(xring_csdsp_write_file_atomic(trail_f, payload, sizeof(payload)) == -EISDIR);
    }

    /* Execute-only (0111, simulating non-owner 0711/0771) ancestor directory MUST succeed via O_PATH */
    {
        char x_anc[560], x_sub[600], x_file[640];
        CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_root) < (int)sizeof(x_anc));
        CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_anc) < (int)sizeof(x_sub));
        CHECK(snprintf(x_file, sizeof(x_file), "%s/data.bin", x_sub) < (int)sizeof(x_file));
        (void)chmod(x_anc, 0755);
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
        CHECK(mkdir(x_anc, 0755) == 0);
        CHECK(mkdir(x_sub, 0755) == 0);
        CHECK(chmod(x_anc, 0111) == 0);
        CHECK(xring_csdsp_write_file_atomic(x_file, payload, sizeof(payload)) == 0);
        CHECK(xring_csdsp_read_file_bounded(x_file, 1024u, &rd, &rlen) == 0);
        CHECK(rd != NULL && rlen == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
        free(rd);
        rd = NULL;
        CHECK(chmod(x_anc, 0755) == 0);
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
    }

    /* FIFO non-blocking rejection (must NOT hang!) */
    CHECK(mkfifo(fifo_p, 0644) == 0);
    CHECK(xring_csdsp_read_file_bounded(fifo_p, 1024u, &rd, &rlen) == -EINVAL);
    CHECK(xring_csdsp_write_file_atomic(fifo_p, payload, sizeof(payload)) == -EINVAL);

    /* Empty file and directory rejected */
    CHECK(xring_csdsp_write_file_atomic(empty_p, payload, 0u) == 0);
    CHECK(xring_csdsp_read_file_bounded(empty_p, 1024u, &rd, &rlen) == -EBADMSG);
    CHECK(xring_csdsp_read_file_bounded(real_dir, 1024u, &rd, &rlen) == -EISDIR);
    CHECK(xring_csdsp_write_file_atomic(real_dir, payload, 2u) == -EISDIR);

    /* Ensure zero stray .xcsdsp_*.tmp files left behind */
    {
        DIR *dp = opendir(real_dir);
        struct dirent *de;
        CHECK(dp != NULL);
        while ((de = readdir(dp)) != NULL)
            CHECK(strncmp(de->d_name, ".xcsdsp_", 8u) != 0);
        closedir(dp);
    }

    /* Nested two-level execute-only (0111/0111) ancestors + symlink rejection inside */
    {
        char n_a[540], n_b[580], n_sub[620], n_file[660], n_sdir[660], n_sleaf[660], n_via[700];
        CHECK(snprintf(n_a, sizeof(n_a), "%s/n0111_a", tmp_root) < (int)sizeof(n_a));
        CHECK(snprintf(n_b, sizeof(n_b), "%s/n0111_b", n_a) < (int)sizeof(n_b));
        CHECK(snprintf(n_sub, sizeof(n_sub), "%s/sub", n_b) < (int)sizeof(n_sub));
        CHECK(snprintf(n_file, sizeof(n_file), "%s/leaf.bin", n_sub) < (int)sizeof(n_file));
        CHECK(snprintf(n_sdir, sizeof(n_sdir), "%s/sdir", n_b) < (int)sizeof(n_sdir));
        CHECK(snprintf(n_sleaf, sizeof(n_sleaf), "%s/sleaf.bin", n_sub) < (int)sizeof(n_sleaf));
        CHECK(snprintf(n_via, sizeof(n_via), "%s/leaf.bin", n_sdir) < (int)sizeof(n_via));
        (void)chmod(n_a, 0755); (void)chmod(n_b, 0755);
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
        CHECK(mkdir(n_a, 0755) == 0);
        CHECK(mkdir(n_b, 0755) == 0);
        CHECK(mkdir(n_sub, 0755) == 0);
        CHECK(symlink("sub", n_sdir) == 0);
        CHECK(symlink("leaf.bin", n_sleaf) == 0);
        CHECK(chmod(n_b, 0111) == 0);
        CHECK(chmod(n_a, 0111) == 0);
        CHECK(xring_csdsp_write_file_atomic(n_file, payload, sizeof(payload)) == 0);
        CHECK(xring_csdsp_read_file_bounded(n_file, 1024u, &rd, &rlen) == 0);
        CHECK(rd != NULL && rlen == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
        free(rd); rd = NULL;
        CHECK(xring_csdsp_read_file_bounded(n_sleaf, 1024u, &rd, &rlen) == -ELOOP);
        CHECK(xring_csdsp_read_file_bounded(n_via, 1024u, &rd, &rlen) == -ELOOP);
        CHECK(xring_csdsp_write_file_atomic(n_via, payload, sizeof(payload)) == -ELOOP);
        CHECK(chmod(n_a, 0755) == 0);
        CHECK(chmod(n_b, 0755) == 0);
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
    }

    /* FIFO intermediate path component (must NOT hang), symlink/../ escape, and hardlink isolation */
    {
        char fifo_mid[640], esc_sym[640], esc_dotdot[640], esc_dot[640];
        char hl_orig[640], hl_alias[640];
        const uint8_t alt_payload[6] = {'N', 'E', 'W', '9', '8', '7'};
        struct stat st_orig, st_alias;
        CHECK(snprintf(fifo_mid, sizeof(fifo_mid), "%s/under_fifo.bin", fifo_p) < (int)sizeof(fifo_mid));
        CHECK(snprintf(esc_sym, sizeof(esc_sym), "%s/../real_sub/data.bin", link_dir) < (int)sizeof(esc_sym));
        CHECK(snprintf(esc_dotdot, sizeof(esc_dotdot), "%s/..", real_dir) < (int)sizeof(esc_dotdot));
        CHECK(snprintf(esc_dot, sizeof(esc_dot), "%s/.", real_dir) < (int)sizeof(esc_dot));
        CHECK(snprintf(hl_orig, sizeof(hl_orig), "%s/hl_orig.bin", real_dir) < (int)sizeof(hl_orig));
        CHECK(snprintf(hl_alias, sizeof(hl_alias), "%s/hl_alias.bin", real_dir) < (int)sizeof(hl_alias));
        CHECK(xring_csdsp_read_file_bounded(fifo_mid, 1024u, &rd, &rlen) == -ENOTDIR);
        CHECK(xring_csdsp_write_file_atomic(fifo_mid, payload, sizeof(payload)) == -ENOTDIR);
        CHECK(xring_csdsp_read_file_bounded(esc_sym, 1024u, &rd, &rlen) == -ELOOP);
        CHECK(xring_csdsp_write_file_atomic(esc_sym, payload, sizeof(payload)) == -ELOOP);
        CHECK(xring_csdsp_read_file_bounded(esc_dotdot, 1024u, &rd, &rlen) == -EINVAL);
        CHECK(xring_csdsp_write_file_atomic(esc_dotdot, payload, sizeof(payload)) == -EINVAL);
        CHECK(xring_csdsp_read_file_bounded(esc_dot, 1024u, &rd, &rlen) == -EINVAL);
        CHECK(xring_csdsp_write_file_atomic(esc_dot, payload, sizeof(payload)) == -EINVAL);

        /* Atomic overwrite of a hardlink MUST replace only the target dentry without mutating the original inode */
        (void)unlink(hl_alias); (void)unlink(hl_orig);
        CHECK(xring_csdsp_write_file_atomic(hl_orig, payload, sizeof(payload)) == 0);
        CHECK(link(hl_orig, hl_alias) == 0);
        CHECK(xring_csdsp_write_file_atomic(hl_alias, alt_payload, sizeof(alt_payload)) == 0);
        CHECK(stat(hl_orig, &st_orig) == 0 && stat(hl_alias, &st_alias) == 0);
        CHECK(st_orig.st_ino != st_alias.st_ino && st_orig.st_nlink == 1u);
        CHECK(xring_csdsp_read_file_bounded(hl_orig, 1024u, &rd, &rlen) == 0);
        CHECK(rlen == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0);
        free(rd); rd = NULL;
        CHECK(xring_csdsp_read_file_bounded(hl_alias, 1024u, &rd, &rlen) == 0);
        CHECK(rlen == sizeof(alt_payload) && memcmp(rd, alt_payload, sizeof(alt_payload)) == 0);
        free(rd); rd = NULL;
        (void)unlink(hl_alias); (void)unlink(hl_orig);
    }

    (void)unlink(link_f);
    (void)unlink(fifo_p);
    (void)unlink(empty_p);
    (void)unlink(file_p);
    (void)unlink(link_dir);
    (void)rmdir(real_dir);
}

typedef struct {
    int dfd;
    const char *a;
    const char *b;
    _Atomic int stop;
    _Atomic int swaps;
    _Atomic int unsupported;
} csdsp_swap_ctx_t;

static void *csdsp_swap_thread(void *arg)
{
    csdsp_swap_ctx_t *s = (csdsp_swap_ctx_t *)arg;
    while (!atomic_load(&s->stop)) {
        if (syscall(SYS_renameat2, s->dfd, s->a, s->dfd, s->b, RENAME_EXCHANGE) == 0) {
            atomic_fetch_add(&s->swaps, 1);
        } else if (errno == ENOSYS || errno == EINVAL) {
            atomic_store(&s->unsupported, 1);
            break;
        }
    }
    return NULL;
}

typedef struct {
    const char *fifo_alias;
    _Atomic int ready;
    _Atomic int stop;
    _Atomic int woken;
    _Atomic int exited;
} csdsp_fifo_writer_ctx_t;

static void *csdsp_fifo_writer_thread(void *arg)
{
    csdsp_fifo_writer_ctx_t *w = (csdsp_fifo_writer_ctx_t *)arg;
    atomic_store(&w->ready, 1);
    if (!atomic_load(&w->stop)) {
        int fd = open(w->fifo_alias, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            if (!atomic_load(&w->stop))
                atomic_store(&w->woken, 1);
            close(fd);
        }
    }
    atomic_store(&w->exited, 1);
    return NULL;
}

static void test_fifo_toctou_pinned(const char *tmp_root)
{
    char d[540], reg[600], fif[600], alias[600];
    const uint8_t payload[8] = {'C','S','D','S','P','_','O','K'};
    int dfd;
    csdsp_swap_ctx_t sa;
    csdsp_fifo_writer_ctx_t wa;
    pthread_t ts, tw;
    int i;

    CHECK(snprintf(d, sizeof(d), "%s/toctou_fifo", tmp_root) < (int)sizeof(d));
    CHECK(snprintf(reg, sizeof(reg), "%s/target", d) < (int)sizeof(reg));
    CHECK(snprintf(fif, sizeof(fif), "%s/fifo", d) < (int)sizeof(fif));
    CHECK(snprintf(alias, sizeof(alias), "%s/alias_fifo", d) < (int)sizeof(alias));
    (void)unlink(alias); (void)unlink(fif); (void)unlink(reg); (void)rmdir(d);
    CHECK(mkdir(d, 0755) == 0);
    CHECK(xring_csdsp_write_file_atomic(reg, payload, sizeof(payload)) == 0);
    CHECK(mkfifo(fif, 0644) == 0);
    CHECK(link(fif, alias) == 0);

    dfd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dfd >= 0);
    sa.dfd = dfd; sa.a = "target"; sa.b = "fifo";
    atomic_init(&sa.stop, 0); atomic_init(&sa.swaps, 0); atomic_init(&sa.unsupported, 0);
    wa.fifo_alias = alias;
    atomic_init(&wa.ready, 0); atomic_init(&wa.stop, 0);
    atomic_init(&wa.woken, 0); atomic_init(&wa.exited, 0);

    CHECK(pthread_create(&tw, NULL, csdsp_fifo_writer_thread, &wa) == 0);
    while (!atomic_load(&wa.ready))
        usleep(1000);
    usleep(5000);
    CHECK(pthread_create(&ts, NULL, csdsp_swap_thread, &sa) == 0);

    for (i = 0; i < 4000 && !atomic_load(&wa.woken); ++i) {
        uint8_t *buf = NULL;
        size_t len = 0u;
        int rc = xring_csdsp_read_file_bounded(reg, 1024u, &buf, &len);
        if (rc == 0) {
            CHECK(len == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0);
            free(buf);
        } else {
            CHECK(rc == -EINVAL || rc == -EIO);
        }
    }

    atomic_store(&sa.stop, 1);
    CHECK(pthread_join(ts, NULL) == 0);
    CHECK(atomic_load(&wa.woken) == 0);
    if (!atomic_load(&sa.unsupported))
        CHECK(atomic_load(&sa.swaps) > 0);
    atomic_store(&wa.stop, 1);
    while (!atomic_load(&wa.exited)) {
        int r = open(alias, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (r >= 0) {
            usleep(1000);
            close(r);
        } else {
            usleep(1000);
        }
    }
    CHECK(pthread_join(tw, NULL) == 0);
    close(dfd);
    (void)unlink(alias); (void)unlink(fif); (void)unlink(reg); (void)rmdir(d);
}

typedef struct {
    int id;
    const char *dir;
    int rc;
} worker_arg_t;

static void *tsan_worker(void *arg)
{
    worker_arg_t *wa = (worker_arg_t *)arg;
    int it;
    for (it = 0; it < 12; ++it) {
        xring_cs35l43_cfg_t c35;
        xring_cs40l26_cfg_t c40;
        uint8_t *b35 = NULL, *b40 = NULL, *rb = NULL;
        size_t l35 = 0u, l40 = 0u, rl = 0u;
        char path[600];

        xring_csdsp_cs35l43_cfg_init_safe(&c35);
        c35.vbst_pct = (uint32_t)(40 + ((wa->id + it) % 25)); /* 40..64% */
        c35.band_count = 1u;
        c35.bands[0] = (xring_cs35l43_band_cfg_t){XRING_BIQUAD_PEAKING, 600.0, 1.2, -2.5};
        if (xring_csdsp_cs35l43_build_wmdr(&c35, &b35, &l35, NULL, 0u) != 0) {
            wa->rc = -1;
            return NULL;
        }

        snprintf(path, sizeof(path), "%s/t%d.bin", wa->dir, wa->id);
        if (xring_csdsp_write_file_atomic(path, b35, l35) != 0 ||
            xring_csdsp_read_file_bounded(path, 65536u, &rb, &rl) != 0 ||
            rl != l35 || memcmp(rb, b35, l35) != 0 ||
            xring_csdsp_parse_wmdr(rb, rl, XRING_CSDSP_TARGET_CS35L43,
                                   XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) != 0) {
            free(b35);
            free(rb);
            wa->rc = -2;
            return NULL;
        }
        free(b35);
        free(rb);

        xring_csdsp_cs40l26_cfg_init_safe(&c40);
        c40.vbst_pct = 58u;
        c40.wave_count = 1u;
        c40.waves[0] = (xring_cs40l26_wave_cfg_t){0u, XRING_WAVE_CLICK, 45u, 45u, 10u, 0u, 3u, 130.0};
        if (xring_csdsp_cs40l26_build_wmdr(&c40, &b40, &l40, NULL, 0u) != 0 ||
            xring_csdsp_parse_wmdr(b40, l40, XRING_CSDSP_TARGET_CS40L26,
                                   XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u) != 0) {
            free(b40);
            wa->rc = -3;
            return NULL;
        }
        free(b40);
    }
    wa->rc = 0;
    return NULL;
}

static void test_tsan_concurrency(const char *tmp_root)
{
    char cdir[512];
    pthread_t th[4];
    worker_arg_t args[4];
    int i;

    (void)mkdir(tmp_root, 0755);
    snprintf(cdir, sizeof(cdir), "%s/conc", tmp_root);
    (void)mkdir(cdir, 0755);

    for (i = 0; i < 4; ++i) {
        args[i].id = i;
        args[i].dir = cdir;
        args[i].rc = -99;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (i = 0; i < 4; ++i) {
        char fp[600];
        CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(args[i].rc == 0);
        snprintf(fp, sizeof(fp), "%s/t%d.bin", cdir, i);
        (void)unlink(fp);
    }
    (void)rmdir(cdir);
}

static int count_open_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    struct dirent *de;
    int cnt = 0;
    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        cnt++;
    }
    closedir(dp);
    return cnt;
}

static void test_write_file_safe_protection(const char *tmp_root)
{
    char dir[512], sub[576], in_p[640], in_alias[640], in_hl[640];
    char out_p[640], wmfw_p[640], wmfw_upper[640], base_isp[640], renamed_wmfw[640], renamed_elf[640];
    const uint8_t orig_in[] = "sample_rate_hz=48000\n";
    const uint8_t pay_a[] = "OUT_PAYLOAD_A";
    const uint8_t pay_b[] = "OUT_PAYLOAD_B";
    const uint8_t wmfw_hdr[] = {'W', 'M', 'F', 'W', 0, 0, 0, 0};
    const uint8_t elf_hdr[] = {0x7fu, 'E', 'L', 'F', 2, 1, 1, 0};
    const char *prot[1];
    xring_csdsp_write_opts_t opts;
    uint8_t *rd = NULL;
    size_t rlen = 0u;

    CHECK(snprintf(dir, sizeof(dir), "%s/safe_io", tmp_root) < (int)sizeof(dir));
    CHECK(snprintf(sub, sizeof(sub), "%s/sub", dir) < (int)sizeof(sub));
    (void)mkdir(tmp_root, 0755);
    (void)mkdir(dir, 0755);
    (void)mkdir(sub, 0755);

    CHECK(snprintf(in_p, sizeof(in_p), "%s/input.conf", dir) < (int)sizeof(in_p));
    CHECK(snprintf(in_alias, sizeof(in_alias), "%s/sub/../input.conf", dir) < (int)sizeof(in_alias));
    CHECK(snprintf(in_hl, sizeof(in_hl), "%s/input_hardlink.conf", dir) < (int)sizeof(in_hl));
    CHECK(snprintf(out_p, sizeof(out_p), "%s/output.bin", dir) < (int)sizeof(out_p));
    CHECK(snprintf(wmfw_p, sizeof(wmfw_p), "%s/stock.wmfw", dir) < (int)sizeof(wmfw_p));
    CHECK(snprintf(wmfw_upper, sizeof(wmfw_upper), "%s/STOCK.WMFW", dir) < (int)sizeof(wmfw_upper));
    CHECK(snprintf(base_isp, sizeof(base_isp), "%s/isp_firmware", dir) < (int)sizeof(base_isp));
    CHECK(snprintf(renamed_wmfw, sizeof(renamed_wmfw), "%s/renamed_base.bin", dir) < (int)sizeof(renamed_wmfw));
    CHECK(snprintf(renamed_elf, sizeof(renamed_elf), "%s/renamed_elf.bin", dir) < (int)sizeof(renamed_elf));

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(wmfw_upper); (void)unlink(base_isp);
    (void)unlink(renamed_wmfw); (void)unlink(renamed_elf);

    CHECK(xring_csdsp_write_file_atomic(in_p, orig_in, sizeof(orig_in) - 1u) == 0);
    CHECK(link(in_p, in_hl) == 0);

    /* Invalid options rejected */
    memset(&opts, 0, sizeof(opts));
    opts.flags = (1u << 30);
    CHECK(xring_csdsp_write_file_safe(out_p, pay_a, sizeof(pay_a), &opts) == -EINVAL);
    memset(&opts, 0, sizeof(opts));
    opts.protected_input_count = 1u;
    CHECK(xring_csdsp_write_file_safe(out_p, pay_a, sizeof(pay_a), &opts) == -EINVAL);

    /* 1. Brand-new ordinary output succeeds with NULL opts; second write without FORCE returns -EEXIST */
    CHECK(xring_csdsp_write_file_safe(out_p, pay_a, sizeof(pay_a), NULL) == 0);
    CHECK(xring_csdsp_write_file_safe(out_p, pay_b, sizeof(pay_b), NULL) == -EEXIST);
    CHECK(xring_csdsp_read_file_bounded(out_p, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(pay_a) && memcmp(rd, pay_a, sizeof(pay_a)) == 0);
    free(rd); rd = NULL;

    /* 2. With FORCE, non-protected ordinary output may be overwritten */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_CSDSP_WRITE_FLAG_FORCE;
    CHECK(xring_csdsp_write_file_safe(out_p, pay_b, sizeof(pay_b), &opts) == 0);
    CHECK(xring_csdsp_read_file_bounded(out_p, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(pay_b) && memcmp(rd, pay_b, sizeof(pay_b)) == 0);
    free(rd); rd = NULL;

    /* 3. Protected input collision rejected with -EPERM even with FORCE (exact, alias, hardlink) */
    prot[0] = in_p;
    opts.protected_inputs = prot;
    opts.protected_input_count = 1u;
    CHECK(xring_csdsp_write_file_safe(in_p, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_write_file_safe(in_alias, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_write_file_safe(in_hl, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_read_file_bounded(in_p, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(orig_in) - 1u && memcmp(rd, orig_in, rlen) == 0);
    free(rd); rd = NULL;

    /* 4. Base firmware names (.wmfw without ALLOW_NEW_WMFW, isp_firmware) rejected with -EPERM even with FORCE */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_CSDSP_WRITE_FLAG_FORCE;
    CHECK(xring_csdsp_write_file_safe(wmfw_p, pay_a, sizeof(pay_a), &opts) == -EPERM);
    CHECK(xring_csdsp_write_file_safe(wmfw_upper, pay_a, sizeof(pay_a), &opts) == -EPERM);
    CHECK(xring_csdsp_write_file_safe(base_isp, pay_a, sizeof(pay_a), &opts) == -EPERM);

    /* 5. ALLOW_NEW_WMFW permits creating a brand-new .wmfw, but NEVER overwriting an existing .wmfw */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_CSDSP_WRITE_FLAG_ALLOW_NEW_WMFW;
    CHECK(xring_csdsp_write_file_safe(wmfw_p, wmfw_hdr, sizeof(wmfw_hdr), &opts) == 0);
    CHECK(xring_csdsp_write_file_safe(wmfw_p, pay_b, sizeof(pay_b), &opts) == -EPERM);
    opts.flags = XRING_CSDSP_WRITE_FLAG_ALLOW_NEW_WMFW | XRING_CSDSP_WRITE_FLAG_FORCE;
    CHECK(xring_csdsp_write_file_safe(wmfw_p, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_read_file_bounded(wmfw_p, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(wmfw_hdr) && memcmp(rd, wmfw_hdr, sizeof(wmfw_hdr)) == 0);
    free(rd); rd = NULL;

    /* 6. Renamed existing files with WMFW or ELF magic rejected with -EPERM even with FORCE */
    CHECK(xring_csdsp_write_file_atomic(renamed_wmfw, wmfw_hdr, sizeof(wmfw_hdr)) == 0);
    CHECK(xring_csdsp_write_file_atomic(renamed_elf, elf_hdr, sizeof(elf_hdr)) == 0);
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_CSDSP_WRITE_FLAG_FORCE;
    CHECK(xring_csdsp_write_file_safe(renamed_wmfw, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_write_file_safe(renamed_elf, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_csdsp_read_file_bounded(renamed_wmfw, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(wmfw_hdr) && memcmp(rd, wmfw_hdr, sizeof(wmfw_hdr)) == 0);
    free(rd); rd = NULL;

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(wmfw_upper); (void)unlink(base_isp);
    (void)unlink(renamed_wmfw); (void)unlink(renamed_elf);
    (void)rmdir(sub); (void)rmdir(dir);
}

static void test_p1_07_08_config_and_wmdr_crosscheck(void)
{
    xring_cs35l43_cfg_t c35;
    xring_cs40l26_cfg_t c40;
    char err[256];
    size_t i;

    /* P1-07: CS35L43 empty configs ({}, whitespace/comments, empty bands, empty [band], partial band) rejected. */
    {
        const char *empty_cs35[] = {
            "{}",
            "  { \n\t }  ",
            "{\"bands\": []}",
            "{\"profile_name\": \"x\", \"bands\": [{}]}",
            "{\"profile_name\": \"x\", \"bands\": [{\"freq_hz\": 500.0}]}",
            "{\"profile_name\": \"x\", \"bands\": [{\"type\": \"peaking\"}]}",
            "   \n\t\r\n   ",
            "# comment only\n# another comment\n   \n",
            "[band]\n",
            "profile_name = x\n[band]\n",
            "profile_name = x\n[band]\n[band]\ntype = flat\ngain_db = 0.0\n",
            "profile_name = x\n[band]\nfreq_hz = 500.0\n",
            "profile_name = x\n[band]\ntype = lowpass\n",
        };
        for (i = 0u; i < sizeof(empty_cs35) / sizeof(empty_cs35[0]); ++i) {
            err[0] = '\0';
            CHECK(xring_csdsp_cs35l43_parse_config(empty_cs35[i], strlen(empty_cs35[i]),
                                                   &c35, err, sizeof(err)) == -EINVAL);
            CHECK(err[0] != '\0');
        }
    }

    /* P1-07: CS40L26 empty configs ({}, whitespace/comments, empty [wave], partial [wave]) rejected. */
    {
        const char *empty_cs40[] = {
            "{}",
            "  { \n\t } ",
            "{\"waves\": []}",
            "{\"waves\": [{}]}",
            "{\"waves\": [{\"id\": 0}]}",
            "{\"waves\": [{\"kind\": \"click\"}]}",
            "{\"waves\": [{\"kind\": \"click\", \"amplitude_pct\": 40}]}",
            "   \n\t\r\n  ",
            "# comment only\n   \n",
            "[wave]\n",
            "[wave]\n# empty wave section\n",
            "profile_name = x\n[wave]\n",
            "[wave]\nid = 0\n",
            "[wave]\nkind = click\n",
            "[wave]\nkind = click\namplitude_pct = 40\nduty_cycle_pct = 40\nduration_ms = 10\n[wave]\n",
        };
        for (i = 0u; i < sizeof(empty_cs40) / sizeof(empty_cs40[0]); ++i) {
            err[0] = '\0';
            CHECK(xring_csdsp_cs40l26_parse_config(empty_cs40[i], strlen(empty_cs40[i]),
                                                   &c40, err, sizeof(err)) == -EINVAL);
            CHECK(err[0] != '\0');
        }
    }

    /* P1-08: X35T outer WMDR block alg_ver/sr cross-check against file fw_ver & inner X35T sample_rate_hz. */
    {
        uint8_t *w35 = NULL;
        size_t l35 = 0u;
        size_t xm_hdr = 0u, abs_hdr = 0u, pos = 16u;

        xring_csdsp_cs35l43_cfg_init_safe(&c35);
        c35.fw_ver = 0x071602u;
        c35.sample_rate_hz = 48000u;
        c35.emit_vbst_reg = true;
        CHECK(xring_csdsp_cs35l43_build_wmdr(&c35, &w35, &l35, err, sizeof(err)) == 0);
        while (pos + 20u <= l35) {
            uint16_t bt = (uint16_t)(w35[pos + 2u] | ((uint16_t)w35[pos + 3u] << 8));
            uint32_t bl = rd_le32(w35 + pos + 16u);
            if (bt == XRING_WMFW_ADSP2_XM)
                xm_hdr = pos;
            else if (bt == XRING_WMDR_TYPE_ABSOLUTE)
                abs_hdr = pos;
            pos += 20u + (((size_t)bl + 3u) & ~(size_t)3u);
        }
        CHECK(xm_hdr != 0u && abs_hdr != 0u);

        /* 1. Tamper X35T block alg_ver (re-signed CRC) -> -EBADMSG */
        {
            uint8_t *atk = (uint8_t *)malloc(l35);
            CHECK(atk != NULL);
            memcpy(atk, w35, l35);
            wr_le32(atk + xm_hdr + 8u, 0x07160300u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_INSPECT, NULL, err, sizeof(err)) == -EBADMSG);
            /* Non-zero low byte in block ver field */
            wr_le32(atk + xm_hdr + 8u, 0x07160201u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            free(atk);
        }

        /* 2. Tamper X35T block outer sr (96000 or 0 vs inner 48000, re-signed CRC) -> -EBADMSG */
        {
            uint8_t *atk = (uint8_t *)malloc(l35);
            CHECK(atk != NULL);
            memcpy(atk, w35, l35);
            wr_le32(atk + xm_hdr + 12u, 96000u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            wr_le32(atk + xm_hdr + 12u, 0u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            free(atk);
        }

        /* 3. Tamper companion ABSOLUTE VBST block outer ver or sr (re-signed CRC) -> -EBADMSG */
        {
            uint8_t *atk = (uint8_t *)malloc(l35);
            CHECK(atk != NULL);
            memcpy(atk, w35, l35);
            wr_le32(atk + abs_hdr + 8u, 0x07160900u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            memcpy(atk, w35, l35);
            wr_le32(atk + abs_hdr + 12u, 96000u);
            patch_open_meta_crc(atk, l35);
            CHECK(xring_csdsp_parse_wmdr(atk, l35, XRING_CSDSP_TARGET_CS35L43,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            free(atk);
        }
        free(w35);
    }

    /* P1-08: X40W outer WMDR block alg_ver/sr cross-check against file fw_ver & inner X40W sample_rate_hz. */
    {
        uint8_t *w40 = NULL;
        size_t l40 = 0u;
        size_t xm_hdr = 0u, abs_hdr = 0u, pos = 16u;

        xring_csdsp_cs40l26_cfg_init_safe(&c40);
        c40.fw_ver = 0x07024Eu;
        c40.sample_rate_hz = 8000u;
        c40.emit_vbst_reg = true;
        c40.wave_count = 1u;
        c40.waves[0] = (xring_cs40l26_wave_cfg_t){0u, XRING_WAVE_CLICK, 40u, 40u, 10u, 0u, 2u, 130.0};
        CHECK(xring_csdsp_cs40l26_build_wmdr(&c40, &w40, &l40, err, sizeof(err)) == 0);
        while (pos + 20u <= l40) {
            uint16_t bt = (uint16_t)(w40[pos + 2u] | ((uint16_t)w40[pos + 3u] << 8));
            uint32_t bl = rd_le32(w40 + pos + 16u);
            if (bt == XRING_WMFW_ADSP2_XM)
                xm_hdr = pos;
            else if (bt == XRING_WMDR_TYPE_ABSOLUTE)
                abs_hdr = pos;
            pos += 20u + (((size_t)bl + 3u) & ~(size_t)3u);
        }
        CHECK(xm_hdr != 0u && abs_hdr != 0u);

        {
            uint8_t *atk = (uint8_t *)malloc(l40);
            CHECK(atk != NULL);
            memcpy(atk, w40, l40);
            wr_le32(atk + xm_hdr + 8u, 0x07024F00u);
            patch_open_meta_crc(atk, l40);
            CHECK(xring_csdsp_parse_wmdr(atk, l40, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            memcpy(atk, w40, l40);
            wr_le32(atk + xm_hdr + 8u, 0x07024E02u);
            patch_open_meta_crc(atk, l40);
            CHECK(xring_csdsp_parse_wmdr(atk, l40, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            memcpy(atk, w40, l40);
            wr_le32(atk + xm_hdr + 12u, 16000u);
            patch_open_meta_crc(atk, l40);
            CHECK(xring_csdsp_parse_wmdr(atk, l40, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            memcpy(atk, w40, l40);
            wr_le32(atk + abs_hdr + 12u, 16000u);
            patch_open_meta_crc(atk, l40);
            CHECK(xring_csdsp_parse_wmdr(atk, l40, XRING_CSDSP_TARGET_CS40L26,
                                         XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, err, sizeof(err)) == -EBADMSG);
            free(atk);
        }
        free(w40);
    }

    /* P1-08 compatibility: generic non-X35T/X40W (stock-style) WMDR with different alg_ver/sr bitmask still passes. */
    {
        uint8_t stock_like[16u + 20u + 8u];
        xring_csdsp_summary_t sum;
        memset(stock_like, 0, sizeof(stock_like));
        memcpy(stock_like, "WMDR", 4u);
        wr_le32(stock_like + 4u, 16u);
        wr_le32(stock_like + 8u, 0x01071602u);
        wr_le32(stock_like + 12u, 0x04030000u);
        wr_le16(stock_like + 16u, 0x0004u);
        wr_le16(stock_like + 18u, XRING_WMFW_ADSP2_XM);
        wr_le32(stock_like + 20u, 0x0005F203u);
        wr_le32(stock_like + 24u, 0x00010200u); /* different alg_ver from file fw_ver */
        wr_le32(stock_like + 28u, 0x00000010u); /* Cirrus sample-rate bitmask */
        wr_le32(stock_like + 32u, 8u);
        memcpy(stock_like + 36u, "RAWDATA!", 8u);
        CHECK(xring_csdsp_parse_wmdr(stock_like, sizeof(stock_like), XRING_CSDSP_TARGET_AUTO,
                                     XRING_CSDSP_VAL_DEFAULT_VALIDATE, &sum, err, sizeof(err)) == 0);
        CHECK(!sum.has_open_tuning && !sum.has_open_wavetable);
    }
}

int main(int argc, char **argv)
{
    const char *tmp_root = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".build_tmp_ut";
    int fd_before = count_open_fds();
    int fd_after, fd_delta;

    test_math_and_crc();
    test_rbj_biquad();
    test_wmfw_v1_v2_v3_roundtrip_and_neg();
    test_cs35l43_safety_and_roundtrip();
    test_cs40l26_safety_and_waves();
    test_wmdr_adversarial();
    test_p1_07_08_config_and_wmdr_crosscheck();
    test_io_security(tmp_root);
    test_write_file_safe_protection(tmp_root);
    test_fifo_toctou_pinned(tmp_root);
    test_tsan_concurrency(tmp_root);
    (void)rmdir(tmp_root);

    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0);

    printf("CSDSP_UNIT_SUITE_PASS checks=%d fd_delta=%d\n", g_checks, fd_delta);
    return 0;
}
