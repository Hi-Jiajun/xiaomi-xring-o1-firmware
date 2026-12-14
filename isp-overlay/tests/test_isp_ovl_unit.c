/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_isp_ovl_unit.c - Comprehensive L1 unit, TSan concurrency, and
 * 20,000-round deterministic fuzz test suite for libxring_isp_ovl (F-3).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_isp_ovl.h"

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

static _Atomic unsigned long g_checks = 0UL;
static _Atomic unsigned long g_fails = 0UL;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

#define CHECK(cond) do { \
    atomic_fetch_add_explicit(&g_checks, 1UL, memory_order_relaxed); \
    if (!(cond)) { \
        pthread_mutex_lock(&g_log_mu); \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        atomic_fetch_add_explicit(&g_fails, 1UL, memory_order_relaxed); \
        pthread_mutex_unlock(&g_log_mu); \
    } \
} while (0)

static uint64_t xorshift64(uint64_t *st)
{
    uint64_t x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void wr_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_u64_le(uint8_t *p, uint64_t v)
{
    wr_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(p + 4u, (uint32_t)(v >> 32));
}

static void recompute_xiso_integrity(uint8_t *buf, size_t len)
{
    uint32_t pcrc = xring_isp_crc32(buf + XRING_ISP_XISO_HDR_SIZE,
                                    len - XRING_ISP_XISO_HDR_SIZE);
    uint32_t hcrc;
    uint8_t sha[XRING_ISP_SHA256_BYTES];
    wr_u32_le(buf + 0x14Cu, pcrc);
    memset(buf + 0x150u, 0, 4u);
    memset(buf + 0x160u, 0, XRING_ISP_SHA256_BYTES);
    hcrc = xring_isp_crc32(buf, XRING_ISP_XISO_HDR_SIZE);
    wr_u32_le(buf + 0x150u, hcrc);
    xring_isp_sha256(buf, len, sha);
    memcpy(buf + 0x160u, sha, XRING_ISP_SHA256_BYTES);
}

/* Build a minimal valid strict-W^X Cortex-R82 ELF64 with .resource_table.
 * Layout (total 0x2400 = 9216 bytes):
 *   0x0000: ELF64 header (64B)
 *   0x0040: 3x Phdr64 (168B): RX @ 0x80000000, R @ 0x80001000, RW @ 0x80002000 (NOBITS)
 *   0x1000: .text (16B NOP/WFI stub)
 *   0x2000: .resource_table (248B exact xrisp_rproc_rsc_table)
 *   0x2100: .shstrtab ("\0.text\0.resource_table\0.bss\0.shstrtab\0")
 *   0x2200: 5x Shdr64 (320B)
 */
static size_t build_valid_r82_elf(uint8_t *buf, size_t cap)
{
    static const char kShstr[] = "\0.text\0.resource_table\0.bss\0.shstrtab";
    xring_isp_rproc_rsc_table_t tbl;
    const size_t total = 0x2400u;
    if (cap < total)
        return 0u;
    memset(buf, 0, total);

    /* ELF64 header */
    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2u; buf[5] = 1u; buf[6] = 1u;
    wr_u16_le(buf + 16u, 2u);   /* ET_EXEC */
    wr_u16_le(buf + 18u, 183u); /* EM_AARCH64 */
    wr_u32_le(buf + 20u, 1u);
    wr_u64_le(buf + 24u, XRING_ISP_R82_BOOT_ADDR);
    wr_u64_le(buf + 32u, 64ULL);     /* e_phoff */
    wr_u64_le(buf + 40u, 0x2200ULL); /* e_shoff */
    wr_u16_le(buf + 52u, 64u);       /* e_ehsize */
    wr_u16_le(buf + 54u, 56u);       /* e_phentsize */
    wr_u16_le(buf + 56u, 3u);        /* e_phnum */
    wr_u16_le(buf + 58u, 64u);       /* e_shentsize */
    wr_u16_le(buf + 60u, 5u);        /* e_shnum */
    wr_u16_le(buf + 62u, 4u);        /* e_shstrndx */

    /* Phdr 0: .text RX @ 0x80000000, file off 0x1000, size 0x10 */
    uint8_t *p0 = buf + 64u;
    wr_u32_le(p0 + 0u, 1u); /* PT_LOAD */
    wr_u32_le(p0 + 4u, 5u); /* PF_R | PF_X */
    wr_u64_le(p0 + 8u, 0x1000ULL);
    wr_u64_le(p0 + 16u, 0x80000000ULL);
    wr_u64_le(p0 + 24u, 0x80000000ULL);
    wr_u64_le(p0 + 32u, 0x10ULL);
    wr_u64_le(p0 + 40u, 0x10ULL);
    wr_u64_le(p0 + 48u, 0x1000ULL);

    /* Phdr 1: .resource_table R @ 0x80001000, file off 0x2000, size 248 */
    uint8_t *p1 = buf + 64u + 56u;
    wr_u32_le(p1 + 0u, 1u);
    wr_u32_le(p1 + 4u, 4u); /* PF_R */
    wr_u64_le(p1 + 8u, 0x2000ULL);
    wr_u64_le(p1 + 16u, 0x80001000ULL);
    wr_u64_le(p1 + 24u, 0x80001000ULL);
    wr_u64_le(p1 + 32u, sizeof(tbl));
    wr_u64_le(p1 + 40u, sizeof(tbl));
    wr_u64_le(p1 + 48u, 0x1000ULL);

    /* Phdr 2: .bss RW @ 0x80002000, filesz 0, memsz 0x4000 */
    uint8_t *p2 = buf + 64u + 112u;
    wr_u32_le(p2 + 0u, 1u);
    wr_u32_le(p2 + 4u, 6u); /* PF_R | PF_W */
    wr_u64_le(p2 + 8u, 0x2000ULL);
    wr_u64_le(p2 + 16u, 0x80002000ULL);
    wr_u64_le(p2 + 24u, 0x80002000ULL);
    wr_u64_le(p2 + 32u, 0ULL);
    wr_u64_le(p2 + 40u, 0x4000ULL);
    wr_u64_le(p2 + 48u, 0x1000ULL);

    /* 4 AArch64 WFI / NOP words (standard architectural encodings) */
    wr_u32_le(buf + 0x1000u, 0xD503207Fu); /* wfi */
    wr_u32_le(buf + 0x1004u, 0x17FFFFFFu); /* b . - 4 */
    wr_u32_le(buf + 0x1008u, 0xD503201Fu); /* nop */
    wr_u32_le(buf + 0x100Cu, 0xD503201Fu); /* nop */

    /* .resource_table */
    xring_isp_r82_init_default_rsc_table(&tbl);
    memcpy(buf + 0x2000u, &tbl, sizeof(tbl));

    /* .shstrtab */
    memcpy(buf + 0x2100u, kShstr, sizeof(kShstr));

    /* Shdr[0]: SHT_NULL (all zero) */
    /* Shdr[1]: .text (off 1) */
    uint8_t *s1 = buf + 0x2200u + 64u;
    wr_u32_le(s1 + 0u, 1u);
    wr_u32_le(s1 + 4u, 1u); /* SHT_PROGBITS */
    wr_u64_le(s1 + 8u, 6ULL); /* SHF_ALLOC | SHF_EXECINSTR */
    wr_u64_le(s1 + 16u, 0x80000000ULL);
    wr_u64_le(s1 + 24u, 0x1000ULL);
    wr_u64_le(s1 + 32u, 0x10ULL);
    wr_u64_le(s1 + 48u, 4ULL);

    /* Shdr[2]: .resource_table (off 7) */
    uint8_t *s2 = buf + 0x2200u + 128u;
    wr_u32_le(s2 + 0u, 7u);
    wr_u32_le(s2 + 4u, 1u);
    wr_u64_le(s2 + 8u, 2ULL); /* SHF_ALLOC */
    wr_u64_le(s2 + 16u, 0x80001000ULL);
    wr_u64_le(s2 + 24u, 0x2000ULL);
    wr_u64_le(s2 + 32u, sizeof(tbl));
    wr_u64_le(s2 + 48u, 8ULL);

    /* Shdr[3]: .bss (off 23) */
    uint8_t *s3 = buf + 0x2200u + 192u;
    wr_u32_le(s3 + 0u, 23u);
    wr_u32_le(s3 + 4u, 8u); /* SHT_NOBITS */
    wr_u64_le(s3 + 8u, 3ULL); /* SHF_ALLOC | SHF_WRITE */
    wr_u64_le(s3 + 16u, 0x80002000ULL);
    wr_u64_le(s3 + 24u, 0x2000ULL);
    wr_u64_le(s3 + 32u, 0x4000ULL);
    wr_u64_le(s3 + 48u, 16ULL);

    /* Shdr[4]: .shstrtab (off 28) */
    uint8_t *s4 = buf + 0x2200u + 256u;
    wr_u32_le(s4 + 0u, 28u);
    wr_u32_le(s4 + 4u, 3u); /* SHT_STRTAB */
    wr_u64_le(s4 + 24u, 0x2100ULL);
    wr_u64_le(s4 + 32u, sizeof(kShstr));
    wr_u64_le(s4 + 48u, 1ULL);

    return total;
}

static void test_crypto_and_math(void)
{
    uint8_t d[32], d2[32];
    char hex[65];
    xring_isp_sha256_ctx_t ctx;
    const char *v448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    size_t i;

    CHECK(strcmp(xring_isp_version_str(), "1.0.0") == 0);
    CHECK(strcmp(xring_isp_strerror(0), "OK") == 0);
    CHECK(strstr(xring_isp_strerror(-EPERM), "EPERM") != NULL);

    /* FIPS 180-4 empty message */
    xring_isp_sha256(NULL, 0u, d);
    xring_isp_sha256_to_hex(d, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c14" "9afbf4c8996fb924"
                      "27ae41e4649b934c" "a495991b7852b855") == 0);

    /* FIPS 180-4 "abc" */
    xring_isp_sha256((const uint8_t *)"abc", 3u, d);
    xring_isp_sha256_to_hex(d, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea" "414140de5dae2223"
                      "b00361a396177a9c" "b410ff61f20015ad") == 0);

    /* FIPS 180-4 448-bit (56 bytes: forces extra padding block!) */
    xring_isp_sha256((const uint8_t *)v448, strlen(v448), d);
    xring_isp_sha256_to_hex(d, hex);
    CHECK(strcmp(hex, "248d6a61d20638b8" "e5c026930c3e6039"
                      "a33ce45964ff2167" "f6ecedd419db06c1") == 0);

    /* Incremental byte-by-byte streaming match */
    xring_isp_sha256_init(&ctx);
    for (i = 0u; i < strlen(v448); ++i)
        xring_isp_sha256_update(&ctx, (const uint8_t *)&v448[i], 1u);
    xring_isp_sha256_final(&ctx, d2);
    CHECK(memcmp(d, d2, 32u) == 0);

    /* 64-byte exact block boundary */
    uint8_t blk[131];
    for (i = 0u; i < sizeof(blk); ++i) blk[i] = (uint8_t)(i * 37u + 13u);
    xring_isp_sha256(blk, sizeof(blk), d);
    xring_isp_sha256_init(&ctx);
    xring_isp_sha256_update(&ctx, blk, 17u);
    xring_isp_sha256_update(&ctx, blk + 17u, 64u);
    xring_isp_sha256_update(&ctx, blk + 81u, 50u);
    xring_isp_sha256_final(&ctx, d2);
    CHECK(memcmp(d, d2, 32u) == 0);

    /* CRC-32 IEEE standard vector */
    CHECK(xring_isp_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);
    uint32_t c = xring_isp_crc32_update(0u, (const uint8_t *)"1234", 4u);
    c = xring_isp_crc32_update(c, (const uint8_t *)"56789", 5u);
    CHECK(c == 0xCBF43926u);

    /* Pure-C11 exp2_f64 vs libm exp2 */
    for (int k = -100; k <= 100; ++k) {
        double x = (double)k * 0.1;
        double got = xring_isp_exp2_f64(x);
        double ref = exp2(x);
        double rel = fabs(got - ref) / ref;
        CHECK(rel < 1.0e-13);
    }
    CHECK(isnan(xring_isp_exp2_f64(NAN)));
    CHECK(isinf(xring_isp_exp2_f64(INFINITY)));
    CHECK(xring_isp_exp2_f64(-INFINITY) == 0.0);
    CHECK(xring_isp_exp2_f64(-2000.0) == 0.0);
    CHECK(isinf(xring_isp_exp2_f64(2000.0)));
    /* Boundary exponents: [1023.5, 1024.0) must stay finite and (-1075, -1022] subnormal */
    {
        static const double kEdgeExp[] = { 1023.5, 1023.9, 1023.99, -1022.0, -1050.0, -1074.0 };
        for (i = 0u; i < sizeof(kEdgeExp) / sizeof(kEdgeExp[0]); ++i) {
            double got = xring_isp_exp2_f64(kEdgeExp[i]);
            double ref = exp2(kEdgeExp[i]);
            CHECK(isfinite(got) && got > 0.0);
            CHECK(fabs(got - ref) / ref < 1.0e-12);
        }
        CHECK(xring_isp_exp2_f64(1024.0) == INFINITY);
    }

    /* Strict numeric parsers */
    uint32_t u32 = 0u;
    double f64 = 0.0;
    CHECK(xring_isp_parse_u32_strict("0x80000001", 0x80000000u, 0xFFFFFFFEu, true, &u32) == 0 && u32 == 0x80000001u);
    CHECK(xring_isp_parse_u32_strict("0x80000001", 0u, 0xFFFFFFFFu, false, &u32) == -EINVAL);
    CHECK(xring_isp_parse_u32_strict(" 1", 0u, 10u, false, &u32) == -EINVAL);
    CHECK(xring_isp_parse_u32_strict("+1", 0u, 10u, false, &u32) == -EINVAL);
    CHECK(xring_isp_parse_u32_strict("-1", 0u, 10u, false, &u32) == -EINVAL);
    CHECK(xring_isp_parse_u32_strict("0x", 0u, 10u, true, &u32) == -EINVAL);
    CHECK(xring_isp_parse_u32_strict("11", 0u, 10u, false, &u32) == -ERANGE);
    CHECK(xring_isp_parse_f64_strict("-0.0", -1.0, 1.0, &f64) == 0);
    {
        uint64_t bits = 0ULL;
        memcpy(&bits, &f64, sizeof(bits));
        CHECK(bits == 0ULL); /* canonical +0.0 */
    }
    CHECK(xring_isp_parse_f64_strict("nan", -1.0, 1.0, &f64) == -EINVAL);
    CHECK(xring_isp_parse_f64_strict("inf", -1.0, 1.0, &f64) == -EINVAL);
    CHECK(xring_isp_parse_f64_strict("1e999", -1e6, 1e6, &f64) == -ERANGE);
    CHECK(xring_isp_parse_f64_strict("0.5", NAN, 1.0, &f64) == -EINVAL);
    CHECK(xring_isp_parse_f64_strict("0x1p0", 0.0, 4.0, &f64) == -EINVAL);
}

static void test_utf8_and_io(const char *tmp_root)
{
    /* UTF-8 anti-injection */
    const char *good_utf8 = "XRING O1 | \xE5\xBC\x80\xE6\xBA\x90\xE5\x8F\xA0\xE5\x8A\xA0 \xF0\x9F\x93\xB7";
    CHECK(xring_isp_is_safe_utf8_text((const uint8_t *)good_utf8, strlen(good_utf8)));
    const uint8_t overlong2[] = { 0xC0u, 0xAFu };
    const uint8_t overlong3[] = { 0xE0u, 0x80u, 0xAFu };
    const uint8_t surrogate[] = { 0xEDu, 0xA0u, 0x80u };
    const uint8_t above_max[] = { 0xF4u, 0x90u, 0x80u, 0x80u };
    const uint8_t c0_nl[]     = { 'a', '\n', 'b' };
    const uint8_t c0_nul[]    = { 'a', 0x00u, 'b' };
    const uint8_t del_ch[]    = { 'a', 0x7Fu };
    const uint8_t c1_ctrl[]   = { 0xC2u, 0x85u }; /* U+0085 NEL */
    const uint8_t bidi_rlo[]  = { 0xE2u, 0x80u, 0xAEu }; /* U+202E RLO */
    const uint8_t bidi_lri[]  = { 0xE2u, 0x81u, 0xA6u }; /* U+2066 LRI */
    const uint8_t lsep[]      = { 0xE2u, 0x80u, 0xA8u }; /* U+2028 LSEP */
    const uint8_t bom[]       = { 0xEFu, 0xBBu, 0xBFu }; /* U+FEFF BOM */
    const uint8_t trunc3[]    = { 0xE5u, 0xBCu };
    CHECK(!xring_isp_is_safe_utf8_text(overlong2, sizeof(overlong2)));
    CHECK(!xring_isp_is_safe_utf8_text(overlong3, sizeof(overlong3)));
    CHECK(!xring_isp_is_safe_utf8_text(surrogate, sizeof(surrogate)));
    CHECK(!xring_isp_is_safe_utf8_text(above_max, sizeof(above_max)));
    CHECK(!xring_isp_is_safe_utf8_text(c0_nl, sizeof(c0_nl)));
    CHECK(!xring_isp_is_safe_utf8_text(c0_nul, sizeof(c0_nul)));
    CHECK(!xring_isp_is_safe_utf8_text(del_ch, sizeof(del_ch)));
    CHECK(!xring_isp_is_safe_utf8_text(c1_ctrl, sizeof(c1_ctrl)));
    CHECK(!xring_isp_is_safe_utf8_text(bidi_rlo, sizeof(bidi_rlo)));
    CHECK(!xring_isp_is_safe_utf8_text(bidi_lri, sizeof(bidi_lri)));
    CHECK(!xring_isp_is_safe_utf8_text(lsep, sizeof(lsep)));
    CHECK(!xring_isp_is_safe_utf8_text(bom, sizeof(bom)));
    CHECK(!xring_isp_is_safe_utf8_text(trunc3, sizeof(trunc3)));

    /* Hardened file I/O */
    char p_sub[2048];
    char p_real[2560], p_dirlink[2560], p_via[2816];
    char p_leaflink[2560], p_fifo[2560], p_empty[2560];
    char p_max255[2560], p_over256[2560];
    char name255[256], name256[257];
    uint8_t *rbuf = NULL;
    size_t rlen = 0u;
    const uint8_t msg[] = "hello_xiso_io";

    (void)mkdir(tmp_root, 0755);
    CHECK(snprintf(p_sub, sizeof(p_sub), "%s/sub", tmp_root) < (int)sizeof(p_sub));
    (void)mkdir(p_sub, 0755);
    CHECK(snprintf(p_real, sizeof(p_real), "%s/real.txt", p_sub) < (int)sizeof(p_real));
    CHECK(snprintf(p_dirlink, sizeof(p_dirlink), "%s/dirlink", tmp_root) < (int)sizeof(p_dirlink));
    CHECK(snprintf(p_via, sizeof(p_via), "%s/real.txt", p_dirlink) < (int)sizeof(p_via));
    CHECK(snprintf(p_leaflink, sizeof(p_leaflink), "%s/leaflink.txt", p_sub) < (int)sizeof(p_leaflink));
    CHECK(snprintf(p_fifo, sizeof(p_fifo), "%s/pipe.fifo", p_sub) < (int)sizeof(p_fifo));
    CHECK(snprintf(p_empty, sizeof(p_empty), "%s/empty.txt", p_sub) < (int)sizeof(p_empty));

    (void)unlink(p_dirlink);
    (void)unlink(p_leaflink);
    (void)unlink(p_fifo);
    CHECK(symlink("sub", p_dirlink) == 0);
    CHECK(xring_isp_write_file_atomic(p_real, msg, sizeof(msg) - 1u) == 0);
    CHECK(symlink("real.txt", p_leaflink) == 0);
    CHECK(mkfifo(p_fifo, 0644) == 0);
    CHECK(xring_isp_write_file_atomic(p_empty, msg, 0u) == 0);

    CHECK(xring_isp_read_file_bounded(p_real, 64u, &rbuf, &rlen) == 0);
    CHECK(rlen == sizeof(msg) - 1u && memcmp(rbuf, msg, rlen) == 0);
    free(rbuf); rbuf = NULL;

    CHECK(xring_isp_read_file_bounded(p_real, 4u, &rbuf, &rlen) == -EFBIG);
    CHECK(xring_isp_read_file_bounded(p_empty, 64u, &rbuf, &rlen) == -EBADMSG);
    CHECK(xring_isp_read_file_bounded(p_sub, 64u, &rbuf, &rlen) == -EISDIR);
    CHECK(xring_isp_read_file_bounded(p_leaflink, 64u, &rbuf, &rlen) == -ELOOP);
    CHECK(xring_isp_read_file_bounded(p_via, 64u, &rbuf, &rlen) == -ELOOP);
    CHECK(xring_isp_read_file_bounded(p_fifo, 64u, &rbuf, &rlen) == -EINVAL);

    CHECK(xring_isp_write_file_atomic(p_leaflink, msg, 4u) == -ELOOP);
    CHECK(xring_isp_write_file_atomic(p_via, msg, 4u) == -ELOOP);
    CHECK(xring_isp_write_file_atomic(p_fifo, msg, 4u) == -EINVAL);
    CHECK(xring_isp_write_file_atomic(p_sub, msg, 4u) == -EISDIR);
    {
        char p_dbl[700], p_dot[700], p_trail[700];
        CHECK(snprintf(p_dbl, sizeof(p_dbl), "%s//real.txt", p_dirlink) < (int)sizeof(p_dbl));
        CHECK(snprintf(p_dot, sizeof(p_dot), "%s/./real.txt", p_dirlink) < (int)sizeof(p_dot));
        CHECK(snprintf(p_trail, sizeof(p_trail), "%s/", p_real) < (int)sizeof(p_trail));
        CHECK(xring_isp_read_file_bounded(p_dbl, 64u, &rbuf, &rlen) == -ELOOP);
        CHECK(xring_isp_read_file_bounded(p_dot, 64u, &rbuf, &rlen) == -ELOOP);
        CHECK(xring_isp_write_file_atomic(p_dbl, msg, 4u) == -ELOOP);
        CHECK(xring_isp_write_file_atomic(p_dot, msg, 4u) == -ELOOP);
        CHECK(xring_isp_read_file_bounded(p_trail, 64u, &rbuf, &rlen) == -EISDIR);
        CHECK(xring_isp_write_file_atomic(p_trail, msg, 4u) == -EISDIR);
    }

    /* Execute-only (0111, simulating non-owner 0711/0771) ancestor directory MUST succeed via O_PATH */
    {
        char x_anc[600], x_sub[640], x_file[680];
        CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_root) < (int)sizeof(x_anc));
        CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_anc) < (int)sizeof(x_sub));
        CHECK(snprintf(x_file, sizeof(x_file), "%s/real.txt", x_sub) < (int)sizeof(x_file));
        (void)chmod(x_anc, 0755);
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
        CHECK(mkdir(x_anc, 0755) == 0);
        CHECK(mkdir(x_sub, 0755) == 0);
        CHECK(chmod(x_anc, 0111) == 0);
        CHECK(xring_isp_write_file_atomic(x_file, msg, sizeof(msg) - 1u) == 0);
        CHECK(xring_isp_read_file_bounded(x_file, 64u, &rbuf, &rlen) == 0);
        CHECK(rbuf != NULL && rlen == sizeof(msg) - 1u && memcmp(rbuf, msg, rlen) == 0);
        free(rbuf); rbuf = NULL;
        CHECK(chmod(x_anc, 0755) == 0);
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
    }

    /* Exact NAME_MAX (255) leaf filename MUST succeed; 256 MUST fail -ENAMETOOLONG */
    memset(name255, 'a', 255u); name255[255u] = '\0';
    memset(name256, 'b', 256u); name256[256u] = '\0';
    snprintf(p_max255, sizeof(p_max255), "%s/%s", p_sub, name255);
    snprintf(p_over256, sizeof(p_over256), "%s/%s", p_sub, name256);
    CHECK(xring_isp_write_file_atomic(p_max255, msg, sizeof(msg) - 1u) == 0);
    CHECK(xring_isp_read_file_bounded(p_max255, 64u, &rbuf, &rlen) == 0 && rlen == sizeof(msg) - 1u);
    free(rbuf); rbuf = NULL;
    CHECK(xring_isp_write_file_atomic(p_over256, msg, 4u) == -ENAMETOOLONG);
    CHECK(xring_isp_read_file_bounded(p_over256, 64u, &rbuf, &rlen) == -ENAMETOOLONG);

    /* kernfs / procfs streaming read (st_size == 0 regular virtual file) */
    if (access("/proc/version", R_OK) == 0) {
        CHECK(xring_isp_read_file_bounded("/proc/version", 4096u, &rbuf, &rlen) == 0 && rlen > 5u);
        free(rbuf); rbuf = NULL;
        CHECK(xring_isp_read_file_bounded("/proc/version", 2u, &rbuf, &rlen) == -EFBIG);
    }

    /* Nested two-level execute-only (0111/0111) ancestors + symlink rejection inside */
    {
        char n_a[600], n_b[640], n_sub[680], n_file[720], n_sdir[720], n_sleaf[720], n_via[760];
        CHECK(snprintf(n_a, sizeof(n_a), "%s/n0111_a", tmp_root) < (int)sizeof(n_a));
        CHECK(snprintf(n_b, sizeof(n_b), "%s/n0111_b", n_a) < (int)sizeof(n_b));
        CHECK(snprintf(n_sub, sizeof(n_sub), "%s/sub", n_b) < (int)sizeof(n_sub));
        CHECK(snprintf(n_file, sizeof(n_file), "%s/real.txt", n_sub) < (int)sizeof(n_file));
        CHECK(snprintf(n_sdir, sizeof(n_sdir), "%s/sdir", n_b) < (int)sizeof(n_sdir));
        CHECK(snprintf(n_sleaf, sizeof(n_sleaf), "%s/sleaf.txt", n_sub) < (int)sizeof(n_sleaf));
        CHECK(snprintf(n_via, sizeof(n_via), "%s/real.txt", n_sdir) < (int)sizeof(n_via));
        (void)chmod(n_a, 0755); (void)chmod(n_b, 0755);
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
        CHECK(mkdir(n_a, 0755) == 0);
        CHECK(mkdir(n_b, 0755) == 0);
        CHECK(mkdir(n_sub, 0755) == 0);
        CHECK(symlink("sub", n_sdir) == 0);
        CHECK(symlink("real.txt", n_sleaf) == 0);
        CHECK(chmod(n_b, 0111) == 0);
        CHECK(chmod(n_a, 0111) == 0);
        CHECK(xring_isp_write_file_atomic(n_file, msg, sizeof(msg) - 1u) == 0);
        CHECK(xring_isp_read_file_bounded(n_file, 64u, &rbuf, &rlen) == 0);
        CHECK(rbuf != NULL && rlen == sizeof(msg) - 1u && memcmp(rbuf, msg, rlen) == 0);
        free(rbuf); rbuf = NULL;
        CHECK(xring_isp_read_file_bounded(n_sleaf, 64u, &rbuf, &rlen) == -ELOOP);
        CHECK(xring_isp_read_file_bounded(n_via, 64u, &rbuf, &rlen) == -ELOOP);
        CHECK(xring_isp_write_file_atomic(n_via, msg, 4u) == -ELOOP);
        CHECK(chmod(n_a, 0755) == 0);
        CHECK(chmod(n_b, 0755) == 0);
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
    }

    /* FIFO intermediate component, symlink/../ escape, and hardlink write isolation */
    {
        char p_fmid[2816], p_escsym[2816], p_escdd[2816], p_hlo[2816], p_hla[2816];
        const uint8_t alt_msg[] = "isp_hardlink_alt";
        struct stat st_o, st_a;
        CHECK(snprintf(p_fmid, sizeof(p_fmid), "%s/sub.txt", p_fifo) < (int)sizeof(p_fmid));
        CHECK(snprintf(p_escsym, sizeof(p_escsym), "%s/../sub/real.txt", p_dirlink) < (int)sizeof(p_escsym));
        CHECK(snprintf(p_escdd, sizeof(p_escdd), "%s/..", p_sub) < (int)sizeof(p_escdd));
        CHECK(snprintf(p_hlo, sizeof(p_hlo), "%s/hl_orig.txt", p_sub) < (int)sizeof(p_hlo));
        CHECK(snprintf(p_hla, sizeof(p_hla), "%s/hl_alias.txt", p_sub) < (int)sizeof(p_hla));
        CHECK(xring_isp_read_file_bounded(p_fmid, 64u, &rbuf, &rlen) == -ENOTDIR);
        CHECK(xring_isp_write_file_atomic(p_fmid, msg, 4u) == -ENOTDIR);
        CHECK(xring_isp_read_file_bounded(p_escsym, 64u, &rbuf, &rlen) == -ELOOP);
        CHECK(xring_isp_write_file_atomic(p_escsym, msg, 4u) == -ELOOP);
        CHECK(xring_isp_read_file_bounded(p_escdd, 64u, &rbuf, &rlen) == -EINVAL);
        CHECK(xring_isp_write_file_atomic(p_escdd, msg, 4u) == -EINVAL);

        (void)unlink(p_hla); (void)unlink(p_hlo);
        CHECK(xring_isp_write_file_atomic(p_hlo, msg, sizeof(msg) - 1u) == 0);
        CHECK(link(p_hlo, p_hla) == 0);
        CHECK(xring_isp_write_file_atomic(p_hla, alt_msg, sizeof(alt_msg) - 1u) == 0);
        CHECK(stat(p_hlo, &st_o) == 0 && stat(p_hla, &st_a) == 0);
        CHECK(st_o.st_ino != st_a.st_ino && st_o.st_nlink == 1u);
        CHECK(xring_isp_read_file_bounded(p_hlo, 64u, &rbuf, &rlen) == 0 &&
              rlen == sizeof(msg) - 1u && memcmp(rbuf, msg, rlen) == 0);
        free(rbuf); rbuf = NULL;
        CHECK(xring_isp_read_file_bounded(p_hla, 64u, &rbuf, &rlen) == 0 &&
              rlen == sizeof(alt_msg) - 1u && memcmp(rbuf, alt_msg, rlen) == 0);
        free(rbuf); rbuf = NULL;
        (void)unlink(p_hla); (void)unlink(p_hlo);
    }

    (void)unlink(p_max255);
    (void)unlink(p_empty);
    (void)unlink(p_fifo);
    (void)unlink(p_leaflink);
    (void)unlink(p_real);
    (void)unlink(p_dirlink);
    (void)rmdir(p_sub);
}

static void test_preset_validation_and_xiso(void)
{
    xring_isp_preset_t p, d;
    xring_isp_preset_info_t info;
    xring_isp_diag_t diag;
    uint8_t *buf = NULL;
    size_t len = 0u;

    xring_isp_preset_init(&p);
    xring_isp_preset_init(&d);
    CHECK(xring_isp_preset_validate(&p, &info, &diag) == 0);
    CHECK(fabs(info.ccm_det - 1.0) < 1e-9);

    /* NaN / Inf / range rejections */
    p.exposure_ev = NAN; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.exposure_ev = INFINITY; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.exposure_ev = 4.01f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.exposure_ev = -4.01f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.exposure_ev = -0.0f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == 0);

    p.contrast = 0.24f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.contrast = 1.0f;
    p.saturation = 2.6f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.saturation = 1.0f;
    p.wb_gain[2] = 0.49f; CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.wb_gain[2] = 1.0f;

    /* CCM row sum, determinant, and CCM_ACTIVE flag parity */
    p.ccm[0] = 1.05f;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -EBADMSG); /* missing CCM_ACTIVE */
    p.flags |= XRING_ISP_XISO_FLAG_CCM_ACTIVE;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == 0);
    p.ccm[0] = 0.0f; /* singular matrix det == 0 */
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.ccm[0] = 3.0f; /* row sum > 2.0 */
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    xring_isp_preset_init(&p);

    /* Tone curve monotonicity and trailing zeros */
    p.flags |= XRING_ISP_XISO_FLAG_TONE_ACTIVE;
    p.tone_curve_points = 3u;
    p.tone_curve[0] = 0.0f; p.tone_curve[1] = 0.6f; p.tone_curve[2] = 0.5f;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -ERANGE);
    p.tone_curve[2] = 1.0f;
    p.tone_curve[5] = 0.1f; /* non-zero trailing slot */
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -EBADMSG);
    p.tone_curve[5] = 0.0f;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == 0);

    /* Watermark BiDi rejection */
    p.flags |= XRING_ISP_XISO_FLAG_HAS_WATERMARK;
    p.watermark_pos = XRING_ISP_WM_POS_BOTTOM_RIGHT;
    p.watermark_opacity = 0.8f;
    p.watermark_scale = 1.0f;
    memcpy(p.watermark_text, "hi\xE2\x80\xAE!", 6u);
    p.watermark_text[6u] = '\0';
    p.watermark_len = 6u;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == -EBADMSG);
    memcpy(p.watermark_text, "OPEN \xE6\xB0\xB4\xE5\x8D\xB0", 11u);
    p.watermark_text[11u] = '\0';
    p.watermark_len = 11u;
    CHECK(xring_isp_preset_validate(&p, NULL, NULL) == 0);

    /* Attach LUT + encode XISO + single-bit tamper across regions */
    p.exposure_ev = -0.0f; /* must canonicalize to +0.0f on wire */
    CHECK(xring_isp_preset_attach_analytical_lut(&p, XRING_ISP_LUT_PRESET_WARM_FILMIC,
                                                 64u, XRING_ISP_LUT_LAYOUT_TILE_8X8_64, 0.8f) == 0);
    CHECK(xring_isp_preset_encode_xiso(&p, &buf, &len, &info) == 0);
    CHECK(len == 384u + 786432u + 11u);
    CHECK(buf[0x60u] == 0u && buf[0x61u] == 0u && buf[0x62u] == 0u && buf[0x63u] == 0u);
    CHECK(xring_isp_preset_decode_xiso(buf, len, &d, &info, &diag) == 0);
    CHECK(info.header_crc_ok && info.payload_crc_ok && info.sha256_ok);
    CHECK(strcmp(d.watermark_text, "OPEN \xE6\xB0\xB4\xE5\x8D\xB0") == 0);

    /* Single-bit tamper in header, header_crc, sha256, LUT payload, watermark payload */
    size_t offsets[] = { 0x08u, 0x15u, 0x60u, 0x14Cu, 0x150u, 0x160u, 0x17Fu, 0x180u, 500000u, len - 1u };
    for (size_t k = 0u; k < sizeof(offsets) / sizeof(offsets[0]); ++k) {
        buf[offsets[k]] ^= 0x04u;
        CHECK(xring_isp_preset_decode_xiso(buf, len, &d, &info, &diag) == -EBADMSG);
        buf[offsets[k]] ^= 0x04u;
    }

    /* Non-canonical -0.0f on wire MUST be rejected even with freshly recomputed CRC+SHA256 */
    wr_u32_le(buf + 0x60u, 0x80000000u);
    recompute_xiso_integrity(buf, len);
    CHECK(xring_isp_preset_decode_xiso(buf, len, &d, NULL, &diag) == -EBADMSG);
    wr_u32_le(buf + 0x60u, 0x00000000u);
    recompute_xiso_integrity(buf, len);
    CHECK(xring_isp_preset_decode_xiso(buf, len, &d, NULL, &diag) == 0);

    /* Non-zero reserved word rejected */
    wr_u32_le(buf + 0x154u, 1u);
    recompute_xiso_integrity(buf, len);
    CHECK(xring_isp_preset_decode_xiso(buf, len, &d, NULL, &diag) == -EBADMSG);

    free(buf);
    xring_isp_preset_free(&p);
    xring_isp_preset_free(&d);
}

static void test_recipes_cube_and_colorcube(void)
{
    xring_isp_preset_t p;
    xring_isp_diag_t diag;
    xring_isp_preset_init(&p);

    const char *good_conf =
        "# comment line\n"
        "profile_id = 0x80000010\n"
        "name = unit_conf\n"
        "exposure_ev = 0.5\n"
        "wb_gain = 1.0, 1.0, 1.0\n"
        "ccm = 1, 0, 0, 0, 1, 0, 0, 0, 1\n"
        "tone_curve = 0.0, 0.5, 1.0\n"
        "lut_preset = mono\n"
        "lut_dim = 5\n"
        "lut_strength = 0.5\n"
        "watermark_text = \"Hello \\\"World\\\"\"\n";
    CHECK(xring_isp_preset_parse_conf((const uint8_t *)good_conf, strlen(good_conf), &p, &diag) == 0);
    CHECK(p.lut_dim == 5u && p.lut_layout == XRING_ISP_LUT_LAYOUT_CUBE_PACKED);
    CHECK(strcmp(p.watermark_text, "Hello \"World\"") == 0);

    /* Duplicate key & unknown key & no-clobber on failure */
    const char *dup_conf = "name = a\nname = b\n";
    CHECK(xring_isp_preset_parse_conf((const uint8_t *)dup_conf, strlen(dup_conf), &p, &diag) == -EBADMSG);
    CHECK(strcmp(p.name, "unit_conf") == 0); /* preserved! */
    const char *unk_conf = "mystery = 1\n";
    CHECK(xring_isp_preset_parse_conf((const uint8_t *)unk_conf, strlen(unk_conf), &p, &diag) == -EINVAL);
    const char *orphan_lut = "lut_dim = 17\n";
    CHECK(xring_isp_preset_parse_conf((const uint8_t *)orphan_lut, strlen(orphan_lut), &p, &diag) == -EINVAL);
    /* Adversarial comma & single-quote & empty watermark_text regressions */
    const char *bad_commas[] = {
        "wb_gain = ,1.0,1.0,1.0\n",
        "wb_gain = 1.0,,1.0,1.0\n",
        "wb_gain = 1.0,1.0,1.0,\n",
        "watermark_text = \"\n",
        "watermark_text = \"\"\n",
        "watermark_pos = none\nwatermark_text = \"conflict\"\n",
        "name = bare_cr_eof\r",
        "name = bare_cr_mid\r\n# cmt\r",
        "name = foo\rbar\n"
    };
    for (size_t k = 0u; k < sizeof(bad_commas) / sizeof(bad_commas[0]); ++k) {
        CHECK(xring_isp_preset_parse_conf((const uint8_t *)bad_commas[k],
                                          strlen(bad_commas[k]), &p, &diag) != 0);
    }

    /* Strict JSON recipe + surrogate pair decode */
    const char *good_json =
        "{\"profile_id\":2147483655,\"name\":\"unit_json\",\"exposure_ev\":0.0,"
        "\"watermark\":{\"position\":\"bottom_left\",\"text\":\"A\\u4e2d\\uD83D\\uDCF7\"}}";
    CHECK(xring_isp_preset_parse_json((const uint8_t *)good_json, strlen(good_json), &p, &diag) == 0);
    CHECK(p.profile_id == 0x80000007u && p.watermark_len == 8u);

    const char *bad_jsons[] = {
        "{\"name\":\"a\",\"name\":\"b\"}",          /* dup key */
        "{\"name\":\"a\",}",                        /* trailing comma */
        "{\"exposure_ev\":01}",                     /* leading zero */
        "{\"exposure_ev\":+0.5}",                   /* leading plus */
        "{\"exposure_ev\":NaN}",                    /* NaN */
        "{\"unknown\":1}",                          /* unknown key */
        "{\"name\":\"a\\nb\"}",                     /* forbidden \n escape */
        "{\"watermark\":{\"text\":\"\\uD800\"}}",   /* lone high surrogate */
        "{\"watermark\":{\"text\":\"\\uDC00\"}}",   /* lone low surrogate */
        "{\"watermark\":{\"text\":\"\\u202E\"}}",   /* BiDi RLO via \u escape */
        "{\"watermark\":{\"text\":\"\"}}",          /* empty explicit watermark text */
        "{\"watermark\":{\"position\":\"none\",\"text\":\"conflict\"}}", /* pos=none + text */
        "{} trailing"                               /* trailing tokens */
    };
    for (size_t k = 0u; k < sizeof(bad_jsons) / sizeof(bad_jsons[0]); ++k) {
        CHECK(xring_isp_preset_parse_json((const uint8_t *)bad_jsons[k],
                                          strlen(bad_jsons[k]), &p, &diag) != 0);
    }

    /* .cube with > 8 KiB streaming comment line + 2x2x2 identity resampled to 64^3 tile8x8 */
    size_t ccap = 10000u;
    char *cbuf = (char *)malloc(ccap);
    CHECK(cbuf != NULL);
    cbuf[0] = '#';
    memset(cbuf + 1u, 'x', 8500u);
    snprintf(cbuf + 8501u, ccap - 8501u,
             "\nTITLE \"open_tiny\"\nLUT_3D_SIZE 2\n"
             "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n");
    CHECK(xring_isp_preset_attach_cube_text(&p, (const uint8_t *)cbuf, strlen(cbuf),
                                            XRING_ISP_LUT_LAYOUT_TILE_8X8_64, 1.0f, &diag) == 0);
    CHECK(p.lut_dim == 64u && p.lut_bytes == XRING_ISP_LUT_COLORCUBE_BYTES);
    free(cbuf);

    const char *cube1d = "LUT_1D_SIZE 2\n0 0 0\n1 1 1\n";
    CHECK(xring_isp_preset_attach_cube_text(&p, (const uint8_t *)cube1d, strlen(cube1d),
                                            XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag) == -ENOTSUP);
    const char *cube_cr = "# bad\rcomment\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
    CHECK(xring_isp_preset_attach_cube_text(&p, (const uint8_t *)cube_cr, strlen(cube_cr),
                                            XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag) == -EBADMSG);

    /* Adversarial .cube attacks: NaN/Inf/negative/>1/oversized dim/0 dim/truncated/extra */
    {
        const char *bad_cubes[] = {
            "LUT_3D_SIZE 0\n",
            "LUT_3D_SIZE 1\n0 0 0\n",
            "LUT_3D_SIZE 66\n",
            "LUT_3D_SIZE 4294967296\n",
            "LUT_3D_SIZE 2\nNaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n-NaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n+Inf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n-Inf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n-0.001 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n1.001 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n0 0 0\n",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\r",
            "DOMAIN_MIN 1.0 0.0 0.0\nDOMAIN_MAX 0.5 1.0 1.0\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n"
        };
        for (size_t k = 0u; k < sizeof(bad_cubes) / sizeof(bad_cubes[0]); ++k) {
            CHECK(xring_isp_preset_attach_cube_text(&p, (const uint8_t *)bad_cubes[k],
                                                    strlen(bad_cubes[k]),
                                                    XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag) != 0);
        }
    }

    /* Non-POSIX LC_NUMERIC=de_DE.UTF-8 thread-local invariance across .conf, .json, .cube */
    {
        const char *req_de = getenv("XRING_REQUIRE_DE_LOCALE");
        locale_t de_loc = newlocale(LC_NUMERIC_MASK, "de_DE.UTF-8", (locale_t)0);
        locale_t prev_loc = (locale_t)0;
        xring_isp_preset_t lp;
        const char *de_conf = "name = de_conf\nexposure_ev = 0.75\nwb_gain = 1.1, 1.0, 0.9\n";
        const char *de_json = "{\"name\":\"de_json\",\"exposure_ev\":-0.25,\"contrast\":1.25}";
        const char *de_cube =
            "LUT_3D_SIZE 2\n0.0 0.0 0.0\n1.0 0.0 0.0\n0.0 1.0 0.0\n1.0 1.0 0.0\n"
            "0.0 0.0 1.0\n1.0 0.0 1.0\n0.0 1.0 1.0\n1.0 1.0 1.0\n";
        const char *bad_comma_cube =
            "LUT_3D_SIZE 2\n0,5 0.0 0.0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        double fv = 0.0;
        xring_isp_preset_init(&lp);
        if (req_de && req_de[0] == '1')
            CHECK(de_loc != (locale_t)0);
        if (de_loc != (locale_t)0)
            prev_loc = uselocale(de_loc);
        CHECK(xring_isp_parse_f64_strict("1.75", -4.0, 4.0, &fv) == 0 && fabs(fv - 1.75) < 1e-12);
        CHECK(xring_isp_parse_f64_strict("1,75", -4.0, 4.0, &fv) == -EINVAL);
        CHECK(xring_isp_preset_parse_conf((const uint8_t *)de_conf, strlen(de_conf), &lp, &diag) == 0);
        CHECK(fabs((double)lp.exposure_ev - 0.75) < 1e-6);
        CHECK(xring_isp_preset_parse_json((const uint8_t *)de_json, strlen(de_json), &lp, &diag) == 0);
        CHECK(fabs((double)lp.exposure_ev + 0.25) < 1e-6 && fabs((double)lp.contrast - 1.25) < 1e-6);
        CHECK(xring_isp_preset_attach_cube_text(&lp, (const uint8_t *)de_cube, strlen(de_cube),
                                                XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag) == 0);
        CHECK(xring_isp_preset_attach_cube_text(&lp, (const uint8_t *)bad_comma_cube, strlen(bad_comma_cube),
                                                XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag) != 0);
        xring_isp_preset_free(&lp);
        if (prev_loc != (locale_t)0)
            (void)uselocale(prev_loc);
        if (de_loc != (locale_t)0)
            freelocale(de_loc);
    }

    /* Exhaustive 262,144-entry 8x8 Tile <-> Packed 64x64x64 coordinate verification */
    uint8_t *tile = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES + 16u);
    uint8_t *cube = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES + 16u);
    uint8_t *back = (uint8_t *)malloc(XRING_ISP_LUT_COLORCUBE_BYTES);
    CHECK(tile && cube && back);
    for (uint32_t b = 0u; b < 64u; ++b) {
        uint32_t tx = b & 7u, ty = b >> 3;
        for (uint32_t g = 0u; g < 64u; ++g) {
            for (uint32_t r = 0u; r < 64u; ++r) {
                size_t toff = ((size_t)(ty * 64u + g) * 512u + (size_t)(tx * 64u + r)) * 3u;
                tile[toff + 0u] = (uint8_t)(r * 4u);
                tile[toff + 1u] = (uint8_t)(g * 4u);
                tile[toff + 2u] = (uint8_t)(b * 4u);
            }
        }
    }
    CHECK(xring_isp_lut_tile8x8_to_cube64(tile, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          cube, XRING_ISP_LUT_COLORCUBE_BYTES) == 0);
    for (uint32_t b = 0u; b < 64u; ++b) {
        for (uint32_t g = 0u; g < 64u; ++g) {
            for (uint32_t r = 0u; r < 64u; ++r) {
                size_t coff = (((size_t)b * 64u + g) * 64u + r) * 3u;
                if (cube[coff + 0u] != r * 4u || cube[coff + 1u] != g * 4u || cube[coff + 2u] != b * 4u) {
                    CHECK(false);
                    goto stop_coord;
                }
            }
        }
    }
    CHECK(true);
stop_coord:
    CHECK(xring_isp_lut_cube64_to_tile8x8(cube, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          back, XRING_ISP_LUT_COLORCUBE_BYTES) == 0);
    CHECK(memcmp(tile, back, XRING_ISP_LUT_COLORCUBE_BYTES) == 0);

    /* Overlap & short-buffer rejections */
    CHECK(xring_isp_lut_tile8x8_to_cube64(tile, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          tile, XRING_ISP_LUT_COLORCUBE_BYTES) == -EINVAL);
    CHECK(xring_isp_lut_tile8x8_to_cube64(tile, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          tile + 3u, XRING_ISP_LUT_COLORCUBE_BYTES) == -EINVAL);
    CHECK(xring_isp_lut_cube64_to_tile8x8(cube + 3u, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          cube, XRING_ISP_LUT_COLORCUBE_BYTES) == -EINVAL);
    CHECK(xring_isp_lut_tile8x8_to_cube64(tile, XRING_ISP_LUT_COLORCUBE_BYTES,
                                          cube, XRING_ISP_LUT_COLORCUBE_BYTES - 1u) == -ENOSPC);

    /* export-colorcube overlap with preset->lut_rgb8 or out_sha256 rejected */
    CHECK(xring_isp_preset_export_colorcube(&p, XRING_ISP_LUT_LAYOUT_CUBE_PACKED, false,
                                            p.lut_rgb8, p.lut_bytes, NULL) == -EINVAL);
    CHECK(xring_isp_preset_export_colorcube(&p, XRING_ISP_LUT_LAYOUT_CUBE_PACKED, false,
                                            cube, XRING_ISP_LUT_COLORCUBE_BYTES, cube) == -EINVAL);

    /* eval_rgb_f64 +1 EV doubles 0.25 -> 0.50; in-place aliasing safe */
    xring_isp_preset_free(&p);
    p.exposure_ev = 1.0f;
    double px[3] = { 0.25, 0.25, 0.25 };
    CHECK(xring_isp_preset_eval_rgb_f64(&p, true, px, px) == 0);
    CHECK(fabs(px[0] - 0.5) < 1e-12);
    px[0] = NAN;
    CHECK(xring_isp_preset_eval_rgb_f64(&p, true, px, px) == -EINVAL);

    free(tile);
    free(cube);
    free(back);
    xring_isp_preset_free(&p);
}

static void test_r82_auditor_and_rsc(void)
{
    uint8_t base_elf[0x2400];
    uint8_t mut[0x2400];
    size_t elen = build_valid_r82_elf(base_elf, sizeof(base_elf));
    xring_isp_r82_policy_t pol;
    xring_isp_r82_audit_report_t rep;
    xring_isp_rproc_rsc_table_t tbl;
    xring_isp_rsc_report_t rrep;

    CHECK(elen == 0x2400u);
    memset(&pol, 0, sizeof(pol));
    pol.audit_flags = XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE;
    CHECK(xring_isp_r82_audit_firmware(base_elf, elen, &pol, &rep) == 0);
    CHECK(rep.has_rsc_table && rep.rsc.is_xring_layout && rep.wx_clean && rep.mmio_clean);
    CHECK(rep.rvbar_low == (0x80000000u >> 2) && rep.rvbar_high == 0u);
    CHECK(rep.load_seg_count == 3u);

    /* Off-by-one strict `< 0x85C00000` check matching xrisp_rproc_da_to_va */
    CHECK(xring_isp_r82_check_load_range(0x80000000ULL, 0x05C00000ULL) == -ERANGE);
    CHECK(xring_isp_r82_check_load_range(0x80000000ULL, 0x05BFFFFFULL) == 0);
    CHECK(xring_isp_r82_check_load_range(UINT64_MAX - 8ULL, 16ULL) == -EOVERFLOW);
    CHECK(xring_isp_r82_is_forbidden_mmio(0xE508A000ULL, 0x1000ULL));
    CHECK(xring_isp_r82_is_forbidden_mmio(0xE5609000ULL, 0x1000ULL));
    CHECK(xring_isp_r82_is_forbidden_mmio(0x4370C000ULL, 0x1000ULL));
    CHECK(xring_isp_r82_is_forbidden_mmio(0x840000000ULL, 0x1000ULL));

    /* XRING_CONT rejected unconditionally even with ALLOW_RAW_BIN */
    const uint8_t xcont[16] = "XRING_CONT_DATA";
    pol.audit_flags = XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN;
    CHECK(xring_isp_r82_audit_firmware(xcont, sizeof(xcont), &pol, &rep) == -EPERM);
    CHECK(rep.format == XRING_ISP_FW_FMT_XRING_CONT);

    /* Raw binary accepted ONLY with ALLOW_RAW_BIN & 4B aligned */
    const uint8_t raw8[8] = { 0x7Fu, 0x20u, 0x03u, 0xD5u, 0x1Fu, 0x20u, 0x03u, 0xD5u };
    pol.audit_flags = XRING_ISP_R82_AUDIT_STRICT;
    CHECK(xring_isp_r82_audit_firmware(raw8, 8u, &pol, &rep) == -ENOTSUP);
    pol.audit_flags = XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN;
    CHECK(xring_isp_r82_audit_firmware(raw8, 8u, &pol, &rep) == 0 && rep.format == XRING_ISP_FW_FMT_RAW_BIN);
    CHECK(xring_isp_r82_audit_firmware(raw8, 6u, &pol, &rep) == -EBADMSG);

    /* Adversarial ELF64 mutations */
    pol.audit_flags = XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE;

    /* 1. Extended section count e_shnum == 0 with e_shoff != 0 */
    memcpy(mut, base_elf, elen);
    wr_u16_le(mut + 60u, 0u);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -ENOTSUP);

    /* 2. SHN_XINDEX */
    memcpy(mut, base_elf, elen);
    wr_u16_le(mut + 62u, 0xFFFFu);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 3. PN_XNUM */
    memcpy(mut, base_elf, elen);
    wr_u16_le(mut + 56u, 0xFFFFu);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 4. p_paddr 64-bit wraparound */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 112u + 24u, UINT64_MAX - 0xFFULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EOVERFLOW);

    /* 5. p_vaddr 64-bit wraparound */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 112u + 16u, UINT64_MAX - 0xFFULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EOVERFLOW);

    /* 6. p_paddr hitting ISP_MCU_CTL MMIO 0xE508A000 */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 112u + 24u, 0xE508A000ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);

    /* 7. W^X PT_LOAD (PF_R|PF_W|PF_X = 7) */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 64u + 4u, 7u);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);

    /* 8. PT_INTERP rejected */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 64u + 112u + 0u, 3u);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);

    /* 9. e_entry pointing into NOBITS (filesz=0) */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 32u, 0ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 10. Overlapping p_paddr */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 56u + 24u, 0x80000000ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 11. SHT_NOBITS .resource_table rejected */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 0x2200u + 128u + 4u, 8u);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 12. Duplicate .resource_table rejected */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 0x2200u + 192u + 0u, 7u);
    wr_u32_le(mut + 0x2200u + 192u + 4u, 1u);
    wr_u64_le(mut + 0x2200u + 192u + 32u, 248ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 13. RSC_DEVMEM forbidden in .resource_table */
    xring_isp_r82_init_default_rsc_table(&tbl);
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == 0);
    tbl.log_trace_hdr.type = XRING_ISP_RSC_DEVMEM;
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EPERM);

    /* 14. Overlapping resource offsets rejected */
    xring_isp_r82_init_default_rsc_table(&tbl);
    tbl.offset[1] = tbl.offset[0] + 4u;
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EBADMSG);

    /* 15. Non-power-of-two vring num rejected */
    xring_isp_r82_init_default_rsc_table(&tbl);
    tbl.rpmsg_vring0.num = 100u;
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EBADMSG);

    /* 16. Unknown audit_flags rejected */
    pol.audit_flags = 0x8000u;
    CHECK(xring_isp_r82_audit_firmware(base_elf, elen, &pol, &rep) == -EINVAL);

    /* 17. 4 KiB page-granularity W^X aliasing between RX and RW PT_LOAD rejected */
    pol.audit_flags = XRING_ISP_R82_AUDIT_STRICT;
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 112u + 8u, 0x1100ULL);
    wr_u64_le(mut + 64u + 112u + 16u, 0x80000100ULL);
    wr_u64_le(mut + 64u + 112u + 24u, 0x80000100ULL);
    wr_u64_le(mut + 64u + 112u + 48u, 0x1000ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);

    /* 18. PT_LOAD overlapping ELF header [0..64) rejected */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 8u, 0ULL);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 19. Non-zero fw_rsc_config.reserved and 0xF4 alignment pad rejected */
    xring_isp_r82_init_default_rsc_table(&tbl);
    tbl.config.reserved[3] = 0xDEADBEEFu;
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EBADMSG);
    xring_isp_r82_init_default_rsc_table(&tbl);
    ((uint8_t *)&tbl)[0xF4u] = 0x01u;
    CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EBADMSG);

    /* 20. Duplicate XRISP_RSC_VENDOR_RAMLOG rejected */
    {
        uint8_t dup_rsc[128];
        memset(dup_rsc, 0, sizeof(dup_rsc));
        wr_u32_le(dup_rsc + 0u, 1u);
        wr_u32_le(dup_rsc + 4u, 2u);
        wr_u32_le(dup_rsc + 16u, 24u);
        wr_u32_le(dup_rsc + 20u, 72u);
        for (size_t e = 0u; e < 2u; ++e) {
            uint8_t *ep = dup_rsc + (e == 0u ? 24u : 72u);
            wr_u32_le(ep + 0u, XRING_ISP_RSC_VENDOR_RAMLOG);
            wr_u32_le(ep + 4u, XRING_ISP_RSC_ADDR_ANY);
            memcpy(ep + 16u, "ramlog", 6u);
        }
        CHECK(xring_isp_r82_validate_rsc_table(dup_rsc, 120u, &rrep) == -EBADMSG);
    }

    /* 21. SHT_NULL .resource_table with huge out-of-bounds sh_off MUST reject (no SIGSEGV!)
     *     both with SHF_ALLOC set and with SHF_ALLOC cleared. */
    pol.audit_flags = XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE;
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 0x2200u + 128u + 4u, 0u);              /* sh_type = SHT_NULL */
    wr_u64_le(mut + 0x2200u + 128u + 24u, 0x40000000ULL);  /* huge OOB sh_off */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);
    wr_u64_le(mut + 0x2200u + 128u + 8u, 0ULL);            /* also clear SHF_ALLOC */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 21b. .resource_table crossing end of its PT_LOAD segment rejected */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 56u + 32u, 128ULL);              /* shrink LOAD 1 filesz < 248 */
    wr_u64_le(mut + 64u + 56u + 40u, 128ULL);              /* shrink LOAD 1 memsz < 248 */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 22. Non-SHF_ALLOC / unmapped .resource_table outside PT_LOAD rejected */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 0x2200u + 128u + 8u, 0ULL);            /* clear SHF_ALLOC */
    wr_u64_le(mut + 0x2200u + 128u + 16u, 0ULL);           /* sh_addr = 0 */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 23. Executable .resource_table inside PF_X rejected */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 0x2200u + 128u + 8u, 6ULL);            /* SHF_ALLOC | SHF_EXECINSTR */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);

    /* 24. .resource_table with sh_type = SHT_NOTE (7) rejected */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 0x2200u + 128u + 4u, 7u);
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 25. Non-identity entry segment (p_vaddr != p_paddr) rejected */
    memcpy(mut, base_elf, elen);
    wr_u64_le(mut + 64u + 24u, 0x80010000ULL);             /* p0.p_paddr != e_entry */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EBADMSG);

    /* 26. Early PT_LOAD rejection must normalize min_vaddr to 0 (never UINT64_MAX sentinel) */
    memcpy(mut, base_elf, elen);
    wr_u32_le(mut + 64u + 4u, 7u);                         /* PF_R | PF_W | PF_X on phdr[0] */
    CHECK(xring_isp_r82_audit_firmware(mut, elen, &pol, &rep) == -EPERM);
    CHECK(rep.min_vaddr == 0ULL && rep.load_seg_count == 0u);

    /* 27. Non-zero trailing bytes after extended resource table, inter-entry gap junk,
     *     unaligned fixed vring da, and duplicate RSC_VDEV rejected */
    {
        uint8_t big_rsc[264];
        memset(big_rsc, 0, sizeof(big_rsc));
        xring_isp_r82_init_default_rsc_table(&tbl);
        memcpy(big_rsc, &tbl, sizeof(tbl));
        CHECK(xring_isp_r82_validate_rsc_table(big_rsc, sizeof(big_rsc), &rrep) == 0);
        big_rsc[252] = 0xAAu;
        CHECK(xring_isp_r82_validate_rsc_table(big_rsc, sizeof(big_rsc), &rrep) == -EBADMSG);

        /* Non-zero gap byte between entry 0 and entry 1 */
        memset(big_rsc, 0, sizeof(big_rsc));
        wr_u32_le(big_rsc + 0u, 1u);
        wr_u32_le(big_rsc + 4u, 2u);
        wr_u32_le(big_rsc + 16u, 24u);
        wr_u32_le(big_rsc + 20u, 80u); /* 8-byte gap at [72..80) */
        memcpy(big_rsc + 24u, ((const uint8_t *)&tbl) + 24u, 48u);
        memcpy(big_rsc + 80u, ((const uint8_t *)&tbl) + 72u, 172u);
        CHECK(xring_isp_r82_validate_rsc_table(big_rsc, 252u, &rrep) == 0);
        big_rsc[74] = 0x55u;
        CHECK(xring_isp_r82_validate_rsc_table(big_rsc, 252u, &rrep) == -EBADMSG);

        /* Unaligned fixed vring da */
        xring_isp_r82_init_default_rsc_table(&tbl);
        tbl.rpmsg_vring0.da = (uint32_t)(XRING_ISP_R82_VRING0_DA + 4u); /* align=64 */
        CHECK(xring_isp_r82_validate_rsc_table((const uint8_t *)&tbl, sizeof(tbl), &rrep) == -EBADMSG);

        /* Multiple standard RSC_VDEV entries rejected */
        memset(big_rsc, 0, sizeof(big_rsc));
        wr_u32_le(big_rsc + 0u, 1u);
        wr_u32_le(big_rsc + 4u, 2u);
        wr_u32_le(big_rsc + 16u, 24u);
        wr_u32_le(big_rsc + 20u, 72u);
        for (size_t e = 0u; e < 2u; ++e) {
            uint8_t *ep = big_rsc + (e == 0u ? 24u : 72u);
            wr_u32_le(ep + 0u, XRING_ISP_RSC_VDEV);
            wr_u32_le(ep + 4u, XRING_ISP_VIRTIO_ID_RPMSG);
            ep[4u + 21u] = 1u; /* num_of_vrings = 1 */
            wr_u32_le(ep + 28u + 0u, XRING_ISP_RSC_ADDR_ANY);
            wr_u32_le(ep + 28u + 4u, 64u);
            wr_u32_le(ep + 28u + 8u, 128u);
        }
        CHECK(xring_isp_r82_validate_rsc_table(big_rsc, 120u, &rrep) == -EBADMSG);
    }
}

static void test_r82_fsm(void)
{
    xring_isp_r82_fsm_t fsm, snap;
    xring_isp_r82_event_arg_t ev;
    uint8_t hash[32];
    memset(hash, 0x33, sizeof(hash));

    /* Without stock RO fallback, research slot MUST be refused */
    xring_isp_r82_fsm_init(&fsm, false);
    snap = fsm;
    memset(&ev, 0, sizeof(ev));
    ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
    ev.now_ms = 100ULL;
    ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EPERM);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    /* Full lifecycle + exact timeouts + TIME_SYNC + anti-clock-poisoning */
    xring_isp_r82_fsm_init(&fsm, true);
    snap = fsm;
    ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
    ev.now_ms = UINT64_MAX;
    ev.scene = XRING_ISP_SCENE_SAFE_AON_BOOT;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EPERM);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    ev.now_ms = 1000ULL;
    ev.scene = XRING_ISP_SCENE_NORMAL_BOOT;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);

    /* Zero hash rejected with 0 mutation */
    snap = fsm;
    memset(&ev, 0, sizeof(ev));
    ev.event = XRING_ISP_R82_EVT_ELF_AUDIT_OK;
    ev.now_ms = 1010ULL;
    ev.boot_addr = XRING_ISP_R82_BOOT_ADDR;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EINVAL);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    memcpy(ev.fw_sha256, hash, 32u);
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    CHECK(fsm.state == XRING_ISP_R82_STATE_ELF_VALIDATED);

    memset(&ev, 0, sizeof(ev));
    ev.event = XRING_ISP_R82_EVT_RPROC_START_OK;
    ev.now_ms = 1020ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);

    /* RPMSG ready before MBOX_BOOT_DONE rejected */
    snap = fsm;
    ev.event = XRING_ISP_R82_EVT_RPMSG_EPT_READY;
    ev.now_ms = 1030ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EPROTO);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    /* Timeout boundary: 1020 + 1001 = 2021 fails -ETIMEDOUT without mutating clock */
    snap = fsm;
    ev.event = XRING_ISP_R82_EVT_MBOX_BOOT_DONE;
    ev.now_ms = 2021ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -ETIMEDOUT);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    /* Exact deadline 2020 succeeds because failed 2021 did NOT poison last_ts_ms! */
    ev.now_ms = 2020ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);

    ev.event = XRING_ISP_R82_EVT_RPMSG_EPT_READY;
    ev.now_ms = 2050ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    CHECK(fsm.state == XRING_ISP_R82_STATE_RPMSG_READY && fsm.boot_count == 1u);

    /* Backward clock rejected */
    snap = fsm;
    ev.event = XRING_ISP_R82_EVT_STOP_REQ;
    ev.now_ms = 2049ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EINVAL);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);

    /* Corrupted start_ts_ms > last_ts_ms rejected -EPROTO without mutation */
    {
        xring_isp_r82_fsm_t bad = fsm;
        bad.start_ts_ms = bad.last_ts_ms + 100ULL;
        xring_isp_r82_fsm_t bad_snap = bad;
        ev.now_ms = bad.last_ts_ms + 1ULL;
        CHECK(xring_isp_r82_fsm_step(&bad, &ev) == -EPROTO);
        CHECK(memcmp(&bad, &bad_snap, sizeof(bad)) == 0);
    }

    /* TIME_SYNC interval */
    snap = fsm;
    ev.event = XRING_ISP_R82_EVT_TIME_SYNC_TICK;
    ev.now_ms = 1020ULL + XRING_ISP_TIME_SYNC_INTERVAL_MS - 1ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EAGAIN);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);
    ev.now_ms = 1020ULL + XRING_ISP_TIME_SYNC_INTERVAL_MS;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0 && fsm.time_sync_count == 1u);

    ev.event = XRING_ISP_R82_EVT_STOP_REQ;
    ev.now_ms += 10ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0 && fsm.wfi_requested);
    ev.event = XRING_ISP_R82_EVT_DRAIN_COMPLETE;
    ev.now_ms += 10ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0 && fsm.state == XRING_ISP_R82_STATE_OFF);

    /* Rollback latch MUST NOT be cleared by SELECT_SLOT(STOCK_RO); only ROLLBACK_STOCK clears it.
     * ELF_AUDIT_FAIL must also reset scene back to NORMAL_BOOT. */
    memset(&ev, 0, sizeof(ev));
    ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
    ev.now_ms = fsm.last_ts_ms + 10ULL;
    ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    ev.event = XRING_ISP_R82_EVT_POWER_ON_REQ;
    ev.now_ms += 10ULL;
    ev.scene = XRING_ISP_SCENE_SHAKE_BOOT;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    ev.event = XRING_ISP_R82_EVT_ELF_AUDIT_FAIL;
    ev.now_ms += 10ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    CHECK(fsm.state == XRING_ISP_R82_STATE_OFF && fsm.rollback_latched &&
          fsm.active_slot == XRING_ISP_SLOT_STOCK_RO &&
          fsm.scene == XRING_ISP_SCENE_NORMAL_BOOT);
    ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
    ev.now_ms += 10ULL;
    ev.target_slot = XRING_ISP_SLOT_STOCK_RO;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0);
    CHECK(fsm.rollback_latched); /* latch preserved! */
    snap = fsm;
    ev.now_ms += 10ULL;
    ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == -EPERM);
    CHECK(memcmp(&fsm, &snap, sizeof(fsm)) == 0);
    ev.event = XRING_ISP_R82_EVT_ROLLBACK_STOCK;
    ev.now_ms += 10ULL;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0 && !fsm.rollback_latched && fsm.last_error == 0u);
    ev.event = XRING_ISP_R82_EVT_SELECT_SLOT;
    ev.now_ms += 10ULL;
    ev.target_slot = XRING_ISP_SLOT_RESEARCH_ISOLATED;
    CHECK(xring_isp_r82_fsm_step(&fsm, &ev) == 0 && fsm.active_slot == XRING_ISP_SLOT_RESEARCH_ISOLATED);
}

typedef struct {
    unsigned tid;
    const char *tmp_root;
} worker_arg_t;

static void *tsan_worker(void *vp)
{
    worker_arg_t *wa = (worker_arg_t *)vp;
    uint8_t elf[0x2400];
    size_t elen = build_valid_r82_elf(elf, sizeof(elf));
    char fpath[PATH_MAX];
    snprintf(fpath, sizeof(fpath), "%s/tsan_w%u.xiso", wa->tmp_root, wa->tid);

    for (unsigned r = 0u; r < 16u; ++r) {
        xring_isp_preset_t p, d;
        uint8_t *buf = NULL;
        uint8_t *rb = NULL;
        size_t len = 0u, rl = 0u;
        xring_isp_r82_audit_report_t rep;

        xring_isp_preset_init(&p);
        xring_isp_preset_init(&d);
        p.profile_id = XRING_ISP_PROFILE_ID_OPEN_MIN + wa->tid * 100u + r;
        CHECK(xring_isp_preset_attach_analytical_lut(&p, XRING_ISP_LUT_PRESET_COOL_SLATE,
                                                     4u, XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 0.5f) == 0);
        CHECK(xring_isp_preset_encode_xiso(&p, &buf, &len, NULL) == 0);
        CHECK(xring_isp_write_file_atomic(fpath, buf, len) == 0);
        CHECK(xring_isp_read_file_bounded(fpath, len, &rb, &rl) == 0 && rl == len);
        CHECK(xring_isp_preset_decode_xiso(rb, rl, &d, NULL, NULL) == 0);
        CHECK(xring_isp_r82_audit_firmware(elf, elen, NULL, &rep) == 0);
        free(buf);
        free(rb);
        xring_isp_preset_free(&p);
        xring_isp_preset_free(&d);
    }
    (void)unlink(fpath);
    return NULL;
}

static void test_tsan_concurrency(const char *tmp_root)
{
    pthread_t th[4];
    worker_arg_t args[4];
    for (unsigned i = 0u; i < 4u; ++i) {
        args[i].tid = i;
        args[i].tmp_root = tmp_root;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (unsigned i = 0u; i < 4u; ++i)
        CHECK(pthread_join(th[i], NULL) == 0);
}

static void test_fuzz_20000(void)
{
    uint64_t rng = 0xF3C0DE2026120501ULL;
    xring_isp_preset_t p, seed_p;
    xring_isp_diag_t diag;
    xring_isp_preset_info_t info;
    uint8_t *seed_xiso = NULL;
    size_t seed_xiso_len = 0u;
    uint8_t scratch[0x2400];
    uint8_t seed_elf[0x2400];
    size_t seed_elf_len = build_valid_r82_elf(seed_elf, sizeof(seed_elf));
    xring_isp_rproc_rsc_table_t seed_rsc;

    xring_isp_preset_init(&seed_p);
    xring_isp_preset_init(&p);
    CHECK(xring_isp_preset_attach_analytical_lut(&seed_p, XRING_ISP_LUT_PRESET_WARM_FILMIC,
                                                 2u, XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 0.5f) == 0);
    CHECK(xring_isp_preset_encode_xiso(&seed_p, &seed_xiso, &seed_xiso_len, NULL) == 0);
    xring_isp_r82_init_default_rsc_table(&seed_rsc);

    /* 1. 4,000 rounds XISO binary fuzz (half with recomputed CRC+SHA256!) */
    for (unsigned i = 0u; i < 4000u; ++i) {
        size_t flen;
        if ((i & 3u) == 0u) {
            flen = (size_t)(xorshift64(&rng) % 512u);
            for (size_t j = 0u; j < flen; ++j) scratch[j] = (uint8_t)xorshift64(&rng);
        } else {
            flen = seed_xiso_len;
            memcpy(scratch, seed_xiso, flen);
            unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 6u);
            for (unsigned f = 0u; f < flips; ++f) {
                size_t idx = (size_t)(xorshift64(&rng) % flen);
                scratch[idx] ^= (uint8_t)(1u << (xorshift64(&rng) & 7u));
            }
            if ((i & 1u) == 0u && flen >= XRING_ISP_XISO_HDR_SIZE)
                recompute_xiso_integrity(scratch, flen);
        }
        (void)xring_isp_preset_decode_xiso(scratch, flen, &p, &info, &diag);
    }
    CHECK(true);

    /* 2. 3,000 rounds .conf parser fuzz */
    const char *conf_seed = "name = fz\nexposure_ev = 0.2\nwb_gain = 1,1,1\ntone_curve = 0,0.5,1\n";
    for (unsigned i = 0u; i < 3000u; ++i) {
        size_t flen = (i & 1u) ? strlen(conf_seed) : (size_t)(xorshift64(&rng) % 192u);
        if (i & 1u) {
            memcpy(scratch, conf_seed, flen);
            unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 4u);
            for (unsigned f = 0u; f < flips; ++f)
                scratch[xorshift64(&rng) % flen] = (uint8_t)xorshift64(&rng);
        } else {
            for (size_t j = 0u; j < flen; ++j) scratch[j] = (uint8_t)xorshift64(&rng);
        }
        (void)xring_isp_preset_parse_conf(scratch, flen, &p, &diag);
    }
    CHECK(true);

    /* 3. 3,000 rounds strict JSON parser fuzz */
    const char *json_seed = "{\"name\":\"fz\",\"exposure_ev\":0.1,\"lut\":{\"preset\":\"warm\",\"dim\":2},\"watermark\":{\"text\":\"ok\"}}";
    for (unsigned i = 0u; i < 3000u; ++i) {
        size_t flen = (i & 1u) ? strlen(json_seed) : (size_t)(xorshift64(&rng) % 192u);
        if (i & 1u) {
            memcpy(scratch, json_seed, flen);
            unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 5u);
            for (unsigned f = 0u; f < flips; ++f)
                scratch[xorshift64(&rng) % flen] = (uint8_t)xorshift64(&rng);
        } else {
            for (size_t j = 0u; j < flen; ++j) scratch[j] = (uint8_t)xorshift64(&rng);
        }
        (void)xring_isp_preset_parse_json(scratch, flen, &p, &diag);
    }
    CHECK(true);

    /* 4. 2,000 rounds .cube parser fuzz */
    const char *cube_seed = "TITLE \"x\"\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
    for (unsigned i = 0u; i < 2000u; ++i) {
        size_t flen = strlen(cube_seed);
        memcpy(scratch, cube_seed, flen);
        unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 5u);
        for (unsigned f = 0u; f < flips; ++f)
            scratch[xorshift64(&rng) % flen] = (uint8_t)xorshift64(&rng);
        (void)xring_isp_preset_attach_cube_text(&p, scratch, flen,
                                                XRING_ISP_LUT_LAYOUT_CUBE_PACKED, 1.0f, &diag);
    }
    CHECK(true);

    /* 5. 4,000 rounds Cortex-R82 ELF64 auditor fuzz */
    for (unsigned i = 0u; i < 4000u; ++i) {
        xring_isp_r82_policy_t pol;
        xring_isp_r82_audit_report_t rep;
        size_t flen;
        pol.max_mem_bytes = 0ULL;
        pol.audit_flags = (i & 1u) ? XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE : XRING_ISP_R82_AUDIT_STRICT;
        if ((i & 3u) == 0u) {
            flen = (size_t)(xorshift64(&rng) % 256u);
            for (size_t j = 0u; j < flen; ++j) scratch[j] = (uint8_t)xorshift64(&rng);
            if (flen >= 4u) { scratch[0] = 0x7Fu; scratch[1] = 'E'; scratch[2] = 'L'; scratch[3] = 'F'; }
        } else {
            flen = seed_elf_len - (size_t)((i % 7u == 0u) ? (xorshift64(&rng) % 1024u) : 0u);
            memcpy(scratch, seed_elf, flen);
            unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 8u);
            for (unsigned f = 0u; f < flips; ++f) {
                size_t idx = (size_t)(xorshift64(&rng) % flen);
                scratch[idx] ^= (uint8_t)xorshift64(&rng);
            }
        }
        (void)xring_isp_r82_audit_firmware(scratch, flen, &pol, &rep);
    }
    CHECK(true);

    /* 6. 2,000 rounds .resource_table fuzz */
    for (unsigned i = 0u; i < 2000u; ++i) {
        xring_isp_rsc_report_t rrep;
        size_t flen = (i & 3u) ? sizeof(seed_rsc) : (size_t)(xorshift64(&rng) % 300u);
        if (i & 3u) {
            memcpy(scratch, &seed_rsc, flen);
            unsigned flips = 1u + (unsigned)(xorshift64(&rng) % 6u);
            for (unsigned f = 0u; f < flips; ++f)
                scratch[xorshift64(&rng) % flen] ^= (uint8_t)xorshift64(&rng);
        } else {
            for (size_t j = 0u; j < flen; ++j) scratch[j] = (uint8_t)xorshift64(&rng);
        }
        (void)xring_isp_r82_validate_rsc_table(scratch, flen, &rrep);
    }
    CHECK(true);

    /* 7. 2,000 rounds R82 FSM fuzz asserting strict 0-byte mutation on EVERY rejected event */
    xring_isp_r82_fsm_t fsm;
    xring_isp_r82_fsm_init(&fsm, true);
    uint64_t t = 0ULL;
    for (unsigned i = 0u; i < 2000u; ++i) {
        xring_isp_r82_fsm_t snap = fsm;
        xring_isp_r82_event_arg_t ev;
        uint64_t r = xorshift64(&rng);
        memset(&ev, 0, sizeof(ev));
        ev.event = (xring_isp_r82_event_t)(r % 16u);
        if ((r & 0x100u) != 0u)
            ev.now_ms = (r & 0x200u) ? UINT64_MAX : (t > 5u ? t - 5u : 0u);
        else
            ev.now_ms = t + (r % 200u);
        ev.scene = (uint32_t)((r >> 12) % 7u);
        ev.target_slot = (uint32_t)((r >> 16) % 3u);
        ev.boot_addr = ((r >> 20) & 1u) ? XRING_ISP_R82_BOOT_ADDR : (XRING_ISP_R82_BOOT_ADDR + (r & 0xFFu));
        ev.fw_sha256[0] = (uint8_t)((r >> 24) & 0xFFu);
        int rc = xring_isp_r82_fsm_step(&fsm, &ev);
        if (rc != 0) {
            if (memcmp(&fsm, &snap, sizeof(fsm)) != 0) {
                CHECK(false);
                break;
            }
        } else {
            t = fsm.last_ts_ms;
            if (fsm.state == XRING_ISP_R82_STATE_OFF && fsm.regulators_on) {
                CHECK(false);
                break;
            }
        }
    }
    CHECK(true);

    free(seed_xiso);
    xring_isp_preset_free(&seed_p);
    xring_isp_preset_free(&p);
}

static void test_locate_firmware_dual_path(const char *tmp_root)
{
    char sr[1024], vd[1152], vfw_dir[1280], vfw[1408];
    char od[1152], ofw_dir[1280], ofw[1408], real_other[1408], sr_sym[1152], sr_esc[1152];
    char out_path[PATH_MAX];
    xring_isp_fw_locate_info_t info;
    const uint8_t v_bytes[16] = {
        'V','E','N','D','O','R','_','I','S','P','_','F','W','_','0','1'
    };
    const uint8_t o_bytes[20] = {
        'O','D','M','_','I','S','P','_','F','W','_','F','A','L','L','B','A','C','K','!'
    };

    CHECK(snprintf(sr, sizeof(sr), "%s/loc_root", tmp_root) < (int)sizeof(sr));
    CHECK(snprintf(vd, sizeof(vd), "%s/vendor", sr) < (int)sizeof(vd));
    CHECK(snprintf(vfw_dir, sizeof(vfw_dir), "%s/firmware", vd) < (int)sizeof(vfw_dir));
    CHECK(snprintf(vfw, sizeof(vfw), "%s/isp_firmware", vfw_dir) < (int)sizeof(vfw));
    CHECK(snprintf(od, sizeof(od), "%s/odm", sr) < (int)sizeof(od));
    CHECK(snprintf(ofw_dir, sizeof(ofw_dir), "%s/firmware", od) < (int)sizeof(ofw_dir));
    CHECK(snprintf(ofw, sizeof(ofw), "%s/isp_firmware", ofw_dir) < (int)sizeof(ofw));
    CHECK(snprintf(real_other, sizeof(real_other), "%s/target.bin", sr) < (int)sizeof(real_other));
    CHECK(snprintf(sr_sym, sizeof(sr_sym), "%s/loc_root_sym", tmp_root) < (int)sizeof(sr_sym));
    CHECK(snprintf(sr_esc, sizeof(sr_esc), "%s/../loc_root", sr) < (int)sizeof(sr_esc));

    /* Clean slate */
    (void)chmod(vd, 0755); (void)chmod(vfw_dir, 0755);
    (void)unlink(vfw); (void)rmdir(vfw); (void)unlink(vfw_dir); (void)rmdir(vfw_dir);
    (void)unlink(vd); (void)rmdir(vd);
    (void)unlink(ofw); (void)rmdir(ofw); (void)unlink(ofw_dir); (void)rmdir(ofw_dir);
    (void)unlink(od); (void)rmdir(od);
    (void)unlink(real_other); (void)unlink(sr_sym); (void)rmdir(sr);

    CHECK(mkdir(sr, 0755) == 0);
    CHECK(xring_isp_write_file_atomic(real_other, o_bytes, sizeof(o_bytes)) == 0);

    /* 1. Both missing -> -ENOENT */
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -ENOENT);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -ENOENT && info.fallback_rc == -ENOENT);
    CHECK(out_path[0] == '\0');

    /* 2. Invalid args & sysroot ".." escape & symlink sysroot */
    CHECK(xring_isp_locate_firmware(sr, out_path, 0u, &info) == -EINVAL);
    CHECK(xring_isp_locate_firmware(sr, NULL, 16u, &info) == -EINVAL);
    CHECK(xring_isp_locate_firmware("..", out_path, sizeof(out_path), &info) == -EINVAL);
    CHECK(xring_isp_locate_firmware(sr_esc, out_path, sizeof(out_path), &info) == -EINVAL);
    CHECK(symlink("loc_root", sr_sym) == 0);
    CHECK(xring_isp_locate_firmware(sr_sym, out_path, sizeof(out_path), &info) == -ELOOP);
    (void)unlink(sr_sym);

    /* 3. /odm only -> ODM_FALLBACK */
    CHECK(mkdir(od, 0755) == 0 && mkdir(ofw_dir, 0755) == 0);
    CHECK(xring_isp_write_file_atomic(ofw, o_bytes, sizeof(o_bytes)) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.file_size == sizeof(o_bytes));
    CHECK(info.primary_rc == -ENOENT && info.fallback_rc == 0);
    CHECK(strcmp(info.logical_path, XRING_ISP_STOCK_FW_FALLBACK_PATH) == 0);
    CHECK(strcmp(out_path, ofw) == 0);

    /* 4. Both present -> VENDOR_PRIMARY wins over /odm (also test trailing '/' on sysroot and NULL out_path) */
    CHECK(mkdir(vd, 0755) == 0 && mkdir(vfw_dir, 0755) == 0);
    CHECK(xring_isp_write_file_atomic(vfw, v_bytes, sizeof(v_bytes)) == 0);
    {
        char sr_slash[1040];
        CHECK(snprintf(sr_slash, sizeof(sr_slash), "%s///", sr) < (int)sizeof(sr_slash));
        CHECK(xring_isp_locate_firmware(sr_slash, out_path, sizeof(out_path), &info) == 0);
        CHECK(info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY && info.file_size == sizeof(v_bytes));
        CHECK(info.primary_rc == 0 && info.fallback_rc == 0);
        CHECK(strcmp(info.logical_path, XRING_ISP_STOCK_FW_PRIMARY_PATH) == 0);
        CHECK(strcmp(out_path, vfw) == 0);
        CHECK(xring_isp_locate_firmware(sr, NULL, 0u, &info) == 0 &&
              info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY);
        CHECK(xring_isp_locate_firmware(sr, out_path, 8u, &info) == -ENOSPC && out_path[0] == '\0' &&
              info.source == XRING_ISP_FW_LOC_NONE && info.file_size == 0ULL &&
              info.logical_path[0] == '\0' && info.primary_rc == 0);
        /* 4b. Atomic fd-pinned xring_isp_read_located_firmware() tests */
        {
            uint8_t *rbuf = NULL;
            size_t rlen = 0u;
            CHECK(xring_isp_read_located_firmware(sr, 0u, &rbuf, &rlen, out_path, sizeof(out_path), &info) == -EINVAL);
            CHECK(xring_isp_read_located_firmware(sr, 64u, NULL, &rlen, out_path, sizeof(out_path), &info) == -EINVAL);
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, NULL, out_path, sizeof(out_path), &info) == -EINVAL);
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, out_path, 0u, &info) == -EINVAL);
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, NULL, 16u, &info) == -EINVAL);
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, out_path, 8u, &info) == -ENOSPC &&
                  rbuf == NULL && rlen == 0u && out_path[0] == '\0' &&
                  info.source == XRING_ISP_FW_LOC_NONE && info.file_size == 0ULL && info.logical_path[0] == '\0');
            CHECK(xring_isp_read_located_firmware(sr, 4u, &rbuf, &rlen, out_path, sizeof(out_path), &info) == -EFBIG &&
                  rbuf == NULL && rlen == 0u && out_path[0] == '\0' &&
                  info.source == XRING_ISP_FW_LOC_NONE && info.file_size == 0ULL &&
                  info.logical_path[0] == '\0' && info.primary_rc == 0);
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, out_path, sizeof(out_path), &info) == 0);
            CHECK(rbuf != NULL && rlen == sizeof(v_bytes) && memcmp(rbuf, v_bytes, sizeof(v_bytes)) == 0);
            CHECK(info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY && info.file_size == sizeof(v_bytes));
            CHECK(strcmp(out_path, vfw) == 0);
            free(rbuf); rbuf = NULL;
            CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, NULL, 0u, &info) == 0);
            CHECK(rbuf != NULL && rlen == sizeof(v_bytes) && info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY);
            free(rbuf); rbuf = NULL;
        }
    }

    /* 5. Nested 0111/0111 execute-only /vendor and /vendor/firmware succeed via O_PATH */
    CHECK(chmod(vfw_dir, 0111) == 0 && chmod(vd, 0111) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY && info.file_size == sizeof(v_bytes));
    CHECK(chmod(vd, 0755) == 0 && chmod(vfw_dir, 0755) == 0);

    /* 6. /vendor leaf symlink -> safe fallback to real /odm (primary_rc == -ELOOP) */
    CHECK(unlink(vfw) == 0 && symlink(real_other, vfw) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -ELOOP && info.fallback_rc == 0);
    CHECK(strcmp(out_path, ofw) == 0);
    {
        uint8_t *rbuf = NULL;
        size_t rlen = 0u;
        CHECK(xring_isp_read_located_firmware(sr, 64u, &rbuf, &rlen, out_path, sizeof(out_path), &info) == 0);
        CHECK(rbuf != NULL && rlen == sizeof(o_bytes) && memcmp(rbuf, o_bytes, sizeof(o_bytes)) == 0);
        CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -ELOOP && info.fallback_rc == 0);
        free(rbuf);
    }

    /* 7. Dual symlinks (both leaf symlinks) -> 100% Fail-Closed -ELOOP */
    CHECK(unlink(ofw) == 0 && symlink(real_other, ofw) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -ELOOP);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -ELOOP && info.fallback_rc == -ELOOP);
    CHECK(out_path[0] == '\0');

    /* Restore real /odm */
    CHECK(unlink(ofw) == 0 && xring_isp_write_file_atomic(ofw, o_bytes, sizeof(o_bytes)) == 0);

    /* 8. /vendor directory itself is symlink (e.g. /vendor -> odm) -> safe fallback to /odm */
    CHECK(unlink(vfw) == 0 && rmdir(vfw_dir) == 0 && rmdir(vd) == 0);
    CHECK(symlink("odm", vd) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -ELOOP && info.fallback_rc == 0);

    /* 9. /vendor/firmware directory is symlink -> safe fallback to /odm */
    CHECK(unlink(vd) == 0 && mkdir(vd, 0755) == 0 && symlink("../odm/firmware", vfw_dir) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -ELOOP && info.fallback_rc == 0);

    /* 10. FIFO at /vendor/firmware/isp_firmware (must NOT hang!) -> falls back to /odm */
    CHECK(unlink(vfw_dir) == 0 && mkdir(vfw_dir, 0755) == 0 && mkfifo(vfw, 0644) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -EINVAL && info.fallback_rc == 0);

    /* 11. Dual FIFO -> 100% Fail-Closed -EINVAL (must NOT hang!) */
    CHECK(unlink(ofw) == 0 && mkfifo(ofw, 0644) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -EINVAL);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -EINVAL && info.fallback_rc == -EINVAL);

    /* 12. Directory masquerading as isp_firmware -> 100% Fail-Closed -EISDIR */
    CHECK(unlink(vfw) == 0 && mkdir(vfw, 0755) == 0);
    CHECK(unlink(ofw) == 0 && mkdir(ofw, 0755) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -EISDIR);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -EISDIR && info.fallback_rc == -EISDIR);

    /* 13. 0-byte empty file masquerading as isp_firmware -> -EBADMSG */
    CHECK(rmdir(vfw) == 0 && rmdir(ofw) == 0);
    CHECK(xring_isp_write_file_atomic(vfw, v_bytes, 0u) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -EBADMSG);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -EBADMSG && info.fallback_rc == -ENOENT);

    /* 14. Unreadable (0000) regular file at /vendor falls back to readable /odm (non-root) */
    CHECK(xring_isp_write_file_atomic(vfw, v_bytes, sizeof(v_bytes)) == 0);
    CHECK(xring_isp_write_file_atomic(ofw, o_bytes, sizeof(o_bytes)) == 0);
    if (geteuid() != 0) {
        CHECK(chmod(vfw, 0000) == 0);
        CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
        CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -EACCES && info.fallback_rc == 0);
        CHECK(strcmp(out_path, ofw) == 0);
        CHECK(chmod(vfw, 0644) == 0);
    }

    /* 15. Dual-failure severity: /vendor FIFO (-EINVAL) vs /odm symlink (-ELOOP) -> -ELOOP */
    CHECK(unlink(vfw) == 0 && mkfifo(vfw, 0644) == 0);
    CHECK(unlink(ofw) == 0 && symlink(real_other, ofw) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == -ELOOP);
    CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -EINVAL && info.fallback_rc == -ELOOP);

    /* 16. FIFO masquerading as /vendor dir itself (non-blocking) falls back to real /odm;
     * intermediate symlink inside sysroot is rejected fail-closed with -ELOOP. */
    CHECK(unlink(ofw) == 0 && xring_isp_write_file_atomic(ofw, o_bytes, sizeof(o_bytes)) == 0);
    CHECK(unlink(vfw) == 0 && rmdir(vfw_dir) == 0 && rmdir(vd) == 0);
    CHECK(mkfifo(vd, 0644) == 0);
    CHECK(xring_isp_locate_firmware(sr, out_path, sizeof(out_path), &info) == 0);
    CHECK(info.source == XRING_ISP_FW_LOC_ODM_FALLBACK && info.primary_rc == -ENOTDIR && info.fallback_rc == 0);
    {
        char sr_mid_lnk[1152], sr_via_mid[1280];
        CHECK(snprintf(sr_mid_lnk, sizeof(sr_mid_lnk), "%s/loc_mid_sym", tmp_root) < (int)sizeof(sr_mid_lnk));
        CHECK(snprintf(sr_via_mid, sizeof(sr_via_mid), "%s/loc_root", sr_mid_lnk) < (int)sizeof(sr_via_mid));
        (void)unlink(sr_mid_lnk);
        CHECK(symlink(".", sr_mid_lnk) == 0);
        CHECK(xring_isp_locate_firmware(sr_via_mid, out_path, sizeof(out_path), &info) == -ELOOP);
        CHECK(info.source == XRING_ISP_FW_LOC_NONE && info.primary_rc == -ELOOP && info.fallback_rc == -ELOOP);
        (void)unlink(sr_mid_lnk);
    }

    /* Cleanup */
    (void)unlink(vfw); (void)rmdir(vfw_dir); (void)unlink(vd); (void)rmdir(vd);
    (void)unlink(ofw); (void)rmdir(ofw_dir); (void)rmdir(od);
    (void)unlink(real_other); (void)rmdir(sr);
}

typedef struct {
    int dfd;
    const char *a;
    const char *b;
    _Atomic int stop;
    _Atomic int swaps;
    _Atomic int unsupported;
} isp_swap_ctx_t;

static void *isp_swap_thread(void *arg)
{
    isp_swap_ctx_t *s = (isp_swap_ctx_t *)arg;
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
} isp_fifo_writer_ctx_t;

static void *isp_fifo_writer_thread(void *arg)
{
    isp_fifo_writer_ctx_t *w = (isp_fifo_writer_ctx_t *)arg;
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

static void run_isp_fifo_toctou_case(const char *tmp_root, const char *tag, int mode)
{
    char d[540], sr[600], vd[640], vfw_dir[680], vfw[720], vfif[720], alias[640];
    const uint8_t payload[16] = {'I','S','P','_','T','O','C','T','O','U','_','P','I','N','_','1'};
    int dfd;
    isp_swap_ctx_t sa;
    isp_fifo_writer_ctx_t wa;
    pthread_t ts, tw;
    int i;

    CHECK(snprintf(d, sizeof(d), "%s/toctou_%s", tmp_root, tag) < (int)sizeof(d));
    CHECK(snprintf(sr, sizeof(sr), "%s/sr", d) < (int)sizeof(sr));
    CHECK(snprintf(vd, sizeof(vd), "%s/vendor", sr) < (int)sizeof(vd));
    CHECK(snprintf(vfw_dir, sizeof(vfw_dir), "%s/firmware", vd) < (int)sizeof(vfw_dir));
    CHECK(snprintf(vfw, sizeof(vfw), "%s/isp_firmware", vfw_dir) < (int)sizeof(vfw));
    CHECK(snprintf(vfif, sizeof(vfif), "%s/swap_fifo", vfw_dir) < (int)sizeof(vfif));
    CHECK(snprintf(alias, sizeof(alias), "%s/alias_fifo", d) < (int)sizeof(alias));

    (void)unlink(alias); (void)unlink(vfif); (void)unlink(vfw);
    (void)rmdir(vfw_dir); (void)rmdir(vd); (void)rmdir(sr); (void)rmdir(d);
    CHECK(mkdir(d, 0755) == 0 && mkdir(sr, 0755) == 0 &&
          mkdir(vd, 0755) == 0 && mkdir(vfw_dir, 0755) == 0);
    CHECK(xring_isp_write_file_atomic(vfw, payload, sizeof(payload)) == 0);
    CHECK(mkfifo(vfif, 0644) == 0);
    CHECK(link(vfif, alias) == 0);

    dfd = open(vfw_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dfd >= 0);
    sa.dfd = dfd; sa.a = "isp_firmware"; sa.b = "swap_fifo";
    atomic_init(&sa.stop, 0); atomic_init(&sa.swaps, 0); atomic_init(&sa.unsupported, 0);
    wa.fifo_alias = alias;
    atomic_init(&wa.ready, 0); atomic_init(&wa.stop, 0);
    atomic_init(&wa.woken, 0); atomic_init(&wa.exited, 0);

    CHECK(pthread_create(&tw, NULL, isp_fifo_writer_thread, &wa) == 0);
    while (!atomic_load(&wa.ready))
        usleep(1000);
    usleep(5000);
    CHECK(pthread_create(&ts, NULL, isp_swap_thread, &sa) == 0);

    for (i = 0; i < 4000 && !atomic_load(&wa.woken); ++i) {
        uint8_t *buf = NULL;
        size_t len = 0u;
        char outp[1024];
        xring_isp_fw_locate_info_t info;
        if (mode == 0) {
            int rc = xring_isp_read_file_bounded(vfw, 1024u, &buf, &len);
            if (rc == 0) {
                CHECK(len == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0);
                free(buf);
            } else {
                CHECK(rc == -EINVAL || rc == -EIO);
            }
        } else if (mode == 1) {
            int rc = xring_isp_locate_firmware(sr, outp, sizeof(outp), &info);
            CHECK(rc == 0 || rc == -EINVAL || rc == -EIO);
        } else {
            int rc = xring_isp_read_located_firmware(sr, 1024u, &buf, &len, outp, sizeof(outp), &info);
            if (rc == 0) {
                CHECK(len == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0 &&
                      info.source == XRING_ISP_FW_LOC_VENDOR_PRIMARY);
                free(buf);
            } else {
                CHECK(rc == -EINVAL || rc == -EIO);
                CHECK(info.source == XRING_ISP_FW_LOC_NONE);
            }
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
    (void)unlink(alias); (void)unlink(vfif); (void)unlink(vfw);
    (void)rmdir(vfw_dir); (void)rmdir(vd); (void)rmdir(sr); (void)rmdir(d);
}

static void test_fifo_toctou_pinned(const char *tmp_root)
{
    run_isp_fifo_toctou_case(tmp_root, "read", 0);
    run_isp_fifo_toctou_case(tmp_root, "locate", 1);
    run_isp_fifo_toctou_case(tmp_root, "read_loc", 2);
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
    char out_p[640], wmfw_p[640], base_isp[640], renamed_xcont[640], renamed_wmfw[640];
    const uint8_t orig_in[] = "name=unit_safe_test\n";
    const uint8_t pay_a[] = "XISO_OUT_A";
    const uint8_t pay_b[] = "XISO_OUT_B";
    const uint8_t xcont_hdr[] = {'X', 'R', 'I', 'N', 'G', '_', 'C', 'O', 'N', 'T', 0, 0};
    const uint8_t wmfw_hdr[] = {'W', 'M', 'F', 'W', 0, 0, 0, 0};
    const char *prot[1];
    xring_isp_write_opts_t opts;
    uint8_t *rd = NULL;
    size_t rlen = 0u;

    CHECK(snprintf(dir, sizeof(dir), "%s/safe_io", tmp_root) < (int)sizeof(dir));
    CHECK(snprintf(sub, sizeof(sub), "%s/sub", dir) < (int)sizeof(sub));
    (void)mkdir(dir, 0755);
    (void)mkdir(sub, 0755);

    CHECK(snprintf(in_p, sizeof(in_p), "%s/recipe.conf", dir) < (int)sizeof(in_p));
    CHECK(snprintf(in_alias, sizeof(in_alias), "%s/sub/../recipe.conf", dir) < (int)sizeof(in_alias));
    CHECK(snprintf(in_hl, sizeof(in_hl), "%s/recipe_hl.conf", dir) < (int)sizeof(in_hl));
    CHECK(snprintf(out_p, sizeof(out_p), "%s/out.xiso", dir) < (int)sizeof(out_p));
    CHECK(snprintf(wmfw_p, sizeof(wmfw_p), "%s/base.wmfw", dir) < (int)sizeof(wmfw_p));
    CHECK(snprintf(base_isp, sizeof(base_isp), "%s/isp_firmware", dir) < (int)sizeof(base_isp));
    CHECK(snprintf(renamed_xcont, sizeof(renamed_xcont), "%s/renamed_isp.raw", dir) < (int)sizeof(renamed_xcont));
    CHECK(snprintf(renamed_wmfw, sizeof(renamed_wmfw), "%s/renamed_dsp.raw", dir) < (int)sizeof(renamed_wmfw));

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(base_isp);
    (void)unlink(renamed_xcont); (void)unlink(renamed_wmfw);

    CHECK(xring_isp_write_file_atomic(in_p, orig_in, sizeof(orig_in) - 1u) == 0);
    CHECK(link(in_p, in_hl) == 0);

    memset(&opts, 0, sizeof(opts));
    opts.flags = (1u << 29);
    CHECK(xring_isp_write_file_safe(out_p, pay_a, sizeof(pay_a), &opts) == -EINVAL);

    /* Default denies overwrite (-EEXIST), --force permits ordinary regular file */
    CHECK(xring_isp_write_file_safe(out_p, pay_a, sizeof(pay_a), NULL) == 0);
    CHECK(xring_isp_write_file_safe(out_p, pay_b, sizeof(pay_b), NULL) == -EEXIST);
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_ISP_WRITE_FLAG_FORCE;
    CHECK(xring_isp_write_file_safe(out_p, pay_b, sizeof(pay_b), &opts) == 0);
    CHECK(xring_isp_read_file_bounded(out_p, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(pay_b) && memcmp(rd, pay_b, sizeof(pay_b)) == 0);
    free(rd); rd = NULL;

    /* Protected input refused even with FORCE (exact, alias, hardlink) */
    prot[0] = in_p;
    opts.protected_inputs = prot;
    opts.protected_input_count = 1u;
    CHECK(xring_isp_write_file_safe(in_p, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_isp_write_file_safe(in_alias, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_isp_write_file_safe(in_hl, pay_b, sizeof(pay_b), &opts) == -EPERM);

    /* Base firmware names & magics refused even with FORCE */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_ISP_WRITE_FLAG_FORCE;
    CHECK(xring_isp_write_file_safe(wmfw_p, pay_a, sizeof(pay_a), &opts) == -EPERM);
    CHECK(xring_isp_write_file_safe(base_isp, pay_a, sizeof(pay_a), &opts) == -EPERM);
    CHECK(xring_isp_write_file_atomic(renamed_xcont, xcont_hdr, sizeof(xcont_hdr)) == 0);
    CHECK(xring_isp_write_file_atomic(renamed_wmfw, wmfw_hdr, sizeof(wmfw_hdr)) == 0);
    CHECK(xring_isp_write_file_safe(renamed_xcont, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_isp_write_file_safe(renamed_wmfw, pay_b, sizeof(pay_b), &opts) == -EPERM);
    CHECK(xring_isp_read_file_bounded(renamed_xcont, 128u, &rd, &rlen) == 0);
    CHECK(rlen == sizeof(xcont_hdr) && memcmp(rd, xcont_hdr, sizeof(xcont_hdr)) == 0);
    free(rd); rd = NULL;

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(base_isp);
    (void)unlink(renamed_xcont); (void)unlink(renamed_wmfw);
    (void)rmdir(sub); (void)rmdir(dir);
}

int main(int argc, char **argv)
{
    const char *tmp_root = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : ".ut_isp_tmp";
    int fd_before = count_open_fds();
    int fd_after, fd_delta;
    (void)mkdir(tmp_root, 0755);

    test_crypto_and_math();
    test_utf8_and_io(tmp_root);
    test_write_file_safe_protection(tmp_root);
    test_locate_firmware_dual_path(tmp_root);
    test_fifo_toctou_pinned(tmp_root);
    test_preset_validation_and_xiso();
    test_recipes_cube_and_colorcube();
    test_r82_auditor_and_rsc();
    test_r82_fsm();
    test_tsan_concurrency(tmp_root);
    test_fuzz_20000();

    (void)rmdir(tmp_root);

    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0);

    unsigned long total_c = atomic_load(&g_checks);
    unsigned long total_f = atomic_load(&g_fails);
    if (total_f != 0UL) {
        fprintf(stderr, "ISP_OVL_UNIT_SUITE_FAIL (%lu/%lu failed, fd_delta=%d)\n", total_f, total_c, fd_delta);
        return 1;
    }
    printf("ISP_OVL_UNIT_SUITE_PASS (%lu/%lu checks, fuzz_rounds=20000, fd_delta=%d)\n", total_c, total_c, fd_delta);
    return 0;
}
