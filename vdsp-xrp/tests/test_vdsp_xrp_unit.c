/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_vdsp_xrp_unit.c - Comprehensive L1 host test suite for libxring_vdsp_xrp
 * (math accuracy vs libm, hardened I/O, 3D LUT .cube / 8x8 Tile / XL3D / float
 * vs Q0.16 interpolation, ELF32/ELF64 & XVDP plugin security boundaries, RPMSG
 * 16B & XRPM anti-replay window, plugin template kernels, and 8-thread TSan).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vdsp_xrp.h"
#include "../plugin_templates/include/xring_vdsp_plugin_abi.h"

extern const xring_vdsp_plugin_desc_t *xring_vdsp_denoise_get_desc(void);
extern int xring_vdsp_denoise_exec(const xring_vdsp_plugin_args_t *args);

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

static _Atomic unsigned g_checks = 0u;
static _Atomic unsigned g_failures = 0u;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        atomic_fetch_add(&g_checks, 1u);                                      \
        if (!(cond)) {                                                        \
            atomic_fetch_add(&g_failures, 1u);                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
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

static void wr_le64(uint8_t *p, uint64_t v)
{
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4u, (uint32_t)((v >> 32) & 0xFFFFFFFFu));
}

/* Build a minimal valid ELF32 Xtensa ET_EXEC plugin for unit testing. */
static size_t build_synth_xtensa_elf32(
    uint8_t *buf,
    size_t cap,
    uint32_t text_vaddr,
    uint32_t data_vaddr,
    uint32_t text_flags,
    uint32_t data_flags,
    uint32_t entry_addr,
    uint32_t data_memsz)
{
    const size_t total = 0x400u;
    if (cap < total)
        return 0u;
    memset(buf, 0, total);

    /* ELF32 header (52 bytes) */
    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 1u; /* ELFCLASS32 */
    buf[5] = 1u; /* ELFDATA2LSB */
    buf[6] = 1u; /* EV_CURRENT */
    wr_le16(buf + 16u, 2u); /* ET_EXEC */
    wr_le16(buf + 18u, XRING_VDSP_EM_XTENSA);
    wr_le32(buf + 20u, 1u); /* EV_CURRENT */
    wr_le32(buf + 24u, entry_addr);
    wr_le32(buf + 28u, 52u); /* e_phoff */
    wr_le32(buf + 32u, 0u);  /* e_shoff */
    wr_le32(buf + 36u, 0x300u); /* EF_XTENSA_XT_INSN | EF_XTENSA_XT_LIT */
    wr_le16(buf + 40u, 52u); /* e_ehsize */
    wr_le16(buf + 42u, 32u); /* e_phentsize */
    wr_le16(buf + 44u, 2u);  /* e_phnum */
    wr_le16(buf + 46u, 40u); /* e_shentsize */
    wr_le16(buf + 48u, 0u);  /* e_shnum */
    wr_le16(buf + 50u, 0u);  /* e_shstrndx */

    /* PHDR 0: PT_LOAD .text at offset 0x100, size 0x100, align 0x80 */
    {
        uint8_t *ph = buf + 52u;
        wr_le32(ph + 0u, 1u); /* PT_LOAD */
        wr_le32(ph + 4u, 0x100u);
        wr_le32(ph + 8u, text_vaddr);
        wr_le32(ph + 12u, text_vaddr);
        wr_le32(ph + 16u, 0x100u);
        wr_le32(ph + 20u, 0x100u);
        wr_le32(ph + 24u, text_flags);
        wr_le32(ph + 28u, 0x80u);
    }

    /* PHDR 1: PT_LOAD .data/.bss at offset 0x200, filesz 0x80, memsz data_memsz, align 0x80 */
    {
        uint8_t *ph = buf + 52u + 32u;
        wr_le32(ph + 0u, 1u); /* PT_LOAD */
        wr_le32(ph + 4u, 0x200u);
        wr_le32(ph + 8u, data_vaddr);
        wr_le32(ph + 12u, data_vaddr);
        wr_le32(ph + 16u, 0x80u);
        wr_le32(ph + 20u, data_memsz);
        wr_le32(ph + 24u, data_flags);
        wr_le32(ph + 28u, 0x80u);
    }
    return total;
}

/* Build a minimal valid ELF64 AArch64 ET_DYN plugin for unit testing. */
static size_t build_synth_aarch64_elf64(uint8_t *buf, size_t cap, uint32_t seg_flags, uint64_t vaddr)
{
    const size_t total = 0x2000u;
    if (cap < total)
        return 0u;
    memset(buf, 0, total);

    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2u; /* ELFCLASS64 */
    buf[5] = 1u; /* ELFDATA2LSB */
    buf[6] = 1u;
    wr_le16(buf + 16u, 3u); /* ET_DYN */
    wr_le16(buf + 18u, XRING_VDSP_EM_AARCH64);
    wr_le32(buf + 20u, 1u);
    wr_le64(buf + 24u, 0u);
    wr_le64(buf + 32u, 64u); /* e_phoff */
    wr_le16(buf + 52u, 64u); /* e_ehsize */
    wr_le16(buf + 54u, 56u); /* e_phentsize */
    wr_le16(buf + 56u, 2u);  /* e_phnum */
    wr_le16(buf + 58u, 64u); /* e_shentsize */

    /* PHDR 0: PT_LOAD RX */
    {
        uint8_t *ph = buf + 64u;
        wr_le32(ph + 0u, 1u); /* PT_LOAD */
        wr_le32(ph + 4u, seg_flags);
        wr_le64(ph + 8u, 0x1000u);
        wr_le64(ph + 16u, vaddr);
        wr_le64(ph + 24u, vaddr);
        wr_le64(ph + 32u, 0x1000u);
        wr_le64(ph + 40u, 0x1000u);
        wr_le64(ph + 48u, 0x1000u);
    }
    /* PHDR 1: PT_GNU_STACK RW (non-exec) */
    {
        uint8_t *ph = buf + 64u + 56u;
        wr_le32(ph + 0u, 0x6474E551u);
        wr_le32(ph + 4u, 6u); /* PF_R | PF_W */
        wr_le64(ph + 48u, 0x10u);
    }
    return total;
}

static void test_math_and_parsers(void)
{
    const double test_vals[] = {
        1e-315, 1e-300, 1e-12, 0.0001, 0.5, 0.7071067811865476, 1.0,
        1.4142135623730951, 2.0, 3.141592653589793, 10.0, 255.0, 65535.0,
        65025.0, 1e12, 1e100, 1e250
    };
    size_t i;
    uint32_t u32 = 0u;
    uint64_t u64 = 0u;
    double f64 = 0.0;

    CHECK(strcmp(xring_vdsp_version_str(), "1.0.0") == 0, "version string");
    CHECK(xring_vdsp_strerror(0) != NULL, "strerror(0)");
    CHECK(xring_vdsp_strerror(-EINVAL) != NULL, "strerror(-EINVAL)");
    CHECK(xring_vdsp_strerror(INT_MIN) != NULL, "strerror(INT_MIN) no UB");
    CHECK(xring_vdsp_strerror(-EALREADY) != NULL, "strerror(-EALREADY)");

    for (i = 0u; i < sizeof(test_vals) / sizeof(test_vals[0]); ++i) {
        double v = test_vals[i];
        double s_got = xring_vdsp_sqrt(v);
        double s_ref = sqrt(v);
        double s_rel = fabs(s_got - s_ref) / (s_ref > 0.0 ? s_ref : 1.0);
        double l_got = xring_vdsp_log10(v);
        double l_ref = log10(v);
        double l_abs = fabs(l_got - l_ref);
        CHECK(s_rel < 1e-12, "pure-C11 sqrt matches libm within 1e-12");
        CHECK(l_abs < 1e-11, "pure-C11 log10 matches libm within 1e-11");
    }

    CHECK(xring_vdsp_sqrt(0.0) == 0.0, "sqrt(0)==0");
    CHECK(!xring_vdsp_isfinite_f64(xring_vdsp_sqrt(-1.0)), "sqrt(-1) NaN");
    CHECK(!xring_vdsp_isfinite_f64(xring_vdsp_log10(0.0)), "log10(0) -Inf");
    CHECK(!xring_vdsp_isfinite_f64(xring_vdsp_log10(-2.0)), "log10(-2) NaN");

    /* Strict numeric parsers */
    CHECK(xring_vdsp_parse_u32_strict("42", 0u, 100u, false, &u32) == 0 && u32 == 42u, "u32 dec");
    CHECK(xring_vdsp_parse_u32_strict("0x80000001", 0u, UINT32_MAX, true, &u32) == 0 && u32 == 0x80000001u, "u32 hex");
    CHECK(xring_vdsp_parse_u32_strict("0x10", 0u, 100u, false, &u32) == -EINVAL, "u32 hex refused");
    CHECK(xring_vdsp_parse_u32_strict(" 42", 0u, 100u, false, &u32) == -EINVAL, "u32 leading space");
    CHECK(xring_vdsp_parse_u32_strict("-1", 0u, 100u, false, &u32) == -EINVAL, "u32 neg");
    CHECK(xring_vdsp_parse_u64_strict("18446744073709551615", 1u, UINT64_MAX, false, &u64) == 0 && u64 == UINT64_MAX, "u64 max");
    CHECK(xring_vdsp_parse_f64_strict("0.5", 0.0, 1.0, &f64) == 0 && fabs(f64 - 0.5) < 1e-12, "f64 ok");
    CHECK(xring_vdsp_parse_f64_strict("1e-5", 0.0, 1.0, &f64) == 0, "f64 sci");
    CHECK(xring_vdsp_parse_f64_strict("NaN", 0.0, 1.0, &f64) == -EINVAL, "f64 NaN refused");
    CHECK(xring_vdsp_parse_f64_strict("inf", 0.0, 1.0, &f64) == -EINVAL, "f64 Inf refused");
    CHECK(xring_vdsp_parse_f64_strict("0,5", 0.0, 1.0, &f64) == -EINVAL, "f64 comma refused");
    CHECK(xring_vdsp_parse_f64_strict("0x1p0", 0.0, 1.0, &f64) == -EINVAL, "f64 hex float refused");
    CHECK(xring_vdsp_parse_f64_strict("1.0001", 0.0, 1.0, &f64) == -ERANGE, "f64 >1 refused");
    CHECK(xring_vdsp_parse_f64_strict("0.5", NAN, 1.0, &f64) == -EINVAL, "f64 NaN bound refused");

    /* Standard IEEE CRC-32 check vector: "123456789" -> 0xCBF43926 */
    CHECK(xring_vdsp_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u, "IEEE CRC32 vector");
}

static void test_hardened_io(const char *tmp_dir)
{
    char reg_path[512], empty_path[512], link_path[512], dir_link[512], under_link[512], fifo_path[512];
    const uint8_t sample[] = "XRING_VDSP_IO_TEST_OK";
    uint8_t *rd = NULL;
    size_t rlen = 0u;

    mkdir(tmp_dir, 0755);
    snprintf(reg_path, sizeof(reg_path), "%s/reg.dat", tmp_dir);
    snprintf(empty_path, sizeof(empty_path), "%s/empty.dat", tmp_dir);
    snprintf(link_path, sizeof(link_path), "%s/leaf.lnk", tmp_dir);
    snprintf(dir_link, sizeof(dir_link), "%s/dir.lnk", tmp_dir);
    snprintf(under_link, sizeof(under_link), "%s/dir.lnk/file.dat", tmp_dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/test.fifo", tmp_dir);

    CHECK(xring_vdsp_write_file_atomic(reg_path, sample, sizeof(sample) - 1u) == 0, "atomic write reg");
    CHECK(xring_vdsp_read_file_bounded(reg_path, 64u, &rd, &rlen) == 0, "bounded read reg");
    CHECK(rlen == sizeof(sample) - 1u && memcmp(rd, sample, rlen) == 0, "read matches write");
    free(rd); rd = NULL;

    CHECK(xring_vdsp_read_file_bounded(reg_path, 4u, &rd, &rlen) == -EFBIG, "reject > max_bytes");

    CHECK(xring_vdsp_write_file_atomic(empty_path, (const uint8_t *)"", 0u) == 0, "write empty");
    CHECK(xring_vdsp_read_file_bounded(empty_path, 64u, &rd, &rlen) == -EBADMSG, "reject 0-byte read");

    unlink(link_path);
    CHECK(symlink(reg_path, link_path) == 0, "create leaf symlink");
    CHECK(xring_vdsp_read_file_bounded(link_path, 64u, &rd, &rlen) == -ELOOP, "read rejects leaf symlink");
    CHECK(xring_vdsp_write_file_atomic(link_path, sample, 4u) == -ELOOP, "write rejects leaf symlink");

    unlink(dir_link);
    CHECK(symlink(tmp_dir, dir_link) == 0, "create parent dir symlink");
    CHECK(xring_vdsp_read_file_bounded(under_link, 64u, &rd, &rlen) == -ELOOP, "read rejects parent dir symlink");
    CHECK(xring_vdsp_write_file_atomic(under_link, sample, 4u) == -ELOOP, "write rejects parent dir symlink");
    {
        char via_dbl[600], via_dot[600], trail_f[600];
        CHECK(snprintf(via_dbl, sizeof(via_dbl), "%s//file.dat", dir_link) < (int)sizeof(via_dbl), "fmt dbl");
        CHECK(snprintf(via_dot, sizeof(via_dot), "%s/./file.dat", dir_link) < (int)sizeof(via_dot), "fmt dot");
        CHECK(snprintf(trail_f, sizeof(trail_f), "%s/", reg_path) < (int)sizeof(trail_f), "fmt trail");
        CHECK(xring_vdsp_read_file_bounded(via_dbl, 64u, &rd, &rlen) == -ELOOP, "read rejects sym//file");
        CHECK(xring_vdsp_read_file_bounded(via_dot, 64u, &rd, &rlen) == -ELOOP, "read rejects sym/./file");
        CHECK(xring_vdsp_write_file_atomic(via_dbl, sample, 4u) == -ELOOP, "write rejects sym//file");
        CHECK(xring_vdsp_write_file_atomic(via_dot, sample, 4u) == -ELOOP, "write rejects sym/./file");
        CHECK(xring_vdsp_read_file_bounded(trail_f, 64u, &rd, &rlen) == -EISDIR, "read rejects trailing slash");
        CHECK(xring_vdsp_write_file_atomic(trail_f, sample, 4u) == -EISDIR, "write rejects trailing slash");
    }

    /* Execute-only (0111, simulating non-owner 0711/0771) ancestor directory MUST succeed via O_PATH */
    {
        char x_anc[560], x_sub[600], x_file[640];
        CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xonly_anc", tmp_dir) < (int)sizeof(x_anc), "fmt x_anc");
        CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_anc) < (int)sizeof(x_sub), "fmt x_sub");
        CHECK(snprintf(x_file, sizeof(x_file), "%s/reg.dat", x_sub) < (int)sizeof(x_file), "fmt x_file");
        (void)chmod(x_anc, 0755);
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
        CHECK(mkdir(x_anc, 0755) == 0, "mkdir x_anc");
        CHECK(mkdir(x_sub, 0755) == 0, "mkdir x_sub");
        CHECK(chmod(x_anc, 0111) == 0, "chmod 0111 x_anc");
        CHECK(xring_vdsp_write_file_atomic(x_file, sample, sizeof(sample) - 1u) == 0, "write under 0111 anc");
        CHECK(xring_vdsp_read_file_bounded(x_file, 64u, &rd, &rlen) == 0, "read under 0111 anc");
        CHECK(rd != NULL && rlen == sizeof(sample) - 1u && memcmp(rd, sample, rlen) == 0, "0111 payload eq");
        free(rd); rd = NULL;
        CHECK(chmod(x_anc, 0755) == 0, "restore x_anc 0755");
        (void)unlink(x_file);
        (void)rmdir(x_sub);
        (void)rmdir(x_anc);
    }

    unlink(fifo_path);
    CHECK(mkfifo(fifo_path, 0644) == 0, "create fifo");
    CHECK(xring_vdsp_read_file_bounded(fifo_path, 64u, &rd, &rlen) < 0, "read rejects FIFO non-blocking");
    CHECK(xring_vdsp_write_file_atomic(fifo_path, sample, 4u) == -EINVAL, "write rejects FIFO");

    CHECK(xring_vdsp_read_file_bounded(tmp_dir, 64u, &rd, &rlen) == -EISDIR, "read rejects directory");

    /* Nested two-level execute-only (0111/0111) ancestors + symlink rejection inside */
    {
        char n_a[540], n_b[580], n_sub[620], n_file[660], n_sdir[660], n_sleaf[660], n_via[700];
        CHECK(snprintf(n_a, sizeof(n_a), "%s/n0111_a", tmp_dir) < (int)sizeof(n_a), "fmt n_a");
        CHECK(snprintf(n_b, sizeof(n_b), "%s/n0111_b", n_a) < (int)sizeof(n_b), "fmt n_b");
        CHECK(snprintf(n_sub, sizeof(n_sub), "%s/sub", n_b) < (int)sizeof(n_sub), "fmt n_sub");
        CHECK(snprintf(n_file, sizeof(n_file), "%s/reg.dat", n_sub) < (int)sizeof(n_file), "fmt n_file");
        CHECK(snprintf(n_sdir, sizeof(n_sdir), "%s/sdir", n_b) < (int)sizeof(n_sdir), "fmt n_sdir");
        CHECK(snprintf(n_sleaf, sizeof(n_sleaf), "%s/sleaf.dat", n_sub) < (int)sizeof(n_sleaf), "fmt n_sleaf");
        CHECK(snprintf(n_via, sizeof(n_via), "%s/reg.dat", n_sdir) < (int)sizeof(n_via), "fmt n_via");
        (void)chmod(n_a, 0755); (void)chmod(n_b, 0755);
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
        CHECK(mkdir(n_a, 0755) == 0, "mkdir n_a");
        CHECK(mkdir(n_b, 0755) == 0, "mkdir n_b");
        CHECK(mkdir(n_sub, 0755) == 0, "mkdir n_sub");
        CHECK(symlink("sub", n_sdir) == 0, "symlink n_sdir");
        CHECK(symlink("reg.dat", n_sleaf) == 0, "symlink n_sleaf");
        CHECK(chmod(n_b, 0111) == 0, "chmod n_b 0111");
        CHECK(chmod(n_a, 0111) == 0, "chmod n_a 0111");
        CHECK(xring_vdsp_write_file_atomic(n_file, sample, sizeof(sample) - 1u) == 0, "write under 0111/0111");
        CHECK(xring_vdsp_read_file_bounded(n_file, 64u, &rd, &rlen) == 0, "read under 0111/0111");
        CHECK(rd != NULL && rlen == sizeof(sample) - 1u && memcmp(rd, sample, rlen) == 0, "0111/0111 payload eq");
        free(rd); rd = NULL;
        CHECK(xring_vdsp_read_file_bounded(n_sleaf, 64u, &rd, &rlen) == -ELOOP, "0111/0111 leaf symlink ELOOP");
        CHECK(xring_vdsp_read_file_bounded(n_via, 64u, &rd, &rlen) == -ELOOP, "0111/0111 dir symlink ELOOP");
        CHECK(xring_vdsp_write_file_atomic(n_via, sample, 4u) == -ELOOP, "0111/0111 write dir symlink ELOOP");
        CHECK(chmod(n_a, 0755) == 0, "restore n_a");
        CHECK(chmod(n_b, 0755) == 0, "restore n_b");
        (void)unlink(n_sleaf); (void)unlink(n_file); (void)unlink(n_sdir);
        (void)rmdir(n_sub); (void)rmdir(n_b); (void)rmdir(n_a);
    }

    /* FIFO intermediate component (non-blocking), symlink/../ escape, and hardlink write isolation */
    {
        char fifo_mid[600], esc_sym[600], esc_dd[600], hl_orig[600], hl_alias[600];
        const uint8_t alt[] = "XRING_VDSP_ALT_DATA";
        struct stat st_orig, st_alias;
        CHECK(snprintf(fifo_mid, sizeof(fifo_mid), "%s/sub.dat", fifo_path) < (int)sizeof(fifo_mid), "fmt fifo_mid");
        CHECK(snprintf(esc_sym, sizeof(esc_sym), "%s/../reg.dat", dir_link) < (int)sizeof(esc_sym), "fmt esc_sym");
        CHECK(snprintf(esc_dd, sizeof(esc_dd), "%s/..", tmp_dir) < (int)sizeof(esc_dd), "fmt esc_dd");
        CHECK(snprintf(hl_orig, sizeof(hl_orig), "%s/hl_orig.dat", tmp_dir) < (int)sizeof(hl_orig), "fmt hl_orig");
        CHECK(snprintf(hl_alias, sizeof(hl_alias), "%s/hl_alias.dat", tmp_dir) < (int)sizeof(hl_alias), "fmt hl_alias");
        CHECK(xring_vdsp_read_file_bounded(fifo_mid, 64u, &rd, &rlen) == -ENOTDIR, "FIFO mid component rejected");
        CHECK(xring_vdsp_write_file_atomic(fifo_mid, sample, 4u) == -ENOTDIR, "FIFO mid write rejected");
        CHECK(xring_vdsp_read_file_bounded(esc_sym, 64u, &rd, &rlen) == -ELOOP, "sym/../ escape rejected");
        CHECK(xring_vdsp_write_file_atomic(esc_sym, sample, 4u) == -ELOOP, "sym/../ write rejected");
        CHECK(xring_vdsp_read_file_bounded(esc_dd, 64u, &rd, &rlen) == -EINVAL, "leaf .. rejected");
        CHECK(xring_vdsp_write_file_atomic(esc_dd, sample, 4u) == -EINVAL, "write leaf .. rejected");

        (void)unlink(hl_alias); (void)unlink(hl_orig);
        CHECK(xring_vdsp_write_file_atomic(hl_orig, sample, sizeof(sample) - 1u) == 0, "hl write orig");
        CHECK(link(hl_orig, hl_alias) == 0, "create hardlink");
        CHECK(xring_vdsp_write_file_atomic(hl_alias, alt, sizeof(alt) - 1u) == 0, "atomic overwrite hardlink");
        CHECK(stat(hl_orig, &st_orig) == 0 && stat(hl_alias, &st_alias) == 0, "stat hardlink pair");
        CHECK(st_orig.st_ino != st_alias.st_ino && st_orig.st_nlink == 1u, "hardlink orig inode isolated");
        CHECK(xring_vdsp_read_file_bounded(hl_orig, 64u, &rd, &rlen) == 0 &&
              rlen == sizeof(sample) - 1u && memcmp(rd, sample, rlen) == 0, "hardlink orig content intact");
        free(rd); rd = NULL;
        CHECK(xring_vdsp_read_file_bounded(hl_alias, 64u, &rd, &rlen) == 0 &&
              rlen == sizeof(alt) - 1u && memcmp(rd, alt, rlen) == 0, "hardlink alias updated");
        free(rd); rd = NULL;
        (void)unlink(hl_alias); (void)unlink(hl_orig);
    }

    unlink(fifo_path);
    unlink(dir_link);
    unlink(link_path);
    unlink(empty_path);
    unlink(reg_path);
}

typedef struct {
    int dfd;
    const char *a;
    const char *b;
    _Atomic int stop;
    _Atomic int swaps;
    _Atomic int unsupported;
} vdsp_swap_ctx_t;

static void *vdsp_swap_thread(void *arg)
{
    vdsp_swap_ctx_t *s = (vdsp_swap_ctx_t *)arg;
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
} vdsp_fifo_writer_ctx_t;

static void *vdsp_fifo_writer_thread(void *arg)
{
    vdsp_fifo_writer_ctx_t *w = (vdsp_fifo_writer_ctx_t *)arg;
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

static void test_fifo_toctou_pinned(const char *tmp_dir)
{
    char d[540], reg[600], fif[600], alias[600];
    const uint8_t payload[8] = {'V','D','S','P','_','O','K','!'};
    int dfd;
    vdsp_swap_ctx_t sa;
    vdsp_fifo_writer_ctx_t wa;
    pthread_t ts, tw;
    int i;

    CHECK(snprintf(d, sizeof(d), "%s/toctou_fifo", tmp_dir) < (int)sizeof(d), "fmt vdsp toctou dir");
    CHECK(snprintf(reg, sizeof(reg), "%s/target", d) < (int)sizeof(reg), "fmt vdsp toctou reg");
    CHECK(snprintf(fif, sizeof(fif), "%s/fifo", d) < (int)sizeof(fif), "fmt vdsp toctou fif");
    CHECK(snprintf(alias, sizeof(alias), "%s/alias_fifo", d) < (int)sizeof(alias), "fmt vdsp toctou alias");
    (void)unlink(alias); (void)unlink(fif); (void)unlink(reg); (void)rmdir(d);
    CHECK(mkdir(d, 0755) == 0, "mkdir vdsp toctou");
    CHECK(xring_vdsp_write_file_atomic(reg, payload, sizeof(payload)) == 0, "write vdsp toctou target");
    CHECK(mkfifo(fif, 0644) == 0, "mkfifo vdsp toctou");
    CHECK(link(fif, alias) == 0, "link vdsp toctou alias");

    dfd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dfd >= 0, "open vdsp toctou dirfd");
    sa.dfd = dfd; sa.a = "target"; sa.b = "fifo";
    atomic_init(&sa.stop, 0); atomic_init(&sa.swaps, 0); atomic_init(&sa.unsupported, 0);
    wa.fifo_alias = alias;
    atomic_init(&wa.ready, 0); atomic_init(&wa.stop, 0);
    atomic_init(&wa.woken, 0); atomic_init(&wa.exited, 0);

    CHECK(pthread_create(&tw, NULL, vdsp_fifo_writer_thread, &wa) == 0, "create vdsp writer thread");
    while (!atomic_load(&wa.ready))
        usleep(1000);
    usleep(5000);
    CHECK(pthread_create(&ts, NULL, vdsp_swap_thread, &sa) == 0, "create vdsp swap thread");

    for (i = 0; i < 4000 && !atomic_load(&wa.woken); ++i) {
        uint8_t *buf = NULL;
        size_t len = 0u;
        int rc = xring_vdsp_read_file_bounded(reg, 1024u, &buf, &len);
        if (rc == 0) {
            CHECK(len == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0, "vdsp toctou payload");
            free(buf);
        } else {
            CHECK(rc == -EINVAL || rc == -EIO, "vdsp toctou fail-closed rc");
        }
    }

    atomic_store(&sa.stop, 1);
    CHECK(pthread_join(ts, NULL) == 0, "join vdsp swap thread");
    CHECK(atomic_load(&wa.woken) == 0, "vdsp FIFO writer never woken during renameat2 TOCTOU");
    if (!atomic_load(&sa.unsupported))
        CHECK(atomic_load(&sa.swaps) > 0, "vdsp renameat2 swaps > 0");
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
    CHECK(pthread_join(tw, NULL) == 0, "join vdsp writer thread");
    close(dfd);
    (void)unlink(alias); (void)unlink(fif); (void)unlink(reg); (void)rmdir(d);
}

static void test_lut3d_engine(void)
{
    xring_vdsp_lut3d_t lut, lut2, lut64;
    xring_vdsp_lut3d_q16_t q16;
    xring_vdsp_lut_info_t info;
    xring_vdsp_lut_diag_t diag;
    uint8_t *cube = NULL, *bin = NULL, *tile = NULL;
    size_t clen = 0u, blen = 0u;
    int p;

    xring_vdsp_lut3d_init(&lut);
    xring_vdsp_lut3d_init(&lut2);
    xring_vdsp_lut3d_init(&lut64);
    xring_vdsp_lut3d_q16_init(&q16);

    /* 1. All 4 independent presets generate, validate, and .cube round-trip cleanly. */
    for (p = 0; p < 4; ++p) {
        CHECK(xring_vdsp_lut3d_generate_preset((xring_vdsp_lut_preset_t)p, 9u, &lut) == 0, "gen preset 9");
        CHECK(xring_vdsp_lut3d_validate(&lut, &info) == 0 && info.dim == 9u && info.entries == 729u, "validate preset");
        CHECK(xring_vdsp_lut3d_emit_cube(&lut, &cube, &clen) == 0, "emit cube");
        CHECK(xring_vdsp_lut3d_parse_cube(cube, clen, &lut2, &diag) == 0 && lut2.dim == 9u, "parse cube round-trip");
        free(cube); cube = NULL;
    }

    /* 1b. Thread-local comma-decimal locale (de_DE.UTF-8 when available) round-trip stability. */
    {
        const char *req_de = getenv("XRING_REQUIRE_DE_LOCALE");
        locale_t de_loc = newlocale(LC_NUMERIC_MASK, "de_DE.UTF-8", (locale_t)0);
        locale_t prev_loc = (locale_t)0;
        double pv = 0.0;
        uint8_t *lcube = NULL;
        size_t lclen = 0u;
        xring_vdsp_lut3d_t llut;
        xring_vdsp_lut3d_init(&llut);
        if (req_de && req_de[0] == '1')
            CHECK(de_loc != (locale_t)0, "de_DE.UTF-8 locale required");
        if (de_loc != (locale_t)0)
            prev_loc = uselocale(de_loc);
        CHECK(xring_vdsp_parse_f64_strict("1.25", 0.0, 10.0, &pv) == 0 && pv == 1.25, "parse dot float under locale");
        CHECK(xring_vdsp_parse_f64_strict("1,25", 0.0, 10.0, &pv) == -EINVAL, "reject comma float under locale");
        CHECK(xring_vdsp_parse_f64_strict("0.5", -INFINITY, 1.0, &pv) == -EINVAL, "reject -Inf bound");
        CHECK(xring_vdsp_parse_f64_strict("0.5", 0.0, INFINITY, &pv) == -EINVAL, "reject +Inf bound");
        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_WARM_FILMIC, 5u, &lut) == 0, "gen locale warm 5");
        CHECK(xring_vdsp_lut3d_emit_cube(&lut, &lcube, &lclen) == 0 && lcube != NULL, "emit cube under locale");
        CHECK(memchr(lcube, ',', lclen) == NULL, "emitted cube has no decimal commas");
        CHECK(xring_vdsp_lut3d_parse_cube(lcube, lclen, &llut, &diag) == 0 && llut.dim == 5u, "parse cube under locale");
        free(lcube);
        xring_vdsp_lut3d_free(&llut);
        if (prev_loc != (locale_t)0)
            (void)uselocale(prev_loc);
        if (de_loc != (locale_t)0)
            freelocale(de_loc);
    }

    /* 2. Verify exact 8x8 Tile 64x64x64 coordinate mapping on Identity 64^3 LUT. */
    CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_IDENTITY, 64u, &lut64) == 0, "gen identity 64");
    tile = (uint8_t *)malloc(XRING_VDSP_LUT_TILE8X8_BYTES);
    CHECK(tile != NULL, "alloc 512x512 tile");
    CHECK(xring_vdsp_lut3d_to_tile8x8_rgb8(&lut64, tile, XRING_VDSP_LUT_TILE8X8_BYTES) == 0, "to tile8x8");

    /* Check exact OS4 / corner pixels:
     * (0,0)->(0,0,0), (63,0)->(255,0,0), (0,63)->(0,255,0),
     * (64,0)->b=1 (0,0,4), (0,64)->b=8 (0,0,32), (448,448)->b=63 (0,0,255), (511,511)->(255,255,255) */
    {
        const uint8_t *p00   = tile + (0u * 512u + 0u) * 3u;
        const uint8_t *p63_0 = tile + (0u * 512u + 63u) * 3u;
        const uint8_t *p0_63 = tile + (63u * 512u + 0u) * 3u;
        const uint8_t *p64_0 = tile + (0u * 512u + 64u) * 3u;
        const uint8_t *p0_64 = tile + (64u * 512u + 0u) * 3u;
        const uint8_t *p448  = tile + (448u * 512u + 448u) * 3u;
        const uint8_t *p511  = tile + (511u * 512u + 511u) * 3u;
        CHECK(p00[0] == 0u && p00[1] == 0u && p00[2] == 0u, "tile (0,0)");
        CHECK(p63_0[0] == 255u && p63_0[1] == 0u && p63_0[2] == 0u, "tile (63,0) R=max");
        CHECK(p0_63[0] == 0u && p0_63[1] == 255u && p0_63[2] == 0u, "tile (0,63) G=max");
        CHECK(p64_0[0] == 0u && p64_0[1] == 0u && p64_0[2] == 4u, "tile (64,0) b=1");
        CHECK(p0_64[0] == 0u && p0_64[1] == 0u && p0_64[2] == 32u, "tile (0,64) b=8");
        CHECK(p448[0] == 0u && p448[1] == 0u && p448[2] == 255u, "tile (448,448) b=63");
        CHECK(p511[0] == 255u && p511[1] == 255u && p511[2] == 255u, "tile (511,511) white");
    }

    CHECK(xring_vdsp_lut3d_from_tile8x8_rgb8(tile, XRING_VDSP_LUT_TILE8X8_BYTES, &lut2) == 0, "from tile8x8");
    CHECK(xring_vdsp_lut3d_from_tile8x8_rgb8(tile, XRING_VDSP_LUT_TILE8X8_BYTES - 1u, &lut2) == -EBADMSG, "tile truncated rejected");

    /* 3. XL3D binary container round-trip + tamper detection across all layouts/sample formats. */
    {
        const xring_vdsp_lut_sample_fmt_t fmts[3] = {
            XRING_LUT_FMT_RGB8_U8, XRING_LUT_FMT_RGB16_U16, XRING_LUT_FMT_RGB32_F32
        };
        int fi;
        for (fi = 0; fi < 3; ++fi) {
            CHECK(xring_vdsp_lut3d_encode_bin(&lut64, XRING_LUT_LAYOUT_TILE_8X8_64, fmts[fi], &bin, &blen) == 0, "encode XL3D tile");
            CHECK(xring_vdsp_lut3d_decode_bin(bin, blen, &lut2, &info) == 0 && info.has_crc32 && info.dim == 64u, "decode XL3D tile");
            /* Flip header byte & payload byte -> must fail. */
            bin[10] ^= 0x01u;
            CHECK(xring_vdsp_lut3d_decode_bin(bin, blen, &lut2, NULL) == -EBADMSG, "XL3D header flip rejected");
            bin[10] ^= 0x01u;
            bin[blen - 1u] ^= 0x80u;
            CHECK(xring_vdsp_lut3d_decode_bin(bin, blen, &lut2, NULL) == -EBADMSG, "XL3D payload flip rejected");
            free(bin); bin = NULL;
        }
        /* Reject non-64 dim with TILE_8X8_64 layout. */
        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_WARM_FILMIC, 17u, &lut) == 0, "gen warm 17");
        CHECK(xring_vdsp_lut3d_encode_bin(&lut, XRING_LUT_LAYOUT_TILE_8X8_64, XRING_LUT_FMT_RGB8_U8, &bin, &blen) == -EINVAL,
              "reject dim!=64 for TILE_8X8_64");
    }

    /* 4. Float vs Q0.16 fixed-point accuracy & gray-diagonal neutrality across all 6 tetrahedra. */
    {
        const size_t pixels = 64u * 64u;
        uint8_t *in_f = (uint8_t *)malloc(pixels * 3u);
        uint8_t *out_f64 = (uint8_t *)malloc(pixels * 3u);
        uint8_t *out_q16 = (uint8_t *)malloc(pixels * 3u);
        xring_vdsp_lut_metrics_t m_tri, m_tet;
        size_t i;

        CHECK(in_f && out_f64 && out_q16, "alloc test frames");
        for (i = 0u; i < pixels; ++i) {
            uint32_t x = (uint32_t)(i & 63u);
            uint32_t y = (uint32_t)(i >> 6);
            in_f[i * 3u + 0u] = (uint8_t)((x * 255u) / 63u);
            in_f[i * 3u + 1u] = (uint8_t)((y * 255u) / 63u);
            in_f[i * 3u + 2u] = (uint8_t)(((x * 7u + y * 11u) * 3u) & 0xFFu);
        }

        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_WARM_FILMIC, 64u, &lut64) == 0, "gen warm 64");
        CHECK(xring_vdsp_lut3d_apply_rgb8(&lut64, XRING_LUT_INTERP_TRILINEAR, false, in_f, out_f64, pixels) == 0, "apply tri f64");
        CHECK(xring_vdsp_lut3d_apply_rgb8(&lut64, XRING_LUT_INTERP_TRILINEAR, true, in_f, out_q16, pixels) == 0, "apply tri q16");
        CHECK(xring_vdsp_lut3d_compare_rgb8(out_f64, out_q16, pixels, &m_tri) == 0, "compare tri");
        CHECK(m_tri.max_abs_err <= 1u && m_tri.psnr_db >= 58.0, "trilinear f64 vs q16 <=1 LSB & PSNR>=58dB");

        CHECK(xring_vdsp_lut3d_apply_rgb8(&lut64, XRING_LUT_INTERP_TETRAHEDRAL, false, in_f, out_f64, pixels) == 0, "apply tet f64");
        CHECK(xring_vdsp_lut3d_apply_rgb8(&lut64, XRING_LUT_INTERP_TETRAHEDRAL, true, in_f, out_q16, pixels) == 0, "apply tet q16");
        CHECK(xring_vdsp_lut3d_compare_rgb8(out_f64, out_q16, pixels, &m_tet) == 0, "compare tet");
        CHECK(m_tet.max_abs_err <= 1u && m_tet.psnr_db >= 58.0, "tetrahedral f64 vs q16 <=1 LSB & PSNR>=58dB");

        /* Test exact identity preservation on Identity LUT (0 error!). */
        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_IDENTITY, 33u, &lut) == 0, "gen id 33");
        CHECK(xring_vdsp_lut3d_apply_rgb8(&lut, XRING_LUT_INTERP_TETRAHEDRAL, true, in_f, out_q16, pixels) == 0, "apply id q16");
        CHECK(xring_vdsp_lut3d_compare_rgb8(in_f, out_q16, pixels, &m_tet) == 0 && m_tet.exact_match, "identity q16 exact match");

        /* Test gray-diagonal neutrality on MONO_REC709 tetrahedral. */
        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_MONO_REC709, 17u, &lut) == 0, "gen mono 17");
        CHECK(xring_vdsp_lut3d_prepare_q16(&lut, &q16) == 0, "prepare q16 mono");
        for (i = 0u; i < 256u; ++i) {
            uint8_t r = 0u, g = 0u, b = 0u;
            CHECK(xring_vdsp_lut3d_eval_q16_u8(&q16, XRING_LUT_INTERP_TETRAHEDRAL,
                                               (uint8_t)i, (uint8_t)i, (uint8_t)i, &r, &g, &b) == 0, "mono eval");
            CHECK(r == g && g == b, "gray diagonal exact neutrality");
        }

        /* Cross-check freestanding lut3d_plugin kernel directly against host f64 reference! */
        CHECK(xring_vdsp_lut3d_to_tile8x8_rgb8(&lut64, tile, XRING_VDSP_LUT_TILE8X8_BYTES) == 0, "warm 64 to tile");
        {
            xring_vdsp_plugin_args_t pargs;
            memset(&pargs, 0, sizeof(pargs));
            pargs.in_buf = in_f;
            pargs.in_bytes = pixels * 3u;
            pargs.out_buf = out_q16;
            pargs.out_bytes = pixels * 3u;
            pargs.aux_buf = tile;
            pargs.aux_bytes = XRING_VDSP_LUT_TILE8X8_BYTES;
            pargs.width = 64u;
            pargs.height = 64u;
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_OK, "lut3d_plugin exec");
            CHECK(xring_vdsp_lut3d_compare_rgb8(out_f64, out_q16, pixels, &m_tet) == 0, "compare plugin vs f64");
            CHECK(m_tet.max_abs_err <= 1u && m_tet.psnr_db >= 55.0, "lut3d_plugin parity <=1 LSB & PSNR>=55dB");
            /* Negative plugin bounds & partial-overlap tests */
            pargs.aux_bytes = 123u;
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_RANGE, "lut3d_plugin rejects bad aux size");
            pargs.aux_bytes = XRING_VDSP_LUT_TILE8X8_BYTES;
            /* Partial overlap (offset by 3 bytes) MUST be rejected */
            pargs.out_buf = in_f + 3u;
            pargs.out_bytes = pixels * 3u - 3u;
            pargs.height = 63u;
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_INVAL, "lut3d_plugin rejects partial overlap");
            /* Exact in-place (in_buf == out_buf) MUST succeed */
            pargs.in_buf = out_q16;
            pargs.out_buf = out_q16;
            pargs.in_bytes = pixels * 3u;
            pargs.out_bytes = pixels * 3u;
            pargs.height = 64u;
            memcpy(out_q16, in_f, pixels * 3u);
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_OK, "lut3d_plugin exact in-place ok");
            /* Output overlapping aux 3D LUT buffer MUST be rejected */
            pargs.in_buf = in_f;
            pargs.out_buf = tile;
            pargs.aux_buf = tile;
            pargs.aux_bytes = XRING_VDSP_LUT_TILE8X8_BYTES;
            pargs.in_bytes = pixels * 3u;
            pargs.out_bytes = pixels * 3u;
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_INVAL, "lut3d_plugin rejects out==aux");
            pargs.out_buf = tile + 64u;
            CHECK(xring_vdsp_plugin_exec(&pargs) == XRING_VDSP_PLUGIN_ERR_INVAL, "lut3d_plugin rejects out overlaps aux");
        }

        /* Denoise 3x3 plugin 5-mode L1 coverage (ASan/UBSan/TSan/FORTIFY) + bilateral weight check */
        {
            const xring_vdsp_plugin_desc_t *dd = xring_vdsp_denoise_get_desc();
            uint8_t img3[9] = {110u, 110u, 110u, 110u, 100u, 110u, 110u, 110u, 110u};
            uint8_t img_hi[9] = {200u, 200u, 200u, 200u, 0u, 200u, 200u, 200u, 200u};
            uint8_t out3[16];
            uint8_t strided_in[3u * 8u];
            uint8_t strided_out[3u * 8u];
            xring_vdsp_plugin_args_t dargs;
            CHECK(dd && dd->abi_version == XRING_VDSP_PLUGIN_ABI_V1 &&
                  dd->op_id == XRING_VDSP_OP_OPEN_DENOISE_3X3, "denoise desc");
            memset(&dargs, 0, sizeof(dargs));
            dargs.in_buf = img3; dargs.in_bytes = sizeof(img3);
            dargs.out_buf = out3; dargs.out_bytes = sizeof(img3);
            dargs.width = 3u; dargs.height = 3u; dargs.param0 = 24u;
            /* w_center = 4*(24+1) = 100, w_nbr = 12*(24-10+1) = 180 -> (10000+19800+140)/280 = 106 */
            CHECK(xring_vdsp_denoise_exec(&dargs) == XRING_VDSP_PLUGIN_ERR_OK && out3[4] == 106u,
                  "denoise bilateral center weight thresh=24");
            dargs.in_buf = img_hi; dargs.param0 = 255u;
            /* w_center = 4*256 = 1024, w_nbr = 12*(255-200+1) = 672 -> (0+134400+848)/1696 = 79 */
            CHECK(xring_vdsp_denoise_exec(&dargs) == XRING_VDSP_PLUGIN_ERR_OK && out3[4] == 79u,
                  "denoise bilateral center weight thresh=255");
            /* Strided call (stride > width) & overlap rejection */
            memset(strided_in, 50u, sizeof(strided_in));
            strided_in[1u * 8u + 1u] = 60u;
            memset(strided_out, 0u, sizeof(strided_out));
            dargs.in_buf = strided_in; dargs.in_bytes = 2u * 8u + 3u;
            dargs.out_buf = strided_out; dargs.out_bytes = 2u * 8u + 3u;
            dargs.stride = 8u; dargs.param0 = 24u;
            CHECK(xring_vdsp_denoise_exec(&dargs) == XRING_VDSP_PLUGIN_ERR_OK &&
                  strided_out[1u * 8u + 1u] == 54u, "denoise strided ok");
            dargs.out_buf = strided_in + 1u;
            CHECK(xring_vdsp_denoise_exec(&dargs) == XRING_VDSP_PLUGIN_ERR_INVAL,
                  "denoise rejects partial overlap");
        }

        /* NaN propagation & +-Inf domain_min/max guard in eval_f64 */
        {
            double in_d[3] = {0.01, 0.01, 0.01}, out_d[3] = {0.0, 0.0, 0.0};
            float saved = lut.rgb[0];
            float saved_dmin = lut.domain_min[0];
            float saved_dmax = lut.domain_max[0];
            lut.rgb[0] = NAN;
            CHECK(xring_vdsp_lut3d_eval_f64(&lut, XRING_LUT_INTERP_TETRAHEDRAL, in_d, out_d) == -EBADMSG,
                  "eval_f64 tetrahedral rejects NaN lattice entry");
            CHECK(xring_vdsp_lut3d_eval_f64(&lut, XRING_LUT_INTERP_TRILINEAR, in_d, out_d) == -EBADMSG,
                  "eval_f64 trilinear rejects NaN lattice entry");
            lut.rgb[0] = saved;
            lut.domain_min[0] = -INFINITY;
            CHECK(xring_vdsp_lut3d_eval_f64(&lut, XRING_LUT_INTERP_TETRAHEDRAL, in_d, out_d) == -EBADMSG,
                  "eval_f64 rejects -Inf domain_min without UBSan");
            lut.domain_min[0] = saved_dmin;
            lut.domain_max[0] = INFINITY;
            CHECK(xring_vdsp_lut3d_eval_f64(&lut, XRING_LUT_INTERP_TRILINEAR, in_d, out_d) == -EBADMSG,
                  "eval_f64 rejects +Inf domain_max without UBSan");
            lut.domain_max[0] = saved_dmax;
        }

        /* apply_rgb8 overflow, partial-overlap rejection, and exact in-place check */
        {
            uint8_t buf_ov[12] = {10u, 20u, 30u, 40u, 50u, 60u, 70u, 80u, 90u, 1u, 2u, 3u};
            uint8_t snap[12];
            memcpy(snap, buf_ov, sizeof(snap));
            CHECK(xring_vdsp_lut3d_apply_rgb8(&lut, XRING_LUT_INTERP_TETRAHEDRAL, false,
                                              buf_ov, buf_ov, (SIZE_MAX / 3u) + 1u) == -EOVERFLOW,
                  "apply_rgb8 rejects pixel_count overflow");
            CHECK(xring_vdsp_lut3d_apply_rgb8(&lut, XRING_LUT_INTERP_TETRAHEDRAL, false,
                                              buf_ov, buf_ov + 1u, 3u) == -EINVAL,
                  "apply_rgb8 rejects partial overlap");
            CHECK(memcmp(buf_ov, snap, sizeof(snap)) == 0, "apply_rgb8 partial overlap does not mutate");
            CHECK(xring_vdsp_lut3d_apply_rgb8(&lut, XRING_LUT_INTERP_TETRAHEDRAL, false,
                                              buf_ov, buf_ov, 3u) == 0,
                  "apply_rgb8 exact in-place ok");
        }

        free(out_q16);
        free(out_f64);
        free(in_f);
    }

    /* 5. Malformed .cube negative tests (NaN/Inf/range/truncated/extra/1D/NUL). */
    {
        const char *bad_cubes[] = {
            "LUT_1D_SIZE 16\n0.0 0.0 0.0\n",
            "LUT_3D_SIZE 1\n0.0 0.0 0.0\n",
            "LUT_3D_SIZE 66\n",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n", /* truncated (7/8) */
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n0 0 0\n", /* extra (9/8) */
            "LUT_3D_SIZE 2\nNaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\ninf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n-0.01 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n1.01 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "DOMAIN_MIN 1.0 0.0 0.0\nDOMAIN_MAX 0.5 1.0 1.0\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "TITLE \"A\"\nTITLE \"B\"\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n0 0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 0\n",
            "LUT_3D_SIZE 4294967296\n",
            "LUT_3D_SIZE 2\n-NaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n+Inf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n-Inf 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n0\r0\r0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\r",
            "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n# cmt\r",
            "DOMAIN_MIN NaN 0 0\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            "DOMAIN_MAX 1 Inf 1\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        };
        size_t bi;
        for (bi = 0u; bi < sizeof(bad_cubes) / sizeof(bad_cubes[0]); ++bi) {
            CHECK(xring_vdsp_lut3d_parse_cube(
                      (const uint8_t *)bad_cubes[bi], strlen(bad_cubes[bi]), &lut2, &diag) != 0,
                  "malformed .cube rejected");
        }
        /* Valid CRLF .cube accepted; truncated/overflowing XL3D binary headers rejected */
        {
            const char *crlf_cube =
                "LUT_3D_SIZE 2\r\n0 0 0\r\n1 0 0\r\n0 1 0\r\n1 1 0\r\n0 0 1\r\n1 0 1\r\n0 1 1\r\n1 1 1\r\n";
            uint8_t bad_xl[64];
            CHECK(xring_vdsp_lut3d_parse_cube((const uint8_t *)crlf_cube, strlen(crlf_cube), &lut2, &diag) == 0,
                  "CRLF .cube accepted");
            memset(bad_xl, 0, sizeof(bad_xl));
            memcpy(bad_xl, "XL3D", 4u);
            wr_le16(bad_xl + 4u, 1u);
            wr_le16(bad_xl + 6u, 1u);
            wr_le16(bad_xl + 8u, 2u);
            wr_le16(bad_xl + 10u, 1u);
            wr_le32(bad_xl + 40u, 0xFFFFFFFFu); /* overflowing payload_bytes */
            CHECK(xring_vdsp_lut3d_decode_bin(bad_xl, 16u, &lut2, NULL) != 0, "truncated XL3D hdr rejected");
            CHECK(xring_vdsp_lut3d_decode_bin(bad_xl, sizeof(bad_xl), &lut2, NULL) != 0, "overflow XL3D payload rejected");
        }
        /* Canonicalization of -0.0 in .cube (must become +0.0 without sign bit) */
        {
            const char *neg0_cube = "LUT_3D_SIZE 2\n-0.0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
            uint32_t bits = 0u;
            CHECK(xring_vdsp_lut3d_parse_cube((const uint8_t *)neg0_cube, strlen(neg0_cube), &lut2, &diag) == 0,
                  "neg0 cube accepted");
            memcpy(&bits, &lut2.rgb[0], sizeof(bits));
            CHECK(bits == 0u, "-0.0 canonicalized to +0.0");
        }
        /* Embedded NUL byte rejected */
        {
            uint8_t nul_cube[32] = "LUT_3D_SIZE 2\n\0 0 0\n";
            CHECK(xring_vdsp_lut3d_parse_cube(nul_cube, 20u, &lut2, &diag) == -EBADMSG, "NUL in .cube rejected");
        }
        /* Arbitrary-length '#' comment accepted; non-comment line >255B still rejected */
        {
            char big_cmt[768];
            size_t p = 0u;
            big_cmt[p++] = ' ';
            big_cmt[p++] = '#';
            memset(big_cmt + p, 'c', 500u);
            p += 500u;
            p += (size_t)snprintf(big_cmt + p, sizeof(big_cmt) - p,
                                  "\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n"
                                  "0 0 1\n1 0 1\n0 1 1\n1 1 1\n");
            CHECK(xring_vdsp_lut3d_parse_cube((const uint8_t *)big_cmt, p, &lut2, &diag) == 0 && lut2.dim == 2u,
                  "long # comment (>255B) accepted");
            big_cmt[1] = 'X';
            CHECK(xring_vdsp_lut3d_parse_cube((const uint8_t *)big_cmt, p, &lut2, &diag) == -EBADMSG,
                  "long non-comment (>255B) still rejected");
        }
        /* Title quote/newline injection blocked by validate() */
        {
            CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_IDENTITY, 2u, &lut2) == 0, "gen id 2");
            snprintf(lut2.title, sizeof(lut2.title), "evil\"\nLUT_1D_SIZE 4");
            CHECK(xring_vdsp_lut3d_validate(&lut2, NULL) == -EBADMSG, "quote/newline title rejected");
            snprintf(lut2.title, sizeof(lut2.title), "tab\ttitle");
            CHECK(xring_vdsp_lut3d_validate(&lut2, NULL) == -EBADMSG, "tab in title rejected");
            snprintf(lut2.title, sizeof(lut2.title), "OK_TITLE");
            lut2.domain_max[0] = 2e6f;
            CHECK(xring_vdsp_lut3d_validate(&lut2, NULL) == -ERANGE, "domain > 1e6 rejected");
            lut2.domain_max[0] = 1.0f;
            /* -0.0f canonicalized across emit_cube and XL3D RGB32_F32 */
            {
                uint8_t *b_pos = NULL, *b_neg = NULL, *c_neg = NULL;
                size_t lp = 0u, ln = 0u, lc = 0u;
                uint32_t fbits = 0u;
                CHECK(xring_vdsp_lut3d_encode_bin(&lut2, XRING_LUT_LAYOUT_CUBE_PACKED,
                                                  XRING_LUT_FMT_RGB32_F32, &b_pos, &lp) == 0, "enc f32 +0");
                lut2.rgb[0] = -0.0f;
                lut2.domain_min[0] = -0.0f;
                CHECK(xring_vdsp_lut3d_encode_bin(&lut2, XRING_LUT_LAYOUT_CUBE_PACKED,
                                                  XRING_LUT_FMT_RGB32_F32, &b_neg, &ln) == 0, "enc f32 -0");
                CHECK(lp == ln && memcmp(b_pos, b_neg, lp) == 0, "XL3D F32 canonicalizes -0.0f");
                CHECK(xring_vdsp_lut3d_decode_bin(b_neg, ln, &lut, NULL) == 0, "dec f32");
                memcpy(&fbits, &lut.rgb[0], sizeof(fbits));
                CHECK(fbits == 0u, "decode_bin +0.0f");
                CHECK(xring_vdsp_lut3d_emit_cube(&lut2, &c_neg, &lc) == 0, "emit cube -0");
                CHECK(lc > 0u && strstr((const char *)c_neg, "-0.") == NULL, "emit_cube has no -0.000000");
                free(b_pos); free(b_neg); free(c_neg);
            }
        }
        /* Non-unit & close DOMAIN_MIN/MAX round-trip + XL3D DOM_UNIT flag check */
        {
            const char *close_dom =
                "DOMAIN_MIN 0.0000001 0.1 0.0\nDOMAIN_MAX 0.0000002 0.9 2.0\nLUT_3D_SIZE 2\n"
                "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
            uint8_t *cb = NULL, *xb = NULL;
            size_t cl = 0u, xl = 0u;
            double in_d[3] = {0.00000015, 0.5, 1.0}, out_d[3] = {0.0, 0.0, 0.0};
            CHECK(xring_vdsp_lut3d_parse_cube((const uint8_t *)close_dom, strlen(close_dom), &lut, &diag) == 0,
                  "parse close/non-unit domain");
            CHECK(xring_vdsp_lut3d_prepare_q16(&lut, &q16) == -ERANGE, "prepare_q16 rejects non-unit domain");
            CHECK(xring_vdsp_lut3d_emit_cube(&lut, &cb, &cl) == 0, "emit close domain");
            CHECK(xring_vdsp_lut3d_parse_cube(cb, cl, &lut2, &diag) == 0, "re-parse close domain ok");
            CHECK(xring_vdsp_lut3d_eval_f64(&lut2, XRING_LUT_INTERP_TRILINEAR, in_d, out_d) == 0 &&
                  fabs(out_d[0] - 0.5) < 1e-4 && fabs(out_d[1] - 0.5) < 1e-4 && fabs(out_d[2] - 0.5) < 1e-4,
                  "non-unit domain midpoint evaluates accurately");
            CHECK(xring_vdsp_lut3d_encode_bin(&lut, XRING_LUT_LAYOUT_CUBE_PACKED,
                                              XRING_LUT_FMT_RGB32_F32, &xb, &xl) == 0, "encode non-unit XL3D");
            CHECK(xring_vdsp_lut3d_decode_bin(xb, xl, &lut2, &info) == 0 && !info.unit_domain,
                  "decode non-unit XL3D preserves unit_domain=false");
            free(cb); free(xb);
        }
    }

    free(tile);
    xring_vdsp_lut3d_q16_free(&q16);
    xring_vdsp_lut3d_free(&lut64);
    xring_vdsp_lut3d_free(&lut2);
    xring_vdsp_lut3d_free(&lut);
}

static void test_plugin_validator(void)
{
    uint8_t elf32[0x400], elf64[0x2000];
    size_t len32, len64;
    xring_vdsp_elf_policy_t pol;
    xring_vdsp_elf_report_t rep;
    xring_vdsp_pkg_spec_t spec;
    xring_vdsp_pkg_report_t prep;
    uint8_t *pkg = NULL;
    size_t pkg_len = 0u;

    /* 1. Valid Xtensa ELF32 plugin (0x01000000 RX, 0x02000000 RW). */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
    CHECK(len32 == sizeof(elf32), "synth elf32 built");
    memset(&pol, 0, sizeof(pol));
    pol.expected_machine = XRING_VDSP_EM_XTENSA;
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == 0, "valid xtensa elf32 accepted");
    CHECK(rep.elf_class == 1u && rep.load_seg_count == 2u && rep.wx_segment_count == 0u && rep.mmio_clean, "elf32 report");

    /* 2. Pack into XVDP and validate + single-byte tamper interception across full package. */
    memset(&spec, 0, sizeof(spec));
    spec.op_id = 0x80000001u;
    spec.target_arch = XRING_VDSP_EM_XTENSA;
    spec.flags = XRING_VDSP_PKG_FLAG_STRICT_WX | XRING_VDSP_PKG_FLAG_CAP_LUT3D;
    spec.max_scratch_bytes = 65536u;
    spec.max_dma_pool_bytes = 1024u * 1024u;
    spec.max_inline_in_bytes = 256u;
    spec.max_inline_out_bytes = 16u;
    spec.max_buffers = 8u;
    memcpy(spec.name, "open_lut3d_xtensa", 18u);

    CHECK(xring_vdsp_pkg_pack(&spec, elf32, len32, &pkg, &pkg_len) == 0, "xvdp pack");
    CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &pol, &prep) == 0 && prep.header_crc_ok && prep.elf_crc_ok, "xvdp validate");
    {
        size_t off;
        for (off = 0u; off < pkg_len; off += 17u) {
            pkg[off] ^= 0x04u;
            CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &pol, NULL) == -EBADMSG, "xvdp single-byte flip intercepted");
            pkg[off] ^= 0x04u;
        }
    }
    free(pkg); pkg = NULL;

    /* Reject op_id in stock namespace (< 0x80000000). */
    spec.op_id = 0x00000042u;
    CHECK(xring_vdsp_pkg_pack(&spec, elf32, len32, &pkg, &pkg_len) == -ERANGE, "stock op_id rejected");
    spec.op_id = 0xFFFFFFFFu;
    CHECK(xring_vdsp_pkg_pack(&spec, elf32, len32, &pkg, &pkg_len) == -ERANGE, "0xFFFFFFFF op_id rejected");

    /* 3. Negative ELF32 security boundary tests. */
    /* W^X violation rejected in strict mode, permitted ONLY for Xtensa with legacy flag. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 7u /* RWE */, 0x01000080u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM, "strict rejects RWE");
    pol.audit_flags = XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX;
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == 0 && rep.wx_segment_count == 1u, "legacy xtensa flag allows RO audit");
    pol.audit_flags = XRING_VDSP_ELF_AUDIT_STRICT;

    /* MMIO 0xE9000000 / VDSP_SRAM 0x10000000 / VDSP_SROM 0x50000000 / Null page 0x0 rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0xE9200000u, 0x02000000u, 5u, 6u, 0xE9200080u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM && !rep.mmio_clean, "MMIO 0xE9200000 rejected");

    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x10000000u, 0x02000000u, 5u, 6u, 0x10000080u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM && !rep.iova_clean, "stock SRAM 0x10000000 rejected");

    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x50000000u, 0x02000000u, 5u, 6u, 0x50000080u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM, "stock SROM 0x50000000 rejected");

    /* Overlapping PT_LOAD rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x01000080u, 5u, 6u, 0x01000080u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EBADMSG, "overlapping PT_LOAD rejected");

    /* Entry outside executable PT_LOAD rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x02000000u, 0x200u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM, "entry in non-exec segment rejected");

    /* Quota exceeded rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 20u * 1024u * 1024u);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -ERANGE, "memory pool quota exceeded rejected");

    /* Adversarial review regression: zero-sized PT_LOAD rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
    wr_le32(elf32 + 52u + 32u + 16u, 0u); /* filesz=0 */
    wr_le32(elf32 + 52u + 32u + 20u, 0u); /* memsz=0 */
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EBADMSG, "zero-sized PT_LOAD rejected");

    /* Adversarial review regression: PN_XNUM (0xFFFF) rejected. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
    wr_le16(elf32 + 44u, 0xFFFFu);
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -ENOTSUP, "PN_XNUM phnum=0xFFFF rejected");

    /* Adversarial review regression: PT_INTERP forbidden in standalone VDSP plugin. */
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
    wr_le32(elf32 + 52u + 32u + 0u, 3u); /* PT_INTERP */
    CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EPERM, "PT_INTERP rejected");

    /* Adversarial review regression: ET_REL with W^X section rejected, and pkg_pack refuses ET_REL. */
    {
        uint8_t rel[0x200];
        memset(rel, 0, sizeof(rel));
        rel[0] = 0x7Fu; rel[1] = 'E'; rel[2] = 'L'; rel[3] = 'F';
        rel[4] = 1u; rel[5] = 1u; rel[6] = 1u;
        wr_le16(rel + 16u, 1u); /* ET_REL */
        wr_le16(rel + 18u, XRING_VDSP_EM_XTENSA);
        wr_le32(rel + 20u, 1u);
        wr_le32(rel + 32u, 64u); /* e_shoff */
        wr_le16(rel + 40u, 52u);
        wr_le16(rel + 46u, 40u);
        wr_le16(rel + 48u, 2u); /* shnum=2 */
        /* Section 1: PROGBITS, ALLOC|EXEC (0x6), offset 0x100, size 0x40, align 4 */
        wr_le32(rel + 64u + 40u + 4u, 1u);
        wr_le32(rel + 64u + 40u + 8u, 0x6u);
        wr_le32(rel + 64u + 40u + 16u, 0x100u);
        wr_le32(rel + 64u + 40u + 20u, 0x40u);
        wr_le32(rel + 64u + 40u + 32u, 4u);
        CHECK(xring_vdsp_elf_validate(rel, sizeof(rel), &pol, &rep) == 0 && rep.total_memsz == 0x40u,
              "valid ET_REL accepted with section memsz");
        spec.op_id = 0x80000001u;
        CHECK(xring_vdsp_pkg_pack(&spec, rel, sizeof(rel), &pkg, &pkg_len) == -ENOTSUP,
              "pkg_pack refuses unlinked ET_REL");
        /* Mutate section flags to ALLOC|WRITE|EXEC (0x7) -> must reject W^X! */
        wr_le32(rel + 64u + 40u + 8u, 0x7u);
        CHECK(xring_vdsp_elf_validate(rel, sizeof(rel), &pol, &rep) == -EPERM,
              "ET_REL W^X section rejected");
    }

    /* 4. ELF64 AArch64 valid, p_paddr MMIO rejection, & W^X rejection (even with legacy Xtensa flag). */
    len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
    pol.expected_machine = XRING_VDSP_EM_AARCH64;
    CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == 0 && rep.elf_class == 2u, "valid elf64 aarch64 accepted");
    /* ET_DYN p_paddr pointing into HPC MMIO must be rejected! */
    wr_le64(elf64 + 64u + 24u, (uint64_t)XRING_VDSP_MMIO_HPC_START);
    CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EPERM && !rep.mmio_clean,
          "ET_DYN p_paddr MMIO rejected");
    len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 7u, 0x1000u);
    pol.audit_flags = XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX;
    CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EPERM, "aarch64 RWE rejected even with legacy xtensa flag");
    pol.audit_flags = XRING_VDSP_ELF_AUDIT_STRICT;

    /* Round-2 adversarial ELF validator regressions. */
    {
        /* 4a. Unknown policy audit_flags rejected */
        xring_vdsp_elf_policy_t bad_pol = {0u, 0u, 0xDEADBEEFu};
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &bad_pol, &rep) == -EINVAL,
              "unknown policy audit_flags rejected");

        /* 4b. ELF64 ET_DYN p_paddr 64-bit wraparound rejected */
        wr_le64(elf64 + 64u + 24u, 0xFFFFFFFFFFFFF000ULL);
        wr_le64(elf64 + 64u + 40u, 0x2000u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EOVERFLOW,
              "ELF64 p_paddr wraparound rejected");

        /* 4c. Extended section numbering (shnum==0 && shoff!=0) rejected */
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        wr_le64(elf64 + 40u, 0x200u);
        wr_le16(elf64 + 60u, 0u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -ENOTSUP,
              "extended shnum==0 with shoff!=0 rejected");

        /* 4d. shoff overlapping ehdr (< ehsize) rejected */
        wr_le64(elf64 + 40u, 16u);
        wr_le16(elf64 + 60u, 1u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EBADMSG,
              "shoff inside ehdr rejected");

        /* 4e. phoff overlapping ehdr (< ehsize) rejected */
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        wr_le64(elf64 + 32u, 16u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EBADMSG,
              "phoff inside ehdr rejected");

        /* 4f. PT_DYNAMIC containing DT_TEXTREL (22) or DF_TEXTREL (0x4) rejected */
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        /* Replace PHDR 1 (GNU_STACK) with PT_DYNAMIC at offset 0x400, size 0x40 */
        wr_le32(elf64 + 64u + 56u + 0u, 2u); /* PT_DYNAMIC */
        wr_le32(elf64 + 64u + 56u + 4u, 6u);
        wr_le64(elf64 + 64u + 56u + 8u, 0x400u);
        wr_le64(elf64 + 64u + 56u + 32u, 0x40u);
        wr_le64(elf64 + 64u + 56u + 40u, 0x40u);
        wr_le64(elf64 + 0x400u, 22u); /* DT_TEXTREL */
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EPERM,
              "PT_DYNAMIC DT_TEXTREL rejected");
        wr_le64(elf64 + 0x400u, 30u); /* DT_FLAGS */
        wr_le64(elf64 + 0x408u, 0x4u); /* DF_TEXTREL */
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EPERM,
              "PT_DYNAMIC DF_TEXTREL rejected");
        wr_le64(elf64 + 0x408u, 0x8u); /* DF_BIND_NOW only */
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == 0,
              "PT_DYNAMIC clean DF_BIND_NOW accepted");

        /* 4g. SHF_ALLOC section pointing into HPC MMIO rejected */
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        wr_le64(elf64 + 40u, 0x500u); /* shoff */
        wr_le16(elf64 + 60u, 2u);     /* shnum */
        wr_le32(elf64 + 0x500u + 64u + 4u, 1u); /* SHT_PROGBITS */
        wr_le64(elf64 + 0x500u + 64u + 8u, 0x2u); /* SHF_ALLOC */
        wr_le64(elf64 + 0x500u + 64u + 16u, (uint64_t)XRING_VDSP_MMIO_HPC_START);
        wr_le64(elf64 + 0x500u + 64u + 24u, 0x1000u);
        wr_le64(elf64 + 0x500u + 64u + 32u, 0x100u);
        wr_le64(elf64 + 0x500u + 64u + 48u, 16u);
        CHECK(xring_vdsp_elf_validate(elf64, len64, &pol, &rep) == -EPERM && !rep.mmio_clean,
              "SHF_ALLOC section in HPC MMIO rejected");

        /* 4h. ET_EXEC overlapping p_paddr with disjoint p_vaddr rejected */
        pol.expected_machine = XRING_VDSP_EM_XTENSA;
        len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                         0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
        wr_le32(elf32 + 52u + 32u + 12u, 0x01000000u); /* duplicate p_paddr */
        CHECK(xring_vdsp_elf_validate(elf32, len32, &pol, &rep) == -EBADMSG,
              "ET_EXEC overlapping p_paddr rejected");

        /* 4i. Relocatable EM_XTENSA ET_DYN at vaddr=0 accepted, reserved SRAM still rejected */
        {
            uint8_t xdyn[0x200];
            memset(xdyn, 0, sizeof(xdyn));
            xdyn[0] = 0x7Fu; xdyn[1] = 'E'; xdyn[2] = 'L'; xdyn[3] = 'F';
            xdyn[4] = 1u; xdyn[5] = 1u; xdyn[6] = 1u;
            wr_le16(xdyn + 16u, 3u); /* ET_DYN */
            wr_le16(xdyn + 18u, XRING_VDSP_EM_XTENSA);
            wr_le32(xdyn + 20u, 1u);
            wr_le32(xdyn + 28u, 52u);
            wr_le16(xdyn + 40u, 52u);
            wr_le16(xdyn + 42u, 32u);
            wr_le16(xdyn + 44u, 1u);
            wr_le32(xdyn + 52u + 0u, 1u); /* PT_LOAD */
            wr_le32(xdyn + 52u + 4u, 0x100u);
            wr_le32(xdyn + 52u + 8u, 0u); /* base-0 PIC */
            wr_le32(xdyn + 52u + 12u, 0u);
            wr_le32(xdyn + 52u + 16u, 0x80u);
            wr_le32(xdyn + 52u + 20u, 0x80u);
            wr_le32(xdyn + 52u + 24u, 5u); /* R E */
            wr_le32(xdyn + 52u + 28u, 0x80u);
            CHECK(xring_vdsp_elf_validate(xdyn, sizeof(xdyn), &pol, &rep) == 0,
                  "EM_XTENSA ET_DYN base-0 PIC accepted");
            wr_le32(xdyn + 52u + 8u, XRING_VDSP_SRAM_ADDR);
            CHECK(xring_vdsp_elf_validate(xdyn, sizeof(xdyn), &pol, &rep) == -EPERM,
                  "EM_XTENSA ET_DYN overlapping stock SRAM rejected");
        }

        /* 4j. pkg_validate rejects manifest max_dma_pool_bytes exceeding host policy */
        len64 = build_synth_aarch64_elf64(elf64, sizeof(elf64), 5u, 0x1000u);
        memset(&spec, 0, sizeof(spec));
        spec.op_id = 0x80000005u;
        spec.target_arch = XRING_VDSP_EM_AARCH64;
        spec.flags = XRING_VDSP_PKG_FLAG_STRICT_WX;
        spec.max_dma_pool_bytes = 32u * 1024u * 1024u;
        memcpy(spec.name, "pool_claim_test", 16u);
        CHECK(xring_vdsp_pkg_pack(&spec, elf64, len64, &pkg, &pkg_len) == 0, "pack 32M claim pkg");
        pol.expected_machine = XRING_VDSP_EM_AARCH64;
        pol.max_mem_pool_bytes = 64u * 1024u;
        CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &pol, &prep) == -ERANGE,
              "pkg_validate rejects manifest DMA pool > policy");
        CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &bad_pol, &prep) == -EINVAL,
              "pkg_validate rejects unknown audit_flags");
        pol.max_mem_pool_bytes = 32u * 1024u * 1024u;
        CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &pol, &prep) == 0,
              "pkg_validate accepts when policy >= manifest DMA pool");
        free(pkg); pkg = NULL;
    }

    /* 5. XRP task descriptor validator. */
    {
        xring_vdsp_task_desc_t task;
        memset(&task, 0, sizeof(task));
        task.priority = 2u;
        task.cmd_num = 1u;
        task.cmds[0].op_id = 0x80000001u;
        task.cmds[0].in_data_size = 64u;
        task.cmds[0].out_data_size = 16u;
        task.cmds[0].buffer_num = 1u;
        task.cmds[0].buffers[0].flags = XRING_VDSP_BUF_FLAG_RW;
        task.cmds[0].buffers[0].iova = 0x20000000u;
        task.cmds[0].buffers[0].size = 0x10000u;
        CHECK(xring_vdsp_task_validate(&task, true) == 0, "valid XRP task accepted");
        /* Overlapping READ/WRITE buffers rejected; READ/READ allowed */
        task.cmds[0].buffer_num = 2u;
        task.cmds[0].buffers[0].flags = XRING_VDSP_BUF_FLAG_READ;
        task.cmds[0].buffers[1].flags = XRING_VDSP_BUF_FLAG_READ;
        task.cmds[0].buffers[1].iova = 0x20008000u;
        task.cmds[0].buffers[1].size = 0x10000u;
        CHECK(xring_vdsp_task_validate(&task, true) == 0, "overlapping READ/READ buffers allowed");
        task.cmds[0].buffers[1].flags = XRING_VDSP_BUF_FLAG_WRITE;
        CHECK(xring_vdsp_task_validate(&task, true) == -EINVAL, "overlapping READ/WRITE buffers rejected");
        task.cmds[0].buffers[1].iova = 0x20010000u;
        CHECK(xring_vdsp_task_validate(&task, true) == 0, "adjacent disjoint R/W buffers accepted");
        task.cmds[0].buffer_num = 1u;
        task.cmds[0].buffers[0].iova = XRING_VDSP_MMIO_HPC_START;
        CHECK(xring_vdsp_task_validate(&task, true) == -EPERM, "XRP task MMIO buffer rejected");
        task.cmds[0].buffers[0].iova = 0x20000000u;
        task.priority = 4u;
        CHECK(xring_vdsp_task_validate(&task, true) == -ERANGE, "XRP priority>3 rejected");
    }
}

static void test_rpmsg_and_replay(void)
{
    xring_rpmsg_npu_hdr_t nh, nh_out;
    xring_rpmsg_frame_hdr_t fh_out;
    xring_rpmsg_replay_win_t win;
    uint8_t buf[XRING_RPMSG_FRAME_MAX_BYTES + 16u];
    uint8_t pay[XRING_RPMSG_MAX_PAYLOAD_BYTES];
    uint8_t out_pay[XRING_RPMSG_MAX_PAYLOAD_BYTES];
    size_t len = 0u, plen = 0u, i;

    for (i = 0u; i < sizeof(pay); ++i)
        pay[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);

    /* 1. Native wire16 min/max/CANCEL_PID boundary tests. */
    nh.process_id = 4242u;
    nh.thread_id = 4243u;
    nh.cmd = 1u;
    nh.msg_id = 77u;
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 0u, buf, sizeof(buf), &len) == 0 && len == 16u, "wire16 empty payload");
    CHECK(xring_rpmsg_decode_wire16(buf, len, &nh_out, out_pay, sizeof(out_pay), &plen) == 0 && plen == 0u, "decode wire16 empty");
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 480u, buf, sizeof(buf), &len) == 0 && len == 496u, "wire16 max 480B payload");
    CHECK(xring_rpmsg_decode_wire16(buf, len, &nh_out, out_pay, sizeof(out_pay), &plen) == 0 &&
          plen == 480u && memcmp(out_pay, pay, 480u) == 0, "decode wire16 max round-trip");
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 481u, buf, sizeof(buf), &len) == -ERANGE, "wire16 481B rejected");
    CHECK(xring_rpmsg_decode_wire16(buf, 15u, &nh_out, out_pay, sizeof(out_pay), &plen) == -EBADMSG, "wire16 <16B rejected");

    /* CANCEL_PID=100 must carry exact 4-byte payload. */
    nh.cmd = XRING_RPMSG_CMD_CANCEL_PID;
    nh.msg_id = XRING_RPMSG_CANCEL_MSGID;
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 4u, buf, sizeof(buf), &len) == 0 && len == 20u, "CANCEL_PID 4B ok");
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 8u, buf, sizeof(buf), &len) == -EBADMSG, "CANCEL_PID 8B rejected");
    CHECK(xring_rpmsg_encode_wire16(&nh, pay, 0u, buf, sizeof(buf), &len) == -EBADMSG, "CANCEL_PID 0B rejected");

    /* 2. XRPM frame round-trip, full-frame single-byte tamper & fail-closed replay window. */
    CHECK(xring_rpmsg_replay_init(&win, 3u) == 0, "replay init");
    nh.cmd = 2u;
    CHECK(xring_rpmsg_encode_frame(
              3u, XRING_RPMSG_FLAG_REQUEST | XRING_RPMSG_FLAG_CRC32_REQUIRED,
              10u, &nh, pay, 32u, buf, sizeof(buf), &len) == 0 && len == 80u, "encode XRPM");

    /* Corrupt EVERY byte in turn -> MUST reject AND MUST NOT advance replay window! */
    for (i = 0u; i < len; ++i) {
        buf[i] ^= 0x01u;
        CHECK(xring_rpmsg_decode_frame(buf, len, &win, &fh_out, &nh_out, out_pay, sizeof(out_pay), &plen) != 0,
              "corrupted XRPM byte rejected");
        buf[i] ^= 0x01u;
    }
    CHECK(win.highest_seq == 0u && win.accepted_count == 0u, "corrupted frames did not mutate replay window");

    /* Valid seq=10 accepted, duplicate seq=10 rejected. */
    CHECK(xring_rpmsg_decode_frame(buf, len, &win, &fh_out, &nh_out, out_pay, sizeof(out_pay), &plen) == 0, "accept seq 10");
    CHECK(xring_rpmsg_decode_frame(buf, len, &win, &fh_out, &nh_out, out_pay, sizeof(out_pay), &plen) == -EALREADY, "drop replay seq 10");

    /* Advance to seq=100, test in-window out-of-order (seq=37 ok, seq=37 dup, seq=36 stale), big jump >=64. */
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 100u) == 0, "advance seq 100");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 37u) == 0, "in-window ooo seq 37 ok");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 37u) == -EALREADY, "ooo dup seq 37 dropped");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 36u) == -ERANGE, "stale seq 36 dropped");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 4u, 101u) == -EPROTO, "wrong channel rejected");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 1000u) == 0, "jump >=64 no shift UB");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 936u) == -ERANGE, "post-jump stale rejected");
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 937u) == 0, "post-jump edge 937 accepted");
    /* Corrupted replay struct invariant rejected */
    win.seen_mask = 0ULL;
    CHECK(xring_rpmsg_replay_check_and_accept(&win, 3u, 1001u) == -EINVAL, "corrupted seen_mask rejected");
    /* In-place overlapping encode/decode (zero memcpy overlap UB under ASan) */
    memcpy(buf, pay, 64u);
    CHECK(xring_rpmsg_encode_wire16(&nh, buf, 64u, buf, sizeof(buf), &len) == 0 && len == 80u, "wire16 in-place enc");
    CHECK(xring_rpmsg_decode_wire16(buf, len, &nh_out, buf, sizeof(buf), &plen) == 0 &&
          plen == 64u && memcmp(buf, pay, 64u) == 0, "wire16 in-place dec");
    memcpy(buf, pay, 64u);
    CHECK(xring_rpmsg_encode_frame(
              3u, XRING_RPMSG_FLAG_REQUEST | XRING_RPMSG_FLAG_CRC32_REQUIRED,
              1u, &nh, buf, 64u, buf, sizeof(buf), &len) == 0 && len == 112u, "frame in-place enc");
    CHECK(xring_rpmsg_decode_frame(buf, len, NULL, &fh_out, &nh_out, buf, sizeof(buf), &plen) == 0 &&
          plen == 64u && memcmp(buf, pay, 64u) == 0, "frame in-place dec");
}

typedef struct {
    int open_rc_eintr_left;
    int mdr_ioctl_eintr_left;
    int mdr_ioctl_pos_rc;
    int cancel_scan_override_rc;
    int open_calls;
} custom_adv_ops_ctx_t;

static int adv_open_chr(void *ctx, const char *path, xring_vdsp_dev_node_info_t *info)
{
    custom_adv_ops_ctx_t *c = (custom_adv_ops_ctx_t *)ctx;
    (void)path;
    c->open_calls++;
    if (c->open_rc_eintr_left > 0) {
        c->open_rc_eintr_left--;
        return -EINTR;
    }
    if (info) {
        memset(info, 0, sizeof(*info));
        info->exists = true;
        info->is_chr = true;
        info->major = 10u;
        info->minor = 299u;
        info->mode = 0660u;
    }
    return 901;
}

static int adv_close_fd(void *ctx, int fd)
{
    (void)ctx;
    return (fd == 901) ? 0 : -EBADF;
}

static int adv_ioctl_fd(void *ctx, int fd, uint32_t req, void *arg)
{
    custom_adv_ops_ctx_t *c = (custom_adv_ops_ctx_t *)ctx;
    if (fd != 901)
        return -EBADF;
    if (req == XRING_VDSP_MDR_IOC_QUERY_STATUS) {
        if (c->mdr_ioctl_eintr_left > 0) {
            c->mdr_ioctl_eintr_left--;
            return -EINTR;
        }
        *(uint64_t *)arg = XRING_VDSP_MDR_STATUS_WORK;
        return c->mdr_ioctl_pos_rc;
    }
    if (req == XRING_VDSP_IOC_UNMAP)
        return 0;
    if (req == XRING_VDSP_IOC_CANCEL) {
        struct xring_vdsp_xvp_task_cancel *can = (struct xring_vdsp_xvp_task_cancel *)arg;
        if (can->priority == UINT32_MAX)
            return -EINVAL;
        if (c->cancel_scan_override_rc != -1000)
            return c->cancel_scan_override_rc;
        return (can->priority < 4u) ? -ENOENT : -EINVAL;
    }
    return -ENOTTY;
}

static void test_xvp_queue_uapi_and_probe(const char *tmp_dir)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops, bad_ops;
    xring_vdsp_probe_opts_t popts;
    xring_vdsp_probe_report_t rep;
    uint32_t mdr_status = 0u;
    char reg_path[512], lnk_path[512], dlnk_path[512], dir_real[512], dir_sym[512],
         dir_sym_leaf[512], fifo_path[512], missing_path[512];
    int fd;

    /* 1. Verify UAPI LP64 struct sizes, key offsets, and ioctl hex numbers at runtime too. */
    CHECK(sizeof(struct xring_vdsp_xvp_buffer) == 12u, "uapi buffer == 12B");
    CHECK(sizeof(struct xring_vdsp_xvp_common_param) == 48u, "uapi common_param == 48B");
    CHECK(sizeof(struct xring_vdsp_xvp_cmd) == 440u, "uapi cmd == 440B");
    CHECK(sizeof(struct xring_vdsp_xvp_cmds) == 3560u, "uapi cmds == 3560B");
    CHECK(sizeof(struct xring_vdsp_xvp_task_info) == 3576u, "uapi task_info == 3576B");
    CHECK(sizeof(struct xring_vdsp_xvp_task_cancel) == 12u, "uapi task_cancel == 12B");
    CHECK(sizeof(struct xring_vdsp_xvp_memmap_info) == 24u, "uapi memmap_info == 24B");
    CHECK(XRING_VDSP_IOC_ENQUEUE == 0xCDF85801u, "ioctl ENQUEUE == 0xCDF85801");
    CHECK(XRING_VDSP_IOC_CANCEL == 0xC00C5802u, "ioctl CANCEL == 0xC00C5802");
    CHECK(XRING_VDSP_IOC_WAIT == 0xCDF85803u, "ioctl WAIT == 0xCDF85803");
    CHECK(XRING_VDSP_IOC_MAP == 0xC0185804u, "ioctl MAP == 0xC0185804");
    CHECK(XRING_VDSP_IOC_UNMAP == 0xC0185805u, "ioctl UNMAP == 0xC0185805");
    CHECK(XRING_VDSP_MDR_IOC_QUERY_STATUS == 0xC0085602u, "ioctl MDR_QUERY_STATUS == 0xC0085602");

    /* 2. Argument validation (fail-closed -EINVAL). */
    CHECK(xring_vdsp_probe_xvp_queue(NULL, NULL, &rep) == -EINVAL, "probe NULL path");
    CHECK(xring_vdsp_probe_xvp_queue("", NULL, &rep) == -EINVAL, "probe empty path");
    CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", NULL, NULL) == -EINVAL, "probe NULL report");
    memset(&bad_ops, 0, sizeof(bad_ops));
    memset(&popts, 0, sizeof(popts));
    popts.ops = &bad_ops;
    CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", &popts, &rep) == -EINVAL, "probe incomplete ops");
    popts.ops = NULL;
    popts.max_queue_scan = XRING_VDSP_DEV_MAX_QUEUE_SCAN + 1u;
    CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", &popts, &rep) == -EINVAL, "probe excessive max_queue_scan");
    CHECK(xring_vdsp_query_mdr_status(NULL, NULL, &mdr_status) == -EINVAL, "mdr NULL path");
    CHECK(xring_vdsp_query_mdr_status("/dev/xrp-mdr", NULL, NULL) == -EINVAL, "mdr NULL out");

    /* 3. POSIX hardened node verification (regular file, symlinks, dir, FIFO, missing, /dev/null). */
    mkdir(tmp_dir, 0755);
    snprintf(reg_path, sizeof(reg_path), "%s/xvp_reg.bin", tmp_dir);
    snprintf(lnk_path, sizeof(lnk_path), "%s/xvp_leaf_sym", tmp_dir);
    snprintf(dlnk_path, sizeof(dlnk_path), "%s/xvp_dangling_sym", tmp_dir);
    snprintf(dir_real, sizeof(dir_real), "%s/xvp_real_dir", tmp_dir);
    snprintf(dir_sym, sizeof(dir_sym), "%s/xvp_sym_dir", tmp_dir);
    snprintf(dir_sym_leaf, sizeof(dir_sym_leaf), "%s/xvp_sym_dir/fake_dev", tmp_dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/xvp_test.fifo", tmp_dir);
    snprintf(missing_path, sizeof(missing_path), "%s/no_such_xvp_queue", tmp_dir);

    unlink(reg_path); unlink(lnk_path); unlink(dlnk_path);
    unlink(dir_sym); unlink(fifo_path); unlink(missing_path);
    mkdir(dir_real, 0755);

    fd = open(reg_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0, "create regular test file");
    if (fd >= 0) close(fd);
    CHECK(symlink(reg_path, lnk_path) == 0, "create leaf symlink");
    CHECK(symlink(missing_path, dlnk_path) == 0, "create dangling symlink");
    CHECK(symlink(dir_real, dir_sym) == 0, "create parent dir symlink");
    CHECK(mkfifo(fifo_path, 0644) == 0, "create fifo");

    /* Regular file -> -ENODEV (not a char device, never opened O_RDWR). */
    CHECK(xring_vdsp_probe_xvp_queue(reg_path, NULL, &rep) == -ENODEV &&
          !rep.probed_ok && rep.node.exists && !rep.node.is_chr && !rep.device_opened,
          "posix rejects regular file with -ENODEV");

    /* Leaf symlink & dangling symlink -> -ELOOP. */
    CHECK(xring_vdsp_probe_xvp_queue(lnk_path, NULL, &rep) == -ELOOP &&
          !rep.probed_ok && rep.node.is_symlink && !rep.device_opened,
          "posix rejects leaf symlink with -ELOOP");
    CHECK(xring_vdsp_probe_xvp_queue(dlnk_path, NULL, &rep) == -ELOOP &&
          !rep.probed_ok && rep.node.is_symlink && !rep.device_opened,
          "posix rejects dangling symlink with -ELOOP");

    /* Symlink pointing to real char device /dev/null -> still -ELOOP. */
    unlink(lnk_path);
    CHECK(symlink("/dev/null", lnk_path) == 0, "create symlink to /dev/null");
    CHECK(xring_vdsp_probe_xvp_queue(lnk_path, NULL, &rep) == -ELOOP && !rep.device_opened,
          "posix rejects symlink to /dev/null with -ELOOP");

    /* Parent directory symlink -> -ELOOP. */
    CHECK(xring_vdsp_probe_xvp_queue(dir_sym_leaf, NULL, &rep) == -ELOOP && !rep.device_opened,
          "posix rejects parent dir symlink with -ELOOP");

    /* Directory & trailing slash -> -EISDIR. */
    CHECK(xring_vdsp_probe_xvp_queue(dir_real, NULL, &rep) == -EISDIR && !rep.device_opened,
          "posix rejects directory with -EISDIR");
    {
        char trail_path[544];
        snprintf(trail_path, sizeof(trail_path), "%s/", reg_path);
        CHECK(xring_vdsp_probe_xvp_queue(trail_path, NULL, &rep) == -EISDIR && !rep.device_opened,
              "posix rejects trailing slash");
    }

    /* FIFO -> -ENODEV without blocking. */
    CHECK(xring_vdsp_probe_xvp_queue(fifo_path, NULL, &rep) == -ENODEV &&
          rep.node.exists && !rep.node.is_chr && !rep.device_opened,
          "posix rejects FIFO non-blocking with -ENODEV");

    /* Missing device -> -ENOENT. */
    CHECK(xring_vdsp_probe_xvp_queue(missing_path, NULL, &rep) == -ENOENT &&
          !rep.node.exists && !rep.device_opened,
          "posix reports -ENOENT for missing path");

    /* Real /dev/null: S_ISCHR passes open, but VDSP_IOCTL_UNMAP returns -ENOTTY (fail-closed!). */
    CHECK(xring_vdsp_probe_xvp_queue("/dev/null", NULL, &rep) == -ENOTTY &&
          !rep.probed_ok && rep.node.exists && rep.node.is_chr &&
          rep.node.major == 1u && rep.node.minor == 3u &&
          rep.device_opened && rep.unmap_noop_attempted &&
          !rep.unmap_noop_ok && rep.unmap_noop_rc == -ENOTTY &&
          !rep.cancel_bounds_attempted,
          "posix /dev/null opens S_ISCHR then fails closed with -ENOTTY");
    CHECK(xring_vdsp_query_mdr_status("/dev/null", NULL, &mdr_status) == -ENOTTY,
          "posix mdr query on /dev/null fails closed with -ENOTTY");

    /* 0711 (non-readable, search-only) parent dir traversed safely via O_PATH. */
    {
        char dir0711[512], leaf0711[544];
        snprintf(dir0711, sizeof(dir0711), "%s/xvp_dir_0711", tmp_dir);
        snprintf(leaf0711, sizeof(leaf0711), "%s/missing_leaf", dir0711);
        rmdir(dir0711);
        CHECK(mkdir(dir0711, 0711) == 0, "create 0711 parent dir");
        CHECK(xring_vdsp_probe_xvp_queue(leaf0711, NULL, &rep) == -ENOENT &&
              !rep.device_opened && !rep.unmap_noop_attempted && !rep.cancel_bounds_attempted,
              "posix O_PATH walks 0711 parent dir and reports -ENOENT");
        rmdir(dir0711);
    }

    unlink(reg_path); unlink(lnk_path); unlink(dlnk_path);
    unlink(dir_sym); unlink(fifo_path); rmdir(dir_real);

    /* 4. Mock /dev/xvp_queue positive & negative paths. */
    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "mock init");
    xring_vdsp_mock_dev_ops(&mock, &mops);
    memset(&popts, 0, sizeof(popts));
    popts.ops = &mops;

    /* Default 4-queue XRING O1 probe. */
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0,
          "mock default 4-queue probe succeeds");
    CHECK(rep.probed_ok && rep.used_mock && rep.error_code == 0 &&
          rep.node.exists && rep.node.is_chr && rep.node.major == 10u && rep.node.minor == 299u &&
          rep.unmap_noop_attempted && rep.unmap_noop_ok && rep.unmap_noop_rc == 0 &&
          rep.cancel_bounds_attempted && rep.cancel_bounds_ok && rep.cancel_bounds_rc == -EINVAL &&
          !rep.exception_active && rep.detected_queues == 4u && rep.max_priority == 3u &&
          mock.open_queue_fds == 0 && mock.forbidden_mutating_calls == 0u,
          "mock default probe report invariants");

    /* Dynamic queue count discovery: 1, 8, and max boundary 10. */
    mock.num_queues = 1u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.detected_queues == 1u && rep.max_priority == 0u && mock.open_queue_fds == 0,
          "mock 1-queue discovery");
    mock.num_queues = 8u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.detected_queues == 8u && rep.max_priority == 7u && mock.open_queue_fds == 0,
          "mock 8-queue discovery");
    mock.num_queues = XRING_VDSP_XVP_MAX_QUEUES;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.detected_queues == XRING_VDSP_XVP_MAX_QUEUES && mock.open_queue_fds == 0,
          "mock max-queue boundary discovery");

    /* Zero queues -> -EINVAL; exceeding scan ceiling -> -ERANGE. */
    mock.num_queues = 0u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EINVAL &&
          !rep.probed_ok && mock.open_queue_fds == 0,
          "mock 0-queue rejected -EINVAL");
    mock.num_queues = XRING_VDSP_XVP_MAX_QUEUES + 1u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -ERANGE &&
          !rep.probed_ok && mock.open_queue_fds == 0,
          "mock >max_scan queues rejected -ERANGE");
    mock.num_queues = XRING_VDSP_XVP_DEFAULT_QUEUES;

    /* Bounded EINTR retry: transient 3 retries absorbed; >8 retries fail closed with -EINTR. */
    mock.inject_eintr_count = 3u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.eintr_retries == 3u && rep.detected_queues == 4u && mock.open_queue_fds == 0,
          "mock absorbs 3 transient EINTR");
    mock.inject_eintr_count = XRING_VDSP_DEV_MAX_EINTR_RETRIES + 4u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EINTR &&
          !rep.probed_ok && rep.eintr_retries == XRING_VDSP_DEV_MAX_EINTR_RETRIES &&
          mock.open_queue_fds == 0,
          "mock fails closed after max EINTR retries");
    mock.inject_eintr_count = 0u;

    /* Active VDSP exception -> -EIO and exception_active == true. */
    mock.exception_active = true;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EIO &&
          !rep.probed_ok && rep.exception_active && mock.open_queue_fds == 0,
          "mock VDSP exception fails closed with -EIO");
    mock.exception_active = false;

    /* Injected open / ioctl errors propagate exact negative errno with zero fd leak. */
    {
        const int open_errs[] = {-EACCES, -ENOENT, -ENODEV, -ELOOP, -EPERM};
        size_t idx;
        for (idx = 0u; idx < sizeof(open_errs) / sizeof(open_errs[0]); ++idx) {
            mock.inject_open_err = open_errs[idx];
            CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == open_errs[idx] &&
                  !rep.probed_ok && rep.error_code == open_errs[idx] && mock.open_queue_fds == 0,
                  "mock open error propagated");
        }
        mock.inject_open_err = 0;

        mock.inject_unmap_err = -ENOTTY;
        CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -ENOTTY &&
              !rep.unmap_noop_ok && mock.open_queue_fds == 0,
              "mock unmap -ENOTTY propagated");
        mock.inject_unmap_err = 0;

        mock.inject_cancel_err = -EFAULT;
        CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EFAULT &&
              !rep.cancel_bounds_ok && mock.open_queue_fds == 0,
              "mock cancel -EFAULT propagated");
        mock.inject_cancel_err = 0;
    }

    /* Optional /dev/xrp-mdr companion probe: absent (-ENOENT non-fatal), POWEROFF, WORK, invalid. */
    popts.mdr_path = XRING_VDSP_XRP_MDR_DEV_PATH;
    mock.mdr_present = false;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.mdr_checked && !rep.mdr_present && rep.mdr_rc == -ENOENT &&
          mock.open_mdr_fds == 0,
          "mock absent /dev/xrp-mdr is non-fatal");

    mock.mdr_present = true;
    mock.mdr_status = XRING_VDSP_MDR_STATUS_POWEROFF;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.mdr_checked && rep.mdr_present && rep.mdr_rc == 0 &&
          rep.mdr_status == XRING_VDSP_MDR_STATUS_POWEROFF &&
          strcmp(xring_vdsp_mdr_status_name(rep.mdr_status), "POWEROFF") == 0 &&
          mock.open_mdr_fds == 0,
          "mock /dev/xrp-mdr POWEROFF");

    mock.mdr_status = XRING_VDSP_MDR_STATUS_WORK;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.mdr_present && rep.mdr_status == XRING_VDSP_MDR_STATUS_WORK &&
          strcmp(xring_vdsp_mdr_status_name(rep.mdr_status), "WORK") == 0,
          "mock /dev/xrp-mdr WORK");

    mock.mdr_status = 99u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EPROTO &&
          !rep.probed_ok && mock.open_mdr_fds == 0,
          "mock invalid /dev/xrp-mdr status rejected -EPROTO");

    mock.mdr_status = XRING_VDSP_MDR_STATUS_WORK;
    mock.inject_mdr_open_err = -EACCES;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EACCES &&
          !rep.probed_ok && mock.open_mdr_fds == 0,
          "mock /dev/xrp-mdr -EACCES fails closed");
    mock.inject_mdr_open_err = 0;

    /* Custom MDR path routing in mock without requiring mock.mdr_path override. */
    popts.mdr_path = "/dev/custom-mdr-node";
    mock.mdr_present = false;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.mdr_checked && !rep.mdr_present && rep.mdr_rc == -ENOENT &&
          mock.open_queue_fds == 0 && mock.open_mdr_fds == 0,
          "mock custom mdr_path absent is non-fatal");
    mock.mdr_present = true;
    mock.mdr_status = XRING_VDSP_MDR_STATUS_IDLE;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.mdr_checked && rep.mdr_present && rep.mdr_status == XRING_VDSP_MDR_STATUS_IDLE &&
          strcmp(xring_vdsp_mdr_status_name(rep.mdr_status), "IDLE") == 0 &&
          mock.open_queue_fds == 0 && mock.open_mdr_fds == 0,
          "mock custom mdr_path present IDLE");
    /* Aliased mdr_path == dev_path routes to queue node and fails closed with -ENOTTY. */
    popts.mdr_path = XRING_VDSP_XVP_QUEUE_DEV_PATH;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -ENOTTY &&
          !rep.probed_ok && strcmp(rep.stage, "mdr_query") == 0 &&
          mock.open_queue_fds == 0 && mock.open_mdr_fds == 0,
          "mock aliased mdr_path == dev_path fails closed -ENOTTY");
    popts.mdr_path = XRING_VDSP_XRP_MDR_DEV_PATH;

    /* Transient and excessive open_chr_fn -EINTR retries (mirrors queue_open mutex_lock_interruptible). */
    mock.inject_open_eintr_count = 2u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == 0 &&
          rep.eintr_retries == 2u && rep.detected_queues == 4u &&
          mock.open_queue_fds == 0 && mock.open_mdr_fds == 0,
          "mock absorbs 2 transient open -EINTR");
    mock.inject_open_eintr_count = XRING_VDSP_DEV_MAX_EINTR_RETRIES + 3u;
    CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &rep) == -EINTR &&
          !rep.probed_ok && !rep.device_opened && !rep.unmap_noop_attempted &&
          rep.eintr_retries == XRING_VDSP_DEV_MAX_EINTR_RETRIES &&
          mock.open_queue_fds == 0,
          "mock fails closed after max open -EINTR retries");
    mock.inject_open_eintr_count = 0u;

    /* Per-fd slot isolation: concurrent open returns distinct fds; double-close & UAC return -EBADF. */
    {
        int fd1 = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        int fd2 = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        struct xring_vdsp_xvp_memmap_info um;
        memset(&um, 0, sizeof(um));
        um.fd = -1;
        CHECK(fd1 >= 0 && fd2 >= 0 && fd1 != fd2 && mock.open_queue_fds == 2,
              "mock allocates distinct concurrent queue fds");
        CHECK(mops.close_fn(mops.user_ctx, fd1) == 0 && mock.open_queue_fds == 1,
              "mock closes fd1");
        CHECK(mops.close_fn(mops.user_ctx, fd1) == -EBADF && mock.open_queue_fds == 1,
              "mock catches double-close on fd1 even while fd2 is open");
        CHECK(mops.ioctl_fn(mops.user_ctx, fd1, XRING_VDSP_IOC_UNMAP, &um) == -EBADF,
              "mock catches ioctl use-after-close on fd1");
        CHECK(mops.ioctl_fn(mops.user_ctx, fd2, XRING_VDSP_IOC_UNMAP, &um) == 0,
              "mock fd2 remains usable");
        CHECK(mops.close_fn(mops.user_ctx, fd2) == 0 && mock.open_queue_fds == 0,
              "mock closes fd2 cleanly");
    }

    /* Custom ops adversarial checks: bogus positive MDR ioctl rc -> -EPROTO;
     * CANCEL returning 0 -> -EPROTO; CANCEL returning -EBUSY -> -EBUSY. */
    {
        custom_adv_ops_ctx_t actx;
        xring_vdsp_dev_ops_t aops;
        xring_vdsp_probe_opts_t aopts;
        uint32_t st = 99u;

        memset(&actx, 0, sizeof(actx));
        actx.mdr_ioctl_pos_rc = 42;
        actx.cancel_scan_override_rc = -1000;
        memset(&aops, 0, sizeof(aops));
        aops.user_ctx = &actx;
        aops.open_chr_fn = adv_open_chr;
        aops.close_fn = adv_close_fd;
        aops.ioctl_fn = adv_ioctl_fd;

        CHECK(xring_vdsp_query_mdr_status("/dev/xrp-mdr", &aops, &st) == -EPROTO &&
              st == XRING_VDSP_MDR_STATUS_DEFAULT,
              "mdr query rejects bogus positive ioctl rc with -EPROTO");

        actx.mdr_ioctl_pos_rc = 0;
        actx.open_rc_eintr_left = 2;
        actx.mdr_ioctl_eintr_left = 2;
        actx.open_calls = 0;
        memset(&aopts, 0, sizeof(aopts));
        aopts.ops = &aops;
        aopts.mdr_path = "/dev/xrp-mdr";
        CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", &aopts, &rep) == 0 &&
              actx.open_calls == 4 && rep.eintr_retries == 4u && rep.mdr_present,
              "custom ops open + MDR ioctl -EINTR retried and counted");

        actx.open_rc_eintr_left = 0;
        actx.cancel_scan_override_rc = 0;
        aopts.mdr_path = NULL;
        CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", &aopts, &rep) == -EPROTO &&
              !rep.probed_ok && strcmp(rep.stage, "queue_scan") == 0,
              "queue_scan rejects unexpected CANCEL rc==0 with -EPROTO");

        actx.cancel_scan_override_rc = -EBUSY;
        CHECK(xring_vdsp_probe_xvp_queue("/dev/xvp_queue", &aopts, &rep) == -EBUSY &&
              !rep.probed_ok && strcmp(rep.stage, "queue_scan") == 0,
              "queue_scan fails closed on -EBUSY");
    }

    CHECK(mock.open_queue_fds == 0 && mock.open_mdr_fds == 0 &&
          mock.queue_fd_mask == 0u && mock.mdr_fd_mask == 0u &&
          mock.forbidden_mutating_calls == 0u,
          "mock zero fd leak and zero forbidden mutating ioctls");
    xring_vdsp_mock_dev_destroy(&mock);
}

typedef struct {
    int                          xvp_fd;
    xring_vdsp_dmabuf_map_t     *map;
    const xring_vdsp_dev_ops_t  *ops;
    int                          rc;
} cross_thread_unmap_ctx_t;

static void *cross_thread_unmap_worker(void *arg)
{
    cross_thread_unmap_ctx_t *c = (cross_thread_unmap_ctx_t *)arg;
    c->rc = xring_vdsp_unmap_dmabuf(c->xvp_fd, c->map, c->ops);
    return NULL;
}

static int noop_zero_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    (void)ctx;
    (void)fd;
    (void)req;
    (void)arg;
    return 0;
}

typedef struct {
    xring_vdsp_dev_ops_t inner;
    uint32_t             mode; /* 1: alias heap_fd, 2: UINT32_MAX, 3: 0x80000000 */
    uint32_t             close_calls;
} bogus_alloc_ctx_t;

static int bogus_alloc_open(void *ctx, const char *path, xring_vdsp_dev_node_info_t *opt_info)
{
    bogus_alloc_ctx_t *b = (bogus_alloc_ctx_t *)ctx;
    return b->inner.open_chr_fn(b->inner.user_ctx, path, opt_info);
}

static int bogus_alloc_close(void *ctx, int fd)
{
    bogus_alloc_ctx_t *b = (bogus_alloc_ctx_t *)ctx;
    b->close_calls++;
    return b->inner.close_fn(b->inner.user_ctx, fd);
}

static int bogus_alloc_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    bogus_alloc_ctx_t *b = (bogus_alloc_ctx_t *)ctx;
    struct xring_vdsp_dma_heap_alloc_data *ad =
        (struct xring_vdsp_dma_heap_alloc_data *)arg;
    if (req == XRING_VDSP_DMA_HEAP_IOC_ALLOC && ad) {
        if (ad->fd != 0u || ad->heap_flags != 0u)
            return -EINVAL;
        if (b->mode == 1u)
            ad->fd = (uint32_t)fd;
        else if (b->mode == 2u)
            ad->fd = UINT32_MAX;
        else if (b->mode == 3u)
            ad->fd = 0x80000000u;
        return 0;
    }
    return -ENOTTY;
}

typedef struct {
    xring_vdsp_dev_ops_t inner;
    int                  queue_fd;
    bool                 queue_closed;
    uint32_t             unmap_before_close;
    uint32_t             alloc_ioctl_seen;
    uint32_t             mdr_query_ioctl_seen;
    uint32_t             uapi_input_violations;
    bool                 force_pos_munmap;
    bool                 force_pos_close;
    bool                 force_pos_mmap;
    uint32_t             override_cycle_mode; /* 1: profile_info only, 2: com_param only */
    uint32_t             seen_0x31_count;
    uint32_t             seen_0x31_in_size;
    uint32_t             seen_0x31_buf0_flag;
    uint32_t             seen_0x41_count;
    uint32_t             seen_0x41_in_size;
    uint32_t             seen_0x41_buf_num;
    uint32_t             seen_0x41_buf0_flag;
    uint32_t             seen_0x41_buf1_flag;
    uint32_t             seen_0x41_buf2_flag;
    uint32_t             seen_0x41_buf0_size;
    uint32_t             seen_0x41_buf1_size;
    uint32_t             seen_0x41_buf2_size;
    uint32_t             seen_0x41_input_num;
    uint32_t             seen_0x41_output_num;
} submit_spy_ctx_t;

static bool mem_is_all_zero(const void *ptr, size_t len)
{
    const uint8_t *p = (const uint8_t *)ptr;
    size_t i;
    for (i = 0u; i < len; ++i) {
        if (p[i] != 0u)
            return false;
    }
    return true;
}

static int spy_open_chr(void *ctx, const char *path, xring_vdsp_dev_node_info_t *opt_info)
{
    submit_spy_ctx_t *s = (submit_spy_ctx_t *)ctx;
    int fd = s->inner.open_chr_fn(s->inner.user_ctx, path, opt_info);
    if (fd >= 0 && path && strstr(path, "xvp_queue") != NULL) {
        s->queue_fd = fd;
        s->queue_closed = false;
    }
    return fd;
}

static int spy_close(void *ctx, int fd)
{
    submit_spy_ctx_t *s = (submit_spy_ctx_t *)ctx;
    int rc = s->inner.close_fn(s->inner.user_ctx, fd);
    if (fd == s->queue_fd)
        s->queue_closed = true;
    if (s->force_pos_close && rc == 0)
        return 1;
    return rc;
}

static int spy_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    submit_spy_ctx_t *s = (submit_spy_ctx_t *)ctx;
    int rc;
    if (req == XRING_VDSP_DMA_HEAP_IOC_ALLOC && arg) {
        const struct xring_vdsp_dma_heap_alloc_data *ad =
            (const struct xring_vdsp_dma_heap_alloc_data *)arg;
        s->alloc_ioctl_seen++;
        if (ad->fd != 0u || ad->heap_flags != 0u || ad->len == 0u ||
            ad->fd_flags != (uint32_t)(O_RDWR | O_CLOEXEC) ||
            (ad->fd_flags & ~XRING_VDSP_DMA_HEAP_VALID_FD_FLAGS) != 0u)
            s->uapi_input_violations++;
    } else if (req == XRING_VDSP_DMA_BUF_IOC_SYNC && arg) {
        const struct xring_vdsp_dma_buf_sync *sy =
            (const struct xring_vdsp_dma_buf_sync *)arg;
        if ((sy->flags & ~XRING_VDSP_DMA_BUF_SYNC_VALID_MASK) != 0u ||
            (sy->flags & XRING_VDSP_DMA_BUF_SYNC_RW) == 0u)
            s->uapi_input_violations++;
    } else if ((req == XRING_VDSP_IOC_MAP || req == XRING_VDSP_IOC_UNMAP) && arg) {
        const struct xring_vdsp_xvp_memmap_info *mi =
            (const struct xring_vdsp_xvp_memmap_info *)arg;
        if (mi->pad[0] != 0u || mi->pad[1] != 0u || mi->pad[2] != 0u ||
            mi->flag != 0u || mi->prot != 0 || mi->da != 0u)
            s->uapi_input_violations++;
        if (req == XRING_VDSP_IOC_UNMAP && mi->fd >= 0 && mi->size > 0 && !s->queue_closed)
            s->unmap_before_close++;
    } else if (req == XRING_VDSP_IOC_CANCEL && arg) {
        const struct xring_vdsp_xvp_task_cancel *can =
            (const struct xring_vdsp_xvp_task_cancel *)arg;
        if (can->status != 0u)
            s->uapi_input_violations++;
    } else if (req == XRING_VDSP_IOC_ENQUEUE && arg) {
        const struct xring_vdsp_xvp_task_info *ti =
            (const struct xring_vdsp_xvp_task_info *)arg;
        uint32_t ci;
        if (ti->msg_id != 0u || ti->total_cycle != 0u ||
            ti->cmds.cmd_num == 0u || ti->cmds.cmd_num > XRING_VDSP_XVP_CMD_MAX_NUM ||
            !mem_is_all_zero(ti->cmds.cmd_time, sizeof(ti->cmds.cmd_time))) {
            s->uapi_input_violations++;
        } else {
            for (ci = 0u; ci < ti->cmds.cmd_num; ++ci) {
                const struct xring_vdsp_xvp_cmd *c = &ti->cmds.dsp_cmds[ci];
                if (c->profile_level != 0u || c->profile_info.total_cycle != 0u ||
                    c->status != 0u || c->com_param.cycle != 0u ||
                    !mem_is_all_zero(c->out_data, sizeof(c->out_data)) ||
                    (c->in_data_size < XRING_VDSP_XVP_INLINE_INDATA_SZ &&
                     !mem_is_all_zero(c->in_data + c->in_data_size,
                                      XRING_VDSP_XVP_INLINE_INDATA_SZ - c->in_data_size)) ||
                    (c->buffer_num < XRING_VDSP_XVP_INLINE_BUF_MAX &&
                     !mem_is_all_zero(&c->buffer[c->buffer_num],
                                      (XRING_VDSP_XVP_INLINE_BUF_MAX - c->buffer_num) *
                                          sizeof(c->buffer[0])))) {
                    s->uapi_input_violations++;
                }
            }
            if (ti->cmds.cmd_num < XRING_VDSP_XVP_CMD_MAX_NUM &&
                !mem_is_all_zero(&ti->cmds.dsp_cmds[ti->cmds.cmd_num],
                                 (XRING_VDSP_XVP_CMD_MAX_NUM - ti->cmds.cmd_num) *
                                     sizeof(ti->cmds.dsp_cmds[0]))) {
                s->uapi_input_violations++;
            }
            if (ti->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER && ti->cmds.cmd_num >= 1u) {
                s->seen_0x31_count++;
                s->seen_0x31_in_size = ti->cmds.dsp_cmds[0].in_data_size;
                s->seen_0x31_buf0_flag = (ti->cmds.dsp_cmds[0].buffer_num >= 1u)
                    ? ti->cmds.dsp_cmds[0].buffer[0].flag : UINT32_MAX;
            } else if (ti->cmds.cmd_type == XRING_VDSP_CMD_TYPE_RUN_OPS && ti->cmds.cmd_num >= 1u) {
                const struct xring_vdsp_xvp_cmd *c0 = &ti->cmds.dsp_cmds[0];
                s->seen_0x41_count++;
                s->seen_0x41_in_size = c0->in_data_size;
                s->seen_0x41_buf_num = c0->buffer_num;
                s->seen_0x41_buf0_flag = (c0->buffer_num >= 1u) ? c0->buffer[0].flag : UINT32_MAX;
                s->seen_0x41_buf1_flag = (c0->buffer_num >= 2u) ? c0->buffer[1].flag : UINT32_MAX;
                s->seen_0x41_buf2_flag = (c0->buffer_num >= 3u) ? c0->buffer[2].flag : UINT32_MAX;
                s->seen_0x41_buf0_size = (c0->buffer_num >= 1u) ? c0->buffer[0].size : 0u;
                s->seen_0x41_buf1_size = (c0->buffer_num >= 2u) ? c0->buffer[1].size : 0u;
                s->seen_0x41_buf2_size = (c0->buffer_num >= 3u) ? c0->buffer[2].size : 0u;
                s->seen_0x41_input_num = c0->com_param.input_num;
                s->seen_0x41_output_num = c0->com_param.output_num;
            }
        }
    } else if (req == XRING_VDSP_IOC_WAIT && arg) {
        const struct xring_vdsp_xvp_task_info *ti =
            (const struct xring_vdsp_xvp_task_info *)arg;
        if (ti->total_cycle != 0u || !mem_is_all_zero(&ti->cmds, sizeof(ti->cmds)))
            s->uapi_input_violations++;
    } else if (req == XRING_VDSP_MDR_IOC_QUERY_STATUS && arg) {
        const uint64_t *st_in = (const uint64_t *)arg;
        s->mdr_query_ioctl_seen++;
        if (*st_in != 0u)
            s->uapi_input_violations++;
    }
    rc = s->inner.ioctl_fn(s->inner.user_ctx, fd, req, arg);
    if (rc == 0 && req == XRING_VDSP_IOC_WAIT && arg && s->override_cycle_mode != 0u) {
        struct xring_vdsp_xvp_task_info *ti = (struct xring_vdsp_xvp_task_info *)arg;
        ti->total_cycle = 0u;
        if (s->override_cycle_mode == 1u) {
            ti->cmds.dsp_cmds[0].profile_info.total_cycle = 4321u;
            ti->cmds.dsp_cmds[0].com_param.cycle = 9999u;
        } else if (s->override_cycle_mode == 2u) {
            ti->cmds.dsp_cmds[0].profile_info.total_cycle = 0u;
            ti->cmds.dsp_cmds[0].com_param.cycle = 7777u;
        }
    }
    return rc;
}

static int spy_mmap(void *ctx, int fd, size_t len, void **out_addr)
{
    submit_spy_ctx_t *s = (submit_spy_ctx_t *)ctx;
    int rc = s->inner.mmap_fn(s->inner.user_ctx, fd, len, out_addr);
    if (s->force_pos_mmap && rc == 0) {
        (void)s->inner.munmap_fn(s->inner.user_ctx, *out_addr, len);
        *out_addr = NULL;
        return 1;
    }
    return rc;
}

static int spy_munmap(void *ctx, void *addr, size_t len)
{
    submit_spy_ctx_t *s = (submit_spy_ctx_t *)ctx;
    if (s->force_pos_munmap)
        return 1;
    return s->inner.munmap_fn(s->inner.user_ctx, addr, len);
}

static void init_spy_ops(submit_spy_ctx_t *spy, const xring_vdsp_dev_ops_t *inner,
                         xring_vdsp_dev_ops_t *out_ops)
{
    memset(spy, 0, sizeof(*spy));
    spy->inner = *inner;
    spy->queue_fd = -1;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->user_ctx = spy;
    out_ops->open_chr_fn = spy_open_chr;
    out_ops->close_fn = spy_close;
    out_ops->ioctl_fn = spy_ioctl;
    out_ops->mmap_fn = spy_mmap;
    out_ops->munmap_fn = spy_munmap;
}

static bool mock_is_zero_leak(const xring_vdsp_mock_xvp_dev_t *m)
{
    return (m->open_queue_fds == 0 &&
            m->open_mdr_fds == 0 &&
            m->open_heap_fds == 0 &&
            m->open_dmabuf_fds == 0 &&
            m->mapped_dmabufs == 0 &&
            m->cpu_mapped_dmabufs == 0 &&
            m->active_tasks == 0 &&
            m->loaded_pil_slots == 0 &&
            m->deferred_reclaim_pending == 0 &&
            m->queue_fd_mask == 0u &&
            m->mdr_fd_mask == 0u &&
            m->heap_fd_mask == 0u &&
            m->dmabuf_fd_mask == 0u &&
            m->sync_before_map_violations == 0u &&
            m->close_while_mapped_violations == 0u &&
            m->close_while_cpu_mapped_violations == 0u &&
            m->unmap_while_pil_loaded_violations == 0u);
}

static void test_xvp_queue_dmabuf_and_submit(const char *tmp_dir)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops, bad_ops;
    xring_vdsp_submit_req_t req;
    xring_vdsp_submit_report_t rep;
    uint8_t nsid[XRING_VDSP_XRP_NSID_SIZE];
    char nsid_buf[40];
    uint8_t in_small[64];
    uint8_t out_small[128];
    uint8_t *in_big = NULL;
    uint8_t *out_big = NULL;
    size_t i;

    /* 1. Verify Linux DMA-Heap / DMA-BUF LP64 UAPI structs and ioctl numbers. */
    CHECK(sizeof(struct xring_vdsp_dma_heap_alloc_data) == 24u, "dma_heap_alloc_data == 24B");
    CHECK(sizeof(struct xring_vdsp_dma_buf_sync) == 8u, "dma_buf_sync == 8B");
    CHECK(XRING_VDSP_DMA_HEAP_IOC_ALLOC == 0xC0184800u, "DMA_HEAP_IOC_ALLOC == 0xC0184800");
    CHECK(XRING_VDSP_DMA_BUF_IOC_SYNC == 0x40086200u, "DMA_BUF_IOC_SYNC == 0x40086200");

    /* 2. NSID hex parser (32 hex, 0x-prefixed, UUID hyphenated, and negative cases). */
    memset(nsid_buf, '0', 32u);
    nsid_buf[32] = '\0';
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == 0 && nsid[0] == 0u && nsid[15] == 0u,
          "nsid parses 32 zero hex digits");
    snprintf(nsid_buf, sizeof(nsid_buf), "0x%08x%08x%08x%08x",
             0x01020304u, 0x05060708u, 0x090a0b0cu, 0x0d0e0f10u);
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == 0 &&
          nsid[0] == 0x01u && nsid[7] == 0x08u && nsid[15] == 0x10u,
          "nsid parses 0x-prefixed 32 hex digits");
    snprintf(nsid_buf, sizeof(nsid_buf), "%08x-%04x-%04x-%04x-%04x%08x",
             0x80000001u, 0x1234u, 0x5678u, 0x9abcu, 0xdef0u, 0x11223344u);
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == 0 &&
          nsid[0] == 0x80u && nsid[3] == 0x01u && nsid[15] == 0x44u,
          "nsid parses UUID hyphenated format");
    CHECK(xring_vdsp_parse_nsid_hex(NULL, nsid) == -EINVAL, "nsid NULL rejected");
    CHECK(xring_vdsp_parse_nsid_hex("", nsid) == -EINVAL, "nsid empty rejected");
    CHECK(xring_vdsp_parse_nsid_hex("01020304", nsid) == -EINVAL, "nsid short rejected");
    memset(nsid_buf, 'g', 32u);
    nsid_buf[32] = '\0';
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == -EINVAL, "nsid non-hex rejected");
    memset(nsid_buf, 'a', 34u);
    nsid_buf[34] = '\0';
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == -EINVAL, "nsid overlong rejected");
    snprintf(nsid_buf, sizeof(nsid_buf), "0x%08x-%04x-%04x-%04x-%04x%08x",
             0x80000001u, 0x1234u, 0x5678u, 0x9abcu, 0xdef0u, 0x11223344u);
    CHECK(xring_vdsp_parse_nsid_hex(nsid_buf, nsid) == -EINVAL, "nsid 0x+UUID hyphens rejected");

    /* 3. Low-level DMA-BUF ordering, mem_type protection, bad-IOVA rollback, same-thread unmap,
     *    and direct mock kernel bounds enforcement. */
    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "submit mock init");
    xring_vdsp_mock_dev_ops(&mock, &mops);

    {
        int xvp_fd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        int db_fd = -1;
        uint32_t aligned = 0u;
        xring_vdsp_dmabuf_map_t dm;
        struct xring_vdsp_dma_buf_sync sy;
        struct xring_vdsp_xvp_task_info *raw_task;
        pthread_t th;
        cross_thread_unmap_ctx_t cctx;

        CHECK(xvp_fd >= 0, "open mock xvp_queue");
        {
            xring_vdsp_dev_node_info_t hinfo;
            struct xring_vdsp_dma_heap_alloc_data ad_chk;
            int hfd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_DMA_HEAP_SYSTEM_PATH, &hinfo);
            CHECK(hfd >= 0 && hinfo.exists && hinfo.is_chr && hinfo.mode == 0444u,
                  "mock /dev/dma_heap/system reflects OS4 0444 read-only chrdev mode");
            if (hfd >= 0) {
                /* Lock upstream Linux drivers/dma-buf/dma-heap.c dma_heap_ioctl_allocate() UAPI checks. */
                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = UINT32_MAX;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects ad.fd==UINT32_MAX with -EINVAL");

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 1u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects non-zero ad.fd==1 with -EINVAL");

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 1u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects non-zero heap_flags with -EINVAL");

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC | O_NONBLOCK);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects invalid fd_flags (O_NONBLOCK) with -EINVAL");

                /* Lock Linux UAPI vs OHOS musl O_ACCMODE (which includes O_SEARCH/O_PATH = 010000000). */
                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC | 010000000u);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects O_PATH bit in fd_flags with -EINVAL");

                /* O_RDONLY DMA-BUF allocates cleanly per Linux UAPI but MUST fail RW mmap with -EACCES. */
                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDONLY | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == 0 &&
                      (int32_t)ad_chk.fd > 0 && mock.open_dmabuf_fds == 1,
                      "mock DMA_HEAP_IOCTL_ALLOC accepts O_RDONLY|O_CLOEXEC");
                if ((int32_t)ad_chk.fd > 0) {
                    void *ro_ptr = NULL;
                    CHECK(mops.mmap_fn(mops.user_ctx, (int)(int32_t)ad_chk.fd, 4096u, &ro_ptr) == -EACCES &&
                          ro_ptr == NULL,
                          "mock RW mmap on O_RDONLY DMA-BUF fails closed with -EACCES");
                    CHECK(mops.close_fn(mops.user_ctx, (int)(int32_t)ad_chk.fd) == 0 &&
                          mock.open_dmabuf_fds == 0,
                          "close O_RDONLY DMA-BUF test fd");
                }

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 0u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects zero len with -EINVAL");

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 123u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == -EINVAL &&
                      mock.open_dmabuf_fds == 0,
                      "mock DMA_HEAP_IOCTL_ALLOC rejects unaligned len with -EINVAL");

                memset(&ad_chk, 0, sizeof(ad_chk));
                ad_chk.len = 4096u;
                ad_chk.fd = 0u;
                ad_chk.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
                ad_chk.heap_flags = 0u;
                CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad_chk) == 0 &&
                      (int32_t)ad_chk.fd > 0 && mock.open_dmabuf_fds == 1,
                      "mock DMA_HEAP_IOCTL_ALLOC accepts strictly zero-initialized ad.fd==0 && heap_flags==0");
                if ((int32_t)ad_chk.fd > 0)
                    CHECK(mops.close_fn(mops.user_ctx, (int)(int32_t)ad_chk.fd) == 0 &&
                          mock.open_dmabuf_fds == 0,
                          "close direct DMA_HEAP_IOCTL_ALLOC test fd");
                (void)mops.close_fn(mops.user_ctx, hfd);
            }
        }
        CHECK(xring_vdsp_dmabuf_alloc(NULL, 0u, &mops, &db_fd, &aligned, NULL) == -EINVAL,
              "alloc rejects 0 bytes");
        CHECK(xring_vdsp_dmabuf_alloc(NULL, XRING_VDSP_HARD_POOL_MAX + 1u, &mops, &db_fd, &aligned, NULL) == -ERANGE,
              "alloc rejects >64 MiB");
        CHECK(xring_vdsp_dmabuf_alloc(NULL, 123u, &mops, &db_fd, &aligned, NULL) == 0 &&
              db_fd >= 0 && aligned >= 4096u && (aligned & 4095u) == 0u,
              "alloc rounds 123B to page-aligned size");

        /* Pre-map DMA_BUF_IOCTL_SYNC MUST fail closed in both client wrapper and mock backend! */
        memset(&dm, 0, sizeof(dm));
        dm.dmabuf_fd = db_fd;
        dm.size = aligned;
        dm.vdsp_mapped = false;
        CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE, &mops) == -EPERM,
              "sync_dmabuf refuses sync before VDSP_IOCTL_MAP");
        memset(&sy, 0, sizeof(sy));
        sy.flags = XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE;
        CHECK(mops.ioctl_fn(mops.user_ctx, db_fd, XRING_VDSP_DMA_BUF_IOC_SYNC, &sy) == -EPERM &&
              mock.sync_before_map_violations == 1u,
              "mock ioctl catches pre-map DMA_BUF_IOCTL_SYNC violation");
        mock.sync_before_map_violations = 0u;

        /* Protect kernel SYSRAM(0) and SYSROM(1) buffer pointers + unaligned size. */
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_SYSRAM, &mops, &dm) == -EPERM,
              "map refuses SYSRAM type 0");
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_SYSROM, &mops, &dm) == -EPERM,
              "map refuses SYSROM type 1");
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, 99, &mops, &dm) == -EINVAL,
              "map refuses unknown mem_type");
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, 123u, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == -EINVAL,
              "map refuses non-page-aligned size");

        /* Adversarial bad IOVA returned by kernel must roll back with VDSP_IOCTL_UNMAP! */
        mock.inject_bad_iova = XRING_VDSP_MMIO_HPC_START;
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == -EACCES &&
              !dm.vdsp_mapped && mock.mapped_dmabufs == 0,
              "map rolls back forbidden MMIO IOVA with zero kernel leak");
        mock.inject_bad_iova = XRING_VDSP_SRAM_ADDR;
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == -EACCES &&
              mock.mapped_dmabufs == 0,
              "map rolls back stock SRAM IOVA with zero kernel leak");
        mock.inject_bad_iova = 0x80504001u;
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == -EACCES &&
              !dm.vdsp_mapped && mock.mapped_dmabufs == 0,
              "map rolls back misaligned IOVA with zero kernel leak");
        mock.inject_bad_iova = 0u;

        /* Valid MAP -> SYNC -> bad sync flags -> ENQUEUE bounds checks -> cross-thread unmap rejection. */
        CHECK(xring_vdsp_map_dmabuf(xvp_fd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == 0 &&
              dm.vdsp_mapped && dm.iova >= 0x80504000u && mock.mapped_dmabufs == 1,
              "valid VDSP_IOCTL_MAP succeeds");
        CHECK(xring_vdsp_sync_dmabuf(&dm, 0u, &mops) == -EINVAL, "sync rejects zero flags");
        CHECK(xring_vdsp_sync_dmabuf(&dm, 0xFFu, &mops) == -EINVAL, "sync rejects unknown flags");
        CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE, &mops) == -EINVAL,
              "sync rejects END without START");
        CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE, &mops) == 0,
              "sync START|WRITE after MAP succeeds");
        CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE, &mops) == -EINVAL,
              "sync rejects duplicate START|WRITE");

        /* Direct ENQUEUE kernel-bounds & unclosed-sync enforcement in mock. */
        raw_task = (struct xring_vdsp_xvp_task_info *)calloc(1u, sizeof(*raw_task));
        CHECK(raw_task != NULL, "alloc raw_task");
        if (raw_task) {
            raw_task->priority = 0u;
            raw_task->cmds.cmd_num = 1u;
            raw_task->cmds.dsp_cmds[0].buffer_num = 1u;
            raw_task->cmds.dsp_cmds[0].buffer[0].flag = XRING_VDSP_XVP_FLAG_READ;
            raw_task->cmds.dsp_cmds[0].buffer[0].size = 64u;
            raw_task->cmds.dsp_cmds[0].buffer[0].addr = dm.iova;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EPROTO,
                  "mock ENQUEUE rejects READ buffer with unclosed SYNC_START|WRITE");
            raw_task->cmds.dsp_cmds[0].buffer[0].flag = XRING_VDSP_XVP_FLAG_WRITE;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EPROTO,
                  "mock ENQUEUE rejects WRITE buffer with unclosed SYNC_START|WRITE");
            raw_task->cmds.dsp_cmds[0].buffer[0].flag = XRING_VDSP_XVP_FLAG_READ;
            CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE, &mops) == 0,
                  "sync END|WRITE closes write session");

            CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_READ, &mops) == 0,
                  "sync START|READ opens read session");
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EPROTO,
                  "mock ENQUEUE rejects buffer with unclosed SYNC_START|READ");
            CHECK(xring_vdsp_sync_dmabuf(&dm, XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_READ, &mops) == 0,
                  "sync END|READ closes read session");

            /* Overlapping writable buffers inside one command must be rejected -EINVAL. */
            raw_task->cmds.dsp_cmds[0].buffer_num = 2u;
            raw_task->cmds.dsp_cmds[0].buffer[0].flag = XRING_VDSP_XVP_FLAG_READ;
            raw_task->cmds.dsp_cmds[0].buffer[0].size = 64u;
            raw_task->cmds.dsp_cmds[0].buffer[0].addr = dm.iova;
            raw_task->cmds.dsp_cmds[0].buffer[1].flag = XRING_VDSP_XVP_FLAG_WRITE;
            raw_task->cmds.dsp_cmds[0].buffer[1].size = 64u;
            raw_task->cmds.dsp_cmds[0].buffer[1].addr = dm.iova + 32u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects overlapping writable IOVA buffers");
            raw_task->cmds.dsp_cmds[0].buffer_num = 1u;

            raw_task->priority = 4u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects priority > 3");
            raw_task->priority = 0u;
            raw_task->cmds.cmd_num = 0u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects cmd_num == 0");
            raw_task->cmds.cmd_num = XRING_VDSP_XVP_CMD_MAX_NUM + 1u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects cmd_num > 8");
            raw_task->cmds.cmd_num = 1u;
            raw_task->cmds.dsp_cmds[0].buffer_num = XRING_VDSP_XVP_INLINE_BUF_MAX + 1u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects buffer_num > 8");
            raw_task->cmds.dsp_cmds[0].buffer_num = 1u;
            raw_task->cmds.dsp_cmds[0].in_data_size = XRING_VDSP_XVP_INLINE_INDATA_SZ + 1u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects in_data_size > 256");
            raw_task->cmds.dsp_cmds[0].in_data_size = 0u;
            raw_task->cmds.dsp_cmds[0].out_data_size = XRING_VDSP_XVP_INLINE_OUTDATA_SZ + 1u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EINVAL,
                  "mock ENQUEUE rejects out_data_size > 16");
            raw_task->cmds.dsp_cmds[0].out_data_size = 0u;
            raw_task->cmds.dsp_cmds[0].buffer[0].addr = 0x20000000u;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EFAULT,
                  "mock ENQUEUE rejects unmapped IOVA");

            /* readonly_probe_only mode still rejects MAP/ENQUEUE/WAIT with -EPERM. */
            mock.readonly_probe_only = true;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_ENQUEUE, raw_task) == -EPERM &&
                  mock.forbidden_mutating_calls == 1u,
                  "readonly_probe_only blocks ENQUEUE");
            mock.readonly_probe_only = false;
            mock.forbidden_mutating_calls = 0u;
            free(raw_task);
        }

        /* Cross-thread unmap MUST fail closed (-EPERM) per kernel mem_pid == current->pid. */
        cctx.xvp_fd = xvp_fd;
        cctx.map = &dm;
        cctx.ops = &mops;
        cctx.rc = 0;
        CHECK(pthread_create(&th, NULL, cross_thread_unmap_worker, &cctx) == 0, "spawn cross-thread unmap");
        pthread_join(th, NULL);
        CHECK(cctx.rc == -EPERM && dm.vdsp_mapped && mock.mapped_dmabufs == 1,
              "cross-thread unmap refused -EPERM without corrupting map");

        /* Non-probe UNMAP error injection must NOT bump unmap_probe_calls. */
        {
            uint64_t probes_before = mock.unmap_probe_calls;
            struct xring_vdsp_xvp_memmap_info mi;
            memset(&mi, 0, sizeof(mi));
            mi.fd = db_fd;
            mi.size = aligned;
            mi.type = XRING_VDSP_MEM_TYPE_GENERIC;
            mock.inject_unmap_err = -EIO;
            CHECK(mops.ioctl_fn(mops.user_ctx, xvp_fd, XRING_VDSP_IOC_UNMAP, &mi) == -EIO &&
                  mock.unmap_probe_calls == probes_before,
                  "inject_unmap_err on real buffer does not inflate unmap_probe_calls");
            mock.inject_unmap_err = 0;
        }

        /* Same-thread unmap + close cleanly releases all resources. */
        dm.owns_dmabuf_fd = true;
        CHECK(xring_vdsp_unmap_dmabuf(xvp_fd, &dm, &mops) == 0 &&
              !dm.vdsp_mapped && dm.dmabuf_fd == -1 && mock.mapped_dmabufs == 0 &&
              mock.open_dmabuf_fds == 0,
              "same-thread unmap + owned fd close cleans up");
        CHECK(mops.close_fn(mops.user_ctx, xvp_fd) == 0 && mock_is_zero_leak(&mock),
              "close xvp_fd leaves zero leak");

        /* Out-of-order close(dmabuf_fd) while cpu_mapped or vdsp_mapped: zero memory leak & accurate accounting. */
        {
            int fd_a = -1, fd_b = -1, qfd2;
            uint32_t sz_a = 0u, sz_b = 0u;
            void *p_a = NULL;
            xring_vdsp_dmabuf_map_t dm2;

            CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &fd_a, &sz_a, NULL) == 0,
                  "alloc fd_a for close-while-cpu-mapped test");
            CHECK(mops.mmap_fn(mops.user_ctx, fd_a, sz_a, &p_a) == 0 && p_a != NULL,
                  "mmap fd_a");
            CHECK(mops.close_fn(mops.user_ctx, fd_a) == 0 &&
                  mock.close_while_cpu_mapped_violations == 1u &&
                  mock.cpu_mapped_dmabufs == 1,
                  "close(dmabuf_fd) while cpu_mapped records violation and keeps backing alive");
            CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &fd_b, &sz_b, NULL) == 0 &&
                  fd_b != fd_a,
                  "next alloc skips busy cpu_mapped slot without clobbering backing");
            CHECK(mops.munmap_fn(mops.user_ctx, p_a, sz_a) == 0 &&
                  mock.cpu_mapped_dmabufs == 0,
                  "deferred munmap succeeds and reclaims backing cleanly");
            CHECK(mops.close_fn(mops.user_ctx, fd_b) == 0, "close fd_b");
            mock.close_while_cpu_mapped_violations = 0u;
            CHECK(mock_is_zero_leak(&mock), "zero leak after deferred munmap");

            qfd2 = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
            CHECK(qfd2 >= 0, "open qfd2 for close-while-vdsp-mapped test");
            CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &fd_a, &sz_a, NULL) == 0 &&
                  xring_vdsp_map_dmabuf(qfd2, fd_a, sz_a, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm2) == 0,
                  "map fd_a on qfd2");
            CHECK(mops.close_fn(mops.user_ctx, fd_a) == 0 &&
                  mock.close_while_mapped_violations == 1u &&
                  mock.mapped_dmabufs == 1,
                  "close(dmabuf_fd) while vdsp_mapped preserves mapped_dmabufs == 1 until queue_release");
            CHECK(mops.close_fn(mops.user_ctx, qfd2) == 0 &&
                  mock.mapped_dmabufs == 0 && mock.kernel_release_unmaps >= 1u,
                  "close(qfd2) triggers kernel queue_release unmap_all");
            mock.close_while_mapped_violations = 0u;
            CHECK(mock_is_zero_leak(&mock), "zero leak after queue_release reclaim");
        }
    }

    /* 4. Full xring_vdsp_submit_and_wait() positive paths. */
    for (i = 0u; i < sizeof(in_small); ++i)
        in_small[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    memset(out_small, 0xCC, sizeof(out_small));
    memset(&req, 0, sizeof(req));
    req.ops = &mops;
    memcpy(req.nsid, nsid, XRING_VDSP_XRP_NSID_SIZE);
    req.priority = 2u;
    req.timeout_ms = 500u;
    req.in_data = in_small;
    req.in_len = sizeof(in_small);
    req.out_data = out_small;
    req.out_cap = sizeof(in_small);

    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0, "submit_and_wait 64B loopback succeeds");
    CHECK(rep.submitted_ok && rep.used_mock && rep.error_code == 0 &&
          rep.msg_id > 0u && rep.priority == 2u && rep.op_id == XRING_VDSP_OP_OPEN_DIAG_LOOPBACK &&
          rep.enqueued && rep.wait_completed && !rep.timed_out && !rep.cancel_attempted &&
          rep.map_count == 2u && rep.unmap_count == 2u && rep.sync_count == 6u &&
          rep.in_iova != 0u && rep.out_iova != 0u && rep.in_iova != rep.out_iova &&
          rep.in_bytes == 64u && rep.out_bytes == 64u && rep.in_crc32 == rep.out_crc32 &&
          rep.inline_out_size == 16u && rep.total_cycle == 1088u &&
          memcmp(in_small, out_small, sizeof(in_small)) == 0 &&
          mock_is_zero_leak(&mock),
          "submit_and_wait 64B loopback report & zero-leak invariants");

    /* Multi-page payload (5000B -> 8192B aligned) + XOR mask + asymmetric output capacity. */
    in_big = (uint8_t *)malloc(5000u);
    out_big = (uint8_t *)calloc(1u, 5200u);
    CHECK(in_big != NULL && out_big != NULL, "alloc multi-page payload");
    if (in_big && out_big) {
        bool match_xor = true;
        for (i = 0u; i < 5000u; ++i)
            in_big[i] = (uint8_t)((i * 19u + 3u) & 0xFFu);
        mock.loopback_xor_mask = 0x5Au;
        req.priority = 3u;
        req.in_data = in_big;
        req.in_len = 5000u;
        req.out_data = out_big;
        req.out_cap = 5200u;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
              rep.in_aligned_size >= 8192u && rep.out_aligned_size >= 8192u &&
              rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
              "multi-page asymmetric submit succeeds");
        for (i = 0u; i < 5000u; ++i) {
            if (out_big[i] != (uint8_t)(in_big[i] ^ 0x5Au))
                match_xor = false;
        }
        for (i = 5000u; i < 5200u; ++i) {
            if (out_big[i] != 0u)
                match_xor = false;
        }
        CHECK(match_xor, "multi-page output matches XOR payload with zeroed tail");
        mock.loopback_xor_mask = 0u;
    }
    free(out_big);
    free(in_big);

    /* Exact page-boundary payloads (1B, 4096B, 4097B) and all 4 real-silicon priority queues 0..3. */
    {
        static const size_t k_lens[3] = {1u, 4096u, 4097u};
        uint8_t *b_in = (uint8_t *)malloc(4097u);
        uint8_t *b_out = (uint8_t *)calloc(1u, 4097u);
        CHECK(b_in != NULL && b_out != NULL, "alloc page-boundary buffers");
        if (b_in && b_out) {
            uint32_t idx;
            for (i = 0u; i < 4097u; ++i)
                b_in[i] = (uint8_t)((i * 23u + 5u) & 0xFFu);
            for (idx = 0u; idx < 3u; ++idx) {
                size_t len = k_lens[idx];
                memset(b_out, 0, 4097u);
                memset(&req, 0, sizeof(req));
                req.ops = &mops;
                req.priority = idx;
                req.timeout_ms = 250u;
                req.in_data = b_in;
                req.in_len = len;
                req.out_data = b_out;
                req.out_cap = len;
                CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
                      rep.in_bytes == len && rep.out_bytes == len &&
                      rep.in_aligned_size >= len && (rep.in_aligned_size & 4095u) == 0u &&
                      memcmp(b_in, b_out, len) == 0 && mock_is_zero_leak(&mock),
                      "page-boundary submit succeeds cleanly");
            }
            /* Real-silicon 4-queue ceiling: num_queues=2 rejects priority=3 at ENQUEUE without leaking. */
            mock.num_queues = 2u;
            req.priority = 3u;
            req.in_len = 32u;
            req.out_cap = 32u;
            CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EINVAL &&
                  strcmp(rep.stage, "enqueue") == 0 &&
                  rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
                  "reduced num_queues=2 rejects priority=3 at ENQUEUE with zero leak");
            mock.num_queues = XRING_VDSP_XVP_DEFAULT_QUEUES;
        }
        free(b_out);
        free(b_in);
    }

    /* Inline-only (0 DMA-BUF), input-only (1 DMA-BUF), output-only (1 DMA-BUF). */
    memset(&req, 0, sizeof(req));
    req.ops = &mops;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
          rep.map_count == 0u && rep.unmap_count == 0u && rep.sync_count == 0u &&
          rep.inline_out_size == 16u && mock_is_zero_leak(&mock),
          "0-buffer inline-only submit succeeds");
    req.in_data = in_small;
    req.in_len = 32u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
          rep.map_count == 1u && rep.unmap_count == 1u && rep.sync_count == 2u &&
          mock_is_zero_leak(&mock),
          "1-buffer input-only submit succeeds");
    req.in_data = NULL;
    req.in_len = 0u;
    req.out_data = out_small;
    req.out_cap = 32u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
          rep.map_count == 1u && rep.unmap_count == 1u && rep.sync_count == 4u &&
          mock_is_zero_leak(&mock),
          "1-buffer output-only submit succeeds");

    /* 5. Client validation & bounds enforcement (never opens device). */
    CHECK(xring_vdsp_submit_and_wait(NULL, &rep) == -EINVAL, "submit NULL req");
    CHECK(xring_vdsp_submit_and_wait(&req, NULL) == -EINVAL, "submit NULL report");
    memset(&req, 0, sizeof(req));
    req.ops = &mops;
    req.in_data = in_small;
    req.in_len = 32u;
    req.out_data = out_small;
    req.out_cap = 32u;
    req.priority = 4u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ERANGE && !rep.submitted_ok,
          "submit rejects priority > 3");
    req.priority = 0u;
    req.timeout_ms = XRING_VDSP_XVP_MAX_WAIT_TIME_MS + 1u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ERANGE, "submit rejects timeout > 100s");
    req.timeout_ms = 500u;
    req.op_id = 0x1234u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPERM, "submit rejects stock op_id < 0x80000000");
    req.op_id = XRING_VDSP_OPEN_OP_ID_INVALID;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPERM, "submit rejects 0xFFFFFFFF op_id");
    req.op_id = 0u;
    req.in_data = NULL;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EINVAL, "submit rejects NULL in_data with in_len > 0");
    req.in_data = in_small;
    req.out_data = NULL;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EINVAL, "submit rejects NULL out_data with out_cap > 0");
    req.out_data = out_small;
    memset(&bad_ops, 0, sizeof(bad_ops));
    bad_ops.open_chr_fn = mops.open_chr_fn;
    bad_ops.close_fn = mops.close_fn;
    bad_ops.ioctl_fn = mops.ioctl_fn;
    req.ops = &bad_ops;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EINVAL, "submit rejects ops without mmap/munmap");
    req.ops = &mops;

    /* 6. Wait EINTR retry + timeout -> automatic XRP_IOCTL_CANCEL + symmetric UNMAP. */
    mock.inject_wait_eintr_count = 3u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
          rep.submitted_ok && rep.eintr_retries == 3u && !rep.cancel_attempted &&
          mock_is_zero_leak(&mock),
          "submit absorbs 3 transient WAIT -EINTR");

    mock.inject_wait_eintr_count = XRING_VDSP_DEV_MAX_EINTR_RETRIES + 5u;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EINTR &&
          !rep.submitted_ok && rep.enqueued && rep.cancel_attempted && rep.cancel_rc == 0 &&
          rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
          "submit cancels task & unmaps on excessive WAIT -EINTR");
    mock.inject_wait_eintr_count = 0u;

    mock.inject_timeout = true;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ETIMEDOUT &&
          !rep.submitted_ok && rep.enqueued && rep.timed_out &&
          rep.cancel_attempted && rep.cancel_rc == 0 && rep.cancel_status == 0u &&
          rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
          "submit timeout triggers automatic CANCEL + symmetric UNMAP (fd_delta=0, mapped_delta=0)");

    /* 6b. Timeout + -EBUSY CANCEL where bounded grace WAIT drains the in-flight task cleanly. */
    mock.inject_cancel_busy = true;
    mock.inject_cancel_busy_drain_ok = true;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ETIMEDOUT &&
          rep.timed_out && rep.cancel_attempted && rep.cancel_rc == -EBUSY &&
          rep.cancel_status == 1u && rep.drain_completed && !rep.cancel_busy &&
          !rep.unmap_deferred_to_release && rep.map_count == 2u && rep.unmap_count == 2u &&
          mock_is_zero_leak(&mock),
          "submit timeout with -EBUSY CANCEL + grace WAIT drain unmaps explicitly with zero leak");
    mock.inject_cancel_busy_drain_ok = false;

    /* 6c. Timeout + genuinely stuck -EBUSY CANCEL -> SMMU-safe close(xvp_fd) BEFORE unmap (zero leak). */
    {
        submit_spy_ctx_t spy;
        xring_vdsp_dev_ops_t sops;
        uint64_t rel_unmaps_before = mock.kernel_release_unmaps;
        uint64_t rel_tasks_before = mock.kernel_release_cleared_tasks;

        init_spy_ops(&spy, &mops, &sops);
        req.ops = &sops;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ETIMEDOUT &&
              rep.timed_out && rep.cancel_attempted && rep.cancel_rc == -EBUSY &&
              rep.cancel_status == 1u && rep.cancel_busy && !rep.drain_completed &&
              rep.unmap_deferred_to_release && rep.map_count == 2u && rep.unmap_count == 0u &&
              spy.unmap_before_close == 0u &&
              spy.alloc_ioctl_seen == 2u && spy.uapi_input_violations == 0u &&
              mock.kernel_release_unmaps == rel_unmaps_before + 2u &&
              mock.kernel_release_cleared_tasks == rel_tasks_before + 1u &&
              mock_is_zero_leak(&mock),
              "submit timeout with stuck -EBUSY CANCEL defers unmap to close(xvp_fd) for SMMU safety");
        req.ops = &mops;
    }
    mock.inject_cancel_busy = false;
    mock.inject_timeout = false;

    /* 6d. Non-timeout WAIT failures (-EFAULT, -EAGAIN) still CANCEL active task with zero leak. */
    mock.inject_wait_err = -EFAULT;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EFAULT &&
          rep.enqueued && !rep.timed_out && rep.cancel_attempted && rep.cancel_rc == 0 &&
          rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
          "fault: WAIT -EFAULT cancels active task and unmaps with zero leak");
    mock.inject_wait_err = -EAGAIN;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EAGAIN &&
          rep.enqueued && !rep.timed_out && rep.cancel_attempted && rep.cancel_rc == 0 &&
          rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
          "fault: WAIT -EAGAIN cancels active task and unmaps with zero leak");
    mock.inject_wait_err = 0;

    /* 6e. OS4 save_task_result() total_cycle == 0 fallback (profile_info -> com_param) & bogus positive ops. */
    {
        submit_spy_ctx_t spy;
        xring_vdsp_dev_ops_t sops;

        init_spy_ops(&spy, &mops, &sops);
        spy.override_cycle_mode = 1u;
        req.ops = &sops;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
              rep.total_cycle == 4321u &&
              spy.alloc_ioctl_seen == 2u && spy.uapi_input_violations == 0u &&
              mock_is_zero_leak(&mock),
              "OS4 total_cycle==0 falls back to dsp_cmds[0].profile_info.total_cycle and all ioctl inputs are UAPI-zero-clean");

        /* Also verify probe-dev + /dev/xrp-mdr VDSP_QUERY_STATUS ioctl zero-init compliance through spy. */
        {
            xring_vdsp_probe_opts_t popts;
            xring_vdsp_probe_report_t prep;
            bool prev_mdr = mock.mdr_present;
            mock.mdr_present = true;
            mock.mdr_status = XRING_VDSP_MDR_STATUS_POWEROFF;
            memset(&popts, 0, sizeof(popts));
            popts.ops = &sops;
            popts.mdr_path = XRING_VDSP_XRP_MDR_DEV_PATH;
            CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &prep) == 0 &&
                  prep.probed_ok && prep.mdr_present &&
                  spy.mdr_query_ioctl_seen == 1u &&
                  spy.uapi_input_violations == 0u && mock_is_zero_leak(&mock),
                  "probe-dev and VDSP_QUERY_STATUS ioctl inputs are UAPI-zero-clean");
            mock.mdr_present = prev_mdr;
        }

        spy.override_cycle_mode = 2u;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == 0 &&
              rep.total_cycle == 7777u && mock_is_zero_leak(&mock),
              "OS4 total_cycle==0 & profile_info==0 falls back to com_param.cycle");

        spy.override_cycle_mode = 0u;
        {
            /* Isolate bogus positive munmap_fn test: P1-05/B3 retains CPU mapping & dmabuf_fd for retry. */
            xring_vdsp_mock_xvp_dev_t pmock;
            xring_vdsp_dev_ops_t pmops, psops;
            submit_spy_ctx_t pspy;
            xring_vdsp_submit_req_t preq_pos = req;
            uint32_t prem = 0u;
            CHECK(xring_vdsp_mock_dev_init(&pmock) == 0, "init isolated mock for bogus positive munmap");
            xring_vdsp_mock_dev_ops(&pmock, &pmops);
            init_spy_ops(&pspy, &pmops, &psops);
            pspy.force_pos_munmap = true;
            preq_pos.ops = &psops;
            CHECK(xring_vdsp_submit_and_wait(&preq_pos, &rep) == -EPROTO && !rep.submitted_ok &&
                  rep.cleanup_error_code == -EPROTO &&
                  rep.deferred_release_pending &&
                  pmock.open_queue_fds == 0 && pmock.mapped_dmabufs == 0 &&
                  pmock.cpu_mapped_dmabufs == 2 && pmock.open_dmabuf_fds == 2 &&
                  pmock.close_while_cpu_mapped_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&psops) == 2u,
                  "bogus positive munmap_fn return fails closed -EPROTO and retains records for retry");
            pspy.force_pos_munmap = false;
            CHECK(xring_vdsp_retry_deferred_reclaim(&psops, &prem) == 0 && prem == 0u &&
                  xring_vdsp_deferred_reclaim_count(&psops) == 0u && mock_is_zero_leak(&pmock),
                  "retry after clearing bogus positive munmap_fn recovers all CPU maps and dmabufs cleanly");
            xring_vdsp_mock_dev_destroy(&pmock);
        }

        spy.force_pos_munmap = false;
        spy.force_pos_close = true;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPROTO && !rep.submitted_ok &&
              mock_is_zero_leak(&mock),
              "bogus positive close_fn return fails closed -EPROTO");

        spy.force_pos_close = false;
        {
            uint32_t srem = 0u;
            (void)xring_vdsp_retry_deferred_reclaim(&sops, &srem);
            CHECK(srem == 0u && xring_vdsp_deferred_reclaim_count(&sops) == 0u,
                  "drain custom-ops stale queue entry after bogus positive close_fn test");
        }
        spy.force_pos_mmap = true;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPROTO && !rep.submitted_ok &&
              mock_is_zero_leak(&mock),
              "bogus positive mmap_fn return fails closed -EPROTO");
        req.ops = &mops;
    }

    /* 7. Mid-flight fault injection at every lifecycle stage (zero fd / map / task leaks). */
    mock.inject_open_err = -EACCES;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EACCES && mock_is_zero_leak(&mock),
          "fault: open -EACCES");
    /* Real-silicon #218 finding: missing hpc_mbox.ko causes open() to return -517 (-EPROBE_DEFER). */
    CHECK(strstr(xring_vdsp_strerror(-517), "EPROBE_DEFER") != NULL &&
          strstr(xring_vdsp_strerror(-517), "hpc_mbox.ko") != NULL,
          "strerror(-517) reports EPROBE_DEFER with hpc_mbox.ko diagnostic hint");
    mock.inject_open_err = -517;
    {
        xring_vdsp_probe_opts_t popts;
        xring_vdsp_probe_report_t prep;
        memset(&popts, 0, sizeof(popts));
        popts.ops = &mops;
        CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &prep) == -517 &&
              strcmp(prep.stage, "open") == 0 && prep.node.exists && prep.node.is_chr &&
              mock_is_zero_leak(&mock),
              "fault: probe-dev propagates -517 (-EPROBE_DEFER) at open stage with chrdev metadata");
    }
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -517 &&
          strcmp(rep.stage, "open") == 0 && rep.node.exists && rep.node.is_chr &&
          mock_is_zero_leak(&mock),
          "fault: submit_and_wait propagates -517 (-EPROBE_DEFER) at open stage with chrdev metadata");
    mock.inject_open_err = 0;

    mock.exception_active = true;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EIO && rep.exception_active && mock_is_zero_leak(&mock),
          "fault: VDSP exception -EIO");
    mock.exception_active = false;

    mock.inject_heap_open_err = -ENOENT;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOENT && mock_is_zero_leak(&mock),
          "fault: heap open -ENOENT");
    mock.inject_heap_open_err = 0;

    mock.inject_heap_alloc_err = -ENOMEM;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOMEM && mock_is_zero_leak(&mock),
          "fault: DMA_HEAP_IOCTL_ALLOC -ENOMEM");
    mock.inject_heap_alloc_err = 0;

    mock.inject_map_err = -ENOMEM;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOMEM &&
          rep.map_count == 0u && rep.unmap_count == 0u && mock_is_zero_leak(&mock),
          "fault: VDSP_IOCTL_MAP -ENOMEM cleans dmabuf_fd");
    mock.inject_map_err = 0;

    mock.inject_bad_iova = XRING_VDSP_MMIO_HPC_START;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EACCES && mock_is_zero_leak(&mock),
          "fault: bad MMIO IOVA during submit rolls back cleanly");
    mock.inject_bad_iova = 0u;

    mock.inject_mmap_err = -ENOMEM;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOMEM &&
          rep.map_count == rep.unmap_count && mock_is_zero_leak(&mock),
          "fault: mmap -ENOMEM unmaps and closes cleanly");
    mock.inject_mmap_err = 0;

    /* Inject sync failure at each of the 6 DMA_BUF_IOCTL_SYNC checkpoints! */
    for (uint32_t sf = 1u; sf <= 6u; ++sf) {
        mock.sync_calls = 0u;
        mock.inject_sync_fail_after = sf;
        mock.inject_sync_err = -EIO;
        memset(out_small, 0xEE, 32u);
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EIO &&
              !rep.submitted_ok && rep.map_count == rep.unmap_count && mock_is_zero_leak(&mock),
              "fault: DMA_BUF_IOCTL_SYNC failure cleans up with zero leak");
        if (sf == 6u) {
            bool wiped = true;
            for (i = 0u; i < 32u; ++i) {
                if (out_small[i] != 0u) wiped = false;
            }
            CHECK(wiped, "fault: sync_out_end failure wipes untrusted caller output");
        }
    }
    mock.inject_sync_fail_after = 0u;
    mock.inject_sync_err = 0;

    mock.inject_enqueue_err = -ENOMEM;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOMEM &&
          rep.map_count == 2u && rep.unmap_count == 2u && mock_is_zero_leak(&mock),
          "fault: ENQUEUE -ENOMEM symmetrically unmaps both buffers");
    mock.inject_enqueue_err = 0;

    mock.inject_zero_msg_id = true;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPROTO &&
          rep.enqueued && rep.unmap_deferred_to_release &&
          rep.map_count == 2u && rep.unmap_count == 0u && mock_is_zero_leak(&mock),
          "fault: bogus msg_id==0 rejected -EPROTO and defers unmap SMMU-safely with zero leak");
    mock.inject_zero_msg_id = false;

    mock.inject_wrong_wait_msg_id = true;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -EPROTO &&
          !rep.submitted_ok && rep.map_count == 2u && rep.unmap_count == 2u &&
          mock_is_zero_leak(&mock),
          "fault: mismatched WAIT msg_id rejected -EPROTO with zero leak");
    mock.inject_wrong_wait_msg_id = false;

    mock.inject_wait_err = -ENOENT;
    CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOENT &&
          !rep.cancel_attempted && rep.map_count == 2u && rep.unmap_count == 2u &&
          mock_is_zero_leak(&mock),
          "fault: WAIT -ENOENT (mbx send fail) cleans up without cancel");
    mock.inject_wait_err = 0;

    /* 8. POSIX fail-closed checks (real /dev/null -> -ENOTTY at abi_check, missing -> -ENOENT). */
    {
        char missing_path[512];
        int bog_fd = -1;
        uint32_t bog_sz = 0u;
        xring_vdsp_dev_ops_t noop_ops;

        /* Unpopulated DMA_HEAP_IOCTL_ALLOC (ad.fd left at input 0u) must fail closed -EPROTO! */
        noop_ops = mops;
        noop_ops.ioctl_fn = noop_zero_ioctl;
        CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &noop_ops, &bog_fd, &bog_sz, NULL) == -EPROTO &&
              bog_fd == -1 && mock.open_heap_fds == 0,
              "alloc catches unpopulated ad.fd==0 with -EPROTO");

        /* Adversarial returned ad.fd values (aliased heap_fd, UINT32_MAX, 0x80000000) fail closed -EPROTO without double-close. */
        {
            bogus_alloc_ctx_t bctx;
            xring_vdsp_dev_ops_t bops;
            uint32_t bm;
            for (bm = 1u; bm <= 3u; ++bm) {
                memset(&bctx, 0, sizeof(bctx));
                bctx.inner = mops;
                bctx.mode = bm;
                memset(&bops, 0, sizeof(bops));
                bops.user_ctx = &bctx;
                bops.open_chr_fn = bogus_alloc_open;
                bops.close_fn = bogus_alloc_close;
                bops.ioctl_fn = bogus_alloc_ioctl;
                bog_fd = -1;
                bog_sz = 0u;
                CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &bops, &bog_fd, &bog_sz, NULL) == -EPROTO &&
                      bog_fd == -1 && bctx.close_calls == 1u && mock.open_heap_fds == 0,
                      "alloc rejects bogus returned ad.fd (alias/negative) with -EPROTO and single heap close");
            }
        }

        CHECK(xring_vdsp_dmabuf_alloc("/dev/null", 4096u, NULL, &bog_fd, &bog_sz, NULL) == -ENOTTY &&
              bog_fd == -1,
              "posix dmabuf_alloc on /dev/null opens O_RDONLY and fails -ENOTTY");
        /* Single-threaded closed-stdin path exercises fd0_open_before == false without leaking fds. */
        {
            int saved0 = fcntl(0, F_DUPFD_CLOEXEC, 3);
            if (saved0 >= 0) {
                (void)close(0);
                bog_fd = -1;
                bog_sz = 0u;
                CHECK(xring_vdsp_dmabuf_alloc("/dev/null", 4096u, NULL, &bog_fd, &bog_sz, NULL) == -ENOTTY &&
                      bog_fd == -1,
                      "posix dmabuf_alloc with closed stdin fails cleanly on /dev/null");
                (void)dup2(saved0, 0);
                (void)close(saved0);
            }
        }
        {
            static const char *const k_ro_chrdevs[2] = {
                "/dev/kmsg",
                "/dev/nvidia-caps/nvidia-cap2"
            };
            size_t ci;
            for (ci = 0u; ci < 2u; ++ci) {
                struct stat rst;
                if (lstat(k_ro_chrdevs[ci], &rst) == 0 && S_ISCHR(rst.st_mode) &&
                    access(k_ro_chrdevs[ci], R_OK) == 0 && access(k_ro_chrdevs[ci], W_OK) != 0) {
                    int rrc = xring_vdsp_dmabuf_alloc(k_ro_chrdevs[ci], 4096u, NULL,
                                                      &bog_fd, &bog_sz, NULL);
                    CHECK(rrc != -EACCES && rrc < 0 && bog_fd == -1,
                          "posix dmabuf_alloc opens real 0444/0644 read-only chrdev without -EACCES");
                    break;
                }
            }
        }

        snprintf(missing_path, sizeof(missing_path), "%s/no_such_submit_dev", tmp_dir);
        memset(&req, 0, sizeof(req));
        req.dev_path = "/dev/null";
        req.in_data = in_small;
        req.in_len = 32u;
        req.out_data = out_small;
        req.out_cap = 32u;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOTTY &&
              strcmp(rep.stage, "abi_check") == 0 && rep.map_count == 0u,
              "posix submit on /dev/null fails closed -ENOTTY before heap alloc");
        req.dev_path = missing_path;
        CHECK(xring_vdsp_submit_and_wait(&req, &rep) == -ENOENT &&
              strcmp(rep.stage, "open") == 0,
              "posix submit on missing node fails closed -ENOENT");
    }

    xring_vdsp_mock_dev_destroy(&mock);
}

/* Build a clean programmatic 4-PHDR Xtensa ELF32 matching XRING O1 stock sram.bin xtlib. */
static size_t build_synth_xtlib_4phdr_elf32(
    uint8_t *buf, size_t cap,
    uint32_t ph1_flags,
    bool swap_ph2_ph3,
    bool inject_wx_section,
    bool inject_dt_textrel,
    bool inject_dt_needed,
    uint32_t dt_rela_vaddr)
{
    /*
     * Layout (0x500 bytes):
     *   0x000..0x033 : ELF32 header (52 B)
     *   0x034..0x0B3 : 4 Program Headers (4 * 32 = 128 B)
     *   0x100..0x17F : PH[0] .text (vaddr 0x01000000, size 0x80, R E = 5)
     *   0x180..0x1FF : PH[1] .data (vaddr 0x02000000, size 0x80, RWE = 7)
     *   0x200..0x27F : PH[2]/PH[3] .dynamic (vaddr 0x03000000, size 0x60) + .rela.got (0x03000060, 0x18)
     *   0x300..0x3C7 : 5 Section Headers (NULL, .text, .data, .dynamic, .rela.got)
     */
    const size_t total = 0x500u;
    size_t ph_base = 52u;
    size_t sh_base = 0x300u;
    size_t dyn_off = 0x200u;
    size_t p;

    if (cap < total)
        return 0u;
    memset(buf, 0, total);

    /* ELF32 header */
    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 1u; /* ELFCLASS32 */
    buf[5] = 1u; /* ELFDATA2LSB */
    buf[6] = 1u; /* EV_CURRENT */
    wr_le16(buf + 16u, 2u);                   /* ET_EXEC */
    wr_le16(buf + 18u, XRING_VDSP_EM_XTENSA); /* EM_XTENSA */
    wr_le32(buf + 20u, 1u);                   /* EV_CURRENT */
    wr_le32(buf + 24u, 0x01000020u);          /* e_entry inside PH[0] */
    wr_le32(buf + 28u, (uint32_t)ph_base);    /* e_phoff */
    wr_le32(buf + 32u, (uint32_t)sh_base);    /* e_shoff */
    wr_le32(buf + 36u, 0x300u);               /* e_flags */
    wr_le16(buf + 40u, 52u);                  /* e_ehsize */
    wr_le16(buf + 42u, 32u);                  /* e_phentsize */
    wr_le16(buf + 44u, 4u);                   /* e_phnum */
    wr_le16(buf + 46u, 40u);                  /* e_shentsize */
    wr_le16(buf + 48u, 5u);                   /* e_shnum */
    wr_le16(buf + 50u, 0u);                   /* e_shstrndx */

    /* PH[0]: PT_LOAD RX (5) */
    wr_le32(buf + ph_base + 0u * 32u + 0u,  1u);
    wr_le32(buf + ph_base + 0u * 32u + 4u,  0x100u);
    wr_le32(buf + ph_base + 0u * 32u + 8u,  0x01000000u);
    wr_le32(buf + ph_base + 0u * 32u + 12u, 0x01000000u);
    wr_le32(buf + ph_base + 0u * 32u + 16u, 0x80u);
    wr_le32(buf + ph_base + 0u * 32u + 20u, 0x80u);
    wr_le32(buf + ph_base + 0u * 32u + 24u, 5u);
    wr_le32(buf + ph_base + 0u * 32u + 28u, 0x80u);

    /* PH[1]: PT_LOAD RWX (7) or mutated */
    wr_le32(buf + ph_base + 1u * 32u + 0u,  1u);
    wr_le32(buf + ph_base + 1u * 32u + 4u,  0x180u);
    wr_le32(buf + ph_base + 1u * 32u + 8u,  0x02000000u);
    wr_le32(buf + ph_base + 1u * 32u + 12u, 0x02000000u);
    wr_le32(buf + ph_base + 1u * 32u + 16u, 0x40u);
    wr_le32(buf + ph_base + 1u * 32u + 20u, 0x80u);
    wr_le32(buf + ph_base + 1u * 32u + 24u, ph1_flags);
    wr_le32(buf + ph_base + 1u * 32u + 28u, 0x80u);

    if (!swap_ph2_ph3) {
        /* PH[2]: PT_LOAD WX (3) covering .dynamic + .rela.got */
        wr_le32(buf + ph_base + 2u * 32u + 0u,  1u);
        wr_le32(buf + ph_base + 2u * 32u + 4u,  0x200u);
        wr_le32(buf + ph_base + 2u * 32u + 8u,  0x03000000u);
        wr_le32(buf + ph_base + 2u * 32u + 12u, 0x03000000u);
        wr_le32(buf + ph_base + 2u * 32u + 16u, 0x80u);
        wr_le32(buf + ph_base + 2u * 32u + 20u, 0x80u);
        wr_le32(buf + ph_base + 2u * 32u + 24u, 3u);
        wr_le32(buf + ph_base + 2u * 32u + 28u, 0x80u);

        /* PH[3]: PT_DYNAMIC RW (6) */
        wr_le32(buf + ph_base + 3u * 32u + 0u,  2u);
        wr_le32(buf + ph_base + 3u * 32u + 4u,  0x200u);
        wr_le32(buf + ph_base + 3u * 32u + 8u,  0x03000000u);
        wr_le32(buf + ph_base + 3u * 32u + 12u, 0x03000000u);
        wr_le32(buf + ph_base + 3u * 32u + 16u, 0x60u);
        wr_le32(buf + ph_base + 3u * 32u + 20u, 0x60u);
        wr_le32(buf + ph_base + 3u * 32u + 24u, 6u);
        wr_le32(buf + ph_base + 3u * 32u + 28u, 4u);
    } else {
        /* Legacy broken layout (#451 Bug #2): PH[2]=PT_DYNAMIC(6), PH[3]=PT_LOAD(6) */
        wr_le32(buf + ph_base + 2u * 32u + 0u,  2u);
        wr_le32(buf + ph_base + 2u * 32u + 4u,  0x200u);
        wr_le32(buf + ph_base + 2u * 32u + 8u,  0x03000000u);
        wr_le32(buf + ph_base + 2u * 32u + 12u, 0x03000000u);
        wr_le32(buf + ph_base + 2u * 32u + 16u, 0x60u);
        wr_le32(buf + ph_base + 2u * 32u + 20u, 0x60u);
        wr_le32(buf + ph_base + 2u * 32u + 24u, 6u);
        wr_le32(buf + ph_base + 2u * 32u + 28u, 4u);

        wr_le32(buf + ph_base + 3u * 32u + 0u,  1u);
        wr_le32(buf + ph_base + 3u * 32u + 4u,  0x200u);
        wr_le32(buf + ph_base + 3u * 32u + 8u,  0x03000000u);
        wr_le32(buf + ph_base + 3u * 32u + 12u, 0x03000000u);
        wr_le32(buf + ph_base + 3u * 32u + 16u, 0x80u);
        wr_le32(buf + ph_base + 3u * 32u + 20u, 0x80u);
        wr_le32(buf + ph_base + 3u * 32u + 24u, 6u);
        wr_le32(buf + ph_base + 3u * 32u + 28u, 0x80u);
    }

    /* Populate valid Xtensa entry opcodes (0x36) & CONST16 pair in PH[0] .text (0x100..0x17F). */
    buf[0x100u + 0x00u] = 0x36u; /* _pil_init */
    buf[0x100u + 0x20u] = 0x36u; /* pil_start (e_entry) */
    buf[0x100u + 0x24u] = 0x24u; /* const16 a2, hi16(0x02000000) */
    buf[0x100u + 0x25u] = 0x00u;
    buf[0x100u + 0x26u] = 0x02u;
    buf[0x100u + 0x27u] = 0x24u; /* const16 a2, lo16(0x02000000) */
    buf[0x100u + 0x28u] = 0x00u;
    buf[0x100u + 0x29u] = 0x00u;
    buf[0x100u + 0x40u] = 0x36u; /* _pil_fini */

    /* Populate matching CONST16 ALT/OP relocation pair in .rela.got (0x260..0x277). */
    wr_le32(buf + 0x260u + 0u,  0x01000024u);
    wr_le32(buf + 0x260u + 4u,  35u);          /* R_XTENSA_SLOT0_ALT */
    wr_le32(buf + 0x260u + 8u,  0x02000000u);
    wr_le32(buf + 0x260u + 12u, 0x01000027u);
    wr_le32(buf + 0x260u + 16u, 20u);          /* R_XTENSA_SLOT0_OP */
    wr_le32(buf + 0x260u + 20u, 0x02000000u);

    /* .dynamic entries (12 slots max in 0x60 B) */
    p = dyn_off;
    wr_le32(buf + p, 12u); wr_le32(buf + p + 4u, 0x01000000u); p += 8u; /* DT_INIT */
    wr_le32(buf + p, 13u); wr_le32(buf + p + 4u, 0x01000040u); p += 8u; /* DT_FINI */
    wr_le32(buf + p, 7u);  wr_le32(buf + p + 4u, dt_rela_vaddr); p += 8u; /* DT_RELA */
    wr_le32(buf + p, 8u);  wr_le32(buf + p + 4u, 24u); p += 8u;          /* DT_RELASZ (2 entries) */
    wr_le32(buf + p, 9u);  wr_le32(buf + p + 4u, 12u); p += 8u;          /* DT_RELAENT */
    wr_le32(buf + p, 0x70000000u); wr_le32(buf + p + 4u, 0x03000060u); p += 8u; /* DT_XTENSA_GOT_LOC_OFF */
    wr_le32(buf + p, 0x70000001u); wr_le32(buf + p + 4u, 0u); p += 8u;   /* DT_XTENSA_GOT_LOC_SZ */
    if (inject_dt_textrel) {
        wr_le32(buf + p, 22u); wr_le32(buf + p + 4u, 0u); p += 8u; /* DT_TEXTREL */
    }
    if (inject_dt_needed) {
        wr_le32(buf + p, 1u); wr_le32(buf + p + 4u, 1u); p += 8u;  /* DT_NEEDED */
    }
    wr_le32(buf + p, 0u); wr_le32(buf + p + 4u, 0u); /* DT_NULL */

    /* Section 1: .text (ALLOC|EXEC = 0x6) */
    wr_le32(buf + sh_base + 1u * 40u + 4u,  1u);          /* SHT_PROGBITS */
    wr_le32(buf + sh_base + 1u * 40u + 8u,  0x6u);        /* SHF_ALLOC|SHF_EXECINSTR */
    wr_le32(buf + sh_base + 1u * 40u + 12u, 0x01000000u);
    wr_le32(buf + sh_base + 1u * 40u + 16u, 0x100u);
    wr_le32(buf + sh_base + 1u * 40u + 20u, 0x80u);
    wr_le32(buf + sh_base + 1u * 40u + 32u, 16u);

    /* Section 2: .data (ALLOC|WRITE = 0x3, or mutated 0x7 W+X) */
    wr_le32(buf + sh_base + 2u * 40u + 4u,  1u);
    wr_le32(buf + sh_base + 2u * 40u + 8u,  inject_wx_section ? 0x7u : 0x3u);
    wr_le32(buf + sh_base + 2u * 40u + 12u, 0x02000000u);
    wr_le32(buf + sh_base + 2u * 40u + 16u, 0x180u);
    wr_le32(buf + sh_base + 2u * 40u + 20u, 0x40u);
    wr_le32(buf + sh_base + 2u * 40u + 32u, 128u);

    /* Section 3: .dynamic (SHT_DYNAMIC=6, ALLOC|WRITE=0x3) */
    wr_le32(buf + sh_base + 3u * 40u + 4u,  6u);
    wr_le32(buf + sh_base + 3u * 40u + 8u,  0x3u);
    wr_le32(buf + sh_base + 3u * 40u + 12u, 0x03000000u);
    wr_le32(buf + sh_base + 3u * 40u + 16u, 0x200u);
    wr_le32(buf + sh_base + 3u * 40u + 20u, 0x60u);
    wr_le32(buf + sh_base + 3u * 40u + 32u, 4u);
    wr_le32(buf + sh_base + 3u * 40u + 36u, 8u);

    /* Section 4: .rela.got (SHT_RELA=4, ALLOC=0x2) */
    wr_le32(buf + sh_base + 4u * 40u + 4u,  4u);
    wr_le32(buf + sh_base + 4u * 40u + 8u,  0x2u);
    wr_le32(buf + sh_base + 4u * 40u + 12u, 0x03000060u);
    wr_le32(buf + sh_base + 4u * 40u + 16u, 0x260u);
    wr_le32(buf + sh_base + 4u * 40u + 20u, 24u);
    wr_le32(buf + sh_base + 4u * 40u + 32u, 4u);
    wr_le32(buf + sh_base + 4u * 40u + 36u, 12u);

    return total;
}

static void test_sram_xtlib_compat_and_pkg_flags(void)
{
    uint8_t elf[0x500];
    uint8_t a64[0x2000];
    size_t len, a64_len;
    xring_vdsp_xtlib_info_t xti;
    xring_vdsp_elf_policy_t pol;
    xring_vdsp_elf_report_t erep;
    xring_vdsp_pkg_spec_t spec;
    xring_vdsp_pkg_report_t prep;
    uint8_t *pkg = NULL;
    size_t pkg_len = 0u;
    char err[128];

    /* 1. Valid 4-PHDR sram.bin xtlib ELF32 passes compat check, fails default strict W^X. */
    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, false, 0x03000060u);
    CHECK(len == sizeof(elf), "synth 4-PHDR xtlib ELF built");
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == 0 &&
          xti.compat_ok && xti.max_sh_align == 128u && xti.rela_count == 2u &&
          xti.entry_vaddr == 0x01000020u && xti.init_vaddr == 0x01000000u &&
          xti.fini_vaddr == 0x01000040u && xti.min_pil_buf_bytes >= len * 2u &&
          (xti.min_pil_buf_bytes % 256u) == 0u,
          "valid 4-PHDR Xtensa ELF passes sram.bin xtlib compat");

    memset(&pol, 0, sizeof(pol));
    pol.expected_machine = XRING_VDSP_EM_XTENSA;
    CHECK(xring_vdsp_elf_validate(elf, len, &pol, &erep) == -EPERM,
          "default strict W^X rejects 4-PHDR Xtensa ELF without compat flag");

    pol.audit_flags = XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
    CHECK(xring_vdsp_elf_validate(elf, len, &pol, &erep) == 0 &&
          erep.wx_segment_count == 2u && erep.sram_xtlib_compat && erep.mmio_clean && erep.iova_clean,
          "REQUIRE_XTENSA_SRAM_XTLIB accepts valid 4-PHDR Xtensa ELF");

    /* 2. Pack into XVDP with XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT and validate. */
    memset(&spec, 0, sizeof(spec));
    spec.op_id = XRING_VDSP_PIL_OP_SMOKE_ID;
    spec.target_arch = XRING_VDSP_EM_XTENSA;
    spec.flags = XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT;
    spec.max_scratch_bytes = 65536u;
    spec.max_dma_pool_bytes = 1024u * 1024u;
    spec.max_inline_in_bytes = 256u;
    spec.max_inline_out_bytes = 16u;
    spec.max_buffers = 8u;
    memcpy(spec.name, "open_pil_smoke", 15u);

    CHECK(xring_vdsp_pkg_pack(&spec, elf, len, &pkg, &pkg_len) == 0 && pkg != NULL,
          "xvdp pack succeeds with XTENSA_XTLIB_COMPAT flag");
    pol.audit_flags = XRING_VDSP_ELF_AUDIT_STRICT;
    CHECK(xring_vdsp_pkg_validate(pkg, pkg_len, &pol, &prep) == 0 &&
          prep.header_crc_ok && prep.elf_crc_ok && prep.elf.sram_xtlib_compat &&
          prep.elf.wx_segment_count == 2u,
          "xvdp validate accepts XTENSA_XTLIB_COMPAT package and checks 4-PHDR contract");
    free(pkg); pkg = NULL;

    /* STRICT_WX and XTENSA_XTLIB_COMPAT are strictly mutually exclusive. */
    spec.flags = XRING_VDSP_PKG_FLAG_STRICT_WX | XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT;
    CHECK(xring_vdsp_pkg_pack(&spec, elf, len, &pkg, &pkg_len) == -EINVAL && pkg == NULL,
          "xvdp pack rejects mutually exclusive STRICT_WX | XTENSA_XTLIB_COMPAT");

    /* AArch64 MUST NEVER accept XTENSA_XTLIB_COMPAT. */
    a64_len = build_synth_aarch64_elf64(a64, sizeof(a64), 5u, 0x1000u);
    spec.target_arch = XRING_VDSP_EM_AARCH64;
    spec.flags = XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT;
    CHECK(xring_vdsp_pkg_pack(&spec, a64, a64_len, &pkg, &pkg_len) == -EPERM && pkg == NULL,
          "xvdp pack refuses XTENSA_XTLIB_COMPAT for non-Xtensa AArch64 target");
    spec.target_arch = XRING_VDSP_EM_XTENSA;

    /* 3. #451 Bug #1 regression: PH[1].p_flags == 6 (RW) rejected with -EPROTO! */
    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 6u, false, false, false, false, 0x03000060u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO &&
          !xti.compat_ok && strstr(err, "PH[1]") != NULL,
          "#451 Bug #1: PH[1]=RW(6) rejected fail-closed with -EPROTO");
    CHECK(xring_vdsp_pkg_pack(&spec, elf, len, &pkg, &pkg_len) == -EPROTO && pkg == NULL,
          "#451 Bug #1: pkg_pack refuses PH[1]=6 under XTENSA_XTLIB_COMPAT");

    /* 4. #451 Bug #2 regression: PH[2]=PT_DYNAMIC(6), PH[3]=PT_LOAD(6) rejected with -EPROTO! */
    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, true, false, false, false, 0x03000060u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO &&
          !xti.compat_ok && strstr(err, "PH[2]") != NULL,
          "#451 Bug #2: swapped PH[2]=PT_DYNAMIC/PH[3]=PT_LOAD rejected fail-closed with -EPROTO");

    /* 5. Section-level W+X, DT_TEXTREL, DT_NEEDED, and out-of-range DT_RELA all rejected. */
    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, true, false, false, 0x03000060u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPERM,
          "sram xtlib refuses W+X SHF_ALLOC section with -EPERM");

    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, true, false, 0x03000060u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPERM,
          "sram xtlib refuses DT_TEXTREL with -EPERM");

    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, true, 0x03000060u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPERM,
          "sram xtlib refuses DT_NEEDED with -EPERM");

    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, false, 0x02000010u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO,
          "sram xtlib refuses DT_RELA outside PH[2] with -EPROTO");

    /* 6. R2 P1-1 & P1-2 hardening regressions. */
    /* P1-1: pkg_validate MUST enforce policy REQUIRE_XTENSA_SRAM_XTLIB against non-Xtensa/strict packages! */
    {
        uint8_t *a64_pkg = NULL;
        size_t a64_pkg_len = 0u;
        xring_vdsp_pkg_spec_t a64_spec;
        memset(&a64_spec, 0, sizeof(a64_spec));
        a64_spec.op_id = 0x80000005u;
        a64_spec.target_arch = XRING_VDSP_EM_AARCH64;
        a64_spec.flags = XRING_VDSP_PKG_FLAG_STRICT_WX;
        a64_spec.max_scratch_bytes = 65536u;
        a64_spec.max_dma_pool_bytes = 1024u * 1024u;
        a64_spec.max_inline_in_bytes = 256u;
        a64_spec.max_inline_out_bytes = 16u;
        a64_spec.max_buffers = 8u;
        memcpy(a64_spec.name, "open_a64_strict", 16u);
        CHECK(xring_vdsp_pkg_pack(&a64_spec, a64, a64_len, &a64_pkg, &a64_pkg_len) == 0 && a64_pkg != NULL,
              "pack strict AArch64 XVDP for P1-1 test");
        memset(&pol, 0, sizeof(pol));
        pol.expected_machine = XRING_VDSP_EM_ANY;
        pol.audit_flags = XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
        CHECK(xring_vdsp_pkg_validate(a64_pkg, a64_pkg_len, &pol, &prep) == -EPERM,
              "R2 P1-1: pkg_validate with REQUIRE_XTENSA_SRAM_XTLIB rejects non-Xtensa XVDP");
        pol.audit_flags = XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
        CHECK(xring_vdsp_pkg_validate(a64_pkg, a64_pkg_len, &pol, &prep) == -EINVAL,
              "R2 P1-2: pkg_validate rejects mutually exclusive LEGACY_WX | REQUIRE_SRAM_XTLIB");
        free(a64_pkg);
    }

    /* P1-2: mutually exclusive elf_validate flags, phnum==5, PH[0]/PH[2] filesz!=memsz, GOT_LOC OOB, shnum==0&&shoff!=0. */
    len = build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, false, 0x03000060u);
    memset(&pol, 0, sizeof(pol));
    pol.expected_machine = XRING_VDSP_EM_XTENSA;
    pol.audit_flags = XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
    CHECK(xring_vdsp_elf_validate(elf, len, &pol, &erep) == -EINVAL,
          "R2 P1-2: elf_validate rejects mutually exclusive LEGACY_WX | REQUIRE_SRAM_XTLIB");

    wr_le16(elf + 44u, 5u); /* phnum=5 */
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO,
          "R2 P1-2: sram xtlib rejects phnum == 5 (must be exactly 4)");
    wr_le16(elf + 44u, 4u);

    wr_le32(elf + 52u + 0u * 32u + 20u, 0xA0u); /* PH[0] memsz > filesz (0x80) */
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO,
          "R2 P1-2: sram xtlib rejects PH[0] filesz != memsz");
    wr_le32(elf + 52u + 0u * 32u + 20u, 0x80u);

    wr_le32(elf + 52u + 2u * 32u + 20u, 0xA0u); /* PH[2] memsz > filesz (0x80) */
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO,
          "R2 P1-2: sram xtlib rejects PH[2] filesz != memsz");
    wr_le32(elf + 52u + 2u * 32u + 20u, 0x80u);

    /* DT_XTENSA_GOT_LOC_SZ = 16 with out-of-range GOT_LOC_OFF */
    wr_le32(elf + 0x200u + 5u * 8u + 4u, 0x04000000u);
    wr_le32(elf + 0x200u + 6u * 8u + 4u, 16u);
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EPROTO,
          "R2 P1-2: sram xtlib rejects non-zero DT_XTENSA_GOT_LOC_SZ outside PH[2]");
    wr_le32(elf + 0x200u + 5u * 8u + 4u, 0x03000060u);
    wr_le32(elf + 0x200u + 6u * 8u + 4u, 0u);

    wr_le16(elf + 48u, 0u); /* shnum=0 while shoff=0x300 != 0 */
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -EBADMSG,
          "R2 P1-2: sram xtlib rejects shnum==0 with non-zero shoff");
    wr_le16(elf + 48u, 0xFFFFu); /* SHN_XINDEX */
    CHECK(xring_vdsp_elf_check_sram_xtlib_compat(elf, len, &xti, err, sizeof(err)) == -ENOTSUP,
          "R2 P1-2: sram xtlib rejects shnum==0xFFFF (SHN_XINDEX)");
}

static void test_handshake_and_pil_lifecycle(const char *tmp_dir)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops, sops;
    submit_spy_ctx_t spy;
    xring_vdsp_handshake_req_t hreq;
    xring_vdsp_handshake_report_t hrep;
    xring_vdsp_pil_run_req_t preq;
    xring_vdsp_pil_run_report_t prep;
    uint8_t good_elf[0x500], bad_ph1_elf[0x500], bad_ph2_elf[0x500];
    uint8_t in_buf[64], out_buf[64];
    size_t i;

    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "pil mock init");
    mock.strict_sram_cmd_dispatch = true;
    xring_vdsp_mock_dev_ops(&mock, &mops);
    init_spy_ops(&spy, &mops, &sops);

    /* 1. Handshake (0x21 -> 0x22) positive + UAPI zero-clean spy + negative tests. */
    memset(&hreq, 0, sizeof(hreq));
    hreq.ops = &sops;
    hreq.priority = 1u;
    hreq.timeout_ms = 500u;
    CHECK(xring_vdsp_handshake(&hreq, &hrep) == 0 &&
          hrep.handshake_ok && hrep.req_cmd_type == XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ &&
          hrep.resp_cmd_type == XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP &&
          hrep.total_cycle == 256u && hrep.msg_id >= 1u &&
          spy.uapi_input_violations == 0u && mock.handshake_calls == 1u &&
          mock_is_zero_leak(&mock),
          "handshake 0x21->0x22 succeeds with zero leak & UAPI zero-clean");

    hreq.ops = &mops;
    hreq.priority = 4u;
    CHECK(xring_vdsp_handshake(&hreq, &hrep) == -ERANGE && !hrep.handshake_ok,
          "handshake rejects priority > 3");
    hreq.priority = 0u;
    mock.inject_timeout = true;
    mock.inject_cancel_busy = true;
    CHECK(xring_vdsp_handshake(&hreq, &hrep) == -ETIMEDOUT &&
          hrep.timed_out && hrep.cancel_attempted && hrep.cancel_rc == -EBUSY &&
          hrep.cancel_busy && mock_is_zero_leak(&mock),
          "handshake timeout + -EBUSY cancel cleans up cleanly");
    mock.inject_timeout = false;
    mock.inject_cancel_busy = false;

    /* POSIX fail-closed handshake checks. */
    memset(&hreq, 0, sizeof(hreq));
    hreq.dev_path = "/dev/null";
    CHECK(xring_vdsp_handshake(&hreq, &hrep) == -ENOTTY &&
          strcmp(hrep.stage, "abi_check") == 0,
          "posix handshake on /dev/null fails closed -ENOTTY");
    {
        char missing_p[512];
        snprintf(missing_p, sizeof(missing_p), "%s/no_such_hs_dev", tmp_dir);
        hreq.dev_path = missing_p;
        CHECK(xring_vdsp_handshake(&hreq, &hrep) == -ENOENT &&
              strcmp(hrep.stage, "open") == 0,
              "posix handshake on missing dev fails closed -ENOENT");
    }

    /* 2. P1-02: submit_and_wait refuses strict sram.bin backend BEFORE ENQUEUE (-EOPNOTSUPP),
     *    and rejects stock sram.bin cmd_type (0x21/0x31/0x41/0x51) BEFORE open()! */
    {
        xring_vdsp_submit_req_t sreq;
        xring_vdsp_submit_report_t srep;
        uint64_t enq_before = mock.enqueue_calls;
        uint64_t open_before = mock.open_calls;
        static const uint32_t stock_cmds[5] = {
            XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ,
            XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP,
            XRING_VDSP_CMD_TYPE_PIL_REGISTER,
            XRING_VDSP_CMD_TYPE_RUN_OPS,
            XRING_VDSP_CMD_TYPE_PIL_UNLOAD,
        };
        size_t sci;

        for (i = 0u; i < sizeof(in_buf); ++i)
            in_buf[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
        memset(&sreq, 0, sizeof(sreq));
        sreq.ops = &mops;
        sreq.cmd_type = XRING_VDSP_CMD_TYPE_OPEN_DIAG;
        sreq.in_data = in_buf;
        sreq.in_len = sizeof(in_buf);
        sreq.out_data = out_buf;
        sreq.out_cap = sizeof(out_buf);
        sreq.timeout_ms = 100u;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EOPNOTSUPP &&
              !srep.submitted_ok && !srep.enqueued && srep.map_count == 0u &&
              strcmp(srep.stage, "backend_compat") == 0 &&
              mock.enqueue_calls == enq_before && mock_is_zero_leak(&mock),
              "P1-02: submit_and_wait blocks cmd_type=0 against strict sram.bin backend before ENQUEUE");

        open_before = mock.open_calls;
        for (sci = 0u; sci < 5u; ++sci) {
            sreq.cmd_type = stock_cmds[sci];
            CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EOPNOTSUPP &&
                  !srep.submitted_ok && strcmp(srep.stage, "protocol_contract") == 0 &&
                  mock.open_calls == open_before && mock_is_zero_leak(&mock),
                  "P1-02: submit_and_wait rejects stock sram.bin cmd_type before open()");
        }
        sreq.cmd_type = 0x77u;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EINVAL &&
              !srep.submitted_ok && strcmp(srep.stage, "protocol_contract") == 0 &&
              mock.open_calls == open_before && mock_is_zero_leak(&mock),
              "P1-02: submit_and_wait rejects non-zero unknown cmd_type before open()");
    }

    /* 3. Full PIL lifecycle (0x21 -> 0x31 -> 0x41 -> 0x51) with valid 4-PHDR ELF + DMA-BUF XOR! */
    CHECK(build_synth_xtlib_4phdr_elf32(good_elf, sizeof(good_elf), 7u, false, false, false, false, 0x03000060u) == sizeof(good_elf),
          "build valid 4-PHDR PIL ELF");
    CHECK(build_synth_xtlib_4phdr_elf32(bad_ph1_elf, sizeof(bad_ph1_elf), 6u, false, false, false, false, 0x03000060u) == sizeof(bad_ph1_elf),
          "build #451 Bug #1 (PH[1]=6) PIL ELF");
    CHECK(build_synth_xtlib_4phdr_elf32(bad_ph2_elf, sizeof(bad_ph2_elf), 7u, true, false, false, false, 0x03000060u) == sizeof(bad_ph2_elf),
          "build #451 Bug #2 (PH[2]=PT_DYNAMIC) PIL ELF");

    init_spy_ops(&spy, &mops, &sops);
    memset(out_buf, 0, sizeof(out_buf));
    memset(&preq, 0, sizeof(preq));
    preq.ops = &sops;
    preq.elf_data = good_elf;
    preq.elf_len = sizeof(good_elf);
    preq.entry_name = "open_pil_smoke";
    preq.priority = 0u;
    preq.timeout_ms = 500u;
    preq.seed = 0x12345678u;
    preq.in_data = in_buf;
    preq.in_len = sizeof(in_buf);
    preq.out_data = out_buf;
    preq.out_cap = sizeof(out_buf);

    CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
          prep.run_ok && prep.elf_precheck_passed &&
          prep.handshake_ok && prep.handshake_resp_cmd_type == 0x22u &&
          prep.register_ok && prep.assigned_func_id == 1000u &&
          prep.exec_ok && prep.exec_inline_out_size == 16u &&
          prep.unload_ok && prep.unload_rc == 0 &&
          prep.map_count == 3u && prep.unmap_count == 3u &&
          spy.uapi_input_violations == 0u &&
          spy.seen_0x31_count == 1u && spy.seen_0x31_in_size == strlen("open_pil_smoke") &&
          spy.seen_0x31_buf0_flag == XRING_VDSP_SRAM_BUF_FLAG_INOUT &&
          spy.seen_0x41_count == 1u &&
          spy.seen_0x41_buf0_flag == XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
          spy.seen_0x41_buf1_flag == XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
          mock.pil_register_calls == 1u && mock.pil_exec_calls == 1u && mock.pil_unload_calls == 1u &&
          mock_is_zero_leak(&mock),
          "full 0x21->0x31->0x41->0x51 PIL lifecycle succeeds with exact sram.bin 0/1/2 buffer flags, strlen in_data_size & zero leak");
    {
        uint32_t magic_out = ((uint32_t)prep.exec_inline_out[0]) |
                             ((uint32_t)prep.exec_inline_out[1] << 8) |
                             ((uint32_t)prep.exec_inline_out[2] << 16) |
                             ((uint32_t)prep.exec_inline_out[3] << 24);
        uint32_t fid_out = ((uint32_t)prep.exec_inline_out[12]) |
                           ((uint32_t)prep.exec_inline_out[13] << 8) |
                           ((uint32_t)prep.exec_inline_out[14] << 16) |
                           ((uint32_t)prep.exec_inline_out[15] << 24);
        bool xor_ok = true;
        for (i = 0u; i < sizeof(in_buf); ++i) {
            uint8_t exp = (uint8_t)(in_buf[i] ^ (uint8_t)((0x78u + (i & 0xFFu)) & 0xFFu));
            if (out_buf[i] != exp)
                xor_ok = false;
        }
        CHECK(magic_out == XRING_VDSP_PIL_SMOKE_MAGIC && fid_out == 1000u && xor_ok,
              "0x41 PIL exec returned XVPS magic, func_id=1000, and exact byte-for-byte XOR output");
    }

    /* Inline-only 0x41 (zero extra DMA-BUFs) and skip_exec mode. */
    preq.ops = &mops;
    preq.in_data = NULL;
    preq.in_len = 0u;
    preq.out_data = NULL;
    preq.out_cap = 0u;
    preq.skip_handshake = true;
    CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
          !prep.handshake_attempted && prep.register_ok && prep.exec_ok && prep.unload_ok &&
          prep.map_count == 1u && prep.unmap_count == 1u && mock_is_zero_leak(&mock),
          "inline-only PIL run (skip_handshake) succeeds with 1 DMA-BUF & zero leak");
    preq.skip_handshake = false;
    preq.skip_exec = true;
    CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
          prep.handshake_ok && prep.register_ok && !prep.exec_attempted && prep.unload_ok &&
          mock_is_zero_leak(&mock),
          "PIL run with skip_exec registers and unloads cleanly");
    preq.skip_exec = false;

    /* 4. #451 Bug #1 & Bug #2: blocked locally BEFORE open(), AND reproduced via skip_elf_precheck! */
    {
        uint64_t opens_before = mock.open_calls;
        preq.elf_data = bad_ph1_elf;
        preq.elf_len = sizeof(bad_ph1_elf);
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EPROTO &&
              !prep.elf_precheck_passed && strcmp(prep.stage, "elf_precheck") == 0 &&
              mock.open_calls == opens_before && mock_is_zero_leak(&mock),
              "#451 Bug #1 (PH[1]=6) intercepted locally before opening /dev/xvp_queue");

        preq.elf_data = bad_ph2_elf;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EPROTO &&
              !prep.elf_precheck_passed && strcmp(prep.stage, "elf_precheck") == 0 &&
              mock.open_calls == opens_before && mock_is_zero_leak(&mock),
              "#451 Bug #2 (PH[2]=PT_DYNAMIC) intercepted locally before opening /dev/xvp_queue");

        /* Bypass precheck to verify Mock reproduces exact #451 silent sram.bin hang + SMMU defer. */
        preq.elf_data = bad_ph1_elf;
        preq.skip_elf_precheck = true;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
              prep.handshake_ok && prep.register_attempted && !prep.register_ok &&
              strcmp(prep.stage, "register_timeout") == 0 &&
              prep.timed_out && prep.cancel_attempted && prep.cancel_rc == -EBUSY &&
              prep.cancel_status == 1u && prep.cancel_busy && prep.unmap_deferred_to_release &&
              mock.pil_xtlib_rejects == 1u && mock_is_zero_leak(&mock),
              "#451 exact repro: PH[1]=6 bypassed into 0x31 triggers silent hang (-110/-16/defer_unmap/zero-leak)");
        preq.skip_elf_precheck = false;
    }

    /* 5. Injected 0x31 timeout on valid ELF triggers SMMU-safe deferred release with zero leak. */
    preq.elf_data = good_elf;
    mock.inject_pil_reg_timeout = true;
    CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
          prep.timed_out && prep.cancel_busy && prep.unmap_deferred_to_release &&
          mock_is_zero_leak(&mock),
          "injected 0x31 register timeout defers unmap to queue_release with zero leak");
    mock.inject_pil_reg_timeout = false;

    /* 6. R2 P1-3: Unexpected first-CANCEL error (-EINTR/-EFAULT) & WAIT -EIO MUST defer SMMU unmap! */
    {
        init_spy_ops(&spy, &mops, &sops);
        preq.ops = &sops;
        mock.inject_timeout = true;
        mock.inject_cancel_err = -EFAULT;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
              prep.cancel_attempted && prep.cancel_rc == -EFAULT &&
              spy.unmap_before_close == 0u && mock_is_zero_leak(&mock),
              "R2 P1-3: first CANCEL -EFAULT defers unmap safely to close(xvp_fd)");
        mock.inject_cancel_err = 0;
        mock.inject_timeout = false;

        /* Also test WAIT -EIO with mapped pil_map (skip_handshake=true so 0x31 maps pil_map first). */
        init_spy_ops(&spy, &mops, &sops);
        preq.skip_handshake = true;
        mock.inject_wait_err = -EIO;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
              prep.exception_active && prep.unmap_deferred_to_release &&
              spy.unmap_before_close == 0u && mock_is_zero_leak(&mock),
              "R2 P1-3: WAIT -EIO defers SMMU unmap safely to close(xvp_fd) with zero leak");
        mock.inject_wait_err = 0;
        preq.skip_handshake = false;
        preq.ops = &mops;
    }

    /* 7. R2 P2-1: explicit has_seed=true with seed=0u honors key=0 verbatim; explicit "" entry_name rejected. */
    {
        bool zero_seed_ok = true;
        memset(out_buf, 0xAA, sizeof(out_buf));
        preq.entry_name = "";
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL,
              "R2 P2-1: explicit empty entry_name rejected with -EINVAL");
        preq.entry_name = NULL; /* NULL defaults to open_pil_smoke */
        preq.seed = 0u;
        preq.has_seed = true;
        preq.in_data = in_buf;
        preq.in_len = sizeof(in_buf);
        preq.out_data = out_buf;
        preq.out_cap = sizeof(out_buf);
        CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 && prep.run_ok && mock_is_zero_leak(&mock),
              "R2 P2-1: explicit has_seed=true seed=0u succeeds");
        for (i = 0u; i < sizeof(in_buf); ++i) {
            uint8_t exp = (uint8_t)(in_buf[i] ^ (uint8_t)(i & 0xFFu));
            if (out_buf[i] != exp)
                zero_seed_ok = false;
        }
        CHECK(zero_seed_ok, "R2 P2-1: seed=0u uses key=0x00 (not default 0xA55A0001)");
    }

    xring_vdsp_mock_dev_destroy(&mock);
}

static void test_256b_smmu_guard_and_pil_cli_api(void)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops, sops;
    submit_spy_ctx_t spy;
    uint32_t aligned = 0u;
    uint32_t ka[XRING_VDSP_PIL_KERNEL_ARGS_COUNT];
    uint8_t good_elf[0x500];
    size_t i;

    /* 1. Pure arithmetic 256B tail-guard alignment & overflow/range boundary matrix. */
    CHECK(xring_vdsp_dmabuf_aligned_size(0u, 4096u, &aligned) == -EINVAL && aligned == 0u,
          "256B guard rejects 0 bytes");
    CHECK(xring_vdsp_dmabuf_aligned_size(4096u, 4096u, NULL) == -EINVAL,
          "256B guard rejects NULL out");
    CHECK(xring_vdsp_dmabuf_aligned_size(4096u, 2048u, &aligned) == -EINVAL &&
          xring_vdsp_dmabuf_aligned_size(4096u, 6000u, &aligned) == -EINVAL &&
          xring_vdsp_dmabuf_aligned_size(4096u, (size_t)XRING_VDSP_HARD_POOL_MAX * 2u, &aligned) == -EINVAL,
          "256B guard rejects invalid non-power-of-two or out-of-range page_size");

    CHECK(xring_vdsp_dmabuf_aligned_size(1u, 4096u, &aligned) == 0 && aligned == 4096u,
          "1 B -> 4096 B (guard=4095 B >= 256 B)");
    CHECK(xring_vdsp_dmabuf_aligned_size(3840u, 4096u, &aligned) == 0 && aligned == 4096u &&
          (aligned - 3840u) == XRING_VDSP_PREFETCH_GUARD_BYTES,
          "3840 B -> 4096 B (exact 256 B tail guard)");
    CHECK(xring_vdsp_dmabuf_aligned_size(3841u, 4096u, &aligned) == 0 && aligned == 8192u &&
          (aligned - 3841u) >= XRING_VDSP_PREFETCH_GUARD_BYTES,
          "3841 B -> 8192 B (cross-page guard)");
    CHECK(xring_vdsp_dmabuf_aligned_size(4096u, 4096u, &aligned) == 0 && aligned == 8192u &&
          (aligned - 4096u) == 4096u,
          "4096 B -> 8192 B (guard >= 256 B eliminates npu_smmu event 0x10)");
    CHECK(xring_vdsp_dmabuf_aligned_size(16384u, 4096u, &aligned) == 0 && aligned == 20480u,
          "16384 B (128x128 denoise) -> 20480 B");
    CHECK(xring_vdsp_dmabuf_aligned_size(12288u, 4096u, &aligned) == 0 && aligned == 16384u,
          "12288 B (64x64 RGB888) -> 16384 B");
    CHECK(xring_vdsp_dmabuf_aligned_size(XRING_VDSP_LUT_TILE8X8_BYTES, 4096u, &aligned) == 0 &&
          aligned == XRING_VDSP_LUT_TILE8X8_BYTES + 4096u,
          "786432 B (512x512 3D LUT) -> 790528 B");
    CHECK(xring_vdsp_dmabuf_aligned_size(16128u, 16384u, &aligned) == 0 && aligned == 16384u &&
          xring_vdsp_dmabuf_aligned_size(16384u, 16384u, &aligned) == 0 && aligned == 32768u,
          "16 KiB page geometry: 16128->16384, 16384->32768");

    CHECK(xring_vdsp_dmabuf_aligned_size(
              (size_t)XRING_VDSP_HARD_POOL_MAX - XRING_VDSP_PREFETCH_GUARD_BYTES,
              4096u, &aligned) == 0 && aligned == XRING_VDSP_HARD_POOL_MAX,
          "max allocatable req_bytes (64 MiB - 256 B) aligns cleanly to 64 MiB");
    CHECK(xring_vdsp_dmabuf_aligned_size(
              (size_t)XRING_VDSP_HARD_POOL_MAX - XRING_VDSP_PREFETCH_GUARD_BYTES + 1u,
              4096u, &aligned) == -ERANGE &&
          xring_vdsp_dmabuf_aligned_size(XRING_VDSP_HARD_POOL_MAX, 4096u, &aligned) == -ERANGE &&
          xring_vdsp_dmabuf_aligned_size((size_t)XRING_VDSP_HARD_POOL_MAX + 1u, 4096u, &aligned) == -ERANGE,
          "req_bytes exceeding 64 MiB after 256 B guard fails closed -ERANGE");

    CHECK(xring_vdsp_dmabuf_aligned_size(SIZE_MAX - 100u, 4096u, &aligned) == -EOVERFLOW &&
          xring_vdsp_dmabuf_aligned_size(SIZE_MAX - 255u, 4096u, &aligned) == -EOVERFLOW &&
          xring_vdsp_dmabuf_aligned_size(SIZE_MAX - 256u, 4096u, &aligned) == -EOVERFLOW &&
          xring_vdsp_dmabuf_aligned_size(SIZE_MAX, 4096u, &aligned) == -EOVERFLOW,
          "size_t addition overflow (SIZE_MAX - 100 .. SIZE_MAX) intercepted with -EOVERFLOW");

    /* 2. Strict 5-tuple --kernel-args parser positive & negative tests. */
    CHECK(xring_vdsp_parse_kernel_args("128,128,128,24,0", ka) == 0 &&
          ka[0] == 128u && ka[1] == 128u && ka[2] == 128u && ka[3] == 24u && ka[4] == 0u,
          "parse_kernel_args valid denoise 5-tuple");
    CHECK(xring_vdsp_parse_kernel_args("64,64,192,0x0,0xFFFFFFFF", ka) == 0 &&
          ka[0] == 64u && ka[1] == 64u && ka[2] == 192u && ka[3] == 0u && ka[4] == UINT32_MAX,
          "parse_kernel_args valid hex + UINT32_MAX 5-tuple");
    CHECK(xring_vdsp_parse_kernel_args("0,0,0,0,0", ka) == 0 &&
          ka[0] == 0u && ka[1] == 0u && ka[2] == 0u && ka[3] == 0u && ka[4] == 0u,
          "parse_kernel_args all-zero 5-tuple");
    {
        static const char * const k_bad_args[] = {
            "",
            "128,128,128,24",
            "128,128,128,24,0,1",
            "128,128,128,24,0,",
            ",128,128,128,24",
            "128,,128,24,0",
            " 128,128,128,24,0",
            "128, 128,128,24,0",
            "128,128,128,24,0 ",
            "-1,128,128,24,0",
            "+128,128,128,24,0",
            "4294967296,1,1,0,0",
            "0x100000000,1,1,0,0",
            "9999999999999999999999999999999999,1,1,0,0",
            "128,128x,128,24,0",
            "0x,1,2,3,4",
            "128;128,128,24,0",
        };
        uint32_t sentinel[XRING_VDSP_PIL_KERNEL_ARGS_COUNT] = {11u, 22u, 33u, 44u, 55u};
        CHECK(xring_vdsp_parse_kernel_args(NULL, sentinel) == -EINVAL &&
              xring_vdsp_parse_kernel_args("1,2,3,4,5", NULL) == -EINVAL,
              "parse_kernel_args rejects NULL pointers");
        for (i = 0u; i < sizeof(k_bad_args) / sizeof(k_bad_args[0]); ++i) {
            memcpy(ka, sentinel, sizeof(ka));
            CHECK(xring_vdsp_parse_kernel_args(k_bad_args[i], ka) < 0 &&
                  memcmp(ka, sentinel, sizeof(ka)) == 0,
                  "parse_kernel_args rejects malformed/overflow string without mutating output");
        }
    }

    /* 3. Live mock DMA-BUF alloc, dirty-page tail zeroing, & raw violation detector sanity. */
    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "256B guard mock init");
    mock.strict_sram_cmd_dispatch = true;
    mock.inject_dirty_dmabuf_byte = 0xA5u;
    xring_vdsp_mock_dev_ops(&mock, &mops);

    {
        int db_fd = -1;
        uint32_t exp_4096 = 0u, exp_3840 = 0u, exp_3841 = 0u;
        CHECK(xring_vdsp_dmabuf_aligned_size(4096u, 0u, &exp_4096) == 0 &&
              xring_vdsp_dmabuf_aligned_size(3840u, 0u, &exp_3840) == 0 &&
              xring_vdsp_dmabuf_aligned_size(3841u, 0u, &exp_3841) == 0,
              "compute host page-size expectations");
        CHECK(xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &db_fd, &aligned, NULL) == 0 &&
              db_fd >= 0 && aligned == exp_4096 && (aligned - 4096u) >= XRING_VDSP_PREFETCH_GUARD_BYTES,
              "dmabuf_alloc(4096) allocates guarded size >= 4352 (8192 on 4K pages)");
        CHECK(mops.close_fn(mops.user_ctx, db_fd) == 0, "close 4096 guarded fd");

        CHECK(xring_vdsp_dmabuf_alloc(NULL, 3840u, &mops, &db_fd, &aligned, NULL) == 0 &&
              db_fd >= 0 && aligned == exp_3840 && (aligned - 3840u) >= XRING_VDSP_PREFETCH_GUARD_BYTES,
              "dmabuf_alloc(3840) fits in 4096 with exact 256 B guard");
        CHECK(mops.close_fn(mops.user_ctx, db_fd) == 0, "close 3840 guarded fd");

        CHECK(xring_vdsp_dmabuf_alloc(NULL, 3841u, &mops, &db_fd, &aligned, NULL) == 0 &&
              db_fd >= 0 && aligned == exp_3841 && (aligned - 3841u) >= XRING_VDSP_PREFETCH_GUARD_BYTES,
              "dmabuf_alloc(3841) crosses to 8192 with >= 256 B guard");
        CHECK(mops.close_fn(mops.user_ctx, db_fd) == 0, "close 3841 guarded fd");

        CHECK(xring_vdsp_dmabuf_alloc(NULL, SIZE_MAX - 100u, &mops, &db_fd, &aligned, NULL) == -EOVERFLOW &&
              db_fd == -1 && aligned == 0u && mock_is_zero_leak(&mock),
              "dmabuf_alloc(SIZE_MAX - 100) intercepted with -EOVERFLOW and zero leak");
    }

    /* Verify submit_and_wait zeroes dirty tail bytes and intercepts SIZE_MAX - 100 before open(). */
    {
        uint8_t s_in[4096], s_out[4096];
        xring_vdsp_submit_req_t sreq;
        xring_vdsp_submit_report_t srep;
        uint64_t opens_before;

        for (i = 0u; i < sizeof(s_in); ++i)
            s_in[i] = (uint8_t)((i * 29u + 3u) & 0xFFu);
        mock.strict_sram_cmd_dispatch = false;
        memset(&sreq, 0, sizeof(sreq));
        sreq.ops = &mops;
        sreq.in_data = s_in;
        sreq.in_len = 4096u;
        sreq.out_data = s_out;
        sreq.out_cap = 4096u;
        sreq.timeout_ms = 250u;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == 0 &&
              srep.submitted_ok &&
              srep.prefetch_guard_bytes == XRING_VDSP_PREFETCH_GUARD_BYTES &&
              srep.in_bytes == 4096u && srep.out_bytes == 4096u &&
              (srep.in_aligned_size - 4096u) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              (srep.out_aligned_size - 4096u) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              memcmp(s_in, s_out, 4096u) == 0 &&
              mock.smmu_prefetch_guard_violations == 0u &&
              mock.tail_guard_nonzero_violations == 0u &&
              mock_is_zero_leak(&mock),
              "submit_and_wait(4096) with dirty 0xA5 pages enforces >=256B zeroed tail guard");

        opens_before = mock.open_calls;
        sreq.in_len = SIZE_MAX - 100u;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EOVERFLOW &&
              srep.used_mock && mock.open_calls == opens_before,
              "submit_and_wait intercepts in_len=SIZE_MAX-100 with -EOVERFLOW (used_mock=true) before open()");
        sreq.in_len = 64u;
        sreq.out_cap = SIZE_MAX - 100u;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EOVERFLOW &&
              srep.used_mock && mock.open_calls == opens_before,
              "submit_and_wait intercepts out_cap=SIZE_MAX-100 with -EOVERFLOW (used_mock=true) before open()");

        /* Negative sanity checks:
         * 1) Raw unguarded 4096B DMA-BUF triggers mock SMMU guard violation (+1)
         * 2) Raw 4096B DMA-BUF with logical size=3840B and dirty 0xA5 tail triggers tail_guard_nonzero (+1)! */
        {
            int hfd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_DMA_HEAP_SYSTEM_PATH, NULL);
            int qfd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
            struct xring_vdsp_dma_heap_alloc_data raw_ad;
            xring_vdsp_dmabuf_map_t raw_map;
            struct xring_vdsp_xvp_task_info *raw_task =
                (struct xring_vdsp_xvp_task_info *)calloc(1u, sizeof(*raw_task));
            CHECK(hfd >= 0 && qfd >= 0 && raw_task != NULL, "raw unguarded sanity setup");
            memset(&raw_ad, 0, sizeof(raw_ad));
            raw_ad.len = 4096u;
            raw_ad.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
            CHECK(mops.ioctl_fn(mops.user_ctx, hfd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &raw_ad) == 0,
                  "raw unguarded 4096B alloc");
            CHECK(mops.close_fn(mops.user_ctx, hfd) == 0, "close raw heap fd");
            CHECK(xring_vdsp_map_dmabuf(qfd, (int)raw_ad.fd, 4096u,
                                        XRING_VDSP_MEM_TYPE_GENERIC, &mops, &raw_map) == 0,
                  "map raw unguarded 4096B dmabuf");
            raw_map.owns_dmabuf_fd = true;
            raw_task->priority = 0u;
            raw_task->wait_time_ms = 100u;
            raw_task->cmds.cmd_type = 0u;
            raw_task->cmds.cmd_num = 1u;
            raw_task->cmds.dsp_cmds[0].buffer_num = 1u;
            raw_task->cmds.dsp_cmds[0].buffer[0].flag = XRING_VDSP_XVP_FLAG_READ;
            raw_task->cmds.dsp_cmds[0].buffer[0].size = 4096u;
            raw_task->cmds.dsp_cmds[0].buffer[0].addr = raw_map.iova;
            CHECK(mops.ioctl_fn(mops.user_ctx, qfd, XRING_VDSP_IOC_ENQUEUE, raw_task) == 0 &&
                  mops.ioctl_fn(mops.user_ctx, qfd, XRING_VDSP_IOC_WAIT, raw_task) == 0 &&
                  mock.smmu_prefetch_guard_violations == 1u,
                  "mock SMMU prefetch guard auditor catches unguarded 4096B buffer (+1 violation)");

            /* Same dirty 4096B page with logical size=3840B: margin>=256B, but tail [3840..4096) is 0xA5! */
            raw_task->msg_id = 0u;
            raw_task->cmds.dsp_cmds[0].buffer[0].size = 3840u;
            CHECK(mops.ioctl_fn(mops.user_ctx, qfd, XRING_VDSP_IOC_ENQUEUE, raw_task) == 0 &&
                  mops.ioctl_fn(mops.user_ctx, qfd, XRING_VDSP_IOC_WAIT, raw_task) == 0 &&
                  mock.smmu_prefetch_guard_violations == 1u &&
                  mock.tail_guard_nonzero_violations == 1u,
                  "mock tail-zeroing auditor catches unzeroed dirty tail [3840..4096) (+1 violation)");

            CHECK(xring_vdsp_unmap_dmabuf(qfd, &raw_map, &mops) == 0 &&
                  mops.close_fn(mops.user_ctx, qfd) == 0 &&
                  mock_is_zero_leak(&mock),
                  "raw unguarded sanity teardown zero-leak");
            free(raw_task);
            mock.smmu_prefetch_guard_violations = 0u;
            mock.tail_guard_nonzero_violations = 0u;
        }
        mock.strict_sram_cmd_dispatch = true;
    }

    /* 4. One-stop PIL regression: open_denoise_3x3 (128x128, 16384B) vs direct C kernel golden! */
    CHECK(build_synth_xtlib_4phdr_elf32(good_elf, sizeof(good_elf), 7u, false, false, false, false, 0x03000060u) == sizeof(good_elf),
          "build valid 4-PHDR ELF for denoise/lut3d PIL regression");
    {
        const uint32_t w = 128u, h = 128u, stride = 128u, thresh = 24u;
        const size_t nbytes = (size_t)w * (size_t)h;
        uint8_t *dn_in = (uint8_t *)malloc(nbytes);
        uint8_t *dn_out = (uint8_t *)calloc(1u, nbytes);
        uint8_t *dn_ref = (uint8_t *)calloc(1u, nbytes);
        xring_vdsp_plugin_args_t pargs;
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;
        uint32_t out_op = 0u, out_rc_u32 = 1u;

        CHECK(dn_in != NULL && dn_out != NULL && dn_ref != NULL, "alloc denoise test planes");
        for (uint32_t y = 0u; y < h; ++y) {
            for (uint32_t x = 0u; x < w; ++x) {
                uint8_t base = (x < 64u) ? (uint8_t)(40u + (y & 31u)) : (uint8_t)(200u - (y & 31u));
                int delta = (int)(((x * 17u + y * 31u) % 29u)) - 14;
                int v = (int)base + delta;
                if (v < 0) v = 0;
                if (v > 255) v = 255;
                dn_in[(size_t)y * stride + x] = (uint8_t)v;
            }
        }
        memset(&pargs, 0, sizeof(pargs));
        pargs.in_buf = dn_in;
        pargs.in_bytes = nbytes;
        pargs.out_buf = dn_ref;
        pargs.out_bytes = nbytes;
        pargs.width = w;
        pargs.height = h;
        pargs.stride = stride;
        pargs.param0 = thresh;
        pargs.param1 = 0u;
        CHECK(xring_vdsp_denoise_exec(&pargs) == 0, "compute host golden denoise_3x3");

        init_spy_ops(&spy, &mops, &sops);
        memset(&preq, 0, sizeof(preq));
        preq.ops = &sops;
        preq.elf_data = good_elf;
        preq.elf_len = sizeof(good_elf);
        preq.entry_name = "open_denoise_3x3";
        preq.priority = 0u;
        preq.timeout_ms = 500u;
        preq.has_kernel_args = true;
        preq.kernel_args[0] = w;
        preq.kernel_args[1] = h;
        preq.kernel_args[2] = stride;
        preq.kernel_args[3] = thresh;
        preq.kernel_args[4] = 0u;
        preq.in_data = dn_in;
        preq.in_len = nbytes;
        preq.out_data = dn_out;
        preq.out_cap = nbytes;

        CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
              prep.run_ok && prep.used_kernel_args &&
              prep.prefetch_guard_bytes == XRING_VDSP_PREFETCH_GUARD_BYTES &&
              prep.in_bytes == nbytes && prep.out_bytes == nbytes &&
              (prep.in_aligned_size - (uint32_t)nbytes) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              (prep.out_aligned_size - (uint32_t)nbytes) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              prep.exec_inline_out_size == 8u &&
              prep.map_count == 3u && prep.unmap_count == 3u &&
              spy.uapi_input_violations == 0u &&
              spy.seen_0x41_in_size == XRING_VDSP_PIL_KERNEL_ARGS_BYTES &&
              spy.seen_0x41_buf_num == 2u &&
              spy.seen_0x41_buf0_flag == XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
              spy.seen_0x41_buf1_flag == XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
              spy.seen_0x41_buf0_size == nbytes &&
              spy.seen_0x41_buf1_size == nbytes &&
              spy.seen_0x41_input_num == 1u && spy.seen_0x41_output_num == 1u &&
              mock.smmu_prefetch_guard_violations == 0u &&
              mock.tail_guard_nonzero_violations == 0u &&
              mock_is_zero_leak(&mock),
              "open_denoise_3x3 one-stop PIL run passes with 256B zeroed guard & exact logical buf sizes");
        out_op = ((uint32_t)prep.exec_inline_out[0]) |
                 ((uint32_t)prep.exec_inline_out[1] << 8) |
                 ((uint32_t)prep.exec_inline_out[2] << 16) |
                 ((uint32_t)prep.exec_inline_out[3] << 24);
        out_rc_u32 = ((uint32_t)prep.exec_inline_out[4]) |
                     ((uint32_t)prep.exec_inline_out[5] << 8) |
                     ((uint32_t)prep.exec_inline_out[6] << 16) |
                     ((uint32_t)prep.exec_inline_out[7] << 24);
        CHECK(out_op == XRING_VDSP_PIL_OP_DENOISE_3X3_ID && out_rc_u32 == 0u &&
              memcmp(dn_out, dn_ref, nbytes) == 0,
              "open_denoise_3x3 PIL output is bit-exact (max_abs_err == 0) vs host golden kernel");

        /* Missing --kernel-args for open_denoise_3x3 returns real plugin ABI ERR_RANGE (-34 -> -EIO). */
        preq.has_kernel_args = false;
        preq.seed = 0x1234u;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
              strcmp(prep.stage, "exec_status") == 0 &&
              prep.exec_cmd_status == (uint32_t)(-34) &&
              prep.unload_ok && mock_is_zero_leak(&mock),
              "open_denoise_3x3 without 20B kernel_args returns real plugin ERR_RANGE (-34) and unloads");

        /* Undersized input for open_denoise_3x3 returns 8B out_data {op_id, -34}. */
        preq.has_kernel_args = true;
        preq.seed = 0u;
        preq.in_len = 1024u;
        preq.out_cap = 1024u;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
              strcmp(prep.stage, "exec_status") == 0 &&
              prep.exec_cmd_status == (uint32_t)(-34) &&
              prep.exec_inline_out_size == 8u &&
              ((uint32_t)prep.exec_inline_out[4] |
               ((uint32_t)prep.exec_inline_out[5] << 8) |
               ((uint32_t)prep.exec_inline_out[6] << 16) |
               ((uint32_t)prep.exec_inline_out[7] << 24)) == (uint32_t)(-34) &&
              prep.unload_ok && mock_is_zero_leak(&mock),
              "open_denoise_3x3 undersized input returns real plugin out_rc == -34");

        free(dn_ref);
        free(dn_out);
        free(dn_in);
    }

    /* 5. One-stop PIL regression: open_lut3d_tile8x8 (64x64 RGB888 + 786,432B aux LUT) vs direct C kernel! */
    {
        const uint32_t w = 64u, h = 64u, stride = 192u;
        const size_t nbytes = (size_t)w * (size_t)h * 3u;
        xring_vdsp_lut3d_t lut;
        uint8_t *tile = (uint8_t *)malloc(XRING_VDSP_LUT_TILE8X8_BYTES);
        uint8_t *l_in = (uint8_t *)malloc(nbytes);
        uint8_t *l_out = (uint8_t *)calloc(1u, nbytes);
        uint8_t *l_ref = (uint8_t *)calloc(1u, nbytes);
        xring_vdsp_plugin_args_t pargs;
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;
        uint32_t out_op = 0u, out_rc_u32 = 1u;

        xring_vdsp_lut3d_init(&lut);
        CHECK(tile != NULL && l_in != NULL && l_out != NULL && l_ref != NULL, "alloc lut3d test buffers");
        CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_WARM_FILMIC, 64u, &lut) == 0 &&
              xring_vdsp_lut3d_to_tile8x8_rgb8(&lut, tile, XRING_VDSP_LUT_TILE8X8_BYTES) == 0,
              "generate warm_filmic 64^3 8x8 tile");
        for (uint32_t idx = 0u; idx < w * h; ++idx) {
            l_in[(size_t)idx * 3u + 0u] = (uint8_t)((idx * 13u + 5u) & 0xFFu);
            l_in[(size_t)idx * 3u + 1u] = (uint8_t)((idx * 29u + 71u) & 0xFFu);
            l_in[(size_t)idx * 3u + 2u] = (uint8_t)((idx * 53u + 149u) & 0xFFu);
        }
        memset(&pargs, 0, sizeof(pargs));
        pargs.in_buf = l_in;
        pargs.in_bytes = nbytes;
        pargs.out_buf = l_ref;
        pargs.out_bytes = nbytes;
        pargs.aux_buf = tile;
        pargs.aux_bytes = XRING_VDSP_LUT_TILE8X8_BYTES;
        pargs.width = w;
        pargs.height = h;
        pargs.stride = stride;
        CHECK(xring_vdsp_plugin_exec(&pargs) == 0, "compute host golden lut3d_tile8x8");

        init_spy_ops(&spy, &mops, &sops);
        memset(&preq, 0, sizeof(preq));
        preq.ops = &sops;
        preq.elf_data = good_elf;
        preq.elf_len = sizeof(good_elf);
        preq.entry_name = "open_lut3d_tile8x8";
        preq.priority = 1u;
        preq.timeout_ms = 500u;
        preq.has_kernel_args = true;
        preq.kernel_args[0] = w;
        preq.kernel_args[1] = h;
        preq.kernel_args[2] = stride;
        preq.kernel_args[3] = 0u;
        preq.kernel_args[4] = 0u;
        preq.in_data = l_in;
        preq.in_len = nbytes;
        preq.out_data = l_out;
        preq.out_cap = nbytes;
        preq.aux_data = tile;
        preq.aux_len = XRING_VDSP_LUT_TILE8X8_BYTES;

        CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
              prep.run_ok && prep.used_kernel_args &&
              prep.in_bytes == nbytes && prep.out_bytes == nbytes &&
              prep.aux_bytes == XRING_VDSP_LUT_TILE8X8_BYTES &&
              (prep.in_aligned_size - (uint32_t)nbytes) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              (prep.out_aligned_size - (uint32_t)nbytes) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              (prep.aux_aligned_size - XRING_VDSP_LUT_TILE8X8_BYTES) >= XRING_VDSP_PREFETCH_GUARD_BYTES &&
              prep.aux_iova != 0u &&
              prep.aux_crc32 == xring_vdsp_crc32(tile, XRING_VDSP_LUT_TILE8X8_BYTES) &&
              prep.map_count == 4u && prep.unmap_count == 4u &&
              prep.exec_inline_out_size == 8u &&
              spy.uapi_input_violations == 0u &&
              spy.seen_0x41_in_size == XRING_VDSP_PIL_KERNEL_ARGS_BYTES &&
              spy.seen_0x41_buf_num == 3u &&
              spy.seen_0x41_buf0_flag == XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
              spy.seen_0x41_buf1_flag == XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
              spy.seen_0x41_buf2_flag == XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
              spy.seen_0x41_buf0_size == nbytes &&
              spy.seen_0x41_buf1_size == nbytes &&
              spy.seen_0x41_buf2_size == XRING_VDSP_LUT_TILE8X8_BYTES &&
              spy.seen_0x41_input_num == 2u && spy.seen_0x41_output_num == 1u &&
              mock.smmu_prefetch_guard_violations == 0u &&
              mock.tail_guard_nonzero_violations == 0u &&
              mock_is_zero_leak(&mock),
              "open_lut3d_tile8x8 one-stop PIL run passes with 3 guarded DMA-BUFs (aux flag=0 INPUT)");
        out_op = ((uint32_t)prep.exec_inline_out[0]) |
                 ((uint32_t)prep.exec_inline_out[1] << 8) |
                 ((uint32_t)prep.exec_inline_out[2] << 16) |
                 ((uint32_t)prep.exec_inline_out[3] << 24);
        out_rc_u32 = ((uint32_t)prep.exec_inline_out[4]) |
                     ((uint32_t)prep.exec_inline_out[5] << 8) |
                     ((uint32_t)prep.exec_inline_out[6] << 16) |
                     ((uint32_t)prep.exec_inline_out[7] << 24);
        CHECK(out_op == XRING_VDSP_PIL_OP_LUT3D_ID && out_rc_u32 == 0u &&
              memcmp(l_out, l_ref, nbytes) == 0,
              "open_lut3d_tile8x8 PIL output is bit-exact (max_abs_err == 0) vs host golden kernel");

        /* API fail-closed negative checks for kernel_args / aux / overflow / defer_unmap with 4 maps. */
        {
            uint64_t opens_before = mock.open_calls;
            preq.ops = &mops;

            preq.has_seed = true;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock.open_calls == opens_before,
                  "pil_run rejects has_kernel_args + has_seed");
            preq.has_seed = false;
            preq.seed = 1u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock.open_calls == opens_before,
                  "pil_run rejects has_kernel_args + non-zero seed");
            preq.seed = 0u;

            preq.aux_data = NULL;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock.open_calls == opens_before,
                  "pil_run rejects aux_len>0 with NULL aux_data");
            preq.aux_data = tile;
            preq.in_len = 0u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock.open_calls == opens_before,
                  "pil_run rejects aux_len>0 without in_len>0");
            preq.in_len = nbytes;
            preq.out_cap = 0u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock.open_calls == opens_before,
                  "pil_run rejects aux_len>0 without out_cap>0");
            preq.out_cap = nbytes;
            preq.aux_len = SIZE_MAX - 100u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EOVERFLOW &&
                  prep.used_mock && mock.open_calls == opens_before,
                  "pil_run intercepts aux_len=SIZE_MAX-100 with -EOVERFLOW (used_mock=true) before open()");
            preq.aux_len = XRING_VDSP_LUT_TILE8X8_BYTES;

            /* Missing aux for open_lut3d_tile8x8 returns real plugin ERR_RANGE (-34) and unloads. */
            preq.aux_data = NULL;
            preq.aux_len = 0u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  strcmp(prep.stage, "exec_status") == 0 &&
                  prep.exec_cmd_status == (uint32_t)(-34) &&
                  prep.unload_ok && mock_is_zero_leak(&mock),
                  "open_lut3d_tile8x8 without aux returns real plugin ERR_RANGE (-34) and unloads");

            /* Restore aux + trigger sync_aux_start error & timeout/-EBUSY during 0x41 -> zero leak! */
            preq.aux_data = tile;
            preq.aux_len = XRING_VDSP_LUT_TILE8X8_BYTES;
            preq.skip_handshake = true;
            mock.inject_cancel_busy = true;
            mock.inject_sync_fail_after = (uint32_t)(mock.sync_calls + 7u); /* fail on sync_aux_start (after pil 2 + in 2 + out 2) */
            mock.inject_sync_err = -EIO;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  strcmp(prep.stage, "sync_aux_start") == 0 &&
                  prep.unload_ok && mock_is_zero_leak(&mock),
                  "sync_aux_start error cleanly unloads PIL and unwinds all 4 maps with zero leak");
            mock.inject_sync_fail_after = (uint32_t)(mock.sync_calls + 8u); /* fail on sync_aux_end */
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  strcmp(prep.stage, "sync_aux_end") == 0 &&
                  prep.unload_ok && mock_is_zero_leak(&mock),
                  "sync_aux_end error cleanly unloads PIL and unwinds all 4 maps with zero leak");
            mock.inject_sync_fail_after = 0u;
            mock.inject_sync_err = 0;

            mock.inject_timeout = true;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
                  prep.timed_out && prep.cancel_busy && prep.unmap_deferred_to_release &&
                  mock_is_zero_leak(&mock),
                  "timeout + -EBUSY with 4 DMA-BUFs (incl. aux) defers unmap safely with zero leak");
            mock.inject_timeout = false;
            mock.inject_cancel_busy = false;
        }

        xring_vdsp_lut3d_free(&lut);
        free(l_ref);
        free(l_out);
        free(l_in);
        free(tile);
    }

    xring_vdsp_mock_dev_destroy(&mock);
}

typedef struct {
    unsigned tid;
    const xring_vdsp_lut3d_t *shared_lut;
    const xring_vdsp_lut3d_q16_t *shared_q16;
    const uint8_t *shared_lut_tile;
    const uint8_t *shared_elf;
    size_t shared_elf_len;
    const uint8_t *shared_pil_elf;
    size_t shared_pil_elf_len;
    xring_vdsp_mock_xvp_dev_t *shared_mock;
    const char *tmp_dir;
} worker_ctx_t;

static void *tsan_worker(void *arg)
{
    const worker_ctx_t *ctx = (const worker_ctx_t *)arg;
    xring_rpmsg_replay_win_t win;
    uint8_t rp[XRING_RPMSG_FRAME_MAX_BYTES];
    uint8_t out_p[32];
    xring_rpmsg_frame_hdr_t fh;
    xring_rpmsg_npu_hdr_t nh, nh2;
    size_t rlen = 0u, plen = 0u;
    char fpath[512];
    unsigned iter;

    xring_rpmsg_replay_init(&win, (uint16_t)(ctx->tid & 15u));
    snprintf(fpath, sizeof(fpath), "%s/tsan_worker_%u.bin", ctx->tmp_dir, ctx->tid);

    for (iter = 1u; iter <= 128u; ++iter) {
        double in_d[3], out_d[3];
        uint8_t r8 = 0u, g8 = 0u, b8 = 0u;
        xring_vdsp_elf_report_t erep;

        in_d[0] = (double)((iter * 13u + ctx->tid * 7u) & 255u) / 255.0;
        in_d[1] = (double)((iter * 29u + ctx->tid * 3u) & 255u) / 255.0;
        in_d[2] = (double)((iter * 43u + ctx->tid * 11u) & 255u) / 255.0;

        CHECK(xring_vdsp_lut3d_eval_f64(ctx->shared_lut, XRING_LUT_INTERP_TETRAHEDRAL, in_d, out_d) == 0, "tsan lut f64");
        CHECK(xring_vdsp_lut3d_eval_q16_u8(
                  ctx->shared_q16, XRING_LUT_INTERP_TETRAHEDRAL,
                  (uint8_t)((iter * 13u + ctx->tid * 7u) & 255u),
                  (uint8_t)((iter * 29u + ctx->tid * 3u) & 255u),
                  (uint8_t)((iter * 43u + ctx->tid * 11u) & 255u),
                  &r8, &g8, &b8) == 0, "tsan lut q16");

        CHECK(xring_vdsp_elf_validate(ctx->shared_elf, ctx->shared_elf_len, NULL, &erep) == 0, "tsan elf validate");

        nh.process_id = 1000u + ctx->tid;
        nh.thread_id = iter;
        nh.cmd = 5u;
        nh.msg_id = iter;
        CHECK(xring_rpmsg_encode_frame(
                  (uint16_t)(ctx->tid & 15u),
                  XRING_RPMSG_FLAG_REQUEST | XRING_RPMSG_FLAG_CRC32_REQUIRED,
                  (uint64_t)iter, &nh, (const uint8_t *)&iter, sizeof(iter),
                  rp, sizeof(rp), &rlen) == 0, "tsan rpmsg enc");
        CHECK(xring_rpmsg_decode_frame(
                  rp, rlen, &win, &fh, &nh2, out_p, sizeof(out_p), &plen) == 0, "tsan rpmsg dec");

        if ((iter & 31u) == 0u) {
            uint8_t *rb = NULL;
            size_t rl = 0u;
            xring_vdsp_dev_ops_t mops;
            xring_vdsp_probe_opts_t popts;
            xring_vdsp_probe_report_t prep;
            CHECK(xring_vdsp_write_file_atomic(fpath, rp, rlen) == 0, "tsan atomic write");
            CHECK(xring_vdsp_read_file_bounded(fpath, 1024u, &rb, &rl) == 0 && rl == rlen, "tsan bounded read");
            free(rb);

            /* Concurrent thread-safe probe + submit_and_wait against shared mock + /dev/null fail-closed. */
            xring_vdsp_mock_dev_ops(ctx->shared_mock, &mops);
            memset(&popts, 0, sizeof(popts));
            popts.ops = &mops;
            popts.mdr_path = XRING_VDSP_XRP_MDR_DEV_PATH;
            CHECK(xring_vdsp_probe_xvp_queue(XRING_VDSP_XVP_QUEUE_DEV_PATH, &popts, &prep) == 0 &&
                  prep.detected_queues == 4u && prep.mdr_present,
                  "tsan concurrent mock xvp_queue probe");
            CHECK(xring_vdsp_probe_xvp_queue("/dev/null", NULL, &prep) == -ENOTTY &&
                  !prep.probed_ok,
                  "tsan concurrent posix /dev/null fail-closed");
            {
                uint8_t s_in[48], s_out[48];
                xring_vdsp_submit_req_t sreq;
                xring_vdsp_submit_report_t srep;
                size_t k;
                for (k = 0u; k < sizeof(s_in); ++k)
                    s_in[k] = (uint8_t)((ctx->tid * 31u + iter + k) & 0xFFu);
                memset(s_out, 0, sizeof(s_out));
                memset(&sreq, 0, sizeof(sreq));
                sreq.ops = &mops;
                sreq.priority = (ctx->tid + iter) & 3u;
                sreq.timeout_ms = 250u;
                sreq.in_data = s_in;
                sreq.in_len = sizeof(s_in);
                sreq.out_data = s_out;
                sreq.out_cap = sizeof(s_out);
                CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == 0 &&
                      srep.submitted_ok && srep.map_count == 2u && srep.unmap_count == 2u &&
                      memcmp(s_in, s_out, sizeof(s_in)) == 0,
                      "tsan concurrent mock xvp_queue submit_and_wait");
            }
            {
                xring_vdsp_handshake_req_t hreq;
                xring_vdsp_handshake_report_t hrep;
                xring_vdsp_pil_run_req_t preq;
                xring_vdsp_pil_run_report_t prep;
                memset(&hreq, 0, sizeof(hreq));
                hreq.ops = &mops;
                hreq.priority = ctx->tid & 3u;
                hreq.timeout_ms = 250u;
                CHECK(xring_vdsp_handshake(&hreq, &hrep) == 0 &&
                      hrep.handshake_ok && hrep.resp_cmd_type == 0x22u,
                      "tsan concurrent mock handshake 0x21->0x22");
                memset(&preq, 0, sizeof(preq));
                preq.ops = &mops;
                preq.elf_data = ctx->shared_pil_elf;
                preq.elf_len = ctx->shared_pil_elf_len;
                preq.priority = ctx->tid & 3u;
                preq.timeout_ms = 250u;
                preq.seed = 0x100u + ctx->tid + iter;
                CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
                      prep.run_ok && prep.register_ok && prep.exec_ok && prep.unload_ok,
                      "tsan concurrent mock PIL lifecycle 0x21->0x31->0x41->0x51");

                /* Also exercise concurrent 20B kernel_args denoise_3x3 with 256B guarded DMA-BUFs. */
                {
                    uint8_t d_in[64], d_out[64];
                    size_t dk;
                    for (dk = 0u; dk < sizeof(d_in); ++dk)
                        d_in[dk] = (uint8_t)((dk * 11u + ctx->tid + iter) & 0xFFu);
                    memset(&preq, 0, sizeof(preq));
                    preq.ops = &mops;
                    preq.elf_data = ctx->shared_pil_elf;
                    preq.elf_len = ctx->shared_pil_elf_len;
                    preq.entry_name = "open_denoise_3x3";
                    preq.priority = ctx->tid & 3u;
                    preq.timeout_ms = 250u;
                    preq.skip_handshake = true;
                    preq.has_kernel_args = true;
                    preq.kernel_args[0] = 8u;
                    preq.kernel_args[1] = 8u;
                    preq.kernel_args[2] = 8u;
                    preq.kernel_args[3] = 24u;
                    preq.kernel_args[4] = 0u;
                    preq.in_data = d_in;
                    preq.in_len = sizeof(d_in);
                    preq.out_data = d_out;
                    preq.out_cap = sizeof(d_out);
                    CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
                          prep.run_ok && prep.used_kernel_args && prep.exec_ok && prep.unload_ok,
                          "tsan concurrent mock PIL kernel_args denoise_3x3");
                }
                /* Also exercise concurrent 3-buffer open_lut3d_tile8x8 (with aux_map + dirty tail). */
                if ((iter & 31u) == 0u && ctx->shared_lut_tile != NULL) {
                    uint8_t l_in[16u * 16u * 3u], l_out[16u * 16u * 3u];
                    size_t lk;
                    for (lk = 0u; lk < sizeof(l_in); ++lk)
                        l_in[lk] = (uint8_t)((lk * 19u + ctx->tid + iter) & 0xFFu);
                    memset(&preq, 0, sizeof(preq));
                    preq.ops = &mops;
                    preq.elf_data = ctx->shared_pil_elf;
                    preq.elf_len = ctx->shared_pil_elf_len;
                    preq.entry_name = "open_lut3d_tile8x8";
                    preq.priority = ctx->tid & 3u;
                    preq.timeout_ms = 250u;
                    preq.skip_handshake = true;
                    preq.has_kernel_args = true;
                    preq.kernel_args[0] = 16u;
                    preq.kernel_args[1] = 16u;
                    preq.kernel_args[2] = 48u;
                    preq.kernel_args[3] = 0u;
                    preq.kernel_args[4] = 0u;
                    preq.in_data = l_in;
                    preq.in_len = sizeof(l_in);
                    preq.out_data = l_out;
                    preq.out_cap = sizeof(l_out);
                    preq.aux_data = ctx->shared_lut_tile;
                    preq.aux_len = XRING_VDSP_LUT_TILE8X8_BYTES;
                    CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
                          prep.run_ok && prep.used_kernel_args &&
                          prep.aux_bytes == XRING_VDSP_LUT_TILE8X8_BYTES &&
                          prep.map_count == 4u && prep.unmap_count == 4u &&
                          prep.exec_ok && prep.unload_ok,
                          "tsan concurrent mock PIL 3-buffer open_lut3d_tile8x8 with aux");
                }
            }
        }
    }
    unlink(fpath);
    return NULL;
}

static void test_concurrent_tsan(const char *tmp_dir)
{
    xring_vdsp_lut3d_t lut;
    xring_vdsp_lut3d_q16_t q16;
    xring_vdsp_mock_xvp_dev_t shared_mock;
    uint8_t *shared_tile = (uint8_t *)malloc(XRING_VDSP_LUT_TILE8X8_BYTES);
    uint8_t elf32[0x400];
    uint8_t pil_elf[0x500];
    size_t len32, pil_len;
    pthread_t th[8];
    worker_ctx_t ctx[8];
    unsigned t;

    mkdir(tmp_dir, 0755);
    xring_vdsp_lut3d_init(&lut);
    xring_vdsp_lut3d_q16_init(&q16);
    CHECK(shared_tile != NULL, "tsan alloc shared lut tile");
    CHECK(xring_vdsp_mock_dev_init(&shared_mock) == 0, "tsan mock init");
    shared_mock.mdr_present = true;
    shared_mock.mdr_status = XRING_VDSP_MDR_STATUS_WORK;
    shared_mock.inject_dirty_dmabuf_byte = 0xA5u;
    CHECK(xring_vdsp_lut3d_generate_preset(XRING_LUT_PRESET_COOL_SLATE, 33u, &lut) == 0, "tsan gen lut");
    CHECK(xring_vdsp_lut3d_to_tile8x8_rgb8(&lut, shared_tile, XRING_VDSP_LUT_TILE8X8_BYTES) == 0,
          "tsan gen 8x8 tile");
    CHECK(xring_vdsp_lut3d_prepare_q16(&lut, &q16) == 0, "tsan prep q16");
    len32 = build_synth_xtensa_elf32(elf32, sizeof(elf32),
                                     0x01000000u, 0x02000000u, 5u, 6u, 0x01000080u, 0x200u);
    pil_len = build_synth_xtlib_4phdr_elf32(pil_elf, sizeof(pil_elf),
                                            7u, false, false, false, false, 0x03000060u);

    for (t = 0u; t < 8u; ++t) {
        ctx[t].tid = t;
        ctx[t].shared_lut = &lut;
        ctx[t].shared_q16 = &q16;
        ctx[t].shared_lut_tile = shared_tile;
        ctx[t].shared_elf = elf32;
        ctx[t].shared_elf_len = len32;
        ctx[t].shared_pil_elf = pil_elf;
        ctx[t].shared_pil_elf_len = pil_len;
        ctx[t].shared_mock = &shared_mock;
        ctx[t].tmp_dir = tmp_dir;
        CHECK(pthread_create(&th[t], NULL, tsan_worker, &ctx[t]) == 0, "pthread_create");
    }
    for (t = 0u; t < 8u; ++t)
        pthread_join(th[t], NULL);

    CHECK(mock_is_zero_leak(&shared_mock) &&
          shared_mock.forbidden_mutating_calls == 0u &&
          shared_mock.smmu_prefetch_guard_violations == 0u &&
          shared_mock.tail_guard_nonzero_violations == 0u &&
          shared_mock.enqueue_calls > 0u && shared_mock.wait_calls > 0u &&
          shared_mock.handshake_calls > 0u && shared_mock.pil_register_calls > 0u &&
          shared_mock.pil_exec_calls > 0u && shared_mock.pil_unload_calls > 0u &&
          shared_mock.map_calls == shared_mock.unmap_calls,
          "tsan shared mock fd, map, submit, handshake, PIL, 256B guard & safety invariants");
    xring_vdsp_mock_dev_destroy(&shared_mock);
    free(shared_tile);
    xring_vdsp_lut3d_q16_free(&q16);
    xring_vdsp_lut3d_free(&lut);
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

static void test_write_file_safe_protection(const char *tmp_dir)
{
    char dir[512], sub[576], in_p[640], in_alias[640], in_hl[640];
    char out_p[640], wmfw_p[640], sram_p[640], renamed_elf[640], renamed_wmfw[640];
    const uint8_t orig_in[] = "LUT_3D_SIZE 2\n";
    const uint8_t pay_a[] = "VDSP_OUT_A";
    const uint8_t pay_b[] = "VDSP_OUT_B";
    const uint8_t elf_hdr[] = {0x7fu, 'E', 'L', 'F', 1, 1, 1, 0};
    const uint8_t wmfw_hdr[] = {'W', 'M', 'F', 'W', 0, 0, 0, 0};
    const char *prot[1];
    xring_vdsp_write_opts_t opts;
    uint8_t *rd = NULL;
    size_t rlen = 0u;

    CHECK(snprintf(dir, sizeof(dir), "%s/safe_io", tmp_dir) < (int)sizeof(dir), "safe_io path");
    CHECK(snprintf(sub, sizeof(sub), "%s/sub", dir) < (int)sizeof(sub), "safe_io sub path");
    (void)mkdir(tmp_dir, 0755);
    (void)mkdir(dir, 0755);
    (void)mkdir(sub, 0755);

    CHECK(snprintf(in_p, sizeof(in_p), "%s/in.cube", dir) < (int)sizeof(in_p), "in path");
    CHECK(snprintf(in_alias, sizeof(in_alias), "%s/sub/../in.cube", dir) < (int)sizeof(in_alias), "alias path");
    CHECK(snprintf(in_hl, sizeof(in_hl), "%s/in_hl.cube", dir) < (int)sizeof(in_hl), "hl path");
    CHECK(snprintf(out_p, sizeof(out_p), "%s/out.xl3d", dir) < (int)sizeof(out_p), "out path");
    CHECK(snprintf(wmfw_p, sizeof(wmfw_p), "%s/base.wmfw", dir) < (int)sizeof(wmfw_p), "wmfw path");
    CHECK(snprintf(sram_p, sizeof(sram_p), "%s/sram.bin", dir) < (int)sizeof(sram_p), "sram path");
    CHECK(snprintf(renamed_elf, sizeof(renamed_elf), "%s/renamed_elf.bin", dir) < (int)sizeof(renamed_elf), "elf path");
    CHECK(snprintf(renamed_wmfw, sizeof(renamed_wmfw), "%s/renamed_wmfw.bin", dir) < (int)sizeof(renamed_wmfw), "rwmfw path");

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(sram_p);
    (void)unlink(renamed_elf); (void)unlink(renamed_wmfw);

    CHECK(xring_vdsp_write_file_atomic(in_p, orig_in, sizeof(orig_in) - 1u) == 0, "seed input");
    CHECK(link(in_p, in_hl) == 0, "link input hardlink");

    memset(&opts, 0, sizeof(opts));
    opts.flags = (1u << 28);
    CHECK(xring_vdsp_write_file_safe(out_p, pay_a, sizeof(pay_a), &opts) == -EINVAL, "bad flags");

    /* Default denies overwrite (-EEXIST), FORCE allows ordinary file */
    CHECK(xring_vdsp_write_file_safe(out_p, pay_a, sizeof(pay_a), NULL) == 0, "first safe write");
    CHECK(xring_vdsp_write_file_safe(out_p, pay_b, sizeof(pay_b), NULL) == -EEXIST, "deny overwrite default");
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_VDSP_WRITE_FLAG_FORCE;
    CHECK(xring_vdsp_write_file_safe(out_p, pay_b, sizeof(pay_b), &opts) == 0, "force overwrite ordinary");
    CHECK(xring_vdsp_read_file_bounded(out_p, 128u, &rd, &rlen) == 0, "read back forced");
    CHECK(rlen == sizeof(pay_b) && memcmp(rd, pay_b, sizeof(pay_b)) == 0, "forced bytes match");
    free(rd); rd = NULL;

    /* Protected input collision refused even with FORCE */
    prot[0] = in_p;
    opts.protected_inputs = prot;
    opts.protected_input_count = 1u;
    CHECK(xring_vdsp_write_file_safe(in_p, pay_b, sizeof(pay_b), &opts) == -EPERM, "refuse exact input");
    CHECK(xring_vdsp_write_file_safe(in_alias, pay_b, sizeof(pay_b), &opts) == -EPERM, "refuse alias input");
    CHECK(xring_vdsp_write_file_safe(in_hl, pay_b, sizeof(pay_b), &opts) == -EPERM, "refuse hardlink input");

    /* Base firmware filenames & headers refused even with FORCE */
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_VDSP_WRITE_FLAG_FORCE;
    CHECK(xring_vdsp_write_file_safe(wmfw_p, pay_a, sizeof(pay_a), &opts) == -EPERM, "refuse wmfw name");
    CHECK(xring_vdsp_write_file_safe(sram_p, pay_a, sizeof(pay_a), &opts) == -EPERM, "refuse sram.bin name");
    CHECK(xring_vdsp_write_file_atomic(renamed_elf, elf_hdr, sizeof(elf_hdr)) == 0, "seed elf");
    CHECK(xring_vdsp_write_file_atomic(renamed_wmfw, wmfw_hdr, sizeof(wmfw_hdr)) == 0, "seed wmfw");
    CHECK(xring_vdsp_write_file_safe(renamed_elf, pay_b, sizeof(pay_b), &opts) == -EPERM, "refuse elf magic");
    CHECK(xring_vdsp_write_file_safe(renamed_wmfw, pay_b, sizeof(pay_b), &opts) == -EPERM, "refuse wmfw magic");
    CHECK(xring_vdsp_read_file_bounded(renamed_elf, 128u, &rd, &rlen) == 0, "verify elf intact");
    CHECK(rlen == sizeof(elf_hdr) && memcmp(rd, elf_hdr, sizeof(elf_hdr)) == 0, "elf bytes intact");
    free(rd); rd = NULL;

    (void)unlink(in_p); (void)unlink(in_hl); (void)unlink(out_p);
    (void)unlink(wmfw_p); (void)unlink(sram_p);
    (void)unlink(renamed_elf); (void)unlink(renamed_wmfw);
    (void)rmdir(sub); (void)rmdir(dir);
}

static void test_p1_01_02_03_protocol_and_smoke_contracts(void)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    xring_vdsp_submit_req_t sreq;
    xring_vdsp_submit_report_t srep;
    uint8_t in64[64], out64[64];
    uint8_t elf[0x500];
    size_t i;

    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "p1_01_03 mock init");
    xring_vdsp_mock_dev_ops(&mock, &mops);
    for (i = 0u; i < sizeof(in64); ++i)
        in64[i] = (uint8_t)((i * 41u + 9u) & 0xFFu);

    /* P1-01: Generic XRP reply verification rejects cmd_num!=1, cmd_type mismatch,
     *        cmd_status!=0, short inline, bad magic, inline_status!=0, bad valid_len,
     *        and CRC mismatch, wiping caller out_data and keeping out_bytes == 0. */
    memset(&sreq, 0, sizeof(sreq));
    sreq.ops = &mops;
    sreq.in_data = in64;
    sreq.in_len = sizeof(in64);
    sreq.out_data = out64;
    sreq.out_cap = sizeof(out64);
    sreq.timeout_ms = 250u;

    /* 1a. Multi-command reply (cmd_num=2) rejected with -EPROTO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_cmd_num = 2u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u &&
          strcmp(srep.stage, "wait_reply") == 0 && mock_is_zero_leak(&mock),
          "P1-01: reply cmd_num=2 rejected with -EPROTO");
    mock.inject_reply_cmd_num = 0u;

    /* 1b. Reply cmd_type mismatch rejected with -EPROTO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_cmd_type_override = true;
    mock.inject_reply_cmd_type = 0x99u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_cmd_type") == 0 && mock_is_zero_leak(&mock),
          "P1-01: reply cmd_type mismatch rejected and wipes output");
    mock.inject_reply_cmd_type_override = false;

    /* 1c. Non-zero cmd_status rejected with -EIO and prevents output publish */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_cmd_status = 7u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EIO &&
          !srep.submitted_ok && srep.cmd_status == 7u && srep.out_bytes == 0u &&
          out64[0] == 0u && strcmp(srep.stage, "reply_status") == 0 &&
          mock_is_zero_leak(&mock),
          "P1-01: non-zero cmd_status rejected with -EIO and no output published");
    mock.inject_reply_cmd_status = 0u;

    /* 1d. Short inline envelope rejected with -EPROTO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_short_inline = true;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_envelope") == 0 && mock_is_zero_leak(&mock),
          "P1-01: short inline envelope rejected with -EPROTO");
    mock.inject_reply_short_inline = false;

    /* 1e. Bad inline magic rejected with -EPROTO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_inline_magic = 0xDEADBEEFu;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_magic") == 0 && mock_is_zero_leak(&mock),
          "P1-01: bad inline magic rejected with -EPROTO");
    mock.inject_reply_inline_magic = 0u;

    /* 1f. Non-zero inline status word rejected with -EIO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_inline_status = 3u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EIO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_inline_status") == 0 && mock_is_zero_leak(&mock),
          "P1-01: non-zero inline status word rejected with -EIO");
    mock.inject_reply_inline_status = 0u;

    /* 1g. Oversized or truncated valid_len rejected with -EPROTO */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_valid_len_override = true;
    mock.inject_reply_valid_len = 65u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_len") == 0 && mock_is_zero_leak(&mock),
          "P1-01: valid_len > out_cap rejected with -EPROTO");
    mock.inject_reply_valid_len = 32u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EPROTO &&
          !srep.submitted_ok && srep.out_bytes == 0u && out64[0] == 0u &&
          strcmp(srep.stage, "reply_len") == 0 && mock_is_zero_leak(&mock),
          "P1-01: truncated valid_len < in_len rejected with -EPROTO");
    mock.inject_reply_valid_len_override = false;

    /* 1h. CRC-32 mismatch rejected with -EBADMSG and wipes out_data */
    memset(out64, 0xEE, sizeof(out64));
    mock.inject_reply_bad_crc = true;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EBADMSG &&
          !srep.submitted_ok && srep.out_bytes == 0u && srep.out_crc32 == 0u &&
          out64[0] == 0u && strcmp(srep.stage, "reply_crc") == 0 &&
          mock_is_zero_leak(&mock),
          "P1-01: output CRC mismatch rejected with -EBADMSG and wipes output");
    mock.inject_reply_bad_crc = false;

    /* 1i. Smaller out_cap than in_len rejected up front with -ERANGE (no truncation) */
    sreq.out_cap = 32u;
    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ERANGE &&
          !srep.submitted_ok && strcmp(srep.stage, "validate") == 0 &&
          mock_is_zero_leak(&mock),
          "P1-01: out_cap < in_len rejected up front with -ERANGE");
    sreq.out_cap = sizeof(out64);

    /* P1-03: PIL Smoke bufferless probe vs exact equal-length <= 65536 data op (reject 65537!). */
    mock.strict_sram_cmd_dispatch = true;
    CHECK(build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, false, 0x03000060u) == sizeof(elf),
          "P1-03: build 4-PHDR ELF for smoke checks");
    {
        uint8_t *buf_max = (uint8_t *)malloc(65537u);
        uint8_t *out_max = (uint8_t *)calloc(1u, 65537u);
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;
        uint64_t opens_before;

        CHECK(buf_max != NULL && out_max != NULL, "P1-03: alloc 65537B buffers");
        if (buf_max && out_max) {
            for (i = 0u; i < 65537u; ++i)
                buf_max[i] = (uint8_t)((i * 19u + 5u) & 0xFFu);

            /* 3a. Exact 65536B boundary PASSES with full byte-for-byte XOR integrity */
            memset(&preq, 0, sizeof(preq));
            preq.ops = &mops;
            preq.elf_data = elf;
            preq.elf_len = sizeof(elf);
            preq.entry_name = "open_pil_smoke";
            preq.seed = 0x11223344u;
            preq.in_data = buf_max;
            preq.in_len = 65536u;
            preq.out_data = out_max;
            preq.out_cap = 65536u;
            preq.timeout_ms = 500u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 &&
                  prep.run_ok && prep.exec_ok && prep.in_bytes == 65536u &&
                  prep.out_bytes == 65536u && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke exact 65536B data op succeeds");
            {
                bool all_match = true;
                for (i = 0u; i < 65536u; ++i) {
                    if (out_max[i] != (uint8_t)(buf_max[i] ^ (uint8_t)((0x44u + (i & 0xFFu)) & 0xFFu))) {
                        all_match = false;
                        break;
                    }
                }
                CHECK(all_match, "P1-03: all 65536 output bytes match XOR expectation");
            }

            /* 3b. 65537B REJECTED up front (-ERANGE) on open_pil_smoke before open()! */
            opens_before = mock.open_calls;
            preq.in_len = 65537u;
            preq.out_cap = 65537u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -ERANGE &&
                  !prep.run_ok && prep.out_bytes == 0u &&
                  mock.open_calls == opens_before && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke rejects 65537B with -ERANGE before open()");

            /* 3c. Even with custom entry_name bypassing host name check, mock 0x41 rejects 65537B! */
            memset(out_max, 0xCC, 65537u);
            preq.entry_name = "custom_smoke_alias";
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  !prep.run_ok && !prep.exec_ok && prep.exec_cmd_status != 0u &&
                  prep.out_bytes == 0u && out_max[0] == 0u &&
                  strcmp(prep.stage, "exec_status") == 0 && mock_is_zero_leak(&mock),
                  "P1-03: mock 0x41 smoke handler rejects 65537B without silent truncation");

            /* 3d. Unequal input/output lengths rejected both on open_pil_smoke and custom alias */
            preq.entry_name = "open_pil_smoke";
            preq.in_len = 128u;
            preq.out_cap = 64u;
            opens_before = mock.open_calls;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL &&
                  mock.open_calls == opens_before && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke rejects unequal in_len=128 != out_cap=64");
            preq.entry_name = "custom_smoke_alias";
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  prep.exec_cmd_status != 0u && prep.out_bytes == 0u &&
                  mock_is_zero_leak(&mock),
                  "P1-03: mock 0x41 smoke rejects unequal in_len=128 != out_cap=64");

            /* 3e. One-sided buffer (1-buffer) rejected on both open_pil_smoke and custom alias */
            preq.entry_name = "open_pil_smoke";
            preq.in_data = buf_max;
            preq.in_len = 64u;
            preq.out_data = NULL;
            preq.out_cap = 0u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke rejects input-only 1-buffer request");
            preq.entry_name = "custom_smoke_alias";
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  prep.exec_cmd_status != 0u && mock_is_zero_leak(&mock),
                  "P1-03: mock 0x41 smoke rejects 1-buffer request");

            preq.entry_name = "open_pil_smoke";
            preq.in_data = NULL;
            preq.in_len = 0u;
            preq.out_data = out_max;
            preq.out_cap = 64u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke rejects output-only 1-buffer request");

            /* 3f. 3-buffer (--aux) rejected on open_pil_smoke and custom alias */
            preq.in_data = buf_max;
            preq.in_len = 64u;
            preq.out_data = out_max;
            preq.out_cap = 64u;
            preq.aux_data = buf_max;
            preq.aux_len = 64u;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EINVAL && mock_is_zero_leak(&mock),
                  "P1-03: open_pil_smoke rejects 3-buffer (aux) request");
            preq.entry_name = "custom_smoke_alias";
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
                  prep.exec_cmd_status != 0u && mock_is_zero_leak(&mock),
                  "P1-03: mock 0x41 smoke rejects 3-buffer request");
        }
        free(out_max);
        free(buf_max);
    }

    xring_vdsp_mock_dev_destroy(&mock);
}

typedef struct {
    xring_vdsp_mock_xvp_dev_t *mock;
    xring_vdsp_dev_ops_t       inner;
    bool                       clear_timeout_after_0x31_drain;
    bool                       arm_zero_msg_id_after_0x31_wait;
} b1_oneshot_ctx_t;

static int b1_oneshot_open(void *ctx, const char *path, xring_vdsp_dev_node_info_t *opt_info)
{
    b1_oneshot_ctx_t *c = (b1_oneshot_ctx_t *)ctx;
    return c->inner.open_chr_fn(c->inner.user_ctx, path, opt_info);
}

static int b1_oneshot_close(void *ctx, int fd)
{
    b1_oneshot_ctx_t *c = (b1_oneshot_ctx_t *)ctx;
    return c->inner.close_fn(c->inner.user_ctx, fd);
}

static int b1_oneshot_mmap(void *ctx, int fd, size_t len, void **out_addr)
{
    b1_oneshot_ctx_t *c = (b1_oneshot_ctx_t *)ctx;
    return c->inner.mmap_fn(c->inner.user_ctx, fd, len, out_addr);
}

static int b1_oneshot_munmap(void *ctx, void *addr, size_t len)
{
    b1_oneshot_ctx_t *c = (b1_oneshot_ctx_t *)ctx;
    return c->inner.munmap_fn(c->inner.user_ctx, addr, len);
}

static int b1_oneshot_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    b1_oneshot_ctx_t *c = (b1_oneshot_ctx_t *)ctx;
    int rc = c->inner.ioctl_fn(c->inner.user_ctx, fd, req, arg);
    if (rc == 0 && req == XRING_VDSP_IOC_WAIT && arg) {
        const struct xring_vdsp_xvp_task_info *ti = (const struct xring_vdsp_xvp_task_info *)arg;
        if (ti->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER) {
            if (c->clear_timeout_after_0x31_drain) {
                c->mock->inject_timeout = false;
                c->mock->inject_cancel_busy = false;
                c->mock->inject_cancel_busy_drain_ok = false;
                c->clear_timeout_after_0x31_drain = false;
            }
            if (c->arm_zero_msg_id_after_0x31_wait) {
                c->mock->inject_zero_msg_id_enqueued = true;
                c->arm_zero_msg_id_after_0x31_wait = false;
            }
        }
    }
    return rc;
}

typedef struct {
    pthread_mutex_t lock;
    const char     *tmp_dir;
    uint32_t        seq;
    uint32_t        next_msg_id;
    uint32_t        last_in_len;
    int             last_dmabuf_fd;
    bool            inject_timeout;
    bool            inject_cancel_busy;
    bool            inject_close_fd_on_wait;
    bool            inject_close_heap_on_alloc;
    bool            inject_close_dmabuf_on_alloc;
    bool            inject_close_xvp_on_unmap;
    bool            inject_reuse_dmabuf_on_unmap;
    int             reused_dmabuf_fd;
    uint32_t        inject_bad_iova;
    int             inject_unmap_err;
    int             inject_munmap_err;
} hybrid_posix_ctx_t;

static int hybrid_posix_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    hybrid_posix_ctx_t *h = (hybrid_posix_ctx_t *)ctx;

    if (req == XRING_VDSP_DMA_HEAP_IOC_ALLOC) {
        struct xring_vdsp_dma_heap_alloc_data *ad =
            (struct xring_vdsp_dma_heap_alloc_data *)arg;
        char path[512];
        uint32_t id;
        int dfd;
        if (!ad || ad->len == 0u)
            return -EINVAL;
        pthread_mutex_lock(&h->lock);
        id = ++h->seq;
        pthread_mutex_unlock(&h->lock);
        if (snprintf(path, sizeof(path), "%s/hposix_dmabuf_%u.tmp", h->tmp_dir, id) >= (int)sizeof(path))
            return -ENAMETOOLONG;
        dfd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (dfd < 0)
            return (errno > 0) ? -errno : -EIO;
        (void)unlink(path);
        if (ftruncate(dfd, (off_t)ad->len) != 0) {
            int err = (errno > 0) ? -errno : -EIO;
            close(dfd);
            return err;
        }
        {
            bool close_heap = false;
            bool close_dmabuf = false;
            pthread_mutex_lock(&h->lock);
            h->last_dmabuf_fd = dfd;
            close_heap = h->inject_close_heap_on_alloc;
            if (close_heap)
                h->inject_close_heap_on_alloc = false;
            close_dmabuf = h->inject_close_dmabuf_on_alloc;
            if (close_dmabuf)
                h->inject_close_dmabuf_on_alloc = false;
            pthread_mutex_unlock(&h->lock);
            if (close_heap)
                (void)close(fd);
            if (close_dmabuf)
                (void)close(dfd);
        }
        ad->fd = (uint32_t)dfd;
        return 0;
    }
    if (req == XRING_VDSP_DMA_BUF_IOC_SYNC)
        return 0;
    if (req == XRING_VDSP_IOC_MAP) {
        struct xring_vdsp_xvp_memmap_info *mi = (struct xring_vdsp_xvp_memmap_info *)arg;
        uint32_t id;
        uint32_t bad_iova;
        if (!mi)
            return -EINVAL;
        pthread_mutex_lock(&h->lock);
        id = ++h->seq;
        bad_iova = h->inject_bad_iova;
        pthread_mutex_unlock(&h->lock);
        mi->da = (bad_iova != 0u) ? bad_iova : (0x81000000u + (id & 0x0FFFu) * 0x10000u);
        return 0;
    }
    if (req == XRING_VDSP_IOC_UNMAP) {
        const struct xring_vdsp_xvp_memmap_info *um =
            (const struct xring_vdsp_xvp_memmap_info *)arg;
        int uerr = 0;
        bool close_xvp = false;
        bool reuse_db = false;
        int db_fd = -1;
        if (!um || um->fd < 0)
            return 0;
        pthread_mutex_lock(&h->lock);
        uerr = h->inject_unmap_err;
        close_xvp = h->inject_close_xvp_on_unmap;
        if (close_xvp)
            h->inject_close_xvp_on_unmap = false;
        reuse_db = h->inject_reuse_dmabuf_on_unmap;
        if (reuse_db) {
            h->inject_reuse_dmabuf_on_unmap = false;
            db_fd = h->last_dmabuf_fd;
        }
        pthread_mutex_unlock(&h->lock);
        if (close_xvp)
            (void)close(fd);
        if (reuse_db && db_fd >= 0) {
            int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (nfd >= 0 && nfd != db_fd) {
                int dfd = dup2(nfd, db_fd);
                (void)close(nfd);
                nfd = dfd;
            }
            pthread_mutex_lock(&h->lock);
            h->reused_dmabuf_fd = nfd;
            pthread_mutex_unlock(&h->lock);
        }
        return uerr;
    }
    if (req == XRING_VDSP_IOC_ENQUEUE) {
        struct xring_vdsp_xvp_task_info *ti = (struct xring_vdsp_xvp_task_info *)arg;
        if (!ti)
            return -EINVAL;
        pthread_mutex_lock(&h->lock);
        ti->msg_id = ++h->next_msg_id;
        h->last_in_len = (ti->cmds.dsp_cmds[0].buffer_num >= 2u)
            ? ti->cmds.dsp_cmds[0].buffer[0].size : 0u;
        pthread_mutex_unlock(&h->lock);
        return 0;
    }
    if (req == XRING_VDSP_IOC_WAIT) {
        struct xring_vdsp_xvp_task_info *ti = (struct xring_vdsp_xvp_task_info *)arg;
        bool do_close, do_to;
        uint32_t vlen, zcrc = 0u;
        if (!ti)
            return -EINVAL;
        pthread_mutex_lock(&h->lock);
        do_close = h->inject_close_fd_on_wait;
        do_to = h->inject_timeout;
        vlen = h->last_in_len;
        if (do_close)
            h->inject_close_fd_on_wait = false;
        pthread_mutex_unlock(&h->lock);
        if (do_close) {
            (void)close(fd);
            return -ETIMEDOUT;
        }
        if (do_to)
            return -ETIMEDOUT;
        if (vlen > 0u && vlen <= 256u) {
            uint8_t zeros[256];
            memset(zeros, 0, sizeof(zeros));
            zcrc = xring_vdsp_crc32(zeros, (size_t)vlen);
        } else {
            vlen = 0u;
        }
        ti->cmds.cmd_type = XRING_VDSP_CMD_TYPE_OPEN_DIAG;
        ti->cmds.cmd_num = 1u;
        ti->cmds.dsp_cmds[0].status = 0u;
        ti->cmds.dsp_cmds[0].out_data_size = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
        wr_le32(ti->cmds.dsp_cmds[0].out_data + 0u, XRING_VDSP_XRP_INLINE_MAGIC);
        wr_le32(ti->cmds.dsp_cmds[0].out_data + 4u, 0u);
        wr_le32(ti->cmds.dsp_cmds[0].out_data + 8u, vlen);
        wr_le32(ti->cmds.dsp_cmds[0].out_data + 12u, zcrc);
        return 0;
    }
    if (req == XRING_VDSP_IOC_CANCEL) {
        struct xring_vdsp_xvp_task_cancel *can = (struct xring_vdsp_xvp_task_cancel *)arg;
        bool busy;
        if (!can)
            return -EINVAL;
        pthread_mutex_lock(&h->lock);
        busy = h->inject_cancel_busy;
        pthread_mutex_unlock(&h->lock);
        if (busy) {
            can->status = 1u;
            return -EBUSY;
        }
        can->status = 0u;
        return 0;
    }
    return -ENOTTY;
}

static int hybrid_posix_munmap(void *ctx, void *addr, size_t len)
{
    hybrid_posix_ctx_t *h = (hybrid_posix_ctx_t *)ctx;
    int err;
    xring_vdsp_dev_ops_t pops;
    pthread_mutex_lock(&h->lock);
    err = h->inject_munmap_err;
    pthread_mutex_unlock(&h->lock);
    if (err != 0)
        return err;
    xring_vdsp_posix_dev_ops(&pops);
    return pops.munmap_fn(NULL, addr, len);
}

typedef struct {
    const xring_vdsp_dev_ops_t *pops;
    const int                  *fds;
    size_t                      start;
    size_t                      end;
    int                         first_err;
} b2_close_worker_t;

static void *b2_concurrent_close_thread(void *arg)
{
    b2_close_worker_t *w = (b2_close_worker_t *)arg;
    size_t i;
    for (i = w->start; i < w->end; ++i) {
        int rc = w->pops->close_fn(NULL, w->fds[i]);
        if (rc != 0 && w->first_err == 0)
            w->first_err = rc;
    }
    return NULL;
}

/* ---- baseline.2 B2/B3 deterministic interleaving & fault-injection helpers ---- */

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t  cv;
    atomic_bool     fail_realloc;
    atomic_uint     realloc_fail_hits;
    bool            pause_once;
    bool            paused;
    bool            resume;
    size_t          observed_batch_count;
} b2_interleave_ctx_t;

static void *b2_test_realloc_hook(void *ctx, void *ptr, size_t size)
{
    b2_interleave_ctx_t *ic = (b2_interleave_ctx_t *)ctx;
    if (atomic_load(&ic->fail_realloc)) {
        atomic_fetch_add(&ic->realloc_fail_hits, 1u);
        return NULL;
    }
    return realloc(ptr, size);
}

static void b2_on_drain_unlocked_hook(void *ctx, size_t batch_count)
{
    b2_interleave_ctx_t *ic = (b2_interleave_ctx_t *)ctx;
    pthread_mutex_lock(&ic->lock);
    if (ic->pause_once) {
        ic->pause_once = false;
        ic->paused = true;
        ic->observed_batch_count = batch_count;
        pthread_cond_broadcast(&ic->cv);
        while (!ic->resume)
            pthread_cond_wait(&ic->cv, &ic->lock);
    }
    pthread_mutex_unlock(&ic->lock);
}

typedef struct {
    const xring_vdsp_dev_ops_t *pops;
    int                         rc;
    uint32_t                    rem;
} b2_reclaim_thread_arg_t;

static void *b2_reclaim_worker(void *arg)
{
    b2_reclaim_thread_arg_t *ra = (b2_reclaim_thread_arg_t *)arg;
    ra->rc = xring_vdsp_retry_deferred_reclaim(ra->pops, &ra->rem);
    return NULL;
}

typedef struct {
    atomic_uint close_calls;
    atomic_uint reused_close_calls;
    int         orig_fd;
    int         reused_fd;
    uint64_t    reused_dev;
    uint64_t    reused_ino;
    bool        reuse_on_first_close;
    int         inject_err;
} b3_reuse_fd_hook_ctx_t;

static int b3_posix_close_dmabuf_hook(void *ctx, int fd)
{
    b3_reuse_fd_hook_ctx_t *rc = (b3_reuse_fd_hook_ctx_t *)ctx;
    unsigned n = atomic_fetch_add(&rc->close_calls, 1u);
    if (n > 0u && fd == rc->reused_fd)
        atomic_fetch_add(&rc->reused_close_calls, 1u);
    if (n == 0u && rc->reuse_on_first_close) {
        int nfd;
        struct stat st;
        rc->orig_fd = fd;
        /* Mirror Linux close(2): kernel releases the fd slot even before returning EIO. */
        (void)close(fd);
        nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nfd >= 0 && nfd != fd) {
            int dfd = dup2(nfd, fd);
            (void)close(nfd);
            nfd = dfd;
        }
        rc->reused_fd = nfd;
        memset(&st, 0, sizeof(st));
        if (nfd >= 0 && fstat(nfd, &st) == 0) {
            rc->reused_dev = (uint64_t)st.st_dev;
            rc->reused_ino = (uint64_t)st.st_ino;
        }
        return rc->inject_err;
    }
    errno = 0;
    return (close(fd) == 0) ? 0 : ((errno > 0) ? -errno : -EIO);
}

typedef struct {
    xring_vdsp_dev_ops_t  inner;
    xring_vdsp_mock_xvp_dev_t *mock;
    int                   heap_close_err;
    int                   dmabuf_close_err;
    int                   queue_close_err;
    bool                  arm_realloc_fail_on_ioctl;
    b2_interleave_ctx_t  *realloc_ctx;
    uint32_t              heap_close_calls;
    uint32_t              dmabuf_close_calls;
    uint32_t              queue_close_calls;
} b3_custom_fault_ctx_t;

static int b3_custom_open(void *ctx, const char *path, xring_vdsp_dev_node_info_t *opt_info)
{
    b3_custom_fault_ctx_t *c = (b3_custom_fault_ctx_t *)ctx;
    return c->inner.open_chr_fn(c->inner.user_ctx, path, opt_info);
}

static int b3_custom_close(void *ctx, int fd)
{
    b3_custom_fault_ctx_t *c = (b3_custom_fault_ctx_t *)ctx;
    if (fd >= 900 && fd < 964) {
        c->heap_close_calls++;
        if (c->heap_close_err != 0) {
            /* Release mock heap slot like Linux close(2) while reporting close error. */
            (void)c->inner.close_fn(c->inner.user_ctx, fd);
            return c->heap_close_err;
        }
    } else if (fd >= 1000 && fd < 1064) {
        c->dmabuf_close_calls++;
        if (c->dmabuf_close_err != 0)
            return c->dmabuf_close_err;
    } else if (fd >= 700 && fd < 764) {
        c->queue_close_calls++;
        if (c->queue_close_err != 0)
            return c->queue_close_err;
    }
    return c->inner.close_fn(c->inner.user_ctx, fd);
}

static int b3_custom_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    b3_custom_fault_ctx_t *c = (b3_custom_fault_ctx_t *)ctx;
    if (c->arm_realloc_fail_on_ioctl && c->realloc_ctx && req == XRING_VDSP_IOC_ENQUEUE) {
        atomic_store(&c->realloc_ctx->fail_realloc, true);
        c->arm_realloc_fail_on_ioctl = false;
    }
    return c->inner.ioctl_fn(c->inner.user_ctx, fd, req, arg);
}

static int b3_custom_mmap(void *ctx, int fd, size_t len, void **out_addr)
{
    b3_custom_fault_ctx_t *c = (b3_custom_fault_ctx_t *)ctx;
    return c->inner.mmap_fn(c->inner.user_ctx, fd, len, out_addr);
}

static int b3_custom_munmap(void *ctx, void *addr, size_t len)
{
    b3_custom_fault_ctx_t *c = (b3_custom_fault_ctx_t *)ctx;
    return c->inner.munmap_fn(c->inner.user_ctx, addr, len);
}

static void test_p1_04_05_06_lifecycle_rollback_and_pil_precheck(const char *tmp_dir)
{
    xring_vdsp_mock_xvp_dev_t mock;
    xring_vdsp_dev_ops_t mops;
    uint8_t elf[0x500];
    uint8_t in_buf[64];
    uint8_t out_buf[64];
    size_t i;

    for (i = 0u; i < sizeof(in_buf); ++i)
        in_buf[i] = (uint8_t)((i * 19u + 7u) & 0xFFu);
    CHECK(build_synth_xtlib_4phdr_elf32(elf, sizeof(elf), 7u, false, false, false, false, 0x03000060u) ==
              sizeof(elf),
          "P1-04/05/06: build valid 4-PHDR synthetic Xtensa ELF");

    CHECK(xring_vdsp_mock_dev_init(&mock) == 0, "P1-04/05/06: mock init");
    xring_vdsp_mock_dev_ops(&mock, &mops);

    /* ---- P1-04: Multi-queue deferred reclamation + PIL buffer/slot lifecycle sync ---- */
    {
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;
        xring_vdsp_submit_req_t sreq;
        xring_vdsp_submit_report_t srep;
        int qfd_keep;

        memset(&preq, 0, sizeof(preq));
        preq.ops = &mops;
        preq.elf_data = elf;
        preq.elf_len = sizeof(elf);
        preq.entry_name = "open_pil_smoke";
        preq.in_data = in_buf;
        preq.in_len = sizeof(in_buf);
        preq.out_data = out_buf;
        preq.out_cap = sizeof(out_buf);

        /* 4a. Single-queue skip_unload defers pil_map cleanly to queue_release (0 PIL-unmap violations). */
        preq.skip_unload = true;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == 0 && prep.run_ok &&
              prep.register_ok && !prep.unload_attempted && !prep.unload_ok &&
              prep.unmap_deferred_to_release && !prep.deferred_release_pending &&
              prep.map_count == 3u && prep.unmap_count == 2u &&
              mock.kernel_release_unmaps >= 1u && mock.kernel_release_unloaded_pils >= 1u &&
              mock_is_zero_leak(&mock),
              "P1-04: single-queue skip_unload defers pil_map to queue_release with zero violations");
        preq.skip_unload = false;

        /* 4b. Single-queue 0x51 unload failure defers pil_map cleanly to queue_release. */
        mock.inject_pil_unload_status = 7u;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO && !prep.run_ok &&
              prep.register_ok && prep.unload_attempted && !prep.unload_ok &&
              strcmp(prep.stage, "unload_status") == 0 &&
              prep.unmap_deferred_to_release && !prep.deferred_release_pending &&
              prep.map_count == 3u && prep.unmap_count == 2u &&
              mock_is_zero_leak(&mock),
              "P1-04: single-queue 0x51 unload failure defers pil_map cleanly without unmapping live PIL");
        mock.inject_pil_unload_status = 0u;

        /*
         * 4c. Combined dual-queue + unload failure + CANCEL -EBUSY + last descriptor close:
         *     Hold qfd_keep open across three failing operations (unload status fail, unload
         *     timeout/CANCEL -EBUSY, and generic submit timeout/CANCEL -EBUSY); verify all
         *     deferred records and PIL buffers stay live & tracked until qfd_keep closes last.
         */
        qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1,
              "P1-04: open secondary queue fd qfd_keep");

        /* Op 1: PIL 0x51 unload fails while qfd_keep is open -> pil_map retained in coordinator. */
        mock.inject_pil_unload_status = 5u;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -EIO &&
              prep.register_ok && !prep.unload_ok &&
              prep.unmap_deferred_to_release && prep.deferred_release_pending &&
              prep.deferred_pending_count == 1u &&
              prep.map_count == 3u && prep.unmap_count == 2u &&
              mock.open_queue_fds == 1 && mock.loaded_pil_slots == 1 &&
              mock.mapped_dmabufs == 1 && mock.open_dmabuf_fds == 1 &&
              mock.close_while_mapped_violations == 0u &&
              mock.unmap_while_pil_loaded_violations == 0u &&
              xring_vdsp_deferred_reclaim_count(&mops) == 1u,
              "P1-04: dual-queue unload failure retains pil_map deferred record until last fd closes");
        mock.inject_pil_unload_status = 0u;

        /* Op 2: PIL 0x51 unload hangs -> timeout + CANCEL -EBUSY while qfd_keep is open -> 3 buffers retained. */
        mock.inject_pil_unload_timeout = true;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
              prep.register_ok && prep.unload_attempted && !prep.unload_ok &&
              prep.timed_out && prep.cancel_busy &&
              prep.unmap_deferred_to_release && prep.deferred_release_pending &&
              prep.deferred_pending_count == 3u &&
              prep.map_count == 3u && prep.unmap_count == 0u &&
              mock.open_queue_fds == 1 && mock.loaded_pil_slots == 2 &&
              mock.mapped_dmabufs == 4 && mock.open_dmabuf_fds == 4 &&
              mock.active_tasks == 1 &&
              mock.close_while_mapped_violations == 0u &&
              mock.unmap_while_pil_loaded_violations == 0u &&
              xring_vdsp_deferred_reclaim_count(&mops) == 4u,
              "P1-04: dual-queue unload timeout + CANCEL -EBUSY retains all 3 buffers without premature close");
        mock.inject_pil_unload_timeout = false;

        /* Op 3: Generic submit timeout + CANCEL -EBUSY while qfd_keep is open -> 2 more buffers retained. */
        memset(&sreq, 0, sizeof(sreq));
        sreq.ops = &mops;
        sreq.in_data = in_buf;
        sreq.in_len = sizeof(in_buf);
        sreq.out_data = out_buf;
        sreq.out_cap = sizeof(out_buf);
        mock.inject_timeout = true;
        mock.inject_cancel_busy = true;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
              srep.timed_out && srep.cancel_busy &&
              srep.unmap_deferred_to_release && srep.deferred_release_pending &&
              srep.deferred_pending_count == 2u &&
              mock.open_queue_fds == 1 && mock.mapped_dmabufs == 6 &&
              mock.open_dmabuf_fds == 6 && mock.active_tasks == 2 &&
              mock.close_while_mapped_violations == 0u &&
              mock.unmap_while_pil_loaded_violations == 0u &&
              xring_vdsp_deferred_reclaim_count(&mops) == 6u,
              "P1-04: dual-queue submit timeout + CANCEL -EBUSY accumulates deferred records cleanly");
        mock.inject_cancel_busy = false;
        mock.inject_timeout = false;

        /* Final step: closing LAST queue fd qfd_keep confirms queue_release and reclaims all 6 records. */
        {
            uint64_t comp_before = mock.deferred_reclaim_completed;
            uint64_t rel_unmaps_before = mock.kernel_release_unmaps;
            uint64_t rel_pils_before = mock.kernel_release_unloaded_pils;
            uint64_t rel_tasks_before = mock.kernel_release_cleared_tasks;

            CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 &&
                  mock.deferred_reclaim_completed == comp_before + 6u &&
                  mock.kernel_release_unmaps == rel_unmaps_before + 6u &&
                  mock.kernel_release_unloaded_pils == rel_pils_before + 2u &&
                  mock.kernel_release_cleared_tasks == rel_tasks_before + 2u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 0u &&
                  mock_is_zero_leak(&mock),
                  "P1-04: closing last queue fd confirms queue_release and drains all 6 deferred records with zero leak");
        }

        /*
         * B1 (P1-04): Dual-queue 0x31 register late-success (inject_timeout + inject_cancel_busy +
         * inject_cancel_busy_drain_ok) and uncertain registration MUST NEVER unmap pil_map while PIL
         * may still be live (unmap_while_pil_loaded_violations == 0).
         */
        {
            xring_vdsp_pil_run_req_t b1req;
            xring_vdsp_pil_run_report_t b1rep;
            uint64_t rel_unmaps_before, rel_pils_before;

            /* B1a: Dual-queue late-success with skip_unload=true defers pil_map until qfd_keep closes. */
            qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
            CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1, "B1a: open secondary queue fd");
            memset(&b1req, 0, sizeof(b1req));
            b1req.ops = &mops;
            b1req.elf_data = elf;
            b1req.elf_len = sizeof(elf);
            b1req.entry_name = "open_pil_smoke";
            b1req.skip_handshake = true;
            b1req.skip_unload = true;

            mock.inject_timeout = true;
            mock.inject_cancel_busy = true;
            mock.inject_cancel_busy_drain_ok = true;
            CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -ETIMEDOUT &&
                  !b1rep.run_ok && strcmp(b1rep.stage, "register_timeout") == 0 &&
                  b1rep.timed_out && b1rep.drain_completed &&
                  b1rep.register_ok && b1rep.assigned_func_id >= XRING_VDSP_PIL_CUSTOM_ID_BASE &&
                  !b1rep.unload_attempted && !b1rep.unload_ok &&
                  b1rep.unmap_deferred_to_release && b1rep.deferred_release_pending &&
                  b1rep.deferred_pending_count == 1u && b1rep.unmap_count == 0u &&
                  mock.loaded_pil_slots == 1 && mock.mapped_dmabufs == 1 &&
                  mock.open_dmabuf_fds == 1 && mock.unmap_while_pil_loaded_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 1u,
                  "B1a: dual-queue 0x31 late-success (skip_unload) defers pil_map with 0 PIL-unmap violations");
            mock.inject_timeout = false;
            mock.inject_cancel_busy = false;
            mock.inject_cancel_busy_drain_ok = false;

            rel_unmaps_before = mock.kernel_release_unmaps;
            rel_pils_before = mock.kernel_release_unloaded_pils;
            CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 &&
                  mock.kernel_release_unmaps == rel_unmaps_before + 1u &&
                  mock.kernel_release_unloaded_pils == rel_pils_before + 1u &&
                  mock.unmap_while_pil_loaded_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 0u &&
                  mock_is_zero_leak(&mock),
                  "B1a: closing last queue fd reclaims late-registered PIL and pil_map with zero leak");

            /* B1b: Dual-queue late-success with skip_unload=false while timeout remains active on 0x51. */
            qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
            CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1, "B1b: open secondary queue fd");
            b1req.skip_unload = false;
            mock.inject_timeout = true;
            mock.inject_cancel_busy = true;
            mock.inject_cancel_busy_drain_ok = true;
            CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -ETIMEDOUT &&
                  !b1rep.run_ok && strcmp(b1rep.stage, "register_timeout") == 0 &&
                  b1rep.drain_completed && b1rep.register_ok &&
                  b1rep.unload_attempted && !b1rep.unload_ok &&
                  b1rep.unmap_deferred_to_release && b1rep.deferred_release_pending &&
                  mock.unmap_while_pil_loaded_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 1u,
                  "B1b: dual-queue 0x31 late-success attempts 0x51 and defers pil_map when unload unconfirmed");
            mock.inject_timeout = false;
            mock.inject_cancel_busy = false;
            mock.inject_cancel_busy_drain_ok = false;
            CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 &&
                  mock.unmap_while_pil_loaded_violations == 0u &&
                  mock_is_zero_leak(&mock),
                  "B1b: closing last queue fd drains deferred pil_map cleanly");

            /* B1c: Dual-queue 0x31 late-success where subsequent 0x51 unload confirms cleanly -> safe unmap. */
            {
                b1_oneshot_ctx_t b1c;
                xring_vdsp_dev_ops_t b1ops;
                qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
                CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1, "B1c: open secondary queue fd");
                memset(&b1c, 0, sizeof(b1c));
                b1c.mock = &mock;
                b1c.inner = mops;
                b1c.clear_timeout_after_0x31_drain = true;
                memset(&b1ops, 0, sizeof(b1ops));
                b1ops.user_ctx = &b1c;
                b1ops.open_chr_fn = b1_oneshot_open;
                b1ops.close_fn = b1_oneshot_close;
                b1ops.ioctl_fn = b1_oneshot_ioctl;
                b1ops.mmap_fn = b1_oneshot_mmap;
                b1ops.munmap_fn = b1_oneshot_munmap;
                b1req.ops = &b1ops;
                b1req.skip_unload = false;
                mock.inject_timeout = true;
                mock.inject_cancel_busy = true;
                mock.inject_cancel_busy_drain_ok = true;
                CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -ETIMEDOUT &&
                      !b1rep.run_ok && strcmp(b1rep.stage, "register_timeout") == 0 &&
                      b1rep.drain_completed && b1rep.register_ok &&
                      b1rep.unload_attempted && b1rep.unload_ok && b1rep.unload_rc == 0 &&
                      b1rep.unmap_count == 1u && !b1rep.deferred_release_pending &&
                      mock.loaded_pil_slots == 0 && mock.mapped_dmabufs == 0 &&
                      mock.open_dmabuf_fds == 0 && mock.unmap_while_pil_loaded_violations == 0u,
                      "B1c: dual-queue 0x31 late-success unmaps pil_map only AFTER confirmed 0x51 unload");
                mock.inject_timeout = false;
                mock.inject_cancel_busy = false;
                mock.inject_cancel_busy_drain_ok = false;
                b1req.ops = &mops;
                CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 && mock_is_zero_leak(&mock),
                      "B1c: closing qfd_keep leaves zero leak");
            }

            /* B1d: Dual-queue uncertain 0x31 outcome (WAIT -ENOENT after ENQUEUE) conservatively defers pil_map. */
            qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
            CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1, "B1d: open secondary queue fd");
            b1req.skip_unload = false;
            mock.inject_wait_err = -ENOENT;
            CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -ENOENT &&
                  !b1rep.run_ok && !b1rep.register_ok &&
                  b1rep.unmap_deferred_to_release && b1rep.deferred_release_pending &&
                  b1rep.deferred_pending_count == 1u && b1rep.unmap_count == 0u &&
                  mock.mapped_dmabufs == 1 && mock.unmap_while_pil_loaded_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 1u,
                  "B1d: dual-queue uncertain 0x31 (WAIT -ENOENT) conservatively defers pil_map");
            mock.inject_wait_err = 0;
            CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 &&
                  mock.unmap_while_pil_loaded_violations == 0u &&
                  mock_is_zero_leak(&mock),
                  "B1d: closing last queue fd reclaims uncertain 0x31 pil_map cleanly");

            /*
             * B1e (baseline.2): ENQUEUE returns rc == 0 (task actually enqueued and 0x31 PIL
             * registered in firmware) yet replies bogus msg_id == 0 -> MUST mark enqueued &
             * defer pil_map conservatively with unmap_while_pil_loaded_violations == 0.
             */
            {
                uint64_t tasks_before;
                qfd_keep = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
                CHECK(qfd_keep >= 0 && mock.open_queue_fds == 1, "B1e-1: open secondary queue fd");
                b1req.ops = &mops;
                b1req.skip_handshake = true;
                b1req.skip_exec = false;
                b1req.skip_unload = false;
                mock.inject_zero_msg_id_enqueued = true;
                CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -EPROTO &&
                      !b1rep.run_ok && strcmp(b1rep.stage, "register_enqueue") == 0 &&
                      b1rep.register_msg_id == 0u && !b1rep.register_ok && !b1rep.unload_attempted &&
                      b1rep.unmap_deferred_to_release && b1rep.deferred_release_pending &&
                      b1rep.deferred_pending_count == 1u && b1rep.unmap_count == 0u &&
                      mock.active_tasks == 1 && mock.loaded_pil_slots == 1 &&
                      mock.mapped_dmabufs == 1 && mock.open_dmabuf_fds == 1 &&
                      mock.unmap_while_pil_loaded_violations == 0u &&
                      xring_vdsp_deferred_reclaim_count(&mops) == 1u,
                      "B1e-1: dual-queue 0x31 ENQUEUE rc==0 msg_id==0 conservatively defers pil_map with 0 PIL-unmap violations");
                mock.inject_zero_msg_id_enqueued = false;

                rel_unmaps_before = mock.kernel_release_unmaps;
                rel_pils_before = mock.kernel_release_unloaded_pils;
                tasks_before = mock.kernel_release_cleared_tasks;
                CHECK(mops.close_fn(mops.user_ctx, qfd_keep) == 0 &&
                      mock.kernel_release_unmaps == rel_unmaps_before + 1u &&
                      mock.kernel_release_unloaded_pils == rel_pils_before + 1u &&
                      mock.kernel_release_cleared_tasks == tasks_before + 1u &&
                      mock.unmap_while_pil_loaded_violations == 0u &&
                      xring_vdsp_deferred_reclaim_count(&mops) == 0u &&
                      mock_is_zero_leak(&mock),
                      "B1e-1: closing last queue fd reclaims enqueued msg_id==0 PIL and pil_map with zero leak");

                /* B1e-2: Single-queue 0x31 ENQUEUE rc==0 msg_id==0 defers to queue_release with 0 violations. */
                mock.inject_zero_msg_id_enqueued = true;
                CHECK(xring_vdsp_pil_run(&b1req, &b1rep) == -EPROTO &&
                      !b1rep.run_ok && strcmp(b1rep.stage, "register_enqueue") == 0 &&
                      b1rep.unmap_deferred_to_release && !b1rep.deferred_release_pending &&
                      b1rep.unmap_count == 0u &&
                      mock.unmap_while_pil_loaded_violations == 0u &&
                      mock_is_zero_leak(&mock),
                      "B1e-2: single-queue 0x31 ENQUEUE rc==0 msg_id==0 defers cleanly to queue_release");
                mock.inject_zero_msg_id_enqueued = false;

                /* B1e-3: Single-queue 0x41 exec ENQUEUE rc==0 msg_id==0 defers all 3 maps and skips 0x51 unload. */
                {
                    b1_oneshot_ctx_t b1e;
                    xring_vdsp_dev_ops_t b1ops;
                    xring_vdsp_pil_run_req_t b1exec = preq;

                    memset(&b1e, 0, sizeof(b1e));
                    b1e.mock = &mock;
                    b1e.inner = mops;
                    b1e.arm_zero_msg_id_after_0x31_wait = true;
                    memset(&b1ops, 0, sizeof(b1ops));
                    b1ops.user_ctx = &b1e;
                    b1ops.open_chr_fn = b1_oneshot_open;
                    b1ops.close_fn = b1_oneshot_close;
                    b1ops.ioctl_fn = b1_oneshot_ioctl;
                    b1ops.mmap_fn = b1_oneshot_mmap;
                    b1ops.munmap_fn = b1_oneshot_munmap;
                    b1exec.ops = &b1ops;
                    b1exec.skip_handshake = true;
                    b1exec.skip_unload = false;
                    rel_unmaps_before = mock.kernel_release_unmaps;
                    rel_pils_before = mock.kernel_release_unloaded_pils;
                    tasks_before = mock.kernel_release_cleared_tasks;
                    CHECK(xring_vdsp_pil_run(&b1exec, &b1rep) == -EPROTO &&
                          !b1rep.run_ok && strcmp(b1rep.stage, "exec_enqueue") == 0 &&
                          b1rep.register_ok && !b1rep.unload_attempted &&
                          b1rep.unmap_deferred_to_release && !b1rep.deferred_release_pending &&
                          b1rep.unmap_count == 0u &&
                          mock.kernel_release_unmaps == rel_unmaps_before + 3u &&
                          mock.kernel_release_unloaded_pils == rel_pils_before + 1u &&
                          mock.kernel_release_cleared_tasks == tasks_before + 1u &&
                          mock.unmap_while_pil_loaded_violations == 0u &&
                          mock_is_zero_leak(&mock),
                          "B1e-3: 0x41 ENQUEUE rc==0 msg_id==0 skips 0x51 unload and defers all 3 maps to queue_release with 0 violations");
                    mock.inject_zero_msg_id_enqueued = false;
                }
            }
        }

        /*
         * B2 (P1-04): POSIX multi-queue coordinator capacity boundary (-ENOSPC rollback with 0 fd leak),
         * dynamic growth past 64 open queues and past 64 deferred records, and 8-thread concurrent close.
         */
        {
            xring_vdsp_dev_ops_t pops, hops;
            xring_vdsp_posix_qcoord_stats_t pstats;
            int cap_fds[4];
            int fdb_cap;
            size_t k;

            xring_vdsp_posix_dev_ops(&pops);
            CHECK(xring_vdsp_posix_qcoord_set_open_limit(4u) == 0, "B2a: set POSIX open-queue limit to 4");
            for (k = 0u; k < 4u; ++k) {
                cap_fds[k] = pops.open_chr_fn(NULL, "/dev/null", NULL);
                CHECK(cap_fds[k] >= 0, "B2a: open POSIX queue fd within limit");
            }
            xring_vdsp_posix_qcoord_get_stats(&pstats);
            CHECK(pstats.open_queue_count == 4u && pstats.open_queue_max_limit == 4u,
                  "B2a: stats reflect 4 tracked POSIX queues");
            CHECK(xring_vdsp_posix_qcoord_set_open_limit(3u) == -EBUSY,
                  "B2a: shrinking limit below active open_queue_count refused with -EBUSY");
            fdb_cap = count_open_fds();
            CHECK(pops.open_chr_fn(NULL, "/dev/null", NULL) == -ENOSPC &&
                  count_open_fds() == fdb_cap,
                  "B2a: 5th open at limit fails with -ENOSPC and rolls back fd immediately (0 leak)");
            xring_vdsp_posix_qcoord_get_stats(&pstats);
            CHECK(pstats.open_queue_count == 4u, "B2a: no untracked queue fd added after -ENOSPC");
            for (k = 0u; k < 4u; ++k)
                CHECK(pops.close_fn(NULL, cap_fds[k]) == 0, "B2a: close tracked POSIX queue fd");
            xring_vdsp_posix_qcoord_get_stats(&pstats);
            CHECK(pstats.open_queue_count == 0u && pstats.open_queue_capacity == 0u,
                  "B2a: open queue table shrinks cleanly when empty");
            CHECK(xring_vdsp_posix_qcoord_set_open_limit(0u) == 0, "B2a: restore default open-queue ceiling");

            /* B2b: 80 (>64) concurrent POSIX queues + 70 (>64) deferred records + 8-thread close. */
            {
                hybrid_posix_ctx_t hctx;
                int qfds[80];
                pthread_t ths[8];
                b2_close_worker_t workers[8];
                int fdb_b2 = count_open_fds();
                size_t qi;

                mkdir(tmp_dir, 0755);
                memset(&hctx, 0, sizeof(hctx));
                CHECK(pthread_mutex_init(&hctx.lock, NULL) == 0, "B2b: init hybrid mutex");
                hctx.tmp_dir = tmp_dir;
                hctx.inject_timeout = true;
                hctx.inject_cancel_busy = true;

                hops = pops;
                hops.user_ctx = &hctx;
                hops.ioctl_fn = hybrid_posix_ioctl;
                hops.munmap_fn = hybrid_posix_munmap;

                for (qi = 0u; qi < 80u; ++qi) {
                    qfds[qi] = pops.open_chr_fn(NULL, "/dev/null", NULL);
                    CHECK(qfds[qi] >= 0, "B2b: open >64 POSIX queue fd");
                }
                xring_vdsp_posix_qcoord_get_stats(&pstats);
                CHECK(pstats.open_queue_count == 80u && pstats.open_queue_capacity >= 80u,
                      "B2b: POSIX open-queue coordinator dynamically grew past 64 slots to 80");

                memset(&sreq, 0, sizeof(sreq));
                sreq.dev_path = "/dev/null";
                sreq.heap_path = "/dev/null";
                sreq.ops = &hops;
                sreq.allow_open_diag_on_posix = true;
                sreq.in_data = in_buf;
                sreq.in_len = sizeof(in_buf);
                sreq.out_data = out_buf;
                sreq.out_cap = sizeof(out_buf);
                for (qi = 0u; qi < 35u; ++qi) {
                    int hrc = xring_vdsp_submit_and_wait(&sreq, &srep);
                    CHECK(hrc == -ETIMEDOUT && srep.deferred_release_pending &&
                          srep.deferred_pending_count == 2u && srep.cleanup_error_code == 0,
                          "B2b: >64 POSIX deferred stash succeeds with 0 -ENOSPC drops");
                }
                xring_vdsp_posix_qcoord_get_stats(&pstats);
                CHECK(pstats.deferred_count == 70u && pstats.deferred_capacity >= 70u &&
                      xring_vdsp_deferred_reclaim_count(&pops) == 70u,
                      "B2b: POSIX deferred table dynamically grew past 64 slots to 70 records");

                /* Concurrently close first 79 queue fds from 8 threads while qfds[79] stays open. */
                for (qi = 0u; qi < 8u; ++qi) {
                    workers[qi].pops = &pops;
                    workers[qi].fds = qfds;
                    workers[qi].start = qi * 10u;
                    workers[qi].end = (qi == 7u) ? 79u : ((qi + 1u) * 10u);
                    workers[qi].first_err = 0;
                    CHECK(pthread_create(&ths[qi], NULL, b2_concurrent_close_thread, &workers[qi]) == 0,
                          "B2b: spawn concurrent close worker");
                }
                for (qi = 0u; qi < 8u; ++qi) {
                    CHECK(pthread_join(ths[qi], NULL) == 0 && workers[qi].first_err == 0,
                          "B2b: concurrent close worker exited cleanly");
                }
                xring_vdsp_posix_qcoord_get_stats(&pstats);
                CHECK(pstats.open_queue_count == 1u && pstats.deferred_count == 70u &&
                      xring_vdsp_deferred_reclaim_count(&pops) == 70u,
                      "B2b: all 70 deferred records remain intact while 80th queue fd is still open");

                /* Closing the 80th (last) queue fd drains all 70 real Linux mmap/fd records cleanly. */
                CHECK(pops.close_fn(NULL, qfds[79]) == 0, "B2b: close 80th (last) POSIX queue fd");
                xring_vdsp_posix_qcoord_get_stats(&pstats);
                CHECK(pstats.open_queue_count == 0u && pstats.deferred_count == 0u &&
                      pstats.open_queue_capacity == 0u && pstats.deferred_capacity == 0u &&
                      xring_vdsp_deferred_reclaim_count(&pops) == 0u &&
                      count_open_fds() == fdb_b2,
                      "B2b: last queue fd close drains all 70 real POSIX deferred records with fd_delta==0");

                /* B3e-1: POSIX munmap failure + VDSP UNMAP ok -> stashed in g_posix_deferred -> retry drains to fd_delta==0. */
                hctx.inject_timeout = false;
                hctx.inject_cancel_busy = false;
                hctx.inject_munmap_err = -EIO;
                {
                    uint32_t prem = 0u;
                    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EIO &&
                          srep.cleanup_error_code == -EIO &&
                          srep.deferred_release_pending && srep.deferred_pending_count == 2u &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 2u,
                          "B3e-1: POSIX munmap failure + UNMAP ok preserves CPU mapping & dmabuf records");
                    hctx.inject_munmap_err = 0;
                    CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == 0 && prem == 0u &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 0u &&
                          count_open_fds() == fdb_b2,
                          "B3e-1: POSIX retry_deferred_reclaim unmaps and closes both real dmabuf fds (fd_delta==0)");
                }

                /* B3e-2: POSIX close(xvp_fd) failure preserves both queue close-pending & map records -> retry cleans to fd_delta==0. */
                hctx.inject_timeout = true;
                hctx.inject_cancel_busy = true;
                hctx.inject_close_fd_on_wait = true;
                {
                    uint32_t prem = 0u;
                    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
                          srep.error_code == -ETIMEDOUT && strcmp(srep.stage, "wait_timeout") == 0 &&
                          srep.cleanup_error_code == -EBADF && strcmp(srep.cleanup_stage, "close") == 0 &&
                          srep.deferred_release_pending && srep.deferred_pending_count == 2u,
                          "B3e-2: POSIX close(xvp_fd) failure preserves primary error, cleanup error, and map records");
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 2u && pstats.pending_close_queue_count == 1u &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 3u,
                          "B3e-2: POSIX coordinator retains both pending close queue entry and 2 deferred map records");
                    CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == 0 && prem == 0u &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 0u &&
                          count_open_fds() == fdb_b2,
                          "B3e-2: POSIX retry_deferred_reclaim reconciles dead queue fd and drains all maps (fd_delta==0)");
                }

                /*
                 * B2c (baseline.2): Multi-threaded interleaving during unlocked reclaim batch:
                 *   1. Hold 4 surviving records (vdsp_mapped && cpu_mapped) while qfd_keep is open.
                 *   2. Worker thread starts retry_deferred_reclaim, removes all 4 (len==0, reclaim_reserved==4),
                 *      and pauses outside the mutex via on_posix_drain_unlocked_fn.
                 *   3. Main thread triggers concurrent shrink attempts, submits 124 new records (forcing growth
                 *      64 -> 128 without stealing the 4 reclaim_reserved slots), then injects 100% realloc failure.
                 *   4. New submission at exact boundary (124 + 4 == 128) is rejected -ENOMEM without stealing.
                 *   5. Worker thread resumes with realloc failing and re-inserts all 4 records infallibly (0 drops).
                 *   6. Closing qfd_keep drains all 128 real Linux mmaps & fds to fd_delta == 0.
                 */
                {
                    b2_interleave_ctx_t ic;
                    xring_vdsp_coord_test_hooks_t hooks;
                    b2_reclaim_thread_arg_t rarg;
                    pthread_t rth;
                    int qkeep_b2c, qtmp;
                    size_t si;

                    memset(&ic, 0, sizeof(ic));
                    CHECK(pthread_mutex_init(&ic.lock, NULL) == 0 &&
                          pthread_cond_init(&ic.cv, NULL) == 0,
                          "B2c: init interleaving sync primitives");
                    atomic_init(&ic.fail_realloc, false);
                    atomic_init(&ic.realloc_fail_hits, 0u);
                    ic.pause_once = true;

                    qkeep_b2c = pops.open_chr_fn(NULL, "/dev/null", NULL);
                    CHECK(qkeep_b2c >= 0, "B2c: open keeper POSIX queue fd");

                    hctx.inject_timeout = true;
                    hctx.inject_cancel_busy = true;
                    hctx.inject_close_fd_on_wait = false;
                    hctx.inject_munmap_err = -EIO;
                    for (si = 0u; si < 2u; ++si) {
                        int hrc = xring_vdsp_submit_and_wait(&sreq, &srep);
                        CHECK(hrc == -ETIMEDOUT && srep.cleanup_error_code == -EIO &&
                              srep.deferred_pending_count == 2u,
                              "B2c: seed surviving vdsp_mapped+cpu_mapped deferred records");
                    }
                    hctx.inject_munmap_err = 0;
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 4u && pstats.deferred_capacity == 64u &&
                          pstats.deferred_reclaim_reserved == 0u,
                          "B2c: initial state has 4 deferred records in 64-slot table");

                    memset(&hooks, 0, sizeof(hooks));
                    hooks.user_ctx = &ic;
                    hooks.realloc_fn = b2_test_realloc_hook;
                    hooks.on_posix_drain_unlocked_fn = b2_on_drain_unlocked_hook;
                    xring_vdsp_coord_set_test_hooks(&hooks);

                    memset(&rarg, 0, sizeof(rarg));
                    rarg.pops = &pops;
                    CHECK(pthread_create(&rth, NULL, b2_reclaim_worker, &rarg) == 0,
                          "B2c: spawn reclaim worker thread");

                    pthread_mutex_lock(&ic.lock);
                    while (!ic.paused)
                        pthread_cond_wait(&ic.cv, &ic.lock);
                    pthread_mutex_unlock(&ic.lock);

                    /* Verify batch removed all 4 entries while preserving reclaim_reserved == 4. */
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(ic.observed_batch_count == 4u &&
                          pstats.deferred_count == 0u &&
                          pstats.deferred_reclaim_reserved == 4u &&
                          pstats.deferred_capacity == 64u,
                          "B2c: unlocked reclaim batch reserves 4 non-stealable slots while len == 0");

                    /* Concurrent shrink attempts while len == 0 MUST NOT shrink below reclaim_reserved. */
                    qtmp = pops.open_chr_fn(NULL, "/dev/null", NULL);
                    CHECK(qtmp >= 0 && pops.close_fn(NULL, qtmp) == 0,
                          "B2c: concurrent queue close triggers shrink check");
                    {
                        xring_vdsp_submit_req_t bad_req = sreq;
                        bad_req.dev_path = "/nonexistent_vdsp_b2c_shrink_probe";
                        CHECK(xring_vdsp_submit_and_wait(&bad_req, &srep) == -ENOENT,
                              "B2c: concurrent reserve+unreserve triggers shrink check");
                    }
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 0u &&
                          pstats.deferred_reclaim_reserved == 4u &&
                          pstats.deferred_capacity == 64u,
                          "B2c: concurrent shrink never frees or shrinks table below reclaim_reserved");

                    /* Fill 60 entries (60 + 4 == 64), then 2 more MUST grow 64 -> 128 without stealing. */
                    for (si = 0u; si < 30u; ++si) {
                        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
                              srep.deferred_pending_count == 2u,
                              "B2c: concurrent fill up to cap - reclaim_reserved");
                    }
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 60u &&
                          pstats.deferred_reclaim_reserved == 4u &&
                          pstats.deferred_capacity == 64u,
                          "B2c: reached exact 60 + 4 == 64 boundary before growth");

                    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
                          srep.deferred_pending_count == 2u,
                          "B2c: concurrent submission past cap - reclaim_reserved triggers growth");
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 62u &&
                          pstats.deferred_reclaim_reserved == 4u &&
                          pstats.deferred_capacity == 128u,
                          "B2c: table grew 64 -> 128 without encroaching on 4 reclaim_reserved slots");

                    /* Fill remaining 62 slots to reach exact 124 + 4 == 128 boundary. */
                    for (si = 0u; si < 31u; ++si) {
                        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
                              srep.deferred_pending_count == 2u,
                              "B2c: concurrent fill to 124 + 4 == 128 boundary");
                    }
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 124u &&
                          pstats.deferred_reclaim_reserved == 4u &&
                          pstats.deferred_capacity == 128u,
                          "B2c: exact 124 + 4 == 128 capacity boundary reached");

                    /* Inject 100% realloc failure: new submission MUST fail -ENOMEM without stealing. */
                    atomic_store(&ic.fail_realloc, true);
                    CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ENOMEM &&
                          strcmp(srep.stage, "reserve_coord") == 0 &&
                          atomic_load(&ic.realloc_fail_hits) >= 1u,
                          "B2c: realloc failure rejects new submission instead of stealing reclaim slots");

                    /* Resume reclaim worker while realloc STILL fails 100%: all 4 records MUST re-insert cleanly. */
                    {
                        unsigned fail_hits_before = atomic_load(&ic.realloc_fail_hits);
                        pthread_mutex_lock(&ic.lock);
                        ic.resume = true;
                        pthread_cond_broadcast(&ic.cv);
                        pthread_mutex_unlock(&ic.lock);
                        CHECK(pthread_join(rth, NULL) == 0 && rarg.rc == 0 && rarg.rem == 128u &&
                              atomic_load(&ic.realloc_fail_hits) == fail_hits_before,
                              "B2c: worker re-inserted all 4 records with ZERO realloc calls and ZERO record loss");
                    }

                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 128u &&
                          pstats.deferred_reclaim_reserved == 0u &&
                          pstats.deferred_capacity == 128u,
                          "B2c: all 128 records intact after interleaved reclaim");

                    atomic_store(&ic.fail_realloc, false);
                    xring_vdsp_coord_set_test_hooks(NULL);
                    CHECK(pops.close_fn(NULL, qkeep_b2c) == 0,
                          "B2c: close keeper POSIX queue fd to drain all 128 records");
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.open_queue_count == 0u && pstats.deferred_count == 0u &&
                          pstats.deferred_reclaim_reserved == 0u && pstats.deferred_capacity == 0u &&
                          count_open_fds() == fdb_b2,
                          "B2c: all 128 real Linux resources fully reclaimed with fd_delta == 0");

                    pthread_cond_destroy(&ic.cv);
                    pthread_mutex_destroy(&ic.lock);
                }

                /*
                 * B3f (baseline.2): POSIX close(dmabuf_fd) EIO reuse safety + (st_dev, st_ino) identity guard.
                 */
                {
                    b3_reuse_fd_hook_ctx_t rctx;
                    xring_vdsp_coord_test_hooks_t hooks;
                    xring_vdsp_submit_req_t one_req = sreq;
                    uint32_t prem = 0u;
                    uint32_t err_cnt_before;
                    struct stat st_null;
                    struct stat st_check;

                    /* B3f-1: close(dmabuf_fd) returns -EIO and fd number is immediately reused by /dev/null. */
                    one_req.out_data = NULL;
                    one_req.out_cap = 0u;
                    hctx.inject_timeout = false;
                    hctx.inject_cancel_busy = false;
                    hctx.inject_close_fd_on_wait = false;
                    hctx.inject_munmap_err = -EIO;
                    CHECK(xring_vdsp_submit_and_wait(&one_req, &srep) == -EIO &&
                          srep.deferred_release_pending && srep.deferred_pending_count == 1u &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 1u,
                          "B3f-1: munmap failure retains unclosed dmabuf_fd with captured (st_dev, st_ino)");
                    hctx.inject_munmap_err = 0;

                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    err_cnt_before = pstats.dmabuf_close_error_count;

                    memset(&rctx, 0, sizeof(rctx));
                    atomic_init(&rctx.close_calls, 0u);
                    atomic_init(&rctx.reused_close_calls, 0u);
                    rctx.orig_fd = -1;
                    rctx.reused_fd = -1;
                    rctx.reuse_on_first_close = true;
                    rctx.inject_err = -EIO;

                    memset(&hooks, 0, sizeof(hooks));
                    hooks.user_ctx = &rctx;
                    hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                    xring_vdsp_coord_set_test_hooks(&hooks);

                    CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == -EIO && prem == 0u &&
                          atomic_load(&rctx.close_calls) == 1u &&
                          atomic_load(&rctx.reused_close_calls) == 0u &&
                          rctx.reused_fd >= 0 && rctx.reused_fd == rctx.orig_fd,
                          "B3f-1: close(dmabuf_fd) -EIO reported once and fd slot marked closed immediately");
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.deferred_count == 0u &&
                          pstats.dmabuf_close_error_count == err_cnt_before + 1u &&
                          pstats.last_dmabuf_close_error == -EIO,
                          "B3f-1: dmabuf_close_err diagnostic recorded independently in coordinator stats");

                    /* Repeated retry MUST NEVER issue a second close() on the reused fd number! */
                    memset(&st_check, 0, sizeof(st_check));
                    CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == 0 && prem == 0u &&
                          atomic_load(&rctx.close_calls) == 1u &&
                          atomic_load(&rctx.reused_close_calls) == 0u &&
                          fstat(rctx.reused_fd, &st_check) == 0 &&
                          (uint64_t)st_check.st_dev == rctx.reused_dev &&
                          (uint64_t)st_check.st_ino == rctx.reused_ino,
                          "B3f-1: reused fd stays completely open and untouched across retries");
                    xring_vdsp_coord_set_test_hooks(NULL);
                    CHECK(close(rctx.reused_fd) == 0 && count_open_fds() == fdb_b2,
                          "B3f-1: owner closes reused fd cleanly with fd_delta == 0");

                    /* B3f-2: Original (st_dev, st_ino) mismatch before first close() refuses closing reused fd. */
                    hctx.inject_munmap_err = -EIO;
                    hctx.last_dmabuf_fd = -1;
                    CHECK(xring_vdsp_submit_and_wait(&one_req, &srep) == -EIO &&
                          srep.deferred_pending_count == 1u && hctx.last_dmabuf_fd >= 0,
                          "B3f-2: stash unclosed dmabuf_fd for identity mismatch test");
                    hctx.inject_munmap_err = 0;

                    {
                        int orig_dfd = hctx.last_dmabuf_fd;
                        int repl_fd;
                        CHECK(close(orig_dfd) == 0, "B3f-2: simulate external close of original fd");
                        repl_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                        if (repl_fd >= 0 && repl_fd != orig_dfd) {
                            int dfd = dup2(repl_fd, orig_dfd);
                            (void)close(repl_fd);
                            repl_fd = dfd;
                        }
                        memset(&st_null, 0, sizeof(st_null));
                        CHECK(repl_fd == orig_dfd && fstat(repl_fd, &st_null) == 0,
                              "B3f-2: allocate unrelated /dev/null on same fd number");

                        memset(&rctx, 0, sizeof(rctx));
                        atomic_init(&rctx.close_calls, 0u);
                        atomic_init(&rctx.reused_close_calls, 0u);
                        rctx.orig_fd = orig_dfd;
                        rctx.reused_fd = repl_fd;
                        hooks.user_ctx = &rctx;
                        hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                        xring_vdsp_coord_set_test_hooks(&hooks);

                        memset(&st_check, 0, sizeof(st_check));
                        CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == -EBADF && prem == 0u &&
                              atomic_load(&rctx.close_calls) == 0u &&
                              fstat(repl_fd, &st_check) == 0 &&
                              st_check.st_dev == st_null.st_dev && st_check.st_ino == st_null.st_ino,
                              "B3f-2: (st_dev, st_ino) mismatch blocks close() on reused fd and records -EBADF");
                        xring_vdsp_coord_set_test_hooks(NULL);
                        CHECK(close(repl_fd) == 0 && count_open_fds() == fdb_b2,
                              "B3f-2: close unrelated replacement fd cleanly with fd_delta == 0");
                    }

                    /*
                     * B3f-3 (baseline.3): Missing original identity (has_id == false when initial
                     * fstat failed at alloc/map) MUST refuse closing any fd, record -EIDRM in
                     * cleanup error & coordinator stats, clear fd=-1 to exit retry without loop,
                     * and keep any reused fd completely untouched (both post-stash and pre-stash reuse).
                     */
                    {
                        int orig_dfd;
                        int repl_fd;

                        /* B3f-3a: Initial fstat failed -> stashed with has_id==false -> reused post-stash. */
                        hctx.last_dmabuf_fd = -1;
                        hctx.reused_dmabuf_fd = -1;
                        hctx.inject_close_dmabuf_on_alloc = true;
                        hctx.inject_bad_iova = 0x10000000u;
                        hctx.inject_unmap_err = -EIO;
                        hctx.inject_close_xvp_on_unmap = true;
                        hctx.inject_reuse_dmabuf_on_unmap = false;
                        CHECK(xring_vdsp_submit_and_wait(&one_req, &srep) == -EACCES &&
                              srep.deferred_release_pending && srep.deferred_pending_count == 1u &&
                              hctx.last_dmabuf_fd >= 0 &&
                              xring_vdsp_deferred_reclaim_count(&pops) == 2u,
                              "B3f-3: stash deferred dmabuf record with has_id == false after initial fstat failure");
                        hctx.inject_bad_iova = 0u;
                        hctx.inject_unmap_err = 0;

                        orig_dfd = hctx.last_dmabuf_fd;
                        repl_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                        if (repl_fd >= 0 && repl_fd != orig_dfd) {
                            int dfd = dup2(repl_fd, orig_dfd);
                            (void)close(repl_fd);
                            repl_fd = dfd;
                        }
                        memset(&st_null, 0, sizeof(st_null));
                        CHECK(repl_fd == orig_dfd && fstat(repl_fd, &st_null) == 0,
                              "B3f-3: open unrelated /dev/null on same fd number after stash");

                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        err_cnt_before = pstats.dmabuf_close_error_count;
                        memset(&rctx, 0, sizeof(rctx));
                        atomic_init(&rctx.close_calls, 0u);
                        atomic_init(&rctx.reused_close_calls, 0u);
                        rctx.orig_fd = orig_dfd;
                        rctx.reused_fd = repl_fd;
                        memset(&hooks, 0, sizeof(hooks));
                        hooks.user_ctx = &rctx;
                        hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                        xring_vdsp_coord_set_test_hooks(&hooks);

                        memset(&st_check, 0, sizeof(st_check));
                        CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == -EIDRM && prem == 0u &&
                              atomic_load(&rctx.close_calls) == 0u &&
                              fstat(repl_fd, &st_check) == 0 &&
                              st_check.st_dev == st_null.st_dev && st_check.st_ino == st_null.st_ino,
                              "B3f-3: has_id == false refuses close() (0 calls), reports -EIDRM, and preserves reused fd");
                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        CHECK(pstats.deferred_count == 0u &&
                              pstats.pending_close_queue_count == 0u &&
                              pstats.open_queue_count == 0u &&
                              pstats.dmabuf_close_error_count == err_cnt_before + 1u &&
                              pstats.last_dmabuf_close_error == -EIDRM,
                              "B3f-3: has_id == false records error in stats and safely retires deferred entry");
                        CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == 0 && prem == 0u &&
                              atomic_load(&rctx.close_calls) == 0u,
                              "B3f-3: retired has_id == false entry does not loop on subsequent retries");
                        xring_vdsp_coord_set_test_hooks(NULL);
                        CHECK(close(repl_fd) == 0 && count_open_fds() == fdb_b2,
                              "B3f-3: close unrelated post-stash fd cleanly with fd_delta == 0");

                        /* B3f-3b: Initial fstat failed at alloc -> fd reused BEFORE stash -> late stash never captures reused fd. */
                        hctx.last_dmabuf_fd = -1;
                        hctx.reused_dmabuf_fd = -1;
                        hctx.inject_close_dmabuf_on_alloc = true;
                        hctx.inject_bad_iova = 0x10000000u;
                        hctx.inject_unmap_err = -EIO;
                        hctx.inject_close_xvp_on_unmap = true;
                        hctx.inject_reuse_dmabuf_on_unmap = true;
                        CHECK(xring_vdsp_submit_and_wait(&one_req, &srep) == -EACCES &&
                              srep.deferred_release_pending && srep.deferred_pending_count == 1u &&
                              hctx.last_dmabuf_fd >= 0 &&
                              hctx.reused_dmabuf_fd == hctx.last_dmabuf_fd,
                              "B3f-3: pre-stash fd reuse still preserves has_id == false from failed alloc fstat");
                        hctx.inject_bad_iova = 0u;
                        hctx.inject_unmap_err = 0;

                        repl_fd = hctx.reused_dmabuf_fd;
                        memset(&st_null, 0, sizeof(st_null));
                        CHECK(fstat(repl_fd, &st_null) == 0,
                              "B3f-3: pre-stash reused /dev/null fd is open before reclaim");

                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        err_cnt_before = pstats.dmabuf_close_error_count;
                        memset(&rctx, 0, sizeof(rctx));
                        atomic_init(&rctx.close_calls, 0u);
                        atomic_init(&rctx.reused_close_calls, 0u);
                        rctx.orig_fd = hctx.last_dmabuf_fd;
                        rctx.reused_fd = repl_fd;
                        hooks.user_ctx = &rctx;
                        hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                        xring_vdsp_coord_set_test_hooks(&hooks);

                        memset(&st_check, 0, sizeof(st_check));
                        CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == -EIDRM && prem == 0u &&
                              atomic_load(&rctx.close_calls) == 0u &&
                              fstat(repl_fd, &st_check) == 0 &&
                              st_check.st_dev == st_null.st_dev && st_check.st_ino == st_null.st_ino,
                              "B3f-3: pre-stash reused fd is also protected by has_id == false with 0 close() calls");
                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        CHECK(pstats.deferred_count == 0u &&
                              pstats.dmabuf_close_error_count == err_cnt_before + 1u &&
                              pstats.last_dmabuf_close_error == -EIDRM,
                              "B3f-3: pre-stash has_id == false diagnostic recorded and entry retired");
                        xring_vdsp_coord_set_test_hooks(NULL);
                        CHECK(close(repl_fd) == 0 && count_open_fds() == fdb_b2,
                              "B3f-3: close unrelated pre-stash fd cleanly with fd_delta == 0");
                    }

                    /* B3f-4: Synchronous unmap_dmabuf POSIX close(dmabuf_fd) -EIO marks fd closed & never re-closes reused fd. */
                    hctx.inject_munmap_err = 0;
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    err_cnt_before = pstats.dmabuf_close_error_count;
                    memset(&rctx, 0, sizeof(rctx));
                    atomic_init(&rctx.close_calls, 0u);
                    atomic_init(&rctx.reused_close_calls, 0u);
                    rctx.orig_fd = -1;
                    rctx.reused_fd = -1;
                    rctx.reuse_on_first_close = true;
                    rctx.inject_err = -EIO;
                    memset(&hooks, 0, sizeof(hooks));
                    hooks.user_ctx = &rctx;
                    hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                    xring_vdsp_coord_set_test_hooks(&hooks);

                    CHECK(xring_vdsp_submit_and_wait(&one_req, &srep) == -EIO &&
                          srep.cleanup_error_code == -EIO &&
                          !srep.deferred_release_pending &&
                          xring_vdsp_deferred_reclaim_count(&pops) == 0u &&
                          atomic_load(&rctx.close_calls) == 1u &&
                          atomic_load(&rctx.reused_close_calls) == 0u &&
                          rctx.reused_fd >= 0 && rctx.reused_fd == rctx.orig_fd,
                          "B3f-4: synchronous POSIX close(dmabuf_fd) -EIO does not re-queue closed fd");
                    xring_vdsp_posix_qcoord_get_stats(&pstats);
                    CHECK(pstats.dmabuf_close_error_count == err_cnt_before + 1u &&
                          pstats.last_dmabuf_close_error == -EIO,
                          "B3f-4: synchronous POSIX dmabuf_close_err recorded in coordinator stats");
                    memset(&st_check, 0, sizeof(st_check));
                    CHECK(xring_vdsp_retry_deferred_reclaim(&pops, &prem) == 0 && prem == 0u &&
                          atomic_load(&rctx.close_calls) == 1u &&
                          fstat(rctx.reused_fd, &st_check) == 0 &&
                          (uint64_t)st_check.st_dev == rctx.reused_dev &&
                          (uint64_t)st_check.st_ino == rctx.reused_ino,
                          "B3f-4: reused fd remains intact across retry_deferred_reclaim");
                    xring_vdsp_coord_set_test_hooks(NULL);
                    CHECK(close(rctx.reused_fd) == 0 && count_open_fds() == fdb_b2,
                          "B3f-4: close reused fd cleanly with fd_delta == 0");

                    /* B3g-4: POSIX uses_posix_close dual heap(-EBADF) + dmabuf(-EIO) close preserves both diagnostics without re-closing reused fd. */
                    {
                        xring_vdsp_dmabuf_alloc_diag_t pdiag;
                        int pout_fd = -1;
                        uint32_t pout_sz = 0u;

                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        err_cnt_before = pstats.dmabuf_close_error_count;
                        memset(&rctx, 0, sizeof(rctx));
                        atomic_init(&rctx.close_calls, 0u);
                        atomic_init(&rctx.reused_close_calls, 0u);
                        rctx.orig_fd = -1;
                        rctx.reused_fd = -1;
                        rctx.reuse_on_first_close = true;
                        rctx.inject_err = -EIO;
                        hooks.user_ctx = &rctx;
                        hooks.posix_close_dmabuf_fn = b3_posix_close_dmabuf_hook;
                        xring_vdsp_coord_set_test_hooks(&hooks);

                        hctx.inject_close_heap_on_alloc = true;
                        CHECK(xring_vdsp_dmabuf_alloc_ex("/dev/null", 4096u, &hops,
                                                         &pout_fd, &pout_sz, NULL, &pdiag) == -EBADF &&
                              pout_fd == -1 && pout_sz == 0u &&
                              pdiag.heap_close_error == -EBADF &&
                              pdiag.dmabuf_close_error == -EIO &&
                              pdiag.unclosed_dmabuf_fd == -1 &&
                              !pdiag.dmabuf_stashed_for_retry &&
                              atomic_load(&rctx.close_calls) == 1u &&
                              rctx.reused_fd >= 0 && rctx.reused_fd == rctx.orig_fd,
                              "B3g-4: POSIX dual heap+dmabuf close failure preserves both errors and never re-queues fd");
                        xring_vdsp_posix_qcoord_get_stats(&pstats);
                        CHECK(pstats.dmabuf_close_error_count == err_cnt_before + 1u &&
                              pstats.last_dmabuf_close_error == -EIO &&
                              xring_vdsp_deferred_reclaim_count(&pops) == 0u,
                              "B3g-4: POSIX dual close dmabuf error recorded cleanly with zero stale entries");
                        memset(&st_check, 0, sizeof(st_check));
                        CHECK(fstat(rctx.reused_fd, &st_check) == 0 &&
                              (uint64_t)st_check.st_dev == rctx.reused_dev &&
                              (uint64_t)st_check.st_ino == rctx.reused_ino,
                              "B3g-4: reused fd after POSIX dual close stays untouched");
                        xring_vdsp_coord_set_test_hooks(NULL);
                        CHECK(close(rctx.reused_fd) == 0 && count_open_fds() == fdb_b2,
                              "B3g-4: close reused fd cleanly with fd_delta == 0");
                    }
                }

                pthread_mutex_destroy(&hctx.lock);
            }
        }
    }

    /* ---- P1-05: Retain resource records on rollback/unmap/munmap/close errors & separate errors ---- */
    {
        int qfd, db_fd = -1;
        uint32_t aligned = 0u;
        xring_vdsp_dmabuf_map_t dm;
        void *cpu_ptr = NULL;
        xring_vdsp_submit_req_t sreq;
        xring_vdsp_submit_report_t srep;
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;

        /* 5a. map_dmabuf bad-IOVA rollback UNMAP failure retains mapping record + rollback error. */
        qfd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        CHECK(qfd >= 0 && xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &db_fd, &aligned, NULL) == 0,
              "P1-05: alloc dmabuf for bad-IOVA rollback test");
        mock.inject_bad_iova = 0x10000000u; /* reserved SRAM */
        mock.inject_unmap_err = -EIO;
        CHECK(xring_vdsp_map_dmabuf(qfd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == -EACCES &&
              dm.vdsp_mapped && dm.iova == 0x10000000u && dm.has_owner &&
              dm.dmabuf_fd == db_fd && dm.last_cleanup_error == -EIO &&
              mock.mapped_dmabufs == 1,
              "P1-05: bad-IOVA rollback UNMAP failure preserves -EACCES, live map record, and -EIO cleanup error");
        mock.inject_bad_iova = 0u;
        mock.inject_unmap_err = 0;
        dm.owns_dmabuf_fd = true;
        CHECK(xring_vdsp_unmap_dmabuf(qfd, &dm, &mops) == 0 &&
              !dm.vdsp_mapped && dm.iova == 0u && !dm.has_owner && dm.dmabuf_fd == -1 &&
              mops.close_fn(mops.user_ctx, qfd) == 0 && mock_is_zero_leak(&mock),
              "P1-05: retry unmap after bad-IOVA rollback error cleans up with zero leak");

        /* 5b. unmap_dmabuf retains cpu_mapped / vdsp_mapped / dmabuf_fd on munmap / UNMAP / close failures. */
        qfd = mops.open_chr_fn(mops.user_ctx, XRING_VDSP_XVP_QUEUE_DEV_PATH, NULL);
        CHECK(qfd >= 0 && xring_vdsp_dmabuf_alloc(NULL, 4096u, &mops, &db_fd, &aligned, NULL) == 0 &&
              xring_vdsp_map_dmabuf(qfd, db_fd, aligned, XRING_VDSP_MEM_TYPE_GENERIC, &mops, &dm) == 0 &&
              mops.mmap_fn(mops.user_ctx, db_fd, aligned, &cpu_ptr) == 0 && cpu_ptr != NULL,
              "P1-05: setup mapped+mmapped dmabuf for granular release fault injection");
        dm.owns_dmabuf_fd = true;
        dm.cpu_addr = cpu_ptr;
        dm.cpu_mapped = true;

        mock.inject_munmap_err = -EIO;
        mock.inject_unmap_err = -EBUSY;
        CHECK(xring_vdsp_unmap_dmabuf(qfd, &dm, &mops) == -EIO &&
              dm.cpu_mapped && dm.cpu_addr == cpu_ptr &&
              dm.vdsp_mapped && dm.iova != 0u && dm.has_owner &&
              dm.owns_dmabuf_fd && dm.dmabuf_fd == db_fd &&
              dm.last_cleanup_error == -EIO &&
              mock.cpu_mapped_dmabufs == 1 && mock.mapped_dmabufs == 1 &&
              mock.open_dmabuf_fds == 1 &&
              mock.close_while_mapped_violations == 0u &&
              mock.close_while_cpu_mapped_violations == 0u,
              "P1-05: failed munmap+UNMAP retains cpu_mapped, vdsp_mapped, iova, owner, and dmabuf_fd");

        mock.inject_munmap_err = 0;
        CHECK(xring_vdsp_unmap_dmabuf(qfd, &dm, &mops) == -EBUSY &&
              !dm.cpu_mapped && dm.cpu_addr == NULL &&
              dm.vdsp_mapped && dm.iova != 0u && dm.has_owner &&
              dm.owns_dmabuf_fd && dm.dmabuf_fd == db_fd &&
              mock.cpu_mapped_dmabufs == 0 && mock.mapped_dmabufs == 1 &&
              mock.open_dmabuf_fds == 1 && mock.close_while_mapped_violations == 0u,
              "P1-05: failed UNMAP alone still retains vdsp_mapped, iova, owner, and owned dmabuf_fd");

        mock.inject_unmap_err = 0;
        mock.inject_close_dmabuf_err = -EIO;
        CHECK(xring_vdsp_unmap_dmabuf(qfd, &dm, &mops) == -EIO &&
              !dm.vdsp_mapped && dm.iova == 0u && !dm.has_owner &&
              dm.owns_dmabuf_fd && dm.dmabuf_fd == db_fd &&
              dm.last_cleanup_error == -EIO &&
              mock.mapped_dmabufs == 0 && mock.open_dmabuf_fds == 1,
              "P1-05: failed close(dmabuf_fd) clears vdsp_mapped after UNMAP ok but retains dmabuf_fd");

        mock.inject_close_dmabuf_err = 0;
        CHECK(xring_vdsp_unmap_dmabuf(qfd, &dm, &mops) == 0 &&
              !dm.owns_dmabuf_fd && dm.dmabuf_fd == -1 && dm.last_cleanup_error == 0 &&
              mops.close_fn(mops.user_ctx, qfd) == 0 && mock_is_zero_leak(&mock),
              "P1-05: final retry after clearing close fault releases cleanly with zero leak");

        /* 5c. submit_and_wait bad-IOVA + rollback UNMAP failure preserves BOTH primary -EACCES and cleanup -EIO. */
        memset(&sreq, 0, sizeof(sreq));
        sreq.ops = &mops;
        sreq.in_data = in_buf;
        sreq.in_len = sizeof(in_buf);
        sreq.out_data = out_buf;
        sreq.out_cap = sizeof(out_buf);
        mock.inject_bad_iova = 0x10000000u;
        mock.inject_unmap_err = -EIO;
        mock.inject_unmap_skip_probe = true;
        CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EACCES &&
              srep.error_code == -EACCES && strcmp(srep.stage, "map_in") == 0 &&
              srep.cleanup_error_code == -EIO && strcmp(srep.cleanup_stage, "map_rollback") == 0 &&
              srep.unmap_deferred_to_release && mock_is_zero_leak(&mock),
              "P1-05: submit_and_wait preserves primary -EACCES and rollback cleanup -EIO with zero leak");
        mock.inject_bad_iova = 0u;
        mock.inject_unmap_err = 0;
        mock.inject_unmap_skip_probe = false;

        /* 5d. pil_run timeout + CANCEL -EBUSY + close(xvp_fd) error preserves both primary & cleanup errors. */
        memset(&preq, 0, sizeof(preq));
        preq.ops = &mops;
        preq.elf_data = elf;
        preq.elf_len = sizeof(elf);
        preq.entry_name = "open_pil_smoke";
        preq.in_data = in_buf;
        preq.in_len = sizeof(in_buf);
        preq.out_data = out_buf;
        preq.out_cap = sizeof(out_buf);
        mock.inject_pil_unload_timeout = true;
        mock.inject_close_queue_err = -EIO;
        CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
              prep.error_code == -ETIMEDOUT && strcmp(prep.stage, "unload_timeout") == 0 &&
              prep.cleanup_error_code == -EIO && strcmp(prep.cleanup_stage, "close") == 0 &&
              prep.unmap_deferred_to_release && prep.deferred_release_pending &&
              mock.open_queue_fds == 1 && mock.deferred_reclaim_pending == 3 &&
              mock.close_while_mapped_violations == 0u,
              "P1-05: failed close(xvp_fd) preserves primary -ETIMEDOUT + cleanup -EIO and defers safely");
        mock.inject_pil_unload_timeout = false;
        mock.inject_close_queue_err = 0;
        /* Close the surviving queue fd slot (700) to confirm deferred release drains to zero leak. */
        CHECK(mops.close_fn(mops.user_ctx, 700) == 0 && mock_is_zero_leak(&mock),
              "P1-05: closing retained xvp_fd after clearing close fault drains deferred records to zero leak");

        /*
         * B3 (P1-05): High-level teardown MUST persist surviving CPU mappings, unclosed dmabuf fds,
         * and failed queue fd closes into the retryable cleanup table, preserving primary vs cleanup
         * errors separately and reclaiming to 0 CPU maps / 0 open dmabuf fds / 0 open queue fds on retry.
         */
        {
            uint32_t rem = 0u;
            xring_vdsp_handshake_req_t hreq;
            xring_vdsp_handshake_report_t hrep;

            /* B3a: munmap fails (-EIO) while VDSP UNMAP succeeds -> records preserved -> retry drains cleanly. */
            mock.inject_munmap_err = -EIO;
            CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EIO &&
                  !srep.submitted_ok && srep.error_code == -EIO &&
                  srep.cleanup_error_code == -EIO && strcmp(srep.cleanup_stage, "unmap_out") == 0 &&
                  srep.deferred_release_pending && srep.deferred_pending_count == 2u &&
                  mock.open_queue_fds == 0 && mock.mapped_dmabufs == 0 &&
                  mock.cpu_mapped_dmabufs == 2 && mock.open_dmabuf_fds == 2 &&
                  mock.close_while_cpu_mapped_violations == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 2u,
                  "B3a: munmap failure + VDSP UNMAP ok preserves CPU map & dmabuf ownership records");
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == -EIO && rem == 2u &&
                  mock.cpu_mapped_dmabufs == 2 && mock.open_dmabuf_fds == 2,
                  "B3a: retry while munmap fault persists retains records and reports -EIO");
            mock.inject_munmap_err = 0;
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == 0 && rem == 0u &&
                  mock.cpu_mapped_dmabufs == 0 && mock.open_dmabuf_fds == 0 &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 0u && mock_is_zero_leak(&mock),
                  "B3a: retry after clearing munmap fault brings CPU maps and open dmabufs to exact 0");

            /* B3b: Primary error (-ETIMEDOUT, clean CANCEL) + munmap failure (-EIO) -> both preserved separately. */
            mock.inject_timeout = true;
            mock.inject_munmap_err = -EIO;
            CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -ETIMEDOUT &&
                  srep.error_code == -ETIMEDOUT && strcmp(srep.stage, "wait_timeout") == 0 &&
                  srep.cleanup_error_code == -EIO && strcmp(srep.cleanup_stage, "unmap_out") == 0 &&
                  srep.deferred_release_pending && srep.deferred_pending_count == 2u &&
                  mock.mapped_dmabufs == 0 && mock.cpu_mapped_dmabufs == 2 && mock.open_dmabuf_fds == 2,
                  "B3b: primary -ETIMEDOUT and cleanup -EIO preserved without masking either");
            mock.inject_timeout = false;
            mock.inject_munmap_err = 0;
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == 0 && rem == 0u &&
                  mock_is_zero_leak(&mock),
                  "B3b: retry recovers cleanly after primary + munmap error");

            /* B3c: close(dmabuf_fd) failure after munmap & UNMAP succeed -> records preserved -> retry closes cleanly. */
            mock.inject_close_dmabuf_err = -EIO;
            CHECK(xring_vdsp_submit_and_wait(&sreq, &srep) == -EIO &&
                  srep.cleanup_error_code == -EIO &&
                  srep.deferred_release_pending && srep.deferred_pending_count == 2u &&
                  mock.cpu_mapped_dmabufs == 0 && mock.mapped_dmabufs == 0 &&
                  mock.open_dmabuf_fds == 2 && xring_vdsp_deferred_reclaim_count(&mops) == 2u,
                  "B3c: close(dmabuf_fd) failure preserves unclosed dmabuf ownership records");
            mock.inject_close_dmabuf_err = 0;
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == 0 && rem == 0u &&
                  mock.open_dmabuf_fds == 0 && mock_is_zero_leak(&mock),
                  "B3c: retry closes retained dmabuf fds to exact 0");

            /* B3d: close(xvp_fd) failure in pil_run and handshake recovered solely via retry API (no fd guess). */
            mock.inject_pil_unload_timeout = true;
            mock.inject_close_queue_err = -EIO;
            CHECK(xring_vdsp_pil_run(&preq, &prep) == -ETIMEDOUT &&
                  prep.error_code == -ETIMEDOUT && strcmp(prep.stage, "unload_timeout") == 0 &&
                  prep.cleanup_error_code == -EIO && strcmp(prep.cleanup_stage, "close") == 0 &&
                  prep.deferred_release_pending && mock.open_queue_fds == 1 &&
                  mock.deferred_reclaim_pending == 3 &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 4u,
                  "B3d: pil_run failed close(xvp_fd) tracks queue fd + 3 deferred maps");
            mock.inject_pil_unload_timeout = false;
            mock.inject_close_queue_err = 0;
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == 0 && rem == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 0u && mock_is_zero_leak(&mock),
                  "B3d: retry API closes retained xvp_fd and drains all 3 maps to zero leak");

            memset(&hreq, 0, sizeof(hreq));
            hreq.ops = &mops;
            mock.inject_close_queue_err = -EIO;
            CHECK(xring_vdsp_handshake(&hreq, &hrep) == -EIO &&
                  hrep.cleanup_error_code == -EIO && strcmp(hrep.cleanup_stage, "close") == 0 &&
                  mock.open_queue_fds == 1 && xring_vdsp_deferred_reclaim_count(&mops) == 1u,
                  "B3d: handshake failed close(xvp_fd) retains pending close queue fd");
            mock.inject_close_queue_err = 0;
            CHECK(xring_vdsp_retry_deferred_reclaim(&mops, &rem) == 0 && rem == 0u &&
                  xring_vdsp_deferred_reclaim_count(&mops) == 0u && mock_is_zero_leak(&mock),
                  "B3d: retry API closes retained handshake xvp_fd to zero leak");

            /*
             * B3g (baseline.2): heap_fd close failure + dmabuf_fd close failure preserves BOTH
             * diagnostics, retains non-POSIX unclosed dmabuf_fd for retry, and propagates errors.
             */
            {
                b3_custom_fault_ctx_t dctx;
                xring_vdsp_dev_ops_t dops;
                xring_vdsp_dmabuf_alloc_diag_t diag;
                xring_vdsp_submit_req_t dreq = sreq;
                xring_vdsp_submit_report_t drep;
                b2_interleave_ctx_t rfail;
                xring_vdsp_coord_test_hooks_t rhooks;
                int out_fd = -1;
                uint32_t out_sz = 0u;

                memset(&dctx, 0, sizeof(dctx));
                dctx.inner = mops;
                dctx.mock = &mock;
                memset(&dops, 0, sizeof(dops));
                dops.user_ctx = &dctx;
                dops.open_chr_fn = b3_custom_open;
                dops.close_fn = b3_custom_close;
                dops.ioctl_fn = b3_custom_ioctl;
                dops.mmap_fn = b3_custom_mmap;
                dops.munmap_fn = b3_custom_munmap;

                /* B3g-1: Direct xring_vdsp_dmabuf_alloc_ex dual close failure -> both errors recorded + stashed. */
                dctx.heap_close_err = -EIO;
                dctx.dmabuf_close_err = -EBUSY;
                CHECK(xring_vdsp_dmabuf_alloc_ex(NULL, 4096u, &dops, &out_fd, &out_sz, NULL, &diag) == -EIO &&
                      out_fd == -1 && out_sz == 0u &&
                      dctx.heap_close_calls == 1u && dctx.dmabuf_close_calls == 1u &&
                      diag.heap_close_error == -EIO && diag.dmabuf_close_error == -EBUSY &&
                      diag.dmabuf_stash_error == 0 && diag.dmabuf_stashed_for_retry &&
                      diag.unclosed_dmabuf_fd >= 1000 &&
                      mock.open_heap_fds == 0 && mock.open_dmabuf_fds == 1 &&
                      xring_vdsp_deferred_reclaim_count(&dops) == 1u,
                      "B3g-1: dual heap+dmabuf close failure records both errors and stashes unclosed dmabuf_fd");
                dctx.heap_close_err = 0;
                dctx.dmabuf_close_err = 0;
                CHECK(xring_vdsp_retry_deferred_reclaim(&dops, &rem) == 0 && rem == 0u &&
                      xring_vdsp_deferred_reclaim_count(&dops) == 0u && mock_is_zero_leak(&mock),
                      "B3g-1: retry reclaims unclosed dmabuf_fd from dual close failure to zero leak");

                /* B3g-2: High-level submit_and_wait dual close failure preserves primary -EIO and cleanup -EBUSY. */
                dctx.heap_close_err = -EIO;
                dctx.dmabuf_close_err = -EBUSY;
                dreq.ops = &dops;
                CHECK(xring_vdsp_submit_and_wait(&dreq, &drep) == -EIO &&
                      drep.error_code == -EIO && strcmp(drep.stage, "alloc_in") == 0 &&
                      drep.cleanup_error_code == -EBUSY &&
                      strcmp(drep.cleanup_stage, "alloc_close_dmabuf") == 0 &&
                      drep.deferred_release_pending &&
                      mock.open_queue_fds == 0 && mock.open_heap_fds == 0 && mock.open_dmabuf_fds == 1 &&
                      xring_vdsp_deferred_reclaim_count(&dops) == 1u,
                      "B3g-2: submit_and_wait preserves both heap close -EIO and dmabuf close -EBUSY");
                dctx.heap_close_err = 0;
                dctx.dmabuf_close_err = 0;
                CHECK(xring_vdsp_retry_deferred_reclaim(&dops, &rem) == 0 && rem == 0u &&
                      mock_is_zero_leak(&mock),
                      "B3g-2: retry drains stashed dmabuf_fd after submit_and_wait dual close failure");

                /* B3g-3: Dual close failure + realloc failure on direct unreserved alloc records dmabuf_stash_error. */
                memset(&rfail, 0, sizeof(rfail));
                atomic_init(&rfail.fail_realloc, true);
                atomic_init(&rfail.realloc_fail_hits, 0u);
                memset(&rhooks, 0, sizeof(rhooks));
                rhooks.user_ctx = &rfail;
                rhooks.realloc_fn = b2_test_realloc_hook;
                xring_vdsp_coord_set_test_hooks(&rhooks);

                dctx.heap_close_err = -EIO;
                dctx.dmabuf_close_err = -EBUSY;
                CHECK(xring_vdsp_dmabuf_alloc_ex(NULL, 4096u, &dops, &out_fd, &out_sz, NULL, &diag) == -EIO &&
                      diag.heap_close_error == -EIO && diag.dmabuf_close_error == -EBUSY &&
                      diag.dmabuf_stash_error == -ENOMEM && !diag.dmabuf_stashed_for_retry &&
                      diag.unclosed_dmabuf_fd >= 1000 &&
                      atomic_load(&rfail.realloc_fail_hits) >= 1u,
                      "B3g-3: custom backend stash failure during dual close propagates -ENOMEM instead of dropping");
                xring_vdsp_coord_set_test_hooks(NULL);
                dctx.heap_close_err = 0;
                dctx.dmabuf_close_err = 0;
                CHECK(mops.close_fn(mops.user_ctx, diag.unclosed_dmabuf_fd) == 0 &&
                      mock_is_zero_leak(&mock),
                      "B3g-3: close unclosed_dmabuf_fd restores zero leak");

                /*
                 * B3h (baseline.2): Custom backend queue cleanup registration pre-reservation &
                 * failure propagation (handshake, submit_and_wait, pil_run).
                 */
                atomic_store(&rfail.fail_realloc, true);
                atomic_store(&rfail.realloc_fail_hits, 0u);
                xring_vdsp_coord_set_test_hooks(&rhooks);
                {
                    uint64_t opens_before = mock.open_calls;
                    xring_vdsp_handshake_req_t chreq;
                    xring_vdsp_handshake_report_t chrep;
                    xring_vdsp_pil_run_req_t cpreq = preq;
                    xring_vdsp_pil_run_report_t cprep;

                    memset(&chreq, 0, sizeof(chreq));
                    chreq.ops = &dops;
                    cpreq.ops = &dops;

                    CHECK(xring_vdsp_handshake(&chreq, &chrep) == -ENOMEM &&
                          strcmp(chrep.stage, "reserve_coord") == 0 &&
                          mock.open_calls == opens_before,
                          "B3h-1: custom handshake pre-reservation failure fails closed -ENOMEM with 0 device opens");
                    CHECK(xring_vdsp_submit_and_wait(&dreq, &drep) == -ENOMEM &&
                          strcmp(drep.stage, "reserve_coord") == 0 &&
                          mock.open_calls == opens_before,
                          "B3h-1: custom submit_and_wait pre-reservation failure fails closed -ENOMEM with 0 device opens");
                    CHECK(xring_vdsp_pil_run(&cpreq, &cprep) == -ENOMEM &&
                          strcmp(cprep.stage, "reserve_coord") == 0 &&
                          mock.open_calls == opens_before,
                          "B3h-1: custom pil_run pre-reservation failure fails closed -ENOMEM with 0 device opens");
                }

                /* B3h-2: After entry pre-reservation succeeds, runtime realloc failure still registers failed queue close! */
                atomic_store(&rfail.fail_realloc, false);
                atomic_store(&rfail.realloc_fail_hits, 0u);
                dctx.queue_close_err = -EIO;
                dctx.arm_realloc_fail_on_ioctl = true;
                dctx.realloc_ctx = &rfail;
                {
                    xring_vdsp_handshake_req_t chreq;
                    xring_vdsp_handshake_report_t chrep;

                    memset(&chreq, 0, sizeof(chreq));
                    chreq.ops = &dops;
                    CHECK(xring_vdsp_handshake(&chreq, &chrep) == -EIO &&
                          chrep.cleanup_error_code == -EIO &&
                          strcmp(chrep.cleanup_stage, "close") == 0 &&
                          atomic_load(&rfail.fail_realloc) &&
                          atomic_load(&rfail.realloc_fail_hits) == 0u &&
                          mock.open_queue_fds == 1 &&
                          xring_vdsp_deferred_reclaim_count(&dops) == 1u,
                          "B3h-2: custom handshake registers failed queue close with ZERO realloc via pre-reserved slot");
                    /* Retrying while close still fails AND realloc still fails MUST re-insert with 0 drops. */
                    CHECK(xring_vdsp_retry_deferred_reclaim(&dops, &rem) == -EIO && rem == 1u &&
                          atomic_load(&rfail.realloc_fail_hits) == 0u &&
                          xring_vdsp_deferred_reclaim_count(&dops) == 1u,
                          "B3h-2: custom retry re-inserts surviving queue fd with ZERO realloc calls");
                    dctx.queue_close_err = 0;
                    CHECK(xring_vdsp_retry_deferred_reclaim(&dops, &rem) == 0 && rem == 0u &&
                          xring_vdsp_deferred_reclaim_count(&dops) == 0u && mock_is_zero_leak(&mock),
                          "B3h-2: clearing close fault drains custom queue fd cleanly to zero leak");

                    /* Same test on submit_and_wait (queue close fails + maps deferred while realloc fails). */
                    atomic_store(&rfail.fail_realloc, false);
                    atomic_store(&rfail.realloc_fail_hits, 0u);
                    dctx.queue_close_err = -EIO;
                    dctx.arm_realloc_fail_on_ioctl = true;
                    mock.inject_timeout = true;
                    mock.inject_cancel_busy = true;
                    CHECK(xring_vdsp_submit_and_wait(&dreq, &drep) == -ETIMEDOUT &&
                          drep.cleanup_error_code == -EIO &&
                          strcmp(drep.cleanup_stage, "close") == 0 &&
                          atomic_load(&rfail.fail_realloc) &&
                          atomic_load(&rfail.realloc_fail_hits) == 0u &&
                          drep.deferred_release_pending &&
                          mock.open_queue_fds == 1 &&
                          xring_vdsp_deferred_reclaim_count(&dops) == 3u,
                          "B3h-2: custom submit_and_wait registers queue fd + 2 maps with ZERO realloc via pre-reserved slots");
                    mock.inject_timeout = false;
                    mock.inject_cancel_busy = false;
                    dctx.queue_close_err = 0;
                    CHECK(xring_vdsp_retry_deferred_reclaim(&dops, &rem) == 0 && rem == 0u &&
                          xring_vdsp_deferred_reclaim_count(&dops) == 0u && mock_is_zero_leak(&mock),
                          "B3h-2: clearing close fault drains custom submit queue fd + 2 maps cleanly to zero leak");
                }
                xring_vdsp_coord_set_test_hooks(NULL);
            }
        }
    }

    /* ---- P1-06: Strict PT_DYNAMIC DT_NULL, unique tags, and per-entry relocation precheck ---- */
    {
        uint8_t mut[0x500];
        xring_vdsp_xtlib_info_t xti;
        xring_vdsp_pil_run_req_t preq;
        xring_vdsp_pil_run_report_t prep;
        char err[128];
        uint64_t opens_before;

        memset(&preq, 0, sizeof(preq));
        preq.ops = &mops;
        preq.elf_data = mut;
        preq.elf_len = sizeof(mut);
        preq.entry_name = "open_pil_smoke";

        /* 6a. Missing DT_NULL terminator in PH[3] PT_DYNAMIC -> -EBADMSG before open(). */
        memcpy(mut, elf, sizeof(mut));
        for (i = 7u; i < 12u; ++i) {
            wr_le32(mut + 0x200u + i * 8u, 0x6FFFFFFFu); /* non-NULL unknown tag filling rest of PT_DYNAMIC */
            wr_le32(mut + 0x200u + i * 8u + 4u, 0u);
        }
        opens_before = mock.open_calls;
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EBADMSG &&
              strstr(err, "DT_NULL") != NULL &&
              xring_vdsp_pil_run(&preq, &prep) == -EBADMSG &&
              strcmp(prep.stage, "elf_precheck") == 0 && mock.open_calls == opens_before,
              "P1-06: unterminated PT_DYNAMIC without DT_NULL rejected before hardware touch");

        /* 6b. Duplicate critical dynamic tag (DT_INIT / DT_RELA) -> -EBADMSG. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x200u + 7u * 8u, 12u); /* second DT_INIT */
        wr_le32(mut + 0x200u + 7u * 8u + 4u, 0x01000040u);
        wr_le32(mut + 0x200u + 8u * 8u, 0u);  /* DT_NULL */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EBADMSG &&
              strstr(err, "duplicate DT_INIT") != NULL,
              "P1-06: duplicate DT_INIT tag rejected with -EBADMSG");

        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x200u + 7u * 8u, 7u); /* second DT_RELA */
        wr_le32(mut + 0x200u + 7u * 8u + 4u, 0x03000060u);
        wr_le32(mut + 0x200u + 8u * 8u, 0u); /* DT_NULL */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EBADMSG &&
              strstr(err, "duplicate DT_RELA") != NULL,
              "P1-06: duplicate DT_RELA tag rejected with -EBADMSG");

        /* 6c. Relocation with non-zero symbol index -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 4u, (1u << 8) | 35u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "symbol index") != NULL,
              "P1-06: relocation with non-zero symbol index rejected");

        /* 6d. Unsupported dynamic relocation type (R_XTENSA_32 = 1) -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 4u, 1u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "relocation type") != NULL,
              "P1-06: unsupported dynamic relocation type rejected");

        /* 6e. CONST16 relocation offset outside PH[0] -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 0u, 0x02000000u); /* in PH[1] instead of PH[0] */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]") != NULL,
              "P1-06: CONST16 relocation offset outside PH[0] rejected");

        /* 6f. CONST16 relocation targeting non-CONST16 opcode -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        mut[0x100u + 0x24u] = 0x36u;
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "CONST16") != NULL,
              "P1-06: SLOT0 relocation targeting non-CONST16 opcode rejected");

        /* 6g. CONST16 relocation target r_add outside PH[0]/PH[1] -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 8u, 0x03000000u);
        wr_le32(mut + 0x260u + 20u, 0x03000000u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]/PH[1]") != NULL,
              "P1-06: CONST16 relocation target outside PH[0]/PH[1] rejected");

        /* 6h. Unpaired / mismatched CONST16 ALT/OP pair -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 20u, 0x02000004u); /* OP target != ALT target */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "mismatched") != NULL,
              "P1-06: mismatched CONST16 ALT/OP targets rejected");

        /* 6i. R_XTENSA_RELATIVE positive (valid PH[1] pointer to PH[0]) and negative (out-of-segment / bss). */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x180u + 0u, 0x01000020u);  /* pointer inside PH[1] file data -> PH[0] */
        wr_le32(mut + 0x200u + 3u * 8u + 4u, 12u); /* DT_RELASZ = 1 entry */
        wr_le32(mut + 0x260u + 0u, 0x02000000u);
        wr_le32(mut + 0x260u + 4u, 5u);            /* R_XTENSA_RELATIVE */
        wr_le32(mut + 0x260u + 8u, 0u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == 0 &&
              xti.compat_ok && xti.rela_count == 1u,
              "P1-06: valid R_XTENSA_RELATIVE in PH[1] file data accepted");

        wr_le32(mut + 0x260u + 0u, 0x02000040u); /* past PH[1] filesz (0x40), into .bss */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO,
              "P1-06: R_XTENSA_RELATIVE targeting .bss past PH[1] filesz rejected");

        wr_le32(mut + 0x260u + 0u, 0x02000000u);
        wr_le32(mut + 0x180u + 0u, 0x04000000u); /* bad pointer value outside PH[0]/PH[1] */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO,
              "P1-06: R_XTENSA_RELATIVE pointer outside PH[0]/PH[1] rejected");

        /* 6j. DT_RELA overlapping PT_DYNAMIC -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x200u + 2u * 8u + 4u, 0x03000050u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "overlaps PT_DYNAMIC") != NULL,
              "P1-06: DT_RELA overlapping PT_DYNAMIC rejected");

        /* 6k. Missing Xtensa entry opcode (0x36) at e_entry -> -EPROTO. */
        memcpy(mut, elf, sizeof(mut));
        mut[0x100u + 0x20u] = 0x00u;
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "entry opcode") != NULL,
              "P1-06: e_entry missing Xtensa entry opcode 0x36 rejected");

        /*
         * B4 (P1-06): Strict half-open segment target bounds [base, base + size):
         *   PH[0] .text is [0x01000000, 0x01000080), PH[1] .data is [0x02000000, 0x02000080).
         *   Exact base+size MUST reject (-EPROTO); base+size-1 MUST pass (0).
         */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x260u + 8u, 0x01000080u);  /* PH[0] exact end */
        wr_le32(mut + 0x260u + 20u, 0x01000080u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]/PH[1]") != NULL,
              "B4: CONST16 target == PH[0] base+filesz strictly rejected (-EPROTO)");

        wr_le32(mut + 0x260u + 8u, 0x0100007Fu);  /* PH[0] last valid byte */
        wr_le32(mut + 0x260u + 20u, 0x0100007Fu);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == 0 &&
              xti.compat_ok,
              "B4: CONST16 target == PH[0] base+filesz-1 accepted");

        wr_le32(mut + 0x260u + 8u, 0x02000080u);  /* PH[1] exact end */
        wr_le32(mut + 0x260u + 20u, 0x02000080u);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]/PH[1]") != NULL,
              "B4: CONST16 target == PH[1] base+memsz strictly rejected (-EPROTO)");

        wr_le32(mut + 0x260u + 8u, 0x0200007Fu);  /* PH[1] last valid byte */
        wr_le32(mut + 0x260u + 20u, 0x0200007Fu);
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == 0 &&
              xti.compat_ok,
              "B4: CONST16 target == PH[1] base+memsz-1 accepted");

        /* R_XTENSA_RELATIVE strict half-open target boundary tests */
        memcpy(mut, elf, sizeof(mut));
        wr_le32(mut + 0x200u + 3u * 8u + 4u, 12u); /* DT_RELASZ = 1 entry */
        wr_le32(mut + 0x260u + 0u, 0x02000000u);
        wr_le32(mut + 0x260u + 4u, 5u);            /* R_XTENSA_RELATIVE */
        wr_le32(mut + 0x260u + 8u, 0u);

        wr_le32(mut + 0x180u + 0u, 0x01000080u);   /* PH[0] exact end */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]/PH[1]") != NULL,
              "B4: R_XTENSA_RELATIVE target == PH[0] base+filesz strictly rejected (-EPROTO)");

        wr_le32(mut + 0x180u + 0u, 0x0100007Fu);   /* PH[0] last valid byte */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == 0 &&
              xti.compat_ok,
              "B4: R_XTENSA_RELATIVE target == PH[0] base+filesz-1 accepted");

        wr_le32(mut + 0x180u + 0u, 0x02000080u);   /* PH[1] exact end */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == -EPROTO &&
              strstr(err, "outside PH[0]/PH[1]") != NULL,
              "B4: R_XTENSA_RELATIVE target == PH[1] base+memsz strictly rejected (-EPROTO)");

        wr_le32(mut + 0x180u + 0u, 0x0200007Fu);   /* PH[1] last valid byte */
        CHECK(xring_vdsp_elf_check_sram_xtlib_compat(mut, sizeof(mut), &xti, err, sizeof(err)) == 0 &&
              xti.compat_ok,
              "B4: R_XTENSA_RELATIVE target == PH[1] base+memsz-1 accepted");

        CHECK(mock_is_zero_leak(&mock), "P1-06: zero mock leak after all precheck tests");
    }

    xring_vdsp_mock_dev_destroy(&mock);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc >= 2) ? argv[1] : ".build_tmp/vdsp_ut";
    int fd_before = count_open_fds();
    int fd_after, fd_delta;
    unsigned total, fails;

    test_math_and_parsers();
    test_hardened_io(tmp_dir);
    test_write_file_safe_protection(tmp_dir);
    test_fifo_toctou_pinned(tmp_dir);
    test_lut3d_engine();
    test_plugin_validator();
    test_sram_xtlib_compat_and_pkg_flags();
    test_rpmsg_and_replay();
    test_xvp_queue_uapi_and_probe(tmp_dir);
    test_xvp_queue_dmabuf_and_submit(tmp_dir);
    test_handshake_and_pil_lifecycle(tmp_dir);
    test_256b_smmu_guard_and_pil_cli_api();
    test_p1_01_02_03_protocol_and_smoke_contracts();
    test_p1_04_05_06_lifecycle_rollback_and_pil_precheck(tmp_dir);
    test_concurrent_tsan(tmp_dir);

    fd_after = count_open_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "fd_delta == 0");

    total = atomic_load(&g_checks);
    fails = atomic_load(&g_failures);
    if (fails != 0u) {
        fprintf(stderr, "VDSP_XRP_UNIT_SUITE_FAIL (%u/%u failed, fd_delta=%d)\n", fails, total, fd_delta);
        return 1;
    }
    printf("VDSP_XRP_UNIT_SUITE_PASS (%u/%u checks, fd_delta=%d)\n", total, total, fd_delta);
    return 0;
}
