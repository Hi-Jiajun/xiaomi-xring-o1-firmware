/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_plugin.c - Independent ELF32/ELF64 safety validator, VDSP IOVA /
 * MMIO boundary enforcer, XRP task descriptor validator, and XVDP plugin
 * package packer/verifier.
 */
#include "xring_vdsp_plugin.h"
#include "xring_vdsp_io.h"
#include "xring_vdsp_uapi.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standard ELF constants (SysV ABI). */
#define ELF_CLASS_32      1u
#define ELF_CLASS_64      2u
#define ELF_DATA_2LSB     1u
#define ELF_ET_REL        1u
#define ELF_ET_EXEC       2u
#define ELF_ET_DYN        3u
#define ELF_PT_LOAD       1u
#define ELF_PT_DYNAMIC    2u
#define ELF_PT_INTERP     3u
#define ELF_PT_GNU_STACK  0x6474E551u
#define ELF_PF_X          1u
#define ELF_PF_W          2u
#define ELF_PF_R          4u
#define ELF_SHT_NULL      0u
#define ELF_SHT_NOBITS    8u
#define ELF_SHF_WRITE     0x1u
#define ELF_SHF_ALLOC     0x2u
#define ELF_SHF_EXECINSTR 0x4u
#define ELF_PN_XNUM       0xFFFFu
#define ELF_SHN_XINDEX    0xFFFFu
#define ELF_DT_NULL       0u
#define ELF_DT_NEEDED     1u
#define ELF_DT_STRTAB     5u
#define ELF_DT_RELA       7u
#define ELF_DT_RELASZ     8u
#define ELF_DT_RELAENT    9u
#define ELF_DT_STRSZ      10u
#define ELF_DT_INIT       12u
#define ELF_DT_FINI       13u
#define ELF_DT_TEXTREL    22u
#define ELF_DT_FLAGS      30u
#define ELF_DF_TEXTREL    0x4u
#define ELF_DT_XTENSA_GOT_LOC_OFF 0x70000000u
#define ELF_DT_XTENSA_GOT_LOC_SZ  0x70000001u
#define ELF_R_XTENSA_NONE         0u
#define ELF_R_XTENSA_RELATIVE     5u
#define ELF_R_XTENSA_SLOT0_OP     20u
#define ELF_R_XTENSA_SLOT0_ALT    35u
#define ELF_XTENSA_ENTRY_OPCODE   0x36u
#define ELF_XTENSA_CONST16_OP0    0x04u
#define ELF_XTENSA_MAX_PENDING_ALT 64u
#define ELF_VALID_AUDIT_FLAGS (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | \
                               XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)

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

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4u) << 32);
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

static bool is_pow2_u64(uint64_t x)
{
    return x != 0u && (x & (x - 1u)) == 0u;
}

static bool ranges_overlap_u64(uint64_t a0, uint64_t a1_incl, uint64_t b0, uint64_t b1_incl)
{
    return a0 <= b1_incl && b0 <= a1_incl;
}

static void set_err(xring_vdsp_elf_report_t *rep, const char *msg)
{
    if (!rep || !msg)
        return;
    size_t n = strlen(msg);
    if (n >= sizeof(rep->error_detail))
        n = sizeof(rep->error_detail) - 1u;
    memcpy(rep->error_detail, msg, n);
    rep->error_detail[n] = '\0';
}

static void copy_err_str(char *dst, size_t cap, const char *msg)
{
    size_t n;
    if (!dst || cap == 0u || !msg)
        return;
    n = strlen(msg);
    if (n >= cap)
        n = cap - 1u;
    memcpy(dst, msg, n);
    dst[n] = '\0';
}

static uint64_t align_up_u64(uint64_t v, uint64_t a)
{
    uint64_t rem;
    if (a <= 1u)
        return v;
    rem = v & (a - 1u);
    if (rem == 0u)
        return v;
    if (v > UINT64_MAX - (a - rem))
        return UINT64_MAX;
    return v + (a - rem);
}

static bool is_supported_machine(uint16_t m)
{
    return m == XRING_VDSP_EM_XTENSA ||
           m == XRING_VDSP_EM_AARCH64 ||
           m == XRING_VDSP_EM_X86_64;
}

XRING_VDSP_API int xring_vdsp_check_iova_range(uint64_t addr, uint64_t size)
{
    uint64_t end_incl;

    if (size == 0u)
        return -EINVAL;
    /* VDSP npu_smmu is strictly limit-4g (32-bit IOVA). */
    if (addr > 0xFFFFFFFFULL || size > 0x100000000ULL)
        return -ERANGE;
    if (addr + size > 0x100000000ULL)
        return -EOVERFLOW;

    end_incl = addr + size - 1u;

    /* 1. Null-page guard [0x00000000 .. 0x00000FFF] */
    if (ranges_overlap_u64(addr, end_incl, 0x00000000ULL, (uint64_t)XRING_VDSP_IOVA_NULL_END))
        return -EPERM;

    /* 2. Stock VDSP_SRAM + VDSP_COMM + VDSP_MDR + DTS reserve [0x10000000 .. 0x102FFFFF] */
    if (ranges_overlap_u64(addr, end_incl,
                           (uint64_t)XRING_VDSP_SRAM_ADDR,
                           (uint64_t)XRING_VDSP_RESERVE_SRAM_END))
        return -EPERM;

    /* 3. Stock VDSP_SROM + DTS reserve [0x50000000 .. 0x50FFFFFF] */
    if (ranges_overlap_u64(addr, end_incl,
                           (uint64_t)XRING_VDSP_SROM_ADDR,
                           (uint64_t)XRING_VDSP_RESERVE_SROM_END))
        return -EPERM;

    /* 4. DTS 0x80000000 guard page [0x80000000 .. 0x80000FFF] */
    if (ranges_overlap_u64(addr, end_incl,
                           (uint64_t)XRING_VDSP_RESERVE_8000_START,
                           (uint64_t)XRING_VDSP_RESERVE_8000_END))
        return -EPERM;

    /* 5. DTS upper reserve + HPC/VDSP MMIO [0xD0000000 .. 0xFFFFFFFF] (includes 0xE9000000..0xE9FFFFFF) */
    if (ranges_overlap_u64(addr, end_incl,
                           (uint64_t)XRING_VDSP_RESERVE_HIGH_START,
                           (uint64_t)XRING_VDSP_RESERVE_HIGH_END))
        return -EPERM;

    return 0;
}

typedef struct {
    uint64_t start;
    uint64_t end_incl;
    uint64_t pstart;
    uint64_t pend_incl;
    bool     has_paddr;
    uint32_t flags;
    uint64_t filesz;
} load_seg_t;

static int check_addr_span_no_wrap(uint8_t eclass, uint64_t addr, uint64_t size)
{
    if (size == 0u)
        return 0;
    if (eclass == ELF_CLASS_32) {
        if (addr > 0xFFFFFFFFULL || size > 0x100000000ULL - addr)
            return -EOVERFLOW;
    } else {
        if (size > UINT64_MAX - addr)
            return -EOVERFLOW;
    }
    return 0;
}

static bool overlaps_xtensa_reserved_nonnull(uint64_t addr, uint64_t end_incl)
{
    return ranges_overlap_u64(addr, end_incl,
                              (uint64_t)XRING_VDSP_SRAM_ADDR,
                              (uint64_t)XRING_VDSP_RESERVE_SRAM_END) ||
           ranges_overlap_u64(addr, end_incl,
                              (uint64_t)XRING_VDSP_SROM_ADDR,
                              (uint64_t)XRING_VDSP_RESERVE_SROM_END) ||
           ranges_overlap_u64(addr, end_incl,
                              (uint64_t)XRING_VDSP_RESERVE_8000_START,
                              (uint64_t)XRING_VDSP_RESERVE_8000_END) ||
           ranges_overlap_u64(addr, end_incl,
                              (uint64_t)XRING_VDSP_RESERVE_HIGH_START,
                              (uint64_t)XRING_VDSP_RESERVE_HIGH_END);
}

static bool dynamic_has_textrel(const uint8_t *dyn, size_t dyn_len, uint8_t eclass)
{
    size_t ent_sz = (eclass == ELF_CLASS_32) ? 8u : 16u;
    size_t off;
    for (off = 0u; off + ent_sz <= dyn_len; off += ent_sz) {
        uint64_t tag, val;
        if (eclass == ELF_CLASS_32) {
            tag = (uint64_t)rd_le32(dyn + off);
            val = (uint64_t)rd_le32(dyn + off + 4u);
        } else {
            tag = rd_le64(dyn + off);
            val = rd_le64(dyn + off + 8u);
        }
        if (tag == ELF_DT_NULL)
            break;
        if (tag == ELF_DT_TEXTREL)
            return true;
        if (tag == ELF_DT_FLAGS && (val & ELF_DF_TEXTREL) != 0u)
            return true;
    }
    return false;
}

XRING_VDSP_API int xring_vdsp_elf_check_sram_xtlib_compat(
    const uint8_t *elf_data,
    size_t elf_len,
    xring_vdsp_xtlib_info_t *out_info,
    char *err_buf,
    size_t err_cap)
{
    xring_vdsp_xtlib_info_t info;
    uint16_t etype, emachine, ehsize, phentsize, phnum, shentsize, shnum;
    uint32_t eentry, phoff, shoff;
    uint32_t ph_type[4], ph_off[4], ph_vaddr[4], ph_filesz[4], ph_memsz[4], ph_flags[4], ph_align[4];
    uint32_t max_align = 1u;
    uint64_t dyn_off, dyn_sz, off;
    bool has_init = false, has_fini = false, has_rela = false, has_relasz = false;
    bool has_relaent = false, has_got_off = false, has_got_sz = false;
    bool has_strtab = false, has_strsz = false, has_flags = false;
    bool found_dt_null = false;
    uint32_t dt_init = 0u, dt_fini = 0u, dt_rela = 0u, dt_relasz = 0u, dt_relaent = 0u;
    uint32_t dt_got_off = 0u, dt_got_sz = 0u;
    uint64_t worst_code, worst_data, half_need, total_need;
    uint32_t i;

    memset(&info, 0, sizeof(info));
    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';

    if (!elf_data || elf_len < 52u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: input smaller than ELF32 header");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (elf_data[0] != 0x7Fu || elf_data[1] != 'E' ||
        elf_data[2] != 'L'  || elf_data[3] != 'F' ||
        elf_data[4] != ELF_CLASS_32 || elf_data[5] != ELF_DATA_2LSB || elf_data[6] != 1u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: requires ELF32 little-endian v1");
        if (out_info) *out_info = info;
        return -EPROTO;
    }

    etype     = rd_le16(elf_data + 16u);
    emachine  = rd_le16(elf_data + 18u);
    eentry    = rd_le32(elf_data + 24u);
    phoff     = rd_le32(elf_data + 28u);
    shoff     = rd_le32(elf_data + 32u);
    ehsize    = rd_le16(elf_data + 40u);
    phentsize = rd_le16(elf_data + 42u);
    phnum     = rd_le16(elf_data + 44u);
    shentsize = rd_le16(elf_data + 46u);
    shnum     = rd_le16(elf_data + 48u);

    if (rd_le32(elf_data + 20u) != 1u || ehsize != 52u ||
        etype != ELF_ET_EXEC || emachine != XRING_VDSP_EM_XTENSA) {
        copy_err_str(err_buf, err_cap, "sram xtlib: requires ET_EXEC EM_XTENSA ELF32");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (phentsize != 32u || phnum != 4u || phoff < 52u ||
        (uint64_t)phoff > (uint64_t)elf_len ||
        (uint64_t)phnum * 32u > (uint64_t)elf_len - (uint64_t)phoff) {
        copy_err_str(err_buf, err_cap, "sram xtlib: requires exactly 4 valid 32-byte PHDRs");
        if (out_info) *out_info = info;
        return -EPROTO;
    }

    for (i = 0u; i < 4u; ++i) {
        const uint8_t *ph = elf_data + (size_t)phoff + (size_t)i * 32u;
        ph_type[i]   = rd_le32(ph + 0u);
        ph_off[i]    = rd_le32(ph + 4u);
        ph_vaddr[i]  = rd_le32(ph + 8u);
        ph_filesz[i] = rd_le32(ph + 16u);
        ph_memsz[i]  = rd_le32(ph + 20u);
        ph_flags[i]  = rd_le32(ph + 24u);
        ph_align[i]  = rd_le32(ph + 28u);
        if ((uint64_t)ph_off[i] > (uint64_t)elf_len ||
            (uint64_t)ph_filesz[i] > (uint64_t)elf_len - (uint64_t)ph_off[i] ||
            ph_filesz[i] > ph_memsz[i]) {
            copy_err_str(err_buf, err_cap, "sram xtlib: PHDR bounds/filesz invalid");
            if (out_info) *out_info = info;
            return -EBADMSG;
        }
        if (ph_align[i] != 0u) {
            if (!is_pow2_u64((uint64_t)ph_align[i]) ||
                ((ph_vaddr[i] & (ph_align[i] - 1u)) != (ph_off[i] & (ph_align[i] - 1u)))) {
                copy_err_str(err_buf, err_cap, "sram xtlib: PHDR alignment invalid");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
        }
    }

    /*
     * Exact sequential checks enforced by XRING O1 stock sram.bin
     * validate_dynamic_splitload (0x10195508):
     *   0x1019553a / 0x1019554a: PH[0] PT_LOAD, (p_flags & 7) == 5 (R E)
     *   0x1019555d / 0x1019556d: PH[1] PT_LOAD, (p_flags & 7) == 7 (RWE)
     *   0x10195588 / 0x10195593: PH[2] PT_LOAD, (p_flags & 7) == 3 (WE) -> enables DT_RELA file offset
     *   0x101955af / 0x101955bb: PH[3] PT_DYNAMIC, (p_flags & 7) == 6 (RW)
     */
    if (ph_type[0] != ELF_PT_LOAD || (ph_flags[0] & 7u) != (ELF_PF_R | ELF_PF_X) ||
        ph_filesz[0] == 0u || ph_filesz[0] != ph_memsz[0]) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PH[0] must be PT_LOAD with flags=5 (R E) and filesz==memsz");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (ph_type[1] != ELF_PT_LOAD || (ph_flags[1] & 7u) != (ELF_PF_R | ELF_PF_W | ELF_PF_X) || ph_memsz[1] == 0u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PH[1] must be PT_LOAD with flags=7 (RWE) for validate_dynamic_splitload");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (ph_type[2] != ELF_PT_LOAD || (ph_flags[2] & 7u) != (ELF_PF_W | ELF_PF_X) ||
        ph_filesz[2] == 0u || ph_filesz[2] != ph_memsz[2]) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PH[2] must be PT_LOAD with flags=3 (WE) and filesz==memsz");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (ph_type[3] != ELF_PT_DYNAMIC || (ph_flags[3] & 7u) != (ELF_PF_R | ELF_PF_W) ||
        ph_filesz[3] < 8u || (ph_filesz[3] % 8u) != 0u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PH[3] must be PT_DYNAMIC with flags=6 (RW)");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (check_addr_span_no_wrap(ELF_CLASS_32, (uint64_t)ph_vaddr[0], (uint64_t)ph_memsz[0]) != 0 ||
        check_addr_span_no_wrap(ELF_CLASS_32, (uint64_t)ph_vaddr[1], (uint64_t)ph_memsz[1]) != 0 ||
        check_addr_span_no_wrap(ELF_CLASS_32, (uint64_t)ph_vaddr[2], (uint64_t)ph_memsz[2]) != 0) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PHDR virtual address wrap");
        if (out_info) *out_info = info;
        return -EOVERFLOW;
    }
    if (eentry < ph_vaddr[0] ||
        (uint64_t)eentry - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0]) {
        copy_err_str(err_buf, err_cap, "sram xtlib: e_entry outside PH[0] code segment");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (elf_data[(size_t)ph_off[0] + (size_t)(eentry - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE) {
        copy_err_str(err_buf, err_cap, "sram xtlib: e_entry does not start with Xtensa entry opcode");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    /* PH[3] PT_DYNAMIC must be contained within PH[2] metadata segment. */
    if ((uint64_t)ph_vaddr[3] < (uint64_t)ph_vaddr[2] ||
        (uint64_t)ph_vaddr[3] + (uint64_t)ph_filesz[3] > (uint64_t)ph_vaddr[2] + (uint64_t)ph_filesz[2] ||
        (uint64_t)ph_off[3] < (uint64_t)ph_off[2] ||
        (uint64_t)ph_off[3] + (uint64_t)ph_filesz[3] > (uint64_t)ph_off[2] + (uint64_t)ph_filesz[2]) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PH[3] PT_DYNAMIC outside PH[2] metadata segment");
        if (out_info) *out_info = info;
        return -EPROTO;
    }

    /* Section headers: reject extended/corrupt shnum and enforce zero W+X SHF_ALLOC sections. */
    if (shnum == 0xFFFFu) {
        copy_err_str(err_buf, err_cap, "sram xtlib: extended SHN_XINDEX section table unsupported");
        if (out_info) *out_info = info;
        return -ENOTSUP;
    }
    if (shnum == 0u && shoff != 0u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: shnum==0 with non-zero shoff");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (shnum > 0u) {
        if (shentsize != 40u || shoff < 52u ||
            (uint64_t)shoff > (uint64_t)elf_len ||
            (uint64_t)shnum * 40u > (uint64_t)elf_len - (uint64_t)shoff) {
            copy_err_str(err_buf, err_cap, "sram xtlib: invalid section header table bounds");
            if (out_info) *out_info = info;
            return -EBADMSG;
        }
        for (i = 0u; i < (uint32_t)shnum; ++i) {
            const uint8_t *sh = elf_data + (size_t)shoff + (size_t)i * 40u;
            uint32_t sh_type  = rd_le32(sh + 4u);
            uint32_t sh_flags = rd_le32(sh + 8u);
            uint32_t sh_size  = rd_le32(sh + 20u);
            uint32_t sh_align = rd_le32(sh + 32u);
            if ((sh_flags & ELF_SHF_ALLOC) != 0u &&
                (sh_flags & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) ==
                    (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) {
                copy_err_str(err_buf, err_cap, "sram xtlib: SHF_ALLOC section must not be writable+executable");
                if (out_info) *out_info = info;
                return -EPERM;
            }
            if (sh_type != ELF_SHT_NULL && sh_size != 0u && sh_align > max_align) {
                if (!is_pow2_u64((uint64_t)sh_align) || sh_align > 0x10000u) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: unsupported section alignment");
                    if (out_info) *out_info = info;
                    return -EBADMSG;
                }
                max_align = sh_align;
            }
        }
    }

    /* Parse PH[3] PT_DYNAMIC entries required by xtlib_get_dyn_info() (P1-06 strict contract). */
    dyn_off = (uint64_t)ph_off[3];
    dyn_sz  = (uint64_t)ph_filesz[3];
    for (off = 0u; off + 8u <= dyn_sz; off += 8u) {
        uint32_t tag = rd_le32(elf_data + (size_t)(dyn_off + off));
        uint32_t val = rd_le32(elf_data + (size_t)(dyn_off + off + 4u));
        if (tag == ELF_DT_NULL) {
            found_dt_null = true;
            break;
        }
        if (tag == ELF_DT_TEXTREL || (tag == ELF_DT_FLAGS && (val & ELF_DF_TEXTREL) != 0u)) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_TEXTREL/DF_TEXTREL forbidden");
            if (out_info) *out_info = info;
            return -EPERM;
        }
        if (tag == ELF_DT_NEEDED) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_NEEDED forbidden in standalone PIL");
            if (out_info) *out_info = info;
            return -EPERM;
        }
        switch (tag) {
        case ELF_DT_INIT:
            if (has_init) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_INIT tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_init = true; dt_init = val; break;
        case ELF_DT_FINI:
            if (has_fini) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_FINI tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_fini = true; dt_fini = val; break;
        case ELF_DT_RELA:
            if (has_rela) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_RELA tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_rela = true; dt_rela = val; break;
        case ELF_DT_RELASZ:
            if (has_relasz) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_RELASZ tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_relasz = true; dt_relasz = val; break;
        case ELF_DT_RELAENT:
            if (has_relaent) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_RELAENT tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_relaent = true; dt_relaent = val; break;
        case ELF_DT_XTENSA_GOT_LOC_OFF:
            if (has_got_off) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_XTENSA_GOT_LOC_OFF tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_got_off = true; dt_got_off = val; break;
        case ELF_DT_XTENSA_GOT_LOC_SZ:
            if (has_got_sz) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_XTENSA_GOT_LOC_SZ tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_got_sz = true; dt_got_sz = val; break;
        case ELF_DT_STRTAB:
            if (has_strtab) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_STRTAB tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_strtab = true; break;
        case ELF_DT_STRSZ:
            if (has_strsz) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_STRSZ tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_strsz = true; break;
        case ELF_DT_FLAGS:
            if (has_flags) {
                copy_err_str(err_buf, err_cap, "sram xtlib: duplicate DT_FLAGS tag");
                if (out_info) *out_info = info;
                return -EBADMSG;
            }
            has_flags = true; break;
        default: break;
        }
    }

    if (!found_dt_null) {
        copy_err_str(err_buf, err_cap, "sram xtlib: PT_DYNAMIC missing DT_NULL terminator");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (!has_init || !has_fini || !has_rela || !has_relasz ||
        !has_relaent || !has_got_off || !has_got_sz || dt_relaent != 12u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: missing required DT_INIT/FINI/RELA/XTENSA_GOT_LOC tags");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (dt_got_sz != 0u) {
        if ((dt_got_sz % 8u) != 0u || (dt_got_off & 3u) != 0u ||
            (uint64_t)dt_got_off < (uint64_t)ph_vaddr[2] ||
            (uint64_t)dt_got_off - (uint64_t)ph_vaddr[2] > (uint64_t)ph_filesz[2] ||
            (uint64_t)dt_got_sz > (uint64_t)ph_filesz[2] - ((uint64_t)dt_got_off - (uint64_t)ph_vaddr[2])) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_XTENSA_GOT_LOC range outside PH[2] or unaligned");
            if (out_info) *out_info = info;
            return -EPROTO;
        }
        if (ranges_overlap_u64((uint64_t)dt_got_off,
                               (uint64_t)dt_got_off + (uint64_t)dt_got_sz - 1u,
                               (uint64_t)ph_vaddr[3],
                               (uint64_t)ph_vaddr[3] + (uint64_t)ph_filesz[3] - 1u)) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_XTENSA_GOT_LOC overlaps PT_DYNAMIC");
            if (out_info) *out_info = info;
            return -EPROTO;
        }
    }
    if (dt_init < ph_vaddr[0] ||
        (uint64_t)dt_init - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0] ||
        dt_fini < ph_vaddr[0] ||
        (uint64_t)dt_fini - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0]) {
        copy_err_str(err_buf, err_cap, "sram xtlib: DT_INIT or DT_FINI outside PH[0] code segment");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if (elf_data[(size_t)ph_off[0] + (size_t)(dt_init - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE ||
        elf_data[(size_t)ph_off[0] + (size_t)(dt_fini - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE) {
        copy_err_str(err_buf, err_cap, "sram xtlib: DT_INIT or DT_FINI missing Xtensa entry opcode");
        if (out_info) *out_info = info;
        return -EPROTO;
    }
    if ((dt_relasz % 12u) != 0u) {
        copy_err_str(err_buf, err_cap, "sram xtlib: DT_RELASZ not a multiple of 12");
        if (out_info) *out_info = info;
        return -EBADMSG;
    }
    if (dt_relasz > 0u) {
        uint64_t rela_foff;
        uint32_t rela_cnt, ri;
        uint32_t pending_alt[16][ELF_XTENSA_MAX_PENDING_ALT];
        uint32_t pending_head[16];
        uint32_t pending_cnt[16];

        if ((dt_rela & 3u) != 0u) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_RELA not 4-byte aligned");
            if (out_info) *out_info = info;
            return -EBADMSG;
        }
        if ((uint64_t)dt_rela < (uint64_t)ph_vaddr[2] ||
            (uint64_t)dt_rela - (uint64_t)ph_vaddr[2] > (uint64_t)ph_filesz[2] ||
            (uint64_t)dt_relasz > (uint64_t)ph_filesz[2] - ((uint64_t)dt_rela - (uint64_t)ph_vaddr[2])) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_RELA range outside PH[2] metadata segment");
            if (out_info) *out_info = info;
            return -EPROTO;
        }
        if (ranges_overlap_u64((uint64_t)dt_rela,
                               (uint64_t)dt_rela + (uint64_t)dt_relasz - 1u,
                               (uint64_t)ph_vaddr[3],
                               (uint64_t)ph_vaddr[3] + (uint64_t)ph_filesz[3] - 1u)) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_RELA overlaps PT_DYNAMIC");
            if (out_info) *out_info = info;
            return -EPROTO;
        }
        rela_foff = (uint64_t)ph_off[2] + ((uint64_t)dt_rela - (uint64_t)ph_vaddr[2]);
        if (rela_foff > (uint64_t)elf_len || (uint64_t)dt_relasz > (uint64_t)elf_len - rela_foff) {
            copy_err_str(err_buf, err_cap, "sram xtlib: DT_RELA file range exceeds ELF size");
            if (out_info) *out_info = info;
            return -EBADMSG;
        }

        /* P1-06: Validate every Elf32_Rela entry (type, sym==0, offset bounds, target segment). */
        memset(pending_alt, 0, sizeof(pending_alt));
        memset(pending_head, 0, sizeof(pending_head));
        memset(pending_cnt, 0, sizeof(pending_cnt));
        rela_cnt = dt_relasz / 12u;
        for (ri = 0u; ri < rela_cnt; ++ri) {
            const uint8_t *ent = elf_data + (size_t)(rela_foff + (uint64_t)ri * 12u);
            uint32_t r_off  = rd_le32(ent + 0u);
            uint32_t r_info = rd_le32(ent + 4u);
            uint32_t r_add  = rd_le32(ent + 8u);
            uint32_t r_type = r_info & 0xFFu;
            uint32_t r_sym  = r_info >> 8;

            if (r_sym != 0u) {
                copy_err_str(err_buf, err_cap, "sram xtlib: relocation with non-zero symbol index forbidden");
                if (out_info) *out_info = info;
                return -EPROTO;
            }
            if (r_type == ELF_R_XTENSA_SLOT0_ALT || r_type == ELF_R_XTENSA_SLOT0_OP) {
                uint64_t rel_off;
                uint8_t b0;
                uint32_t reg;
                bool tgt_in_text, tgt_in_data;

                if (r_off < ph_vaddr[0] ||
                    (uint64_t)r_off - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0]) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: CONST16 relocation offset outside PH[0] code");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
                rel_off = (uint64_t)r_off - (uint64_t)ph_vaddr[0];
                b0 = elf_data[(size_t)ph_off[0] + (size_t)rel_off];
                if ((b0 & 0x0Fu) != ELF_XTENSA_CONST16_OP0) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: SLOT0 reloc does not target CONST16 instruction");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
                /* B4 (P1-06): Enforce strict half-open target bounds [base, base + size). */
                tgt_in_text = ((uint64_t)r_add >= (uint64_t)ph_vaddr[0] &&
                               (uint64_t)r_add < (uint64_t)ph_vaddr[0] + (uint64_t)ph_filesz[0]);
                tgt_in_data = ((uint64_t)r_add >= (uint64_t)ph_vaddr[1] &&
                               (uint64_t)r_add < (uint64_t)ph_vaddr[1] + (uint64_t)ph_memsz[1]);
                if (!tgt_in_text && !tgt_in_data) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: CONST16 relocation target outside PH[0]/PH[1]");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
                reg = (uint32_t)(b0 >> 4);
                if (r_type == ELF_R_XTENSA_SLOT0_ALT) {
                    uint32_t tail;
                    if (pending_cnt[reg] >= ELF_XTENSA_MAX_PENDING_ALT) {
                        copy_err_str(err_buf, err_cap, "sram xtlib: excessive nested pending CONST16 ALT relocs");
                        if (out_info) *out_info = info;
                        return -EPROTO;
                    }
                    tail = (pending_head[reg] + pending_cnt[reg]) % ELF_XTENSA_MAX_PENDING_ALT;
                    pending_alt[reg][tail] = r_add;
                    pending_cnt[reg]++;
                } else {
                    uint32_t alt_add;
                    if (pending_cnt[reg] == 0u) {
                        copy_err_str(err_buf, err_cap, "sram xtlib: unpaired CONST16 SLOT0_OP reloc");
                        if (out_info) *out_info = info;
                        return -EPROTO;
                    }
                    alt_add = pending_alt[reg][pending_head[reg]];
                    pending_head[reg] = (pending_head[reg] + 1u) % ELF_XTENSA_MAX_PENDING_ALT;
                    pending_cnt[reg]--;
                    if (alt_add != r_add) {
                        copy_err_str(err_buf, err_cap, "sram xtlib: mismatched CONST16 ALT/OP relocation target");
                        if (out_info) *out_info = info;
                        return -EPROTO;
                    }
                }
            } else if (r_type == ELF_R_XTENSA_RELATIVE) {
                uint64_t rel_off;
                uint32_t orig;
                bool orig_in_text, orig_in_data;

                if (r_add != 0u || (r_off & 3u) != 0u ||
                    r_off < ph_vaddr[1] ||
                    (uint64_t)r_off - (uint64_t)ph_vaddr[1] + 4u > (uint64_t)ph_filesz[1]) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: R_XTENSA_RELATIVE offset outside PH[1] file data");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
                rel_off = (uint64_t)r_off - (uint64_t)ph_vaddr[1];
                orig = rd_le32(elf_data + (size_t)ph_off[1] + (size_t)rel_off);
                /* B4 (P1-06): Enforce strict half-open target bounds [base, base + size). */
                orig_in_text = ((uint64_t)orig >= (uint64_t)ph_vaddr[0] &&
                                (uint64_t)orig < (uint64_t)ph_vaddr[0] + (uint64_t)ph_filesz[0]);
                orig_in_data = ((uint64_t)orig >= (uint64_t)ph_vaddr[1] &&
                                (uint64_t)orig < (uint64_t)ph_vaddr[1] + (uint64_t)ph_memsz[1]);
                if (!orig_in_text && !orig_in_data) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: R_XTENSA_RELATIVE pointer outside PH[0]/PH[1]");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
            } else if (r_type == ELF_R_XTENSA_NONE) {
                if (r_off != 0u || r_add != 0u) {
                    copy_err_str(err_buf, err_cap, "sram xtlib: malformed non-zero R_XTENSA_NONE entry");
                    if (out_info) *out_info = info;
                    return -EPROTO;
                }
            } else {
                copy_err_str(err_buf, err_cap, "sram xtlib: unsupported dynamic relocation type");
                if (out_info) *out_info = info;
                return -EPROTO;
            }
        }
        for (ri = 0u; ri < 16u; ++ri) {
            if (pending_cnt[ri] != 0u) {
                copy_err_str(err_buf, err_cap, "sram xtlib: unpaired CONST16 SLOT0_ALT reloc");
                if (out_info) *out_info = info;
                return -EPROTO;
            }
        }
    }

    /* Compute worst-case xtlib_split_pi_library_size footprint and host 2x buffer size. */
    worst_code = align_up_u64((uint64_t)ph_memsz[0], (uint64_t)max_align);
    worst_data = align_up_u64((uint64_t)ph_memsz[1], (uint64_t)max_align);
    if (worst_code > (uint64_t)XRING_VDSP_HARD_POOL_MAX - (uint64_t)max_align ||
        worst_data > (uint64_t)XRING_VDSP_HARD_POOL_MAX - (uint64_t)max_align) {
        copy_err_str(err_buf, err_cap, "sram xtlib: split segment footprint exceeds pool ceiling");
        if (out_info) *out_info = info;
        return -ERANGE;
    }
    worst_code += (uint64_t)max_align;
    worst_data += (uint64_t)max_align;
    half_need = (uint64_t)elf_len;
    if (worst_code + worst_data > half_need)
        half_need = worst_code + worst_data;
    half_need = align_up_u64(half_need, 128u);
    {
        uint64_t max_half_guarded =
            ((uint64_t)(XRING_VDSP_HARD_POOL_MAX - XRING_VDSP_PREFETCH_GUARD_BYTES) / 2u) &
            ~UINT64_C(127);
        if (half_need > max_half_guarded) {
            copy_err_str(err_buf, err_cap,
                         "sram xtlib: required 2x PIL buffer + 256B guard exceeds 64 MiB ceiling");
            if (out_info) *out_info = info;
            return -ERANGE;
        }
    }
    total_need = half_need * 2u;

    info.compat_ok = true;
    info.max_sh_align = max_align;
    info.code_memsz = ph_memsz[0];
    info.data_memsz = ph_memsz[1];
    info.worst_code_bytes = (uint32_t)worst_code;
    info.worst_data_bytes = (uint32_t)worst_data;
    info.min_pil_buf_bytes = (uint32_t)total_need;
    info.entry_vaddr = eentry;
    info.init_vaddr = dt_init;
    info.fini_vaddr = dt_fini;
    info.rela_count = dt_relasz / 12u;
    if (out_info) *out_info = info;
    return 0;
}

XRING_VDSP_API int xring_vdsp_elf_validate(
    const uint8_t *elf_data,
    size_t elf_len,
    const xring_vdsp_elf_policy_t *policy,
    xring_vdsp_elf_report_t *out_report)
{
    xring_vdsp_elf_report_t rep;
    uint32_t max_pool = XRING_VDSP_DEFAULT_POOL_MAX;
    uint32_t audit_flags = XRING_VDSP_ELF_AUDIT_STRICT;
    uint16_t exp_machine = XRING_VDSP_EM_ANY;
    uint8_t eclass;
    uint16_t etype, emachine, ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
    uint32_t eflags;
    uint64_t eentry, phoff, shoff;
    load_seg_t loads[XRING_VDSP_MAX_PT_LOAD];
    uint32_t load_cnt = 0u;
    uint32_t i, j;
    bool entry_in_exec = false;

    memset(&rep, 0, sizeof(rep));
    rep.mmio_clean = true;
    rep.iova_clean = true;

    if (!elf_data || elf_len < 52u) {
        set_err(&rep, "input too small for ELF header");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (policy) {
        if ((policy->audit_flags & ~ELF_VALID_AUDIT_FLAGS) != 0u) {
            set_err(&rep, "unknown policy audit_flags bit");
            if (out_report) *out_report = rep;
            return -EINVAL;
        }
        if ((policy->audit_flags & (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX |
                                    XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) ==
            (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) {
            set_err(&rep, "ALLOW_XTENSA_LEGACY_WX and REQUIRE_XTENSA_SRAM_XTLIB are mutually exclusive");
            if (out_report) *out_report = rep;
            return -EINVAL;
        }
        exp_machine = policy->expected_machine;
        audit_flags = policy->audit_flags;
        if (policy->max_mem_pool_bytes > 0u) {
            if (policy->max_mem_pool_bytes > XRING_VDSP_HARD_POOL_MAX) {
                set_err(&rep, "policy max_mem_pool_bytes exceeds 64 MiB hard ceiling");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }
            max_pool = policy->max_mem_pool_bytes;
        }
    }

    if (elf_data[0] != 0x7Fu || elf_data[1] != 'E' ||
        elf_data[2] != 'L'  || elf_data[3] != 'F') {
        set_err(&rep, "invalid ELF magic");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    eclass = elf_data[4];
    if ((eclass != ELF_CLASS_32 && eclass != ELF_CLASS_64) ||
        elf_data[5] != ELF_DATA_2LSB ||
        elf_data[6] != 1u) {
        set_err(&rep, "unsupported ELF class, endianness, or ident version");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }

    if (eclass == ELF_CLASS_64 && elf_len < 64u) {
        set_err(&rep, "truncated ELF64 header");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (eclass == ELF_CLASS_32) {
        uint32_t ever;
        etype     = rd_le16(elf_data + 16u);
        emachine  = rd_le16(elf_data + 18u);
        ever      = rd_le32(elf_data + 20u);
        eentry    = (uint64_t)rd_le32(elf_data + 24u);
        phoff     = (uint64_t)rd_le32(elf_data + 28u);
        shoff     = (uint64_t)rd_le32(elf_data + 32u);
        eflags    = rd_le32(elf_data + 36u);
        ehsize    = rd_le16(elf_data + 40u);
        phentsize = rd_le16(elf_data + 42u);
        phnum     = rd_le16(elf_data + 44u);
        shentsize = rd_le16(elf_data + 46u);
        shnum     = rd_le16(elf_data + 48u);
        shstrndx  = rd_le16(elf_data + 50u);
        if (ever != 1u || ehsize != 52u) {
            set_err(&rep, "invalid ELF32 version or ehsize");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
    } else {
        uint32_t ever;
        etype     = rd_le16(elf_data + 16u);
        emachine  = rd_le16(elf_data + 18u);
        ever      = rd_le32(elf_data + 20u);
        eentry    = rd_le64(elf_data + 24u);
        phoff     = rd_le64(elf_data + 32u);
        shoff     = rd_le64(elf_data + 40u);
        eflags    = rd_le32(elf_data + 48u);
        ehsize    = rd_le16(elf_data + 52u);
        phentsize = rd_le16(elf_data + 54u);
        phnum     = rd_le16(elf_data + 56u);
        shentsize = rd_le16(elf_data + 58u);
        shnum     = rd_le16(elf_data + 60u);
        shstrndx  = rd_le16(elf_data + 62u);
        if (ever != 1u || ehsize != 64u) {
            set_err(&rep, "invalid ELF64 version or ehsize");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
    }

    rep.elf_class = eclass;
    rep.elf_type  = etype;
    rep.machine   = emachine;
    rep.elf_flags = eflags;
    rep.entry     = eentry;
    rep.phnum     = phnum;
    rep.shnum     = shnum;

    if (etype != ELF_ET_REL && etype != ELF_ET_EXEC && etype != ELF_ET_DYN) {
        set_err(&rep, "unsupported ELF type (expected ET_REL/ET_EXEC/ET_DYN)");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (!is_supported_machine(emachine)) {
        set_err(&rep, "unsupported ELF machine architecture");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (exp_machine != XRING_VDSP_EM_ANY && emachine != exp_machine) {
        set_err(&rep, "ELF machine does not match policy expected_machine");
        if (out_report) *out_report = rep;
        return -EPROTO;
    }
    if (emachine == XRING_VDSP_EM_XTENSA && eclass != ELF_CLASS_32) {
        set_err(&rep, "Xtensa plugin must be ELFCLASS32");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if ((audit_flags & XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB) != 0u &&
        emachine != XRING_VDSP_EM_XTENSA) {
        set_err(&rep, "XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB is only valid for EM_XTENSA");
        if (out_report) *out_report = rep;
        return -EPERM;
    }
    if ((emachine == XRING_VDSP_EM_AARCH64 || emachine == XRING_VDSP_EM_X86_64) &&
        eclass != ELF_CLASS_64) {
        set_err(&rep, "AArch64/x86_64 plugin must be ELFCLASS64");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (phnum == ELF_PN_XNUM || shstrndx == ELF_SHN_XINDEX) {
        set_err(&rep, "extended ELF PN_XNUM/SHN_XINDEX numbering unsupported");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (shnum == 0u && shoff != 0u) {
        set_err(&rep, "extended ELF section numbering (shnum==0 with shoff!=0) unsupported");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (phnum == 0u && phoff != 0u) {
        set_err(&rep, "non-zero e_phoff with phnum==0");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (etype == ELF_ET_REL && phnum != 0u) {
        set_err(&rep, "ET_REL object must not contain program headers");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (shnum == 0u && shstrndx != 0u) {
        set_err(&rep, "non-zero e_shstrndx with shnum==0");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    /* Validate section headers table bounds and every section. */
    if (shnum > 0u) {
        uint64_t expected_sh = (eclass == ELF_CLASS_32) ? 40u : 64u;
        uint64_t sh_total;
        uint64_t rel_alloc_bytes = 0u;
        uint32_t rel_alloc_secs = 0u;
        if ((uint64_t)shentsize != expected_sh) {
            set_err(&rep, "unexpected ELF section header entry size");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        sh_total = (uint64_t)shnum * (uint64_t)shentsize;
        if (shoff < (uint64_t)ehsize || shoff > (uint64_t)elf_len ||
            sh_total > (uint64_t)elf_len - shoff) {
            set_err(&rep, "ELF section header table overlaps ehdr or out of file bounds");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if (shstrndx != 0u && shstrndx >= shnum) {
            set_err(&rep, "ELF e_shstrndx out of range");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }

        for (i = 0u; i < shnum; ++i) {
            const uint8_t *sh = elf_data + (size_t)(shoff + (uint64_t)i * shentsize);
            uint32_t sh_type = rd_le32(sh + 4u);
            uint64_t sh_flags, sh_addr, sh_off, sh_sz, sh_align;
            if (eclass == ELF_CLASS_32) {
                sh_flags = (uint64_t)rd_le32(sh + 8u);
                sh_addr  = (uint64_t)rd_le32(sh + 12u);
                sh_off   = (uint64_t)rd_le32(sh + 16u);
                sh_sz    = (uint64_t)rd_le32(sh + 20u);
                sh_align = (uint64_t)rd_le32(sh + 32u);
            } else {
                sh_flags = rd_le64(sh + 8u);
                sh_addr  = rd_le64(sh + 16u);
                sh_off   = rd_le64(sh + 24u);
                sh_sz    = rd_le64(sh + 32u);
                sh_align = rd_le64(sh + 48u);
            }
            if (sh_align != 0u && !is_pow2_u64(sh_align)) {
                set_err(&rep, "section sh_addralign is not a power of two");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (sh_type != ELF_SHT_NOBITS && sh_sz > 0u) {
                if (sh_off > (uint64_t)elf_len || sh_sz > (uint64_t)elf_len - sh_off) {
                    set_err(&rep, "section file range exceeds file size");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
            }
            if ((sh_flags & ELF_SHF_ALLOC) != 0u) {
                if ((sh_flags & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) ==
                    (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) {
                    bool legacy_ok = (emachine == XRING_VDSP_EM_XTENSA) &&
                                     ((audit_flags & XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX) != 0u);
                    rep.wx_segment_count++;
                    if (!legacy_ok) {
                        set_err(&rep, "writable+executable (W^X violation) ALLOC section");
                        if (out_report) *out_report = rep;
                        return -EPERM;
                    }
                }
                if (etype != ELF_ET_REL && sh_sz > 0u) {
                    if (check_addr_span_no_wrap(eclass, sh_addr, sh_sz) != 0) {
                        set_err(&rep, "SHF_ALLOC section virtual address wrap");
                        if (out_report) *out_report = rep;
                        return -EOVERFLOW;
                    }
                    if (sh_align > 1u && (sh_addr & (sh_align - 1u)) != 0u) {
                        set_err(&rep, "SHF_ALLOC section sh_addr misaligned");
                        if (out_report) *out_report = rep;
                        return -EBADMSG;
                    }
                    if (etype == ELF_ET_EXEC) {
                        if (xring_vdsp_check_iova_range(sh_addr, sh_sz) != 0) {
                            rep.iova_clean = false;
                            if (ranges_overlap_u64(sh_addr, sh_addr + sh_sz - 1u,
                                                   XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END))
                                rep.mmio_clean = false;
                            set_err(&rep, "SHF_ALLOC section overlaps forbidden MMIO or reserved IOVA");
                            if (out_report) *out_report = rep;
                            return -EPERM;
                        }
                    } else if (ranges_overlap_u64(sh_addr, sh_addr + sh_sz - 1u,
                                                  XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END) ||
                               (emachine == XRING_VDSP_EM_XTENSA &&
                                overlaps_xtensa_reserved_nonnull(sh_addr, sh_addr + sh_sz - 1u))) {
                        rep.iova_clean = false;
                        if (ranges_overlap_u64(sh_addr, sh_addr + sh_sz - 1u,
                                               XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END))
                            rep.mmio_clean = false;
                        set_err(&rep, "ET_DYN SHF_ALLOC section overlaps forbidden MMIO or reserved IOVA");
                        if (out_report) *out_report = rep;
                        return -EPERM;
                    }
                }
                if (etype == ELF_ET_REL) {
                    if (sh_sz > UINT64_MAX - rel_alloc_bytes) {
                        set_err(&rep, "ET_REL alloc section size overflow");
                        if (out_report) *out_report = rep;
                        return -EOVERFLOW;
                    }
                    rel_alloc_bytes += sh_sz;
                    rel_alloc_secs++;
                    if (rel_alloc_bytes > (uint64_t)max_pool) {
                        set_err(&rep, "ET_REL alloc section footprint exceeds pool quota");
                        if (out_report) *out_report = rep;
                        return -ERANGE;
                    }
                }
            }
        }
        if (etype == ELF_ET_REL) {
            if (rel_alloc_secs == 0u || rel_alloc_bytes == 0u) {
                set_err(&rep, "ET_REL object has no allocated sections");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            rep.total_memsz = rel_alloc_bytes;
        }
    } else if (etype == ELF_ET_REL) {
        set_err(&rep, "ET_REL object missing section headers");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    /* Validate program headers (required for ET_EXEC / ET_DYN). */
    if (etype != ELF_ET_REL && phnum == 0u) {
        set_err(&rep, "ET_EXEC/ET_DYN plugin missing program headers");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (phnum > 0u) {
        uint64_t expected_ph = (eclass == ELF_CLASS_32) ? 32u : 56u;
        uint64_t ph_total;
        if ((uint64_t)phentsize != expected_ph) {
            set_err(&rep, "unexpected ELF program header entry size");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        ph_total = (uint64_t)phnum * (uint64_t)phentsize;
        if (phoff < (uint64_t)ehsize || phoff > (uint64_t)elf_len ||
            ph_total > (uint64_t)elf_len - phoff) {
            set_err(&rep, "ELF program header table overlaps ehdr or out of file bounds");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }

        for (i = 0u; i < phnum; ++i) {
            const uint8_t *ph = elf_data + (size_t)(phoff + (uint64_t)i * phentsize);
            uint32_t p_type, p_flags;
            uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;

            if (eclass == ELF_CLASS_32) {
                p_type   = rd_le32(ph + 0u);
                p_offset = (uint64_t)rd_le32(ph + 4u);
                p_vaddr  = (uint64_t)rd_le32(ph + 8u);
                p_paddr  = (uint64_t)rd_le32(ph + 12u);
                p_filesz = (uint64_t)rd_le32(ph + 16u);
                p_memsz  = (uint64_t)rd_le32(ph + 20u);
                p_flags  = rd_le32(ph + 24u);
                p_align  = (uint64_t)rd_le32(ph + 28u);
            } else {
                p_type   = rd_le32(ph + 0u);
                p_flags  = rd_le32(ph + 4u);
                p_offset = rd_le64(ph + 8u);
                p_vaddr  = rd_le64(ph + 16u);
                p_paddr  = rd_le64(ph + 24u);
                p_filesz = rd_le64(ph + 32u);
                p_memsz  = rd_le64(ph + 40u);
                p_align  = rd_le64(ph + 48u);
            }

            if (p_type == ELF_PT_DYNAMIC) {
                bool legacy_ok = (emachine == XRING_VDSP_EM_XTENSA) &&
                                 ((audit_flags & XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX) != 0u);
                rep.has_dynamic = true;
                if (p_offset > (uint64_t)elf_len || p_filesz > (uint64_t)elf_len - p_offset) {
                    set_err(&rep, "PT_DYNAMIC exceeds file bounds");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                if (!legacy_ok &&
                    dynamic_has_textrel(elf_data + (size_t)p_offset, (size_t)p_filesz, eclass)) {
                    rep.wx_segment_count++;
                    set_err(&rep, "PT_DYNAMIC DT_TEXTREL/DF_TEXTREL forbidden");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
                continue;
            }

            if (p_type == ELF_PT_GNU_STACK) {
                if ((p_flags & ELF_PF_X) != 0u) {
                    rep.wx_segment_count++;
                    set_err(&rep, "executable PT_GNU_STACK forbidden");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
                continue;
            }

            if (p_type == ELF_PT_INTERP) {
                set_err(&rep, "PT_INTERP forbidden in standalone VDSP plugin");
                if (out_report) *out_report = rep;
                return -EPERM;
            }

            if (p_type != ELF_PT_LOAD)
                continue;

            if (load_cnt >= XRING_VDSP_MAX_PT_LOAD) {
                set_err(&rep, "PT_LOAD segment count exceeds limit (16)");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }
            if (p_memsz == 0u) {
                set_err(&rep, "zero-sized PT_LOAD segment rejected");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (p_filesz > p_memsz) {
                set_err(&rep, "PT_LOAD p_filesz > p_memsz");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (p_offset > (uint64_t)elf_len || p_filesz > (uint64_t)elf_len - p_offset) {
                set_err(&rep, "PT_LOAD file range exceeds file size");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (p_align != 0u) {
                if (!is_pow2_u64(p_align)) {
                    set_err(&rep, "PT_LOAD p_align is not a power of two");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                if (p_align > 1u && ((p_vaddr & (p_align - 1u)) != (p_offset & (p_align - 1u)))) {
                    set_err(&rep, "PT_LOAD p_vaddr/p_offset alignment mismatch");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
            }

            /* Address wrap checks for BOTH p_vaddr and non-zero p_paddr. */
            if (check_addr_span_no_wrap(eclass, p_vaddr, p_memsz) != 0) {
                set_err(&rep, "PT_LOAD virtual address wrap");
                if (out_report) *out_report = rep;
                return -EOVERFLOW;
            }
            if (p_paddr != 0u && check_addr_span_no_wrap(eclass, p_paddr, p_memsz) != 0) {
                set_err(&rep, "PT_LOAD physical address wrap");
                if (out_report) *out_report = rep;
                return -EOVERFLOW;
            }

            /* W^X check. */
            if ((p_flags & (ELF_PF_W | ELF_PF_X)) == (ELF_PF_W | ELF_PF_X)) {
                bool legacy_ok = (emachine == XRING_VDSP_EM_XTENSA) &&
                                 ((audit_flags & XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX) != 0u);
                bool xtlib_ok  = (emachine == XRING_VDSP_EM_XTENSA) &&
                                 ((audit_flags & XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB) != 0u) &&
                                 ((i == 1u && (p_flags & 7u) == (ELF_PF_R | ELF_PF_W | ELF_PF_X)) ||
                                  (i == 2u && (p_flags & 7u) == (ELF_PF_W | ELF_PF_X)));
                rep.wx_segment_count++;
                if (!legacy_ok && !xtlib_ok) {
                    set_err(&rep, "writable+executable (W^X violation) PT_LOAD segment");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
            }

            /* MMIO & VDSP IOVA safety boundary checks. */
            if (etype == ELF_ET_EXEC) {
                if (xring_vdsp_check_iova_range(p_vaddr, p_memsz) != 0) {
                    rep.iova_clean = false;
                    if (ranges_overlap_u64(p_vaddr, p_vaddr + p_memsz - 1u,
                                           XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END))
                        rep.mmio_clean = false;
                    set_err(&rep, "PT_LOAD virtual address overlaps forbidden MMIO or reserved IOVA");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
                if (p_paddr != 0u && xring_vdsp_check_iova_range(p_paddr, p_memsz) != 0) {
                    rep.iova_clean = false;
                    if (ranges_overlap_u64(p_paddr, p_paddr + p_memsz - 1u,
                                           XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END))
                        rep.mmio_clean = false;
                    set_err(&rep, "PT_LOAD physical address overlaps forbidden MMIO or reserved IOVA");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
            } else {
                /* ET_DYN relocatable plugin (base-0 PIC allowed, including EM_XTENSA):
                 * block explicit HPC MMIO range and, for Xtensa, reserved stock IOVA bands. */
                bool v_mmio = ranges_overlap_u64(p_vaddr, p_vaddr + p_memsz - 1u,
                                                 XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END);
                bool p_mmio = (p_paddr != 0u) &&
                              ranges_overlap_u64(p_paddr, p_paddr + p_memsz - 1u,
                                                 XRING_VDSP_MMIO_HPC_START, XRING_VDSP_MMIO_HPC_END);
                bool xt_res = (emachine == XRING_VDSP_EM_XTENSA) &&
                              (overlaps_xtensa_reserved_nonnull(p_vaddr, p_vaddr + p_memsz - 1u) ||
                               (p_paddr != 0u &&
                                overlaps_xtensa_reserved_nonnull(p_paddr, p_paddr + p_memsz - 1u)));
                if (v_mmio || p_mmio || xt_res) {
                    if (v_mmio || p_mmio)
                        rep.mmio_clean = false;
                    rep.iova_clean = false;
                    set_err(&rep, "ET_DYN PT_LOAD overlaps forbidden MMIO or reserved IOVA");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
            }

            /* Accumulate memory pool quota with overflow check. */
            if (p_memsz > UINT64_MAX - rep.total_memsz ||
                p_filesz > UINT64_MAX - rep.total_filesz) {
                set_err(&rep, "PT_LOAD total size overflow");
                if (out_report) *out_report = rep;
                return -EOVERFLOW;
            }
            rep.total_memsz += p_memsz;
            rep.total_filesz += p_filesz;
            if (rep.total_memsz > (uint64_t)max_pool) {
                set_err(&rep, "PT_LOAD total memory footprint exceeds pool quota");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }

            if (load_cnt == 0u || p_vaddr < rep.min_vaddr)
                rep.min_vaddr = p_vaddr;
            if (p_vaddr + p_memsz > rep.max_vaddr_end)
                rep.max_vaddr_end = p_vaddr + p_memsz;

            loads[load_cnt].start = p_vaddr;
            loads[load_cnt].end_incl = p_vaddr + p_memsz - 1u;
            loads[load_cnt].has_paddr = (p_paddr != 0u);
            loads[load_cnt].pstart = p_paddr;
            loads[load_cnt].pend_incl = (p_paddr != 0u) ? (p_paddr + p_memsz - 1u) : 0u;
            loads[load_cnt].flags = p_flags;
            loads[load_cnt].filesz = p_filesz;
            ++load_cnt;
        }
    }

    rep.load_seg_count = load_cnt;

    /* Check PT_LOAD virtual/physical non-overlap and ET_EXEC entry-point containment. */
    for (i = 0u; i < load_cnt; ++i) {
        for (j = i + 1u; j < load_cnt; ++j) {
            if (ranges_overlap_u64(loads[i].start, loads[i].end_incl,
                                   loads[j].start, loads[j].end_incl)) {
                set_err(&rep, "overlapping PT_LOAD virtual address ranges");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (etype == ELF_ET_EXEC && loads[i].has_paddr && loads[j].has_paddr &&
                ranges_overlap_u64(loads[i].pstart, loads[i].pend_incl,
                                   loads[j].pstart, loads[j].pend_incl)) {
                set_err(&rep, "overlapping PT_LOAD physical address ranges");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
        }
        if (etype == ELF_ET_EXEC && (loads[i].flags & ELF_PF_X) != 0u && loads[i].filesz > 0u) {
            if (eentry >= loads[i].start && eentry < loads[i].start + loads[i].filesz)
                entry_in_exec = true;
        }
    }

    if (etype != ELF_ET_REL && load_cnt == 0u) {
        set_err(&rep, "ET_EXEC/ET_DYN plugin has zero PT_LOAD segments");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (etype == ELF_ET_EXEC && !entry_in_exec) {
        set_err(&rep, "ET_EXEC e_entry outside any executable PT_LOAD file range");
        if (out_report) *out_report = rep;
        return -EPERM;
    }

    if (emachine == XRING_VDSP_EM_XTENSA) {
        char xerr[128];
        int xrc = xring_vdsp_elf_check_sram_xtlib_compat(elf_data, elf_len, NULL, xerr, sizeof(xerr));
        rep.sram_xtlib_compat = (xrc == 0);
        if ((audit_flags & XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB) != 0u && xrc != 0) {
            set_err(&rep, xerr[0] ? xerr : "Xtensa ELF does not satisfy sram.bin xtlib 4-PHDR contract");
            if (out_report) *out_report = rep;
            return xrc;
        }
    }

    if (out_report)
        *out_report = rep;
    return 0;
}

static bool is_valid_pkg_name(const char name[XRING_VDSP_PKG_NAME_MAX])
{
    size_t i;
    bool seen_nul = false;

    if (name[0] == '\0')
        return false;
    for (i = 0u; i < XRING_VDSP_PKG_NAME_MAX; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == 0u) {
            seen_nul = true;
            continue;
        }
        if (seen_nul)
            return false; /* Must have zero-padded tail after NUL. */
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return false;
    }
    return seen_nul;
}

static uint32_t compute_pkg_hdr_crc32(const uint8_t hdr[XRING_VDSP_PKG_HDR_SIZE])
{
    const uint8_t zero4[4] = {0u, 0u, 0u, 0u};
    uint32_t crc;
    /* header_crc32 sits at offset 0x40 (64..67). */
    crc = xring_vdsp_crc32_update(0u, hdr, 64u);
    crc = xring_vdsp_crc32_update(crc, zero4, 4u);
    crc = xring_vdsp_crc32_update(crc, hdr + 68u, 12u);
    return crc;
}

static int validate_pkg_manifest_fields(const xring_vdsp_pkg_hdr_t *h)
{
    if (h->version != XRING_VDSP_PKG_VERSION || h->abi_version != XRING_VDSP_PKG_ABI_VERSION)
        return -ENOTSUP;
    if (h->op_id < XRING_VDSP_OPEN_OP_ID_MIN || h->op_id == XRING_VDSP_OPEN_OP_ID_INVALID)
        return -ERANGE;
    if (!is_supported_machine(h->target_arch))
        return -ENOTSUP;
    if ((h->flags & ~XRING_VDSP_PKG_VALID_FLAGS) != 0u)
        return -EBADMSG;
    {
        bool has_strict = (h->flags & XRING_VDSP_PKG_FLAG_STRICT_WX) != 0u;
        bool has_xtlib  = (h->flags & XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT) != 0u;
        if (has_strict == has_xtlib)
            return -EBADMSG; /* Exactly one of STRICT_WX or XTENSA_XTLIB_COMPAT must be set. */
        if (has_xtlib && h->target_arch != XRING_VDSP_EM_XTENSA)
            return -EPERM;
    }
    if (h->max_scratch_bytes > XRING_VDSP_HARD_SCRATCH_MAX)
        return -ERANGE;
    if (h->max_dma_pool_bytes == 0u || h->max_dma_pool_bytes > XRING_VDSP_HARD_POOL_MAX)
        return -ERANGE;
    if (h->max_inline_in_bytes > XRING_VDSP_INLINE_INDATA_MAX ||
        h->max_inline_out_bytes > XRING_VDSP_INLINE_OUTDATA_MAX ||
        h->max_buffers > XRING_VDSP_INLINE_BUF_MAX)
        return -ERANGE;
    if (h->reserved0 != 0u || h->reserved1[0] != 0u ||
        h->reserved1[1] != 0u || h->reserved1[2] != 0u)
        return -EBADMSG;
    if (!is_valid_pkg_name(h->name))
        return -EBADMSG;
    if (h->elf_size < 52u || h->elf_size > XRING_VDSP_DEFAULT_POOL_MAX)
        return -ERANGE;
    return 0;
}

XRING_VDSP_API int xring_vdsp_pkg_pack(
    const xring_vdsp_pkg_spec_t *spec,
    const uint8_t *elf_data,
    size_t elf_len,
    uint8_t **out_pkg,
    size_t *out_pkg_len)
{
    xring_vdsp_pkg_hdr_t hdr;
    xring_vdsp_elf_policy_t pol;
    xring_vdsp_elf_report_t erep;
    uint8_t *buf;
    uint32_t elf_crc, hdr_crc;
    int rc;

    if (out_pkg)
        *out_pkg = NULL;
    if (out_pkg_len)
        *out_pkg_len = 0u;
    if (!spec || !elf_data || elf_len < 52u || elf_len > XRING_VDSP_DEFAULT_POOL_MAX ||
        !out_pkg || !out_pkg_len)
        return -EINVAL;

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic[0] = (uint8_t)XRING_VDSP_PKG_MAGIC_0;
    hdr.magic[1] = (uint8_t)XRING_VDSP_PKG_MAGIC_1;
    hdr.magic[2] = (uint8_t)XRING_VDSP_PKG_MAGIC_2;
    hdr.magic[3] = (uint8_t)XRING_VDSP_PKG_MAGIC_3;
    hdr.version              = XRING_VDSP_PKG_VERSION;
    hdr.abi_version          = XRING_VDSP_PKG_ABI_VERSION;
    hdr.op_id                = spec->op_id;
    hdr.target_arch          = spec->target_arch;
    if ((spec->flags & XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT) != 0u) {
        if ((spec->flags & XRING_VDSP_PKG_FLAG_STRICT_WX) != 0u)
            return -EINVAL;
        hdr.flags = spec->flags;
    } else {
        hdr.flags = (uint16_t)(spec->flags | XRING_VDSP_PKG_FLAG_STRICT_WX);
    }
    hdr.max_scratch_bytes    = spec->max_scratch_bytes;
    hdr.max_dma_pool_bytes   = spec->max_dma_pool_bytes;
    hdr.max_inline_in_bytes  = spec->max_inline_in_bytes;
    hdr.max_inline_out_bytes = spec->max_inline_out_bytes;
    hdr.max_buffers          = spec->max_buffers;
    memcpy(hdr.name, spec->name, sizeof(hdr.name));
    hdr.elf_size             = (uint32_t)elf_len;

    rc = validate_pkg_manifest_fields(&hdr);
    if (rc != 0)
        return rc;

    memset(&pol, 0, sizeof(pol));
    pol.expected_machine = spec->target_arch;
    pol.max_mem_pool_bytes = spec->max_dma_pool_bytes;
    pol.audit_flags = ((hdr.flags & XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT) != 0u)
        ? XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB
        : XRING_VDSP_ELF_AUDIT_STRICT;

    rc = xring_vdsp_elf_validate(elf_data, elf_len, &pol, &erep);
    if (rc != 0)
        return rc;
    if (erep.elf_type == ELF_ET_REL)
        return -ENOTSUP; /* Loadable XVDP packages require linked ET_EXEC or ET_DYN. */

    buf = (uint8_t *)calloc(1u, XRING_VDSP_PKG_HDR_SIZE + elf_len);
    if (!buf)
        return -ENOMEM;

    elf_crc = xring_vdsp_crc32(elf_data, elf_len);

    memcpy(buf + 0u, hdr.magic, 4u);
    wr_le16(buf + 4u, hdr.version);
    wr_le16(buf + 6u, hdr.abi_version);
    wr_le32(buf + 8u, hdr.op_id);
    wr_le16(buf + 12u, hdr.target_arch);
    wr_le16(buf + 14u, hdr.flags);
    wr_le32(buf + 16u, hdr.max_scratch_bytes);
    wr_le32(buf + 20u, hdr.max_dma_pool_bytes);
    wr_le16(buf + 24u, hdr.max_inline_in_bytes);
    wr_le16(buf + 26u, hdr.max_inline_out_bytes);
    wr_le16(buf + 28u, hdr.max_buffers);
    wr_le16(buf + 30u, 0u);
    memcpy(buf + 32u, hdr.name, XRING_VDSP_PKG_NAME_MAX);
    wr_le32(buf + 56u, hdr.elf_size);
    wr_le32(buf + 60u, elf_crc);
    wr_le32(buf + 64u, 0u);
    hdr_crc = compute_pkg_hdr_crc32(buf);
    wr_le32(buf + 64u, hdr_crc);

    memcpy(buf + XRING_VDSP_PKG_HDR_SIZE, elf_data, elf_len);

    *out_pkg = buf;
    *out_pkg_len = XRING_VDSP_PKG_HDR_SIZE + elf_len;
    return 0;
}

XRING_VDSP_API int xring_vdsp_pkg_validate(
    const uint8_t *pkg_data,
    size_t pkg_len,
    const xring_vdsp_elf_policy_t *policy,
    xring_vdsp_pkg_report_t *out_report)
{
    xring_vdsp_pkg_report_t rep;
    xring_vdsp_elf_policy_t eff_pol;
    const uint8_t *elf_ptr;
    uint32_t calc_hcrc, calc_ecrc;
    int rc;

    memset(&rep, 0, sizeof(rep));
    if (!pkg_data || pkg_len < XRING_VDSP_PKG_HDR_SIZE) {
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (pkg_data[0] != (uint8_t)XRING_VDSP_PKG_MAGIC_0 ||
        pkg_data[1] != (uint8_t)XRING_VDSP_PKG_MAGIC_1 ||
        pkg_data[2] != (uint8_t)XRING_VDSP_PKG_MAGIC_2 ||
        pkg_data[3] != (uint8_t)XRING_VDSP_PKG_MAGIC_3) {
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    memcpy(rep.hdr.magic, pkg_data, 4u);
    rep.hdr.version              = rd_le16(pkg_data + 4u);
    rep.hdr.abi_version          = rd_le16(pkg_data + 6u);
    rep.hdr.op_id                = rd_le32(pkg_data + 8u);
    rep.hdr.target_arch          = rd_le16(pkg_data + 12u);
    rep.hdr.flags                = rd_le16(pkg_data + 14u);
    rep.hdr.max_scratch_bytes    = rd_le32(pkg_data + 16u);
    rep.hdr.max_dma_pool_bytes   = rd_le32(pkg_data + 20u);
    rep.hdr.max_inline_in_bytes  = rd_le16(pkg_data + 24u);
    rep.hdr.max_inline_out_bytes = rd_le16(pkg_data + 26u);
    rep.hdr.max_buffers          = rd_le16(pkg_data + 28u);
    rep.hdr.reserved0            = rd_le16(pkg_data + 30u);
    memcpy(rep.hdr.name, pkg_data + 32u, XRING_VDSP_PKG_NAME_MAX);
    rep.hdr.elf_size             = rd_le32(pkg_data + 56u);
    rep.hdr.elf_crc32            = rd_le32(pkg_data + 60u);
    rep.hdr.header_crc32         = rd_le32(pkg_data + 64u);
    rep.hdr.reserved1[0]         = rd_le32(pkg_data + 68u);
    rep.hdr.reserved1[1]         = rd_le32(pkg_data + 72u);
    rep.hdr.reserved1[2]         = rd_le32(pkg_data + 76u);

    calc_hcrc = compute_pkg_hdr_crc32(pkg_data);
    rep.header_crc_ok = (calc_hcrc == rep.hdr.header_crc32);
    if (!rep.header_crc_ok) {
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    rc = validate_pkg_manifest_fields(&rep.hdr);
    if (rc != 0) {
        if (out_report) *out_report = rep;
        return rc;
    }

    if ((size_t)rep.hdr.elf_size + XRING_VDSP_PKG_HDR_SIZE != pkg_len) {
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    elf_ptr = pkg_data + XRING_VDSP_PKG_HDR_SIZE;
    calc_ecrc = xring_vdsp_crc32(elf_ptr, (size_t)rep.hdr.elf_size);
    rep.elf_crc_ok = (calc_ecrc == rep.hdr.elf_crc32);
    if (!rep.elf_crc_ok) {
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    memset(&eff_pol, 0, sizeof(eff_pol));
    eff_pol.expected_machine = rep.hdr.target_arch;
    eff_pol.max_mem_pool_bytes = rep.hdr.max_dma_pool_bytes;
    eff_pol.audit_flags = ((rep.hdr.flags & XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT) != 0u)
        ? XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB
        : XRING_VDSP_ELF_AUDIT_STRICT;

    if (policy) {
        if ((policy->audit_flags & ~ELF_VALID_AUDIT_FLAGS) != 0u) {
            if (out_report) *out_report = rep;
            return -EINVAL;
        }
        if ((policy->audit_flags & (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX |
                                    XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) ==
            (XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX | XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB)) {
            set_err(&rep.elf, "ALLOW_XTENSA_LEGACY_WX and REQUIRE_XTENSA_SRAM_XTLIB are mutually exclusive");
            if (out_report) *out_report = rep;
            return -EINVAL;
        }
        if ((policy->audit_flags & XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB) != 0u) {
            if (rep.hdr.target_arch != XRING_VDSP_EM_XTENSA ||
                (rep.hdr.flags & XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT) == 0u) {
                set_err(&rep.elf, "policy requires Xtensa sram.bin xtlib-compatible package");
                if (out_report) *out_report = rep;
                return -EPERM;
            }
            eff_pol.audit_flags = XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
        }
        if (policy->max_mem_pool_bytes > XRING_VDSP_HARD_POOL_MAX) {
            if (out_report) *out_report = rep;
            return -ERANGE;
        }
        if (policy->expected_machine != XRING_VDSP_EM_ANY &&
            policy->expected_machine != rep.hdr.target_arch) {
            if (out_report) *out_report = rep;
            return -EPROTO;
        }
        if (policy->max_mem_pool_bytes > 0u &&
            rep.hdr.max_dma_pool_bytes > policy->max_mem_pool_bytes) {
            set_err(&rep.elf, "package manifest max_dma_pool_bytes exceeds policy limit");
            if (out_report) *out_report = rep;
            return -ERANGE;
        }
    }

    rc = xring_vdsp_elf_validate(elf_ptr, (size_t)rep.hdr.elf_size, &eff_pol, &rep.elf);
    if (rc == 0 && rep.elf.elf_type == ELF_ET_REL)
        rc = -ENOTSUP;
    if (out_report)
        *out_report = rep;
    return rc;
}

XRING_VDSP_API int xring_vdsp_task_validate(
    const xring_vdsp_task_desc_t *task,
    bool require_open_op_id)
{
    uint32_t i, b;

    if (!task)
        return -EINVAL;
    if (task->priority > XRING_VDSP_MAX_PRIORITY)
        return -ERANGE;
    if (task->cmd_num == 0u || task->cmd_num > XRING_VDSP_CMD_MAX_NUM)
        return -ERANGE;

    for (i = 0u; i < task->cmd_num; ++i) {
        const xring_vdsp_cmd_desc_t *cmd = &task->cmds[i];
        if (require_open_op_id &&
            (cmd->op_id < XRING_VDSP_OPEN_OP_ID_MIN ||
             cmd->op_id == XRING_VDSP_OPEN_OP_ID_INVALID))
            return -EPERM;
        if (cmd->in_data_size > XRING_VDSP_INLINE_INDATA_MAX ||
            cmd->out_data_size > XRING_VDSP_INLINE_OUTDATA_MAX ||
            cmd->buffer_num > XRING_VDSP_INLINE_BUF_MAX)
            return -ERANGE;

        for (b = 0u; b < cmd->buffer_num; ++b) {
            const xring_vdsp_buf_desc_t *bd = &cmd->buffers[b];
            uint32_t k;
            int rc;
            if (bd->flags == 0u || (bd->flags & ~XRING_VDSP_BUF_FLAG_RW) != 0u)
                return -EINVAL;
            if (bd->size == 0u || bd->size > XRING_VDSP_HARD_POOL_MAX)
                return -ERANGE;
            rc = xring_vdsp_check_iova_range((uint64_t)bd->iova, (uint64_t)bd->size);
            if (rc != 0)
                return rc;
            /* Reject aliasing IOVA ranges when either buffer is writable (R/W or W/W). */
            for (k = 0u; k < b; ++k) {
                const xring_vdsp_buf_desc_t *prev = &cmd->buffers[k];
                if (((bd->flags | prev->flags) & XRING_VDSP_BUF_FLAG_WRITE) != 0u) {
                    uint64_t a0 = (uint64_t)prev->iova;
                    uint64_t a1 = a0 + (uint64_t)prev->size - 1u;
                    uint64_t b0 = (uint64_t)bd->iova;
                    uint64_t b1 = b0 + (uint64_t)bd->size - 1u;
                    if (ranges_overlap_u64(a0, a1, b0, b1))
                        return -EINVAL;
                }
            }
        }
    }
    return 0;
}
