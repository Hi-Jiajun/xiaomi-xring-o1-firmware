/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_plugin.h - XRING O1 VDSP ELF32/ELF64 safety validator,
 * IOVA / MMIO boundary enforcer, XRP command task validator, and XVDP
 * independent open plugin package container.
 */
#ifndef XRING_VDSP_PLUGIN_H
#define XRING_VDSP_PLUGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_VDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_API __attribute__((visibility("default")))
#else
#define XRING_VDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Verified ELF machine IDs. */
#define XRING_VDSP_EM_ANY                 0u
#define XRING_VDSP_EM_X86_64              62u
#define XRING_VDSP_EM_XTENSA              94u
#define XRING_VDSP_EM_AARCH64             183u

/* Verified XRP hardware and memory map bounds (from xrp_internal.h / O1_hpc.dtsi). */
#define XRING_VDSP_IOVA_NULL_END          0x00000FFFu
#define XRING_VDSP_SRAM_ADDR              0x10000000u
#define XRING_VDSP_SRAM_SIZE              (2u * 1024u * 1024u)
#define XRING_VDSP_COMM_ADDR              0x10200000u
#define XRING_VDSP_MDR_ADDR               0x102B0000u
#define XRING_VDSP_RESERVE_SRAM_END       0x102FFFFFu
#define XRING_VDSP_SROM_ADDR              0x50000000u
#define XRING_VDSP_SROM_SIZE              (3u * 1024u * 1024u)
#define XRING_VDSP_RESERVE_SROM_END       0x50FFFFFFu
#define XRING_VDSP_RESERVE_8000_START     0x80000000u
#define XRING_VDSP_RESERVE_8000_END       0x80000FFFu
#define XRING_VDSP_RESERVE_HIGH_START     0xD0000000u
#define XRING_VDSP_RESERVE_HIGH_END       0xFFFFFFFFu
#define XRING_VDSP_MMIO_HPC_START         0xE9000000u
#define XRING_VDSP_MMIO_HPC_END           0xE9FFFFFFu
#define XRING_VDSP_BOOT_ADDR              0xE9200000u

/* Verified XRP command queue limits (from xrp_kernel_defs.h / xrp_task.c). */
#define XRING_VDSP_MAX_PRIORITY           3u
#define XRING_VDSP_CMD_MAX_NUM            8u
#define XRING_VDSP_INLINE_INDATA_MAX      256u
#define XRING_VDSP_INLINE_OUTDATA_MAX     16u
#define XRING_VDSP_INLINE_BUF_MAX         8u
#define XRING_VDSP_BUF_FLAG_READ          0x1u
#define XRING_VDSP_BUF_FLAG_WRITE         0x2u
#define XRING_VDSP_BUF_FLAG_RW            0x3u

/* Open plugin security policy ceilings. */
#define XRING_VDSP_OPEN_OP_ID_MIN         0x80000000u
#define XRING_VDSP_OPEN_OP_ID_INVALID     0xFFFFFFFFu
#define XRING_VDSP_DEFAULT_POOL_MAX       (16u * 1024u * 1024u)
#define XRING_VDSP_HARD_POOL_MAX          (64u * 1024u * 1024u)
#define XRING_VDSP_HARD_SCRATCH_MAX       (16u * 1024u * 1024u)
#define XRING_VDSP_MAX_PT_LOAD            16u

/* XVDP independent plugin package header (80 bytes, little-endian). */
#define XRING_VDSP_PKG_MAGIC_0            'X'
#define XRING_VDSP_PKG_MAGIC_1            'V'
#define XRING_VDSP_PKG_MAGIC_2            'D'
#define XRING_VDSP_PKG_MAGIC_3            'P'
#define XRING_VDSP_PKG_VERSION            1u
#define XRING_VDSP_PKG_ABI_VERSION        1u
#define XRING_VDSP_PKG_HDR_SIZE           80u
#define XRING_VDSP_PKG_NAME_MAX           24u
#define XRING_VDSP_PKG_FLAG_STRICT_WX          0x0001u
#define XRING_VDSP_PKG_FLAG_CAP_LUT3D          0x0002u
#define XRING_VDSP_PKG_FLAG_CAP_DENOISE        0x0004u
#define XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT 0x0008u
#define XRING_VDSP_PKG_VALID_FLAGS        (XRING_VDSP_PKG_FLAG_STRICT_WX | \
                                           XRING_VDSP_PKG_FLAG_CAP_LUT3D | \
                                           XRING_VDSP_PKG_FLAG_CAP_DENOISE | \
                                           XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT)

/* ELF audit flags. */
#define XRING_VDSP_ELF_AUDIT_STRICT               0x00000000u
#define XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX     0x00000001u
#define XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB  0x00000002u

typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t abi_version;
    uint32_t op_id;
    uint16_t target_arch;
    uint16_t flags;
    uint32_t max_scratch_bytes;
    uint32_t max_dma_pool_bytes;
    uint16_t max_inline_in_bytes;
    uint16_t max_inline_out_bytes;
    uint16_t max_buffers;
    uint16_t reserved0;
    char     name[XRING_VDSP_PKG_NAME_MAX];
    uint32_t elf_size;
    uint32_t elf_crc32;
    uint32_t header_crc32;
    uint32_t reserved1[3];
} xring_vdsp_pkg_hdr_t;

_Static_assert(sizeof(xring_vdsp_pkg_hdr_t) == XRING_VDSP_PKG_HDR_SIZE,
               "xring_vdsp_pkg_hdr_t must be 80 bytes");

typedef struct {
    uint16_t expected_machine;   /* 0 = any supported (Xtensa/AArch64/x86_64) */
    uint32_t max_mem_pool_bytes; /* 0 = default 16 MiB; capped at 64 MiB */
    uint32_t audit_flags;        /* XRING_VDSP_ELF_* */
} xring_vdsp_elf_policy_t;

typedef struct {
    uint8_t  elf_class;          /* 1 = ELF32, 2 = ELF64 */
    uint16_t elf_type;           /* ET_REL=1, ET_EXEC=2, ET_DYN=3 */
    uint16_t machine;
    uint32_t elf_flags;
    uint64_t entry;
    uint16_t phnum;
    uint16_t shnum;
    uint32_t load_seg_count;
    uint64_t total_filesz;
    uint64_t total_memsz;
    uint64_t min_vaddr;
    uint64_t max_vaddr_end;
    uint32_t wx_segment_count;
    bool     has_dynamic;
    bool     mmio_clean;
    bool     iova_clean;
    bool     sram_xtlib_compat;
    char     error_detail[128];
} xring_vdsp_elf_report_t;

/*
 * Silicon-verified XRING O1 stock sram.bin xtlib 4-PHDR PIL compatibility
 * summary (derived from validate_dynamic_splitload / xtlib_split_pi_library_size
 * / xtlib_get_dyn_info DT_RELA).
 */
typedef struct {
    bool     compat_ok;
    uint32_t max_sh_align;
    uint32_t code_memsz;
    uint32_t data_memsz;
    uint32_t worst_code_bytes;
    uint32_t worst_data_bytes;
    uint32_t min_pil_buf_bytes;
    uint32_t entry_vaddr;
    uint32_t init_vaddr;
    uint32_t fini_vaddr;
    uint32_t rela_count;
} xring_vdsp_xtlib_info_t;

typedef struct {
    uint32_t op_id;
    uint16_t target_arch;
    uint16_t flags;
    uint32_t max_scratch_bytes;
    uint32_t max_dma_pool_bytes;
    uint16_t max_inline_in_bytes;
    uint16_t max_inline_out_bytes;
    uint16_t max_buffers;
    char     name[XRING_VDSP_PKG_NAME_MAX];
} xring_vdsp_pkg_spec_t;

typedef struct {
    xring_vdsp_pkg_hdr_t    hdr;
    xring_vdsp_elf_report_t elf;
    bool                    header_crc_ok;
    bool                    elf_crc_ok;
} xring_vdsp_pkg_report_t;

/* Independent XRP buffer & task descriptors mirroring xrp_kernel_defs.h. */
typedef struct {
    uint32_t flags;
    uint32_t size;
    uint32_t iova;
} xring_vdsp_buf_desc_t;

typedef struct {
    uint32_t op_id;
    uint32_t in_data_size;
    uint32_t out_data_size;
    uint32_t buffer_num;
    xring_vdsp_buf_desc_t buffers[XRING_VDSP_INLINE_BUF_MAX];
} xring_vdsp_cmd_desc_t;

typedef struct {
    uint32_t priority;
    uint32_t cmd_num;
    xring_vdsp_cmd_desc_t cmds[XRING_VDSP_CMD_MAX_NUM];
} xring_vdsp_task_desc_t;

/* Validate a 32-bit VDSP IOVA range [addr, addr + size) against forbidden
 * MMIO, null-page, and stock firmware/DTS reserved ranges. */
XRING_VDSP_API int xring_vdsp_check_iova_range(uint64_t addr, uint64_t size);

/* Validate an ELF32 or ELF64 plugin binary against strict bounds, alignment,
 * overlap, W^X, MMIO/IOVA, and memory-pool quota rules. */
XRING_VDSP_API int xring_vdsp_elf_validate(
    const uint8_t *elf_data,
    size_t elf_len,
    const xring_vdsp_elf_policy_t *policy,
    xring_vdsp_elf_report_t *out_report);

/*
 * Verify that an ELF32 EM_XTENSA PIL image satisfies the exact XRING O1 stock
 * sram.bin xtlib 4-PHDR contract:
 *   PH[0] PT_LOAD    (PF_R|PF_X   = 5) code segment containing e_entry/DT_INIT/DT_FINI
 *   PH[1] PT_LOAD    (PF_R|PF_W|X = 7) data segment (section headers remain non-WX)
 *   PH[2] PT_LOAD    (PF_W|PF_X   = 3) metadata segment covering PT_DYNAMIC + DT_RELA
 *   PH[3] PT_DYNAMIC (PF_R|PF_W   = 6) zero DT_TEXTREL, zero DT_NEEDED
 * Computes worst-case xtlib code+data footprint and minimum 128B-aligned host
 * PIL registration buffer size. Returns 0 on pass or negative errno on failure.
 */
XRING_VDSP_API int xring_vdsp_elf_check_sram_xtlib_compat(
    const uint8_t *elf_data,
    size_t elf_len,
    xring_vdsp_xtlib_info_t *out_info,
    char *err_buf,
    size_t err_cap);

/* Pack a verified strict W^X ELF into an integrity-checked XVDP package. */
XRING_VDSP_API int xring_vdsp_pkg_pack(
    const xring_vdsp_pkg_spec_t *spec,
    const uint8_t *elf_data,
    size_t elf_len,
    uint8_t **out_pkg,
    size_t *out_pkg_len);

/* Fail-closed verification of an XVDP plugin package (header CRC + ELF CRC +
 * manifest quotas + embedded ELF strict validation). */
XRING_VDSP_API int xring_vdsp_pkg_validate(
    const uint8_t *pkg_data,
    size_t pkg_len,
    const xring_vdsp_elf_policy_t *policy,
    xring_vdsp_pkg_report_t *out_report);

/* Validate an XRP task submission descriptor against kernel queue/IOVA limits. */
XRING_VDSP_API int xring_vdsp_task_validate(
    const xring_vdsp_task_desc_t *task,
    bool require_open_op_id);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_PLUGIN_H */
