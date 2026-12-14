/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_pil_abi.h - Independent XRING O1 VDSP PIL (Position-Independent
 * Library) runtime ABI contract for Xtensa scalar plugins.
 *
 * Matches the open-source XRING O1 kernel XRP wire structures (xrp_kernel_defs.h:
 * struct xrp_vdsp_buffer, struct common_param, struct xrp_vdsp_cmd = 440 B) and
 * the observed VDSP firmware pil_start() / custom_function_list registration ABI.
 */
#ifndef XRING_VDSP_PIL_ABI_H
#define XRING_VDSP_PIL_ABI_H

#include <stddef.h>
#include <stdint.h>

#define XRING_VDSP_PIL_INLINE_IN_BYTES   256u
#define XRING_VDSP_PIL_INLINE_OUT_BYTES  16u
#define XRING_VDSP_PIL_INLINE_BUF_MAX    8u
#define XRING_VDSP_PIL_CMD_BYTES         440u

/*
 * Legacy Cadence XRP buffer direction bitmask constants (xrp_kernel_defs.h).
 * Note: For XRING O1 stock sram.bin 0x31/0x41 commands, host callers MUST use
 * the silicon-verified 0/1/2 enum defined in xring_vdsp_uapi.h:
 *   XRING_VDSP_SRAM_BUF_FLAG_INPUT  (0)
 *   XRING_VDSP_SRAM_BUF_FLAG_OUTPUT (1)
 *   XRING_VDSP_SRAM_BUF_FLAG_INOUT  (2)
 */
#define XRING_VDSP_PIL_BUF_READ          0x1u
#define XRING_VDSP_PIL_BUF_WRITE         0x2u
#define XRING_VDSP_PIL_BUF_RW            0x3u

#define XRING_VDSP_PIL_SRAM_FLAG_INPUT   0u
#define XRING_VDSP_PIL_SRAM_FLAG_OUTPUT  1u
#define XRING_VDSP_PIL_SRAM_FLAG_INOUT   2u

/* Sentinel magic "XVPS" (XRING VDSP PIL Smoke) returned in out_data[0..3]. */
#define XRING_VDSP_PIL_SMOKE_MAGIC       0x58565053u

typedef struct {
    uint32_t flag;
    uint32_t size;
    uint32_t addr;
} xring_vdsp_pil_buffer_t;

typedef struct {
    uint32_t op_id;
    uint32_t input_num;
    uint32_t output_num;
    uint32_t io_size[XRING_VDSP_PIL_INLINE_BUF_MAX];
    uint32_t cycle;
} xring_vdsp_pil_common_param_t;

typedef struct {
    uint32_t                      in_data_size;
    uint32_t                      out_data_size;
    uint32_t                      buffer_num;
    uint8_t                       in_data[XRING_VDSP_PIL_INLINE_IN_BYTES];
    uint8_t                       out_data[XRING_VDSP_PIL_INLINE_OUT_BYTES];
    xring_vdsp_pil_buffer_t       buffer[XRING_VDSP_PIL_INLINE_BUF_MAX];
    uint32_t                      profile_level;
    uint32_t                      total_cycle;
    uint32_t                      status;
    xring_vdsp_pil_common_param_t com_param;
} xring_vdsp_pil_cmd_t;

_Static_assert(sizeof(xring_vdsp_pil_cmd_t) == XRING_VDSP_PIL_CMD_BYTES,
               "xring_vdsp_pil_cmd_t must match 440-byte kernel struct xrp_vdsp_cmd");

typedef int (*xring_vdsp_pil_op_fn_t)(xring_vdsp_pil_cmd_t *cmd);

typedef struct {
    uint32_t               func_num;
    xring_vdsp_pil_op_fn_t funcs[1];
} xring_vdsp_pil_func_table_t;

/* Safe unaligned-free little-endian helpers (XCHAL_UNALIGNED_LOAD_EXCEPTION=1). */
static inline uint32_t xring_pil_rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void xring_pil_wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* Fail-closed 32-bit VDSP SMMU IOVA range check inside plugin code. */
static inline int xring_pil_iova_is_safe(uint32_t addr, uint32_t size)
{
    uint32_t end_incl;
    if (size == 0u || addr > 0xFFFFFFFFu - (size - 1u))
        return 0;
    end_incl = addr + (size - 1u);
    /* Null-page guard [0x00000000..0x00000FFF] */
    if (addr <= 0x00000FFFu)
        return 0;
    /* Stock VDSP_SRAM + COMM + MDR [0x10000000..0x102FFFFF] */
    if (addr <= 0x102FFFFFu && end_incl >= 0x10000000u)
        return 0;
    /* Stock VDSP_SROM [0x50000000..0x50FFFFFF] */
    if (addr <= 0x50FFFFFFu && end_incl >= 0x50000000u)
        return 0;
    /* DTS guard [0x80000000..0x80000FFF] */
    if (addr <= 0x80000FFFu && end_incl >= 0x80000000u)
        return 0;
    /* DTS high reserve + HPC/VDSP MMIO [0xD0000000..0xFFFFFFFF] */
    if (end_incl >= 0xD0000000u)
        return 0;
    return 1;
}

#ifdef __cplusplus
extern "C" {
#endif

void _pil_init(void);
void _pil_fini(void);
const xring_vdsp_pil_func_table_t *pil_start(void *vdsp_env);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_PIL_ABI_H */
