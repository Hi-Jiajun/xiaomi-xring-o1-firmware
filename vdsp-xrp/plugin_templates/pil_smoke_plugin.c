/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * pil_smoke_plugin.c - Independent minimal scalar PIL smoke kernel for XRING O1
 * VDSP bring-up verification (op_id = 0x80000003, zero libc / zero FPU / zero TIE).
 *
 * Dual-mode:
 *   1. Portable freestanding plugin ABI (xring_vdsp_plugin_get_desc / exec)
 *   2. Direct Xtensa PIL entry (pil_start + pil_smoke_op_entry) when compiled
 *      with -DXRING_VDSP_PIL_DIRECT_ENTRY for Recovery real-silicon first-run.
 */
#include "xring_vdsp_plugin_abi.h"
#include "xring_vdsp_pil_abi.h"

#define SMOKE_MAX_BYTES 65536u

#ifdef XRING_VDSP_PIL_DIRECT_ENTRY
__attribute__((used, section(".rodata.vdsp_desc")))
#endif
static const xring_vdsp_plugin_desc_t g_smoke_desc = {
    .abi_version       = XRING_VDSP_PLUGIN_ABI_V1,
    .op_id             = XRING_VDSP_OP_OPEN_PIL_SMOKE,
    .max_scratch_bytes = 0u,
    .min_buffers       = 2u,
    .max_buffers       = 2u,
    .name              = "open_pil_smoke",
};

XRING_VDSP_PLUGIN_EXPORT const xring_vdsp_plugin_desc_t *xring_vdsp_plugin_get_desc(void)
{
    return &g_smoke_desc;
}

XRING_VDSP_PLUGIN_EXPORT int xring_vdsp_plugin_exec(const xring_vdsp_plugin_args_t *args)
{
    uint32_t nbytes, i;
    uint8_t key;

    if (!args || !args->in_buf || !args->out_buf)
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    if (args->aux_buf != (const uint8_t *)0 || args->aux_bytes != 0u)
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    if (args->width == 0u || args->height == 0u ||
        args->width > SMOKE_MAX_BYTES || args->height > SMOKE_MAX_BYTES)
        return XRING_VDSP_PLUGIN_ERR_RANGE;
    if (args->width > SMOKE_MAX_BYTES / args->height)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    nbytes = args->width * args->height;
    if (args->in_bytes != (size_t)nbytes || args->out_bytes != (size_t)nbytes ||
        args->in_bytes != args->out_bytes)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    if (args->in_buf != args->out_buf) {
        uintptr_t ia = (uintptr_t)args->in_buf;
        uintptr_t oa = (uintptr_t)args->out_buf;
        if ((ia < oa && oa - ia < (size_t)nbytes) ||
            (oa < ia && ia - oa < (size_t)nbytes))
            return XRING_VDSP_PLUGIN_ERR_INVAL;
    }

    key = (uint8_t)(args->param0 & 0xFFu);
    for (i = 0u; i < nbytes; ++i) {
        args->out_buf[i] = (uint8_t)(args->in_buf[i] ^ (uint8_t)((key + (i & 0xFFu)) & 0xFFu));
    }
    return XRING_VDSP_PLUGIN_ERR_OK;
}

#ifdef XRING_VDSP_PIL_DIRECT_ENTRY
static void * volatile g_smoke_vdsp_env;
static xring_vdsp_pil_func_table_t g_smoke_pil_table;

static uint32_t compute_scalar_tag(const uint8_t *data, uint32_t len, uint32_t seed)
{
    uint32_t acc = 0x811C9DC5u ^ seed;
    uint32_t i;
    for (i = 0u; i < len; ++i) {
        acc ^= (uint32_t)data[i];
        acc = (acc * 16777619u) + (i + 1u);
    }
    /* Exercise scalar DIV32 (quou) without division by zero. */
    return (acc / 251u) ^ (acc << 7);
}

__attribute__((section(".init"), used))
void _pil_init(void)
{
    g_smoke_vdsp_env = (void *)0;
}

__attribute__((section(".fini"), used))
void _pil_fini(void)
{
    g_smoke_vdsp_env = (void *)0;
}

static int pil_smoke_op_entry(xring_vdsp_pil_cmd_t *cmd)
{
    uint32_t in_len, tag, seed;
    int rc = XRING_VDSP_PLUGIN_ERR_OK;

    if (!cmd)
        return XRING_VDSP_PLUGIN_ERR_INVAL;

    in_len = cmd->in_data_size;
    if (in_len > XRING_VDSP_PIL_INLINE_IN_BYTES) {
        cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_RANGE;
        return XRING_VDSP_PLUGIN_ERR_RANGE;
    }

    seed = (in_len >= 4u) ? xring_pil_rd_le32(cmd->in_data) : 0xA55A0001u;
    tag = compute_scalar_tag(cmd->in_data, in_len, seed);

    if (cmd->buffer_num == 0u) {
        /* Mode 1: Bufferless scalar probe (no DMA-BUF buffers attached). */
        if (cmd->com_param.input_num != 0u || cmd->com_param.output_num != 0u) {
            cmd->out_data_size = 0u;
            cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
            return XRING_VDSP_PLUGIN_ERR_INVAL;
        }
    } else if (cmd->buffer_num == 2u) {
        /* Mode 2: Dual-buffer data operation (equal-length input & output, 1..65536 bytes). */
        uint32_t b0_flag = cmd->buffer[0].flag;
        uint32_t b0_addr = cmd->buffer[0].addr;
        uint32_t b0_size = cmd->buffer[0].size;
        uint32_t b1_flag = cmd->buffer[1].flag;
        uint32_t b1_addr = cmd->buffer[1].addr;
        uint32_t b1_size = cmd->buffer[1].size;
        xring_vdsp_plugin_args_t pargs;

        if ((b0_flag != XRING_VDSP_PIL_SRAM_FLAG_INPUT &&
             b0_flag != XRING_VDSP_PIL_SRAM_FLAG_INOUT) ||
            (b1_flag != XRING_VDSP_PIL_SRAM_FLAG_OUTPUT &&
             b1_flag != XRING_VDSP_PIL_SRAM_FLAG_INOUT)) {
            cmd->out_data_size = 0u;
            cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
            return XRING_VDSP_PLUGIN_ERR_INVAL;
        }
        if (b0_size == 0u || b1_size == 0u ||
            b0_size != b1_size || b0_size > SMOKE_MAX_BYTES) {
            cmd->out_data_size = 0u;
            cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_RANGE;
            return XRING_VDSP_PLUGIN_ERR_RANGE;
        }
        if (!xring_pil_iova_is_safe(b0_addr, b0_size) ||
            !xring_pil_iova_is_safe(b1_addr, b1_size)) {
            cmd->out_data_size = 0u;
            cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
            return XRING_VDSP_PLUGIN_ERR_INVAL;
        }
        pargs.in_buf    = (const uint8_t *)(uintptr_t)b0_addr;
        pargs.in_bytes  = (size_t)b0_size;
        pargs.out_buf   = (uint8_t *)(uintptr_t)b1_addr;
        pargs.out_bytes = (size_t)b1_size;
        pargs.aux_buf   = (const uint8_t *)0;
        pargs.aux_bytes = 0u;
        pargs.width     = b0_size;
        pargs.height    = 1u;
        pargs.stride    = 0u;
        pargs.param0    = seed;
        pargs.param1    = 0u;
        rc = xring_vdsp_plugin_exec(&pargs);
        if (rc != XRING_VDSP_PLUGIN_ERR_OK) {
            cmd->out_data_size = 0u;
            cmd->status = (uint32_t)rc;
            return rc;
        }
    } else {
        cmd->out_data_size = 0u;
        cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    }

    const xring_vdsp_plugin_desc_t *desc = xring_vdsp_plugin_get_desc();
    xring_pil_wr_le32(cmd->out_data + 0u,  XRING_VDSP_PIL_SMOKE_MAGIC);
    xring_pil_wr_le32(cmd->out_data + 4u,  desc ? desc->op_id : XRING_VDSP_OP_OPEN_PIL_SMOKE);
    xring_pil_wr_le32(cmd->out_data + 8u,  tag);
    xring_pil_wr_le32(cmd->out_data + 12u, cmd->com_param.op_id);
    cmd->out_data_size = XRING_VDSP_PIL_INLINE_OUT_BYTES;
    cmd->status = (uint32_t)rc;
    return rc;
}

__attribute__((section(".text.pil_start"), used))
const xring_vdsp_pil_func_table_t *pil_start(void *vdsp_env)
{
    g_smoke_vdsp_env = vdsp_env;
    g_smoke_pil_table.func_num = 1u;
    g_smoke_pil_table.funcs[0] = pil_smoke_op_entry;
    return &g_smoke_pil_table;
}
#endif /* XRING_VDSP_PIL_DIRECT_ENTRY */
