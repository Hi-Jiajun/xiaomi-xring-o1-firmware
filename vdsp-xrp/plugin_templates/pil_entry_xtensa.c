/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * pil_entry_xtensa.c - Independent Xtensa PIL runtime startup and XRP command
 * bridge for portable open VDSP plugins (lut3d_plugin.c, denoise_3x3_plugin.c).
 *
 * Implements the silicon-verified XRING O1 VDSP PIL registration contract:
 *   - _pil_init / _pil_fini for xtlib DT_INIT / DT_FINI hooks
 *   - pil_start(void *vdsp_env) returning { func_num = 1, funcs[0] = handler }
 *   - pil_xrp_dispatch(xring_vdsp_pil_cmd_t *cmd) bridging to portable ABI
 */
#include "xring_vdsp_pil_abi.h"
#include "xring_vdsp_plugin_abi.h"

static void * volatile g_vdsp_env;
static xring_vdsp_pil_func_table_t g_pil_func_table;

/* Freestanding compiler helper for aggregate initializers (zero libc). */
__attribute__((visibility("hidden"), noinline))
void *memcpy(void *dst, const void *src, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    size_t i;
    for (i = 0u; i < n; ++i)
        d[i] = s[i];
    return dst;
}

__attribute__((visibility("hidden"), noinline))
void *memset(void *dst, int c, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)dst;
    size_t i;
    for (i = 0u; i < n; ++i)
        d[i] = (uint8_t)c;
    return dst;
}

__attribute__((section(".init"), used))
void _pil_init(void)
{
    g_vdsp_env = (void *)0;
}

__attribute__((section(".fini"), used))
void _pil_fini(void)
{
    g_vdsp_env = (void *)0;
}

static int pil_xrp_dispatch(xring_vdsp_pil_cmd_t *cmd)
{
    const xring_vdsp_plugin_desc_t *desc;
    xring_vdsp_plugin_args_t args;
    uint32_t i;
    int rc;

    if (!cmd)
        return XRING_VDSP_PLUGIN_ERR_INVAL;

    desc = xring_vdsp_plugin_get_desc();
    if (!desc) {
        cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    }

    if (cmd->buffer_num < desc->min_buffers ||
        cmd->buffer_num > desc->max_buffers ||
        cmd->buffer_num > XRING_VDSP_PIL_INLINE_BUF_MAX) {
        cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_RANGE;
        return XRING_VDSP_PLUGIN_ERR_RANGE;
    }

    for (i = 0u; i < cmd->buffer_num; ++i) {
        if (!xring_pil_iova_is_safe(cmd->buffer[i].addr, cmd->buffer[i].size)) {
            cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_INVAL;
            return XRING_VDSP_PLUGIN_ERR_INVAL;
        }
    }

    if (cmd->in_data_size < 20u || cmd->in_data_size > XRING_VDSP_PIL_INLINE_IN_BYTES) {
        cmd->status = (uint32_t)XRING_VDSP_PLUGIN_ERR_RANGE;
        return XRING_VDSP_PLUGIN_ERR_RANGE;
    }

    args.in_buf    = (const uint8_t *)(uintptr_t)cmd->buffer[0].addr;
    args.in_bytes  = (size_t)cmd->buffer[0].size;
    args.out_buf   = (uint8_t *)(uintptr_t)cmd->buffer[1].addr;
    args.out_bytes = (size_t)cmd->buffer[1].size;
    if (cmd->buffer_num >= 3u) {
        args.aux_buf   = (const uint8_t *)(uintptr_t)cmd->buffer[2].addr;
        args.aux_bytes = (size_t)cmd->buffer[2].size;
    } else {
        args.aux_buf   = (const uint8_t *)0;
        args.aux_bytes = 0u;
    }
    args.width  = xring_pil_rd_le32(cmd->in_data + 0u);
    args.height = xring_pil_rd_le32(cmd->in_data + 4u);
    args.stride = xring_pil_rd_le32(cmd->in_data + 8u);
    args.param0 = xring_pil_rd_le32(cmd->in_data + 12u);
    args.param1 = xring_pil_rd_le32(cmd->in_data + 16u);

    rc = xring_vdsp_plugin_exec(&args);
    cmd->status = (uint32_t)rc;
    xring_pil_wr_le32(cmd->out_data + 0u, desc->op_id);
    xring_pil_wr_le32(cmd->out_data + 4u, (uint32_t)rc);
    cmd->out_data_size = 8u;
    return rc;
}

__attribute__((section(".text.pil_start"), used))
const xring_vdsp_pil_func_table_t *pil_start(void *vdsp_env)
{
    g_vdsp_env = vdsp_env;
    g_pil_func_table.func_num = 1u;
    g_pil_func_table.funcs[0] = pil_xrp_dispatch;
    return &g_pil_func_table;
}
