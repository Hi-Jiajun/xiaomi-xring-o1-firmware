/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * denoise_3x3_plugin.c - Independent freestanding integer 3x3 edge-preserving
 * spatial denoise kernel for 8-bit luma planes on XRING O1 VDSP (zero libc/FPU).
 */
#include "xring_vdsp_plugin_abi.h"

#define MAX_FRAME_DIM 8192u

static const xring_vdsp_plugin_desc_t g_denoise_desc = {
    .abi_version       = XRING_VDSP_PLUGIN_ABI_V1,
    .op_id             = XRING_VDSP_OP_OPEN_DENOISE_3X3,
    .max_scratch_bytes = 0u,
    .min_buffers       = 2u,
    .max_buffers       = 2u,
    .name              = "open_denoise_3x3",
};

static inline uint32_t abs_diff_u8(uint8_t a, uint8_t b)
{
    return (a >= b) ? (uint32_t)(a - b) : (uint32_t)(b - a);
}

XRING_VDSP_PLUGIN_EXPORT const xring_vdsp_plugin_desc_t *xring_vdsp_plugin_get_desc(void)
{
    return &g_denoise_desc;
}

XRING_VDSP_PLUGIN_EXPORT int xring_vdsp_plugin_exec(const xring_vdsp_plugin_args_t *args)
{
    uint32_t stride, thresh, y, x;
    size_t req_bytes;

    if (!args || !args->in_buf || !args->out_buf)
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    if (args->in_buf == args->out_buf)
        return XRING_VDSP_PLUGIN_ERR_INVAL; /* 3x3 stencil requires distinct out buffer. */
    if (args->width == 0u || args->height == 0u ||
        args->width > MAX_FRAME_DIM || args->height > MAX_FRAME_DIM)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    stride = (args->stride == 0u) ? args->width : args->stride;
    if (stride < args->width || stride > (MAX_FRAME_DIM * 2u))
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    req_bytes = (size_t)(args->height - 1u) * (size_t)stride + (size_t)args->width;
    if (args->in_bytes < req_bytes || args->out_bytes < req_bytes)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    /* 3x3 stencil requires strictly disjoint input and output buffers (no partial overlap). */
    {
        uintptr_t ia = (uintptr_t)args->in_buf;
        uintptr_t oa = (uintptr_t)args->out_buf;
        if ((ia <= oa && oa - ia < req_bytes) || (oa < ia && ia - oa < req_bytes))
            return XRING_VDSP_PLUGIN_ERR_INVAL;
    }

    thresh = (args->param0 == 0u) ? 24u : args->param0;
    if (thresh > 255u)
        thresh = 255u;

    for (y = 0u; y < args->height; ++y) {
        const uint8_t *cur = args->in_buf + (size_t)y * (size_t)stride;
        uint8_t *dst = args->out_buf + (size_t)y * (size_t)stride;
        if (y == 0u || y + 1u == args->height || args->width < 3u) {
            for (x = 0u; x < args->width; ++x)
                dst[x] = cur[x];
            continue;
        }
        const uint8_t *up = args->in_buf + (size_t)(y - 1u) * (size_t)stride;
        const uint8_t *dn = args->in_buf + (size_t)(y + 1u) * (size_t)stride;
        dst[0] = cur[0];
        dst[args->width - 1u] = cur[args->width - 1u];

        for (x = 1u; x + 1u < args->width; ++x) {
            uint8_t center = cur[x];
            /* Center pixel has d == 0, so scale spatial weight 4 by (thresh + 1)
             * to match the [1 2 1; 2 4 2; 1 2 1] range-weighted bilateral kernel. */
            uint32_t wsum = 4u * (thresh + 1u);
            uint32_t vsum = (uint32_t)center * wsum;
            uint8_t nbrs[8] = {
                up[x - 1u], up[x], up[x + 1u],
                cur[x - 1u],       cur[x + 1u],
                dn[x - 1u], dn[x], dn[x + 1u],
            };
            uint32_t sp_w[8] = {1u, 2u, 1u, 2u, 2u, 1u, 2u, 1u};
            unsigned k;

            for (k = 0u; k < 8u; ++k) {
                uint32_t d = abs_diff_u8(center, nbrs[k]);
                if (d <= thresh) {
                    /* Edge-preserving linear range weight. */
                    uint32_t rw = sp_w[k] * (thresh - d + 1u);
                    wsum += rw;
                    vsum += (uint32_t)nbrs[k] * rw;
                }
            }
            dst[x] = (uint8_t)((vsum + (wsum >> 1)) / wsum);
        }
    }
    return XRING_VDSP_PLUGIN_ERR_OK;
}
