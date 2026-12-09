/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * lut3d_plugin.c - Independent freestanding integer Q0.16 tetrahedral 8x8 Tile
 * 64x64x64 Square 3D LUT plugin kernel for XRING O1 VDSP (zero libc / zero FPU).
 */
#include "xring_vdsp_plugin_abi.h"

#define TILE8X8_BYTES (512u * 512u * 3u)
#define MAX_FRAME_DIM 8192u

static const xring_vdsp_plugin_desc_t g_lut3d_desc = {
    .abi_version       = XRING_VDSP_PLUGIN_ABI_V1,
    .op_id             = XRING_VDSP_OP_OPEN_LUT3D,
    .max_scratch_bytes = 0u,
    .min_buffers       = 3u,
    .max_buffers       = 3u,
    .name              = "open_lut3d_tile8x8",
};

static inline const uint8_t *tile8x8_sample(
    const uint8_t *tile, uint32_t r, uint32_t g, uint32_t b)
{
    uint32_t px = ((b & 7u) << 6) + r;
    uint32_t py = ((b >> 3) << 6) + g;
    return tile + (((size_t)py << 9) + (size_t)px) * 3u;
}

static inline uint8_t clamp_u8_i32(int32_t v)
{
    if (v <= 0)
        return 0u;
    if (v >= 255)
        return 255u;
    return (uint8_t)v;
}

static void eval_tetrahedral_tile8x8_u8(
    const uint8_t *tile,
    uint8_t r8,
    uint8_t g8,
    uint8_t b8,
    uint8_t out[3])
{
    /* Map [0..255] onto [0..63] in Q16.16: exact 0 -> 0, 255 -> 63<<16. */
    uint32_t sr = ((uint32_t)r8 * 63u * 65536u + 127u) / 255u;
    uint32_t sg = ((uint32_t)g8 * 63u * 65536u + 127u) / 255u;
    uint32_t sb = ((uint32_t)b8 * 63u * 65536u + 127u) / 255u;

    uint32_t r0 = sr >> 16;
    uint32_t g0 = sg >> 16;
    uint32_t b0 = sb >> 16;
    uint32_t r1 = (r0 < 63u) ? (r0 + 1u) : 63u;
    uint32_t g1 = (g0 < 63u) ? (g0 + 1u) : 63u;
    uint32_t b1 = (b0 < 63u) ? (b0 + 1u) : 63u;
    int32_t fr = (r0 < 63u) ? (int32_t)(sr & 0xFFFFu) : 0;
    int32_t fg = (g0 < 63u) ? (int32_t)(sg & 0xFFFFu) : 0;
    int32_t fb = (b0 < 63u) ? (int32_t)(sb & 0xFFFFu) : 0;

    const uint8_t *c000 = tile8x8_sample(tile, r0, g0, b0);
    const uint8_t *c100 = tile8x8_sample(tile, r1, g0, b0);
    const uint8_t *c010 = tile8x8_sample(tile, r0, g1, b0);
    const uint8_t *c110 = tile8x8_sample(tile, r1, g1, b0);
    const uint8_t *c001 = tile8x8_sample(tile, r0, g0, b1);
    const uint8_t *c101 = tile8x8_sample(tile, r1, g0, b1);
    const uint8_t *c011 = tile8x8_sample(tile, r0, g1, b1);
    const uint8_t *c111 = tile8x8_sample(tile, r1, g1, b1);
    int c;

    for (c = 0; c < 3; ++c) {
        int32_t v000 = (int32_t)c000[c];
        int32_t acc;
        if (fr >= fg) {
            if (fg >= fb) {
                acc = (v000 << 16) + fr * ((int32_t)c100[c] - v000)
                                   + fg * ((int32_t)c110[c] - (int32_t)c100[c])
                                   + fb * ((int32_t)c111[c] - (int32_t)c110[c]);
            } else if (fr >= fb) {
                acc = (v000 << 16) + fr * ((int32_t)c100[c] - v000)
                                   + fb * ((int32_t)c101[c] - (int32_t)c100[c])
                                   + fg * ((int32_t)c111[c] - (int32_t)c101[c]);
            } else {
                acc = (v000 << 16) + fb * ((int32_t)c001[c] - v000)
                                   + fr * ((int32_t)c101[c] - (int32_t)c001[c])
                                   + fg * ((int32_t)c111[c] - (int32_t)c101[c]);
            }
        } else {
            if (fb > fg) {
                acc = (v000 << 16) + fb * ((int32_t)c001[c] - v000)
                                   + fg * ((int32_t)c011[c] - (int32_t)c001[c])
                                   + fr * ((int32_t)c111[c] - (int32_t)c011[c]);
            } else if (fb > fr) {
                acc = (v000 << 16) + fg * ((int32_t)c010[c] - v000)
                                   + fb * ((int32_t)c011[c] - (int32_t)c010[c])
                                   + fr * ((int32_t)c111[c] - (int32_t)c011[c]);
            } else {
                acc = (v000 << 16) + fg * ((int32_t)c010[c] - v000)
                                   + fr * ((int32_t)c110[c] - (int32_t)c010[c])
                                   + fb * ((int32_t)c111[c] - (int32_t)c110[c]);
            }
        }
        out[c] = clamp_u8_i32((acc + 32768) >> 16);
    }
}

XRING_VDSP_PLUGIN_EXPORT const xring_vdsp_plugin_desc_t *xring_vdsp_plugin_get_desc(void)
{
    return &g_lut3d_desc;
}

XRING_VDSP_PLUGIN_EXPORT int xring_vdsp_plugin_exec(const xring_vdsp_plugin_args_t *args)
{
    uint32_t row_bytes, stride, y, x;
    size_t req_bytes;

    if (!args || !args->in_buf || !args->out_buf || !args->aux_buf)
        return XRING_VDSP_PLUGIN_ERR_INVAL;
    if (args->aux_bytes != TILE8X8_BYTES)
        return XRING_VDSP_PLUGIN_ERR_RANGE;
    if (args->width == 0u || args->height == 0u ||
        args->width > MAX_FRAME_DIM || args->height > MAX_FRAME_DIM)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    row_bytes = args->width * 3u;
    stride = (args->stride == 0u) ? row_bytes : args->stride;
    if (stride < row_bytes || stride > (MAX_FRAME_DIM * 4u))
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    req_bytes = (size_t)(args->height - 1u) * (size_t)stride + (size_t)row_bytes;
    if (args->in_bytes < req_bytes || args->out_bytes < req_bytes)
        return XRING_VDSP_PLUGIN_ERR_RANGE;

    /* Permit exact in-place (in_buf == out_buf) or disjoint buffers; reject partial overlap. */
    if (args->in_buf != args->out_buf) {
        uintptr_t ia = (uintptr_t)args->in_buf;
        uintptr_t oa = (uintptr_t)args->out_buf;
        if ((ia < oa && oa - ia < req_bytes) || (oa < ia && ia - oa < req_bytes))
            return XRING_VDSP_PLUGIN_ERR_INVAL;
    }
    /* Reject any overlap between output buffer and read-only 3D LUT aux buffer. */
    {
        uintptr_t oa = (uintptr_t)args->out_buf;
        uintptr_t aa = (uintptr_t)args->aux_buf;
        if ((oa <= aa && aa - oa < req_bytes) || (aa < oa && oa - aa < TILE8X8_BYTES))
            return XRING_VDSP_PLUGIN_ERR_INVAL;
    }

    for (y = 0u; y < args->height; ++y) {
        const uint8_t *srow = args->in_buf + (size_t)y * (size_t)stride;
        uint8_t *drow = args->out_buf + (size_t)y * (size_t)stride;
        for (x = 0u; x < args->width; ++x) {
            uint8_t out_px[3];
            size_t o = (size_t)x * 3u;
            eval_tetrahedral_tile8x8_u8(
                args->aux_buf, srow[o + 0u], srow[o + 1u], srow[o + 2u], out_px);
            drow[o + 0u] = out_px[0];
            drow[o + 1u] = out_px[1];
            drow[o + 2u] = out_px[2];
        }
    }
    return XRING_VDSP_PLUGIN_ERR_OK;
}
