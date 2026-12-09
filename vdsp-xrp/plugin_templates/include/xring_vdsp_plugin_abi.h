/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_plugin_abi.h - Independent freestanding C11 ABI for open-source
 * XRING O1 VDSP pluggable algorithms (compatible with Xtensa, AArch64, x86_64).
 */
#ifndef XRING_VDSP_PLUGIN_ABI_H
#define XRING_VDSP_PLUGIN_ABI_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_PLUGIN_EXPORT __attribute__((visibility("default")))
#else
#define XRING_VDSP_PLUGIN_EXPORT
#endif

#define XRING_VDSP_PLUGIN_ABI_V1            1u
#define XRING_VDSP_OP_OPEN_LUT3D            0x80000001u
#define XRING_VDSP_OP_OPEN_DENOISE_3X3      0x80000002u
#define XRING_VDSP_OP_OPEN_PIL_SMOKE        0x80000003u

#define XRING_VDSP_PLUGIN_ERR_OK            0
#define XRING_VDSP_PLUGIN_ERR_INVAL         (-22)
#define XRING_VDSP_PLUGIN_ERR_RANGE         (-34)
#define XRING_VDSP_PLUGIN_ERR_OVERFLOW      (-75)

typedef struct {
    uint32_t abi_version;
    uint32_t op_id;
    uint32_t max_scratch_bytes;
    uint32_t min_buffers;
    uint32_t max_buffers;
    char     name[24];
} xring_vdsp_plugin_desc_t;

typedef struct {
    const uint8_t *in_buf;
    size_t         in_bytes;
    uint8_t       *out_buf;
    size_t         out_bytes;
    const uint8_t *aux_buf;   /* e.g. 512x512x3 8x8 Tile 3D LUT */
    size_t         aux_bytes;
    uint32_t       width;
    uint32_t       height;
    uint32_t       stride;    /* row stride in bytes (0 => tightly packed) */
    uint32_t       param0;    /* e.g. edge threshold for denoise */
    uint32_t       param1;
} xring_vdsp_plugin_args_t;

#ifdef __cplusplus
extern "C" {
#endif

XRING_VDSP_PLUGIN_EXPORT const xring_vdsp_plugin_desc_t *xring_vdsp_plugin_get_desc(void);
XRING_VDSP_PLUGIN_EXPORT int xring_vdsp_plugin_exec(const xring_vdsp_plugin_args_t *args);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_PLUGIN_ABI_H */
