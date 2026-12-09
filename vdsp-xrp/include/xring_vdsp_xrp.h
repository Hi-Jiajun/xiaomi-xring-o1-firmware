/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_xrp.h - Umbrella public header for libxring_vdsp_xrp.
 *
 * Independent C11 library (zero libm dependency) for XRING O1 VDSP (Xtensa)
 * pluggable algorithm safety validation, 8x8 Tile 64x64x64 Square 3D LUT /
 * .cube interchange and float/fixed-point interpolation, and NPU RPMSG
 * 16-byte header + anti-replay framing.
 */
#ifndef XRING_VDSP_XRP_H
#define XRING_VDSP_XRP_H

#define XRING_VDSP_XRP_VERSION_MAJOR 1u
#define XRING_VDSP_XRP_VERSION_MINOR 0u
#define XRING_VDSP_XRP_VERSION_PATCH 0u
#define XRING_VDSP_XRP_VERSION_STR   "1.0.0"

#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_API __attribute__((visibility("default")))
#else
#define XRING_VDSP_API
#endif

#include "xring_vdsp_io.h"
#include "xring_vdsp_lut3d.h"
#include "xring_vdsp_plugin.h"
#include "xring_vdsp_uapi.h"
#include "xring_vdsp_dev.h"
#include "xring_rpmsg.h"

#ifdef __cplusplus
extern "C" {
#endif

XRING_VDSP_API const char *xring_vdsp_version_str(void);
XRING_VDSP_API const char *xring_vdsp_strerror(int neg_errno);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_XRP_H */
