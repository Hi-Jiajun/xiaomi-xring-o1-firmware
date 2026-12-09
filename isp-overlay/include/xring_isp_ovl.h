/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_ovl.h - Umbrella header for XRING O1 ISP additive overlay
 * package toolchain (XISO) and isolated Cortex-R82 normal-boot research
 * auditor & handshake state machine (F-3).
 *
 * Daily-driver coexistence rule: stock read-only /vendor/firmware/isp_firmware
 * (with /odm/firmware/isp_firmware fallback) and vendor RCam/MIVI pipelines
 * remain untouched; custom overlays layer on top via user-space
 * V1_7::SetColorCube and metadata clamps. Cortex-R82 boot tooling is strictly
 * for isolated chip research and never replaces stock persistent camera firmware.
 */
#ifndef XRING_ISP_OVL_H
#define XRING_ISP_OVL_H

#ifndef XRING_ISP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_ISP_API __attribute__((visibility("default")))
#else
#define XRING_ISP_API
#endif
#endif

#define XRING_ISP_OVL_VERSION_STR "1.0.0"

#include "xring_isp_io.h"
#include "xring_isp_preset.h"
#include "xring_isp_r82.h"

#ifdef __cplusplus
extern "C" {
#endif

XRING_ISP_API const char *xring_isp_version_str(void);
XRING_ISP_API const char *xring_isp_strerror(int neg_errno);

#ifdef __cplusplus
}
#endif

#endif /* XRING_ISP_OVL_H */
