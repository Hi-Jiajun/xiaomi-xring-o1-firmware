/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp.h - Umbrella public header for libxring_csdsp.
 *
 * Independent C11 library for Cirrus Logic CS-DSP (WMFW/WMDR) binary inspection,
 * validation, CS35L43 speaker safe tuning synthesis, and CS40L26A LRA haptic
 * waveform synthesis on XRING O1 platforms.
 */
#ifndef XRING_CSDSP_H
#define XRING_CSDSP_H

#define XRING_CSDSP_VERSION_MAJOR 1u
#define XRING_CSDSP_VERSION_MINOR 0u
#define XRING_CSDSP_VERSION_PATCH 0u
#define XRING_CSDSP_VERSION_STR   "1.0.0"

#if defined(__GNUC__) || defined(__clang__)
#define XRING_CSDSP_API __attribute__((visibility("default")))
#else
#define XRING_CSDSP_API
#endif

/* Global hardware safety limit shared across CS35L43 and CS40L26A. */
#define XRING_CSDSP_VBST_RAIL_MV  11000u
#define XRING_CSDSP_VBST_MAX_PCT  64u
#define XRING_CSDSP_VBST_MAX_MV   ((XRING_CSDSP_VBST_RAIL_MV * XRING_CSDSP_VBST_MAX_PCT) / 100u)

#include "xring_csdsp_format.h"
#include "xring_csdsp_math.h"
#include "xring_csdsp_io.h"
#include "xring_csdsp_cs35l43.h"
#include "xring_csdsp_cs40l26.h"

#ifdef __cplusplus
extern "C" {
#endif

XRING_CSDSP_API const char *xring_csdsp_version_str(void);
XRING_CSDSP_API const char *xring_csdsp_strerror(int neg_errno);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_H */
