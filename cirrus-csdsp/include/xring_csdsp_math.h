/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_math.h - Pure C11 deterministic IEEE-754 math helpers (zero libm
 * dependency so DT_NEEDED stays strictly libc), IEEE CRC-32, RBJ biquad EQ
 * synthesis, Jury stability check, and Q2.21 fixed-point quantization.
 */
#ifndef XRING_CSDSP_MATH_H
#define XRING_CSDSP_MATH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_CSDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_CSDSP_API __attribute__((visibility("default")))
#else
#define XRING_CSDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_CSDSP_PI        3.14159265358979323846
#define XRING_CSDSP_Q21_SCALE 2097152.0 /* 2^21, signed 24-bit range [-4.0, +3.9999995] */
#define XRING_CSDSP_I24_MIN   (-8388608)
#define XRING_CSDSP_I24_MAX   8388607

typedef enum {
    XRING_BIQUAD_FLAT      = 0,
    XRING_BIQUAD_PEAKING   = 1,
    XRING_BIQUAD_LOWSHELF  = 2,
    XRING_BIQUAD_HIGHSHELF = 3,
    XRING_BIQUAD_LOWPASS   = 4,
    XRING_BIQUAD_HIGHPASS  = 5,
    XRING_BIQUAD_NOTCH     = 6,
    XRING_BIQUAD_ALLPASS   = 7
} xring_biquad_type_t;

typedef struct {
    double b0;
    double b1;
    double b2;
    double a1; /* Normalized denominator: 1 + a1*z^-1 + a2*z^-2 */
    double a2;
} xring_biquad_f64_t;

typedef struct {
    int32_t b0; /* Signed 24-bit Q2.21 stored in int32_t */
    int32_t b1;
    int32_t b2;
    int32_t a1;
    int32_t a2;
} xring_biquad_q21_t;

/* Deterministic pure-C11 math primitives (zero libm dependency). */
XRING_CSDSP_API double xring_csdsp_sin(double x);
XRING_CSDSP_API double xring_csdsp_cos(double x);
XRING_CSDSP_API double xring_csdsp_exp(double x);
XRING_CSDSP_API double xring_csdsp_pow10(double x);
XRING_CSDSP_API double xring_csdsp_sqrt(double x);
XRING_CSDSP_API double xring_csdsp_db_to_linear(double db);

/* Table-free IEEE 802.3 CRC-32 (thread-safe, zero static mutable state). */
XRING_CSDSP_API uint32_t xring_csdsp_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
XRING_CSDSP_API uint32_t xring_csdsp_crc32(const uint8_t *data, size_t len);

/* RBJ biquad design, quantization, stability, and response evaluation. */
XRING_CSDSP_API int xring_csdsp_biquad_design_rbj(
    xring_biquad_type_t type,
    uint32_t sample_rate_hz,
    double freq_hz,
    double q,
    double gain_db,
    xring_biquad_f64_t *out);

XRING_CSDSP_API bool xring_csdsp_biquad_is_stable(double a1, double a2);

XRING_CSDSP_API int xring_csdsp_biquad_quantize_q21(
    const xring_biquad_f64_t *in,
    xring_biquad_q21_t *out);

XRING_CSDSP_API double xring_csdsp_biquad_mag_sq(
    const xring_biquad_f64_t *bq,
    double omega_rad);

/* Rigorous interval upper-bound verification of a cascaded biquad response
 * over the entire digital frequency band omega in [0, pi]. Returns 0 only
 * when every subinterval is mathematically certified <= max_allowed_mag_sq
 * (and every stage satisfies Jury stability); fails closed with -ERANGE on
 * any peak violation, unstable pole, or subdivision budget exhaustion. */
XRING_CSDSP_API int xring_csdsp_biquad_cascade_max_mag_sq(
    const xring_biquad_f64_t *bqs,
    size_t count,
    double master_mag_sq,
    double max_allowed_mag_sq,
    double *out_peak_mag_sq,
    double *out_peak_omega_rad);

XRING_CSDSP_API const char *xring_csdsp_biquad_type_name(xring_biquad_type_t type);
XRING_CSDSP_API int xring_csdsp_biquad_type_parse(const char *s, xring_biquad_type_t *out);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_MATH_H */
