/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_math.c - Pure C11 deterministic IEEE-754 math primitives,
 * table-free IEEE 802.3 CRC-32, RBJ biquad EQ synthesis, Jury stability
 * verification, and Q2.21 fixed-point quantization (zero libm linkage).
 */
#include "xring_csdsp.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

static double make_f64_bits(uint64_t bits)
{
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static uint64_t get_f64_bits(double v)
{
    uint64_t bits = 0u;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static bool f64_is_finite(double v)
{
    return ((get_f64_bits(v) >> 52) & 0x7FFu) != 0x7FFu;
}

static double f64_qnan(void)
{
    return make_f64_bits(0x7FF8000000000000ULL);
}

static double f64_pos_inf(void)
{
    return make_f64_bits(0x7FF0000000000000ULL);
}

static double f64_abs(double x)
{
    return make_f64_bits(get_f64_bits(x) & 0x7FFFFFFFFFFFFFFFULL);
}

static double f64_scale_pow2(double x, int exp2)
{
    if (x == 0.0 || !f64_is_finite(x))
        return x;
    while (exp2 > 1023) {
        x *= make_f64_bits((uint64_t)(1023 + 1023) << 52);
        exp2 -= 1023;
    }
    while (exp2 < -1022) {
        x *= make_f64_bits((uint64_t)(-1022 + 1023) << 52);
        exp2 += 1022;
    }
    return x * make_f64_bits((uint64_t)(exp2 + 1023) << 52);
}

static void trig_reduce_and_eval(double x, double *out_sin, double *out_cos)
{
    /* Cody-Waite 3-part split of pi/2 for full 53-bit double precision. */
    static const double INV_PI_2 = 0.636619772367581343075535;
    static const double PI_2_HI  = 1.57079632673412561417;     /* 0x3FF921FB54400000 */
    static const double PI_2_MID = 6.07710050630396597660e-11; /* 0x3DD0B4611A600000 */
    static const double PI_2_LO  = 2.02226624879595063154e-21; /* 0x3BA3198A2E037073 */
    static const double TWO_PI   = 6.28318530717958647693;

    double scaled;
    int64_t k;
    double kd, r, r2;
    double s, c, term_s, term_c;
    int n;

    if (!f64_is_finite(x)) {
        *out_sin = f64_qnan();
        *out_cos = f64_qnan();
        return;
    }

    /* Guard against int64_t overflow and precision stall for extreme finite inputs. */
    if (f64_abs(x) > 1.0e8) {
        unsigned iter = 0u;
        while (f64_abs(x) > 1.0e8 && iter < 2048u) {
            double ax = f64_abs(x);
            double chunk = TWO_PI * 16777216.0;
            double nx;
            while (chunk <= ax * 0.5 && chunk <= 4.0e307)
                chunk *= 2.0;
            nx = (x > 0.0) ? (x - chunk) : (x + chunk);
            if (nx == x) {
                /* Beyond IEEE-754 double significand resolution relative to 2*pi. */
                x = 0.0;
                break;
            }
            x = nx;
            iter++;
        }
        if (f64_abs(x) > 1.0e8)
            x = 0.0;
    }

    scaled = x * INV_PI_2;
    k = (scaled >= 0.0) ? (int64_t)(scaled + 0.5) : (int64_t)(scaled - 0.5);
    kd = (double)k;
    r = ((x - kd * PI_2_HI) - kd * PI_2_MID) - kd * PI_2_LO;
    r2 = r * r;

    /* |r| <= pi/4; 10 extra terms drop remainder below 1e-24. */
    s = r;
    term_s = r;
    c = 1.0;
    term_c = 1.0;
    for (n = 1; n <= 10; ++n) {
        term_s *= -r2 / (double)((2 * n) * (2 * n + 1));
        s += term_s;
        term_c *= -r2 / (double)((2 * n - 1) * (2 * n));
        c += term_c;
    }

    switch ((unsigned)(((uint64_t)k) & 3ULL)) {
    case 0u:
        *out_sin = s;
        *out_cos = c;
        break;
    case 1u:
        *out_sin = c;
        *out_cos = -s;
        break;
    case 2u:
        *out_sin = -s;
        *out_cos = -c;
        break;
    default:
        *out_sin = -c;
        *out_cos = s;
        break;
    }
}

XRING_CSDSP_API double xring_csdsp_sin(double x)
{
    double s = 0.0, c = 0.0;
    trig_reduce_and_eval(x, &s, &c);
    return s;
}

XRING_CSDSP_API double xring_csdsp_cos(double x)
{
    double s = 0.0, c = 0.0;
    trig_reduce_and_eval(x, &s, &c);
    return c;
}

XRING_CSDSP_API double xring_csdsp_exp(double x)
{
    static const double INV_LN2 = 1.44269504088896340736;
    static const double LN2_HI  = 0.69314718036912381649;     /* 0x3FE62E42FEE00000 */
    static const double LN2_LO  = 1.90821492927058770002e-10; /* 0x3DEA39EF35793C76 */

    uint64_t bits;
    int k;
    double r, sum, term;
    int n;

    bits = get_f64_bits(x);
    if (((bits >> 52) & 0x7FFu) == 0x7FFu) {
        if ((bits & 0x000FFFFFFFFFFFFFULL) != 0u)
            return x; /* NaN */
        return (bits >> 63) ? 0.0 : f64_pos_inf();
    }
    if (x < -745.1332191019412)
        return 0.0;
    if (x > 709.7827128933840)
        return f64_pos_inf();

    {
        double scaled = x * INV_LN2;
        k = (scaled >= 0.0) ? (int)(scaled + 0.5) : (int)(scaled - 0.5);
    }
    r = (x - (double)k * LN2_HI) - (double)k * LN2_LO;

    /* |r| <= ln(2)/2 ~= 0.347; 18 terms yield remainder < 2e-26. */
    sum = 1.0;
    term = 1.0;
    for (n = 1; n <= 18; ++n) {
        term *= r / (double)n;
        sum += term;
    }
    return f64_scale_pow2(sum, k);
}

XRING_CSDSP_API double xring_csdsp_pow10(double x)
{
    static const double LN10 = 2.30258509299404568402;
    if (!f64_is_finite(x))
        return xring_csdsp_exp(x);
    return xring_csdsp_exp(x * LN10);
}

XRING_CSDSP_API double xring_csdsp_sqrt(double x)
{
    uint64_t bits;
    int exp2, half_exp;
    double m, y;
    int i;

    bits = get_f64_bits(x);
    if (((bits >> 52) & 0x7FFu) == 0x7FFu) {
        if ((bits & 0x000FFFFFFFFFFFFFULL) != 0u)
            return x;
        return (bits >> 63) ? f64_qnan() : f64_pos_inf();
    }
    if (x == 0.0)
        return x;
    if (x < 0.0)
        return f64_qnan();

    /* Normalize subnormals into normal range before extracting exponent. */
    exp2 = 0;
    if (((bits >> 52) & 0x7FFu) == 0u) {
        x = f64_scale_pow2(x, 64);
        exp2 -= 64;
        bits = get_f64_bits(x);
    }

    exp2 += (int)((bits >> 52) & 0x7FFu) - 1023;
    bits = (bits & 0x000FFFFFFFFFFFFFULL) | ((uint64_t)1023u << 52);
    m = make_f64_bits(bits); /* m in [1.0, 2.0) */
    if (exp2 & 1) {
        m *= 2.0; /* m in [2.0, 4.0) */
        exp2 -= 1;
    }
    half_exp = exp2 / 2;

    y = 0.5 * (1.0 + m);
    for (i = 0; i < 7; ++i)
        y = 0.5 * (y + m / y);

    return f64_scale_pow2(y, half_exp);
}

XRING_CSDSP_API double xring_csdsp_db_to_linear(double db)
{
    return xring_csdsp_pow10(db / 20.0);
}

XRING_CSDSP_API uint32_t xring_csdsp_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    size_t i;
    uint32_t c = crc ^ 0xFFFFFFFFu;

    if (!data && len > 0u)
        return crc;

    for (i = 0u; i < len; ++i) {
        unsigned b;
        c ^= (uint32_t)data[i];
        for (b = 0u; b < 8u; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return c ^ 0xFFFFFFFFu;
}

XRING_CSDSP_API uint32_t xring_csdsp_crc32(const uint8_t *data, size_t len)
{
    return xring_csdsp_crc32_update(0u, data, len);
}

XRING_CSDSP_API bool xring_csdsp_biquad_is_stable(double a1, double a2)
{
    static const double MARGIN = 1.0e-9;
    if (!f64_is_finite(a1) || !f64_is_finite(a2))
        return false;
    /* Jury stability criterion for 1 + a1*z^-1 + a2*z^-2 (poles strictly inside unit circle). */
    return (f64_abs(a2) < 1.0 - MARGIN) &&
           ((1.0 + a1 + a2) > MARGIN) &&
           ((1.0 - a1 + a2) > MARGIN);
}

XRING_CSDSP_API int xring_csdsp_biquad_design_rbj(
    xring_biquad_type_t type,
    uint32_t sample_rate_hz,
    double freq_hz,
    double q,
    double gain_db,
    xring_biquad_f64_t *out)
{
    double omega, sn, cs, alpha, a_amp, beta;
    double b0, b1, b2, a0, a1, a2;

    if (!out)
        return -EINVAL;
    if (sample_rate_hz < 8000u || sample_rate_hz > 384000u)
        return -ERANGE;
    if (!f64_is_finite(freq_hz) || !f64_is_finite(q) || !f64_is_finite(gain_db))
        return -EINVAL;
    /* Hard safety guardrail: refuse positive gain (> 0.0 dB) at DSP layer too. */
    if (gain_db > 0.0 || gain_db < -48.0)
        return -ERANGE;

    if (type == XRING_BIQUAD_FLAT) {
        double g = (gain_db < 0.0) ? xring_csdsp_db_to_linear(gain_db) : 1.0;
        out->b0 = g;
        out->b1 = 0.0;
        out->b2 = 0.0;
        out->a1 = 0.0;
        out->a2 = 0.0;
        return 0;
    }

    if (freq_hz < 10.0 || freq_hz > 0.48 * (double)sample_rate_hz)
        return -ERANGE;
    if (q < 0.1 || q > 24.0)
        return -ERANGE;

    omega = 2.0 * XRING_CSDSP_PI * freq_hz / (double)sample_rate_hz;
    trig_reduce_and_eval(omega, &sn, &cs);
    alpha = sn / (2.0 * q);
    a_amp = xring_csdsp_pow10(gain_db / 40.0);
    beta = 2.0 * xring_csdsp_sqrt(a_amp) * alpha;

    switch (type) {
    case XRING_BIQUAD_PEAKING:
        b0 = 1.0 + alpha * a_amp;
        b1 = -2.0 * cs;
        b2 = 1.0 - alpha * a_amp;
        a0 = 1.0 + alpha / a_amp;
        a1 = -2.0 * cs;
        a2 = 1.0 - alpha / a_amp;
        break;
    case XRING_BIQUAD_LOWSHELF:
        b0 = a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cs + beta);
        b1 = 2.0 * a_amp * ((a_amp - 1.0) - (a_amp + 1.0) * cs);
        b2 = a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cs - beta);
        a0 = (a_amp + 1.0) + (a_amp - 1.0) * cs + beta;
        a1 = -2.0 * ((a_amp - 1.0) + (a_amp + 1.0) * cs);
        a2 = (a_amp + 1.0) + (a_amp - 1.0) * cs - beta;
        break;
    case XRING_BIQUAD_HIGHSHELF:
        b0 = a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cs + beta);
        b1 = -2.0 * a_amp * ((a_amp - 1.0) + (a_amp + 1.0) * cs);
        b2 = a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cs - beta);
        a0 = (a_amp + 1.0) - (a_amp - 1.0) * cs + beta;
        a1 = 2.0 * ((a_amp - 1.0) - (a_amp + 1.0) * cs);
        a2 = (a_amp + 1.0) - (a_amp - 1.0) * cs - beta;
        break;
    case XRING_BIQUAD_LOWPASS:
        b0 = (1.0 - cs) * 0.5;
        b1 = 1.0 - cs;
        b2 = (1.0 - cs) * 0.5;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cs;
        a2 = 1.0 - alpha;
        break;
    case XRING_BIQUAD_HIGHPASS:
        b0 = (1.0 + cs) * 0.5;
        b1 = -(1.0 + cs);
        b2 = (1.0 + cs) * 0.5;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cs;
        a2 = 1.0 - alpha;
        break;
    case XRING_BIQUAD_NOTCH:
        b0 = 1.0;
        b1 = -2.0 * cs;
        b2 = 1.0;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cs;
        a2 = 1.0 - alpha;
        break;
    case XRING_BIQUAD_ALLPASS:
        b0 = 1.0 - alpha;
        b1 = -2.0 * cs;
        b2 = 1.0 + alpha;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cs;
        a2 = 1.0 - alpha;
        break;
    default:
        return -EINVAL;
    }

    if (!f64_is_finite(a0) || f64_abs(a0) < 1.0e-12)
        return -ERANGE;

    if (type == XRING_BIQUAD_LOWPASS || type == XRING_BIQUAD_HIGHPASS ||
        type == XRING_BIQUAD_NOTCH || type == XRING_BIQUAD_ALLPASS) {
        if (gain_db < 0.0) {
            double g = xring_csdsp_db_to_linear(gain_db);
            b0 *= g;
            b1 *= g;
            b2 *= g;
        }
    }

    out->b0 = b0 / a0;
    out->b1 = b1 / a0;
    out->b2 = b2 / a0;
    out->a1 = a1 / a0;
    out->a2 = a2 / a0;

    if (!xring_csdsp_biquad_is_stable(out->a1, out->a2))
        return -ERANGE;
    return 0;
}

static int quantize_one_q21(double v, int32_t *out)
{
    double scaled;
    int64_t q;

    if (!f64_is_finite(v))
        return -EINVAL;
    scaled = v * XRING_CSDSP_Q21_SCALE;
    if (scaled < (double)XRING_CSDSP_I24_MIN - 0.5 ||
        scaled > (double)XRING_CSDSP_I24_MAX + 0.5)
        return -ERANGE;
    q = (scaled >= 0.0) ? (int64_t)(scaled + 0.5) : (int64_t)(scaled - 0.5);
    if (q < XRING_CSDSP_I24_MIN || q > XRING_CSDSP_I24_MAX)
        return -ERANGE;
    *out = (int32_t)q;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_biquad_quantize_q21(
    const xring_biquad_f64_t *in,
    xring_biquad_q21_t *out)
{
    xring_biquad_q21_t tmp;
    int rc;

    if (!in || !out)
        return -EINVAL;
    if ((rc = quantize_one_q21(in->b0, &tmp.b0)) != 0 ||
        (rc = quantize_one_q21(in->b1, &tmp.b1)) != 0 ||
        (rc = quantize_one_q21(in->b2, &tmp.b2)) != 0 ||
        (rc = quantize_one_q21(in->a1, &tmp.a1)) != 0 ||
        (rc = quantize_one_q21(in->a2, &tmp.a2)) != 0)
        return rc;

    /* Re-verify Jury stability after 24-bit fixed-point quantization. */
    if (!xring_csdsp_biquad_is_stable((double)tmp.a1 / XRING_CSDSP_Q21_SCALE,
                                      (double)tmp.a2 / XRING_CSDSP_Q21_SCALE))
        return -ERANGE;

    *out = tmp;
    return 0;
}

XRING_CSDSP_API double xring_csdsp_biquad_mag_sq(
    const xring_biquad_f64_t *bq,
    double omega_rad)
{
    double s1, c1, s2, c2;
    double nr, ni, dr, di, den;

    if (!bq || !f64_is_finite(omega_rad))
        return f64_qnan();

    trig_reduce_and_eval(omega_rad, &s1, &c1);
    c2 = c1 * c1 - s1 * s1;
    s2 = 2.0 * s1 * c1;

    nr = bq->b0 + bq->b1 * c1 + bq->b2 * c2;
    ni = -(bq->b1 * s1 + bq->b2 * s2);
    dr = 1.0 + bq->a1 * c1 + bq->a2 * c2;
    di = -(bq->a1 * s1 + bq->a2 * s2);
    den = dr * dr + di * di;
    if (den < 1.0e-30)
        return f64_pos_inf();
    return (nr * nr + ni * ni) / den;
}

XRING_CSDSP_API const char *xring_csdsp_biquad_type_name(xring_biquad_type_t type)
{
    switch (type) {
    case XRING_BIQUAD_FLAT:      return "flat";
    case XRING_BIQUAD_PEAKING:   return "peaking";
    case XRING_BIQUAD_LOWSHELF:  return "lowshelf";
    case XRING_BIQUAD_HIGHSHELF: return "highshelf";
    case XRING_BIQUAD_LOWPASS:   return "lowpass";
    case XRING_BIQUAD_HIGHPASS:  return "highpass";
    case XRING_BIQUAD_NOTCH:     return "notch";
    case XRING_BIQUAD_ALLPASS:   return "allpass";
    default:                     return "unknown";
    }
}

XRING_CSDSP_API int xring_csdsp_biquad_type_parse(const char *s, xring_biquad_type_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "flat") == 0)      { *out = XRING_BIQUAD_FLAT; return 0; }
    if (strcmp(s, "peaking") == 0)   { *out = XRING_BIQUAD_PEAKING; return 0; }
    if (strcmp(s, "lowshelf") == 0)  { *out = XRING_BIQUAD_LOWSHELF; return 0; }
    if (strcmp(s, "highshelf") == 0) { *out = XRING_BIQUAD_HIGHSHELF; return 0; }
    if (strcmp(s, "lowpass") == 0)   { *out = XRING_BIQUAD_LOWPASS; return 0; }
    if (strcmp(s, "highpass") == 0)  { *out = XRING_BIQUAD_HIGHPASS; return 0; }
    if (strcmp(s, "notch") == 0)     { *out = XRING_BIQUAD_NOTCH; return 0; }
    if (strcmp(s, "allpass") == 0)   { *out = XRING_BIQUAD_ALLPASS; return 0; }
    return -EINVAL;
}

XRING_CSDSP_API const char *xring_csdsp_version_str(void)
{
    return XRING_CSDSP_VERSION_STR;
}

XRING_CSDSP_API const char *xring_csdsp_strerror(int neg_errno)
{
    unsigned int e = (neg_errno < 0) ? (0u - (unsigned int)neg_errno) : (unsigned int)neg_errno;
    switch (e) {
    case 0:            return "success";
    case EINVAL:       return "invalid argument or format";
    case ERANGE:       return "value outside hardware safety range";
    case EBADMSG:      return "malformed container, magic, or checksum";
    case EOVERFLOW:    return "truncated input or integer overflow";
    case EEXIST:       return "overlapping block or existing temp entry";
    case ELOOP:        return "symlink rejected (O_NOFOLLOW policy)";
    case EISDIR:       return "path refers to a directory";
    case EFBIG:        return "file exceeds bounded size limit";
    case ENOENT:       return "file or directory not found";
    case EACCES:       return "permission denied";
    case ENOMEM:       return "out of memory";
    case ENAMETOOLONG: return "path or filename too long";
    case EIO:          return "short read/write or concurrent modification";
    default:           return "runtime error";
    }
}
