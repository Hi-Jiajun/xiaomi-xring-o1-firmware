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

#define CSDSP_CASCADE_MAX_BANDS   16u
#define CSDSP_CASCADE_MAX_PTS     64u
#define CSDSP_CASCADE_STACK_CAP   256u
#define CSDSP_CASCADE_MAX_DEPTH   54u
#define CSDSP_CASCADE_MAX_SPLITS  16384u

typedef struct {
    double sp;        /* b0 + b1 + b2  or  1 + a1 + a2 */
    double sm;        /* b0 - b1 + b2  or  1 - a1 + a2 */
    double sd;        /* b0 - b2       or  1 - a2      */
    double k_sum;     /* sp + sm = 2*(b0 + b2) or 2*(1 + a2) */
    double four_sd2;  /* 4 * sd * sd */
    double c2;        /* b0 * b2       or  a2          */
    double coeff_abs; /* |b0| + |b1| + |b2| or 1 + |a1| + |a2| */
    double sp_abs;
    double sm_abs;
    double k_abs;
    double c2_abs;
} csdsp_quad_t;

typedef struct {
    csdsp_quad_t num;
    csdsp_quad_t den;
    double       crit_t[3];
    size_t       crit_count;
    bool         exact_unity_ub; /* Mathematically proven |H(t)|^2 <= 1.0 on [0, 1] via exact Q2.21 Bernstein check */
} csdsp_band_quad_t;

typedef struct {
    double   t_lo;
    double   t_hi;
    double   ub;
    unsigned depth;
} csdsp_interval_t;

static void csdsp_quad_init(csdsp_quad_t *q, double c0, double c1, double c2_coeff)
{
    q->sp = c0 + c1 + c2_coeff;
    q->sm = c0 - c1 + c2_coeff;
    q->sd = c0 - c2_coeff;
    q->k_sum = 2.0 * (c0 + c2_coeff);
    q->four_sd2 = 4.0 * q->sd * q->sd;
    q->c2 = c0 * c2_coeff;
    q->coeff_abs = f64_abs(c0) + f64_abs(c1) + f64_abs(c2_coeff);
    q->sp_abs = f64_abs(q->sp);
    q->sm_abs = f64_abs(q->sm);
    q->k_abs = f64_abs(q->k_sum);
    q->c2_abs = f64_abs(q->c2);
}

/* Cancellation-free quadratic evaluation in t = sin^2(omega / 2) in [0, 1]:
 *   P(t) = (sp*(1 - t) - sm*t)^2 + 4*sd^2*t*(1 - t)
 *   P'(t) = -2*k_sum*(sp*(1 - t) - sm*t) + 4*sd^2*(1 - 2*t)
 *   P''(t) = 32*c2
 * along with conservative IEEE-754 double rounding error upper bounds. */
static void csdsp_quad_eval(
    const csdsp_quad_t *q,
    double t,
    double *out_val,
    double *out_err,
    double *out_deriv,
    double *out_derr)
{
    static const double EPS = 1.1102230246251565e-16; /* 2^-53 */
    double omt = 1.0 - t;
    double u = q->sp * omt - q->sm * t;
    double u_abs = f64_abs(u);
    double u_err = 8.0 * EPS * (q->sp_abs * omt + q->sm_abs * t + q->coeff_abs);
    double u2 = u * u;
    double w = q->four_sd2 * t * omt;
    double val = u2 + w;
    double val_err = 2.0 * u_abs * u_err + u_err * u_err +
                     16.0 * EPS * val + 32.0 * EPS * w;

    *out_val = val;
    if (out_err)
        *out_err = val_err;
    if (out_deriv) {
        double d = -2.0 * q->k_sum * u + q->four_sd2 * (1.0 - 2.0 * t);
        *out_deriv = d;
        if (out_derr) {
            double k_err = 4.0 * EPS * q->coeff_abs;
            *out_derr = 2.0 * q->k_abs * u_err +
                        2.0 * k_err * (u_abs + u_err) +
                        32.0 * EPS * (2.0 * q->k_abs * u_abs + q->four_sd2);
        }
    }
}

static double csdsp_t_to_omega(double t)
{
    double s, theta;
    int iter;

    if (t <= 0.0)
        return 0.0;
    if (t >= 1.0)
        return XRING_CSDSP_PI;

    /* Solve sin(theta) = sqrt(t) for t <= 0.5, or cos(theta) = sqrt(1 - t) for t > 0.5. */
    if (t <= 0.5) {
        s = xring_csdsp_sqrt(t);
        theta = s;
        for (iter = 0; iter < 6; ++iter) {
            double sn = 0.0, cs = 0.0;
            trig_reduce_and_eval(theta, &sn, &cs);
            theta -= (sn - s) / cs;
        }
        return 2.0 * theta;
    }
    s = xring_csdsp_sqrt(1.0 - t);
    theta = s;
    for (iter = 0; iter < 6; ++iter) {
        double sn = 0.0, cs = 0.0;
        trig_reduce_and_eval(theta, &sn, &cs);
        theta -= (sn - s) / cs;
    }
    return XRING_CSDSP_PI - 2.0 * theta;
}

static void u64_mul_u128(uint64_t a, uint64_t b, uint64_t *out_hi, uint64_t *out_lo)
{
    uint64_t a_lo = a & 0xFFFFFFFFULL;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL;
    uint64_t b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);

    *out_lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    *out_hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static bool f64_to_exact_q21(double v, int64_t *out_q)
{
    double s;
    int64_t q;

    if (!f64_is_finite(v))
        return false;
    s = v * XRING_CSDSP_Q21_SCALE;
    if (s < (double)XRING_CSDSP_I24_MIN || s > (double)XRING_CSDSP_I24_MAX)
        return false;
    q = (int64_t)s;
    if ((double)q != s)
        return false;
    *out_q = q;
    return true;
}

/* Exact necessary-and-sufficient integer proof that a stable Q2.21 biquad
 * satisfies |H(e^{j*omega})|^2 <= 1.0 identically across all t in [0, 1].
 * Writing 2^42 * (D(t) - N(t)) = B0*(1-t)^2 + 2*B1*t*(1-t) + B2*t^2 in exact
 * int64_t arithmetic (|B_k| < 2.4e15 << INT64_MAX), non-negativity on [0, 1]
 * holds iff B0 >= 0, B2 >= 0, and (B1 >= 0 or (-B1)^2 <= B0 * B2). */
static bool csdsp_biquad_is_exact_q21_unity_bounded(const xring_biquad_f64_t *bq)
{
    static const int64_t QA0 = 2097152LL; /* 2^21 */
    int64_t qb0 = 0, qb1 = 0, qb2 = 0, qa1 = 0, qa2 = 0;
    int64_t sp_n, sm_n, sd_n;
    int64_t sp_d, sm_d, sd_d;
    int64_t b0_c, b1_c, b2_c;
    uint64_t p1_hi = 0u, p1_lo = 0u, p02_hi = 0u, p02_lo = 0u;

    if (!bq || !xring_csdsp_biquad_is_stable(bq->a1, bq->a2))
        return false;
    if (!f64_to_exact_q21(bq->b0, &qb0) ||
        !f64_to_exact_q21(bq->b1, &qb1) ||
        !f64_to_exact_q21(bq->b2, &qb2) ||
        !f64_to_exact_q21(bq->a1, &qa1) ||
        !f64_to_exact_q21(bq->a2, &qa2))
        return false;

    sp_n = qb0 + qb1 + qb2;
    sm_n = qb0 - qb1 + qb2;
    sd_n = qb0 - qb2;

    sp_d = QA0 + qa1 + qa2;
    sm_d = QA0 - qa1 + qa2;
    sd_d = QA0 - qa2;

    b0_c = sp_d * sp_d - sp_n * sp_n;
    b2_c = sm_d * sm_d - sm_n * sm_n;
    b1_c = (2LL * sd_d * sd_d - sp_d * sm_d) - (2LL * sd_n * sd_n - sp_n * sm_n);

    if (b0_c < 0 || b2_c < 0)
        return false;
    if (b1_c >= 0)
        return true;

    u64_mul_u128((uint64_t)(-b1_c), (uint64_t)(-b1_c), &p1_hi, &p1_lo);
    u64_mul_u128((uint64_t)b0_c, (uint64_t)b2_c, &p02_hi, &p02_lo);
    return (p1_hi < p02_hi) || (p1_hi == p02_hi && p1_lo <= p02_lo);
}

static double csdsp_band_eval_ratio(const csdsp_band_quad_t *b, double t)
{
    double n = 0.0, d = 0.0, ratio;
    csdsp_quad_eval(&b->num, t, &n, NULL, NULL, NULL);
    csdsp_quad_eval(&b->den, t, &d, NULL, NULL, NULL);
    if (!f64_is_finite(n) || !f64_is_finite(d) || d <= 1.0e-30)
        return f64_pos_inf();
    ratio = n / d;
    if (b->exact_unity_ub && ratio > 1.0)
        ratio = 1.0;
    return ratio;
}

/* Form exact critical-point hints in t in (0, 1) for initial partitioning and
 * tight point estimates (soundness NEVER relies on these hints being exact). */
static void csdsp_band_init(csdsp_band_quad_t *b, const xring_biquad_f64_t *bq)
{
    double p0, p1, p2, q0, q1, q2;
    double ca, cb, cc;
    double cands[3];
    size_t nc = 0u, i;

    csdsp_quad_init(&b->num, bq->b0, bq->b1, bq->b2);
    csdsp_quad_init(&b->den, 1.0, bq->a1, bq->a2);
    b->crit_count = 0u;
    b->exact_unity_ub = csdsp_biquad_is_exact_q21_unity_bounded(bq);

    /* Cancellation-free denominator minimum t* = (D_+*(1 + a2) - D_d^2) / (8*a2). */
    if (bq->a2 > 1.0e-12) {
        double t_pole = (b->den.sp * (1.0 + bq->a2) - b->den.sd * b->den.sd) /
                        (8.0 * bq->a2);
        if (f64_is_finite(t_pole) && t_pole > 0.0 && t_pole < 1.0)
            cands[nc++] = t_pole;
    }

    /* Stationary points of R(c) = N(c)/D(c), mapped to t = (1 - c) / 2. */
    p0 = bq->b0 * bq->b0 + bq->b1 * bq->b1 + bq->b2 * bq->b2 - 2.0 * bq->b0 * bq->b2;
    p1 = 2.0 * bq->b1 * (bq->b0 + bq->b2);
    p2 = 4.0 * bq->b0 * bq->b2;
    q0 = 1.0 + bq->a1 * bq->a1 + bq->a2 * bq->a2 - 2.0 * bq->a2;
    q1 = 2.0 * bq->a1 * (1.0 + bq->a2);
    q2 = 4.0 * bq->a2;
    ca = p2 * q1 - p1 * q2;
    cb = 2.0 * (p2 * q0 - p0 * q2);
    cc = p1 * q0 - p0 * q1;

    if (f64_abs(ca) > 1.0e-18) {
        double disc = cb * cb - 4.0 * ca * cc;
        if (disc >= 0.0) {
            double sd = xring_csdsp_sqrt(disc);
            double qv = -0.5 * (cb + ((cb >= 0.0) ? sd : -sd));
            double c1 = qv / ca;
            if (f64_is_finite(c1) && c1 > -1.0 && c1 < 1.0 && nc < 3u)
                cands[nc++] = 0.5 * (1.0 - c1);
            if (f64_abs(qv) > 1.0e-30) {
                double c2v = cc / qv;
                if (f64_is_finite(c2v) && c2v > -1.0 && c2v < 1.0 && nc < 3u)
                    cands[nc++] = 0.5 * (1.0 - c2v);
            }
        }
    } else if (f64_abs(cb) > 1.0e-18) {
        double c1 = -cc / cb;
        if (f64_is_finite(c1) && c1 > -1.0 && c1 < 1.0 && nc < 3u)
            cands[nc++] = 0.5 * (1.0 - c1);
    }

    for (i = 0u; i < nc; ++i) {
        if (cands[i] > 0.0 && cands[i] < 1.0)
            b->crit_t[b->crit_count++] = cands[i];
    }
}

/* Mathematically certify that F(t) = lam * D(t) - N(t) >= 0 for ALL t in [t_lo, t_hi].
 * Since Jury stability guarantees D(t) > 0 on [0, 1], F(t) >= 0 implies
 * N(t) / D(t) <= lam everywhere on [t_lo, t_hi]. */
static bool csdsp_band_certify_ub(
    const csdsp_band_quad_t *b,
    double t_lo,
    double t_hi,
    double lam)
{
    static const double EPS = 1.1102230246251565e-16;
    double nL, nL_err, npL, npL_err;
    double dL, dL_err, dpL, dpL_err;
    double nR, nR_err, npR, npR_err;
    double dR, dR_err, dpR, dpR_err;
    double fL_lb, fR_lb;
    double c2_hat, c2_err, c2_ub, c2_lb;
    double fpL, fpL_err, fpR, fpR_err;
    double h_ub, curv, min_end;

    if (!f64_is_finite(lam) || lam < 0.0)
        return false;

    csdsp_quad_eval(&b->num, t_lo, &nL, &nL_err, &npL, &npL_err);
    csdsp_quad_eval(&b->den, t_lo, &dL, &dL_err, &dpL, &dpL_err);
    csdsp_quad_eval(&b->num, t_hi, &nR, &nR_err, &npR, &npR_err);
    csdsp_quad_eval(&b->den, t_hi, &dR, &dR_err, &dpR, &dpR_err);

    if (!(dL - dL_err > 0.0) || !(dR - dR_err > 0.0))
        return false;

    fL_lb = lam * (dL - dL_err) - (nL + nL_err) - 8.0 * EPS * (lam * dL + nL);
    fR_lb = lam * (dR - dR_err) - (nR + nR_err) - 8.0 * EPS * (lam * dR + nR);
    if (!(fL_lb >= 0.0) || !(fR_lb >= 0.0))
        return false;
    if (t_hi <= t_lo)
        return true;

    c2_hat = lam * b->den.c2 - b->num.c2;
    c2_err = 8.0 * EPS * (lam * b->den.c2_abs + b->num.c2_abs);
    c2_ub = c2_hat + c2_err;
    c2_lb = c2_hat - c2_err;

    /* 1. Concave quadratic (F'' <= 0): minimum is attained at an endpoint. */
    if (c2_ub <= 0.0)
        return true;

    /* 2. Monotone quadratic (F' has constant sign across [t_lo, t_hi]). */
    fpL = lam * dpL - npL;
    fpL_err = lam * dpL_err + npL_err + 8.0 * EPS * (lam * f64_abs(dpL) + f64_abs(npL));
    fpR = lam * dpR - npR;
    fpR_err = lam * dpR_err + npR_err + 8.0 * EPS * (lam * f64_abs(dpR) + f64_abs(npR));
    if ((fpL - fpL_err >= 0.0 && fpR - fpR_err >= 0.0) ||
        (fpL + fpL_err <= 0.0 && fpR + fpR_err <= 0.0))
        return true;

    /* 3. Exact quadratic secant lower bound: min(F(tL), F(tR)) - 4 * c2_ub * h^2. */
    h_ub = (t_hi - t_lo) * (1.0 + 4.0 * EPS);
    curv = 4.0 * c2_ub * h_ub * h_ub * (1.0 + 16.0 * EPS);
    min_end = (fL_lb < fR_lb) ? fL_lb : fR_lb;
    if (min_end >= curv)
        return true;

    /* 4. Exact convex tangent lower bound at vertex candidate t0 in [t_lo, t_hi]:
     *    for convex quadratic (c2_lb >= 0), F(t) >= F(t0) - |F'(t0)| * max(t0-tL, tR-t0). */
    if (c2_lb >= 0.0) {
        double tm = t_lo + 0.5 * (t_hi - t_lo);
        double t0 = tm;
        double n0, n0_err, np0, np0_err;
        double d0, d0_err, dp0, dp0_err;
        double f0_lb, fp0, fp0_err, r0, slope_margin;

        if (c2_hat > 0.0) {
            double nm, dm, npm, dpm;
            csdsp_quad_eval(&b->num, tm, &nm, NULL, &npm, NULL);
            csdsp_quad_eval(&b->den, tm, &dm, NULL, &dpm, NULL);
            (void)nm;
            (void)dm;
            t0 = tm - (lam * dpm - npm) / (32.0 * c2_hat);
            if (!f64_is_finite(t0) || t0 < t_lo)
                t0 = t_lo;
            else if (t0 > t_hi)
                t0 = t_hi;
        }
        csdsp_quad_eval(&b->num, t0, &n0, &n0_err, &np0, &np0_err);
        csdsp_quad_eval(&b->den, t0, &d0, &d0_err, &dp0, &dp0_err);
        if (d0 - d0_err > 0.0) {
            f0_lb = lam * (d0 - d0_err) - (n0 + n0_err) - 8.0 * EPS * (lam * d0 + n0);
            fp0 = lam * dp0 - np0;
            fp0_err = lam * dp0_err + np0_err +
                      8.0 * EPS * (lam * f64_abs(dp0) + f64_abs(np0));
            r0 = ((t0 - t_lo) > (t_hi - t0)) ? (t0 - t_lo) : (t_hi - t0);
            slope_margin = (f64_abs(fp0) + fp0_err) * r0 * (1.0 + 16.0 * EPS);
            if (f0_lb >= slope_margin)
                return true;
        }
    }

    return false;
}

static double csdsp_band_interval_ub(
    const csdsp_band_quad_t *b,
    double t_lo,
    double t_hi)
{
    static const double REL_MARGINS[4] = {1.0e-9, 1.0e-6, 1.0e-3, 1.0e-1};
    static const double ABS_MARGINS[4] = {1.0e-12, 1.0e-9, 1.0e-6, 1.0e-4};
    double tm = t_lo + 0.5 * (t_hi - t_lo);
    double r_est = csdsp_band_eval_ratio(b, t_lo);
    double r_hi = csdsp_band_eval_ratio(b, t_hi);
    double r_mid = csdsp_band_eval_ratio(b, tm);
    size_t k;

    if (!f64_is_finite(r_est) || !f64_is_finite(r_hi) || !f64_is_finite(r_mid))
        return f64_pos_inf();
    if (r_hi > r_est)
        r_est = r_hi;
    if (r_mid > r_est)
        r_est = r_mid;

    for (k = 0u; k < b->crit_count; ++k) {
        double ct = b->crit_t[k];
        if (ct > t_lo && ct < t_hi) {
            double rc = csdsp_band_eval_ratio(b, ct);
            if (!f64_is_finite(rc))
                return f64_pos_inf();
            if (rc > r_est)
                r_est = rc;
        }
    }

    for (k = 0u; k < 4u; ++k) {
        double cand = r_est * (1.0 + REL_MARGINS[k]) + ABS_MARGINS[k];
        if (csdsp_band_certify_ub(b, t_lo, t_hi, cand))
            return (b->exact_unity_ub && cand > 1.0) ? 1.0 : cand;
    }
    return b->exact_unity_ub ? 1.0 : f64_pos_inf();
}

static double csdsp_cascade_interval_ub(
    const csdsp_band_quad_t *bands,
    size_t count,
    double master_sq_ub,
    double t_lo,
    double t_hi)
{
    static const double EPS = 1.1102230246251565e-16;
    double prod = master_sq_ub;
    size_t i;

    for (i = 0u; i < count; ++i) {
        double bu = csdsp_band_interval_ub(&bands[i], t_lo, t_hi);
        if (!f64_is_finite(bu) || !(bu >= 0.0))
            return f64_pos_inf();
        if (bu != 1.0) {
            double next = prod * bu * (1.0 + 8.0 * EPS);
            if (bands[i].exact_unity_ub && next > prod)
                next = prod;
            prod = next;
            if (!f64_is_finite(prod))
                return f64_pos_inf();
        }
    }
    return prod;
}

static int csdsp_cascade_eval_point(
    const csdsp_band_quad_t *bands,
    size_t count,
    double master_mag_sq,
    double t,
    double *out_mag_sq)
{
    double prod = master_mag_sq;
    size_t i;

    for (i = 0u; i < count; ++i) {
        double h2 = csdsp_band_eval_ratio(&bands[i], t);
        if (!f64_is_finite(h2) || !(h2 >= 0.0) || h2 > 1.0e12)
            return -ERANGE;
        prod *= h2;
        if (!f64_is_finite(prod))
            return -ERANGE;
    }
    *out_mag_sq = prod;
    return 0;
}

XRING_CSDSP_API double xring_csdsp_biquad_mag_sq(
    const xring_biquad_f64_t *bq,
    double omega_rad)
{
    csdsp_quad_t num, den;
    double sh, t, n = 0.0, d = 0.0;

    if (!bq || !f64_is_finite(omega_rad))
        return f64_qnan();

    sh = xring_csdsp_sin(0.5 * omega_rad);
    t = sh * sh;
    if (t < 0.0)
        t = 0.0;
    if (t > 1.0)
        t = 1.0;

    csdsp_quad_init(&num, bq->b0, bq->b1, bq->b2);
    csdsp_quad_init(&den, 1.0, bq->a1, bq->a2);
    csdsp_quad_eval(&num, t, &n, NULL, NULL, NULL);
    csdsp_quad_eval(&den, t, &d, NULL, NULL, NULL);
    if (!f64_is_finite(d) || d < 1.0e-30)
        return f64_pos_inf();
    return n / d;
}

XRING_CSDSP_API int xring_csdsp_biquad_cascade_max_mag_sq(
    const xring_biquad_f64_t *bqs,
    size_t count,
    double master_mag_sq,
    double max_allowed_mag_sq,
    double *out_peak_mag_sq,
    double *out_peak_omega_rad)
{
    static const double ANCHORS[7] = {1.0e-6, 1.0e-4, 1.0e-2, 0.05, 0.2, 0.5, 0.8};
    csdsp_band_quad_t bands[CSDSP_CASCADE_MAX_BANDS];
    double pts[CSDSP_CASCADE_MAX_PTS];
    size_t npts = 0u;
    csdsp_interval_t stack[CSDSP_CASCADE_STACK_CAP];
    size_t sp = 0u;
    double master_sq_ub;
    double best_val = 0.0;
    double best_t = 0.0;
    unsigned splits = 0u;
    size_t i, j;

    if (out_peak_mag_sq)
        *out_peak_mag_sq = 0.0;
    if (out_peak_omega_rad)
        *out_peak_omega_rad = 0.0;

    if (count > CSDSP_CASCADE_MAX_BANDS || (count > 0u && !bqs))
        return -EINVAL;
    if (!f64_is_finite(master_mag_sq) || master_mag_sq < 0.0 ||
        !f64_is_finite(max_allowed_mag_sq) || max_allowed_mag_sq <= 0.0)
        return -EINVAL;

    /* Account for pure-C11 db_to_linear rounding margin on non-unity master_mag_sq;
     * exact 0.0 and 1.0 (0.0 dB) carry zero evaluation error. */
    master_sq_ub = (master_mag_sq == 0.0 || master_mag_sq == 1.0)
                       ? master_mag_sq
                       : master_mag_sq * (1.0 + 1.0e-11);

    for (i = 0u; i < count; ++i) {
        if (!f64_is_finite(bqs[i].b0) || !f64_is_finite(bqs[i].b1) ||
            !f64_is_finite(bqs[i].b2) || !f64_is_finite(bqs[i].a1) ||
            !f64_is_finite(bqs[i].a2))
            return -EINVAL;
        if (!xring_csdsp_biquad_is_stable(bqs[i].a1, bqs[i].a2))
            return -ERANGE;
        csdsp_band_init(&bands[i], &bqs[i]);
    }

    if (count == 0u) {
        if (out_peak_mag_sq)
            *out_peak_mag_sq = master_mag_sq;
        return (master_sq_ub <= max_allowed_mag_sq) ? 0 : -ERANGE;
    }

    /* Seed initial partition across t = sin^2(omega / 2) in [0, 1]. */
    pts[npts++] = 0.0;
    pts[npts++] = 1.0;
    for (i = 0u; i < sizeof(ANCHORS) / sizeof(ANCHORS[0]) && npts < CSDSP_CASCADE_MAX_PTS; ++i)
        pts[npts++] = ANCHORS[i];
    for (i = 0u; i < count; ++i) {
        for (j = 0u; j < bands[i].crit_count && npts < CSDSP_CASCADE_MAX_PTS; ++j)
            pts[npts++] = bands[i].crit_t[j];
    }

    /* Insertion sort and deduplicate partition points. */
    for (i = 1u; i < npts; ++i) {
        double key = pts[i];
        size_t pos = i;
        while (pos > 0u && pts[pos - 1u] > key) {
            pts[pos] = pts[pos - 1u];
            pos--;
        }
        pts[pos] = key;
    }
    {
        size_t uniq = 0u;
        for (i = 0u; i < npts; ++i) {
            if (uniq == 0u || pts[i] > pts[uniq - 1u])
                pts[uniq++] = pts[i];
        }
        npts = uniq;
    }

    /* Direct point evaluation at DC, Nyquist, anchors, and all single-band critical points. */
    for (i = 0u; i < npts; ++i) {
        double v = 0.0;
        int rc = csdsp_cascade_eval_point(bands, count, master_mag_sq, pts[i], &v);
        if (rc != 0) {
            if (out_peak_mag_sq)
                *out_peak_mag_sq = f64_pos_inf();
            if (out_peak_omega_rad)
                *out_peak_omega_rad = csdsp_t_to_omega(pts[i]);
            return rc;
        }
        if (v > best_val) {
            best_val = v;
            best_t = pts[i];
        }
        if (v > max_allowed_mag_sq) {
            if (out_peak_mag_sq)
                *out_peak_mag_sq = v;
            if (out_peak_omega_rad)
                *out_peak_omega_rad = csdsp_t_to_omega(pts[i]);
            return -ERANGE;
        }
    }

    /* Push all uncertified initial intervals onto the DFS stack, highest UB on top. */
    for (i = 0u; i + 1u < npts; ++i) {
        double ub = csdsp_cascade_interval_ub(bands, count, master_sq_ub, pts[i], pts[i + 1u]);
        if (ub > max_allowed_mag_sq) {
            if (sp >= CSDSP_CASCADE_STACK_CAP)
                return -ERANGE;
            stack[sp].t_lo = pts[i];
            stack[sp].t_hi = pts[i + 1u];
            stack[sp].ub = ub;
            stack[sp].depth = 0u;
            sp++;
        }
    }
    for (i = 1u; i < sp; ++i) {
        csdsp_interval_t key = stack[i];
        size_t pos = i;
        while (pos > 0u && stack[pos - 1u].ub > key.ub) {
            stack[pos] = stack[pos - 1u];
            pos--;
        }
        stack[pos] = key;
    }

    /* Adaptive branch-and-bound subdivision: certify every subinterval <= ceiling,
     * or fail closed on violation / budget exhaustion. */
    while (sp > 0u) {
        csdsp_interval_t cur = stack[--sp];
        double tm, vm = 0.0, ub_l, ub_r;
        int rc;

        if (cur.ub <= max_allowed_mag_sq)
            continue;

        tm = cur.t_lo + 0.5 * (cur.t_hi - cur.t_lo);
        if (splits >= CSDSP_CASCADE_MAX_SPLITS ||
            cur.depth >= CSDSP_CASCADE_MAX_DEPTH ||
            tm <= cur.t_lo || tm >= cur.t_hi) {
            if (out_peak_mag_sq)
                *out_peak_mag_sq = cur.ub;
            if (out_peak_omega_rad)
                *out_peak_omega_rad = csdsp_t_to_omega(tm);
            return -ERANGE;
        }

        rc = csdsp_cascade_eval_point(bands, count, master_mag_sq, tm, &vm);
        if (rc != 0) {
            if (out_peak_mag_sq)
                *out_peak_mag_sq = f64_pos_inf();
            if (out_peak_omega_rad)
                *out_peak_omega_rad = csdsp_t_to_omega(tm);
            return rc;
        }
        if (vm > best_val) {
            best_val = vm;
            best_t = tm;
        }
        if (vm > max_allowed_mag_sq) {
            if (out_peak_mag_sq)
                *out_peak_mag_sq = vm;
            if (out_peak_omega_rad)
                *out_peak_omega_rad = csdsp_t_to_omega(tm);
            return -ERANGE;
        }

        ub_l = csdsp_cascade_interval_ub(bands, count, master_sq_ub, cur.t_lo, tm);
        ub_r = csdsp_cascade_interval_ub(bands, count, master_sq_ub, tm, cur.t_hi);
        splits++;

        /* Push lower-UB child first so higher-UB child is explored first. */
        if (ub_l > max_allowed_mag_sq && ub_r > max_allowed_mag_sq) {
            if (sp + 2u > CSDSP_CASCADE_STACK_CAP) {
                if (out_peak_mag_sq)
                    *out_peak_mag_sq = (ub_l > ub_r) ? ub_l : ub_r;
                if (out_peak_omega_rad)
                    *out_peak_omega_rad = csdsp_t_to_omega(tm);
                return -ERANGE;
            }
            if (ub_l >= ub_r) {
                stack[sp++] = (csdsp_interval_t){tm, cur.t_hi, ub_r, cur.depth + 1u};
                stack[sp++] = (csdsp_interval_t){cur.t_lo, tm, ub_l, cur.depth + 1u};
            } else {
                stack[sp++] = (csdsp_interval_t){cur.t_lo, tm, ub_l, cur.depth + 1u};
                stack[sp++] = (csdsp_interval_t){tm, cur.t_hi, ub_r, cur.depth + 1u};
            }
        } else if (ub_l > max_allowed_mag_sq) {
            if (sp >= CSDSP_CASCADE_STACK_CAP)
                return -ERANGE;
            stack[sp++] = (csdsp_interval_t){cur.t_lo, tm, ub_l, cur.depth + 1u};
        } else if (ub_r > max_allowed_mag_sq) {
            if (sp >= CSDSP_CASCADE_STACK_CAP)
                return -ERANGE;
            stack[sp++] = (csdsp_interval_t){tm, cur.t_hi, ub_r, cur.depth + 1u};
        }
    }

    if (out_peak_mag_sq)
        *out_peak_mag_sq = best_val;
    if (out_peak_omega_rad)
        *out_peak_omega_rad = csdsp_t_to_omega(best_t);
    return 0;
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
    case EEXIST:       return "target file already exists (use --force for non-protected output) or overlapping block";
    case ELOOP:        return "symlink rejected (O_NOFOLLOW policy)";
    case EISDIR:       return "path refers to a directory";
    case EFBIG:        return "file exceeds bounded size limit";
    case ENOENT:       return "file or directory not found";
    case EACCES:       return "permission denied";
    case EPERM:        return "operation blocked by output protection policy";
    case ENOMEM:       return "out of memory";
    case ENAMETOOLONG: return "path or filename too long";
    case EIO:          return "short read/write or concurrent modification";
    default:           return "runtime error";
    }
}
