/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_format.c - Independent WMFW (v1/v2/v3) and WMDR (v1/v2) binary
 * container parser, strict validator, and deterministic builder.
 */
#include "xring_csdsp.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    if (!buf || cap == 0u)
        return;
    va_start(ap, fmt);
    (void)vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static size_t align4_size(size_t n, bool *overflow)
{
    if (n > SIZE_MAX - 3u) {
        *overflow = true;
        return 0u;
    }
    *overflow = false;
    return (n + 3u) & ~(size_t)3u;
}

static bool is_known_wmfw_region(uint8_t core, uint8_t rtype, bool *is_mem, bool *is_text)
{
    *is_mem = false;
    *is_text = false;
    switch (rtype) {
    case XRING_WMFW_INFO_TEXT:
    case XRING_WMFW_NAME_TEXT:
        *is_text = true;
        return true;
    case XRING_WMFW_METADATA:
    case XRING_WMFW_ALGORITHM_DATA:
        return true;
    case XRING_WMFW_ABSOLUTE:
        *is_mem = true;
        return true;
    case XRING_WMFW_ADSP1_PM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP1 || core == XRING_WMFW_CORE_ADSP2);
    case XRING_WMFW_ADSP1_DM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP1);
    case XRING_WMFW_ADSP1_ZM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP1 || core == XRING_WMFW_CORE_ADSP2);
    case XRING_WMFW_ADSP2_XM:
    case XRING_WMFW_ADSP2_YM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP2 || core == XRING_WMFW_CORE_HALO);
    case XRING_WMFW_HALO_PM_PACKED:
    case XRING_WMFW_HALO_XM_PACKED:
    case XRING_WMFW_HALO_YM_PACKED:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_HALO);
    default:
        return false;
    }
}

static uint64_t wmfw_region_byte_offset(uint8_t core, uint8_t rtype, uint32_t roff)
{
    if (rtype == XRING_WMFW_ABSOLUTE)
        return (uint64_t)roff;
    if (core == XRING_WMFW_CORE_HALO) {
        switch (rtype) {
        case XRING_WMFW_ADSP2_XM:
        case XRING_WMFW_ADSP2_YM:
            return (uint64_t)roff * 4ULL;
        case XRING_WMFW_HALO_XM_PACKED:
        case XRING_WMFW_HALO_YM_PACKED:
            return ((uint64_t)roff * 3ULL) & ~3ULL;
        case XRING_WMFW_HALO_PM_PACKED:
            return (uint64_t)roff * 5ULL;
        default:
            return (uint64_t)roff * 4ULL;
        }
    }
    if (rtype == XRING_WMFW_ADSP1_PM)
        return (uint64_t)roff * 6ULL;
    return (uint64_t)roff * 4ULL;
}

static bool is_known_wmdr_type(uint8_t core, uint16_t btype, bool *is_mem, bool *is_text)
{
    *is_mem = false;
    *is_text = false;
    switch (btype) {
    case XRING_WMDR_TYPE_NAME_TEXT:
    case XRING_WMDR_TYPE_INFO_TEXT:
        *is_text = true;
        return true;
    case XRING_WMDR_TYPE_METADATA:
        return true;
    case XRING_WMDR_TYPE_ABSOLUTE:
        *is_mem = true;
        return true;
    case XRING_WMFW_ADSP1_DM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP1);
    case XRING_WMFW_ADSP1_ZM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP1 || core == XRING_WMFW_CORE_ADSP2);
    case XRING_WMFW_ADSP2_XM:
    case XRING_WMFW_ADSP2_YM:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_ADSP2 || core == XRING_WMFW_CORE_HALO);
    case XRING_WMFW_HALO_PM_PACKED:
    case XRING_WMFW_HALO_XM_PACKED:
    case XRING_WMFW_HALO_YM_PACKED:
        *is_mem = true;
        return (core == XRING_WMFW_CORE_HALO);
    default:
        return false;
    }
}

static xring_csdsp_target_t detect_target_from_alg(uint32_t alg_id)
{
    if (alg_id == XRING_CS35L43_ALG_ID_PROTECT_LITE ||
        alg_id == XRING_CS35L43_ALG_ID_MAILBOX ||
        alg_id == XRING_CS35L43_ALG_ID_PM)
        return XRING_CSDSP_TARGET_CS35L43;
    if (alg_id == XRING_CS40L26_ALG_ID_VIBEGEN ||
        alg_id == XRING_CS40L26_ALG_ID_F0_EST ||
        alg_id == XRING_CS40L26_ALG_ID_SVC ||
        alg_id == XRING_CS40L26_ALG_ID_DVL)
        return XRING_CSDSP_TARGET_CS40L26;
    return XRING_CSDSP_TARGET_AUTO;
}

static uint8_t max_safe_vbst_reg_for_target(xring_csdsp_target_t target)
{
    if (target == XRING_CSDSP_TARGET_CS40L26)
        return XRING_CS40L26_VBST_MAX_SAFE_REG;
    /* Conservative default (0x2D) for CS35L43 and AUTO targets. */
    return XRING_CS35L43_VBST_MAX_SAFE_REG;
}

static bool validate_ctl_type_flags(uint16_t ctl_type, uint16_t flags)
{
    switch (ctl_type) {
    case XRING_WMFW_CTL_TYPE_BYTES:
        return true;
    case XRING_WMFW_CTL_TYPE_ACKED:
        if (flags & XRING_WMFW_CTL_FLAG_SYS)
            return true;
        return (flags & (XRING_WMFW_CTL_FLAG_VOLATILE |
                         XRING_WMFW_CTL_FLAG_WRITEABLE |
                         XRING_WMFW_CTL_FLAG_READABLE)) ==
               (XRING_WMFW_CTL_FLAG_VOLATILE |
                XRING_WMFW_CTL_FLAG_WRITEABLE |
                XRING_WMFW_CTL_FLAG_READABLE);
    case XRING_WMFW_CTL_TYPE_HOSTEVENT:
    case XRING_WMFW_CTL_TYPE_FWEVENT:
        return (flags & (XRING_WMFW_CTL_FLAG_SYS |
                         XRING_WMFW_CTL_FLAG_VOLATILE |
                         XRING_WMFW_CTL_FLAG_WRITEABLE |
                         XRING_WMFW_CTL_FLAG_READABLE)) ==
               (XRING_WMFW_CTL_FLAG_SYS |
                XRING_WMFW_CTL_FLAG_VOLATILE |
                XRING_WMFW_CTL_FLAG_WRITEABLE |
                XRING_WMFW_CTL_FLAG_READABLE);
    case XRING_WMFW_CTL_TYPE_HOST_BUFFER:
        return (flags & (XRING_WMFW_CTL_FLAG_SYS |
                         XRING_WMFW_CTL_FLAG_VOLATILE |
                         XRING_WMFW_CTL_FLAG_READABLE)) ==
               (XRING_WMFW_CTL_FLAG_SYS |
                XRING_WMFW_CTL_FLAG_VOLATILE |
                XRING_WMFW_CTL_FLAG_READABLE);
    default:
        return false;
    }
}

static int parse_packed_string(const uint8_t *base, size_t *pos, size_t limit,
                               size_t len_bytes, const uint8_t **out_str, size_t *out_len)
{
    size_t avail, slen, total;
    bool ov = false;

    if (*pos > limit)
        return -EOVERFLOW;
    avail = limit - *pos;
    if (avail < 4u)
        return -EOVERFLOW;

    if (len_bytes == 1u)
        slen = (size_t)base[*pos];
    else if (len_bytes == 2u)
        slen = (size_t)rd_le16(base + *pos);
    else
        return -EINVAL;

    total = align4_size(slen + len_bytes, &ov);
    if (ov || total > avail)
        return -EOVERFLOW;

    if (!xring_csdsp_is_valid_ascii_text(base + *pos + len_bytes, slen, true))
        return -EBADMSG;
    {
        size_t pi;
        for (pi = slen + len_bytes; pi < total; ++pi) {
            if (base[*pos + pi] != 0u)
                return -EBADMSG;
        }
    }

    if (out_str)
        *out_str = base + *pos + len_bytes;
    if (out_len)
        *out_len = slen;
    *pos += total;
    return 0;
}

static int parse_wmfw_alg_region(uint8_t wmfw_ver, const uint8_t *rdata, size_t rlen,
                                 uint32_t *out_alg_id, uint32_t *out_ncoeff,
                                 char *err_buf, size_t err_cap)
{
    size_t pos = 0u;
    uint32_t alg_id = 0u;
    uint32_t ncoeff = 0u;
    uint32_t i;

    if (wmfw_ver == XRING_WMFW_VER_1) {
        if (rlen < sizeof(xring_wmfw_adsp_alg_data_v1_t)) {
            set_err(err_buf, err_cap, "WMFW v1 algorithm block truncated (%zu < 520)", rlen);
            return -EOVERFLOW;
        }
        alg_id = rd_le32(rdata);
        if (!xring_csdsp_is_valid_ascii_text(rdata + 4u, XRING_WMFW_MAX_ALG_NAME, true) ||
            !xring_csdsp_is_valid_ascii_text(rdata + 260u, XRING_WMFW_MAX_ALG_DESCR_NAME, true)) {
            set_err(err_buf, err_cap, "WMFW v1 algorithm name/descr contains non-ASCII byte");
            return -EBADMSG;
        }
        ncoeff = rd_le32(rdata + 516u);
        pos = sizeof(xring_wmfw_adsp_alg_data_v1_t);
    } else {
        int rc;
        if (rlen < 4u) {
            set_err(err_buf, err_cap, "WMFW v%u algorithm header truncated", wmfw_ver);
            return -EOVERFLOW;
        }
        alg_id = rd_le32(rdata);
        pos = 4u;
        rc = parse_packed_string(rdata, &pos, rlen, 1u, NULL, NULL);
        if (rc != 0) {
            set_err(err_buf, err_cap, "WMFW v%u algorithm name invalid (%d)", wmfw_ver, rc);
            return rc;
        }
        rc = parse_packed_string(rdata, &pos, rlen, 2u, NULL, NULL);
        if (rc != 0) {
            set_err(err_buf, err_cap, "WMFW v%u algorithm descr invalid (%d)", wmfw_ver, rc);
            return rc;
        }
        if (rlen - pos < 4u) {
            set_err(err_buf, err_cap, "WMFW v%u algorithm ncoeff truncated", wmfw_ver);
            return -EOVERFLOW;
        }
        ncoeff = rd_le32(rdata + pos);
        pos += 4u;
    }

    if (ncoeff > XRING_CSDSP_MAX_COEFFS) {
        set_err(err_buf, err_cap, "WMFW algorithm coeff count %u exceeds limit %u",
                ncoeff, XRING_CSDSP_MAX_COEFFS);
        return -EOVERFLOW;
    }

    for (i = 0u; i < ncoeff; ++i) {
        uint32_t blk_size;
        size_t blk_end;
        uint16_t ctl_type, flags;

        if (rlen - pos < sizeof(xring_wmfw_adsp_coeff_hdr_t)) {
            set_err(err_buf, err_cap, "WMFW coeff[%u] header truncated", i);
            return -EOVERFLOW;
        }
        blk_size = rd_le32(rdata + pos + 4u);
        if (blk_size > (uint32_t)INT32_MAX ||
            (size_t)blk_size > rlen - pos - sizeof(xring_wmfw_adsp_coeff_hdr_t)) {
            set_err(err_buf, err_cap, "WMFW coeff[%u] size %u overflows region", i, blk_size);
            return -EOVERFLOW;
        }
        blk_end = pos + sizeof(xring_wmfw_adsp_coeff_hdr_t) + (size_t)blk_size;

        if (wmfw_ver == XRING_WMFW_VER_1) {
            if (blk_end - pos != sizeof(xring_wmfw_adsp_coeff_data_v1_t)) {
                set_err(err_buf, err_cap, "WMFW v1 coeff[%u] size invalid (%zu != %zu)",
                        i, blk_end - pos, sizeof(xring_wmfw_adsp_coeff_data_v1_t));
                return (blk_end - pos < sizeof(xring_wmfw_adsp_coeff_data_v1_t))
                           ? -EOVERFLOW : -EBADMSG;
            }
            if (!xring_csdsp_is_valid_ascii_text(rdata + pos + 8u,
                                                 XRING_WMFW_MAX_COEFF_NAME, true) ||
                !xring_csdsp_is_valid_ascii_text(rdata + pos + 264u,
                                                 XRING_WMFW_MAX_COEFF_DESCR_NAME, true)) {
                set_err(err_buf, err_cap, "WMFW v1 coeff[%u] non-ASCII text", i);
                return -EBADMSG;
            }
            ctl_type = rd_le16(rdata + pos + 520u);
            flags = rd_le16(rdata + pos + 522u);
        } else {
            size_t cp = pos + sizeof(xring_wmfw_adsp_coeff_hdr_t);
            int rc;
            rc = parse_packed_string(rdata, &cp, blk_end, 1u, NULL, NULL);
            if (rc == 0)
                rc = parse_packed_string(rdata, &cp, blk_end, 1u, NULL, NULL);
            if (rc == 0)
                rc = parse_packed_string(rdata, &cp, blk_end, 2u, NULL, NULL);
            if (rc != 0) {
                set_err(err_buf, err_cap, "WMFW v%u coeff[%u] string invalid (%d)",
                        wmfw_ver, i, rc);
                return rc;
            }
            if (blk_end - cp < 8u) {
                set_err(err_buf, err_cap, "WMFW v%u coeff[%u] tail truncated", wmfw_ver, i);
                return -EOVERFLOW;
            }
            if (blk_end - cp != 8u) {
                set_err(err_buf, err_cap, "WMFW v%u coeff[%u] has %zu trailing bytes",
                        wmfw_ver, i, (blk_end - cp) - 8u);
                return -EBADMSG;
            }
            ctl_type = rd_le16(rdata + cp);
            flags = rd_le16(rdata + cp + 2u);
        }

        if (!validate_ctl_type_flags(ctl_type, flags)) {
            set_err(err_buf, err_cap,
                    "WMFW coeff[%u] invalid ctl_type=0x%04x flags=0x%04x",
                    i, ctl_type, flags);
            return -EINVAL;
        }
        pos = blk_end;
    }

    if (pos != rlen) {
        set_err(err_buf, err_cap,
                "WMFW algorithm region has %zu trailing unparsed bytes", rlen - pos);
        return -EBADMSG;
    }

    *out_alg_id = alg_id;
    *out_ncoeff = ncoeff;
    return 0;
}

typedef struct {
    uint16_t type;
    uint32_t alg_id;
    uint32_t sr;
    uint64_t start;
    uint64_t end;
} mem_span_t;

static int span_check_and_push(mem_span_t **arr, size_t *count, size_t *cap,
                               uint16_t type, uint32_t alg_id, uint32_t sr,
                               uint64_t start, uint64_t len)
{
    size_t i;
    uint64_t end;

    if (len == 0u)
        return 0;
    if (start > UINT64_MAX - len)
        return -EOVERFLOW;
    end = start + len;

    for (i = 0u; i < *count; ++i) {
        const mem_span_t *s = &(*arr)[i];
        if (s->type == type && s->alg_id == alg_id && s->sr == sr) {
            if (start < s->end && s->start < end)
                return -EEXIST;
        }
    }

    if (*count == *cap) {
        size_t ncap = (*cap == 0u) ? 32u : (*cap * 2u);
        mem_span_t *narr;
        if (ncap > XRING_CSDSP_MAX_BLOCKS)
            ncap = XRING_CSDSP_MAX_BLOCKS;
        if (*count >= ncap)
            return -EFBIG;
        narr = (mem_span_t *)realloc(*arr, ncap * sizeof(mem_span_t));
        if (!narr)
            return -ENOMEM;
        *arr = narr;
        *cap = ncap;
    }
    (*arr)[*count].type = type;
    (*arr)[*count].alg_id = alg_id;
    (*arr)[*count].sr = sr;
    (*arr)[*count].start = start;
    (*arr)[*count].end = end;
    (*count)++;
    return 0;
}

static int parse_open_meta_trailer(const uint8_t *file_buf, size_t file_len,
                                   size_t blk_data_off, size_t blk_len,
                                   uint32_t val_flags,
                                   xring_csdsp_target_t *out_target,
                                   uint32_t *out_pct, uint32_t *out_mv,
                                   uint32_t *out_reg, uint32_t *out_crc,
                                   bool *out_crc_valid,
                                   char *err_buf, size_t err_cap)
{
    char tmp[256];
    size_t slen = 0u;
    const char *p_crc;
    size_t crc_hex_off;
    char target_str[16] = {0};
    char pct_str[16] = {0};
    char mv_str[16] = {0};
    char reg_str[16] = {0};
    char crc_str[16] = {0};
    uint32_t pct = 0u, mv = 0u, reg = 0u, crc = 0u;
    xring_csdsp_target_t tgt;
    uint16_t exp_mv = 0u;
    uint8_t exp_reg = 0u;
    int rc;

    while (slen < blk_len && file_buf[blk_data_off + slen] != 0u)
        slen++;
    if (slen == 0u || slen >= sizeof(tmp)) {
        set_err(err_buf, err_cap, "XRING_CSDSP_V1 metadata length out of bounds");
        return -EBADMSG;
    }
    memcpy(tmp, file_buf + blk_data_off, slen);
    tmp[slen] = '\0';

    /* Expected exact token format:
     * XRING_CSDSP_V1;target=<t>;vbst_pct=<p>;vbst_mv=<m>;vbst_reg=0x<r>;crc32=0x<8hex>
     */
    {
        const char *p = tmp;
        const char *semi;
        size_t flen;
        if (strncmp(p, "XRING_CSDSP_V1;target=", 22u) != 0) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 target prefix");
            return -EBADMSG;
        }
        p += 22u;
        semi = strchr(p, ';');
        if (!semi || (size_t)(semi - p) >= sizeof(target_str)) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 target field");
            return -EBADMSG;
        }
        flen = (size_t)(semi - p);
        memcpy(target_str, p, flen);
        target_str[flen] = '\0';
        p = semi + 1;

        if (strncmp(p, "vbst_pct=", 9u) != 0) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 vbst_pct field");
            return -EBADMSG;
        }
        p += 9u;
        semi = strchr(p, ';');
        if (!semi || (size_t)(semi - p) >= sizeof(pct_str)) {
            set_err(err_buf, err_cap, "unterminated XRING_CSDSP_V1 vbst_pct field");
            return -EBADMSG;
        }
        flen = (size_t)(semi - p);
        memcpy(pct_str, p, flen);
        pct_str[flen] = '\0';
        p = semi + 1;

        if (strncmp(p, "vbst_mv=", 8u) != 0) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 vbst_mv field");
            return -EBADMSG;
        }
        p += 8u;
        semi = strchr(p, ';');
        if (!semi || (size_t)(semi - p) >= sizeof(mv_str)) {
            set_err(err_buf, err_cap, "unterminated XRING_CSDSP_V1 vbst_mv field");
            return -EBADMSG;
        }
        flen = (size_t)(semi - p);
        memcpy(mv_str, p, flen);
        mv_str[flen] = '\0';
        p = semi + 1;

        if (strncmp(p, "vbst_reg=", 9u) != 0) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 vbst_reg field");
            return -EBADMSG;
        }
        p += 9u;
        semi = strchr(p, ';');
        if (!semi || (size_t)(semi - p) >= sizeof(reg_str)) {
            set_err(err_buf, err_cap, "unterminated XRING_CSDSP_V1 vbst_reg field");
            return -EBADMSG;
        }
        flen = (size_t)(semi - p);
        memcpy(reg_str, p, flen);
        reg_str[flen] = '\0';
        p = semi + 1;

        if (strncmp(p, "crc32=0x", 8u) != 0) {
            set_err(err_buf, err_cap, "malformed XRING_CSDSP_V1 crc32 field");
            return -EBADMSG;
        }
        p_crc = p + 8u;
        if (strlen(p_crc) != 8u) {
            set_err(err_buf, err_cap, "XRING_CSDSP_V1 crc32 must be exactly 8 hex digits");
            return -EBADMSG;
        }
        memcpy(crc_str, "0x", 2u);
        memcpy(crc_str + 2u, p_crc, 9u);
        crc_hex_off = blk_data_off + (size_t)(p_crc - tmp);
    }

    if (strcmp(target_str, "cs35l43") == 0)
        tgt = XRING_CSDSP_TARGET_CS35L43;
    else if (strcmp(target_str, "cs40l26") == 0)
        tgt = XRING_CSDSP_TARGET_CS40L26;
    else {
        set_err(err_buf, err_cap, "unknown XRING_CSDSP_V1 target '%s'", target_str);
        return -EINVAL;
    }

    if (xring_csdsp_parse_u32_strict(pct_str, 0u, 1000u, false, &pct) != 0 ||
        xring_csdsp_parse_u32_strict(mv_str, 0u, 50000u, false, &mv) != 0 ||
        xring_csdsp_parse_u32_strict(reg_str, 0u, 0xFFu, true, &reg) != 0 ||
        xring_csdsp_parse_u32_strict(crc_str, 0u, UINT32_MAX, true, &crc) != 0) {
        set_err(err_buf, err_cap, "invalid numeric value in XRING_CSDSP_V1 metadata");
        return -EBADMSG;
    }

    /* Check whole-file CRC-32 with the 8 hex digits zeroed to "00000000". */
    {
        static const uint8_t ZEROS[8] = {'0','0','0','0','0','0','0','0'};
        uint32_t calc = 0u;
        calc = xring_csdsp_crc32_update(calc, file_buf, crc_hex_off);
        calc = xring_csdsp_crc32_update(calc, ZEROS, 8u);
        calc = xring_csdsp_crc32_update(calc, file_buf + crc_hex_off + 8u,
                                        file_len - (crc_hex_off + 8u));
        *out_crc_valid = (calc == crc);
        if ((val_flags & XRING_CSDSP_VAL_CHECK_CRC) && calc != crc) {
            set_err(err_buf, err_cap,
                    "WMDR integrity CRC-32 mismatch (stored=0x%08x computed=0x%08x)",
                    crc, calc);
            return -EBADMSG;
        }
    }

    if (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) {
        if (pct > XRING_CSDSP_VBST_MAX_PCT || mv > XRING_CSDSP_VBST_MAX_MV) {
            set_err(err_buf, err_cap,
                    "VBST safety cap exceeded in metadata: %u%% (%u mV) > 64%% (7040 mV)",
                    pct, mv);
            return -ERANGE;
        }
        rc = (tgt == XRING_CSDSP_TARGET_CS35L43)
                 ? xring_csdsp_cs35l43_vbst_pct_to_reg(pct, &exp_mv, &exp_reg)
                 : xring_csdsp_cs40l26_vbst_pct_to_reg(pct, &exp_mv, &exp_reg);
        if (rc != 0) {
            set_err(err_buf, err_cap, "VBST %u%% invalid for %s", pct, target_str);
            return rc;
        }
        if (mv != (uint32_t)exp_mv || reg != (uint32_t)exp_reg) {
            set_err(err_buf, err_cap,
                    "metadata VBST inconsistency: got %u mV / 0x%02x, expected %u mV / 0x%02x",
                    mv, reg, (unsigned)exp_mv, (unsigned)exp_reg);
            return -ERANGE;
        }
    }

    *out_target = tgt;
    *out_pct = pct;
    *out_mv = mv;
    *out_reg = reg;
    *out_crc = crc;
    return 0;
}

static void record_name_text(char dst[128], const uint8_t *data, size_t len)
{
    size_t n = 0u;
    if (dst[0] != '\0')
        return;
    while (n < len && n < 127u && data[n] != 0u) {
        dst[n] = (char)data[n];
        n++;
    }
    dst[n] = '\0';
}

static int scan_vbst_reg_write(uint32_t base_off, const uint8_t *data, size_t len,
                               uint32_t *write_cnt, uint32_t *min_code, uint32_t *max_code,
                               bool check_safety, char *err_buf, size_t err_cap)
{
    uint64_t end_off = (uint64_t)base_off + (uint64_t)len;
    bool hits_ctl1, hits_ctl2;
    size_t off;

    if (len == 0u)
        return 0;
    hits_ctl1 = ((uint64_t)base_off < (uint64_t)XRING_CIRRUS_REG_VBST_CTL_1 + 4ULL &&
                 end_off > (uint64_t)XRING_CIRRUS_REG_VBST_CTL_1);
    hits_ctl2 = ((uint64_t)base_off < (uint64_t)XRING_CIRRUS_REG_VBST_CTL_2 + 4ULL &&
                 end_off > (uint64_t)XRING_CIRRUS_REG_VBST_CTL_2);

    if (hits_ctl1 || hits_ctl2) {
        if ((base_off & 3u) != 0u || (len & 3u) != 0u) {
            if (check_safety) {
                set_err(err_buf, err_cap,
                        "unaligned ABSOLUTE register write [0x%x..0x%llx) overlaps VBST_CTL_%s",
                        base_off, (unsigned long long)end_off,
                        hits_ctl1 ? "1 (0x3800)" : "2 (0x3804)");
                return -ERANGE;
            }
            return 0;
        }
        for (off = 0u; off + 4u <= len; off += 4u) {
            uint64_t reg = (uint64_t)base_off + (uint64_t)off;
            if (reg == (uint64_t)XRING_CIRRUS_REG_VBST_CTL_1) {
                uint32_t val_be = rd_be32(data + off);
                uint32_t code = val_be & 0xFFu;
                if (check_safety && (val_be & ~0xFFu) != 0u) {
                    set_err(err_buf, err_cap,
                            "VBST_CTL_1 write 0x%08x has forbidden upper bits set",
                            val_be);
                    return -ERANGE;
                }
                if (*write_cnt == 0u || code < *min_code)
                    *min_code = code;
                if (code > *max_code)
                    *max_code = code;
                (*write_cnt)++;
            } else if (reg == (uint64_t)XRING_CIRRUS_REG_VBST_CTL_2 && check_safety) {
                /* CS35L43/CS40L26 VBST_CTL_2 (0x3804):
                 *   bits [1:0] BST_CTL_SEL, bit [2] BST_CTL_LIM_EN (0x04),
                 *   bit [8] BST_CTL_EXT_EN (0x100, CS35L43).
                 * Fail closed if limiter is disabled or EXT_EN/reserved bits are set.
                 */
                uint32_t val_be = rd_be32(data + off);
                if ((val_be & ~0x07u) != 0u || (val_be & 0x04u) == 0u) {
                    set_err(err_buf, err_cap,
                            "VBST_CTL_2 (0x3804) write 0x%08x disables BST_CTL_LIM_EN or sets EXT_EN/reserved bits",
                            val_be);
                    return -ERANGE;
                }
            }
        }
    }
    return 0;
}

XRING_CSDSP_API const char *xring_csdsp_core_name(uint8_t core)
{
    switch (core) {
    case XRING_WMFW_CORE_ADSP1: return "ADSP1";
    case XRING_WMFW_CORE_ADSP2: return "ADSP2";
    case XRING_WMFW_CORE_HALO:  return "HALO";
    default:                    return "UNKNOWN";
    }
}

XRING_CSDSP_API const char *xring_csdsp_target_name(xring_csdsp_target_t target)
{
    switch (target) {
    case XRING_CSDSP_TARGET_CS35L43: return "cs35l43";
    case XRING_CSDSP_TARGET_CS40L26: return "cs40l26";
    default:                         return "auto";
    }
}

XRING_CSDSP_API int xring_csdsp_parse_wmfw(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap)
{
    xring_csdsp_summary_t sum;
    uint32_t hdr_len, expected_hdr_len;
    uint16_t api_rev;
    uint8_t core, ver;
    size_t sizes_off, footer_off, pos;
    mem_span_t *spans = NULL;
    size_t span_cnt = 0u, span_cap = 0u;
    uint32_t min_vbst_reg = 0u;
    int rc = 0;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!buf) {
        set_err(err_buf, err_cap, "NULL WMFW buffer");
        return -EINVAL;
    }
    if (len > XRING_CSDSP_MAX_FILE_BYTES) {
        set_err(err_buf, err_cap, "WMFW file size %zu exceeds limit", len);
        return -EFBIG;
    }
    if (len < sizeof(xring_wmfw_header_t)) {
        set_err(err_buf, err_cap, "WMFW file truncated before header (%zu < 12)", len);
        return -EOVERFLOW;
    }
    if (buf[0] != XRING_WMFW_MAGIC_0 || buf[1] != XRING_WMFW_MAGIC_1 ||
        buf[2] != XRING_WMFW_MAGIC_2 || buf[3] != XRING_WMFW_MAGIC_3) {
        set_err(err_buf, err_cap, "invalid WMFW magic");
        return -EBADMSG;
    }

    memset(&sum, 0, sizeof(sum));
    sum.kind = XRING_CSDSP_CONTAINER_WMFW;
    sum.detected_target = XRING_CSDSP_TARGET_AUTO;
    sum.file_size = (uint32_t)len;

    hdr_len = rd_le32(buf + 4u);
    api_rev = rd_le16(buf + 8u);
    core = buf[10];
    ver = buf[11];

    if (core == XRING_WMFW_CORE_ADSP1) {
        if (ver != XRING_WMFW_VER_1 && ver != XRING_WMFW_VER_2) {
            set_err(err_buf, err_cap, "unsupported WMFW version %u for ADSP1 (expected 1 or 2)", ver);
            return -EINVAL;
        }
        expected_hdr_len = (uint32_t)(sizeof(xring_wmfw_header_t) +
                                      sizeof(xring_wmfw_adsp1_sizes_t) +
                                      sizeof(xring_wmfw_footer_t));
    } else if (core == XRING_WMFW_CORE_ADSP2) {
        if (ver != XRING_WMFW_VER_1 && ver != XRING_WMFW_VER_2) {
            set_err(err_buf, err_cap, "unsupported WMFW version %u for ADSP2 (expected 1 or 2)", ver);
            return -EINVAL;
        }
        expected_hdr_len = (uint32_t)(sizeof(xring_wmfw_header_t) +
                                      sizeof(xring_wmfw_adsp2_sizes_t) +
                                      sizeof(xring_wmfw_footer_t));
    } else if (core == XRING_WMFW_CORE_HALO) {
        if (ver != XRING_WMFW_VER_3) {
            set_err(err_buf, err_cap, "unsupported WMFW version %u for HALO (expected 3)", ver);
            return -EINVAL;
        }
        expected_hdr_len = (uint32_t)(sizeof(xring_wmfw_header_t) +
                                      sizeof(xring_wmfw_adsp2_sizes_t) +
                                      sizeof(xring_wmfw_footer_t));
    } else {
        set_err(err_buf, err_cap, "unsupported WMFW core ID %u", core);
        return -EINVAL;
    }

    if (len < (size_t)expected_hdr_len) {
        set_err(err_buf, err_cap, "WMFW file truncated in sizes/footer (%zu < %u)",
                len, expected_hdr_len);
        return -EOVERFLOW;
    }
    if (hdr_len != expected_hdr_len) {
        set_err(err_buf, err_cap, "WMFW header len mismatch: got %u expected %u",
                hdr_len, expected_hdr_len);
        return -EBADMSG;
    }

    sum.header_len = hdr_len;
    sum.format_ver = ver;
    sum.api_rev = api_rev;
    sum.core = core;

    sizes_off = sizeof(xring_wmfw_header_t);
    if (core == XRING_WMFW_CORE_ADSP1) {
        sum.size_dm = rd_le32(buf + sizes_off);
        sum.size_pm = rd_le32(buf + sizes_off + 4u);
        sum.size_zm = rd_le32(buf + sizes_off + 8u);
        footer_off = sizes_off + sizeof(xring_wmfw_adsp1_sizes_t);
    } else {
        sum.size_xm = rd_le32(buf + sizes_off);
        sum.size_ym = rd_le32(buf + sizes_off + 4u);
        sum.size_pm = rd_le32(buf + sizes_off + 8u);
        sum.size_zm = rd_le32(buf + sizes_off + 12u);
        footer_off = sizes_off + sizeof(xring_wmfw_adsp2_sizes_t);
    }

    sum.timestamp = rd_le64(buf + footer_off);
    sum.checksum = rd_le32(buf + footer_off + 8u);
    if (sum.checksum != 0u) {
        size_t csum_off = footer_off + 8u;
        uint32_t calc = xring_csdsp_crc32_update(0u, buf, csum_off);
        calc = xring_csdsp_crc32_update(calc, buf + csum_off + 4u, len - (csum_off + 4u));
        sum.checksum_present = true;
        sum.checksum_valid = (calc == sum.checksum);
        if ((val_flags & XRING_CSDSP_VAL_CHECK_CRC) && !sum.checksum_valid) {
            set_err(err_buf, err_cap,
                    "WMFW footer CRC-32 mismatch (stored=0x%08x computed=0x%08x)",
                    sum.checksum, calc);
            return -EBADMSG;
        }
    } else if (val_flags & XRING_CSDSP_VAL_REQUIRE_OPEN_META) {
        set_err(err_buf, err_cap, "WMFW missing required non-zero footer CRC-32");
        return -EBADMSG;
    }

    pos = (size_t)expected_hdr_len;
    while (pos < len) {
        uint32_t ot, rlen, roff;
        uint8_t rtype;
        const uint8_t *rdata;
        bool is_mem = false, is_text = false;

        if (sum.block_count >= XRING_CSDSP_MAX_BLOCKS) {
            set_err(err_buf, err_cap, "WMFW region count exceeds limit %u", XRING_CSDSP_MAX_BLOCKS);
            rc = -EFBIG;
            goto out;
        }
        if (len - pos < sizeof(xring_wmfw_region_hdr_t)) {
            set_err(err_buf, err_cap, "WMFW region[%u] header truncated at offset %zu",
                    sum.block_count, pos);
            rc = -EOVERFLOW;
            goto out;
        }
        ot = rd_le32(buf + pos);
        rlen = rd_le32(buf + pos + 4u);
        rtype = (uint8_t)((ot >> 24) & 0xFFu);
        roff = ot & 0x00FFFFFFu;

        if ((size_t)rlen > len - pos - sizeof(xring_wmfw_region_hdr_t)) {
            set_err(err_buf, err_cap, "WMFW region[%u] payload len %u overflows EOF at %zu",
                    sum.block_count, rlen, pos);
            rc = -EOVERFLOW;
            goto out;
        }
        rdata = buf + pos + sizeof(xring_wmfw_region_hdr_t);

        if (!is_known_wmfw_region(core, rtype, &is_mem, &is_text)) {
            if (!(val_flags & XRING_CSDSP_VAL_ALLOW_UNKNOWN_BLK)) {
                set_err(err_buf, err_cap, "WMFW region[%u] unknown/incompatible type 0x%02x",
                        sum.block_count, rtype);
                rc = -EBADMSG;
                goto out;
            }
        }

        if ((rlen & 3u) != 0u) {
            if (is_text || rtype == XRING_WMFW_METADATA) {
                sum.unaligned_text_blocks++;
                if (val_flags & XRING_CSDSP_VAL_STRICT_ALIGN) {
                    set_err(err_buf, err_cap, "WMFW region[%u] text len %u not 4-byte aligned",
                            sum.block_count, rlen);
                    rc = -EINVAL;
                    goto out;
                }
            } else {
                set_err(err_buf, err_cap, "WMFW region[%u] type 0x%02x len %u not 4-byte aligned",
                        sum.block_count, rtype, rlen);
                rc = -EINVAL;
                goto out;
            }
        }

        if (is_text) {
            if (!xring_csdsp_is_valid_ascii_text(rdata, rlen, true)) {
                set_err(err_buf, err_cap, "WMFW region[%u] contains non-ASCII text",
                        sum.block_count);
                rc = -EBADMSG;
                goto out;
            }
            sum.text_block_count++;
            if (rtype == XRING_WMFW_NAME_TEXT)
                record_name_text(sum.name, rdata, rlen);
        } else if (rtype == XRING_WMFW_ALGORITHM_DATA) {
            uint32_t alg_id = 0u, ncoeff = 0u;
            xring_csdsp_target_t dt;
            if (sum.alg_count >= XRING_CSDSP_MAX_ALGS) {
                set_err(err_buf, err_cap, "WMFW algorithm count exceeds limit %u",
                        XRING_CSDSP_MAX_ALGS);
                rc = -EFBIG;
                goto out;
            }
            rc = parse_wmfw_alg_region(ver, rdata, rlen, &alg_id, &ncoeff, err_buf, err_cap);
            if (rc != 0)
                goto out;
            sum.alg_count++;
            if (sum.coeff_count > UINT32_MAX - ncoeff) {
                rc = -EOVERFLOW;
                goto out;
            }
            sum.coeff_count += ncoeff;
            dt = detect_target_from_alg(alg_id);
            if (dt != XRING_CSDSP_TARGET_AUTO) {
                if (sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
                    sum.detected_target != dt) {
                    set_err(err_buf, err_cap, "WMFW mixes CS35L43 and CS40L26 algorithm IDs");
                    rc = -EINVAL;
                    goto out;
                }
                sum.detected_target = dt;
            }
        } else if (is_mem) {
            uint64_t boff = wmfw_region_byte_offset(core, rtype, roff);
            rc = span_check_and_push(&spans, &span_cnt, &span_cap,
                                     (uint16_t)rtype, 0u, 0u, boff, (uint64_t)rlen);
            if (rc != 0) {
                set_err(err_buf, err_cap,
                        "WMFW region[%u] type 0x%02x offset 0x%x overlaps prior region",
                        sum.block_count, rtype, roff);
                goto out;
            }
            if (rtype == XRING_WMFW_ABSOLUTE) {
                rc = scan_vbst_reg_write(roff, rdata, rlen,
                                         &sum.vbst_reg_writes, &min_vbst_reg,
                                         &sum.max_vbst_reg_code,
                                         (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) != 0u,
                                         err_buf, err_cap);
                if (rc != 0)
                    goto out;
            }
        }

        pos += sizeof(xring_wmfw_region_hdr_t) + (size_t)rlen;
        sum.block_count++;
    }

    if (target_hint != XRING_CSDSP_TARGET_AUTO &&
        sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
        target_hint != sum.detected_target) {
        set_err(err_buf, err_cap, "WMFW target mismatch: expected %s, detected %s",
                xring_csdsp_target_name(target_hint),
                xring_csdsp_target_name(sum.detected_target));
        rc = -EINVAL;
        goto out;
    }

    if ((val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) && sum.vbst_reg_writes > 0u) {
        xring_csdsp_target_t eff = (target_hint != XRING_CSDSP_TARGET_AUTO)
                                       ? target_hint
                                       : sum.detected_target;
        uint8_t max_reg = max_safe_vbst_reg_for_target(eff);
        if (sum.max_vbst_reg_code > (uint32_t)max_reg) {
            set_err(err_buf, err_cap,
                    "WMFW VBST_CTL_1 write 0x%02x exceeds 64%% safe ceiling 0x%02x",
                    sum.max_vbst_reg_code, (unsigned)max_reg);
            rc = -ERANGE;
            goto out;
        }
    }

    if (out_summary)
        *out_summary = sum;
    rc = 0;

out:
    free(spans);
    return rc;
}

XRING_CSDSP_API int xring_csdsp_parse_wmdr(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap)
{
    xring_csdsp_summary_t sum;
    uint32_t hdr_len, ver_rev, core_ver_id;
    uint8_t rev, core;
    size_t pos;
    mem_span_t *spans = NULL;
    size_t span_cnt = 0u, span_cap = 0u;
    bool have_payload_vbst = false;
    bool have_pay_emit_flag = false;
    bool pay_emit_vbst_reg = false;
    bool have_open_pay_meta = false;
    uint32_t open_pay_sr = 0u;
    uint32_t open_pay_alg_id = 0u;
    uint32_t open_pay_ver_raw = 0u;
    bool have_vbst_blk_meta = false;
    bool vbst_blk_conflict = false;
    uint32_t vbst_blk_sr = 0u;
    uint32_t vbst_blk_alg_id = 0u;
    uint32_t vbst_blk_ver_raw = 0u;
    uint8_t pay_vbst_pct = 0u, pay_vbst_reg = 0u;
    uint16_t pay_vbst_mv = 0u;
    uint32_t min_vbst_reg = 0u;
    int rc = 0;

    if (err_buf && err_cap > 0u)
        err_buf[0] = '\0';
    if (!buf) {
        set_err(err_buf, err_cap, "NULL WMDR buffer");
        return -EINVAL;
    }
    if (len > XRING_CSDSP_MAX_FILE_BYTES) {
        set_err(err_buf, err_cap, "WMDR file size %zu exceeds limit", len);
        return -EFBIG;
    }
    if (len <= sizeof(xring_wmdr_hdr_t)) {
        set_err(err_buf, err_cap,
                "WMDR file too short (%zu <= 16; Linux cs_dsp rejects empty header-only files)",
                len);
        return -EOVERFLOW;
    }
    if (buf[0] != XRING_WMDR_MAGIC_0 || buf[1] != XRING_WMDR_MAGIC_1 ||
        buf[2] != XRING_WMDR_MAGIC_2 || buf[3] != XRING_WMDR_MAGIC_3) {
        set_err(err_buf, err_cap, "invalid WMDR magic");
        return -EBADMSG;
    }

    hdr_len = rd_le32(buf + 4u);
    ver_rev = rd_le32(buf + 8u);
    core_ver_id = rd_le32(buf + 12u);
    rev = (uint8_t)((ver_rev >> 24) & 0xFFu);
    core = (uint8_t)((core_ver_id >> 24) & 0xFFu);

    if (hdr_len != sizeof(xring_wmdr_hdr_t)) {
        set_err(err_buf, err_cap, "WMDR header len %u invalid (expected 16)", hdr_len);
        return -EBADMSG;
    }
    if (rev != 1u && rev != 2u) {
        set_err(err_buf, err_cap, "unsupported WMDR format revision %u (expected 1 or 2)", rev);
        return -EINVAL;
    }
    if (core != XRING_WMFW_CORE_ADSP1 &&
        core != XRING_WMFW_CORE_ADSP2 &&
        core != XRING_WMFW_CORE_HALO) {
        set_err(err_buf, err_cap, "unsupported WMDR core ID %u", core);
        return -EINVAL;
    }

    memset(&sum, 0, sizeof(sum));
    sum.kind = XRING_CSDSP_CONTAINER_WMDR;
    sum.detected_target = XRING_CSDSP_TARGET_AUTO;
    sum.file_size = (uint32_t)len;
    sum.header_len = hdr_len;
    sum.format_ver = rev;
    sum.fw_ver = ver_rev & 0x00FFFFFFu;
    sum.core = core;
    sum.api_rev = core_ver_id & 0x00FFFFFFu;

    pos = (size_t)hdr_len;
    while (pos < len) {
        uint16_t off, btype;
        uint32_t alg_id, alg_ver_raw, sr, blen;
        size_t pad, data_off;
        const uint8_t *bdata;
        bool is_mem = false, is_text = false;
        xring_csdsp_target_t dt;

        if (sum.block_count >= XRING_CSDSP_MAX_BLOCKS) {
            set_err(err_buf, err_cap, "WMDR block count exceeds limit %u", XRING_CSDSP_MAX_BLOCKS);
            rc = -EFBIG;
            goto out;
        }
        if (len - pos < sizeof(xring_wmdr_item_hdr_t)) {
            set_err(err_buf, err_cap, "WMDR block[%u] header truncated at offset %zu",
                    sum.block_count, pos);
            rc = -EOVERFLOW;
            goto out;
        }
        off = rd_le16(buf + pos);
        btype = rd_le16(buf + pos + 2u);
        alg_id = rd_le32(buf + pos + 4u);
        alg_ver_raw = rd_le32(buf + pos + 8u); /* alg_ver << 8 */
        sr = rd_le32(buf + pos + 12u);
        blen = rd_le32(buf + pos + 16u);

        data_off = pos + sizeof(xring_wmdr_item_hdr_t);
        if ((size_t)blen > len - data_off) {
            set_err(err_buf, err_cap, "WMDR block[%u] payload len %u overflows EOF at %zu",
                    sum.block_count, blen, pos);
            rc = -EOVERFLOW;
            goto out;
        }
        pad = (4u - ((size_t)blen & 3u)) & 3u;
        if (pad > len - data_off - (size_t)blen) {
            set_err(err_buf, err_cap, "WMDR block[%u] alignment padding overflows EOF",
                    sum.block_count);
            rc = -EOVERFLOW;
            goto out;
        }
        bdata = buf + data_off;
        {
            size_t pi;
            for (pi = 0u; pi < pad; ++pi) {
                if (bdata[(size_t)blen + pi] != 0u) {
                    set_err(err_buf, err_cap, "WMDR block[%u] has non-zero alignment padding",
                            sum.block_count);
                    rc = -EBADMSG;
                    goto out;
                }
            }
        }

        if (!is_known_wmdr_type(core, btype, &is_mem, &is_text)) {
            if (!(val_flags & XRING_CSDSP_VAL_ALLOW_UNKNOWN_BLK)) {
                set_err(err_buf, err_cap, "WMDR block[%u] unknown/incompatible type 0x%04x for core %u",
                        sum.block_count, btype, (unsigned)core);
                rc = -EBADMSG;
                goto out;
            }
        }

        if ((blen & 3u) != 0u) {
            if (is_text || btype == XRING_WMDR_TYPE_METADATA) {
                sum.unaligned_text_blocks++;
                if (val_flags & XRING_CSDSP_VAL_STRICT_ALIGN) {
                    set_err(err_buf, err_cap,
                            "WMDR block[%u] type 0x%04x len %u not 4-byte aligned",
                            sum.block_count, btype, blen);
                    rc = -EINVAL;
                    goto out;
                }
            } else {
                set_err(err_buf, err_cap,
                        "WMDR block[%u] memory type 0x%04x len %u not 4-byte aligned",
                        sum.block_count, btype, blen);
                rc = -EINVAL;
                goto out;
            }
        }

        if (is_text) {
            if (!xring_csdsp_is_valid_ascii_text(bdata, blen, true)) {
                set_err(err_buf, err_cap, "WMDR block[%u] contains non-ASCII text",
                        sum.block_count);
                rc = -EBADMSG;
                goto out;
            }
            sum.text_block_count++;
            if (btype == XRING_WMDR_TYPE_NAME_TEXT) {
                record_name_text(sum.name, bdata, blen);
            } else if (btype == XRING_WMDR_TYPE_INFO_TEXT &&
                       blen >= 11u && memcmp(bdata, "XRING_CSDSP", 11u) == 0) {
                xring_csdsp_target_t mtgt = XRING_CSDSP_TARGET_AUTO;
                uint32_t mpct = 0u, mmv = 0u, mreg = 0u, mcrc = 0u;
                bool mcrc_ok = false;

                if (sum.has_open_meta) {
                    set_err(err_buf, err_cap, "duplicate XRING_CSDSP_V1 metadata block");
                    rc = -EBADMSG;
                    goto out;
                }
                rc = parse_open_meta_trailer(buf, len, data_off, blen, val_flags,
                                             &mtgt, &mpct, &mmv, &mreg, &mcrc, &mcrc_ok,
                                             err_buf, err_cap);
                if (rc != 0)
                    goto out;
                sum.has_open_meta = true;
                sum.open_vbst_pct = mpct;
                sum.open_vbst_mv = mmv;
                sum.open_vbst_reg = mreg;
                sum.checksum = mcrc;
                sum.checksum_present = true;
                sum.checksum_valid = mcrc_ok;
                if (sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
                    sum.detected_target != mtgt) {
                    set_err(err_buf, err_cap, "WMDR metadata target conflicts with blocks");
                    rc = -EINVAL;
                    goto out;
                }
                sum.detected_target = mtgt;
            }
        } else if (is_mem) {
            /* Linux cs_dsp_load_coeff() writes ABSOLUTE to reg=offset regardless of alg_id/sr,
             * and writes memory blocks regardless of sr; check overlaps across the real target.
             */
            uint32_t span_alg = (btype == XRING_WMDR_TYPE_ABSOLUTE) ? 0u : alg_id;
            rc = span_check_and_push(&spans, &span_cnt, &span_cap,
                                     btype, span_alg, 0u, (uint64_t)off, (uint64_t)blen);
            if (rc != 0) {
                set_err(err_buf, err_cap,
                        "WMDR block[%u] type 0x%04x alg 0x%x offset 0x%x overlaps prior block",
                        sum.block_count, btype, alg_id, off);
                goto out;
            }
            dt = detect_target_from_alg(alg_id);
            if (dt != XRING_CSDSP_TARGET_AUTO) {
                if (sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
                    sum.detected_target != dt) {
                    set_err(err_buf, err_cap, "WMDR mixes CS35L43 and CS40L26 algorithm IDs");
                    rc = -EINVAL;
                    goto out;
                }
                sum.detected_target = dt;
            }

            if (btype == XRING_WMDR_TYPE_ABSOLUTE) {
                uint32_t prev_vbst_writes = sum.vbst_reg_writes;
                rc = scan_vbst_reg_write((uint32_t)off, bdata, blen,
                                         &sum.vbst_reg_writes, &min_vbst_reg,
                                         &sum.max_vbst_reg_code,
                                         (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) != 0u,
                                         err_buf, err_cap);
                if (rc != 0)
                    goto out;
                if (sum.vbst_reg_writes > prev_vbst_writes) {
                    if (!have_vbst_blk_meta) {
                        have_vbst_blk_meta = true;
                        vbst_blk_alg_id = alg_id;
                        vbst_blk_ver_raw = alg_ver_raw;
                        vbst_blk_sr = sr;
                    } else if (vbst_blk_alg_id != alg_id ||
                               vbst_blk_ver_raw != alg_ver_raw ||
                               vbst_blk_sr != sr) {
                        vbst_blk_conflict = true;
                    }
                }
            } else if (btype == XRING_WMFW_ADSP2_XM && blen >= 4u) {
                if (memcmp(bdata, XRING_CS35L43_OPEN_MAGIC, 4u) == 0) {
                    uint32_t bcnt = 0u;
                    uint32_t pay_sr;
                    if (sum.has_open_tuning || sum.has_open_wavetable) {
                        set_err(err_buf, err_cap, "duplicate independent payload block");
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (alg_id != XRING_CS35L43_ALG_ID_PROTECT_LITE || off != 0u) {
                        set_err(err_buf, err_cap, "X35T payload in unexpected alg/offset");
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) {
                        rc = xring_csdsp_cs35l43_validate_open_payload(
                            bdata, blen, &pay_vbst_pct, &pay_vbst_mv, &pay_vbst_reg,
                            &bcnt, err_buf, err_cap);
                        if (rc != 0)
                            goto out;
                        have_payload_vbst = true;
                        have_pay_emit_flag = true;
                        pay_emit_vbst_reg = (rd_le16(bdata + 46u) & 1u) != 0u;
                    } else if (blen < sizeof(xring_cs35l43_open_hdr_t)) {
                        set_err(err_buf, err_cap, "X35T payload truncated (%u < 64)", blen);
                        rc = -EOVERFLOW;
                        goto out;
                    }
                    if ((alg_ver_raw & 0xFFu) != 0u) {
                        set_err(err_buf, err_cap,
                                "X35T WMDR block alg_ver field 0x%08x has non-zero low byte",
                                alg_ver_raw);
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (sum.fw_ver == 0u || ((alg_ver_raw >> 8) & 0x00FFFFFFu) != sum.fw_ver) {
                        set_err(err_buf, err_cap,
                                "X35T WMDR block alg_ver 0x%06x disagrees with file fw_ver 0x%06x",
                                (alg_ver_raw >> 8) & 0x00FFFFFFu, sum.fw_ver);
                        rc = -EBADMSG;
                        goto out;
                    }
                    pay_sr = rd_le32(bdata + 12u);
                    if (sr == 0u || sr != pay_sr) {
                        set_err(err_buf, err_cap,
                                "X35T WMDR block sr %u disagrees with X35T payload sample_rate_hz %u",
                                sr, pay_sr);
                        rc = -EBADMSG;
                        goto out;
                    }
                    have_open_pay_meta = true;
                    open_pay_sr = pay_sr;
                    open_pay_alg_id = alg_id;
                    open_pay_ver_raw = alg_ver_raw;
                    if (sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
                        sum.detected_target != XRING_CSDSP_TARGET_CS35L43) {
                        set_err(err_buf, err_cap, "X35T payload conflicts with detected target");
                        rc = -EINVAL;
                        goto out;
                    }
                    sum.detected_target = XRING_CSDSP_TARGET_CS35L43;
                    sum.has_open_tuning = true;
                    sum.open_band_or_wave_count = bcnt;
                } else if (memcmp(bdata, XRING_CS40L26_OPEN_MAGIC, 4u) == 0) {
                    uint32_t wcnt = 0u;
                    uint32_t pay_sr;
                    if (sum.has_open_tuning || sum.has_open_wavetable) {
                        set_err(err_buf, err_cap, "duplicate independent payload block");
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (alg_id != XRING_CS40L26_ALG_ID_VIBEGEN || off != 0u) {
                        set_err(err_buf, err_cap, "X40W payload in unexpected alg/offset");
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) {
                        rc = xring_csdsp_cs40l26_validate_open_payload(
                            bdata, blen, &pay_vbst_pct, &pay_vbst_mv, &pay_vbst_reg,
                            &wcnt, err_buf, err_cap);
                        if (rc != 0)
                            goto out;
                        have_payload_vbst = true;
                        have_pay_emit_flag = true;
                        pay_emit_vbst_reg = (rd_le16(bdata + 30u) & 1u) != 0u;
                    } else if (blen < sizeof(xring_cs40l26_open_hdr_t)) {
                        set_err(err_buf, err_cap, "X40W payload truncated (%u < 48)", blen);
                        rc = -EOVERFLOW;
                        goto out;
                    }
                    if ((alg_ver_raw & 0xFFu) != 0u) {
                        set_err(err_buf, err_cap,
                                "X40W WMDR block alg_ver field 0x%08x has non-zero low byte",
                                alg_ver_raw);
                        rc = -EBADMSG;
                        goto out;
                    }
                    if (sum.fw_ver == 0u || ((alg_ver_raw >> 8) & 0x00FFFFFFu) != sum.fw_ver) {
                        set_err(err_buf, err_cap,
                                "X40W WMDR block alg_ver 0x%06x disagrees with file fw_ver 0x%06x",
                                (alg_ver_raw >> 8) & 0x00FFFFFFu, sum.fw_ver);
                        rc = -EBADMSG;
                        goto out;
                    }
                    pay_sr = rd_le32(bdata + 8u);
                    if (sr == 0u || sr != pay_sr) {
                        set_err(err_buf, err_cap,
                                "X40W WMDR block sr %u disagrees with X40W payload sample_rate_hz %u",
                                sr, pay_sr);
                        rc = -EBADMSG;
                        goto out;
                    }
                    have_open_pay_meta = true;
                    open_pay_sr = pay_sr;
                    open_pay_alg_id = alg_id;
                    open_pay_ver_raw = alg_ver_raw;
                    if (sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
                        sum.detected_target != XRING_CSDSP_TARGET_CS40L26) {
                        set_err(err_buf, err_cap, "X40W payload conflicts with detected target");
                        rc = -EINVAL;
                        goto out;
                    }
                    sum.detected_target = XRING_CSDSP_TARGET_CS40L26;
                    sum.has_open_wavetable = true;
                    sum.open_band_or_wave_count = wcnt;
                }
            } else if ((val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) && blen >= 4u &&
                       (memcmp(bdata, XRING_CS35L43_OPEN_MAGIC, 4u) == 0 ||
                        memcmp(bdata, XRING_CS40L26_OPEN_MAGIC, 4u) == 0)) {
                set_err(err_buf, err_cap,
                        "independent X35T/X40W payload placed in non-XM block type 0x%04x", btype);
                rc = -EBADMSG;
                goto out;
            }
        }

        pos = data_off + (size_t)blen + pad;
        sum.block_count++;
    }

    if ((val_flags & XRING_CSDSP_VAL_REQUIRE_OPEN_META) && !sum.has_open_meta) {
        set_err(err_buf, err_cap, "required XRING_CSDSP_V1 metadata block missing");
        rc = -EBADMSG;
        goto out;
    }

    if ((sum.has_open_tuning || sum.has_open_wavetable) &&
        (val_flags & XRING_CSDSP_VAL_CHECK_CRC) && !sum.has_open_meta) {
        set_err(err_buf, err_cap,
                "independent X35T/X40W payload missing XRING_CSDSP_V1 integrity trailer");
        rc = -EBADMSG;
        goto out;
    }

    if (sum.has_open_meta && (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY)) {
        bool expected_ok =
            (sum.detected_target == XRING_CSDSP_TARGET_CS35L43 && sum.has_open_tuning) ||
            (sum.detected_target == XRING_CSDSP_TARGET_CS40L26 && sum.has_open_wavetable);
        if (!expected_ok) {
            set_err(err_buf, err_cap,
                    "XRING_CSDSP_V1 metadata missing matching independent X35T/X40W payload");
            rc = -EBADMSG;
            goto out;
        }
    }

    if (have_open_pay_meta && have_vbst_blk_meta) {
        if (vbst_blk_conflict ||
            vbst_blk_alg_id != open_pay_alg_id ||
            vbst_blk_ver_raw != open_pay_ver_raw ||
            vbst_blk_sr != open_pay_sr) {
            set_err(err_buf, err_cap,
                    "WMDR VBST_CTL_1 block header (alg=0x%x ver=0x%08x sr=%u) disagrees with open payload (alg=0x%x ver=0x%08x sr=%u)",
                    vbst_blk_alg_id, vbst_blk_ver_raw, vbst_blk_sr,
                    open_pay_alg_id, open_pay_ver_raw, open_pay_sr);
            rc = -EBADMSG;
            goto out;
        }
    }

    if (have_pay_emit_flag && (val_flags & XRING_CSDSP_VAL_CHECK_SAFETY)) {
        if (pay_emit_vbst_reg && sum.vbst_reg_writes == 0u) {
            set_err(err_buf, err_cap,
                    "payload emit_vbst_reg=1 requires ABSOLUTE VBST_CTL_1 (0x3800) block");
            rc = -ERANGE;
            goto out;
        }
        if (!pay_emit_vbst_reg && sum.vbst_reg_writes > 0u) {
            set_err(err_buf, err_cap,
                    "payload emit_vbst_reg=0 forbids unexpected ABSOLUTE VBST_CTL_1 (0x3800) block");
            rc = -ERANGE;
            goto out;
        }
    }

    if (target_hint != XRING_CSDSP_TARGET_AUTO &&
        sum.detected_target != XRING_CSDSP_TARGET_AUTO &&
        target_hint != sum.detected_target) {
        set_err(err_buf, err_cap, "WMDR target mismatch: expected %s, detected %s",
                xring_csdsp_target_name(target_hint),
                xring_csdsp_target_name(sum.detected_target));
        rc = -EINVAL;
        goto out;
    }

    if (sum.has_open_meta && have_payload_vbst) {
        if (sum.open_vbst_pct != (uint32_t)pay_vbst_pct ||
            sum.open_vbst_mv != (uint32_t)pay_vbst_mv ||
            sum.open_vbst_reg != (uint32_t)pay_vbst_reg) {
            set_err(err_buf, err_cap,
                    "WMDR metadata VBST (%u%%/%umV/0x%02x) disagrees with payload (%u%%/%umV/0x%02x)",
                    sum.open_vbst_pct, sum.open_vbst_mv, sum.open_vbst_reg,
                    (unsigned)pay_vbst_pct, (unsigned)pay_vbst_mv, (unsigned)pay_vbst_reg);
            rc = -ERANGE;
            goto out;
        }
    }

    if ((val_flags & XRING_CSDSP_VAL_CHECK_SAFETY) && sum.vbst_reg_writes > 0u) {
        xring_csdsp_target_t eff = (target_hint != XRING_CSDSP_TARGET_AUTO)
                                       ? target_hint
                                       : sum.detected_target;
        uint8_t max_reg = max_safe_vbst_reg_for_target(eff);
        if (sum.max_vbst_reg_code > (uint32_t)max_reg) {
            set_err(err_buf, err_cap,
                    "WMDR VBST_CTL_1 write 0x%02x exceeds 64%% safe ceiling 0x%02x (%s)",
                    sum.max_vbst_reg_code, (unsigned)max_reg, xring_csdsp_target_name(eff));
            rc = -ERANGE;
            goto out;
        }
        if (sum.has_open_meta &&
            (sum.max_vbst_reg_code != sum.open_vbst_reg ||
             min_vbst_reg != sum.open_vbst_reg)) {
            set_err(err_buf, err_cap,
                    "WMDR VBST_CTL_1 write [0x%02x..0x%02x] disagrees with metadata 0x%02x",
                    min_vbst_reg, sum.max_vbst_reg_code, sum.open_vbst_reg);
            rc = -ERANGE;
            goto out;
        }
    }

    if (out_summary)
        *out_summary = sum;
    rc = 0;

out:
    free(spans);
    return rc;
}

XRING_CSDSP_API int xring_csdsp_inspect_auto(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap)
{
    if (!buf || len < 4u) {
        set_err(err_buf, err_cap, "input too short for WMFW/WMDR magic (%zu bytes)", len);
        return (!buf) ? -EINVAL : -EOVERFLOW;
    }
    if (memcmp(buf, "WMFW", 4u) == 0)
        return xring_csdsp_parse_wmfw(buf, len, target_hint, val_flags,
                                      out_summary, err_buf, err_cap);
    if (memcmp(buf, "WMDR", 4u) == 0)
        return xring_csdsp_parse_wmdr(buf, len, target_hint, val_flags,
                                      out_summary, err_buf, err_cap);
    set_err(err_buf, err_cap, "unknown firmware container magic (expected WMFW or WMDR)");
    return -EBADMSG;
}

static size_t packed_str_wire_len(const char *s, size_t len_bytes, size_t *out_slen, int *out_rc)
{
    size_t slen = s ? strlen(s) : 0u;
    size_t max_s = (len_bytes == 1u) ? 255u : 65535u;
    bool ov = false;
    size_t total;

    if (slen > max_s) {
        *out_rc = -ENAMETOOLONG;
        return 0u;
    }
    if (slen > 0u && !xring_csdsp_is_valid_ascii_text((const uint8_t *)s, slen, false)) {
        *out_rc = -EINVAL;
        return 0u;
    }
    total = align4_size(slen + len_bytes, &ov);
    if (ov) {
        *out_rc = -EOVERFLOW;
        return 0u;
    }
    *out_slen = slen;
    *out_rc = 0;
    return total;
}

XRING_CSDSP_API int xring_csdsp_encode_wmfw_alg_data(
    uint8_t wmfw_ver, const xring_wmfw_alg_spec_t *spec,
    uint8_t **out_buf, size_t *out_len)
{
    uint8_t *buf;
    size_t total = 0u, pos = 0u, i;

    if (!spec || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;
    if (wmfw_ver < XRING_WMFW_VER_1 || wmfw_ver > XRING_WMFW_VER_3)
        return -EINVAL;
    if (spec->coeff_count > XRING_CSDSP_MAX_COEFFS)
        return -ERANGE;
    if (spec->coeff_count > 0u && !spec->coeffs)
        return -EINVAL;

    if (wmfw_ver == XRING_WMFW_VER_1) {
        size_t nlen = spec->name ? strlen(spec->name) : 0u;
        size_t dlen = spec->descr ? strlen(spec->descr) : 0u;
        if (nlen >= XRING_WMFW_MAX_ALG_NAME || dlen >= XRING_WMFW_MAX_ALG_DESCR_NAME)
            return -ENAMETOOLONG;
        if ((nlen > 0u && !xring_csdsp_is_valid_ascii_text((const uint8_t *)spec->name, nlen, false)) ||
            (dlen > 0u && !xring_csdsp_is_valid_ascii_text((const uint8_t *)spec->descr, dlen, false)))
            return -EINVAL;
        total = sizeof(xring_wmfw_adsp_alg_data_v1_t) +
                spec->coeff_count * sizeof(xring_wmfw_adsp_coeff_data_v1_t);
        buf = (uint8_t *)calloc(1u, total);
        if (!buf)
            return -ENOMEM;
        wr_le32(buf, spec->alg_id);
        if (nlen > 0u)
            memcpy(buf + 4u, spec->name, nlen);
        if (dlen > 0u)
            memcpy(buf + 260u, spec->descr, dlen);
        wr_le32(buf + 516u, (uint32_t)spec->coeff_count);
        pos = sizeof(xring_wmfw_adsp_alg_data_v1_t);

        for (i = 0u; i < spec->coeff_count; ++i) {
            const xring_wmfw_coeff_spec_t *c = &spec->coeffs[i];
            size_t cn = c->name ? strlen(c->name) : 0u;
            size_t cd = c->descr ? strlen(c->descr) : 0u;
            if (cn >= XRING_WMFW_MAX_COEFF_NAME || cd >= XRING_WMFW_MAX_COEFF_DESCR_NAME ||
                !validate_ctl_type_flags(c->ctl_type, c->flags) ||
                (cn > 0u && !xring_csdsp_is_valid_ascii_text((const uint8_t *)c->name, cn, false)) ||
                (cd > 0u && !xring_csdsp_is_valid_ascii_text((const uint8_t *)c->descr, cd, false))) {
                free(buf);
                return -EINVAL;
            }
            wr_le16(buf + pos, c->offset);
            wr_le16(buf + pos + 2u, c->mem_type);
            wr_le32(buf + pos + 4u,
                    (uint32_t)(sizeof(xring_wmfw_adsp_coeff_data_v1_t) -
                               sizeof(xring_wmfw_adsp_coeff_hdr_t)));
            if (cn > 0u)
                memcpy(buf + pos + 8u, c->name, cn);
            if (cd > 0u)
                memcpy(buf + pos + 264u, c->descr, cd);
            wr_le16(buf + pos + 520u, c->ctl_type);
            wr_le16(buf + pos + 522u, c->flags);
            wr_le32(buf + pos + 524u, c->len);
            pos += sizeof(xring_wmfw_adsp_coeff_data_v1_t);
        }
    } else {
        size_t an_s = 0u, ad_s = 0u;
        size_t an_w, ad_w;
        int rc = 0;

        an_w = packed_str_wire_len(spec->name, 1u, &an_s, &rc);
        if (rc != 0) return rc;
        ad_w = packed_str_wire_len(spec->descr, 2u, &ad_s, &rc);
        if (rc != 0) return rc;
        total = 4u + an_w + ad_w + 4u;

        for (i = 0u; i < spec->coeff_count; ++i) {
            const xring_wmfw_coeff_spec_t *c = &spec->coeffs[i];
            size_t cn_s = 0u, cf_s = 0u, cd_s = 0u;
            size_t cn_w, cf_w, cd_w, csz;
            if (!validate_ctl_type_flags(c->ctl_type, c->flags))
                return -EINVAL;
            cn_w = packed_str_wire_len(c->name, 1u, &cn_s, &rc);
            if (rc != 0) return rc;
            cf_w = packed_str_wire_len(c->fullname ? c->fullname : c->name, 1u, &cf_s, &rc);
            if (rc != 0) return rc;
            cd_w = packed_str_wire_len(c->descr, 2u, &cd_s, &rc);
            if (rc != 0) return rc;
            csz = 8u + cn_w + cf_w + cd_w + 8u;
            if (total > XRING_CSDSP_MAX_FILE_BYTES - csz)
                return -EFBIG;
            total += csz;
        }

        buf = (uint8_t *)calloc(1u, total);
        if (!buf)
            return -ENOMEM;

        wr_le32(buf + pos, spec->alg_id);
        pos += 4u;
        buf[pos] = (uint8_t)an_s;
        if (an_s > 0u) memcpy(buf + pos + 1u, spec->name, an_s);
        pos += an_w;
        wr_le16(buf + pos, (uint16_t)ad_s);
        if (ad_s > 0u) memcpy(buf + pos + 2u, spec->descr, ad_s);
        pos += ad_w;
        wr_le32(buf + pos, (uint32_t)spec->coeff_count);
        pos += 4u;

        for (i = 0u; i < spec->coeff_count; ++i) {
            const xring_wmfw_coeff_spec_t *c = &spec->coeffs[i];
            const char *fn = c->fullname ? c->fullname : c->name;
            size_t cn_s = 0u, cf_s = 0u, cd_s = 0u;
            size_t cn_w = packed_str_wire_len(c->name, 1u, &cn_s, &rc);
            size_t cf_w = packed_str_wire_len(fn, 1u, &cf_s, &rc);
            size_t cd_w = packed_str_wire_len(c->descr, 2u, &cd_s, &rc);
            uint32_t body_len = (uint32_t)(cn_w + cf_w + cd_w + 8u);

            wr_le16(buf + pos, c->offset);
            wr_le16(buf + pos + 2u, c->mem_type);
            wr_le32(buf + pos + 4u, body_len);
            pos += 8u;

            buf[pos] = (uint8_t)cn_s;
            if (cn_s > 0u) memcpy(buf + pos + 1u, c->name, cn_s);
            pos += cn_w;
            buf[pos] = (uint8_t)cf_s;
            if (cf_s > 0u) memcpy(buf + pos + 1u, fn, cf_s);
            pos += cf_w;
            wr_le16(buf + pos, (uint16_t)cd_s);
            if (cd_s > 0u) memcpy(buf + pos + 2u, c->descr, cd_s);
            pos += cd_w;
            wr_le16(buf + pos, c->ctl_type);
            wr_le16(buf + pos + 2u, c->flags);
            wr_le32(buf + pos + 4u, c->len);
            pos += 8u;
        }
    }

    *out_buf = buf;
    *out_len = total;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_build_wmfw(
    const xring_wmfw_build_spec_t *spec,
    uint8_t **out_buf, size_t *out_len)
{
    size_t hdr_len, footer_off, total, pos, i;
    uint8_t *buf;
    int rc;

    if (!spec || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;
    if (spec->region_count > XRING_CSDSP_MAX_BLOCKS)
        return -EFBIG;
    if (spec->region_count > 0u && !spec->regions)
        return -EINVAL;

    if (spec->core == XRING_WMFW_CORE_ADSP1) {
        if (spec->ver != XRING_WMFW_VER_1 && spec->ver != XRING_WMFW_VER_2)
            return -EINVAL;
        footer_off = sizeof(xring_wmfw_header_t) + sizeof(xring_wmfw_adsp1_sizes_t);
    } else if (spec->core == XRING_WMFW_CORE_ADSP2) {
        if (spec->ver != XRING_WMFW_VER_1 && spec->ver != XRING_WMFW_VER_2)
            return -EINVAL;
        footer_off = sizeof(xring_wmfw_header_t) + sizeof(xring_wmfw_adsp2_sizes_t);
    } else if (spec->core == XRING_WMFW_CORE_HALO) {
        if (spec->ver != XRING_WMFW_VER_3)
            return -EINVAL;
        footer_off = sizeof(xring_wmfw_header_t) + sizeof(xring_wmfw_adsp2_sizes_t);
    } else {
        return -EINVAL;
    }

    hdr_len = footer_off + sizeof(xring_wmfw_footer_t);
    total = hdr_len;
    for (i = 0u; i < spec->region_count; ++i) {
        const xring_wmfw_region_spec_t *r = &spec->regions[i];
        bool ov = false;
        size_t rlen = r->len;
        if (r->offset > 0x00FFFFFFu)
            return -ERANGE;
        if (rlen > 0u && !r->data)
            return -EINVAL;
        if (r->type == XRING_WMFW_INFO_TEXT || r->type == XRING_WMFW_NAME_TEXT)
            rlen = align4_size(rlen, &ov);
        else if ((rlen & 3u) != 0u)
            return -EINVAL;
        if (ov || rlen > XRING_CSDSP_MAX_FILE_BYTES - sizeof(xring_wmfw_region_hdr_t) ||
            total > XRING_CSDSP_MAX_FILE_BYTES - sizeof(xring_wmfw_region_hdr_t) - rlen)
            return -EFBIG;
        total += sizeof(xring_wmfw_region_hdr_t) + rlen;
    }

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        return -ENOMEM;

    buf[0] = XRING_WMFW_MAGIC_0;
    buf[1] = XRING_WMFW_MAGIC_1;
    buf[2] = XRING_WMFW_MAGIC_2;
    buf[3] = XRING_WMFW_MAGIC_3;
    wr_le32(buf + 4u, (uint32_t)hdr_len);
    wr_le16(buf + 8u, spec->api_rev);
    buf[10] = spec->core;
    buf[11] = spec->ver;

    if (spec->core == XRING_WMFW_CORE_ADSP1) {
        wr_le32(buf + 12u, spec->dm);
        wr_le32(buf + 16u, spec->pm);
        wr_le32(buf + 20u, spec->zm);
    } else {
        wr_le32(buf + 12u, spec->xm);
        wr_le32(buf + 16u, spec->ym);
        wr_le32(buf + 20u, spec->pm);
        wr_le32(buf + 24u, spec->zm);
    }
    wr_le64(buf + footer_off, spec->timestamp);
    wr_le32(buf + footer_off + 8u, 0u);

    pos = hdr_len;
    for (i = 0u; i < spec->region_count; ++i) {
        const xring_wmfw_region_spec_t *r = &spec->regions[i];
        bool ov = false;
        size_t rlen = (r->type == XRING_WMFW_INFO_TEXT || r->type == XRING_WMFW_NAME_TEXT)
                          ? align4_size(r->len, &ov)
                          : r->len;
        uint32_t ot = (r->offset & 0x00FFFFFFu) | ((uint32_t)r->type << 24);
        wr_le32(buf + pos, ot);
        wr_le32(buf + pos + 4u, (uint32_t)rlen);
        if (r->len > 0u)
            memcpy(buf + pos + 8u, r->data, r->len);
        pos += 8u + rlen;
    }

    if (spec->write_crc32) {
        size_t csum_off = footer_off + 8u;
        uint32_t crc = xring_csdsp_crc32_update(0u, buf, csum_off);
        crc = xring_csdsp_crc32_update(crc, buf + csum_off + 4u, total - (csum_off + 4u));
        wr_le32(buf + csum_off, crc);
    }

    /* Fail-closed self-validation of generated container. */
    rc = xring_csdsp_parse_wmfw(buf, total, XRING_CSDSP_TARGET_AUTO,
                                XRING_CSDSP_VAL_DEFAULT_VALIDATE, NULL, NULL, 0u);
    if (rc != 0) {
        free(buf);
        return rc;
    }

    *out_buf = buf;
    *out_len = total;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_build_wmdr(
    const xring_wmdr_build_spec_t *spec,
    uint8_t **out_buf, size_t *out_len)
{
    size_t total = sizeof(xring_wmdr_hdr_t);
    size_t pos, i;
    uint8_t *buf;

    if (!spec || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;
    if ((spec->rev != 1u && spec->rev != 2u) ||
        (spec->core != XRING_WMFW_CORE_ADSP1 &&
         spec->core != XRING_WMFW_CORE_ADSP2 &&
         spec->core != XRING_WMFW_CORE_HALO))
        return -EINVAL;
    if (spec->fw_ver > 0x00FFFFFFu || spec->api_rev > 0x00FFFFFFu)
        return -ERANGE;
    if (spec->block_count == 0u)
        return -EINVAL;
    if (spec->block_count > XRING_CSDSP_MAX_BLOCKS)
        return -EFBIG;
    if (!spec->blocks)
        return -EINVAL;

    for (i = 0u; i < spec->block_count; ++i) {
        const xring_wmdr_block_spec_t *b = &spec->blocks[i];
        bool ov = false;
        size_t blen = b->len;
        if (b->alg_ver > 0x00FFFFFFu)
            return -ERANGE;
        if (blen > 0u && !b->data)
            return -EINVAL;
        if (b->type == XRING_WMDR_TYPE_NAME_TEXT || b->type == XRING_WMDR_TYPE_INFO_TEXT)
            blen = align4_size(blen, &ov);
        else if ((blen & 3u) != 0u)
            return -EINVAL;
        if (ov || blen > XRING_CSDSP_MAX_FILE_BYTES - sizeof(xring_wmdr_item_hdr_t) ||
            total > XRING_CSDSP_MAX_FILE_BYTES - sizeof(xring_wmdr_item_hdr_t) - blen)
            return -EFBIG;
        total += sizeof(xring_wmdr_item_hdr_t) + blen;
    }

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        return -ENOMEM;

    buf[0] = XRING_WMDR_MAGIC_0;
    buf[1] = XRING_WMDR_MAGIC_1;
    buf[2] = XRING_WMDR_MAGIC_2;
    buf[3] = XRING_WMDR_MAGIC_3;
    wr_le32(buf + 4u, (uint32_t)sizeof(xring_wmdr_hdr_t));
    wr_le32(buf + 8u, (spec->fw_ver & 0x00FFFFFFu) | ((uint32_t)spec->rev << 24));
    wr_le32(buf + 12u, (spec->api_rev & 0x00FFFFFFu) | ((uint32_t)spec->core << 24));

    pos = sizeof(xring_wmdr_hdr_t);
    for (i = 0u; i < spec->block_count; ++i) {
        const xring_wmdr_block_spec_t *b = &spec->blocks[i];
        bool ov = false;
        size_t blen = (b->type == XRING_WMDR_TYPE_NAME_TEXT ||
                       b->type == XRING_WMDR_TYPE_INFO_TEXT)
                          ? align4_size(b->len, &ov)
                          : b->len;
        wr_le16(buf + pos, b->offset);
        wr_le16(buf + pos + 2u, b->type);
        wr_le32(buf + pos + 4u, b->alg_id);
        wr_le32(buf + pos + 8u, (b->alg_ver & 0x00FFFFFFu) << 8);
        wr_le32(buf + pos + 12u, b->sr);
        wr_le32(buf + pos + 16u, (uint32_t)blen);
        if (b->len > 0u)
            memcpy(buf + pos + 20u, b->data, b->len);
        pos += sizeof(xring_wmdr_item_hdr_t) + blen;
    }

    /* Fail-closed self-validation (allow crc32=0x00000000 placeholder before caller seals CRC). */
    {
        uint32_t vflags = XRING_CSDSP_VAL_DEFAULT_VALIDATE;
        int vrc;
        for (i = 0u; i < spec->block_count; ++i) {
            const xring_wmdr_block_spec_t *b = &spec->blocks[i];
            if (b->type == XRING_WMDR_TYPE_INFO_TEXT && b->data && b->len >= 27u &&
                memcmp(b->data, "XRING_CSDSP_V1;", 15u) == 0 &&
                memcmp(b->data + b->len - 16u, "crc32=0x00000000", 16u) == 0) {
                vflags &= ~XRING_CSDSP_VAL_CHECK_CRC;
                break;
            }
        }
        vrc = xring_csdsp_parse_wmdr(buf, total, XRING_CSDSP_TARGET_AUTO, vflags, NULL, NULL, 0u);
        if (vrc != 0) {
            free(buf);
            return vrc;
        }
    }

    *out_buf = buf;
    *out_len = total;
    return 0;
}
