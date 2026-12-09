/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_format.h - Independent WMFW (v1/v2/v3) and WMDR (v1/v2) wire
 * format structures, compile-time ABI assertions, and parser/builder API.
 *
 * Interoperability constants aligned with mainline Linux cs_dsp (wmfw.h /
 * cs_dsp.c). Note: Linux wmfw.h does not define a separate wmfw_v3_adsp_sizes;
 * HALO v3 (core=4, ver=3) reuses the 16-byte adsp2 sizes layout.
 */
#ifndef XRING_CSDSP_FORMAT_H
#define XRING_CSDSP_FORMAT_H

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

#if defined(__GNUC__) || defined(__clang__)
#define XRING_CSDSP_PACKED __attribute__((packed))
#else
#define XRING_CSDSP_PACKED
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XRING_WMFW_MAGIC_0 'W'
#define XRING_WMFW_MAGIC_1 'M'
#define XRING_WMFW_MAGIC_2 'F'
#define XRING_WMFW_MAGIC_3 'W'

#define XRING_WMDR_MAGIC_0 'W'
#define XRING_WMDR_MAGIC_1 'M'
#define XRING_WMDR_MAGIC_2 'D'
#define XRING_WMDR_MAGIC_3 'R'

#define XRING_WMFW_CORE_ADSP1 1u
#define XRING_WMFW_CORE_ADSP2 2u
#define XRING_WMFW_CORE_HALO  4u

#define XRING_WMFW_VER_1 1u
#define XRING_WMFW_VER_2 2u
#define XRING_WMFW_VER_3 3u

#define XRING_WMFW_API_REV_HALO  0x0300u
#define XRING_WMDR_API_REV_HALO  0x030000u
#define XRING_WMDR_API_REV_ADSP2 0x000500u

#define XRING_WMFW_MAX_ALG_NAME         256u
#define XRING_WMFW_MAX_ALG_DESCR_NAME   256u
#define XRING_WMFW_MAX_COEFF_NAME       256u
#define XRING_WMFW_MAX_COEFF_DESCR_NAME 256u

#define XRING_WMFW_CTL_FLAG_READABLE  0x0001u
#define XRING_WMFW_CTL_FLAG_WRITEABLE 0x0002u
#define XRING_WMFW_CTL_FLAG_VOLATILE  0x0004u
#define XRING_WMFW_CTL_FLAG_SYS       0x8000u

#define XRING_WMFW_CTL_TYPE_BYTES       0x0004u
#define XRING_WMFW_CTL_TYPE_ACKED       0x1000u
#define XRING_WMFW_CTL_TYPE_HOSTEVENT   0x1001u
#define XRING_WMFW_CTL_TYPE_HOST_BUFFER 0x1002u
#define XRING_WMFW_CTL_TYPE_FWEVENT     0x1004u

/* Standard region types (WMFW 8-bit type byte). */
#define XRING_WMFW_ADSP1_PM        0x02u
#define XRING_WMFW_ADSP1_DM        0x03u
#define XRING_WMFW_ADSP1_ZM        0x04u
#define XRING_WMFW_ADSP2_PM        0x02u
#define XRING_WMFW_ADSP2_ZM        0x04u
#define XRING_WMFW_ADSP2_XM        0x05u
#define XRING_WMFW_ADSP2_YM        0x06u
#define XRING_WMFW_HALO_PM_PACKED  0x10u
#define XRING_WMFW_HALO_XM_PACKED  0x11u
#define XRING_WMFW_HALO_YM_PACKED  0x12u
#define XRING_WMFW_ABSOLUTE        0xF0u
#define XRING_WMFW_ALGORITHM_DATA  0xF2u
#define XRING_WMFW_METADATA        0xFCu
#define XRING_WMFW_NAME_TEXT       0xFEu
#define XRING_WMFW_INFO_TEXT       0xFFu

/* WMDR shifted block type tags (wmfw_coeff_item.type). */
#define XRING_WMDR_TYPE_ABSOLUTE   0xF000u
#define XRING_WMDR_TYPE_METADATA   0xFC00u
#define XRING_WMDR_TYPE_NAME_TEXT  0xFE00u
#define XRING_WMDR_TYPE_INFO_TEXT  0xFF00u

/* Common VBST control register offset across CS35L43 and CS40L26A. */
#define XRING_CIRRUS_REG_VBST_CTL_1 0x3800u
#define XRING_CIRRUS_REG_VBST_CTL_2 0x3804u

/* Maximum supported container size (16 MiB) and block count to bound memory. */
#define XRING_CSDSP_MAX_FILE_BYTES  (16u * 1024u * 1024u)
#define XRING_CSDSP_MAX_BLOCKS      4096u
#define XRING_CSDSP_MAX_ALGS        256u
#define XRING_CSDSP_MAX_COEFFS      2048u

/* Validation option flags. */
#define XRING_CSDSP_VAL_STRICT_ALIGN      (1u << 0)
#define XRING_CSDSP_VAL_CHECK_SAFETY      (1u << 1)
#define XRING_CSDSP_VAL_CHECK_CRC         (1u << 2)
#define XRING_CSDSP_VAL_REQUIRE_OPEN_META (1u << 3)
#define XRING_CSDSP_VAL_ALLOW_UNKNOWN_BLK (1u << 4)

#define XRING_CSDSP_VAL_DEFAULT_VALIDATE \
    (XRING_CSDSP_VAL_STRICT_ALIGN | XRING_CSDSP_VAL_CHECK_SAFETY | XRING_CSDSP_VAL_CHECK_CRC)
#define XRING_CSDSP_VAL_DEFAULT_INSPECT \
    (XRING_CSDSP_VAL_CHECK_SAFETY | XRING_CSDSP_VAL_CHECK_CRC)

typedef enum {
    XRING_CSDSP_CONTAINER_UNKNOWN = 0,
    XRING_CSDSP_CONTAINER_WMFW    = 1,
    XRING_CSDSP_CONTAINER_WMDR    = 2
} xring_csdsp_container_kind_t;

typedef enum {
    XRING_CSDSP_TARGET_AUTO    = 0,
    XRING_CSDSP_TARGET_CS35L43 = 1,
    XRING_CSDSP_TARGET_CS40L26 = 2
} xring_csdsp_target_t;

/* ---- On-disk wire format structures (verified against Linux wmfw.h) ---- */

typedef struct XRING_CSDSP_PACKED {
    char     magic[4];
    uint32_t len;
    uint16_t rev;
    uint8_t  core;
    uint8_t  ver;
} xring_wmfw_header_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t dm;
    uint32_t pm;
    uint32_t zm;
} xring_wmfw_adsp1_sizes_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t xm;
    uint32_t ym;
    uint32_t pm;
    uint32_t zm;
} xring_wmfw_adsp2_sizes_t;

typedef struct XRING_CSDSP_PACKED {
    uint64_t timestamp;
    uint32_t checksum;
} xring_wmfw_footer_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t offset_and_type;
    uint32_t len;
} xring_wmfw_region_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t core_id;
    uint32_t core_rev;
    uint32_t id;
    uint32_t ver;
} xring_wmfw_id_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t core_id;
    uint32_t block_rev;
    uint32_t vendor_id;
    uint32_t id;
    uint32_t ver;
} xring_wmfw_v3_id_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_id_hdr_t fw;
    uint32_t zm;
    uint32_t dm;
    uint32_t n_algs;
} xring_wmfw_adsp1_id_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_id_hdr_t fw;
    uint32_t zm;
    uint32_t xm;
    uint32_t ym;
    uint32_t n_algs;
} xring_wmfw_adsp2_id_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_v3_id_hdr_t fw;
    uint32_t xm_base;
    uint32_t xm_size;
    uint32_t ym_base;
    uint32_t ym_size;
    uint32_t n_algs;
} xring_wmfw_halo_id_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t id;
    uint32_t ver;
} xring_wmfw_alg_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_alg_hdr_t alg;
    uint32_t zm;
    uint32_t dm;
} xring_wmfw_adsp1_alg_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_alg_hdr_t alg;
    uint32_t zm;
    uint32_t xm;
    uint32_t ym;
} xring_wmfw_adsp2_alg_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_alg_hdr_t alg;
    uint32_t xm_base;
    uint32_t xm_size;
    uint32_t ym_base;
    uint32_t ym_size;
} xring_wmfw_halo_alg_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint32_t id;
    uint8_t  name[XRING_WMFW_MAX_ALG_NAME];
    uint8_t  descr[XRING_WMFW_MAX_ALG_DESCR_NAME];
    uint32_t ncoeff;
} xring_wmfw_adsp_alg_data_v1_t;

typedef struct XRING_CSDSP_PACKED {
    uint16_t offset;
    uint16_t type;
    uint32_t size;
} xring_wmfw_adsp_coeff_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    xring_wmfw_adsp_coeff_hdr_t hdr;
    uint8_t  name[XRING_WMFW_MAX_COEFF_NAME];
    uint8_t  descr[XRING_WMFW_MAX_COEFF_DESCR_NAME];
    uint16_t ctl_type;
    uint16_t flags;
    uint32_t len;
} xring_wmfw_adsp_coeff_data_v1_t;

typedef struct XRING_CSDSP_PACKED {
    uint8_t  magic[4];
    uint32_t len;
    uint32_t ver_rev;
    uint32_t core_ver_id;
} xring_wmdr_hdr_t;

typedef struct XRING_CSDSP_PACKED {
    uint16_t offset;
    uint16_t type;
    uint32_t id;
    uint32_t ver;
    uint32_t sr;
    uint32_t len;
} xring_wmdr_item_hdr_t;

/* Compile-time ABI size and member offset locks. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(xring_wmfw_header_t) == 12u, "wmfw_header size mismatch");
_Static_assert(offsetof(xring_wmfw_header_t, magic) == 0u, "wmfw_header.magic offset");
_Static_assert(offsetof(xring_wmfw_header_t, len) == 4u, "wmfw_header.len offset");
_Static_assert(offsetof(xring_wmfw_header_t, rev) == 8u, "wmfw_header.rev offset");
_Static_assert(offsetof(xring_wmfw_header_t, core) == 10u, "wmfw_header.core offset");
_Static_assert(offsetof(xring_wmfw_header_t, ver) == 11u, "wmfw_header.ver offset");

_Static_assert(sizeof(xring_wmfw_adsp1_sizes_t) == 12u, "wmfw_adsp1_sizes size mismatch");
_Static_assert(offsetof(xring_wmfw_adsp1_sizes_t, dm) == 0u, "adsp1_sizes.dm offset");
_Static_assert(offsetof(xring_wmfw_adsp1_sizes_t, pm) == 4u, "adsp1_sizes.pm offset");
_Static_assert(offsetof(xring_wmfw_adsp1_sizes_t, zm) == 8u, "adsp1_sizes.zm offset");

_Static_assert(sizeof(xring_wmfw_adsp2_sizes_t) == 16u, "wmfw_adsp2_sizes size mismatch");
_Static_assert(offsetof(xring_wmfw_adsp2_sizes_t, xm) == 0u, "adsp2_sizes.xm offset");
_Static_assert(offsetof(xring_wmfw_adsp2_sizes_t, ym) == 4u, "adsp2_sizes.ym offset");
_Static_assert(offsetof(xring_wmfw_adsp2_sizes_t, pm) == 8u, "adsp2_sizes.pm offset");
_Static_assert(offsetof(xring_wmfw_adsp2_sizes_t, zm) == 12u, "adsp2_sizes.zm offset");

_Static_assert(sizeof(xring_wmfw_footer_t) == 12u, "wmfw_footer size mismatch");
_Static_assert(offsetof(xring_wmfw_footer_t, timestamp) == 0u, "wmfw_footer.timestamp offset");
_Static_assert(offsetof(xring_wmfw_footer_t, checksum) == 8u, "wmfw_footer.checksum offset");

_Static_assert(sizeof(xring_wmfw_region_hdr_t) == 8u, "wmfw_region size mismatch");
_Static_assert(offsetof(xring_wmfw_region_hdr_t, offset_and_type) == 0u, "region.offset_and_type");
_Static_assert(offsetof(xring_wmfw_region_hdr_t, len) == 4u, "region.len offset");

_Static_assert(sizeof(xring_wmfw_id_hdr_t) == 16u, "wmfw_id_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_v3_id_hdr_t) == 20u, "wmfw_v3_id_hdr size mismatch");
_Static_assert(offsetof(xring_wmfw_v3_id_hdr_t, vendor_id) == 8u, "v3_id_hdr.vendor_id");
_Static_assert(sizeof(xring_wmfw_adsp1_id_hdr_t) == 28u, "wmfw_adsp1_id_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_adsp2_id_hdr_t) == 32u, "wmfw_adsp2_id_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_halo_id_hdr_t) == 40u, "wmfw_halo_id_hdr size mismatch");
_Static_assert(offsetof(xring_wmfw_halo_id_hdr_t, n_algs) == 36u, "halo_id_hdr.n_algs");

_Static_assert(sizeof(xring_wmfw_alg_hdr_t) == 8u, "wmfw_alg_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_adsp1_alg_hdr_t) == 16u, "wmfw_adsp1_alg_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_adsp2_alg_hdr_t) == 20u, "wmfw_adsp2_alg_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_halo_alg_hdr_t) == 24u, "wmfw_halo_alg_hdr size mismatch");

_Static_assert(sizeof(xring_wmfw_adsp_alg_data_v1_t) == 520u, "alg_data_v1 size mismatch");
_Static_assert(offsetof(xring_wmfw_adsp_alg_data_v1_t, ncoeff) == 516u, "alg_data_v1.ncoeff");
_Static_assert(sizeof(xring_wmfw_adsp_coeff_hdr_t) == 8u, "coeff_hdr size mismatch");
_Static_assert(sizeof(xring_wmfw_adsp_coeff_data_v1_t) == 528u, "coeff_data_v1 size mismatch");
_Static_assert(offsetof(xring_wmfw_adsp_coeff_data_v1_t, ctl_type) == 520u, "coeff_v1.ctl_type");
_Static_assert(offsetof(xring_wmfw_adsp_coeff_data_v1_t, flags) == 522u, "coeff_v1.flags");
_Static_assert(offsetof(xring_wmfw_adsp_coeff_data_v1_t, len) == 524u, "coeff_v1.len");

_Static_assert(sizeof(xring_wmdr_hdr_t) == 16u, "wmdr_hdr size mismatch");
_Static_assert(offsetof(xring_wmdr_hdr_t, magic) == 0u, "wmdr_hdr.magic offset");
_Static_assert(offsetof(xring_wmdr_hdr_t, len) == 4u, "wmdr_hdr.len offset");
_Static_assert(offsetof(xring_wmdr_hdr_t, ver_rev) == 8u, "wmdr_hdr.ver_rev offset");
_Static_assert(offsetof(xring_wmdr_hdr_t, core_ver_id) == 12u, "wmdr_hdr.core_ver_id offset");

_Static_assert(sizeof(xring_wmdr_item_hdr_t) == 20u, "wmdr_item_hdr size mismatch");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, offset) == 0u, "wmdr_item.offset");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, type) == 2u, "wmdr_item.type");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, id) == 4u, "wmdr_item.id");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, ver) == 8u, "wmdr_item.ver");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, sr) == 12u, "wmdr_item.sr");
_Static_assert(offsetof(xring_wmdr_item_hdr_t, len) == 16u, "wmdr_item.len");
#endif

/* ---- Summary & inspection structures ---- */

typedef struct {
    xring_csdsp_container_kind_t kind;
    xring_csdsp_target_t         detected_target;
    uint32_t file_size;
    uint32_t header_len;
    uint32_t format_ver;       /* WMFW: ver (1..3); WMDR: rev (1..2) */
    uint32_t api_rev;          /* WMFW: rev (16b); WMDR: core_ver (24b) */
    uint32_t fw_ver;           /* WMDR: 24-bit (maj<<16)|(min<<8)|patch */
    uint8_t  core;             /* 1=ADSP1, 2=ADSP2, 4=HALO */
    uint64_t timestamp;        /* WMFW footer timestamp */
    uint32_t checksum;         /* WMFW footer checksum or WMDR open-meta CRC-32 */
    bool     checksum_present;
    bool     checksum_valid;
    uint32_t size_dm;
    uint32_t size_xm;
    uint32_t size_ym;
    uint32_t size_pm;
    uint32_t size_zm;
    uint32_t block_count;
    uint32_t alg_count;
    uint32_t coeff_count;
    uint32_t text_block_count;
    uint32_t unaligned_text_blocks;
    uint32_t vbst_reg_writes;
    uint32_t max_vbst_reg_code;
    bool     has_open_meta;
    uint32_t open_vbst_pct;
    uint32_t open_vbst_mv;
    uint32_t open_vbst_reg;
    bool     has_open_tuning;
    bool     has_open_wavetable;
    uint32_t open_band_or_wave_count;
    char     name[128];
} xring_csdsp_summary_t;

typedef struct {
    uint16_t    offset;
    uint16_t    mem_type;
    const char *name;
    const char *fullname;
    const char *descr;
    uint16_t    ctl_type;
    uint16_t    flags;
    uint32_t    len;
} xring_wmfw_coeff_spec_t;

typedef struct {
    uint32_t                       alg_id;
    const char                    *name;
    const char                    *descr;
    const xring_wmfw_coeff_spec_t *coeffs;
    size_t                         coeff_count;
} xring_wmfw_alg_spec_t;

typedef struct {
    uint8_t        type;
    uint32_t       offset;
    const uint8_t *data;
    size_t         len;
} xring_wmfw_region_spec_t;

typedef struct {
    uint8_t                         core;
    uint8_t                         ver;
    uint16_t                        api_rev;
    uint32_t                        dm;
    uint32_t                        xm;
    uint32_t                        ym;
    uint32_t                        pm;
    uint32_t                        zm;
    uint64_t                        timestamp;
    bool                            write_crc32;
    const xring_wmfw_region_spec_t *regions;
    size_t                          region_count;
} xring_wmfw_build_spec_t;

typedef struct {
    uint16_t       offset;
    uint16_t       type;
    uint32_t       alg_id;
    uint32_t       alg_ver; /* Unshifted 24-bit version; builder shifts left 8 */
    uint32_t       sr;
    const uint8_t *data;
    size_t         len;
} xring_wmdr_block_spec_t;

typedef struct {
    uint8_t                        rev;      /* 1 or 2 */
    uint32_t                       fw_ver;   /* 24-bit version */
    uint8_t                        core;     /* 1, 2, or 4 */
    uint32_t                       api_rev;  /* 24-bit API revision */
    const xring_wmdr_block_spec_t *blocks;
    size_t                         block_count;
} xring_wmdr_build_spec_t;

XRING_CSDSP_API const char *xring_csdsp_core_name(uint8_t core);
XRING_CSDSP_API const char *xring_csdsp_target_name(xring_csdsp_target_t target);

XRING_CSDSP_API int xring_csdsp_parse_wmfw(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap);

XRING_CSDSP_API int xring_csdsp_parse_wmdr(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap);

XRING_CSDSP_API int xring_csdsp_inspect_auto(
    const uint8_t *buf, size_t len,
    xring_csdsp_target_t target_hint, uint32_t val_flags,
    xring_csdsp_summary_t *out_summary,
    char *err_buf, size_t err_cap);

XRING_CSDSP_API int xring_csdsp_encode_wmfw_alg_data(
    uint8_t wmfw_ver, const xring_wmfw_alg_spec_t *spec,
    uint8_t **out_buf, size_t *out_len);

XRING_CSDSP_API int xring_csdsp_build_wmfw(
    const xring_wmfw_build_spec_t *spec,
    uint8_t **out_buf, size_t *out_len);

XRING_CSDSP_API int xring_csdsp_build_wmdr(
    const xring_wmdr_build_spec_t *spec,
    uint8_t **out_buf, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_CSDSP_FORMAT_H */
