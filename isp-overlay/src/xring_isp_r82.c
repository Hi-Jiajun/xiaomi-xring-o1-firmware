/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_r82.c - [ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]
 *
 * Dual Cortex-R82 ELFCLASS64 static security auditor, remoteproc
 * .resource_table verifier, and anti-poisoning XRISP_NORMAL_BOOT handshake
 * state machine grounded strictly in open-source cam_rproc driver sources.
 */
#include "xring_isp_ovl.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

/* ELF64 standard constants (independent definitions). */
#define ELF_CLASS_64        2u
#define ELF_DATA_LSB        1u
#define ELF_EV_CURRENT      1u
#define ELF_ET_EXEC         2u
#define ELF_EHDR64_SIZE     64u
#define ELF_PHDR64_SIZE     56u
#define ELF_SHDR64_SIZE     64u
#define ELF_PN_XNUM         0xFFFFu
#define ELF_SHN_LORESERVE   0xFF00u
#define ELF_SHN_XINDEX      0xFFFFu

#define ELF_PT_NULL         0u
#define ELF_PT_LOAD         1u
#define ELF_PT_DYNAMIC      2u
#define ELF_PT_INTERP       3u
#define ELF_PT_GNU_STACK    0x6474E551u

#define ELF_PF_X            0x1u
#define ELF_PF_W            0x2u
#define ELF_PF_R            0x4u

#define ELF_SHT_NULL        0u
#define ELF_SHT_PROGBITS    1u
#define ELF_SHT_STRTAB      3u
#define ELF_SHT_RELA        4u
#define ELF_SHT_DYNAMIC     6u
#define ELF_SHT_NOBITS      8u
#define ELF_SHT_REL         9u

#define ELF_SHF_WRITE       0x1ULL
#define ELF_SHF_ALLOC       0x2ULL
#define ELF_SHF_EXECINSTR   0x4ULL

static inline uint16_t rd_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_u64_le(const uint8_t *p)
{
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4u) << 32);
}

static inline bool is_pow2_u64(uint64_t v)
{
    return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

static inline bool add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b)
        return true;
    *out = a + b;
    return false;
}

static inline bool u64_intervals_overlap(uint64_t a0, uint64_t a1,
                                         uint64_t b0, uint64_t b1)
{
    /* Half-open [a0, a1) and [b0, b1). */
    return (a0 < b1) && (b0 < a1);
}

static void set_err(char dst[128], const char *msg)
{
    if (!dst)
        return;
    if (!msg) {
        dst[0] = '\0';
        return;
    }
    (void)snprintf(dst, 128u, "%s", msg);
}

static bool is_valid_normal_scene(uint32_t scene)
{
    return scene == XRING_ISP_SCENE_NORMAL_BOOT ||
           scene == XRING_ISP_SCENE_SHAKE_BOOT ||
           scene == XRING_ISP_SCENE_NSAFE_FACE_BOOT;
}

static bool is_tee_secure_scene(uint32_t scene)
{
    return scene == XRING_ISP_SCENE_SAFE_FACE_BOOT ||
           scene == XRING_ISP_SCENE_SAFE_AON_BOOT;
}

static inline void sat_inc_u32(uint32_t *v)
{
    if (*v < UINT32_MAX)
        ++(*v);
}

XRING_ISP_API void xring_isp_r82_init_default_rsc_table(xring_isp_rproc_rsc_table_t *out_tbl)
{
    if (!out_tbl)
        return;
    memset(out_tbl, 0, sizeof(*out_tbl));

    out_tbl->rsc_tbl_hdr.ver = 1u;
    out_tbl->rsc_tbl_hdr.num = 2u;
    out_tbl->offset[0] = (uint32_t)offsetof(xring_isp_rproc_rsc_table_t, log_trace_hdr);
    out_tbl->offset[1] = (uint32_t)offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vdev_hdr);

    out_tbl->log_trace_hdr.type = XRING_ISP_RSC_VENDOR_RAMLOG;
    out_tbl->log_trace.da = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->log_trace.len = 0u;
    out_tbl->log_trace.reserved = 0u;
    memcpy(out_tbl->log_trace.name, "ramlog", 6u);

    out_tbl->rpmsg_vdev_hdr.type = XRING_ISP_RSC_VENDOR_VDEV;
    out_tbl->rpmsg_vdev.id = XRING_ISP_VIRTIO_ID_RPMSG;
    out_tbl->rpmsg_vdev.notifyid = 31u;
    out_tbl->rpmsg_vdev.dfeatures = (1u << XRING_ISP_VIRTIO_RPMSG_F_NS);
    out_tbl->rpmsg_vdev.gfeatures = 0u;
    out_tbl->rpmsg_vdev.config_len = 8u;
    out_tbl->rpmsg_vdev.status = 0u;
    out_tbl->rpmsg_vdev.num_of_vrings = 2u;

    out_tbl->rpmsg_vring0.da = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vring0.align = 64u;
    out_tbl->rpmsg_vring0.num = 128u;
    out_tbl->rpmsg_vring0.notifyid = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vring0.pa = 0u;

    out_tbl->rpmsg_vring1.da = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vring1.align = 64u;
    out_tbl->rpmsg_vring1.num = 128u;
    out_tbl->rpmsg_vring1.notifyid = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vring1.pa = 0u;

    out_tbl->rpmsg_vbuffer.da = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vbuffer.pa = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->rpmsg_vbuffer.len = 0u;

    out_tbl->bd_info.mcu_clock = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->bd_info.uart_clock = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->bd_info.timer_clock = XRING_ISP_RSC_ADDR_ANY;
    out_tbl->bd_info.time_offset = 0ULL;
}

XRING_ISP_API bool xring_isp_r82_is_forbidden_mmio(uint64_t addr, uint64_t size)
{
    uint64_t end;

    if (size == 0ULL)
        return true;
    if (add_overflow_u64(addr, size, &end))
        return true;

    /* Broad SoC MMIO peripheral aperture [0xE0000000, 0x100000000). */
    if (u64_intervals_overlap(addr, end,
                              XRING_ISP_MMIO_GUARD_START,
                              XRING_ISP_IOVA_32BIT_LIMIT))
        return true;

    /* High R82 NPU OCM physical alias [0x840000000, 0x840440000). */
    if (u64_intervals_overlap(addr, end,
                              XRING_ISP_R82_NPUOCM_R82PA,
                              XRING_ISP_R82_NPUOCM_R82PA + XRING_ISP_R82_NPUOCM_SIZE))
        return true;

    /* DFX shared physical memory window [0x43480000, 0x43E80000). */
    if (u64_intervals_overlap(addr, end, 0x43480000ULL, 0x43E80000ULL))
        return true;

    return false;
}

XRING_ISP_API int xring_isp_r82_check_load_range(uint64_t addr, uint64_t size)
{
    uint64_t end;

    if (size == 0ULL)
        return -EINVAL;
    if (add_overflow_u64(addr, size, &end))
        return -EOVERFLOW;
    if (xring_isp_r82_is_forbidden_mmio(addr, size))
        return -EPERM;
    if (addr < XRING_ISP_R82_LOW_GUARD_SIZE)
        return -EPERM;
    if (end > XRING_ISP_IOVA_32BIT_LIMIT)
        return -ERANGE;

    /* Only rproc-boot-da [0x80000000, 0x85C00000) is mapped without IOMMU_NOEXEC
     * and designated for firmware loading. xrisp_rproc_da_to_va() enforces the
     * strict inequality `da + len < base + size`, so end MUST be < 0x85C00000. */
    if (addr < XRING_ISP_R82_BOOT_ADDR || end >= XRING_ISP_R82_BOOT_STRICT_END)
        return -ERANGE;

    return 0;
}

XRING_ISP_API int xring_isp_r82_check_boot_addr(
    uint64_t boot_addr,
    bool allow_nonzero_offset,
    uint32_t *out_rvbar_low,
    uint32_t *out_rvbar_high)
{
    int rc;

    if ((boot_addr & 3ULL) != 0ULL)
        return -EINVAL; /* xrisp_set_rv_baraddr shifts right by 2 bits */
    if ((boot_addr >> 38) != 0ULL)
        return -ERANGE; /* CFG_RV_BARADDR*_HIGH mask is 6 bits (0x3F) */
    rc = xring_isp_r82_check_load_range(boot_addr, 4ULL);
    if (rc != 0)
        return rc;
    if (!allow_nonzero_offset && boot_addr != XRING_ISP_R82_BOOT_ADDR)
        return -ERANGE;

    if (out_rvbar_low)
        *out_rvbar_low = (uint32_t)(boot_addr & 0xFFFFFFFFULL) >> 2;
    if (out_rvbar_high)
        *out_rvbar_high = (uint32_t)(boot_addr >> 32);
    return 0;
}

XRING_ISP_API uint64_t xring_isp_r82_vring_size(uint32_t num, uint32_t align)
{
    uint64_t desc_avail, used, aligned_avail;

    if (num == 0u || !is_pow2_u64(num) || num > XRING_ISP_RPMSG_MAX_BUFS)
        return 0ULL;
    if (align < 4u || !is_pow2_u64(align) || align > 4096u)
        return 0ULL;

    /* Standard VirtIO legacy vring_size(num, align):
     *   ALIGN(sizeof(vring_desc)*num + sizeof(u16)*(3+num), align)
     *   + ALIGN(sizeof(u16)*3 + sizeof(vring_used_elem)*num, align) */
    desc_avail = (uint64_t)num * 16ULL + (3ULL + (uint64_t)num) * 2ULL;
    aligned_avail = (desc_avail + (uint64_t)align - 1ULL) & ~((uint64_t)align - 1ULL);
    used = 6ULL + (uint64_t)num * 8ULL;
    used = (used + (uint64_t)align - 1ULL) & ~((uint64_t)align - 1ULL);
    return aligned_avail + used;
}

static bool is_all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0u; i < n; ++i) {
        if (p[i] != 0u)
            return false;
    }
    return true;
}

static bool validate_rsc_name(const uint8_t name[32], bool require_nonempty)
{
    if (!xring_isp_is_safe_ascii_field(name, 32u, true, true))
        return false;
    if (name[31] != 0u)
        return false; /* Require NUL termination inside 32-byte field */
    if (require_nonempty && name[0] == 0u)
        return false;
    return true;
}

XRING_ISP_API int xring_isp_r82_validate_rsc_table(
    const uint8_t *data,
    size_t len,
    xring_isp_rsc_report_t *out_report)
{
    xring_isp_rsc_report_t rep;
    uint32_t ver, num, res0, res1;
    uint64_t offsets_end;
    uint64_t prev_end = 0ULL;
    uint32_t i;
    bool saw_vendor_ramlog = false;
    bool saw_vendor_vdev = false;

    memset(&rep, 0, sizeof(rep));

    if (!data || len < sizeof(xring_isp_rsc_table_hdr_t)) {
        set_err(rep.error_detail, "resource table truncated (< 16 bytes)");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (len > XRING_ISP_R82_RSC_SIZE) {
        set_err(rep.error_detail, "resource table exceeds XRISP_RPROC_RSC_SIZE (4096 B)");
        if (out_report) *out_report = rep;
        return -EFBIG;
    }

    ver = rd_u32_le(data + 0u);
    num = rd_u32_le(data + 4u);
    res0 = rd_u32_le(data + 8u);
    res1 = rd_u32_le(data + 12u);

    rep.version = ver;
    rep.entry_count = num;

    if (ver != 1u) {
        set_err(rep.error_detail, "unsupported resource_table version (expected 1)");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (res0 != 0u || res1 != 0u) {
        set_err(rep.error_detail, "non-zero reserved field in resource_table header");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (num == 0u || num > XRING_ISP_R82_MAX_RSC_ENTRIES) {
        set_err(rep.error_detail, "resource_table entry count must be in [1..16]");
        if (out_report) *out_report = rep;
        return -ERANGE;
    }

    offsets_end = 16ULL + (uint64_t)num * 4ULL;
    if (offsets_end > (uint64_t)len) {
        set_err(rep.error_detail, "resource_table offset array truncated");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    prev_end = offsets_end;

    for (i = 0u; i < num; ++i) {
        uint32_t off = rd_u32_le(data + 16u + i * 4u);
        uint32_t rtype;
        uint64_t entry_end = 0ULL;
        const uint8_t *body;

        if ((off & 3u) != 0u) {
            set_err(rep.error_detail, "resource entry offset not 4-byte aligned");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if ((uint64_t)off < prev_end || (uint64_t)off + 4ULL > (uint64_t)len) {
            set_err(rep.error_detail, "resource entry offset out of order, overlapping, or truncated");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if ((uint64_t)off > prev_end &&
            !is_all_zero(data + (size_t)prev_end, (size_t)((uint64_t)off - prev_end))) {
            set_err(rep.error_detail, "non-zero hidden padding between resource_table entries");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }

        rtype = rd_u32_le(data + off);
        body = data + off + 4u;

        if (rtype == XRING_ISP_RSC_CARVEOUT) {
            uint32_t da, pa, clen, cflags, cres;
            uint64_t avail = (uint64_t)len - ((uint64_t)off + 4ULL);
            if (avail < sizeof(xring_isp_fw_rsc_carveout_t)) {
                set_err(rep.error_detail, "RSC_CARVEOUT entry truncated");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            da = rd_u32_le(body + 0u);
            pa = rd_u32_le(body + 4u);
            clen = rd_u32_le(body + 8u);
            cflags = rd_u32_le(body + 12u);
            cres = rd_u32_le(body + 16u);
            (void)cflags;
            if (cres != 0u || clen == 0u || !validate_rsc_name(body + 20u, true)) {
                set_err(rep.error_detail, "invalid RSC_CARVEOUT reserved/len/name");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (da != XRING_ISP_RSC_ADDR_ANY &&
                xring_isp_r82_check_load_range((uint64_t)da, (uint64_t)clen) != 0) {
                set_err(rep.error_detail, "RSC_CARVEOUT da outside allowed boot region");
                if (out_report) *out_report = rep;
                return -EPERM;
            }
            if (pa != 0u && pa != XRING_ISP_RSC_ADDR_ANY &&
                xring_isp_r82_is_forbidden_mmio((uint64_t)pa, (uint64_t)clen)) {
                set_err(rep.error_detail, "RSC_CARVEOUT pa overlaps forbidden MMIO");
                if (out_report) *out_report = rep;
                return -EPERM;
            }
            entry_end = (uint64_t)off + 4ULL + sizeof(xring_isp_fw_rsc_carveout_t);
            rep.carveout_count++;
        } else if (rtype == XRING_ISP_RSC_DEVMEM) {
            set_err(rep.error_detail, "RSC_DEVMEM peripheral mapping forbidden in isolated mode");
            if (out_report) *out_report = rep;
            return -EPERM;
        } else if (rtype == XRING_ISP_RSC_TRACE || rtype == XRING_ISP_RSC_VENDOR_RAMLOG) {
            uint32_t da, tlen, tres;
            uint64_t avail = (uint64_t)len - ((uint64_t)off + 4ULL);
            if (avail < sizeof(xring_isp_fw_rsc_trace_t)) {
                set_err(rep.error_detail, "RSC_TRACE / RAMLOG entry truncated");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            da = rd_u32_le(body + 0u);
            tlen = rd_u32_le(body + 4u);
            tres = rd_u32_le(body + 8u);
            if (tres != 0u || !validate_rsc_name(body + 12u, true)) {
                set_err(rep.error_detail, "invalid RSC_TRACE reserved/name");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (rtype == XRING_ISP_RSC_VENDOR_RAMLOG) {
                if (saw_vendor_ramlog) {
                    set_err(rep.error_detail, "duplicate XRISP_RSC_VENDOR_RAMLOG entry rejected");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                /* Pre-boot xrisp_rproc_handle_ramlog() expects da==ADDR_ANY, len==0;
                 * post-populated runtime snapshots must reside strictly in ramlog-da. */
                if (strcmp((const char *)(body + 12u), "ramlog") != 0) {
                    set_err(rep.error_detail, "XRISP_RSC_VENDOR_RAMLOG name must be 'ramlog'");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                if (!(da == XRING_ISP_RSC_ADDR_ANY && tlen == 0u)) {
                    uint64_t tend;
                    if (tlen == 0u || add_overflow_u64((uint64_t)da, (uint64_t)tlen, &tend) ||
                        (uint64_t)da < XRING_ISP_R82_RAMLOG_DA ||
                        tend > XRING_ISP_R82_RAMLOG_DA + XRING_ISP_R82_RAMLOG_SIZE) {
                        set_err(rep.error_detail, "RAMLOG initialized range outside ramlog-da");
                        if (out_report) *out_report = rep;
                        return -ERANGE;
                    }
                }
                saw_vendor_ramlog = true;
            } else {
                if (da != XRING_ISP_RSC_ADDR_ANY) {
                    uint64_t tend;
                    if (tlen == 0u || add_overflow_u64((uint64_t)da, (uint64_t)tlen, &tend) ||
                        (uint64_t)da < XRING_ISP_R82_RAMLOG_DA ||
                        tend > XRING_ISP_R82_RAMLOG_DA + XRING_ISP_R82_RAMLOG_SIZE) {
                        set_err(rep.error_detail, "RSC_TRACE da/len outside ramlog-da (0x86000000+3M)");
                        if (out_report) *out_report = rep;
                        return -ERANGE;
                    }
                } else if (tlen > XRING_ISP_R82_RAMLOG_SIZE) {
                    set_err(rep.error_detail, "RSC_TRACE len exceeds ramlog-da size");
                    if (out_report) *out_report = rep;
                    return -ERANGE;
                }
            }
            entry_end = (uint64_t)off + 4ULL + sizeof(xring_isp_fw_rsc_trace_t);
            rep.trace_count++;
        } else if (rtype == XRING_ISP_RSC_VDEV || rtype == XRING_ISP_RSC_VENDOR_VDEV) {
            uint32_t vid, dfeatures, config_len;
            uint8_t num_vrings, rsv0, rsv1;
            uint64_t avail = (uint64_t)len - ((uint64_t)off + 4ULL);
            uint64_t need;
            uint8_t v;

            if (rep.vdev_count >= 1u) {
                set_err(rep.error_detail, "multiple vdev entries rejected (hardware exposes single vdev0)");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (avail < sizeof(xring_isp_fw_rsc_vdev_t)) {
                set_err(rep.error_detail, "RSC_VDEV header truncated");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            vid = rd_u32_le(body + 0u);
            dfeatures = rd_u32_le(body + 8u);
            config_len = rd_u32_le(body + 16u);
            num_vrings = body[21u];
            rsv0 = body[22u];
            rsv1 = body[23u];
            (void)dfeatures;

            if (rsv0 != 0u || rsv1 != 0u) {
                set_err(rep.error_detail, "RSC_VDEV has non-zero reserved bytes");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
            if (vid != XRING_ISP_VIRTIO_ID_RPMSG) {
                set_err(rep.error_detail, "RSC_VDEV id must be VIRTIO_ID_RPMSG (7)");
                if (out_report) *out_report = rep;
                return -ENOTSUP;
            }
            if (num_vrings == 0u || num_vrings > XRING_ISP_RPMSG_MAX_VRINGS) {
                set_err(rep.error_detail, "RSC_VDEV num_of_vrings must be 1 or 2");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }
            if (config_len > sizeof(xring_isp_fw_rsc_config_t)) {
                set_err(rep.error_detail, "RSC_VDEV config_len exceeds 64 bytes");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }
            need = sizeof(xring_isp_fw_rsc_vdev_t) +
                   (uint64_t)num_vrings * sizeof(xring_isp_fw_rsc_vdev_vring_t) +
                   (uint64_t)config_len;
            if (need > avail) {
                set_err(rep.error_detail, "RSC_VDEV vring/config payload truncated");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }

            for (v = 0u; v < num_vrings; ++v) {
                const uint8_t *vp = body + sizeof(xring_isp_fw_rsc_vdev_t) +
                                    (size_t)v * sizeof(xring_isp_fw_rsc_vdev_vring_t);
                uint32_t vda = rd_u32_le(vp + 0u);
                uint32_t valign = rd_u32_le(vp + 4u);
                uint32_t vnum = rd_u32_le(vp + 8u);
                uint32_t vpa = rd_u32_le(vp + 16u);
                uint64_t vsz = xring_isp_r82_vring_size(vnum, valign);
                uint64_t page_vsz;
                uint64_t region_base = (v == 0u) ? XRING_ISP_R82_VRING0_DA : XRING_ISP_R82_VRING1_DA;
                uint64_t region_size = (v == 0u) ? XRING_ISP_R82_VRING0_SIZE : XRING_ISP_R82_VRING1_SIZE;

                if (vsz == 0ULL) {
                    set_err(rep.error_detail, "invalid vring num or alignment (must be pow2)");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                page_vsz = (vsz + 4095ULL) & ~4095ULL;
                if (page_vsz > region_size) {
                    set_err(rep.error_detail, "vring exceeds 512 KiB carveout window");
                    if (out_report) *out_report = rep;
                    return -ERANGE;
                }
                if (vda != XRING_ISP_RSC_ADDR_ANY) {
                    uint64_t vend;
                    if ((vda & (valign - 1u)) != 0u) {
                        set_err(rep.error_detail, "vring da not aligned to vring align");
                        if (out_report) *out_report = rep;
                        return -EBADMSG;
                    }
                    if (add_overflow_u64((uint64_t)vda, page_vsz, &vend) ||
                        (uint64_t)vda < region_base ||
                        vend > region_base + region_size) {
                        set_err(rep.error_detail, "vring da outside vdev0vring carveout");
                        if (out_report) *out_report = rep;
                        return -ERANGE;
                    }
                }
                if (vpa != 0u && vpa != XRING_ISP_RSC_ADDR_ANY &&
                    xring_isp_r82_is_forbidden_mmio((uint64_t)vpa, page_vsz)) {
                    set_err(rep.error_detail, "vring pa overlaps forbidden MMIO");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
            }

            if (rtype == XRING_ISP_RSC_VENDOR_VDEV) {
                uint64_t xring_tail = sizeof(xring_isp_fw_rsc_vdev_t) +
                                      2ULL * sizeof(xring_isp_fw_rsc_vdev_vring_t) +
                                      sizeof(xring_isp_fw_rsc_config_t) +
                                      sizeof(xring_isp_fw_rsc_vdev_buffer_t) +
                                      sizeof(xring_isp_fw_rsc_bd_info_t);
                const uint8_t *cfg_p;
                unsigned ri;
                if (saw_vendor_vdev) {
                    set_err(rep.error_detail, "duplicate XRISP_RSC_VENDOR_VDEV entry rejected");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                if (num_vrings != 2u || avail < xring_tail) {
                    set_err(rep.error_detail, "XRISP_RSC_VENDOR_VDEV truncated (requires 2 vrings + cfg + vbuf + bd_info)");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                cfg_p = body + sizeof(xring_isp_fw_rsc_vdev_t) +
                        2u * sizeof(xring_isp_fw_rsc_vdev_vring_t);
                for (ri = 0u; ri < 14u; ++ri) {
                    if (rd_u32_le(cfg_p + 8u + ri * 4u) != 0u) {
                        set_err(rep.error_detail, "fw_rsc_config has non-zero reserved word");
                        if (out_report) *out_report = rep;
                        return -EBADMSG;
                    }
                }
                const uint8_t *vbuf = cfg_p + sizeof(xring_isp_fw_rsc_config_t);
                uint32_t bda = rd_u32_le(vbuf + 0u);
                uint32_t bpa = rd_u32_le(vbuf + 4u);
                uint32_t blen = rd_u32_le(vbuf + 8u);
                uint32_t br0 = rd_u32_le(vbuf + 12u);
                uint32_t br1 = rd_u32_le(vbuf + 16u);
                if (br0 != 0u || br1 != 0u) {
                    set_err(rep.error_detail, "fw_rsc_vdev_buffer has non-zero reserved words");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
                if (bda != XRING_ISP_RSC_ADDR_ANY) {
                    uint64_t bend;
                    if (blen == 0u || add_overflow_u64((uint64_t)bda, (uint64_t)blen, &bend) ||
                        (uint64_t)bda < XRING_ISP_R82_VDEV_BUF_DA ||
                        bend > XRING_ISP_R82_VDEV_BUF_DA + XRING_ISP_R82_VDEV_BUF_SIZE) {
                        set_err(rep.error_detail, "fw_rsc_vdev_buffer da outside vdev0buffer-da");
                        if (out_report) *out_report = rep;
                        return -ERANGE;
                    }
                }
                if (bpa != 0u && bpa != XRING_ISP_RSC_ADDR_ANY &&
                    xring_isp_r82_is_forbidden_mmio((uint64_t)bpa, blen ? (uint64_t)blen : 4ULL)) {
                    set_err(rep.error_detail, "fw_rsc_vdev_buffer pa overlaps forbidden MMIO");
                    if (out_report) *out_report = rep;
                    return -EPERM;
                }
                entry_end = (uint64_t)off + 4ULL + xring_tail;
                saw_vendor_vdev = true;
            } else {
                entry_end = (uint64_t)off + 4ULL + need;
            }
            rep.vdev_count++;
            rep.total_vrings += num_vrings;
        } else {
            set_err(rep.error_detail, "unknown or unsupported resource_table entry type");
            if (out_report) *out_report = rep;
            return -ENOTSUP;
        }

        prev_end = entry_end;
    }

    if (prev_end < (uint64_t)len &&
        !is_all_zero(data + (size_t)prev_end, (size_t)((uint64_t)len - prev_end))) {
        set_err(rep.error_detail, "non-zero trailing bytes after last resource_table entry");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (saw_vendor_ramlog && saw_vendor_vdev && num == 2u &&
        len == sizeof(xring_isp_rproc_rsc_table_t) &&
        rd_u32_le(data + 16u) == offsetof(xring_isp_rproc_rsc_table_t, log_trace_hdr) &&
        rd_u32_le(data + 20u) == offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vdev_hdr)) {
        rep.is_xring_layout = true;
    }

    if (out_report)
        *out_report = rep;
    return 0;
}

typedef struct {
    uint64_t vaddr;
    uint64_t v_end;
    uint64_t paddr;
    uint64_t p_end;
    uint64_t offset;
    uint64_t filesz;
    uint64_t f_end;
    uint32_t flags;
} load_seg_t;

static int audit_fail(
    xring_isp_r82_audit_report_t *out_report,
    xring_isp_r82_audit_report_t *rep,
    uint32_t load_cnt,
    int rc,
    const char *msg)
{
    rep->load_seg_count = load_cnt;
    if (load_cnt == 0u)
        rep->min_vaddr = 0ULL;
    set_err(rep->error_detail, msg);
    if (out_report)
        *out_report = *rep;
    return rc;
}

XRING_ISP_API int xring_isp_r82_audit_firmware(
    const uint8_t *data,
    size_t len,
    const xring_isp_r82_policy_t *policy,
    xring_isp_r82_audit_report_t *out_report)
{
    xring_isp_r82_audit_report_t rep;
    uint64_t max_mem = XRING_ISP_R82_DEFAULT_MAX_MEM;
    uint32_t flags = XRING_ISP_R82_AUDIT_STRICT;
    uint16_t e_type, e_machine, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint64_t ph_table_bytes, ph_table_end;
    uint64_t sh_table_bytes = 0ULL, sh_table_end = 0ULL;
    load_seg_t segs[XRING_ISP_R82_MAX_PT_LOAD];
    uint32_t load_cnt = 0u;
    bool entry_covered_exec = false;
    uint16_t i;
    int rc;

    memset(&rep, 0, sizeof(rep));
    rep.file_size = (uint64_t)len;

    if (policy) {
        if ((policy->audit_flags & ~XRING_ISP_R82_AUDIT_VALID_FLAGS) != 0u) {
            set_err(rep.error_detail, "unknown audit_flags bit in policy");
            if (out_report) *out_report = rep;
            return -EINVAL;
        }
        flags = policy->audit_flags;
        if (policy->max_mem_bytes != 0ULL) {
            if (policy->max_mem_bytes > XRING_ISP_R82_HARD_MAX_MEM) {
                set_err(rep.error_detail, "policy max_mem_bytes exceeds rproc-boot-da ceiling");
                if (out_report) *out_report = rep;
                return -ERANGE;
            }
            max_mem = policy->max_mem_bytes;
        }
    }

    if (!data || len == 0u) {
        set_err(rep.error_detail, "empty firmware buffer");
        if (out_report) *out_report = rep;
        return -EINVAL;
    }

    rep.image_crc32 = xring_isp_crc32(data, len);
    xring_isp_sha256(data, len, rep.image_sha256);

    /* Reject Tier 4/5 signed/encrypted XRING_CONT containers unconditionally. */
    if (len >= 10u && memcmp(data, "XRING_CONT", 10u) == 0) {
        rep.format = XRING_ISP_FW_FMT_XRING_CONT;
        set_err(rep.error_detail, "Tier 4/5 XRING_CONT signed/encrypted container refused");
        if (out_report) *out_report = rep;
        return -EPERM;
    }

    /* Non-ELF flat raw image handling (matches xrisp_rproc_sanity_check). */
    if (len < 4u || data[0] != 0x7Fu || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        rep.format = XRING_ISP_FW_FMT_RAW_BIN;
        if ((flags & XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN) == 0u) {
            set_err(rep.error_detail, "not an ELF image (pass ALLOW_RAW_BIN for read-only flat image check)");
            if (out_report) *out_report = rep;
            return -ENOTSUP;
        }
        if ((flags & XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE) != 0u) {
            set_err(rep.error_detail, "raw flat image has no ELF .resource_table section");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if ((len & 3u) != 0u) {
            set_err(rep.error_detail, "raw flat AArch64 image size must be 4-byte aligned");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if ((uint64_t)len > max_mem) {
            set_err(rep.error_detail, "raw flat image exceeds policy max_mem_bytes");
            if (out_report) *out_report = rep;
            return -EFBIG;
        }
        rc = xring_isp_r82_check_load_range(XRING_ISP_R82_BOOT_ADDR, (uint64_t)len);
        if (rc != 0) {
            set_err(rep.error_detail, "raw flat image exceeds rproc-boot-da strict bound");
            if (out_report) *out_report = rep;
            return rc;
        }
        rep.entry = XRING_ISP_R82_BOOT_ADDR;
        (void)xring_isp_r82_check_boot_addr(rep.entry, false, &rep.rvbar_low, &rep.rvbar_high);
        rep.total_filesz = (uint64_t)len;
        rep.total_memsz = (uint64_t)len;
        rep.min_vaddr = XRING_ISP_R82_BOOT_ADDR;
        rep.max_vaddr_end = XRING_ISP_R82_BOOT_ADDR + (uint64_t)len;
        rep.mmio_clean = true;
        rep.wx_clean = false; /* Flat binary carries no ELF segment permission flags */
        if (out_report) *out_report = rep;
        return 0;
    }

    rep.format = XRING_ISP_FW_FMT_ELF64;
    if (len < ELF_EHDR64_SIZE) {
        set_err(rep.error_detail, "ELF64 header truncated (< 64 bytes)");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    rep.elf_class = data[4u];
    if (data[4u] != ELF_CLASS_64) {
        set_err(rep.error_detail, "ELF class must be ELFCLASS64 (Cortex-R82 AArch64)");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (data[5u] != ELF_DATA_LSB || data[6u] != ELF_EV_CURRENT) {
        set_err(rep.error_detail, "ELF must be little-endian (ELFDATA2LSB) EV_CURRENT");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }

    e_type      = rd_u16_le(data + 16u);
    e_machine   = rd_u16_le(data + 18u);
    e_version   = rd_u32_le(data + 20u);
    e_entry     = rd_u64_le(data + 24u);
    e_phoff     = rd_u64_le(data + 32u);
    e_shoff     = rd_u64_le(data + 40u);
    e_ehsize    = rd_u16_le(data + 52u);
    e_phentsize = rd_u16_le(data + 54u);
    e_phnum     = rd_u16_le(data + 56u);
    e_shentsize = rd_u16_le(data + 58u);
    e_shnum     = rd_u16_le(data + 60u);
    e_shstrndx  = rd_u16_le(data + 62u);

    rep.elf_type = e_type;
    rep.machine = e_machine;
    rep.entry = e_entry;
    rep.phnum = e_phnum;
    rep.shnum = e_shnum;

    if (e_version != ELF_EV_CURRENT || e_ehsize != ELF_EHDR64_SIZE) {
        set_err(rep.error_detail, "invalid ELF64 e_version or e_ehsize");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    if (e_type != ELF_ET_EXEC) {
        set_err(rep.error_detail, "R82 firmware ELF e_type must be ET_EXEC (2)");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }
    if (e_machine != XRING_ISP_ELF_EM_AARCH64) {
        set_err(rep.error_detail, "R82 firmware ELF e_machine must be EM_AARCH64 (183)");
        if (out_report) *out_report = rep;
        return -ENOTSUP;
    }

    rc = xring_isp_r82_check_boot_addr(
        e_entry,
        (flags & XRING_ISP_R82_AUDIT_ALLOW_ANY_BOOT_OFF) != 0u,
        &rep.rvbar_low,
        &rep.rvbar_high);
    if (rc != 0) {
        set_err(rep.error_detail, "e_entry invalid, unaligned, or outside expected boot address");
        if (out_report) *out_report = rep;
        return rc;
    }

    /* Validate program header table (reject PN_XNUM extended phnum trap). */
    if (e_phoff < ELF_EHDR64_SIZE || e_phentsize != ELF_PHDR64_SIZE ||
        e_phnum == 0u || e_phnum >= ELF_PN_XNUM) {
        set_err(rep.error_detail, "invalid program header table geometry or PN_XNUM");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }
    ph_table_bytes = (uint64_t)e_phnum * (uint64_t)ELF_PHDR64_SIZE;
    if (add_overflow_u64(e_phoff, ph_table_bytes, &ph_table_end) ||
        ph_table_end > (uint64_t)len) {
        set_err(rep.error_detail, "program header table out of file bounds");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    /* Validate section header table (explicitly reject e_shnum==0 extended trap). */
    if (e_shoff != 0ULL) {
        if (e_shoff < ELF_EHDR64_SIZE || e_shentsize != ELF_SHDR64_SIZE) {
            set_err(rep.error_detail, "invalid section header offset or e_shentsize");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if (e_shnum == 0u || e_shnum >= ELF_SHN_LORESERVE) {
            set_err(rep.error_detail, "extended section count (e_shnum==0 / SHN_LORESERVE) rejected");
            if (out_report) *out_report = rep;
            return -ENOTSUP;
        }
        if (e_shstrndx == ELF_SHN_XINDEX || e_shstrndx >= e_shnum) {
            set_err(rep.error_detail, "invalid e_shstrndx or SHN_XINDEX rejected");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        sh_table_bytes = (uint64_t)e_shnum * (uint64_t)ELF_SHDR64_SIZE;
        if (add_overflow_u64(e_shoff, sh_table_bytes, &sh_table_end) ||
            sh_table_end > (uint64_t)len) {
            set_err(rep.error_detail, "section header table out of file bounds");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if (u64_intervals_overlap(e_phoff, ph_table_end, e_shoff, sh_table_end)) {
            set_err(rep.error_detail, "program header and section header tables overlap");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
    } else if (e_shnum != 0u || e_shstrndx != 0u) {
        set_err(rep.error_detail, "e_shoff==0 with non-zero e_shnum or e_shstrndx");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    rep.min_vaddr = UINT64_MAX;
    rep.mmio_clean = true;
    rep.wx_clean = true;

    for (i = 0u; i < e_phnum; ++i) {
        const uint8_t *ph = data + (size_t)e_phoff + (size_t)i * ELF_PHDR64_SIZE;
        uint32_t p_type   = rd_u32_le(ph + 0u);
        uint32_t p_flags  = rd_u32_le(ph + 4u);
        uint64_t p_offset = rd_u64_le(ph + 8u);
        uint64_t p_vaddr  = rd_u64_le(ph + 16u);
        uint64_t p_paddr  = rd_u64_le(ph + 24u);
        uint64_t p_filesz = rd_u64_le(ph + 32u);
        uint64_t p_memsz  = rd_u64_le(ph + 40u);
        uint64_t p_align  = rd_u64_le(ph + 48u);
        uint64_t f_end, v_end, p_end;
        uint32_t j;

        if (p_type == ELF_PT_NULL)
            continue;
        if (p_type == ELF_PT_INTERP || p_type == ELF_PT_DYNAMIC)
            return audit_fail(out_report, &rep, load_cnt, -EPERM,
                              "bare-metal R82 firmware must not contain PT_INTERP or PT_DYNAMIC");
        if (p_type == ELF_PT_GNU_STACK) {
            if ((p_flags & ELF_PF_X) != 0u) {
                rep.wx_clean = false;
                return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                  "executable PT_GNU_STACK violates W^X");
            }
            continue;
        }
        if (p_type != ELF_PT_LOAD)
            continue;

        if (load_cnt >= XRING_ISP_R82_MAX_PT_LOAD)
            return audit_fail(out_report, &rep, load_cnt, -ERANGE,
                              "too many PT_LOAD segments (> 16)");
        if (p_memsz == 0ULL)
            return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                              "zero-sized PT_LOAD segment rejected");
        if (p_filesz > p_memsz)
            return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                              "PT_LOAD p_filesz > p_memsz");
        if (add_overflow_u64(p_offset, p_filesz, &f_end) || f_end > (uint64_t)len)
            return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                              "PT_LOAD file range overflows or exceeds image size");
        if (add_overflow_u64(p_vaddr, p_memsz, &v_end)) {
            rep.mmio_clean = false;
            return audit_fail(out_report, &rep, load_cnt, -EOVERFLOW,
                              "PT_LOAD p_vaddr + p_memsz 64-bit wraparound");
        }
        if (add_overflow_u64(p_paddr, p_memsz, &p_end)) {
            rep.mmio_clean = false;
            return audit_fail(out_report, &rep, load_cnt, -EOVERFLOW,
                              "PT_LOAD p_paddr + p_memsz 64-bit wraparound");
        }
        if (p_align != 0ULL && !is_pow2_u64(p_align))
            return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                              "PT_LOAD p_align is not a power of two");
        if (p_align > 1ULL) {
            uint64_t mask = p_align - 1ULL;
            if ((p_vaddr & mask) != (p_offset & mask) ||
                (p_paddr & mask) != (p_offset & mask))
                return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                  "PT_LOAD vaddr/paddr misaligned relative to p_offset");
        }
        if ((p_flags & (ELF_PF_W | ELF_PF_X)) == (ELF_PF_W | ELF_PF_X)) {
            rep.wx_clean = false;
            return audit_fail(out_report, &rep, load_cnt, -EPERM,
                              "PT_LOAD segment violates strict W^X (PF_W | PF_X)");
        }
        if (xring_isp_r82_is_forbidden_mmio(p_vaddr, p_memsz) ||
            xring_isp_r82_is_forbidden_mmio(p_paddr, p_memsz)) {
            rep.mmio_clean = false;
            return audit_fail(out_report, &rep, load_cnt, -EPERM,
                              "PT_LOAD overlaps forbidden SoC MMIO or reserved region");
        }
        if (xring_isp_r82_check_load_range(p_vaddr, p_memsz) != 0 ||
            xring_isp_r82_check_load_range(p_paddr, p_memsz) != 0)
            return audit_fail(out_report, &rep, load_cnt, -ERANGE,
                              "PT_LOAD vaddr/paddr outside rproc-boot-da [0x80000000, 0x85C00000)");

        for (j = 0u; j < load_cnt; ++j) {
            uint64_t pg_v0, pg_v1, pg_o0, pg_o1;
            uint64_t pg_p0, pg_p1, pg_q0, pg_q1;
            if (u64_intervals_overlap(p_vaddr, v_end, segs[j].vaddr, segs[j].v_end))
                return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                  "overlapping PT_LOAD virtual address ranges");
            if (u64_intervals_overlap(p_paddr, p_end, segs[j].paddr, segs[j].p_end))
                return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                  "overlapping PT_LOAD physical (da) address ranges");
            /* Enforce 4 KiB page-granularity W^X separation across distinct PT_LOADs
             * so SMMU/MPU mappings cannot alias executable and writable segments on one page. */
            if (((p_flags & ELF_PF_X) != 0u && (segs[j].flags & ELF_PF_W) != 0u) ||
                ((p_flags & ELF_PF_W) != 0u && (segs[j].flags & ELF_PF_X) != 0u)) {
                pg_v0 = p_vaddr & ~0xFFFULL;
                pg_v1 = (v_end + 0xFFFULL) & ~0xFFFULL;
                pg_o0 = segs[j].vaddr & ~0xFFFULL;
                pg_o1 = (segs[j].v_end + 0xFFFULL) & ~0xFFFULL;
                pg_p0 = p_paddr & ~0xFFFULL;
                pg_p1 = (p_end + 0xFFFULL) & ~0xFFFULL;
                pg_q0 = segs[j].paddr & ~0xFFFULL;
                pg_q1 = (segs[j].p_end + 0xFFFULL) & ~0xFFFULL;
                if (u64_intervals_overlap(pg_v0, pg_v1, pg_o0, pg_o1) ||
                    u64_intervals_overlap(pg_p0, pg_p1, pg_q0, pg_q1)) {
                    rep.wx_clean = false;
                    return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                      "executable and writable PT_LOAD share a 4 KiB page (W^X alias)");
                }
            }
        }
        if (p_filesz > 0ULL) {
            if (u64_intervals_overlap(p_offset, f_end, 0ULL, ELF_EHDR64_SIZE) ||
                u64_intervals_overlap(p_offset, f_end, e_phoff, ph_table_end) ||
                (e_shoff != 0ULL && u64_intervals_overlap(p_offset, f_end, e_shoff, sh_table_end)))
                return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                  "PT_LOAD file range overlaps ELF/program/section header metadata");
            for (j = 0u; j < load_cnt; ++j) {
                if (segs[j].filesz > 0ULL &&
                    u64_intervals_overlap(p_offset, f_end, segs[j].offset, segs[j].f_end))
                    return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                      "overlapping PT_LOAD file offset ranges");
            }
        }

        segs[load_cnt].vaddr = p_vaddr;
        segs[load_cnt].v_end = v_end;
        segs[load_cnt].paddr = p_paddr;
        segs[load_cnt].p_end = p_end;
        segs[load_cnt].offset = p_offset;
        segs[load_cnt].filesz = p_filesz;
        segs[load_cnt].f_end = f_end;
        segs[load_cnt].flags = p_flags;
        ++load_cnt;

        if (add_overflow_u64(rep.total_filesz, p_filesz, &rep.total_filesz) ||
            add_overflow_u64(rep.total_memsz, p_memsz, &rep.total_memsz))
            return audit_fail(out_report, &rep, load_cnt, -EOVERFLOW,
                              "cumulative PT_LOAD size overflow");
        if (rep.total_memsz > max_mem)
            return audit_fail(out_report, &rep, load_cnt, -EFBIG,
                              "cumulative PT_LOAD memsz exceeds policy quota");
        if (p_vaddr < rep.min_vaddr)
            rep.min_vaddr = p_vaddr;
        if (v_end > rep.max_vaddr_end)
            rep.max_vaddr_end = v_end;

        /* rproc_elf_load_segments() copies segments to da = p_paddr while
         * Cortex-R82 exits reset (MPU off) at RVBAR = e_entry; require exact
         * identity mapping (p_vaddr == p_paddr) on the entry executable segment. */
        if ((p_flags & ELF_PF_X) != 0u &&
            p_vaddr == p_paddr &&
            e_entry >= p_vaddr &&
            (e_entry - p_vaddr) + 4ULL <= p_filesz) {
            entry_covered_exec = true;
        }
    }

    rep.load_seg_count = load_cnt;
    if (load_cnt == 0u)
        return audit_fail(out_report, &rep, 0u, -EBADMSG,
                          "ELF contains zero PT_LOAD segments");
    if (!entry_covered_exec)
        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                          "e_entry not backed by >= 4 identity-mapped bytes in executable PT_LOAD");

    /* Inspect section headers and validate .resource_table if present. */
    if (e_shoff != 0ULL) {
        const uint8_t *sh0 = data + (size_t)e_shoff;
        const uint8_t *shstr = data + (size_t)e_shoff + (size_t)e_shstrndx * ELF_SHDR64_SIZE;
        uint32_t str_type = rd_u32_le(shstr + 4u);
        uint64_t str_off  = rd_u64_le(shstr + 24u);
        uint64_t str_sz   = rd_u64_le(shstr + 32u);
        uint64_t str_end;

        if (rd_u32_le(sh0 + 4u) != ELF_SHT_NULL) {
            set_err(rep.error_detail, "section header [0] must be SHT_NULL");
            if (out_report) *out_report = rep;
            return -EBADMSG;
        }
        if (e_shstrndx != 0u) {
            if (str_type != ELF_SHT_STRTAB ||
                add_overflow_u64(str_off, str_sz, &str_end) ||
                str_end > (uint64_t)len || str_sz == 0ULL) {
                set_err(rep.error_detail, "invalid .shstrtab section header");
                if (out_report) *out_report = rep;
                return -EBADMSG;
            }
        } else {
            str_off = 0ULL;
            str_sz = 0ULL;
        }

        for (i = 1u; i < e_shnum; ++i) {
            const uint8_t *sh = data + (size_t)e_shoff + (size_t)i * ELF_SHDR64_SIZE;
            uint32_t sh_name  = rd_u32_le(sh + 0u);
            uint32_t sh_type  = rd_u32_le(sh + 4u);
            uint64_t sh_flags = rd_u64_le(sh + 8u);
            uint64_t sh_addr  = rd_u64_le(sh + 16u);
            uint64_t sh_off   = rd_u64_le(sh + 24u);
            uint64_t sh_size  = rd_u64_le(sh + 32u);
            uint64_t sh_align = rd_u64_le(sh + 48u);
            uint64_t s_end = 0ULL;

            if (sh_type != ELF_SHT_NOBITS && sh_type != ELF_SHT_NULL) {
                if (add_overflow_u64(sh_off, sh_size, &s_end) || s_end > (uint64_t)len) {
                    set_err(rep.error_detail, "section file range exceeds image size");
                    if (out_report) *out_report = rep;
                    return -EBADMSG;
                }
            }
            if ((sh_flags & ELF_SHF_ALLOC) != 0ULL) {
                if (sh_type == ELF_SHT_NULL)
                    return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                      "SHF_ALLOC section must not be SHT_NULL");
                if ((sh_flags & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) ==
                    (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) {
                    rep.wx_clean = false;
                    return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                      "SHF_ALLOC section violates strict W^X");
                }
                if (sh_type == ELF_SHT_DYNAMIC || sh_type == ELF_SHT_REL || sh_type == ELF_SHT_RELA)
                    return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                      "allocated dynamic/relocation section forbidden in bare-metal R82 ELF");
                if (sh_align != 0ULL && !is_pow2_u64(sh_align))
                    return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                      "SHF_ALLOC section alignment is not power of two");
                if (sh_align > 1ULL && (sh_addr & (sh_align - 1ULL)) != 0ULL)
                    return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                      "SHF_ALLOC section sh_addr misaligned");
                if (sh_size > 0ULL) {
                    uint64_t sh_v_end = 0ULL;
                    bool covered = false;
                    uint32_t sj;
                    if (xring_isp_r82_is_forbidden_mmio(sh_addr, sh_size)) {
                        rep.mmio_clean = false;
                        return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                          "SHF_ALLOC section overlaps forbidden MMIO");
                    }
                    if (add_overflow_u64(sh_addr, sh_size, &sh_v_end) ||
                        xring_isp_r82_check_load_range(sh_addr, sh_size) != 0)
                        return audit_fail(out_report, &rep, load_cnt, -ERANGE,
                                          "SHF_ALLOC section outside rproc-boot-da");
                    for (sj = 0u; sj < load_cnt; ++sj) {
                        if (sh_addr < segs[sj].vaddr || sh_v_end > segs[sj].v_end)
                            continue;
                        if (sh_type != ELF_SHT_NOBITS) {
                            if (sh_v_end > segs[sj].vaddr + segs[sj].filesz ||
                                sh_off < segs[sj].offset || s_end > segs[sj].f_end ||
                                (sh_addr - segs[sj].vaddr) != (sh_off - segs[sj].offset))
                                continue;
                        }
                        if ((sh_flags & ELF_SHF_EXECINSTR) != 0ULL &&
                            ((segs[sj].flags & ELF_PF_X) == 0u || (segs[sj].flags & ELF_PF_W) != 0u)) {
                            rep.wx_clean = false;
                            return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                              "executable section mapped into incompatible PT_LOAD");
                        }
                        if ((sh_flags & ELF_SHF_WRITE) != 0ULL &&
                            ((segs[sj].flags & ELF_PF_W) == 0u || (segs[sj].flags & ELF_PF_X) != 0u)) {
                            rep.wx_clean = false;
                            return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                              "writable section mapped into incompatible PT_LOAD");
                        }
                        covered = true;
                        break;
                    }
                    if (!covered)
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          "SHF_ALLOC section not contained in a single matching PT_LOAD");
                }
            }

            if (str_sz > 0ULL && (uint64_t)sh_name < str_sz) {
                const uint8_t *nm = data + (size_t)str_off + (size_t)sh_name;
                size_t max_nm = (size_t)(str_sz - (uint64_t)sh_name);
                const uint8_t *nul = (const uint8_t *)memchr(nm, '\0', max_nm);
                if (!nul)
                    return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                      "unterminated section name in .shstrtab");
                if ((size_t)(nul - nm) == 15u && memcmp(nm, ".resource_table", 15u) == 0) {
                    uint64_t rsc_f_end = 0ULL;
                    uint64_t rsc_v_end = 0ULL;
                    bool rsc_in_load = false;
                    uint32_t sj;
                    if (rep.has_rsc_table)
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          "duplicate .resource_table section rejected");
                    if (sh_type != ELF_SHT_PROGBITS)
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          ".resource_table must have type SHT_PROGBITS");
                    if ((sh_flags & ELF_SHF_ALLOC) == 0ULL)
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          ".resource_table must have SHF_ALLOC flag");
                    if ((sh_flags & ELF_SHF_EXECINSTR) != 0ULL) {
                        rep.wx_clean = false;
                        return audit_fail(out_report, &rep, load_cnt, -EPERM,
                                          ".resource_table must not be executable");
                    }
                    if (sh_size == 0ULL ||
                        add_overflow_u64(sh_off, sh_size, &rsc_f_end) ||
                        rsc_f_end > (uint64_t)len ||
                        add_overflow_u64(sh_addr, sh_size, &rsc_v_end))
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          ".resource_table offset/size out of bounds");
                    for (sj = 0u; sj < load_cnt; ++sj) {
                        if ((segs[sj].flags & ELF_PF_X) == 0u &&
                            sh_addr >= segs[sj].vaddr &&
                            rsc_v_end <= segs[sj].vaddr + segs[sj].filesz &&
                            sh_off >= segs[sj].offset &&
                            rsc_f_end <= segs[sj].f_end &&
                            (sh_addr - segs[sj].vaddr) == (sh_off - segs[sj].offset)) {
                            rsc_in_load = true;
                            break;
                        }
                    }
                    if (!rsc_in_load)
                        return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                          ".resource_table not contained in a single non-exec PT_LOAD");
                    rep.has_rsc_table = true;
                    rep.rsc_table_size = sh_size;
                    rc = xring_isp_r82_validate_rsc_table(
                        data + (size_t)sh_off,
                        (size_t)sh_size,
                        &rep.rsc);
                    if (rc != 0)
                        return audit_fail(out_report, &rep, load_cnt, rc, rep.rsc.error_detail);
                }
            } else if (str_sz > 0ULL && sh_name != 0u) {
                return audit_fail(out_report, &rep, load_cnt, -EBADMSG,
                                  "sh_name out of .shstrtab bounds");
            }
        }
    }

    if ((flags & XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE) != 0u && !rep.has_rsc_table) {
        set_err(rep.error_detail, "required .resource_table section missing");
        if (out_report) *out_report = rep;
        return -EBADMSG;
    }

    if (out_report)
        *out_report = rep;
    return 0;
}

/* ---------------- Pure-Logic XRISP_NORMAL_BOOT State Machine ------------ */

XRING_ISP_API void xring_isp_r82_fsm_init(
    xring_isp_r82_fsm_t *fsm,
    bool stock_ro_fallback_ready)
{
    if (!fsm)
        return;
    memset(fsm, 0, sizeof(*fsm));
    fsm->state = XRING_ISP_R82_STATE_OFF;
    fsm->active_slot = XRING_ISP_SLOT_STOCK_RO;
    fsm->scene = XRING_ISP_SCENE_NORMAL_BOOT;
    fsm->stock_ro_fallback_ready = stock_ro_fallback_ready;
    fsm->cpu_halted = true;
    fsm->boot_timeout_ms = XRING_ISP_BOOT_TIMEOUT_MS;
    fsm->rpmsg_timeout_ms = XRING_ISP_RPMSG_TIMEOUT_MS;
}

static bool is_valid_fsm_state(xring_isp_r82_state_t st)
{
    return st >= XRING_ISP_R82_STATE_OFF && st <= XRING_ISP_R82_STATE_STOP_DRAIN;
}

static bool is_valid_fw_slot(uint32_t slot)
{
    return slot == XRING_ISP_SLOT_STOCK_RO ||
           slot == XRING_ISP_SLOT_RESEARCH_ISOLATED;
}

XRING_ISP_API int xring_isp_r82_fsm_step(
    xring_isp_r82_fsm_t *fsm,
    const xring_isp_r82_event_arg_t *arg)
{
    xring_isp_r82_fsm_t next;

    if (!fsm || !arg)
        return -EINVAL;
    if (!is_valid_fsm_state(fsm->state) || !is_valid_fw_slot((uint32_t)fsm->active_slot))
        return -EPROTO;
    if (fsm->boot_timeout_ms == 0ULL || fsm->rpmsg_timeout_ms == 0ULL)
        return -EPROTO;
    if (fsm->start_ts_ms > fsm->last_ts_ms ||
        fsm->boot_done_ts_ms > fsm->last_ts_ms ||
        fsm->last_time_sync_ms > fsm->last_ts_ms)
        return -EPROTO;

    /* Anti-clock-poisoning guard: reject non-monotonic timestamps BEFORE any
     * mutation. Also copy *fsm into `next` so illegal transitions cannot alter
     * last_ts_ms or any hardware/audit field. */
    if (arg->now_ms < fsm->last_ts_ms)
        return -EINVAL;

    next = *fsm;

    switch (arg->event) {
    case XRING_ISP_R82_EVT_SELECT_SLOT:
        if (fsm->state != XRING_ISP_R82_STATE_OFF)
            return -EBUSY;
        if (!is_valid_fw_slot(arg->target_slot))
            return -EINVAL;
        if (arg->target_slot == XRING_ISP_SLOT_RESEARCH_ISOLATED) {
            if (!fsm->stock_ro_fallback_ready)
                return -EPERM; /* Refuse research slot without verified stock RO fallback */
            if (fsm->rollback_latched)
                return -EPERM; /* Must explicitly acknowledge via ROLLBACK_STOCK first */
        }
        /* NOTE: Selecting STOCK_RO intentionally preserves rollback_latched so
         * only an explicit operator ROLLBACK_STOCK acknowledgement clears it. */
        next.active_slot = (xring_isp_fw_slot_t)arg->target_slot;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_ROLLBACK_STOCK:
        if (fsm->state != XRING_ISP_R82_STATE_OFF)
            return -EBUSY;
        if (!fsm->stock_ro_fallback_ready)
            return -EPERM;
        next.active_slot = XRING_ISP_SLOT_STOCK_RO;
        next.rollback_latched = false;
        next.last_error = 0u;
        memset(next.active_fw_sha256, 0, sizeof(next.active_fw_sha256));
        next.boot_addr = 0ULL;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_POWER_ON_REQ:
        if (fsm->state != XRING_ISP_R82_STATE_OFF)
            return -EBUSY;
        if (is_tee_secure_scene(arg->scene))
            return -EPERM; /* Tier 5 MiTEE secure attach scenes are permanently forbidden */
        if (!is_valid_normal_scene(arg->scene))
            return -EINVAL;
        if (fsm->active_slot == XRING_ISP_SLOT_RESEARCH_ISOLATED &&
            (!fsm->stock_ro_fallback_ready || fsm->rollback_latched))
            return -EPERM;
        next.state = XRING_ISP_R82_STATE_POWER_ON;
        next.scene = arg->scene;
        next.regulators_on = true;
        next.clocks_on = true;
        next.smmu_on = true;
        next.r82_dereset = false;
        next.cpu_halted = true;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.wfi_requested = false;
        next.last_error = 0u;
        next.boot_addr = 0ULL;
        memset(next.active_fw_sha256, 0, sizeof(next.active_fw_sha256));
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_ELF_AUDIT_OK: {
        bool non_zero_hash = false;
        unsigned k;
        if (fsm->state != XRING_ISP_R82_STATE_POWER_ON)
            return -EBUSY;
        if (xring_isp_r82_check_boot_addr(arg->boot_addr, false, NULL, NULL) != 0)
            return -ERANGE;
        for (k = 0u; k < XRING_ISP_SHA256_BYTES; ++k) {
            if (arg->fw_sha256[k] != 0u) {
                non_zero_hash = true;
                break;
            }
        }
        if (!non_zero_hash)
            return -EINVAL;
        next.state = XRING_ISP_R82_STATE_ELF_VALIDATED;
        next.boot_addr = arg->boot_addr;
        memcpy(next.active_fw_sha256, arg->fw_sha256, XRING_ISP_SHA256_BYTES);
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;
    }

    case XRING_ISP_R82_EVT_ELF_AUDIT_FAIL:
        if (fsm->state != XRING_ISP_R82_STATE_POWER_ON)
            return -EBUSY;
        /* Fail-closed: power off immediately and revert research slot to stock RO. */
        next.state = XRING_ISP_R82_STATE_OFF;
        next.regulators_on = false;
        next.clocks_on = false;
        next.smmu_on = false;
        next.r82_dereset = false;
        next.cpu_halted = true;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.wfi_requested = false;
        next.boot_addr = 0ULL;
        next.scene = XRING_ISP_SCENE_NORMAL_BOOT;
        memset(next.active_fw_sha256, 0, sizeof(next.active_fw_sha256));
        next.last_error = (arg->error_code != 0u) ? arg->error_code : (uint32_t)EBADMSG;
        if (fsm->active_slot == XRING_ISP_SLOT_RESEARCH_ISOLATED) {
            next.active_slot = XRING_ISP_SLOT_STOCK_RO;
            next.rollback_latched = true;
            sat_inc_u32(&next.rollback_count);
        }
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_RPROC_START_OK:
        if (fsm->state != XRING_ISP_R82_STATE_ELF_VALIDATED)
            return -EBUSY;
        next.state = XRING_ISP_R82_STATE_RPROC_STARTED;
        next.r82_dereset = true;
        next.cpu_halted = false;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.start_ts_ms = arg->now_ms;
        next.last_time_sync_ms = arg->now_ms;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_MBOX_BOOT_DONE:
        if (fsm->state != XRING_ISP_R82_STATE_RPROC_STARTED || fsm->boot_done)
            return -EBUSY;
        if (arg->now_ms - fsm->start_ts_ms > fsm->boot_timeout_ms)
            return -ETIMEDOUT;
        next.boot_done = true;
        next.boot_done_ts_ms = arg->now_ms;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_RPMSG_EPT_READY:
        if (fsm->state != XRING_ISP_R82_STATE_RPROC_STARTED)
            return -EBUSY;
        if (!fsm->boot_done)
            return -EPROTO; /* Must observe MBOX_BOOT_DONE before rpmsg-isp ready */
        if (arg->now_ms - fsm->boot_done_ts_ms > fsm->rpmsg_timeout_ms)
            return -ETIMEDOUT;
        next.state = XRING_ISP_R82_STATE_RPMSG_READY;
        next.rpmsg_announced = true;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.boot_count);
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_TIME_SYNC_TICK:
        if (fsm->state != XRING_ISP_R82_STATE_RPROC_STARTED &&
            fsm->state != XRING_ISP_R82_STATE_RPMSG_READY)
            return -EBUSY;
        if (arg->now_ms - fsm->last_time_sync_ms < XRING_ISP_TIME_SYNC_INTERVAL_MS)
            return -EAGAIN;
        next.last_time_sync_ms = arg->now_ms;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.time_sync_count);
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_MBOX_BOOT_FAIL:
    case XRING_ISP_R82_EVT_WATCHDOG_TMO:
        if (fsm->state != XRING_ISP_R82_STATE_RPROC_STARTED &&
            fsm->state != XRING_ISP_R82_STATE_RPMSG_READY)
            return -EBUSY;
        next.state = XRING_ISP_R82_STATE_STOP_DRAIN;
        next.cpu_halted = true;
        next.wfi_requested = true;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.last_error = (arg->error_code != 0u)
            ? arg->error_code
            : (uint32_t)((arg->event == XRING_ISP_R82_EVT_WATCHDOG_TMO) ? ETIMEDOUT : EIO);
        if (fsm->active_slot == XRING_ISP_SLOT_RESEARCH_ISOLATED) {
            next.active_slot = XRING_ISP_SLOT_STOCK_RO;
            next.rollback_latched = true;
            sat_inc_u32(&next.rollback_count);
        }
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_STOP_REQ:
        if (fsm->state != XRING_ISP_R82_STATE_POWER_ON &&
            fsm->state != XRING_ISP_R82_STATE_ELF_VALIDATED &&
            fsm->state != XRING_ISP_R82_STATE_RPROC_STARTED &&
            fsm->state != XRING_ISP_R82_STATE_RPMSG_READY)
            return -EBUSY;
        next.wfi_requested = (fsm->state == XRING_ISP_R82_STATE_RPROC_STARTED ||
                              fsm->state == XRING_ISP_R82_STATE_RPMSG_READY);
        next.state = XRING_ISP_R82_STATE_STOP_DRAIN;
        next.cpu_halted = true;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    case XRING_ISP_R82_EVT_DRAIN_COMPLETE:
        if (fsm->state != XRING_ISP_R82_STATE_STOP_DRAIN)
            return -EBUSY;
        next.state = XRING_ISP_R82_STATE_OFF;
        next.regulators_on = false;
        next.clocks_on = false;
        next.smmu_on = false;
        next.r82_dereset = false;
        next.cpu_halted = true;
        next.boot_done = false;
        next.rpmsg_announced = false;
        next.wfi_requested = false;
        next.boot_addr = 0ULL;
        next.scene = XRING_ISP_SCENE_NORMAL_BOOT;
        memset(next.active_fw_sha256, 0, sizeof(next.active_fw_sha256));
        next.last_ts_ms = arg->now_ms;
        sat_inc_u32(&next.transition_count);
        break;

    default:
        return -EINVAL;
    }

    *fsm = next;
    return 0;
}

XRING_ISP_API const char *xring_isp_r82_state_name(xring_isp_r82_state_t st)
{
    switch (st) {
    case XRING_ISP_R82_STATE_OFF:           return "OFF";
    case XRING_ISP_R82_STATE_POWER_ON:      return "POWER_ON";
    case XRING_ISP_R82_STATE_ELF_VALIDATED: return "ELF_VALIDATED";
    case XRING_ISP_R82_STATE_RPROC_STARTED: return "RPROC_STARTED";
    case XRING_ISP_R82_STATE_RPMSG_READY:   return "RPMSG_READY";
    case XRING_ISP_R82_STATE_STOP_DRAIN:    return "STOP_DRAIN";
    default:                                return "UNKNOWN";
    }
}

XRING_ISP_API const char *xring_isp_r82_slot_name(xring_isp_fw_slot_t slot)
{
    switch (slot) {
    case XRING_ISP_SLOT_STOCK_RO:          return "stock_ro";
    case XRING_ISP_SLOT_RESEARCH_ISOLATED: return "research_isolated";
    default:                               return "unknown";
    }
}

XRING_ISP_API const char *xring_isp_r82_scene_name(uint32_t scene)
{
    switch (scene) {
    case XRING_ISP_SCENE_NORMAL_BOOT:     return "norm";
    case XRING_ISP_SCENE_SAFE_FACE_BOOT:  return "face_tee";
    case XRING_ISP_SCENE_SAFE_AON_BOOT:   return "aon_tee";
    case XRING_ISP_SCENE_SHAKE_BOOT:      return "shake";
    case XRING_ISP_SCENE_NSAFE_FACE_BOOT: return "nsface";
    default:                              return "unknown";
    }
}
