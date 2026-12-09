/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * [ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]
 *
 * main.c - Minimal freestanding dual Cortex-R82 research stub containing:
 *   1. A byte-exact 248-byte .resource_table matching open-source
 *      cam_rproc/xrisp_rproc_rsc.c (ramlog + rpmsg-isp 2-vring vdev).
 *   2. A pure-RAM self-check updating an internal status structure.
 *   3. An infinite low-power WFI idle loop.
 *
 * ZERO vendor code, ZERO MMIO register writes, ZERO EL2/EL3 instructions.
 */

#include <stddef.h>
#include <stdint.h>

#define STUB_RSC_VENDOR_RAMLOG 128u
#define STUB_RSC_VENDOR_VDEV   129u
#define STUB_RSC_ADDR_ANY      0xFFFFFFFFu
#define STUB_VIRTIO_ID_RPMSG   7u
#define STUB_VIRTIO_RPMSG_F_NS 0u

struct __attribute__((packed)) stub_rsc_hdr_tbl {
    uint32_t ver;
    uint32_t num;
    uint32_t reserved[2];
};

struct __attribute__((packed)) stub_fw_rsc_hdr {
    uint32_t type;
};

struct __attribute__((packed)) stub_fw_rsc_trace {
    uint32_t da;
    uint32_t len;
    uint32_t reserved;
    uint8_t  name[32];
};

struct __attribute__((packed)) stub_fw_rsc_vdev {
    uint32_t id;
    uint32_t notifyid;
    uint32_t dfeatures;
    uint32_t gfeatures;
    uint32_t config_len;
    uint8_t  status;
    uint8_t  num_of_vrings;
    uint8_t  reserved[2];
};

struct __attribute__((packed)) stub_fw_rsc_vdev_vring {
    uint32_t da;
    uint32_t align;
    uint32_t num;
    uint32_t notifyid;
    uint32_t pa;
};

struct __attribute__((packed)) stub_fw_rsc_config {
    uint32_t h2r_buf_size;
    uint32_t r2h_buf_size;
    uint32_t reserved[14];
};

struct __attribute__((packed)) stub_fw_rsc_vdev_buffer {
    uint32_t da;
    uint32_t pa;
    uint32_t len;
    uint32_t reserved[2];
};

struct __attribute__((packed)) stub_fw_rsc_bd_info {
    uint32_t mcu_clock;
    uint32_t uart_clock;
    uint32_t timer_clock;
    uint64_t time_offset;
};

struct __attribute__((aligned(8))) stub_xrisp_rsc_table {
    struct stub_rsc_hdr_tbl        rsc_tbl_hdr;
    uint32_t                       offset[2];
    struct stub_fw_rsc_hdr         log_trace_hdr;
    struct stub_fw_rsc_trace       log_trace;
    struct stub_fw_rsc_hdr         rpmsg_vdev_hdr;
    struct stub_fw_rsc_vdev        rpmsg_vdev;
    struct stub_fw_rsc_vdev_vring  rpmsg_vring0;
    struct stub_fw_rsc_vdev_vring  rpmsg_vring1;
    struct stub_fw_rsc_config      config;
    struct stub_fw_rsc_vdev_buffer rpmsg_vbuffer;
    struct stub_fw_rsc_bd_info     bd_info;
};

_Static_assert(sizeof(struct stub_xrisp_rsc_table) == 248u,
               "stub_xrisp_rsc_table must be exactly 248 bytes");
_Static_assert(offsetof(struct stub_xrisp_rsc_table, log_trace_hdr) == 0x18u,
               "log_trace_hdr offset must be 0x18");
_Static_assert(offsetof(struct stub_xrisp_rsc_table, rpmsg_vdev_hdr) == 0x48u,
               "rpmsg_vdev_hdr offset must be 0x48");
_Static_assert(offsetof(struct stub_xrisp_rsc_table, rpmsg_vbuffer) == 0xCCu,
               "rpmsg_vbuffer offset must be 0xCC");
_Static_assert(offsetof(struct stub_xrisp_rsc_table, bd_info) == 0xE0u,
               "bd_info offset must be 0xE0");

__attribute__((section(".resource_table"), used, aligned(8)))
const struct stub_xrisp_rsc_table xrisp_research_rsc_table = {
    .rsc_tbl_hdr = {
        .ver = 1u,
        .num = 2u,
        .reserved = { 0u, 0u },
    },
    .offset = {
        (uint32_t)offsetof(struct stub_xrisp_rsc_table, log_trace_hdr),
        (uint32_t)offsetof(struct stub_xrisp_rsc_table, rpmsg_vdev_hdr),
    },
    .log_trace_hdr = { .type = STUB_RSC_VENDOR_RAMLOG },
    .log_trace = {
        .da = STUB_RSC_ADDR_ANY,
        .len = 0u,
        .reserved = 0u,
        .name = "ramlog",
    },
    .rpmsg_vdev_hdr = { .type = STUB_RSC_VENDOR_VDEV },
    .rpmsg_vdev = {
        .id = STUB_VIRTIO_ID_RPMSG,
        .notifyid = 31u,
        .dfeatures = (1u << STUB_VIRTIO_RPMSG_F_NS),
        .gfeatures = 0u,
        .config_len = 8u,
        .status = 0u,
        .num_of_vrings = 2u,
        .reserved = { 0u, 0u },
    },
    .rpmsg_vring0 = {
        .da = STUB_RSC_ADDR_ANY,
        .align = 64u,
        .num = 128u,
        .notifyid = STUB_RSC_ADDR_ANY,
        .pa = 0u,
    },
    .rpmsg_vring1 = {
        .da = STUB_RSC_ADDR_ANY,
        .align = 64u,
        .num = 128u,
        .notifyid = STUB_RSC_ADDR_ANY,
        .pa = 0u,
    },
    .config = { 0u, 0u, { 0u } },
    .rpmsg_vbuffer = {
        .da = STUB_RSC_ADDR_ANY,
        .pa = STUB_RSC_ADDR_ANY,
        .len = 0u,
        .reserved = { 0u, 0u },
    },
    .bd_info = {
        .mcu_clock = STUB_RSC_ADDR_ANY,
        .uart_clock = STUB_RSC_ADDR_ANY,
        .timer_clock = STUB_RSC_ADDR_ANY,
        .time_offset = 0ULL,
    },
};

__attribute__((section(".rodata.banner"), used, aligned(8)))
const char xrisp_research_banner[] =
    "[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware] XRING-O1-R82-STUB";

struct stub_status_ram {
    uint32_t magic;       /* 'X' 'R' '8' '2' = 0x32385258 */
    uint32_t version;
    uint32_t rsc_bytes;
    uint32_t selftest_ok;
    uint32_t wfi_cycles;
};

static volatile struct stub_status_ram g_stub_status;

void xring_r82_stub_main(void)
{
    const volatile struct stub_xrisp_rsc_table *rsc = &xrisp_research_rsc_table;
    const volatile char *banner = xrisp_research_banner;
    uint32_t ok = 1u;

    /* Pure-RAM self-check via volatile pointers so -O2 performs genuine loads
     * from .resource_table and .rodata.banner; zero hardware MMIO writes. */
    if (rsc->rsc_tbl_hdr.ver != 1u ||
        rsc->rsc_tbl_hdr.num != 2u ||
        rsc->rpmsg_vdev.id != STUB_VIRTIO_ID_RPMSG ||
        rsc->rpmsg_vdev.num_of_vrings != 2u ||
        banner[0] != '[') {
        ok = 0u;
    }

    g_stub_status.magic = 0x32385258u;
    g_stub_status.version = 1u;
    g_stub_status.rsc_bytes = (uint32_t)sizeof(xrisp_research_rsc_table);
    g_stub_status.selftest_ok = ok;

    for (;;) {
        g_stub_status.wfi_cycles = g_stub_status.wfi_cycles + 1u;
        __asm__ volatile("dsb sy\n\twfi" ::: "memory");
    }
}
