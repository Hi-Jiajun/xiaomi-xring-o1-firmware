/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_r82.h - [ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]
 *
 * Independent static ELFCLASS64 security auditor, remoteproc .resource_table
 * verifier, and pure-logic XRISP_NORMAL_BOOT handshake state machine derived
 * strictly from the open-source XRING O1 cam_rproc driver and DTS map.
 */
#ifndef XRING_ISP_R82_H
#define XRING_ISP_R82_H

#include "xring_isp_io.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified ELF64 identification constants. */
#define XRING_ISP_ELF_EM_AARCH64            183u
#define XRING_ISP_R82_MAX_PT_LOAD           16u
#define XRING_ISP_R82_MAX_RSC_ENTRIES       16u

/* Verified xrisp_rproc device-address (IOVA) regions (xrisp_rproc.h & DTS). */
#define XRING_ISP_R82_LOW_GUARD_BASE        0x00000000ULL
#define XRING_ISP_R82_LOW_GUARD_SIZE        0x00100000ULL /* 1 MiB */

#define XRING_ISP_R82_BOOT_ADDR             0x80000000ULL
#define XRING_ISP_R82_BOOT_REGION_SIZE      0x05C00000ULL /* 92 MiB (rproc-boot-da) */
/* xrisp_rproc_da_to_va() enforces strict `da + len < base + size`! */
#define XRING_ISP_R82_BOOT_STRICT_END       (XRING_ISP_R82_BOOT_ADDR + XRING_ISP_R82_BOOT_REGION_SIZE)
#define XRING_ISP_R82_DEFAULT_MAX_MEM       (16ULL * 1024ULL * 1024ULL)
#define XRING_ISP_R82_HARD_MAX_MEM          (XRING_ISP_R82_BOOT_REGION_SIZE - 1ULL)

#define XRING_ISP_R82_RAMLOG_DA             0x86000000ULL
#define XRING_ISP_R82_RAMLOG_SIZE           0x00300000ULL /* 3 MiB */

#define XRING_ISP_R82_DFX_DA                0x86C00000ULL
#define XRING_ISP_R82_DFX_PA                0x4370C000ULL /* DFX_MEM_ISP_ADDR */
#define XRING_ISP_R82_DFX_SIZE              0x00040000ULL /* 256 KiB */

#define XRING_ISP_R82_RSC_ADDR              0x87800000ULL
#define XRING_ISP_R82_RSC_SIZE              0x00001000ULL /* 4 KiB */
#define XRING_ISP_R82_VDEV_BUF_DA           0x87800000ULL
#define XRING_ISP_R82_VDEV_BUF_SIZE         0x00100000ULL /* 1 MiB */
#define XRING_ISP_R82_VRING0_DA             0x87900000ULL
#define XRING_ISP_R82_VRING0_SIZE           0x00080000ULL /* 512 KiB */
#define XRING_ISP_R82_VRING1_DA             0x87980000ULL
#define XRING_ISP_R82_VRING1_SIZE           0x00080000ULL /* 512 KiB */

#define XRING_ISP_R82_FW_BUF_DA             0x88000000ULL
#define XRING_ISP_R82_FW_BUF_SIZE           0x20000000ULL /* 512 MiB */
#define XRING_ISP_R82_NPUOCM_DA             0xA8000000ULL
#define XRING_ISP_R82_NPUOCM_PA             0xE9820000ULL
#define XRING_ISP_R82_NPUOCM_R82PA          0x840000000ULL
#define XRING_ISP_R82_NPUOCM_SIZE           0x00440000ULL /* 4.25 MiB */
#define XRING_ISP_R82_IRAM_PA               0xE50C0000ULL
#define XRING_ISP_R82_IRAM_DA               0xF0000000ULL
#define XRING_ISP_R82_IRAM_SIZE             0x00080000ULL /* 512 KiB */

/* High-risk SoC MMIO guard window (encompasses LPIS_ACTRL 0xE1508000,
 * ISP_SC 0xE5000000, ISP_CRG 0xE5001000, ISP_MCU_CTRL 0xE508A000,
 * IRAM 0xE50C0000, CMD_DMA 0xE5100000, M2_CRG 0xE5609000, M2_CTRL 0xE5800000,
 * HPC 0xE9000000..0xE9FFFFFF, PERI_CRG 0xEC001000, PCTRL 0xEC002000). */
#define XRING_ISP_MMIO_GUARD_START          0xE0000000ULL
#define XRING_ISP_MMIO_GUARD_END            0xFFFFFFFFULL
#define XRING_ISP_IOVA_32BIT_LIMIT          0x100000000ULL

/* Verified Linux / XRING remoteproc resource types. */
#define XRING_ISP_RSC_CARVEOUT              0u
#define XRING_ISP_RSC_DEVMEM                1u
#define XRING_ISP_RSC_TRACE                 2u
#define XRING_ISP_RSC_VDEV                  3u
#define XRING_ISP_RSC_VENDOR_RAMLOG         128u /* RSC_VENDOR_START */
#define XRING_ISP_RSC_VENDOR_VDEV           129u /* RSC_VENDOR_START + 1 */
#define XRING_ISP_RSC_ADDR_ANY              0xFFFFFFFFu

#define XRING_ISP_VIRTIO_ID_RPMSG           7u
#define XRING_ISP_VIRTIO_RPMSG_F_NS         0u
#define XRING_ISP_RPMSG_MAX_BUFS            512u
#define XRING_ISP_RPMSG_MAX_BUF_SIZE        512u
#define XRING_ISP_RPMSG_MAX_VRINGS          2u
#define XRING_ISP_RPMSG_CHANNEL_NAME        "rpmsg-isp"
#define XRING_ISP_IPC_CHANNEL_ID            6u /* IPC_VC_PERI_NS_AP_ISP_CAMERA */

/* Verified timeouts and intervals (xrisp_rproc.h). */
#define XRING_ISP_BOOT_TIMEOUT_MS           1000ULL
#define XRING_ISP_RPMSG_TIMEOUT_MS          1000ULL
#define XRING_ISP_SERVICE_TIMEOUT_MS        800ULL
#define XRING_ISP_TIME_SYNC_INTERVAL_MS     180000ULL

/* Verified BL31 SMC FIDs (bl31_smc_id.h, BL31_ISP_GROUP = 0x0F). */
#define XRING_ISP_FID_READ_REG              0xC3000F00u
#define XRING_ISP_FID_WRITE_REG             0xC3000F01u
#define XRING_ISP_FID_DMA_RESET             0xC3000F02u

/* Verified boot scenes (platform/O1/xrisp.h). */
typedef enum {
    XRING_ISP_SCENE_NORMAL_BOOT     = 0,
    XRING_ISP_SCENE_SAFE_FACE_BOOT  = 1, /* TEE Tier 5 redline - forbidden */
    XRING_ISP_SCENE_SAFE_AON_BOOT   = 2, /* TEE Tier 5 redline - forbidden */
    XRING_ISP_SCENE_SHAKE_BOOT      = 3,
    XRING_ISP_SCENE_NSAFE_FACE_BOOT = 4
} xring_isp_boot_scene_t;

/* Verified mailbox message types (xrisp_rproc_api.h). */
typedef enum {
    XRING_ISP_MBOX_INVALID             = 0,
    XRING_ISP_MBOX_BOOT_DONE           = 1,
    XRING_ISP_MBOX_BOOT_FAIL           = 2,
    XRING_ISP_MBOX_KICK                = 3,
    XRING_ISP_MBOX_SET_MPU_REGION      = 4,
    XRING_ISP_MBOX_SET_MPU_REGION_DONE = 5,
    XRING_ISP_MBOX_SET_WFI             = 6,
    XRING_ISP_MBOX_TIME_SYNC           = 7
} xring_isp_mbox_msg_type_t;

/* Byte-exact Linux/XRING remoteproc resource table wire structures. */
typedef struct __attribute__((packed)) {
    uint32_t ver;
    uint32_t num;
    uint32_t reserved[2];
} xring_isp_rsc_table_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t type;
} xring_isp_fw_rsc_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t da;
    uint32_t pa;
    uint32_t len;
    uint32_t flags;
    uint32_t reserved;
    uint8_t  name[32];
} xring_isp_fw_rsc_carveout_t;

typedef struct __attribute__((packed)) {
    uint32_t da;
    uint32_t pa;
    uint32_t len;
    uint32_t flags;
    uint32_t reserved;
    uint8_t  name[32];
} xring_isp_fw_rsc_devmem_t;

typedef struct __attribute__((packed)) {
    uint32_t da;
    uint32_t len;
    uint32_t reserved;
    uint8_t  name[32];
} xring_isp_fw_rsc_trace_t;

typedef struct __attribute__((packed)) {
    uint32_t da;
    uint32_t align;
    uint32_t num;
    uint32_t notifyid;
    uint32_t pa;
} xring_isp_fw_rsc_vdev_vring_t;

typedef struct __attribute__((packed)) {
    uint32_t id;
    uint32_t notifyid;
    uint32_t dfeatures;
    uint32_t gfeatures;
    uint32_t config_len;
    uint8_t  status;
    uint8_t  num_of_vrings;
    uint8_t  reserved[2];
} xring_isp_fw_rsc_vdev_t;

typedef struct __attribute__((packed)) {
    uint32_t h2r_buf_size;
    uint32_t r2h_buf_size;
    uint32_t reserved[14];
} xring_isp_fw_rsc_config_t;

typedef struct __attribute__((packed)) {
    uint32_t da;
    uint32_t pa;
    uint32_t len;
    uint32_t reserved[2];
} xring_isp_fw_rsc_vdev_buffer_t;

typedef struct __attribute__((packed)) {
    uint32_t mcu_clock;
    uint32_t uart_clock;
    uint32_t timer_clock;
    uint64_t time_offset;
} xring_isp_fw_rsc_bd_info_t;

typedef struct __attribute__((aligned(8))) {
    xring_isp_rsc_table_hdr_t      rsc_tbl_hdr;
    uint32_t                       offset[2];
    xring_isp_fw_rsc_hdr_t         log_trace_hdr;
    xring_isp_fw_rsc_trace_t       log_trace;
    xring_isp_fw_rsc_hdr_t         rpmsg_vdev_hdr;
    xring_isp_fw_rsc_vdev_t        rpmsg_vdev;
    xring_isp_fw_rsc_vdev_vring_t  rpmsg_vring0;
    xring_isp_fw_rsc_vdev_vring_t  rpmsg_vring1;
    xring_isp_fw_rsc_config_t      config;
    xring_isp_fw_rsc_vdev_buffer_t rpmsg_vbuffer;
    xring_isp_fw_rsc_bd_info_t     bd_info;
} xring_isp_rproc_rsc_table_t;

_Static_assert(sizeof(xring_isp_rsc_table_hdr_t) == 16u, "rsc_table_hdr must be 16B");
_Static_assert(sizeof(xring_isp_fw_rsc_hdr_t) == 4u, "fw_rsc_hdr must be 4B");
_Static_assert(sizeof(xring_isp_fw_rsc_carveout_t) == 52u, "fw_rsc_carveout must be 52B");
_Static_assert(sizeof(xring_isp_fw_rsc_devmem_t) == 52u, "fw_rsc_devmem must be 52B");
_Static_assert(sizeof(xring_isp_fw_rsc_trace_t) == 44u, "fw_rsc_trace must be 44B");
_Static_assert(sizeof(xring_isp_fw_rsc_vdev_t) == 24u, "fw_rsc_vdev must be 24B");
_Static_assert(sizeof(xring_isp_fw_rsc_vdev_vring_t) == 20u, "fw_rsc_vdev_vring must be 20B");
_Static_assert(sizeof(xring_isp_fw_rsc_config_t) == 64u, "fw_rsc_config must be 64B");
_Static_assert(sizeof(xring_isp_fw_rsc_vdev_buffer_t) == 20u, "fw_rsc_vdev_buffer must be 20B");
_Static_assert(sizeof(xring_isp_fw_rsc_bd_info_t) == 20u, "fw_rsc_bd_info must be 20B");
_Static_assert(sizeof(xring_isp_rproc_rsc_table_t) == 248u, "xrisp_rproc_rsc_table must be 248B");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, offset) == 0x10u, "offset @ 0x10");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, log_trace_hdr) == 0x18u, "log_trace_hdr @ 0x18");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, log_trace) == 0x1Cu, "log_trace @ 0x1C");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vdev_hdr) == 0x48u, "rpmsg_vdev_hdr @ 0x48");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vdev) == 0x4Cu, "rpmsg_vdev @ 0x4C");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vring0) == 0x64u, "rpmsg_vring0 @ 0x64");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vring1) == 0x78u, "rpmsg_vring1 @ 0x78");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, config) == 0x8Cu, "config @ 0x8C");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, rpmsg_vbuffer) == 0xCCu, "rpmsg_vbuffer @ 0xCC");
_Static_assert(offsetof(xring_isp_rproc_rsc_table_t, bd_info) == 0xE0u, "bd_info @ 0xE0");

/* Firmware audit policy flags. */
#define XRING_ISP_R82_AUDIT_STRICT               0x00000000u
#define XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE    0x00000001u
#define XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN        0x00000002u /* RO stock flat binary check */
#define XRING_ISP_R82_AUDIT_ALLOW_ANY_BOOT_OFF   0x00000004u /* allow entry != 0x80000000 inside boot region */
#define XRING_ISP_R82_AUDIT_VALID_FLAGS          (XRING_ISP_R82_AUDIT_REQUIRE_RSC_TABLE | \
                                                  XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN | \
                                                  XRING_ISP_R82_AUDIT_ALLOW_ANY_BOOT_OFF)

typedef enum {
    XRING_ISP_FW_FMT_UNKNOWN    = 0,
    XRING_ISP_FW_FMT_ELF64      = 1,
    XRING_ISP_FW_FMT_RAW_BIN    = 2,
    XRING_ISP_FW_FMT_XRING_CONT = 3 /* Forbidden Tier 4/5 signed/encrypted container */
} xring_isp_fw_format_t;

typedef struct {
    uint64_t max_mem_bytes; /* 0 = default 16 MiB; hard capped at 0x5BFFFFF */
    uint32_t audit_flags;   /* XRING_ISP_R82_AUDIT_* */
} xring_isp_r82_policy_t;

typedef struct {
    uint32_t version;
    uint32_t entry_count;
    uint32_t carveout_count;
    uint32_t trace_count;
    uint32_t vdev_count;
    uint32_t total_vrings;
    bool     is_xring_layout;
    char     error_detail[128];
} xring_isp_rsc_report_t;

typedef struct {
    uint32_t format; /* xring_isp_fw_format_t */
    uint8_t  elf_class;
    uint16_t elf_type;
    uint16_t machine;
    uint64_t entry;
    uint32_t rvbar_low;
    uint32_t rvbar_high;
    uint16_t phnum;
    uint16_t shnum;
    uint32_t load_seg_count;
    uint64_t total_filesz;
    uint64_t total_memsz;
    uint64_t min_vaddr;
    uint64_t max_vaddr_end;
    uint64_t file_size;
    bool     has_rsc_table;
    uint64_t rsc_table_size;
    bool     mmio_clean;
    bool     wx_clean;
    uint32_t image_crc32;
    uint8_t  image_sha256[XRING_ISP_SHA256_BYTES];
    xring_isp_rsc_report_t rsc;
    char     error_detail[128];
} xring_isp_r82_audit_report_t;

/* Pure-logic XRISP_NORMAL_BOOT isolated handshake state machine. */
typedef enum {
    XRING_ISP_R82_STATE_OFF           = 0,
    XRING_ISP_R82_STATE_POWER_ON      = 1,
    XRING_ISP_R82_STATE_ELF_VALIDATED = 2,
    XRING_ISP_R82_STATE_RPROC_STARTED = 3,
    XRING_ISP_R82_STATE_RPMSG_READY   = 4,
    XRING_ISP_R82_STATE_STOP_DRAIN    = 5
} xring_isp_r82_state_t;

typedef enum {
    XRING_ISP_SLOT_STOCK_RO          = 0, /* Read-only /vendor/firmware/isp_firmware (fallback /odm/firmware/isp_firmware) */
    XRING_ISP_SLOT_RESEARCH_ISOLATED = 1  /* Ephemeral research override (never persistent) */
} xring_isp_fw_slot_t;

typedef enum {
    XRING_ISP_R82_EVT_POWER_ON_REQ    = 1,
    XRING_ISP_R82_EVT_ELF_AUDIT_OK    = 2,
    XRING_ISP_R82_EVT_ELF_AUDIT_FAIL  = 3,
    XRING_ISP_R82_EVT_RPROC_START_OK  = 4,
    XRING_ISP_R82_EVT_MBOX_BOOT_DONE  = 5,
    XRING_ISP_R82_EVT_MBOX_BOOT_FAIL  = 6,
    XRING_ISP_R82_EVT_RPMSG_EPT_READY = 7,
    XRING_ISP_R82_EVT_TIME_SYNC_TICK  = 8,
    XRING_ISP_R82_EVT_WATCHDOG_TMO    = 9,
    XRING_ISP_R82_EVT_STOP_REQ        = 10,
    XRING_ISP_R82_EVT_DRAIN_COMPLETE  = 11,
    XRING_ISP_R82_EVT_SELECT_SLOT     = 12,
    XRING_ISP_R82_EVT_ROLLBACK_STOCK  = 13
} xring_isp_r82_event_t;

typedef struct {
    xring_isp_r82_event_t event;
    uint64_t              now_ms;
    uint32_t              scene;       /* Used by POWER_ON_REQ */
    uint32_t              target_slot; /* Used by SELECT_SLOT */
    uint64_t              boot_addr;   /* Used by ELF_AUDIT_OK */
    uint8_t               fw_sha256[XRING_ISP_SHA256_BYTES]; /* Used by ELF_AUDIT_OK */
    uint32_t              error_code;  /* Optional diagnostic on fail events */
} xring_isp_r82_event_arg_t;

typedef struct {
    xring_isp_r82_state_t state;
    xring_isp_fw_slot_t   active_slot;
    uint32_t              scene;
    bool                  stock_ro_fallback_ready;
    bool                  rollback_latched;
    bool                  regulators_on;
    bool                  clocks_on;
    bool                  smmu_on;
    bool                  r82_dereset;
    bool                  cpu_halted;
    bool                  boot_done;
    bool                  rpmsg_announced;
    bool                  wfi_requested;
    uint64_t              boot_addr;
    uint64_t              last_ts_ms;
    uint64_t              start_ts_ms;
    uint64_t              boot_done_ts_ms;
    uint64_t              last_time_sync_ms;
    uint64_t              boot_timeout_ms;
    uint64_t              rpmsg_timeout_ms;
    uint32_t              transition_count;
    uint32_t              boot_count;
    uint32_t              rollback_count;
    uint32_t              time_sync_count;
    uint32_t              last_error;
    uint8_t               active_fw_sha256[XRING_ISP_SHA256_BYTES];
} xring_isp_r82_fsm_t;

/* Populate a reference 248-byte XRING xrisp_rproc_rsc_table matching xrisp_rproc_rsc.c. */
XRING_ISP_API void xring_isp_r82_init_default_rsc_table(xring_isp_rproc_rsc_table_t *out_tbl);

/* Check whether [addr, addr + size) overlaps any forbidden SoC MMIO range
 * (returns true if forbidden or on wraparound / size == 0). */
XRING_ISP_API bool xring_isp_r82_is_forbidden_mmio(uint64_t addr, uint64_t size);

/* Validate that a loadable firmware segment [addr, addr + size) fits strictly
 * inside rproc-boot-da (0x80000000 .. 0x85BFFFFF, strict `< 0x85C00000` per
 * xrisp_rproc_da_to_va) with zero 64-bit wraparound and zero MMIO overlap. */
XRING_ISP_API int xring_isp_r82_check_load_range(uint64_t addr, uint64_t size);

/* Compute and validate RVBAR_LOW/HIGH encodings for a boot address. */
XRING_ISP_API int xring_isp_r82_check_boot_addr(
    uint64_t boot_addr,
    bool allow_nonzero_offset,
    uint32_t *out_rvbar_low,
    uint32_t *out_rvbar_high);

/* Validate a Linux/XRING remoteproc .resource_table payload (fail-closed). */
XRING_ISP_API int xring_isp_r82_validate_rsc_table(
    const uint8_t *data,
    size_t len,
    xring_isp_rsc_report_t *out_report);

/* Compute VirtIO legacy vring byte size safely (returns 0 on overflow/invalid). */
XRING_ISP_API uint64_t xring_isp_r82_vring_size(uint32_t num, uint32_t align);

/* Static security audit of a Cortex-R82 ELFCLASS64 firmware image (or read-only
 * flat binary when XRING_ISP_R82_AUDIT_ALLOW_RAW_BIN is explicitly passed). */
XRING_ISP_API int xring_isp_r82_audit_firmware(
    const uint8_t *data,
    size_t len,
    const xring_isp_r82_policy_t *policy,
    xring_isp_r82_audit_report_t *out_report);

/* Handshake state machine API.
 * CRITICAL INVARIANT: Any rejected event returns a negative errno and leaves
 * *fsm 100% byte-for-byte unmodified (preventing state or clock poisoning). */
XRING_ISP_API void xring_isp_r82_fsm_init(
    xring_isp_r82_fsm_t *fsm,
    bool stock_ro_fallback_ready);

XRING_ISP_API int xring_isp_r82_fsm_step(
    xring_isp_r82_fsm_t *fsm,
    const xring_isp_r82_event_arg_t *arg);

XRING_ISP_API const char *xring_isp_r82_state_name(xring_isp_r82_state_t st);
XRING_ISP_API const char *xring_isp_r82_slot_name(xring_isp_fw_slot_t slot);
XRING_ISP_API const char *xring_isp_r82_scene_name(uint32_t scene);

#ifdef __cplusplus
}
#endif

#endif /* XRING_ISP_R82_H */
