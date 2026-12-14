/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_uapi.h - Independent LP64 Linux UAPI structs, ioctl encodings,
 * and compile-time ABI invariants for the XRING O1 VDSP XRP task queue
 * (/dev/xvp_queue, compatible "xring,vdsp-task-queue") and optional companion
 * MDR diagnostic node (/dev/xrp-mdr).
 *
 * Verified directly against the open-source XRING O1 kernel drivers:
 *   drivers/hpc/xrp/xrp_kernel_defs.h
 *   drivers/hpc/xrp/xrp_task.c
 *   drivers/hpc/xrp/xrp_mdr.c
 *   drivers/hpc/xrp/xrp_internal.h
 *   O1_hpc.dtsi
 */
#ifndef XRING_VDSP_UAPI_H
#define XRING_VDSP_UAPI_H

#include <stddef.h>
#include <stdint.h>

/* Linux generic ioctl encoding (identical on aarch64 and x86_64 LP64). */
#define XRING_VDSP_IOC_NONE   0u
#define XRING_VDSP_IOC_WRITE  1u
#define XRING_VDSP_IOC_READ   2u
#define XRING_VDSP_IOC(dir, type, nr, size)                          \
    ((((uint32_t)(dir)  & 0x3u)    << 30) |                          \
     (((uint32_t)(size) & 0x3FFFu) << 16) |                          \
     (((uint32_t)(type) & 0xFFu)   <<  8) |                          \
     ((uint32_t)(nr)    & 0xFFu))

#define XRING_VDSP_IO(type, nr) \
    XRING_VDSP_IOC(XRING_VDSP_IOC_NONE, (type), (nr), 0u)
#define XRING_VDSP_IOR(type, nr, sz) \
    XRING_VDSP_IOC(XRING_VDSP_IOC_READ, (type), (nr), (sz))
#define XRING_VDSP_IOW(type, nr, sz) \
    XRING_VDSP_IOC(XRING_VDSP_IOC_WRITE, (type), (nr), (sz))
#define XRING_VDSP_IOWR(type, nr, sz) \
    XRING_VDSP_IOC(XRING_VDSP_IOC_READ | XRING_VDSP_IOC_WRITE, (type), (nr), (sz))

/* Default XRING O1 VDSP and Linux DMA-Heap character device paths. */
#define XRING_VDSP_XVP_QUEUE_DEV_PATH            "/dev/xvp_queue"
#define XRING_VDSP_XRP_MDR_DEV_PATH              "/dev/xrp-mdr" /* debug SWITCH_HMDR only */
#define XRING_VDSP_DMA_HEAP_SYSTEM_PATH          "/dev/dma_heap/system"
#define XRING_VDSP_DMA_HEAP_SYSTEM_UNCACHED_PATH "/dev/dma_heap/system-uncached"

/* Kernel ioctl type magic bytes. */
#define XRING_VDSP_XVP_IOC_MAGIC          ((uint32_t)'X')
#define XRING_VDSP_MDR_IOC_MAGIC          ((uint32_t)'V')
#define XRING_VDSP_DMA_HEAP_IOC_MAGIC     ((uint32_t)'H')
#define XRING_VDSP_DMA_BUF_IOC_MAGIC      ((uint32_t)'b')

/* Verified kernel queue and batch limits (xrp_kernel_defs.h, xrp_task.c, O1_hpc.dtsi). */
#define XRING_VDSP_XVP_DEFAULT_QUEUES     4u
#define XRING_VDSP_XVP_MAX_QUEUES         10u
#define XRING_VDSP_XVP_CMD_MAX_NUM        8u
#define XRING_VDSP_XVP_INLINE_INDATA_SZ   256u
#define XRING_VDSP_XVP_INLINE_OUTDATA_SZ  16u
#define XRING_VDSP_XVP_INLINE_BUF_MAX     8u
#define XRING_VDSP_XVP_MAX_WAIT_TIME_MS   100000u
#define XRING_VDSP_XRP_DEFAULT_TIMEOUT_MS 1000u

/*
 * Standard Cadence XRP namespace ID width (xrp_kernel_dsp_interface.h) and
 * independent open diagnostic inline envelope constants carried inside
 * xring_vdsp_xvp_cmd.in_data[0..31].
 *
 * Firmware boundary note: XRING O1 hpc_xrp_task.ko copies struct xrp_vdsp_cmds
 * verbatim to VDSP_COMM (0x10200000) without inspecting cmd_type or op_id.
 * Independent open diagnostic submissions always default to op_id >= 0x80000000
 * (XRING_VDSP_OP_OPEN_DIAG_LOOPBACK) so they never collide with stock camera
 * or ISP firmware op IDs (< 0x80000000).
 */
#define XRING_VDSP_XRP_NSID_SIZE          16u
#define XRING_VDSP_OP_OPEN_DIAG_LOOPBACK  0x80000000u
#define XRING_VDSP_XRP_INLINE_MAGIC       0x4F505258u /* LE "XRPO" */
#define XRING_VDSP_XRP_INLINE_VERSION     1u
#define XRING_VDSP_XRP_INLINE_HDR_SIZE    32u

/*
 * Silicon-verified XRING O1 stock sram.bin vdsp_message_dispatch (0x1000fd08)
 * command types carried in xring_vdsp_xvp_cmds.cmd_type (+0x000 of VDSP_COMM):
 *   0x21: Handshake request -> firmware writes 0x22 back to cmd_type and
 *         returns VDSP_OK (0x100) with a ch7 RX mailbox reply.
 *   0x31: Dynamic PIL ELF registration (load_pil_lib @ 0x1000eee0).
 *   0x41: Operation execution (custom PIL op_id >= 1000 routed via 0x1000ff06
 *         to vdsp_message_process_custom @ 0x1000fa88).
 *   0x51: Dynamic PIL unload (unload_pil_lib @ 0x1000f1ac).
 * Note: Any unrecognized cmd_type or non-0x100 return from vdsp_message_dispatch
 * causes sram.bin main() (0x1000bc80 -> 0x1000be49) to exit without sending a
 * ch7 RX mailbox reply, leaving XRP_IOCTL_WAIT to expire with -ETIMEDOUT.
 */
#define XRING_VDSP_CMD_TYPE_OPEN_DIAG       0x00u
#define XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ   0x21u
#define XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP  0x22u
#define XRING_VDSP_CMD_TYPE_PIL_REGISTER    0x31u
#define XRING_VDSP_CMD_TYPE_RUN_OPS         0x41u
#define XRING_VDSP_CMD_TYPE_PIL_UNLOAD      0x51u
#define XRING_VDSP_CMD_TYPE_IS_STOCK_SRAM(c) \
    ((c) == XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ || \
     (c) == XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP || \
     (c) == XRING_VDSP_CMD_TYPE_PIL_REGISTER || \
     (c) == XRING_VDSP_CMD_TYPE_RUN_OPS || \
     (c) == XRING_VDSP_CMD_TYPE_PIL_UNLOAD)
#define XRING_VDSP_VDSP_OK                  0x100u
#define XRING_VDSP_PIL_CUSTOM_ID_BASE       1000u
#define XRING_VDSP_PIL_DEFAULT_TIMEOUT_MS   5000u
#define XRING_VDSP_PIL_SMOKE_DEFAULT_SEED   0xA55A0001u
#define XRING_VDSP_PIL_SMOKE_MAX_BYTES      65536u
#define XRING_VDSP_PIL_OP_LUT3D_ID          0x80000001u
#define XRING_VDSP_PIL_OP_DENOISE_3X3_ID    0x80000002u
#define XRING_VDSP_PIL_OP_SMOKE_ID          0x80000003u
#define XRING_VDSP_PIL_KERNEL_ARGS_COUNT    5u
#define XRING_VDSP_PIL_KERNEL_ARGS_BYTES    20u
#ifndef XRING_VDSP_PIL_SMOKE_MAGIC
#define XRING_VDSP_PIL_SMOKE_MAGIC          0x58565053u /* LE "XVPS" */
#endif

/*
 * Silicon-verified XRING O1 Cadence Vision Q8 VDSP hardware prefetch tail
 * guard (2 x 128-byte D-cache lines). Rounding DMA-BUF allocations up via
 * align_up(req_len + XRING_VDSP_PREFETCH_GUARD_BYTES, page_size) with a
 * zero-filled tail keeps logical buffer[i].size exact while eliminating
 * benign read-only npu_smmu event 0x10 (RnW=1) page-crossing probes on
 * page-exact input, output, and auxiliary buffers.
 */
#ifndef XRING_VDSP_PREFETCH_GUARD_BYTES
#define XRING_VDSP_PREFETCH_GUARD_BYTES     256u
#endif

/*
 * Linux generic LP64 (aarch64 & x86_64) DMA-Heap fd_flags mask
 * (include/uapi/linux/dma-heap.h: DMA_HEAP_VALID_FD_FLAGS = O_CLOEXEC | 0003).
 * Explicit mask avoids musl's O_ACCMODE which includes O_SEARCH/O_PATH (010000000).
 */
#define XRING_VDSP_LINUX_O_ACCMODE         0x00000003u
#define XRING_VDSP_LINUX_O_CLOEXEC         0x00080000u /* 02000000 */
#define XRING_VDSP_DMA_HEAP_VALID_FD_FLAGS (XRING_VDSP_LINUX_O_CLOEXEC | \
                                            XRING_VDSP_LINUX_O_ACCMODE)

/* Linux DMA-BUF cache coherency sync flags (linux/dma-buf.h). */
#define XRING_VDSP_DMA_BUF_SYNC_READ       (UINT64_C(1) << 0)
#define XRING_VDSP_DMA_BUF_SYNC_WRITE      (UINT64_C(2) << 0)
#define XRING_VDSP_DMA_BUF_SYNC_RW         (XRING_VDSP_DMA_BUF_SYNC_READ | \
                                            XRING_VDSP_DMA_BUF_SYNC_WRITE)
#define XRING_VDSP_DMA_BUF_SYNC_START      (UINT64_C(0) << 2)
#define XRING_VDSP_DMA_BUF_SYNC_END        (UINT64_C(1) << 2)
#define XRING_VDSP_DMA_BUF_SYNC_VALID_MASK (XRING_VDSP_DMA_BUF_SYNC_RW | \
                                            XRING_VDSP_DMA_BUF_SYNC_END)

/*
 * Legacy Cadence XRP buffer direction bitmask (xrp_kernel_defs.h:103-107).
 * Note: XRING O1 kernel hpc_xrp_task.ko copies struct xrp_vdsp_buffer verbatim
 * into VDSP_COMM without interpreting buffer[].flag. Stock sram.bin (0x41 /
 * 0x31) and libVDSPRuntime.so use the distinct 0/1/2 enum below instead!
 */
#define XRING_VDSP_XVP_FLAG_READ          0x1u
#define XRING_VDSP_XVP_FLAG_WRITE         0x2u
#define XRING_VDSP_XVP_FLAG_READ_WRITE    0x3u

/*
 * Silicon-verified XRING O1 stock sram.bin (0x1000feac / 0x1000ffc5) &
 * libVDSPRuntime.so (VdspContext::prepare_cmd / VdspContext::init) buffer
 * direction enum carried in dsp_cmds[i].buffer[j].flag for cmd_type 0x31/0x41:
 *   0 (INPUT) : pre-op xthal_dcache_region_invalidate only (skip post-op wb_inv)
 *   1 (OUTPUT): post-op xthal_dcache_region_writeback_inv only (skip pre-op inv)
 *   2 (INOUT) : both pre-op invalidate and post-op writeback_inv (also 0x31 PIL)
 */
#define XRING_VDSP_SRAM_BUF_FLAG_INPUT    0u
#define XRING_VDSP_SRAM_BUF_FLAG_OUTPUT   1u
#define XRING_VDSP_SRAM_BUF_FLAG_INOUT    2u
#define XRING_VDSP_SRAM_BUF_FLAG_IS_VALID(f) \
    ((f) == XRING_VDSP_SRAM_BUF_FLAG_INPUT || \
     (f) == XRING_VDSP_SRAM_BUF_FLAG_OUTPUT || \
     (f) == XRING_VDSP_SRAM_BUF_FLAG_INOUT)
#define XRING_VDSP_XVP_FLAG_IS_VALID(f) \
    ((f) == XRING_VDSP_XVP_FLAG_READ || \
     (f) == XRING_VDSP_XVP_FLAG_WRITE || \
     (f) == XRING_VDSP_XVP_FLAG_READ_WRITE)

/* VDSP memory map target types (vdsp_memmap_info.type). */
enum xring_vdsp_xvp_mem_type {
    XRING_VDSP_MEM_TYPE_SYSRAM  = 0,
    XRING_VDSP_MEM_TYPE_SYSROM  = 1,
    XRING_VDSP_MEM_TYPE_GENERIC = 2
};

/* Optional /dev/xrp-mdr VDSP status enum (xrp_internal.h:280-287). */
enum xring_vdsp_mdr_status {
    XRING_VDSP_MDR_STATUS_DEFAULT  = 0u,
    XRING_VDSP_MDR_STATUS_POWEROFF = 1u,
    XRING_VDSP_MDR_STATUS_WORK     = 2u,
    XRING_VDSP_MDR_STATUS_IDLE     = 3u,
    XRING_VDSP_MDR_STATUS_HANG     = 4u,
    XRING_VDSP_MDR_STATUS_MAX      = 5u
};

/* ---------------- /dev/xvp_queue LP64 UAPI structs ---------------- */

/* Matches kernel struct xrp_vdsp_buffer (12 bytes). */
struct xring_vdsp_xvp_buffer {
    uint32_t flag; /* +0x00: XRING_VDSP_XVP_FLAG_* */
    uint32_t size; /* +0x04: buffer byte length */
    uint32_t addr; /* +0x08: 32-bit VDSP SMMU IOVA */
};

/* Matches kernel struct vdsp_profiling_data (4 bytes). */
struct xring_vdsp_xvp_profiling_data {
    uint32_t total_cycle; /* +0x00 */
};

/* Matches kernel struct common_param (48 bytes). */
struct xring_vdsp_xvp_common_param {
    uint32_t op_id;                                   /* +0x00 */
    uint32_t input_num;                               /* +0x04 */
    uint32_t output_num;                              /* +0x08 */
    uint32_t io_size[XRING_VDSP_XVP_INLINE_BUF_MAX];  /* +0x0C..+0x2B */
    uint32_t cycle;                                   /* +0x2C */
};

/* Matches kernel struct xrp_vdsp_cmd (440 bytes). */
struct xring_vdsp_xvp_cmd {
    uint32_t                             in_data_size;                                  /* +0x000 */
    uint32_t                             out_data_size;                                 /* +0x004 */
    uint32_t                             buffer_num;                                    /* +0x008 */
    uint8_t                              in_data[XRING_VDSP_XVP_INLINE_INDATA_SZ];      /* +0x00C */
    uint8_t                              out_data[XRING_VDSP_XVP_INLINE_OUTDATA_SZ];    /* +0x10C */
    struct xring_vdsp_xvp_buffer         buffer[XRING_VDSP_XVP_INLINE_BUF_MAX];         /* +0x11C */
    uint32_t                             profile_level;                                 /* +0x17C */
    struct xring_vdsp_xvp_profiling_data profile_info;                                  /* +0x180 */
    uint32_t                             status;                                        /* +0x184 */
    struct xring_vdsp_xvp_common_param   com_param;                                     /* +0x188 */
};

/* Matches kernel struct xrp_vdsp_cmds (3560 bytes). */
struct xring_vdsp_xvp_cmds {
    uint32_t                  cmd_type;                                 /* +0x000 */
    uint32_t                  cmd_num;                                  /* +0x004 */
    struct xring_vdsp_xvp_cmd dsp_cmds[XRING_VDSP_XVP_CMD_MAX_NUM];     /* +0x008 */
    uint32_t                  cmd_time[XRING_VDSP_XVP_CMD_MAX_NUM];     /* +0xDC8 */
};

/* Matches kernel struct xrp_task_info_l (3576 bytes = 0xDF8). */
struct xring_vdsp_xvp_task_info {
    uint32_t                   msg_id;       /* +0x000 */
    uint32_t                   priority;     /* +0x004 */
    uint32_t                   wait_time_ms; /* +0x008 */
    uint32_t                   total_cycle;  /* +0x00C */
    struct xring_vdsp_xvp_cmds cmds;         /* +0x010 */
};

/* Matches kernel struct xrp_task_cancel (12 bytes = 0x0C). */
struct xring_vdsp_xvp_task_cancel {
    uint32_t msg_id;   /* +0x00 */
    uint32_t priority; /* +0x04 */
    uint32_t status;   /* +0x08 (output: 0=not running, 1=running/-EBUSY) */
};

/*
 * Matches kernel struct user_wait_data (12 bytes = 0x0C), which aliases the
 * first 12 bytes of struct xring_vdsp_xvp_task_info. Callers of
 * XRING_VDSP_IOC_WAIT MUST pass a full 3576-byte xring_vdsp_xvp_task_info
 * buffer because kernel copy_to_user writes sizeof(xrp_task_info_l) on success.
 */
struct xring_vdsp_xvp_wait_data {
    uint32_t msg_id;       /* +0x00 */
    uint32_t priority;     /* +0x04 */
    uint32_t wait_time_ms; /* +0x08 */
};

/*
 * Matches kernel struct vdsp_memmap_info (24 bytes = 0x18).
 * Explicit pad[3] replaces compiler padding after kernel `bool flag` to prevent
 * uninitialized stack bytes from crossing copy_from_user.
 */
struct xring_vdsp_xvp_memmap_info {
    int32_t  fd;     /* +0x00: DMA-BUF file descriptor */
    int32_t  size;   /* +0x04: buffer byte length */
    int32_t  type;   /* +0x08: XRING_VDSP_MEM_TYPE_* */
    uint8_t  flag;   /* +0x0C: kernel bool */
    uint8_t  pad[3]; /* +0x0D..+0x0F: must be zero */
    int32_t  prot;   /* +0x10: IOMMU protection flags */
    uint32_t da;     /* +0x14: output 32-bit DMA address */
};

/* Exact LP64 /dev/xvp_queue ioctl numbers (xrp_kernel_defs.h:31-35, xrp_task.c:2045). */
#define XRING_VDSP_IOC_ENQUEUE \
    XRING_VDSP_IOWR(XRING_VDSP_XVP_IOC_MAGIC, 1u, sizeof(struct xring_vdsp_xvp_task_info))
#define XRING_VDSP_IOC_CANCEL \
    XRING_VDSP_IOWR(XRING_VDSP_XVP_IOC_MAGIC, 2u, sizeof(struct xring_vdsp_xvp_task_cancel))
#define XRING_VDSP_IOC_WAIT \
    XRING_VDSP_IOWR(XRING_VDSP_XVP_IOC_MAGIC, 3u, sizeof(struct xring_vdsp_xvp_task_info))
#define XRING_VDSP_IOC_MAP \
    XRING_VDSP_IOWR(XRING_VDSP_XVP_IOC_MAGIC, 4u, sizeof(struct xring_vdsp_xvp_memmap_info))
#define XRING_VDSP_IOC_UNMAP \
    XRING_VDSP_IOWR(XRING_VDSP_XVP_IOC_MAGIC, 5u, sizeof(struct xring_vdsp_xvp_memmap_info))

/*
 * Exact LP64 Linux DMA-Heap allocation struct (linux/dma-heap.h, 24 bytes).
 */
struct xring_vdsp_dma_heap_alloc_data {
    uint64_t len;        /* +0x00: page-aligned allocation size in bytes */
    uint32_t fd;         /* +0x08: must be 0 on input; kernel populates output DMA-BUF fd */
    uint32_t fd_flags;   /* +0x0C: O_RDWR | O_CLOEXEC */
    uint64_t heap_flags; /* +0x10: must be 0 */
};

/*
 * Exact LP64 Linux DMA-BUF CPU cache sync struct (linux/dma-buf.h, 8 bytes).
 */
struct xring_vdsp_dma_buf_sync {
    uint64_t flags;      /* +0x00: XRING_VDSP_DMA_BUF_SYNC_* */
};

/* Exact LP64 DMA-Heap & DMA-BUF ioctl numbers (linux/dma-heap.h, linux/dma-buf.h). */
#define XRING_VDSP_DMA_HEAP_IOC_ALLOC \
    XRING_VDSP_IOWR(XRING_VDSP_DMA_HEAP_IOC_MAGIC, 0u, \
                    sizeof(struct xring_vdsp_dma_heap_alloc_data))
#define XRING_VDSP_DMA_BUF_IOC_SYNC \
    XRING_VDSP_IOW(XRING_VDSP_DMA_BUF_IOC_MAGIC, 0u, \
                   sizeof(struct xring_vdsp_dma_buf_sync))

/*
 * Exact LP64 optional /dev/xrp-mdr read-only status query ioctl (xrp_mdr.c:32).
 * Note: VDSP_SET_LOG_LEVEL (nr=1) mutates kernel state and VDSP_GET_LOG_DROP_PATH
 * (nr=3) copies 128 bytes despite encoding sizeof(unsigned long)==8; neither is
 * invoked by read-only probing.
 */
#define XRING_VDSP_MDR_IOC_QUERY_STATUS \
    XRING_VDSP_IOWR(XRING_VDSP_MDR_IOC_MAGIC, 2u, sizeof(uint64_t))

/* ---------------- Compile-time LP64 ABI invariants ---------------- */

#ifdef __cplusplus
#define XRING_VDSP_UAPI_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define XRING_VDSP_UAPI_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(void *) == 8u, "LP64 target required");
XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_buffer) == 12u,
               "xring_vdsp_xvp_buffer must be 12 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_profiling_data) == 4u,
               "xring_vdsp_xvp_profiling_data must be 4 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_common_param) == 48u,
               "xring_vdsp_xvp_common_param must be 48 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_common_param, io_size) == 12u,
               "common_param.io_size offset must be 12");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_common_param, cycle) == 44u,
               "common_param.cycle offset must be 44");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_cmd) == 440u,
               "xring_vdsp_xvp_cmd must be 440 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, in_data) == 0x00Cu,
               "xvp_cmd.in_data offset must be 0x00C");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, out_data) == 0x10Cu,
               "xvp_cmd.out_data offset must be 0x10C");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, buffer) == 0x11Cu,
               "xvp_cmd.buffer offset must be 0x11C");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, profile_level) == 0x17Cu,
               "xvp_cmd.profile_level offset must be 0x17C");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, status) == 0x184u,
               "xvp_cmd.status offset must be 0x184");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmd, com_param) == 0x188u,
               "xvp_cmd.com_param offset must be 0x188");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_cmds) == 3560u,
               "xring_vdsp_xvp_cmds must be 3560 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmds, dsp_cmds) == 0x008u,
               "xvp_cmds.dsp_cmds offset must be 0x008");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_cmds, cmd_time) == 0xDC8u,
               "xvp_cmds.cmd_time offset must be 0xDC8");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_task_info) == 3576u,
               "xring_vdsp_xvp_task_info must be 3576 bytes (0xDF8)");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_task_info, priority) == 0x004u,
               "xvp_task_info.priority offset must be 0x004");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_task_info, wait_time_ms) == 0x008u,
               "xvp_task_info.wait_time_ms offset must be 0x008");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_task_info, cmds) == 0x010u,
               "xvp_task_info.cmds offset must be 0x010");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_task_cancel) == 12u,
               "xring_vdsp_xvp_task_cancel must be 12 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_task_cancel, priority) == 4u,
               "xvp_task_cancel.priority offset must be 4");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_task_cancel, status) == 8u,
               "xvp_task_cancel.status offset must be 8");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_wait_data) == 12u,
               "xring_vdsp_xvp_wait_data must be 12 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_wait_data, msg_id) ==
                   offsetof(struct xring_vdsp_xvp_task_info, msg_id),
               "wait_data.msg_id must alias task_info.msg_id");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_wait_data, priority) ==
                   offsetof(struct xring_vdsp_xvp_task_info, priority),
               "wait_data.priority must alias task_info.priority");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_wait_data, wait_time_ms) ==
                   offsetof(struct xring_vdsp_xvp_task_info, wait_time_ms),
               "wait_data.wait_time_ms must alias task_info.wait_time_ms");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_xvp_memmap_info) == 24u,
               "xring_vdsp_xvp_memmap_info must be 24 bytes (0x18)");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_memmap_info, flag) == 12u,
               "xvp_memmap_info.flag offset must be 12");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_memmap_info, prot) == 16u,
               "xvp_memmap_info.prot offset must be 16");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_xvp_memmap_info, da) == 20u,
               "xvp_memmap_info.da offset must be 20");

XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_dma_heap_alloc_data) == 24u,
               "xring_vdsp_dma_heap_alloc_data must be 24 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_dma_heap_alloc_data, fd) == 8u,
               "dma_heap_alloc_data.fd offset must be 8");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_dma_heap_alloc_data, fd_flags) == 12u,
               "dma_heap_alloc_data.fd_flags offset must be 12");
XRING_VDSP_UAPI_STATIC_ASSERT(offsetof(struct xring_vdsp_dma_heap_alloc_data, heap_flags) == 16u,
               "dma_heap_alloc_data.heap_flags offset must be 16");
XRING_VDSP_UAPI_STATIC_ASSERT(sizeof(struct xring_vdsp_dma_buf_sync) == 8u,
               "xring_vdsp_dma_buf_sync must be 8 bytes");

/* Exact LP64 ioctl number locks (verified against kernel source, OS4 hpc_xrp_task.ko, and Linux UAPI). */
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_XVP_DEFAULT_QUEUES == 4u,
               "XRING O1 real-silicon detected_queues must be 4");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_XVP_MAX_WAIT_TIME_MS == 100000u,
               "XRING O1 kernel MAX_WAIT_TIME must be 100000 ms");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_IOC_ENQUEUE == 0xCDF85801u,
               "XRING_VDSP_IOC_ENQUEUE encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_IOC_CANCEL == 0xC00C5802u,
               "XRING_VDSP_IOC_CANCEL encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_IOC_WAIT == 0xCDF85803u,
               "XRING_VDSP_IOC_WAIT encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_IOC_MAP == 0xC0185804u,
               "XRING_VDSP_IOC_MAP encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_IOC_UNMAP == 0xC0185805u,
               "XRING_VDSP_IOC_UNMAP encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_MDR_IOC_QUERY_STATUS == 0xC0085602u,
               "XRING_VDSP_MDR_IOC_QUERY_STATUS encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_DMA_HEAP_IOC_ALLOC == 0xC0184800u,
               "XRING_VDSP_DMA_HEAP_IOC_ALLOC encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_DMA_HEAP_VALID_FD_FLAGS == 0x00080003u,
               "XRING_VDSP_DMA_HEAP_VALID_FD_FLAGS must match Linux O_CLOEXEC|0003");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_DMA_BUF_IOC_SYNC == 0x40086200u,
               "XRING_VDSP_DMA_BUF_IOC_SYNC encoding mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_CMD_TYPE_OPEN_DIAG == 0x00u &&
               XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ == 0x21u &&
               XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP == 0x22u &&
               XRING_VDSP_CMD_TYPE_PIL_REGISTER == 0x31u &&
               XRING_VDSP_CMD_TYPE_RUN_OPS == 0x41u &&
               XRING_VDSP_CMD_TYPE_PIL_UNLOAD == 0x51u,
               "XRING O1 stock sram.bin vdsp_message_dispatch cmd_type constants mismatch");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_PIL_SMOKE_MAX_BYTES == 65536u,
               "XRING O1 PIL smoke data operation ceiling must be 65536 bytes");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_SRAM_BUF_FLAG_INPUT == 0u &&
               XRING_VDSP_SRAM_BUF_FLAG_OUTPUT == 1u &&
               XRING_VDSP_SRAM_BUF_FLAG_INOUT == 2u,
               "XRING O1 stock sram.bin 0x31/0x41 buffer flag enum must be 0/1/2");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_PREFETCH_GUARD_BYTES == 256u,
               "XRING O1 VDSP prefetch tail guard must be 256 bytes (2 x 128B cache lines)");
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_PIL_KERNEL_ARGS_COUNT == 5u &&
               XRING_VDSP_PIL_KERNEL_ARGS_BYTES == 20u,
               "XRING O1 PIL kernel_args envelope must be 5 x u32 (20 bytes)");

#endif /* XRING_VDSP_UAPI_H */
