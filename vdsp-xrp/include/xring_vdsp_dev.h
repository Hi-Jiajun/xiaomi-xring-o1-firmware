/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_dev.h - Injectable POSIX/Mock device abstraction,
 * non-destructive /dev/xvp_queue (plus optional /dev/xrp-mdr) probing API,
 * and full XRP task submission + DMA-BUF lifecycle state machine.
 */
#ifndef XRING_VDSP_DEV_H
#define XRING_VDSP_DEV_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xring_vdsp_uapi.h"
#include "xring_vdsp_plugin.h"

#ifndef XRING_VDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_API __attribute__((visibility("default")))
#else
#define XRING_VDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum EINTR retries absorbed per ioctl or char-device open call. */
#define XRING_VDSP_DEV_MAX_EINTR_RETRIES 8u
#define XRING_VDSP_DEV_MAX_QUEUE_SCAN    64u

/*
 * Maximum logical payload bytes allocatable in a single VDSP DMA-BUF after
 * reserving the mandatory 256-byte Vision Q8 SMMU prefetch tail guard
 * (64 MiB - 256 B = 67,108,608 B; valid across 4 KiB / 16 KiB / 64 KiB pages).
 */
#define XRING_VDSP_MAX_GUARDED_BUF_BYTES \
    (XRING_VDSP_HARD_POOL_MAX - XRING_VDSP_PREFETCH_GUARD_BYTES)
XRING_VDSP_UAPI_STATIC_ASSERT(XRING_VDSP_MAX_GUARDED_BUF_BYTES == 67108608u,
               "XRING_VDSP_MAX_GUARDED_BUF_BYTES must equal 64 MiB - 256 B");

/* Inspected VFS metadata for a target character device node. */
typedef struct {
    bool     exists;
    bool     is_chr;
    bool     is_symlink;
    uint32_t major;
    uint32_t minor;
    uint32_t mode; /* permission bits (st_mode & 07777) */
    uint32_t uid;
    uint32_t gid;
} xring_vdsp_dev_node_info_t;

/*
 * Injectable low-level character-device backend callbacks.
 * Passing ops == NULL uses the default hardened POSIX implementation:
 * segmented O_PATH|O_NOFOLLOW parent walk, O_PATH|O_NOFOLLOW leaf S_ISCHR
 * verification, /proc/self/fd pinned O_RDWR|O_CLOEXEC|O_NONBLOCK open,
 * (st_dev, st_ino, st_rdev) TOCTOU re-check, and errno-cleared ioctl().
 */
typedef struct {
    void *user_ctx;
    int (*open_chr_fn)(void *ctx, const char *path,
                       xring_vdsp_dev_node_info_t *opt_info);
    int (*close_fn)(void *ctx, int fd);
    int (*ioctl_fn)(void *ctx, int fd, uint32_t req, void *arg);
    int (*mmap_fn)(void *ctx, int fd, size_t len, void **out_addr);
    int (*munmap_fn)(void *ctx, void *addr, size_t len);
} xring_vdsp_dev_ops_t;

/*
 * Deterministic, thread-safe virtual /dev/xvp_queue, /dev/xrp-mdr, and
 * /dev/dma_heap/system + DMA-BUF backend for offline unit, TSan, and L3 CLI
 * --mock testing. Heavy per-slot tables live in runtime_state (heap-allocated
 * in init, freed in destroy) so callers may safely keep this struct on small
 * musl pthread stacks.
 */
typedef struct {
    pthread_mutex_t lock;
    bool            initialized;
    bool            readonly_probe_only;      /* true -> MAP/ENQUEUE/WAIT return -EPERM */
    uint32_t        num_queues;               /* default 4 (O1_hpc.dtsi) */
    uint32_t        dev_major;                /* default 10 (misc) */
    uint32_t        dev_minor;                /* default 299 */
    uint32_t        dev_mode;                 /* default 0660 */
    bool            exception_active;         /* true -> queue_ioctl returns -EIO */
    bool            mdr_present;              /* default false (prod OS4) */
    uint64_t        mdr_status;               /* enum xring_vdsp_mdr_status */
    const char     *mdr_path;                 /* optional custom MDR path; NULL -> basename "xrp-mdr" */
    const char     *heap_path;                /* optional custom DMA-Heap path; NULL -> "/dev/dma_heap/" match */
    int             inject_open_err;          /* negative errno injected on queue open */
    int             inject_mdr_open_err;      /* negative errno injected on mdr open */
    int             inject_heap_open_err;     /* negative errno injected on dma_heap open */
    int             inject_heap_alloc_err;    /* negative errno injected on DMA_HEAP_IOCTL_ALLOC */
    int             inject_mmap_err;          /* negative errno injected on dmabuf mmap */
    int             inject_munmap_err;        /* negative errno injected on dmabuf munmap */
    int             inject_map_err;           /* negative errno injected on VDSP_IOCTL_MAP */
    int             inject_unmap_err;         /* negative errno injected on VDSP_IOCTL_UNMAP */
    bool            inject_unmap_skip_probe;  /* true -> inject_unmap_err skips fd=-1/size=0 ABI probe */
    int             inject_close_dmabuf_err;  /* negative errno injected on dmabuf close */
    int             inject_close_queue_err;   /* negative errno injected on queue fd close */
    int             inject_sync_err;          /* negative errno injected on DMA_BUF_IOCTL_SYNC */
    uint32_t        inject_sync_fail_after;   /* fail the N-th (1-based) DMA_BUF_IOCTL_SYNC call */
    int             inject_enqueue_err;       /* negative errno injected on XRP_IOCTL_ENQUEUE */
    int             inject_wait_err;          /* negative errno injected on XRP_IOCTL_WAIT */
    int             inject_cancel_err;        /* negative errno injected on XRP_IOCTL_CANCEL */
    bool            inject_timeout;           /* true -> XRP_IOCTL_WAIT returns -ETIMEDOUT */
    bool            inject_pil_reg_timeout;   /* true -> 0x31 PIL register hangs (no ch7 RX, -ETIMEDOUT/-EBUSY) */
    bool            inject_pil_unload_timeout;/* true -> 0x51 PIL unload hangs (-ETIMEDOUT/-EBUSY) */
    uint32_t        inject_pil_unload_status; /* non-zero -> 0x51 PIL unload fails with non-zero status leaving PIL loaded */
    bool            strict_sram_cmd_dispatch; /* true -> mirror sram.bin jump table (reject unknown cmd_type) */
    bool            inject_cancel_busy;       /* true -> XRP_IOCTL_CANCEL on active task returns -EBUSY (status=1) */
    bool            inject_cancel_busy_drain_ok; /* true -> grace WAIT after -EBUSY completes and drains task */
    bool            inject_zero_msg_id;       /* true -> XRP_IOCTL_ENQUEUE returns bogus msg_id=0 */
    bool            inject_zero_msg_id_enqueued; /* true -> ENQUEUE actually queues task/PIL yet replies msg_id=0 */
    bool            inject_wrong_wait_msg_id; /* true -> XRP_IOCTL_WAIT returns mismatched msg_id */
    uint32_t        inject_reply_cmd_num;     /* non-zero -> override reply cmds.cmd_num (e.g. 2) */
    bool            inject_reply_cmd_type_override; /* true -> override reply cmds.cmd_type */
    uint32_t        inject_reply_cmd_type;    /* replacement cmds.cmd_type when override active */
    uint32_t        inject_reply_cmd_status;  /* non-zero -> override reply dsp_cmds[0].status */
    uint32_t        inject_reply_inline_magic;/* non-zero -> override open-diag inline magic */
    uint32_t        inject_reply_inline_status;/* non-zero -> override open-diag inline status word */
    bool            inject_reply_valid_len_override; /* true -> override open-diag valid length */
    uint32_t        inject_reply_valid_len;   /* replacement open-diag valid length when active */
    bool            inject_reply_bad_crc;     /* true -> corrupt open-diag inline CRC-32 word */
    bool            inject_reply_short_inline;/* true -> truncate open-diag out_data_size to 8 */
    uint32_t        inject_bad_iova;          /* non-zero -> VDSP_IOCTL_MAP returns this adversarial IOVA */
    uint32_t        inject_open_eintr_count;  /* transient -EINTR count injected on open */
    uint32_t        inject_eintr_count;       /* transient -EINTR count injected on ioctl */
    uint32_t        inject_wait_eintr_count;  /* transient -EINTR count injected on XRP_IOCTL_WAIT */
    uint8_t         loopback_xor_mask;        /* optional deterministic payload XOR mask (default 0 = verbatim) */
    uint8_t         inject_dirty_dmabuf_byte; /* non-zero -> pre-fill allocated mock DMA-BUFs to verify tail zeroing */
    uint64_t        queue_fd_mask;            /* per-fd active slot bitmap (64 slots) */
    uint64_t        mdr_fd_mask;              /* per-fd active slot bitmap (64 slots) */
    uint64_t        heap_fd_mask;             /* per-fd active slot bitmap (64 slots) */
    uint64_t        dmabuf_fd_mask;           /* per-fd active slot bitmap (64 slots) */
    int             open_queue_fds;           /* active open queue fd count (leak detector) */
    int             open_mdr_fds;             /* active open mdr fd count (leak detector) */
    int             open_heap_fds;            /* active open dma_heap fd count (leak detector) */
    int             open_dmabuf_fds;          /* active open dmabuf fd count (leak detector) */
    int             mapped_dmabufs;           /* active VDSP_IOCTL_MAP count (leak detector) */
    int             cpu_mapped_dmabufs;       /* active CPU mmap count (leak detector) */
    int             active_tasks;             /* queued tasks awaiting WAIT or CANCEL */
    int             loaded_pil_slots;         /* active PIL slots loaded via 0x31 (leak detector) */
    uint64_t        open_calls;
    uint64_t        close_calls;
    uint64_t        ioctl_calls;
    uint64_t        heap_alloc_calls;
    uint64_t        map_calls;
    uint64_t        unmap_calls;
    uint64_t        unmap_probe_calls;
    uint64_t        sync_calls;
    uint64_t        sync_start_write_calls;
    uint64_t        sync_end_write_calls;
    uint64_t        sync_start_read_calls;
    uint64_t        sync_end_read_calls;
    uint64_t        enqueue_calls;
    uint64_t        wait_calls;
    uint64_t        cancel_probe_calls;
    uint64_t        cancel_task_calls;
    uint64_t        mdr_query_calls;
    uint64_t        forbidden_mutating_calls; /* MUST remain 0 during read-only probes */
    uint64_t        sync_before_map_violations;
    uint64_t        close_while_mapped_violations;
    uint64_t        close_while_cpu_mapped_violations;
    uint64_t        unmap_while_pil_loaded_violations; /* MUST remain 0: VDSP_IOCTL_UNMAP while PIL still registered */
    uint64_t        kernel_release_unmaps;    /* mappings reclaimed by queue_release on last xvp_fd close */
    uint64_t        kernel_release_cleared_tasks; /* tasks cleared by queue_release on last xvp_fd close */
    uint64_t        kernel_release_unloaded_pils; /* registered PIL slots cleared by queue_release on last xvp_fd close */
    int             deferred_reclaim_pending; /* deferred reclamation records retained awaiting last xvp_fd close */
    uint64_t        deferred_reclaim_completed; /* deferred reclamation records cleanly reclaimed on confirmed release */
    uint64_t        handshake_calls;          /* successful 0x21 -> 0x22 handshakes */
    uint64_t        pil_register_calls;       /* successful 0x31 PIL registrations */
    uint64_t        pil_exec_calls;           /* successful 0x41 custom PIL op runs */
    uint64_t        pil_unload_calls;         /* successful 0x51 PIL unloads */
    uint64_t        pil_xtlib_rejects;        /* 0x31 ELF rejected by sram.bin xtlib contract -> silent hang */
    uint64_t        smmu_prefetch_guard_violations; /* 0x31/0x41 buffers with <256B mapped tail margin */
    uint64_t        tail_guard_nonzero_violations;  /* 0x31/0x41 buffers with non-zero bytes in mapped tail */
    void           *runtime_state;            /* internal heap state owned by mock */
} xring_vdsp_mock_xvp_dev_t;

/* Optional probe configuration. */
typedef struct {
    const xring_vdsp_dev_ops_t *ops;            /* NULL -> default POSIX ops */
    const char                 *mdr_path;       /* NULL -> skip optional /dev/xrp-mdr query */
    uint32_t                    max_queue_scan; /* 0 -> XRING_VDSP_XVP_MAX_QUEUES (10) */
} xring_vdsp_probe_opts_t;

/* Structured non-destructive /dev/xvp_queue probe report. */
typedef struct {
    bool                       probed_ok;
    bool                       used_mock;
    int                        error_code;         /* 0 or negative errno */
    xring_vdsp_dev_node_info_t node;               /* VFS stat info of dev_path */
    bool                       device_opened;
    bool                       unmap_noop_attempted;   /* true if VDSP_IOCTL_UNMAP was invoked */
    bool                       unmap_noop_ok;          /* VDSP_IOCTL_UNMAP(fd=-1,size=0) == 0 */
    int                        unmap_noop_rc;          /* raw kernel return when attempted */
    bool                       cancel_bounds_attempted;/* true if XRP_IOCTL_CANCEL bounds ran */
    bool                       cancel_bounds_ok;       /* XRP_IOCTL_CANCEL(prio=UINT32_MAX) == -EINVAL */
    int                        cancel_bounds_rc;       /* raw kernel return when attempted */
    bool                       exception_active;   /* true if kernel reported -EIO */
    uint32_t                   detected_queues;    /* live kernel num_queues (4 on O1) */
    uint32_t                   max_priority;       /* detected_queues - 1 (3 on O1) */
    uint32_t                   cmd_max_num;        /* UAPI constant (8) */
    uint32_t                   inline_indata_max;  /* UAPI constant (256) */
    uint32_t                   inline_outdata_max; /* UAPI constant (16) */
    uint32_t                   inline_buf_max;     /* UAPI constant (8) */
    uint32_t                   open_op_id_min;     /* independent open namespace floor (0x80000000) */
    uint32_t                   eintr_retries;      /* total EINTR retries absorbed */
    bool                       mdr_checked;        /* true when opts->mdr_path was provided */
    bool                       mdr_present;        /* true if optional /dev/xrp-mdr responded */
    int                        mdr_rc;             /* 0 or negative errno from mdr query */
    uint32_t                   mdr_status;         /* enum xring_vdsp_mdr_status */
    char                       stage[32];          /* "ok", "stat", "open", "unmap_probe", ... */
} xring_vdsp_probe_report_t;

/* Populate default hardened POSIX char-device ops. */
XRING_VDSP_API void xring_vdsp_posix_dev_ops(xring_vdsp_dev_ops_t *out_ops);

/* Initialize / destroy / bind thread-safe virtual /dev/xvp_queue mock device. */
XRING_VDSP_API int xring_vdsp_mock_dev_init(xring_vdsp_mock_xvp_dev_t *mock);
XRING_VDSP_API void xring_vdsp_mock_dev_destroy(xring_vdsp_mock_xvp_dev_t *mock);
XRING_VDSP_API void xring_vdsp_mock_dev_ops(xring_vdsp_mock_xvp_dev_t *mock,
                                            xring_vdsp_dev_ops_t *out_ops);

/* Human-readable name for enum xring_vdsp_mdr_status. */
XRING_VDSP_API const char *xring_vdsp_mdr_status_name(uint32_t status);

/*
 * Perform a non-destructive Fail-Closed probe of /dev/xvp_queue:
 *   1. Hardened O_NOFOLLOW parent walk + S_ISCHR node validation.
 *   2. Pinned O_RDWR|O_CLOEXEC|O_NONBLOCK char-device open.
 *   3. VDSP_IOCTL_UNMAP(fd=-1, size=0) zero-mutation ABI & exception check.
 *   4. XRP_IOCTL_CANCEL(msg_id=0, priority=UINT32_MAX) bounds validation.
 *   5. XRP_IOCTL_CANCEL(msg_id=0, priority=0..N) live priority-queue count scan.
 *   6. Guaranteed fd close and optional /dev/xrp-mdr VDSP_QUERY_STATUS query.
 * Never issues XRP_IOCTL_ENQUEUE, VDSP_IOCTL_MAP, XRP_IOCTL_WAIT, or any
 * firmware/power-reset command. Returns 0 on success or negative errno.
 */
XRING_VDSP_API int xring_vdsp_probe_xvp_queue(
    const char *dev_path,
    const xring_vdsp_probe_opts_t *opts,
    xring_vdsp_probe_report_t *out_report);

/*
 * Non-destructive read-only status query against optional /dev/xrp-mdr
 * (VDSP_QUERY_STATUS = 0xC0085602). Returns 0 on success or negative errno.
 */
XRING_VDSP_API int xring_vdsp_query_mdr_status(
    const char *mdr_path,
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *out_status);

/* ---------------- DMA-BUF & XRP Task Submission Lifecycle ---------------- */

/*
 * Tracked DMA-BUF mapping handle bound to a single /dev/xvp_queue VDSP SMMU
 * attachment. Enforces kernel invariants:
 *   - mem_type MUST be XRING_VDSP_MEM_TYPE_GENERIC (2); SYSRAM(0)/SYSROM(1)
 *     are refused because kernel xvp_dma_buf_map_helper overwrites internal
 *     firmware buffer pointers for types 0 and 1.
 *   - DMA_BUF_IOCTL_SYNC is only permitted while vdsp_mapped == true (after
 *     VDSP_IOCTL_MAP attaches the buffer to xrp_task_dev->dev).
 *   - VDSP_IOCTL_UNMAP matches (mem_pid == current->pid, fd, size), so map and
 *     unmap MUST execute on the same thread (enforced via owner_thread).
 */
typedef struct {
    int       dmabuf_fd;
    bool      owns_dmabuf_fd;
    uint32_t  size;         /* page-aligned positive byte size (<= 64 MiB) */
    int32_t   mem_type;     /* XRING_VDSP_MEM_TYPE_GENERIC (2) */
    uint32_t  iova;         /* validated 32-bit VDSP SMMU IOVA */
    void     *cpu_addr;     /* optional mmap() pointer */
    bool      vdsp_mapped;
    bool      cpu_mapped;
    bool      has_owner;
    pthread_t owner_thread;
    int       last_cleanup_error; /* preserved rollback/unmap/munmap/close failure errno */
    int       dmabuf_close_error; /* preserved close(dmabuf_fd) diagnostic errno */
    bool      dmabuf_close_attempted; /* true once Linux POSIX close(dmabuf_fd) ran */
    bool      has_dmabuf_id;      /* true when POSIX (st_dev, st_ino) captured before close */
    uint64_t  dmabuf_dev;
    uint64_t  dmabuf_ino;
} xring_vdsp_dmabuf_map_t;

/* Request parameters for xring_vdsp_submit_and_wait(). */
typedef struct {
    const char                 *dev_path;          /* NULL -> /dev/xvp_queue */
    const char                 *heap_path;         /* NULL -> /dev/dma_heap/system */
    const xring_vdsp_dev_ops_t *ops;               /* NULL -> default hardened POSIX ops */
    uint8_t                     nsid[XRING_VDSP_XRP_NSID_SIZE]; /* 16-byte XRP namespace ID */
    uint32_t                    priority;          /* 0..3 */
    uint32_t                    op_id;             /* 0 -> XRING_VDSP_OP_OPEN_DIAG_LOOPBACK (0x80000000) */
    uint32_t                    cmd_type;          /* xrp_vdsp_cmds.cmd_type (default 0) */
    uint32_t                    timeout_ms;        /* 1..100000 ms (0 -> 1000 ms default) */
    bool                        allow_stock_op_id; /* false: fail-closed on op_id < 0x80000000 */
    bool                        allow_open_diag_on_posix; /* false: refuse sending open-diag cmd_type=0 to live POSIX /dev/xvp_queue */
    const uint8_t              *in_data;           /* optional input payload copied to input DMA-BUF */
    size_t                      in_len;            /* 0 .. 64 MiB - 256 B */
    uint8_t                    *out_data;          /* optional output buffer populated from output DMA-BUF */
    size_t                      out_cap;           /* 0 .. 64 MiB - 256 B */
} xring_vdsp_submit_req_t;

/* Structured XRP task submission & DMA-BUF lifecycle report. */
typedef struct {
    bool                       submitted_ok;
    bool                       used_mock;
    int                        error_code;         /* 0 or negative errno */
    xring_vdsp_dev_node_info_t node;               /* VFS stat info of dev_path */
    uint32_t                   msg_id;
    uint32_t                   priority;
    uint32_t                   op_id;
    uint32_t                   cmd_type;
    uint32_t                   timeout_ms;
    uint32_t                   total_cycle;
    uint32_t                   cmd_status;
    uint32_t                   in_iova;
    uint32_t                   in_aligned_size;
    uint32_t                   out_iova;
    uint32_t                   out_aligned_size;
    size_t                     in_bytes;
    size_t                     out_bytes;
    uint32_t                   inline_out_size;
    uint8_t                    inline_out[XRING_VDSP_XVP_INLINE_OUTDATA_SZ];
    uint32_t                   in_crc32;
    uint32_t                   out_crc32;
    bool                       enqueued;
    bool                       wait_completed;
    bool                       timed_out;
    bool                       cancel_attempted;
    int                        cancel_rc;
    uint32_t                   cancel_status;      /* 0=dequeued, 1=in-flight/-EBUSY */
    bool                       cancel_busy;        /* true if task remained in-flight (-EBUSY) after grace drain */
    bool                       drain_completed;    /* true if bounded grace WAIT drained an -EBUSY task */
    bool                       unmap_deferred_to_release; /* true if VDSP_IOCTL_UNMAP deferred to close(xvp_fd) for SMMU safety */
    bool                       deferred_release_pending;  /* true if deferred records await final /dev/xvp_queue close */
    uint32_t                   deferred_pending_count;    /* number of deferred DMA-BUF records retained by coordinator */
    bool                       exception_active;
    uint32_t                   eintr_retries;
    uint32_t                   map_count;
    uint32_t                   unmap_count;
    uint32_t                   sync_count;
    uint32_t                   prefetch_guard_bytes; /* XRING_VDSP_PREFETCH_GUARD_BYTES (256) */
    int                        cleanup_error_code;   /* preserved teardown/rollback errno separate from error_code */
    char                       cleanup_stage[32];    /* stage where cleanup_error_code occurred (if non-zero) */
    char                       stage[32];
} xring_vdsp_submit_report_t;

/*
 * Compute the SMMU-safe DMA-BUF allocation size for a logical payload length:
 *   align_up(req_bytes + XRING_VDSP_PREFETCH_GUARD_BYTES, page_size)
 * Uses system page size when page_size == 0. Strictly guards against size_t
 * addition overflow (-EOVERFLOW) and enforces the 64 MiB hard pool ceiling
 * (-ERANGE). Returns 0 on success or negative errno.
 */
XRING_VDSP_API int xring_vdsp_dmabuf_aligned_size(
    size_t req_bytes,
    size_t page_size,
    uint32_t *out_aligned_size);

/*
 * Parse a strict 5-tuple of comma-separated unsigned 32-bit PIL kernel
 * arguments ("W,H,S,P0,P1", decimal or 0x-hex, no spaces or signs,
 * overflow-safe). Returns 0 on success or negative errno (-EINVAL/-ERANGE).
 */
XRING_VDSP_API int xring_vdsp_parse_kernel_args(
    const char *arg_str,
    uint32_t out_args[XRING_VDSP_PIL_KERNEL_ARGS_COUNT]);

/*
 * Parse a 16-byte XRP namespace ID from a 32-hex-digit string (accepting an
 * optional "0x"/"0X" prefix or canonical 8-4-4-4-12 UUID hyphens).
 * Returns 0 on success or -EINVAL on malformed input.
 */
XRING_VDSP_API int xring_vdsp_parse_nsid_hex(
    const char *hex_str,
    uint8_t out_nsid[XRING_VDSP_XRP_NSID_SIZE]);

/*
 * Allocate a page-aligned DMA-BUF from /dev/dma_heap/system (or heap_path)
 * opened read-only (O_RDONLY | O_CLOEXEC | O_NONBLOCK, matching OS4 0444
 * /dev/dma_heap/system permissions) via DMA_HEAP_IOCTL_ALLOC (0xC0184800)
 * with returned buffer fd_flags = O_RDWR | O_CLOEXEC.
 * Always closes the heap device fd before returning.
 */
/* Detailed rollback/close diagnostics for xring_vdsp_dmabuf_alloc_ex(). */
typedef struct {
    int  heap_close_error;       /* non-zero if close(heap_fd) failed after DMA_HEAP_IOCTL_ALLOC */
    int  dmabuf_close_error;     /* non-zero if rollback close(dmabuf_fd) also failed */
    int  dmabuf_stash_error;     /* non-zero if persisting unclosed non-POSIX dmabuf_fd failed */
    int  unclosed_dmabuf_fd;     /* >= 0 if non-POSIX dmabuf_fd remains open awaiting retry; -1 otherwise */
    bool dmabuf_stashed_for_retry;
} xring_vdsp_dmabuf_alloc_diag_t;

XRING_VDSP_API int xring_vdsp_dmabuf_alloc(
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    int *out_dmabuf_fd,
    uint32_t *out_aligned_size,
    uint32_t *opt_eintr_retries);

/* Extended DMA-BUF allocator preserving dual heap/dmabuf close diagnostics on rollback. */
XRING_VDSP_API int xring_vdsp_dmabuf_alloc_ex(
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    int *out_dmabuf_fd,
    uint32_t *out_aligned_size,
    uint32_t *opt_eintr_retries,
    xring_vdsp_dmabuf_alloc_diag_t *opt_diag);

/*
 * Map an existing page-aligned DMA-BUF into the VDSP SMMU domain via
 * VDSP_IOCTL_MAP (0xC0185804). Enforces mem_type == XRING_VDSP_MEM_TYPE_GENERIC,
 * validates returned 32-bit IOVA against reserved/MMIO ranges (rolling back
 * with VDSP_IOCTL_UNMAP on forbidden IOVA), and records owner_thread.
 */
XRING_VDSP_API int xring_vdsp_map_dmabuf(
    int xvp_fd,
    int dmabuf_fd,
    size_t size,
    int32_t mem_type,
    const xring_vdsp_dev_ops_t *ops,
    xring_vdsp_dmabuf_map_t *out_map);

/*
 * Perform DMA_BUF_IOCTL_SYNC (0x40086200) on a VDSP-mapped DMA-BUF.
 * Fail-closed (-EPERM) if map->vdsp_mapped is false (prevents calling sync
 * before VDSP_IOCTL_MAP creates the kernel dma_buf_attachment).
 */
XRING_VDSP_API int xring_vdsp_sync_dmabuf(
    const xring_vdsp_dmabuf_map_t *map,
    uint64_t sync_flags,
    const xring_vdsp_dev_ops_t *ops);

/*
 * Symmetrically release a DMA-BUF mapping in strict reverse order:
 *   1. munmap CPU address (if cpu_mapped)
 *   2. VDSP_IOCTL_UNMAP (if vdsp_mapped; enforces same-thread owner_thread)
 *   3. close dmabuf_fd (if owns_dmabuf_fd)
 * Always completes lower-layer cleanup even if an earlier step returns an error.
 */
XRING_VDSP_API int xring_vdsp_unmap_dmabuf(
    int xvp_fd,
    xring_vdsp_dmabuf_map_t *map,
    const xring_vdsp_dev_ops_t *ops);

/*
 * Execute a complete, thread-safe, zero-leak XRP task submission lifecycle:
 *   open(/dev/xvp_queue) -> zero-mutation UNMAP ABI handshake ->
 *   DMA_HEAP_IOCTL_ALLOC -> VDSP_IOCTL_MAP -> mmap ->
 *   DMA_BUF_IOCTL_SYNC(START|WRITE) -> CPU payload fill -> SYNC(END|WRITE) ->
 *   XRP_IOCTL_ENQUEUE -> XRP_IOCTL_WAIT (bounded EINTR retry with remaining
 *   monotonic deadline; automatic XRP_IOCTL_CANCEL on timeout/interrupted wait) ->
 *   DMA_BUF_IOCTL_SYNC(START|READ) -> CPU readback -> SYNC(END|READ) ->
 *   munmap -> VDSP_IOCTL_UNMAP -> close(dmabuf_fd) -> close(xvp_fd).
 * Guarantees strict reverse cleanup on every error path (fd_delta == 0,
 * mapped_delta == 0).
 */
XRING_VDSP_API int xring_vdsp_submit_and_wait(
    const xring_vdsp_submit_req_t *req,
    xring_vdsp_submit_report_t *out_report);

/* ---------------- sram.bin Handshake (0x21->0x22) & PIL Lifecycle (0x31->0x41->0x51) ---------------- */

/* Request parameters for xring_vdsp_handshake(). */
typedef struct {
    const char                 *dev_path;    /* NULL -> /dev/xvp_queue */
    const xring_vdsp_dev_ops_t *ops;         /* NULL -> default hardened POSIX ops */
    uint32_t                    priority;    /* 0..3 */
    uint32_t                    timeout_ms;  /* 1..100000 ms (0 -> 5000 ms default) */
} xring_vdsp_handshake_req_t;

/* Structured report for stock sram.bin cmd_type=0x21 -> 0x22 handshake. */
typedef struct {
    bool                       handshake_ok;
    bool                       used_mock;
    int                        error_code;      /* 0 or negative errno */
    xring_vdsp_dev_node_info_t node;
    uint32_t                   msg_id;
    uint32_t                   priority;
    uint32_t                   timeout_ms;
    uint32_t                   req_cmd_type;    /* 0x21 */
    uint32_t                   resp_cmd_type;   /* expected 0x22 */
    uint32_t                   total_cycle;
    bool                       enqueued;
    bool                       wait_completed;
    bool                       timed_out;
    bool                       cancel_attempted;
    int                        cancel_rc;
    uint32_t                   cancel_status;
    bool                       cancel_busy;
    bool                       drain_completed;
    bool                       exception_active;
    uint32_t                   eintr_retries;
    int                        cleanup_error_code;   /* preserved close/teardown errno separate from error_code */
    char                       cleanup_stage[32];
    char                       stage[32];
} xring_vdsp_handshake_report_t;

/*
 * Execute a stock sram.bin cmd_type=0x21 handshake on /dev/xvp_queue and
 * verify the ch7 RX mailbox reply carries resp_cmd_type == 0x22.
 * Returns 0 on success or negative errno (with automatic CANCEL/close cleanup).
 */
XRING_VDSP_API int xring_vdsp_handshake(
    const xring_vdsp_handshake_req_t *req,
    xring_vdsp_handshake_report_t *out_report);

/* Request parameters for xring_vdsp_pil_run() (0x21 -> 0x31 -> 0x41 -> 0x51). */
typedef struct {
    const char                 *dev_path;          /* NULL -> /dev/xvp_queue */
    const char                 *heap_path;         /* NULL -> /dev/dma_heap/system */
    const xring_vdsp_dev_ops_t *ops;               /* NULL -> default hardened POSIX ops */
    const uint8_t              *elf_data;          /* Xtensa PIL ELF32 bytes */
    size_t                      elf_len;           /* 52 .. 16 MiB */
    const char                 *entry_name;        /* ASCII PIL name (NULL -> "open_pil_smoke"; "" -> -EINVAL) */
    uint32_t                    priority;          /* 0..3 */
    uint32_t                    timeout_ms;        /* 1..100000 ms (0 -> 5000 ms default) */
    uint32_t                    seed;              /* 0x41 inline seed (default 0xA55A0001 unless has_seed==true) */
    bool                        has_seed;          /* true -> honor seed verbatim including 0u */
    const uint8_t              *in_data;           /* optional 0x41 input DMA-BUF payload */
    size_t                      in_len;            /* 0 .. 64 MiB - 256 B */
    uint8_t                    *out_data;          /* optional 0x41 output buffer */
    size_t                      out_cap;           /* 0 .. 64 MiB - 256 B */
    bool                        skip_handshake;    /* true -> skip initial 0x21->0x22 check */
    bool                        skip_exec;         /* true -> skip 0x41 run after 0x31 register */
    bool                        skip_unload;       /* true -> skip 0x51 unload; pil_map stays synchronized with PIL & defers to queue_release */
    bool                        skip_elf_precheck; /* false (default): enforce local 4-PHDR sram.bin precheck */
    bool                        has_kernel_args;   /* true -> send 20B LE {W,H,S,P0,P1} in 0x41 in_data (excl. seed) */
    uint32_t                    kernel_args[XRING_VDSP_PIL_KERNEL_ARGS_COUNT]; /* {width, height, stride, param0, param1} */
    const uint8_t              *aux_data;          /* optional 0x41 buffer[2] INPUT (flag=0) payload (e.g. 3D LUT) */
    size_t                      aux_len;           /* 0 .. 64 MiB - 256 B (requires in_len > 0 and out_cap > 0) */
} xring_vdsp_pil_run_req_t;

/* Structured report for full Xtensa PIL lifecycle (0x21 -> 0x31 -> 0x41 -> 0x51). */
typedef struct {
    bool                       run_ok;
    bool                       used_mock;
    int                        error_code;      /* 0 or negative errno */
    xring_vdsp_dev_node_info_t node;
    xring_vdsp_xtlib_info_t    xtlib_info;
    bool                       elf_precheck_passed;
    uint32_t                   priority;
    uint32_t                   timeout_ms;
    bool                       handshake_attempted;
    bool                       handshake_ok;
    uint32_t                   handshake_msg_id;
    uint32_t                   handshake_resp_cmd_type;
    bool                       register_attempted;
    bool                       register_ok;
    uint32_t                   register_msg_id;
    uint32_t                   register_resp_cmd_type;
    uint32_t                   register_cmd_status;
    uint32_t                   assigned_func_id;
    uint32_t                   pil_buf_iova;
    uint32_t                   pil_buf_bytes;
    uint32_t                   pil_buf_aligned_size;
    bool                       exec_attempted;
    bool                       exec_ok;
    uint32_t                   exec_msg_id;
    uint32_t                   exec_resp_cmd_type;
    uint32_t                   exec_cmd_status;
    uint32_t                   exec_total_cycle;
    uint32_t                   exec_inline_out_size;
    uint8_t                    exec_inline_out[XRING_VDSP_XVP_INLINE_OUTDATA_SZ];
    uint32_t                   in_iova;
    uint32_t                   in_aligned_size;
    uint32_t                   out_iova;
    uint32_t                   out_aligned_size;
    uint32_t                   aux_iova;
    uint32_t                   aux_aligned_size;
    size_t                     in_bytes;
    size_t                     out_bytes;
    size_t                     aux_bytes;
    uint32_t                   in_crc32;
    uint32_t                   out_crc32;
    uint32_t                   aux_crc32;
    bool                       used_kernel_args;
    uint32_t                   kernel_args[XRING_VDSP_PIL_KERNEL_ARGS_COUNT];
    uint32_t                   prefetch_guard_bytes; /* XRING_VDSP_PREFETCH_GUARD_BYTES (256) */
    bool                       unload_attempted;
    bool                       unload_ok;
    int                        unload_rc;
    uint32_t                   unload_msg_id;
    uint32_t                   unload_cmd_status;
    bool                       timed_out;
    bool                       cancel_attempted;
    int                        cancel_rc;
    uint32_t                   cancel_status;
    bool                       cancel_busy;
    bool                       drain_completed;
    bool                       unmap_deferred_to_release;
    bool                       deferred_release_pending;
    uint32_t                   deferred_pending_count;
    bool                       exception_active;
    uint32_t                   eintr_retries;
    uint32_t                   map_count;
    uint32_t                   unmap_count;
    uint32_t                   sync_count;
    int                        cleanup_error_code;
    char                       cleanup_stage[32];
    char                       stage[32];
    char                       detail[128];
} xring_vdsp_pil_run_report_t;

/* Query retained deferred/pending cleanup record count for a mock, POSIX, or custom ops backend. */
XRING_VDSP_API uint32_t xring_vdsp_deferred_reclaim_count(
    const xring_vdsp_dev_ops_t *ops);

/*
 * Explicitly retry all pending/deferred cleanup records owned by the given
 * backend (failed xvp_fd closes, surviving CPU munmap calls, and owned DMA-BUF
 * fd closes once both CPU and VDSP mappings are confirmed released).
 * Records waiting on another live queue fd remain safely retained until the
 * last queue fd closes. Returns 0 if every retryable cleanup step succeeded,
 * or the first negative errno encountered while retrying.
 */
XRING_VDSP_API int xring_vdsp_retry_deferred_reclaim(
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *opt_remaining);

/* Snapshot of the process-wide POSIX multi-queue deferred reclamation coordinator. */
typedef struct {
    uint32_t open_queue_count;
    uint32_t open_queue_capacity;
    uint32_t open_queue_max_limit;
    uint32_t deferred_count;
    uint32_t deferred_capacity;
    uint32_t pending_close_queue_count;
    uint32_t deferred_reclaim_reserved;
    uint32_t dmabuf_close_error_count;
    int      last_dmabuf_close_error;
} xring_vdsp_posix_qcoord_stats_t;

/* Inspect current POSIX coordinator open-queue and deferred-cleanup table statistics. */
XRING_VDSP_API void xring_vdsp_posix_qcoord_get_stats(
    xring_vdsp_posix_qcoord_stats_t *out_stats);

/*
 * Configure an optional upper bound on simultaneously tracked POSIX queue fds.
 * Passing 0 restores the default ceiling (65536). Fails with -EBUSY if the new
 * limit is below the current open_queue_count, or -ERANGE if above 65536.
 */
XRING_VDSP_API int xring_vdsp_posix_qcoord_set_open_limit(uint32_t max_open_queues);

/*
 * Deterministic fault-injection and concurrency-interleaving hooks for offline
 * coordinator testing. All callbacks default to NULL in production.
 */
typedef struct {
    void *user_ctx;
    void *(*realloc_fn)(void *ctx, void *ptr, size_t size);
    void (*on_posix_drain_unlocked_fn)(void *ctx, size_t batch_count);
    int (*posix_close_dmabuf_fn)(void *ctx, int fd);
} xring_vdsp_coord_test_hooks_t;

/* Install or reset (hooks == NULL) offline coordinator test hooks. */
XRING_VDSP_API void xring_vdsp_coord_set_test_hooks(
    const xring_vdsp_coord_test_hooks_t *hooks);

/*
 * Execute a complete, SMMU-safe XRING O1 VDSP PIL lifecycle on /dev/xvp_queue:
 *   1. Local Fail-Closed 4-PHDR sram.bin xtlib compatibility precheck
 *      (unless req->skip_elf_precheck is set).
 *   2. Hardened /dev/xvp_queue open + zero-mutation UNMAP ABI check.
 *   3. Optional cmd_type=0x21 -> 0x22 handshake on the same xvp_fd.
 *   4. 128B-aligned 2x DMA-BUF alloc/map/sync + cmd_type=0x31 PIL registration
 *      (extracting dynamic func_id >= 1000 from out_data[0..3]).
 *   5. Optional cmd_type=0x41 custom op execution targeting assigned_func_id
 *      (with inline seed and optional READ/WRITE DMA-BUFs).
 *   6. Best-effort cmd_type=0x51 PIL unload BEFORE unmapping pil_map.
 *   7. Strict reverse-order teardown (or SMMU-safe close(xvp_fd) first when an
 *      in-flight task returns -EBUSY on CANCEL).
 */
XRING_VDSP_API int xring_vdsp_pil_run(
    const xring_vdsp_pil_run_req_t *req,
    xring_vdsp_pil_run_report_t *out_report);

#ifdef __cplusplus
}
#endif

#endif /* XRING_VDSP_DEV_H */
