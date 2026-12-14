/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_dev.c - Hardened POSIX char-device opening (segmented O_PATH +
 * O_NOFOLLOW + S_ISCHR + /proc/self/fd pinning + TOCTOU re-stat), thread-safe
 * virtual /dev/xvp_queue + /dev/dma_heap mock backend, non-destructive XRP
 * queue probing, and full DMA-BUF + XRP task submission lifecycle.
 *
 * Zero chmod/fchmod calls. Zero mutating ioctls during probing.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vdsp_xrp.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/statfs.h>
#endif
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000
#endif

#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
_Static_assert(O_PATH == 010000000, "Linux O_PATH ABI constant must be 010000000");
_Static_assert(O_CLOEXEC == XRING_VDSP_LINUX_O_CLOEXEC,
               "Linux O_CLOEXEC ABI constant must be 02000000");
_Static_assert((O_RDONLY | O_WRONLY | O_RDWR) == XRING_VDSP_LINUX_O_ACCMODE,
               "Linux access-mode mask must be 0003");
#endif

#ifdef O_PATH
#define VDSP_DEV_OPEN_DIR_FLAGS       (O_PATH | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define VDSP_DEV_OPEN_LEAF_PATH_FLAGS (O_PATH | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#else
#define VDSP_DEV_OPEN_DIR_FLAGS       (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define VDSP_DEV_OPEN_LEAF_PATH_FLAGS (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#endif

#define MOCK_FD_QUEUE_BASE   700
#define MOCK_FD_MDR_BASE     800
#define MOCK_FD_HEAP_BASE    900
#define MOCK_FD_DMABUF_BASE  1000
#define MOCK_FD_SLOTS        64u
#define MOCK_TASK_SLOTS      64u
#define MOCK_PIL_SLOTS       16u
#define MOCK_IOVA_BASE       0x80504000u
#define MOCK_IOVA_LIMIT      0x9FFBFFFFu

#ifdef __linux__
#define VDSP_LINUX_DMA_BUF_MAGIC    0x444D4142UL /* "DMAB" (linux/magic.h) */
#define VDSP_LINUX_ANON_INODE_MAGIC 0x09041934UL /* anon_inodefs (linux/magic.h) */
#endif

/* Lock independent priority ceiling against real-silicon #209 verified 4-queue hardware. */
_Static_assert(XRING_VDSP_XVP_DEFAULT_QUEUES == 4u &&
               XRING_VDSP_MAX_PRIORITY == XRING_VDSP_XVP_DEFAULT_QUEUES - 1u,
               "XRING O1 real-silicon queue count (4) and max_priority (3) must match");

typedef struct {
    bool      fd_open;      /* userspace dmabuf fd is currently open */
    uint32_t  size;         /* preserved while fd_open || cpu_mapped || vdsp_mapped */
    uint32_t  fd_flags;     /* DMA_HEAP_IOCTL_ALLOC fd_flags (O_RDWR|O_CLOEXEC, etc.) */
    uint8_t  *backing;      /* freed only when !fd_open && !cpu_mapped && !vdsp_mapped */
    bool      cpu_mapped;
    bool      vdsp_mapped;
    uint32_t  iova;
    int32_t   mapped_type;
    pthread_t map_owner;
    bool      write_sync_open;
    bool      read_sync_open;
} mock_dmabuf_slot_t;

static bool mock_dmabuf_slot_busy(const mock_dmabuf_slot_t *s)
{
    return s && (s->fd_open || s->cpu_mapped || s->vdsp_mapped || s->backing != NULL);
}

static void mock_dmabuf_maybe_reclaim(mock_dmabuf_slot_t *s)
{
    if (!s || s->fd_open || s->cpu_mapped || s->vdsp_mapped)
        return;
    if (s->backing) {
        free(s->backing);
        s->backing = NULL;
    }
    s->size = 0u;
    s->fd_flags = 0u;
    s->iova = 0u;
    s->mapped_type = 0;
    s->write_sync_open = false;
    s->read_sync_open = false;
}

typedef struct {
    bool                            in_use;
    bool                            cancel_busy_seen;
    bool                            fw_hung; /* true when sram.bin exits without ch7 RX reply */
    struct xring_vdsp_xvp_task_info task;
} mock_task_slot_t;

typedef struct {
    bool     in_use;
    uint32_t func_id;
    uint32_t pil_iova;
    uint32_t pil_buf_bytes;
    char     entry_name[64];
} mock_pil_slot_t;

typedef struct {
    bool     in_use;
    int      dmabuf_fd;
    bool     owns_dmabuf_fd;
    uint32_t size;
    uint32_t iova;
    bool     vdsp_mapped;
    bool     cpu_mapped;
    void    *cpu_addr;
    bool     pil_bound;
    uint32_t pil_func_id;
} mock_deferred_reclaim_t;

typedef struct {
    uint32_t                next_msg_id;
    uint64_t                pending_close_queue_fd_mask;
    mock_dmabuf_slot_t      dmabufs[MOCK_FD_SLOTS];
    mock_task_slot_t        tasks[MOCK_TASK_SLOTS];
    mock_pil_slot_t         pils[MOCK_PIL_SLOTS];
    mock_deferred_reclaim_t deferred[MOCK_FD_SLOTS];
} mock_runtime_state_t;

/* Process-wide multi-queue deferred/pending cleanup coordinator for POSIX /dev/xvp_queue. */
#define POSIX_QCOORD_INIT_CAP        64u
#define POSIX_QCOORD_HARD_MAX_SLOTS  65536u

typedef struct {
    int      fd;
    dev_t    dev;
    dev_t    rdev;
    bool     close_pending;
    uint64_t attempt_gen;
} posix_open_queue_entry_t;

typedef struct {
    bool     has_dev;
    dev_t    dev;
    dev_t    rdev;
    int      dmabuf_fd;
    bool     owns_dmabuf_fd;
    bool     dmabuf_close_attempted;
    int      dmabuf_close_err;
    bool     has_dmabuf_id;
    uint64_t dmabuf_dev;
    uint64_t dmabuf_ino;
    uint32_t size;
    uint32_t iova;
    bool     vdsp_mapped;
    bool     cpu_mapped;
    void    *cpu_addr;
    bool     pil_bound;
    uint32_t pil_func_id;
    uint64_t attempt_gen;
} posix_deferred_reclaim_t;

typedef struct {
    xring_vdsp_dev_ops_t ops;
    bool                 is_queue_fd;
    int                  xvp_fd;
    int                  dmabuf_fd;
    bool                 owns_dmabuf_fd;
    uint32_t             size;
    int32_t              mem_type;
    uint32_t             iova;
    bool                 vdsp_mapped;
    bool                 cpu_mapped;
    void                *cpu_addr;
    bool                 pil_bound;
    uint32_t             pil_func_id;
    uint64_t             attempt_gen;
} custom_pending_cleanup_t;

static pthread_mutex_t           g_posix_qcoord_lock = PTHREAD_MUTEX_INITIALIZER;
static posix_open_queue_entry_t *g_posix_open_queues = NULL;
static size_t                    g_posix_open_queues_len = 0u;
static size_t                    g_posix_open_queues_cap = 0u;
static uint32_t                  g_posix_open_queues_max = 0u; /* 0 -> POSIX_QCOORD_HARD_MAX_SLOTS */
static posix_deferred_reclaim_t *g_posix_deferred = NULL;
static size_t                    g_posix_deferred_len = 0u;
static size_t                    g_posix_deferred_cap = 0u;
static size_t                    g_posix_deferred_reserved = 0u;
static size_t                    g_posix_deferred_reclaim_reserved = 0u;
static uint32_t                  g_posix_dmabuf_close_errors = 0u;
static int                       g_posix_last_dmabuf_close_err = 0;
static uint64_t                  g_posix_drain_gen = 0u;

static pthread_mutex_t           g_custom_cleanup_lock = PTHREAD_MUTEX_INITIALIZER;
static custom_pending_cleanup_t *g_custom_cleanup = NULL;
static size_t                    g_custom_cleanup_len = 0u;
static size_t                    g_custom_cleanup_cap = 0u;
static size_t                    g_custom_cleanup_reserved = 0u;
static size_t                    g_custom_cleanup_reclaim_reserved = 0u;
static uint64_t                  g_custom_drain_gen = 0u;

/* Leaf lock (never acquires any other lock inside) for offline test hooks. */
static pthread_mutex_t                g_coord_hooks_lock = PTHREAD_MUTEX_INITIALIZER;
static xring_vdsp_coord_test_hooks_t  g_coord_hooks;

static bool path_is_queue_node(const char *path);
static bool path_is_mdr_node(const char *path);
static int posix_munmap_fd(void *ctx, void *addr, size_t len);
static bool ops_is_direct_mock(const xring_vdsp_dev_ops_t *ops);
static bool ops_is_posix_coord(const xring_vdsp_dev_ops_t *ops);
static bool ops_uses_posix_close(const xring_vdsp_dev_ops_t *ops);
static int mock_stash_deferred_slot(
    xring_vdsp_mock_xvp_dev_t *m,
    const xring_vdsp_dmabuf_map_t *map,
    bool force_stash,
    bool pil_bound,
    uint32_t pil_func_id,
    bool *out_stashed);

static void coord_hooks_snapshot(xring_vdsp_coord_test_hooks_t *out)
{
    pthread_mutex_lock(&g_coord_hooks_lock);
    *out = g_coord_hooks;
    pthread_mutex_unlock(&g_coord_hooks_lock);
}

static void *coord_realloc(void *ptr, size_t bytes)
{
    xring_vdsp_coord_test_hooks_t hooks;

    coord_hooks_snapshot(&hooks);
    if (hooks.realloc_fn)
        return hooks.realloc_fn(hooks.user_ctx, ptr, bytes);
    return realloc(ptr, bytes);
}

static void posix_qcoord_record_dmabuf_close_err(int err)
{
    if (err == 0)
        return;
    pthread_mutex_lock(&g_posix_qcoord_lock);
    g_posix_dmabuf_close_errors++;
    g_posix_last_dmabuf_close_err = err;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
}

static void capture_posix_dmabuf_id(int dmabuf_fd,
                                    bool *out_has_id,
                                    uint64_t *out_dev,
                                    uint64_t *out_ino)
{
    struct stat st;

    if (out_has_id)
        *out_has_id = false;
    if (out_dev)
        *out_dev = 0u;
    if (out_ino)
        *out_ino = 0u;
    if (dmabuf_fd < 0)
        return;

    memset(&st, 0, sizeof(st));
    errno = 0;
    if (fstat(dmabuf_fd, &st) == 0) {
        if (out_has_id)
            *out_has_id = true;
        if (out_dev)
            *out_dev = (uint64_t)st.st_dev;
        if (out_ino)
            *out_ino = (uint64_t)st.st_ino;
    }
}

/*
 * B3 (Linux close(2) semantics):
 *   - Only close a POSIX dmabuf_fd that has NEVER had close() attempted yet, and
 *     ONLY when its original (st_dev, st_ino) identity was captured (has_id == true)
 *     and matches fstat(fd) immediately before closing. If has_id is false or
 *     fstat(fd) fails/mismatches, refuse closing so a reused fd is never closed.
 *   - Once close() runs on a fd, Linux has already released the fd slot even on
 *     EIO/EINTR; immediately clear fd=-1/owns=false/attempted=true and record any
 *     diagnostic error so no retry can ever close a reused fd belonging to another
 *     thread or resource.
 */
static int posix_close_dmabuf_once(int *fd_ptr,
                                   bool *owns_ptr,
                                   bool *attempted_ptr,
                                   bool has_id,
                                   uint64_t exp_dev,
                                   uint64_t exp_ino,
                                   int *out_err)
{
    int fd;
    int crc;
    struct stat st;
    xring_vdsp_coord_test_hooks_t hooks;

    if (out_err)
        *out_err = 0;
    if (!fd_ptr || !owns_ptr)
        return -EINVAL;

    fd = *fd_ptr;
    if (!(*owns_ptr) || fd < 0) {
        *fd_ptr = -1;
        *owns_ptr = false;
        return 0;
    }
    if (attempted_ptr && *attempted_ptr) {
        *fd_ptr = -1;
        *owns_ptr = false;
        return 0;
    }

    memset(&st, 0, sizeof(st));
    errno = 0;
    if (!has_id ||
        fstat(fd, &st) != 0 ||
        (uint64_t)st.st_dev != exp_dev ||
        (uint64_t)st.st_ino != exp_ino) {
        int id_err = has_id ? -EBADF : -EIDRM;
        *fd_ptr = -1;
        *owns_ptr = false;
        if (attempted_ptr)
            *attempted_ptr = true;
        if (out_err)
            *out_err = id_err;
        posix_qcoord_record_dmabuf_close_err(id_err);
        return id_err;
    }

    coord_hooks_snapshot(&hooks);
    if (hooks.posix_close_dmabuf_fn) {
        crc = hooks.posix_close_dmabuf_fn(hooks.user_ctx, fd);
    } else {
        errno = 0;
        crc = (close(fd) == 0) ? 0 : ((errno > 0) ? -errno : -EIO);
    }

    *fd_ptr = -1;
    *owns_ptr = false;
    if (attempted_ptr)
        *attempted_ptr = true;

    if (crc != 0) {
        int err = (crc < 0) ? crc : -EPROTO;
        if (out_err)
            *out_err = err;
        posix_qcoord_record_dmabuf_close_err(err);
        return err;
    }
    return 0;
}

static uint32_t popcount_u64_dev(uint64_t v)
{
    uint32_t cnt = 0u;
    while (v != 0u) {
        v &= (v - 1u);
        cnt++;
    }
    return cnt;
}

static uint32_t posix_qcoord_effective_open_limit_locked(void)
{
    return (g_posix_open_queues_max > 0u)
        ? g_posix_open_queues_max
        : POSIX_QCOORD_HARD_MAX_SLOTS;
}

static void posix_qcoord_maybe_shrink_locked(void)
{
    if (g_posix_open_queues_len == 0u && g_posix_open_queues != NULL) {
        free(g_posix_open_queues);
        g_posix_open_queues = NULL;
        g_posix_open_queues_cap = 0u;
    }
    /*
     * B2: Never shrink below g_posix_deferred_len + g_posix_deferred_reserved +
     * g_posix_deferred_reclaim_reserved so in-flight unlocked reclaim batches retain
     * infallible zero-allocation re-insert capacity.
     */
    if (g_posix_deferred_len == 0u &&
        g_posix_deferred_reserved == 0u &&
        g_posix_deferred_reclaim_reserved == 0u &&
        g_posix_deferred != NULL) {
        free(g_posix_deferred);
        g_posix_deferred = NULL;
        g_posix_deferred_cap = 0u;
    }
}

static int posix_qcoord_ensure_deferred_cap_locked(size_t needed)
{
    size_t new_cap;
    posix_deferred_reclaim_t *grown;

    if (needed <= g_posix_deferred_cap)
        return 0;
    new_cap = (g_posix_deferred_cap == 0u) ? POSIX_QCOORD_INIT_CAP : g_posix_deferred_cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap > SIZE_MAX / sizeof(*grown))
        return -ENOMEM;
    grown = (posix_deferred_reclaim_t *)coord_realloc(g_posix_deferred, new_cap * sizeof(*grown));
    if (!grown)
        return -ENOMEM;
    g_posix_deferred = grown;
    g_posix_deferred_cap = new_cap;
    return 0;
}

static int posix_qcoord_reserve_deferred(size_t count)
{
    size_t in_use;
    size_t needed;
    int rc;

    if (count == 0u)
        return 0;
    pthread_mutex_lock(&g_posix_qcoord_lock);
    if (g_posix_deferred_reserved > SIZE_MAX - g_posix_deferred_reclaim_reserved) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return -ENOMEM;
    }
    in_use = g_posix_deferred_reserved + g_posix_deferred_reclaim_reserved;
    if (g_posix_deferred_len > SIZE_MAX - in_use) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return -ENOMEM;
    }
    in_use += g_posix_deferred_len;
    if (count > SIZE_MAX - in_use) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return -ENOMEM;
    }
    needed = in_use + count;
    rc = posix_qcoord_ensure_deferred_cap_locked(needed);
    if (rc == 0)
        g_posix_deferred_reserved += count;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return rc;
}

static void posix_qcoord_unreserve_deferred(size_t count)
{
    if (count == 0u)
        return;
    pthread_mutex_lock(&g_posix_qcoord_lock);
    if (count >= g_posix_deferred_reserved)
        g_posix_deferred_reserved = 0u;
    else
        g_posix_deferred_reserved -= count;
    posix_qcoord_maybe_shrink_locked();
    pthread_mutex_unlock(&g_posix_qcoord_lock);
}

static int posix_qcoord_track_open(int fd, dev_t dev, dev_t rdev)
{
    size_t i;
    uint32_t max_lim;

    if (fd < 0)
        return -EBADF;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].fd == fd) {
            g_posix_open_queues[i].dev = dev;
            g_posix_open_queues[i].rdev = rdev;
            g_posix_open_queues[i].close_pending = false;
            g_posix_open_queues[i].attempt_gen = 0u;
            pthread_mutex_unlock(&g_posix_qcoord_lock);
            return 0;
        }
    }
    max_lim = posix_qcoord_effective_open_limit_locked();
    if (g_posix_open_queues_len >= (size_t)max_lim) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return -ENOSPC;
    }
    if (g_posix_open_queues_len == g_posix_open_queues_cap) {
        size_t new_cap = (g_posix_open_queues_cap == 0u)
            ? POSIX_QCOORD_INIT_CAP
            : (g_posix_open_queues_cap * 2u);
        posix_open_queue_entry_t *grown;
        if (new_cap > (size_t)max_lim)
            new_cap = (size_t)max_lim;
        if (new_cap <= g_posix_open_queues_len)
            new_cap = g_posix_open_queues_len + 1u;
        if (new_cap > SIZE_MAX / sizeof(*grown)) {
            pthread_mutex_unlock(&g_posix_qcoord_lock);
            return -ENOMEM;
        }
        grown = (posix_open_queue_entry_t *)realloc(
            g_posix_open_queues, new_cap * sizeof(*grown));
        if (!grown) {
            pthread_mutex_unlock(&g_posix_qcoord_lock);
            return -ENOMEM;
        }
        g_posix_open_queues = grown;
        g_posix_open_queues_cap = new_cap;
    }
    g_posix_open_queues[g_posix_open_queues_len].fd = fd;
    g_posix_open_queues[g_posix_open_queues_len].dev = dev;
    g_posix_open_queues[g_posix_open_queues_len].rdev = rdev;
    g_posix_open_queues[g_posix_open_queues_len].close_pending = false;
    g_posix_open_queues[g_posix_open_queues_len].attempt_gen = 0u;
    g_posix_open_queues_len++;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return 0;
}

static bool posix_qcoord_lookup_fd(int fd, dev_t *out_dev, dev_t *out_rdev)
{
    size_t i;
    bool found = false;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].fd == fd) {
            if (out_dev)
                *out_dev = g_posix_open_queues[i].dev;
            if (out_rdev)
                *out_rdev = g_posix_open_queues[i].rdev;
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return found;
}

static int posix_qcoord_mark_close_pending(int fd, bool has_dev, dev_t dev, dev_t rdev)
{
    size_t i;

    if (fd < 0)
        return -EBADF;
    pthread_mutex_lock(&g_posix_qcoord_lock);
    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].fd == fd) {
            g_posix_open_queues[i].close_pending = true;
            g_posix_open_queues[i].attempt_gen = 0u;
            pthread_mutex_unlock(&g_posix_qcoord_lock);
            return 0;
        }
    }
    if (has_dev) {
        if (g_posix_open_queues_len == g_posix_open_queues_cap) {
            size_t new_cap = (g_posix_open_queues_cap == 0u)
                ? POSIX_QCOORD_INIT_CAP
                : (g_posix_open_queues_cap * 2u);
            posix_open_queue_entry_t *grown;
            if (new_cap > SIZE_MAX / sizeof(posix_open_queue_entry_t)) {
                pthread_mutex_unlock(&g_posix_qcoord_lock);
                return -ENOMEM;
            }
            grown = (posix_open_queue_entry_t *)coord_realloc(
                g_posix_open_queues, new_cap * sizeof(*grown));
            if (!grown) {
                pthread_mutex_unlock(&g_posix_qcoord_lock);
                return -ENOMEM;
            }
            g_posix_open_queues = grown;
            g_posix_open_queues_cap = new_cap;
        }
        g_posix_open_queues[g_posix_open_queues_len].fd = fd;
        g_posix_open_queues[g_posix_open_queues_len].dev = dev;
        g_posix_open_queues[g_posix_open_queues_len].rdev = rdev;
        g_posix_open_queues[g_posix_open_queues_len].close_pending = true;
        g_posix_open_queues[g_posix_open_queues_len].attempt_gen = 0u;
        g_posix_open_queues_len++;
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return -ENOENT;
}

static uint32_t posix_qcoord_open_count_locked(dev_t dev, dev_t rdev)
{
    size_t i;
    uint32_t cnt = 0u;

    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].dev == dev &&
            g_posix_open_queues[i].rdev == rdev) {
            cnt++;
        }
    }
    return cnt;
}

static uint32_t posix_qcoord_pending_close_count_locked(void)
{
    size_t i;
    uint32_t cnt = 0u;

    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].close_pending)
            cnt++;
    }
    return cnt;
}

static int posix_qcoord_push_deferred_locked(const posix_deferred_reclaim_t *rec,
                                             size_t *opt_reserved_budget)
{
    if (!rec)
        return -EINVAL;

    /*
     * Invariant: g_posix_deferred_len + g_posix_deferred_reserved +
     * g_posix_deferred_reclaim_reserved <= g_posix_deferred_cap.
     */
    if (opt_reserved_budget && *opt_reserved_budget > 0u && g_posix_deferred_reserved > 0u) {
        /* Convert 1 pre-reserved slot directly into a live entry (zero allocation). */
        if (!g_posix_deferred || g_posix_deferred_len >= g_posix_deferred_cap)
            return -ENOMEM;
        g_posix_deferred_reserved--;
        (*opt_reserved_budget)--;
        g_posix_deferred[g_posix_deferred_len++] = *rec;
        return 0;
    }

    {
        size_t total;
        if (g_posix_deferred_reserved > SIZE_MAX - g_posix_deferred_reclaim_reserved)
            return -ENOMEM;
        total = g_posix_deferred_reserved + g_posix_deferred_reclaim_reserved;
        if (g_posix_deferred_len > SIZE_MAX - total)
            return -ENOMEM;
        total += g_posix_deferred_len;
        if (total >= g_posix_deferred_cap) {
            int rc;
            if (total == SIZE_MAX)
                return -ENOMEM;
            rc = posix_qcoord_ensure_deferred_cap_locked(total + 1u);
            if (rc != 0)
                return rc;
        }
    }
    g_posix_deferred[g_posix_deferred_len++] = *rec;
    return 0;
}

static void posix_qcoord_drain_batches(bool has_dev_filter,
                                       dev_t dev,
                                       dev_t rdev,
                                       int *out_first_err)
{
    uint64_t my_gen;
    int first_err = 0;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    my_gen = ++g_posix_drain_gen;
    pthread_mutex_unlock(&g_posix_qcoord_lock);

    for (;;) {
        posix_deferred_reclaim_t batch[32];
        size_t batch_cnt = 0u;
        size_t i;
        xring_vdsp_coord_test_hooks_t hooks;

        pthread_mutex_lock(&g_posix_qcoord_lock);
        for (i = 0u; i < g_posix_deferred_len && batch_cnt < 32u; ) {
            posix_deferred_reclaim_t *d = &g_posix_deferred[i];
            bool dev_match = (!has_dev_filter ||
                              (d->has_dev && d->dev == dev && d->rdev == rdev));
            bool take = false;
            if (dev_match && d->attempt_gen != my_gen) {
                if (!d->vdsp_mapped) {
                    take = true;
                } else if (d->has_dev &&
                           posix_qcoord_open_count_locked(d->dev, d->rdev) == 0u) {
                    d->vdsp_mapped = false;
                    d->iova = 0u;
                    d->pil_bound = false;
                    take = true;
                } else if (d->cpu_mapped) {
                    /* Safe to retry CPU munmap even while another queue fd holds VDSP mapping. */
                    take = true;
                }
            }
            if (take) {
                d->attempt_gen = my_gen;
                batch[batch_cnt++] = *d;
                g_posix_deferred[i] = g_posix_deferred[g_posix_deferred_len - 1u];
                g_posix_deferred_len--;
            } else {
                ++i;
            }
        }
        /*
         * B2: Atomically convert the removed batch_cnt slots into non-stealable
         * reclaim_reserved capacity BEFORE unlocking so neither shrink nor concurrent
         * submissions can consume our guaranteed re-insert slots.
         */
        g_posix_deferred_reclaim_reserved += batch_cnt;
        pthread_mutex_unlock(&g_posix_qcoord_lock);

        if (batch_cnt == 0u)
            break;

        coord_hooks_snapshot(&hooks);
        if (hooks.on_posix_drain_unlocked_fn)
            hooks.on_posix_drain_unlocked_fn(hooks.user_ctx, batch_cnt);

        for (i = 0u; i < batch_cnt; ++i) {
            posix_deferred_reclaim_t *d = &batch[i];
            if (d->cpu_mapped && d->cpu_addr && d->size > 0u) {
                int mrc = posix_munmap_fd(NULL, d->cpu_addr, (size_t)d->size);
                if (mrc == 0) {
                    d->cpu_mapped = false;
                    d->cpu_addr = NULL;
                } else if (first_err == 0) {
                    first_err = mrc;
                }
            }
            if (!d->cpu_mapped && !d->vdsp_mapped &&
                d->owns_dmabuf_fd && d->dmabuf_fd >= 0) {
                int cerr = 0;
                int drc = posix_close_dmabuf_once(
                    &d->dmabuf_fd, &d->owns_dmabuf_fd, &d->dmabuf_close_attempted,
                    d->has_dmabuf_id, d->dmabuf_dev, d->dmabuf_ino, &cerr);
                if (drc != 0) {
                    d->dmabuf_close_err = cerr;
                    if (first_err == 0)
                        first_err = cerr;
                }
            }
        }

        /*
         * B2: Re-insert any surviving records directly into the pre-reserved
         * reclaim capacity with ZERO allocation (infallible), then release
         * the batch's reclaim_reserved count in the same critical section.
         */
        pthread_mutex_lock(&g_posix_qcoord_lock);
        for (i = 0u; i < batch_cnt; ++i) {
            posix_deferred_reclaim_t *d = &batch[i];
            if (d->vdsp_mapped || d->cpu_mapped ||
                (d->owns_dmabuf_fd && d->dmabuf_fd >= 0)) {
                if (d->vdsp_mapped && d->has_dev &&
                    posix_qcoord_open_count_locked(d->dev, d->rdev) == 0u) {
                    /* Last queue fd closed concurrently while munmap ran outside the lock. */
                    d->vdsp_mapped = false;
                    d->iova = 0u;
                    d->pil_bound = false;
                    d->attempt_gen = 0u;
                }
                if (g_posix_deferred != NULL && g_posix_deferred_len < g_posix_deferred_cap) {
                    g_posix_deferred[g_posix_deferred_len++] = *d;
                } else if (first_err == 0) {
                    first_err = -ENOMEM;
                }
            }
        }
        if (batch_cnt >= g_posix_deferred_reclaim_reserved)
            g_posix_deferred_reclaim_reserved = 0u;
        else
            g_posix_deferred_reclaim_reserved -= batch_cnt;
        pthread_mutex_unlock(&g_posix_qcoord_lock);
    }

    pthread_mutex_lock(&g_posix_qcoord_lock);
    posix_qcoord_maybe_shrink_locked();
    pthread_mutex_unlock(&g_posix_qcoord_lock);

    if (out_first_err && *out_first_err == 0 && first_err != 0)
        *out_first_err = first_err;
}

static void posix_qcoord_on_close(int fd)
{
    size_t i;
    bool matched = false;
    bool should_drain = false;
    dev_t dev = 0, rdev = 0;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    for (i = 0u; i < g_posix_open_queues_len; ++i) {
        if (g_posix_open_queues[i].fd == fd) {
            dev = g_posix_open_queues[i].dev;
            rdev = g_posix_open_queues[i].rdev;
            g_posix_open_queues[i] = g_posix_open_queues[g_posix_open_queues_len - 1u];
            g_posix_open_queues_len--;
            matched = true;
            break;
        }
    }
    if (matched && posix_qcoord_open_count_locked(dev, rdev) == 0u)
        should_drain = true;
    if (!should_drain)
        posix_qcoord_maybe_shrink_locked();
    pthread_mutex_unlock(&g_posix_qcoord_lock);

    if (should_drain)
        posix_qcoord_drain_batches(true, dev, rdev, NULL);
}

static int posix_qcoord_stash_record(
    bool has_dev,
    dev_t dev,
    dev_t rdev,
    bool require_open_queue,
    const xring_vdsp_dmabuf_map_t *map,
    bool pil_bound,
    uint32_t pil_func_id,
    size_t *opt_reserved_budget,
    bool *out_stashed)
{
    posix_deferred_reclaim_t rec;
    int rc;

    if (out_stashed)
        *out_stashed = false;
    if (!map)
        return -EINVAL;

    memset(&rec, 0, sizeof(rec));
    rec.has_dev = has_dev;
    rec.dev = dev;
    rec.rdev = rdev;
    rec.dmabuf_fd = map->dmabuf_close_attempted ? -1 : map->dmabuf_fd;
    rec.owns_dmabuf_fd = map->dmabuf_close_attempted ? false : map->owns_dmabuf_fd;
    rec.dmabuf_close_attempted = map->dmabuf_close_attempted;
    rec.dmabuf_close_err = map->dmabuf_close_error;
    rec.has_dmabuf_id = map->has_dmabuf_id;
    rec.dmabuf_dev = map->dmabuf_dev;
    rec.dmabuf_ino = map->dmabuf_ino;
    rec.size = map->size;
    rec.iova = map->iova;
    rec.vdsp_mapped = map->vdsp_mapped;
    rec.cpu_mapped = map->cpu_mapped;
    rec.cpu_addr = map->cpu_addr;
    rec.pil_bound = pil_bound;
    rec.pil_func_id = pil_func_id;
    rec.attempt_gen = 0u;

    if (!rec.vdsp_mapped && !rec.cpu_mapped &&
        (!rec.owns_dmabuf_fd || rec.dmabuf_fd < 0))
        return 0;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    if (require_open_queue && has_dev && posix_qcoord_open_count_locked(dev, rdev) == 0u) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return 0;
    }
    rc = posix_qcoord_push_deferred_locked(&rec, opt_reserved_budget);
    if (rc == 0 && out_stashed)
        *out_stashed = true;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return rc;
}

static int posix_qcoord_retry_all(uint32_t *opt_remaining)
{
    uint64_t my_gen;
    int first_err = 0;
    uint32_t rem = 0u;

    pthread_mutex_lock(&g_posix_qcoord_lock);
    my_gen = ++g_posix_drain_gen;
    pthread_mutex_unlock(&g_posix_qcoord_lock);

    /* Phase A: Retry closing any POSIX queue fds whose earlier close() failed. */
    for (;;) {
        posix_open_queue_entry_t qbatch[32];
        size_t qcnt = 0u;
        size_t i;

        pthread_mutex_lock(&g_posix_qcoord_lock);
        for (i = 0u; i < g_posix_open_queues_len && qcnt < 32u; ++i) {
            if (g_posix_open_queues[i].close_pending &&
                g_posix_open_queues[i].attempt_gen != my_gen) {
                g_posix_open_queues[i].attempt_gen = my_gen;
                qbatch[qcnt++] = g_posix_open_queues[i];
            }
        }
        pthread_mutex_unlock(&g_posix_qcoord_lock);

        if (qcnt == 0u)
            break;

        for (i = 0u; i < qcnt; ++i) {
            struct stat st;
            bool remove_entry = false;
            memset(&st, 0, sizeof(st));
            errno = 0;
            if (fstat(qbatch[i].fd, &st) == 0 && S_ISCHR(st.st_mode) &&
                st.st_dev == qbatch[i].dev && st.st_rdev == qbatch[i].rdev) {
                errno = 0;
                if (close(qbatch[i].fd) == 0) {
                    remove_entry = true;
                } else {
                    int cerr = (errno > 0) ? -errno : -EIO;
                    if (first_err == 0)
                        first_err = cerr;
                }
            } else {
                /*
                 * On Linux, an earlier failed close() may already have released the fd
                 * slot (EBADF or reassigned to an unrelated inode): never close a reused fd.
                 */
                remove_entry = true;
            }
            if (remove_entry) {
                size_t k;
                pthread_mutex_lock(&g_posix_qcoord_lock);
                for (k = 0u; k < g_posix_open_queues_len; ++k) {
                    if (g_posix_open_queues[k].fd == qbatch[i].fd &&
                        g_posix_open_queues[k].close_pending) {
                        g_posix_open_queues[k] = g_posix_open_queues[g_posix_open_queues_len - 1u];
                        g_posix_open_queues_len--;
                        break;
                    }
                }
                pthread_mutex_unlock(&g_posix_qcoord_lock);
            }
        }
    }

    /* Phase B: Drain all retryable deferred/residual DMA-BUF records. */
    posix_qcoord_drain_batches(false, 0, 0, &first_err);

    pthread_mutex_lock(&g_posix_qcoord_lock);
    posix_qcoord_maybe_shrink_locked();
    rem = (uint32_t)g_posix_deferred_len + posix_qcoord_pending_close_count_locked();
    pthread_mutex_unlock(&g_posix_qcoord_lock);

    if (opt_remaining)
        *opt_remaining = rem;
    return first_err;
}

static bool dev_ops_match(const xring_vdsp_dev_ops_t *a, const xring_vdsp_dev_ops_t *b)
{
    if (!a || !b)
        return false;
    return (a->user_ctx == b->user_ctx &&
            a->open_chr_fn == b->open_chr_fn &&
            a->close_fn == b->close_fn &&
            a->ioctl_fn == b->ioctl_fn &&
            a->mmap_fn == b->mmap_fn &&
            a->munmap_fn == b->munmap_fn);
}

static void custom_cleanup_maybe_shrink_locked(void)
{
    if (g_custom_cleanup_len == 0u &&
        g_custom_cleanup_reserved == 0u &&
        g_custom_cleanup_reclaim_reserved == 0u &&
        g_custom_cleanup != NULL) {
        free(g_custom_cleanup);
        g_custom_cleanup = NULL;
        g_custom_cleanup_cap = 0u;
    }
}

static int custom_cleanup_ensure_cap_locked(size_t needed)
{
    size_t new_cap;
    custom_pending_cleanup_t *grown;

    if (needed <= g_custom_cleanup_cap)
        return 0;
    new_cap = (g_custom_cleanup_cap == 0u) ? 16u : g_custom_cleanup_cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap > SIZE_MAX / sizeof(*grown))
        return -ENOMEM;
    grown = (custom_pending_cleanup_t *)coord_realloc(g_custom_cleanup, new_cap * sizeof(*grown));
    if (!grown)
        return -ENOMEM;
    g_custom_cleanup = grown;
    g_custom_cleanup_cap = new_cap;
    return 0;
}

static int custom_cleanup_reserve(size_t count)
{
    size_t in_use;
    int rc;

    if (count == 0u)
        return 0;
    pthread_mutex_lock(&g_custom_cleanup_lock);
    if (g_custom_cleanup_reserved > SIZE_MAX - g_custom_cleanup_reclaim_reserved) {
        pthread_mutex_unlock(&g_custom_cleanup_lock);
        return -ENOMEM;
    }
    in_use = g_custom_cleanup_reserved + g_custom_cleanup_reclaim_reserved;
    if (g_custom_cleanup_len > SIZE_MAX - in_use || count > SIZE_MAX - (in_use + g_custom_cleanup_len)) {
        pthread_mutex_unlock(&g_custom_cleanup_lock);
        return -ENOMEM;
    }
    rc = custom_cleanup_ensure_cap_locked(in_use + g_custom_cleanup_len + count);
    if (rc == 0)
        g_custom_cleanup_reserved += count;
    pthread_mutex_unlock(&g_custom_cleanup_lock);
    return rc;
}

static void custom_cleanup_unreserve(size_t count)
{
    if (count == 0u)
        return;
    pthread_mutex_lock(&g_custom_cleanup_lock);
    if (count >= g_custom_cleanup_reserved)
        g_custom_cleanup_reserved = 0u;
    else
        g_custom_cleanup_reserved -= count;
    custom_cleanup_maybe_shrink_locked();
    pthread_mutex_unlock(&g_custom_cleanup_lock);
}

static int custom_cleanup_push_locked(const custom_pending_cleanup_t *rec,
                                      size_t *opt_reserved_budget)
{
    if (!rec)
        return -EINVAL;
    if (opt_reserved_budget && *opt_reserved_budget > 0u && g_custom_cleanup_reserved > 0u) {
        if (!g_custom_cleanup || g_custom_cleanup_len >= g_custom_cleanup_cap)
            return -ENOMEM;
        g_custom_cleanup_reserved--;
        (*opt_reserved_budget)--;
        g_custom_cleanup[g_custom_cleanup_len++] = *rec;
        return 0;
    }
    {
        size_t total;
        if (g_custom_cleanup_reserved > SIZE_MAX - g_custom_cleanup_reclaim_reserved)
            return -ENOMEM;
        total = g_custom_cleanup_reserved + g_custom_cleanup_reclaim_reserved;
        if (g_custom_cleanup_len > SIZE_MAX - total)
            return -ENOMEM;
        total += g_custom_cleanup_len;
        if (total >= g_custom_cleanup_cap) {
            int rc;
            if (total == SIZE_MAX)
                return -ENOMEM;
            rc = custom_cleanup_ensure_cap_locked(total + 1u);
            if (rc != 0)
                return rc;
        }
    }
    g_custom_cleanup[g_custom_cleanup_len++] = *rec;
    return 0;
}

static int custom_cleanup_stash_queue_fd(const xring_vdsp_dev_ops_t *ops,
                                         int xvp_fd,
                                         size_t *opt_reserved_budget)
{
    custom_pending_cleanup_t rec;
    size_t i;
    int rc;

    if (!ops || xvp_fd < 0)
        return -EINVAL;
    memset(&rec, 0, sizeof(rec));
    rec.ops = *ops;
    rec.is_queue_fd = true;
    rec.xvp_fd = xvp_fd;
    rec.dmabuf_fd = -1;

    pthread_mutex_lock(&g_custom_cleanup_lock);
    for (i = 0u; i < g_custom_cleanup_len; ++i) {
        if (g_custom_cleanup[i].is_queue_fd &&
            g_custom_cleanup[i].xvp_fd == xvp_fd &&
            dev_ops_match(&g_custom_cleanup[i].ops, ops)) {
            pthread_mutex_unlock(&g_custom_cleanup_lock);
            return 0;
        }
    }
    rc = custom_cleanup_push_locked(&rec, opt_reserved_budget);
    pthread_mutex_unlock(&g_custom_cleanup_lock);
    return rc;
}

static int custom_cleanup_stash_map(
    const xring_vdsp_dev_ops_t *ops,
    const xring_vdsp_dmabuf_map_t *map,
    int xvp_fd,
    bool pil_bound,
    uint32_t pil_func_id,
    size_t *opt_reserved_budget)
{
    custom_pending_cleanup_t rec;
    int rc;

    if (!ops || !map)
        return -EINVAL;
    memset(&rec, 0, sizeof(rec));
    rec.ops = *ops;
    rec.is_queue_fd = false;
    rec.xvp_fd = xvp_fd;
    rec.dmabuf_fd = map->dmabuf_fd;
    rec.owns_dmabuf_fd = map->owns_dmabuf_fd;
    rec.size = map->size;
    rec.mem_type = map->mem_type;
    rec.iova = map->iova;
    rec.vdsp_mapped = map->vdsp_mapped;
    rec.cpu_mapped = map->cpu_mapped;
    rec.cpu_addr = map->cpu_addr;
    rec.pil_bound = pil_bound;
    rec.pil_func_id = pil_func_id;

    pthread_mutex_lock(&g_custom_cleanup_lock);
    rc = custom_cleanup_push_locked(&rec, opt_reserved_budget);
    pthread_mutex_unlock(&g_custom_cleanup_lock);
    return rc;
}

static uint32_t custom_cleanup_count(const xring_vdsp_dev_ops_t *ops)
{
    size_t i;
    uint32_t cnt = 0u;

    if (!ops)
        return 0u;
    pthread_mutex_lock(&g_custom_cleanup_lock);
    for (i = 0u; i < g_custom_cleanup_len; ++i) {
        if (dev_ops_match(&g_custom_cleanup[i].ops, ops))
            cnt++;
    }
    pthread_mutex_unlock(&g_custom_cleanup_lock);
    return cnt;
}

static int custom_cleanup_retry(const xring_vdsp_dev_ops_t *ops, uint32_t *opt_remaining)
{
    uint64_t my_gen;
    int first_err = 0;
    size_t i;
    uint32_t open_q_rem = 0u;
    uint32_t rem = 0u;

    if (!ops)
        return -EINVAL;

    pthread_mutex_lock(&g_custom_cleanup_lock);
    my_gen = ++g_custom_drain_gen;
    pthread_mutex_unlock(&g_custom_cleanup_lock);

    /* Phase A: Retry failed queue fd closes first so queue_release can run. */
    for (;;) {
        custom_pending_cleanup_t batch[16];
        bool keep[16];
        size_t bcnt = 0u;

        pthread_mutex_lock(&g_custom_cleanup_lock);
        for (i = 0u; i < g_custom_cleanup_len && bcnt < 16u; ) {
            if (g_custom_cleanup[i].is_queue_fd &&
                g_custom_cleanup[i].attempt_gen != my_gen &&
                dev_ops_match(&g_custom_cleanup[i].ops, ops)) {
                g_custom_cleanup[i].attempt_gen = my_gen;
                batch[bcnt] = g_custom_cleanup[i];
                keep[bcnt] = false;
                bcnt++;
                g_custom_cleanup[i] = g_custom_cleanup[g_custom_cleanup_len - 1u];
                g_custom_cleanup_len--;
            } else {
                ++i;
            }
        }
        g_custom_cleanup_reclaim_reserved += bcnt;
        pthread_mutex_unlock(&g_custom_cleanup_lock);

        if (bcnt == 0u)
            break;

        for (i = 0u; i < bcnt; ++i) {
            int crc = ops->close_fn
                ? ops->close_fn(ops->user_ctx, batch[i].xvp_fd)
                : -EINVAL;
            if (crc != 0) {
                int err = (crc < 0) ? crc : -EPROTO;
                if (first_err == 0)
                    first_err = err;
                if (err != -EBADF)
                    keep[i] = true;
            }
        }

        pthread_mutex_lock(&g_custom_cleanup_lock);
        for (i = 0u; i < bcnt; ++i) {
            if (keep[i]) {
                if (g_custom_cleanup != NULL && g_custom_cleanup_len < g_custom_cleanup_cap) {
                    g_custom_cleanup[g_custom_cleanup_len++] = batch[i];
                } else if (first_err == 0) {
                    first_err = -ENOMEM;
                }
            }
        }
        if (bcnt >= g_custom_cleanup_reclaim_reserved)
            g_custom_cleanup_reclaim_reserved = 0u;
        else
            g_custom_cleanup_reclaim_reserved -= bcnt;
        pthread_mutex_unlock(&g_custom_cleanup_lock);
    }

    pthread_mutex_lock(&g_custom_cleanup_lock);
    for (i = 0u; i < g_custom_cleanup_len; ++i) {
        if (g_custom_cleanup[i].is_queue_fd &&
            dev_ops_match(&g_custom_cleanup[i].ops, ops)) {
            open_q_rem++;
        }
    }
    pthread_mutex_unlock(&g_custom_cleanup_lock);

    /* Phase B: Retry surviving map munmap / dmabuf close entries. */
    for (;;) {
        custom_pending_cleanup_t batch[16];
        size_t bcnt = 0u;

        pthread_mutex_lock(&g_custom_cleanup_lock);
        for (i = 0u; i < g_custom_cleanup_len && bcnt < 16u; ) {
            if (!g_custom_cleanup[i].is_queue_fd &&
                g_custom_cleanup[i].attempt_gen != my_gen &&
                dev_ops_match(&g_custom_cleanup[i].ops, ops)) {
                g_custom_cleanup[i].attempt_gen = my_gen;
                batch[bcnt++] = g_custom_cleanup[i];
                g_custom_cleanup[i] = g_custom_cleanup[g_custom_cleanup_len - 1u];
                g_custom_cleanup_len--;
            } else {
                ++i;
            }
        }
        g_custom_cleanup_reclaim_reserved += bcnt;
        pthread_mutex_unlock(&g_custom_cleanup_lock);

        if (bcnt == 0u)
            break;

        for (i = 0u; i < bcnt; ++i) {
            custom_pending_cleanup_t *e = &batch[i];
            if (e->vdsp_mapped && open_q_rem == 0u) {
                e->vdsp_mapped = false;
                e->iova = 0u;
                e->pil_bound = false;
            }
            if (e->cpu_mapped && e->cpu_addr && e->size > 0u) {
                int mrc = ops->munmap_fn
                    ? ops->munmap_fn(ops->user_ctx, e->cpu_addr, (size_t)e->size)
                    : -EINVAL;
                if (mrc == 0) {
                    e->cpu_mapped = false;
                    e->cpu_addr = NULL;
                } else {
                    int err = (mrc < 0) ? mrc : -EPROTO;
                    if (first_err == 0)
                        first_err = err;
                }
            }
            if (!e->cpu_mapped && !e->vdsp_mapped &&
                e->owns_dmabuf_fd && e->dmabuf_fd >= 0) {
                int drc = ops->close_fn
                    ? ops->close_fn(ops->user_ctx, e->dmabuf_fd)
                    : -EINVAL;
                if (drc == 0) {
                    e->dmabuf_fd = -1;
                    e->owns_dmabuf_fd = false;
                } else {
                    int err = (drc < 0) ? drc : -EPROTO;
                    if (first_err == 0)
                        first_err = err;
                    if (err == -EBADF) {
                        e->dmabuf_fd = -1;
                        e->owns_dmabuf_fd = false;
                    }
                }
            }
        }

        pthread_mutex_lock(&g_custom_cleanup_lock);
        for (i = 0u; i < bcnt; ++i) {
            custom_pending_cleanup_t *e = &batch[i];
            if (e->vdsp_mapped || e->cpu_mapped ||
                (e->owns_dmabuf_fd && e->dmabuf_fd >= 0)) {
                if (g_custom_cleanup != NULL && g_custom_cleanup_len < g_custom_cleanup_cap) {
                    g_custom_cleanup[g_custom_cleanup_len++] = *e;
                } else if (first_err == 0) {
                    first_err = -ENOMEM;
                }
            }
        }
        if (bcnt >= g_custom_cleanup_reclaim_reserved)
            g_custom_cleanup_reclaim_reserved = 0u;
        else
            g_custom_cleanup_reclaim_reserved -= bcnt;
        pthread_mutex_unlock(&g_custom_cleanup_lock);
    }

    pthread_mutex_lock(&g_custom_cleanup_lock);
    custom_cleanup_maybe_shrink_locked();
    for (i = 0u; i < g_custom_cleanup_len; ++i) {
        if (dev_ops_match(&g_custom_cleanup[i].ops, ops))
            rem++;
    }
    pthread_mutex_unlock(&g_custom_cleanup_lock);

    if (opt_remaining)
        *opt_remaining = rem;
    return first_err;
}

static size_t dev_page_size(void)
{
    long ps = sysconf(_SC_PAGESIZE);

    if (ps >= 4096L && ps <= 65536L && ((unsigned long)ps & ((unsigned long)ps - 1UL)) == 0UL)
        return (size_t)ps;
    return 4096u;
}

static uint64_t dev_monotonic_ms(void)
{
    struct timespec ts;

    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000) + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void wr_le32_dev(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t rd_le32_dev(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t compute_pil_smoke_tag_dev(const uint8_t *data, uint32_t len, uint32_t seed)
{
    uint32_t acc = 0x811C9DC5u ^ seed;
    uint32_t i;

    for (i = 0u; i < len; ++i) {
        acc ^= (uint32_t)data[i];
        acc = (acc * 16777619u) + (i + 1u);
    }
    return (acc / 251u) ^ (acc << 7);
}

/* Align mock plugin return codes with xring_vdsp_plugin_abi.h (real silicon PIL). */
#define MOCK_PIL_PLUGIN_ERR_INVAL (-22)
#define MOCK_PIL_PLUGIN_ERR_RANGE (-34)

static uint32_t mock_abs_diff_u8(uint8_t a, uint8_t b)
{
    return (a >= b) ? (uint32_t)(a - b) : (uint32_t)(b - a);
}

static int mock_exec_open_denoise_3x3(
    const uint8_t *in_buf,
    size_t in_bytes,
    uint8_t *out_buf,
    size_t out_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t stride_in,
    uint32_t param0)
{
    const uint32_t max_dim = 8192u;
    uint32_t stride, thresh, y, x;
    size_t req_bytes;

    if (!in_buf || !out_buf || in_buf == out_buf)
        return MOCK_PIL_PLUGIN_ERR_INVAL;
    if (width == 0u || height == 0u || width > max_dim || height > max_dim)
        return MOCK_PIL_PLUGIN_ERR_RANGE;
    stride = (stride_in == 0u) ? width : stride_in;
    if (stride < width || stride > (max_dim * 2u))
        return MOCK_PIL_PLUGIN_ERR_RANGE;
    req_bytes = (size_t)(height - 1u) * (size_t)stride + (size_t)width;
    if (in_bytes < req_bytes || out_bytes < req_bytes)
        return MOCK_PIL_PLUGIN_ERR_RANGE;
    {
        uintptr_t ia = (uintptr_t)in_buf;
        uintptr_t oa = (uintptr_t)out_buf;
        if ((ia <= oa && oa - ia < req_bytes) || (oa < ia && ia - oa < req_bytes))
            return MOCK_PIL_PLUGIN_ERR_INVAL;
    }

    thresh = (param0 == 0u) ? 24u : param0;
    if (thresh > 255u)
        thresh = 255u;

    for (y = 0u; y < height; ++y) {
        const uint8_t *cur = in_buf + (size_t)y * (size_t)stride;
        uint8_t *dst = out_buf + (size_t)y * (size_t)stride;
        if (y == 0u || y + 1u == height || width < 3u) {
            for (x = 0u; x < width; ++x)
                dst[x] = cur[x];
            continue;
        }
        {
            const uint8_t *up = in_buf + (size_t)(y - 1u) * (size_t)stride;
            const uint8_t *dn = in_buf + (size_t)(y + 1u) * (size_t)stride;
            dst[0] = cur[0];
            dst[width - 1u] = cur[width - 1u];
            for (x = 1u; x + 1u < width; ++x) {
                uint8_t center = cur[x];
                uint32_t wsum = 4u * (thresh + 1u);
                uint32_t vsum = (uint32_t)center * wsum;
                uint8_t nbrs[8] = {
                    up[x - 1u], up[x], up[x + 1u],
                    cur[x - 1u],       cur[x + 1u],
                    dn[x - 1u], dn[x], dn[x + 1u],
                };
                uint32_t sp_w[8] = {1u, 2u, 1u, 2u, 2u, 1u, 2u, 1u};
                unsigned k;
                for (k = 0u; k < 8u; ++k) {
                    uint32_t d = mock_abs_diff_u8(center, nbrs[k]);
                    if (d <= thresh) {
                        uint32_t rw = sp_w[k] * (thresh - d + 1u);
                        wsum += rw;
                        vsum += (uint32_t)nbrs[k] * rw;
                    }
                }
                dst[x] = (uint8_t)((vsum + (wsum >> 1)) / wsum);
            }
        }
    }
    return 0;
}

static const uint8_t *mock_tile8x8_sample(
    const uint8_t *tile, uint32_t r, uint32_t g, uint32_t b)
{
    uint32_t px = ((b & 7u) << 6) + r;
    uint32_t py = ((b >> 3) << 6) + g;
    return tile + (((size_t)py << 9) + (size_t)px) * 3u;
}

static uint8_t mock_clamp_u8_i32(int32_t v)
{
    if (v <= 0)
        return 0u;
    if (v >= 255)
        return 255u;
    return (uint8_t)v;
}

static int mock_exec_open_lut3d_tile8x8(
    const uint8_t *in_buf,
    size_t in_bytes,
    uint8_t *out_buf,
    size_t out_bytes,
    const uint8_t *aux_buf,
    size_t aux_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t stride_in)
{
    const uint32_t max_dim = 8192u;
    uint32_t row_bytes, stride, y, x;
    size_t req_bytes;

    if (!in_buf || !out_buf || !aux_buf)
        return MOCK_PIL_PLUGIN_ERR_INVAL;
    if (aux_bytes != XRING_VDSP_LUT_TILE8X8_BYTES)
        return MOCK_PIL_PLUGIN_ERR_RANGE;
    if (width == 0u || height == 0u || width > max_dim || height > max_dim)
        return MOCK_PIL_PLUGIN_ERR_RANGE;

    row_bytes = width * 3u;
    stride = (stride_in == 0u) ? row_bytes : stride_in;
    if (stride < row_bytes || stride > (max_dim * 4u))
        return MOCK_PIL_PLUGIN_ERR_RANGE;
    req_bytes = (size_t)(height - 1u) * (size_t)stride + (size_t)row_bytes;
    if (in_bytes < req_bytes || out_bytes < req_bytes)
        return MOCK_PIL_PLUGIN_ERR_RANGE;

    if (in_buf != out_buf) {
        uintptr_t ia = (uintptr_t)in_buf;
        uintptr_t oa = (uintptr_t)out_buf;
        if ((ia < oa && oa - ia < req_bytes) || (oa < ia && ia - oa < req_bytes))
            return MOCK_PIL_PLUGIN_ERR_INVAL;
    }
    {
        uintptr_t oa = (uintptr_t)out_buf;
        uintptr_t aa = (uintptr_t)aux_buf;
        if ((oa <= aa && aa - oa < req_bytes) || (aa < oa && oa - aa < XRING_VDSP_LUT_TILE8X8_BYTES))
            return MOCK_PIL_PLUGIN_ERR_INVAL;
    }

    for (y = 0u; y < height; ++y) {
        const uint8_t *srow = in_buf + (size_t)y * (size_t)stride;
        uint8_t *drow = out_buf + (size_t)y * (size_t)stride;
        for (x = 0u; x < width; ++x) {
            size_t o = (size_t)x * 3u;
            uint32_t sr = ((uint32_t)srow[o + 0u] * 63u * 65536u + 127u) / 255u;
            uint32_t sg = ((uint32_t)srow[o + 1u] * 63u * 65536u + 127u) / 255u;
            uint32_t sb = ((uint32_t)srow[o + 2u] * 63u * 65536u + 127u) / 255u;
            uint32_t r0 = sr >> 16;
            uint32_t g0 = sg >> 16;
            uint32_t b0 = sb >> 16;
            uint32_t r1 = (r0 < 63u) ? (r0 + 1u) : 63u;
            uint32_t g1 = (g0 < 63u) ? (g0 + 1u) : 63u;
            uint32_t b1 = (b0 < 63u) ? (b0 + 1u) : 63u;
            int32_t fr = (r0 < 63u) ? (int32_t)(sr & 0xFFFFu) : 0;
            int32_t fg = (g0 < 63u) ? (int32_t)(sg & 0xFFFFu) : 0;
            int32_t fb = (b0 < 63u) ? (int32_t)(sb & 0xFFFFu) : 0;
            const uint8_t *c000 = mock_tile8x8_sample(aux_buf, r0, g0, b0);
            const uint8_t *c100 = mock_tile8x8_sample(aux_buf, r1, g0, b0);
            const uint8_t *c010 = mock_tile8x8_sample(aux_buf, r0, g1, b0);
            const uint8_t *c110 = mock_tile8x8_sample(aux_buf, r1, g1, b0);
            const uint8_t *c001 = mock_tile8x8_sample(aux_buf, r0, g0, b1);
            const uint8_t *c101 = mock_tile8x8_sample(aux_buf, r1, g0, b1);
            const uint8_t *c011 = mock_tile8x8_sample(aux_buf, r0, g1, b1);
            const uint8_t *c111 = mock_tile8x8_sample(aux_buf, r1, g1, b1);
            int c;
            for (c = 0; c < 3; ++c) {
                int32_t v000 = (int32_t)c000[c];
                int32_t acc;
                if (fr >= fg) {
                    if (fg >= fb) {
                        acc = (v000 << 16) + fr * ((int32_t)c100[c] - v000)
                                           + fg * ((int32_t)c110[c] - (int32_t)c100[c])
                                           + fb * ((int32_t)c111[c] - (int32_t)c110[c]);
                    } else if (fr >= fb) {
                        acc = (v000 << 16) + fr * ((int32_t)c100[c] - v000)
                                           + fb * ((int32_t)c101[c] - (int32_t)c100[c])
                                           + fg * ((int32_t)c111[c] - (int32_t)c101[c]);
                    } else {
                        acc = (v000 << 16) + fb * ((int32_t)c001[c] - v000)
                                           + fr * ((int32_t)c101[c] - (int32_t)c001[c])
                                           + fg * ((int32_t)c111[c] - (int32_t)c101[c]);
                    }
                } else {
                    if (fb > fg) {
                        acc = (v000 << 16) + fb * ((int32_t)c001[c] - v000)
                                           + fg * ((int32_t)c011[c] - (int32_t)c001[c])
                                           + fr * ((int32_t)c111[c] - (int32_t)c011[c]);
                    } else if (fb > fr) {
                        acc = (v000 << 16) + fg * ((int32_t)c010[c] - v000)
                                           + fb * ((int32_t)c011[c] - (int32_t)c010[c])
                                           + fr * ((int32_t)c111[c] - (int32_t)c011[c]);
                    } else {
                        acc = (v000 << 16) + fg * ((int32_t)c010[c] - v000)
                                           + fr * ((int32_t)c110[c] - (int32_t)c010[c])
                                           + fb * ((int32_t)c111[c] - (int32_t)c110[c]);
                    }
                }
                drow[o + (size_t)c] = mock_clamp_u8_i32((acc + 32768) >> 16);
            }
        }
    }
    return 0;
}

static void mock_audit_dmabuf_tail_guard(
    xring_vdsp_mock_xvp_dev_t *m,
    const mock_dmabuf_slot_t *bs,
    uint32_t addr,
    uint32_t logical_size)
{
    uint64_t off, end_off, tail_avail;

    if (!m || !bs || !bs->vdsp_mapped || addr < bs->iova)
        return;
    off = (uint64_t)(addr - bs->iova);
    if ((uint64_t)logical_size > (uint64_t)bs->size ||
        off > (uint64_t)bs->size - (uint64_t)logical_size)
        return;
    end_off = off + (uint64_t)logical_size;
    tail_avail = (uint64_t)bs->size - end_off;
    if (tail_avail < (uint64_t)XRING_VDSP_PREFETCH_GUARD_BYTES)
        m->smmu_prefetch_guard_violations++;
    if (bs->backing && end_off < (uint64_t)bs->size) {
        size_t k;
        for (k = (size_t)end_off; k < (size_t)bs->size; ++k) {
            if (bs->backing[k] != 0u) {
                m->tail_guard_nonzero_violations++;
                break;
            }
        }
    }
}

static uint32_t extract_task_cycles_dev(const struct xring_vdsp_xvp_task_info *task)
{
    if (!task)
        return 0u;
    if (task->total_cycle != 0u)
        return task->total_cycle;
    if (task->cmds.dsp_cmds[0].profile_info.total_cycle != 0u)
        return task->cmds.dsp_cmds[0].profile_info.total_cycle;
    return task->cmds.dsp_cmds[0].com_param.cycle;
}

static void set_detail(char dst[128], const char *src)
{
    size_t n;

    if (!dst || !src)
        return;
    n = strlen(src);
    if (n >= 128u)
        n = 127u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int hex_nibble_dev(char c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return 10 + (int)(c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (int)(c - 'A');
    return -1;
}

static void set_stage(char dst[32], const char *src)
{
    size_t n;

    if (!dst || !src)
        return;
    n = strlen(src);
    if (n >= 32u)
        n = 31u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void fill_node_info_from_stat(const struct stat *st,
                                     xring_vdsp_dev_node_info_t *out)
{
    if (!st || !out)
        return;
    memset(out, 0, sizeof(*out));
    out->exists = true;
    out->is_symlink = S_ISLNK(st->st_mode);
    out->is_chr = S_ISCHR(st->st_mode);
    out->mode = (uint32_t)(st->st_mode & 07777u);
    out->uid = (uint32_t)st->st_uid;
    out->gid = (uint32_t)st->st_gid;
    if (out->is_chr) {
        out->major = (uint32_t)major(st->st_rdev);
        out->minor = (uint32_t)minor(st->st_rdev);
    }
}

static int dev_split_parent_base(const char *path,
                                 char *dir_buf, size_t dir_cap,
                                 char *base_buf, size_t base_cap)
{
    const char *slash;
    size_t base_len;

    if (!path || path[0] == '\0' || !dir_buf || !base_buf)
        return -EINVAL;

    slash = strrchr(path, '/');
    if (!slash) {
        if (dir_cap < 2u)
            return -ENAMETOOLONG;
        dir_buf[0] = '.';
        dir_buf[1] = '\0';
        base_len = strlen(path);
        if (base_len == 0u || base_len >= base_cap)
            return -ENAMETOOLONG;
        memcpy(base_buf, path, base_len + 1u);
    } else {
        size_t dlen = (size_t)(slash - path);
        const char *b = slash + 1;
        base_len = strlen(b);
        if (base_len == 0u)
            return -EISDIR;
        if (base_len >= base_cap)
            return -ENAMETOOLONG;
        if (dlen == 0u) {
            if (dir_cap < 2u)
                return -ENAMETOOLONG;
            dir_buf[0] = '/';
            dir_buf[1] = '\0';
        } else {
            if (dlen >= dir_cap)
                return -ENAMETOOLONG;
            memcpy(dir_buf, path, dlen);
            dir_buf[dlen] = '\0';
        }
        memcpy(base_buf, b, base_len + 1u);
    }

    if (strcmp(base_buf, ".") == 0 || strcmp(base_buf, "..") == 0)
        return -EINVAL;
    return 0;
}

static int open_with_eintr_retry(int dirfd, const char *path, int flags,
                                 bool use_openat, uint32_t *out_retries)
{
    uint32_t attempt;

    for (attempt = 0u; attempt <= XRING_VDSP_DEV_MAX_EINTR_RETRIES; ++attempt) {
        int fd;
        errno = 0;
        fd = use_openat ? openat(dirfd, path, flags) : open(path, flags);
        if (fd >= 0)
            return fd;
        if (errno != EINTR)
            return (errno > 0) ? -errno : -EIO;
        if (out_retries && attempt < XRING_VDSP_DEV_MAX_EINTR_RETRIES)
            (*out_retries)++;
    }
    return -EINTR;
}

static int dev_open_dir_nofollow(const char *dir_path, int *out_fd, uint32_t *out_retries)
{
    const char *p = dir_path;
    int cur;

    if (!dir_path || dir_path[0] == '\0' || !out_fd)
        return -EINVAL;

    if (*p == '/') {
        cur = open_with_eintr_retry(-1, "/", VDSP_DEV_OPEN_DIR_FLAGS, false, out_retries);
        while (*p == '/')
            ++p;
    } else {
        cur = open_with_eintr_retry(-1, ".", VDSP_DEV_OPEN_DIR_FLAGS, false, out_retries);
    }
    if (cur < 0)
        return cur;

    while (*p != '\0') {
        const char *seg = p;
        char name[NAME_MAX + 1];
        size_t slen;
        int next;

        while (*p != '\0' && *p != '/')
            ++p;
        slen = (size_t)(p - seg);
        while (*p == '/')
            ++p;

        if (slen == 0u || (slen == 1u && seg[0] == '.'))
            continue;
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';

        next = open_with_eintr_retry(cur, name, VDSP_DEV_OPEN_DIR_FLAGS | O_NOFOLLOW,
                                     true, out_retries);
        if (next < 0) {
            int err = -next;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(cur, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(lst.st_mode))
                    err = ELOOP;
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }

    *out_fd = cur;
    return 0;
}

#ifdef O_PATH
static bool dev_proc_self_fd_entry_accessible(const char *proc_path)
{
    struct stat pst;

    if (!proc_path || proc_path[0] == '\0')
        return false;
    memset(&pst, 0, sizeof(pst));
    errno = 0;
    return (fstatat(AT_FDCWD, proc_path, &pst, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISLNK(pst.st_mode));
}
#endif

static int posix_open_chardev_ex(const char *path,
                                 int open_flags,
                                 xring_vdsp_dev_node_info_t *opt_info,
                                 uint32_t *out_retries)
{
    char dir_buf[PATH_MAX];
    char base_buf[NAME_MAX + 1];
    struct stat st, st2;
    int dirfd = -1;
    int fd = -1;
    int rc;

    if (opt_info)
        memset(opt_info, 0, sizeof(*opt_info));
    if (!path || path[0] == '\0')
        return -EINVAL;

    rc = dev_split_parent_base(path, dir_buf, sizeof(dir_buf), base_buf, sizeof(base_buf));
    if (rc != 0)
        return rc;

    rc = dev_open_dir_nofollow(dir_buf, &dirfd, out_retries);
    if (rc != 0)
        return rc;

#ifdef O_PATH
    {
        int pfd = open_with_eintr_retry(dirfd, base_buf, VDSP_DEV_OPEN_LEAF_PATH_FLAGS,
                                        true, out_retries);
        if (pfd < 0) {
            close(dirfd);
            return pfd;
        }
        memset(&st, 0, sizeof(st));
        errno = 0;
        if (fstat(pfd, &st) != 0) {
            int err = (errno > 0) ? errno : EIO;
            close(pfd);
            close(dirfd);
            return -err;
        }
        if (opt_info)
            fill_node_info_from_stat(&st, opt_info);
        if (S_ISLNK(st.st_mode)) {
            close(pfd);
            close(dirfd);
            return -ELOOP;
        }
        if (S_ISDIR(st.st_mode)) {
            close(pfd);
            close(dirfd);
            return -EISDIR;
        }
        if (!S_ISCHR(st.st_mode)) {
            close(pfd);
            close(dirfd);
            return -ENODEV;
        }

        /* Reopen the pinned character-device inode via /proc/self/fd/<pfd> so a
         * concurrent rename swap cannot redirect O_RDWR open() to a FIFO/file. */
        {
            char proc_path[64];
            int n = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", pfd);
            if (n <= 0 || (size_t)n >= sizeof(proc_path)) {
                close(pfd);
                close(dirfd);
                return -EIO;
            }
            fd = open_with_eintr_retry(-1, proc_path, open_flags,
                                       false, out_retries);
            if (fd < 0) {
                int err = -fd;
                if ((err == ENOENT || err == ENOTDIR || err == EACCES || err == EPERM) &&
                    !dev_proc_self_fd_entry_accessible(proc_path)) {
                    fd = open_with_eintr_retry(
                        dirfd, base_buf, open_flags | O_NOFOLLOW,
                        true, out_retries);
                }
            }
        }
        close(pfd);
        close(dirfd);
        if (fd < 0)
            return fd;
    }
#else
    memset(&st, 0, sizeof(st));
    errno = 0;
    if (fstatat(dirfd, base_buf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = (errno > 0) ? errno : EIO;
        close(dirfd);
        return -err;
    }
    if (opt_info)
        fill_node_info_from_stat(&st, opt_info);
    if (S_ISLNK(st.st_mode)) {
        close(dirfd);
        return -ELOOP;
    }
    if (S_ISDIR(st.st_mode)) {
        close(dirfd);
        return -EISDIR;
    }
    if (!S_ISCHR(st.st_mode)) {
        close(dirfd);
        return -ENODEV;
    }
    fd = open_with_eintr_retry(
        dirfd, base_buf, open_flags | O_NOFOLLOW, true, out_retries);
    close(dirfd);
    if (fd < 0)
        return fd;
#endif

    memset(&st2, 0, sizeof(st2));
    errno = 0;
    if (fstat(fd, &st2) != 0) {
        int err = (errno > 0) ? errno : EIO;
        close(fd);
        return -err;
    }
    if (!S_ISCHR(st2.st_mode)) {
        close(fd);
        return -ENODEV;
    }
    if (st2.st_dev != st.st_dev || st2.st_ino != st.st_ino || st2.st_rdev != st.st_rdev) {
        close(fd);
        return -EIO;
    }
    if (opt_info)
        fill_node_info_from_stat(&st2, opt_info);
    if ((((uint32_t)open_flags & XRING_VDSP_LINUX_O_ACCMODE) == (uint32_t)O_RDWR) &&
        !path_is_mdr_node(path)) {
        int trc = posix_qcoord_track_open(fd, st2.st_dev, st2.st_rdev);
        if (trc != 0) {
            (void)close(fd);
            return trc;
        }
    }
    return fd;
}

static int posix_open_chardev(void *ctx, const char *path,
                              xring_vdsp_dev_node_info_t *opt_info)
{
    (void)ctx;
    return posix_open_chardev_ex(path, O_RDWR | O_CLOEXEC | O_NONBLOCK, opt_info, NULL);
}

static int posix_close_fd(void *ctx, int fd)
{
    (void)ctx;
    if (fd < 0)
        return -EBADF;
    errno = 0;
    if (close(fd) != 0)
        return (errno > 0) ? -errno : -EIO;
    posix_qcoord_on_close(fd);
    return 0;
}

static int posix_ioctl_fd(void *ctx, int fd, uint32_t req, void *arg)
{
    int rc;

    (void)ctx;
    if (fd < 0)
        return -EBADF;
    errno = 0;
#if defined(__GLIBC__)
    rc = ioctl(fd, (unsigned long)req, arg);
#else
    rc = ioctl(fd, (int)req, arg);
#endif
    if (rc < 0)
        return (errno > 0) ? -errno : -EIO;
    return rc;
}

static int posix_mmap_fd(void *ctx, int fd, size_t len, void **out_addr)
{
    void *p;

    (void)ctx;
    if (fd < 0 || len == 0u || !out_addr)
        return -EINVAL;
    *out_addr = NULL;
    errno = 0;
    p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED)
        return (errno > 0) ? -errno : -ENOMEM;
    *out_addr = p;
    return 0;
}

static int posix_munmap_fd(void *ctx, void *addr, size_t len)
{
    (void)ctx;
    if (!addr || len == 0u)
        return -EINVAL;
    errno = 0;
    if (munmap(addr, len) != 0)
        return (errno > 0) ? -errno : -EIO;
    return 0;
}

static int call_open_retry_ex(const xring_vdsp_dev_ops_t *ops, const char *path,
                              int open_flags, xring_vdsp_dev_node_info_t *opt_info,
                              uint32_t *out_retries)
{
    uint32_t attempt;

    if (ops->open_chr_fn == posix_open_chardev)
        return posix_open_chardev_ex(path, open_flags, opt_info, out_retries);

    for (attempt = 0u; attempt <= XRING_VDSP_DEV_MAX_EINTR_RETRIES; ++attempt) {
        int fd = ops->open_chr_fn(ops->user_ctx, path, opt_info);
        if (fd != -EINTR)
            return fd;
        if (out_retries && attempt < XRING_VDSP_DEV_MAX_EINTR_RETRIES)
            (*out_retries)++;
    }
    return -EINTR;
}

static int call_open_retry(const xring_vdsp_dev_ops_t *ops, const char *path,
                           xring_vdsp_dev_node_info_t *opt_info, uint32_t *out_retries)
{
    return call_open_retry_ex(ops, path, O_RDWR | O_CLOEXEC | O_NONBLOCK,
                              opt_info, out_retries);
}

static int call_ioctl_retry(const xring_vdsp_dev_ops_t *ops, int fd,
                            uint32_t req, void *arg, uint32_t *out_retries)
{
    uint32_t attempt;

    for (attempt = 0u; attempt <= XRING_VDSP_DEV_MAX_EINTR_RETRIES; ++attempt) {
        int rc = ops->ioctl_fn(ops->user_ctx, fd, req, arg);
        if (rc != -EINTR)
            return rc;
        if (out_retries && attempt < XRING_VDSP_DEV_MAX_EINTR_RETRIES)
            (*out_retries)++;
    }
    return -EINTR;
}

/* ---------------- Built-in thread-safe virtual /dev/xvp_queue mock ---------------- */

static bool path_is_queue_node(const char *path)
{
    const char *base;

    if (!path)
        return false;
    base = strrchr(path, '/');
    base = base ? (base + 1) : path;
    return (strcmp(base, "xvp_queue") == 0);
}

static bool path_is_mdr_node(const char *path)
{
    const char *base;

    if (!path)
        return false;
    base = strrchr(path, '/');
    base = base ? (base + 1) : path;
    return (strcmp(base, "xrp-mdr") == 0);
}

static bool path_is_heap_node(const xring_vdsp_mock_xvp_dev_t *m, const char *path)
{
    if (!path || path[0] == '\0')
        return false;
    if (m && m->heap_path && m->heap_path[0] != '\0')
        return (strcmp(path, m->heap_path) == 0);
    return (strncmp(path, "/dev/dma_heap/", 14u) == 0 && path[14] != '\0');
}

static int mock_alloc_iova(const mock_runtime_state_t *rt, uint32_t size, uint32_t *out_iova)
{
    uint64_t cand = (uint64_t)MOCK_IOVA_BASE;
    uint32_t iter;

    if (!rt || size == 0u || !out_iova)
        return -EINVAL;

    for (iter = 0u; iter <= MOCK_FD_SLOTS; ++iter) {
        bool overlap = false;
        uint32_t i;
        uint64_t end;

        if (cand > (uint64_t)MOCK_IOVA_LIMIT || (uint64_t)size > (uint64_t)MOCK_IOVA_LIMIT - cand + 1u)
            return -ENOMEM;
        end = cand + (uint64_t)size - 1u;

        for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
            const mock_dmabuf_slot_t *s = &rt->dmabufs[i];
            uint64_t s0, s1;
            if (!s->vdsp_mapped || s->size == 0u)
                continue;
            s0 = (uint64_t)s->iova;
            s1 = s0 + (uint64_t)s->size - 1u;
            if (!(end < s0 || s1 < cand)) {
                cand = (s1 + 1u + 4095u) & ~UINT64_C(4095);
                overlap = true;
                break;
            }
        }
        if (!overlap) {
            if (xring_vdsp_check_iova_range(cand, (uint64_t)size) != 0)
                return -ENOMEM;
            *out_iova = (uint32_t)cand;
            return 0;
        }
    }
    return -ENOMEM;
}

static mock_dmabuf_slot_t *mock_find_iova_slot(mock_runtime_state_t *rt,
                                               uint32_t addr, uint32_t size)
{
    uint32_t i;

    if (!rt || size == 0u)
        return NULL;
    for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
        mock_dmabuf_slot_t *s = &rt->dmabufs[i];
        uint64_t s0, s1, r0, r1;
        if (!s->vdsp_mapped || s->size == 0u)
            continue;
        s0 = (uint64_t)s->iova;
        s1 = s0 + (uint64_t)s->size;
        r0 = (uint64_t)addr;
        r1 = r0 + (uint64_t)size;
        if (r0 >= s0 && r1 <= s1 && r1 >= r0)
            return s;
    }
    return NULL;
}

static int mock_register_pil_slot_locked(
    xring_vdsp_mock_xvp_dev_t *m,
    mock_runtime_state_t *rt,
    const struct xring_vdsp_xvp_cmd *cmd,
    uint32_t *out_fid)
{
    const struct xring_vdsp_xvp_buffer *bd;
    mock_dmabuf_slot_t *bs;
    xring_vdsp_xtlib_info_t xt;
    uint32_t half_sz, pi, free_idx = MOCK_PIL_SLOTS;
    const uint8_t *elf_ptr;
    uint32_t fid;
    size_t ncopy;

    if (!m || !rt || !cmd || cmd->buffer_num < 1u)
        return -EINVAL;
    bd = &cmd->buffer[0];
    bs = mock_find_iova_slot(rt, bd->addr, bd->size);
    if (!bs || !bs->backing || bd->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT ||
        bd->size < 104u) {
        m->pil_xtlib_rejects++;
        return -EBADMSG;
    }
    mock_audit_dmabuf_tail_guard(m, bs, bd->addr, bd->size);
    half_sz = bd->size >> 1;
    elf_ptr = bs->backing + (bd->addr - bs->iova);
    if (xring_vdsp_elf_check_sram_xtlib_compat(elf_ptr, (size_t)half_sz, &xt, NULL, 0u) != 0 ||
        (uint64_t)xt.worst_code_bytes + (uint64_t)xt.worst_data_bytes > (uint64_t)half_sz) {
        m->pil_xtlib_rejects++;
        return -EBADMSG;
    }
    for (pi = 0u; pi < MOCK_PIL_SLOTS; ++pi) {
        if (!rt->pils[pi].in_use) {
            free_idx = pi;
            break;
        }
    }
    if (free_idx >= MOCK_PIL_SLOTS)
        return -ENOSPC;

    fid = XRING_VDSP_PIL_CUSTOM_ID_BASE + free_idx;
    ncopy = cmd->in_data_size;
    if (ncopy >= sizeof(rt->pils[free_idx].entry_name))
        ncopy = sizeof(rt->pils[free_idx].entry_name) - 1u;
    memset(&rt->pils[free_idx], 0, sizeof(rt->pils[free_idx]));
    rt->pils[free_idx].in_use = true;
    rt->pils[free_idx].func_id = fid;
    rt->pils[free_idx].pil_iova = bd->addr;
    rt->pils[free_idx].pil_buf_bytes = bd->size;
    if (ncopy > 0u)
        memcpy(rt->pils[free_idx].entry_name, cmd->in_data, ncopy);
    rt->pils[free_idx].entry_name[ncopy] = '\0';
    m->loaded_pil_slots++;
    m->pil_register_calls++;
    if (out_fid)
        *out_fid = fid;
    return 0;
}

static int mock_alloc_slot(uint64_t *mask, int base)
{
    uint32_t slot;

    for (slot = 0u; slot < MOCK_FD_SLOTS; ++slot) {
        uint64_t bit = (UINT64_C(1) << slot);
        if ((*mask & bit) == 0u) {
            *mask |= bit;
            return base + (int)slot;
        }
    }
    return -EMFILE;
}

static bool mock_has_slot(uint64_t mask, int fd, int base)
{
    if (fd < base || fd >= base + (int)MOCK_FD_SLOTS)
        return false;
    return ((mask & (UINT64_C(1) << (uint32_t)(fd - base))) != 0u);
}

static bool mock_free_slot(uint64_t *mask, int fd, int base)
{
    uint64_t bit;

    if (fd < base || fd >= base + (int)MOCK_FD_SLOTS)
        return false;
    bit = (UINT64_C(1) << (uint32_t)(fd - base));
    if ((*mask & bit) == 0u)
        return false;
    *mask &= ~bit;
    return true;
}

static int mock_open_chr_ex(xring_vdsp_mock_xvp_dev_t *m, const char *path,
                            bool force_mdr, xring_vdsp_dev_node_info_t *opt_info)
{
    bool is_mdr;
    int rc;

    if (opt_info)
        memset(opt_info, 0, sizeof(*opt_info));
    if (!m || !m->initialized || !path || path[0] == '\0')
        return -EINVAL;

    pthread_mutex_lock(&m->lock);
    m->open_calls++;

    if (m->inject_open_eintr_count > 0u) {
        m->inject_open_eintr_count--;
        pthread_mutex_unlock(&m->lock);
        return -EINTR;
    }

    if (force_mdr) {
        is_mdr = true;
    } else if (m->mdr_path && m->mdr_path[0] != '\0') {
        is_mdr = (strcmp(path, m->mdr_path) == 0);
    } else {
        is_mdr = path_is_mdr_node(path);
    }

    if (is_mdr) {
        int fd;
        if (m->inject_mdr_open_err != 0) {
            rc = m->inject_mdr_open_err;
            if (opt_info && rc == -EACCES) {
                opt_info->exists = true;
                opt_info->is_chr = true;
                opt_info->major = m->dev_major;
                opt_info->minor = m->dev_minor + 1u;
                opt_info->mode = m->dev_mode;
            }
            pthread_mutex_unlock(&m->lock);
            return rc;
        }
        if (!m->mdr_present) {
            pthread_mutex_unlock(&m->lock);
            return -ENOENT;
        }
        fd = mock_alloc_slot(&m->mdr_fd_mask, MOCK_FD_MDR_BASE);
        if (fd < 0) {
            pthread_mutex_unlock(&m->lock);
            return fd;
        }
        if (opt_info) {
            opt_info->exists = true;
            opt_info->is_chr = true;
            opt_info->major = m->dev_major;
            opt_info->minor = m->dev_minor + 1u;
            opt_info->mode = m->dev_mode;
        }
        m->open_mdr_fds++;
        pthread_mutex_unlock(&m->lock);
        return fd;
    }

    if (path_is_heap_node(m, path)) {
        int fd;
        if (m->inject_heap_open_err != 0) {
            rc = m->inject_heap_open_err;
            if (opt_info && (rc == -EACCES || rc == -EPERM)) {
                opt_info->exists = true;
                opt_info->is_chr = true;
                opt_info->major = 253u;
                opt_info->minor = 0u;
                opt_info->mode = 0444u; /* OS4 ueventd.rc: /dev/dma_heap/system 0444 */
            }
            pthread_mutex_unlock(&m->lock);
            return rc;
        }
        fd = mock_alloc_slot(&m->heap_fd_mask, MOCK_FD_HEAP_BASE);
        if (fd < 0) {
            pthread_mutex_unlock(&m->lock);
            return fd;
        }
        if (opt_info) {
            opt_info->exists = true;
            opt_info->is_chr = true;
            opt_info->major = 253u;
            opt_info->minor = 0u;
            opt_info->mode = 0444u; /* OS4 ueventd.rc: /dev/dma_heap/system 0444 */
        }
        m->open_heap_fds++;
        pthread_mutex_unlock(&m->lock);
        return fd;
    }

    if (m->inject_open_err != 0) {
        rc = m->inject_open_err;
        if (opt_info) {
            if (rc == -EACCES || rc == -EPERM || rc == -EIO || rc == -517) {
                opt_info->exists = true;
                opt_info->is_chr = true;
                opt_info->major = m->dev_major;
                opt_info->minor = m->dev_minor;
                opt_info->mode = m->dev_mode;
            } else if (rc == -ELOOP) {
                opt_info->exists = true;
                opt_info->is_symlink = true;
            } else if (rc == -ENODEV) {
                opt_info->exists = true;
                opt_info->is_chr = false;
            }
        }
        pthread_mutex_unlock(&m->lock);
        return rc;
    }

    {
        int fd = mock_alloc_slot(&m->queue_fd_mask, MOCK_FD_QUEUE_BASE);
        if (fd < 0) {
            pthread_mutex_unlock(&m->lock);
            return fd;
        }
        if (opt_info) {
            opt_info->exists = true;
            opt_info->is_chr = true;
            opt_info->major = m->dev_major;
            opt_info->minor = m->dev_minor;
            opt_info->mode = m->dev_mode;
        }
        m->open_queue_fds++;
        pthread_mutex_unlock(&m->lock);
        return fd;
    }
}

static int mock_open_chr(void *ctx, const char *path,
                         xring_vdsp_dev_node_info_t *opt_info)
{
    return mock_open_chr_ex((xring_vdsp_mock_xvp_dev_t *)ctx, path, false, opt_info);
}

static int mock_close_dmabuf_slot_locked(xring_vdsp_mock_xvp_dev_t *m,
                                         mock_runtime_state_t *rt,
                                         int fd)
{
    uint32_t idx;
    mock_dmabuf_slot_t *s;

    if (!mock_has_slot(m->dmabuf_fd_mask, fd, MOCK_FD_DMABUF_BASE))
        return -EBADF;
    if (m->inject_close_dmabuf_err != 0)
        return m->inject_close_dmabuf_err;
    (void)mock_free_slot(&m->dmabuf_fd_mask, fd, MOCK_FD_DMABUF_BASE);
    idx = (uint32_t)(fd - MOCK_FD_DMABUF_BASE);
    s = &rt->dmabufs[idx];
    if (s->vdsp_mapped)
        m->close_while_mapped_violations++;
    if (s->cpu_mapped)
        m->close_while_cpu_mapped_violations++;
    s->fd_open = false;
    m->open_dmabuf_fds--;
    /* Preserve size/backing/vdsp_mapped while cpu_mapped or kernel refcount remains live. */
    mock_dmabuf_maybe_reclaim(s);
    return 0;
}

static int mock_munmap_addr_locked(xring_vdsp_mock_xvp_dev_t *m,
                                   mock_runtime_state_t *rt,
                                   void *addr,
                                   size_t len)
{
    uint32_t i;

    if (m->inject_munmap_err != 0)
        return m->inject_munmap_err;
    for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
        mock_dmabuf_slot_t *s = &rt->dmabufs[i];
        if (s->cpu_mapped && s->backing == (uint8_t *)addr && (size_t)s->size == len) {
            s->cpu_mapped = false;
            m->cpu_mapped_dmabufs--;
            mock_dmabuf_maybe_reclaim(s);
            return 0;
        }
    }
    return -EINVAL;
}

static void mock_drain_deferred_locked(xring_vdsp_mock_xvp_dev_t *m,
                                       mock_runtime_state_t *rt,
                                       int *out_first_err)
{
    uint32_t i;

    for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
        mock_deferred_reclaim_t *d = &rt->deferred[i];
        if (!d->in_use)
            continue;
        if (d->vdsp_mapped && m->open_queue_fds == 0) {
            d->vdsp_mapped = false;
            d->iova = 0u;
            d->pil_bound = false;
        }
        if (d->cpu_mapped && d->cpu_addr && d->size > 0u) {
            int mrc = mock_munmap_addr_locked(m, rt, d->cpu_addr, (size_t)d->size);
            if (mrc == 0) {
                d->cpu_mapped = false;
                d->cpu_addr = NULL;
            } else if (out_first_err && *out_first_err == 0) {
                *out_first_err = (mrc < 0) ? mrc : -EPROTO;
            }
        }
        if (!d->cpu_mapped && !d->vdsp_mapped &&
            d->owns_dmabuf_fd && d->dmabuf_fd >= 0) {
            int drc = mock_close_dmabuf_slot_locked(m, rt, d->dmabuf_fd);
            if (drc == 0) {
                m->close_calls++;
                d->dmabuf_fd = -1;
                d->owns_dmabuf_fd = false;
            } else if (out_first_err && *out_first_err == 0) {
                *out_first_err = (drc < 0) ? drc : -EPROTO;
            }
        }
        if (!d->cpu_mapped && !d->vdsp_mapped &&
            (!d->owns_dmabuf_fd || d->dmabuf_fd < 0)) {
            memset(d, 0, sizeof(*d));
            if (m->deferred_reclaim_pending > 0)
                m->deferred_reclaim_pending--;
            m->deferred_reclaim_completed++;
        }
    }
}

static void mock_queue_release_locked(xring_vdsp_mock_xvp_dev_t *m,
                                      mock_runtime_state_t *rt,
                                      int *out_first_err)
{
    uint32_t i;

    for (i = 0u; i < MOCK_TASK_SLOTS; ++i) {
        if (rt->tasks[i].in_use) {
            rt->tasks[i].in_use = false;
            rt->tasks[i].fw_hung = false;
            m->active_tasks--;
            m->kernel_release_cleared_tasks++;
        }
    }
    for (i = 0u; i < MOCK_PIL_SLOTS; ++i) {
        if (rt->pils[i].in_use) {
            memset(&rt->pils[i], 0, sizeof(rt->pils[i]));
            m->kernel_release_unloaded_pils++;
        }
    }
    m->loaded_pil_slots = 0;
    for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
        mock_dmabuf_slot_t *s = &rt->dmabufs[i];
        if (s->vdsp_mapped) {
            s->vdsp_mapped = false;
            s->iova = 0u;
            s->write_sync_open = false;
            s->read_sync_open = false;
            m->mapped_dmabufs--;
            m->kernel_release_unmaps++;
            mock_dmabuf_maybe_reclaim(s);
        }
    }
    mock_drain_deferred_locked(m, rt, out_first_err);
}

static int mock_close_fd(void *ctx, int fd)
{
    xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ctx;
    mock_runtime_state_t *rt;

    if (!m || !m->initialized || !m->runtime_state)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;

    pthread_mutex_lock(&m->lock);
    m->close_calls++;
    if (mock_has_slot(m->queue_fd_mask, fd, MOCK_FD_QUEUE_BASE)) {
        if (m->inject_close_queue_err != 0) {
            int err = m->inject_close_queue_err;
            pthread_mutex_unlock(&m->lock);
            return err;
        }
        (void)mock_free_slot(&m->queue_fd_mask, fd, MOCK_FD_QUEUE_BASE);
        (void)mock_free_slot(&rt->pending_close_queue_fd_mask, fd, MOCK_FD_QUEUE_BASE);
        m->open_queue_fds--;
        /*
         * Mirror OS4 hpc_xrp_task.ko queue_release(): when open_count drops to 0,
         * kernel drains priority queues, resets VDSP core, and runs xvp_dma_buf_unmap_all().
         * Only after confirmed underlying release do retained deferred reclamation records drain.
         */
        if (m->open_queue_fds == 0)
            mock_queue_release_locked(m, rt, NULL);
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    if (mock_free_slot(&m->mdr_fd_mask, fd, MOCK_FD_MDR_BASE)) {
        m->open_mdr_fds--;
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    if (mock_free_slot(&m->heap_fd_mask, fd, MOCK_FD_HEAP_BASE)) {
        m->open_heap_fds--;
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    if (mock_has_slot(m->dmabuf_fd_mask, fd, MOCK_FD_DMABUF_BASE)) {
        int drc = mock_close_dmabuf_slot_locked(m, rt, fd);
        pthread_mutex_unlock(&m->lock);
        return drc;
    }
    pthread_mutex_unlock(&m->lock);
    return -EBADF;
}

static int mock_mmap_fd(void *ctx, int fd, size_t len, void **out_addr)
{
    xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ctx;
    mock_runtime_state_t *rt;
    mock_dmabuf_slot_t *s;

    if (out_addr)
        *out_addr = NULL;
    if (!m || !m->initialized || !m->runtime_state || !out_addr || len == 0u)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;

    pthread_mutex_lock(&m->lock);
    if (!mock_has_slot(m->dmabuf_fd_mask, fd, MOCK_FD_DMABUF_BASE)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    if (m->inject_mmap_err != 0) {
        int rc = m->inject_mmap_err;
        pthread_mutex_unlock(&m->lock);
        return rc;
    }
    s = &rt->dmabufs[(uint32_t)(fd - MOCK_FD_DMABUF_BASE)];
    if (!s->fd_open || !s->backing || len != (size_t)s->size) {
        pthread_mutex_unlock(&m->lock);
        return -EINVAL;
    }
    if ((s->fd_flags & XRING_VDSP_LINUX_O_ACCMODE) != (uint32_t)O_RDWR) {
        pthread_mutex_unlock(&m->lock);
        return -EACCES;
    }
    if (s->cpu_mapped) {
        pthread_mutex_unlock(&m->lock);
        return -EBUSY;
    }
    s->cpu_mapped = true;
    m->cpu_mapped_dmabufs++;
    *out_addr = s->backing;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int mock_munmap_fd(void *ctx, void *addr, size_t len)
{
    xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ctx;
    mock_runtime_state_t *rt;
    int rc;

    if (!m || !m->initialized || !m->runtime_state || !addr || len == 0u)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;

    pthread_mutex_lock(&m->lock);
    rc = mock_munmap_addr_locked(m, rt, addr, len);
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_ioctl_fd(void *ctx, int fd, uint32_t req, void *arg)
{
    xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ctx;
    mock_runtime_state_t *rt;
    int rc;

    if (!m || !m->initialized || !m->runtime_state)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;

    pthread_mutex_lock(&m->lock);
    m->ioctl_calls++;

    if (m->inject_eintr_count > 0u) {
        m->inject_eintr_count--;
        pthread_mutex_unlock(&m->lock);
        return -EINTR;
    }

    if (mock_has_slot(m->mdr_fd_mask, fd, MOCK_FD_MDR_BASE)) {
        if (req == XRING_VDSP_MDR_IOC_QUERY_STATUS) {
            uint64_t *out = (uint64_t *)arg;
            m->mdr_query_calls++;
            if (!out) {
                pthread_mutex_unlock(&m->lock);
                return -EFAULT;
            }
            *out = m->mdr_status;
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
        if (req == XRING_VDSP_IOWR(XRING_VDSP_MDR_IOC_MAGIC, 1u, sizeof(uint64_t)))
            m->forbidden_mutating_calls++;
        pthread_mutex_unlock(&m->lock);
        return -ENOTTY;
    }

    if (mock_has_slot(m->heap_fd_mask, fd, MOCK_FD_HEAP_BASE)) {
        if (req != XRING_VDSP_DMA_HEAP_IOC_ALLOC) {
            pthread_mutex_unlock(&m->lock);
            return -ENOTTY;
        }
        {
            struct xring_vdsp_dma_heap_alloc_data *ad =
                (struct xring_vdsp_dma_heap_alloc_data *)arg;
            size_t ps = dev_page_size();
            int dmabuf_fd;
            uint8_t *buf;
            mock_dmabuf_slot_t *s;

            m->heap_alloc_calls++;
            if (m->inject_heap_alloc_err != 0) {
                rc = m->inject_heap_alloc_err;
                pthread_mutex_unlock(&m->lock);
                return rc;
            }
            if (!ad) {
                pthread_mutex_unlock(&m->lock);
                return -EFAULT;
            }
            /*
             * Mirrors upstream Linux drivers/dma-buf/dma-heap.c dma_heap_ioctl_allocate():
             * rejects non-zero ad->fd, non-zero heap_flags, and any fd_flags bit outside
             * DMA_HEAP_VALID_FD_FLAGS (O_CLOEXEC | 0003; excludes musl O_SEARCH/O_PATH).
             */
            if (ad->fd != 0u || ad->heap_flags != 0u ||
                (ad->fd_flags & ~XRING_VDSP_DMA_HEAP_VALID_FD_FLAGS) != 0u ||
                ad->len == 0u || ad->len > (uint64_t)XRING_VDSP_HARD_POOL_MAX ||
                (ad->len % (uint64_t)ps) != 0u) {
                pthread_mutex_unlock(&m->lock);
                return -EINVAL;
            }
            /* Pick a dmabuf slot whose fd bit is free AND whose backing is fully reclaimed. */
            dmabuf_fd = -EMFILE;
            {
                uint32_t slot;
                for (slot = 0u; slot < MOCK_FD_SLOTS; ++slot) {
                    uint64_t bit = (UINT64_C(1) << slot);
                    if ((m->dmabuf_fd_mask & bit) == 0u &&
                        !mock_dmabuf_slot_busy(&rt->dmabufs[slot]) &&
                        !rt->deferred[slot].in_use) {
                        m->dmabuf_fd_mask |= bit;
                        dmabuf_fd = MOCK_FD_DMABUF_BASE + (int)slot;
                        break;
                    }
                }
            }
            if (dmabuf_fd < 0) {
                pthread_mutex_unlock(&m->lock);
                return dmabuf_fd;
            }
            buf = (uint8_t *)calloc(1u, (size_t)ad->len);
            if (!buf) {
                (void)mock_free_slot(&m->dmabuf_fd_mask, dmabuf_fd, MOCK_FD_DMABUF_BASE);
                pthread_mutex_unlock(&m->lock);
                return -ENOMEM;
            }
            if (m->inject_dirty_dmabuf_byte != 0u)
                memset(buf, (int)m->inject_dirty_dmabuf_byte, (size_t)ad->len);
            s = &rt->dmabufs[(uint32_t)(dmabuf_fd - MOCK_FD_DMABUF_BASE)];
            memset(s, 0, sizeof(*s));
            s->fd_open = true;
            s->size = (uint32_t)ad->len;
            s->fd_flags = ad->fd_flags;
            s->backing = buf;
            m->open_dmabuf_fds++;
            ad->fd = (uint32_t)dmabuf_fd;
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
    }

    if (mock_has_slot(m->dmabuf_fd_mask, fd, MOCK_FD_DMABUF_BASE)) {
        if (req != XRING_VDSP_DMA_BUF_IOC_SYNC) {
            pthread_mutex_unlock(&m->lock);
            return -ENOTTY;
        }
        {
            const struct xring_vdsp_dma_buf_sync *sy =
                (const struct xring_vdsp_dma_buf_sync *)arg;
            mock_dmabuf_slot_t *s = &rt->dmabufs[(uint32_t)(fd - MOCK_FD_DMABUF_BASE)];
            bool is_end, has_w, has_r;

            if (!sy) {
                pthread_mutex_unlock(&m->lock);
                return -EFAULT;
            }
            /* Strictly enforce MAP before DMA_BUF_IOCTL_SYNC! */
            if (!s->fd_open || !s->vdsp_mapped) {
                m->sync_before_map_violations++;
                pthread_mutex_unlock(&m->lock);
                return -EPERM;
            }
            if ((sy->flags & ~XRING_VDSP_DMA_BUF_SYNC_VALID_MASK) != 0u ||
                (sy->flags & XRING_VDSP_DMA_BUF_SYNC_RW) == 0u) {
                pthread_mutex_unlock(&m->lock);
                return -EINVAL;
            }
            m->sync_calls++;
            if (m->inject_sync_fail_after > 0u) {
                if (m->sync_calls == (uint64_t)m->inject_sync_fail_after) {
                    rc = (m->inject_sync_err != 0) ? m->inject_sync_err : -EIO;
                    pthread_mutex_unlock(&m->lock);
                    return rc;
                }
            } else if (m->inject_sync_err != 0) {
                rc = m->inject_sync_err;
                pthread_mutex_unlock(&m->lock);
                return rc;
            }
            is_end = (sy->flags & XRING_VDSP_DMA_BUF_SYNC_END) != 0u;
            has_w = (sy->flags & XRING_VDSP_DMA_BUF_SYNC_WRITE) != 0u;
            has_r = (sy->flags & XRING_VDSP_DMA_BUF_SYNC_READ) != 0u;
            if (!is_end) {
                if ((has_w && s->write_sync_open) || (has_r && s->read_sync_open)) {
                    pthread_mutex_unlock(&m->lock);
                    return -EINVAL;
                }
                if (has_w) {
                    s->write_sync_open = true;
                    m->sync_start_write_calls++;
                }
                if (has_r) {
                    s->read_sync_open = true;
                    m->sync_start_read_calls++;
                }
            } else {
                if ((has_w && !s->write_sync_open) || (has_r && !s->read_sync_open)) {
                    pthread_mutex_unlock(&m->lock);
                    return -EINVAL;
                }
                if (has_w) {
                    s->write_sync_open = false;
                    m->sync_end_write_calls++;
                }
                if (has_r) {
                    s->read_sync_open = false;
                    m->sync_end_read_calls++;
                }
            }
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
    }

    if (!mock_has_slot(m->queue_fd_mask, fd, MOCK_FD_QUEUE_BASE)) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }

    /* Mirrors xrp_task.c:2042: active VDSP exception returns -EIO for every ioctl. */
    if (m->exception_active) {
        pthread_mutex_unlock(&m->lock);
        return -EIO;
    }

    switch (req) {
    case XRING_VDSP_IOC_MAP: {
        struct xring_vdsp_xvp_memmap_info *info =
            (struct xring_vdsp_xvp_memmap_info *)arg;
        mock_dmabuf_slot_t *s;
        uint32_t iova = 0u;

        if (m->readonly_probe_only) {
            m->forbidden_mutating_calls++;
            rc = -EPERM;
            break;
        }
        if (m->inject_map_err != 0) {
            rc = m->inject_map_err;
            break;
        }
        if (!info) {
            rc = -EFAULT;
            break;
        }
        if (info->type == XRING_VDSP_MEM_TYPE_SYSRAM ||
            info->type == XRING_VDSP_MEM_TYPE_SYSROM) {
            rc = -EPERM;
            break;
        }
        if (info->type != XRING_VDSP_MEM_TYPE_GENERIC) {
            rc = -EINVAL;
            break;
        }
        if (!mock_has_slot(m->dmabuf_fd_mask, info->fd, MOCK_FD_DMABUF_BASE)) {
            rc = -EBADF;
            break;
        }
        s = &rt->dmabufs[(uint32_t)(info->fd - MOCK_FD_DMABUF_BASE)];
        if (!s->fd_open || info->size <= 0 || (uint32_t)info->size != s->size) {
            rc = -EINVAL;
            break;
        }
        if (s->vdsp_mapped) {
            rc = -EBUSY;
            break;
        }
        if (m->inject_bad_iova != 0u) {
            iova = m->inject_bad_iova;
        } else {
            rc = mock_alloc_iova(rt, s->size, &iova);
            if (rc != 0)
                break;
        }
        s->vdsp_mapped = true;
        s->iova = iova;
        s->mapped_type = info->type;
        s->map_owner = pthread_self();
        info->da = iova;
        m->mapped_dmabufs++;
        m->map_calls++;
        rc = 0;
        break;
    }
    case XRING_VDSP_IOC_UNMAP: {
        const struct xring_vdsp_xvp_memmap_info *info =
            (const struct xring_vdsp_xvp_memmap_info *)arg;
        bool is_probe = (info != NULL && info->fd == -1 && info->size == 0);
        if (m->inject_unmap_err != 0 && !(is_probe && m->inject_unmap_skip_probe)) {
            if (is_probe)
                m->unmap_probe_calls++;
            else
                m->unmap_calls++;
            rc = m->inject_unmap_err;
        } else if (!info) {
            rc = -EFAULT;
        } else if (info->fd == -1 && info->size == 0) {
            /* Mirrors xvp_dma_buf_unmap(): sentinel no-op probe returns 0. */
            m->unmap_probe_calls++;
            rc = 0;
        } else {
            /* Mirrors xvp_dma_buf_unmap(): match (mem_pid, fd, size) on active list. */
            if (mock_has_slot(m->dmabuf_fd_mask, info->fd, MOCK_FD_DMABUF_BASE)) {
                mock_dmabuf_slot_t *s =
                    &rt->dmabufs[(uint32_t)(info->fd - MOCK_FD_DMABUF_BASE)];
                if (s->fd_open && s->vdsp_mapped && info->size > 0 &&
                    (uint32_t)info->size == s->size &&
                    pthread_equal(s->map_owner, pthread_self())) {
                    uint32_t pi;
                    uint64_t s0 = (uint64_t)s->iova;
                    uint64_t s1 = s0 + (uint64_t)s->size;
                    for (pi = 0u; pi < MOCK_PIL_SLOTS; ++pi) {
                        if (rt->pils[pi].in_use) {
                            uint64_t p0 = (uint64_t)rt->pils[pi].pil_iova;
                            uint64_t p1 = p0 + (uint64_t)rt->pils[pi].pil_buf_bytes;
                            if (p0 < s1 && s0 < p1) {
                                m->unmap_while_pil_loaded_violations++;
                                break;
                            }
                        }
                    }
                    s->vdsp_mapped = false;
                    s->iova = 0u;
                    s->write_sync_open = false;
                    s->read_sync_open = false;
                    m->mapped_dmabufs--;
                    m->unmap_calls++;
                }
            }
            rc = 0;
        }
        break;
    }
    case XRING_VDSP_IOC_ENQUEUE: {
        struct xring_vdsp_xvp_task_info *task =
            (struct xring_vdsp_xvp_task_info *)arg;
        uint32_t ci, bi, slot_idx = MOCK_TASK_SLOTS;
        uint32_t msg_id;

        if (m->readonly_probe_only) {
            m->forbidden_mutating_calls++;
            rc = -EPERM;
            break;
        }
        if (m->inject_enqueue_err != 0) {
            rc = m->inject_enqueue_err;
            break;
        }
        if (!task) {
            rc = -EFAULT;
            break;
        }
        /* Mirrors kernel is_valid_xrp_task_info_l() + priority < num_queues. */
        if (task->priority > XRING_VDSP_MAX_PRIORITY ||
            task->priority >= m->num_queues ||
            task->cmds.cmd_num == 0u ||
            task->cmds.cmd_num > XRING_VDSP_XVP_CMD_MAX_NUM) {
            rc = -EINVAL;
            break;
        }
        rc = 0;
        {
            bool is_sram_cmd =
                (task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ ||
                 task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER ||
                 task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_RUN_OPS ||
                 task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_UNLOAD);
            for (ci = 0u; ci < task->cmds.cmd_num && rc == 0; ++ci) {
                const struct xring_vdsp_xvp_cmd *cmd = &task->cmds.dsp_cmds[ci];
                if (cmd->in_data_size > XRING_VDSP_XVP_INLINE_INDATA_SZ ||
                    cmd->out_data_size > XRING_VDSP_XVP_INLINE_OUTDATA_SZ ||
                    cmd->buffer_num > XRING_VDSP_XVP_INLINE_BUF_MAX) {
                    rc = -EINVAL;
                    break;
                }
                for (bi = 0u; bi < cmd->buffer_num; ++bi) {
                    const struct xring_vdsp_xvp_buffer *bd = &cmd->buffer[bi];
                    mock_dmabuf_slot_t *s;
                    bool flag_invalid = is_sram_cmd
                        ? (bd->flag > XRING_VDSP_SRAM_BUF_FLAG_INOUT)
                        : (bd->flag == 0u || (bd->flag & ~XRING_VDSP_XVP_FLAG_READ_WRITE) != 0u);
                    if (flag_invalid || bd->size == 0u) {
                        rc = -EINVAL;
                        break;
                    }
                    s = mock_find_iova_slot(rt, bd->addr, bd->size);
                    if (!s) {
                        rc = -EFAULT;
                        break;
                    }
                    if (s->write_sync_open || s->read_sync_open) {
                        rc = -EPROTO;
                        break;
                    }
                    {
                        uint32_t pk;
                        for (pk = 0u; pk < bi; ++pk) {
                            const struct xring_vdsp_xvp_buffer *prev = &cmd->buffer[pk];
                            bool either_writes = is_sram_cmd
                                ? (bd->flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT ||
                                   prev->flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT)
                                : (((bd->flag | prev->flag) & XRING_VDSP_XVP_FLAG_WRITE) != 0u);
                            if (either_writes) {
                                uint64_t a0 = (uint64_t)prev->addr;
                                uint64_t a1 = a0 + (uint64_t)prev->size - 1u;
                                uint64_t b0 = (uint64_t)bd->addr;
                                uint64_t b1 = b0 + (uint64_t)bd->size - 1u;
                                if (a0 <= b1 && b0 <= a1) {
                                    rc = -EINVAL;
                                    break;
                                }
                            }
                        }
                        if (rc != 0)
                            break;
                    }
                }
            }
        }
        if (rc != 0)
            break;

        for (ci = 0u; ci < MOCK_TASK_SLOTS; ++ci) {
            if (!rt->tasks[ci].in_use) {
                slot_idx = ci;
                break;
            }
        }
        if (slot_idx >= MOCK_TASK_SLOTS) {
            rc = -ENOMEM;
            break;
        }
        if (m->inject_zero_msg_id_enqueued) {
            /*
             * B1 simulation: kernel accepted the task into the live queue (and
             * for 0x31 PIL registration, firmware registered the PIL slot), yet
             * returned rc == 0 with a bogus msg_id == 0 to userspace.
             */
            rt->next_msg_id++;
            if (rt->next_msg_id == 0u)
                rt->next_msg_id = 1u;
            msg_id = rt->next_msg_id;
            rt->tasks[slot_idx].in_use = true;
            rt->tasks[slot_idx].cancel_busy_seen = false;
            rt->tasks[slot_idx].fw_hung = false;
            rt->tasks[slot_idx].task = *task;
            rt->tasks[slot_idx].task.msg_id = msg_id;
            m->active_tasks++;
            if (task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER &&
                !m->inject_pil_reg_timeout) {
                (void)mock_register_pil_slot_locked(m, rt, &task->cmds.dsp_cmds[0], NULL);
            }
            task->msg_id = 0u;
            m->enqueue_calls++;
            rc = 0;
            break;
        }
        if (m->inject_zero_msg_id) {
            task->msg_id = 0u;
            m->enqueue_calls++;
            rc = 0;
            break;
        }
        rt->next_msg_id++;
        if (rt->next_msg_id == 0u)
            rt->next_msg_id = 1u;
        msg_id = rt->next_msg_id;
        rt->tasks[slot_idx].in_use = true;
        rt->tasks[slot_idx].cancel_busy_seen = false;
        rt->tasks[slot_idx].fw_hung = false;
        rt->tasks[slot_idx].task = *task;
        rt->tasks[slot_idx].task.msg_id = msg_id;
        task->msg_id = msg_id;
        m->active_tasks++;
        m->enqueue_calls++;
        rc = 0;
        break;
    }
    case XRING_VDSP_IOC_WAIT: {
        struct xring_vdsp_xvp_task_info *task =
            (struct xring_vdsp_xvp_task_info *)arg;
        uint32_t i, match_idx = MOCK_TASK_SLOTS;

        if (m->readonly_probe_only) {
            m->forbidden_mutating_calls++;
            rc = -EPERM;
            break;
        }
        if (m->inject_wait_eintr_count > 0u) {
            m->inject_wait_eintr_count--;
            rc = -EINTR;
            break;
        }
        if (!task) {
            rc = -EFAULT;
            break;
        }
        if (task->priority > XRING_VDSP_MAX_PRIORITY ||
            task->priority >= m->num_queues) {
            rc = -EINVAL;
            break;
        }
        for (i = 0u; i < MOCK_TASK_SLOTS; ++i) {
            if (rt->tasks[i].in_use &&
                rt->tasks[i].task.msg_id == task->msg_id &&
                rt->tasks[i].task.priority == task->priority) {
                match_idx = i;
                break;
            }
        }
        if (match_idx >= MOCK_TASK_SLOTS) {
            rc = -ENOENT;
            break;
        }
        if (rt->tasks[match_idx].fw_hung) {
            rc = -ETIMEDOUT;
            break;
        }
        if (m->inject_timeout &&
            !(m->inject_cancel_busy_drain_ok && rt->tasks[match_idx].cancel_busy_seen)) {
            rc = -ETIMEDOUT;
            break;
        }
        if (m->inject_wait_err != 0) {
            rc = m->inject_wait_err;
            if (rc == -ENOENT) {
                rt->tasks[match_idx].in_use = false;
                rt->tasks[match_idx].fw_hung = false;
                m->active_tasks--;
            }
            break;
        }
        /*
         * Dispatch according to silicon-verified stock sram.bin cmd_type
         * (0x21 handshake, 0x31 PIL load, 0x41 custom PIL exec, 0x51 PIL unload),
         * while preserving default cmd_type=0 independent diagnostic loopback
         * unless strict_sram_cmd_dispatch is enabled.
         */
        {
            struct xring_vdsp_xvp_task_info *st = &rt->tasks[match_idx].task;
            struct xring_vdsp_xvp_cmd *cmd = &st->cmds.dsp_cmds[0];
            uint32_t ctype = st->cmds.cmd_type;

            if (ctype == XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ) {
                /* Mirrors sram.bin vdsp_message_dispatch case 0x21 -> writes 0x22. */
                st->cmds.cmd_type = XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP;
                st->total_cycle = 0u;
                cmd->status = 0u;
                cmd->profile_info.total_cycle = 256u;
                cmd->com_param.cycle = 256u;
                m->handshake_calls++;
            } else if (ctype == XRING_VDSP_CMD_TYPE_PIL_REGISTER) {
                /*
                 * Mirrors sram.bin load_pil_lib (0x1000eee0) + validate_dynamic_splitload
                 * (0x10195508): non-4-PHDR ELF causes load_pil_lib != VDSP_OK -> main()
                 * exits without ch7 RX reply -> AP hits -ETIMEDOUT + CANCEL -EBUSY.
                 */
                uint32_t fid = 0u;

                if (m->inject_pil_reg_timeout ||
                    mock_register_pil_slot_locked(m, rt, cmd, &fid) != 0) {
                    rt->tasks[match_idx].fw_hung = true;
                    rc = -ETIMEDOUT;
                    break;
                }
                st->total_cycle = 0u;
                cmd->status = 0u;
                cmd->profile_info.total_cycle = 4096u;
                cmd->com_param.cycle = 4096u;
                memset(cmd->out_data, 0, sizeof(cmd->out_data));
                wr_le32_dev(cmd->out_data, fid);
                cmd->out_data_size = 4u;
            } else if (ctype == XRING_VDSP_CMD_TYPE_RUN_OPS) {
                uint32_t pi, found = MOCK_PIL_SLOTS;
                for (pi = 0u; pi < MOCK_PIL_SLOTS; ++pi) {
                    if (rt->pils[pi].in_use &&
                        rt->pils[pi].func_id == cmd->com_param.op_id) {
                        found = pi;
                        break;
                    }
                }
                st->total_cycle = 0u;
                if (found >= MOCK_PIL_SLOTS ||
                    !mock_find_iova_slot(rt, rt->pils[found].pil_iova,
                                         rt->pils[found].pil_buf_bytes)) {
                    cmd->status = 1u;
                    cmd->out_data_size = 0u;
                    memset(cmd->out_data, 0, sizeof(cmd->out_data));
                } else {
                    mock_dmabuf_slot_t *in_slot = NULL;
                    mock_dmabuf_slot_t *out_slot = NULL;
                    mock_dmabuf_slot_t *aux_slot = NULL;
                    uint32_t in_off = 0u, in_sz = 0u, out_off = 0u, out_sz = 0u;
                    uint32_t aux_off = 0u, aux_sz = 0u;
                    uint32_t bi, copy_n = 0u;
                    const char *ename = rt->pils[found].entry_name;
                    bool is_denoise = (strcmp(ename, "open_denoise_3x3") == 0);
                    bool is_lut3d = (strcmp(ename, "open_lut3d_tile8x8") == 0);

                    /* Audit 256B SMMU tail-page guard and tail zeroing across every buffer. */
                    for (bi = 0u; bi < cmd->buffer_num; ++bi) {
                        const struct xring_vdsp_xvp_buffer *bd = &cmd->buffer[bi];
                        mock_dmabuf_slot_t *bs = mock_find_iova_slot(rt, bd->addr, bd->size);
                        if (bs)
                            mock_audit_dmabuf_tail_guard(m, bs, bd->addr, bd->size);
                    }

                    if (is_denoise || is_lut3d) {
                        uint32_t req_bufs = is_lut3d ? 3u : 2u;
                        memset(cmd->out_data, 0, sizeof(cmd->out_data));
                        if (cmd->buffer_num != req_bufs ||
                            cmd->in_data_size < XRING_VDSP_PIL_KERNEL_ARGS_BYTES ||
                            cmd->in_data_size > XRING_VDSP_XVP_INLINE_INDATA_SZ) {
                            cmd->status = (uint32_t)MOCK_PIL_PLUGIN_ERR_RANGE;
                            cmd->out_data_size = 0u;
                        } else {
                            const struct xring_vdsp_xvp_buffer *b0 = &cmd->buffer[0];
                            const struct xring_vdsp_xvp_buffer *b1 = &cmd->buffer[1];
                            in_slot = mock_find_iova_slot(rt, b0->addr, b0->size);
                            out_slot = mock_find_iova_slot(rt, b1->addr, b1->size);
                            if (is_lut3d) {
                                const struct xring_vdsp_xvp_buffer *b2 = &cmd->buffer[2];
                                aux_slot = mock_find_iova_slot(rt, b2->addr, b2->size);
                                if (b2->flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
                                    b2->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT)
                                    aux_slot = NULL;
                                if (aux_slot) {
                                    aux_off = b2->addr - aux_slot->iova;
                                    aux_sz = b2->size;
                                }
                            }
                            if (!in_slot || !out_slot || !in_slot->backing || !out_slot->backing ||
                                (b0->flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
                                 b0->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT) ||
                                (b1->flag != XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
                                 b1->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT) ||
                                (is_lut3d && (!aux_slot || !aux_slot->backing))) {
                                cmd->status = (uint32_t)MOCK_PIL_PLUGIN_ERR_INVAL;
                                cmd->out_data_size = 0u;
                            } else {
                                uint32_t kw = rd_le32_dev(cmd->in_data + 0u);
                                uint32_t kh = rd_le32_dev(cmd->in_data + 4u);
                                uint32_t ks = rd_le32_dev(cmd->in_data + 8u);
                                uint32_t kp0 = rd_le32_dev(cmd->in_data + 12u);
                                int krc;
                                in_off = b0->addr - in_slot->iova;
                                in_sz = b0->size;
                                out_off = b1->addr - out_slot->iova;
                                out_sz = b1->size;
                                if (is_denoise) {
                                    krc = mock_exec_open_denoise_3x3(
                                        in_slot->backing + in_off, (size_t)in_sz,
                                        out_slot->backing + out_off, (size_t)out_sz,
                                        kw, kh, ks, kp0);
                                    wr_le32_dev(cmd->out_data + 0u, XRING_VDSP_PIL_OP_DENOISE_3X3_ID);
                                } else {
                                    krc = mock_exec_open_lut3d_tile8x8(
                                        in_slot->backing + in_off, (size_t)in_sz,
                                        out_slot->backing + out_off, (size_t)out_sz,
                                        aux_slot->backing + aux_off, (size_t)aux_sz,
                                        kw, kh, ks);
                                    wr_le32_dev(cmd->out_data + 0u, XRING_VDSP_PIL_OP_LUT3D_ID);
                                }
                                wr_le32_dev(cmd->out_data + 4u, (uint32_t)krc);
                                cmd->out_data_size = 8u;
                                cmd->status = (uint32_t)krc;
                                cmd->profile_info.total_cycle = 8192u + out_sz;
                                cmd->com_param.cycle = 8192u + out_sz;
                            }
                        }
                        m->pil_exec_calls++;
                    } else {
                        uint32_t seed = (cmd->in_data_size >= 4u)
                            ? rd_le32_dev(cmd->in_data)
                            : XRING_VDSP_PIL_SMOKE_DEFAULT_SEED;
                        uint32_t tag = compute_pil_smoke_tag_dev(cmd->in_data, cmd->in_data_size, seed);
                        int smoke_rc = 0;

                        memset(cmd->out_data, 0, sizeof(cmd->out_data));
                        /*
                         * P1-03: Explicitly distinguish bufferless scalar probe (buffer_num == 0)
                         * from dual-buffer data op (buffer_num == 2, equal-length 1..65536 B,
                         * sram.bin 0/1/2 direction flags). Never clamp/truncate oversized buffers.
                         */
                        if (cmd->buffer_num == 0u) {
                            if (cmd->com_param.input_num != 0u || cmd->com_param.output_num != 0u)
                                smoke_rc = MOCK_PIL_PLUGIN_ERR_INVAL;
                        } else if (cmd->buffer_num == 2u) {
                            const struct xring_vdsp_xvp_buffer *b0 = &cmd->buffer[0];
                            const struct xring_vdsp_xvp_buffer *b1 = &cmd->buffer[1];
                            in_slot = mock_find_iova_slot(rt, b0->addr, b0->size);
                            out_slot = mock_find_iova_slot(rt, b1->addr, b1->size);
                            if ((b0->flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
                                 b0->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT) ||
                                (b1->flag != XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
                                 b1->flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT) ||
                                !in_slot || !out_slot ||
                                !in_slot->backing || !out_slot->backing) {
                                smoke_rc = MOCK_PIL_PLUGIN_ERR_INVAL;
                            } else if (b0->size == 0u || b1->size == 0u ||
                                       b0->size != b1->size ||
                                       b0->size > XRING_VDSP_PIL_SMOKE_MAX_BYTES) {
                                smoke_rc = MOCK_PIL_PLUGIN_ERR_RANGE;
                            } else {
                                uint32_t k;
                                uint8_t key = (uint8_t)(seed & 0xFFu);
                                in_off = b0->addr - in_slot->iova;
                                out_off = b1->addr - out_slot->iova;
                                copy_n = b0->size;
                                for (k = 0u; k < copy_n; ++k) {
                                    out_slot->backing[out_off + k] =
                                        (uint8_t)(in_slot->backing[in_off + k] ^
                                                  (uint8_t)((key + (k & 0xFFu)) & 0xFFu));
                                }
                            }
                        } else {
                            smoke_rc = MOCK_PIL_PLUGIN_ERR_INVAL;
                        }

                        if (smoke_rc != 0) {
                            cmd->status = (uint32_t)smoke_rc;
                            cmd->out_data_size = 0u;
                        } else {
                            cmd->status = 0u;
                            cmd->profile_info.total_cycle = 2048u + copy_n;
                            cmd->com_param.cycle = 2048u + copy_n;
                            wr_le32_dev(cmd->out_data + 0u, XRING_VDSP_PIL_SMOKE_MAGIC);
                            wr_le32_dev(cmd->out_data + 4u, XRING_VDSP_PIL_OP_SMOKE_ID);
                            wr_le32_dev(cmd->out_data + 8u, tag);
                            wr_le32_dev(cmd->out_data + 12u, cmd->com_param.op_id);
                            cmd->out_data_size = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
                        }
                        m->pil_exec_calls++;
                    }
                }
            } else if (ctype == XRING_VDSP_CMD_TYPE_PIL_UNLOAD) {
                uint32_t fid = (cmd->in_data_size >= 4u) ? rd_le32_dev(cmd->in_data) : 0u;
                uint32_t pi, found = MOCK_PIL_SLOTS;
                if (m->inject_pil_unload_timeout) {
                    rt->tasks[match_idx].fw_hung = true;
                    rc = -ETIMEDOUT;
                    break;
                }
                for (pi = 0u; pi < MOCK_PIL_SLOTS; ++pi) {
                    if (rt->pils[pi].in_use && rt->pils[pi].func_id == fid) {
                        found = pi;
                        break;
                    }
                }
                st->total_cycle = 0u;
                if (m->inject_pil_unload_status != 0u) {
                    /* Leave PIL slot loaded while returning injected firmware unload error. */
                    cmd->status = m->inject_pil_unload_status;
                } else if (found < MOCK_PIL_SLOTS &&
                           mock_find_iova_slot(rt, rt->pils[found].pil_iova,
                                               rt->pils[found].pil_buf_bytes) != NULL) {
                    memset(&rt->pils[found], 0, sizeof(rt->pils[found]));
                    m->loaded_pil_slots--;
                    m->pil_unload_calls++;
                    cmd->status = 0u;
                    cmd->profile_info.total_cycle = 512u;
                    cmd->com_param.cycle = 512u;
                } else {
                    cmd->status = 1u;
                }
            } else if (m->strict_sram_cmd_dispatch) {
                /* Mirrors sram.bin vdsp_message_dispatch default: non-0x100 -> silent exit. */
                rt->tasks[match_idx].fw_hung = true;
                rc = -ETIMEDOUT;
                break;
            } else {
                /* Simulate independent diagnostic loopback completion. */
                mock_dmabuf_slot_t *in_slot = NULL;
                mock_dmabuf_slot_t *out_slot = NULL;
                uint32_t in_off = 0u, in_sz = 0u, out_off = 0u, out_sz = 0u;
                uint32_t bi, copied = 0u, out_crc = 0u;
                uint32_t cycles = 512u;
                uint32_t diag_status = 0u;
                uint32_t inline_magic = XRING_VDSP_XRP_INLINE_MAGIC;
                uint32_t inline_status = 0u;

                for (bi = 0u; bi < cmd->buffer_num; ++bi) {
                    const struct xring_vdsp_xvp_buffer *bd = &cmd->buffer[bi];
                    mock_dmabuf_slot_t *bs = mock_find_iova_slot(rt, bd->addr, bd->size);
                    if (!bs)
                        continue;
                    mock_audit_dmabuf_tail_guard(m, bs, bd->addr, bd->size);
                    if (!in_slot && (bd->flag & XRING_VDSP_XVP_FLAG_READ) != 0u) {
                        in_slot = bs;
                        in_off = bd->addr - bs->iova;
                        in_sz = bd->size;
                    } else if (!out_slot && (bd->flag & XRING_VDSP_XVP_FLAG_WRITE) != 0u) {
                        out_slot = bs;
                        out_off = bd->addr - bs->iova;
                        out_sz = bd->size;
                    }
                }
                if (in_slot && out_slot && in_slot->backing && out_slot->backing) {
                    if (in_sz > out_sz) {
                        /* Refuse silent truncation when output capacity < input length. */
                        diag_status = (uint32_t)MOCK_PIL_PLUGIN_ERR_RANGE;
                        inline_status = diag_status;
                    } else {
                        uint32_t k;
                        copied = in_sz;
                        for (k = 0u; k < copied; ++k) {
                            out_slot->backing[out_off + k] =
                                (uint8_t)(in_slot->backing[in_off + k] ^ m->loopback_xor_mask);
                        }
                        out_crc = xring_vdsp_crc32(out_slot->backing + out_off, copied);
                        cycles = 1024u + copied;
                    }
                }
                /*
                 * Mirror OS4 hpc_xrp_task.ko save_task_result(): kernel copies only
                 * sizeof(struct xrp_vdsp_cmds) at +0x10 from VDSP_COMM, leaving
                 * task_info.total_cycle (+0x0C) == 0 while firmware populates
                 * dsp_cmds[0].profile_info.total_cycle and com_param.cycle.
                 */
                st->total_cycle = 0u;
                cmd->status = (m->inject_reply_cmd_status != 0u)
                    ? m->inject_reply_cmd_status
                    : diag_status;
                cmd->profile_info.total_cycle = cycles;
                cmd->com_param.cycle = cycles;
                memset(cmd->out_data, 0, sizeof(cmd->out_data));
                if (m->inject_reply_inline_magic != 0u)
                    inline_magic = m->inject_reply_inline_magic;
                if (m->inject_reply_inline_status != 0u)
                    inline_status = m->inject_reply_inline_status;
                if (m->inject_reply_valid_len_override)
                    copied = m->inject_reply_valid_len;
                if (m->inject_reply_bad_crc)
                    out_crc ^= 0x00000001u;
                wr_le32_dev(cmd->out_data + 0u, inline_magic);
                wr_le32_dev(cmd->out_data + 4u, inline_status);
                wr_le32_dev(cmd->out_data + 8u, copied);
                wr_le32_dev(cmd->out_data + 12u, out_crc);
                cmd->out_data_size = m->inject_reply_short_inline
                    ? 8u
                    : XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
            }

            *task = *st;
            if (m->inject_reply_cmd_num != 0u)
                task->cmds.cmd_num = m->inject_reply_cmd_num;
            if (m->inject_reply_cmd_type_override)
                task->cmds.cmd_type = m->inject_reply_cmd_type;
            if (m->inject_wrong_wait_msg_id)
                task->msg_id ^= 0x5A5A5A5Au;
            rt->tasks[match_idx].in_use = false;
            rt->tasks[match_idx].fw_hung = false;
            m->active_tasks--;
            m->wait_calls++;
            rc = 0;
        }
        break;
    }
    case XRING_VDSP_IOC_CANCEL: {
        struct xring_vdsp_xvp_task_cancel *cancel =
            (struct xring_vdsp_xvp_task_cancel *)arg;
        uint32_t i;
        if (m->inject_cancel_err != 0) {
            m->cancel_probe_calls++;
            rc = m->inject_cancel_err;
        } else if (!cancel) {
            rc = -EFAULT;
        } else if (cancel->priority >= m->num_queues) {
            /* Mirrors dequeue_task() xrp_task.c:1528. */
            m->cancel_probe_calls++;
            rc = -EINVAL;
        } else {
            rc = -ENOENT;
            cancel->status = 0u;
            for (i = 0u; i < MOCK_TASK_SLOTS; ++i) {
                if (rt->tasks[i].in_use &&
                    rt->tasks[i].task.msg_id == cancel->msg_id &&
                    rt->tasks[i].task.priority == cancel->priority) {
                    m->cancel_task_calls++;
                    if (m->inject_cancel_busy || rt->tasks[i].fw_hung) {
                        rt->tasks[i].cancel_busy_seen = true;
                        cancel->status = 1u;
                        rc = -EBUSY;
                    } else {
                        rt->tasks[i].in_use = false;
                        rt->tasks[i].fw_hung = false;
                        m->active_tasks--;
                        cancel->status = 0u;
                        rc = 0;
                    }
                    break;
                }
            }
            if (rc == -ENOENT)
                m->cancel_probe_calls++;
        }
        break;
    }
    default:
        /* Mirrors queue_ioctl() xrp_task.c:2063. */
        rc = -ENOTTY;
        break;
    }

    pthread_mutex_unlock(&m->lock);
    return rc;
}

/* ---------------- Public API ---------------- */

XRING_VDSP_API void xring_vdsp_posix_dev_ops(xring_vdsp_dev_ops_t *out_ops)
{
    if (!out_ops)
        return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->open_chr_fn = posix_open_chardev;
    out_ops->close_fn = posix_close_fd;
    out_ops->ioctl_fn = posix_ioctl_fd;
    out_ops->mmap_fn = posix_mmap_fd;
    out_ops->munmap_fn = posix_munmap_fd;
}

XRING_VDSP_API int xring_vdsp_mock_dev_init(xring_vdsp_mock_xvp_dev_t *mock)
{
    mock_runtime_state_t *rt;

    if (!mock)
        return -EINVAL;
    memset(mock, 0, sizeof(*mock));
    rt = (mock_runtime_state_t *)calloc(1u, sizeof(*rt));
    if (!rt)
        return -ENOMEM;
    if (pthread_mutex_init(&mock->lock, NULL) != 0) {
        free(rt);
        return -ENOMEM;
    }
    mock->initialized = true;
    mock->num_queues = XRING_VDSP_XVP_DEFAULT_QUEUES;
    mock->dev_major = 10u;
    mock->dev_minor = 299u;
    mock->dev_mode = 0660u;
    mock->mdr_present = false;
    mock->mdr_status = XRING_VDSP_MDR_STATUS_POWEROFF;
    mock->runtime_state = rt;
    return 0;
}

XRING_VDSP_API void xring_vdsp_mock_dev_destroy(xring_vdsp_mock_xvp_dev_t *mock)
{
    mock_runtime_state_t *rt;
    uint32_t i;

    if (!mock || !mock->initialized)
        return;
    rt = (mock_runtime_state_t *)mock->runtime_state;
    if (rt) {
        for (i = 0u; i < MOCK_FD_SLOTS; ++i) {
            if (rt->dmabufs[i].backing) {
                free(rt->dmabufs[i].backing);
                rt->dmabufs[i].backing = NULL;
            }
        }
        free(rt);
        mock->runtime_state = NULL;
    }
    mock->initialized = false;
    pthread_mutex_destroy(&mock->lock);
}

XRING_VDSP_API void xring_vdsp_mock_dev_ops(xring_vdsp_mock_xvp_dev_t *mock,
                                            xring_vdsp_dev_ops_t *out_ops)
{
    if (!out_ops)
        return;
    memset(out_ops, 0, sizeof(*out_ops));
    out_ops->user_ctx = mock;
    out_ops->open_chr_fn = mock_open_chr;
    out_ops->close_fn = mock_close_fd;
    out_ops->ioctl_fn = mock_ioctl_fd;
    out_ops->mmap_fn = mock_mmap_fd;
    out_ops->munmap_fn = mock_munmap_fd;
}

static bool ops_is_direct_mock(const xring_vdsp_dev_ops_t *ops)
{
    return (ops != NULL &&
            ops->open_chr_fn == mock_open_chr &&
            ops->close_fn == mock_close_fd &&
            ops->user_ctx != NULL);
}

static bool ops_is_posix_coord(const xring_vdsp_dev_ops_t *ops)
{
    if (!ops)
        return true;
    return (ops->open_chr_fn == posix_open_chardev &&
            ops->close_fn == posix_close_fd &&
            (!ops->mmap_fn || ops->mmap_fn == posix_mmap_fd));
}

static bool ops_uses_posix_close(const xring_vdsp_dev_ops_t *ops)
{
    return (!ops || ops->close_fn == posix_close_fd);
}

XRING_VDSP_API uint32_t xring_vdsp_deferred_reclaim_count(
    const xring_vdsp_dev_ops_t *ops)
{
    if (ops_is_direct_mock(ops)) {
        xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ops->user_ctx;
        mock_runtime_state_t *rt;
        uint32_t cnt = 0u;
        if (!m->initialized || !m->runtime_state)
            return 0u;
        rt = (mock_runtime_state_t *)m->runtime_state;
        pthread_mutex_lock(&m->lock);
        if (m->deferred_reclaim_pending > 0)
            cnt = (uint32_t)m->deferred_reclaim_pending;
        cnt += popcount_u64_dev(rt->pending_close_queue_fd_mask);
        pthread_mutex_unlock(&m->lock);
        return cnt;
    }
    if (ops_is_posix_coord(ops)) {
        uint32_t cnt = 0u;
        pthread_mutex_lock(&g_posix_qcoord_lock);
        cnt = (uint32_t)g_posix_deferred_len + posix_qcoord_pending_close_count_locked();
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return cnt;
    }
    return custom_cleanup_count(ops);
}

XRING_VDSP_API int xring_vdsp_retry_deferred_reclaim(
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *opt_remaining)
{
    if (opt_remaining)
        *opt_remaining = 0u;

    if (ops_is_direct_mock(ops)) {
        xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)ops->user_ctx;
        mock_runtime_state_t *rt;
        uint32_t slot;
        int first_err = 0;
        uint32_t rem = 0u;

        if (!m->initialized || !m->runtime_state)
            return -EINVAL;
        rt = (mock_runtime_state_t *)m->runtime_state;

        pthread_mutex_lock(&m->lock);
        for (slot = 0u; slot < MOCK_FD_SLOTS; ++slot) {
            uint64_t bit = (UINT64_C(1) << slot);
            int qfd;
            if ((rt->pending_close_queue_fd_mask & bit) == 0u)
                continue;
            qfd = MOCK_FD_QUEUE_BASE + (int)slot;
            if (!mock_has_slot(m->queue_fd_mask, qfd, MOCK_FD_QUEUE_BASE)) {
                rt->pending_close_queue_fd_mask &= ~bit;
                continue;
            }
            m->close_calls++;
            if (m->inject_close_queue_err != 0) {
                if (first_err == 0)
                    first_err = m->inject_close_queue_err;
                continue;
            }
            (void)mock_free_slot(&m->queue_fd_mask, qfd, MOCK_FD_QUEUE_BASE);
            rt->pending_close_queue_fd_mask &= ~bit;
            m->open_queue_fds--;
            if (m->open_queue_fds == 0)
                mock_queue_release_locked(m, rt, &first_err);
        }
        mock_drain_deferred_locked(m, rt, &first_err);
        if (m->deferred_reclaim_pending > 0)
            rem = (uint32_t)m->deferred_reclaim_pending;
        rem += popcount_u64_dev(rt->pending_close_queue_fd_mask);
        pthread_mutex_unlock(&m->lock);

        if (opt_remaining)
            *opt_remaining = rem;
        return first_err;
    }

    if (ops_is_posix_coord(ops))
        return posix_qcoord_retry_all(opt_remaining);

    return custom_cleanup_retry(ops, opt_remaining);
}

XRING_VDSP_API void xring_vdsp_posix_qcoord_get_stats(
    xring_vdsp_posix_qcoord_stats_t *out_stats)
{
    if (!out_stats)
        return;
    memset(out_stats, 0, sizeof(*out_stats));
    pthread_mutex_lock(&g_posix_qcoord_lock);
    out_stats->open_queue_count = (uint32_t)g_posix_open_queues_len;
    out_stats->open_queue_capacity = (uint32_t)g_posix_open_queues_cap;
    out_stats->open_queue_max_limit = posix_qcoord_effective_open_limit_locked();
    out_stats->deferred_count = (uint32_t)g_posix_deferred_len;
    out_stats->deferred_capacity = (uint32_t)g_posix_deferred_cap;
    out_stats->pending_close_queue_count = posix_qcoord_pending_close_count_locked();
    out_stats->deferred_reclaim_reserved = (uint32_t)g_posix_deferred_reclaim_reserved;
    out_stats->dmabuf_close_error_count = g_posix_dmabuf_close_errors;
    out_stats->last_dmabuf_close_error = g_posix_last_dmabuf_close_err;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
}

XRING_VDSP_API int xring_vdsp_posix_qcoord_set_open_limit(uint32_t max_open_queues)
{
    if (max_open_queues > POSIX_QCOORD_HARD_MAX_SLOTS)
        return -ERANGE;
    pthread_mutex_lock(&g_posix_qcoord_lock);
    if (max_open_queues > 0u && g_posix_open_queues_len > (size_t)max_open_queues) {
        pthread_mutex_unlock(&g_posix_qcoord_lock);
        return -EBUSY;
    }
    g_posix_open_queues_max = max_open_queues;
    pthread_mutex_unlock(&g_posix_qcoord_lock);
    return 0;
}

XRING_VDSP_API void xring_vdsp_coord_set_test_hooks(
    const xring_vdsp_coord_test_hooks_t *hooks)
{
    pthread_mutex_lock(&g_coord_hooks_lock);
    if (hooks)
        g_coord_hooks = *hooks;
    else
        memset(&g_coord_hooks, 0, sizeof(g_coord_hooks));
    pthread_mutex_unlock(&g_coord_hooks_lock);
}

XRING_VDSP_API const char *xring_vdsp_mdr_status_name(uint32_t status)
{
    switch (status) {
    case XRING_VDSP_MDR_STATUS_DEFAULT:  return "DEFAULT";
    case XRING_VDSP_MDR_STATUS_POWEROFF: return "POWEROFF";
    case XRING_VDSP_MDR_STATUS_WORK:     return "WORK";
    case XRING_VDSP_MDR_STATUS_IDLE:     return "IDLE";
    case XRING_VDSP_MDR_STATUS_HANG:     return "HANG";
    default:                             return "UNKNOWN";
    }
}

static int query_mdr_status_internal(
    const char *mdr_path,
    const xring_vdsp_dev_ops_t *ops,
    bool allow_mock_mdr_route,
    uint32_t *out_status,
    uint32_t *out_retries)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    uint64_t raw_status = XRING_VDSP_MDR_STATUS_DEFAULT;
    int fd;
    int rc;
    int close_rc;

    if (!mdr_path || mdr_path[0] == '\0' || !out_status)
        return -EINVAL;
    *out_status = XRING_VDSP_MDR_STATUS_DEFAULT;

    if (ops) {
        if (!ops->open_chr_fn || !ops->close_fn || !ops->ioctl_fn)
            return -EINVAL;
        use_ops = ops;
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
    }

    if (use_ops->open_chr_fn == mock_open_chr && allow_mock_mdr_route) {
        uint32_t attempt;
        fd = -EINTR;
        for (attempt = 0u; attempt <= XRING_VDSP_DEV_MAX_EINTR_RETRIES; ++attempt) {
            fd = mock_open_chr_ex((xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx,
                                  mdr_path, true, NULL);
            if (fd != -EINTR)
                break;
            if (out_retries && attempt < XRING_VDSP_DEV_MAX_EINTR_RETRIES)
                (*out_retries)++;
        }
    } else {
        fd = call_open_retry(use_ops, mdr_path, NULL, out_retries);
    }
    if (fd < 0)
        return fd;

    rc = call_ioctl_retry(use_ops, fd, XRING_VDSP_MDR_IOC_QUERY_STATUS, &raw_status, out_retries);
    close_rc = use_ops->close_fn(use_ops->user_ctx, fd);
    if (rc != 0)
        return (rc < 0) ? rc : -EPROTO;
    if (close_rc != 0)
        return (close_rc < 0) ? close_rc : -EPROTO;
    if (raw_status >= XRING_VDSP_MDR_STATUS_MAX)
        return -EPROTO;

    *out_status = (uint32_t)raw_status;
    return 0;
}

XRING_VDSP_API int xring_vdsp_query_mdr_status(
    const char *mdr_path,
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *out_status)
{
    bool allow_mock_mdr = (mdr_path != NULL && !path_is_queue_node(mdr_path));
    return query_mdr_status_internal(mdr_path, ops, allow_mock_mdr, out_status, NULL);
}

XRING_VDSP_API int xring_vdsp_probe_xvp_queue(
    const char *dev_path,
    const xring_vdsp_probe_opts_t *opts,
    xring_vdsp_probe_report_t *out_report)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    struct xring_vdsp_xvp_memmap_info um;
    struct xring_vdsp_xvp_task_cancel cancel;
    uint32_t max_scan = XRING_VDSP_XVP_MAX_QUEUES;
    uint32_t detected = 0u;
    uint32_t p;
    bool hit_upper_bound = false;
    int fd = -1;
    int rc;
    int close_rc;

    if (!dev_path || dev_path[0] == '\0' || !out_report)
        return -EINVAL;

    memset(out_report, 0, sizeof(*out_report));
    out_report->cmd_max_num = XRING_VDSP_XVP_CMD_MAX_NUM;
    out_report->inline_indata_max = XRING_VDSP_XVP_INLINE_INDATA_SZ;
    out_report->inline_outdata_max = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
    out_report->inline_buf_max = XRING_VDSP_XVP_INLINE_BUF_MAX;
    out_report->open_op_id_min = XRING_VDSP_OPEN_OP_ID_MIN;
    set_stage(out_report->stage, "init");

    if (opts && opts->max_queue_scan > 0u) {
        if (opts->max_queue_scan > XRING_VDSP_DEV_MAX_QUEUE_SCAN) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        max_scan = opts->max_queue_scan;
    }

    if (opts && opts->ops) {
        if (!opts->ops->open_chr_fn || !opts->ops->close_fn || !opts->ops->ioctl_fn) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        use_ops = opts->ops;
        out_report->used_mock = (opts->ops->open_chr_fn == mock_open_chr);
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
        out_report->used_mock = false;
    }

    /* Step 1: Hardened char-device verification and open (with bounded EINTR retry). */
    fd = call_open_retry(use_ops, dev_path, &out_report->node, &out_report->eintr_retries);
    if (fd < 0) {
        out_report->error_code = fd;
        set_stage(out_report->stage,
                  (out_report->node.exists && !out_report->node.is_chr) ? "stat" : "open");
        return fd;
    }
    out_report->device_opened = true;

    /*
     * Step 2: Zero-mutation ABI handshake via VDSP_IOCTL_UNMAP(fd=-1, size=0).
     * Mirrors xvp_dma_buf_unmap() in xrp_task.c:1687: no mapping can ever have
     * fd == -1 && size == 0, so the kernel safely returns 0 on a live xvp_queue,
     * -EIO if VDSP exception state is latched, or -ENOTTY on non-VDSP chardevs.
     */
    memset(&um, 0, sizeof(um));
    um.fd = -1;
    um.size = 0;
    out_report->unmap_noop_attempted = true;
    rc = call_ioctl_retry(use_ops, fd, XRING_VDSP_IOC_UNMAP, &um, &out_report->eintr_retries);
    out_report->unmap_noop_rc = rc;
    if (rc != 0) {
        if (rc == -EIO)
            out_report->exception_active = true;
        rc = (rc < 0) ? rc : -EPROTO;
        out_report->error_code = rc;
        set_stage(out_report->stage, "unmap_probe");
        (void)use_ops->close_fn(use_ops->user_ctx, fd);
        return rc;
    }
    out_report->unmap_noop_ok = true;

    /*
     * Step 3: Priority-bounds contract check via XRP_IOCTL_CANCEL with
     * out-of-range priority == UINT32_MAX (never locks any queue; kernel must
     * return -EINVAL per xrp_task.c:1528).
     */
    memset(&cancel, 0, sizeof(cancel));
    cancel.msg_id = 0u;
    cancel.priority = UINT32_MAX;
    cancel.status = 0u;
    out_report->cancel_bounds_attempted = true;
    rc = call_ioctl_retry(use_ops, fd, XRING_VDSP_IOC_CANCEL, &cancel,
                          &out_report->eintr_retries);
    out_report->cancel_bounds_rc = rc;
    if (rc != -EINVAL) {
        if (rc == -EIO)
            out_report->exception_active = true;
        rc = (rc < 0) ? rc : -EPROTO;
        out_report->error_code = rc;
        set_stage(out_report->stage, "cancel_bounds");
        (void)use_ops->close_fn(use_ops->user_ctx, fd);
        return rc;
    }
    out_report->cancel_bounds_ok = true;

    /*
     * Step 4: Non-destructive live queue-count discovery via XRP_IOCTL_CANCEL
     * with reserved sentinel msg_id == 0 across priority 0..max_scan.
     * Kernel returns -ENOENT for valid priority < num_queues and -EINVAL at
     * priority == num_queues.
     */
    for (p = 0u; p <= max_scan; ++p) {
        memset(&cancel, 0, sizeof(cancel));
        cancel.msg_id = 0u;
        cancel.priority = p;
        cancel.status = 0u;
        rc = call_ioctl_retry(use_ops, fd, XRING_VDSP_IOC_CANCEL, &cancel,
                              &out_report->eintr_retries);
        if (rc == -ENOENT) {
            detected = p + 1u;
            continue;
        }
        if (rc == -EINVAL) {
            hit_upper_bound = true;
            break;
        }
        if (rc == -EIO)
            out_report->exception_active = true;
        rc = (rc < 0) ? rc : -EPROTO;
        out_report->error_code = rc;
        set_stage(out_report->stage, "queue_scan");
        (void)use_ops->close_fn(use_ops->user_ctx, fd);
        return rc;
    }

    close_rc = use_ops->close_fn(use_ops->user_ctx, fd);
    if (!hit_upper_bound) {
        out_report->error_code = -ERANGE;
        set_stage(out_report->stage, "queue_scan");
        return -ERANGE;
    }
    if (detected == 0u) {
        out_report->error_code = -EINVAL;
        set_stage(out_report->stage, "queue_scan");
        return -EINVAL;
    }

    out_report->detected_queues = detected;
    out_report->max_priority = detected - 1u;

    if (close_rc != 0) {
        int cerr = (close_rc < 0) ? close_rc : -EPROTO;
        out_report->error_code = cerr;
        set_stage(out_report->stage, "close");
        return cerr;
    }

    /* Step 5: Optional companion /dev/xrp-mdr read-only status query. */
    if (opts && opts->mdr_path && opts->mdr_path[0] != '\0') {
        uint32_t mdr_st = XRING_VDSP_MDR_STATUS_DEFAULT;
        bool distinct_mdr = (strcmp(opts->mdr_path, dev_path) != 0);
        out_report->mdr_checked = true;
        rc = query_mdr_status_internal(opts->mdr_path, use_ops, distinct_mdr,
                                       &mdr_st, &out_report->eintr_retries);
        out_report->mdr_rc = rc;
        if (rc == 0) {
            out_report->mdr_present = true;
            out_report->mdr_status = mdr_st;
        } else if (rc == -ENOENT) {
            /* /dev/xrp-mdr is absent on production kernels (SWITCH_HMDR off). */
            out_report->mdr_present = false;
            out_report->mdr_status = XRING_VDSP_MDR_STATUS_DEFAULT;
        } else {
            out_report->mdr_present = false;
            out_report->error_code = rc;
            set_stage(out_report->stage, "mdr_query");
            return rc;
        }
    }

    out_report->probed_ok = true;
    out_report->error_code = 0;
    set_stage(out_report->stage, "ok");
    return 0;
}

/* ---------------- DMA-BUF & XRP Task Submission Implementation ---------------- */

XRING_VDSP_API int xring_vdsp_parse_nsid_hex(
    const char *hex_str,
    uint8_t out_nsid[XRING_VDSP_XRP_NSID_SIZE])
{
    const char *p;
    size_t len;
    uint8_t tmp[XRING_VDSP_XRP_NSID_SIZE];
    size_t nibs = 0u;
    int hi = -1;
    bool had_prefix = false;
    bool has_hyphens = false;

    if (!hex_str || !out_nsid)
        return -EINVAL;

    p = hex_str;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        had_prefix = true;
        p += 2;
    }

    len = strlen(p);
    if (!had_prefix && len == 36u &&
        p[8] == '-' && p[13] == '-' && p[18] == '-' && p[23] == '-') {
        has_hyphens = true;
    } else if (len != 32u) {
        return -EINVAL;
    }

    memset(tmp, 0, sizeof(tmp));
    while (*p != '\0') {
        int v;
        if (has_hyphens && *p == '-') {
            ++p;
            continue;
        }
        v = hex_nibble_dev(*p);
        if (v < 0)
            return -EINVAL;
        if ((nibs & 1u) == 0u) {
            hi = v;
        } else {
            tmp[nibs >> 1] = (uint8_t)((hi << 4) | v);
        }
        nibs++;
        ++p;
    }
    if (nibs != 32u)
        return -EINVAL;
    memcpy(out_nsid, tmp, XRING_VDSP_XRP_NSID_SIZE);
    return 0;
}

typedef enum {
    VDSP_DMABUF_FD_VALID = 0,
    VDSP_DMABUF_FD_REJECT_NO_CLOSE = 1, /* Unowned/unrelated/unpopulated fd: MUST NOT close */
    VDSP_DMABUF_FD_REJECT_CLOSE = 2     /* Confirmed freshly allocated invalid fd: MUST close */
} vdsp_dmabuf_fd_check_t;

static vdsp_dmabuf_fd_check_t validate_posix_dmabuf_fd(int dmabuf_fd,
                                                       size_t aligned,
                                                       bool fd0_open_before,
                                                       const struct stat *st0_before)
{
    struct stat st;
    int fcntl_fd;
    int fcntl_fl;
    bool flags_ok;
    bool freshly_opened_fd0;
#ifdef __linux__
    struct statfs sfs;
    int sfs_rc;
#endif

    if (dmabuf_fd < 0)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;

    memset(&st, 0, sizeof(st));
    errno = 0;
    if (fstat(dmabuf_fd, &st) != 0)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;

    /*
     * If fd 0 was already open before DMA_HEAP_IOCTL_ALLOC and still refers to
     * the exact same (st_dev, st_ino), then ad.fd == 0 is an unpopulated input
     * zero from a non-heap ioctl returning 0 rather than a newly allocated fd.
     * NEVER close it.
     */
    if (dmabuf_fd == 0 && fd0_open_before && st0_before &&
        st.st_dev == st0_before->st_dev && st.st_ino == st0_before->st_ino)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;

    freshly_opened_fd0 = (dmabuf_fd == 0 && !fd0_open_before);

    /* A genuine Linux DMA-BUF inode is never a char/block/dir/FIFO/socket/symlink node. */
    if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode) || S_ISDIR(st.st_mode) ||
        S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || S_ISLNK(st.st_mode))
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;

    /*
     * DMA_HEAP_IOCTL_ALLOC requests ad.fd_flags = O_RDWR | O_CLOEXEC. Verify
     * both FD_CLOEXEC and Linux O_RDWR (using 0003 mask, avoiding musl O_ACCMODE).
     */
    errno = 0;
    fcntl_fd = fcntl(dmabuf_fd, F_GETFD);
    errno = 0;
    fcntl_fl = fcntl(dmabuf_fd, F_GETFL);
    flags_ok = (fcntl_fd >= 0 && (fcntl_fd & FD_CLOEXEC) != 0 &&
                fcntl_fl >= 0 &&
                (((uint32_t)fcntl_fl & XRING_VDSP_LINUX_O_ACCMODE) == (uint32_t)O_RDWR));

#ifdef __linux__
    memset(&sfs, 0, sizeof(sfs));
    errno = 0;
    sfs_rc = fstatfs(dmabuf_fd, &sfs);
    if (sfs_rc == 0) {
        unsigned long magic = (unsigned long)sfs.f_type;
        if (magic == VDSP_LINUX_DMA_BUF_MAGIC) {
            /*
             * Confirmed Linux 5.3+ dma-buf pseudo-fs inode (distinct from any
             * pre-existing stdin). Close on invariant mismatch so kernel memory
             * and fd slots cannot leak.
             */
            if (!flags_ok || st.st_size < (off_t)aligned)
                return VDSP_DMABUF_FD_REJECT_CLOSE;
            return VDSP_DMABUF_FD_VALID;
        }
        if (magic == VDSP_LINUX_ANON_INODE_MAGIC) {
            if ((st.st_mode & S_IFMT) == 0 && flags_ok &&
                (dmabuf_fd > 0 || freshly_opened_fd0))
                return VDSP_DMABUF_FD_VALID;
            return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
        }
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
    }
    /*
     * Strict SELinux/seccomp sandboxes may deny filesystem:getattr on dmabuf
     * pseudo-fs (fstatfs -> EACCES/EPERM/ENOSYS). Fall back to kernel-enforced
     * fstat + fcntl invariants:
     *   - anonymous inode ((st_mode & S_IFMT) == 0, rejecting regular files S_ISREG)
     *   - FD_CLOEXEC + O_RDWR matching ad.fd_flags
     *   - st_size >= aligned (Linux 5.3+ dma-buf sets inode->i_size == dmabuf->size)
     *   - dmabuf_fd > 0 OR fd 0 verified closed (EBADF) immediately before ioctl
     */
    if (errno != EACCES && errno != EPERM && errno != ENOSYS)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
    if ((st.st_mode & S_IFMT) != 0 || !flags_ok)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
    if (dmabuf_fd > 0 || freshly_opened_fd0) {
        if (st.st_size < (off_t)aligned)
            return freshly_opened_fd0
                ? VDSP_DMABUF_FD_REJECT_CLOSE
                : VDSP_DMABUF_FD_REJECT_NO_CLOSE;
        return VDSP_DMABUF_FD_VALID;
    }
    return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
#else
    (void)aligned;
    if ((st.st_mode & S_IFMT) != 0 || !flags_ok)
        return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
    if (dmabuf_fd > 0 || freshly_opened_fd0)
        return VDSP_DMABUF_FD_VALID;
    return VDSP_DMABUF_FD_REJECT_NO_CLOSE;
#endif
}

XRING_VDSP_API int xring_vdsp_dmabuf_aligned_size(
    size_t req_bytes,
    size_t page_size,
    uint32_t *out_aligned_size)
{
    size_t ps;
    size_t guarded;
    size_t aligned;

    if (!out_aligned_size)
        return -EINVAL;
    *out_aligned_size = 0u;
    if (req_bytes == 0u)
        return -EINVAL;

    if (page_size == 0u) {
        ps = dev_page_size();
    } else {
        if (page_size < 4096u || page_size > (size_t)XRING_VDSP_HARD_POOL_MAX ||
            (page_size & (page_size - 1u)) != 0u)
            return -EINVAL;
        ps = page_size;
    }

    /*
     * Overflow-safe 256B VDSP prefetch tail guard alignment:
     *   alloc_size = align_up(req_bytes + XRING_VDSP_PREFETCH_GUARD_BYTES, page_size)
     */
    if (req_bytes > SIZE_MAX - (size_t)XRING_VDSP_PREFETCH_GUARD_BYTES)
        return -EOVERFLOW;
    guarded = req_bytes + (size_t)XRING_VDSP_PREFETCH_GUARD_BYTES;
    if (guarded > SIZE_MAX - (ps - 1u))
        return -EOVERFLOW;
    aligned = (guarded + (ps - 1u)) & ~(ps - 1u);

    if (req_bytes > (size_t)XRING_VDSP_HARD_POOL_MAX ||
        aligned == 0u ||
        aligned > (size_t)XRING_VDSP_HARD_POOL_MAX ||
        aligned > (size_t)INT32_MAX)
        return -ERANGE;

    *out_aligned_size = (uint32_t)aligned;
    return 0;
}

XRING_VDSP_API int xring_vdsp_parse_kernel_args(
    const char *arg_str,
    uint32_t out_args[XRING_VDSP_PIL_KERNEL_ARGS_COUNT])
{
    uint32_t vals[XRING_VDSP_PIL_KERNEL_ARGS_COUNT];
    const char *p;
    uint32_t idx;

    if (!arg_str || !out_args)
        return -EINVAL;

    p = arg_str;
    for (idx = 0u; idx < XRING_VDSP_PIL_KERNEL_ARGS_COUNT; ++idx) {
        const char *comma = strchr(p, ',');
        char tok[32];
        size_t tlen;
        int rc;

        if (idx + 1u < XRING_VDSP_PIL_KERNEL_ARGS_COUNT) {
            if (!comma)
                return -EINVAL;
            tlen = (size_t)(comma - p);
        } else {
            if (comma)
                return -EINVAL;
            tlen = strlen(p);
        }
        if (tlen == 0u || tlen >= sizeof(tok))
            return -EINVAL;
        memcpy(tok, p, tlen);
        tok[tlen] = '\0';

        rc = xring_vdsp_parse_u32_strict(tok, 0u, UINT32_MAX, true, &vals[idx]);
        if (rc != 0)
            return rc;

        if (idx + 1u < XRING_VDSP_PIL_KERNEL_ARGS_COUNT)
            p = comma + 1;
    }

    memcpy(out_args, vals, sizeof(vals));
    return 0;
}

static int dmabuf_alloc_internal(
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    int *out_dmabuf_fd,
    uint32_t *out_aligned_size,
    uint32_t *opt_eintr_retries,
    xring_vdsp_dmabuf_alloc_diag_t *opt_diag,
    size_t *opt_custom_reserved_budget)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    const char *hpath = (heap_path && heap_path[0] != '\0')
        ? heap_path
        : XRING_VDSP_DMA_HEAP_SYSTEM_PATH;
    uint32_t aligned_u32 = 0u;
    size_t aligned;
    struct xring_vdsp_dma_heap_alloc_data ad;
    struct stat st0_before;
    bool is_posix;
    bool uses_posix_close = false;
    bool fd0_open_before = false;
    bool has_db_id = false;
    uint64_t db_dev = 0u;
    uint64_t db_ino = 0u;
    int heap_fd;
    int dmabuf_fd;
    int rc;
    int close_rc;
    xring_vdsp_dmabuf_alloc_diag_t diag;

    memset(&diag, 0, sizeof(diag));
    diag.unclosed_dmabuf_fd = -1;
    if (opt_diag)
        *opt_diag = diag;

    if (!out_dmabuf_fd || !out_aligned_size)
        return -EINVAL;
    *out_dmabuf_fd = -1;
    *out_aligned_size = 0u;

    rc = xring_vdsp_dmabuf_aligned_size(req_bytes, 0u, &aligned_u32);
    if (rc != 0)
        return rc;
    aligned = (size_t)aligned_u32;

    if (ops) {
        if (!ops->open_chr_fn || !ops->close_fn || !ops->ioctl_fn)
            return -EINVAL;
        use_ops = ops;
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
    }
    is_posix = (use_ops->open_chr_fn == posix_open_chardev &&
                use_ops->ioctl_fn == posix_ioctl_fd &&
                use_ops->close_fn == posix_close_fd);
    uses_posix_close = ops_uses_posix_close(use_ops);

    /*
     * Open DMA-Heap read-only (O_RDONLY | O_CLOEXEC | O_NONBLOCK): on OS4.0.5.0
     * ueventd.rc /dev/dma_heap/system is 0444 (system:system), and Linux
     * DMA_HEAP_IOCTL_ALLOC passes O_RDWR|O_CLOEXEC via ad.fd_flags instead.
     */
    heap_fd = call_open_retry_ex(use_ops, hpath, O_RDONLY | O_CLOEXEC | O_NONBLOCK,
                                 NULL, opt_eintr_retries);
    if (heap_fd < 0)
        return heap_fd;

    if (is_posix) {
        memset(&st0_before, 0, sizeof(st0_before));
        errno = 0;
        fd0_open_before = (fstat(0, &st0_before) == 0);
    }

    /*
     * Linux drivers/dma-buf/dma-heap.c dma_heap_ioctl_allocate() strictly checks:
     *   if (heap_allocation->fd) return -EINVAL;
     *   if (heap_allocation->heap_flags & ~DMA_HEAP_VALID_HEAP_FLAGS) return -EINVAL;
     * Strictly zero-initialize the UAPI struct so ad.fd == 0 and ad.heap_flags == 0.
     */
    memset(&ad, 0, sizeof(ad));
    ad.len = (uint64_t)aligned;
    ad.fd = 0u;
    ad.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
    ad.heap_flags = 0u;

    rc = call_ioctl_retry(use_ops, heap_fd, XRING_VDSP_DMA_HEAP_IOC_ALLOC, &ad,
                          opt_eintr_retries);
    if (rc != 0) {
        (void)use_ops->close_fn(use_ops->user_ctx, heap_fd);
        return (rc < 0) ? rc : -EPROTO;
    }
    if (ad.fd > (uint32_t)INT32_MAX) {
        (void)use_ops->close_fn(use_ops->user_ctx, heap_fd);
        return -EPROTO;
    }
    dmabuf_fd = (int)(int32_t)ad.fd;
    if (dmabuf_fd < 0 || dmabuf_fd == heap_fd) {
        (void)use_ops->close_fn(use_ops->user_ctx, heap_fd);
        return -EPROTO;
    }
    if (is_posix) {
        vdsp_dmabuf_fd_check_t vrc =
            validate_posix_dmabuf_fd(dmabuf_fd, aligned, fd0_open_before, &st0_before);
        if (vrc != VDSP_DMABUF_FD_VALID) {
            if (vrc == VDSP_DMABUF_FD_REJECT_CLOSE)
                (void)use_ops->close_fn(use_ops->user_ctx, dmabuf_fd);
            (void)use_ops->close_fn(use_ops->user_ctx, heap_fd);
            return -EPROTO;
        }
    } else if (dmabuf_fd == 0) {
        /* Non-POSIX/mock ioctl returned 0 without populating ad.fd. */
        (void)use_ops->close_fn(use_ops->user_ctx, heap_fd);
        return -EPROTO;
    }

    if (uses_posix_close)
        capture_posix_dmabuf_id(dmabuf_fd, &has_db_id, &db_dev, &db_ino);

    close_rc = use_ops->close_fn(use_ops->user_ctx, heap_fd);
    if (close_rc != 0) {
        int heap_err = (close_rc < 0) ? close_rc : -EPROTO;
        diag.heap_close_error = heap_err;

        /*
         * B3: Even when close(heap_fd) fails, still close dmabuf_fd and record
         * its close result so dual-close failures are never silently dropped.
         */
        if (uses_posix_close) {
            int tmp_fd = dmabuf_fd;
            bool owns_tmp = true;
            bool att_tmp = false;
            int db_err = 0;
            (void)posix_close_dmabuf_once(&tmp_fd, &owns_tmp, &att_tmp,
                                          has_db_id, db_dev, db_ino, &db_err);
            if (db_err != 0)
                diag.dmabuf_close_error = db_err;
        } else {
            int dcrc = use_ops->close_fn(use_ops->user_ctx, dmabuf_fd);
            if (dcrc != 0) {
                int db_err = (dcrc < 0) ? dcrc : -EPROTO;
                xring_vdsp_dmabuf_map_t tmp_map;
                int src = 0;
                bool stashed = false;

                diag.dmabuf_close_error = db_err;
                diag.unclosed_dmabuf_fd = dmabuf_fd;
                memset(&tmp_map, 0, sizeof(tmp_map));
                tmp_map.dmabuf_fd = dmabuf_fd;
                tmp_map.owns_dmabuf_fd = true;
                tmp_map.size = (uint32_t)aligned;
                tmp_map.last_cleanup_error = db_err;
                tmp_map.dmabuf_close_error = db_err;
                if (ops_is_direct_mock(use_ops)) {
                    src = mock_stash_deferred_slot(
                        (xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx,
                        &tmp_map, true, false, 0u, &stashed);
                } else {
                    src = custom_cleanup_stash_map(
                        use_ops, &tmp_map, -1, false, 0u, opt_custom_reserved_budget);
                    stashed = (src == 0);
                }
                if (src != 0)
                    diag.dmabuf_stash_error = src;
                diag.dmabuf_stashed_for_retry = stashed;
            }
        }
        if (opt_diag)
            *opt_diag = diag;
        return heap_err;
    }

    *out_dmabuf_fd = dmabuf_fd;
    *out_aligned_size = (uint32_t)aligned;
    return 0;
}

XRING_VDSP_API int xring_vdsp_dmabuf_alloc_ex(
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    int *out_dmabuf_fd,
    uint32_t *out_aligned_size,
    uint32_t *opt_eintr_retries,
    xring_vdsp_dmabuf_alloc_diag_t *opt_diag)
{
    return dmabuf_alloc_internal(heap_path, req_bytes, ops,
                                 out_dmabuf_fd, out_aligned_size,
                                 opt_eintr_retries, opt_diag, NULL);
}

XRING_VDSP_API int xring_vdsp_dmabuf_alloc(
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    int *out_dmabuf_fd,
    uint32_t *out_aligned_size,
    uint32_t *opt_eintr_retries)
{
    return dmabuf_alloc_internal(heap_path, req_bytes, ops,
                                 out_dmabuf_fd, out_aligned_size,
                                 opt_eintr_retries, NULL, NULL);
}

static int map_dmabuf_internal(
    int xvp_fd,
    int dmabuf_fd,
    size_t size,
    int32_t mem_type,
    const xring_vdsp_dev_ops_t *ops,
    xring_vdsp_dmabuf_map_t *out_map,
    uint32_t *opt_eintr_retries)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    struct xring_vdsp_xvp_memmap_info info;
    size_t ps = dev_page_size();
    bool pre_has_id = false;
    uint64_t pre_dev = 0u;
    uint64_t pre_ino = 0u;
    int rc;

    if (xvp_fd < 0 || dmabuf_fd < 0 || !out_map)
        return -EINVAL;
    memset(out_map, 0, sizeof(*out_map));
    out_map->dmabuf_fd = -1;

    if (size == 0u)
        return -EINVAL;
    if (size > (size_t)XRING_VDSP_HARD_POOL_MAX || size > (size_t)INT32_MAX)
        return -ERANGE;
    if ((size % ps) != 0u)
        return -EINVAL;

    /*
     * Protect kernel xrp_task_dev->vdsp_sysram_mem_buf (type 0) and
     * vdsp_sysrom_mem_buf (type 1): xvp_dma_buf_map_helper() overwrites those
     * firmware buffer pointers whenever type == 0 or 1.
     */
    if (mem_type == XRING_VDSP_MEM_TYPE_SYSRAM ||
        mem_type == XRING_VDSP_MEM_TYPE_SYSROM)
        return -EPERM;
    if (mem_type != XRING_VDSP_MEM_TYPE_GENERIC)
        return -EINVAL;

    if (ops) {
        if (!ops->ioctl_fn)
            return -EINVAL;
        use_ops = ops;
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
    }

    if (ops_uses_posix_close(use_ops))
        capture_posix_dmabuf_id(dmabuf_fd, &pre_has_id, &pre_dev, &pre_ino);

    memset(&info, 0, sizeof(info));
    info.fd = (int32_t)dmabuf_fd;
    info.size = (int32_t)size;
    info.type = mem_type;
    info.flag = 0u;
    info.prot = 0;
    info.da = 0u;

    rc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_MAP, &info, opt_eintr_retries);
    if (rc != 0)
        return (rc < 0) ? rc : -EPROTO;

    /* Validate returned 32-bit VDSP SMMU IOVA (page-aligned + non-reserved); roll back if invalid. */
    if (info.da == 0u ||
        (info.da & (uint32_t)(ps - 1u)) != 0u ||
        xring_vdsp_check_iova_range((uint64_t)info.da, (uint64_t)size) != 0) {
        struct xring_vdsp_xvp_memmap_info um;
        int urc;
        memset(&um, 0, sizeof(um));
        um.fd = (int32_t)dmabuf_fd;
        um.size = (int32_t)size;
        um.type = mem_type;
        urc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_UNMAP, &um, opt_eintr_retries);
        if (urc != 0) {
            /*
             * P1-05: Rollback UNMAP failed, so the kernel SMMU mapping is still live!
             * Retain full mapping record and preserve rollback error separately from primary -EACCES.
             */
            out_map->dmabuf_fd = dmabuf_fd;
            out_map->owns_dmabuf_fd = false;
            out_map->size = (uint32_t)size;
            out_map->mem_type = mem_type;
            out_map->iova = info.da;
            out_map->cpu_addr = NULL;
            out_map->vdsp_mapped = true;
            out_map->cpu_mapped = false;
            out_map->has_owner = true;
            out_map->owner_thread = pthread_self();
            out_map->last_cleanup_error = (urc < 0) ? urc : -EPROTO;
            out_map->has_dmabuf_id = pre_has_id;
            out_map->dmabuf_dev = pre_dev;
            out_map->dmabuf_ino = pre_ino;
        }
        return -EACCES;
    }

    out_map->dmabuf_fd = dmabuf_fd;
    out_map->owns_dmabuf_fd = false;
    out_map->size = (uint32_t)size;
    out_map->mem_type = mem_type;
    out_map->iova = info.da;
    out_map->cpu_addr = NULL;
    out_map->vdsp_mapped = true;
    out_map->cpu_mapped = false;
    out_map->has_owner = true;
    out_map->owner_thread = pthread_self();
    out_map->last_cleanup_error = 0;
    out_map->has_dmabuf_id = pre_has_id;
    out_map->dmabuf_dev = pre_dev;
    out_map->dmabuf_ino = pre_ino;
    return 0;
}

XRING_VDSP_API int xring_vdsp_map_dmabuf(
    int xvp_fd,
    int dmabuf_fd,
    size_t size,
    int32_t mem_type,
    const xring_vdsp_dev_ops_t *ops,
    xring_vdsp_dmabuf_map_t *out_map)
{
    return map_dmabuf_internal(xvp_fd, dmabuf_fd, size, mem_type, ops, out_map, NULL);
}

static int sync_dmabuf_internal(
    const xring_vdsp_dmabuf_map_t *map,
    uint64_t sync_flags,
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *opt_eintr_retries)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    struct xring_vdsp_dma_buf_sync sy;
    int rc;

    if (!map)
        return -EINVAL;
    /* Hard ordering guard: never call DMA_BUF_IOCTL_SYNC before VDSP_IOCTL_MAP! */
    if (!map->vdsp_mapped || map->dmabuf_fd < 0)
        return -EPERM;
    if ((sync_flags & ~XRING_VDSP_DMA_BUF_SYNC_VALID_MASK) != 0u ||
        (sync_flags & XRING_VDSP_DMA_BUF_SYNC_RW) == 0u)
        return -EINVAL;

    if (ops) {
        if (!ops->ioctl_fn)
            return -EINVAL;
        use_ops = ops;
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
    }

    memset(&sy, 0, sizeof(sy));
    sy.flags = sync_flags;
    rc = call_ioctl_retry(use_ops, map->dmabuf_fd, XRING_VDSP_DMA_BUF_IOC_SYNC, &sy,
                          opt_eintr_retries);
    if (rc != 0)
        return (rc < 0) ? rc : -EPROTO;
    return 0;
}

XRING_VDSP_API int xring_vdsp_sync_dmabuf(
    const xring_vdsp_dmabuf_map_t *map,
    uint64_t sync_flags,
    const xring_vdsp_dev_ops_t *ops)
{
    return sync_dmabuf_internal(map, sync_flags, ops, NULL);
}

static int unmap_dmabuf_internal(
    int xvp_fd,
    xring_vdsp_dmabuf_map_t *map,
    const xring_vdsp_dev_ops_t *ops,
    uint32_t *opt_eintr_retries,
    bool *opt_unmapped)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    int first_err = 0;

    if (opt_unmapped)
        *opt_unmapped = false;
    if (!map)
        return -EINVAL;

    if (ops) {
        if (map->vdsp_mapped && !ops->ioctl_fn)
            return -EINVAL;
        if (map->cpu_mapped && !ops->munmap_fn)
            return -EINVAL;
        if (map->owns_dmabuf_fd && map->dmabuf_fd >= 0 && !ops->close_fn)
            return -EINVAL;
        use_ops = ops;
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
    }

    /*
     * Enforce kernel xvp_dma_buf_unmap() mem_pid == current->pid constraint:
     * unmapping from another thread would silently skip the kernel mapping.
     */
    if (map->vdsp_mapped && map->has_owner &&
        !pthread_equal(pthread_self(), map->owner_thread))
        return -EPERM;

    if (map->vdsp_mapped && xvp_fd < 0)
        return -EBADF;

    /* 1. Release CPU mapping first; retain record if munmap fails (P1-05). */
    if (map->cpu_mapped) {
        int mrc = use_ops->munmap_fn(use_ops->user_ctx, map->cpu_addr, (size_t)map->size);
        if (mrc == 0) {
            map->cpu_mapped = false;
            map->cpu_addr = NULL;
        } else {
            int err = (mrc < 0) ? mrc : -EPROTO;
            if (first_err == 0)
                first_err = err;
            if (map->last_cleanup_error == 0)
                map->last_cleanup_error = err;
        }
    }

    /* 2. Symmetrically unmap from VDSP SMMU while dmabuf_fd is still open; retain record on error (P1-05). */
    if (map->vdsp_mapped) {
        struct xring_vdsp_xvp_memmap_info um;
        int urc;
        memset(&um, 0, sizeof(um));
        um.fd = (int32_t)map->dmabuf_fd;
        um.size = (int32_t)map->size;
        um.type = map->mem_type;
        urc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_UNMAP, &um,
                               opt_eintr_retries);
        if (urc == 0) {
            map->vdsp_mapped = false;
            map->iova = 0u;
            map->has_owner = false;
            if (opt_unmapped)
                *opt_unmapped = true;
        } else {
            int err = (urc < 0) ? urc : -EPROTO;
            if (first_err == 0)
                first_err = err;
            if (map->last_cleanup_error == 0)
                map->last_cleanup_error = err;
        }
    }

    /*
     * 3. Close owned DMA-BUF fd ONLY after both CPU and VDSP mappings are confirmed released.
     * On Linux POSIX, enforce single close() + identity check so failed close() never retries
     * on a reused fd; on mock/custom ops, retain fd for explicit retry recovery.
     */
    if (map->owns_dmabuf_fd && map->dmabuf_fd >= 0 &&
        !map->vdsp_mapped && !map->cpu_mapped) {
        if (ops_uses_posix_close(use_ops)) {
            int cerr = 0;
            int crc = posix_close_dmabuf_once(
                &map->dmabuf_fd, &map->owns_dmabuf_fd, &map->dmabuf_close_attempted,
                map->has_dmabuf_id, map->dmabuf_dev, map->dmabuf_ino, &cerr);
            if (crc != 0) {
                map->dmabuf_close_error = cerr;
                if (first_err == 0)
                    first_err = cerr;
                if (map->last_cleanup_error == 0)
                    map->last_cleanup_error = cerr;
            }
        } else {
            int crc = use_ops->close_fn(use_ops->user_ctx, map->dmabuf_fd);
            if (crc == 0) {
                map->dmabuf_fd = -1;
                map->owns_dmabuf_fd = false;
            } else {
                int err = (crc < 0) ? crc : -EPROTO;
                map->dmabuf_close_error = err;
                if (first_err == 0)
                    first_err = err;
                if (map->last_cleanup_error == 0)
                    map->last_cleanup_error = err;
            }
        }
    }

    if (first_err == 0)
        map->last_cleanup_error = 0;
    return first_err;
}

XRING_VDSP_API int xring_vdsp_unmap_dmabuf(
    int xvp_fd,
    xring_vdsp_dmabuf_map_t *map,
    const xring_vdsp_dev_ops_t *ops)
{
    return unmap_dmabuf_internal(xvp_fd, map, ops, NULL, NULL);
}

static void record_cleanup_error(int *cleanup_err, char cleanup_stage[32],
                                 int err, const char *stage)
{
    int norm = (err < 0) ? err : -EPROTO;

    if (err == 0 || !cleanup_err)
        return;
    if (*cleanup_err == 0) {
        *cleanup_err = norm;
        if (cleanup_stage && stage)
            set_stage(cleanup_stage, stage);
    }
}

static int alloc_map_mmap_buf(
    int xvp_fd,
    const char *heap_path,
    size_t req_bytes,
    const xring_vdsp_dev_ops_t *ops,
    xring_vdsp_dmabuf_map_t *out_map,
    uint32_t *eintr_retries,
    uint32_t *map_count,
    uint32_t *unmap_count,
    char stage_out[32],
    int *cleanup_err_out,
    char cleanup_stage_out[32],
    bool *opt_deferred_pending,
    size_t *opt_custom_reserved_budget,
    const char *stage_alloc,
    const char *stage_map,
    const char *stage_mmap)
{
    int dmabuf_fd = -1;
    uint32_t aligned = 0u;
    void *cpu_ptr = NULL;
    bool has_db_id = false;
    uint64_t db_dev = 0u;
    uint64_t db_ino = 0u;
    xring_vdsp_dmabuf_alloc_diag_t alloc_diag;
    int rc;

    memset(out_map, 0, sizeof(*out_map));
    out_map->dmabuf_fd = -1;

    /* Step A: DMA_HEAP_IOCTL_ALLOC */
    rc = dmabuf_alloc_internal(heap_path, req_bytes, ops, &dmabuf_fd, &aligned,
                               eintr_retries, &alloc_diag, opt_custom_reserved_budget);
    if (rc != 0) {
        if (alloc_diag.dmabuf_close_error != 0) {
            record_cleanup_error(cleanup_err_out, cleanup_stage_out,
                                 alloc_diag.dmabuf_close_error, "alloc_close_dmabuf");
        }
        if (alloc_diag.dmabuf_stash_error != 0) {
            record_cleanup_error(cleanup_err_out, cleanup_stage_out,
                                 alloc_diag.dmabuf_stash_error, "alloc_defer_dmabuf");
        }
        if (alloc_diag.dmabuf_stashed_for_retry && opt_deferred_pending)
            *opt_deferred_pending = true;
        set_stage(stage_out, stage_alloc);
        return rc;
    }
    if (ops_uses_posix_close(ops))
        capture_posix_dmabuf_id(dmabuf_fd, &has_db_id, &db_dev, &db_ino);

    /* Step B: VDSP_IOCTL_MAP (MUST precede DMA_BUF_IOCTL_SYNC!) */
    rc = map_dmabuf_internal(xvp_fd, dmabuf_fd, (size_t)aligned,
                             XRING_VDSP_MEM_TYPE_GENERIC, ops, out_map, eintr_retries);
    if (rc != 0) {
        if (out_map->vdsp_mapped) {
            /*
             * P1-05: Bad-IOVA rollback UNMAP failed; keep live VDSP mapping & owned fd
             * intact so caller teardown coordinates deferred release without closing while mapped.
             */
            out_map->owns_dmabuf_fd = true;
            out_map->has_dmabuf_id = has_db_id;
            out_map->dmabuf_dev = db_dev;
            out_map->dmabuf_ino = db_ino;
            if (map_count)
                (*map_count)++;
            record_cleanup_error(cleanup_err_out, cleanup_stage_out,
                                 out_map->last_cleanup_error ? out_map->last_cleanup_error : -EIO,
                                 "map_rollback");
        } else if (ops_uses_posix_close(ops)) {
            int tmp_fd = dmabuf_fd;
            bool owns_tmp = true;
            bool att_tmp = false;
            int cerr = 0;
            int crc = posix_close_dmabuf_once(&tmp_fd, &owns_tmp, &att_tmp,
                                              has_db_id, db_dev, db_ino, &cerr);
            if (crc != 0) {
                out_map->dmabuf_close_attempted = true;
                out_map->dmabuf_close_error = cerr;
                out_map->last_cleanup_error = cerr;
                record_cleanup_error(cleanup_err_out, cleanup_stage_out, cerr, "map_close");
            }
        } else {
            int crc = ops->close_fn(ops->user_ctx, dmabuf_fd);
            if (crc != 0) {
                int cerr = (crc < 0) ? crc : -EPROTO;
                out_map->dmabuf_fd = dmabuf_fd;
                out_map->owns_dmabuf_fd = true;
                out_map->size = aligned;
                out_map->dmabuf_close_error = cerr;
                out_map->last_cleanup_error = cerr;
                record_cleanup_error(cleanup_err_out, cleanup_stage_out, cerr, "map_close");
            }
        }
        set_stage(stage_out, stage_map);
        return rc;
    }
    out_map->owns_dmabuf_fd = true;
    if (ops_uses_posix_close(ops)) {
        out_map->has_dmabuf_id = has_db_id;
        out_map->dmabuf_dev = db_dev;
        out_map->dmabuf_ino = db_ino;
    }
    if (map_count)
        (*map_count)++;

    /* Step C: CPU mmap */
    rc = ops->mmap_fn(ops->user_ctx, dmabuf_fd, (size_t)aligned, &cpu_ptr);
    if (rc != 0 || !cpu_ptr) {
        int err = (rc < 0) ? rc : ((rc > 0) ? -EPROTO : -ENOMEM);
        bool unmapped = false;
        int trc = unmap_dmabuf_internal(xvp_fd, out_map, ops, eintr_retries, &unmapped);
        if (unmapped && unmap_count)
            (*unmap_count)++;
        if (trc != 0)
            record_cleanup_error(cleanup_err_out, cleanup_stage_out, trc, "mmap_rollback");
        set_stage(stage_out, stage_mmap);
        return err;
    }
    out_map->cpu_addr = cpu_ptr;
    out_map->cpu_mapped = true;
    return 0;
}

static bool mock_dmabuf_is_vdsp_mapped_locked(const xring_vdsp_mock_xvp_dev_t *m,
                                              const mock_runtime_state_t *rt,
                                              int dmabuf_fd)
{
    uint32_t idx;

    if (!m || !rt || !mock_has_slot(m->dmabuf_fd_mask, dmabuf_fd, MOCK_FD_DMABUF_BASE))
        return false;
    idx = (uint32_t)(dmabuf_fd - MOCK_FD_DMABUF_BASE);
    return rt->dmabufs[idx].vdsp_mapped;
}

static int mock_mark_queue_close_pending(xring_vdsp_mock_xvp_dev_t *m, int qfd)
{
    mock_runtime_state_t *rt;
    int rc = -EBADF;

    if (!m || !m->initialized || !m->runtime_state)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;
    pthread_mutex_lock(&m->lock);
    if (mock_has_slot(m->queue_fd_mask, qfd, MOCK_FD_QUEUE_BASE)) {
        rt->pending_close_queue_fd_mask |= (UINT64_C(1) << (uint32_t)(qfd - MOCK_FD_QUEUE_BASE));
        rc = 0;
    }
    pthread_mutex_unlock(&m->lock);
    return rc;
}

static int mock_stash_deferred_slot(
    xring_vdsp_mock_xvp_dev_t *m,
    const xring_vdsp_dmabuf_map_t *map,
    bool force_stash,
    bool pil_bound,
    uint32_t pil_func_id,
    bool *out_stashed)
{
    mock_runtime_state_t *rt;
    uint32_t idx;

    if (out_stashed)
        *out_stashed = false;
    if (!m || !m->initialized || !m->runtime_state || !map)
        return -EINVAL;
    rt = (mock_runtime_state_t *)m->runtime_state;

    pthread_mutex_lock(&m->lock);
    if (!force_stash &&
        (m->open_queue_fds == 0 || !mock_dmabuf_is_vdsp_mapped_locked(m, rt, map->dmabuf_fd))) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    /*
     * B2: Bind every mock DMA-BUF 1-to-1 to its own deferred reclamation slot
     * (idx = dmabuf_fd - MOCK_FD_DMABUF_BASE) so an active mapping can NEVER hit -ENOSPC.
     */
    if (map->dmabuf_fd < MOCK_FD_DMABUF_BASE ||
        map->dmabuf_fd >= MOCK_FD_DMABUF_BASE + (int)MOCK_FD_SLOTS) {
        pthread_mutex_unlock(&m->lock);
        return -EBADF;
    }
    idx = (uint32_t)(map->dmabuf_fd - MOCK_FD_DMABUF_BASE);
    if (!rt->deferred[idx].in_use)
        m->deferred_reclaim_pending++;
    rt->deferred[idx].in_use = true;
    rt->deferred[idx].dmabuf_fd = map->dmabuf_fd;
    rt->deferred[idx].owns_dmabuf_fd = map->owns_dmabuf_fd;
    rt->deferred[idx].size = map->size;
    rt->deferred[idx].iova = map->iova;
    rt->deferred[idx].vdsp_mapped = map->vdsp_mapped;
    rt->deferred[idx].cpu_mapped = map->cpu_mapped;
    rt->deferred[idx].cpu_addr = map->cpu_addr;
    rt->deferred[idx].pil_bound = pil_bound;
    rt->deferred[idx].pil_func_id = pil_func_id;
    if (out_stashed)
        *out_stashed = true;
    pthread_mutex_unlock(&m->lock);
    return 0;
}

static int record_failed_queue_close_for_retry(
    const xring_vdsp_dev_ops_t *use_ops,
    int xvp_fd,
    bool has_posix_dev,
    dev_t p_dev,
    dev_t p_rdev,
    size_t *opt_custom_reserved_budget)
{
    if (!use_ops || xvp_fd < 0)
        return -EINVAL;
    if (ops_is_direct_mock(use_ops)) {
        return mock_mark_queue_close_pending(
            (xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx, xvp_fd);
    }
    if (ops_is_posix_coord(use_ops)) {
        return posix_qcoord_mark_close_pending(xvp_fd, has_posix_dev, p_dev, p_rdev);
    }
    return custom_cleanup_stash_queue_fd(use_ops, xvp_fd, opt_custom_reserved_budget);
}

static void teardown_vdsp_maps_and_queue(
    int *xvp_fd_ptr,
    const xring_vdsp_dev_ops_t *use_ops,
    xring_vdsp_dmabuf_map_t **maps,
    const char *const *mstages,
    const bool *map_defer_flags,
    const bool *map_pil_flags,
    size_t map_count,
    uint32_t pil_func_id,
    size_t *posix_reserved_budget,
    size_t *custom_reserved_budget,
    uint32_t *eintr_retries,
    uint32_t *unmap_count,
    bool *exception_active,
    bool *unmap_deferred_to_release,
    bool *deferred_release_pending,
    uint32_t *deferred_pending_count,
    int *primary_rc,
    char primary_stage[32],
    int *cleanup_err,
    char cleanup_stage[32])
{
    size_t mi;
    bool is_direct_mock = ops_is_direct_mock(use_ops);
    bool is_posix = ops_is_posix_coord(use_ops);
    bool has_posix_dev = false;
    dev_t p_dev = 0, p_rdev = 0;
    bool any_vdsp_deferred = false;
    bool xvp_closed_ok = (*xvp_fd_ptr < 0);

    if (is_posix && *xvp_fd_ptr >= 0)
        has_posix_dev = posix_qcoord_lookup_fd(*xvp_fd_ptr, &p_dev, &p_rdev);

    /* Phase 1: Explicitly unmap non-deferred maps while xvp_fd is open. */
    for (mi = 0u; mi < map_count; ++mi) {
        if (map_defer_flags[mi])
            continue;
        if (maps[mi]->cpu_mapped || maps[mi]->vdsp_mapped ||
            (maps[mi]->owns_dmabuf_fd && maps[mi]->dmabuf_fd >= 0)) {
            bool unmapped = false;
            int trc = unmap_dmabuf_internal(*xvp_fd_ptr, maps[mi], use_ops,
                                            eintr_retries, &unmapped);
            if (unmapped && unmap_count)
                (*unmap_count)++;
            if (trc == -EIO && exception_active)
                *exception_active = true;
            if (trc != 0) {
                int err = (trc < 0) ? trc : -EPROTO;
                record_cleanup_error(cleanup_err, cleanup_stage, err, mstages[mi]);
                if (*primary_rc == 0) {
                    *primary_rc = err;
                    set_stage(primary_stage, mstages[mi]);
                }
            }
        }
    }

    /*
     * Phase 2: Release CPU mappings on deferred maps BEFORE closing xvp_fd.
     * Non-deferred maps already attempted munmap in Phase 1; do not double-munmap.
     * Only clear cpu_mapped if munmap_fn succeeds (P1-05).
     */
    for (mi = 0u; mi < map_count; ++mi) {
        if (map_defer_flags[mi] && maps[mi]->cpu_mapped) {
            int mrc = use_ops->munmap_fn(use_ops->user_ctx, maps[mi]->cpu_addr,
                                         (size_t)maps[mi]->size);
            if (mrc == 0) {
                maps[mi]->cpu_mapped = false;
                maps[mi]->cpu_addr = NULL;
            } else {
                int err = (mrc < 0) ? mrc : -EPROTO;
                maps[mi]->last_cleanup_error = err;
                record_cleanup_error(cleanup_err, cleanup_stage, err, "munmap");
                if (*primary_rc == 0) {
                    *primary_rc = err;
                    set_stage(primary_stage, "munmap");
                }
            }
        }
        if (maps[mi]->vdsp_mapped)
            any_vdsp_deferred = true;
    }

    /*
     * Phase 3: Close xvp_fd BEFORE closing deferred DMA-BUF fds so kernel queue_release()
     * can reset VDSP and run xvp_dma_buf_unmap_all() when this is the last open queue fd.
     * If close(xvp_fd) fails, persist xvp_fd in the backend retry table (B3).
     */
    if (*xvp_fd_ptr >= 0) {
        int crc = use_ops->close_fn(use_ops->user_ctx, *xvp_fd_ptr);
        if (crc == 0) {
            *xvp_fd_ptr = -1;
            xvp_closed_ok = true;
        } else {
            int err = (crc < 0) ? crc : -EPROTO;
            int rrc;
            record_cleanup_error(cleanup_err, cleanup_stage, err, "close");
            if (*primary_rc == 0) {
                *primary_rc = err;
                set_stage(primary_stage, "close");
            }
            xvp_closed_ok = false;
            rrc = record_failed_queue_close_for_retry(
                use_ops, *xvp_fd_ptr, has_posix_dev, p_dev, p_rdev,
                custom_reserved_budget);
            if (rrc != 0) {
                record_cleanup_error(cleanup_err, cleanup_stage, rrc, "defer_queue_close");
                if (cleanup_stage && strcmp(cleanup_stage, "close") == 0)
                    set_stage(cleanup_stage, "close_defer_err");
                if (*primary_rc == 0) {
                    *primary_rc = rrc;
                    set_stage(primary_stage, "defer_queue_close");
                }
            }
            if (deferred_release_pending)
                *deferred_release_pending = true;
        }
    }

    if (any_vdsp_deferred && unmap_deferred_to_release)
        *unmap_deferred_to_release = true;

    /*
     * Phase 4 (P1-04 + P1-05 + B2 + B3):
     *   1. Only clear vdsp_mapped/iova/has_owner after underlying queue_release takeover is
     *      CONFIRMED (last queue fd closed). While another queue fd holds the device open or
     *      close(xvp_fd) failed, stash into the persistent retryable cleanup table.
     *   2. For newly release-reclaimed or deferred maps with !vdsp_mapped && !cpu_mapped,
     *      attempt close(dmabuf_fd).
     *   3. Final residual sweep: if ANY unreleased state remains (surviving cpu_mapped after
     *      munmap failure, unclosed dmabuf_fd after close failure, or unconfirmed vdsp_mapped),
     *      ALWAYS persist the record into the retryable cleanup table so stack return NEVER
     *      drops CPU mapping or DMA-BUF ownership records.
     */
    for (mi = 0u; mi < map_count; ++mi) {
        bool was_vdsp_mapped = maps[mi]->vdsp_mapped;
        bool pil_bound = map_pil_flags ? map_pil_flags[mi] : false;

        if (was_vdsp_mapped) {
            bool stashed = false;
            if (is_direct_mock) {
                xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx;
                int src = mock_stash_deferred_slot(
                    m, maps[mi], !xvp_closed_ok, pil_bound, pil_func_id, &stashed);
                if (src != 0) {
                    record_cleanup_error(cleanup_err, cleanup_stage, src, "defer_reclaim");
                    if (*primary_rc == 0) {
                        *primary_rc = src;
                        set_stage(primary_stage, "defer_reclaim");
                    }
                    if (deferred_release_pending)
                        *deferred_release_pending = true;
                    continue;
                }
                if (stashed) {
                    if (deferred_release_pending)
                        *deferred_release_pending = true;
                    if (deferred_pending_count)
                        (*deferred_pending_count)++;
                    continue;
                }
            } else if (is_posix) {
                bool must_stash = (!xvp_closed_ok || !has_posix_dev);
                int src = posix_qcoord_stash_record(
                    has_posix_dev, p_dev, p_rdev, !must_stash,
                    maps[mi], pil_bound, pil_func_id,
                    posix_reserved_budget, &stashed);
                if (src != 0) {
                    record_cleanup_error(cleanup_err, cleanup_stage, src, "defer_reclaim");
                    if (*primary_rc == 0) {
                        *primary_rc = src;
                        set_stage(primary_stage, "defer_reclaim");
                    }
                    if (deferred_release_pending)
                        *deferred_release_pending = true;
                    continue;
                }
                if (stashed) {
                    if (deferred_release_pending)
                        *deferred_release_pending = true;
                    if (deferred_pending_count)
                        (*deferred_pending_count)++;
                    continue;
                }
            } else if (!xvp_closed_ok) {
                int src = custom_cleanup_stash_map(
                    use_ops, maps[mi], *xvp_fd_ptr, pil_bound, pil_func_id,
                    custom_reserved_budget);
                if (src != 0) {
                    record_cleanup_error(cleanup_err, cleanup_stage, src, "defer_reclaim");
                    if (*primary_rc == 0) {
                        *primary_rc = src;
                        set_stage(primary_stage, "defer_reclaim");
                    }
                } else if (deferred_pending_count) {
                    (*deferred_pending_count)++;
                }
                if (deferred_release_pending)
                    *deferred_release_pending = true;
                continue;
            }

            /* Underlying queue_release() takeover is confirmed. */
            maps[mi]->vdsp_mapped = false;
            maps[mi]->iova = 0u;
            maps[mi]->has_owner = false;
        }

        /* Only close owned dmabuf_fd here for deferred or newly release-reclaimed maps (avoid double close). */
        if ((map_defer_flags[mi] || was_vdsp_mapped) &&
            maps[mi]->owns_dmabuf_fd && maps[mi]->dmabuf_fd >= 0 &&
            !maps[mi]->vdsp_mapped && !maps[mi]->cpu_mapped) {
            if (ops_uses_posix_close(use_ops)) {
                int cerr = 0;
                int dcrc = posix_close_dmabuf_once(
                    &maps[mi]->dmabuf_fd, &maps[mi]->owns_dmabuf_fd,
                    &maps[mi]->dmabuf_close_attempted,
                    maps[mi]->has_dmabuf_id, maps[mi]->dmabuf_dev, maps[mi]->dmabuf_ino,
                    &cerr);
                if (dcrc != 0) {
                    maps[mi]->dmabuf_close_error = cerr;
                    maps[mi]->last_cleanup_error = cerr;
                    record_cleanup_error(cleanup_err, cleanup_stage, cerr, "close_dmabuf");
                    if (*primary_rc == 0) {
                        *primary_rc = cerr;
                        set_stage(primary_stage, "close_dmabuf");
                    }
                }
            } else {
                int dcrc = use_ops->close_fn(use_ops->user_ctx, maps[mi]->dmabuf_fd);
                if (dcrc == 0) {
                    maps[mi]->dmabuf_fd = -1;
                    maps[mi]->owns_dmabuf_fd = false;
                } else {
                    int err = (dcrc < 0) ? dcrc : -EPROTO;
                    maps[mi]->dmabuf_close_error = err;
                    maps[mi]->last_cleanup_error = err;
                    record_cleanup_error(cleanup_err, cleanup_stage, err, "close_dmabuf");
                    if (*primary_rc == 0) {
                        *primary_rc = err;
                        set_stage(primary_stage, "close_dmabuf");
                    }
                }
            }
        }

        /* B3: Persist ANY remaining unreleased CPU mapping or DMA-BUF fd into retryable cleanup table. */
        if (maps[mi]->vdsp_mapped || maps[mi]->cpu_mapped ||
            (maps[mi]->owns_dmabuf_fd && maps[mi]->dmabuf_fd >= 0)) {
            bool stashed = false;
            int src = 0;
            if (is_direct_mock) {
                xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx;
                src = mock_stash_deferred_slot(
                    m, maps[mi], true, pil_bound, pil_func_id, &stashed);
            } else if (is_posix) {
                src = posix_qcoord_stash_record(
                    has_posix_dev, p_dev, p_rdev, false,
                    maps[mi], pil_bound, pil_func_id,
                    posix_reserved_budget, &stashed);
            } else {
                src = custom_cleanup_stash_map(
                    use_ops, maps[mi], *xvp_fd_ptr, pil_bound, pil_func_id,
                    custom_reserved_budget);
                stashed = (src == 0);
            }
            if (src != 0) {
                record_cleanup_error(cleanup_err, cleanup_stage, src, "defer_reclaim");
                if (*primary_rc == 0) {
                    *primary_rc = src;
                    set_stage(primary_stage, "defer_reclaim");
                }
            }
            if (deferred_release_pending)
                *deferred_release_pending = true;
            if (stashed && deferred_pending_count)
                (*deferred_pending_count)++;
        }
    }
}

/* ---------------- Shared ENQUEUE / WAIT / CANCEL State Machine ---------------- */

typedef struct {
    uint32_t msg_id;
    bool     enqueued;
    bool     wait_completed;
    bool     timed_out;
    bool     cancel_attempted;
    bool     cancel_confirmed; /* true ONLY if first CANCEL returned 0 with status == 0 (dequeued pre-exec) */
    int      cancel_rc;
    uint32_t cancel_status;
    bool     cancel_busy;
    bool     drain_completed;
    bool     drain_reply_valid; /* true if grace WAIT returned 0 with structurally valid reply matching msg_id */
    bool     defer_unmap;
    bool     exception_active;
    char     stage[32];
} task_ewc_state_t;

static void make_stage_name(char dst[32], const char *prefix, const char *suffix)
{
    int n;

    if (!prefix || prefix[0] == '\0') {
        if (strcmp(suffix, "enqueue") == 0)
            set_stage(dst, "enqueue");
        else if (strcmp(suffix, "timeout") == 0)
            set_stage(dst, "wait_timeout");
        else if (strcmp(suffix, "wait") == 0)
            set_stage(dst, "wait");
        else if (strcmp(suffix, "reply") == 0)
            set_stage(dst, "wait_reply");
        else
            set_stage(dst, suffix ? suffix : "err");
        return;
    }
    n = snprintf(dst, 32u, "%s_%s", prefix, suffix ? suffix : "err");
    if (n < 0)
        dst[0] = '\0';
}

static int enqueue_wait_cancel_task(
    int xvp_fd,
    const xring_vdsp_dev_ops_t *use_ops,
    struct xring_vdsp_xvp_task_info *task,
    uint32_t priority,
    uint32_t timeout_ms,
    uint32_t *eintr_retries,
    const char *stage_prefix,
    task_ewc_state_t *out_st)
{
    uint32_t submitted_msg_id = 0u;
    uint64_t start_ms;
    uint32_t attempt;
    int wait_rc = -EINTR;
    int rc;

    memset(out_st, 0, sizeof(*out_st));

    rc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_ENQUEUE, task, eintr_retries);
    if (rc != 0) {
        if (rc == -EIO)
            out_st->exception_active = true;
        make_stage_name(out_st->stage, stage_prefix, "enqueue");
        return (rc < 0) ? rc : -EPROTO;
    }
    /*
     * B1: ENQUEUE ioctl returned 0, so the kernel may have accepted the task
     * into execution even if the returned msg_id is malformed (0). Mark enqueued
     * and defer_unmap immediately so PIL pil_map and in-flight buffers are
     * conservatively deferred until confirmed release.
     */
    out_st->enqueued = true;
    if (task->msg_id == 0u) {
        out_st->defer_unmap = true;
        make_stage_name(out_st->stage, stage_prefix, "enqueue");
        return -EPROTO;
    }
    submitted_msg_id = task->msg_id;
    out_st->msg_id = submitted_msg_id;

    start_ms = dev_monotonic_ms();
    for (attempt = 0u; attempt <= XRING_VDSP_DEV_MAX_EINTR_RETRIES; ++attempt) {
        uint32_t rem_ms = timeout_ms;
        if (attempt > 0u) {
            uint64_t now_ms = dev_monotonic_ms();
            if (now_ms > start_ms) {
                uint64_t elapsed = now_ms - start_ms;
                if (elapsed >= (uint64_t)timeout_ms) {
                    wait_rc = -ETIMEDOUT;
                    break;
                }
                rem_ms = timeout_ms - (uint32_t)elapsed;
                if (rem_ms == 0u)
                    rem_ms = 1u;
            }
        }
        memset(task, 0, sizeof(*task));
        task->msg_id = submitted_msg_id;
        task->priority = priority;
        task->wait_time_ms = rem_ms;

        wait_rc = use_ops->ioctl_fn(use_ops->user_ctx, xvp_fd, XRING_VDSP_IOC_WAIT, task);
        if (wait_rc != -EINTR)
            break;
        if (eintr_retries && attempt < XRING_VDSP_DEV_MAX_EINTR_RETRIES)
            (*eintr_retries)++;
    }

    if (wait_rc != 0) {
        if (wait_rc == -EIO) {
            /* VDSP exception latched: defer SMMU unmap to close(xvp_fd) -> queue_release(). */
            out_st->exception_active = true;
            out_st->defer_unmap = true;
        }
        if (wait_rc == -ETIMEDOUT)
            out_st->timed_out = true;

        if (wait_rc != -ENOENT && wait_rc != -EIO) {
            struct xring_vdsp_xvp_task_cancel cancel;
            int crc;

            memset(&cancel, 0, sizeof(cancel));
            cancel.msg_id = submitted_msg_id;
            cancel.priority = priority;
            cancel.status = 0u;
            out_st->cancel_attempted = true;
            crc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_CANCEL, &cancel, eintr_retries);
            out_st->cancel_rc = crc;
            out_st->cancel_status = cancel.status;
            if (crc == 0 && cancel.status == 0u) {
                out_st->cancel_confirmed = true;
            } else if (crc == 0 && cancel.status != 0u) {
                /* Driver reported status != 0 despite rc == 0: treat as uncertain / SMMU-safe defer. */
                out_st->defer_unmap = true;
            } else if (crc == -EIO) {
                out_st->exception_active = true;
                out_st->defer_unmap = true;
            } else if (crc == -EBUSY) {
                uint32_t grace_ms = (timeout_ms < 20u) ? timeout_ms : 20u;
                int grc;

                memset(task, 0, sizeof(*task));
                task->msg_id = submitted_msg_id;
                task->priority = priority;
                task->wait_time_ms = grace_ms;
                grc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_WAIT, task, eintr_retries);
                if (grc == 0) {
                    out_st->drain_completed = true;
                    if (task->msg_id == submitted_msg_id &&
                        task->cmds.cmd_num == 1u &&
                        task->cmds.dsp_cmds[0].out_data_size <= XRING_VDSP_XVP_INLINE_OUTDATA_SZ) {
                        out_st->drain_reply_valid = true;
                    }
                } else if (grc == -ENOENT) {
                    out_st->drain_completed = true;
                } else if (grc == -EIO) {
                    out_st->exception_active = true;
                    out_st->defer_unmap = true;
                } else {
                    memset(&cancel, 0, sizeof(cancel));
                    cancel.msg_id = submitted_msg_id;
                    cancel.priority = priority;
                    cancel.status = 0u;
                    crc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_CANCEL, &cancel,
                                           eintr_retries);
                    out_st->cancel_rc = crc;
                    out_st->cancel_status = cancel.status;
                    if (crc == -EIO) {
                        out_st->exception_active = true;
                        out_st->defer_unmap = true;
                    } else if (crc == 0 && cancel.status != 0u) {
                        out_st->defer_unmap = true;
                    } else if (crc != 0 && crc != -ENOENT) {
                        if (crc == -EBUSY)
                            out_st->cancel_busy = true;
                        out_st->defer_unmap = true;
                    }
                }
            } else if (crc != -ENOENT) {
                /*
                 * First CANCEL returned an unexpected error (e.g., exhausted -EINTR):
                 * task execution state is unknown, so fail SMMU-safe by deferring unmap
                 * to close(xvp_fd) -> queue_release() instead of pulling SMMU PTEs early.
                 */
                out_st->defer_unmap = true;
            }
        }
        make_stage_name(out_st->stage, stage_prefix,
                        out_st->timed_out ? "timeout" : "wait");
        return (wait_rc < 0) ? wait_rc : -EPROTO;
    }

    if (task->msg_id != submitted_msg_id ||
        task->cmds.cmd_num != 1u ||
        task->cmds.dsp_cmds[0].out_data_size > XRING_VDSP_XVP_INLINE_OUTDATA_SZ) {
        make_stage_name(out_st->stage, stage_prefix, "reply");
        return -EPROTO;
    }

    out_st->wait_completed = true;
    return 0;
}

static int validate_open_diag_task_contract(const struct xring_vdsp_xvp_task_info *task)
{
    const struct xring_vdsp_xvp_cmd *cmd;
    uint32_t expected_bufs = 0u;
    uint32_t idx = 0u;

    if (!task)
        return -EINVAL;
    if (task->cmds.cmd_type != XRING_VDSP_CMD_TYPE_OPEN_DIAG || task->cmds.cmd_num != 1u)
        return -EPROTO;
    cmd = &task->cmds.dsp_cmds[0];
    if (cmd->in_data_size != XRING_VDSP_XRP_INLINE_HDR_SIZE ||
        cmd->out_data_size != XRING_VDSP_XVP_INLINE_OUTDATA_SZ)
        return -EPROTO;
    if (cmd->com_param.input_num > 1u || cmd->com_param.output_num > 1u)
        return -EINVAL;
    expected_bufs = cmd->com_param.input_num + cmd->com_param.output_num;
    if (cmd->buffer_num != expected_bufs || cmd->buffer_num > XRING_VDSP_XVP_INLINE_BUF_MAX)
        return -EINVAL;
    if (cmd->com_param.input_num == 1u) {
        if (cmd->buffer[idx].flag != XRING_VDSP_XVP_FLAG_READ || cmd->buffer[idx].size == 0u)
            return -EINVAL;
        idx++;
    }
    if (cmd->com_param.output_num == 1u) {
        if (cmd->buffer[idx].flag != XRING_VDSP_XVP_FLAG_WRITE || cmd->buffer[idx].size == 0u)
            return -EINVAL;
        idx++;
    }
    return (idx == cmd->buffer_num) ? 0 : -EINVAL;
}

static int validate_sram_pil_cmd_contract(const struct xring_vdsp_xvp_task_info *task)
{
    const struct xring_vdsp_xvp_cmd *cmd;
    uint32_t i;

    if (!task || task->cmds.cmd_num != 1u)
        return -EPROTO;
    cmd = &task->cmds.dsp_cmds[0];
    if (cmd->buffer_num > XRING_VDSP_XVP_INLINE_BUF_MAX)
        return -EINVAL;

    switch (task->cmds.cmd_type) {
    case XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ:
    case XRING_VDSP_CMD_TYPE_PIL_UNLOAD:
        return (cmd->buffer_num == 0u) ? 0 : -EINVAL;
    case XRING_VDSP_CMD_TYPE_PIL_REGISTER:
        if (cmd->buffer_num != 1u ||
            cmd->buffer[0].flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT ||
            cmd->buffer[0].size == 0u)
            return -EINVAL;
        return 0;
    case XRING_VDSP_CMD_TYPE_RUN_OPS:
        for (i = 0u; i < cmd->buffer_num; ++i) {
            if (!XRING_VDSP_SRAM_BUF_FLAG_IS_VALID(cmd->buffer[i].flag) ||
                cmd->buffer[i].size == 0u)
                return -EINVAL;
        }
        if (cmd->buffer_num >= 1u && cmd->buffer[0].flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
            cmd->buffer[0].flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT)
            return -EINVAL;
        if (cmd->buffer_num >= 2u && cmd->buffer[1].flag != XRING_VDSP_SRAM_BUF_FLAG_OUTPUT &&
            cmd->buffer[1].flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT)
            return -EINVAL;
        if (cmd->buffer_num >= 3u && cmd->buffer[2].flag != XRING_VDSP_SRAM_BUF_FLAG_INPUT &&
            cmd->buffer[2].flag != XRING_VDSP_SRAM_BUF_FLAG_INOUT)
            return -EINVAL;
        return 0;
    default:
        return -EPROTO;
    }
}

XRING_VDSP_API int xring_vdsp_submit_and_wait(
    const xring_vdsp_submit_req_t *req,
    xring_vdsp_submit_report_t *out_report)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    const char *dev_path;
    const char *heap_path;
    uint32_t eff_op_id;
    uint32_t eff_timeout_ms;
    int xvp_fd = -1;
    xring_vdsp_dmabuf_map_t in_map;
    xring_vdsp_dmabuf_map_t out_map;
    struct xring_vdsp_xvp_task_info *task = NULL;
    xring_vdsp_task_desc_t tdesc;
    task_ewc_state_t ewc;
    bool in_flight_defer_unmap = false;
    size_t posix_reserved_budget = 0u;
    size_t custom_reserved_budget = 0u;
    int rc = 0;

    if (!req || !out_report)
        return -EINVAL;

    memset(&in_map, 0, sizeof(in_map));
    in_map.dmabuf_fd = -1;
    memset(&out_map, 0, sizeof(out_map));
    out_map.dmabuf_fd = -1;

    memset(out_report, 0, sizeof(*out_report));
    set_stage(out_report->stage, "validate");

    dev_path = (req->dev_path && req->dev_path[0] != '\0')
        ? req->dev_path
        : XRING_VDSP_XVP_QUEUE_DEV_PATH;
    heap_path = (req->heap_path && req->heap_path[0] != '\0')
        ? req->heap_path
        : XRING_VDSP_DMA_HEAP_SYSTEM_PATH;
    eff_op_id = (req->op_id != 0u) ? req->op_id : XRING_VDSP_OP_OPEN_DIAG_LOOPBACK;
    eff_timeout_ms = (req->timeout_ms != 0u) ? req->timeout_ms : XRING_VDSP_XRP_DEFAULT_TIMEOUT_MS;

    out_report->priority = req->priority;
    out_report->op_id = eff_op_id;
    out_report->cmd_type = req->cmd_type;
    out_report->timeout_ms = eff_timeout_ms;
    out_report->in_bytes = req->in_len;
    out_report->prefetch_guard_bytes = XRING_VDSP_PREFETCH_GUARD_BYTES;
    out_report->used_mock = (req->ops != NULL && req->ops->open_chr_fn == mock_open_chr);

    /* 1. Strict request parameter validation before touching any device node. */
    if (req->priority > XRING_VDSP_MAX_PRIORITY) {
        out_report->error_code = -ERANGE;
        return -ERANGE;
    }
    if (eff_timeout_ms > XRING_VDSP_XVP_MAX_WAIT_TIME_MS) {
        out_report->error_code = -ERANGE;
        return -ERANGE;
    }
    if (!req->allow_stock_op_id &&
        (eff_op_id < XRING_VDSP_OPEN_OP_ID_MIN || eff_op_id == XRING_VDSP_OPEN_OP_ID_INVALID)) {
        out_report->error_code = -EPERM;
        return -EPERM;
    }
    /* P1-02: Separate independent open-diagnostic XRP from stock sram.bin protocol. */
    if (XRING_VDSP_CMD_TYPE_IS_STOCK_SRAM(req->cmd_type)) {
        out_report->error_code = -EOPNOTSUPP;
        set_stage(out_report->stage, "protocol_contract");
        return -EOPNOTSUPP;
    }
    if (req->cmd_type != XRING_VDSP_CMD_TYPE_OPEN_DIAG) {
        out_report->error_code = -EINVAL;
        set_stage(out_report->stage, "protocol_contract");
        return -EINVAL;
    }
    if (req->in_len > 0u) {
        uint32_t tmp_al = 0u;
        int arc = xring_vdsp_dmabuf_aligned_size(req->in_len, 0u, &tmp_al);
        if (arc != 0) {
            out_report->error_code = arc;
            return arc;
        }
    }
    if (req->out_cap > 0u) {
        uint32_t tmp_al = 0u;
        int arc = xring_vdsp_dmabuf_aligned_size(req->out_cap, 0u, &tmp_al);
        if (arc != 0) {
            out_report->error_code = arc;
            return arc;
        }
    }
    if ((req->in_len > 0u && !req->in_data) || (req->out_cap > 0u && !req->out_data)) {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    }
    if (req->in_len > 0u && req->out_cap > 0u && req->out_cap < req->in_len) {
        out_report->error_code = -ERANGE;
        set_stage(out_report->stage, "validate");
        return -ERANGE;
    }

    if (req->ops) {
        if (!req->ops->open_chr_fn || !req->ops->close_fn || !req->ops->ioctl_fn ||
            !req->ops->mmap_fn || !req->ops->munmap_fn) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        use_ops = req->ops;
        out_report->used_mock = (req->ops->open_chr_fn == mock_open_chr);
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
        out_report->used_mock = false;
    }

    /* Heap-allocate 3576 B UAPI struct to keep stack usage small on musl pthread stacks. */
    task = (struct xring_vdsp_xvp_task_info *)calloc(1u, sizeof(*task));
    if (!task) {
        out_report->error_code = -ENOMEM;
        set_stage(out_report->stage, "alloc_task");
        return -ENOMEM;
    }

    /* B2/B3: Pre-reserve deferred/cleanup slots up front so teardown can NEVER fail with -ENOSPC/-ENOMEM. */
    if (ops_is_posix_coord(use_ops)) {
        rc = posix_qcoord_reserve_deferred(2u);
        if (rc != 0) {
            free(task);
            out_report->error_code = rc;
            set_stage(out_report->stage, "reserve_coord");
            return rc;
        }
        posix_reserved_budget = 2u;
    } else if (!ops_is_direct_mock(use_ops)) {
        rc = custom_cleanup_reserve(3u);
        if (rc != 0) {
            free(task);
            out_report->error_code = rc;
            set_stage(out_report->stage, "reserve_coord");
            return rc;
        }
        custom_reserved_budget = 3u;
    }

    /* 2. Open /dev/xvp_queue with hardened O_PATH + S_ISCHR + pinned reopen. */
    xvp_fd = call_open_retry(use_ops, dev_path, &out_report->node, &out_report->eintr_retries);
    if (xvp_fd < 0) {
        rc = xvp_fd;
        set_stage(out_report->stage,
                  (out_report->node.exists && !out_report->node.is_chr) ? "stat" : "open");
        goto cleanup;
    }

    /* 3. Zero-mutation UNMAP(fd=-1,size=0) ABI & exception check before allocating DMA-BUFs. */
    {
        struct xring_vdsp_xvp_memmap_info um;
        memset(&um, 0, sizeof(um));
        um.fd = -1;
        um.size = 0;
        rc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_UNMAP, &um,
                              &out_report->eintr_retries);
        if (rc != 0) {
            if (rc == -EIO)
                out_report->exception_active = true;
            rc = (rc < 0) ? rc : -EPROTO;
            set_stage(out_report->stage, "abi_check");
            goto cleanup;
        }
    }

    /*
     * P1-02: Refuse silently sending open-diagnostic cmd_type=0 + legacy 1/2
     * buffer direction flags to a strict stock sram.bin backend (or unconfirmed
     * live POSIX /dev/xvp_queue). Direct callers to handshake (0x21) / pil-run (0x31/0x41/0x51).
     */
    if (out_report->used_mock && use_ops->user_ctx) {
        xring_vdsp_mock_xvp_dev_t *m = (xring_vdsp_mock_xvp_dev_t *)use_ops->user_ctx;
        bool is_strict_sram = false;
        pthread_mutex_lock(&m->lock);
        is_strict_sram = m->strict_sram_cmd_dispatch;
        pthread_mutex_unlock(&m->lock);
        if (is_strict_sram) {
            rc = -EOPNOTSUPP;
            set_stage(out_report->stage, "backend_compat");
            goto cleanup;
        }
    } else if ((!req->ops || req->ops->open_chr_fn == posix_open_chardev) &&
               !req->allow_open_diag_on_posix) {
        rc = -EOPNOTSUPP;
        set_stage(out_report->stage, "backend_compat");
        goto cleanup;
    }

    /* 4. Allocate -> VDSP_IOCTL_MAP -> mmap -> SYNC(START|WRITE) -> fill -> SYNC(END|WRITE) for input. */
    if (req->in_len > 0u) {
        uint32_t in_crc = xring_vdsp_crc32(req->in_data, req->in_len);
        out_report->in_crc32 = in_crc;

        rc = alloc_map_mmap_buf(xvp_fd, heap_path, req->in_len, use_ops,
                                &in_map, &out_report->eintr_retries,
                                &out_report->map_count, &out_report->unmap_count,
                                out_report->stage,
                                &out_report->cleanup_error_code, out_report->cleanup_stage,
                                &out_report->deferred_release_pending,
                                &custom_reserved_budget,
                                "alloc_in", "map_in", "mmap_in");
        if (rc != 0) {
            if (rc == -EIO)
                out_report->exception_active = true;
            goto cleanup;
        }
        out_report->in_iova = in_map.iova;
        out_report->in_aligned_size = in_map.size;

        rc = sync_dmabuf_internal(&in_map,
                                  XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                  use_ops, &out_report->eintr_retries);
        if (rc != 0) {
            set_stage(out_report->stage, "sync_in_start");
            goto cleanup;
        }
        out_report->sync_count++;

        memcpy(in_map.cpu_addr, req->in_data, req->in_len);
        if ((size_t)in_map.size > req->in_len)
            memset((uint8_t *)in_map.cpu_addr + req->in_len, 0, (size_t)in_map.size - req->in_len);

        rc = sync_dmabuf_internal(&in_map,
                                  XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                  use_ops, &out_report->eintr_retries);
        if (rc != 0) {
            set_stage(out_report->stage, "sync_in_end");
            goto cleanup;
        }
        out_report->sync_count++;
    }

    /* 5. Allocate -> VDSP_IOCTL_MAP -> mmap -> pre-zero inside WRITE sync for output buffer. */
    if (req->out_cap > 0u) {
        rc = alloc_map_mmap_buf(xvp_fd, heap_path, req->out_cap, use_ops,
                                &out_map, &out_report->eintr_retries,
                                &out_report->map_count, &out_report->unmap_count,
                                out_report->stage,
                                &out_report->cleanup_error_code, out_report->cleanup_stage,
                                &out_report->deferred_release_pending,
                                &custom_reserved_budget,
                                "alloc_out", "map_out", "mmap_out");
        if (rc != 0) {
            if (rc == -EIO)
                out_report->exception_active = true;
            goto cleanup;
        }
        out_report->out_iova = out_map.iova;
        out_report->out_aligned_size = out_map.size;

        rc = sync_dmabuf_internal(&out_map,
                                  XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                  use_ops, &out_report->eintr_retries);
        if (rc != 0) {
            set_stage(out_report->stage, "sync_out_prep_start");
            goto cleanup;
        }
        out_report->sync_count++;

        memset(out_map.cpu_addr, 0, (size_t)out_map.size);

        rc = sync_dmabuf_internal(&out_map,
                                  XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                  use_ops, &out_report->eintr_retries);
        if (rc != 0) {
            set_stage(out_report->stage, "sync_out_prep_end");
            goto cleanup;
        }
        out_report->sync_count++;
    }

    /* 6. Assemble and validate struct xring_vdsp_xvp_task_info (3576 B). */
    {
        struct xring_vdsp_xvp_cmd *cmd = &task->cmds.dsp_cmds[0];
        uint32_t bidx = 0u;

        task->msg_id = 0u;
        task->priority = req->priority;
        task->wait_time_ms = eff_timeout_ms;
        task->total_cycle = 0u;
        task->cmds.cmd_type = req->cmd_type;
        task->cmds.cmd_num = 1u;

        /* Independent 32-byte inline envelope: nsid[16] + magic + version + in_len + in_crc32. */
        memcpy(cmd->in_data, req->nsid, XRING_VDSP_XRP_NSID_SIZE);
        wr_le32_dev(cmd->in_data + 16u, XRING_VDSP_XRP_INLINE_MAGIC);
        wr_le32_dev(cmd->in_data + 20u, XRING_VDSP_XRP_INLINE_VERSION);
        wr_le32_dev(cmd->in_data + 24u, (uint32_t)req->in_len);
        wr_le32_dev(cmd->in_data + 28u, out_report->in_crc32);
        cmd->in_data_size = XRING_VDSP_XRP_INLINE_HDR_SIZE;
        cmd->out_data_size = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;

        cmd->com_param.op_id = eff_op_id;
        if (req->in_len > 0u) {
            cmd->buffer[bidx].flag = XRING_VDSP_XVP_FLAG_READ;
            cmd->buffer[bidx].size = (uint32_t)req->in_len;
            cmd->buffer[bidx].addr = in_map.iova;
            cmd->com_param.io_size[bidx] = (uint32_t)req->in_len;
            cmd->com_param.input_num = 1u;
            bidx++;
        }
        if (req->out_cap > 0u) {
            cmd->buffer[bidx].flag = XRING_VDSP_XVP_FLAG_WRITE;
            cmd->buffer[bidx].size = (uint32_t)req->out_cap;
            cmd->buffer[bidx].addr = out_map.iova;
            cmd->com_param.io_size[bidx] = (uint32_t)req->out_cap;
            cmd->com_param.output_num = 1u;
            bidx++;
        }
        cmd->buffer_num = bidx;

        /* Cross-check full task descriptor against independent validator before ENQUEUE. */
        memset(&tdesc, 0, sizeof(tdesc));
        tdesc.priority = task->priority;
        tdesc.cmd_num = task->cmds.cmd_num;
        tdesc.cmds[0].op_id = cmd->com_param.op_id;
        tdesc.cmds[0].in_data_size = cmd->in_data_size;
        tdesc.cmds[0].out_data_size = cmd->out_data_size;
        tdesc.cmds[0].buffer_num = cmd->buffer_num;
        for (uint32_t bi = 0u; bi < cmd->buffer_num; ++bi) {
            tdesc.cmds[0].buffers[bi].flags = cmd->buffer[bi].flag;
            tdesc.cmds[0].buffers[bi].size = cmd->buffer[bi].size;
            tdesc.cmds[0].buffers[bi].iova = cmd->buffer[bi].addr;
        }
        rc = xring_vdsp_task_validate(&tdesc, !req->allow_stock_op_id);
        if (rc != 0) {
            set_stage(out_report->stage, "task_validate");
            goto cleanup;
        }
        rc = validate_open_diag_task_contract(task);
        if (rc != 0) {
            set_stage(out_report->stage, "protocol_contract");
            goto cleanup;
        }
    }

    /* 7 & 8. Shared ENQUEUE -> WAIT (bounded EINTR + deadline) -> SMMU-safe CANCEL state machine. */
    rc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                  &out_report->eintr_retries, NULL, &ewc);
    out_report->msg_id = ewc.msg_id;
    out_report->enqueued = ewc.enqueued;
    out_report->wait_completed = ewc.wait_completed;
    out_report->timed_out = ewc.timed_out;
    out_report->cancel_attempted = ewc.cancel_attempted;
    out_report->cancel_rc = ewc.cancel_rc;
    out_report->cancel_status = ewc.cancel_status;
    out_report->cancel_busy = ewc.cancel_busy;
    out_report->drain_completed = ewc.drain_completed;
    if (ewc.exception_active)
        out_report->exception_active = true;
    if (ewc.defer_unmap)
        in_flight_defer_unmap = true;
    if (rc != 0) {
        set_stage(out_report->stage, ewc.stage);
        goto cleanup;
    }

    /*
     * OS4 hpc_xrp_task.ko save_task_result() copies only task->cmds (+0x10)
     * from VDSP_COMM, leaving task->total_cycle (+0x0C) == 0 while VDSP
     * firmware populates dsp_cmds[0].profile_info.total_cycle / com_param.cycle.
     *
     * P1-01: Verify protocol cmd_type, cmd_status == 0, open-diagnostic inline
     * envelope (magic, inline status == 0, valid length), and output DMA-BUF CRC-32
     * before publishing any output bytes to the caller.
     */
    out_report->total_cycle = extract_task_cycles_dev(task);
    out_report->cmd_status = task->cmds.dsp_cmds[0].status;
    out_report->inline_out_size = task->cmds.dsp_cmds[0].out_data_size;
    if (out_report->inline_out_size > 0u)
        memcpy(out_report->inline_out, task->cmds.dsp_cmds[0].out_data,
               out_report->inline_out_size);

    if (task->cmds.cmd_type != req->cmd_type) {
        if (req->out_cap > 0u && req->out_data)
            memset(req->out_data, 0, req->out_cap);
        rc = -EPROTO;
        set_stage(out_report->stage, "reply_cmd_type");
        goto cleanup;
    }
    if (out_report->cmd_status != 0u) {
        if (req->out_cap > 0u && req->out_data)
            memset(req->out_data, 0, req->out_cap);
        rc = -EIO;
        set_stage(out_report->stage, "reply_status");
        goto cleanup;
    }
    if (out_report->inline_out_size != XRING_VDSP_XVP_INLINE_OUTDATA_SZ) {
        if (req->out_cap > 0u && req->out_data)
            memset(req->out_data, 0, req->out_cap);
        rc = -EPROTO;
        set_stage(out_report->stage, "reply_envelope");
        goto cleanup;
    }
    {
        uint32_t rep_magic = rd_le32_dev(out_report->inline_out + 0u);
        uint32_t rep_inline_status = rd_le32_dev(out_report->inline_out + 4u);
        uint32_t rep_valid_len = rd_le32_dev(out_report->inline_out + 8u);
        uint32_t rep_crc32 = rd_le32_dev(out_report->inline_out + 12u);

        if (rep_magic != XRING_VDSP_XRP_INLINE_MAGIC) {
            if (req->out_cap > 0u && req->out_data)
                memset(req->out_data, 0, req->out_cap);
            rc = -EPROTO;
            set_stage(out_report->stage, "reply_magic");
            goto cleanup;
        }
        if (rep_inline_status != 0u) {
            if (req->out_cap > 0u && req->out_data)
                memset(req->out_data, 0, req->out_cap);
            rc = -EIO;
            set_stage(out_report->stage, "reply_inline_status");
            goto cleanup;
        }
        if ((size_t)rep_valid_len > req->out_cap ||
            (req->out_cap == 0u && (rep_valid_len != 0u || rep_crc32 != 0u)) ||
            (req->in_len > 0u && req->out_cap > 0u && (size_t)rep_valid_len != req->in_len) ||
            (req->in_len == 0u && rep_valid_len != 0u)) {
            if (req->out_cap > 0u && req->out_data)
                memset(req->out_data, 0, req->out_cap);
            rc = -EPROTO;
            set_stage(out_report->stage, "reply_len");
            goto cleanup;
        }

        /* 9. SYNC(START|READ) -> CPU readback -> SYNC(END|READ) -> CRC-32 verification. */
        if (req->out_cap > 0u) {
            uint32_t calc_crc = 0u;
            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_READ,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                memset(req->out_data, 0, req->out_cap);
                set_stage(out_report->stage, "sync_out_start");
                goto cleanup;
            }
            out_report->sync_count++;

            if (rep_valid_len > 0u)
                memcpy(req->out_data, out_map.cpu_addr, (size_t)rep_valid_len);
            if (req->out_cap > (size_t)rep_valid_len)
                memset(req->out_data + (size_t)rep_valid_len, 0,
                       req->out_cap - (size_t)rep_valid_len);

            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_READ,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                memset(req->out_data, 0, req->out_cap);
                set_stage(out_report->stage, "sync_out_end");
                goto cleanup;
            }
            out_report->sync_count++;

            calc_crc = (rep_valid_len > 0u)
                ? xring_vdsp_crc32(req->out_data, (size_t)rep_valid_len)
                : 0u;
            if (calc_crc != rep_crc32) {
                memset(req->out_data, 0, req->out_cap);
                rc = -EBADMSG;
                set_stage(out_report->stage, "reply_crc");
                goto cleanup;
            }
            out_report->out_bytes = (size_t)rep_valid_len;
            out_report->out_crc32 = calc_crc;
        }
    }

cleanup:
    /*
     * 10. Strict reverse-order teardown with multi-queue deferred reclamation coordination
     * and separate primary/cleanup error preservation (P1-04 + P1-05).
     */
    {
        xring_vdsp_dmabuf_map_t *maps[2];
        const char *mstages[2] = {"unmap_out", "unmap_in"};
        bool defer_flags[2];

        maps[0] = &out_map;
        maps[1] = &in_map;
        defer_flags[0] = in_flight_defer_unmap;
        defer_flags[1] = in_flight_defer_unmap;

        teardown_vdsp_maps_and_queue(
            &xvp_fd, use_ops, maps, mstages, defer_flags, NULL, 2u, 0u,
            &posix_reserved_budget,
            &custom_reserved_budget,
            &out_report->eintr_retries, &out_report->unmap_count,
            &out_report->exception_active,
            &out_report->unmap_deferred_to_release,
            &out_report->deferred_release_pending,
            &out_report->deferred_pending_count,
            &rc, out_report->stage,
            &out_report->cleanup_error_code, out_report->cleanup_stage);
    }

    posix_qcoord_unreserve_deferred(posix_reserved_budget);
    custom_cleanup_unreserve(custom_reserved_budget);
    free(task);
    out_report->error_code = rc;
    if (rc == 0) {
        out_report->submitted_ok = true;
        set_stage(out_report->stage, "ok");
    }
    return rc;
}

static bool is_valid_pil_entry_name(const char *s, size_t *out_len)
{
    size_t i, n;

    if (!s || s[0] == '\0')
        return false;
    n = strlen(s);
    if (n == 0u || n >= 64u)
        return false;
    for (i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21u || c > 0x7Eu)
            return false;
    }
    if (out_len)
        *out_len = n;
    return true;
}

XRING_VDSP_API int xring_vdsp_handshake(
    const xring_vdsp_handshake_req_t *req,
    xring_vdsp_handshake_report_t *out_report)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    const char *dev_path;
    uint32_t eff_timeout_ms;
    int xvp_fd = -1;
    struct xring_vdsp_xvp_task_info *task = NULL;
    task_ewc_state_t ewc;
    size_t custom_reserved_budget = 0u;
    int rc = 0;

    if (!req || !out_report)
        return -EINVAL;

    memset(out_report, 0, sizeof(*out_report));
    set_stage(out_report->stage, "validate");

    dev_path = (req->dev_path && req->dev_path[0] != '\0')
        ? req->dev_path
        : XRING_VDSP_XVP_QUEUE_DEV_PATH;
    eff_timeout_ms = (req->timeout_ms != 0u)
        ? req->timeout_ms
        : XRING_VDSP_PIL_DEFAULT_TIMEOUT_MS;

    out_report->priority = req->priority;
    out_report->timeout_ms = eff_timeout_ms;
    out_report->req_cmd_type = XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ;

    if (req->priority > XRING_VDSP_MAX_PRIORITY ||
        eff_timeout_ms > XRING_VDSP_XVP_MAX_WAIT_TIME_MS) {
        out_report->error_code = -ERANGE;
        return -ERANGE;
    }

    if (req->ops) {
        if (!req->ops->open_chr_fn || !req->ops->close_fn || !req->ops->ioctl_fn) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        use_ops = req->ops;
        out_report->used_mock = (req->ops->open_chr_fn == mock_open_chr);
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
        out_report->used_mock = false;
    }

    task = (struct xring_vdsp_xvp_task_info *)calloc(1u, sizeof(*task));
    if (!task) {
        out_report->error_code = -ENOMEM;
        set_stage(out_report->stage, "alloc_task");
        return -ENOMEM;
    }

    if (!ops_is_direct_mock(use_ops) && !ops_is_posix_coord(use_ops)) {
        rc = custom_cleanup_reserve(1u);
        if (rc != 0) {
            free(task);
            out_report->error_code = rc;
            set_stage(out_report->stage, "reserve_coord");
            return rc;
        }
        custom_reserved_budget = 1u;
    }

    xvp_fd = call_open_retry(use_ops, dev_path, &out_report->node, &out_report->eintr_retries);
    if (xvp_fd < 0) {
        rc = xvp_fd;
        set_stage(out_report->stage,
                  (out_report->node.exists && !out_report->node.is_chr) ? "stat" : "open");
        goto cleanup;
    }

    /* Zero-mutation UNMAP(fd=-1,size=0) ABI & exception check. */
    {
        struct xring_vdsp_xvp_memmap_info um;
        memset(&um, 0, sizeof(um));
        um.fd = -1;
        um.size = 0;
        rc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_UNMAP, &um,
                              &out_report->eintr_retries);
        if (rc != 0) {
            if (rc == -EIO)
                out_report->exception_active = true;
            rc = (rc < 0) ? rc : -EPROTO;
            set_stage(out_report->stage, "abi_check");
            goto cleanup;
        }
    }

    task->msg_id = 0u;
    task->priority = req->priority;
    task->wait_time_ms = eff_timeout_ms;
    task->cmds.cmd_type = XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ;
    task->cmds.cmd_num = 1u;

    rc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                  &out_report->eintr_retries, "handshake", &ewc);
    out_report->msg_id = ewc.msg_id;
    out_report->enqueued = ewc.enqueued;
    out_report->wait_completed = ewc.wait_completed;
    out_report->timed_out = ewc.timed_out;
    out_report->cancel_attempted = ewc.cancel_attempted;
    out_report->cancel_rc = ewc.cancel_rc;
    out_report->cancel_status = ewc.cancel_status;
    out_report->cancel_busy = ewc.cancel_busy;
    out_report->drain_completed = ewc.drain_completed;
    if (ewc.exception_active)
        out_report->exception_active = true;
    if (rc != 0) {
        set_stage(out_report->stage, ewc.stage);
        goto cleanup;
    }

    out_report->resp_cmd_type = task->cmds.cmd_type;
    out_report->total_cycle = extract_task_cycles_dev(task);
    if (task->cmds.cmd_type != XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP) {
        rc = -EPROTO;
        set_stage(out_report->stage, "handshake_reply");
        goto cleanup;
    }

cleanup:
    if (xvp_fd >= 0) {
        bool has_posix_dev = false;
        dev_t p_dev = 0, p_rdev = 0;
        int trc;
        if (ops_is_posix_coord(use_ops))
            has_posix_dev = posix_qcoord_lookup_fd(xvp_fd, &p_dev, &p_rdev);
        trc = use_ops->close_fn(use_ops->user_ctx, xvp_fd);
        if (trc != 0) {
            int err = (trc < 0) ? trc : -EPROTO;
            int rrc;
            record_cleanup_error(&out_report->cleanup_error_code, out_report->cleanup_stage,
                                 err, "close");
            rrc = record_failed_queue_close_for_retry(
                use_ops, xvp_fd, has_posix_dev, p_dev, p_rdev,
                &custom_reserved_budget);
            if (rrc != 0) {
                record_cleanup_error(&out_report->cleanup_error_code, out_report->cleanup_stage,
                                     rrc, "defer_queue_close");
                if (strcmp(out_report->cleanup_stage, "close") == 0)
                    set_stage(out_report->cleanup_stage, "close_defer_err");
            }
            if (rc == 0) {
                rc = err;
                set_stage(out_report->stage, "close");
            }
        }
    }
    custom_cleanup_unreserve(custom_reserved_budget);
    free(task);
    out_report->error_code = rc;
    if (rc == 0) {
        out_report->handshake_ok = true;
        set_stage(out_report->stage, "ok");
    }
    return rc;
}

static void record_ewc_to_pil_report(const task_ewc_state_t *ewc,
                                     xring_vdsp_pil_run_report_t *rep,
                                     bool *in_flight_defer_unmap)
{
    if (ewc->timed_out)
        rep->timed_out = true;
    if (ewc->cancel_attempted) {
        rep->cancel_attempted = true;
        rep->cancel_rc = ewc->cancel_rc;
        rep->cancel_status = ewc->cancel_status;
    }
    if (ewc->cancel_busy)
        rep->cancel_busy = true;
    if (ewc->drain_completed)
        rep->drain_completed = true;
    if (ewc->exception_active)
        rep->exception_active = true;
    if (ewc->defer_unmap && in_flight_defer_unmap)
        *in_flight_defer_unmap = true;
}

XRING_VDSP_API int xring_vdsp_pil_run(
    const xring_vdsp_pil_run_req_t *req,
    xring_vdsp_pil_run_report_t *out_report)
{
    xring_vdsp_dev_ops_t local_ops;
    const xring_vdsp_dev_ops_t *use_ops;
    const char *dev_path;
    const char *heap_path;
    const char *eff_name;
    size_t name_len = 0u;
    uint32_t eff_timeout_ms;
    uint32_t eff_seed;
    uint32_t pil_buf_bytes = 0u;
    int xvp_fd = -1;
    xring_vdsp_dmabuf_map_t pil_map;
    xring_vdsp_dmabuf_map_t in_map;
    xring_vdsp_dmabuf_map_t out_map;
    xring_vdsp_dmabuf_map_t aux_map;
    struct xring_vdsp_xvp_task_info *task = NULL;
    task_ewc_state_t ewc;
    bool in_flight_defer_unmap = false;
    bool pil_may_be_registered = false;
    size_t posix_reserved_budget = 0u;
    size_t custom_reserved_budget = 0u;
    int rc = 0;

    if (!req || !out_report)
        return -EINVAL;

    memset(&pil_map, 0, sizeof(pil_map));
    pil_map.dmabuf_fd = -1;
    memset(&in_map, 0, sizeof(in_map));
    in_map.dmabuf_fd = -1;
    memset(&out_map, 0, sizeof(out_map));
    out_map.dmabuf_fd = -1;
    memset(&aux_map, 0, sizeof(aux_map));
    aux_map.dmabuf_fd = -1;

    memset(out_report, 0, sizeof(*out_report));
    set_stage(out_report->stage, "validate");
    out_report->prefetch_guard_bytes = XRING_VDSP_PREFETCH_GUARD_BYTES;
    out_report->used_mock = (req->ops != NULL && req->ops->open_chr_fn == mock_open_chr);

    dev_path = (req->dev_path && req->dev_path[0] != '\0')
        ? req->dev_path
        : XRING_VDSP_XVP_QUEUE_DEV_PATH;
    heap_path = (req->heap_path && req->heap_path[0] != '\0')
        ? req->heap_path
        : XRING_VDSP_DMA_HEAP_SYSTEM_PATH;
    if (req->entry_name == NULL) {
        eff_name = "open_pil_smoke";
    } else if (req->entry_name[0] == '\0') {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    } else {
        eff_name = req->entry_name;
    }
    eff_timeout_ms = (req->timeout_ms != 0u)
        ? req->timeout_ms
        : XRING_VDSP_PIL_DEFAULT_TIMEOUT_MS;
    eff_seed = req->has_seed
        ? req->seed
        : ((req->seed != 0u) ? req->seed : XRING_VDSP_PIL_SMOKE_DEFAULT_SEED);

    out_report->priority = req->priority;
    out_report->timeout_ms = eff_timeout_ms;

    if (req->priority > XRING_VDSP_MAX_PRIORITY ||
        eff_timeout_ms > XRING_VDSP_XVP_MAX_WAIT_TIME_MS) {
        out_report->error_code = -ERANGE;
        return -ERANGE;
    }
    if (!req->elf_data || req->elf_len < 52u) {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    }
    if (req->elf_len > (size_t)XRING_VDSP_DEFAULT_POOL_MAX) {
        out_report->error_code = -ERANGE;
        return -ERANGE;
    }
    if (!is_valid_pil_entry_name(eff_name, &name_len)) {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    }
    if (req->has_kernel_args && (req->has_seed || req->seed != 0u)) {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    }
    if (req->in_len > 0u) {
        uint32_t tmp_al = 0u;
        int arc = xring_vdsp_dmabuf_aligned_size(req->in_len, 0u, &tmp_al);
        if (arc != 0) {
            out_report->error_code = arc;
            return arc;
        }
    }
    if (req->out_cap > 0u) {
        uint32_t tmp_al = 0u;
        int arc = xring_vdsp_dmabuf_aligned_size(req->out_cap, 0u, &tmp_al);
        if (arc != 0) {
            out_report->error_code = arc;
            return arc;
        }
    }
    if (req->aux_len > 0u) {
        uint32_t tmp_al = 0u;
        int arc = xring_vdsp_dmabuf_aligned_size(req->aux_len, 0u, &tmp_al);
        if (arc != 0) {
            out_report->error_code = arc;
            return arc;
        }
        if (!req->aux_data || req->in_len == 0u || req->out_cap == 0u) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
    }
    if ((req->in_len > 0u && !req->in_data) || (req->out_cap > 0u && !req->out_data)) {
        out_report->error_code = -EINVAL;
        return -EINVAL;
    }
    /*
     * P1-03: Enforce open_pil_smoke buffer contract up front before touching hardware:
     *   - Mode 1 (bufferless probe): in_len == 0 && out_cap == 0 && aux_len == 0
     *   - Mode 2 (dual-buffer data op): in_len == out_cap in [1, 65536], aux_len == 0
     */
    if (!req->skip_exec && strcmp(eff_name, "open_pil_smoke") == 0) {
        if (req->aux_len > 0u) {
            set_detail(out_report->detail,
                       "open_pil_smoke rejects aux buffer (only 0-buffer probe or 2-buffer data op)");
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        if ((req->in_len > 0u) != (req->out_cap > 0u)) {
            set_detail(out_report->detail,
                       "open_pil_smoke requires either 0 buffers (probe) or 2 equal-length buffers");
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        if (req->in_len > 0u) {
            if (req->in_len != req->out_cap) {
                set_detail(out_report->detail,
                           "open_pil_smoke data op requires equal input and output lengths");
                out_report->error_code = -EINVAL;
                return -EINVAL;
            }
            if (req->in_len > XRING_VDSP_PIL_SMOKE_MAX_BYTES) {
                set_detail(out_report->detail,
                           "open_pil_smoke data op exceeds 65536-byte ceiling (no silent truncation)");
                out_report->error_code = -ERANGE;
                return -ERANGE;
            }
        }
    }
    if (req->has_kernel_args) {
        out_report->used_kernel_args = true;
        memcpy(out_report->kernel_args, req->kernel_args, sizeof(out_report->kernel_args));
    }

    if (req->ops) {
        if (!req->ops->open_chr_fn || !req->ops->close_fn || !req->ops->ioctl_fn ||
            !req->ops->mmap_fn || !req->ops->munmap_fn) {
            out_report->error_code = -EINVAL;
            return -EINVAL;
        }
        use_ops = req->ops;
        out_report->used_mock = (req->ops->open_chr_fn == mock_open_chr);
    } else {
        xring_vdsp_posix_dev_ops(&local_ops);
        use_ops = &local_ops;
        out_report->used_mock = false;
    }

    /* 1. Fail-Closed local 4-PHDR sram.bin xtlib compatibility precheck before touching hardware. */
    if (!req->skip_elf_precheck) {
        xring_vdsp_elf_policy_t pol;
        xring_vdsp_elf_report_t erep;

        rc = xring_vdsp_elf_check_sram_xtlib_compat(req->elf_data, req->elf_len,
                                                    &out_report->xtlib_info,
                                                    out_report->detail,
                                                    sizeof(out_report->detail));
        if (rc != 0) {
            out_report->error_code = rc;
            set_stage(out_report->stage, "elf_precheck");
            return rc;
        }
        memset(&pol, 0, sizeof(pol));
        pol.expected_machine = XRING_VDSP_EM_XTENSA;
        pol.max_mem_pool_bytes = XRING_VDSP_DEFAULT_POOL_MAX;
        pol.audit_flags = XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB;
        rc = xring_vdsp_elf_validate(req->elf_data, req->elf_len, &pol, &erep);
        if (rc != 0) {
            set_detail(out_report->detail, erep.error_detail);
            out_report->error_code = rc;
            set_stage(out_report->stage, "elf_precheck");
            return rc;
        }
        out_report->elf_precheck_passed = true;
        pil_buf_bytes = out_report->xtlib_info.min_pil_buf_bytes;
    } else {
        size_t half = (req->elf_len + 127u) & ~((size_t)127u);
        size_t max_half_guarded =
            ((size_t)XRING_VDSP_MAX_GUARDED_BUF_BYTES / 2u) & ~((size_t)127u);
        if (half == 0u || half > max_half_guarded) {
            out_report->error_code = -ERANGE;
            return -ERANGE;
        }
        pil_buf_bytes = (uint32_t)(half * 2u);
    }
    out_report->pil_buf_bytes = pil_buf_bytes;
    {
        uint32_t tmp_pil_al = 0u;
        int parc = xring_vdsp_dmabuf_aligned_size((size_t)pil_buf_bytes, 0u, &tmp_pil_al);
        if (parc != 0) {
            out_report->error_code = parc;
            return parc;
        }
    }

    task = (struct xring_vdsp_xvp_task_info *)calloc(1u, sizeof(*task));
    if (!task) {
        out_report->error_code = -ENOMEM;
        set_stage(out_report->stage, "alloc_task");
        return -ENOMEM;
    }

    /* B2/B3: Pre-reserve deferred/cleanup slots up front so teardown can NEVER fail with -ENOSPC/-ENOMEM. */
    if (ops_is_posix_coord(use_ops)) {
        rc = posix_qcoord_reserve_deferred(4u);
        if (rc != 0) {
            free(task);
            out_report->error_code = rc;
            set_stage(out_report->stage, "reserve_coord");
            return rc;
        }
        posix_reserved_budget = 4u;
    } else if (!ops_is_direct_mock(use_ops)) {
        rc = custom_cleanup_reserve(5u);
        if (rc != 0) {
            free(task);
            out_report->error_code = rc;
            set_stage(out_report->stage, "reserve_coord");
            return rc;
        }
        custom_reserved_budget = 5u;
    }

    /* 2. Open /dev/xvp_queue & zero-mutation UNMAP ABI check. */
    xvp_fd = call_open_retry(use_ops, dev_path, &out_report->node, &out_report->eintr_retries);
    if (xvp_fd < 0) {
        rc = xvp_fd;
        set_stage(out_report->stage,
                  (out_report->node.exists && !out_report->node.is_chr) ? "stat" : "open");
        goto cleanup;
    }
    {
        struct xring_vdsp_xvp_memmap_info um;
        memset(&um, 0, sizeof(um));
        um.fd = -1;
        um.size = 0;
        rc = call_ioctl_retry(use_ops, xvp_fd, XRING_VDSP_IOC_UNMAP, &um,
                              &out_report->eintr_retries);
        if (rc != 0) {
            if (rc == -EIO)
                out_report->exception_active = true;
            rc = (rc < 0) ? rc : -EPROTO;
            set_stage(out_report->stage, "abi_check");
            goto cleanup;
        }
    }

    /* 3. Optional 0x21 -> 0x22 handshake on the same xvp_fd. */
    if (!req->skip_handshake) {
        out_report->handshake_attempted = true;
        memset(task, 0, sizeof(*task));
        task->priority = req->priority;
        task->wait_time_ms = eff_timeout_ms;
        task->cmds.cmd_type = XRING_VDSP_CMD_TYPE_HANDSHAKE_REQ;
        task->cmds.cmd_num = 1u;

        rc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                      &out_report->eintr_retries, "handshake", &ewc);
        out_report->handshake_msg_id = ewc.msg_id;
        record_ewc_to_pil_report(&ewc, out_report, &in_flight_defer_unmap);
        if (rc != 0) {
            set_stage(out_report->stage, ewc.stage);
            goto cleanup;
        }
        out_report->handshake_resp_cmd_type = task->cmds.cmd_type;
        if (task->cmds.cmd_type != XRING_VDSP_CMD_TYPE_HANDSHAKE_RESP) {
            rc = -EPROTO;
            set_stage(out_report->stage, "handshake_reply");
            goto cleanup;
        }
        out_report->handshake_ok = true;
    }

    /* 4. Allocate & populate 128B-aligned 2x PIL DMA-BUF, then register via cmd_type=0x31. */
    rc = alloc_map_mmap_buf(xvp_fd, heap_path, (size_t)pil_buf_bytes, use_ops,
                            &pil_map, &out_report->eintr_retries,
                            &out_report->map_count, &out_report->unmap_count,
                            out_report->stage,
                            &out_report->cleanup_error_code, out_report->cleanup_stage,
                            &out_report->deferred_release_pending,
                            &custom_reserved_budget,
                            "alloc_pil", "map_pil", "mmap_pil");
    if (rc != 0) {
        if (rc == -EIO)
            out_report->exception_active = true;
        goto cleanup;
    }
    out_report->pil_buf_iova = pil_map.iova;
    out_report->pil_buf_aligned_size = pil_map.size;

    rc = sync_dmabuf_internal(&pil_map,
                              XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                              use_ops, &out_report->eintr_retries);
    if (rc != 0) {
        set_stage(out_report->stage, "sync_pil_start");
        goto cleanup;
    }
    out_report->sync_count++;

    memcpy(pil_map.cpu_addr, req->elf_data, req->elf_len);
    if ((size_t)pil_map.size > req->elf_len)
        memset((uint8_t *)pil_map.cpu_addr + req->elf_len, 0,
               (size_t)pil_map.size - req->elf_len);

    rc = sync_dmabuf_internal(&pil_map,
                              XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                              use_ops, &out_report->eintr_retries);
    if (rc != 0) {
        set_stage(out_report->stage, "sync_pil_end");
        goto cleanup;
    }
    out_report->sync_count++;

    {
        struct xring_vdsp_xvp_cmd *cmd;
        uint32_t fid;

        out_report->register_attempted = true;
        memset(task, 0, sizeof(*task));
        task->priority = req->priority;
        task->wait_time_ms = eff_timeout_ms;
        task->cmds.cmd_type = XRING_VDSP_CMD_TYPE_PIL_REGISTER;
        task->cmds.cmd_num = 1u;

        cmd = &task->cmds.dsp_cmds[0];
        /* Match libVDSPRuntime.so VdspContext::init() (0x8c44): length = strlen, buffer zero-terminated. */
        memcpy(cmd->in_data, eff_name, name_len);
        cmd->in_data_size = (uint32_t)name_len;
        cmd->out_data_size = 4u;
        cmd->buffer_num = 1u;
        cmd->buffer[0].flag = XRING_VDSP_SRAM_BUF_FLAG_INOUT;
        cmd->buffer[0].size = pil_buf_bytes;
        cmd->buffer[0].addr = pil_map.iova;

        rc = validate_sram_pil_cmd_contract(task);
        if (rc != 0) {
            set_stage(out_report->stage, "register_contract");
            goto cleanup;
        }

        rc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                      &out_report->eintr_retries, "register", &ewc);
        out_report->register_msg_id = ewc.msg_id;
        record_ewc_to_pil_report(&ewc, out_report, &in_flight_defer_unmap);
        if (rc != 0) {
            set_stage(out_report->stage, ewc.stage);
            /*
             * B1 (P1-04): If 0x31 was enqueued and NOT confirmed cancelled before execution:
             *   - On late grace-WAIT success (drain_completed && drain_reply_valid with valid
             *     cmd_type==0x31, status==0, fid>=1000): the PIL IS live on VDSP; record fid and
             *     attempt confirmed 0x51 unload (or defer pil_map if unload is skipped/fails).
             *   - On uncertain outcome (e.g. -ENOENT, stuck -EBUSY, unexpected cancel/reply):
             *     conservatively assume PIL may still be registered and defer pil_map until
             *     last queue fd close confirms queue_release().
             */
            if (ewc.enqueued && !ewc.cancel_confirmed) {
                if (ewc.drain_completed && ewc.drain_reply_valid) {
                    out_report->register_resp_cmd_type = task->cmds.cmd_type;
                    out_report->register_cmd_status = task->cmds.dsp_cmds[0].status;
                    if (task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER &&
                        task->cmds.dsp_cmds[0].status == 0u &&
                        task->cmds.dsp_cmds[0].out_data_size >= 4u) {
                        uint32_t late_fid = rd_le32_dev(task->cmds.dsp_cmds[0].out_data);
                        if (late_fid >= XRING_VDSP_PIL_CUSTOM_ID_BASE) {
                            out_report->assigned_func_id = late_fid;
                            out_report->register_ok = true;
                            pil_may_be_registered = true;
                            goto unload_and_cleanup;
                        }
                    }
                    if (!(task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER &&
                          task->cmds.dsp_cmds[0].status != 0u)) {
                        pil_may_be_registered = true;
                    }
                } else {
                    pil_may_be_registered = true;
                }
            }
            goto cleanup;
        }

        out_report->register_resp_cmd_type = task->cmds.cmd_type;
        out_report->register_cmd_status = task->cmds.dsp_cmds[0].status;
        if (task->cmds.cmd_type != XRING_VDSP_CMD_TYPE_PIL_REGISTER ||
            task->cmds.dsp_cmds[0].status != 0u ||
            task->cmds.dsp_cmds[0].out_data_size < 4u) {
            if (!(task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_REGISTER &&
                  task->cmds.dsp_cmds[0].status != 0u)) {
                pil_may_be_registered = true;
            }
            rc = (task->cmds.dsp_cmds[0].status != 0u) ? -EIO : -EPROTO;
            set_stage(out_report->stage, "register_reply");
            goto cleanup;
        }
        fid = rd_le32_dev(task->cmds.dsp_cmds[0].out_data);
        if (fid < XRING_VDSP_PIL_CUSTOM_ID_BASE) {
            pil_may_be_registered = true;
            rc = -EPROTO;
            set_stage(out_report->stage, "register_func_id");
            goto cleanup;
        }
        out_report->assigned_func_id = fid;
        out_report->register_ok = true;
        pil_may_be_registered = true;
    }

    /* 5. Optional 0x41 custom PIL op execution (while pil_map stays VDSP-mapped). */
    if (!req->skip_exec) {
        struct xring_vdsp_xvp_cmd *cmd;
        uint32_t bidx = 0u;

        if (req->in_len > 0u) {
            out_report->in_bytes = req->in_len;
            out_report->in_crc32 = xring_vdsp_crc32(req->in_data, req->in_len);
            rc = alloc_map_mmap_buf(xvp_fd, heap_path, req->in_len, use_ops,
                                    &in_map, &out_report->eintr_retries,
                                    &out_report->map_count, &out_report->unmap_count,
                                    out_report->stage,
                                    &out_report->cleanup_error_code, out_report->cleanup_stage,
                                    &out_report->deferred_release_pending,
                                    &custom_reserved_budget,
                                    "alloc_in", "map_in", "mmap_in");
            if (rc != 0) {
                if (rc == -EIO)
                    out_report->exception_active = true;
                goto unload_and_cleanup;
            }
            out_report->in_iova = in_map.iova;
            out_report->in_aligned_size = in_map.size;
            rc = sync_dmabuf_internal(&in_map,
                                      XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_in_start");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
            memcpy(in_map.cpu_addr, req->in_data, req->in_len);
            if ((size_t)in_map.size > req->in_len)
                memset((uint8_t *)in_map.cpu_addr + req->in_len, 0,
                       (size_t)in_map.size - req->in_len);
            rc = sync_dmabuf_internal(&in_map,
                                      XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_in_end");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
        }

        if (req->out_cap > 0u) {
            rc = alloc_map_mmap_buf(xvp_fd, heap_path, req->out_cap, use_ops,
                                    &out_map, &out_report->eintr_retries,
                                    &out_report->map_count, &out_report->unmap_count,
                                    out_report->stage,
                                    &out_report->cleanup_error_code, out_report->cleanup_stage,
                                    &out_report->deferred_release_pending,
                                    &custom_reserved_budget,
                                    "alloc_out", "map_out", "mmap_out");
            if (rc != 0) {
                if (rc == -EIO)
                    out_report->exception_active = true;
                goto unload_and_cleanup;
            }
            out_report->out_iova = out_map.iova;
            out_report->out_aligned_size = out_map.size;
            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_out_prep_start");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
            memset(out_map.cpu_addr, 0, (size_t)out_map.size);
            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_out_prep_end");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
        }

        if (req->aux_len > 0u) {
            out_report->aux_bytes = req->aux_len;
            out_report->aux_crc32 = xring_vdsp_crc32(req->aux_data, req->aux_len);
            rc = alloc_map_mmap_buf(xvp_fd, heap_path, req->aux_len, use_ops,
                                    &aux_map, &out_report->eintr_retries,
                                    &out_report->map_count, &out_report->unmap_count,
                                    out_report->stage,
                                    &out_report->cleanup_error_code, out_report->cleanup_stage,
                                    &out_report->deferred_release_pending,
                                    &custom_reserved_budget,
                                    "alloc_aux", "map_aux", "mmap_aux");
            if (rc != 0) {
                if (rc == -EIO)
                    out_report->exception_active = true;
                goto unload_and_cleanup;
            }
            out_report->aux_iova = aux_map.iova;
            out_report->aux_aligned_size = aux_map.size;
            rc = sync_dmabuf_internal(&aux_map,
                                      XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_aux_start");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
            memcpy(aux_map.cpu_addr, req->aux_data, req->aux_len);
            if ((size_t)aux_map.size > req->aux_len)
                memset((uint8_t *)aux_map.cpu_addr + req->aux_len, 0,
                       (size_t)aux_map.size - req->aux_len);
            rc = sync_dmabuf_internal(&aux_map,
                                      XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_WRITE,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_aux_end");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
        }

        out_report->exec_attempted = true;
        memset(task, 0, sizeof(*task));
        task->priority = req->priority;
        task->wait_time_ms = eff_timeout_ms;
        task->cmds.cmd_type = XRING_VDSP_CMD_TYPE_RUN_OPS;
        task->cmds.cmd_num = 1u;

        cmd = &task->cmds.dsp_cmds[0];
        if (req->has_kernel_args) {
            uint32_t ki;
            for (ki = 0u; ki < XRING_VDSP_PIL_KERNEL_ARGS_COUNT; ++ki)
                wr_le32_dev(cmd->in_data + (size_t)ki * 4u, req->kernel_args[ki]);
            cmd->in_data_size = XRING_VDSP_PIL_KERNEL_ARGS_BYTES;
        } else {
            wr_le32_dev(cmd->in_data, eff_seed);
            cmd->in_data_size = 4u;
        }
        cmd->out_data_size = XRING_VDSP_XVP_INLINE_OUTDATA_SZ;
        cmd->com_param.op_id = out_report->assigned_func_id;
        if (req->in_len > 0u) {
            cmd->buffer[bidx].flag = XRING_VDSP_SRAM_BUF_FLAG_INPUT;
            cmd->buffer[bidx].size = (uint32_t)req->in_len;
            cmd->buffer[bidx].addr = in_map.iova;
            cmd->com_param.io_size[bidx] = (uint32_t)req->in_len;
            cmd->com_param.input_num++;
            bidx++;
        }
        if (req->out_cap > 0u) {
            cmd->buffer[bidx].flag = XRING_VDSP_SRAM_BUF_FLAG_OUTPUT;
            cmd->buffer[bidx].size = (uint32_t)req->out_cap;
            cmd->buffer[bidx].addr = out_map.iova;
            cmd->com_param.io_size[bidx] = (uint32_t)req->out_cap;
            cmd->com_param.output_num++;
            bidx++;
        }
        if (req->aux_len > 0u) {
            cmd->buffer[bidx].flag = XRING_VDSP_SRAM_BUF_FLAG_INPUT;
            cmd->buffer[bidx].size = (uint32_t)req->aux_len;
            cmd->buffer[bidx].addr = aux_map.iova;
            cmd->com_param.io_size[bidx] = (uint32_t)req->aux_len;
            cmd->com_param.input_num++;
            bidx++;
        }
        cmd->buffer_num = bidx;

        rc = validate_sram_pil_cmd_contract(task);
        if (rc != 0) {
            set_stage(out_report->stage, "exec_contract");
            goto unload_and_cleanup;
        }

        rc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                      &out_report->eintr_retries, "exec", &ewc);
        out_report->exec_msg_id = ewc.msg_id;
        record_ewc_to_pil_report(&ewc, out_report, &in_flight_defer_unmap);
        if (rc != 0) {
            set_stage(out_report->stage, ewc.stage);
            goto unload_and_cleanup;
        }

        out_report->exec_resp_cmd_type = task->cmds.cmd_type;
        out_report->exec_cmd_status = task->cmds.dsp_cmds[0].status;
        out_report->exec_total_cycle = extract_task_cycles_dev(task);
        out_report->exec_inline_out_size = task->cmds.dsp_cmds[0].out_data_size;
        if (out_report->exec_inline_out_size > 0u)
            memcpy(out_report->exec_inline_out, task->cmds.dsp_cmds[0].out_data,
                   out_report->exec_inline_out_size);

        if (task->cmds.cmd_type != XRING_VDSP_CMD_TYPE_RUN_OPS) {
            rc = -EPROTO;
            set_stage(out_report->stage, "exec_reply");
            goto unload_and_cleanup;
        }
        if (out_report->exec_cmd_status != 0u) {
            if (req->out_cap > 0u && req->out_data)
                memset(req->out_data, 0, req->out_cap);
            rc = -EIO;
            set_stage(out_report->stage, "exec_status");
            goto unload_and_cleanup;
        }
        if (strcmp(eff_name, "open_pil_smoke") == 0) {
            if (out_report->exec_inline_out_size != XRING_VDSP_XVP_INLINE_OUTDATA_SZ ||
                rd_le32_dev(out_report->exec_inline_out + 0u) != XRING_VDSP_PIL_SMOKE_MAGIC ||
                rd_le32_dev(out_report->exec_inline_out + 4u) != XRING_VDSP_PIL_OP_SMOKE_ID ||
                rd_le32_dev(out_report->exec_inline_out + 12u) != out_report->assigned_func_id) {
                if (req->out_cap > 0u && req->out_data)
                    memset(req->out_data, 0, req->out_cap);
                rc = -EPROTO;
                set_stage(out_report->stage, "exec_reply");
                goto unload_and_cleanup;
            }
        }

        if (req->out_cap > 0u) {
            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_START | XRING_VDSP_DMA_BUF_SYNC_READ,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                set_stage(out_report->stage, "sync_out_start");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
            memcpy(req->out_data, out_map.cpu_addr, req->out_cap);
            rc = sync_dmabuf_internal(&out_map,
                                      XRING_VDSP_DMA_BUF_SYNC_END | XRING_VDSP_DMA_BUF_SYNC_READ,
                                      use_ops, &out_report->eintr_retries);
            if (rc != 0) {
                memset(req->out_data, 0, req->out_cap);
                set_stage(out_report->stage, "sync_out_end");
                goto unload_and_cleanup;
            }
            out_report->sync_count++;
            out_report->out_bytes = req->out_cap;
            out_report->out_crc32 = xring_vdsp_crc32(req->out_data, req->out_cap);
        }
        out_report->exec_ok = true;
    }

unload_and_cleanup:
    /* 6. Best-effort 0x51 PIL unload BEFORE unmapping pil_map (DT_FINI runs in pil_map). */
    if (out_report->register_ok && !req->skip_unload &&
        !in_flight_defer_unmap && !out_report->exception_active && xvp_fd >= 0) {
        int urc;
        task_ewc_state_t uewc;

        out_report->unload_attempted = true;
        memset(task, 0, sizeof(*task));
        task->priority = req->priority;
        task->wait_time_ms = eff_timeout_ms;
        task->cmds.cmd_type = XRING_VDSP_CMD_TYPE_PIL_UNLOAD;
        task->cmds.cmd_num = 1u;
        wr_le32_dev(task->cmds.dsp_cmds[0].in_data, out_report->assigned_func_id);
        task->cmds.dsp_cmds[0].in_data_size = 4u;

        urc = enqueue_wait_cancel_task(xvp_fd, use_ops, task, req->priority, eff_timeout_ms,
                                       &out_report->eintr_retries, "unload", &uewc);
        out_report->unload_msg_id = uewc.msg_id;
        record_ewc_to_pil_report(&uewc, out_report, &in_flight_defer_unmap);
        if (urc == 0) {
            out_report->unload_cmd_status = task->cmds.dsp_cmds[0].status;
            if (task->cmds.cmd_type == XRING_VDSP_CMD_TYPE_PIL_UNLOAD &&
                out_report->unload_cmd_status == 0u) {
                out_report->unload_ok = true;
                out_report->unload_rc = 0;
            } else {
                int uerr = (out_report->unload_cmd_status != 0u) ? -EIO : -EPROTO;
                out_report->unload_rc = uerr;
                if (rc == 0) {
                    rc = uerr;
                    set_stage(out_report->stage,
                              (out_report->unload_cmd_status != 0u) ? "unload_status" : "unload_reply");
                }
            }
        } else {
            out_report->unload_rc = urc;
            if (rc == 0) {
                rc = urc;
                set_stage(out_report->stage, uewc.stage);
            }
        }
    }

cleanup:
    /*
     * 7. Strict reverse-order teardown with multi-queue deferred reclamation coordination
     * and PIL-buffer/registered-PIL lifetime synchronization (P1-04 + P1-05):
     *   - If any task stayed -EBUSY/in-flight, defer ALL mapped buffers to queue_release().
     *   - If PIL remained registered (register_ok && !unload_ok, e.g. skip_unload or 0x51 failure),
     *     defer pil_map to queue_release() so pil_map is NEVER unmapped under a live PIL slot.
     */
    {
        xring_vdsp_dmabuf_map_t *maps[4];
        const char *mstages[4] = {"unmap_aux", "unmap_out", "unmap_in", "unmap_pil"};
        bool defer_flags[4];
        bool pil_flags[4] = {false, false, false, false};
        bool pil_still_registered =
            ((out_report->register_ok || pil_may_be_registered) && !out_report->unload_ok);

        maps[0] = &aux_map;
        maps[1] = &out_map;
        maps[2] = &in_map;
        maps[3] = &pil_map;

        defer_flags[0] = in_flight_defer_unmap;
        defer_flags[1] = in_flight_defer_unmap;
        defer_flags[2] = in_flight_defer_unmap;
        defer_flags[3] = (in_flight_defer_unmap || pil_still_registered);
        pil_flags[3] = pil_still_registered;

        teardown_vdsp_maps_and_queue(
            &xvp_fd, use_ops, maps, mstages, defer_flags, pil_flags, 4u,
            out_report->assigned_func_id,
            &posix_reserved_budget,
            &custom_reserved_budget,
            &out_report->eintr_retries, &out_report->unmap_count,
            &out_report->exception_active,
            &out_report->unmap_deferred_to_release,
            &out_report->deferred_release_pending,
            &out_report->deferred_pending_count,
            &rc, out_report->stage,
            &out_report->cleanup_error_code, out_report->cleanup_stage);
    }

    posix_qcoord_unreserve_deferred(posix_reserved_budget);
    custom_cleanup_unreserve(custom_reserved_budget);
    free(task);
    out_report->error_code = rc;
    if (rc == 0) {
        out_report->run_ok = true;
        set_stage(out_report->stage, "ok");
    }
    return rc;
}
