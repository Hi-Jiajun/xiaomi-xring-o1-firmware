/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_isp_io.c - Hardened file I/O (segmented openat(O_NOFOLLOW), symlink
 * and FIFO rejection, kernfs/sysfs/procfs bounded streaming read, NAME_MAX-
 * safe atomic renameat write, zero chmod/fchmod), IEEE CRC-32, pure-C11
 * zero-table FIPS 180-4 SHA-256, strict ASCII/UTF-8 anti-injection checks,
 * strict numeric parsers, and pure-C11 math primitives.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_isp_ovl.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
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
#endif

#ifdef O_PATH
#define ISP_OPEN_DIR_FLAGS       (O_PATH | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define ISP_OPEN_LEAF_PATH_FLAGS (O_PATH | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#else
#define ISP_OPEN_DIR_FLAGS       (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define ISP_OPEN_LEAF_PATH_FLAGS (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#endif

#define ISP_LOCATE_MAX_FW_BYTES  (96ULL * 1024ULL * 1024ULL)

static _Atomic unsigned g_isp_tmp_seq = 0u;

/* Known Linux virtual/kernfs filesystem magics whose regular files report
 * st_size == 0 or PAGE_SIZE and require bounded streaming reads. */
static bool is_kernfs_magic(unsigned long f_type)
{
    switch (f_type) {
    case 0x00009FA0UL: /* PROC_SUPER_MAGIC */
    case 0x62656572UL: /* SYSFS_MAGIC */
    case 0x64626720UL: /* DEBUGFS_MAGIC */
    case 0x74726163UL: /* TRACEFS_MAGIC */
    case 0x62656570UL: /* CONFIGFS_MAGIC */
    case 0x0027E0EBUL: /* CGROUP_SUPER_MAGIC */
    case 0x63677270UL: /* CGROUP2_SUPER_MAGIC */
    case 0x73636673UL: /* SECURITYFS_MAGIC */
    case 0xCAFE4A11UL: /* BPF_FS_MAGIC */
        return true;
    default:
        return false;
    }
}

XRING_ISP_API const char *xring_isp_version_str(void)
{
    return XRING_ISP_OVL_VERSION_STR;
}

XRING_ISP_API const char *xring_isp_strerror(int neg_errno)
{
    unsigned int code;

    if (neg_errno == 0)
        return "OK";
    code = (neg_errno < 0)
        ? (0u - (unsigned int)neg_errno)
        : (unsigned int)neg_errno;

    switch (code) {
    case EINVAL:       return "EINVAL (invalid argument)";
    case ENOMEM:       return "ENOMEM (out of memory)";
    case ENOENT:       return "ENOENT (no such file or directory)";
    case EBADMSG:      return "EBADMSG (malformed format or integrity mismatch)";
    case ERANGE:       return "ERANGE (value or boundary out of range)";
    case EFBIG:        return "EFBIG (file exceeds maximum allowed size)";
    case ENOSPC:       return "ENOSPC (output buffer too small)";
    case ENOTSUP:      return "ENOTSUP (unsupported format or feature)";
    case ELOOP:        return "ELOOP (symbolic link refused)";
    case EISDIR:       return "EISDIR (directory refused)";
    case ENOTDIR:      return "ENOTDIR (not a directory)";
    case EIO:          return "EIO (I/O or concurrent modification error)";
    case EEXIST:       return "EEXIST (file already exists)";
    case EACCES:       return "EACCES (permission denied)";
    case EPERM:        return "EPERM (operation blocked by security policy)";
    case EBUSY:        return "EBUSY (invalid state transition or resource busy)";
    case ETIMEDOUT:    return "ETIMEDOUT (handshake deadline exceeded)";
    case EPROTO:       return "EPROTO (protocol invariant violation)";
    case EOVERFLOW:    return "EOVERFLOW (integer overflow)";
    case ENAMETOOLONG: return "ENAMETOOLONG (path component exceeds NAME_MAX)";
    case EAGAIN:       return "EAGAIN (non-blocking read would block)";
    default:           return "ERR (unknown error)";
    }
}

static int open_dir_nofollow(const char *dir_path, int *out_fd)
{
    const char *p = dir_path;
    int cur;

    if (!dir_path || dir_path[0] == '\0' || !out_fd)
        return -EINVAL;

    if (*p == '/') {
        cur = open("/", ISP_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", ISP_OPEN_DIR_FLAGS);
    }
    if (cur < 0)
        return -errno;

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
        if (slen > (size_t)NAME_MAX) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';

        next = openat(cur, name, ISP_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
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

static int split_parent_base(const char *path, char *dir_buf, size_t dir_cap,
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
        if (base_len == 0u || base_len >= base_cap || base_len > (size_t)NAME_MAX)
            return -ENAMETOOLONG;
        memcpy(base_buf, path, base_len + 1u);
    } else {
        size_t dlen = (size_t)(slash - path);
        const char *b = slash + 1;
        base_len = strlen(b);
        if (base_len == 0u)
            return -EISDIR;
        if (base_len >= base_cap || base_len > (size_t)NAME_MAX)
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

static int check_not_symlink_or_nonreg(int dirfd, const char *base)
{
    struct stat st;
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode))
            return -ELOOP;
        if (S_ISDIR(st.st_mode))
            return -EISDIR;
        if (!S_ISREG(st.st_mode))
            return -EINVAL;
    } else if (errno != ENOENT) {
        return -errno;
    }
    return 0;
}

static int read_fd_streaming_bounded(int fd, size_t max_bytes,
                                     uint8_t **out_buf, size_t *out_len)
{
    size_t cap = (max_bytes < 4096u) ? max_bytes : 4096u;
    size_t len = 0u;
    uint8_t *buf;
    uint8_t extra = 0u;

    if (cap == 0u)
        return -EINVAL;
    buf = (uint8_t *)malloc(cap);
    if (!buf)
        return -ENOMEM;

    for (;;) {
        ssize_t r;
        if (len == max_bytes) {
            do {
                r = read(fd, &extra, 1u);
            } while (r < 0 && errno == EINTR);
            if (r < 0) {
                int err = errno;
                free(buf);
                return -err;
            }
            if (r > 0) {
                free(buf);
                return -EFBIG;
            }
            break;
        }
        if (len == cap) {
            size_t next_cap = (cap <= max_bytes / 2u) ? (cap * 2u) : max_bytes;
            uint8_t *nb;
            if (next_cap <= cap) {
                free(buf);
                return -EFBIG;
            }
            nb = (uint8_t *)realloc(buf, next_cap);
            if (!nb) {
                free(buf);
                return -ENOMEM;
            }
            buf = nb;
            cap = next_cap;
        }
        r = read(fd, buf + len, cap - len);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int err = errno;
            free(buf);
            return -err;
        }
        if (r == 0)
            break;
        len += (size_t)r;
    }

    if (len == 0u) {
        free(buf);
        return -EBADMSG;
    }
    *out_buf = buf;
    *out_len = len;
    return 0;
}

#ifdef O_PATH
static bool proc_self_fd_is_accessible(void)
{
    int fd = open("/proc/self/fd", ISP_OPEN_DIR_FLAGS | O_NOFOLLOW);
    if (fd < 0)
        return false;
    close(fd);
    return true;
}
#endif

static int open_reg_file_pinned(int dirfd, const char *base_buf,
                                int *out_fd, struct stat *out_st)
{
    struct stat st, st2;
    int fd = -1;

#ifdef O_PATH
    /* On Linux, openat(O_PATH | O_NOFOLLOW) on a leaf symlink succeeds and
     * returns an O_PATH fd referring to the symlink itself, so S_ISLNK() MUST
     * be checked explicitly on fstat(pfd) before touching O_RDONLY. */
    int pfd = openat(dirfd, base_buf, ISP_OPEN_LEAF_PATH_FLAGS);
    if (pfd < 0)
        return -errno;
    if (fstat(pfd, &st) != 0) {
        int err = errno;
        close(pfd);
        return -err;
    }
    if (S_ISLNK(st.st_mode)) {
        close(pfd);
        return -ELOOP;
    }
    if (S_ISDIR(st.st_mode)) {
        close(pfd);
        return -EISDIR;
    }
    if (!S_ISREG(st.st_mode)) {
        close(pfd);
        return -EINVAL;
    }

    /* Reopen the pinned regular-file inode via /proc/self/fd/<pfd> so a
     * concurrent renameat2(RENAME_EXCHANGE) swapping base_buf to a FIFO
     * or device node can never receive an O_RDONLY open() side effect. */
    {
        char proc_path[64];
        int n = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", pfd);
        if (n <= 0 || (size_t)n >= sizeof(proc_path)) {
            close(pfd);
            return -EIO;
        }
        fd = open(proc_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            int err = errno;
            if ((err == ENOENT || err == ENOTDIR || err == EACCES || err == EPERM) &&
                !proc_self_fd_is_accessible()) {
                fd = openat(dirfd, base_buf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                if (fd < 0) {
                    err = errno;
                    close(pfd);
                    return -err;
                }
            } else {
                close(pfd);
                return -err;
            }
        }
    }
    close(pfd);
#else
    if (fstatat(dirfd, base_buf, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return -errno;
    if (S_ISLNK(st.st_mode))
        return -ELOOP;
    if (S_ISDIR(st.st_mode))
        return -EISDIR;
    if (!S_ISREG(st.st_mode))
        return -EINVAL;
    fd = openat(dirfd, base_buf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -errno;
#endif

    if (fstat(fd, &st2) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (S_ISDIR(st2.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISREG(st2.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st2.st_dev != st.st_dev || st2.st_ino != st.st_ino) {
        close(fd);
        return -EIO;
    }
    *out_fd = fd;
    *out_st = st2;
    return 0;
}

static int read_verified_reg_fd_bounded(
    int fd,
    const struct stat *st,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len)
{
    struct statfs sfs;
    bool use_stream = false;
    uint8_t *buf = NULL;
    size_t sz, off = 0u;
    uint8_t extra = 0u;
    ssize_t tail_r;
    int rc;

    if (st->st_size < 0) {
        close(fd);
        return -EBADMSG;
    }

    memset(&sfs, 0, sizeof(sfs));
    if (fstatfs(fd, &sfs) == 0 && is_kernfs_magic((unsigned long)sfs.f_type))
        use_stream = true;
    if (st->st_size == 0)
        use_stream = true;

    if (use_stream) {
        rc = read_fd_streaming_bounded(fd, max_bytes, out_buf, out_len);
        close(fd);
        return rc;
    }

    if ((uint64_t)st->st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EFBIG;
    }

    sz = (size_t)st->st_size;
    buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            free(buf);
            close(fd);
            return rc;
        }
        if (r == 0) {
            free(buf);
            close(fd);
            return -EIO;
        }
        off += (size_t)r;
    }

    do {
        tail_r = read(fd, &extra, 1u);
    } while (tail_r < 0 && errno == EINTR);
    if (tail_r < 0) {
        int err = errno;
        close(fd);
        free(buf);
        return -err;
    }
    close(fd);
    if (tail_r > 0) {
        free(buf);
        return -EIO;
    }

    *out_buf = buf;
    *out_len = sz;
    return 0;
}

XRING_ISP_API int xring_isp_read_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len)
{
    char dir_buf[PATH_MAX];
    char base_buf[NAME_MAX + 1];
    int dirfd = -1;
    int fd = -1;
    struct stat st;
    int rc;

    memset(&st, 0, sizeof(st));
    if (!path || path[0] == '\0' || max_bytes == 0u || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = split_parent_base(path, dir_buf, sizeof(dir_buf), base_buf, sizeof(base_buf));
    if (rc != 0)
        return rc;

    rc = open_dir_nofollow(dir_buf, &dirfd);
    if (rc != 0)
        return rc;

    rc = open_reg_file_pinned(dirfd, base_buf, &fd, &st);
    close(dirfd);
    if (rc != 0)
        return rc;

    return read_verified_reg_fd_bounded(fd, &st, max_bytes, out_buf, out_len);
}

XRING_ISP_API int xring_isp_write_file_atomic(
    const char *path,
    const uint8_t *data,
    size_t len)
{
    char dir_buf[PATH_MAX];
    char base_buf[NAME_MAX + 1];
    char tmp_buf[NAME_MAX + 1];
    int dirfd = -1;
    int tmpfd = -1;
    int rc = 0;
    unsigned attempt;
    size_t off = 0u;

    if (!path || path[0] == '\0' || (!data && len > 0u))
        return -EINVAL;

    rc = split_parent_base(path, dir_buf, sizeof(dir_buf), base_buf, sizeof(base_buf));
    if (rc != 0)
        return rc;

    rc = open_dir_nofollow(dir_buf, &dirfd);
    if (rc != 0)
        return rc;

    rc = check_not_symlink_or_nonreg(dirfd, base_buf);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < 64u; ++attempt) {
        unsigned seq = atomic_fetch_add_explicit(&g_isp_tmp_seq, 1u, memory_order_relaxed);
        /* Short fixed-prefix temporary name guarantees <= 36 bytes even when
         * base_buf is exactly NAME_MAX (255) bytes long. */
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xiso_%ld_%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_buf) || (size_t)n > (size_t)NAME_MAX) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        tmpfd = openat(dirfd, tmp_buf,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                       0644);
        if (tmpfd >= 0)
            break;
        if (errno != EEXIST) {
            rc = -errno;
            close(dirfd);
            return rc;
        }
    }
    if (tmpfd < 0) {
        close(dirfd);
        return -EEXIST;
    }

    while (off < len) {
        ssize_t w = write(tmpfd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            goto fail;
        }
        if (w == 0) {
            rc = -EIO;
            goto fail;
        }
        off += (size_t)w;
    }

    if (close(tmpfd) != 0) {
        tmpfd = -1;
        rc = -errno;
        goto fail;
    }
    tmpfd = -1;

    rc = check_not_symlink_or_nonreg(dirfd, base_buf);
    if (rc != 0)
        goto fail;

    if (renameat(dirfd, tmp_buf, dirfd, base_buf) != 0) {
        rc = -errno;
        goto fail;
    }

    close(dirfd);
    return 0;

fail:
    if (tmpfd >= 0)
        close(tmpfd);
    (void)unlinkat(dirfd, tmp_buf, 0);
    close(dirfd);
    return rc;
}

static unsigned char isp_ascii_tolower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool isp_str_ieq(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (isp_ascii_tolower((unsigned char)*a) != isp_ascii_tolower((unsigned char)*b))
            return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static bool isp_has_ext_ci(const char *name, const char *ext)
{
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if (nlen <= elen)
        return false;
    return isp_str_ieq(name + (nlen - elen), ext);
}

static bool isp_is_protected_base_name(const char *base)
{
    if (isp_has_ext_ci(base, ".wmfw") ||
        isp_has_ext_ci(base, ".mbn") ||
        isp_has_ext_ci(base, ".ta") ||
        isp_has_ext_ci(base, ".fw") ||
        isp_has_ext_ci(base, ".ko") ||
        isp_has_ext_ci(base, ".so") ||
        isp_has_ext_ci(base, ".elf"))
        return true;
    if (isp_str_ieq(base, "isp_firmware") ||
        isp_str_ieq(base, "npu_fw.bin") ||
        isp_str_ieq(base, "sram.bin") ||
        isp_str_ieq(base, "vdsp_fw.bin"))
        return true;
    return false;
}

static int isp_probe_existing_protected_magic(int dirfd, const char *base)
{
    int fd = -1;
    struct stat st;
    uint8_t hdr[16];
    size_t got = 0u;
    int rc;

    memset(&st, 0, sizeof(st));
    rc = open_reg_file_pinned(dirfd, base, &fd, &st);
    if (rc == -ENOENT)
        return 0;
    if (rc != 0)
        return rc;

    while (got < sizeof(hdr)) {
        ssize_t r = read(fd, hdr + got, sizeof(hdr) - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            close(fd);
            return rc;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);

    if (got >= 4u && hdr[0] == 'W' && hdr[1] == 'M' && hdr[2] == 'F' && hdr[3] == 'W')
        return -EPERM;
    if (got >= 10u && memcmp(hdr, "XRING_CONT", 10u) == 0)
        return -EPERM;
    if (got >= 4u && hdr[0] == 0x7fu && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F')
        return -EPERM;
    return 0;
}

static int isp_check_protected_inputs(
    const char *out_path,
    const struct stat *out_dir_st,
    const char *out_base,
    bool out_exists,
    const struct stat *out_st,
    const char *const *inputs,
    size_t input_count)
{
    size_t i;

    if (!inputs || input_count == 0u)
        return 0;

    for (i = 0u; i < input_count; ++i) {
        const char *in_p = inputs[i];
        char in_dir[PATH_MAX];
        char in_base[NAME_MAX + 1];
        int in_dirfd = -1;
        struct stat in_dir_st, in_st;

        if (!in_p || in_p[0] == '\0')
            continue;
        if (strcmp(out_path, in_p) == 0)
            return -EPERM;

        if (split_parent_base(in_p, in_dir, sizeof(in_dir), in_base, sizeof(in_base)) == 0 &&
            open_dir_nofollow(in_dir, &in_dirfd) == 0) {
            if (fstat(in_dirfd, &in_dir_st) == 0 &&
                in_dir_st.st_dev == out_dir_st->st_dev &&
                in_dir_st.st_ino == out_dir_st->st_ino &&
                strcmp(in_base, out_base) == 0) {
                close(in_dirfd);
                return -EPERM;
            }
            if (out_exists &&
                fstatat(in_dirfd, in_base, &in_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                in_st.st_dev == out_st->st_dev &&
                in_st.st_ino == out_st->st_ino) {
                close(in_dirfd);
                return -EPERM;
            }
            close(in_dirfd);
        } else if (out_exists && lstat(in_p, &in_st) == 0) {
            if (in_st.st_dev == out_st->st_dev && in_st.st_ino == out_st->st_ino)
                return -EPERM;
        }
    }
    return 0;
}

static int isp_validate_safe_target(
    const char *out_path,
    int dirfd,
    const struct stat *out_dir_st,
    const char *base_buf,
    const xring_isp_write_opts_t *opts)
{
    struct stat out_st;
    bool out_exists = false;
    bool force = (opts->flags & XRING_ISP_WRITE_FLAG_FORCE) != 0u;
    int rc;

    memset(&out_st, 0, sizeof(out_st));
    if (fstatat(dirfd, base_buf, &out_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(out_st.st_mode))
            return -ELOOP;
        if (S_ISDIR(out_st.st_mode))
            return -EISDIR;
        if (!S_ISREG(out_st.st_mode))
            return -EINVAL;
        out_exists = true;
    } else if (errno != ENOENT) {
        return -errno;
    }

    rc = isp_check_protected_inputs(
        out_path, out_dir_st, base_buf, out_exists, &out_st,
        opts->protected_inputs, opts->protected_input_count);
    if (rc != 0)
        return rc;

    if (isp_is_protected_base_name(base_buf))
        return -EPERM;

    if (out_exists) {
        rc = isp_probe_existing_protected_magic(dirfd, base_buf);
        if (rc != 0)
            return rc;
        if (!force)
            return -EEXIST;
    }
    return 0;
}

static int isp_rename_noreplace_at(int dirfd, const char *tmp_buf, const char *base_buf)
{
#ifdef RENAME_NOREPLACE
    if (renameat2(dirfd, tmp_buf, dirfd, base_buf, RENAME_NOREPLACE) == 0)
        return 0;
    if (errno != ENOSYS && errno != EINVAL)
        return -errno;
#endif
    if (linkat(dirfd, tmp_buf, dirfd, base_buf, 0) != 0)
        return -errno;
    (void)unlinkat(dirfd, tmp_buf, 0);
    return 0;
}

XRING_ISP_API int xring_isp_write_file_safe(
    const char *path,
    const uint8_t *data,
    size_t len,
    const xring_isp_write_opts_t *opts)
{
    xring_isp_write_opts_t eff_opts;
    char dir_buf[PATH_MAX];
    char base_buf[NAME_MAX + 1];
    char tmp_buf[NAME_MAX + 1];
    struct stat out_dir_st;
    int dirfd = -1;
    int tmpfd = -1;
    int rc = 0;
    unsigned attempt;
    size_t off = 0u;
    bool force;

    if (!path || path[0] == '\0' || (!data && len > 0u))
        return -EINVAL;

    memset(&eff_opts, 0, sizeof(eff_opts));
    if (opts) {
        if ((opts->flags & ~XRING_ISP_WRITE_FLAG_FORCE) != 0u)
            return -EINVAL;
        if (opts->protected_input_count > 0u && !opts->protected_inputs)
            return -EINVAL;
        eff_opts = *opts;
    }

    rc = split_parent_base(path, dir_buf, sizeof(dir_buf), base_buf, sizeof(base_buf));
    if (rc != 0)
        return rc;

    rc = open_dir_nofollow(dir_buf, &dirfd);
    if (rc != 0)
        return rc;

    if (fstat(dirfd, &out_dir_st) != 0) {
        rc = -errno;
        close(dirfd);
        return rc;
    }

    rc = isp_validate_safe_target(path, dirfd, &out_dir_st, base_buf, &eff_opts);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < 64u; ++attempt) {
        unsigned seq = atomic_fetch_add_explicit(&g_isp_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xiso_%ld_%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_buf) || (size_t)n > (size_t)NAME_MAX) {
            close(dirfd);
            return -ENAMETOOLONG;
        }
        tmpfd = openat(dirfd, tmp_buf,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                       0644);
        if (tmpfd >= 0)
            break;
        if (errno != EEXIST) {
            rc = -errno;
            close(dirfd);
            return rc;
        }
    }
    if (tmpfd < 0) {
        close(dirfd);
        return -EEXIST;
    }

    while (off < len) {
        ssize_t w = write(tmpfd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            goto fail;
        }
        if (w == 0) {
            rc = -EIO;
            goto fail;
        }
        off += (size_t)w;
    }

    if (close(tmpfd) != 0) {
        tmpfd = -1;
        rc = -errno;
        goto fail;
    }
    tmpfd = -1;

    rc = isp_validate_safe_target(path, dirfd, &out_dir_st, base_buf, &eff_opts);
    if (rc != 0)
        goto fail;

    force = (eff_opts.flags & XRING_ISP_WRITE_FLAG_FORCE) != 0u;
    if (!force) {
        rc = isp_rename_noreplace_at(dirfd, tmp_buf, base_buf);
        if (rc != 0)
            goto fail;
    } else {
        if (renameat(dirfd, tmp_buf, dirfd, base_buf) != 0) {
            rc = -errno;
            goto fail;
        }
    }

    close(dirfd);
    return 0;

fail:
    if (tmpfd >= 0)
        close(tmpfd);
    (void)unlinkat(dirfd, tmp_buf, 0);
    close(dirfd);
    return rc;
}

static bool path_has_dotdot_segment(const char *path)
{
    const char *p = path;
    while (*p != '\0') {
        const char *seg;
        size_t slen;
        while (*p == '/')
            ++p;
        if (*p == '\0')
            break;
        seg = p;
        while (*p != '\0' && *p != '/')
            ++p;
        slen = (size_t)(p - seg);
        if (slen == 2u && seg[0] == '.' && seg[1] == '.')
            return true;
    }
    return false;
}

static int open_subdir_nofollow_at(int parent_fd, const char *seg, int *out_fd)
{
    int fd = openat(parent_fd, seg, ISP_OPEN_DIR_FLAGS | O_NOFOLLOW);
    if (fd < 0) {
        int err = errno;
        if (err == ENOTDIR) {
            struct stat lst;
            if (fstatat(parent_fd, seg, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode))
                err = ELOOP;
        }
        return -err;
    }
    *out_fd = fd;
    return 0;
}

static int probe_stock_fw_under_root(
    int rootfd,
    const char *top_seg,
    int *out_rfd,
    struct stat *out_st)
{
    int d1 = -1, d2 = -1, rfd = -1;
    struct stat st;
    int rc;

    *out_rfd = -1;
    memset(&st, 0, sizeof(st));

    rc = open_subdir_nofollow_at(rootfd, top_seg, &d1);
    if (rc != 0)
        return rc;

    rc = open_subdir_nofollow_at(d1, "firmware", &d2);
    close(d1);
    if (rc != 0)
        return rc;

    rc = open_reg_file_pinned(d2, "isp_firmware", &rfd, &st);
    close(d2);
    if (rc != 0)
        return rc;

    if (st.st_size <= 0) {
        close(rfd);
        return -EBADMSG;
    }
    if ((uint64_t)st.st_size > ISP_LOCATE_MAX_FW_BYTES) {
        close(rfd);
        return -EFBIG;
    }

    *out_rfd = rfd;
    *out_st = st;
    return 0;
}

static int locate_error_severity(int rc)
{
    switch (rc) {
    case -ELOOP:   return 6;
    case -EISDIR:  return 5;
    case -EINVAL:  return 4;
    case -EBADMSG: return 3;
    case -EFBIG:   return 3;
    case -EACCES:  return 2;
    case -EPERM:   return 2;
    case -EIO:     return 2;
    case -ENOENT:  return 1;
    default:       return 2;
    }
}

static int locate_and_open_stock_fw(
    const char *sysroot,
    char *out_path,
    size_t out_cap,
    xring_isp_fw_locate_info_t *out_info,
    int *out_rfd,
    struct stat *out_st)
{
    char prefix[PATH_MAX];
    bool use_real_root = true;
    int rootfd = -1;
    int rfd = -1;
    struct stat st;
    int rc_pri = 0, rc_fb = 0;
    xring_isp_fw_loc_source_t src = XRING_ISP_FW_LOC_NONE;
    const char *logical = NULL;
    int rc;

    *out_rfd = -1;
    memset(&st, 0, sizeof(st));
    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (out_path && out_cap > 0u)
        out_path[0] = '\0';
    if (out_path && out_cap == 0u)
        return -EINVAL;
    if (!out_path && out_cap > 0u)
        return -EINVAL;

    if (sysroot && sysroot[0] != '\0') {
        size_t slen = strlen(sysroot);
        if (path_has_dotdot_segment(sysroot)) {
            if (out_info) {
                out_info->primary_rc = -EINVAL;
                out_info->fallback_rc = -EINVAL;
            }
            return -EINVAL;
        }
        while (slen > 0u && sysroot[slen - 1u] == '/')
            --slen;
        if (slen == 0u) {
            use_real_root = true;
        } else {
            if (slen >= sizeof(prefix)) {
                if (out_info) {
                    out_info->primary_rc = -ENAMETOOLONG;
                    out_info->fallback_rc = -ENAMETOOLONG;
                }
                return -ENAMETOOLONG;
            }
            memcpy(prefix, sysroot, slen);
            prefix[slen] = '\0';
            use_real_root = false;
        }
    }

    rc = open_dir_nofollow(use_real_root ? "/" : prefix, &rootfd);
    if (rc != 0) {
        if (out_info) {
            out_info->primary_rc = rc;
            out_info->fallback_rc = rc;
        }
        return rc;
    }

    /* 1. Primary L4 real-silicon path: /vendor/firmware/isp_firmware */
    rc_pri = probe_stock_fw_under_root(rootfd, "vendor", &rfd, &st);
    if (rc_pri == 0) {
        src = XRING_ISP_FW_LOC_VENDOR_PRIMARY;
        logical = XRING_ISP_STOCK_FW_PRIMARY_PATH;
    } else {
        /* 2. Safe fallback: /odm/firmware/isp_firmware */
        rc_fb = probe_stock_fw_under_root(rootfd, "odm", &rfd, &st);
        if (rc_fb == 0) {
            src = XRING_ISP_FW_LOC_ODM_FALLBACK;
            logical = XRING_ISP_STOCK_FW_FALLBACK_PATH;
        }
    }
    close(rootfd);

    if (src == XRING_ISP_FW_LOC_NONE) {
        if (out_info) {
            out_info->primary_rc = rc_pri;
            out_info->fallback_rc = rc_fb;
        }
        return (locate_error_severity(rc_pri) >= locate_error_severity(rc_fb)) ? rc_pri : rc_fb;
    }

    if (out_path) {
        int n = use_real_root
            ? snprintf(out_path, out_cap, "%s", logical)
            : snprintf(out_path, out_cap, "%s%s", prefix, logical);
        if (n <= 0 || (size_t)n >= out_cap) {
            out_path[0] = '\0';
            close(rfd);
            if (out_info) {
                out_info->source = XRING_ISP_FW_LOC_NONE;
                out_info->file_size = 0ULL;
                out_info->primary_rc = rc_pri;
                out_info->fallback_rc = rc_fb;
                out_info->logical_path[0] = '\0';
            }
            return -ENOSPC;
        }
    }

    if (out_info) {
        out_info->source = src;
        out_info->file_size = (uint64_t)st.st_size;
        out_info->primary_rc = rc_pri;
        out_info->fallback_rc = rc_fb;
        (void)snprintf(out_info->logical_path, sizeof(out_info->logical_path), "%s", logical);
    }

    *out_rfd = rfd;
    *out_st = st;
    return 0;
}

XRING_ISP_API int xring_isp_locate_firmware(
    const char *sysroot,
    char *out_path,
    size_t out_cap,
    xring_isp_fw_locate_info_t *out_info)
{
    int rfd = -1;
    struct stat st;
    int rc = locate_and_open_stock_fw(sysroot, out_path, out_cap, out_info, &rfd, &st);
    if (rfd >= 0)
        close(rfd);
    return rc;
}

XRING_ISP_API int xring_isp_read_located_firmware(
    const char *sysroot,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len,
    char *out_path,
    size_t out_cap,
    xring_isp_fw_locate_info_t *out_info)
{
    int rfd = -1;
    struct stat st;
    int rc;

    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (out_path && out_cap > 0u)
        out_path[0] = '\0';
    if (out_buf)
        *out_buf = NULL;
    if (out_len)
        *out_len = 0u;
    if (max_bytes == 0u || !out_buf || !out_len ||
        (out_path && out_cap == 0u) || (!out_path && out_cap > 0u))
        return -EINVAL;

    rc = locate_and_open_stock_fw(sysroot, out_path, out_cap, out_info, &rfd, &st);
    if (rc != 0)
        return rc;

    rc = read_verified_reg_fd_bounded(rfd, &st, max_bytes, out_buf, out_len);
    if (rc != 0) {
        if (out_path && out_cap > 0u)
            out_path[0] = '\0';
        if (out_info) {
            out_info->source = XRING_ISP_FW_LOC_NONE;
            out_info->file_size = 0ULL;
            out_info->logical_path[0] = '\0';
        }
        return rc;
    }
    if (out_info)
        out_info->file_size = (uint64_t)(*out_len);
    return 0;
}

XRING_ISP_API uint32_t xring_isp_crc32_update(
    uint32_t seed,
    const uint8_t *data,
    size_t len)
{
    uint32_t crc = seed ^ 0xFFFFFFFFu;
    size_t i;

    if (!data && len > 0u)
        return seed;

    for (i = 0u; i < len; ++i) {
        unsigned b;
        crc ^= (uint32_t)data[i];
        for (b = 0u; b < 8u; ++b) {
            uint32_t mask = (uint32_t)(0u - (crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

XRING_ISP_API uint32_t xring_isp_crc32(const uint8_t *data, size_t len)
{
    return xring_isp_crc32_update(0u, data, len);
}

/* ---------------- Pure-C11 Zero-Table FIPS 180-4 SHA-256 ---------------- */

typedef struct {
    uint64_t hi;
    uint64_t lo;
} u128_pair_t;

static u128_pair_t u64_mul_wide(uint64_t a, uint64_t b)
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
    u128_pair_t r;
    r.lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}

static bool u128_le(u128_pair_t a, u128_pair_t b)
{
    return (a.hi < b.hi) || (a.hi == b.hi && a.lo <= b.lo);
}

static uint32_t prime_cbrt_frac32(uint32_t prime)
{
    /* Solve x^3 <= prime * 2^96 for x in [2^32, 2^35 - 1].
     * Since prime <= 311 < 512, prime * 2^96 < 2^105 << 2^128. */
    u128_pair_t target;
    uint64_t lo = 1ULL << 32;
    uint64_t hi = (1ULL << 35) - 1ULL;

    target.lo = 0ULL;
    target.hi = (uint64_t)prime << 32;

    while (lo < hi) {
        uint64_t mid = lo + ((hi - lo + 1ULL) >> 1);
        u128_pair_t sq = u64_mul_wide(mid, mid);
        u128_pair_t cb = u64_mul_wide(sq.lo, mid);
        cb.hi += sq.hi * mid;
        if (u128_le(cb, target))
            lo = mid;
        else
            hi = mid - 1ULL;
    }
    return (uint32_t)(lo & 0xFFFFFFFFULL);
}

static uint32_t prime_sqrt_frac32(uint32_t prime)
{
    /* Solve x^2 <= prime * 2^64 for x in [2^32, 2^35 - 1]. */
    u128_pair_t target;
    uint64_t lo = 1ULL << 32;
    uint64_t hi = (1ULL << 35) - 1ULL;

    target.lo = 0ULL;
    target.hi = (uint64_t)prime;

    while (lo < hi) {
        uint64_t mid = lo + ((hi - lo + 1ULL) >> 1);
        u128_pair_t sq = u64_mul_wide(mid, mid);
        if (u128_le(sq, target))
            lo = mid;
        else
            hi = mid - 1ULL;
    }
    return (uint32_t)(lo & 0xFFFFFFFFULL);
}

static pthread_once_t g_sha256_once = PTHREAD_ONCE_INIT;
static uint32_t g_sha256_k[64];
static uint32_t g_sha256_iv[8];

static void sha256_init_constants(void)
{
    uint32_t primes[64];
    unsigned count = 0u;
    uint32_t cand = 2u;

    while (count < 64u) {
        bool is_p = true;
        unsigned j;
        for (j = 0u; j < count; ++j) {
            if (primes[j] * primes[j] > cand)
                break;
            if ((cand % primes[j]) == 0u) {
                is_p = false;
                break;
            }
        }
        if (is_p) {
            primes[count] = cand;
            g_sha256_k[count] = prime_cbrt_frac32(cand);
            if (count < 8u)
                g_sha256_iv[count] = prime_sqrt_frac32(cand);
            ++count;
        }
        ++cand;
    }
}

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void sha256_compress(uint32_t st[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned i;

    for (i = 0u; i < 16u; ++i)
        w[i] = load_be32(block + i * 4u);
    for (i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = st[0];
    b = st[1];
    c = st[2];
    d = st[3];
    e = st[4];
    f = st[5];
    g = st[6];
    h = st[7];

    for (i = 0u; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + g_sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
    st[4] += e;
    st[5] += f;
    st[6] += g;
    st[7] += h;
}

XRING_ISP_API void xring_isp_sha256_init(xring_isp_sha256_ctx_t *ctx)
{
    if (!ctx)
        return;
    (void)pthread_once(&g_sha256_once, sha256_init_constants);
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->state, g_sha256_iv, sizeof(ctx->state));
}

XRING_ISP_API void xring_isp_sha256_update(
    xring_isp_sha256_ctx_t *ctx,
    const uint8_t *data,
    size_t len)
{
    size_t off = 0u;
    uint64_t add_lo, add_hi;

    if (!ctx || len == 0u || !data)
        return;
    (void)pthread_once(&g_sha256_once, sha256_init_constants);

    add_lo = ((uint64_t)len) << 3;
    add_hi = ((uint64_t)len) >> 61;
    if (ctx->bit_len_lo > UINT64_MAX - add_lo)
        ctx->bit_len_hi += 1ULL;
    ctx->bit_len_lo += add_lo;
    ctx->bit_len_hi += add_hi;

    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }

    while (len - off >= 64u) {
        sha256_compress(ctx->state, data + off);
        off += 64u;
    }

    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

XRING_ISP_API void xring_isp_sha256_final(
    xring_isp_sha256_ctx_t *ctx,
    uint8_t out_digest[XRING_ISP_SHA256_BYTES])
{
    uint64_t bits_lo;
    unsigned i;

    if (!ctx || !out_digest)
        return;
    (void)pthread_once(&g_sha256_once, sha256_init_constants);

    bits_lo = ctx->bit_len_lo;
    if (ctx->buf_len >= 64u)
        ctx->buf_len = 0u;

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    store_be32(ctx->buf + 56u, (uint32_t)(bits_lo >> 32));
    store_be32(ctx->buf + 60u, (uint32_t)(bits_lo & 0xFFFFFFFFULL));
    sha256_compress(ctx->state, ctx->buf);

    for (i = 0u; i < 8u; ++i)
        store_be32(out_digest + i * 4u, ctx->state[i]);

    memset(ctx, 0, sizeof(*ctx));
}

XRING_ISP_API void xring_isp_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t out_digest[XRING_ISP_SHA256_BYTES])
{
    xring_isp_sha256_ctx_t ctx;
    if (!out_digest)
        return;
    xring_isp_sha256_init(&ctx);
    if (data && len > 0u)
        xring_isp_sha256_update(&ctx, data, len);
    xring_isp_sha256_final(&ctx, out_digest);
}

XRING_ISP_API void xring_isp_sha256_to_hex(
    const uint8_t digest[XRING_ISP_SHA256_BYTES],
    char out_hex[XRING_ISP_SHA256_HEX_LEN + 1])
{
    static const char kHex[] = "0123456789abcdef";
    unsigned i;

    if (!digest || !out_hex)
        return;
    for (i = 0u; i < XRING_ISP_SHA256_BYTES; ++i) {
        out_hex[i * 2u] = kHex[(digest[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
    }
    out_hex[XRING_ISP_SHA256_HEX_LEN] = '\0';
}

/* ---------------- Strict Text / UTF-8 / Numeric Validators -------------- */

XRING_ISP_API bool xring_isp_is_safe_ascii_field(
    const uint8_t *data,
    size_t len,
    bool allow_trailing_nul,
    bool forbid_quotes)
{
    size_t i;
    bool seen_nul = false;

    if (!data && len > 0u)
        return false;
    for (i = 0u; i < len; ++i) {
        uint8_t c = data[i];
        if (c == 0u) {
            if (!allow_trailing_nul)
                return false;
            seen_nul = true;
            continue;
        }
        if (seen_nul)
            return false;
        if (c < 0x20u || c > 0x7Eu)
            return false;
        if (forbid_quotes && (c == '"' || c == '\\'))
            return false;
    }
    return true;
}

static bool is_forbidden_unicode_ctrl(uint32_t cp)
{
    if (cp <= 0x1Fu || cp == 0x7Fu)
        return true;
    if (cp >= 0x80u && cp <= 0x9Fu)
        return true;
    if (cp == 0x061Cu) /* Arabic Letter Mark (BiDi) */
        return true;
    if (cp == 0x200Eu || cp == 0x200Fu) /* LRM / RLM */
        return true;
    if (cp >= 0x2028u && cp <= 0x202Eu) /* LSEP / PSEP / LRE..RLO */
        return true;
    if (cp >= 0x2066u && cp <= 0x2069u) /* LRI / RLI / FSI / PDI */
        return true;
    if (cp == 0xFEFFu) /* BOM / ZWNBSP */
        return true;
    return false;
}

XRING_ISP_API bool xring_isp_is_safe_utf8_text(
    const uint8_t *data,
    size_t len)
{
    size_t i = 0u;

    if (!data && len > 0u)
        return false;
    while (i < len) {
        uint8_t b0 = data[i];
        uint32_t cp = 0u;
        size_t adv = 0u;

        if (b0 < 0x80u) {
            cp = b0;
            adv = 1u;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1u >= len)
                return false;
            uint8_t b1 = data[i + 1u];
            if ((b1 & 0xC0u) != 0x80u)
                return false;
            cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp < 0x80u)
                return false; /* overlong */
            adv = 2u;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2u >= len)
                return false;
            uint8_t b1 = data[i + 1u];
            uint8_t b2 = data[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u)
                return false;
            cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                 ((uint32_t)(b1 & 0x3Fu) << 6)  |
                 (uint32_t)(b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))
                return false; /* overlong or UTF-16 surrogate */
            adv = 3u;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3u >= len)
                return false;
            uint8_t b1 = data[i + 1u];
            uint8_t b2 = data[i + 2u];
            uint8_t b3 = data[i + 3u];
            if ((b1 & 0xC0u) != 0x80u ||
                (b2 & 0xC0u) != 0x80u ||
                (b3 & 0xC0u) != 0x80u)
                return false;
            cp = ((uint32_t)(b0 & 0x07u) << 18) |
                 ((uint32_t)(b1 & 0x3Fu) << 12) |
                 ((uint32_t)(b2 & 0x3Fu) << 6)  |
                 (uint32_t)(b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu)
                return false;
            adv = 4u;
        } else {
            return false;
        }

        if (is_forbidden_unicode_ctrl(cp))
            return false;
        i += adv;
    }
    return true;
}

XRING_ISP_API int xring_isp_parse_u64_strict(
    const char *s,
    uint64_t min_val,
    uint64_t max_val,
    bool allow_hex,
    uint64_t *out)
{
    char *end = NULL;
    unsigned long long val;
    int base = 10;

    if (!s || s[0] == '\0' || !out || min_val > max_val)
        return -EINVAL;
    if (s[0] == '+' || s[0] == '-' || s[0] == ' ' || s[0] == '\t')
        return -EINVAL;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        if (!allow_hex || s[2] == '\0')
            return -EINVAL;
        base = 16;
    } else if (s[0] < '0' || s[0] > '9') {
        return -EINVAL;
    }

    errno = 0;
    val = strtoull(s, &end, base);
    if (errno == ERANGE)
        return -ERANGE;
    if (!end || *end != '\0')
        return -EINVAL;
    if ((uint64_t)val < min_val || (uint64_t)val > max_val)
        return -ERANGE;
    *out = (uint64_t)val;
    return 0;
}

XRING_ISP_API int xring_isp_parse_u32_strict(
    const char *s,
    uint32_t min_val,
    uint32_t max_val,
    bool allow_hex,
    uint32_t *out)
{
    uint64_t tmp = 0u;
    int rc;

    if (!out || min_val > max_val)
        return -EINVAL;
    rc = xring_isp_parse_u64_strict(s, (uint64_t)min_val, (uint64_t)max_val, allow_hex, &tmp);
    if (rc != 0)
        return rc;
    *out = (uint32_t)tmp;
    return 0;
}

static pthread_once_t g_c_loc_once = PTHREAD_ONCE_INIT;
static locale_t g_c_locale = (locale_t)0;

static void init_c_locale(void)
{
    g_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}

XRING_ISP_API int xring_isp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out)
{
    char *end = NULL;
    double val;
    const char *p = s;
    bool has_digit = false;

    if (!s || s[0] == '\0' || !out || !(min_val <= max_val))
        return -EINVAL;
    if (!xring_isp_isfinite_f64(min_val) || !xring_isp_isfinite_f64(max_val))
        return -EINVAL;

    if (*p == '-' || *p == '+')
        ++p;
    while (*p >= '0' && *p <= '9') {
        has_digit = true;
        ++p;
    }
    if (*p == '.') {
        ++p;
        while (*p >= '0' && *p <= '9') {
            has_digit = true;
            ++p;
        }
    }
    if (!has_digit)
        return -EINVAL;
    if (*p == 'e' || *p == 'E') {
        ++p;
        if (*p == '+' || *p == '-')
            ++p;
        if (*p < '0' || *p > '9')
            return -EINVAL;
        while (*p >= '0' && *p <= '9')
            ++p;
    }
    if (*p != '\0')
        return -EINVAL;

    (void)pthread_once(&g_c_loc_once, init_c_locale);
    errno = 0;
    val = (g_c_locale != (locale_t)0)
        ? strtod_l(s, &end, g_c_locale)
        : strtod(s, &end);
    if (errno == ERANGE && !xring_isp_isfinite_f64(val))
        return -ERANGE;
    if (!end || *end != '\0' || !xring_isp_isfinite_f64(val))
        return -EINVAL;
    if (!(val >= min_val && val <= max_val))
        return -ERANGE;
    *out = (val == 0.0) ? 0.0 : val;
    return 0;
}

XRING_ISP_API bool xring_isp_isfinite_f64(double x)
{
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 52) & 0x7FFu) != 0x7FFu;
}

XRING_ISP_API bool xring_isp_isfinite_f32(float x)
{
    uint32_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 23) & 0xFFu) != 0xFFu;
}

XRING_ISP_API float xring_isp_canon_f32(float x)
{
    if (x == 0.0f)
        return 0.0f;
    return x;
}

XRING_ISP_API double xring_isp_exp2_f64(double x)
{
    static const double kLn2 = 0.693147180559945309417232121458176568;
    int k;
    double frac, z, term, sum, scale;
    unsigned i;
    uint64_t bits;

    if (!xring_isp_isfinite_f64(x)) {
        memcpy(&bits, &x, sizeof(bits));
        if ((bits & 0x000FFFFFFFFFFFFFULL) != 0ULL)
            return x; /* NaN */
        return (bits >> 63) ? 0.0 : x; /* -Inf -> 0, +Inf -> +Inf */
    }
    if (x >= 1024.0) {
        bits = 0x7FF0000000000000ULL;
        memcpy(&scale, &bits, sizeof(scale));
        return scale;
    }
    if (x <= -1075.0)
        return 0.0;

    k = (x >= 0.0) ? (int)(x + 0.5) : (int)(x - 0.5);
    frac = x - (double)k;
    z = frac * kLn2; /* |z| <= 0.3466 */

    sum = 1.0;
    term = 1.0;
    for (i = 1u; i <= 14u; ++i) {
        term *= z / (double)i;
        sum += term;
    }

    if (k > 1023 || k < -1022) {
        /* Split exponent so both power-of-2 factors stay strictly normal
         * IEEE-754 doubles (fixes premature +Inf on [1023.5, 1024.0) and
         * preserves subnormal accuracy on (-1075.0, -1022.0]). */
        int k1 = k / 2;
        int k2 = k - k1;
        double s1, s2;
        uint64_t b1 = ((uint64_t)(k1 + 1023)) << 52;
        uint64_t b2 = ((uint64_t)(k2 + 1023)) << 52;
        memcpy(&s1, &b1, sizeof(s1));
        memcpy(&s2, &b2, sizeof(s2));
        return (sum * s1) * s2;
    }
    bits = ((uint64_t)(k + 1023)) << 52;
    memcpy(&scale, &bits, sizeof(scale));
    return sum * scale;
}

XRING_ISP_API bool xring_isp_ranges_overlap(
    const void *a, size_t a_len,
    const void *b, size_t b_len)
{
    uintptr_t ua, ub;

    if (!a || !b || a_len == 0u || b_len == 0u)
        return false;
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua <= ub)
        return (ub - ua) < a_len;
    return (ua - ub) < b_len;
}
