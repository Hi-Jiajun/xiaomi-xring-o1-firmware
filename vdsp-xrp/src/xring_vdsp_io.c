/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_vdsp_io.c - Hardened file I/O (O_NOFOLLOW | O_NONBLOCK bounded read,
 * segmented openat(O_NOFOLLOW) atomic renameat write, zero chmod/fchmod),
 * bitwise IEEE CRC-32, strict ASCII/numeric parsers, and pure-C11 math.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_vdsp_xrp.h"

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
#define VDSP_OPEN_DIR_FLAGS       (O_PATH | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define VDSP_OPEN_LEAF_PATH_FLAGS (O_PATH | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#else
#define VDSP_OPEN_DIR_FLAGS       (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define VDSP_OPEN_LEAF_PATH_FLAGS (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#endif

static _Atomic unsigned g_vdsp_tmp_seq = 0u;
static pthread_once_t g_c_loc_once = PTHREAD_ONCE_INIT;
static locale_t g_c_locale = (locale_t)0;

static void init_c_locale(void)
{
    g_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}

XRING_VDSP_API const char *xring_vdsp_version_str(void)
{
    return XRING_VDSP_XRP_VERSION_STR;
}

XRING_VDSP_API const char *xring_vdsp_strerror(int neg_errno)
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
    case EBADMSG:      return "EBADMSG (malformed format or checksum mismatch)";
    case ERANGE:       return "ERANGE (value or boundary out of range)";
    case EFBIG:        return "EFBIG (file exceeds maximum allowed size)";
    case ENOSPC:       return "ENOSPC (output buffer too small)";
    case ENOTSUP:      return "ENOTSUP (unsupported format or feature)";
    case ELOOP:        return "ELOOP (symbolic link refused)";
    case EISDIR:       return "EISDIR (directory refused)";
    case EIO:          return "EIO (I/O or concurrent modification error)";
    case EEXIST:       return "EEXIST (file already exists)";
    case EACCES:       return "EACCES (permission denied)";
    case EPERM:        return "EPERM (operation not permitted)";
    case EALREADY:     return "EALREADY (duplicate or replayed sequence)";
    case EPROTO:       return "EPROTO (protocol or channel mismatch)";
    case EOVERFLOW:    return "EOVERFLOW (integer overflow)";
    case ENAMETOOLONG: return "ENAMETOOLONG (path component too long)";
    case ENODEV:       return "ENODEV (not a character device or device unavailable)";
    case ENOTTY:       return "ENOTTY (unsupported ioctl or wrong device)";
    case EBADF:        return "EBADF (invalid file descriptor)";
    case EBUSY:        return "EBUSY (device or task busy)";
    case EINTR:        return "EINTR (interrupted system call)";
    case EFAULT:       return "EFAULT (bad user address or kernel copy fault)";
    case ETIMEDOUT:    return "ETIMEDOUT (operation timed out)";
    case ENOTDIR:      return "ENOTDIR (not a directory)";
    case EAGAIN:       return "EAGAIN (resource temporarily unavailable)";
    case EMFILE:       return "EMFILE (too many open file descriptors)";
    case 517u:         return "EPROBE_DEFER (kernel dependency deferred; ensure hpc_mbox.ko is loaded)";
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
        cur = open("/", VDSP_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", VDSP_OPEN_DIR_FLAGS);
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
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';

        next = openat(cur, name, VDSP_OPEN_DIR_FLAGS | O_NOFOLLOW);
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

#ifdef O_PATH
static bool proc_self_fd_is_accessible(void)
{
    int fd = open("/proc/self/fd", VDSP_OPEN_DIR_FLAGS | O_NOFOLLOW);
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
    int pfd = openat(dirfd, base_buf, VDSP_OPEN_LEAF_PATH_FLAGS);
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

XRING_VDSP_API int xring_vdsp_read_file_bounded(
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
    uint8_t *buf = NULL;
    size_t sz, off = 0u;
    uint8_t extra = 0u;
    ssize_t tail_r;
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

    if (st.st_size <= 0) {
        close(fd);
        return -EBADMSG;
    }
    if ((uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EFBIG;
    }

    sz = (size_t)st.st_size;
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

XRING_VDSP_API int xring_vdsp_write_file_atomic(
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
        unsigned seq = atomic_fetch_add_explicit(&g_vdsp_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xvdsp_%ld_%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_buf)) {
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

static unsigned char vdsp_ascii_tolower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool vdsp_str_ieq(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (vdsp_ascii_tolower((unsigned char)*a) != vdsp_ascii_tolower((unsigned char)*b))
            return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static bool vdsp_has_ext_ci(const char *name, const char *ext)
{
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if (nlen <= elen)
        return false;
    return vdsp_str_ieq(name + (nlen - elen), ext);
}

static bool vdsp_is_protected_base_name(const char *base)
{
    if (vdsp_has_ext_ci(base, ".wmfw") ||
        vdsp_has_ext_ci(base, ".mbn") ||
        vdsp_has_ext_ci(base, ".ta") ||
        vdsp_has_ext_ci(base, ".fw") ||
        vdsp_has_ext_ci(base, ".ko") ||
        vdsp_has_ext_ci(base, ".so") ||
        vdsp_has_ext_ci(base, ".elf"))
        return true;
    if (vdsp_str_ieq(base, "isp_firmware") ||
        vdsp_str_ieq(base, "npu_fw.bin") ||
        vdsp_str_ieq(base, "sram.bin") ||
        vdsp_str_ieq(base, "vdsp_fw.bin"))
        return true;
    return false;
}

static int vdsp_probe_existing_protected_magic(int dirfd, const char *base)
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

static int vdsp_check_protected_inputs(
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

static int vdsp_validate_safe_target(
    const char *out_path,
    int dirfd,
    const struct stat *out_dir_st,
    const char *base_buf,
    const xring_vdsp_write_opts_t *opts)
{
    struct stat out_st;
    bool out_exists = false;
    bool force = (opts->flags & XRING_VDSP_WRITE_FLAG_FORCE) != 0u;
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

    rc = vdsp_check_protected_inputs(
        out_path, out_dir_st, base_buf, out_exists, &out_st,
        opts->protected_inputs, opts->protected_input_count);
    if (rc != 0)
        return rc;

    if (vdsp_is_protected_base_name(base_buf))
        return -EPERM;

    if (out_exists) {
        rc = vdsp_probe_existing_protected_magic(dirfd, base_buf);
        if (rc != 0)
            return rc;
        if (!force)
            return -EEXIST;
    }
    return 0;
}

static int vdsp_rename_noreplace_at(int dirfd, const char *tmp_buf, const char *base_buf)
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

XRING_VDSP_API int xring_vdsp_write_file_safe(
    const char *path,
    const uint8_t *data,
    size_t len,
    const xring_vdsp_write_opts_t *opts)
{
    xring_vdsp_write_opts_t eff_opts;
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
        if ((opts->flags & ~XRING_VDSP_WRITE_FLAG_FORCE) != 0u)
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

    rc = vdsp_validate_safe_target(path, dirfd, &out_dir_st, base_buf, &eff_opts);
    if (rc != 0) {
        close(dirfd);
        return rc;
    }

    for (attempt = 0u; attempt < 64u; ++attempt) {
        unsigned seq = atomic_fetch_add_explicit(&g_vdsp_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xvdsp_%ld_%u.tmp",
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_buf)) {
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

    rc = vdsp_validate_safe_target(path, dirfd, &out_dir_st, base_buf, &eff_opts);
    if (rc != 0)
        goto fail;

    force = (eff_opts.flags & XRING_VDSP_WRITE_FLAG_FORCE) != 0u;
    if (!force) {
        rc = vdsp_rename_noreplace_at(dirfd, tmp_buf, base_buf);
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

XRING_VDSP_API uint32_t xring_vdsp_crc32_update(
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

XRING_VDSP_API uint32_t xring_vdsp_crc32(
    const uint8_t *data,
    size_t len)
{
    return xring_vdsp_crc32_update(0u, data, len);
}

XRING_VDSP_API bool xring_vdsp_is_valid_ascii(
    const uint8_t *data,
    size_t len,
    bool allow_trailing_nul)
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
        if ((c >= 0x20u && c <= 0x7Eu) || c == '\t' || c == '\n' || c == '\r')
            continue;
        return false;
    }
    return true;
}

XRING_VDSP_API int xring_vdsp_parse_u64_strict(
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

XRING_VDSP_API int xring_vdsp_parse_u32_strict(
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
    rc = xring_vdsp_parse_u64_strict(s, (uint64_t)min_val, (uint64_t)max_val, allow_hex, &tmp);
    if (rc != 0)
        return rc;
    *out = (uint32_t)tmp;
    return 0;
}

XRING_VDSP_API int xring_vdsp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out)
{
    char *end = NULL;
    double val;
    const char *p = s;
    bool has_digit = false;

    if (!s || s[0] == '\0' || !out || !(min_val <= max_val) ||
        !xring_vdsp_isfinite_f64(min_val) || !xring_vdsp_isfinite_f64(max_val))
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
    if (errno == ERANGE) {
        /* Reject overflow to Inf; underflow to 0.0 is finite and checked against bounds. */
        if (!xring_vdsp_isfinite_f64(val))
            return -ERANGE;
    }
    if (!end || *end != '\0')
        return -EINVAL;
    if (!xring_vdsp_isfinite_f64(val))
        return -EINVAL;
    if (!(val >= min_val && val <= max_val))
        return -ERANGE;
    *out = (val == 0.0) ? 0.0 : val;
    return 0;
}

static double make_quiet_nan(void)
{
    uint64_t bits = 0x7FF8000000000000ULL;
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

static double make_neg_inf(void)
{
    uint64_t bits = 0xFFF0000000000000ULL;
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

XRING_VDSP_API bool xring_vdsp_isfinite_f64(double x)
{
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 52) & 0x7FFu) != 0x7FFu;
}

XRING_VDSP_API bool xring_vdsp_isfinite_f32(float x)
{
    uint32_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 23) & 0xFFu) != 0xFFu;
}

XRING_VDSP_API double xring_vdsp_sqrt(double x)
{
    uint64_t bits = 0u;
    int exp_unbiased;
    double scaled;
    double y;
    unsigned i;

    memcpy(&bits, &x, sizeof(bits));
    if (((bits >> 52) & 0x7FFu) == 0x7FFu) {
        /* NaN stays NaN; +Inf stays +Inf; -Inf becomes NaN. */
        if ((bits & 0x000FFFFFFFFFFFFFULL) != 0ULL)
            return x;
        return (bits >> 63) ? make_quiet_nan() : x;
    }
    if (x < 0.0)
        return make_quiet_nan();
    if (x == 0.0)
        return 0.0;

    /* Normalize subnormals by multiplying by 2^54 (then divide result by 2^27). */
    scaled = x;
    int post_shift = 0;
    if (((bits >> 52) & 0x7FFu) == 0u) {
        scaled = x * 18014398509481984.0; /* 2^54 */
        post_shift = -27;
        memcpy(&bits, &scaled, sizeof(bits));
    }

    exp_unbiased = (int)((bits >> 52) & 0x7FFu) - 1023;
    {
        uint64_t guess_exp = (uint64_t)((exp_unbiased / 2) + 1023);
        uint64_t guess_bits = (guess_exp << 52) | ((bits & 0x000FFFFFFFFFFFFFULL) >> 1);
        memcpy(&y, &guess_bits, sizeof(y));
    }
    if (!(y > 0.0))
        y = 1.0;

    for (i = 0u; i < 8u; ++i)
        y = 0.5 * (y + scaled / y);

    if (post_shift < 0)
        y *= (1.0 / 134217728.0); /* 2^-27 */
    return y;
}

XRING_VDSP_API double xring_vdsp_log10(double x)
{
    static const double kLn2 = 0.693147180559945309417232121458176568;
    static const double kInvLn10 = 0.434294481903251827651128918916605082;
    static const double kSqrt2 = 1.414213562373095048801688724209698079;
    uint64_t bits = 0u;
    int exp2 = 0;
    double m, t, t2, term, sum, ln_m, ln_x;
    unsigned k;

    memcpy(&bits, &x, sizeof(bits));
    if (((bits >> 52) & 0x7FFu) == 0x7FFu) {
        if ((bits & 0x000FFFFFFFFFFFFFULL) != 0ULL)
            return x;
        return (bits >> 63) ? make_quiet_nan() : x;
    }
    if (x < 0.0)
        return make_quiet_nan();
    if (x == 0.0)
        return make_neg_inf();

    if (((bits >> 52) & 0x7FFu) == 0u) {
        x *= 18014398509481984.0; /* 2^54 */
        exp2 -= 54;
        memcpy(&bits, &x, sizeof(bits));
    }

    exp2 += (int)((bits >> 52) & 0x7FFu) - 1023;
    bits = (bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    memcpy(&m, &bits, sizeof(m));

    /* Reduce m from [1, 2) to [sqrt(0.5), sqrt(2)) so |t| <= 0.1716. */
    if (m > kSqrt2) {
        m *= 0.5;
        exp2 += 1;
    }

    t = (m - 1.0) / (m + 1.0);
    t2 = t * t;
    term = t;
    sum = 0.0;
    for (k = 1u; k <= 21u; k += 2u) {
        sum += term / (double)k;
        term *= t2;
    }
    ln_m = 2.0 * sum;
    ln_x = ln_m + (double)exp2 * kLn2;
    return ln_x * kInvLn10;
}
