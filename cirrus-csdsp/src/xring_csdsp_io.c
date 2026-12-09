/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_csdsp_io.c - Hardened file I/O (O_NOFOLLOW | O_NONBLOCK bounded read,
 * segmented openat(O_NOFOLLOW) atomic renameat write, zero chmod/fchmod) and
 * strict ASCII / numeric string parsers.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_csdsp_io.h"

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
#define CSDSP_OPEN_DIR_FLAGS       (O_PATH | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define CSDSP_OPEN_LEAF_PATH_FLAGS (O_PATH | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#else
#define CSDSP_OPEN_DIR_FLAGS       (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK)
#define CSDSP_OPEN_LEAF_PATH_FLAGS (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#endif

static _Atomic unsigned g_tmp_seq = 0u;
static pthread_once_t g_c_loc_once = PTHREAD_ONCE_INIT;
static locale_t g_c_locale = (locale_t)0;

static void init_c_locale(void)
{
    g_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}

static int open_dir_nofollow(const char *dir_path, int *out_fd)
{
    const char *p = dir_path;
    int cur;

    if (!dir_path || dir_path[0] == '\0' || !out_fd)
        return -EINVAL;

    if (*p == '/') {
        cur = open("/", CSDSP_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", CSDSP_OPEN_DIR_FLAGS);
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

        next = openat(cur, name, CSDSP_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
            /* Linux may return ENOTDIR for O_DIRECTORY|O_NOFOLLOW on a symlink. */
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
    int fd = open("/proc/self/fd", CSDSP_OPEN_DIR_FLAGS | O_NOFOLLOW);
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
    int pfd = openat(dirfd, base_buf, CSDSP_OPEN_LEAF_PATH_FLAGS);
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

XRING_CSDSP_API int xring_csdsp_read_file_bounded(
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

    /* Detect concurrent file growth or trailing I/O error after fstat(). */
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

XRING_CSDSP_API int xring_csdsp_write_file_atomic(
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
        unsigned seq = atomic_fetch_add_explicit(&g_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_buf, sizeof(tmp_buf), ".xcsdsp_%ld_%u.tmp",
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

XRING_CSDSP_API bool xring_csdsp_is_valid_ascii_text(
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

XRING_CSDSP_API int xring_csdsp_parse_u32_strict(
    const char *s,
    uint32_t min_val,
    uint32_t max_val,
    bool allow_hex,
    uint32_t *out)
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
    if (val < (unsigned long long)min_val || val > (unsigned long long)max_val)
        return -ERANGE;
    *out = (uint32_t)val;
    return 0;
}

XRING_CSDSP_API int xring_csdsp_parse_i32_strict(
    const char *s,
    int32_t min_val,
    int32_t max_val,
    int32_t *out)
{
    char *end = NULL;
    long long val;
    const char *p = s;

    if (!s || s[0] == '\0' || !out || min_val > max_val)
        return -EINVAL;
    if (*p == '-')
        ++p;
    else if (*p == '+')
        ++p;
    if (*p < '0' || *p > '9')
        return -EINVAL;

    errno = 0;
    val = strtoll(s, &end, 10);
    if (errno == ERANGE)
        return -ERANGE;
    if (!end || *end != '\0')
        return -EINVAL;
    if (val < (long long)min_val || val > (long long)max_val)
        return -ERANGE;
    *out = (int32_t)val;
    return 0;
}

static bool csdsp_f64_is_finite(double x)
{
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 52) & 0x7FFu) != 0x7FFu;
}

XRING_CSDSP_API int xring_csdsp_parse_f64_strict(
    const char *s,
    double min_val,
    double max_val,
    double *out)
{
    char *end = NULL;
    double val;
    const char *p = s;
    bool has_digit = false;

    /* Negated comparison rejects NaN bounds as well as inverted ranges;
     * also reject +/-Inf bounds explicitly. */
    if (!s || s[0] == '\0' || !out || !(min_val <= max_val) ||
        !csdsp_f64_is_finite(min_val) || !csdsp_f64_is_finite(max_val))
        return -EINVAL;
    if (*p == '-' || *p == '+')
        ++p;
    /* Strict locale-independent ASCII decimal float syntax (rejects ',', 0x, inf, nan). */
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
    if (errno == ERANGE && !csdsp_f64_is_finite(val))
        return -ERANGE;
    if (!end || *end != '\0')
        return -EINVAL;
    if (!csdsp_f64_is_finite(val))
        return -EINVAL; /* NaN / Inf */
    if (!(val >= min_val && val <= max_val))
        return -ERANGE;
    *out = (val == 0.0) ? 0.0 : val;
    return 0;
}
