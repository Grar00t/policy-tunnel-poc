/* [G3] The child's descriptor sweep. A header so that the benchmark times the code the
 * child runs, not a copy of it. Everything here is async-signal-safe. */
#ifndef PT_FDS_H
#define PT_FDS_H

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

/* POSIX: closes first..bound-1. An unused slot still costs one failed close(), so the time
 * grows with bound, not with the number of open descriptors. */
static inline bool pt_fds_close_loop(long first, long bound)
{
    long fd;
    for (fd = first; fd < bound; fd++)
        if (close((int)fd) != 0 && errno != EBADF && errno != EINTR)
            return false;
    return true;
}

/* Linux 5.9 and later: closes every descriptor from first up, in one call. False when the
 * kernel, a seccomp filter or the platform does not offer it. */
static inline bool pt_fds_close_kernel(long first)
{
#if defined(__linux__) && defined(SYS_close_range)
    extern long syscall(long number, ...); /* libc hides it from strict POSIX code */
    return syscall(SYS_close_range, (unsigned)first, UINT_MAX, 0u) == 0;
#else
    (void)first;
    return false;
#endif
}

static inline bool pt_fds_close_from(long first, long bound)
{
    return pt_fds_close_kernel(first) || pt_fds_close_loop(first, bound);
}

#endif
