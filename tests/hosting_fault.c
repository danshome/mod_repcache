/* SPDX-License-Identifier: Apache-2.0 */
/* Test only, Linux, preloaded into Apache by tests/hosting.py. While the file
 * <REPCACHE_FAULT>.fork exists, a fork asked for by mod_repcache fails. While
 * <REPCACHE_FAULT>.open exists, /dev/null cannot be opened by it, which ends
 * an owner before it runs its node. Apache's own calls are not touched. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static int fault(const char *what, const void *caller) {
    const char *base = getenv("REPCACHE_FAULT");
    char path[512];
    Dl_info from;
    if (!base || !dladdr(caller, &from) || !from.dli_fname || !strstr(from.dli_fname, "mod_repcache.so")) return 0;
    snprintf(path, sizeof path, "%s.%s", base, what);
    return access(path, F_OK) == 0;
}
pid_t fork(void) {
    pid_t (*real)(void) = (pid_t (*)(void))dlsym(RTLD_NEXT, "fork");
    if (fault("fork", __builtin_return_address(0))) { errno = EAGAIN; return -1; }
    return real();
}
static int opened(const char *name, const char *path, int flags, mode_t mode, const void *caller) {
    int (*real)(const char *, int, ...) = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, name);
    if (!strcmp(path, "/dev/null") && fault("open", caller)) { errno = EMFILE; return -1; }
    return real(path, flags, mode);
}
static int makes(int flags) { return (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE; }
int open(const char *path, int flags, ...) {
    va_list more;
    mode_t mode = 0;
    va_start(more, flags);
    if (makes(flags)) mode = va_arg(more, mode_t);
    va_end(more);
    return opened("open", path, flags, mode, __builtin_return_address(0));
}
int open64(const char *path, int flags, ...) {
    va_list more;
    mode_t mode = 0;
    va_start(more, flags);
    if (makes(flags)) mode = va_arg(more, mode_t);
    va_end(more);
    return opened("open64", path, flags, mode, __builtin_return_address(0));
}
