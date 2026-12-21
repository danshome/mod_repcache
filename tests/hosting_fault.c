/* SPDX-License-Identifier: Apache-2.0 */
/* Test only, Linux, preloaded into Apache by tests/hosting.py. While the file
 * <REPCACHE_FAULT>.fork exists, a fork asked for by mod_repcache fails. While
 * <REPCACHE_FAULT>.open exists, /dev/null cannot be opened by it, which ends
 * an owner before it runs its node. Apache's own calls are not touched, but
 * for one: the end of the process whose number is in <REPCACHE_FAULT>.wait is
 * kept from whoever waits for any child, as if other code had taken it.
 *
 * While <REPCACHE_FAULT>.looks exists, it gets one byte each time the module
 * looks after its owner. And there are three accounts that no system has:
 * repcache-plain, repcache-group0 with the group 0, and repcache-member0 that
 * is a member of it. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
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
pid_t waitpid(pid_t pid, int *status, int options) {
    pid_t (*real)(pid_t, int *, int) = (pid_t (*)(pid_t, int *, int))dlsym(RTLD_NEXT, "waitpid");
    const char *base = getenv("REPCACHE_FAULT");
    const pid_t got = real(pid, status, options);
    char path[512];
    FILE *file;
    long kept = 0;
    if (pid != -1 || got <= 0 || !base) return got;
    snprintf(path, sizeof path, "%s.wait", base);
    if (!(file = fopen(path, "r"))) return got;
    if (fscanf(file, "%ld", &kept) != 1) kept = 0;
    fclose(file);
    return got == (pid_t)kept ? 0 : got;
}
int waitid(idtype_t type, id_t id, siginfo_t *info, int options) {
    int (*real)(idtype_t, id_t, siginfo_t *, int) = (int (*)(idtype_t, id_t, siginfo_t *, int))dlsym(RTLD_NEXT, "waitid");
    if (fault("looks", __builtin_return_address(0))) {
        char path[512];
        FILE *file;
        snprintf(path, sizeof path, "%s.looks", getenv("REPCACHE_FAULT"));
        if ((file = fopen(path, "a"))) {
            fputc('x', file);
            fclose(file);
        }
    }
    return real(type, id, info, options);
}
struct passwd *getpwnam(const char *name) {
    struct passwd *(*real)(const char *) = (struct passwd *(*)(const char *))dlsym(RTLD_NEXT, "getpwnam");
    static struct passwd made;
    static char text[32];
    if (strcmp(name, "repcache-plain") && strcmp(name, "repcache-group0") && strcmp(name, "repcache-member0")) return real(name);
    snprintf(text, sizeof text, "%s", name);
    made.pw_name = text;
    made.pw_passwd = made.pw_gecos = "";
    made.pw_dir = made.pw_shell = "/";
    made.pw_uid = 12345;
    made.pw_gid = strcmp(name, "repcache-group0") ? 12345 : 0;
    return &made;
}
int getgrouplist(const char *user, gid_t group, gid_t *groups, int *count) {
    int (*real)(const char *, gid_t, gid_t *, int *) = (int (*)(const char *, gid_t, gid_t *, int *))dlsym(RTLD_NEXT, "getgrouplist");
    const int member = !strcmp(user, "repcache-member0"), size = *count;
    if (!member && strcmp(user, "repcache-plain") && strcmp(user, "repcache-group0")) return real(user, group, groups, count);
    *count = 1 + member;
    if (size < *count) return -1;
    groups[0] = group;
    if (member) groups[1] = 0;
    return *count;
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
