/* SPDX-License-Identifier: Apache-2.0 */
/* The Apache parent's side of the store owner on Linux and macOS: it resolves
 * the accounts and defaults, makes the shared page and starts the owner. */
#include "mod_stores.h"
#include "http_log.h"
#include "unixd.h"
#include "apr_general.h"
#include "apr_strings.h"
#include "apr_thread_proc.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

APLOG_USE_MODULE(repcache);
#define ENDPOINT_MAX 100           /* a socket address holds little more on some systems */
#define RETAINED "repcache_owner"
#define LAYOUT 0x52434f02u         /* raise it when this struct or ro::Page changes */
typedef struct {
    unsigned layout;               /* these three keep their place in every version, so */
    int live;                      /* that a later module can end an owner whose other */
    pid_t pid;                     /* fields it cannot read */
    apr_proc_t *proc;              /* in the process pool; pid is only ever that of a started owner */
    ro_page *page;                 /* the parent's writable view */
    const ro_page *view;           /* the view workers keep; its descriptor could not write */
    char *encoded;                 /* what the owner runs with; NULL when no owner is wanted */
    size_t length;
    pid_t parent;
    uint32_t leave_ms, epoch, early, log_failures;
    uint64_t started, delay, seen, seen_at;
    int noted, told;
} retained;

static retained *R;                /* looked up again after each load of the module */

/* Two views of one new piece of memory that has no name any more. */
static apr_status_t open_page(void) {
    unsigned char random[8];
    char name[32];                 /* macOS takes at most 31 bytes */
    void *rw = MAP_FAILED, *ro = MAP_FAILED;
    apr_status_t status;
    int a = -1, b, i;
    for (i = 0; i < 8 && a < 0; ++i) {
        if ((status = apr_generate_random_bytes(random, sizeof random))) return status;
        apr_snprintf(name, sizeof name, "/rcs_%02x%02x%02x%02x%02x%02x%02x%02x", random[0], random[1], random[2],
                     random[3], random[4], random[5], random[6], random[7]);
        a = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (a < 0 && errno != EEXIST) return errno;
    }
    if (a < 0) return EEXIST;
    b = shm_open(name, O_RDONLY, 0);
    status = b < 0 ? errno : APR_SUCCESS;
    shm_unlink(name);
    if (!status && ftruncate(a, (off_t)ro_page_bytes())) status = errno;
    if (!status) {
        rw = mmap(NULL, ro_page_bytes(), PROT_READ | PROT_WRITE, MAP_SHARED, a, 0);
        if (rw == MAP_FAILED) status = errno;
    }
    if (!status) {
        ro = mmap(NULL, ro_page_bytes(), PROT_READ, MAP_SHARED, b, 0);
        if (ro == MAP_FAILED) status = errno;
    }
    close(a);
    if (b >= 0) close(b);
    if (status) {
        if (rw != MAP_FAILED) munmap(rw, ro_page_bytes());
        return status;
    }
    R->page = rw;
    R->view = ro;
    return APR_SUCCESS;
}

static void start_owner(server_rec *s) {
    const uint32_t delay = 0;
    sigset_t all, before;
    apr_status_t status;
    pid_t pid;
    ro_page_no_owner(R->page, ++R->epoch);
    /* A signal for the child that comes before it has its own handlers waits. */
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &before);
    pid = fork();
    if (!pid) ro_owner_main(R->encoded, R->length, R->page, R->epoch, delay, (long)R->parent);
    status = errno;
    sigprocmask(SIG_SETMASK, &before, NULL);
    if (pid < 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, status, s, "repcache: the store owner cannot be started; hosts that need "
                     "a store answer 503 until the next reload");
        return;
    }
    R->started = ro_mono_ms();
    R->delay = delay;
    R->proc->pid = R->pid = pid;
    R->live = 1;
    if (!R->noted) {               /* APR's own code, so it outlives this module's; TERM, 3 s, KILL */
        apr_pool_note_subprocess(s->process->pool, R->proc, APR_KILL_AFTER_TIMEOUT);
        R->noted = 1;
    }
    ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, s, "repcache: store owner %" APR_PID_T_FMT
                 " started, epoch %u, delay %u ms", pid, R->epoch, delay);
}
/* A child that was waited for already is left alone: its number may be
 * another process's by now. */
static void end_process(pid_t pid, uint32_t ms) {
    const uint64_t begin = ro_mono_ms();
    int status, asked = 0, forced = 0;
    for (;;) {
        pid_t got = waitpid(pid, &status, WNOHANG);
        if (got == pid || (got < 0 && errno != EINTR)) return;
        if (!asked) {
            kill(pid, SIGTERM);
            asked = 1;
        } else if (!forced && ro_mono_ms() - begin > ms) {
            kill(pid, SIGKILL);
            forced = 1;
        }
        apr_sleep(apr_time_from_msec(20));
    }
}

int hosting_parent(void) { return 1; }
int hosting_start(apr_pool_t *pconf, server_rec *s, ro_builder *b) {
    const char *encoded;
    size_t length = 0;
    apr_status_t status;
    (void)pconf;
    R = ap_retained_data_get(RETAINED);
    if (R && R->layout != LAYOUT) {
        if (ap_unixd_mpm_get_retained_data()->was_graceful) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store owner was started by another version of the "
                         "module; hosts that need a store answer 503 until the server is restarted, not gracefully");
            R = NULL;
            return OK;
        }
        if (R->live) end_process(R->pid, 3400);     /* the longest leave: 2 * 1200 + 1000 */
        R->live = 0;
        R = NULL;
    }
    if (R ? R->live : !b) return OK;
    if (!R) {
        R = ap_retained_data_create(RETAINED, sizeof *R);
        R->layout = LAYOUT;
        R->proc = apr_pcalloc(s->process->pool, sizeof *R->proc);
    }
    free(R->encoded);
    R->encoded = NULL;
    if (R->page) ro_page_no_owner(R->page, R->epoch);
    if (!b) return OK;
    R->parent = getpid();
    if (!R->page && (status = open_page())) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, status, s, "repcache: no memory to share the stores' states; hosts that need a "
                     "store answer 503 until the next reload");
        return OK;                 /* the other hosts work */
    }
    encoded = ro_encoded(b, &length);
    if (!encoded || !ro_page_lay_out(R->page, encoded, length, R->epoch + 1) || !(R->encoded = malloc(length))) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, APR_ENOMEM, s, "repcache: no memory for the store settings; hosts that need a "
                     "store answer 503 until the next reload");
        return OK;
    }
    memcpy(R->encoded, encoded, length);
    R->length = length;
    R->leave_ms = ro_leave_ms(b);
    start_owner(s);
    return OK;
}
const ro_page *hosting_attach(apr_pool_t *pchild, server_rec *s) {
    (void)pchild; (void)s;
    if (!R || !R->page) return NULL;
    if (getpid() != R->parent) {   /* a worker; in the single process mode it is the parent */
        munmap((void *)R->page, ro_page_bytes());
        R->page = NULL;
    }
    return R->view;
}
void hosting_hooks(apr_pool_t *pool) { (void)pool; }

const char *hosting_accounts(cmd_parms *cmd, ro_builder *b, const char *user, const char *operator_name) {
    (void)b; (void)user; (void)operator_name;
    return apr_psprintf(cmd->pool, "%s is not supported yet", cmd->cmd->name);
}

/* The account an owner of this configuration runs under. */
typedef struct {
    uid_t uid;
    gid_t gid;
    const char *user;              /* empty when it has no name */
    uint32_t *groups;              /* all of them */
    size_t count;
} identity;
#ifdef __APPLE__
typedef int listed_group;          /* what getgrouplist writes */
#else
typedef gid_t listed_group;
#endif

/* The owner looks nothing up after the fork, so its groups are found here. */
static const char *find_groups(apr_pool_t *p, identity *who) {
    static const char unread[] = "the groups of the store owner's account cannot be read";
    int count = 0, i;
    who->groups = NULL;
    who->count = 0;
    if (geteuid()) {               /* the owner keeps the parent's */
        gid_t *own;
        if ((count = getgroups(0, NULL)) < 0) return unread;
        own = apr_palloc(p, (count + 1) * sizeof *own);
        if (count && (count = getgroups(count, own)) < 0) return unread;
        who->groups = apr_palloc(p, (count + 1) * sizeof *who->groups);
        for (i = 0; i < count; ++i) who->groups[i] = (uint32_t)own[i];
    } else if (*who->user) {
        const long most = sysconf(_SC_NGROUPS_MAX);
        listed_group *found;
        int size;
        for (size = 32;; size *= 2) {
            if (size > 65536) return unread;
            count = size;
            found = apr_palloc(p, size * sizeof *found);
            if (getgrouplist(who->user, who->gid, found, &count) >= 0) break;
        }
        if (most > 0 && count > most) count = (int)most;    /* no process can have more */
        who->groups = apr_palloc(p, (count + 1) * sizeof *who->groups);
        for (i = 0; i < count; ++i) who->groups[i] = (uint32_t)found[i];
    }
    who->count = (size_t)count;
    for (i = 0; i < count; ++i)
        if (!who->groups[i]) return "the store owner must not have group id 0, and its account is a member of that group";
    return NULL;
}
/* NULL, or why no owner may run under it: never as root, never in root's
 * group and never without an account. */
static const char *resolve_identity(apr_pool_t *p, identity *who) {
    who->uid = geteuid();
    who->gid = getegid();
    who->user = "";
    if (!who->uid) {
        const struct passwd *pw;
        who->uid = ap_unixd_config.user_id;
        who->gid = ap_unixd_config.group_id;
        if (!who->uid) return "the store owner must not be root, so User has to name another account";
        if (who->uid == (uid_t)-1) return "the store owner needs an account, so User has to be set";
        if (!who->gid) return "the store owner must not have group id 0, so Group has to name another group";
        if (who->gid == (gid_t)-1) return "the store owner needs a group, so Group has to be set";
        if (ap_unixd_config.user_name && *ap_unixd_config.user_name != '#') who->user = ap_unixd_config.user_name;
        else if ((pw = getpwuid(who->uid))) who->user = apr_pstrdup(p, pw->pw_name);
    }
    if (!who->gid) return "the store owner must not have group id 0, which is the group that starts the server";
    return find_groups(p, who);
}
/* the endpoint, given or by default; NULL, or what is wrong with it */
static const char *resolve_endpoint(apr_pool_t *p, const ro_builder *b, const char **endpoint) {
    *endpoint = ro_endpoint(b);
    if (!*endpoint) *endpoint = ap_runtime_dir_relative(p, "repcache-store.sock");
    if (!*endpoint) return "the runtime directory has an invalid path";
    if (strlen(*endpoint) > ENDPOINT_MAX)
        return "the RepCacheNodeEndpoint path must be at most " APR_STRINGIFY(ENDPOINT_MAX) " bytes";
    return NULL;
}
const char *hosting_check(apr_pool_t *p, const ro_builder *b) {
    const char *endpoint, *error = resolve_endpoint(p, b, &endpoint);
    identity who;
    return error ? error : resolve_identity(p, &who);
}
const char *hosting_resolve(apr_pool_t *p, server_rec *s, ro_builder *b) {
    const uid_t self = geteuid();
    const char *endpoint, *error;
    identity who;
    (void)s;
    if ((error = resolve_endpoint(p, b, &endpoint)) || (error = resolve_identity(p, &who))) return error;
    ro_accounts(b, who.user, who.uid, who.gid, self, 0, self != who.uid, endpoint);
    if (!self) ro_groups(b, who.groups, who.count);
    return NULL;
}
