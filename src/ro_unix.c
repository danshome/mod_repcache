/* SPDX-License-Identifier: Apache-2.0 */
/* The Apache parent's side of the store owner on Linux and macOS: it resolves
 * the accounts and defaults, makes the shared page and starts, watches and
 * stops the owner. */
#include "mod_stores.h"
#include "ap_mpm.h"
#include "http_core.h"
#include "http_log.h"
#include "mpm_common.h"
#include "unixd.h"
#include "apr_general.h"
#include "apr_strings.h"
#include "apr_thread_proc.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/vm_inherit.h>
#endif

APLOG_USE_MODULE(repcache);
#define ENDPOINT_MAX 100           /* a socket address holds little more on some systems */
#define RETAINED "repcache_owner"
#define THIS_LAYOUT 0x52434f06u    /* raise it when this struct or ro::Page changes */
#define LEAVE_MS 3400              /* the longest leave of any version's owner: 2 * 1200 + 1000 */
#define HUNG_MS 30000
#define AGAIN_MS 10000             /* two looks at an old heartbeat must be this far apart */
#ifdef REPCACHE_STAND_IN           /* a test of what follows need not run for a minute */
static uint64_t steady_ms(void) {
    const char *given = getenv("REPCACHE_STAND_IN_STEADY_MS");
    return given ? strtoull(given, NULL, 10) : 60000;
}
#define STEADY_MS steady_ms()
/* A test runs this build as another version of the module: while the file that
 * REPCACHE_STAND_IN_LAYOUT names holds a number, a configuration takes that
 * one for its layout. */
static unsigned test_layout;
static void take_layout(void) {
    const char *name = getenv("REPCACHE_STAND_IN_LAYOUT");
    FILE *file = name ? fopen(name, "r") : NULL;
    unsigned given = 0;
    if (file) {
        if (fscanf(file, "%x", &given) != 1) given = 0;
        fclose(file);
    }
    test_layout = given ? given : THIS_LAYOUT;
}
#define LAYOUT test_layout
#else
#define STEADY_MS 60000            /* an owner that ran this long did not fail at its start */
#define LAYOUT THIS_LAYOUT
#define take_layout() ((void)0)
#endif
typedef struct {
    unsigned layout;               /* these three keep their place in every version, so */
    int live;                      /* that a later module can end an owner whose other */
    pid_t pid;                     /* fields it cannot read */
    apr_proc_t *proc;              /* in the process pool; pid is only ever that of a started owner */
    ro_page *page;                 /* the parent's writable view */
    int withheld;                  /* other children than the owner do not get that view */
    const ro_page *view;           /* the view workers keep; its descriptor could not write */
    char *encoded;                 /* what the owner runs with; NULL when no owner is wanted */
    size_t length;
    pid_t parent;
    uint32_t leave_ms, epoch;
    uint32_t early;                /* owners that died in a row, none of them after a long run */
    uint32_t log_failures;         /* the last number seen, of this owner */
    uint64_t started, delay;       /* of the last owner */
    uint64_t old, old_at;          /* a heartbeat that was too old and when that was first seen; 0 for none */
    int noted, told;               /* proc is known to the pool; the failure to start one was logged */
    int handover;                  /* where the last owner takes an endpoint that the parent opens; -1 for none */
    int sent;                      /* such an endpoint, until the owner has taken it; -1 for none */
} retained;

static retained *R;                /* looked up again after each load of the module */
static apr_pool_t *conf;           /* these two are the configuration's */
static server_rec *server;
static pid_t parent;               /* the process that read this configuration */

typedef struct {
    uid_t uid;
    gid_t gid;
    const char *name;
} account;
static const account *named_owner, *named_operator;    /* by this configuration's directives, or NULL */
static int shared_owner, shared_operator;              /* whether the request workers have that account, too */

/* Whether children forked from now on get the parent's writable view. Only the
 * owner should: the parent also forks workers and other modules' daemons.
 * False when it could not be arranged.
 *
 * A system with neither call has no such means. There every child gets the
 * view: a worker gives it up when it starts, another module's daemon keeps it. */
static int offer_page(void *view, int offered) {
#if defined(MADV_DONTFORK) && defined(MADV_DOFORK)
    return !madvise(view, ro_page_bytes(), offered ? MADV_DOFORK : MADV_DONTFORK);
#elif defined(__APPLE__)
    return !minherit(view, ro_page_bytes(), offered ? VM_INHERIT_SHARE : VM_INHERIT_NONE);
#else
    (void)view;
    return offered;
#endif
}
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
    R->withheld = offer_page(rw, 0);
    return APR_SUCCESS;
}

static void maintain(int reason, void *data, apr_wait_t status);
/* For one configuration, and again in the next. Never in the process pool,
 * which outlives this module's code. */
static void watch(void) { apr_proc_other_child_register(R->proc, maintain, R->proc, NULL, conf); }

/* Once the owner has the endpoint nobody else may hold it, so that it ends
 * with the owner. */
static void let_go(retained *r) {
    if (r->sent >= 0) close(r->sent);
    r->sent = -1;
}
static void let_go_when_taken(retained *r) {
    if (r->sent >= 0 && ro_endpoint_taken(r->handover)) let_go(r);
}
static void end_handover(retained *r) {
    let_go(r);
    if (r->handover >= 0) close(r->handover);
    r->handover = -1;
}
/* The owner's end of a new handover, or -1. Only an owner that gives up root
 * needs one, and only the monitor hook uses it, which a server that is one
 * process never runs. */
static int open_handover(void) {
    int ends[2];
    end_handover(R);
    if (geteuid() || ap_exists_config_define("DEBUG") || ap_exists_config_define("ONE_PROCESS")) return -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends)) return -1;
    fcntl(ends[0], F_SETFD, FD_CLOEXEC);
    fcntl(ends[1], F_SETFD, FD_CLOEXEC);
    R->handover = ends[0];
    return ends[1];
}

static void start_owner(void) {
    int owners_end;
    uint32_t delay = 0;
    sigset_t all, before;
    apr_status_t status;
    pid_t pid;
    if (R->started && ro_mono_ms() >= R->started + R->delay + STEADY_MS) R->early = 0;
    if (R->early) delay = R->early > 5 ? 30000 : 1000u << (R->early - 1);
    ro_page_no_owner(R->page, ++R->epoch);
    owners_end = open_handover();
    /* A signal for the child that comes before it has its own handlers waits. */
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &before);
    pid = offer_page(R->page, 1) ? fork() : -1;
    if (!pid) ro_owner_main(R->encoded, R->length, R->page, R->epoch, delay, (long)R->parent, owners_end);
    status = errno;
    if (owners_end >= 0) close(owners_end);
    R->withheld = offer_page(R->page, 0);
    sigprocmask(SIG_SETMASK, &before, NULL);
    if (pid < 0) {                 /* the monitor hook tries again */
        if (!R->told)
            ap_log_error(APLOG_MARK, APLOG_CRIT, status, server, "repcache: the store owner cannot be started; hosts that need "
                         "a store answer 503 while the server goes on trying");
        R->told = 1;
        return;
    }
    R->told = 0;
    R->started = ro_mono_ms();
    R->delay = delay;
    R->old = R->old_at = 0;
    R->log_failures = 0;
    R->proc->pid = R->pid = pid;
    R->live = 1;
    if (!R->noted) {               /* APR's own code, so it outlives this module's; TERM, 3 s, KILL */
        apr_pool_note_subprocess(server->process->pool, R->proc, APR_KILL_AFTER_TIMEOUT);
        R->noted = 1;
    }
    ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, server, "repcache: store owner %" APR_PID_T_FMT
                 " started, epoch %u, delay %u ms", pid, R->epoch, delay);
    watch();
}
static int stopping(void) {
    int state = AP_MPMQ_RUNNING;
    ap_mpm_query(AP_MPMQ_MPM_STATE, &state);
    return state == AP_MPMQ_STOPPING;
}
static void maintain(int reason, void *data, apr_wait_t status) {
    if (reason != APR_OC_REASON_DEATH && reason != APR_OC_REASON_LOST) return;
    R->live = 0;
    ro_page_no_owner(R->page, R->epoch);
    apr_proc_other_child_unregister(data);      /* comes back here with UNREGISTER */
    ++R->early;
    ap_log_error(APLOG_MARK, APLOG_ERR, 0, server, "repcache: store owner %" APR_PID_T_FMT
                 " ended with status %d; its records are gone from this node", R->pid, (int)status);
    if (!stopping()) start_owner();
}
/* Whether the owner ended and its status was taken without a word to this
 * module, as when a configuration without the module was in force. It is no
 * child any more then, and its number may be another process's. One that ended
 * and was not waited for is left to the watch. */
static int gone(void) {
    siginfo_t info;
    return waitid(P_PID, (id_t)R->pid, &info, WEXITED | WNOHANG | WNOWAIT) && errno == ECHILD;
}
static void bury(server_rec *s) {
    R->live = 0;
    ro_page_no_owner(R->page, R->epoch);
    ++R->early;
    ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: store owner %" APR_PID_T_FMT
                 " ended unseen; its records are gone from this node", R->pid);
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
static void end_owner(retained *r) {
    if (r->live) end_process(r->pid, r->layout == LAYOUT ? r->leave_ms + 1000u : LEAVE_MS);
    r->live = 0;
    if (r->layout == LAYOUT) end_handover(r);
}
/* When a configuration goes, because the next one may not have this module. An
 * owner outlives a graceful reload and nothing else. At the end of the server
 * APR ends it, and httpd's own record of the restart is gone by then.
 *
 * It belongs to the configuration's pool and runs before the module is
 * unloaded, which is a cleanup of the same pool from before the settings were
 * read. Nothing may be logged any more. The retained data is looked up,
 * because it can be another version's. */
static apr_status_t configuration_goes(void *unused) {
    retained *r;
    (void)unused;
    if (getpid() != parent || ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_EXITING) return APR_SUCCESS;
    if (!(r = ap_retained_data_get(RETAINED))) return APR_SUCCESS;
    if (!ap_unixd_mpm_get_retained_data()->was_graceful) end_owner(r);
    else if (r->layout == LAYOUT) let_go_when_taken(r);    /* before other modules fork their daemons */
    return APR_SUCCESS;
}

/* Once for new settings, not at each reload of the same. */
static void warn_shared(server_rec *s) {
    if (shared_owner)
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, "repcache: the store owner and the request workers use one account, so a "
                     "worker that is taken over can disturb the owner; RepCacheNodeUser separates them in a server that is "
                     "started as root");
    if (shared_operator)
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, "repcache: the operator command and the request workers use one account, so "
                     "a worker that is taken over can use the command; RepCacheNodeOperator separates them in a server that is "
                     "started as root");
}

int hosting_parent(void) { return 1; }
int hosting_start(apr_pool_t *pconf, server_rec *s, ro_builder *b) {
    const int graceful = ap_unixd_mpm_get_retained_data()->was_graceful;
    const char *encoded;
    size_t length = 0;
    apr_status_t status;
    conf = pconf;
    server = s;
    parent = getpid();
    take_layout();
    R = ap_retained_data_get(RETAINED);
    if (!R && !b) return OK;
    apr_pool_cleanup_register(pconf, NULL, configuration_goes, apr_pool_cleanup_null);
    if (R && R->layout != LAYOUT) {
        if (graceful) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store owner was started by another version of the "
                         "module; hosts that need a store answer 503 until the server is restarted, not gracefully");
            R = NULL;
            return OK;
        }
        end_owner(R);
        R = NULL;
        if (!b) return OK;
    }
    if (!R) {
        R = ap_retained_data_create(RETAINED, sizeof *R);
        R->layout = LAYOUT;
        R->handover = R->sent = -1;
        R->proc = apr_pcalloc(s->process->pool, sizeof *R->proc);
    }
    R->parent = parent;
    if (!graceful) {               /* one that lived on while a configuration did not have the module */
        end_owner(R);
        R->early = 0;
    }
    encoded = b ? ro_encoded(b, &length) : NULL;
    if (R->live && gone()) bury(s);
    if (R->live) {                 /* it may have died just now, which the watch reports then */
        const int differs = !encoded || length != R->length || memcmp(encoded, R->encoded, length);
        ro_page_differs(R->page, differs);
        if (differs) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store settings changed; the owner keeps the old ones "
                         "and its records until the server is restarted, not gracefully%s",
                         b && ro_accounts_differ(b, R->encoded, R->length)
                         ? "; the accounts changed too, and until then the old operator account keeps its access" : "");
            if (b) warn_shared(s);
        }
        watch();
        return OK;
    }
    free(R->encoded);              /* also when no store is left: no owner may be started then */
    R->encoded = NULL;
    if (R->page) ro_page_no_owner(R->page, R->epoch);
    if (!b) return OK;
    if (!R->page && (status = open_page())) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, status, s, "repcache: no memory to share the stores' states; hosts that need a "
                     "store answer 503 until the next reload");
        return OK;                 /* the other hosts work */
    }
    if (!encoded || !ro_page_lay_out(R->page, encoded, length, R->epoch + 1) || !(R->encoded = malloc(length))) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, APR_ENOMEM, s, "repcache: no memory for the store settings; hosts that need a "
                     "store answer 503 until the next reload");
        return OK;
    }
    memcpy(R->encoded, encoded, length);
    R->length = length;
    R->leave_ms = ro_leave_ms(b);
    warn_shared(s);
    start_owner();
    return OK;
}

/* About every 10 seconds, in the parent. */
static int monitor(apr_pool_t *p, server_rec *s) {
    uint64_t now, seen;
    uint32_t failures;
    (void)p;
    if (!R || !R->encoded || stopping()) return DECLINED;
    if (R->live && gone()) {       /* never signal its number */
        apr_proc_other_child_unregister(R->proc);
        bury(s);
    }
    if (!R->live) {                /* that, or the last start failed */
        start_owner();
        return DECLINED;
    }
    now = ro_mono_ms();
    seen = ro_page_beat(R->page);
    if (!seen) seen = R->started + R->delay;
    /* An owner that shows no life holds nothing anybody can read, so ending it
     * loses nothing more. The same heartbeat has to be too old at two looks,
     * because after the machine was paused the first one can come before the
     * owner had a turn. A look from before the pause does not count. */
    if (now <= seen + HUNG_MS) {
        R->old_at = 0;
    } else if (!R->old_at || seen != R->old) {
        R->old = seen;
        R->old_at = now;
    } else if (now >= R->old_at + AGAIN_MS) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: store owner %" APR_PID_T_FMT " shows no life, ending it", R->pid);
        kill(R->pid, SIGKILL);     /* maintain does the rest */
    }
    failures = ro_page_log_failures(R->page);
    if (failures > R->log_failures)
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store owner cannot write its log");
    R->log_failures = failures;
    /* Its path was not free when the owner started, for example because the
     * server before this one was still ending. */
    let_go_when_taken(R);
    if (R->handover >= 0 && R->sent < 0 && ro_page_wants_endpoint(R->page))
        R->sent = ro_endpoint_give(R->encoded, R->length, R->handover);
    return DECLINED;
}
const ro_page *hosting_attach(apr_pool_t *pchild, server_rec *s) {
    (void)pchild; (void)s;
    if (!R || !R->page) return NULL;
    if (getpid() != R->parent) {   /* a worker; in the single process mode it is the parent */
        /* What was withheld is not there, and its address may be in use again. */
        if (!R->withheld) munmap((void *)R->page, ro_page_bytes());
        R->page = NULL;
        end_handover(R);
    }
    return R->view;
}
/* Before the directives are read: one that was removed must not linger. */
static int forget_accounts(apr_pool_t *pconf, apr_pool_t *plog, apr_pool_t *ptemp) {
    (void)pconf; (void)plog; (void)ptemp;
    named_owner = named_operator = NULL;
    return OK;
}
void hosting_hooks(apr_pool_t *pool) {
    (void)pool;
    ap_hook_pre_config(forget_accounts, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_monitor(monitor, NULL, NULL, APR_HOOK_MIDDLE);
}

/* A name, or # and the decimal user id of an existing account. */
static const account *find_account(apr_pool_t *p, const char *name) {
    const struct passwd *pw;
    account *found;
    if (*name == '#') {
        unsigned long long id = 0;
        const char *c = name + 1;
        if (!*c) return NULL;
        for (; *c; ++c) {
            if (*c < '0' || *c > '9') return NULL;
            id = id * 10 + (unsigned)(*c - '0');
            if (id >= UINT32_MAX) return NULL;     /* that one means no account */
        }
        pw = getpwuid((uid_t)id);
    } else {
        pw = getpwnam(name);
    }
    if (!pw || pw->pw_uid == (uid_t)-1) return NULL;
    found = apr_palloc(p, sizeof *found);
    found->uid = pw->pw_uid;
    found->gid = pw->pw_gid;
    found->name = apr_pstrdup(p, pw->pw_name);
    return found;
}
const char *hosting_accounts(cmd_parms *cmd, ro_builder *b, const char *user, const char *operator_name) {
    const char *name = user ? user : operator_name;
    const account **named = user ? &named_owner : &named_operator, *found;
    (void)b;
    if (*named) return apr_psprintf(cmd->pool, "%s is given twice", cmd->cmd->name);
    if (!(found = find_account(cmd->pool, name))) return apr_psprintf(cmd->pool, "%s: no account %s", cmd->cmd->name, name);
    if (user && !found->uid && !geteuid()) return "RepCacheNodeUser must not be root";
    *named = found;
    return NULL;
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
    if (who->uid) {
        if (named_owner && named_owner->uid != who->uid)
            return "RepCacheNodeUser names another account, which needs a server that is started as root";
    } else if (named_owner) {      /* with its own groups; Group is for the workers */
        who->uid = named_owner->uid;
        who->gid = named_owner->gid;
        who->user = named_owner->name;
        if (!who->uid) return "RepCacheNodeUser must not be root";
        if (!who->gid) return "the store owner must not have group id 0, which is the group of the RepCacheNodeUser account";
        if (who->gid == (gid_t)-1) return "the store owner needs a group, and the RepCacheNodeUser account has none";
    } else {
        const struct passwd *pw;
        who->uid = ap_unixd_config.user_id;
        who->gid = ap_unixd_config.group_id;
        if (!who->uid) return "RepCacheNodeUser must not be root, and neither must User when it is not given";
        if (who->uid == (uid_t)-1) return "the store owner needs an account, so RepCacheNodeUser or User has to be set";
        if (!who->gid) return "the store owner must not have group id 0, so Group has to name another group";
        if (who->gid == (gid_t)-1) return "the store owner needs a group, so RepCacheNodeUser or Group has to be set";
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
    const char *endpoint, *error;
    identity who;
    if (!ro_any(b)) return "RepCacheNodeUser and RepCacheNodeOperator need RepCacheNode";    /* nothing else was read */
    /* The socket stays the starting account's, so nobody else could open it. */
    if (geteuid() && named_operator && named_operator->uid != geteuid())
        return "RepCacheNodeOperator names another account, which needs a server that is started as root";
    error = resolve_endpoint(p, b, &endpoint);
    return error ? error : resolve_identity(p, &who);
}
const char *hosting_resolve(apr_pool_t *p, server_rec *s, ro_builder *b) {
    const uid_t self = geteuid(), worker = self ? self : ap_unixd_config.user_id;
    const uid_t operator_uid = named_operator ? named_operator->uid : self;
    const char *endpoint, *error;
    identity who;
    (void)s;
    if ((error = resolve_endpoint(p, b, &endpoint)) || (error = resolve_identity(p, &who))) return error;
    shared_owner = who.uid == worker;
    shared_operator = operator_uid == worker;
    ro_accounts(b, who.user, who.uid, who.gid, operator_uid, !shared_owner, !shared_operator && operator_uid != who.uid, endpoint);
    if (!self) ro_groups(b, who.groups, who.count);
    return NULL;
}
