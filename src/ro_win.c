/* SPDX-License-Identifier: Apache-2.0 */
/* The Apache parent's side of the store owner on Windows, as ro_unix.c is
 * elsewhere. The work is in ro_windows.cpp, which knows nothing of Apache.
 *
 * The only restart there is a graceful one, and the server makes one, with its
 * settings read again, each time it needs another worker. So an owner lives
 * until the server stops, and settings that changed wait for that. */
#include "mod_stores.h"
#include "ro_windows.h"
#include "ap_mpm.h"
#include "http_core.h"
#include "http_log.h"
#include "apr_strings.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

APLOG_USE_MODULE(repcache);
#define RETAINED "repcache_owner"
#define PAGE_NAME "REPCACHE_PAGE"  /* tells a worker the name of the page */
#define PIPE "\\\\.\\pipe\\"
#define PIPE_LENGTH 9
#define ENDPOINT_MAX 200           /* a pipe's name can be a little longer */
#ifdef REPCACHE_STAND_IN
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
    test_layout = given ? given : RO_WIN_LAYOUT;
}
#define LAYOUT test_layout
#else
#define LAYOUT RO_WIN_LAYOUT
#define take_layout() ((void)0)
#endif

/* A worker reads the settings, too, and must start nothing. */
int hosting_parent(void) { return !getenv("AP_PARENT_PID"); }

static void say(void *arg, int error, const char *text) {
    ap_log_error(APLOG_MARK, error ? APLOG_ERR : APLOG_NOTICE, 0, (server_rec *)arg, "repcache: %s", text);
}
/* Runs before anything else of the configuration goes, because the supervisor
 * runs this module's code and logs to this configuration's log. */
static apr_status_t leave(void *arg) {
    ro_win *w = arg;
    if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_EXITING) ro_win_close(w);
    else ro_win_unwatch(w);
    return APR_SUCCESS;
}
/* Once for new settings, not at each reload of the same. */
static void warn_shared(server_rec *s) {
    ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, "repcache: the store owner and the request workers use one account, so a "
                 "worker that is taken over can disturb the owner; on Windows they cannot be separated, and the operator command "
                 "is open to every elevated administrator and to the system account");
}

int hosting_start(apr_pool_t *pconf, server_rec *s, ro_builder *b) {
    ro_win *w = ap_retained_data_get(RETAINED);
    const char *encoded;
    size_t length = 0;
    take_layout();
    if (!w && !b) return OK;
    if (w && w->layout != LAYOUT) {            /* that owner leaves with this process */
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store owner was started by another version of the module; hosts "
                     "that need a store answer 503 until the server is stopped and started");
        ro_win_setenv(PAGE_NAME, "");
        return OK;
    }
    if (!w) {
        w = ap_retained_data_create(RETAINED, sizeof *w);
        w->layout = LAYOUT;
    }
    if (!w->page) {
        if (!b) return OK;
        if (!ro_win_open(w)) {
            ap_log_error(APLOG_MARK, APLOG_CRIT, apr_get_os_error(), s, "repcache: no memory to share the stores' states; hosts "
                         "that need a store answer 503 until the next reload");
            ro_win_setenv(PAGE_NAME, "");
            return OK;                         /* the other hosts work */
        }
    }
    /* The MPM makes a worker's environment from what the C runtime of httpd
     * and libhttpd holds. This module can use another one, as a debug build
     * does, and then neither its own _putenv_s nor apr_env_set gets there. */
    if (!ro_win_setenv(PAGE_NAME, w->name))
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repcache: the workers cannot be told where the stores' states are; hosts that "
                     "need a store answer 503");
    apr_pool_pre_cleanup_register(pconf, w, leave);

    encoded = b ? ro_encoded(b, &length) : NULL;
    if (ro_win_lives(w, say, s)) {
        const int differs = !encoded || length != w->length || memcmp(encoded, w->encoded, length);
        ro_page_differs(w->page, differs);
        if (differs) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: the store settings changed; the owner keeps the old ones and its "
                         "records until the server is stopped and started");
            if (b) warn_shared(s);
        }
    } else {
        if (!b) {                              /* no store is left, so no owner may be started */
            ro_win_forget(w);
            return OK;
        }
        if (!encoded || !ro_win_settings(w, encoded, length, ro_leave_ms(b), ro_helper(b))) {
            ro_win_forget(w);
            ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repcache: the store settings cannot be handed to an owner; hosts that need "
                         "a store answer 503 until the next reload");
            return OK;
        }
        warn_shared(s);
        ro_win_launch(w, say, s);              /* the supervisor tries again when it fails */
    }
    if (!ro_win_watch(w, say, s))
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repcache: the store owner is not supervised until the next reload");
    return OK;
}

const ro_page *hosting_attach(apr_pool_t *pchild, server_rec *s) {
    const char *name;
    const ro_page *view;
    (void)pchild;
    if (hosting_parent()) {                    /* the single process mode */
        const ro_win *w = ap_retained_data_get(RETAINED);
        return w && w->layout == LAYOUT ? w->page : NULL;
    }
    name = getenv(PAGE_NAME);
    if (!name || !*name) return NULL;          /* no store, or the parent said why */
    if (!(view = ro_win_view(name)))
        ap_log_error(APLOG_MARK, APLOG_CRIT, apr_get_os_error(), s, "repcache: this worker cannot read the stores' states; hosts "
                     "that need a store answer 503");
    return view;
}
void hosting_hooks(apr_pool_t *pool) { (void)pool; }

const char *hosting_accounts(cmd_parms *cmd, ro_builder *b, const char *user, const char *operator_name) {
    (void)b; (void)user; (void)operator_name;
    return apr_psprintf(cmd->pool, "%s is not supported on Windows: the owner runs under the server's account, and the operator "
                        "command is for elevated administrators and the system account", cmd->cmd->name);
}

static int utf8(const char *text) { return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0) > 0; }
/* the endpoint, given or by default; NULL, or what is wrong with it */
static const char *resolve_endpoint(apr_pool_t *p, const ro_builder *b, const char **endpoint) {
    const char *name = ro_endpoint(b);
    if (!name) name = PIPE "repcache-store";
    /* The server reads two backslashes as one, so this is how it hands on a
     * name that was written the usual way. */
    if (!strncmp(name, PIPE + 1, PIPE_LENGTH - 1)) name = apr_pstrcat(p, "\\", name, NULL);
    if (strncmp(name, PIPE, PIPE_LENGTH) || !name[PIPE_LENGTH] || strchr(name + PIPE_LENGTH, '\\') || strlen(name) > ENDPOINT_MAX ||
        !utf8(name))
        return "RepCacheNodeEndpoint takes the name of a pipe, " PIPE "<name>, at most " APR_STRINGIFY(ENDPOINT_MAX)
               " bytes of UTF-8 without another backslash";
    *endpoint = name;
    return NULL;
}
const char *hosting_check(apr_pool_t *p, const ro_builder *b) {
    const char *endpoint, *helper = ro_helper(b);
    if (helper && (!utf8(helper) || strlen(helper) >= sizeof ((ro_win *)0)->helper / sizeof(wchar_t)))
        return "the RepCacheNodeHelper path is too long or not UTF-8";
    return resolve_endpoint(p, b, &endpoint);
}
const char *hosting_resolve(apr_pool_t *p, server_rec *s, ro_builder *b) {
    const char *endpoint, *error = resolve_endpoint(p, b, &endpoint);
    (void)s;
    if (error) return error;
    ro_accounts(b, "", 0, 0, 0, 0, 0, endpoint);
    return NULL;
}
