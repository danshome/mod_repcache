/* SPDX-License-Identifier: Apache-2.0 */
/* Store directives and the 503 gate. */
#include "mod_stores.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "apr_strings.h"

APLOG_USE_MODULE(repcache);
extern module AP_MODULE_DECLARE_DATA repcache_module;

typedef struct { const char *store; int client; } required;
#define HEALTH_PATHS 16           /* of one host, with the main server's; each request may be compared with all */
/* health: the paths, as const char *, that are admitted only while every required store serves */
typedef struct { apr_array_header_t *names; ro_need *needs; apr_array_header_t *health; } gate_config;

static ro_builder *builder;       /* this configuration pass; NULL when no store directive was read */
static const ro_page *page;       /* this worker's read-only view */

static apr_status_t forget(void *arg) {
    if (builder == arg) builder = NULL;
    ro_builder_free((ro_builder *)arg);
    return APR_SUCCESS;
}
static ro_builder *build(cmd_parms *cmd) {
    if (!builder) {
        builder = ro_builder_new();
        if (builder) apr_pool_cleanup_register(cmd->pool, builder, forget, apr_pool_cleanup_null);
    }
    return builder;
}
static const char *wrong(cmd_parms *cmd, const char *text) { return text ? apr_pstrdup(cmd->pool, text) : NULL; }

const char *stores_node(cmd_parms *cmd, void *unused, int argc, char *const argv[]) {
    const char *name = cmd->cmd->name, *error = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    const char *args[2];
    int i, relative;
    (void)unused;
    if (error) return error;
#ifndef _WIN32
    if (!strcmp(name, "RepCacheNodeHelper")) return "RepCacheNodeHelper is for Windows only";
    relative = !strcmp(name, "RepCacheNodeEndpoint");
#else
    relative = !strcmp(name, "RepCacheNodeHelper");         /* the endpoint is a pipe's name */
#endif
    if (!build(cmd)) return "out of memory";
    if (argc > 2) return apr_psprintf(cmd->pool, "%s takes at most two arguments", name);
    for (i = 0; i < argc; ++i) args[i] = argv[i];
    if (((relative || !strcmp(name, "RepCacheNodeLog")) && argc == 1) || (!strcmp(name, "RepCacheNodePeer") && argc == 2)) {
        const char **path = &args[argc-1];
        *path = ap_server_root_relative(cmd->pool, *path);
        if (!*path) return apr_psprintf(cmd->pool, "%s has an invalid path", name);
    }
    return wrong(cmd, ro_node_setting(builder, name, argc, args));
}

const char *stores_account(cmd_parms *cmd, void *unused, int argc, char *const argv[]) {
    const char *error = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    int user = !strcmp(cmd->cmd->name, "RepCacheNodeUser");
    (void)unused;
    if (error) return error;
    if (argc != 1) return apr_psprintf(cmd->pool, "%s takes one argument", cmd->cmd->name);
    if (!build(cmd)) return "out of memory";
    return hosting_accounts(cmd, builder, user ? argv[0] : NULL, user ? NULL : argv[0]);
}

/* directly, that is; sections such as <IfModule> are gone from the tree by now */
static int inside_store(cmd_parms *cmd) {
    return cmd->directive->parent && !strcasecmp(cmd->directive->parent->directive, "<RepCacheStore");
}
const char *stores_section(cmd_parms *cmd, void *config, const char *arg) {
    const char *end = ap_strrchr_c(arg, '>'), *error = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    const char *name, *at_end;
    (void)config;
    if (error) return error;
    if (inside_store(cmd)) return "<RepCacheStore> cannot be inside another one";
    if (!end || end[1]) return "<RepCacheStore takes a name and a closing >";
    if (!build(cmd)) return "out of memory";
    arg = apr_pstrmemdup(cmd->pool, arg, end - arg);
    name = ap_getword_conf(cmd->pool, &arg);
    if (*arg) return "<RepCacheStore> takes one name";
    if ((error = ro_store_begin(builder, name))) return wrong(cmd, error);
    error = ap_walk_config(cmd->directive->first_child, cmd, cmd->context);
    at_end = wrong(cmd, ro_store_end(builder));
    return error ? error : at_end;
}
const char *stores_setting(cmd_parms *cmd, void *unused, int argc, char *const argv[]) {
    (void)unused;
    if (!inside_store(cmd))
        return apr_psprintf(cmd->pool, "%s belongs inside <RepCacheStore>", cmd->cmd->name);
    return wrong(cmd, ro_store_setting(builder, cmd->cmd->name, argc, (const char *const *)argv));
}

/* The gate's setting is a per-directory one, read only from a server's
 * defaults, so create_config, merge_config and what they share stay as they
 * are. A host has its own names and health paths, and the main server's. */
void *stores_create_gate(apr_pool_t *pool, char *dir) {
    (void)dir;
    return apr_pcalloc(pool, sizeof(gate_config));
}
static apr_array_header_t *both(apr_pool_t *pool, apr_array_header_t *a, apr_array_header_t *b) {
    return !a ? b : !b ? a : apr_array_append(pool, a, b);
}
void *stores_merge_gate(apr_pool_t *pool, void *parent, void *child) {
    gate_config *a = parent, *b = child, *out;
    if (!a->names && !a->health) return b;
    if (!b->names && !b->health) return a;
    out = apr_pcalloc(pool, sizeof *out);
    out->names = both(pool, a->names, b->names);
    out->health = both(pool, a->health, b->health);
    return out;
}
const char *stores_require(cmd_parms *cmd, void *config, const char *store, const char *client) {
    gate_config *gate = config;
    required *r;
    const char *error = ap_check_cmd_context(cmd, NOT_IN_DIR_CONTEXT);
    if (error) return error;
    if (client && strcasecmp(client, "client")) return "RepCacheRequire takes a store and optionally the word client";
    if (!gate->names) gate->names = apr_array_make(cmd->pool, 2, sizeof(required));
    r = apr_array_push(gate->names);
    r->store = store;
    r->client = client != NULL;
    return NULL;
}
const char *stores_health(cmd_parms *cmd, void *config, const char *path) {
    gate_config *gate = config;
    const char *error = ap_check_cmd_context(cmd, NOT_IN_DIR_CONTEXT);
    if (error) return error;
    if ((error = ro_health_path(path))) return wrong(cmd, error);
    if (gate->health && gate->health->nelts >= HEALTH_PATHS)
        return "RepCacheHealthPath takes at most " APR_STRINGIFY(HEALTH_PATHS) " paths in one host";
    if (!gate->health) gate->health = apr_array_make(cmd->pool, 1, sizeof(const char *));
    APR_ARRAY_PUSH(gate->health, const char *) = path;
    return NULL;
}
static gate_config *gate_of(server_rec *s) { return ap_get_module_config(s->lookup_defaults, &repcache_module); }

/* where a host is in the settings, for a message */
static const char *place(apr_pool_t *pool, const server_rec *s) {
    if (!s->is_virtual) return "the main server";
    return apr_psprintf(pool, "the <VirtualHost> on line %u of %s", s->defn_line_number, s->defn_name ? s->defn_name : "the settings");
}
static int check(apr_pool_t *pconf, apr_pool_t *plog, apr_pool_t *ptemp, server_rec *main_server) {
    const char *error;
    server_rec *s;
    int i;
    (void)pconf; (void)plog;
    if (builder && ((error = ro_finish(builder)) || (error = hosting_check(ptemp, builder)))) {
        ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, NULL, "repcache: %s", error);
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    for (s = main_server; s; s = s->next) {
        gate_config *gate = gate_of(s);
        /* There no store would ever close it, and the load balancer would take
         * the page of a node that does not serve for a sign that it does. */
        if (gate && gate->health && !gate->names) {
            ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, NULL,
                         "repcache: %s has RepCacheHealthPath %s but requires no store; give RepCacheRequire there too",
                         place(ptemp, s), APR_ARRAY_IDX(gate->health, 0, const char *));
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        if (gate && gate->health && gate->health->nelts > HEALTH_PATHS) {
            ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, NULL,
                         "repcache: %s has %d health paths with those of the main server; at most " APR_STRINGIFY(HEALTH_PATHS)
                         " are taken", place(ptemp, s), gate->health->nelts);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        for (i = 0; gate && gate->names && i < gate->names->nelts; ++i) {
            const char *name = APR_ARRAY_IDX(gate->names, i, required).store;
            if (ro_has_store(builder, name)) continue;
            ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, NULL,
                         "repcache: RepCacheRequire names store %s, which is not defined", name);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    return OK;
}
static int post_config(apr_pool_t *pconf, apr_pool_t *plog, apr_pool_t *ptemp, server_rec *s) {
    const char *error, *name;
    unsigned i;
    (void)plog; (void)ptemp;
    if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_CREATE_PRE_CONFIG || !hosting_parent()) return OK;
    if (builder) {
        if ((error = hosting_resolve(pconf, s, builder))) {
            ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, s, "repcache: %s", error);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        for (i = 0; i < ro_stores(builder); ++i)
            if ((error = ro_store_problem(builder, i, &name)))
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "repcache: store %s will be failed: %s", name, error);
    }
    return hosting_start(pconf, s, builder);
}
static void child_init(apr_pool_t *pchild, server_rec *main_server) {
    server_rec *s;
    int i;
    page = hosting_attach(pchild, main_server);
    for (s = main_server; s; s = s->next) {
        gate_config *gate = gate_of(s);
        if (!gate || !gate->names || gate->needs) continue;
        gate->needs = apr_pcalloc(pchild, gate->names->nelts * sizeof *gate->needs);
        for (i = 0; i < gate->names->nelts; ++i) {
            const required *r = &APR_ARRAY_IDX(gate->names, i, required);
            ro_need_set(&gate->needs[i], page, r->store, r->client);
        }
    }
}
static int health_path(const gate_config *gate, const request_rec *r) {
    int i;
    for (i = 0; gate->health && r->uri && i < gate->health->nelts; ++i)
        if (!strcmp(r->uri, APR_ARRAY_IDX(gate->health, i, const char *))) return 1;
    return 0;
}
/* Before every other module's hook, so nothing of the host runs. It reads the
 * page and nothing else: no lock, no file, no call to the owner.
 *
 * What an admitted request leads to goes on, whatever the stores do next. A
 * redirect whose first request never came here is judged itself: that one was
 * refused while it was read, and the redirect is to the host's error page.
 *
 * A health path is compared with the path of the request before the core
 * decodes it or takes out dot segments. Apache has by then made leading
 * slashes one and, on Windows, turned a backslash into /. It is admitted only
 * while every store serves; one that drains closes it at once. */
static int gate(request_rec *r) {
    static char admitted;
    gate_config *gate = gate_of(r->server);
    request_rec *first = r;
    int open;
    if (!gate || !gate->names) return DECLINED;
    while (first->prev || first->main) first = first->prev ? first->prev : first->main;
    if (first != r && ap_get_module_config(first->request_config, &repcache_module) == &admitted) return DECLINED;
    open = gate->needs && page &&
           (health_path(gate, r) ? ro_healthy(page, gate->needs, gate->names->nelts) : ro_admits(page, gate->needs, gate->names->nelts));
    if (open) {
        ap_set_module_config(first->request_config,&repcache_module, &admitted);
        return DECLINED;
    }
    ap_custom_response(r, HTTP_SERVICE_UNAVAILABLE, "store not ready\n");
    return HTTP_SERVICE_UNAVAILABLE;
}
void stores_hooks(apr_pool_t *pool) {
    ap_hook_check_config(check, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_config(post_config, NULL, NULL, APR_HOOK_LAST);
    ap_hook_child_init(child_init, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_read_request(gate, NULL, NULL, APR_HOOK_REALLY_FIRST - 10);
    hosting_hooks(pool);
}
