/* SPDX-License-Identifier: Apache-2.0 */
#include "httpd.h"
#include "http_config.h"
#include "http_log.h"
#include "http_request.h"
#include "http_protocol.h"
#include "mod_rewrite.h"
#include "apr_strings.h"
#include "repcache.h"
#include "runtime.h"
#include <string.h>
#include <time.h>
#ifdef REPCACHE_STORES
#include "mod_stores.h"
#define STORES_GATE_CONFIG stores_create_gate,stores_merge_gate
#else
#define STORES_DIRECTIVES
#define STORES_GATE_CONFIG NULL,NULL
#endif

APLOG_USE_MODULE(repcache);
typedef struct {
    const char *name;
    rc_store *cache;
    const char *profile;
    const char *map;
    peer_runtime *peer;
    const char *prefix,*control;
} settings;

static void *create_config(apr_pool_t *pool, server_rec *server) {
    (void)server;
    return apr_pcalloc(pool, sizeof(settings));
}

static void *merge_config(apr_pool_t *pool, void *parent, void *child) {
    settings *cfg=child;
    (void)pool;
    return cfg->profile || cfg->name ? child : parent;
}

static const char *configure(cmd_parms *cmd, void *unused, const char *name) {
    (void)unused;
    settings *cfg = ap_get_module_config(cmd->server->module_config, &repcache_module);
    if (cfg->profile || cfg->name) return "Choose one cache backend per server";
    if (!*name || strlen(name)>12 || strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")!=strlen(name))
        return "RepCacheName requires 1-12 letters, digits or underscores";
    cfg->name = name;
    return NULL;
}

static const char *configure_peer(cmd_parms *cmd, void *unused, const char *directory) {
    (void)unused;
    settings *cfg = ap_get_module_config(cmd->server->module_config, &repcache_module);
    if (cfg->name || cfg->profile) return "Choose one cache backend per server";
    cfg->profile = ap_server_root_relative(cmd->pool,directory);
    if (!cfg->profile) return "RepCachePeer requires a valid enrollment directory";
    return NULL;
}

static char *run_map(request_rec *r,char *input) {
    settings *cfg=ap_get_module_config(r->server->module_config,&repcache_module);
    const char *reason;
    int code=0;
    size_t length=0;
    if (!cfg || !cfg->map || !ap_is_initial_req(r) || !input) return "E";
    while (length<=256 && input[length]) ++length;
    reason=length>256 ? "invalid" : peer_map(cfg->peer,input,&code);
    if (reason) {
        apr_table_setn(r->subprocess_env,"REPCACHE_STATUS","unavailable");
        apr_table_setn(r->subprocess_env,"REPCACHE_REASON",reason);
        return "E";
    }
    apr_table_unset(r->subprocess_env,"REPCACHE_REASON");
    apr_table_setn(r->subprocess_env,"REPCACHE_STATUS","replicated");
    return apr_psprintf(r->pool,"%d",code);
}

static const char *configure_map(cmd_parms *cmd,void *unused,const char *file) {
    settings *cfg=ap_get_module_config(cmd->server->module_config,&repcache_module);
    APR_OPTIONAL_FN_TYPE(ap_register_rewrite_mapfunc) *register_map =
        APR_RETRIEVE_OPTIONAL_FN(ap_register_rewrite_mapfunc);
    (void)unused;
    if (!cfg->profile || cfg->map) return "RepCacheMap requires a preceding RepCachePeer in this server";
    if (!register_map) return "Load mod_rewrite before RepCacheMap";
    cfg->map=ap_server_root_relative(cmd->pool,file);
    if (!peer_map_valid(cfg->map)) return "RepCacheMap cannot load the configured program";
    register_map("repcache",run_map);
    return NULL;
}

static const char *events(cmd_parms *cmd,void *unused,const char *prefix,const char *control) {
    settings *cfg=ap_get_module_config(cmd->server->module_config,&repcache_module);
    (void)unused;
    if (!cfg->profile || cfg->prefix) return "RepCacheEvents requires one preceding RepCachePeer";
    cfg->prefix=ap_server_root_relative(cmd->pool,prefix);
    cfg->control=ap_server_root_relative(cmd->pool,control);
    return cfg->prefix && cfg->control ? NULL : "Invalid RepCacheEvents paths";
}

static int register_version(apr_pool_t *pool,apr_pool_t *log,apr_pool_t *temp,server_rec *s) {
    (void)log; (void)temp; (void)s;
    ap_add_version_component(pool,"mod_repcache/" REPCACHE_VERSION);
    return OK;
}

static apr_status_t stop_peer(void *arg) {
    peer_stop((peer_runtime*)arg);
    return APR_SUCCESS;
}

static apr_status_t cleanup(void *arg) {
    rc_close_v1((rc_store *)arg);
    return APR_SUCCESS;
}

static void log_warning(void *server) {
    ap_log_error(APLOG_MARK,APLOG_ERR,0,(server_rec*)server,"repcache: event log unavailable");
}

static void child_init(apr_pool_t *pool, server_rec *server) {
    for (;server;server=server->next) {
        settings *cfg = ap_get_module_config(server->module_config, &repcache_module);
        if (!cfg || cfg->peer || cfg->cache) continue;
        if (cfg->profile) {
            cfg->peer=peer_start(cfg->profile,cfg->map,cfg->prefix,cfg->control,log_warning,server);
            if (cfg->peer) {
                ap_log_error(APLOG_MARK,APLOG_INFO,0,server,"peer worker initialized");
                apr_pool_cleanup_register(pool,cfg->peer,stop_peer,apr_pool_cleanup_null);
            } else
                ap_log_error(APLOG_MARK,APLOG_ERR,0,server,"repcache: peer enrollment unavailable");
            continue;
        }
        if (!cfg->name) continue;
        cfg->cache = rc_open_v1(cfg->name);
        if (cfg->cache)
            apr_pool_cleanup_register(pool,cfg->cache,cleanup,apr_pool_cleanup_null);
        else
            ap_log_error(APLOG_MARK,APLOG_ERR,0,server,"repcache: storage unavailable");
    }
}

/* Only trusted server configuration should populate the input. No HTTP
 * endpoint or client-controlled cache command is registered. */
static int observe(request_rec *r) {
    settings *cfg = ap_get_module_config(r->server->module_config,&repcache_module);
    const char *key,*context,*lookup;
    rc_record *record;
    int result;
    if (!cfg || (!cfg->name && !cfg->profile) || !ap_is_initial_req(r)) return DECLINED;
    if (cfg->profile) {
        const char *probe=apr_table_get(r->subprocess_env,"REPCACHE_PROBE");
        if (probe && !strcmp(probe,"1")) {
            uint64_t sequence=0,entries=0,age=0;
            int up=peer_health(cfg->peer,&sequence,&entries,&age);
            apr_table_setn(r->subprocess_env,"REPCACHE_HEALTH",up?"ready":"unavailable");
            if (up) {
                apr_table_setn(r->subprocess_env,"REPCACHE_SEQUENCE",apr_psprintf(r->pool,
                    "%" APR_UINT64_T_FMT,(apr_uint64_t)sequence));
                apr_table_setn(r->subprocess_env,"REPCACHE_ENTRIES",apr_psprintf(r->pool,
                    "%" APR_UINT64_T_FMT,(apr_uint64_t)entries));
                apr_table_setn(r->subprocess_env,"REPCACHE_ACK_MS",apr_psprintf(r->pool,
                    "%" APR_UINT64_T_FMT,(apr_uint64_t)age));
            }
        }
    }
    if (cfg->map) return DECLINED;
    key = apr_table_get(r->subprocess_env,"REPCACHE_KEY");
    if (!key) return DECLINED;
    context=apr_table_get(r->subprocess_env,"REPCACHE_CONTEXT");
    lookup=apr_table_get(r->subprocess_env,"REPCACHE_LOOKUP");
    apr_table_unset(r->subprocess_env,"REPCACHE_COUNT");
    apr_table_unset(r->subprocess_env,"REPCACHE_SOURCES");
    apr_table_unset(r->subprocess_env,"REPCACHE_CONTEXTS");
    apr_table_unset(r->subprocess_env,"REPCACHE_REASON");
    apr_table_setn(r->subprocess_env,"REPCACHE_STATUS","unavailable");
    if (strlen(key)!=64 || strspn(key,"0123456789abcdef")!=64 ||
        (lookup && (strcmp(lookup,"1") || context)) ||
        (context && (strlen(context)!=64 || strspn(context,"0123456789abcdef")!=64)) ||
        (!cfg->profile && (lookup || context))) {
        apr_table_setn(r->subprocess_env,"REPCACHE_REASON","invalid");
        return DECLINED;
    }
    if (cfg->profile) {
        uint64_t count=0;
        unsigned sources=0,contexts=0;
        const char *reason=peer_observe(cfg->peer,key,context,lookup!=NULL,&count,&sources,&contexts);
        if (!reason) {
            apr_table_setn(r->subprocess_env,"REPCACHE_COUNT",apr_psprintf(r->pool,
                "%" APR_UINT64_T_FMT,(apr_uint64_t)count));
            apr_table_setn(r->subprocess_env,"REPCACHE_SOURCES",sources==3?"2":sources?"1":"0");
            apr_table_setn(r->subprocess_env,"REPCACHE_CONTEXTS",contexts==2?"2":contexts?"1":"0");
            apr_table_setn(r->subprocess_env,"REPCACHE_STATUS","replicated");
        } else apr_table_setn(r->subprocess_env,"REPCACHE_REASON",reason);
        return DECLINED;
    }
    if (!cfg->cache) return DECLINED;
    record = apr_palloc(r->pool,sizeof(*record));
    result = rc_apply_v1(cfg->cache,RC_INCREMENT,"observations",key,NULL,time(NULL)+3600,0,record);
    if (result>0) {
        apr_table_setn(r->subprocess_env,"REPCACHE_COUNT",record->data);
        apr_table_setn(r->subprocess_env,"REPCACHE_STATUS","local");
    }
    return DECLINED;
}

static const command_rec directives[] = {
    AP_INIT_TAKE2("RepCacheEvents",events,NULL,RSRC_CONF,"Event file prefix and level file"),
    AP_INIT_TAKE1("RepCacheName",configure,NULL,RSRC_CONF,"Local cache name"),
    AP_INIT_TAKE1("RepCachePeer",configure_peer,NULL,RSRC_CONF,"Enrolled peer directory"),
    AP_INIT_TAKE1("RepCacheMap",configure_map,NULL,RSRC_CONF,"Local map program for int:repcache"),
    STORES_DIRECTIVES
    {NULL}
};
static void hooks(apr_pool_t *pool) {
    (void)pool;
    ap_hook_post_config(register_version,NULL,NULL,APR_HOOK_MIDDLE);
    ap_hook_child_init(child_init,NULL,NULL,APR_HOOK_MIDDLE);
    ap_hook_post_read_request(observe,NULL,NULL,APR_HOOK_LAST);
#ifdef REPCACHE_STORES
    stores_hooks(pool);
#endif
}
module AP_MODULE_DECLARE_DATA repcache_module = {
    STANDARD20_MODULE_STUFF, STORES_GATE_CONFIG,create_config,merge_config,directives,hooks
};
