/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MOD_STORES_H
#define MOD_STORES_H
#include "httpd.h"
#include "http_config.h"
#include "ro_host.h"

/* used by mod_repcache.c */
const char *stores_node(cmd_parms *, void *, int argc, char *const argv[]);
const char *stores_account(cmd_parms *, void *, int argc, char *const argv[]);
const char *stores_section(cmd_parms *, void *, const char *arg);
const char *stores_setting(cmd_parms *, void *, int argc, char *const argv[]);
const char *stores_require(cmd_parms *, void *gate, const char *store, const char *client);
const char *stores_health(cmd_parms *, void *gate, const char *path);
void *stores_create_gate(apr_pool_t *, char *dir);
void *stores_merge_gate(apr_pool_t *, void *parent, void *child);
void stores_hooks(apr_pool_t *);

#define STORES_NODE(name, help) AP_INIT_TAKE_ARGV(name, stores_node, NULL, RSRC_CONF, help),
#define STORES_STORE(name, help) AP_INIT_TAKE_ARGV(name, stores_setting, NULL, RSRC_CONF, help),
#define STORES_DIRECTIVES \
    STORES_NODE("RepCacheNode", "This node's number") \
    STORES_NODE("RepCacheNodePeer", "A peer's node number and enrollment directory") \
    STORES_NODE("RepCacheNodeSetting", "available or strict") \
    STORES_NODE("RepCacheNodeTiming", "A time bound and its milliseconds") \
    STORES_NODE("RepCacheNodeChunk", "Bytes of a link frame") \
    STORES_NODE("RepCacheNodeRotate", "Seconds before a link key is replaced") \
    STORES_NODE("RepCacheNodeLog", "File name prefix of the store owner's log") \
    STORES_NODE("RepCacheNodeEndpoint", "Where the operator command connects") \
    STORES_NODE("RepCacheNodeHelper", "The owner's executable (Windows)") \
    AP_INIT_TAKE_ARGV("RepCacheNodeUser", stores_account, NULL, RSRC_CONF, "The owner's account"), \
    AP_INIT_TAKE_ARGV("RepCacheNodeOperator", stores_account, NULL, RSRC_CONF, "The operator's account"), \
    AP_INIT_RAW_ARGS("<RepCacheStore", stores_section, NULL, RSRC_CONF, "A replicated store"), \
    STORES_STORE("RepCacheStoreBinding", "The identity a client must present") \
    STORES_STORE("RepCacheStoreClass", "A class name, its budget and its largest value") \
    STORES_STORE("RepCacheStoreContext", "An exact context name and its class") \
    STORES_STORE("RepCacheStoreDefault", "The class of every other context") \
    STORES_STORE("RepCacheStoreLimits", "The largest context and key") \
    STORES_STORE("RepCacheStoreLifetime", "The longest a record may live, in seconds") \
    STORES_STORE("RepCacheStoreRetention", "How long a delete is remembered, in seconds") \
    STORES_STORE("RepCacheStoreTolerance", "How far clocks may differ, in seconds") \
    STORES_STORE("RepCacheStoreGrace", "How long an expired record is held, in seconds") \
    STORES_STORE("RepCacheStoreLinkAllowance", "Memory for the links, in bytes") \
    AP_INIT_TAKE12("RepCacheRequire", stores_require, NULL, RSRC_CONF, "Answer 503 unless this store serves or still drains"), \
    AP_INIT_TAKE1("RepCacheHealthPath", stores_health, NULL, RSRC_CONF, \
                  "A path the load balancer checks: 503 unless every required store serves"),

/* one implementation for each platform: ro_unix.c and ro_win.c */
int hosting_parent(void);                                           /* false in a Windows worker, which reads the settings again */
int hosting_start(apr_pool_t *pconf, server_rec *, ro_builder *);   /* post_config, not in the first pass; builder may be NULL */
const ro_page *hosting_attach(apr_pool_t *pchild, server_rec *);    /* child_init; NULL when there is no page to read */
void hosting_hooks(apr_pool_t *);
const char *hosting_accounts(cmd_parms *, ro_builder *, const char *user, const char *operator_name);
const char *hosting_check(apr_pool_t *, const ro_builder *);         /* check_config, so also httpd -t: NULL, or why no start would take these settings */
const char *hosting_resolve(apr_pool_t *, server_rec *, ro_builder *);   /* before hosting_start: accounts and defaults */
#endif
