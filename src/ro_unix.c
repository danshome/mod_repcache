/* SPDX-License-Identifier: Apache-2.0 */
/* The Apache parent's side of the store owner on Linux and macOS. It resolves
 * the accounts and defaults; no owner is started yet, so every gate stays shut. */
#include "mod_stores.h"
#include "unixd.h"
#include "apr_strings.h"
#include <string.h>
#include <unistd.h>

#define ENDPOINT_MAX 100           /* a socket address holds little more on some systems */

int hosting_parent(void) { return 1; }
int hosting_start(apr_pool_t *pconf, server_rec *s, ro_builder *b) {
    (void)pconf; (void)s; (void)b;
    return OK;
}
const ro_page *hosting_attach(apr_pool_t *pchild, server_rec *s) {
    (void)pchild; (void)s;
    return NULL;
}
void hosting_hooks(apr_pool_t *pool) { (void)pool; }

const char *hosting_accounts(cmd_parms *cmd, ro_builder *b, const char *user, const char *operator_name) {
    (void)b; (void)user; (void)operator_name;
    return apr_psprintf(cmd->pool, "%s is not supported yet", cmd->cmd->name);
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
    const char *endpoint;
    return resolve_endpoint(p, b, &endpoint);
}
const char *hosting_resolve(apr_pool_t *p, server_rec *s, ro_builder *b) {
    const uid_t self = geteuid();
    const char *user = "", *endpoint, *error;
    uid_t uid = self;
    gid_t gid = getegid();
    (void)s;
    if (!self) {
        user = ap_unixd_config.user_name;
        uid = ap_unixd_config.user_id;
        gid = ap_unixd_config.group_id;
        if (!uid) return "RepCacheNodeUser must not be root";
        if (!user || *user == '#') user = "";
    }
    if ((error = resolve_endpoint(p, b, &endpoint))) return error;
    ro_accounts(b, user, uid, gid, self, 0, self != uid, endpoint);
    return NULL;
}
