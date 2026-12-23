/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RO_HOST_H
#define RO_HOST_H
/* What the Apache side, which is C, sees of the store hosting library. No
 * call lets an exception out. A returned text lives as long as the builder. */
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ro_builder ro_builder;
typedef struct ro_page ro_page;
typedef struct { char name[64]; int slot, client; } ro_need;    /* ro::Need */

ro_builder *ro_builder_new(void);                               /* NULL when there is no memory */
void ro_builder_free(ro_builder *);
/* NULL, or what is wrong */
const char *ro_node_setting(ro_builder *, const char *directive, int argc, const char *const *argv);
const char *ro_store_begin(ro_builder *, const char *name);
const char *ro_store_setting(ro_builder *, const char *directive, int argc, const char *const *argv);
const char *ro_store_end(ro_builder *);
const char *ro_finish(ro_builder *);                            /* once, after the last directive */
int ro_any(const ro_builder *);                                 /* 0 for a NULL builder, as the next one */
int ro_has_store(const ro_builder *, const char *name);
const char *ro_endpoint(const ro_builder *);                    /* NULL when not given */
const char *ro_helper(const ro_builder *);                      /* NULL when not given */
void ro_accounts(ro_builder *, const char *user, uint32_t uid, uint32_t gid, uint32_t operator_uid,
                 int apart_workers, int apart_operator, const char *endpoint);
/* after ro_accounts: every group of the owner's account, in any order. An
 * owner that starts as another account takes these and looks nothing up. */
void ro_groups(ro_builder *, const uint32_t *groups, size_t count);
/* the number of stores; the text for store i is NULL when that store is sound */
unsigned ro_stores(const ro_builder *);
const char *ro_store_problem(ro_builder *, unsigned i, const char **name);
uint32_t ro_leave_ms(const ro_builder *);                       /* the longest a planned leave takes */
/* the canonical bytes of the configuration, until the next call; NULL when
 * there is no memory for them or was none in ro_accounts or ro_groups */
const char *ro_encoded(ro_builder *, size_t *length);
/* whether the owner's or the operator's account differs from the one in those bytes */
int ro_accounts_differ(const ro_builder *, const char *encoded, size_t length);

size_t ro_page_bytes(void);
int ro_page_lay_out(ro_page *, const char *encoded, size_t length, uint32_t epoch); /* parent, no owner running: new settings; 0 when it cannot */
void ro_page_no_owner(ro_page *, uint32_t epoch);                                   /* parent, no owner running: names stay */
void ro_page_differs(ro_page *, int);
uint64_t ro_page_beat(const ro_page *);
uint32_t ro_page_log_failures(const ro_page *);
int ro_page_wants_endpoint(const ro_page *);
void ro_need_set(ro_need *, const ro_page *, const char *name, int client);         /* the page may be NULL */
int ro_admits(const ro_page *, const ro_need *, int count);                         /* all of them; 0 for a NULL page */
int ro_healthy(const ro_page *, const ro_need *, int count);                        /* the same for a health path: all serve, none drains */
/* NULL, or why this cannot be a health path */
const char *ro_health_path(const char *path);
uint64_t ro_mono_ms(void);
#ifdef REPCACHE_STAND_IN
/* A test runs this build as another version of the module: the hex number in
 * the file that REPCACHE_STAND_IN_LAYOUT names, or own when there is none. */
unsigned ro_test_layout(unsigned own);
#endif
#ifndef _WIN32
/* Runs in the forked child and ends the process. handover is the owner's end
 * of a socket pair on which the parent can send an endpoint, or -1. */
void ro_owner_main(const char *encoded, size_t length, ro_page *, uint32_t epoch, uint32_t delay_ms, long parent, int handover);
/* Parent, as root, for an owner that wants one: opens the endpoint if its path
 * is free by now and sends it. Does not wait. Returns the parent's descriptor
 * of it, to be closed once ro_endpoint_taken says so, or -1 when it cannot. */
int ro_endpoint_give(const char *encoded, size_t length, int handover);
int ro_endpoint_taken(int handover);
#endif
#ifdef __cplusplus
}
#endif
#endif
