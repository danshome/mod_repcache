/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RO_WINDOWS_H
#define RO_WINDOWS_H
/* The Windows parent's side of the owner, without any Apache header, so that
 * a plain test program can drive it. No call lets an exception out. */
#include "ro_host.h"
#ifdef __cplusplus
extern "C" {
#endif
#define RO_WIN_LAYOUT 0x52435704u    /* raise it when ro_win or ro::Page changes */
/* Plain data, all zero at first. It outlives one load of the module; nothing
 * in it points at the module's code or at memory of the module's own C
 * runtime. While a supervisor runs only its thread may change it. */
typedef struct {
    unsigned layout;
    void *mapping, *launch, *owner, *stop;      /* handles; never inheritable */
    void *thread, *wake;                        /* this configuration's supervisor */
    ro_page *page;
    char name[96];                              /* of the page; the worker opens it */
    char *encoded;                              /* from the process heap */
    size_t length;
    wchar_t helper[1024];
    uint32_t leave_ms, epoch, early, log_failures;
    uint32_t quick;                             /* owners in a row that ended within 1 s of their start */
    uint64_t started, delay;                    /* of the last owner */
    uint64_t seen, seen_at;                     /* a heartbeat that was too old and when that was first seen; 0 for none */
    int told;                                   /* the failure to start an owner was reported */
    int told_endpoint;                          /* and that this owner has no operator endpoint */
} ro_win;
typedef void (*ro_say)(void *arg, int error, const char *text);    /* on the caller's or the supervisor's thread */

int ro_win_open(ro_win *);                      /* makes the page; 0 when it cannot */
/* Lays out the page; no owner may run. helper is UTF-8, or NULL for
 * repcache-pair.exe beside the running program. 0 when it cannot, and then
 * there are no settings. */
int ro_win_settings(ro_win *, const char *encoded, size_t length, uint32_t leave_ms, const char *helper);
void ro_win_forget(ro_win *);                   /* no owner is wanted any more; none may run */
/* Whether there is an owner. One that ended while nobody watched is reported
 * and counted here. Only while no supervisor runs. */
int ro_win_lives(ro_win *, ro_say, void *arg);
int ro_win_launch(ro_win *, ro_say, void *arg);
int ro_win_watch(ro_win *, ro_say, void *arg);  /* starts the supervisor thread; an owner that could not be launched is tried again */
void ro_win_unwatch(ro_win *);                  /* joins it; the owner goes on */
void ro_win_close(ro_win *);                    /* ends the owner and frees everything */
const ro_page *ro_win_view(const char *name);   /* a worker's read-only view, or NULL */
/* Sets a variable in the C runtime the web server uses, whatever runtime the
 * module uses, and reads it back. An empty value removes it. 0 when that is
 * not possible. */
int ro_win_setenv(const char *name, const char *value);
#ifdef __cplusplus
}
#endif
#endif
