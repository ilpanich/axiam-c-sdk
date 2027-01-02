/*
 * Internal seam between the hand-written §27 core (management.c) and the generated
 * operations (management_ops.c). Not installed; not part of the public ABI.
 */

#ifndef AXIAM_MANAGEMENT_INTERNAL_H
#define AXIAM_MANAGEMENT_INTERNAL_H

#include "axiam/management.h"
#include "axiam/management_ops.h"
#include "cJSON.h"

/** Whether an id of a request was taken from the session (not from the scope or the
 *  configuration), and from which one. Start it at zero. */
typedef struct {
    int session;
    unsigned long epoch;
} axiam_mgmt_id_source_t;

/** axiam_mgmt_resolved_org_id() / axiam_mgmt_resolved_tenant_id() that note the session of an id
 *  taken from it. The send refuses the request once that session changed (§27.4 rule 3). */
const char *axiam_mgmt_org_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope,
                              axiam_mgmt_id_source_t *from);
const char *axiam_mgmt_tenant_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope,
                                 axiam_mgmt_id_source_t *from);

/** axiam_mgmt_send() for an operation whose answer is data for the caller, not a model: the
 *  body is handed back as received. `out` is required. */
axiam_error_kind_t axiam_mgmt_send_bytes(axiam_client_t *c, const axiam_mgmt_id_source_t *ids,
                                         const char *operation, const char *method,
                                         const char *path_template, const char *path,
                                         axiam_mgmt_bytes_t **out, axiam_error_t *err);

/*
 * One management request, through the same transport every other REST call uses
 * (CONTRACT.md §27.8).
 *
 * Every generated operation funnels through this one function, which is what makes
 * §27.8 structural rather than a convention: §3 CSRF, the §4 cookie jar, the §5 tenant
 * header and §6 TLS apply because axiam_client_send_raw() applies them, and no generated
 * operation is in a position to skip any of it.
 *
 * What this adds on top:
 *   - rule 1  — no session, no wire call. Checked before the request is built.
 *   - rule 7  — the status classification, via axiam_mgmt_classify().
 *   - rule 8  — only GET is retried, and never a rejected body.
 *   - rule 10 — nothing is cached.
 *   - rule 11 — telemetry carries the path TEMPLATE, never the substituted path.
 *
 * `path_template` is the `{placeholder}` form and is what telemetry sees; `path` is the
 * substituted one and is what goes on the wire. Passing the same string for both would
 * compile and quietly put identifiers into metrics labels, so they are separate
 * parameters rather than one with a flag.
 *
 * On AXIAM_OK, *out_json is the parsed body (caller frees with cJSON_Delete) or NULL for
 * a no-content response. On failure *out_json is NULL and `err` is filled.
 */
axiam_error_kind_t axiam_mgmt_send(axiam_client_t *c,
                                   const char *operation,
                                   const char *method,
                                   const char *path_template,
                                   const char *path,
                                   const char *body_json,
                                   cJSON **out_json,
                                   axiam_error_t *err);

/** axiam_mgmt_send() for a path whose organization or tenant id can come from the session. */
axiam_error_kind_t axiam_mgmt_send_scoped(axiam_client_t *c, const axiam_mgmt_id_source_t *ids,
                                          const char *operation, const char *method,
                                          const char *path_template, const char *path,
                                          const char *body_json, cJSON **out_json,
                                          axiam_error_t *err);

/** axiam_mgmt_send() for an operation the registry marks `authenticated: false`: with no
 *  session it is sent without a credential instead of being refused (§27.4 rule 1). */
axiam_error_kind_t axiam_mgmt_send_public(axiam_client_t *c, const char *operation,
                                          const char *method, const char *path_template,
                                          const char *path, const char *body_json,
                                          cJSON **out_json, axiam_error_t *err);

/*
 * Build a request path from a template by substituting {name} placeholders.
 *
 * `names`/`values` are parallel arrays of `count` entries. Each value is URL-encoded:
 * an identifier is caller-supplied, and a raw '/' or '?' in one would silently retarget
 * the request at a different route.
 *
 * Returns a malloc'd string the caller frees, or NULL on allocation failure or when any
 * value is NULL/empty (which is how a missing implicit scope id surfaces — see
 * axiam_mgmt_resolved_org_id).
 */
/* 1, with a local refusal in `err`, when a path value is "", "." or "..": it would leave its
 * segment. */
int axiam_mgmt_refuse_segment(const char *operation, const char *const *names,
                              const char *const *values, size_t count, axiam_error_t *err);

char *axiam_mgmt_path(const char *template_, const char *const *names,
                      const char *const *values, size_t count);

/* Append `?offset=&limit=` (and any extra query pairs) to a path built above.
 * Takes ownership of `path` and returns a new string, freeing the old one. */
char *axiam_mgmt_query(char *path, const char *const *names,
                       const char *const *values, size_t count);

/* Render a page request as its two query values; both buffers must be >= 24 bytes. */
void axiam_mgmt_page_query(const axiam_mgmt_page_req_t *page, char *offset_buf, char *limit_buf);

/* Whether the last 404 classified on this thread, since the reset, had AXIAM's own body:
 * a JSON object whose `error` is "not_found". */
void axiam_mgmt_not_found_reset(void);
int axiam_mgmt_not_found_was_axiam(void);

/* Fill `err` for a management failure, applying the rule 7 parent mapping. */
void axiam_mgmt_classify(axiam_error_t *err, long status, const char *operation,
                         const char *body);

/* Read the server's total out of a page envelope; falls back to the item count. */
long axiam_mgmt_page_total(const cJSON *envelope, long item_count);

/* The `items`/`data` array of a page envelope, or NULL when neither is present. */
const cJSON *axiam_mgmt_page_items(const cJSON *envelope);

/*
 * The PRECHECKS the generated operations call before any I/O (scripts/gen_management.py),
 * defined in management_helpers.c.
 *
 * saml.parse_sp_metadata: exactly one of `metadata_xml` and `metadata_url` (§29.2) --
 * both or neither is this SDK's local ValidationError, never a request.
 */
struct axiam_mgmt_parse_saml_sp_metadata;
/* §5.2.3 rule 1: an empty `tenant_scope` is a local refusal. */
axiam_error_kind_t axiam_mgmt_check_user_tenant_scope(
    const axiam_mgmt_assign_role_to_user_request_t *body, axiam_error_t *err);
axiam_error_kind_t axiam_mgmt_check_group_tenant_scope(
    const axiam_mgmt_assign_role_to_group_request_t *body, axiam_error_t *err);
axiam_error_kind_t axiam_mgmt_check_service_account_tenant_scope(
    const axiam_mgmt_assign_role_to_service_account_request_t *body, axiam_error_t *err);

axiam_error_kind_t axiam_mgmt_check_parse_sp_metadata(
    const struct axiam_mgmt_parse_saml_sp_metadata *body, axiam_error_t *err);

/* Serialize a cJSON body to a malloc'd string and delete the cJSON. NULL-safe. Every
 * intermediate copy of the text, and every string in the tree, is scrubbed before it is
 * released (contract 1.59 R-19): a body may carry a write-only secret. */
char *axiam_mgmt_render(cJSON *body);

/* A discriminated union's `raw` (contract 1.59 P12.1): `src` reduced to its `tag` member
 * plus the members `members[i]` lists for the arm whose value is `tags[i]` -- the tag
 * alone for a value `tags` does not list. `tags` is NULL-terminated, each members list
 * too. Malloc'd JSON text, or NULL on OOM or a non-object. */
char *axiam_mgmt_union_declared(const cJSON *src, const char *tag, const char *const *tags,
                                const char *const *const *members);

/* Scrub, then free, a body axiam_mgmt_render() returned. NULL-safe. */
void axiam_mgmt_body_free(char *body_json);

/*
 * CONTRACT.md §9 rule 10: an operation of several requests (a listing, a plan, an apply) is
 * pinned to the session and acting tenant it started under; no request is sent after either
 * changed. The pin belongs to the calling thread. An inner pin keeps the outer one.
 */
typedef struct axiam_mgmt_pin {
    axiam_client_t *client;
    unsigned long generation;
} axiam_mgmt_pin_t;

/* Returns what to hand back to axiam_mgmt_pin_end(). */
axiam_mgmt_pin_t axiam_mgmt_pin_begin(axiam_client_t *c);
void axiam_mgmt_pin_end(axiam_mgmt_pin_t previous);

#endif /* AXIAM_MANAGEMENT_INTERNAL_H */
