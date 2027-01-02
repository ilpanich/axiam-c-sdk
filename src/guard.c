#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "axiam/mcp.h"
#include "cJSON.h"
#include "internal.h"

/* Where the guard's credential came from (CONTRACT §3a rule 1). */
typedef enum { CRED_NONE = 0, CRED_BEARER, CRED_COOKIE } cred_source_t;

/* Find the value of the cookie NAMED `name` in a Cookie header value: an exact
 * name match on a pair boundary (start of header, or after ';' / spaces), never a
 * substring ("x_axiam_access=" is not "axiam_access="). The value ends at ';' or
 * a space. Returns a heap copy (caller frees) or NULL when absent or empty. */
static char *cookie_value(const char *cookie, const char *name) {
    size_t nlen = strlen(name);
    const char *p = cookie;
    while (*p) {
        while (*p == ' ' || *p == ';') p++;
        if (strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
            const char *pos = p + nlen + 1;
            const char *end = pos;
            while (*end && *end != ';' && *end != ' ') end++;
            if (end == pos) return NULL;
            size_t n = (size_t)(end - pos);
            char *v = malloc(n + 1);
            if (v) { memcpy(v, pos, n); v[n] = '\0'; }
            return v;
        }
        while (*p && *p != ';') p++;
    }
    return NULL;
}

/* A copy of a cookie or a token is wiped before its memory goes back (§7). */
static void free_wiped(char *s) {
    if (s) axiam_secure_zero(s, strlen(s));
    free(s);
}

/* Extract the bearer/cookie session token from request headers, recording which
 * source supplied it. Returns a heap copy (caller frees) or NULL when absent. */
static char *extract_credential(const axiam_headers_t *headers, cred_source_t *source) {
    *source = CRED_NONE;
    const char *auth = axiam_kv_get(headers, "Authorization");
    if (auth) {
        const char *p = auth;
        while (*p == ' ') p++;
        if (strncasecmp(p, "Bearer ", 7) == 0) {
            p += 7;
            while (*p == ' ') p++;
            if (*p) { *source = CRED_BEARER; return axiam_strdup0(p); }
        }
    }
    const char *cookie = axiam_kv_get(headers, "Cookie");
    if (cookie) {
        char *tok = cookie_value(cookie, "axiam_access");
        if (tok) { *source = CRED_COOKIE; return tok; }
    }
    return NULL;
}

/* Constant-time equality over two NUL-terminated strings (length is not secret). */
static int ct_str_equal(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    unsigned char diff = (unsigned char)(la != lb);
    size_t n = la < lb ? la : lb;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int method_is_safe(const char *method) {
    /* Exact, case-sensitive (HTTP methods are): "get" is not GET, and a
     * locale-folded comparison could equate other spellings with it. */
    return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0 ||
           strcmp(method, "OPTIONS") == 0;
}

/* CONTRACT §3a: a cookie-sourced credential on a non-safe method needs
 * X-CSRF-Token equal (constant time) to the axiam_csrf cookie. `method` NULL means
 * the caller used an entry point that cannot say — a cookie credential is then
 * refused outright, because the request might be state-changing. Returns 1 when
 * the request may proceed. Bearer credentials are exempt and never reach here. */
static int cookie_request_allowed(const axiam_headers_t *headers, const char *method) {
    if (!method || !method[0]) return 0;
    if (method_is_safe(method)) return 1;
    const char *hdr = axiam_kv_get(headers, "X-CSRF-Token");
    const char *cookie = axiam_kv_get(headers, "Cookie");
    if (!hdr || !hdr[0] || !cookie) return 0;
    char *csrf = cookie_value(cookie, "axiam_csrf");
    int ok = csrf && ct_str_equal(hdr, csrf);
    free_wiped(csrf);
    return ok;
}

/* Verify the request token and return its claims JSON (caller frees).
 * Sets *status to a guard status on failure.
 *
 * SEC-071 / CONTRACT §10.1: verification is AXIAM_JWT_VERIFY_STRICT — signature
 * AND lifetime (`exp`, plus `nbf` when present, with AXIAM_JWT_CLOCK_SKEW_SECS
 * of skew) AND the tenant binding AND the configured `iss`/`aud`. The JWKS
 * trust anchor is organization-wide, so without the tenant assertion a token
 * minted for a sibling tenant would be admitted; without the expiry check an
 * expired token would be admitted forever. Every one fails closed (401). */
static char *verify_and_claims(axiam_client_t *client, const char *method,
                               const axiam_headers_t *headers,
                               axiam_guard_status_t *status) {
    cred_source_t source;
    char *token = extract_credential(headers, &source);
    if (!token) { *status = AXIAM_GUARD_UNAUTHENTICATED; return NULL; }
    /* §3a rule 2: before any verification or §11 decision can admit the request. */
    if (source == CRED_COOKIE && !cookie_request_allowed(headers, method)) {
        free_wiped(token);
        *status = AXIAM_GUARD_DENIED;
        return NULL;
    }
    char *claims = NULL;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_jwt_verify_ex(client, token, AXIAM_JWT_VERIFY_STRICT,
                                               &claims, &err);
    free_wiped(token);
    if (k == AXIAM_OK) { *status = AXIAM_GUARD_ALLOW; return claims; }
    /* §11.2: transport failure fetching JWKS fails CLOSED (503). */
    *status = (k == AXIAM_ERR_NETWORK) ? AXIAM_GUARD_UNAVAILABLE
                                       : AXIAM_GUARD_UNAUTHENTICATED;
    return NULL;
}

axiam_error_kind_t axiam_guard_init(axiam_client_t *client, axiam_error_t *err) {
    axiam_error_reset(err);
    if (!client) {
        axiam_local_refusal(err, "axiam_guard_init", "client", "is required");
        return AXIAM_ERR_NETWORK;
    }
    /* The client's configuration is its own copy and never changes, so one check holds. */
    axiam_error_kind_t kind = axiam_config_check_audience(client->cfg, "axiam_guard_init", err);
    if (kind != AXIAM_OK) return kind;
    pthread_mutex_lock(&client->state_mtx);
    client->guard_ready = 1;
    pthread_mutex_unlock(&client->state_mtx);
    return AXIAM_OK;
}

/* AXIAM_GUARD_ALLOW when the guards may run on this client, else what they all answer. */
static axiam_guard_status_t guard_state(axiam_client_t *client) {
    if (!client) return AXIAM_GUARD_UNAVAILABLE;
    pthread_mutex_lock(&client->state_mtx);
    int ready = client->guard_ready;
    pthread_mutex_unlock(&client->state_mtx);
    return ready ? AXIAM_GUARD_ALLOW : AXIAM_GUARD_MISCONFIGURED;
}

/* §11.2 rule 12: does an unexpired entry of an RPT's (already validated) `permissions` name
 * this resource and list this action? */
static int permissions_cover(const cJSON *permissions, const char *resource_id,
                             const char *action) {
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, permissions) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(entry, "resource_id");
        const cJSON *exp = cJSON_GetObjectItemCaseSensitive(entry, "exp");
        /* The UUID is compared as a value, so its letter case does not count. */
        if (strcasecmp(id->valuestring, resource_id) != 0 ||
            (double)time(NULL) > exp->valuedouble + (double)AXIAM_JWT_CLOCK_SKEW_SECS)
            continue;
        const cJSON *scope = NULL;
        cJSON_ArrayForEach(scope, cJSON_GetObjectItemCaseSensitive(entry, "resource_scopes"))
            if (action && strcmp(scope->valuestring, action) == 0) return 1;
    }
    return 0;
}

axiam_guard_status_t axiam_require_auth_ex(axiam_client_t *client, const char *method,
                                           const axiam_headers_t *headers) {
    axiam_guard_status_t st = guard_state(client);
    if (st != AXIAM_GUARD_ALLOW) return st;
    char *claims = verify_and_claims(client, method, headers, &st);
    free(claims);
    return st; /* ALLOW / UNAUTHENTICATED / DENIED (§3a) / UNAVAILABLE */
}

axiam_guard_status_t axiam_require_auth(axiam_client_t *client,
                                        const axiam_headers_t *headers) {
    return axiam_require_auth_ex(client, NULL, headers);
}

/*
 * Mints one ticket for the pair that was just refused and formats the challenge,
 * or returns NULL when that fails.
 *
 * The requested scope is the AXIAM *action* (§20.2): asking for anything else
 * would offer the caller authority other than the one they were denied, and
 * would step outside the grants the engine just evaluated — deny rules included.
 *
 * Every failure returns NULL deliberately. A PAT that expired, a Protection API
 * that is down, a resource that declares none of the requested scopes — none of
 * these change the answer to the request, which was already "no". Letting them
 * turn a deny into a 503 would give the outage a second consequence; letting
 * them turn it into an allow would be a security bug.
 */
static char *mint_challenge(axiam_client_t *client,
                            const axiam_uma_challenger_t *challenger,
                            const char *action, const char *resource_id) {
    if (!challenger || !challenger->realm || !challenger->as_uri || !challenger->pat) {
        return NULL;
    }

    const char *scopes[1];
    scopes[0] = action;
    axiam_uma_permission_t permission;
    permission.resource_id = resource_id;
    permission.scopes = scopes;
    permission.scope_count = 1;

    axiam_sensitive_t *ticket = NULL;
    axiam_error_t err;
    if (axiam_uma_request_ticket(client, challenger->pat, &permission, 1, &ticket, &err)
            != AXIAM_OK || !ticket) {
        return NULL;
    }

    char *header = axiam_uma_challenge_header(challenger->realm, challenger->as_uri, ticket);
    axiam_sensitive_free(ticket);
    return header;
}

/* The server's decision for `subject`, as a guard status. */
static axiam_guard_status_t check_for(axiam_client_t *client, const char *action,
                                      const char *resource_id, const char *scope,
                                      const char *subject, char **out_reason_code) {
    axiam_check_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_check_access(client, action, resource_id, scope,
                                              subject, &res, &err);
    axiam_guard_status_t out;
    if (k == AXIAM_OK) {
        out = res.allowed ? AXIAM_GUARD_ALLOW : AXIAM_GUARD_DENIED;
    } else if (k == AXIAM_ERR_AUTHZ) {
        out = AXIAM_GUARD_DENIED;
    } else if (k == AXIAM_ERR_AUTH) {
        out = AXIAM_GUARD_UNAUTHENTICATED;
    } else {
        out = AXIAM_GUARD_UNAVAILABLE; /* §11.2(5): fail closed on network error */
    }
    if (out == AXIAM_GUARD_DENIED && out_reason_code && k == AXIAM_OK) {
        *out_reason_code = axiam_strdup0(res.reason_code);
    }
    axiam_check_result_dispose(&res);
    return out;
}

/*
 * The whole of require_access, with the §20.3 challenge as an optional extra on
 * the deny path. axiam_require_access() is this with no challenger; the public
 * axiam_require_access_uma() is this with one. One body, so the two entry points
 * cannot drift on the outcome mapping.
 */
static axiam_guard_status_t require_access_impl(axiam_client_t *client, const char *method,
                                                const axiam_headers_t *headers,
                                                const char *action, const char *resource_id,
                                                const char *scope,
                                                const axiam_uma_challenger_t *challenger,
                                                char **out_challenge,
                                                char **out_reason_code) {
    if (out_reason_code) *out_reason_code = NULL;
    axiam_guard_status_t st = guard_state(client);
    if (st != AXIAM_GUARD_ALLOW) return st;
    /* §11.2(3) and rule 16: a resource id that is missing or not a UUID is a 400, never a
     * silent allow and never a request. */
    if (!oidc_is_uuid(resource_id)) return AXIAM_GUARD_BAD_REQUEST;

    char *claims = verify_and_claims(client, method, headers, &st);
    if (!claims) return st; /* 401, 403 (§3a) or 503 */

    /* §11.2(2): subject propagation — check on behalf of the authenticated user. */
    char *subject = NULL;
    int covered = 1; /* an ordinary token is the server's to decide */
    cJSON *root = cJSON_Parse(claims);
    if (root) {
        const cJSON *sub = cJSON_GetObjectItemCaseSensitive(root, "sub");
        if (cJSON_IsString(sub) && sub->valuestring) subject = axiam_strdup0(sub->valuestring);
        const cJSON *permissions = cJSON_GetObjectItemCaseSensitive(root, "permissions");
        if (permissions) covered = permissions_cover(permissions, resource_id, action);
        cJSON_Delete(root);
    }
    free(claims);
    /* Verification required a `sub`, so this is an allocation failure. Without a
     * subject the check would be decided for the application itself. */
    if (!subject) return AXIAM_GUARD_UNAVAILABLE;

    axiam_guard_status_t out = AXIAM_GUARD_DENIED;
    if (covered) {
        out = check_for(client, action, resource_id, scope, subject, out_reason_code);
    }
    free(subject);

    if (out == AXIAM_GUARD_DENIED && challenger && out_challenge) {
        *out_challenge = mint_challenge(client, challenger, action, resource_id);
    }
    return out;
}

axiam_guard_status_t axiam_require_access_ex(axiam_client_t *client, const char *method,
                                             const axiam_headers_t *headers,
                                             const char *action, const char *resource_id,
                                             const char *scope) {
    return require_access_impl(client, method, headers, action, resource_id, scope,
                               NULL, NULL, NULL);
}

axiam_guard_status_t axiam_require_access(axiam_client_t *client,
                                          const axiam_headers_t *headers,
                                          const char *action, const char *resource_id,
                                          const char *scope) {
    return axiam_require_access_ex(client, NULL, headers, action, resource_id, scope);
}

axiam_guard_status_t axiam_require_access_uma_ex(axiam_client_t *client, const char *method,
                                                 const axiam_headers_t *headers,
                                                 const char *action, const char *resource_id,
                                                 const char *scope,
                                                 const axiam_uma_challenger_t *challenger,
                                                 char **out_challenge) {
    if (out_challenge) *out_challenge = NULL;
    return require_access_impl(client, method, headers, action, resource_id, scope,
                               challenger, out_challenge, NULL);
}

axiam_guard_status_t axiam_require_access_uma(axiam_client_t *client,
                                              const axiam_headers_t *headers,
                                              const char *action, const char *resource_id,
                                              const char *scope,
                                              const axiam_uma_challenger_t *challenger,
                                              char **out_challenge) {
    return axiam_require_access_uma_ex(client, NULL, headers, action, resource_id, scope,
                                       challenger, out_challenge);
}

axiam_guard_status_t axiam_require_role_ex(axiam_client_t *client, const char *method,
                                           const axiam_headers_t *headers,
                                           const char *const *roles, size_t n_roles) {
    axiam_guard_status_t st = guard_state(client);
    if (st != AXIAM_GUARD_ALLOW) return st;
    char *claims = verify_and_claims(client, method, headers, &st);
    if (!claims) return st;

    int matched = 0;
    cJSON *root = cJSON_Parse(claims);
    /* §11.2 rule 12: a permission token carries no role, and one that appears there one day
     * changes nothing. */
    if (root && !cJSON_GetObjectItemCaseSensitive(root, "permissions")) {
        const cJSON *jr = cJSON_GetObjectItemCaseSensitive(root, "roles");
        if (cJSON_IsArray(jr)) {
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, jr) {
                if (!cJSON_IsString(item) || !item->valuestring) continue;
                for (size_t i = 0; i < n_roles && !matched; i++) {
                    if (roles[i] && strcmp(roles[i], item->valuestring) == 0) matched = 1;
                }
                if (matched) break;
            }
        }
    }
    cJSON_Delete(root);
    free(claims);
    return matched ? AXIAM_GUARD_ALLOW : AXIAM_GUARD_DENIED;
}

axiam_guard_status_t axiam_require_role(axiam_client_t *client,
                                        const axiam_headers_t *headers,
                                        const char *const *roles, size_t n_roles) {
    return axiam_require_role_ex(client, NULL, headers, roles, n_roles);
}

/*
 * CONTRACT.md §28.5 — the guard-side integration of the RFC 6750 challenge.
 * Additive, exactly as axiam_require_access_uma() is additive over
 * axiam_require_access(): axiam_require_auth() and axiam_require_access()
 * are UNTOUCHED by this addition, and the two functions below are separate
 * entry points a caller opts into.
 *
 * "Opt-in" has two independent gates here, and both must be open before
 * either function produces a challenge:
 *   1. client->cfg->resource_metadata_url must be set (axiam_client_new()
 *      already refused a config that set this without expected_audience,
 *      so by the time a client_t exists, resource_metadata_url implies
 *      expected_audience — §28.5 rule 2).
 *   2. the caller passed a non-NULL out_challenge.
 * With either gate closed, these two functions are byte-for-byte
 * axiam_require_auth() / axiam_require_access() — see test_mcp_guard.c's
 * regression.
 */

/* Was a credential presented at all? (§28.4's first test vector vs. its
 * second: "no credential" is not "a bad credential", and RFC 6750 §3 says a
 * resource server SHOULD NOT name an error code in the first case.) Reuses
 * the exact extraction the verification path uses, so this can never
 * disagree with it about what counts as "presented". */
static int credential_was_presented(const axiam_headers_t *headers) {
    cred_source_t source;
    char *token = extract_credential(headers, &source);
    int present = token != NULL;
    free_wiped(token);
    return present;
}

/* Build the §28.4 challenge for a 401, or NULL when §28 is off for this
 * client. Shared by both entry points below. */
static char *challenge_for_401(axiam_client_t *client, const axiam_headers_t *headers) {
    if (!client->cfg->resource_metadata_url) return NULL;
    axiam_bearer_challenge_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.resource_metadata_url = client->cfg->resource_metadata_url;
    opts.error = credential_was_presented(headers) ? AXIAM_BEARER_ERROR_INVALID_TOKEN : NULL;
    axiam_error_t err; /* the config was already validated at construction; a
                          refusal here would mean resource_metadata_url was
                          mutated after axiam_client_new() copied it, which
                          this SDK's config API gives no way to do. */
    return axiam_bearer_challenge(&opts, &err);
}

axiam_guard_status_t axiam_require_auth_mcp_ex(axiam_client_t *client, const char *method,
                                               const axiam_headers_t *headers,
                                               char **out_challenge) {
    if (out_challenge) *out_challenge = NULL;
    axiam_guard_status_t st = axiam_require_auth_ex(client, method, headers);
    if (!client || !out_challenge) return st;
    /* §28.5 rule 4: every 401 the guard emits carries the challenge.
     * Rule 7: no other response is touched — not ALLOW (200), not
     * UNAVAILABLE (503, not part of §28's vocabulary). */
    if (st == AXIAM_GUARD_UNAUTHENTICATED) {
        *out_challenge = challenge_for_401(client, headers);
    }
    return st;
}

axiam_guard_status_t axiam_require_access_mcp_ex(axiam_client_t *client, const char *method,
                                                 const axiam_headers_t *headers,
                                                 const char *action, const char *resource_id,
                                                 const char *scope,
                                                 char **out_challenge) {
    if (out_challenge) *out_challenge = NULL;
    char *reason_code = NULL;
    axiam_guard_status_t st = require_access_impl(client, method, headers, action, resource_id, scope,
                                                  NULL, NULL, &reason_code);
    if (!client || !out_challenge) {
        free(reason_code);
        return st;
    }
    if (st == AXIAM_GUARD_UNAUTHENTICATED) {
        *out_challenge = challenge_for_401(client, headers);
    } else if (st == AXIAM_GUARD_DENIED && client->cfg->resource_metadata_url && scope &&
              reason_code && strcmp(reason_code, AXIAM_REASON_CODE_NO_GRANT) == 0) {
        /* §28.5 rule 5: the ONE class of 403 that carries a challenge.
         * `denied_by_rule`, an absent/unrecognised code, or no `scope`
         * argument all carry none — checked by their absence from this
         * condition, not by a second branch, so there is exactly one place
         * that can emit vector 3. */
        axiam_bearer_challenge_options_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.resource_metadata_url = client->cfg->resource_metadata_url;
        opts.error = AXIAM_BEARER_ERROR_INSUFFICIENT_SCOPE;
        opts.scope = scope;
        axiam_error_t err;
        *out_challenge = axiam_bearer_challenge(&opts, &err);
    }
    free(reason_code);
    return st;
}

axiam_guard_status_t axiam_require_auth_mcp(axiam_client_t *client,
                                            const axiam_headers_t *headers,
                                            char **out_challenge) {
    return axiam_require_auth_mcp_ex(client, NULL, headers, out_challenge);
}

axiam_guard_status_t axiam_require_access_mcp(axiam_client_t *client,
                                              const axiam_headers_t *headers,
                                              const char *action, const char *resource_id,
                                              const char *scope,
                                              char **out_challenge) {
    return axiam_require_access_mcp_ex(client, NULL, headers, action, resource_id, scope,
                                       out_challenge);
}
