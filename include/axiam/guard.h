/*
 * AXIAM C SDK — Framework-agnostic route guard (§10) and declarative
 * authorization helpers (§11).
 *
 * These compose strictly on top of the §10 authentication path: the guard
 * verifies the request's session token via JWKS (§ JWKS), then performs the
 * §11 authorization check for the *authenticated caller* (subject propagation,
 * §11.2). No decision caching (§11.6). Network failure fails CLOSED (503).
 *
 * Token verification is always AXIAM_JWT_VERIFY_STRICT (see jwks.h): signature
 * with `alg` pinned to EdDSA or ES384 before key lookup, AND lifetime (`exp` required,
 * and `nbf` when present) AND the tenant binding AND the configured `iss` /
 * `aud` expectations AND the access-token rules (§10.1 rules 10-12: `typ`, when
 * present, is `at+jwt`; no `purpose` claim; `kid` required). An expired token, one
 * minted for a different tenant of the same organization, one from an unexpected
 * issuer/audience, or an MFA-challenge / WebAuthn-state token is refused
 * with AXIAM_GUARD_UNAUTHENTICATED and never reaches the authorization check.
 *
 * The macros AXIAM_REQUIRE_ACCESS / AXIAM_REQUIRE_AUTH / AXIAM_REQUIRE_ROLE are
 * C's analog of the annotations other SDKs expose (§11).
 */
#ifndef AXIAM_GUARD_H
#define AXIAM_GUARD_H

#include "axiam/client.h"
#include "axiam/transport.h"
#include "axiam/uma.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Guard outcome — the numeric values are the HTTP status a framework adapter
 * should return (§11.2 error mapping).
 */
typedef enum axiam_guard_status {
    AXIAM_GUARD_ALLOW = 200,        /**< Authenticated and authorized. */
    AXIAM_GUARD_UNAUTHENTICATED = 401, /**< No/invalid session (authentication_failed). */
    AXIAM_GUARD_DENIED = 403,       /**< Authenticated but denied (authorization_denied). */
    AXIAM_GUARD_BAD_REQUEST = 400,  /**< Resource id missing or not a UUID (invalid_request). */
    AXIAM_GUARD_UNAVAILABLE = 503,  /**< Authz endpoint unreachable — fail closed (authz_unavailable). */
    AXIAM_GUARD_MISCONFIGURED = 500 /**< axiam_guard_init() was not called, or failed (contract 1.75). */
} axiam_guard_status_t;

/**
 * Incoming request headers for the guard. A framework adapter populates this
 * from the real request. The guard reads:
 *   - "Authorization: Bearer <jwt>"  or
 *   - "Cookie: axiam_access=<jwt>"   (session cookie)
 * to obtain the caller's identity token, and, for a cookie-sourced credential on
 * a state-changing request, "X-CSRF-Token" and "Cookie: axiam_csrf=<value>".
 *
 * CONTRACT §3a (contract 1.68, N12 — the SECURITY CHANGE in 1.6.0): a credential
 * taken from the `axiam_access` cookie is admitted on a method other than GET,
 * HEAD or OPTIONS only when `X-CSRF-Token` is present and equals (constant time)
 * the `axiam_csrf` cookie; otherwise the guard returns AXIAM_GUARD_DENIED (403),
 * before any verification or authorization decision. A Bearer credential is exempt.
 *
 * The check needs the request method, which the original entry points
 * (axiam_require_auth, axiam_require_role, axiam_require_access, ..._uma,
 * ..._mcp, and the AXIAM_REQUIRE_* macros) never received. They therefore
 * REFUSE a cookie-sourced credential outright with AXIAM_GUARD_DENIED — they
 * cannot tell a read from a write. Bearer behaviour is unchanged. To admit
 * cookie sessions, call the `_ex` entry points below, which take the method.
 */
typedef axiam_kv_t axiam_headers_t;

/**
 * Start the guards on this client (contract 1.75, §10.1 "Rule 6 at start-up"). Call it once,
 * after axiam_client_new() and before serving requests, and stop if it fails.
 *
 * It fails unless exactly one of these is configured: an expected audience
 * (axiam_client_config_set_expected_audience() or ..._audiences()), or
 * axiam_client_config_set_accept_any_tenant_audience(). It also fails for the opt-out together
 * with a resource_metadata_url. Until it has succeeded, every guard function below returns
 * AXIAM_GUARD_MISCONFIGURED, reads no token and sends nothing.
 *
 * @return AXIAM_OK, or AXIAM_ERR_NETWORK with `transport_cause` 400 (a local refusal) and a
 *         message naming the options.
 */
axiam_error_kind_t axiam_guard_init(axiam_client_t *client, axiam_error_t *err);

/**
 * §11 require_access. Verifies the caller's token (JWKS), then checks
 * (action, resource_id[, scope]) for that caller as subject. Returns an
 * axiam_guard_status_t. scope may be NULL.
 *
 * The check names the request's user as subject, not the account your
 * application signed in with. That account therefore needs the `authz:check_as`
 * permission (§11.2 rule 13); without it every check is refused (403).
 *
 * A UMA permission token (admitted only with accept_permission_tokens) is DENIED, with no
 * check request, unless an unexpired entry of its `permissions` names `resource_id` and lists
 * `action`; when one does, the server check still decides (§11.2 rule 12).
 */
axiam_guard_status_t axiam_require_access(axiam_client_t *client,
                                          const axiam_headers_t *headers,
                                          const char *action,
                                          const char *resource_id,
                                          const char *scope);

/**
 * §11 require_auth. Returns AXIAM_GUARD_ALLOW when the request carries a
 * session token that passes strict verification (signature + `exp`/`nbf` +
 * tenant binding), else AXIAM_GUARD_UNAUTHENTICATED / AXIAM_GUARD_UNAVAILABLE.
 */
axiam_guard_status_t axiam_require_auth(axiam_client_t *client,
                                        const axiam_headers_t *headers);

/**
 * §11 require_role (local). Verifies the token and checks that its `roles`
 * claim contains at least one of the given roles. No server round-trip.
 * Returns AXIAM_GUARD_ALLOW / AXIAM_GUARD_DENIED / AXIAM_GUARD_UNAUTHENTICATED.
 * A UMA permission token is always DENIED (§11.2 rule 12).
 */
axiam_guard_status_t axiam_require_role(axiam_client_t *client,
                                        const axiam_headers_t *headers,
                                        const char *const *roles,
                                        size_t n_roles);

/**
 * A configured `WWW-Authenticate: UMA` challenge emitter (§20.3, emit half).
 * All members borrowed: the caller owns them and they must outlive the call.
 *
 * Pass one to axiam_require_access_uma() and a denial stops being a bare 403:
 * the guard mints a fresh permission ticket for the pair the caller lacked and
 * hands back the formatted header, so a UMA-aware client knows where to go for
 * authority instead of only being told "no".
 *
 * OPT-IN, AND DELIBERATELY SO. Emitting a challenge means minting a credential
 * — a wire call to the Protection API, and a live ticket, produced on a path
 * the caller did not explicitly request. A guard that did that on every denial
 * by default would turn each unauthorized request into a Protection API call,
 * which is a denial-of-service amplifier pointed at your own authorization
 * server. So axiam_require_access() keeps its existing behaviour untouched and
 * this is a separate entry point.
 *
 * FAILURE IS NOT ESCALATION. If minting fails — the PAT expired, the Protection
 * API is down, the resource declares none of the requested scopes — the denial
 * still surfaces as AXIAM_GUARD_DENIED with no challenge. A caller who was
 * going to be refused is refused either way; letting a Protection API outage
 * turn a deny into a 503 would hand the outage a second consequence, and
 * letting it turn into an allow would be a security bug.
 */
typedef struct axiam_uma_challenger {
    /** The protection realm to name in the header. Required. */
    const char *realm;
    /**
     * The authorization server to send the caller to — normally this
     * deployment's issuer, read from axiam_uma_discover() rather than
     * concatenated by hand. Required.
     */
    const char *as_uri;
    /**
     * A Protection API Token: a *client-credentials* token carrying the
     * `uma_protection` scope (§20.2 rule 1). A user token cannot stand in — a
     * minted ticket is bound to the client_id that minted it. Required.
     */
    const axiam_sensitive_t *pat;
} axiam_uma_challenger_t;

/**
 * §11 require_access, with §20.3 challenge emission on a denial.
 *
 * Identical to axiam_require_access() in every outcome; additionally, when the
 * result is AXIAM_GUARD_DENIED and `challenger` is non-NULL, mints one ticket
 * for (resource_id, action) and writes the formatted `WWW-Authenticate` value
 * to *out_challenge as a malloc'd string the caller frees.
 *
 * The requested UMA scope is the AXIAM *action*: asking for anything else would
 * offer the caller authority other than the one they were denied, and would
 * step outside the grants the engine just evaluated — deny rules included.
 *
 * The ticket is a live credential for its 60 seconds (§20.6): send the string
 * as a header, and do not log it.
 *
 * @param challenger    May be NULL, in which case this behaves exactly as
 *                      axiam_require_access() and mints nothing.
 * @param out_challenge May be NULL. Set to a malloc'd header value only on a
 *                      denial with a challenger and a successful mint;
 *                      otherwise set to NULL. Free with free().
 */
axiam_guard_status_t axiam_require_access_uma(axiam_client_t *client,
                                              const axiam_headers_t *headers,
                                              const char *action,
                                              const char *resource_id,
                                              const char *scope,
                                              const axiam_uma_challenger_t *challenger,
                                              char **out_challenge);

/**
 * §28.5's guard-side integration of the RFC 6750 `WWW-Authenticate`
 * challenge (CONTRACT.md §28), over axiam_require_auth().
 *
 * ADDITIVE AND OPT-IN, exactly as axiam_require_access_uma() is additive over
 * axiam_require_access(): axiam_require_auth() itself is untouched by this
 * function's existence. This one produces the identical axiam_guard_status_t
 * as axiam_require_auth() in every case; additionally, when the client was
 * configured with axiam_client_config_set_resource_metadata_url() (which
 * makes expected_audience mandatory, §28.5 rule 2) and `out_challenge` is
 * non-NULL:
 *
 *   - AXIAM_GUARD_UNAUTHENTICATED (401): *out_challenge is set to a malloc'd
 *     `WWW-Authenticate` VALUE (not the header line) — "no credential
 *     presented" when the request carried none, or `error="invalid_token"`
 *     when one was presented and rejected. §28.4: expired, wrong tenant,
 *     wrong audience, bad signature and a revoked sid are all
 *     `invalid_token`, indistinguishably; the challenge never says which.
 *   - AXIAM_GUARD_ALLOW / AXIAM_GUARD_UNAVAILABLE: *out_challenge is NULL
 *     (§28.5 rule 7 — no challenge on a success, and 503 is outside §28's
 *     vocabulary).
 *
 * With resource_metadata_url unset, or `out_challenge` NULL, *out_challenge
 * (when non-NULL) is always NULL and every other observable is
 * byte-for-byte axiam_require_auth()'s — the §28.9 regression that matters
 * more than the five required tests.
 *
 * @param out_challenge May be NULL. Free a non-NULL result with free().
 */
axiam_guard_status_t axiam_require_auth_mcp(axiam_client_t *client,
                                            const axiam_headers_t *headers,
                                            char **out_challenge);

/**
 * §28.5's guard-side integration, over axiam_require_access(). Identical
 * outcome to axiam_require_access() in every case; additionally, under the
 * same two gates axiam_require_auth_mcp() documents:
 *
 *   - AXIAM_GUARD_UNAUTHENTICATED (401): the same two challenge vectors
 *     axiam_require_auth_mcp() produces.
 *   - AXIAM_GUARD_DENIED (403): a challenge naming `insufficient_scope` and
 *     `scope` — verbatim, never synthesised — ONLY when `scope` is non-NULL
 *     and the server's decision carried reason_code AXIAM_REASON_CODE_NO_GRANT
 *     (§28.5 rule 5). A `denied_by_rule` denial, an absent or unrecognised
 *     reason_code, or a denial with no `scope` argument all carry NO
 *     challenge — `denied_by_rule` means an administrator already decided,
 *     and re-authorizing cannot change that.
 *   - AXIAM_GUARD_ALLOW / AXIAM_GUARD_BAD_REQUEST / AXIAM_GUARD_UNAVAILABLE:
 *     *out_challenge is NULL.
 *
 * The JSON body a caller ultimately sends is unchanged either way — this SDK
 * builds no HTTP response, only the status and, here, the header value a
 * framework adapter attaches alongside it (README.md's CivetWeb walkthrough).
 *
 * @param out_challenge May be NULL. Free a non-NULL result with free().
 */
axiam_guard_status_t axiam_require_access_mcp(axiam_client_t *client,
                                              const axiam_headers_t *headers,
                                              const char *action,
                                              const char *resource_id,
                                              const char *scope,
                                              char **out_challenge);

/* --- §3a method-aware entry points (1.6.0) ---------------------------------
 *
 * Each `_ex` function is the same-named guard plus a `method` argument (the HTTP
 * method, compared exactly and case-sensitively; "GET", "HEAD", "OPTIONS" are safe, anything else is
 * state-changing). A NULL or empty `method` is treated as unknown: a Bearer
 * credential is still admitted, a cookie-sourced one is refused (403). They share
 * one implementation with the originals, so no outcome other than the cookie rule
 * differs.
 */

/** axiam_require_auth() with the §3a double-submit check. */
axiam_guard_status_t axiam_require_auth_ex(axiam_client_t *client, const char *method,
                                           const axiam_headers_t *headers);

/** axiam_require_role() with the §3a double-submit check. */
axiam_guard_status_t axiam_require_role_ex(axiam_client_t *client, const char *method,
                                           const axiam_headers_t *headers,
                                           const char *const *roles, size_t n_roles);

/** axiam_require_access() with the §3a double-submit check. */
axiam_guard_status_t axiam_require_access_ex(axiam_client_t *client, const char *method,
                                             const axiam_headers_t *headers,
                                             const char *action, const char *resource_id,
                                             const char *scope);

/** axiam_require_access_uma() with the §3a double-submit check. */
axiam_guard_status_t axiam_require_access_uma_ex(axiam_client_t *client, const char *method,
                                                 const axiam_headers_t *headers,
                                                 const char *action, const char *resource_id,
                                                 const char *scope,
                                                 const axiam_uma_challenger_t *challenger,
                                                 char **out_challenge);

/** axiam_require_auth_mcp() with the §3a double-submit check. A §3a 403 carries no challenge. */
axiam_guard_status_t axiam_require_auth_mcp_ex(axiam_client_t *client, const char *method,
                                               const axiam_headers_t *headers,
                                               char **out_challenge);

/** axiam_require_access_mcp() with the §3a double-submit check. A §3a 403 carries no challenge. */
axiam_guard_status_t axiam_require_access_mcp_ex(axiam_client_t *client, const char *method,
                                                 const axiam_headers_t *headers,
                                                 const char *action, const char *resource_id,
                                                 const char *scope,
                                                 char **out_challenge);

/* --- §11 convenience macros (C analog of annotations). ---
 *
 * The AXIAM_REQUIRE_* macros below expand to the ORIGINAL guards, which take no
 * method: they admit Bearer credentials only and REFUSE a cookie-sourced one
 * (§3a — the request might be state-changing). For cookie sessions use the
 * AXIAM_REQUIRE_*_EX variants, which pass the HTTP method to the `_ex` entry points.
 */

/** Evaluate to the guard status for (action, resource, scope). */
#define AXIAM_REQUIRE_ACCESS(client, headers, action, resource, scope) \
    axiam_require_access((client), (headers), (action), (resource), (scope))

/** Evaluate to the guard status for an authenticated-only endpoint. */
#define AXIAM_REQUIRE_AUTH(client, headers) \
    axiam_require_auth((client), (headers))

/** Evaluate to the guard status for a local role check over a role array. */
#define AXIAM_REQUIRE_ROLE(client, headers, roles, n) \
    axiam_require_role((client), (headers), (roles), (n))

/** AXIAM_REQUIRE_ACCESS with the HTTP method, so a cookie credential can pass §3a. */
#define AXIAM_REQUIRE_ACCESS_EX(client, method, headers, action, resource, scope) \
    axiam_require_access_ex((client), (method), (headers), (action), (resource), (scope))

/** AXIAM_REQUIRE_AUTH with the HTTP method, so a cookie credential can pass §3a. */
#define AXIAM_REQUIRE_AUTH_EX(client, method, headers) \
    axiam_require_auth_ex((client), (method), (headers))

/** AXIAM_REQUIRE_ROLE with the HTTP method, so a cookie credential can pass §3a. */
#define AXIAM_REQUIRE_ROLE_EX(client, method, headers, roles, n) \
    axiam_require_role_ex((client), (method), (headers), (roles), (n))

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_GUARD_H */
