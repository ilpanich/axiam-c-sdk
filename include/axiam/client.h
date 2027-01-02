/*
 * AXIAM C SDK — Client operations (CONTRACT.md §1).
 *
 * All symbols are prefixed axiam_, snake_case. The canonical operations are:
 * login, verify_mfa, refresh, logout, check_access, can, batch_check.
 * check_access / can take (action, resource[, scope]) — action before object.
 */
#ifndef AXIAM_CLIENT_H
#define AXIAM_CLIENT_H

#include <stddef.h>
#include "axiam/config.h"
#include "axiam/error.h"
#include "axiam/sensitive.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque client handle. Not thread-hostile: the single-flight refresh guard
 *  (§9) is internally synchronized; concurrent calls are supported. */
typedef struct axiam_client axiam_client_t;

/**
 * Construct a client from a config (§5 validation applied). On failure returns
 * NULL and fills err. The config may be freed after this call returns.
 */
axiam_client_t *axiam_client_new(const axiam_client_config_t *cfg, axiam_error_t *err);

/**
 * Deterministic shutdown (CONTRACT.md §18). Releases the transport, the cookie
 * jar, the JWKS cache and every OS handle the client holds, and zeroizes §7
 * Sensitive material — while leaving the handle itself valid so a later
 * axiam_client_free() is safe.
 *
 * - **Idempotent** (§18.1 rule 2): calling it twice is a no-op the second time,
 *   never a double free. Cleanup runs from error paths, and an error path that
 *   itself faults hides the original failure.
 * - **Does not log out** (§18.1 rule 5): it issues no request. The server-side
 *   session deliberately outlives the client object — that is what lets a
 *   process restart and resume — so a close() that logged out would silently
 *   end every user's session on each deploy.
 * - **Use after close is an error, not undefined** (§18.1 rule 4): every
 *   operation on a closed client returns AXIAM_ERR_NETWORK with a message
 *   naming the cause, rather than reconnecting or reading freed memory.
 *
 * **Do not close while a call is in flight.** Closing releases the transport and its
 * handle, which a request on another thread is still using: that is undefined
 * behaviour, and so is calling close() concurrently with any other function on the
 * same client. Let every call return (join the threads that use the client) first.
 *
 * Safe on NULL.
 */
void axiam_client_close(axiam_client_t *client);

/**
 * Destroy a client and free the handle. Calls axiam_client_close() first if the
 * caller has not, so `free` alone remains a complete shutdown (§18.1 rule 1
 * names axiam_client_free as this SDK's canonical form). Safe on NULL.
 *
 * Like close(), and for the same reason, it must not run while a call on this
 * client is in flight on another thread.
 */
void axiam_client_free(axiam_client_t *client);

/** Number of refresh transport round-trips performed (test/observability). */
unsigned long axiam_client_refresh_count(const axiam_client_t *client);

/* ------------------------------------------------------------------ */
/* §5.2 rule 1 — acting tenant                                        */
/* ------------------------------------------------------------------ */

/**
 * Rebind the acting tenant on an existing client (CONTRACT.md §5.2 rule 1,
 * contract 1.51). `X-Axiam-Tenant` is then sent on every subsequent REST
 * request this client makes, until cleared. Meaningful only for an
 * organization-level principal — see axiam/config.h's
 * axiam_client_config_set_acting_tenant() for the construction-time form and
 * the full rule.
 *
 * Refused client-side (AXIAM_ERR_NETWORK, zero wire calls, this client's
 * acting tenant left UNCHANGED) when:
 *   - `tenant_id` is not a UUID;
 *   - this client holds a login result (a response that carried
 *     `LoginUserInfo` completed its current session) and that principal is
 *     not organization_level;
 *   - this client holds a login result whose `reachable_tenant_ids` is
 *     present and does not name `tenant_id` (§5.2.3 rule 4).
 * A client holding NO login result — a service account from client
 * credentials or the device login (axiam_authenticate_device()), or a token
 * this process never logged in for — has nothing to gate on: the header is
 * sent as asked, and the server's 403 is the answer.
 */
axiam_error_kind_t axiam_client_set_acting_tenant(axiam_client_t *client,
                                                  const char *tenant_id,
                                                  axiam_error_t *err);

/**
 * Clear an acting tenant set by axiam_client_set_acting_tenant() (or at
 * construction). The next request sends no `X-Axiam-Tenant` header at all —
 * byte for byte as before contract 1.51. Safe when none is set; safe on NULL.
 */
void axiam_client_clear_acting_tenant(axiam_client_t *client);

/* ------------------------------------------------------------------ */
/* §6.1 rules 6-10 — the mTLS device login                            */
/* ------------------------------------------------------------------ */

/** Result of axiam_authenticate_device(). Free with
 *  axiam_device_auth_result_dispose(). */
typedef struct axiam_device_auth_result {
    /** The Sensitive access token (§7). NULL unless AXIAM_OK was returned. */
    axiam_sensitive_t *access_token;
    /** Always `"Bearer"` on success — §6.1 rule 9: stays `"Bearer"` whether
     *  or not the token is certificate-bound; never infer boundness from it. */
    char *token_type;
    /** Access-token lifetime in seconds (default 900 server-side). */
    long expires_in;
} axiam_device_auth_result_t;

/** Release the members of an axiam_device_auth_result_t. Safe on NULL. */
void axiam_device_auth_result_dispose(axiam_device_auth_result_t *r);

/**
 * `POST /api/v1/auth/device` — authenticate via the client certificate
 * presented for mutual TLS (CONTRACT.md §6.1 rules 6-10). No request body.
 *
 * Reachable ONLY on a client built with
 * axiam_client_config_set_client_cert(): without one this call fails
 * client-side with AXIAM_ERR_AUTH and issues NO wire request at all (rule 7)
 * — the server would answer 401 in any case, so going to the wire would only
 * turn a configuration mistake into an authentication failure.
 *
 * On success (AXIAM_OK) the token is adopted as this client's credential,
 * exactly as axiam_login() adopts a cookie session: every subsequent
 * authenticated call this client makes (axiam_check_access(),
 * axiam_batch_check(), the §27 management surface) carries it as an
 * `Authorization: Bearer` header, with NO cookie riding along even if an
 * earlier bearer/cookie session on this same client object left one behind.
 *
 * There is NO refresh token (rule 6): a later `401` on this credential is
 * surfaced as AXIAM_ERR_AUTH directly, with no §9 refresh attempt — the
 * caller recovers by calling axiam_authenticate_device() again, which costs
 * one TLS handshake. Every refusal from the login call itself is likewise a
 * `401` mapped to AXIAM_ERR_AUTH (rule 8); the route's own per-client-IP rate
 * limit (`429`) is NOT an authentication failure and is not retried.
 *
 * The token is a service-account token (`aud: "axiam:m2m"`, rule 10) and, per
 * CONTRACT.md §10.1 rule 9, is certificate-bound when AXIAM itself terminated
 * the TLS handshake: a resource server that locally verifies it MUST NOT
 * accept it as a bearer token without checking `cnf` against the peer
 * certificate (axiam/jwks.h's axiam_jwt_verify_certificate_binding() /
 * axiam_jwt_verify_with_evidence()).
 */
axiam_error_kind_t axiam_authenticate_device(axiam_client_t *client,
                                             axiam_device_auth_result_t *out,
                                             axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* Auth                                                               */
/* ------------------------------------------------------------------ */

/** Result of a login / verify_mfa call. Free with axiam_login_result_dispose. */
typedef struct axiam_login_result {
    int authenticated;      /**< 1 when a session was established. */
    int mfa_required;       /**< 1 when MFA verification is required next. */
    int mfa_setup_required; /**< 1 when MFA enrollment is required. */
    /**
     * For axiam_verify_mfa_sensitive (when mfa_required). CONTRACT §7 classes
     * the MFA challenge token as a secret, so it is held behind an opaque
     * Sensitive handle: it renders as "[SENSITIVE]" and its backing memory is
     * zeroized by axiam_login_result_dispose(). May be NULL.
     */
    axiam_sensitive_t *challenge_token;
    /** MFA-setup token (when mfa_setup_required); Sensitive, as above. */
    axiam_sensitive_t *setup_token;
    char *session_id;       /**< Established session id (when authenticated). */
    long  expires_in;       /**< Access token TTL seconds (when authenticated). */
    char *user_id;
    char *username;
    char *email;
    char *tenant_id;
    /**
     * 1 when the account that just signed in is an ORGANIZATION-LEVEL principal
     * (CONTRACT.md §5.2) — one whose record lives in its organization's reserved tenant,
     * so its global grants apply in every tenant of that organization and it can act on a
     * different one by sending a different `X-Axiam-Tenant` on the next request, with no
     * re-login.
     *
     * An ordinary tenant principal is a principal of exactly one tenant; the same header
     * change produces a 403 for it. This flag is therefore what an application checks
     * BEFORE offering a tenant switch, rather than discovering the answer from a failed
     * request.
     *
     * Derived from the login response, never asserted by the caller (§5.2 rule 2): it is
     * resolved server-side from the caller's own tenant record and is never sent. 0 when
     * the response omits it — which is what a server older than contract 1.31 answers —
     * and 0 on the two pending outcomes, where no principal has been established yet.
     * Both are the safe direction.
     *
     * Since contract 1.35 that reach can be narrowed per assignment, so this flag alone
     * no longer decides what to offer: consult `reachable_tenant_ids` as well
     * (§5.2.3 rule 3).
     *
     * Appended LAST so every existing designated or positional initializer of this struct
     * still compiles, and so `{0}` still means "no claim".
     */
    int organization_level;

    /**
     * The tenant this principal's record LIVES in (CONTRACT.md §5.2.2).
     *
     * Distinct from `tenant_id`, which is the tenant being ACTED ON — what the
     * `X-Axiam-Tenant` header names. The two hold the same value for every ordinary
     * principal and diverge only once an organization-level principal selects another
     * tenant to act on.
     *
     * This is where the account's own credentials belong, and what a §23 registration
     * record for THIS account must be sealed against — see
     * axiam_opaque_enrollment_for_self(). Filled from `tenant_id` when the server omits
     * `principal_tenant_id`, which is exactly right there: absent means EQUAL, not
     * unknown, because a server that cannot switch the acting tenant cannot make the two
     * differ. NULL when the response carries neither.
     */
    char *principal_tenant_id;

    /** Slug of `principal_tenant_id` — "organization" for an organization-level
     *  principal. NULL when the server omits it. */
    char *principal_tenant_slug;

    /**
     * The caller's organization as a UUID (§5.2.2 rule 3).
     *
     * Read this rather than resolving an organization slug through
     * `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
     * caller's own organization — a resolver that cannot work for an ordinary
     * administrator. NULL when the server omits it.
     */
    char *org_id;

    /**
     * The tenants this caller's roles reach, when they are narrowed (§5.2.3).
     *
     * NULL means UNRESTRICTED, which is both the common case and the only thing a server
     * older than contract 1.35 can mean — never "reaches nothing". A present list is a
     * deliberately narrowed organization-level account: confine any tenant switch to it,
     * because naming anything outside is refused at the header. An empty list on the wire
     * arrives here as NULL, for the same reason.
     *
     * Owned by the result and released by axiam_login_result_dispose().
     */
    char **reachable_tenant_ids;
    /** Entries in `reachable_tenant_ids`; 0 when it is NULL. */
    size_t reachable_tenant_ids_count;
} axiam_login_result_t;

/** Release heap members of a login result (not the struct itself). The
 *  Sensitive MFA tokens are zeroized before release (§7). */
void axiam_login_result_dispose(axiam_login_result_t *r);

/** POST /api/v1/auth/login. */
axiam_error_kind_t axiam_login(axiam_client_t *client,
                               const char *username_or_email,
                               const char *password,
                               axiam_login_result_t *out,
                               axiam_error_t *err);

/** POST /api/v1/auth/mfa/verify, with the challenge token as a raw string.
 *  Prefer axiam_verify_mfa_sensitive() when the token came from a
 *  axiam_login_result_t — it keeps the secret behind its Sensitive handle. */
axiam_error_kind_t axiam_verify_mfa(axiam_client_t *client,
                                    const char *challenge_token,
                                    const char *totp_code,
                                    axiam_login_result_t *out,
                                    axiam_error_t *err);

/**
 * POST /api/v1/auth/mfa/verify using the Sensitive challenge token returned by
 * axiam_login() (§7). The secret is never rendered or copied into a plain
 * caller-visible string.
 */
axiam_error_kind_t axiam_verify_mfa_sensitive(axiam_client_t *client,
                                              const axiam_sensitive_t *challenge_token,
                                              const char *totp_code,
                                              axiam_login_result_t *out,
                                              axiam_error_t *err);

/** POST /api/v1/auth/refresh (also used internally by the single-flight guard). */
axiam_error_kind_t axiam_refresh(axiam_client_t *client, axiam_error_t *err);

/**
 * POST /api/v1/auth/logout. The client's credentials and session state are cleared BEFORE the
 * request is sent, whatever the server then answers, and the answer writes nothing back.
 *
 * A refresh of this session already in flight is waited for; one that an earlier session sent
 * is not, and its answer is not used. With the bundled transport, a session whose
 * access cookie has expired (or whose logout is answered 401) is refreshed once, privately, and
 * logged out once. A refresh already in flight that fails, with 401 too, still lets the logout
 * be sent once with the token held. Only a 204 of the logout is AXIAM_OK: a refused refresh of
 * its own is an error, because it does not prove that the session is over. After an error, do
 * not tell the person that they are signed out.
 *
 * A logout ends only a session this client's own sign-in created. After
 * axiam_authenticate_device() the token names no session at the server: it is dropped, nothing
 * is sent and the result is AXIAM_OK. The client adopts no CIBA, device-grant or
 * client-credentials token; end a CIBA or device grant with axiam_revoke() on its refresh token.
 *
 * Because it can wait for a refresh, do not call it from inside a transport of your own while
 * that transport is carrying the refresh.
 */
axiam_error_kind_t axiam_logout(axiam_client_t *client, axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* Authorization                                                      */
/* ------------------------------------------------------------------ */

/**
 * @name Decision reason codes (§11 rule 9)
 *
 * The three codes the server currently emits. They are provided as string
 * constants rather than an enum on purpose: §11 rule 9 requires an unrecognised
 * code be surfaced *verbatim*, so a server that adds a fourth code must not
 * become a parse failure in every deployed client. Compare with `strcmp`, and
 * treat anything else as "some code this build does not know about".
 * @{
 */
/** An allow grant matched and no deny did. */
#define AXIAM_REASON_CODE_ALLOWED        "allowed"
/** Nothing matched — default deny. Tells the user to *ask an admin for access*. */
#define AXIAM_REASON_CODE_NO_GRANT       "no_grant"
/** An explicit deny rule matched and overrode any allow. *An admin already decided.* */
#define AXIAM_REASON_CODE_DENIED_BY_RULE "denied_by_rule"
/** @} */

/**
 * Single check result. reason and reason_code are owned; free with
 * axiam_check_result_dispose.
 */
typedef struct axiam_check_result {
    int allowed;    /**< 1 = permitted. */
    char *reason;   /**< Optional generic deny reason (may be NULL). */
    /**
     * §11 rule 9 machine-readable decision reason (may be NULL when the server
     * is older than the clause). One of the AXIAM_REASON_CODE_* constants, or
     * an unrecognised code passed through untouched. The allow/deny outcome is
     * carried by `allowed` alone — never re-derive it from this field.
     */
    char *reason_code;
} axiam_check_result_t;

void axiam_check_result_dispose(axiam_check_result_t *r);

/** One input row for a batch check. */
typedef struct axiam_check_input {
    const char *action;
    const char *resource_id;
    const char *scope;      /**< May be NULL. */
    const char *subject_id; /**< May be NULL (checks the authenticated caller). */
} axiam_check_input_t;

/**
 * POST /api/v1/authz/check. Argument order is (action, resource[, scope]) per §1.
 * scope and subject_id may be NULL. On 401 with an active session, a single
 * refresh (§9) is attempted and the request retried once.
 */
axiam_error_kind_t axiam_check_access(axiam_client_t *client,
                                      const char *action,
                                      const char *resource_id,
                                      const char *scope,
                                      const char *subject_id,
                                      axiam_check_result_t *out,
                                      axiam_error_t *err);

/** Alias of check_access for browser/UI page-gating scenarios (§1). */
axiam_error_kind_t axiam_can(axiam_client_t *client,
                             const char *action,
                             const char *resource_id,
                             const char *scope,
                             axiam_check_result_t *out,
                             axiam_error_t *err);

/**
 * POST /api/v1/authz/check/batch. Results are written to out_results (caller
 * provides an array of at least n entries) in the SAME order as the input.
 * *out_count is set to the number of results returned.
 *
 * The first n entries of out_results are cleared first, so an entry the server did not answer
 * reads as not allowed. For a list of up to 100 a shorter answer is AXIAM_OK with a smaller
 * *out_count. A longer list is split into requests of at most 100, sent in order (§11.2 rule 15);
 * when one of them fails, or is not answered in full, the whole call fails, *out_count is 0 and
 * no result is left to read. An `action` or `scope` longer than 256 bytes of UTF-8 is refused
 * before any request, here and in axiam_check_access().
 */
axiam_error_kind_t axiam_batch_check(axiam_client_t *client,
                                     const axiam_check_input_t *checks,
                                     size_t n,
                                     axiam_check_result_t *out_results,
                                     size_t *out_count,
                                     axiam_error_t *err);

/**
 * CONTRACT.md §6.2 (contract 1.70): which of this SDK's TLS transports offer the hybrid
 * post-quantum key-exchange group `X25519MLKEM768`. One member per transport the SDK
 * ships; this SDK ships REST only (no gRPC, no AMQP). A member is nonzero when that
 * transport offers the group, as its FIRST preference, in this runtime as configured.
 */
typedef struct axiam_post_quantum_kex {
    /** REST over the bundled libcurl transport: nonzero when it offers X25519MLKEM768. */
    int rest;
} axiam_post_quantum_kex_t;

/**
 * CONTRACT.md §6.2 rule 4 capability query. Performs no network I/O.
 *
 * The answer is derived from the stack actually in use, never hard-coded: `rest` is
 * nonzero only when libcurl runs on OpenSSL, on the same OpenSSL this library is linked
 * to, and that OpenSSL accepts the hybrid group list (OpenSSL 3.5 or later, or an
 * earlier one with a provider that implements the group) -- that is, when the SDK has
 * actually configured its own handle to offer `X25519MLKEM768` first.
 *
 * - `client` NULL: reports on the bundled transport as a new client would build it.
 * - A client built with axiam_client_config_set_transport(): the transport is the
 *   caller's, the SDK does not touch it and cannot establish what it offers, so `rest`
 *   is 0 (rule 3, reported honestly). A closed client also reports 0.
 *
 * Below the floor the handshake proceeds with classical key exchange and nothing fails;
 * the SDK never requires the hybrid group (rule 2).
 */
axiam_post_quantum_kex_t axiam_post_quantum_kex_available(const axiam_client_t *client);

/**
 * CONTRACT.md §6.2 rule 5 (diagnostics): copy the key-exchange group the most recent
 * TLS handshake of this client's bundled transport negotiated, as its TLS NamedGroup
 * name -- `"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`, ... -- into `buf`
 * (NUL-terminated); `"unknown"` when the TLS stack does not name it. Not a secret.
 *
 * Returns 1 when a name was copied; 0 when there is none (no request has completed a
 * handshake yet, the last one failed before its handshake finished, the client uses a
 * caller-supplied transport or is closed) or `buf_len` is too small (64 bytes always
 * suffices). Updated on every request, including one that reuses a pooled connection.
 */
int axiam_client_negotiated_key_exchange_group(const axiam_client_t *client, char *buf,
                                               size_t buf_len);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_CLIENT_H */
