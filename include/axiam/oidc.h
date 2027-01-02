/*
 * AXIAM C SDK — OIDC relying party, logout, device grant and token exchange
 * (CONTRACT.md §12, §12.7, §14, §15).
 *
 * WHY THIS FILE EXISTS AT ALL. Contract 1.10 and earlier deferred §12 in the
 * Swift, C and C++ SDKs: these are device- and IoT-oriented, and the
 * browser-redirect relying-party flow has no natural home in any of them.
 * Contract 1.11 (§12.6) reverses that, and the reason is worth keeping next to
 * the code. The persona argument only ever covered two of the thirteen
 * operations —
 * `oidc_begin` and `oidc_exchange`, the pair that genuinely assumes a browser.
 * The other seven are exactly what an embedded consumer wants:
 * `login_client_credentials` is machine-to-machine login, `introspect` and
 * `revoke` are ordinary questions a device asks about its own credentials, and
 * `oidc_refresh` is the grant the §9 single-flight guard was built for.
 * Meanwhile §14 (device grant) exists *because* a device cannot show a browser,
 * and §20 (UMA) already gave this SDK a `/oauth2/token` call — so by 1.10 it was
 * speaking OAuth2 at the token endpoint anyway, without the shared discovery
 * cache and ID-token validation §12 specifies. This file removes a divergence
 * rather than adding one.
 *
 * THE FOUR THINGS THIS SURFACE WILL NOT DO FOR YOU:
 *
 *  1. It stores no `state`, `nonce` or `code_verifier` (§12.3 rule 1). They come
 *     back out of axiam_oidc_begin() and the caller hands them to
 *     axiam_oidc_exchange(). There is no implicit cache, and the caller must
 *     also remember its own `redirect_uri` — RFC 6749 §4.1.3 requires it
 *     replayed byte-identically and axiam_authorization_request_t deliberately
 *     does not carry it (§12.1).
 *  2. It never skips ID-token validation. There is no flag, no "insecure" entry
 *     point, and no partial result: §12.4 rule 7 is all-or-nothing, so a token
 *     set whose `id_token` fails any check is discarded whole — the access and
 *     refresh tokens from the same response never reach the caller.
 *  3. It adopts nothing. Every operation here returns tokens; none of them
 *     become this client's own credential. §15.2 rule 5 makes that a MUST NOT
 *     for the exchanged token specifically, and this SDK takes the same posture
 *     everywhere rather than having two.
 *  4. It does not retry a grant. §16.2 lists `oidc_exchange`, `device_authorize`,
 *     `device_login` and `token_exchange` as ineligible, because their
 *     credentials are single-use: retrying replays a spent authorization code or
 *     device code and turns a blip into a hard `invalid_grant`. The same holds
 *     for axiam_login_with_provider_id_token() (§37.2 rule 10): the provider's
 *     ID token is single-use across the deployment. Only the
 *     read-only calls here — discovery, introspection, a `device_poll` that hit
 *     a 5xx — go through §16.
 *
 * OWNERSHIP. Every out-parameter carrying heap memory has a matching _dispose,
 * and every one is safe on NULL and on a zeroed struct, so a caller can dispose
 * unconditionally on the error path.
 */
#ifndef AXIAM_OIDC_H
#define AXIAM_OIDC_H

#include <stddef.h>

#include "axiam/client.h"
#include "axiam/error.h"
#include "axiam/sensitive.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Constants                                                          */
/* ------------------------------------------------------------------ */

/** §12.3 rule 6: the discovery cache TTL floor, seconds. A smaller configured
 *  value is raised to this, never honoured. */
#define AXIAM_OIDC_DISCOVERY_TTL_FLOOR_S 300L

/** §12.4 rule 5: the clock-skew ceiling, seconds. A larger configured value is
 *  clamped DOWN to this, not rejected. */
#define AXIAM_OIDC_MAX_CLOCK_SKEW_S 60L

/**
 * §12.4 rule 2: the unknown-`kid` re-fetch cooldown, seconds.
 *
 * "One re-fetch then fail" taken literally is unimplementable against a warm
 * cache without handing an attacker one JWKS fetch per forged `kid`. The rule
 * is per WINDOW: the first unknown `kid` triggers exactly one re-fetch and opens
 * the window; another unknown `kid` inside it re-consults the cached set with no
 * network call and fails immediately.
 */
#define AXIAM_OIDC_JWKS_REFETCH_COOLDOWN_S 60L

/** Contract 1.65 (§12.1 `idp_hint`, rule 2): the longest `idp_hint`, in UTF-8 bytes. An
 *  empty value and a longer one are refused locally, before any URL is built or any
 *  request sent. */
#define AXIAM_IDP_HINT_MAX_BYTES 256

/** Contract 1.65 (§37.1): `grant_type` of the native sign-in with a provider ID token. It is
 *  NOT token exchange (§15), which refuses ID tokens by name. */
#define AXIAM_PROVIDER_ID_TOKEN_GRANT_TYPE "urn:axiam:params:oauth:grant-type:provider-id-token"

/** RFC 8628 §3.2 default poll interval when the response omits one (§14.2 rule 2). */
#define AXIAM_DEVICE_DEFAULT_INTERVAL_S 5L
/** §14.2 rule 1: seconds added to the CURRENT interval on every `slow_down`. */
#define AXIAM_DEVICE_SLOW_DOWN_INCREMENT_S 5L

/** grant_type of the RFC 8628 device authorization grant (§14.1). */
#define AXIAM_DEVICE_CODE_GRANT_TYPE "urn:ietf:params:oauth:grant-type:device_code"
/** grant_type of the RFC 8693 token exchange (§15.1). */
#define AXIAM_TOKEN_EXCHANGE_GRANT_TYPE "urn:ietf:params:oauth:grant-type:token-exchange"
/**
 * The `actor_token_type` this SDK sends, and the `subject_token_type` a caller
 * names for the same-domain exchange of §15.1. There is no default: the type
 * is a required member of axiam_token_exchange_params_t.
 */
#define AXIAM_TOKEN_TYPE_ACCESS_TOKEN "urn:ietf:params:oauth:token-type:access_token"
/**
 * A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
 *
 * Pass it as axiam_token_exchange_params_t::subject_token_type to exchange a
 * partner IdP's token. AXIAM also accepts AXIAM_TOKEN_TYPE_ACCESS_TOKEN for an
 * external issuer, and refuses refresh and ID token types BY NAME.
 */
#define AXIAM_TOKEN_TYPE_JWT "urn:ietf:params:oauth:token-type:jwt"
/** The Back-Channel Logout 1.0 §2.4 event key §12.7.3 rule 3 requires. */
#define AXIAM_LOGOUT_EVENT_KEY "http://schemas.openid.net/event/backchannel-logout"

/**
 * @name §12.3 rule 3 ID-token validation reason codes
 *
 * A CLOSED vocabulary of exactly seven. No SDK may add an eighth, so several
 * distinct failures deliberately share one code and the sharing is normative,
 * not incidental:
 *
 *  - `token_expired` covers EVERY §12.4 rule 5 time failure — a past `exp`, an
 *    ABSENT `exp`, an absent or future `iat`, and a future `nbf`. There is no
 *    `token_not_yet_valid` and no `missing_exp`.
 *  - `unknown_kid` covers "the JOSE header carries no `kid` at all" as well as
 *    "no key matches it", and a JWKS transport failure during the rule-2
 *    re-fetch surfaces here rather than as `invalid_signature`.
 *  - `invalid_alg` covers a JOSE header that cannot be parsed at all, since the
 *    algorithm cannot then be established.
 *  - `invalid_signature` is the catch-all, so no unclassified case needs a code
 *    of its own.
 *
 * Read them from axiam_error_t::id_token_reason. A caller needing finer
 * granularity reads the message, not the code.
 * @{
 */
#define AXIAM_OIDC_REASON_INVALID_ALG       "invalid_alg"
#define AXIAM_OIDC_REASON_UNKNOWN_KID       "unknown_kid"
#define AXIAM_OIDC_REASON_INVALID_SIGNATURE "invalid_signature"
#define AXIAM_OIDC_REASON_INVALID_ISSUER    "invalid_issuer"
#define AXIAM_OIDC_REASON_INVALID_AUDIENCE  "invalid_audience"
#define AXIAM_OIDC_REASON_TOKEN_EXPIRED     "token_expired"
#define AXIAM_OIDC_REASON_NONCE_MISMATCH    "nonce_mismatch"
/** A code exchange was answered without an `id_token`. */
#define AXIAM_OIDC_REASON_ID_TOKEN_MISSING  "id_token_missing"
/** @} */

/* ------------------------------------------------------------------ */
/* Types                                                              */
/* ------------------------------------------------------------------ */

/**
 * RFC 8705 §5 `mtls_endpoint_aliases` — the seven endpoints re-based on the
 * host that performs the mutual-TLS handshake (wire schema `MtlsEndpointAliases`,
 * contract 1.40; the seventh, `backchannel_authentication_endpoint`, contract
 * 1.58 — CONTRACT.md §21.3.1 as amended for §33 CIBA). All members owned; NULL when the server named that endpoint
 * no alias.
 *
 * A TLS listener decides whether to request a client certificate during the
 * handshake, before it has seen any HTTP, so "ask for a certificate on
 * `/oauth2/token` but not on `/oauth2/authorize`" is not something one listener
 * can do. A deployment wanting both runs two, and this object names the second.
 *
 * Only these seven are ever aliased. `authorization_endpoint` and
 * `end_session_endpoint` are front-channel and `jwks_uri` is public key
 * material, so CONTRACT.md §21.3 rule 2 forbids synthesising an alias for any of
 * them — sending a browser to an mTLS host raises a native certificate-chooser
 * dialog most users cannot answer. `issuer` is not an endpoint and does not move
 * either: §12.4 rule 3 still compares `iss` against it by exact string.
 *
 * EVERY MEMBER MAY BE NULL, though the server's schema marks them required.
 * AXIAM builds them from one path through a shared macro and so always publishes
 * the complete set, but RFC 8705 §5 permits an OP to alias fewer, and the shape
 * of this member must never be why a client stops working — the same principle
 * rule 2 point 1 states for the object as a whole, one level in. A NULL entry
 * falls back to the top-level endpoint of the same name, exactly as an absent
 * object does.
 */
typedef struct axiam_mtls_endpoint_aliases {
    /** RFC 8705 §2 client authentication, and §3 the mint of a bound token. */
    char *token_endpoint;
    /** OIDC Core §5.3, reached with an access token that may carry `cnf`. */
    char *userinfo_endpoint;
    /** RFC 7009 §2.1 — authenticates the client. */
    char *revocation_endpoint;
    /** RFC 7662 §2.1 — authenticates the caller. */
    char *introspection_endpoint;
    /** RFC 8628 §3.1 — authenticates the client. */
    char *device_authorization_endpoint;
    /** RFC 9126 §2 — authenticates the client. */
    char *pushed_authorization_request_endpoint;
    /**
     * CIBA Core §7 (CONTRACT.md §33, contract 1.58) — authenticates the client: a
     * `tls_client_auth` CIBA client, the FAPI-CIBA shape, presents its certificate
     * at `bc-authorize` exactly as at the token endpoint. Added at the END of the
     * struct, so the six members before it keep their offsets.
     */
    char *backchannel_authentication_endpoint;
} axiam_mtls_endpoint_aliases_t;

/**
 * The OIDC discovery document (§12.1), read from
 * `/.well-known/openid-configuration`. All members owned; NULL when the server
 * sent no such field.
 *
 * `issuer` is the AUTHORITATIVE issuer for the §12.4 rule 3 check. The server
 * derives it from its own configuration, so behind a proxy it may legitimately
 * differ from the base URL this document was fetched from — §12.3 rule 6
 * forbids rejecting a document over that mismatch. Endpoints are likewise read
 * from here rather than concatenated onto the issuer, including `jwks_uri`.
 */
typedef struct axiam_oidc_config {
    char *issuer;
    char *authorization_endpoint;
    char *token_endpoint;
    char *jwks_uri;
    char *userinfo_endpoint;
    char *introspection_endpoint;
    char *revocation_endpoint;
    /** §12.7.2 rule 1: where axiam_logout_url() sends the user agent. */
    char *end_session_endpoint;
    /** §14.1: where axiam_device_authorize() starts the grant. */
    char *device_authorization_endpoint;
    /**
     * §26.1: RFC 9126 pushed authorization request endpoint, where
     * axiam_oidc_par() pushes.
     *
     * NULL when the server does not implement PAR. Its absence is an error at
     * call time, never a cue to build the URL by concatenation — and for a FAPI
     * 2.0 client it is fatal rather than a fallback, since §21.1 refuses a
     * `fapi2` registration that does not set `require_par`.
     */
    char *pushed_authorization_request_endpoint;
    char **scopes_supported;
    size_t scopes_supported_count;
    char **response_types_supported;
    size_t response_types_supported_count;
    /**
     * Advertised ID-token algorithms. INFORMATIONAL ONLY: §12.4 rule 1 pins
     * verification to `EdDSA` and `ES384` regardless of what this list says, so a server
     * that additionally advertised `RS256` could not talk this SDK into it.
     */
    char **id_token_signing_alg_values_supported;
    size_t id_token_signing_alg_values_supported_count;
    /**
     * §21.3 rule 2 / RFC 8705 §5: the endpoint aliases for a deployment that
     * terminates mutual TLS on a host other than the issuer's own
     * (contract 1.40).
     *
     * `has_mtls_endpoint_aliases` is 0 — and `mtls_endpoint_aliases` is
     * zeroed — when the document carried none. THAT MEANS "no separate host",
     * NOT "mTLS unsupported": a deployment running `client_auth = optional` on
     * one listener serves both populations at the conventional endpoints and
     * correctly publishes nothing here. A client treating absence as an error
     * would refuse the most common mTLS topology AXIAM ships.
     */
    axiam_mtls_endpoint_aliases_t mtls_endpoint_aliases;
    /** 1 when the document carried an `mtls_endpoint_aliases` object. */
    int has_mtls_endpoint_aliases;
    /**
     * RFC 7636 §4.2 / RFC 8414: the PKCE code-challenge methods the OP supports
     * (§21.5, contract 1.42).
     *
     * NULL — with a count of 0 — when the document carried none, and that is
     * NOT the same as `["S256"]`. RFC 8414 defines no default for this member,
     * so its absence says nothing about what the OP accepts; §21.5 states this
     * explicitly. `openapi.json` marks the member required because AXIAM always
     * publishes it, but this struct must still parse a document from a
     * non-AXIAM OP, exactly as every neighbouring `*_supported` member here is
     * already modelled as "may be absent".
     *
     * INFORMATIONAL ONLY, like the algorithm list above: §12.5 pins this SDK to
     * S256 unconditionally, so a document omitting it — or advertising `plain`
     * — changes nothing about what axiam_oidc_begin() sends.
     */
    char **code_challenge_methods_supported;
    size_t code_challenge_methods_supported_count;
    /**
     * RFC 8414 §2: the JWS algorithms the token endpoint accepts for the
     * signature on a `private_key_jwt` or `client_secret_jwt` assertion
     * (§21.5, contract 1.42).
     *
     * NULL with a count of 0 when absent, for the same reason as above. This
     * SDK authenticates with `client_secret_post` (§5 rule 3) and so never
     * signs such an assertion; the member is surfaced so a caller can report
     * what the deployment supports, not so the SDK can act on it (§21.5: an
     * advertised capability is a statement about the deployment, not an
     * instruction to the client).
     */
    char **token_endpoint_auth_signing_alg_values_supported;
    size_t token_endpoint_auth_signing_alg_values_supported_count;
    /**
     * CIBA Core §4 / CONTRACT.md §33.1 (contract 1.58): where axiam_ciba_initiate()
     * posts. NULL when the server does not support CIBA — an error at call time,
     * never a cue to build the URL by concatenation.
     */
    char *backchannel_authentication_endpoint;
    /** `poll` and/or `ping` (AXIAM offers no push). NULL with a count of 0 when absent. */
    char **backchannel_token_delivery_modes_supported;
    size_t backchannel_token_delivery_modes_supported_count;
    /** The algorithms a signed CIBA request may use (§33.2). Informational. */
    char **backchannel_authentication_request_signing_alg_values_supported;
    size_t backchannel_authentication_request_signing_alg_values_supported_count;
    /** AXIAM publishes `false`: no user code is ever sent (§33.3 rule 3). Valid only
     *  when `has_backchannel_user_code_parameter_supported` is 1. */
    int backchannel_user_code_parameter_supported;
    int has_backchannel_user_code_parameter_supported; /**< 1 when the member was present. */
} axiam_oidc_config_t;

/**
 * What axiam_oidc_begin() returns (§12.1): everything needed to start the
 * redirect and, later, to finish it.
 *
 * THE CALLER OWNS ALL THREE CORRELATION VALUES (§12.3 rule 1). This SDK stores
 * none of them — not on the client, not in a global, not in an implicit cache —
 * so `state`, `nonce` and `code_verifier` must be persisted by the application
 * (typically in its own session) and handed back to axiam_oidc_exchange().
 *
 * THERE IS NO `redirect_uri` MEMBER, and that is the contract's shape rather
 * than an omission (§12.1). `oidc_exchange` must replay it byte-identically, so
 * the caller has to remember it alongside the three below. It is a real footgun
 * and §12.1 calls it out deliberately.
 */
typedef struct axiam_authorization_request {
    /** The URL to send the user agent to. */
    char *url;
    /** CSRF correlation value. NOT a secret (§12.3 rule 2) — the caller compares
     *  it on return, so it has to be readable. */
    char *state;
    /** Replay-protection value, checked into the ID token by the server and
     *  asserted by §12.4 rule 6. Not a secret, for the same reason. */
    char *nonce;
    /** The PKCE verifier whose S256 challenge went out in the URL. Secret for
     *  its WHOLE lifetime, including while it sits here (§12.5). */
    axiam_sensitive_t *code_verifier;
} axiam_authorization_request_t;

/**
 * The validated claims of an ID token (§12.4). Present on a token set only when
 * the response carried an `id_token` AND every §12.4 rule passed.
 */
typedef struct axiam_id_token_claims {
    char *subject;
    char *issuer;
    char **audience;
    size_t audience_count;
    long long expires_at;
    long long issued_at;
    char *nonce;            /**< NULL when the token carried none. */
    char *authorized_party; /**< `azp`; required by §12.4 rule 4 when `aud` is multi-valued. */
    /**
     * OIDC Core §5.1 `email`.
     *
     * NULL AGAINST AXIAM AS OF CONTRACT 1.42. AXIAM no longer puts `email` in
     * the ID token: OIDC Core §5.4 reserves the standard claims for UserInfo
     * and for an ID token whose request asked for them, and an ID token is an
     * authentication receipt rather than a profile. The field is kept, and is
     * still parsed, because an ID token from a NON-AXIAM OP may legitimately
     * carry one — but code that read a user's address out of here against
     * AXIAM now reads NULL, silently, on every login.
     *
     * Where the address actually is: the `email` member of
     * ::axiam_login_result_t, which the §3 login response fills directly.
     */
    char *email;
    char *preferred_username;
    /**
     * AXIAM's non-standard `tenant_id` claim.
     *
     * NULL AGAINST AXIAM AS OF CONTRACT 1.42, for the same reason as `email`
     * above, and with the same consequence: silently absent rather than wrong.
     * Still parsed, because this SDK is a general OIDC relying party and must
     * keep whatever claims the OP it is pointed at actually sends.
     *
     * Where the tenant actually is, in preference order:
     *
     *   - the ACCESS TOKEN's claims. `axiam_jwt_verify()` hands back the
     *     verified payload as JSON, and `tenant_id` and `org_id` are both on
     *     it. This is the authoritative pair — it is the one the SDK itself
     *     uses, in `resolve_ids_from_login()`.
     *   - ::axiam_login_result_t's `tenant_id` / `principal_tenant_id`, filled
     *     from the §3 login response body.
     *   - ::axiam_mgmt_resolved_tenant_id(), for the tenant a §27 call would
     *     address.
     *
     * Do not reach for the ID token for either identifier.
     */
    char *tenant_id;
    char **roles;
    size_t roles_count;
    /**
     * The complete claim set as JSON, verbatim.
     *
     * §12.1 requires SDKs to PRESERVE claims beyond the named ones and forbids
     * rejecting unknown ones — the ID token's full claim set is not enumerated
     * by `openapi.json`. In a language with an open map this is a dictionary
     * member; in C it is the raw object, which a caller parses with whatever
     * JSON library it already has.
     */
    char *raw_claims_json;
} axiam_id_token_claims_t;

/**
 * The result of every §12 token-endpoint grant (§12.1).
 *
 * `id_claims` is non-NULL exactly when `id_token` is, because there is no path
 * that returns an unvalidated ID token: §12.4 rule 7 discards the whole set on
 * any validation failure.
 */
typedef struct axiam_oidc_token_set {
    axiam_sensitive_t *access_token;
    char *token_type;
    long expires_in;
    char *scope;                          /**< NULL when the server sent none. */
    axiam_sensitive_t *refresh_token;     /**< NULL when the grant issued none. */
    axiam_sensitive_t *id_token;          /**< NULL when the grant issued none. */
    axiam_id_token_claims_t *id_claims;   /**< Validated claims of `id_token`. */
} axiam_oidc_token_set_t;

/** The `cnf` of a sender-constrained token (§12.1, contract 1.77): the holder has to prove
 * every method it names (§10.1 rule 9). */
typedef struct axiam_token_confirmation {
    char *x5t_s256;    /**< `x5t#S256`, or NULL. */
    char *jkt;         /**< `jkt`, or NULL. */
    int other_members; /**< Non-zero when `cnf` names something else, or is not as expected:
                            such a token cannot be verified here, so refuse it. */
} axiam_token_confirmation_t;

/** One entry of a permission token's `permissions` (§20). */
typedef struct axiam_token_permission {
    char *resource_id;
    char **resource_scopes;
    size_t resource_scope_count;
    long long expires_at;
} axiam_token_permission_t;

/**
 * RFC 7662 introspection result (§12.1).
 *
 * `active` is the only field guaranteed present — an inactive token answers
 * `{"active":false}` and nothing else, which is the whole point of the endpoint.
 * Numeric members are 0 when the server sent none.
 */
typedef struct axiam_introspection_result {
    int active;
    char *scope;
    char *client_id;
    char *username;
    char *token_type;
    char *subject;
    char *audience;
    char *issuer;
    char *jwt_id;
    long long expires_at;
    long long issued_at;
    /** NULL when the server sent no `cnf`. A `cnf` of `{}` is not NULL. */
    axiam_token_confirmation_t *cnf;
    /** Non-zero when the server sent `permissions`, also an empty list. */
    int has_permissions;
    axiam_token_permission_t *permissions;
    size_t permission_count;
} axiam_introspection_result_t;

/** `POST /api/v1/auth/federation/oidc/start` (§12.1) — where to send the user
 *  agent for upstream-IdP federation, and the single-use `state` tying the
 *  callback to it. There is no nonce here: the server keeps the federation
 *  nonce server-side (§12.1 note 7), so an SDK has nothing to check. */
typedef struct axiam_sso_start_result {
    char *authorize_url;
    char *state;
    long expires_in_secs;
} axiam_sso_start_result_t;

/**
 * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — the completed
 * federation login.
 *
 * CARRIES NO TOKEN MATERIAL. The session arrives as `Set-Cookie` and lands in
 * the §4 cookie jar (§12.1 note 6); a client without a persistent cookie store
 * silently loses it.
 */
typedef struct axiam_sso_complete_result {
    char *user_id;
    char *session_id;
    char *redirect_uri; /**< May be NULL. */
    long expires_in;
} axiam_sso_complete_result_t;

/* ---- §12.1 login providers (contract 1.37; rule 12a added at 1.38) ---- */

/** `protocol` value selecting axiam_sso_start() (§12.1 note 10). */
#define AXIAM_FEDERATION_PROTOCOL_OIDC_CONNECT "OidcConnect"
/** `protocol` value selecting axiam_sso_start_oauth2() (§12.1 note 10). */
#define AXIAM_FEDERATION_PROTOCOL_OAUTH2 "OAuth2"
/** `protocol` value selecting the SAML login endpoint, which is NOT a §12
 *  vocabulary operation and therefore has no function here. */
#define AXIAM_FEDERATION_PROTOCOL_SAML "Saml"

/** The query parameter a handoff code arrives in on the SPA callback route
 *  (§12.1 note 12). */
#define AXIAM_HANDOFF_QUERY_PARAM "axiam_handoff"
/** How long a handoff code stays redeemable, in seconds (§12.1 note 12). */
#define AXIAM_HANDOFF_CODE_TTL_SECONDS 60

/**
 * One sign-in button, from `GET /api/v1/auth/federation/providers` (§12.1).
 *
 * Carries what a button needs and nothing else: there is no `client_id`, no
 * `metadata_url`, no endpoint URL and no secret in this shape. The server builds
 * it as a dedicated unauthenticated response rather than narrowing the admin one,
 * so a field added to the admin response cannot reach here by inheritance.
 */
typedef struct axiam_federation_provider {
    char *id;            /**< Config id, echoed back to the start operation. */
    char *provider_kind; /**< Branding only. NEVER what selects the start op. */
    char *display_name;  /**< The operator's display name. */
    /**
     * `OidcConnect`, `Saml` or `OAuth2` — selects the start operation (note 10).
     *
     * Deliberately the wire string and not an enum: the server may add a
     * protocol, and a closed enum would fail the parse of the whole list over
     * one provider this build predates. Compare against the three
     * AXIAM_FEDERATION_PROTOCOL_* macros and treat anything else as
     * "cannot start this one here".
     */
    char *protocol;
    /** The operator's uploaded button icon as a bounded raster `data:` URL.
     *  MAY BE NULL, and is for most providers. */
    char *button_icon;
    int has_bundled_mark; /**< 1 when AXIAM ships this provider's own mark. */
    int inherited;        /**< 1 when inherited from the organization (note 13). */
} axiam_federation_provider_t;

/**
 * The providers listing.
 *
 * AN EMPTY LIST IS A SUCCESS, and the only success there is (§12.1 note 9). An
 * unknown organization, a known one with no providers, and a request naming no
 * organization at all all answer `200` with `count == 0`. This SDK never turns
 * that into a not-found error and never refuses the call client-side: the
 * endpoint is shaped so it cannot enumerate org or tenant slugs, and restoring
 * the distinction would restore the oracle. A caller learns it named the
 * workspace wrongly at the start operations, where every failure is a uniform
 * `401`.
 */
typedef struct axiam_federation_provider_list {
    axiam_federation_provider_t *items; /**< NULL when count is 0. */
    size_t count;
} axiam_federation_provider_list_t;

/**
 * A verified back-channel logout token (§12.7.3).
 *
 * NEVER COLLAPSED TO A BOOLEAN, per §12.7.3: the relying party has to know
 * WHICH session to end, and a verifier that only says "valid" forces the caller
 * to re-parse the token themselves with none of the checks applied.
 *
 * `jwt_id` is surfaced so the RP can deduplicate. This SDK deliberately does
 * NOT dedup internally: delivery is at-least-once, so a valid token legitimately
 * arrives twice, and a library with no durable store would silently drop a real
 * second logout after a restart.
 *
 * WHEN `sid` IS PRESENT, END THAT SESSION ONLY. Falling back to "every session
 * for `sub`" is an over-reach the server itself refuses to make.
 */
typedef struct axiam_verified_logout_token {
    char *sid;     /**< May be NULL — but not together with `subject`. */
    char *subject; /**< May be NULL — but not together with `sid`. */
    char *jwt_id;
    char *issuer;
    long long issued_at;
} axiam_verified_logout_token_t;

/**
 * `POST /oauth2/device_authorization` (§14.1) — the codes a device shows its
 * user.
 *
 * `verification_uri_complete` embeds the user code so a device that can render
 * a QR code does not make the user type anything. It is surfaced when the server
 * sends it and NEVER synthesised by concatenation when it does not (§14.3): its
 * format is the server's to choose.
 */
typedef struct axiam_device_authorization {
    /** A bearer credential for the life of the grant (§14.5), hence wrapped. */
    axiam_sensitive_t *device_code;
    /** The code the USER types. Not wrapped — §14.5 is explicit that wrapping it
     *  would defeat the one thing it exists for. It still must not be logged;
     *  displaying it is the caller's job. */
    char *user_code;
    char *verification_uri;
    char *verification_uri_complete; /**< NULL when the server sent none. */
    /** Seconds until the whole grant expires. Polling stops here (§14.2 rule 4). */
    long expires_in;
    /** Seconds between polls, from the RESPONSE (§14.2 rule 2). 5 when omitted. */
    long interval;
} axiam_device_authorization_t;

/**
 * `POST /oauth2/token` with the RFC 8693 grant (§15.1) — a NARROWER token.
 *
 * There is no refresh-token member, and §15.2 rule 4 makes that structural
 * rather than incidental: an exchange only ever narrows, and a refresh token
 * would let the holder re-widen later. Re-run the exchange for a fresh one.
 */
typedef struct axiam_exchanged_token {
    axiam_sensitive_t *access_token;
    /** §15.2 rule 6: surfaced, never dropped — a client that asked for one type
     *  and received another has to be able to tell. */
    char *issued_token_type;
    char *token_type;
    /** The scopes actually GRANTED, which §15.2 rule 7 permits to be narrower
     *  than the ones requested even on success. Read it. */
    char *scope;
    long expires_in;
} axiam_exchanged_token_t;

/* ------------------------------------------------------------------ */
/* §12 — the thirteen canonical operations                            */
/* ------------------------------------------------------------------ */

/**
 * `GET /.well-known/openid-configuration` (§12.1).
 *
 * Cached on the client for axiam_client_config_set_oidc_discovery_ttl() seconds
 * (default and floor: 300). §12.3 rule 6 governs the cache: it is
 * per-client-instance, which satisfies the origin rule by construction because a
 * client is bound to one base URL for its lifetime; it is NOT keyed on the
 * tenant, because the document is a per-origin protocol artifact with no
 * tenant-specific content. Concurrent callers share a single in-flight fetch.
 *
 * Every operation below calls this itself, so a caller normally never needs to —
 * except axiam_oidc_begin() and axiam_logout_url(), which take a document
 * because they perform no I/O of their own.
 *
 * @param out Filled on success; dispose with axiam_oidc_config_dispose().
 */
axiam_error_kind_t axiam_oidc_discover(axiam_client_t *client,
                                       axiam_oidc_config_t *out,
                                       axiam_error_t *err);

/**
 * Build the authorization-request URL (§12.1). PURE LOCAL COMPUTATION — no
 * network I/O, and it does not acquire the client's transport (§12.6).
 *
 * Constructs, per §12.1: a 32-byte CSPRNG `state` and `nonce`, base64url
 * without padding; a 43-character `code_verifier` from the RFC 7636 §4.1
 * unreserved set; `code_challenge = BASE64URL(SHA256(ASCII(verifier)))` with
 * `code_challenge_method=S256`; and a URL carrying exactly the eight permitted
 * query parameters and no others. `openid` is added to the scope when the caller
 * omits it.
 *
 * @param config       An already-fetched document (axiam_oidc_discover()). The
 *                     `authorization_endpoint` comes from it, never hardcoded.
 * @param redirect_uri Required, and the CALLER must remember it: §12.1 keeps it
 *                     off axiam_authorization_request_t, and axiam_oidc_exchange()
 *                     must replay it byte-identically.
 * @param scope        May be NULL, in which case "openid" is used.
 * @param out          Filled on success; dispose with
 *                     axiam_authorization_request_dispose().
 */
axiam_error_kind_t axiam_oidc_begin(axiam_client_t *client,
                                    const axiam_oidc_config_t *config,
                                    const char *redirect_uri,
                                    const char *scope,
                                    axiam_authorization_request_t *out,
                                    axiam_error_t *err);

/**
 * As axiam_oidc_begin(), plus the optional `idp_hint` of CONTRACT.md §12.1 (contract 1.65):
 * the provider a relying party that already knows which one its user wants ("Sign in with
 * Google" in its own UI) sends the browser straight to, skipping the provider chooser.
 *
 * `axiam_oidc_begin()` is this call with `idp_hint == NULL`, so nothing existing changes.
 *
 * When set, the URL carries it as the query parameter **`axiam_idp_hint`** — the ninth
 * parameter of §12.1 rule 5 — exactly once. There is no `kc_idp_hint` alias and this SDK
 * emits none. The value is a provider's UUID, its `provider_slug` or a branded kind name
 * (`google`, `github`, `facebook`, `apple`, `microsoft`); the server resolves it, and ignores
 * one that resolves to nothing (so the response is byte-identical to a request without one).
 *
 * The ONLY validation is emptiness and length: an empty string or one longer than
 * AXIAM_IDP_HINT_MAX_BYTES (256) bytes is refused with AXIAM_ERR_NETWORK, `transport_cause`
 * 400 (this SDK's local ValidationError) and NO URL built. The value is never trimmed,
 * case-folded, parsed as a UUID or looked up against axiam_sso_providers().
 *
 * @param idp_hint NULL for none (the parameter is then absent, not empty).
 */
axiam_error_kind_t axiam_oidc_begin_with_hint(axiam_client_t *client,
                                              const axiam_oidc_config_t *config,
                                              const char *redirect_uri,
                                              const char *scope,
                                              const char *idp_hint,
                                              axiam_authorization_request_t *out,
                                              axiam_error_t *err);

/** Arguments to axiam_oidc_exchange(). All borrowed. */
typedef struct axiam_oidc_exchange_params {
    /** The authorization code from the redirect. Single-use — hence no retry. */
    const char *code;
    /** The verifier axiam_oidc_begin() produced, kept by the caller (§12.3 rule 1). */
    const axiam_sensitive_t *code_verifier;
    /** Replayed BYTE-IDENTICALLY from the authorization request (RFC 6749 §4.1.3). */
    const char *redirect_uri;
    /**
     * The nonce axiam_oidc_begin() produced. REQUIRED: §12.4 rule 6 makes the
     * check mandatory for this operation — the helper always requests `openid`,
     * so the server always issues a nonce, and a caller with nothing to compare
     * against is a caller who has lost replay protection.
     */
    const char *nonce;
    /** Tenant UUID for the mandatory `?tenant_id=` query parameter. NULL falls
     *  back to the client's configured tenant_id; a SLUG is never a substitute
     *  (§12.3 rule 4) and is refused client-side, with no wire call. */
    const char *tenant_id;
} axiam_oidc_exchange_params_t;

/**
 * `POST /oauth2/token` with `grant_type=authorization_code` (§12.1).
 *
 * Validates the returned `id_token` against every §12.4 rule before returning,
 * and discards the ENTIRE token set on any failure (rule 7) — the access and
 * refresh tokens from the same response are never handed back. The failing rule
 * is named in axiam_error_t::id_token_reason.
 *
 * NOT RETRIED, ever (§16.2): the authorization code is consumed by the attempt,
 * so a retry replays a spent credential and turns a transient blip into an
 * `invalid_grant` the caller cannot interpret.
 *
 * @param out Filled on success; dispose with axiam_oidc_token_set_dispose().
 */
axiam_error_kind_t axiam_oidc_exchange(axiam_client_t *client,
                                       const axiam_oidc_exchange_params_t *params,
                                       axiam_oidc_token_set_t *out,
                                       axiam_error_t *err);

/**
 * `POST /oauth2/token` with `grant_type=refresh_token` (§12.1).
 *
 * A DISTINCT OPERATION from axiam_refresh(), which drives the cookie/opaque
 * session at `/api/v1/auth/refresh` (§5.1). The two must not be merged, aliased
 * or made to fall back to one another, and this SDK keeps them in separate
 * functions with separate guards for exactly that reason.
 *
 * SINGLE-FLIGHT (§12.1, §9 rule 2). Concurrent callers presenting the SAME
 * refresh token share ONE wire call and its one outcome; callers with different
 * tokens do not contend. That is not a performance tweak — AXIAM rotates refresh
 * tokens, so two threads racing on one token would spend it twice and the loser
 * would get an `invalid_grant` for a token that was perfectly good a millisecond
 * earlier. §9 rule 5 permits this dedicated guard rather than the §1 cookie
 * guard, whose API compares an access token's freshness — a comparison with no
 * meaning for a `refresh_token` grant.
 *
 * @param scope Optional; omitted rather than sent empty when NULL.
 * @param out   Filled on success; dispose with axiam_oidc_token_set_dispose().
 */
axiam_error_kind_t axiam_oidc_refresh(axiam_client_t *client,
                                      const axiam_sensitive_t *refresh_token,
                                      const char *scope,
                                      const char *tenant_id,
                                      axiam_oidc_token_set_t *out,
                                      axiam_error_t *err);

/**
 * `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) — the
 * machine-to-machine login.
 *
 * TWO KINDS OF PRINCIPAL USE THIS AND THE TOKEN DIFFERS (§12.1). The configured
 * `client_id` names either an OAuth2 client (`oa_…`) or a service account
 * (`sa_…`); the request is byte-identical, so nothing here changes. What
 * changes is the token: a service account's `sub` is its UUID rather than the
 * client id (check `sub_kind` before assuming either), and it carries NO `scope`
 * claim at all — a service account registers no scopes, so requesting one
 * answers `invalid_scope`, and its authorization comes from its assigned roles.
 * Both kinds get `aud: axiam:m2m`, so a §10 guard fronting a resource server
 * that accepts machine callers must be configured to expect that (§10.1 rule 6);
 * a guard expecting `axiam:user` rejects them, correctly.
 *
 * ADOPTION IS A MAY (§12.1) AND THIS SDK DOES NOT. The token is returned;
 * nothing is installed on the client. §14.3 rule 4 requires
 * axiam_device_login() to take the same posture, and it does.
 *
 * @param out Filled on success; dispose with axiam_oidc_token_set_dispose().
 */
axiam_error_kind_t axiam_login_client_credentials(axiam_client_t *client,
                                                  const char *scope,
                                                  const char *tenant_id,
                                                  axiam_oidc_token_set_t *out,
                                                  axiam_error_t *err);

/**
 * `POST /oauth2/introspect` (§12.1) — RFC 7662.
 *
 * CONFIDENTIAL CLIENTS ONLY (§12.1 rule 4): `token`, `client_id` and
 * `client_secret` are all required, so a client built without a secret is
 * refused here client-side rather than sending a request that cannot succeed.
 *
 * A `401` carrying an `OAuth2ErrorResponse` is a CLIENT-AUTHENTICATION failure,
 * not a session expiry: §12.3 rule 3 forbids it entering the §9 refresh guard,
 * because refreshing cannot fix a wrong client secret.
 *
 * @param token_type_hint Optional ("access_token", "refresh_token"); omitted
 *                        rather than sent empty when NULL.
 * @param out             Filled on success; dispose with
 *                        axiam_introspection_result_dispose().
 */
axiam_error_kind_t axiam_introspect(axiam_client_t *client,
                                    const axiam_sensitive_t *token,
                                    const char *token_type_hint,
                                    const char *tenant_id,
                                    axiam_introspection_result_t *out,
                                    axiam_error_t *err);

/**
 * `POST /oauth2/revoke` (§12.1) — RFC 7009. Returns no body.
 *
 * IDEMPOTENT BY DESIGN: per RFC 7009 the server answers `200` for an unknown,
 * expired or already-revoked token, and this function MUST report that as
 * success — that idempotence is the whole point of the endpoint. A `5xx` is
 * still a failure (§12.1 rule 5, corrected in contract 1.5: returning void does
 * not turn a server error into a success), and a `401` is a client-authentication
 * failure that does not enter the §9 guard.
 *
 * A public client may revoke: with no client secret configured, `client_id` is sent alone.
 */
axiam_error_kind_t axiam_revoke(axiam_client_t *client,
                                const axiam_sensitive_t *token,
                                const char *token_type_hint,
                                const char *tenant_id,
                                axiam_error_t *err);

/**
 * `POST /api/v1/auth/federation/oidc/start` (§12.1) — begin SSO against an
 * upstream IdP.
 *
 * Carries org/tenant context in the JSON body per §5.1: one tenant form and one
 * org form, whichever this client was constructed with. Slug forms are valid
 * here — unlike the five `/oauth2/` operations, which need a UUID query
 * parameter.
 *
 * §12.4 DOES NOT APPLY to this pair: no ID token reaches the SDK, and the
 * federation nonce never leaves the server (§12.1 note 7). Round-trip `state`
 * unmodified into axiam_sso_complete() and do not synthesise a nonce.
 *
 * @param out Filled on success; dispose with axiam_sso_start_result_dispose().
 */
axiam_error_kind_t axiam_sso_start(axiam_client_t *client,
                                   const char *federation_config_id,
                                   const char *redirect_uri,
                                   axiam_sso_start_result_t *out,
                                   axiam_error_t *err);

/**
 * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — complete SSO.
 *
 * The session arrives as `Set-Cookie` (§12.1 note 6), so the §4 cookie-jar
 * requirement applies verbatim: the default libcurl transport keeps one, and a
 * caller who substituted a transport without cookie support loses the session
 * silently.
 *
 * On success this adopts the session exactly as a WebAuthn AUTHENTICATE
 * ceremony's completion does: marks the client authenticated, drops any
 * device credential, and resets the §5.2 rule 1 acting-tenant gate to
 * "unknown" — this response carries no `user` object at all, so a PREVIOUS
 * session's `organization_level`/`reachable_tenant_ids` must not leak into
 * this one. A failed completion leaves the gate untouched.
 *
 * @param out Filled on success; dispose with axiam_sso_complete_result_dispose().
 */
axiam_error_kind_t axiam_sso_complete(axiam_client_t *client,
                                      const char *code,
                                      const char *state,
                                      axiam_sso_complete_result_t *out,
                                      axiam_error_t *err);

/**
 * axiam_sso_complete() for an application with its own callback page (§12.1 rule 12e, contract
 * 1.77): `callback_config_id` is the id of the provider whose callback address the browser came
 * back to (the last path segment), `iss` the `iss` parameter of that return. Both are passed
 * through unchanged; a NULL one is not sent. The server answers `401` to a return at another
 * provider's address or from another issuer.
 */
axiam_error_kind_t axiam_sso_complete_from_callback(axiam_client_t *client, const char *code,
                                                    const char *state,
                                                    const char *callback_config_id,
                                                    const char *iss,
                                                    axiam_sso_complete_result_t *out,
                                                    axiam_error_t *err);

/**
 * `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X"
 * buttons to render for a workspace.
 *
 * The workspace travels as QUERY PARAMETERS, not a body: this is the one §12
 * operation that is a GET. Each of the four identifier arguments may be NULL, in
 * which case the value this client was constructed with is used; §5.1's
 * precedence applies, so a UUID form replaces the matching slug form. Nothing is
 * required — see axiam_federation_provider_list_t for why a missing workspace is
 * still a request and still a `200`.
 *
 * Dispatch on each provider's `protocol` to choose the start operation (note 10).
 * NEVER on `provider_kind`: a SAML config can carry `provider_kind` "google", and
 * guessing sends it to an endpoint the server refuses with `400`.
 *
 * @param out Filled on success; dispose with
 *            axiam_federation_provider_list_dispose().
 */
axiam_error_kind_t axiam_sso_providers(axiam_client_t *client,
                                       const char *org_id,
                                       const char *org_slug,
                                       const char *tenant_id,
                                       const char *tenant_slug,
                                       axiam_federation_provider_list_t *out,
                                       axiam_error_t *err);

/**
 * `POST /api/v1/auth/federation/oauth2/start` (§12.1) — begin a login through a
 * PLAIN-OAUTH2 upstream (GitHub, Facebook, any configured `generic_oauth2`).
 *
 * Call this, and not axiam_sso_start(), exactly when the provider's `protocol`
 * is AXIAM_FEDERATION_PROTOCOL_OAUTH2 (note 10). The server refuses a mismatch
 * with `400` rather than accepting it silently.
 *
 * PKCE IS MANDATORY HERE AND ENTIRELY SERVER-SIDE (note 11): the server
 * generates and stores the verifier and never returns it, so this SDK computes
 * none and sends none. The OAuth2 variant also carries reduced assurance — no ID
 * token, so no signature, no `nonce` and no `aud`; the server authenticates by
 * calling the provider's userinfo endpoint.
 *
 * A `400` can also mean the deployment does not accept `redirect_uri`'s ORIGIN
 * (§12.1 rule 12a). §2 maps `400` to AXIAM_ERR_NETWORK — this taxonomy's
 * configuration/programming-error member, as distinct from the AXIAM_ERR_AUTH a
 * `401` gets — and it is not retried. Never build a `redirect_uri` from a value
 * the identity provider supplied.
 *
 * @param out Filled on success; dispose with axiam_sso_start_result_dispose().
 */
axiam_error_kind_t axiam_sso_start_oauth2(axiam_client_t *client,
                                          const char *federation_config_id,
                                          const char *redirect_uri,
                                          axiam_sso_start_result_t *out,
                                          axiam_error_t *err);

/**
 * `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — finish a plain-OAuth2
 * login.
 *
 * The SPA calls this same-origin, so the session arrives directly as
 * `Set-Cookie` and the §4 cookie-jar requirement applies verbatim. The server
 * recovers the whole context from the single-use `state`, so no tenant or org
 * argument is needed.
 *
 * On success this adopts the session exactly as axiam_sso_complete() does —
 * see its doc comment for the acting-tenant gate reset this response's
 * missing `user` object requires.
 *
 * @param out Filled on success; dispose with axiam_sso_complete_result_dispose().
 */
axiam_error_kind_t axiam_sso_complete_oauth2(axiam_client_t *client,
                                             const char *code,
                                             const char *state,
                                             axiam_sso_complete_result_t *out,
                                             axiam_error_t *err);

/** axiam_sso_complete_oauth2() with the two optional members of
 * axiam_sso_complete_from_callback(). */
axiam_error_kind_t axiam_sso_complete_oauth2_from_callback(axiam_client_t *client,
                                                           const char *code, const char *state,
                                                           const char *callback_config_id,
                                                           const char *iss,
                                                           axiam_sso_complete_result_t *out,
                                                           axiam_error_t *err);

/**
 * `POST /api/v1/auth/federation/handoff` (§12.1) — redeem a handoff code for a
 * session.
 *
 * SAML and Apple's `response_mode=form_post` return CROSS-SITE, so the server
 * cannot set `SameSite=Strict` cookies on that response. It redirects the browser
 * to the SPA callback with the code in the AXIAM_HANDOFF_QUERY_PARAM query
 * parameter; THIS same-origin POST is the one that carries `Set-Cookie`
 * (note 12).
 *
 * The code is single-use and lives AXIAM_HANDOFF_CODE_TTL_SECONDS seconds.
 * Unknown, expired and already-redeemed all answer the same `401`, deliberately
 * — so a `401` here is TERMINAL: the code is gone either way, and this SDK
 * issues the redemption exactly once and never retries it. Redeem from the same
 * origin the code was delivered to.
 *
 * On success this adopts the session exactly as axiam_sso_complete() does —
 * see its doc comment for the acting-tenant gate reset this response's
 * missing `user` object requires. A terminal `401` leaves the gate untouched.
 *
 * @param out Filled on success; dispose with axiam_sso_complete_result_dispose().
 */
axiam_error_kind_t axiam_sso_complete_handoff(axiam_client_t *client,
                                              const char *code,
                                              axiam_sso_complete_result_t *out,
                                              axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* §12.7 — logout                                                     */
/* ------------------------------------------------------------------ */

/**
 * Build the RP-Initiated Logout 1.0 URL (§12.7.1). PURE LOCAL COMPUTATION.
 *
 * @param config       An already-fetched document. `end_session_endpoint` comes
 *                     from it — §12.7.2 rule 1 forbids concatenating it onto the
 *                     issuer, which works against AXIAM and breaks against every
 *                     other OP the same code is pointed at.
 * @param id_token     Placed in `id_token_hint`. Passed as a plain string
 *                     because §12.7.5 is explicit: it is about to be embedded in
 *                     a URL handed to a browser, and a wrapper whose purpose is
 *                     to resist stringification is the wrong type for a value
 *                     that must be stringified. It still must never be logged.
 *                     There is deliberately NO hint-less mode that names the
 *                     user some other way — no such parameter exists on the wire.
 * @param post_logout_redirect_uri Optional. NOT pre-validated against a local
 *                     list (§12.7.2 rule 3): the allow-list lives in the client's
 *                     server-side registration, and a client-side copy would
 *                     drift and reject a URI an operator had just registered.
 * @param state        Optional, and the CALLER's to generate and check
 *                     (§12.7.2 rule 2) — the SDK passes it through and never
 *                     invents one, because the value only means something to the
 *                     application that will receive it back.
 *
 * @return A malloc'd URL the caller frees, or NULL on OOM / missing input.
 *
 * This does NOT end the SDK client's own session (§12.7.2 rule 4). Whether the
 * local session ends is the application's call — a backend holding a
 * service-account session must not lose it because a *user* logged out.
 */
char *axiam_logout_url(const axiam_oidc_config_t *config,
                       const char *id_token,
                       const char *post_logout_redirect_uri,
                       const char *state);

/**
 * Verify a back-channel logout token the OP POSTed to this RP (§12.7.1).
 *
 * No network I/O of its own: it verifies against the JWKS the client already
 * caches, through the same §12.4 verifier — there is no second key-fetching path
 * (§12.7.3 rule 1).
 *
 * THIS IS THE HALF THAT CARRIES SECURITY WEIGHT. The input arrives unsolicited,
 * from the network, and instructs the RP to terminate a session. Every §12.7.3
 * check is enforced, and each exists because skipping it has a name:
 *
 *  - `iss` must match the discovery issuer and `aud` this client's `client_id`,
 *    so a token minted for another RP is not accepted here.
 *  - `events` MUST carry the AXIAM_LOGOUT_EVENT_KEY key with an object value.
 *    This is what distinguishes a logout token from an ID token; skip it and a
 *    replayed ID token becomes a logout instruction.
 *  - `nonce` MUST BE ABSENT. Back-Channel Logout 1.0 §2.4 forbids it, and its
 *    presence is the documented signature of an ID token being replayed. This
 *    rejects rather than ignoring.
 *  - At least one of `sid` and `sub` must be present — a token naming neither
 *    identifies nothing.
 *  - `exp` must be in the future (AXIAM issues a 120 s lifetime).
 *
 * Verifying the SAME token twice succeeds both times, deliberately: delivery is
 * at-least-once, dedup is the RP's job through `jwt_id`, and an SDK that failed
 * the second delivery would break a legitimate retry.
 *
 * @param out Filled on success; dispose with
 *            axiam_verified_logout_token_dispose(). On failure it is zeroed and
 *            the error message never echoes the token (§12.7.3 rule 8).
 */
axiam_error_kind_t axiam_verify_logout_token(axiam_client_t *client,
                                             const char *logout_token,
                                             axiam_verified_logout_token_t *out,
                                             axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* §14 — device authorization grant (RFC 8628)                        */
/* ------------------------------------------------------------------ */

/**
 * `POST /oauth2/device_authorization` (§14.1) — start the grant.
 *
 * Contract 1.62, §14.1: the endpoint authenticates the client by the method it is
 * registered for, as `/oauth2/token` does, and this SDK sends what the CLIENT IS
 * CONFIGURED with -- by the same rules as its other token requests:
 *
 *  - a client configured with a secret sends it as `client_secret` in the FORM BODY, here
 *    and at every poll, and never as `Authorization: Basic` (§12.1 rule 3 stands for
 *    these two routes; the server accepts either form, so a client registered
 *    `client_secret_basic` is still served);
 *  - a client configured with a §6.1 certificate presents it on the connection (the
 *    `mtls_endpoint_aliases` entry is preferred, §21.3 rule 2) and sends `client_id` only;
 *  - a PUBLIC client -- the usual device, which cannot hold a secret -- is configured with
 *    none and sends `client_id` and NO credential (the server refuses a public client that
 *    sends one). Nothing refuses to run from a client constructed without a secret.
 *
 * A credential is sent only when the caller configured one: none is borrowed or invented.
 * This SDK has no `private_key_jwt` signer.
 *
 * A failed client authentication is `401 invalid_client` (an unknown client, a bad or
 * missing credential, a credential sent by a public client): AXIAM_ERR_AUTH with
 * axiam_error_t::oauth_error `invalid_client`, one request, no retry, and no §9 refresh.
 * A client that does not hold the grant is `400 unauthorized_client`.
 *
 * @param out Filled on success; dispose with
 *            axiam_device_authorization_dispose().
 */
axiam_error_kind_t axiam_device_authorize(axiam_client_t *client,
                                          const char *scope,
                                          const char *tenant_id,
                                          axiam_device_authorization_t *out,
                                          axiam_error_t *err);

/**
 * One `POST /oauth2/token` with the device-code grant (§14.1) — a SINGLE poll.
 *
 * Returns AXIAM_OK with the token set once the user has approved. The five
 * RFC 8628 §3.5 answers all arrive as `400`, which §2 would map to a generic
 * error; §14.2 rule 5 overrides that and requires dispatching on the `error`
 * field first. This puts that field in axiam_error_t::oauth_error, so a caller
 * driving its own loop can tell `authorization_pending` and `slow_down` (keep
 * going) from `access_denied`, `expired_token` and `invalid_grant` (stop) —
 * §14.2 rule 3 keeps the first two of those terminal codes DISTINCT, because
 * "a human said no" and "nobody answered" are the only thing a device can act on.
 *
 * Contract 1.62, §14.1 rules 2-4: every poll sends `client_id` (the server reads the client
 * before it looks at the device code) and the credential the client is configured with, by
 * the rules of axiam_device_authorize(): `client_secret` in the form body, never
 * `Authorization: Basic`; a public client sends none. A `401` with `{"error":
 * "invalid_client"}` -- a bad or missing credential, a client that no longer holds the
 * grant, or a client bound to sender-constrained tokens whose proof or certificate is
 * missing -- is terminal: AXIAM_ERR_AUTH with oauth_error `invalid_client`, never retried
 * and never refreshed. This SDK generates no DPoP proof (§21.7.3), so a DPoP-bound client
 * cannot be driven and meets that refusal.
 *
 * Contract 1.64 (§14.2 rules 6 and 9, as amended): the STATUS decides, not the body. A `5xx`
 * is a transport failure whatever its body (AXIAM answers a datastore fault `500
 * {"error":"server_error"}`): it is retried inside this call under §16 and then returned as
 * AXIAM_ERR_NETWORK with an empty oauth_error, never as an `OAuthProtocolError`. A `429` is
 * returned at once (not retried here) with transport_cause 429 and, for the platform's body,
 * oauth_error `rate_limit_exceeded`; it is not terminal and never the polling signal, so a `429`
 * whose body says `slow_down` does not raise the interval -- only the `400` does. A loop of
 * your own waits at least the `Retry-After` (or one interval) and polls again.
 *
 * axiam_device_login() is the loop most callers want; this exists for one that
 * needs its own.
 */
axiam_error_kind_t axiam_device_poll(axiam_client_t *client,
                                     const axiam_sensitive_t *device_code,
                                     const char *tenant_id,
                                     axiam_oidc_token_set_t *out,
                                     axiam_error_t *err);

/**
 * Called once, BEFORE the first poll, with the codes the device must display
 * (§14.3 rule 2).
 *
 * The SDK does not print them on the caller's behalf and does not begin polling
 * until this has returned: a device shows them however it can — a screen, a QR
 * code, an e-ink panel — and only the application knows which.
 */
typedef void (*axiam_device_display_fn)(void *ctx,
                                        const axiam_device_authorization_t *authorization);

/**
 * The composed helper (§14.3): authorize, hand the caller the codes, poll to
 * completion.
 *
 * Polling follows §14.2 exactly. The interval starts at the SERVER's value (5 s
 * when it sent none — no faster floor may be hard-coded); `slow_down` adds 5 s
 * to the CURRENT interval permanently and never resets it, because an SDK that
 * backs off for one round and returns to the original rate will be told to slow
 * down again forever; and the loop stops at `expires_in` even if the server has
 * not yet said `expired_token`, because the deadline is authoritative and the
 * extra requests are pure load.
 *
 * A `5xx` or transport failure mid-poll is NOT terminal (§14.2 rule 6): it has
 * already been through the §16 bounded retry inside the poll, whose budget is
 * per attempt and separate from this loop, and a server restart mid-flow must
 * not lose a grant the user already approved. The status is read before the body
 * (contract 1.64, as amended), so a `500 {"error":"server_error"}` is such a failure too.
 *
 * The §16 retry inside a poll never waits past the grant's deadline (§14.2 rule 4): when the
 * full wait (the backoff, floored at a `Retry-After`) would reach `expires_in`, nothing more is
 * sent, the 5xx ends that one poll and the loop raises `expired_token`. (A bare
 * axiam_device_poll() has no deadline.)
 *
 * Any `429` on a poll is waited out whatever its body names (contract 1.64, §14.2 rule 9, as
 * amended): the wait is at least its `Retry-After` and at least one interval, it is capped at
 * the `expires_in` deadline, and it does not raise the interval -- a `429` whose body says
 * `slow_down` included; only a `400 slow_down` raises it.
 *
 * The token set is RETURNED, not adopted — the same posture
 * axiam_login_client_credentials() takes, which §14.3 rule 4 requires an SDK to
 * match rather than inventing a second one.
 *
 * @param display May be NULL only if the caller genuinely has no way to show the
 *                codes, in which case the grant cannot be approved; passing NULL
 *                is accepted rather than refused so a caller can drive
 *                axiam_device_poll() itself after an out-of-band display.
 * @param out     Filled on success; dispose with axiam_oidc_token_set_dispose().
 */
axiam_error_kind_t axiam_device_login(axiam_client_t *client,
                                      const char *scope,
                                      const char *tenant_id,
                                      axiam_device_display_fn display,
                                      void *display_ctx,
                                      axiam_oidc_token_set_t *out,
                                      axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* §15 — token exchange (RFC 8693)                                    */
/* ------------------------------------------------------------------ */

/** Arguments to axiam_token_exchange(). All borrowed. */
typedef struct axiam_token_exchange_params {
    /** The token being exchanged. Required. */
    const axiam_sensitive_t *subject_token;
    /**
     * ITS PRESENCE SELECTS DELEGATION; ITS ABSENCE SELECTS IMPERSONATION.
     *
     * Two different operations with different risk, and §15.2 rule 1 forbids
     * papering over the difference: this SDK supplies no default actor token and
     * never substitutes the client's own session for one. Passing NULL asks for
     * impersonation, and the server refuses unless this client holds that grant.
     *
     * IT MUST HAVE BEEN ISSUED TO THIS CLIENT (§15.2 rule 9, contract 1.60). The
     * usual actor is this same client's own `client_credentials` token -- obtain it
     * with axiam_login_client_credentials() on the client doing the exchange; its
     * `sub`, and so the issued token's `act.sub`, is the `client_id`. A token issued
     * to another client, a console sign-in or a service account's token is answered
     * `400 invalid_request` ("actor_token was not issued to the exchanging client"),
     * which is surfaced unchanged: not retried, not turned into an impersonation and
     * not replaced by a token of this SDK's own.
     */
    const axiam_sensitive_t *actor_token;
    /** Scope names. NULL/0 inherits the subject's, bounded by this client's
     *  registration — read the RESULT's `scope` for what was actually granted. */
    const char *const *scopes;
    size_t scope_count;
    const char *audience; /**< Optional. */
    const char *resource; /**< Optional. */
    /** Tenant UUID for `?tenant_id=`; NULL falls back to the client's. */
    const char *tenant_id;
    /**
     * What kind of token `subject_token` is. REQUIRED (§15.1).
     *
     * There is no default. C cannot make a struct member mandatory at compile
     * time, so a NULL or empty value fails CLIENT-SIDE with no wire call — the
     * same way a missing client secret does — rather than sending a type the
     * caller never chose.
     *
     * Pass AXIAM_TOKEN_TYPE_ACCESS_TOKEN for the same-domain exchange of
     * §15.1, or AXIAM_TOKEN_TYPE_JWT for a trusted external issuer's JWT
     * (§15.7).
     *
     * This SDK never reads `subject_token` to decide the value: which kind of
     * token the caller holds is only the caller's to know, AXIAM refuses
     * refresh and ID token types by name, and a refusal is never retried as a
     * different type.
     *
     * Last in the struct so that adding it did not move any existing member —
     * which also means a caller who does not recompile still gets the loud
     * client-side refusal rather than a silently different request.
     */
    const char *subject_token_type;
    /**
     * Optional. The end user's IP address as the calling service observed it, sent as
     * `axiam_client_ip` only when non-NULL and non-empty (§15.2 rule 11).
     *
     * It is the caller's statement, not evidence: the server records it as such. This SDK
     * never fills it from a request header or anything else, and does not log it.
     *
     * Added at the END of the struct. A caller that zero-initialises the struct and is
     * recompiled needs no change; a binary built against the older header must be rebuilt.
     */
    const char *client_ip;
} axiam_token_exchange_params_t;

/**
 * `POST /oauth2/token` with the RFC 8693 grant (§15.1).
 *
 * The exchanging client AUTHENTICATES (`client_secret_post`) — unlike §14's
 * device, this is a confidential service, and a client with no configured secret
 * is refused client-side.
 *
 * What this deliberately does NOT do:
 *
 *  - NO retry, downgrade or rewrite on `unauthorized_client` (§15.2 rule 2). It
 *    means either "this client may not exchange at all" or "this client may not
 *    impersonate"; both are registration facts an operator must fix, and
 *    reworking the request into a delegation would send one the caller did not
 *    write.
 *  - NO auto-narrowing on `invalid_scope` (§15.2 rule 3). The server refuses
 *    rather than silently narrowing precisely so the caller finds out here.
 *  - NO refresh token, ever (§15.2 rule 4) — axiam_exchanged_token_t has nowhere
 *    to put one, and this result never enters the §9 guard.
 *  - NO adoption (§15.2 rule 5). This is a MUST NOT where adoption elsewhere is
 *    a MAY: the exchanged token is one to hand onward in one outbound call, and
 *    adopting it would silently re-privilege every subsequent call this client
 *    makes.
 *
 * A cross-tenant subject token answers `invalid_grant`, and this SDK does not
 * try to tell "wrong tenant" from "bad token" (§15.3): the server collapses them
 * because distinguishing them is a tenant-enumeration signal, and re-deriving
 * the distinction client-side hands back what the server withheld. The code is
 * in axiam_error_t::oauth_error, verbatim.
 *
 * @param out Filled on success; dispose with axiam_exchanged_token_dispose().
 */
axiam_error_kind_t axiam_token_exchange(axiam_client_t *client,
                                        const axiam_token_exchange_params_t *params,
                                        axiam_exchanged_token_t *out,
                                        axiam_error_t *err);

/* ---- Disposal. Each is safe on NULL and on a zeroed struct. ---- */

void axiam_oidc_config_dispose(axiam_oidc_config_t *cfg);
void axiam_authorization_request_dispose(axiam_authorization_request_t *req);
void axiam_id_token_claims_free(axiam_id_token_claims_t *claims);
void axiam_oidc_token_set_dispose(axiam_oidc_token_set_t *set);
void axiam_introspection_result_dispose(axiam_introspection_result_t *r);
void axiam_sso_start_result_dispose(axiam_sso_start_result_t *r);
void axiam_sso_complete_result_dispose(axiam_sso_complete_result_t *r);
void axiam_federation_provider_list_dispose(axiam_federation_provider_list_t *l);
void axiam_verified_logout_token_dispose(axiam_verified_logout_token_t *t);
void axiam_device_authorization_dispose(axiam_device_authorization_t *d);
void axiam_exchanged_token_dispose(axiam_exchanged_token_t *t);

/* ------------------------------------------------------------------ */
/* §26 — Pushed Authorization Requests (RFC 9126)                     */
/* ------------------------------------------------------------------ */

/**
 * What axiam_oidc_par() returns (§26.1).
 *
 * The server answered **201** — RFC 9126 §2.2 specifies Created, and a success
 * predicate written `== 200` would treat every successful push as a failure.
 *
 * `state`, `nonce` and `code_verifier` are carried straight through from the
 * axiam_authorization_request_t that was pushed: §26.2 rule 1 forbids a second
 * generator, and rule 6 wants exactly one verifier so there is no second place
 * for the two to disagree.
 */
typedef struct axiam_pushed_authorization_request {
    /**
     * Where to send the user agent. Carries EXACTLY `client_id` and
     * `request_uri` — the server refuses a request that mixes a `request_uri`
     * with inline authorization parameters rather than merging them, because
     * merging is where parameter confusion lives (§26.2 rule 2).
     */
    char *url;
    /**
     * The opaque, single-use handle. Behind a Sensitive handle per §26.5:
     * between the push and the redirect it is a bearer handle to a fully-formed
     * authorization request, and a log line is the wrong place for it to sit for
     * the length of that window.
     */
    axiam_sensitive_t *request_uri;
    /** The handle's lifetime in seconds; not advisory (§26.2 rule 3). */
    long expires_in;
    /** Compare against the `state` the IdP returns. Not a secret (§12.3 rule 2). */
    char *state;
    /** Must equal the ID token's `nonce` claim. Not a secret, for the same reason. */
    char *nonce;
    /** The PKCE verifier to pass into axiam_oidc_exchange(). */
    axiam_sensitive_t *code_verifier;
} axiam_pushed_authorization_request_t;

/** Release the heap members of a pushed request (not the struct itself). */
void axiam_pushed_authorization_request_dispose(axiam_pushed_authorization_request_t *p);

/**
 * POST /oauth2/par?tenant_id=<uuid> (§26.1) — push the authorization request
 * over the back channel and get an opaque handle to redirect with.
 *
 * PAR moves the authorization request off the browser. Instead of putting
 * `scope`, `redirect_uri`, `state` and the PKCE challenge into a URL the user
 * agent carries, the client POSTs them straight to AXIAM over an authenticated
 * channel and puts an opaque `request_uri` in the redirect. What travels
 * through the browser is then a random string that cannot be edited into
 * meaning something else.
 *
 * REQUIRED FOR A FAPI 2.0 CLIENT: `profile: "fapi2"` refuses a registration
 * that does not set `require_par`, so such a client cannot authorize any other
 * way (§21.1).
 *
 * NOT RETRIED on a 5xx or a transport failure — it is a POST that creates
 * server state, so it falls outside §16.2's read-only eligibility exactly as
 * axiam_oidc_exchange() does. The safe recovery is a fresh push, which costs one
 * round trip and cannot double-consume anything (§26.2 rule 4).
 *
 * @param request     what axiam_oidc_begin() returned. Its state, nonce and
 *                    PKCE verifier are pushed as-is (§26.2 rule 1).
 * @param redirect_uri the same redirect URI that will be sent at exchange time.
 * @param scope       the requested scope; `openid` is added when absent.
 * @param tenant_id   a tenant override for `?tenant_id=`, or NULL.
 * @return AXIAM_ERR_AUTH, client-side with NO wire call, when the discovery
 *         document advertises no PAR endpoint — §12.7.2 rule 1's discipline:
 *         never synthesise the URL from the issuer.
 */
axiam_error_kind_t axiam_oidc_par(axiam_client_t *client,
                                  const axiam_oidc_config_t *config,
                                  const axiam_authorization_request_t *request,
                                  const char *redirect_uri, const char *scope,
                                  const char *tenant_id,
                                  axiam_pushed_authorization_request_t *out,
                                  axiam_error_t *err);

/**
 * axiam_oidc_par() plus RFC 9449 §10.1 `dpop_jkt` (§26.1, contract 1.42).
 *
 * Identical in every other respect — axiam_oidc_par() is literally this call
 * with `dpop_jkt` NULL, kept so no existing caller has to change.
 *
 * @param dpop_jkt the base64url-unpadded RFC 7638 SHA-256 thumbprint of the
 *                 DPoP public key the eventual token request will be signed
 *                 with, or NULL. Pushing it binds the authorization code to
 *                 that key, so a code intercepted in the browser cannot be
 *                 redeemed by a client holding a different one.
 *
 *                 THE CALLER COMPUTES IT. CONTRACT.md §21.9 records this SDK as
 *                 declining §21.7.2: it neither generates DPoP proofs nor
 *                 verifies them, and this parameter does not change that — it
 *                 is a pass-through for an application that manages its own
 *                 DPoP key and signs its own proofs. An empty string is treated
 *                 as NULL; the parameter is omitted from the form rather than
 *                 sent blank.
 */
axiam_error_kind_t axiam_oidc_par_ex(axiam_client_t *client,
                                     const axiam_oidc_config_t *config,
                                     const axiam_authorization_request_t *request,
                                     const char *redirect_uri, const char *scope,
                                     const char *tenant_id, const char *dpop_jkt,
                                     axiam_pushed_authorization_request_t *out,
                                     axiam_error_t *err);

/**
 * axiam_oidc_par_ex() plus the optional `idp_hint` of CONTRACT.md §26.2 rule 8 (contract
 * 1.65).
 *
 * axiam_oidc_par_ex() is this call with `idp_hint == NULL`, so no existing caller changes.
 *
 * When set, the PUSHED form body carries `axiam_idp_hint=<value>` exactly once, beside the
 * other fields, and the field is absent when it is NULL. It is NEVER added to the
 * redirect URL in the result: that stays exactly `client_id` and `request_uri` (plus the
 * tenant when the discovery document named one) — the server reads the pushed hint, which is
 * authoritative (RFC 9126 §4), and a copy beside a `request_uri` is ignored. There is no
 * `kc_idp_hint`.
 *
 * Validation is §12.1's and nothing more: an empty string or one longer than
 * AXIAM_IDP_HINT_MAX_BYTES bytes is refused locally (AXIAM_ERR_NETWORK, `transport_cause`
 * 400) before any request. See axiam_oidc_begin_with_hint().
 */
axiam_error_kind_t axiam_oidc_par_with_hint(axiam_client_t *client,
                                            const axiam_oidc_config_t *config,
                                            const axiam_authorization_request_t *request,
                                            const char *redirect_uri, const char *scope,
                                            const char *tenant_id, const char *dpop_jkt,
                                            const char *idp_hint,
                                            axiam_pushed_authorization_request_t *out,
                                            axiam_error_t *err);

/* ------------------------------------------------------------------ */
/* §37 — native sign-in with a provider ID token (contract 1.65)      */
/* ------------------------------------------------------------------ */

/**
 * `POST /oauth2/token?tenant_id=<uuid>` with
 * `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token` (CONTRACT.md §37) — the
 * native sign-in: a mobile or desktop app that used Google's, Apple's or Facebook's native
 * SDK holds an ID token the provider signed for it, and presents it here for the AXIAM
 * client's ordinary sign-in token set.
 *
 * NOT TOKEN EXCHANGE. §15's axiam_token_exchange() refuses ID tokens by name; this SDK does
 * not route one through the other and offers no fallback in either direction.
 *
 * THE WIRE FORM is exactly `grant_type`, `client_id`, `provider`, `id_token`, `nonce`, plus
 * `scope` and `resource` when given, plus `client_secret` when — and only when — the client
 * was configured with one. A PUBLIC client (the normal registration of a mobile app) sends
 * `client_id` alone and is not refused for holding no secret. `tenant_id` travels in the
 * query, never the body.
 *
 * THE NONCE IS THE RAW ONE (§37.2 rule 3). The app generates a raw nonce, gives the
 * provider's SDK `SHA-256(raw)` as lower-case hex, and sends AXIAM the RAW value, which this
 * sends byte for byte: it is never hashed, never replaced with the hash, never read back
 * from the token and never generated here. axiam_native_nonce() hands an app the pair.
 *
 * @param provider A federation config's UUID or its `provider_slug`, sent exactly as given
 *                 (no trimming, case-folding, resolution or lookup). A provider KIND name
 *                 such as "google" is accepted only if the operator also chose it as the
 *                 slug; the kind-name form belongs to `idp_hint`.
 * @param id_token The provider's ID token. A credential: wrapped, never logged, never kept.
 * @param nonce    The RAW nonce (axiam_provider_nonce_t::raw). A credential, for the same
 *                 reason; hold it only for the length of the attempt.
 * @param scope    Space-separated, or NULL. Omitted rather than sent empty, and NO scope is
 *                 added: unlike axiam_oidc_begin() this does NOT add `openid`. Without
 *                 `openid` the response carries no ID token, so pass "openid" to get
 *                 `id_claims`. A scope outside the client's registration is `invalid_scope`
 *                 and is not narrowed and re-sent.
 * @param resource Optional RFC 8707 resource indicator, or NULL.
 * @param tenant_id Tenant UUID, or NULL for the client's configured one. A slug is never a
 *                 substitute (§12.3 rule 4) and is refused client-side, with no wire call.
 * @param out      Filled on success; dispose with axiam_oidc_token_set_dispose(). When the
 *                 response carries an `id_token` it is validated under §12.4 with the RAW
 *                 nonce as the expected nonce; a failure discards the whole set (rule 7).
 *
 * LOCAL REFUSALS, no request sent: an empty `provider`, `id_token` or `nonce` (this SDK's
 * ValidationError — AXIAM_ERR_NETWORK, `transport_cause` 400), and a slug-only client.
 *
 * NEVER RETRIED (§37.2 rule 10, §16.2). The provider's token is single-use across the whole
 * deployment, so a status or a transport failure is surfaced as it is. Every refusal of the
 * provider token is the ONE generic `invalid_grant` ("the provider ID token is not
 * acceptable"): the causes are not refined and the description is not interpreted. The
 * recovery is a fresh provider ID token with a FRESH nonce — never the same pair again. A
 * transport failure after the request left is indeterminate (the token may have been spent):
 * AXIAM_ERR_NETWORK, same recovery. `consent_required` has spent the token as well and is
 * never turned into a browser flow. A `429` spends nothing; the caller MAY retry the same
 * pair after the `Retry-After`, but this SDK does not do it for them.
 *
 * ADOPTION: none. Like axiam_login_client_credentials() and axiam_device_login(), the token
 * set is returned and nothing is installed on the client (§37.2 rule 9). Refresh it with
 * axiam_oidc_refresh(), which goes through the §9 single-flight guard.
 *
 * NO SECRET LEAVES: neither `id_token` nor the raw nonce is logged, put in an error message
 * or kept after the call returns; the form body is scrubbed before it is released (§37.2
 * rule 12).
 */
axiam_error_kind_t axiam_login_with_provider_id_token(axiam_client_t *client,
                                                      const char *provider,
                                                      const axiam_sensitive_t *id_token,
                                                      const axiam_sensitive_t *nonce,
                                                      const char *scope,
                                                      const char *resource,
                                                      const char *tenant_id,
                                                      axiam_oidc_token_set_t *out,
                                                      axiam_error_t *err);

/**
 * The pair axiam_native_nonce() returns (§37.4): the value this SDK sends AXIAM and the
 * value the provider's SDK is given.
 */
typedef struct axiam_provider_nonce {
    /**
     * The RAW nonce: 32 CSPRNG bytes, base64url without padding (43 ASCII characters).
     * Pass it to axiam_login_with_provider_id_token(). A credential (§37.6) — it is what
     * makes holding the provider's token insufficient to spend it — so it is wrapped:
     * axiam_sensitive_to_string() renders it redacted and the handle is zeroed on free.
     */
    axiam_sensitive_t *raw;
    /**
     * `SHA-256` of the bytes of `raw` as lower-case hexadecimal, 64 characters. Give THIS to
     * the provider's SDK as its nonce. Not a secret (it travels to the provider and into the
     * token).
     */
    char *hashed;
} axiam_provider_nonce_t;

/**
 * Draw a fresh nonce pair for the native sign-in (§37.4). PURE LOCAL COMPUTATION — no
 * network I/O, no client, and nothing is stored: each call returns a new pair, and the app
 * keeps `raw` only for the length of the attempt.
 *
 * Returns AXIAM_ERR_NETWORK, with `out` zeroed, only when the CSPRNG fails or memory runs
 * out.
 *
 * @param out Filled on success; dispose with axiam_provider_nonce_dispose().
 */
axiam_error_kind_t axiam_native_nonce(axiam_provider_nonce_t *out, axiam_error_t *err);

/** Zero and release `raw`, release `hashed`. Safe on NULL and on a zeroed struct. */
void axiam_provider_nonce_dispose(axiam_provider_nonce_t *n);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_OIDC_H */
