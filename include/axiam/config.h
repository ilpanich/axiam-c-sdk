/*
 * AXIAM C SDK — Client configuration (CONTRACT.md §5, §6, §6.1).
 *
 * Construction requires a base URL and exactly one tenant identifier
 * (slug or id). There is NO default tenant (§5). Custom CA (§6) and client
 * certificate / mTLS (§6.1) are optional, PEM-only.
 */
#ifndef AXIAM_CONFIG_H
#define AXIAM_CONFIG_H

#include "axiam/error.h"
#include "axiam/telemetry.h"
#include "axiam/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque configuration builder. */
typedef struct axiam_client_config axiam_client_config_t;

/** Allocate a new empty config. Returns NULL on OOM. */
axiam_client_config_t *axiam_client_config_new(void);

/** Free a config. Safe on NULL. */
void axiam_client_config_free(axiam_client_config_t *cfg);

/** Set the AXIAM server base URL (required), e.g. "https://iam.example.com". `https` only, with
 *  no opt-out; `http` is accepted for `localhost`, 127.0.0.0/8 and [::1] (§6, contract 1.77). */
void axiam_client_config_set_base_url(axiam_client_config_t *cfg, const char *base_url);

/* --- Tenant context (§5): set exactly one of slug / id. --- */
void axiam_client_config_set_tenant_slug(axiam_client_config_t *cfg, const char *tenant_slug);
void axiam_client_config_set_tenant_id(axiam_client_config_t *cfg, const char *tenant_id);

/* --- Organization context (optional; used to build refresh requests). --- */
void axiam_client_config_set_org_slug(axiam_client_config_t *cfg, const char *org_slug);
void axiam_client_config_set_org_id(axiam_client_config_t *cfg, const char *org_id);

/**
 * CONTRACT.md §5.2 rule 1 (contract 1.51) — the acting-tenant helper,
 * construction-time form. `tenant_id` is a UUID; `X-Axiam-Tenant` is sent on
 * every REST request while it is set, and the header is meaningful only for an
 * organization-level principal (§5.2), which this SDK cannot know at
 * construction time — the server is the authority on whether the caller may
 * use it, and answers 403 when it may not.
 *
 * Refused client-side (AXIAM_ERR_NETWORK) before any wire call when
 * `tenant_id` does not parse as a UUID: the server silently drops a value
 * that does not, and acts on the caller's own tenant instead, so forwarding
 * one would report success about the wrong tenant. Passing NULL or ""
 * clears it. To change it on an already-constructed client, see
 * axiam_client_set_acting_tenant() (axiam/client.h), which additionally
 * gates on what that client knows about the signed-in principal.
 */
axiam_error_kind_t axiam_client_config_set_acting_tenant(axiam_client_config_t *cfg,
                                                         const char *tenant_id);

/* --- Local token-verification expectations (§10.1 rules 5 and 6). ---
 *
 * Both are OPTIONAL and default to UNSET. When unset, the corresponding claim
 * is not checked by axiam_jwt_verify(); when set, a token whose claim is
 * absent, of the wrong JSON type, or different MUST be rejected. Passing NULL
 * or "" clears the expectation. The SDK never assumes an issuer or audience.
 *
 * A resource server guarding a user-facing API SHOULD set the audience to
 * "axiam:user". The issuer is deployment-specific (typically the AXIAM base
 * URL) and is therefore never defaulted.
 */
void axiam_client_config_set_expected_issuer(axiam_client_config_t *cfg, const char *issuer);
void axiam_client_config_set_expected_audience(axiam_client_config_t *cfg, const char *audience);

/**
 * §6.2 rule 8 (contract 1.75): offer `SecP384r1MLKEM1024` before `X25519MLKEM768` on this
 * client's connections. Off by default. It is a preference: no handshake fails because of
 * it, other clients are not touched, and axiam_post_quantum_kex_available() answers the
 * same. The cost is a larger first flight (or, with an OpenSSL without the group, nothing:
 * the default order is used). It is not a FIPS mode or a claim of FIPS compliance. It does
 * not apply to a transport of your own.
 */
void axiam_client_config_set_prefer_strongest_kex(axiam_client_config_t *cfg, int prefer);

/**
 * The expected audience with several values (contract 1.75): a token passes when its `aud`
 * contains at least one of them. A NULL or empty list, or a list with a NULL or blank member,
 * clears it: it never means "any". Setting this and axiam_client_config_set_expected_audience()
 * to different sets is refused by axiam_guard_init().
 */
void axiam_client_config_set_expected_audiences(axiam_client_config_t *cfg,
                                                const char *const *audiences, size_t count);

/**
 * §10.1 "Rule 6 at start-up" (contract 1.75): the guard then admits an access token minted for
 * any audience of this tenant, machine tokens (`axiam:m2m`) included; every other rule still
 * applies. Off by default, and refused together with an expected audience or
 * axiam_client_config_set_resource_metadata_url().
 */
void axiam_client_config_set_accept_any_tenant_audience(axiam_client_config_t *cfg, int accept);

/**
 * §10.1 rule 14 (contract 1.75): accept UMA permission tokens (RPTs), for a service that is
 * itself a UMA resource server. Off by default: a token with a `permissions` member is then
 * refused. With it on, only a well-formed claim is admitted; the claims returned by
 * axiam_jwt_verify() carry the list, and axiam_require_access() admits such a token only for a
 * pair the list names. A handler behind axiam_require_auth() alone must look at the list.
 */
void axiam_client_config_set_accept_permission_tokens(axiam_client_config_t *cfg, int accept);

/**
 * CONTRACT.md §28.5 — the MCP resource-server metadata URL. OFF by default
 * (unset), and off means axiam_require_auth() / axiam_require_access() /
 * axiam_require_role() behave byte-for-byte as they do today: no
 * `WWW-Authenticate` on any response. Setting it is what turns §28 on for
 * this client, and enables axiam_require_auth_mcp() / axiam_require_access_mcp()
 * (axiam/guard.h) to attach the RFC 6750 challenge.
 *
 * §28.5 rule 2 makes `expected_audience` MANDATORY once this is set — a
 * resource server that publishes "tokens for me carry this `aud`" and does
 * not check `aud` is opened by a token minted for a different resource
 * server. axiam_client_config_validate() (called from axiam_client_new())
 * refuses the configuration, naming both options, when this is set and
 * expected_audience is not; it does not check here, because the two setters
 * may be called in either order.
 *
 * The value itself is validated at the same point: an absolute URL under the
 * same scheme rule as `resource` (§28.2 rule 2), MAY carry a query and a
 * fragment, but no '"', no '\', no space and no control character (§28.4).
 * Feed this from axiam_protected_resource_metadata_url() (axiam/mcp.h)
 * rather than retyping it — a hand-typed second copy is how the two come to
 * disagree.
 *
 * Passing NULL or "" clears it (§28 off again).
 */
void axiam_client_config_set_resource_metadata_url(axiam_client_config_t *cfg, const char *url);

/**
 * Add a custom CA certificate to the verification chain (§6). PEM only.
 * This NEVER relaxes verification — it augments the trust store for dev/
 * self-signed servers. Returns AXIAM_ERR_NETWORK if the value is not PEM.
 *
 * The bundled transport hands it to libcurl as its one CA bundle. A libcurl with a default CA
 * directory (Debian, Ubuntu) keeps trusting that directory as well; one that has only a
 * default bundle file trusts the given certificates alone.
 */
axiam_error_kind_t axiam_client_config_set_custom_ca(axiam_client_config_t *cfg, const char *ca_pem);

/**
 * Configure a client identity certificate for mutual TLS (§6.1). Both a PEM
 * certificate chain and a PEM private key are required. The private key is
 * retained behind a Sensitive handle and never logged (§7). Strict server
 * verification is unchanged. Returns AXIAM_ERR_NETWORK if either value is not PEM.
 */
axiam_error_kind_t axiam_client_config_set_client_cert(axiam_client_config_t *cfg,
                                                       const char *cert_pem,
                                                       const char *key_pem);

/* --- §12 OIDC relying-party identity --- */

/**
 * The relying party's `client_id` (§12). Required by every §12/§14/§15
 * operation that talks to an `/oauth2/` endpoint.
 *
 * It is CONFIGURATION rather than a per-call argument, and §12.1 is explicit
 * about why: §12.4 rule 4 compares an ID token's `aud` against the same value,
 * and two sources could disagree. An operation called on a client with no
 * `client_id` fails fast, with no wire call — a missing client registration is
 * a deployment mistake, not an authentication outcome.
 */
void axiam_client_config_set_oidc_client_id(axiam_client_config_t *cfg, const char *client_id);

/**
 * The relying party's `client_secret` (§12), retained behind a Sensitive handle
 * (§12.3 rule 2) and sent as `client_secret_post` — never as HTTP Basic, which
 * the server does not document (§12.1 rule 3).
 *
 * OPTIONAL. A public client omits it; `axiam_oidc_exchange` and
 * `axiam_oidc_refresh` then send no `client_secret` field at all rather than an
 * empty one, and so does `axiam_revoke`, which then sends `client_id` alone.
 * `axiam_introspect` and `axiam_token_exchange` are confidential-only (§12.1
 * rule 4, §15.1) and refuse client-side without it.
 */
void axiam_client_config_set_oidc_client_secret(axiam_client_config_t *cfg, const char *client_secret);

/**
 * Discovery-document cache TTL in seconds (§12.3 rule 6). Default 300.
 *
 * The 5-minute floor is a MINIMUM: a smaller value is RAISED to it, not
 * rejected. Pass 0 for the default.
 */
void axiam_client_config_set_oidc_discovery_ttl(axiam_client_config_t *cfg, long ttl_seconds);

/**
 * Permitted clock skew for the §12.4 rule 5 `exp`/`iat`/`nbf` checks, in
 * seconds. Default 60, which is also the CEILING: a larger value is clamped
 * DOWN to 60 rather than rejected, and a negative one is clamped to 0. There is
 * no way to widen it past the contract, and no "skip the time checks" mode.
 */
void axiam_client_config_set_oidc_clock_skew(axiam_client_config_t *cfg, long skew_seconds);

/** Total request timeout in milliseconds, the response body included (0 = library default).
 *  By default only login, refresh and logout have one: 30 s with the bundled transport. A
 *  transport of your own sets its own deadlines. */
void axiam_client_config_set_timeout_ms(axiam_client_config_t *cfg, long timeout_ms);
/** Connection timeout in milliseconds (0 = library default). */
void axiam_client_config_set_connect_timeout_ms(axiam_client_config_t *cfg, long connect_timeout_ms);

/**
 * Override the HTTP transport (testability). When unset, the libcurl
 * transport is used. The ctx pointer is passed to every invocation and is
 * NOT owned by the config.
 *
 * Your function then answers for certificate and host name verification, the TLS 1.3 floor and
 * the custom CA: the SDK cannot see into it. It is still handed no address §6 refuses.
 */
void axiam_client_config_set_transport(axiam_client_config_t *cfg,
                                        axiam_transport_fn fn,
                                        void *ctx);

/* --- §16 bounded read-only retry --- */

/**
 * Enable or disable the §16 read-only retry policy. **On by default.**
 *
 * There is deliberately no setter for the attempt cap, the base delay or the
 * delay cap: §16.1 permits lowering or disabling, never raising, and eleven
 * SDKs agreeing on one table is the point. Pass 0 to make every operation
 * exactly one attempt — the right choice for a caller who owns their own retry
 * layer and knows their own deadline.
 */
void axiam_client_config_set_retry_enabled(axiam_client_config_t *cfg, int enabled);

/* --- §17 client-side decision memo --- */

/**
 * Enable the §17 decision memo with a TTL in milliseconds. **Disabled by
 * default** (`0`), which means off — not "cache for zero milliseconds".
 *
 * A TTL above 5000 ms is **clamped to 5000 ms**, not rejected (§17.1 rule 2),
 * and the clamp is reported through the §19 `config_clamped` event.
 *
 * READ-YOUR-OWN-WRITES IS NOT GUARANTEED. The staleness bound is the TTL in
 * both directions: a grant revoked on the server can still read as allowed for
 * up to the TTL, and a grant just *added* can still read as denied for up to
 * the TTL. An admin UI that grants a role and immediately re-checks is the case
 * that breaks, and it breaks silently. Switch this on having read that, not
 * because it looks like an easy win.
 */
void axiam_client_config_set_decision_memo_ttl(axiam_client_config_t *cfg, long ttl_ms);

/**
 * JWKS cache TTL in seconds (CONTRACT.md §12.4 rule 2, contract 1.69). Unset (the default), the
 * TTL is the `Cache-Control: max-age` the JWKS response advertises, else 300. A value above
 * 300 is **clamped to 300**, not rejected, and the clamp is reported through the §19
 * `config_clamped` event (setting `jwks_cache_ttl_s`). A value <= 0 means unset.
 *
 * Held keys keep verifying for 300 s beyond the TTL when a refresh fails, and not after; see
 * axiam_jwt_verify().
 */
void axiam_client_config_set_jwks_cache_ttl(axiam_client_config_t *cfg, long ttl_seconds);

/* --- §19 telemetry --- */

/**
 * Install a §19 telemetry sink. Pass NULL to clear.
 *
 * `ctx` is passed to every invocation and is NOT owned by the config or the
 * client; it must outlive the client. A hook that throws — in C, one that
 * longjmps or aborts — is outside what the SDK can defend against; §19.2 rule 2
 * is satisfied here by the SDK never inspecting a return value and never
 * letting a hook influence control flow.
 */
void axiam_client_config_set_telemetry_hook(axiam_client_config_t *cfg,
                                            axiam_telemetry_hook_fn fn,
                                            void *ctx);

/**
 * Validate the config (§5: base URL + exactly one tenant identifier).
 * Fills err with a descriptive message on failure. Returns AXIAM_OK if valid.
 */
axiam_error_kind_t axiam_client_config_validate(const axiam_client_config_t *cfg, axiam_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_CONFIG_H */
