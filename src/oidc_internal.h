/*
 * AXIAM C SDK — internals shared by the §12 / §12.7 / §14 / §15 translation
 * units (NOT installed).
 *
 * Everything here exists so that oidc.c, oidc_device.c, oidc_exchange.c and
 * oidc_logout.c agree on the wire shape of a token-endpoint call. The four
 * sections issue the same `POST /oauth2/token?tenant_id=<uuid>` with a different
 * `grant_type`, and the ways to get that wrong — JSON instead of form encoding,
 * the tenant in the body instead of the query, HTTP Basic instead of
 * client_secret_post — are the ones §12.1's "non-obvious wire details" enumerate.
 * One builder means one place to get them right.
 */
#ifndef AXIAM_OIDC_INTERNAL_H
#define AXIAM_OIDC_INTERNAL_H

#include <stddef.h>

#include "internal.h"

struct cJSON; /* cJSON.h stays out of this header; its typedef names this tag */

/** A form body under construction. Fields are appended percent-encoded. */
typedef struct oidc_form {
    char *buf;
    size_t len;
    size_t cap;
    int failed; /* sticky: one OOM poisons the whole body */
} oidc_form_t;

void oidc_form_init(oidc_form_t *f);
/** Append `key=value`. A NULL or empty `value` is OMITTED entirely — §12.1's
 *  rule that an optional field the caller did not supply is absent, never sent
 *  empty. */
void oidc_form_add(oidc_form_t *f, const char *key, const char *value);
/** Release the buffer, scrubbing it first: a form body routinely carries a
 *  client secret, a refresh token or an authorization code (§7). */
void oidc_form_dispose(oidc_form_t *f);

/**
 * Contract 1.65 (§12.1 rule 2): validate an `idp_hint`. NULL is "unset" and passes; an
 * empty value or one over AXIAM_IDP_HINT_MAX_BYTES bytes is a local ValidationError
 * (AXIAM_ERR_NETWORK, `transport_cause` 400, no request sent). Nothing else is checked.
 * Returns 0 when usable, -1 after filling `err`.
 */
int oidc_check_idp_hint(const char *idp_hint, const char *operation, axiam_error_t *err);

/**
 * §37.4: `SHA-256` of the bytes of `raw`, as 64 lower-case hexadecimal characters.
 * malloc'd, or NULL. Not static, because §37.4 requires a fixed-vector unit test for the
 * hashing step alone (`raw` itself is random).
 */
char *oidc_nonce_hash_hex(const char *raw);

/**
 * Copy the JSON array of strings at `root[name]`. Non-string members are skipped,
 * and *out_count is the number kept. NULL (count 0) when the member is absent, not
 * an array, empty, or the array allocation fails.
 */
char **oidc_json_strings(const struct cJSON *root, const char *name, size_t *out_count);

/** 1 when `s` is an 8-4-4-4-12 hex UUID. A tenant SLUG is not one, and §12.3
 *  rule 4 forbids substituting it in `?tenant_id=`. */
int oidc_is_uuid(const char *s);

/**
 * Resolve the `?tenant_id=` UUID for the five tenant-scoped operations.
 * Prefers `explicit`, falls back to the client's configured `tenant_id`, and
 * fails CLIENT-SIDE with no wire call when neither is a UUID (§12.3 rule 4).
 * Returns NULL after filling `err`.
 */
const char *oidc_require_tenant_uuid(axiam_client_t *c, const char *explicit_id,
                                     const char *operation, axiam_error_t *err);

/** The configured `client_id`, or NULL after filling `err` (§12.1: fail fast,
 *  no wire call — a missing client registration is a deployment mistake). */
const char *oidc_require_client_id(axiam_client_t *c, const char *operation,
                                   axiam_error_t *err);
/** The configured `client_secret`, or NULL after filling `err`. For the
 *  confidential-only operations (§12.1 rule 4, §15.1). */
const char *oidc_require_client_secret(axiam_client_t *c, const char *operation,
                                       axiam_error_t *err);

/**
 * An absolute endpoint carrying exactly one `tenant_id=<uuid>`: the resolved
 * one. REPLACES any `tenant_id` the discovery document already published on
 * that endpoint (contract 1.42) and preserves every other query parameter
 * byte-for-byte (RFC 6749 §3.1/§3.2). malloc'd, or NULL.
 */
char *oidc_endpoint_with_tenant(const char *endpoint, const char *tenant_uuid);

/** 1 when a discovered endpoint URL already carries a `tenant_id` parameter. */
int oidc_endpoint_names_tenant(const char *endpoint);

/** 1 when the client presents a §6.1 mTLS identity (CONTRACT.md §21.3 rule 2). */
int oidc_presents_client_certificate(const axiam_client_t *client);

/**
 * The endpoint to use, preferring its RFC 8705 §5 alias when this client
 * presents a §6.1 certificate (CONTRACT.md §21.3 rule 2). See the definition in
 * oidc.c for the three ways this rule gets implemented wrongly.
 *
 * `*out_endpoint` is the chosen endpoint, which may be NULL when neither level
 * names one — that still means "this server does not support the feature", and
 * the caller raises it with its own message rather than concatenating a URL
 * onto the issuer.
 *
 * Returns AXIAM_ERR_AUTH, with `err` set and `*out_endpoint` NULL, when the
 * document publishes an alias that cannot carry a client certificate
 * (§21.3.1 vector C) — a refusal, deliberately not a fallback.
 */
axiam_error_kind_t oidc_preferred_endpoint(const axiam_client_t *client,
                                           const axiam_oidc_config_t *config, const char *alias,
                                           const char *top_level, const char **out_endpoint,
                                           axiam_error_t *err);

/**
 * CONTRACT.md §21.3.1 vector C — refuse a published alias that cannot carry a
 * client certificate. Not static so the conformance suite can assert the two
 * defects directly as well as through a call. See oidc.c for the argument.
 */
axiam_error_kind_t oidc_assert_usable_mtls_alias(const char *alias, const char *replaces,
                                                 axiam_error_t *err);

/**
 * §12.1 rule 3: `code_challenge = BASE64URL-ENCODE(SHA256(ASCII(verifier)))`,
 * without padding. malloc'd, or NULL.
 *
 * Not static, because §12.1 rule 3 requires every SDK to carry the RFC 7636
 * Appendix B test vector as a unit test and a vector asserted through a
 * randomly-generated verifier is not a vector.
 */
char *oidc_s256_challenge(const char *verifier);

/**
 * One POST against an ABSOLUTE url (an endpoint read from the discovery
 * document), with an explicit content type.
 *
 * `retryable` selects whether the §16 bounded read-only policy applies. It is
 * 0 for every grant here: §16.2 lists `oidc_exchange`, `device_authorize`,
 * `device_login` and `token_exchange` as ineligible because their credentials
 * are single-use, and retrying replays a spent one.
 */
/** `retryable` value: the §16 policy, except that a `429` is returned to the caller. */
#define OIDC_RETRY_LOOP_OWNS_429 2

/** As oidc_post(); a non-zero `deadline` stops the §16 retry before a wait that would reach it. */
int oidc_post_ex(axiam_client_t *c, const char *url, const char *content_type,
                 const char *body, int retryable, time_t deadline,
                 axiam_http_response_t *resp);

int oidc_post(axiam_client_t *c, const char *url, const char *content_type,
              const char *body, int retryable, axiam_http_response_t *resp);

/**
 * Map a non-2xx token-endpoint response (§12.3 rule 3, §14.2 rule 5, §15.3).
 *
 * Dispatches on the body's `error` field FIRST and at any status, filling
 * axiam_error_t::oauth_error with it verbatim. A `400` from `/oauth2/token`
 * therefore surfaces as AXIAM_ERR_AUTH with the code intact rather than as the
 * generic §2 400 row, which is exactly what §12.3 rule 3 requires and what lets
 * §14.2's five answers be told apart. A body that is not an
 * `OAuth2ErrorResponse` at all — a proxy's HTML 502 — falls back to the §2
 * status mapping.
 */
axiam_error_kind_t oidc_map_grant_error(const axiam_http_response_t *resp,
                                        const char *context, axiam_error_t *err);

/** Client-usability gate shared by every entry point (§18.1 rule 4). */
/**
 * Settle a grant-style POST whose 2xx body is a JSON object (device authorization,
 * CIBA initiation). `resp` is ALWAYS disposed. A transport failure (`rc != 0` or
 * status 0) is AXIAM_ERR_NETWORK with the transport's cause; a non-2xx goes through
 * oidc_map_grant_error() with `context`. On a 2xx, returns AXIAM_OK with *out_root
 * the parsed body, owned by the caller, or NULL when it did not parse -- the
 * caller's shape check reports that.
 */
axiam_error_kind_t oidc_take_grant_json(int rc, axiam_http_response_t *resp,
                                        const char *context, struct cJSON **out_root,
                                        axiam_error_t *err);
int oidc_client_unusable(axiam_client_t *c, axiam_error_t *err);

/**
 * One `POST /oauth2/token?tenant_id=<uuid>`, form-encoded, with the caller's
 * grant fields already in `form`. Fills `*out_body` with the 2xx body.
 *
 * `retryable` is 0 for every grant §16.2 names ineligible. It is a parameter
 * rather than a constant so `device_poll` — the one token-endpoint call that
 * section DOES allow to retry, on a 5xx or transport failure — can share this
 * body instead of forking it.
 */
axiam_error_kind_t oidc_token_grant(axiam_client_t *c, oidc_form_t *form,
                                    const axiam_oidc_config_t *config,
                                    const char *tenant_uuid, int retryable,
                                    const char *context, char **out_body,
                                    axiam_error_t *err);

/** As oidc_token_grant(); on a non-2xx answer `*retry_after_ms` (when non-NULL) is the
 *  `Retry-After` header in milliseconds, or -1 when the answer had none. A non-zero `deadline`
 *  bounds the §16 retry (see oidc_post_ex()). */
axiam_error_kind_t oidc_token_grant_ex(axiam_client_t *c, oidc_form_t *form,
                                       const axiam_oidc_config_t *config,
                                       const char *tenant_uuid, int retryable,
                                       const char *context, char **out_body,
                                       long *retry_after_ms, time_t deadline,
                                       axiam_error_t *err);

/**
 * Parse a `TokenResponse` and, when it carries an `id_token`, validate it
 * against every §12.4 rule before returning.
 *
 * `expected_nonce` non-NULL enables rule 6; NULL skips it, which is correct for
 * `oidc_refresh`, `login_client_credentials` and `device_poll` — OIDC Core
 * §12.2 does not require a nonce in a refresh-issued ID token, and those flows
 * had no authorization request to carry one.
 *
 * ALL-OR-NOTHING (§12.4 rule 7): on any validation failure `out` is left zeroed
 * and the access and refresh tokens from the same response are discarded.
 */
axiam_error_kind_t oidc_parse_token_set(axiam_client_t *c, const char *json,
                                        const axiam_oidc_config_t *config,
                                        const char *expected_nonce,
                                        axiam_oidc_token_set_t *out,
                                        axiam_error_t *err);

/** Deep-copy a token set (the §9 single-flight guard hands one outcome to every
 *  waiter, and each waiter disposes its own). */
int oidc_token_set_copy(const axiam_oidc_token_set_t *src, axiam_oidc_token_set_t *dst);

/** Deep-copy a discovery document. */
axiam_error_kind_t oidc_config_copy(const axiam_oidc_config_t *src, axiam_oidc_config_t *dst);

#endif /* AXIAM_OIDC_INTERNAL_H */
