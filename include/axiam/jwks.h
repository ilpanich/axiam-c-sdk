/*
 * AXIAM C SDK — JWKS fetch + EdDSA and ES384 JWT verification.
 *
 * GET {base}/oauth2/jwks. `EdDSA` with an Ed25519 key and `ES384` with a P-384 key, each only
 * with its own key type (contract 1.77); any other `alg` is rejected before key lookup, and a
 * JWKS entry of another type is skipped. An ES384 signature is the 96 bytes of `r || s`.
 * Signatures are verified with OpenSSL EVP_DigestVerify. The key set is cached for
 * 300 seconds (at most; see axiam_client_config_set_jwks_cache_ttl()); when a refresh fails the
 * held keys keep verifying until 300 s past that TTL and are never used after (§12.4 rule 2).
 *
 * Verification is STRICT by default (SEC-071, CONTRACT §10.1): on top of the
 * signature, axiam_jwt_verify() enforces the access-token rules 10-12 (`typ`, `purpose`,
 * required `kid`), the `exp`/`nbf` lifetime, binds the
 * token's `tenant_id` claim to the client's configured tenant, checks
 * `iss`/`aud` whenever the client was configured with an expected value, and
 * (contract 1.51, rule 9) REFUSES a token carrying a `cnf` sender constraint
 * — this default entry point has no transport evidence to check it against,
 * so a certificate- or DPoP-bound token is rejected rather than silently
 * admitted as a bearer token. axiam_jwt_verify_with_evidence() is the
 * accept-with-evidence counterpart, for a resource server that DOES have a
 * peer certificate to check against. The JWKS endpoint is organization-wide,
 * so a valid signature alone does NOT imply the token was minted for this
 * client's tenant.
 *
 * axiam_jwt_verify_ex() exposes the policy flags for callers deliberately
 * implementing their own policy; AXIAM_JWT_VERIFY_SIGNATURE_ONLY names the
 * omission at the call site and MUST NOT be used to admit a request. Under any
 * policy other than SIGNATURE_ONLY the access-token rules (§10.1 rules 10-12:
 * `typ`, `purpose`, required `kid`) apply as well.
 */
#ifndef AXIAM_JWKS_H
#define AXIAM_JWKS_H

#include <stddef.h>  /* size_t, for the §10.1 rule 9 thumbprint helper */

#include "axiam/client.h"
#include "axiam/error.h"

#ifdef __cplusplus
extern "C" {
#endif

/** JWKS cache TTL in seconds (CONTRACT §12.4 rule 2): the default, and the most a configured or
 *  advertised (`Cache-Control: max-age`) value is allowed to be -- a larger one is clamped. */
#define AXIAM_JWKS_CACHE_TTL_SECS 300

/** How long past the TTL held keys keep verifying while every refresh fails (§12.4 rule 2,
 *  "Stale-if-error, bounded"). Measured from the last SUCCESSFUL fetch: the held keys verify
 *  until TTL + this, and not after, whatever the cause and however many attempts failed. */
#define AXIAM_JWKS_MAX_STALE_SECS 300

/**
 * Clock-skew allowance, in seconds, applied to the `exp` and `nbf` checks.
 * A token is accepted up to this long after `exp` (and this long before
 * `nbf`) to tolerate small clock differences between the SDK host and the
 * AXIAM server.
 */
#define AXIAM_JWT_CLOCK_SKEW_SECS 60

/* --- Verification policy flags for axiam_jwt_verify_ex(). --- */

/** Signature + `alg` pin only. UNSAFE for route guards: accepts expired and
 *  cross-tenant tokens. Use only when a caller enforces those itself. */
#define AXIAM_JWT_VERIFY_SIGNATURE_ONLY 0u
/** Enforce `exp` (required) and `nbf` (when present), with clock skew. */
#define AXIAM_JWT_VERIFY_EXPIRY (1u << 0)
/** Require the `tenant_id` claim to equal the client's configured tenant. */
#define AXIAM_JWT_VERIFY_TENANT (1u << 1)
/**
 * Check `iss` / `aud` against the expectations configured on the client
 * (axiam_client_config_set_expected_issuer / _audience). Each check is
 * CONDITIONAL: an unset expectation means that claim is not checked. A set
 * expectation makes the claim required — absent, wrong-typed or mismatched
 * fails closed.
 */
#define AXIAM_JWT_VERIFY_ISSUER_AUDIENCE (1u << 2)
/**
 * The token is being admitted as an ACCESS token (CONTRACT §10.1 rules 10-12, contract 1.68):
 * a JOSE `typ`, when present, must be `at+jwt` (ASCII case-insensitive, with or without the
 * `application/` prefix); a token whose claims carry a `purpose` member is refused whatever
 * its value; and a token with no `kid` is refused -- the key is selected by `kid` alone, with
 * no "only key in the set" fallback; and a token whose `sub` is missing or empty is
 * refused. AXIAM's MFA-challenge and WebAuthn-state tokens are
 * signed with the access-token key and carry `sub`/`tenant_id`/`iss`/`exp`, so each rule alone
 * refuses them. Part of AXIAM_JWT_VERIFY_STRICT. The library applies these rules under ANY
 * policy other than AXIAM_JWT_VERIFY_SIGNATURE_ONLY (fail closed: a binary compiled against a
 * 1.3.x header, whose STRICT value lacks this bit, is protected too), so setting the bit is
 * redundant and it is kept for source compatibility and as documentation. Do not run an ID
 * token, a logout token or a Security Event Token through a claim policy; the SDK's own
 * verifiers for those pass no flags.
 */
#define AXIAM_JWT_VERIFY_ACCESS_TOKEN (1u << 3)
/** The default policy: signature + lifetime + tenant binding + configured
 *  issuer/audience + the access-token rules 10-12 (§10.1). */
#define AXIAM_JWT_VERIFY_STRICT                                              \
    (AXIAM_JWT_VERIFY_EXPIRY | AXIAM_JWT_VERIFY_TENANT |                     \
     AXIAM_JWT_VERIFY_ISSUER_AUDIENCE | AXIAM_JWT_VERIFY_ACCESS_TOKEN)

/**
 * Verify a compact JWS (header.payload.signature) using the client's cached
 * JWKS (fetched/refreshed as needed), under the AXIAM_JWT_VERIFY_STRICT
 * policy. On success returns AXIAM_OK and, if out_claims_json is non-NULL,
 * sets *out_claims_json to a heap JSON string of the payload (caller frees
 * with free()).
 *
 * Strict means, in addition to the signature: `exp` must be present,
 * numeric and not in the past (± AXIAM_JWT_CLOCK_SKEW_SECS); `nbf`, when
 * present, must not be in the future; `tenant_id` must be present and equal to
 * the client's configured tenant; and `iss` / `aud` must match whenever the
 * client was configured with an expected issuer / audience. The token must also be an
 * ACCESS token (§10.1 rules 10-12): a JOSE `typ`, when present, must be `at+jwt`
 * (case-insensitive, optional `application/` prefix); a token whose claims carry a
 * `purpose` member is refused; and `kid` is required (no single-key fallback). Tenant binding
 * requires the client to know its tenant UUID — configure `tenant_id` (or
 * complete a login, which resolves it from the session claims); a slug-only
 * client cannot bind and fails closed.
 *
 * Failure modes: AXIAM_ERR_AUTH (malformed token, an alg other than EdDSA and ES384, unknown kid,
 * bad signature, expired/not-yet-valid token, missing or foreign tenant,
 * issuer/audience mismatch when configured, not an access token (typ/purpose/kid)),
 * AXIAM_ERR_NETWORK (JWKS could not
 * be fetched).
 */
axiam_error_kind_t axiam_jwt_verify(axiam_client_t *client,
                                    const char *token,
                                    char **out_claims_json,
                                    axiam_error_t *err);

/**
 * As axiam_jwt_verify(), with an explicit policy: a bitwise OR of the
 * AXIAM_JWT_VERIFY_* flags. AXIAM_JWT_VERIFY_STRICT is what the route guards
 * (§10/§11) always use; AXIAM_JWT_VERIFY_SIGNATURE_ONLY reduces the check to
 * the signature and `alg` pin and must not be used to admit a request.
 */
axiam_error_kind_t axiam_jwt_verify_ex(axiam_client_t *client,
                                       const char *token,
                                       unsigned flags,
                                       char **out_claims_json,
                                       axiam_error_t *err);

/**
 * CONTRACT.md §10.1 rule 9's ACCEPT-WITH-EVIDENCE entry point (contract 1.51).
 *
 * axiam_jwt_verify() / axiam_jwt_verify_ex() under any policy that checks claims
 * at all (AXIAM_JWT_VERIFY_STRICT, or any single flag above) have no transport to
 * ask, so they REFUSE any token carrying a `cnf` confirmation — the "no evidence"
 * row of rule 9's table. AXIAM_JWT_VERIFY_SIGNATURE_ONLY is the one exception
 * (contract 1.52 N-1, C-12): it checks no claim at all, `cnf` included, which is
 * exactly why its own doc comment above already says it "must not be used to admit
 * a request" — a caller using it is not asking either entry point to decide
 * admission, so there is no rule 9 decision here to get wrong. This is the only way
 * to ACCEPT a cnf-bound token under a claim-checking policy: `presented_thumbprint`
 * is the RFC 8705 §3.1 `x5t#S256` of the certificate presented on THIS
 * connection (axiam_certificate_thumbprint_s256(), computed from the peer
 * certificate your OWN TLS layer verified for this request), or NULL when
 * none was presented. It MUST come from the transport, never from a
 * caller-settable request header — a forgeable input makes the whole
 * mechanism decorative, exactly as axiam_jwt_verify_certificate_binding()'s
 * doc comment already says.
 *
 * Otherwise identical to axiam_jwt_verify(): STRICT policy (signature,
 * lifetime, tenant binding, configured issuer/audience), plus — now with
 * evidence — a certificate-bound token whose `x5t#S256` matches is accepted.
 * An unbound token is accepted exactly as before, with or without evidence
 * (rule 9 constrains tokens that CLAIM a constraint; it does not make a
 * certificate mandatory).
 */
axiam_error_kind_t axiam_jwt_verify_with_evidence(axiam_client_t *client,
                                                  const char *token,
                                                  const char *presented_thumbprint,
                                                  char **out_claims_json,
                                                  axiam_error_t *err);

/**
 * As axiam_jwt_verify_with_evidence(), with an explicit policy — the
 * accept-with-evidence counterpart of axiam_jwt_verify_ex().
 */
axiam_error_kind_t axiam_jwt_verify_ex_with_evidence(axiam_client_t *client,
                                                     const char *token,
                                                     unsigned flags,
                                                     const char *presented_thumbprint,
                                                     char **out_claims_json,
                                                     axiam_error_t *err);

/**
 * CONTRACT.md §10.1 rule 9 — enforce a token's sender constraint against the
 * certificate the caller presented on THIS connection (RFC 8705 §3 / RFC 7800,
 * contract 1.15).
 *
 * A token carrying `cnf` is NOT a bearer token. Accepting one without proving
 * the caller holds the named key converts it straight back into one,
 * discarding the whole protection the operator turned on.
 *
 * `claims_json` is the payload axiam_jwt_verify() handed back.
 * The last two rows are the §21.7.3 declining posture (§21.9): this SDK does
 * not verify DPoP proofs, so a `jkt`-bound token is REFUSED rather than
 * accepted as a bearer token. A `cnf` naming BOTH methods is a conjunction —
 * this function can establish one half and must not answer for the whole.
 *
 * `presented_thumbprint` is the RFC 8705 §3.1 `x5t#S256` of the peer
 * certificate on this connection, or NULL when there is none;
 * axiam_certificate_thumbprint_s256() computes it from DER bytes.
 *
 *   token's cnf              presented              result
 *   absent                   anything               AXIAM_OK (a bearer token)
 *   x5t#S256                 equal                  AXIAM_OK
 *   x5t#S256                 different, or NULL     AXIAM_ERR_AUTH
 *   x5t#S256 AND jkt         anything               AXIAM_ERR_AUTH
 *   jkt only                 anything               AXIAM_ERR_AUTH
 *   present, no x5t#S256     anything               AXIAM_ERR_AUTH
 *
 * The first row is why adopting this rule breaks nothing: an UNBOUND token is
 * still accepted whether or not a certificate is present. Rule 9 constrains
 * tokens that claim a constraint; it does not make certificates mandatory.
 *
 * The last row is the one that is easy to get wrong. A `cnf` naming a
 * confirmation method this SDK cannot check is an UNVERIFIABLE constraint,
 * never NO constraint — read the other way, a sender-constrained token
 * silently degrades to a bearer token the day a newer AXIAM issues a
 * confirmation this SDK predates.
 *
 * The thumbprint must come from the transport — SSL_get_peer_certificate() and
 * i2d_X509(), or a value a TRUSTED terminating proxy forwarded over a channel
 * the application controls. Never from a caller-settable request header: a
 * forgeable input makes the whole mechanism decorative.
 *
 * axiam_jwt_verify() / axiam_jwt_verify_ex() call this SAME logic internally
 * (contract 1.51) with a NULL thumbprint — so the default entry point now
 * REFUSES a cnf-bound token rather than silently accepting it as a bearer
 * token, closing what was a real defect here (found across this port wave:
 * Rust, TypeScript, Go, Python, C# and Java all shipped it too). A resource
 * server that DOES have transport evidence calls
 * axiam_jwt_verify_with_evidence() / axiam_jwt_verify_ex_with_evidence()
 * instead of this function directly — those thread the thumbprint through
 * the same STRICT policy in one call. This standalone function remains for a
 * caller layering rule 9 onto its own verification (a second AXIAM SDK
 * integration point, a cache of already-verified claims, and similar), and is
 * what the default entry points call under the hood.
 */
axiam_error_kind_t axiam_jwt_verify_certificate_binding(
    const char *claims_json,
    const char *presented_thumbprint,
    axiam_error_t *err);

/**
 * Compute the RFC 8705 §3.1 `x5t#S256` thumbprint of a DER client
 * certificate: base64url-encoded SHA-256, WITHOUT padding.
 *
 * Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as
 * omitting `=`, and a padded value will not compare equal to what AXIAM put in
 * the token.
 *
 * Returns a heap string the caller frees with free(), or NULL on allocation or
 * digest failure.
 */
char *axiam_certificate_thumbprint_s256(const unsigned char *der,
                                        size_t der_len);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_JWKS_H */
