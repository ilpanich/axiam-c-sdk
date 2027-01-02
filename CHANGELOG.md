# Changelog

All notable changes to the AXIAM C SDK are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added: the management surface of contract 1.77

- Re-vendored `CONTRACT.md` (1.77), `openapi.json`, `management-registry.json` and the new
  `conformance-vectors.json`, and regenerated the §27 layer: 218 operations in 30 namespaces.
  New: `axiam_audit_verify()` and `axiam_audit_verify_system()`, and the members of §27.19. A
  `FactorProof`'s `totp_code` and `state_token` are `axiam_sensitive_t`.
- `key_algorithm` and `validity_days` of `certificates.generate`, `validity_days` of `sign_csr`
  and `algorithm` of `pgp_keys.generate` are optional on the server; this SDK keeps them plain
  members and sends what you set, so existing code asks for what it asked for before.
- **Upgrade note, recompile required:** `axiam_mgmt_create_federation_config_request_t`,
  `..._update_federation_config_request_t`, `..._federation_config_response_t`,
  `..._create_o_auth2_client_request_t`, `..._update_o_auth2_client_request_t`,
  `..._o_auth2_client_response_t`, `..._grant_scope_consent_t`, `..._oidc_authorize_request_t`
  and `..._oidc_callback_request_t` grew, and the generator places a member by name, not at the
  end. The SONAME is `libaxiam.so.7`.

### Security

- **Reactor (contract 1.77, TA-42).** A delivery over 1 MiB or nested over 128 levels is refused
  before it is parsed. The MAC is checked over the received bytes, and the event is decoded once,
  after it: it must be UTF-8, have no top-level name twice and carry an object `payload`. An
  event that does not end in `hmac_signature` is `AXIAM_REACTOR_BAD_SIGNATURE`. The handler
  runs on a thread of its own and is not waited for past `timeout_ms`, so handlers must be safe
  to run beside one another. New, optional: `axiam_reactor_config_t.warn_fn` (recompile;
  zero the struct, as before).
- **`axiam_batch_check()` leaves nothing of the caller's memory in its results (R-28).** An answer
  that was too short or malformed left the entries it did not fill as they were, and the call
  could still return `AXIAM_OK`; an application could then read such an entry as allowed. Every
  entry now starts as refused.
- **Revocation feed (contract 1.77, TA-43).** The feed is fetched in the background: one fetch
  at a time, guards no longer wait for a poll (only for the first fetch, at most 5 s), the held
  set ages out after the document's `ttl`, `ETag` and `Retry-After` are honoured, and repeated
  failure is reported through the new `AXIAM_TELEMETRY_REVOCATION_FEED` event. A caller-supplied
  transport is now also called from the SDK's fetch thread.
- **ES384 (contract 1.77, TA-45).** Access, ID, logout and security event tokens signed with
  `ES384` under a P-384 key are now accepted, besides `EdDSA`; each algorithm only with its own
  key type, and unusable JWKS entries are skipped.
- **Breaking.** **`https` only (contract 1.77, TA-47).** Every HTTP address is `https`, except
  `http` on `localhost`, `127.0.0.0/8` or `[::1]`, with no opt-out. An address that does not
  parse or has no host is now refused when the client or SSF receiver is built (`https://`,
  `https:///path`, a non-numeric port, `ws://localhost`), and a discovery document's cleartext
  endpoint gets no request. An application with such a value must change it.
- **Manifest keys per kind (TA-54).** A role and a group (or any two kinds) with the same
  manifest key no longer resolve to each other: `axiam_mgmt_plan()` refused such a manifest or
  `axiam_mgmt_apply()` assigned the wrong id.
- **Breaking.** **Ids are UUIDs (contract 1.77, TA-48).** A management or UMA resource path id
  that is not the hyphenated `8-4-4-4-12` form is refused before any request. The three text
  parameters (the consent `client_id`, `method_id`, the export `token`) and the template `kind`
  are as before.
- **Batch and name limits (contract 1.77, TA-48).** `axiam_batch_check()` sends more than 100
  checks as several requests of at most 100, in order, and fails whole when one fails. An
  `action` or `scope` over 256 bytes of UTF-8 is refused before any request.
- **Breaking.** **The access guards take UUID resource ids only (contract 1.77, TA-48).**
  `axiam_require_access*()` answers `AXIAM_GUARD_BAD_REQUEST` for a resource id that is not a
  UUID, including one that is not UTF-8, and asks the server nothing.
- **Second factor on factor changes (contract 1.77, TA-48).** A `403` `step_up_required` with
  `reason_code` `second_factor` is the new error code `AXIAM_ERR_SECOND_FACTOR_REQUIRED`
  (**Breaking.** it was `AXIAM_ERR_AUTHZ`); the sign-in is kept. `axiam_factor_proof_t`,
  `axiam_mfa_confirm_with_proofs()`, `axiam_webauthn_register_finish_with_proofs()`,
  `axiam_users_delete_mfa_method_with_proofs()` and `axiam_users_reset_mfa_with_proofs()` send
  `factor_proof` and `step_up_token`, and `axiam_webauthn_step_up_start()` starts the proof by
  passkey or security key.
- **Introspection bindings (contract 1.77, TA-48, TA-54).** `axiam_introspection_result_t` carries
  `cnf` and `permissions`, absent told apart from empty; an empty `aud` is kept. A resource server
  that introspects can now see that a token is sender-constrained.
- **A configured issuer holds for discovery (contract 1.77, TA-48).** With
  `axiam_client_config_set_expected_issuer()`, an OIDC or UMA discovery document that names
  another issuer is refused before any of its endpoints is used.
- **Tenant and organization ids across threads (TA-44).** On a client configured with slugs, a
  management call could build its path from the id of a sign-in that another thread's sign-in or
  logout had just freed. What `axiam_mgmt_resolved_tenant_id()` and `axiam_mgmt_resolved_org_id()`
  return now stays valid until the client is freed, as `management.h` always said; nothing to
  change in an application. `axiam_client_refresh_count()` is read under the lock.
- **A logout ends the session held when it is called (contract 1.77, §9 rule 9; TA-49).** With a
  refresh of an earlier session still unanswered, `axiam_logout()` waited for it and sent its CSRF
  token with the newer session's cookies: the server refused the logout and that session went on.
  Now it neither waits for such a refresh nor uses its answer. The password fallback of
  `axiam_login_opaque()` keeps its sign-in's place in the order, so a later sign-in that was
  adopted is no longer replaced by it, and a further request of a sign-in that waits for the
  transport is not sent after a logout or a later sign-in.
- **An id of the session goes out only under that session (§27.4 rule 3; TA-49, R-29).** A
  management call that took its organization or tenant id from the sign-in, and was overtaken by
  another sign-in before it was sent, named the first session's id under the second one's
  credentials. It now fails with `AXIAM_ERR_AUTH` and sends nothing, and so does
  `axiam_opaque_enrollment_for_self()`, whose body names the session's tenant. An id of the scope
  or the configuration, and a refresh of the same session, are as before.
- An access check or batch whose body cannot be built whole for lack of memory fails instead of
  being sent without its scope or subject, `axiam_login_opaque()` and `axiam_opaque_enrollment()`
  accept a NULL `err` when the server refuses the start, and the transport's copy of the client
  key is wiped with a call the compiler cannot remove (TA-44).
- **Own callback pages (contract 1.77, TA-48).** `axiam_sso_complete_from_callback()` and
  `axiam_sso_complete_oauth2_from_callback()` pass `callback_config_id` and `iss` to the server.
- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the SonarQube job, which holds an OIDC token, no longer runs `cmake` on the checkout;
  the compilation database comes from the coverage job and is checked first.

## [1.9.0] - 2026-12-31

### Added: the management surface of contract 1.76 (AXIAM 1.9.0)

- Re-vendored `CONTRACT.md` (1.76), `openapi.json` and `management-registry.json` and regenerated
  the §27 layer: 216 operations in 30 namespaces. New: `axiam_email_templates_*()` (eight
  operations) and `axiam_privacy_get_oidc_consent_client()`. They need AXIAM 1.9.0.
- New optional members: `tokens_valid_after` (service account), `address_history` (account-lock
  report; empty when the server sends none), `link_deletion_grace_days` (directory configuration,
  set and update) and `algorithm` (MFA method, compliance report entry).
- **Upgrade note, recompile required:** `axiam_mgmt_account_lock_report_t`,
  `..._directory_config_t`, `..._set_directory_config_t`, `..._update_directory_config_t`,
  `..._service_account_response_t`, `..._mfa_method_response_t` and
  `..._compliance_report_entry_t` grew, and the generator places a member by name, not at the
  end. So did the hand-written `axiam_webauthn_credential_t` (`algorithm`, last; the caller
  allocates it). The SONAME is `libaxiam.so.6`, the one this unreleased version already has.

### Changed: the two exports return their content (CONTRACT §27.8 "Raw bodies")

- `axiam_privacy_download_export()` and `axiam_tenants_export_audit()` take a new
  `axiam_mgmt_bytes_t **out` before `err` and hand back the body byte for byte; free it with
  `axiam_mgmt_bytes_free()`. Before, both threw the body away, which lost the personal export (its
  link works once).
- `download_export` is never retried (§16), and its `GET` goes on a fresh connection.
- **Upgrade note:** the two signatures changed, so calls have to be edited and the application
  recompiled. `axiam_http_response_t` gained `body_len` (last). The SONAME stays `libaxiam.so.6`,
  the one this unreleased version already has.

### Fixed: reading a large response body was quadratic with some allocators

- The transport regrew the body once per chunk from libcurl, which copies it each time wherever
  `realloc` cannot extend a block in place. A 16 MiB body took about 6 s under AddressSanitizer
  (past the 20 s client timeout on a busy machine). The buffer now doubles.

### Fixed: three operations need no session (CONTRACT §27.4 rule 1)

- `axiam_privacy_cancel_delete()`, `axiam_platform_health()` and `axiam_platform_ready()` were
  refused with `AXIAM_ERR_AUTH` when the client had no session, so the owner of an account marked
  for deletion, who cannot sign in, could not cancel. They are sent now, with no credential.

### Fixed: single-use tokens in URLs, and discovery (CONTRACT §12.1, §16.2)

- `privacy.cancel_delete` is no longer retried and goes on a fresh connection: a retry reported
  a used token although the first request had worked. Its `401` starts no refresh either.
- The error of `cancel_delete`, `download_export` and `password_reset_context` no longer repeats
  a custom transport's text when that names the URL or the token.
- No bearer token goes with a request for a `/.well-known/` document.

### Fixed: a broker port that is not a number is refused (CONTRACT §8b)

- **Upgrade note:** `axiam_amqps_endpoint()` read the port with `atoi`, so `amqps://host:99x`
  connected to port 99. A port that is not a whole number from 1 to 65535, an empty one and
  text after a bracketed IPv6 host are now refused.

### Changed: the client-side clauses of contract 1.76

- `axiam_service_accounts_rotate_secret()` drops the device-login token the client holds when it
  belongs to the rotated account (CONTRACT §12.1). The rotation ends that token; before, the client
  went on sending it.
- A management path value of `""`, `"."` or `".."` is refused before the request, as are such a
  UMA resource id and SSF stream id. `"."` and `".."` are dot segments, which the HTTP stack
  resolves, so the request could reach another route.
- `axiam_email_templates_set_org()` / `_set_tenant()` refuse a body without all three texts.

### Added

- Apply the client-side clauses of contract 1.76

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  That re-vendor changed neither the SDK's API nor `CONTRACT.md`; the one below replaces both.

- Cover refused path values, and write the loopback redirect targets in full

- Say how the two exports behave in their generated comments

- An export GET the server drops is delivered once

- Never run two manifest applies at once, and re-vendor CONTRACT.md

- Send the three text path parameters, and re-vendor CONTRACT.md

- Say that AXIAM asks before it signs a person out

- Describe contract 1.76 in the README, CHANGELOG and examples

- re-vendor contract 1.76 and regenerate the management surface

- re-vendor openapi.json and management-registry.json

- Bump softprops/action-gh-release

### Fixed

- Keep nothing of an anonymous answer, and say its session is optional

- platform.health, platform.ready and cancel_delete need no session

- Send cancel_delete once, keep URL tokens out of errors, no bearer on discovery

- Refuse a broker port that is not a number; test that no redirect is followed

- Grow the response buffer geometrically

- Keep the export token out of errors; note the request timeout

- Return the content of the two exports (contract 1.76)

- Refuse base64url padding in JOSE input, and wrong padding anywhere

- Refuse a reactor nonce that cannot be recorded

- Report the error of a failed role restore

### Fixed: the reactor refuses a nonce it cannot record (H-048, CONTRACT §22)

- When memory for the seen-set entry could not be allocated, the delivery was accepted and the
  nonce forgotten, so a replay of it passed. It is now refused as `AXIAM_REACTOR_REPLAY`.

### Fixed: stricter base64url decoding (H-050)

- A JWS part or JWK member with `=` padding is refused: JOSE base64url has none (RFC 7515 §2).
  This covers tokens, JWKS keys and security event tokens. Elsewhere padding is still optional,
  but wrong padding is now refused.

### Fixed: a failed role restore reports its own error (CONTRACT §27.6.1)

- `axiam_mgmt_apply_report_t` gains `restore_error` (appended at the end, held by value). It
  carries the error of the restore that failed; its `kind` is `AXIAM_OK` when the restore
  succeeded or was not attempted. Before, that error was thrown away.
- **Upgrade note, recompile required:** the report is caller-allocated and grew, so the SONAME
  is now `libaxiam.so.6` (was `libaxiam.so.5`). Applications must be recompiled against the new
  headers.

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

## [1.8.0] - 2026-12-28

### Fixed: a manifest plan never drops a tenant scope it cannot carry (CONTRACT §27.6.1)

- When a role's existing assignment has an empty `tenant_scope`, or one with an item that is no
  string, `axiam_mgmt_plan()` now refuses a plan that would carry it to a new assignment. Before,
  an empty one was left out, which gives the role every tenant it reaches. An AXIAM server does not
  store an empty scope, so no change is expected in practice.

### Fixed: a key-exchange group the TLS library cannot name reads `"unknown"` (CONTRACT §6.2 rule 5)

- **Upgrade note:** after a request over TLS, `axiam_client_negotiated_key_exchange_group()` now
  returns 1 with `"unknown"` where it returned 0: when the TLS library cannot name the group, and
  with a libcurl older than 7.80.0. It still returns 0 when there was no connection.

### Fixed: what the last review found

- A role manifest resource with a `description` no longer reports an update on every plan. The
  server stores no description for a resource, so it is not compared.

- With a transport of your own, a logout overtaken by a newer sign-in no longer sends the logout
  request, which would have carried and ended the newer session; it reports an authentication error.
- The guards wipe their copies of the access token and the CSRF cookie before freeing them.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access cookie, CSRF cookie or header, or bearer. The bundled transport still sends the federation
  binding cookie. The cookie store of a caller-supplied transport is that transport's own.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `axiam_roles_assign_to_user()`, `..._to_group()` and `..._to_service_account()`
  with a non-NULL `tenant_scope` of count `0` now return `AXIAM_ERR_NETWORK` (a local refusal) and
  send nothing. Before, the member was left out, which assigns the role for every tenant it reaches.
  Pass `NULL` for that. A list that is `NULL` with count `0` cannot be told from none, so check a
  filtered list for emptiness before you pass it.

### Fixed

- Credentials a logout or a sign-in holds (cookie lists, header values, CSRF tokens) are zeroed
  before they are freed.
- When a refresh in flight fails during `axiam_logout()`, the logout request is sent only if an
  access token is still held.
- A webhook `t` with leading zeros is no longer refused for its length when the value fits.

- Print server text through the shared escape helper

- Check the bound of the network plan where it is filled

- Refuse a plan that cannot carry a tenant scope

- Report a group without a name as "unknown"

- A resource description does not count as drift

- Review findings (overtaken logout, cookie wiping)

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Only a 204 is success; a sign-in keeps the binding cookie (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Measure the reactor's dispatch budget on a monotonic clock

- Revoke works for a public client

- Logout after a device-certificate sign-in sends nothing and succeeds

- A single-use proof is never sent again after a 401 (R6)

- Refuse a code exchange answered without an id_token

- Abandon a poll on any session change

- Try the held token when the awaited refresh fails at logout

- Fail a sign-in answered without its session cookie

- Handle a 401 the same on every session call

- Page after the rows received, not the limit

- Read every page before planning a manifest

- Match manifest resources by name and parent (§27.6 rule 2)

- Keep late answers, logouts and sign-ins to their own session

- Do not memoize a decision that outlived its session (row 11)

- Stop a multi-request operation when its session changes (row 12)

- Never send a queued request under the next session

- Keep a reactor nonce through the whole acceptance window

- Do not repeat a request under another tenant

- Refuse a future nbf in logout and security event tokens

- Refuse a metadata URL with several audiences

- Keep a session's refresh and requests to that session

- Tell an empty tenant_scope from an absent one

- Refuse manifest specs that share a natural name

- Check every time claim before use, rounding nbf and iat up

- Refuse an ID token or logout token that names nobody

- Clamp server numbers instead of converting them out of range

- Fail a config clone that lost a setting

- Refuse an empty reactor signing key (H-046)

- Bound a Security Event Token's age on both sides (H-116)

- Let the matching JWK decide the signature algorithm (CA-07)

- Require a stated audience and refuse RPTs in the guards (H-059)

- Refuse a token with no subject in the route guards (H-045)

- Refuse an empty webhook secret (H-046)

### Added: the rest of contract 1.75

- **Upgrade note, rebuild required:** the SONAME is now `libaxiam.so.5`. Request structs the
  caller allocates gained members (`manages_accounts` on the federation configuration requests,
  `allowed_client_ids` and `single_use` on the token exchange trust, `secret_grace_secs` on a
  webhook update), and so did `axiam_token_exchange_params_t`. Response structs grew as well (lock
  reports, registration tokens, webhooks, federation configurations). Zero-initialise request
  structs and recompile; no source change is needed for code that does. Members were inserted in
  the middle of structs, so a **positional** initialiser (`{a, b, c}`) must be changed to
  designated members.
- `axiam_oauth2_clients_revoke_registration_token()` (H-063). A second revocation succeeds; an
  unknown token is a `404` and a used one a `409`.
- `axiam_token_exchange_params_t::client_ip`, sent as `axiam_client_ip` only when given
  (§15.2 rule 11).
- `previous_status` on a lock report, `revoked_at` on a registration token,
  `previous_secret_expires_at` on a webhook, `manages_accounts` on a federation configuration.
  A federation listing from a server up to 1.7.1 decodes, with the new members zero.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `axiam_logout()` now returns an error when the refresh it needs is refused with
  `401` (before: `AXIAM_OK`), and for any answer of the logout other than `204`. The client is
  cleared either way. After an error, do not tell the person that they are signed out.
- A refresh already in flight that is answered `401` no longer ends the call: the logout is sent
  once with the access token held.

### Fixed: a sign-in keeps the federation binding cookie under both its names

- With the bundled transport, a sign-in dropped `axiam_fed_bind` but kept `__Host-axiam_fed_bind`.
  It now keeps both; a logout still clears every cookie.

### Changed: webhook test vectors and the deduplication example (contract 1.75)

- The 40 shared signature vectors are vendored. The README example answers `503` for a delivery
  still in progress.

### Fixed: a manifest apply treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `axiam_mgmt_apply` counts that as removed, for a remove and for the first half of an `inherit`
  change, and goes on; other errors are reported as before. Only AXIAM's own `404` (a JSON object
  whose `error` is `not_found`) counts: a proxy's page, an empty body or a `404` from a session
  refresh fails the step. If the assign then fails, the message says that the previous assignment was
  already gone and the subject holds no such binding. A direct
  `axiam_roles_unassign_from_*` call still reports the `404`.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- The `v2` signature covers the delivery id and the event type. `axiam_webhook_verify_headers` and
  the new `axiam_webhook_verify_opts` check it; with a `v2` present and both headers given, a wrong
  `v2` is refused whatever `v1` says.
- New: `axiam_webhook_verify_headers_opts`, the header-list form with options, so that `require_v2`
  can be demanded there too.
- New: `axiam_webhook_verify_opts`, `axiam_webhook_options_t`, `AXIAM_WEBHOOK_OPTIONS_INIT`
  (`require_v2`, off by default), `AXIAM_WEBHOOK_SIGNATURE_V1`/`_V2`. No struct layout or existing
  signature changes. `axiam_webhook_verify` and `_verify_at` still check `v1` only.
- **Behaviour changes:** `axiam_webhook_verify_headers` no longer returns unsigned header values:
  after `v1` (every server older than AXIAM 1.8.0) `delivery_id` is `NULL` and `event_type` is the body's
  `event` member, which **may be `NULL`** (AXIAM's user events have no such member; do not read
  `X-Axiam-Event` instead, upgrade the server first). A stale delivery is now reported as stale before its signature is checked.
- Deduplicate on webhook plus `delivery_id` from a `v2` result only: claim it atomically with a
  short lease, extend to at least 24 hours after the work succeeded, release it on failure.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `require_v2` on.

### Fixed: the reactor's dispatch budget is measured in milliseconds

- A reply made within `timeout_ms` could be dropped when a new wall-clock second started while the
  handler ran, and a late one sent when none did. The budget now runs from receipt on a monotonic
  clock. An injected `clock_fn` still drives freshness and timestamps, no longer the budget.

### Fixed: a public client can revoke a token

- `axiam_revoke` no longer refuses a client without a secret: it sends `client_id` alone, which
  the server accepts. With a secret nothing changes. `axiam_introspect` still requires one.

### Security: a single-use proof is sent once

- An MFA confirmation, a passkey registration and the federation callback are no longer refreshed
  and sent a second time after a `401`, with or without a current password.

### Changed: `logout` after a device-certificate sign-in sends nothing

- The token names no session, and the server answered the request `401`: `axiam_logout` now drops
  the token and returns `AXIAM_OK`.

### Security: a code exchange without an `id_token` is refused

- `axiam_oidc_exchange` returns an authentication error with `id_token_reason`
  `id_token_missing` (`AXIAM_OIDC_REASON_ID_TOKEN_MISSING`, new) and hands out no token.

### Changed: a device or CIBA poll is abandoned on any session change

- A login, logout, close or acting-tenant switch abandons a waiting poll with an authentication
  error, and a token answered after it is not handed out. A sign-in that fails does not.
- **Upgrade note:** run a poll that must outlive sign-ins on its own client.

### Fixed: logout tries the held access token when the running refresh fails

- If the refresh a logout waits for fails with a `5xx` or no answer, the logout is still sent once.
  It succeeds if the server accepts it; otherwise the refresh failure is reported as before.

### Fixed: a sign-in answered without its session cookie fails

- With the bundled transport, a `200` that sets no `axiam_access` cookie is an authentication error
  and leaves the session held untouched. Before, it was reported as success.
- A custom transport keeps its cookies where the SDK cannot look, so it is not checked.

### Fixed: a `401` on a management or account call refreshes once and is replayed once

- Management calls and the signed-in `mfa_enroll`, `mfa_confirm`, passkey registration and
  `resend_own_verification` calls now react to a `401` as authorization checks do (§9, §27).
- A request carrying `current_password` is not re-sent: a wrong password counts against the lockout.
- A `401` for a token that was replaced meanwhile is replayed without a second refresh.
- A decision asked while the acting tenant changes is no longer remembered under the other tenant.

### Fixed: auto-paging skipped rows with a limit above 200

- **Every `axiam_*_list_all()`** continues after the rows received. They stepped by the
  requested `limit`, but the server puts at most 200 rows on a page. `axiam_mgmt_page_next()`
  only sees the request and is unchanged: use it with limits up to 200.
- A walk over a list that ignores the offset (`axiam_organizations_list_all()`) now ends.

### Fixed: a manifest plan read only the first 200 of each kind

- **Plan and apply read every page** of every list they look up, however small the pages the
  server sends, so an object beyond the first is no longer planned as a create and an ambiguity
  is seen. A failing page, or one that repeats what was read, fails the plan.

### Fixed: a manifest matched resources by name alone (CONTRACT.md §27.6 rule 2)

- **A resource is matched by its name AND its parent**, so an update or a role binding no longer
  reaches a resource of the same name under another parent. The child of a parent that does not
  exist yet is a create. Plan and apply refuse when the server holds two resources of one name
  under the declared parent, and two specs of one name under one parent are refused before any
  request.

#### Upgrade note

- A resource declared without `depends_on` is a root. If the server holds that name only under a
  parent, the plan now shows a create: declare the parent to match it.

### Fixed: sessions, second pass (CONTRACT.md §9, §16, §17, §18)

- **A sign-in that a logout, or a later sign-in, overtakes now fails** with `AXIAM_ERR_AUTH` and
  signs nothing in: password, OPAQUE, MFA verify and setup, passkey, federation and device
  certificate. With the bundled transport its cookies never reach the jar; an adopted sign-in
  replaces the session's cookies, CSRF token and ids in one step.
- **A sign-in answered 2xx with a body that is not a JSON object is `AXIAM_ERR_NETWORK`** (it was
  `AXIAM_OK`, not authenticated), and it, like an MFA challenge, leaves the session held as it was.
- **`axiam_logout()` clears the client before it sends**, writes nothing when the answer arrives
  (a late answer signed out the next user), waits for a refresh in flight, and with the bundled
  transport refreshes an expired session once to be able to log it out. A logout that needs a
  refresh and cannot get one reports the error; the client stays cleared.
- **Login, refresh and logout have a total deadline** of 30 s in the bundled transport when no
  timeout is configured.
- **A listing (`*_list_all`), a manifest plan and an apply stop with `AXIAM_ERR_AUTH`** when a
  login, logout or tenant switch happens between their requests.
- **A decision asked during a login, or under an earlier session or tenant, is not memoized.**
- **A device-grant or CIBA wait, and a retry, are abandoned** after a logout or close.

#### Upgrade note

- `axiam_logout()` can now block while a refresh is in flight, and can send a refresh before the
  logout request. Code that treats a 2xx login with an unreadable body as success gets an error.

### Fixed: a request queued behind a login

- **The bundled transport no longer sends a waiting request with the next session's cookies.** A
  request made while a login was on the wire waited for the transport's handle and then went out
  with that login's cookies. It is now refused with `AXIAM_ERR_AUTH` and never sent (CONTRACT.md
  §9 rule 8). Calls that themselves establish or end a session are unaffected.
- `axiam_client_close()` and `axiam_client_free()` now document that they must not run while a call
  on the client is in flight.

### Fixed: guard and token checks

- **`axiam_guard_init()` refuses a `resource_metadata_url` with several distinct audiences.**
- **A logout token or security event token with a future `nbf` is refused** (beyond the clock
  skew, and 300 s respectively).

### Fixed: replay stores

- **A reactor nonce is kept one second longer**, so it is not forgotten in the last second its
  event is still accepted.

### Fixed: sessions (CONTRACT.md §9 rules 8 and 9)

- **A refresh that a login, logout or close overtakes is discarded**, with `AXIAM_ERR_AUTH` for
  its callers; the session held is not touched. With a caller-supplied transport, what that
  transport does with its own cookie jar is the caller's.
- **A request is not refreshed for, or repeated, under another session or acting tenant.**
- **`axiam_logout()` clears the client whatever the server answers**: the bundled cookie jar, the
  CSRF token and any device credential. An authenticated call afterwards is `AXIAM_ERR_AUTH`
  without a request.


Security hardening and manifest changes for contract 1.75.

### Upgrade notes

- **Set an audience.** Every route guard and claim-checking `axiam_jwt_verify*` call now refuses
  until the client states one: `axiam_client_config_set_expected_audience()` (or
  `..._set_expected_audiences()`), normally `axiam:user`. To keep accepting any audience of the
  tenant, call `axiam_client_config_set_accept_any_tenant_audience(cfg, 1)`. Call
  `axiam_guard_init()` at start-up and handle `AXIAM_GUARD_MISCONFIGURED` (500).
- **UMA resource servers** must call `axiam_client_config_set_accept_permission_tokens(cfg, 1)`;
  otherwise permission tokens (RPTs) are refused.
- **A reactor** with an empty signing key no longer starts, and a webhook receiver with an empty
  secret rejects every delivery. Set the key.
- **SSF receivers** need a synchronized clock, and a pluggable replay store is asked to keep
  entries for the window plus 600 seconds.
- **Manifests:** `apply` now **removes** assignments that a manifest does not list for a role it
  names. Run `plan` and read `bindings` before applying. Moving a role needs AXIAM
  1.8.0 or later.
- An ID token whose `sub` is missing or not a non-empty string is refused (`invalid_signature`),
  and so is a logout token carrying an empty or non-string `sid` or `sub`.
- A manifest with two roles, groups or service accounts of one name under different keys is refused
  before any request, as is one role bound twice to one resource name.

### Security

- A guard requires a stated audience and refuses permission tokens by default. A permission token,
  when accepted, is bounded by its own unexpired entries; a role check refuses it.
- Time claims outside a usable range are refused on every token path, and read as absent in the
  userinfo and introspection results (a conversion that was undefined behaviour).
- Only an Ed25519 JWK whose `alg` is absent or `EdDSA` verifies a token or a Security Event Token.
- A Security Event Token must have `iat` within the replay window in the past and 300 seconds in
  the future.
- The reactor refuses an empty signing key.
- `axiam_webhook_verify*` refuse an empty secret (`AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT`). A MAC under
  an empty key can be computed by anybody.
- The route guards and the claim-checking `axiam_jwt_verify*` functions refuse a token whose `sub`
  is missing or empty, so a guard's authorization check never falls back to the application's own
  principal.
- `axiam_client_config_clone()`, and so `axiam_client_new()`, fail when copying a setting runs out
  of memory. The copy was left out before: no issuer check without `expected_issuer`, the system
  roots without `custom_ca_pem`.
- Time claims (contract 1.75): a logout token with an unusable `iat` or `nbf` is refused (it was
  accepted, `iat` reported as 0), as is a SET with one; a fraction of `nbf` or `iat` rounds up; a
  permission entry's `exp` may be any NumericDate, a fraction included.

### Added

- `axiam_client_config_set_expected_audiences()`,
  `axiam_client_config_set_accept_any_tenant_audience()`,
  `axiam_client_config_set_accept_permission_tokens()`, `axiam_guard_init()`,
  `AXIAM_GUARD_MISCONFIGURED`.
- `axiam_client_config_set_prefer_strongest_kex()`; `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024` are offered where OpenSSL has them.
- `AXIAM_MGMT_BINDING_REMOVE`, and one role on several resources in a manifest.

- Vendor the final contract 1.75; client_ip and registration-token revocation

- Verify the v2 signature (H-131, CA-08)

- Bind one role on several scopes, assign before removing (RS-1)

- Offer the NIST-curve hybrid groups and add prefer_strongest_kex (PQ-1)

### Changed

- A blank expected audience now counts as unset.
- A manifest move is a new assignment followed by a removal, not an `UPDATE`;
  `AXIAM_MGMT_BINDING_UPDATE` is now an `inherit` change only.
- These changes grow no public struct (the SOVERSION moves to 5 for the later ones above). A `switch` over
  `axiam_guard_status_t` or `axiam_mgmt_binding_change_action_t` may now warn about the new value.

- Append formatted text with a checked result

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- The 40 shared vectors (contract 1.75)

- Server behaviour to know with AXIAM 1.8.0 (contract 1.75)

- Name the server version as AXIAM 1.8.0 or later

- Tolerate the link_offer of a refused sign-in (contract 1.75)

- State the rebind window and the custom transport's part

- Use UUIDs for the tenant and the resource

- Describe the contract 1.75 changes and update the examples

## [1.7.1] - 2026-12-22
- A number from the server that the C type cannot hold is clamped (it was an undefined
  conversion, `LONG_MIN` on x86-64): a lifetime to 0..2147483647 seconds, a poll interval to at
  most 2000000 seconds, any other `long` (timestamps, management counts and fields) to
  `LONG_MIN`..`LONG_MAX`. A negative lifetime now reads as 0.
- A manifest plan treats a held `tenant_scope: []` as different from an absent one, as the Java and
  Kotlin SDKs do.

### Changed

- Conan recipe: `libcurl/8.24.0` (was 8.23.0; curl 8.24.0 is a security release) and `openssl/3.5.10` (was
  3.5.9, same 3.5 LTS line). These pins apply only to `conan create`; the CMake build and the vcpkg port keep
  using whatever curl/OpenSSL the consumer provides. Compiler support unchanged.

- Monthly dependency and toolchain update (2026-12)

- Bump softprops/action-gh-release

## [1.7.0] - 2026-12-21

### Changed

- CI: the docs workflow now publishes to `gh-pages` from a job under the `docs` environment, so required reviewers and a `v*` deployment-tag rule configured in repository settings gate the force-push (O-6).
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.
- Contract 1.73: re-vendored `CONTRACT.md`. §6.3 (TLS 1.3 minimum) is new and conformed to (see
  Security; recorded in §34.17); no new operation.

- Contract 1.74: re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` (206
  operations, 29 namespaces) and regenerated the §27 layer. §38 row: browser link not bound, native
  link not bound, `users.invite_provider_link` implemented (MUST).

### Added

- **Contract 1.74 management operations (§27.16).** `axiam_users_list_lock_reports()` (and
  `_all`), `axiam_users_get_lock_report()`, `axiam_users_resolve_lock_report()` and
  `axiam_users_invite_provider_link()`, with the `AccountLockReport`, `UnlockRequest`,
  `UnlockResponse`, `CreateFederationLinkInvitationRequest` and `FederationLinkInvitationResponse`
  models. `AccountLockReportStatus` and `UnlockOutcome` decode as open enumerations.
- `OidcAuthorizeResponse.state` and `OidcCallbackResponse.external_account` (§27.16 (f)).

### Changed (source- and behaviour-breaking, contract 1.74)

- **`axiam_users_list_roles()` returns `axiam_mgmt_user_role_assignment_list_t`** (was
  `axiam_mgmt_role_assignment_list_t`): the `RoleAssignment` members plus `source` (open
  enumeration, `direct` or `group`), `group_id` and `group_name` (§27.16 (a)). Source-breaking for
  a caller that named the old type.
- **`axiam_users_delete_mfa_method()` and `axiam_users_reset_mfa()` take a trailing
  `const axiam_sensitive_t *current_password`** (§5.2 rule 4, §27.16 (d)). Pass NULL for the old
  behaviour: no body, no `Content-Type`. The generator carries this as an override, because the
  registry now records the body as `untyped`.
- **`axiam_mfa_confirm()` and `axiam_webauthn_register_finish()` take a
  `const axiam_sensitive_t *current_password`** after their last input argument (§5.2 rule 4).
  Sent only when given; the server answers `400` when the account already has a confirmed factor
  and none is sent, and `401` when it is wrong. Source-breaking; pass NULL to keep the old wire
  behaviour.
- `UpdateUserRequest.current_password` and `OidcAuthorizeRequest.current_password` are
  `axiam_sensitive_t *` (§5.2 rule 4, §27.16 (b), (f)): never logged or echoed.

### Security

- **SonarQube taint findings.** `AXIAM_OPAQUE_LIBRARY` and `LD_LIBRARY_PATH` are read with
  `secure_getenv()` (glibc) or behind `issetugid()` (BSD, macOS), so a set-user-ID or
  set-group-ID program ignores them rather than letting the invoking user choose the library
  `dlopen()` loads. `axiam_uma_challenge_header()` now returns NULL for a realm, as_uri or
  ticket containing a control character (CR/LF included), DEL, `"` or `\`, which would split
  or re-quote the header. The internal `?tenant_id=` builder refuses anything but a UUID (every
  caller already resolved one). The examples escape control characters in what they print,
  and `device_mtls_provisioning` validates `AXIAM_DEVICE_SERIAL` before using it in a file
  name or subject DN and no longer follows a symlink when writing the key.

- **TLS 1.3 minimum (contract 1.73, §6.3 / §34.17).** The bundled libcurl transport now sets
  `CURL_SSLVERSION_TLSv1_3` (was TLS 1.2) on its own handle for every request: REST, JWKS and
  discovery fetches, and §6.1 mTLS. A TLS 1.2-only peer fails the handshake as
  `AXIAM_ERR_NETWORK`, whose message now carries OpenSSL's reason. No opt-out. A caller-supplied
  transport and the §22 reactor transport own their TLS (README). Tested against loopback
  TLS 1.2-only and TLS 1.3-only servers in `test_tls_server`.

- **The OPAQUE library is never handed to `dlopen()` by bare name on macOS (SB-31,
  audit lead N27).** With `AXIAM_OPAQUE_LIBRARY` unset, the loader passed
  `libaxiam_opaque_ffi.dylib` as a leaf name, leaving dyld's search — which may
  include the working directory — to pick the image that later receives the password.
  On macOS the only default is now `libaxiam_opaque_ffi.dylib` beside the image that
  holds this SDK, by absolute path; with neither that file nor the variable, OPAQUE
  reports unavailable. Linux keeps the loader's search, which reads the working
  directory only through an empty or relative `LD_LIBRARY_PATH` element (refused
  below) or a relative `DT_RUNPATH`/`DT_RPATH` in the host binary (the deployer's).
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform. A relative
  value was resolved against the working directory; it is now refused and OPAQUE
  reports unavailable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as
  the working directory, so the bare name could find a planted library. OPAQUE then
  reports unavailable, naming both variables.
- **Guard (wave-7 review):** the §3a safe-method test is exact and case-sensitive
  (`get` is state-changing); `AXIAM_REQUIRE_*_EX` macros take the method, and the
  method-less macros are documented as refusing cookie credentials. The SDK
  directory helper refuses a non-absolute `dli_fname`.
- **Upgrade note (macOS):** a library installed only on dyld's default search path
  (for example `/usr/local/lib` while `libaxiam` lives elsewhere) is no longer found;
  set `AXIAM_OPAQUE_LIBRARY` to its absolute path.

## [1.6.0] - 2026-12-17

### Security

- **The framework-agnostic guard now applies the CONTRACT §3a double-submit CSRF check
  (N12 / audit lead N20).** A credential taken from the `axiam_access` cookie was admitted
  on any request, because the guard API carried no request method and never compared
  `X-CSRF-Token` with the `axiam_csrf` cookie. A cookie-only `POST` was admitted by
  `axiam_require_auth`, `axiam_require_role` and `axiam_require_access` (and the UMA and
  MCP variants). The cookie name is also now matched exactly on a cookie-pair boundary
  rather than by substring.
- **Behaviour change for cookie sessions.** The existing entry points cannot know the
  method, so they now refuse a cookie-sourced credential with `AXIAM_GUARD_DENIED` (403).
  Bearer-authenticated requests are unaffected. Integrators who admit cookie sessions
  must switch to the new `_ex` entry points, passing the request method.

### Added

- `axiam_require_auth_ex`, `axiam_require_role_ex`, `axiam_require_access_ex`,
  `axiam_require_access_uma_ex`, `axiam_require_auth_mcp_ex` and
  `axiam_require_access_mcp_ex`: the same guards with a `method` argument. A cookie
  credential on a method other than GET/HEAD/OPTIONS needs `X-CSRF-Token` equal
  (constant time) to the `axiam_csrf` cookie, else 403, checked before verification and
  before any authorization decision; a NULL method is treated as unknown and refused.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Bump softprops/action-gh-release

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 (§6.2): post-quantum key exchange.** The bundled libcurl transport offers
  `X25519MLKEM768` as its first key-exchange group, X25519 as the fallback (with its own key share)
  and then P-256, P-384 and P-521, wherever libcurl runs on OpenSSL 3.5 or later (or an earlier
  OpenSSL whose provider implements the group). It is set with `CURLOPT_SSL_EC_CURVES` on the
  SDK's own easy handle only; no process-global TLS state is touched. Below that floor nothing
  changes: the handshake uses OpenSSL's default, classical groups and nothing fails. The group is
  never required.
- **`axiam_post_quantum_kex_available()`** (§6.2 rule 4): returns an `axiam_post_quantum_kex_t`
  whose `rest` member says whether the REST transport offers the hybrid group in this runtime, as
  configured. Probed from the stack in use (libcurl's TLS backend, the linked OpenSSL, whether it
  accepts the group list), with no network I/O; a client on a caller-supplied transport reports 0.
- **`axiam_client_negotiated_key_exchange_group()`** (§6.2 rule 5): the group the most recent
  handshake negotiated (`"X25519MLKEM768"`, `"x25519"`, ...), read from the connection each request
  uses; needs libcurl 7.80.0 or later.
- **`test_pq_kex`**: §6.2's three required tests against real loopback TLS 1.3 servers, with a
  test-only Go hybrid-only peer (`tests/pq_tls_server`, built at test time when Go 1.24 or later is
  found) and an in-process OpenSSL server where the linked OpenSSL has the group. CI installs Go in
  the `build-test` and `gcc 16` legs, so the `false` answer (OpenSSL 3.0) and the `true` answer
  (OpenSSL 3.5) are both exercised.

- Conform to contract 1.70 (§6.2: post-quantum key exchange)

### Changed

- re-sync CONTRACT.md at contract version 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 (§34.15): ECDSA P-384 and P-521 keys.** `CONTRACT.md`, `openapi.json` and
  `management-registry.json` are re-vendored from axiam `656b055`, and the §27 surface is
  regenerated: `axiam_mgmt_key_algorithm_t` gains `AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384`
  (`"EcdsaP384"`) and `AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521` (`"EcdsaP521"`). `key_algorithm`
  decodes openly on every CA and certificate record and page (§27.13 rule 2, as `cert_type`
  already did): an unrecognised value is `AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN` and fails nothing,
  and an `_UNKNOWN` value in a request is refused locally with no wire call (R-22). New
  `test_contract_171` pins both values on a record, a certificate page and a CA page, an
  unknown value beside them, the request wire spelling and the R-22 refusal.
- **§6.1 client identities on P-384 and P-521 (§34.15 (d)) and ECDSA server chains (e).** The
  `gen_pki` test fixture now also generates an `ec384` and an `ec521` tree (CA, server
  certificate, client identity; PEM PKCS#8 keys, generated at build time and never committed, like
  the RSA tree). `test_mtls` loads both client identities, and `test_tls_server` completes a real
  loopback mTLS handshake on each tree: the SDK verifies the ECDSA server chain through the custom
  CA and presents the ECDSA client key. Nothing under `src/` changed for this: libcurl over OpenSSL
  already signs with both curves.

- Conform to contract 1.71 (§34.15: ECDSA P-384 and P-521 keys)

### Changed

- **`AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN` is now 4 (was 2).** `_UNKNOWN` stays the last constant of
  the enum, so the two new values push it up; rebuild against the new headers and compare by
  name.
- **The shared library's SONAME is now `libaxiam.so.4`** (was `libaxiam.so.3`). No struct changed
  size, but a binary built against the old headers would compare a decoded value against the old
  `_UNKNOWN` (2) and read `EcdsaP384` as unknown and `_UNKNOWN` as a valid key algorithm; the new
  SONAME makes the loader refuse it until it is rebuilt. The `abi_soname` test pins
  `libaxiam.so.4`. Same reasoning, and the same bump, as the C++ SDK.

### Fixed

- SONAME libaxiam.so.4 for the renumbered KEY_ALGORITHM_UNKNOWN

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

### Security

- The vendored cJSON's parse-error record (`global_error`) is now thread-local
  (`third_party/cjson/AXIAM-PATCHES.md`). Every parse reset it and every failed parse overwrote it,
  so concurrent token verification was a data race on a process-global (undefined behaviour,
  reported by ThreadSanitizer); the SDK never read it. A new `test_cjson_threads` runs parallel
  parses and verifications and a TSan leg in the `sanitizers` CI job gates it (#91).
- The CIBA test harness no longer races: `test_ciba`'s accept thread and the test body shared
  plain `volatile int` members (`stop`, `accepts`) of a stack struct, which is not synchronisation
  (ThreadSanitizer data race, undefined behaviour). They are now `atomic_int`, and `test_ciba`
  joins `test_cjson_threads` in the `sanitizers` job's TSan leg. Test-only; nothing under `src/`
  changed (#92).
- The curl transport test helpers no longer race: in `test_transport_curl_extra`, the
  `drop_writes_server` thread's `stop`, `gets`, `writes` and `connections` counters were plain ints
  read and written by the test body across a `usleep` (three ThreadSanitizer data races). They are
  now `atomic_int`, and the test joins the TSan leg of the `sanitizers` job. Test-only; nothing
  under `src/` changed (#93).
- `oidc_refresh`'s single-flight is now keyed on the resolved tenant as well as the token
  (CONTRACT §9 rule 7): a SHA-256 of the lower-case hyphenated tenant UUID, a NUL separator and
  the refresh token. The same token presented for two tenants is two flights, each with its own
  server check; the default tenant passed explicitly (in either case) or omitted is one flight
  and one wire call. `scope` is not part of the key. Before, the key was the token alone (#94).
- **The JWKS cache is stale-if-error, bounded (CONTRACT §12.4 rule 2, contract 1.69; D-10,
  OI-41, axiam#883).** The cache's age is measured from the last *successful* fetch (a `200` with
  at least one key, or a `304` to the conditional request the SDK now sends with the held set's
  `ETag`). A failed refresh -- transport error, other status, a non-JWKS body, or an **empty key
  set** -- no longer replaces anything and never moves that anchor: the held keys keep verifying
  until exactly TTL + 300 s after it, after which every token is refused until a fetch succeeds.
  Before, an outage after the 300 s TTL refused every token at once, and a `{"keys":[]}` answer
  replaced the held set. A failed refresh (including one an unknown `kid` triggered) counts toward
  the 60 s re-fetch window, so a failing endpoint costs one fetch per window, and it never opens
  or extends the stale window. The cache reads the client clock (`clock_fn`) rather than
  `time()`, so it is testable with an injected clock.
- The real libcurl transport now captures the `ETag` and `Cache-Control` response headers, so the
  conditional refresh, the `304` re-confirmation (which also re-reads its own `max-age`) and an
  advertised smaller `max-age` take effect on the default transport. A body whose `keys` array
  holds no JWK object (`{"keys":[{}]}`, `[0]`, `[null]`) is a failed refresh, like the empty set;
  a failing endpoint on a cold cache costs one fetch per 60 s window; a clock stepped backwards
  makes a refresh due rather than counting as fresh; an ETag over 256 bytes or with a control
  character is neither stored nor echoed.
- The TTL is the configured value or the response's `Cache-Control: max-age`, default 300 s and
  **never more than 300 s**. New `axiam_client_config_set_jwks_cache_ttl()`; a configured value
  above 300 is clamped and reported once through the §19 `config_clamped` event
  (`jwks_cache_ttl_s`). New `AXIAM_JWKS_MAX_STALE_SECS` (300).

- **Access-token verification applies CONTRACT §10.1 rules 10-12 (SA-29, N14).** AXIAM signs its
  MFA-challenge and WebAuthn-state tokens with the access-token key, with no `aud` and no `kid`; a
  guard with no expected audience (the default) and a single-key fallback admitted them as access
  tokens. `AXIAM_JWT_VERIFY_STRICT` (so `axiam_require_auth`, `axiam_require_access*`,
  `axiam_require_role` and `axiam_jwt_verify`) now also sets the new
  `AXIAM_JWT_VERIFY_ACCESS_TOKEN` flag: a JOSE `typ`, when present, must be `at+jwt`
  (case-insensitive, optional `application/` prefix); a token whose claims carry a `purpose`
  member is refused whatever its value; a token with no `kid` is refused and the "only key in
  the set" fallback is gone. Rules 10 and 11 are not applied to ID-token, logout-token and SSF
  verification (the kid-less fallback is removed there too, see Fixed).
  **Migration:** an access token minted before AXIAM server 1.67 carries `typ: JWT` and is now
  refused by the guards (its holder refreshes; at most one access-token lifetime). A caller that
  composes its own policy with `axiam_jwt_verify_ex` no longer needs to OR in
  `AXIAM_JWT_VERIFY_ACCESS_TOKEN`: the library applies rules 10-12 under any policy other than
  `AXIAM_JWT_VERIFY_SIGNATURE_ONLY`, so a binary compiled against a 1.3.x header (whose
  `AXIAM_JWT_VERIFY_STRICT` lacks the new bit) is protected by the 1.4.0 library without a
  rebuild. A caller that runs a non-access token (an ID token, say) through a claim policy
  must use `AXIAM_JWT_VERIFY_SIGNATURE_ONLY` and check the claims itself.
- The libcurl transport caps a response body at 16 MiB (`AXIAM_MAX_RESPONSE_BYTES`); a larger
  one aborts the transfer as a transport error (`transport_err` 63, `CURLE_FILESIZE_EXCEEDED`,
  message naming the size cap) instead of growing the buffer without bound. The management
  surface does not retry it (`privacy.download_export` is a single-use GET: a second request
  would turn the cap into a 404); the §16 authorization check, an idempotent POST, still treats
  it as any other transport failure and retries. The two operations whose response is a whole
  export -- `tenants.export_audit` and `privacy.download_export` -- use a 1 GiB bound
  (`AXIAM_MAX_EXPORT_RESPONSE_BYTES`) through the new trailing `max_response_bytes` member of
  `axiam_http_request_t` (0 = the 16 MiB default), so a large audit trail is not reported as a
  failed export after the server has recorded it. The C API hands that export to nobody, so
  these two requests also set the new trailing `discard_body` member: the transport counts the
  body against the bound while reading, drops it as it arrives and keeps only a 64 KiB prefix
  for a non-2xx error envelope; nothing near 1 GiB is held in memory, and the body is no longer
  parsed (a 2xx whose body is not JSON used to be a network error and is now success).
- Range-check a JSON double before the integer cast in the OPAQUE key-stretching cost reader and
  in the reactor's canonical-event builder (`timeout_ms`, `key_version`); an out-of-range value
  was undefined behaviour. The reactor now refuses such an event as `MALFORMED`.

### Changed

- Re-vendored `CONTRACT.md` (1.69), `openapi.json` and `management-registry.json` from
  `ilpanich/axiam`; regenerated the §27 management surface (`scripts/gen_management.py`).

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Assert a shared refresh refusal never carries the token (#94)

- Run the race tests through ctest and scale the flood timeout under sanitizers (#93)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md for the contract 1.69 §8 correction

- re-vendor CONTRACT.md, openapi.json and the management registry

### Fixed

- **Back-channel logout and ID-token key selection (contract 1.69, axiam#880).** The key is
  selected by the token's `kid` (§12.7.3 rule 1, §12.7.6); a token with no `kid` is refused as
  `unknown_kid` and an unknown `kid` follows §12.4 rule 2. The "only key of a one-key JWKS"
  fallback in the JWKS lookup is removed: it admitted a kid-less ID token or logout token whose
  signature the one key verified, ambiguous as soon as a rotation publishes a second key. The
  access-token path was already protected by §10.1 rule 12 (a `kid` is required before any key
  is looked up), so its behaviour is unchanged. New server-shaped logout-token tests (a header of
  exactly `alg`, `typ: logout+jwt`, `kid`; a two-key JWKS with the signing key second) and a test
  that §10.1 rules 10 and 11 stay off the logout and ID-token paths. A kid-less token no longer
  forces a JWKS re-fetch or opens the §12.4 rule 2 cooldown window.
  **Migration:** the public `axiam_jwt_verify_ex()` and `axiam_jwt_verify_ex_with_evidence()`
  with `AXIAM_JWT_VERIFY_SIGNATURE_ONLY` (flags 0) now refuse a kid-less token that the one key
  of the JWKS would have verified; the issuer must put a `kid` in the header (AXIAM does, from
  server 1.69 for logout tokens).
- The reactor refuses an event whose `timeout_ms` does not fit a `long` (ILP32, LLP64) as
  `MALFORMED` before the nonce is claimed and whether or not the caller asked for the event
  (it was decided after the nonce was recorded and only when `out` was set).

- Key the oidc_refresh single-flight on tenant and token (#94)

- Synchronise the curl transport test helpers (#93)

- Synchronise the CIBA accept thread with the test body (#92)

- Review follow-ups for the thread-local error record (#91)

- Make the vendored parser's error record thread-local (#91)

- OI-41 review round 3 (axiam#883)

- OI-41 review round 2 (axiam#883)

- OI-41 review round 1 (axiam#883)

- Bounded JWKS stale-if-error (OI-41, axiam#883)

- CI step for the seam-free release configuration, unmasked 2xx RSS check (OI wave B, round 2)

- kid-less tokens skip the re-fetch window, test-only reactor seam, smaller discard test (OI wave B, round 1)

- Select logout key by kid, drop kid-less fallback, discard export bodies (OI-19, #87, axiam#880)

- access-token rules for pre-1.4 STRICT callers, per-request response cap (wave 3, round 2)

- access-token rules 10-12, response cap, checked casts (SA-29, N14)

## [1.3.1] - 2026-11-11

### Changed

- Bump actions/checkout from 4.4.0 to 7.0.1

- Bump softprops/action-gh-release from 2.6.2 to 3.0.4

- Configure Dependabot ecosystems and least-privilege workflow tokens

- Potential fix for code scanning alert no. 2: Potentially overflowing call to snprintf

- Potential fix for code scanning alert no. 1: Potentially overflowing call to snprintf

- Fix formatting in dependabot.yml

## [1.3.0] - 2026-11-08

### Changed

- Pin the 1.2.5 version literal after merging the 1.2.5 bump

### Fixed

- **`test_sensitive` pinned a stale version literal.** The 1.2.2 release left
  `AXIAM_VERSION_MINOR` / `AXIAM_VERSION_PATCH` at 1.1.3 and the test's pinned literal at
  `"1.1.3"`, so its version checks failed every CI leg on `main` and on the `v1.2.2` tag.
  The 1.2.5 bump corrected the macros; the pinned literal now reads 1.2.5 too, and the
  release script (ilpanich/axiam `scripts/mass-tag.sh`) now rewrites both on every bump.

- Numeric version macros and the version test said 1.1.3 in 1.2.2

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract **1.66** (§34.10; no new operation, **no API change**). `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored byte for byte from ilpanich/axiam (`openapi.json`
spec digest `sha256:09419a6e…656e`; the registry changes only in that digest, and
`scripts/gen_management.py --check` reports the committed §27 surface current). No function
signature or struct changes.

Contract **1.65** (§34.9; wire-additive on the wire, **but this SDK's ABI breaks: see Breaking
changes**). `openapi.json` (info version 1.2.0) and `management-registry.json` are re-vendored byte
for byte from ilpanich/axiam `76d35d9`; `CONTRACT.md` is re-vendored from `d93976b` (the 2026-10-31
amendment of §34.9: sha256 `95ee87ba…9529`). This SDK vendors no `proto/`. No existing function
signature changes. The release stays a minor one (D-N32); the release number is the maintainer's.

### Fixed

- **A federated sign-in now presents the browser-binding cookie at its completion (§12.1 rule 12b,
  contract 1.66).** `axiam_sso_start()`, `axiam_sso_start_oauth2()`, `axiam_sso_complete()`,
  `axiam_sso_complete_oauth2()` and `axiam_sso_complete_handoff()` withheld the §4 cookie jar, as
  the `/oauth2/*` requests do (the contract 1.63 change), so the `axiam_fed_bind` /
  `__Host-axiam_fed_bind` cookie the start sets never reached the completion and a 1.66 server
  refuses that completion with `401`. These `/api/v1/auth/federation/*` requests now go through the
  jar; every `/oauth2/*` request still withholds it. Start and complete one sign-in on the same
  `axiam_client_t`.
- A `3xx` answer to a POST to an `/oauth2/*` endpoint is now `AXIAM_ERR_NETWORK` even when its body
  carries an OAuth `error` (C165-25, §12.1 rule 3): the shared OAuth2 error mapping checks the status
  before reading the body. Before, such an answer surfaced as an OAuth error. No redirect was ever followed.
- The UMA ticket exchange (`axiam_uma_exchange_ticket`) now does the same (C165-30): a `3xx` is
  `AXIAM_ERR_NETWORK` whatever `error` its body carries; its own error mapper had read the body first.

- Contract 1.65 review sweep 2 (C165-30)

- Contract 1.65 review sweep 2 (C165-25, C165-27)

- Contract 1.65 review findings (C165-02, -21, -17, -04, -11)

- AXIAM_VERSION_PATCH to 3 and the version test to 1.1.3

### Breaking changes

- **Rebuild against the new headers; the shared library's SONAME is now `libaxiam.so.3`
  (C165-02).** These structs gained members **inside** the struct, so every member after the
  insertion point moves (offsets change in the caller-allocated request structs and in the
  library-allocated response structs alike): `axiam_mgmt_create_federation_config_request`,
  `axiam_mgmt_update_federation_config_request` and `axiam_mgmt_federation_config_response`
  (`native_login`); `axiam_mgmt_create_o_auth2_client_request`,
  `axiam_mgmt_update_o_auth2_client_request` and `axiam_mgmt_o_auth2_client_response`
  (`default_idp`); `axiam_mgmt_security_settings` (`oauth2`); `axiam_mgmt_set_org_settings` and
  `axiam_mgmt_tenant_settings_override` (`refresh_reuse_response`, `has_refresh_reuse_response`).
  `axiam_error_t` also grew, at its end (below). A binary built against 1.1.x names
  `libaxiam.so.2` and the loader now refuses to run it against this library until it is rebuilt.
  Designated initialisers of those structs are unaffected; **positional aggregate initialisers
  must be updated** (they compile against the wrong members otherwise). The `abi_soname` test pins
  `libaxiam.so.3`.

### Added

- `tests/test_fed_bind_cookie.c` (rule 12b's required confirmation): against the real libcurl
  cookie engine, the `Set-Cookie: axiam_fed_bind=…` of an `axiam_sso_start()` response is presented
  on the following `axiam_sso_complete()` from the same client, and absent from a second client's.
- **`axiam_error_t.oauth_error_description` and `.oauth_retry_after_ms` (C165-21, C165-17).**
  `oauth_error_description[256]` carries the `error_description` of an OAuth2ErrorResponse (it was
  reachable only inside `message`; `message` is unchanged); `oauth_retry_after_ms` carries the
  response's `Retry-After` in milliseconds (clamped at an hour, 0 when absent), so a caller can
  honour the server's 60 s on the route-limiter `429`. Both are filled wherever the shared OAuth2
  error mapper runs, cleared by `axiam_error_reset()` and `axiam_error_set()`, and are why the
  SONAME moved together with the structs above.
- **`axiam_oidc_par()` / `axiam_oidc_par_ex()` / `axiam_oidc_par_with_hint()` push the begin URL's
  `axiam_idp_hint` (C165-11, D-N36, §26.2 rule 8).** When the call's own `idp_hint` is NULL, the
  `axiam_idp_hint` that `axiam_oidc_begin_with_hint()` put in `request->url` is parsed
  (percent-decoded, first occurrence, bounded like any hint) and pushed in the form body; an
  argument wins when both are set. Before, `begin_with_hint(hint)` followed by `par(request)`
  silently pushed no hint.
- **Native sign-in with a provider ID token (CONTRACT §37).** `axiam_login_with_provider_id_token()`
  sends one `POST /oauth2/token` with
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token` and returns the ordinary
  `axiam_oidc_token_set_t` (`src/oidc_native.c`). The raw nonce goes on the wire byte for byte; no
  scope (`openid` included) is added; a public client sends `client_id` alone; `provider` is sent
  verbatim; empty inputs are refused locally; the grant is never retried and `invalid_grant` is
  never refined; an `id_token` in the answer is validated under §12.4 with the raw nonce as the
  expected one; nothing is adopted (the posture of `axiam_login_client_credentials()` and
  `axiam_device_login()`); neither the provider's token nor the nonce is logged or kept, and the
  form body is scrubbed before release.
- **`axiam_native_nonce()`, `axiam_provider_nonce_t` and `axiam_provider_nonce_dispose()`
  (§37.4, a SHOULD).** A network-free nonce pair: `raw` is 32 CSPRNG bytes as unpadded base64url,
  wrapped in a `Sensitive` handle; `hashed` is the lower-case hex SHA-256 of `raw`, the value the
  provider's SDK is given.
- **`idp_hint` (§12.1, §26.2 rule 8).** `axiam_oidc_begin_with_hint()` emits the optional
  `axiam_idp_hint` query parameter once; `axiam_oidc_par_with_hint()` pushes it in the form body and
  never puts it on the redirect URL. `axiam_oidc_begin()` and `axiam_oidc_par()` /
  `axiam_oidc_par_ex()` are those calls with no hint, unchanged. Only emptiness and length (256
  bytes, `AXIAM_IDP_HINT_MAX_BYTES`) are checked, as a local `AXIAM_ERR_NETWORK` with
  `transport_cause` 400 and no URL built or request sent; there is no `kc_idp_hint`.
- **`AXIAM_PROVIDER_ID_TOKEN_GRANT_TYPE` and `AXIAM_IDP_HINT_MAX_BYTES`** in `axiam/oidc.h`.
- **Regenerated §27 members** (`scripts/gen_management.py`, drift-check clean): `default_idp` on
  the OAuth2 client create/update/response models; the `refresh_reuse_response` enum
  (`revoke_session` | `refuse`) on `OAuth2Policy`, `SetOrgSettings` and `TenantSettingsOverride`,
  carried through the read-modify-write update forms so an organization on `refuse` is not moved
  back to `revoke_session` by a `PUT` (§34.9 (i)); `native_login` (`NativeLoginTrustRequest` /
  `NativeLoginTrustResponse`) on the federation-config models; `TokenRequest.provider`,
  `id_token` and `nonce` and `PushedAuthorizationRequest.axiam_idp_hint` in the models.
- Tests: `test_native_sign_in` (the thirteen tests of §37.9 by the contract's names, plus the
  fixed `native_nonce` vector), `test_idp_hint` (`idp_hint_emitted_once`,
  `idp_hint_omitted_when_unset`, `idp_hint_not_duplicated`, `idp_hint_bounds`,
  `par_idp_hint_in_pushed_body`) and the §9 refresh-reuse confirmation in `test_oidc_singleflight`
  (a mocked `400 invalid_grant` on `axiam_oidc_refresh()`: one wire call, all eight concurrent
  waiters get that one error, the spent token is never presented again).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- **Server floor (C165-04, D-N33):** federation-config admin calls (`axiam_federation_create_config()`,
  `_get_config()`, `_list_configs()`, `_update_config()`) of this 1.2-line SDK need an
  AXIAM server **1.2.0 or later**: `native_login` is required in `FederationConfigResponse` from
  1.2.0, and this SDK's decoder of a response from an older server leaves the member NULL rather
  than failing.

- **A replayed refresh token now ends the session server-side by default (contract 1.65, §9; server
  setting `oauth2.refresh_reuse_response = revoke_session`).** The refusal is still
  `400 invalid_grant`; it now also invalidates the session and revokes every refresh token issued
  under it, the legitimate successor included. No SDK code changed: `axiam_oidc_refresh()` already
  coalesces concurrent callers of one token into a single wire call and a single shared error and
  never retries `invalid_grant`, which is what keeps this SDK from causing it. Treat
  `invalid_grant` from `axiam_oidc_refresh()` as the end of the session and authorize again;
  refreshing one token from two places (two processes sharing a token store) defeats the
  per-client guard and is a defect.
- README: the conformance statement names contract 1.65 and §37.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

## [1.1.3] - 2026-10-29

### Changed

- **Vendored cJSON 1.7.18 → 1.7.19** (`third_party/cjson`, byte for byte from the upstream tag).
  A bug-fix release that also bounds circular-reference depth (`CJSON_CIRCULAR_LIMIT`). The
  bundled cJSON stays internal; nothing in the public API changes.
- **Vendored Unity 2.6.0 → 2.7.0** (`third_party/unity`, test-only).
- **Conan recipe: `libcurl/8.21.0` → `libcurl/8.23.0`, `openssl/3.2.1` → `openssl/3.5.9`.** The
  3.2 line is end of life; 3.5 is the OpenSSL LTS (supported to April 2030) and sits inside the
  libcurl recipe's `openssl/[>=3 <4]` range. Consumers building from system packages are
  unaffected.
- **CI compiles and tests with the newest compilers too.** gcc 16 and clang 23 join the gcc 13 /
  clang 18 distro legs, each at C11 and C23. The C11 floor, CMake ≥ 3.16 and every other stated
  requirement are unchanged.

- Build and test with the newest GA compilers (gcc 16, clang 23)

- Conan recipe to libcurl 8.23.0 and OpenSSL 3.5 LTS

- Update vendored cJSON 1.7.19 and Unity 2.7.0

## [1.1.2] - 2026-10-23

Contract **1.64** (§34.8, as amended 2026-10-23), the three Informational findings of the 1.63
conformance review (#76) and the findings of the 1.64 review that name this SDK. `CONTRACT.md` is
re-vendored byte for byte from ilpanich/axiam `b3f8687` (the second 1.64 amendment); `openapi.json` and
`management-registry.json` from `356a6da` (platform PR #793 merge) (this SDK vendors
no `proto/`; the generated surface is unchanged, `gen_management.py --check` is clean). No
operation is added, no signature changes and no struct grows, so this is a **patch** and the ABI
version stays 2. Nothing is source-breaking. The observable changes are that a manifest refusal
reports `transport_cause` 400 where it reported 0 (the value is documented now), and that a single
`axiam_device_poll()` answered `5xx` with an OAuth error body returns `AXIAM_ERR_NETWORK` where it
returned `AXIAM_ERR_AUTH` (see Fixed); neither is a documented behaviour.

### Fixed

- **A `429 rate_limit_exceeded` on a device-code poll is waited out (contract 1.64, §14.2 rule 9,
  item (b)).** `axiam_device_login()` no longer ends on it: it waits the `Retry-After` as a
  minimum, caps the wait at the `expires_in` deadline (past it the loop raises `expired_token` and
  sends nothing more), counts the wait as one interval and does not raise the interval for it,
  then polls again. A single `axiam_device_poll()` still returns the
  `rate_limit_exceeded` error of the 1.63 paragraph. The poll no longer retries the `429` inside
  itself under §16 (a `5xx` and a transport failure still are). Tests: `test_oidc_grants`.
- **No adopted device bearer on `/oauth2/jwks` and `/oauth2/revocations` (C163-20, §6.1 rule
  11).** `build_headers()` withheld the cookie jar there since 1.1.1 but still sent the bearer
  an `axiam_authenticate_device()` login had adopted. Test: `test_device_auth`
  (`test_adopted_bearer_is_not_sent_on_jwks_or_revocations`).

- **The status decides on a device poll (contract 1.64 as amended, §14.2 rules 6 and 9; C164-03,
  C164-04, C164-17).** A `5xx` on a poll is a transport failure whatever its body: AXIAM answers a
  datastore fault `500 {"error":"server_error"}`, which used to end `axiam_device_login()`; a single
  `axiam_device_poll()` now returns it as `AXIAM_ERR_NETWORK` with no `oauth_error` (it was
  `AXIAM_ERR_AUTH`/`server_error`). Any `429` on a poll is the wait, whatever its body: a `429`
  whose body says `slow_down` no longer raises the interval (only a `400` does), and a `429` with no
  OAuth body honours its `Retry-After` as the floor. Tests: `test_oidc_grants`.

- **The 5xx rule does not depend on the caller's error struct (C164-27).** A single
  `axiam_device_poll()` answered `500 {"error":"server_error"}` returns `AXIAM_ERR_NETWORK` also when
  `err` is `NULL`. The header docs of `axiam_device_poll()` and `axiam_device_login()` and the README
  state the status-decides rules (C164-32). Test: `test_oidc_grants`.

- **The §16 retry inside a device poll never waits past the grant's deadline (C164-36, §14.2
  rule 4, §14.6).** With a `5xx` carrying `Retry-After` the in-poll retry used to sleep the floor
  (up to 3600 s) and send again, so `axiam_device_login()` could poll long after `expires_in` and
  even return tokens from a request sent after it. Before each retry the full wait (backoff
  floored at `Retry-After`) is checked against the deadline; if it would reach it nothing more is
  sent, the `5xx` ends that poll and the loop raises `expired_token`. A bare `axiam_device_poll()`
  has no deadline and keeps the §16 behaviour. Test: `test_oidc_grants`
  (`test_the_in_poll_retry_never_waits_past_the_grants_deadline`).

- **The §16 retry inside a CIBA poll never waits past `axiam_ciba_await()`'s deadline (C164-43,
  §33.7 rule 5, §34.2 P10, §33.8 test 7).** The same fault as the device poll's, found in the
  CIBA loop: a `5xx` with `Retry-After: 120` made `axiam_ciba_await()` send at 125 s and 245 s
  against a 30 s request, and the in-poll waits ran on the client's clock, not the caller's
  `axiam_ciba_clock_t`. The full wait is now checked against `received_at + expires_in` before
  each retry; if it would reach it nothing more is sent and the loop raises `expired_token`, and
  the wait is slept on the injected clock. A bare `axiam_ciba_poll()` keeps the unbounded §16
  behaviour. Test: `test_ciba` (`test_t07_a_retry_after_past_the_deadline_inside_a_poll_is_not_served`),
  with the boundary (`>=`) pinned.
  The README now says that the in-poll retry stays inside the deadline (C164-48).
- **A CIBA in-poll backoff is served in milliseconds unless the caller supplied a clock (C164-51,
  a regression of the C164-43 change, §16.1).** Without an `axiam_ciba_clock_t` the wait had been
  rounded up to a whole second, quantising the jitter and ending a recoverable grant early (interval
  28, `expires_in` 30, `500`, `500`, tokens: `expired_token` instead of the tokens). The deadline
  check still rounds up on both paths; only a caller's own whole-second clock sleeps whole seconds.
  Test: `test_ciba` (`test_t07_without_a_clock_a_sub_second_backoff_is_served_in_milliseconds`).
  C164-53 adds the jittered deadline case (`test_t07_a_jittered_backoff_past_the_deadline_inside_a_poll_is_not_served`:
  a bare `500` one second before the deadline gets no retry), which pins the rounding and the
  jittered backoff in the check.

### Changed

- **Every manifest refusal carries `transport_cause` 400 (C164-08).** Not only the network
  section's: the duplicate key, missing key or `resource_type`, dangling `depends_on`, cycle,
  role-binding and ambiguous service-account refusals of `axiam_mgmt_manifest_validate()` and
  `axiam_mgmt_plan()` too, as `management_manifest.h` documents. An out-of-memory stays 0, and
  `error.h` no longer says "nothing was sent" (a `plan` has sent reads). Tests:
  `test_management_manifest`, which now asserts it for every site: the role-binding checks, a
  missing `resource_type` and the ambiguous service account too (C164-33).
- **The refusal at `axiam_mgmt_plan()` of an unknown network enum says the value is unknown
  (C163-10, contract 1.64 (c), §27.6.2 item 4).** The message names the member and states that
  its value is unknown to this SDK (the decoded enum keeps no text, so no raw value is kept and
  no struct changes). Test: `strstr(err.message, "unknown")` in `test_manifest_network`, plus a
  test that a manifest stating an unknown `termination_action` or `service_type` is refused.
- **The manifest's refusals carry `transport_cause` 400, like the generated builders' local
  refusals (C163-20).** `error.h` and `management_manifest.h` now say that 400 on an
  `AXIAM_ERR_NETWORK` with no HTTP exchange is a local refusal.

### Tests

- The device poll's in-attempt retry is tested (contract 1.64, second amendment, §14.6; C164-25):
  two `500`s then `200` make three requests and return the tokens, a third `500` surfaces after
  three, a transport failure is retried alike, a `429` is one request, and retry disabled makes one
  per poll. This SDK already met it; `test_oidc_grants`. The `device_login` sub-case also counts
  the waits now (C164-41).
- `test_client_failing_transport` runs serially (`RUN_SERIAL`): its single-flight window is
  60 ms and it failed once under `ctest -j8` with sanitizers (C164-23).

### Documentation

- C163-18: the `CMakeLists.txt` version note, the doc of
  `axiam_mgmt_scim_target_response_to_input()` (it sets `expected_updated_at`) and the
  `fill_profile_input` comment (the unknown branch is unreachable from an Update).

## [1.1.1] - 2026-10-20

Contract **1.63** (§34.7) and the two Low findings of the 1.62 conformance review (#74).
`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored byte for byte
from ilpanich/axiam `d919ba0cc` (this SDK vendors no `proto/`; the regenerated surface is
unchanged apart from a doc comment). No operation is added, no signature changes and no
struct grows, so this is a **patch**; the ABI version stays 2. `DeviceAuthorizationRequest.client_id`
is optional in the spec now; this SDK takes the client id from its configuration and still
sends it, so nothing here changes. Item (c), the producer's refusal of the reserved audit
actions, does not apply: C ships no AMQP producer.

### Fixed

- **No session cookie and no `X-CSRF-Token` on any `/oauth2/*` request (contract 1.63, §6.1
  rule 11, §12.1 rule 3).** A client signed in by cookie no longer sends its jar to the token,
  device, introspection, revocation, PAR, JWKS or UMA ticket-grant endpoints (and the UMA
  Protection API calls, which authenticate by their PAT). Test: `test_oauth2_no_session`,
  against the real libcurl cookie engine, with the logout as the control.
- **A manifest `Update` never overwrites an unknown enum with the server default (C162-06,
  §27.6.2 item 4).** `axiam_mgmt_plan()` refuses a network profile whose read holds a
  `termination_action` or `service_type` this SDK does not know, when the manifest changes
  another member and does not state it: no request but the reads, no plan. Stating the member
  makes an Update that sends the stated value; nothing differing stays NoChange. Test:
  `test_manifest_network`. A stated `termination_action` or `service_type` was refused
  as unsendable before, because the manifest read the generated `_from_wire` return value
  (0 for any string) as a failure; it is now judged on the decoded constant.
- **`axiam_mgmt_scim_target_response_to_input()` carries `expected_updated_at` (C162-09,
  §31.3 rule 4).** It is the response's own `updated_at` string, byte for byte. Test:
  `test_scim_targets`.

## [1.1.0] - 2026-10-16

Contract **1.62** (§34.6) on top of contract **1.61** (§34.5, the 1.0.1 fields). The 1.0.1 release
was never tagged, so its section is merged here and **1.1.0 is the release that carries both**.
`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored byte for byte
from ilpanich/axiam `e8722b668` (this SDK vendors no `proto/`) and the §27 surface regenerated
with `scripts/gen_management.py`: **202 operations across 29 namespaces**. The README states
conformance at contract 1.62 and its Semantic Versioning promise is amended: a contract
record may add a member or widen a type in a minor release, and a removal waits for 2.0.0.

### Breaking changes

Since `v1.0.0`. None is a removal, and none changes a function signature that existed in
1.0.0; these are the changes that need a **rebuild**, or that change what goes on the wire.

- **Rebuild against the new headers: public structs grew.** Every member was appended, so the
  existing members keep their offsets, but code that allocates one of these structs on its
  own stack or embeds it must be recompiled (the shared library's ABI version is now **2**,
  `libaxiam.so.2`: a binary built against 1.0.x keeps loading `libaxiam.so.1` and must be
  rebuilt to use 1.1.0; the loader refuses the mismatch instead of running it):
  `axiam_error_t` (`reason_code`, `action`, `resource_id`), `axiam_mgmt_manifest_t`
  (`network_segments`, `network_profiles`, `network_policy`), `axiam_mgmt_plan_t`
  (`network`, `network_count`, `network_pending`) and `axiam_mgmt_apply_report_t`
  (`network_applied`, `failed_network`, `network_remaining`, `network_reason_code`). A
  zero-initialised or positionally initialised value of the last three behaves exactly as it
  did before: a manifest with no `network` section plans and applies as it always did.
- **`axiam_device_authorize()` now sends the client secret it is configured with (contract
  1.62, §14.1 rule 2; it replaces 1.60's "MUST NOT send `client_secret` on it").** A client
  configured with a secret sends it as `client_secret` in the form body at the authorization
  request, as the poll and every other token request already did; never as
  `Authorization: Basic`. A client configured with none (a public client) is unchanged: it
  sends `client_id` and no credential. *Migration:* none for a public client; a confidential
  client that holds the device grant was refused at the 1.1.0 server without it.
- **A required integer query parameter is a `long`, not a `const char *`.** Only the two
  new operations have one: `axiam_network_delete_segment()` and
  `axiam_network_delete_profile()` take the `version` the caller read as a `long` and cannot
  be called without one (contract 1.62, §36.3 rule 2).
- **A `403` and a `409` from a management operation now carry the server's `message`** in
  `axiam_error_t::message` (a `400` already did). It is for a person; nothing branches on it.
- **Two network replacement bodies are refused locally when a required pointer member is
  NULL** (`ReplaceNetworkSegmentRequest.filter_ids`, `ReplaceNetworkReplyProfileRequest.profile`),
  with no request and the same local `AXIAM_ERR_NETWORK` / 400 / `AXIAM_MGMT_ERR_VALIDATION`
  every other required-member refusal is.
- **The request `user_id` stays an untyped string (contract 1.62, §27.11 rule 5, item i).**
  Nothing changes in this SDK: `user_id` on `CreateCertificateRequest` and
  `SignCertificateCsrRequest` has been a `char *` since 1.0.1 and is sent as given, so a
  malformed value reaches the server and its `400` is surfaced. The response `user_id` stays
  a string too. Of the SDKs that lose a UUID type here, C is not one.

### Added (contract 1.62)

- **The `network` management namespace (§36, §34.6 item l):** twelve operations, all flat
  symbols — `axiam_network_list_segments()` / `_all`, `axiam_network_create_segment()`,
  `axiam_network_get_segment()`, `axiam_network_replace_segment()`,
  `axiam_network_delete_segment()`, `axiam_network_list_profiles()` / `_all`,
  `axiam_network_create_profile()`, `axiam_network_get_profile()`,
  `axiam_network_replace_profile()`, `axiam_network_delete_profile()`,
  `axiam_network_get_policy()` and `axiam_network_replace_policy()` — and their models.
  `POST /api/v1/network/decide` is not SDK work and has no symbol. Every write carries the
  version it was given, exactly, and none is retried.
- **`reason_code` on a `409`, `action` and `resource_id` on a `403`** as members of
  `axiam_error_t` (§36.4, §2 SDK-Q02): a `409` of the network operations (`stale_version`,
  `strands_profile`, `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`,
  `duplicate_rank`, `profile_exists`, `other`, or a value this SDK has never seen, verbatim)
  and a `403`'s missing permission and the node it was checked on. Empty when the body names
  none; never parsed out of `message`.
- **`network` in a declarative manifest (§27.6.2, §34.6 items n, u, v, w).**
  `axiam_mgmt_manifest_t` gains `network_segments` (natural key: site + kind + name, `kind`
  the wire spelling `access` / `quarantine`), `network_profiles` (keyed by their segment) and
  `network_policy` (a singleton). `plan` issues `GET`s only and judges every stated member on
  the value as read (a clamped profile's effective timeout; `filter_ids` as a set, so a
  reorder is `NoChange`); a Filter-Id listed twice, a repeated natural key and a profile
  naming no segment are refused before any request. `apply` runs the policy, the segments,
  then the profiles, last; each `replace_*` body is built from the read (stated members
  replace, unstated are carried, a stated "none" is left out and `null` is never sent) with
  the version `plan` read, and a profile's `segment_version` is the version of the segment
  write's response; a `409` (its `reason_code` in the report) or a `403` (a timeout above the
  cap) is that action's failure and stops the apply. Optional members have three states
  (`AXIAM_MGMT_FIELD_UNSTATED`, `_SET`, `_NULL`) because C has no `null` to assign. Pruning
  is not offered, for `network` as for every namespace of this port.
- **`axiam_mgmt_ssf_stream_apply_changes()` — the change-taking read-modify-write form for
  a stream (§32.2, item e).** `(stream, changes) → SsfStreamInput`: sends `events_requested`
  and `expected_updated_at` as read (the response's own string, byte for byte; an `[]` stays
  `[]`), cuts `events_requested` to the new `events_allowed` when the changes lower the
  ceiling, and sends an `events_requested` of the caller's as given. `no_expected_updated_at`
  states "none": the key is left out and `null` is never sent (§27.11 rule 5, item f).
  `axiam_mgmt_ssf_stream_to_input()` remains, and its header now names the caller's duty to
  cut `events_requested` to a lowered ceiling and refers to the three meanings and the `409`.
- **The three meanings of `events_requested` at the call (§32.2, item h):** the documentation
  of `axiam_ssf_update_stream()` states that absent resets to every event of `events_allowed`,
  `[]` is none, a list is stored as given and refused (`400`) outside `events_allowed`, and the
  defaults of the omitted members.
- **The device grant authenticates its client (§14.1, §14.2, item m, t):** see Breaking
  changes. A client configured with a certificate presents it at both endpoints; every poll
  sends `client_id`; a `401 invalid_client` from either operation is terminal, one request, no
  refresh. This SDK has no `private_key_jwt` signer and generates no DPoP proof.

### Changed (contract 1.62)

- **Contract 1.62 corrections (W7.14):** `CONTRACT.md`, `openapi.json` (version 1.1.0, digest
  `sha256:7c3a5091…c8a1`) and `management-registry.json` are re-vendored from axiam
  `e8722b668`; the README names §36 in the conformance statement and states that manifest
  pruning is not offered in any namespace (§27.10). **The shared library's SONAME is now
  `libaxiam.so.2`** (C162-01): `SOVERSION` is decoupled from the package version
  (`AXIAM_SOVERSION` in `CMakeLists.txt`, bumped whenever a caller-allocated public struct
  changes size; `VERSION` stays 1.1.0, so the file is `libaxiam.so.1.1.0`), and the
  `abi_soname` test fails on any other SONAME.
- **The version is 1.1.0** in `CMakeLists.txt`, `conanfile.py`, `ports/axiam-c-sdk/vcpkg.json`,
  `AXIAM_VERSION` (and so the `axiam_version()` string and the `axiam-c-sdk/<version>`
  user-agent) and the README's install snippets.
- **The counts:** the generator's and the headers' "190 operations across 28 namespaces" is
  202 across 29.

### Verified, not changed (contract 1.62)

- **Item (f), an assigned `null` is "none":** every optional string member of a request is a
  `char *`, NULL is "not set", and the key is omitted — `user_id` on `certificates.generate` and
  `sign_csr`, `expected_updated_at` on `ssf.update_stream` and `scim_targets.update` — so `null`
  is never sent (`test_contract_161`, `test_ssf_management`, `test_scim_targets`).
- **Item (g), `expected_updated_at` is the response's own string:** `SsfStream.updated_at` is
  held as the server's string, and both helpers send it verbatim; no date model exists to
  re-render it.
- **§34.6 item (d), `CibaPendingList`:** not modelled, as in 1.0.1.

### Tests (contract 1.62)

- `test_contract_162_network` (§36.8's five assertions, 20 cases),
  `test_manifest_network` (§27.9 "Manifest, network", 13 cases),
  four cases in `test_ssf_management` (§32.8 test 7) and `test_device_grant_client_auth`
  (§14.6, 11 cases). The generated suites cover the twelve operations (route, discarded
  result, wrong-shaped body, an allocation failure at every point).

### Contract 1.61 — the 1.0.1 fields, as written for the never-tagged 1.0.1

Contract 1.61 (§34.5, the 1.0.1 fields): additive, with no new operation, no changed status
code and no breaking change. `CONTRACT.md`, `openapi.json` and `management-registry.json` had
been re-vendored from ilpanich/axiam `058d8e0` (branch `claude/release-1.0.1`; this SDK
vendors no `proto/`) and the §27 surface regenerated with `scripts/gen_management.py`; the
README stated conformance at contract 1.61. Its entries, unchanged:

#### Added

- `user_id` on `axiam_mgmt_certificate_t` and `axiam_mgmt_generated_certificate_t`
  (optional and nullable: a UUID, `null` and an absent member — a server before 1.0.1 —
  decode as `NULL`, "no account named", never coalesced or synthesised) and on
  `axiam_mgmt_create_certificate_request_t` and `axiam_mgmt_sign_certificate_csr_request_t`
  (sent exactly as given, the key omitted when `NULL`, never `null`). Contract 1.61,
  §27.11 rule 5.
- `expected_updated_at` on `axiam_mgmt_ssf_stream_input_t` (update only; sent as the string
  given, omitted when `NULL`). Contract 1.61, §32.2.

#### Changed

- `axiam_mgmt_ssf_stream_to_input()` sets `expected_updated_at` to the stream's `updated_at`,
  verbatim, and carries the `events_requested` it read (`[]` as `[]`, never omitted), so
  an edit built from a read can neither silently overwrite a write that landed since (a
  `409`, not retried) nor widen what the receiver narrowed. Contract 1.61, §32.2, §32.3
  rule 4, §32.8 test 1.
- `CibaPendingList.total_pending` and `truncated` (§33.3 rule 16) are not modelled: this SDK
  generates the models that a registry operation reaches, and none returns the console's
  pending-request list.

#### Tests

- `test_contract_161` (§27.11 rule 5's required test) and three cases in
  `test_ssf_management` (§32.8 test 1's contract 1.61 assertions, the `409` that is not
  retried, and the read-modify-write form).

## [1.0.0] - 2026-10-10

The AXIAM C SDK at 1.0.0 is a C11 library (C11 through C23, gcc and clang) over the AXIAM
REST API, with libcurl and OpenSSL as its only dependencies: authentication (password, MFA,
OPAQUE through `libaxiam_opaque_ffi` bound at run time, WebAuthn's wire operations, §6.1
mTLS device login), token refresh with a single-flight guard, authorization checks with a
route guard, the OIDC relying party and the OAuth2 grants around it (device, token
exchange, PAR, CIBA with signed requests, RFC 7592 client configuration), the generated §27
management surface (190 operations across 28 namespaces, with declarative manifests), the
SSF receiver helper, webhook verification and the §22 reactor protocol over a transport
you supply. It has no gRPC transport and ships no AMQP client. It conforms to **CONTRACT.md
1.60** §1–§7, §9–§13, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28,
§28.12, §29, §30, §31, §32 and §33, with §32.7 and §33.2 signed (§16 and §18 are
MUST-level and not named). From 1.0.0 the SDK is stable and follows Semantic Versioning.
This release re-vendors `CONTRACT.md`, `openapi.json` and `management-registry.json` from
ilpanich/axiam `8df0e11` (contract 1.60; this SDK vendors no `proto/`).

### Breaking changes

Since `v1.0.0-beta17`:

- **Rebuild against the new headers: five public structs grew.** `axiam_oidc_config_t`
  (the four CIBA discovery members), `axiam_mtls_endpoint_aliases_t`
  (`backchannel_authentication_endpoint`), `axiam_ssf_poll_result_t` (`unjudged`),
  `axiam_http_request_t` (`replayable`) and `axiam_telemetry_event_t` (`unjudged_count`,
  `failure_category`). Every member was appended, so existing members keep their offsets,
  but code that allocates one of these structs, or embeds it, must be recompiled. A custom
  transport or a telemetry hook built against the older header keeps working: the SDK
  allocates those two.
- **`axiam_ssf_poll()` returns what it judged when a later SET cannot be judged (contract
  1.59, P1).** A JWKS fetch or replay-store failure mid-batch used to fail the whole poll,
  losing SETs it had already recorded. Now the poll returns `AXIAM_OK` with the judged SETs
  in `events` / `refused` and the rest in `unjudged`; only a failure on the first SET is
  raised. *Migration:* read `r.unjudged` — neither acknowledge nor refuse those `jti`s; the
  transmitter offers them again.
- **The SSF key cache expires, and a failed key fetch is rate-limited (contract 1.60, P6).**
  Keys are cached for at most ten minutes (`AXIAM_SSF_JWKS_CACHE_TTL_S`) after the fetch
  that filled them, and an expired copy is never used. Within a minute of a failed fetch no
  fetch is made: a SET that needs the keys gets `AXIAM_ERR_NETWORK` (reason `NONE`) at once.
  *Migration:* none for a caller that already treats `AXIAM_ERR_NETWORK` from
  `axiam_ssf_verify_set()` as "try again later"; a test that restores a JWKS and verifies
  again immediately must advance its clock by `AXIAM_SSF_JWKS_REFETCH_INTERVAL_S`.
- **Management bodies the SDK cannot honestly send are refused locally, with no request.**
  An `_UNKNOWN` enum constant (or a value outside the enum) anywhere in a request body —
  the case a read-modify-write of a record holding a value this SDK does not know produces —
  was sent as `""`; it is now refused (contract 1.60, R-22). The four replacement bodies of
  §29 – §32 are refused when a required pointer member is NULL. Both are `AXIAM_ERR_NETWORK`
  with `transport_cause` 400, `axiam_mgmt_error_class()` answering
  `AXIAM_MGMT_ERR_VALIDATION`, and a message naming the member and ending "no request was
  sent". *Migration:* set the member to a known constant (or leave an optional one unset)
  and send again; a caller already handling the server's `400` handles this the same way.
- **A union's `raw` keeps only its arm's declared members (contract 1.59, P12.1).**
  `ScimTargetAuth`, `ScimTargetScope`, `ProviderConfig` and `MdsRefreshOutcome` no longer
  echo members the spec does not declare, and an unknown arm keeps its tag alone.
  *Migration:* read only the members the spec declares for the arm.
- **`examples/token_exchange.c`:** `AXIAM_DELEGATE=1` replaces the `AXIAM_ACTOR_TOKEN`
  environment variable — the actor token is obtained from the client's own
  `client_credentials` grant (§15.2 rule 9).

### Added

- **Contract 1.60 models (§27.15, §31).** `expected_updated_at` on `ScimTargetInput`: sent
  on `axiam_scim_targets_update()` exactly as you set it, it makes the replacement
  conditional, and a target changed since is a `409` (the conflict class). `window_minutes`
  on the notification-rule create and update requests and the response, passed through as
  given and never clamped (1 – 1440 is the server's to judge). `allow_sha1_signatures`
  (SAML only; a response without it reads `0`) and `idp_metadata_signing_cert_pem` on the
  three federation configuration models, sent only when set.
- **`axiam_federation_update_config()` can clear (§27.15 note 8).** Each of the ten nullable
  members of `UpdateFederationConfigRequest` gains a `has_` flag: NULL with the flag 1 is
  sent as `null` and clears the value, NULL with the flag 0 is omitted and leaves it.
- **The §19.1 `ssf_unjudged` telemetry event** (`AXIAM_TELEMETRY_SSF_UNJUDGED`): a poll
  that returns leaving SETs unjudged reports how many and why (`key_fetch` or
  `replay_store`) — never a `jti`.
- **Contracts 1.53 – 1.58.** RFC 7592 client configuration (§28.12:
  `axiam_read_client_registration()`, `axiam_update_client_registration()`,
  `axiam_delete_client_registration()`; same-origin only, bearer only, writes never
  retried, unknown members round-tripped through `extra`). Four management namespaces —
  directory (§30), SAML service providers (§29), outbound SCIM targets (§31) and SSF streams
  (§32) — with the contract's call-site warnings, explicit `null` through `has_` flags on
  `UpdateDirectoryConfig` and `SamlIdpInfo`, and `axiam/management_helpers.h` (the
  read-modify-write conversions, the `ParseSamlSpMetadata` constructors, the §31.2 union
  constructors). The SSF receiver helper (§32.7, `axiam/ssf.h`): §32.7's nine steps with
  Ed25519 from the configured JWKS only, a pluggable replay store with a seven-day floor, and
  `axiam_ssf_poll()`. CIBA (§33, `axiam/ciba.h`): initiate (never retried), poll, an `await`
  loop with an injectable clock, the I/O-free constant-time ping check, and the §33.2 signed
  request in PS256, ES256 and EdDSA with the OpenSSL already linked.
- **The auto-paging form (§27.4 rule 4).** Every paginated management operation has an
  `_all` twin (`axiam_users_list_all()`, `axiam_scim_targets_list_all()`, … 24 in all) that
  walks to the empty page with the same `limit` and `search`, and returns one page holding
  every item; any failure ends the walk with `*out` NULL.

- An auto-paging `_all` form for every paginated operation (R-30, C-3)

- CIBA with the signed request, and the seventh mTLS alias (CONTRACT §33, §21.3.1)

- Ssf management tests and the SET receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infra (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **Management reads are retried per §16 (§27.4 rule 8).** A management `GET` is retried on
  a transport failure, `408`, `429` or a `5xx`, with full-jitter backoff and `Retry-After`
  as a floor, and not at all when retrying is disabled. Writes stay one attempt.
- **A management `400` / `422` error's message carries the server's `message`** (§29.4,
  §30.4, §31.4).
- **A refresh's `scope` is the response's (contract 1.60, §12.1).** Verified: the token set
  `axiam_oidc_refresh()` returns is built from the response alone, so a scope the server
  narrowed — and no ID token once `openid` is gone — is what you get. Discovery documents
  carrying the four 1.60 revocation and introspection members decode unchanged; this SDK
  does not model them and keeps authenticating with the configured method.
- **Documentation.** `axiam_token_exchange_params_t.actor_token`, the README and the example
  say the actor token must have been issued to the exchanging client (§15.2 rule 9).
  `axiam_scim_targets_create()` states §31.3 rule 2's URL binding and `sp_signing_cert_pem`
  §29.3 rule 2's ECDSA / HTTP-Redirect note. The README's reason for declining §21.7.2 DPoP
  proof verification is that verifying a proof needs the HTTP request, which the guards do
  not see (§21.9); it no longer cites a missing JOSE implementation. The default replay
  store is documented as bounded in time, failing closed when a pluggable store cannot
  answer (P4), and `axiam_ciba_await()` anchors its deadline at `received_at` (P10).

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- A refresh's scope is the response's, and the four discovery members are optional (contract 1.60 §12.1, §21.5)

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- re-vendor CONTRACT.md at 1.60 and changelog the port

- The actor token is the exchanging client's own client_credentials token (contract 1.60 §15.2 rule 9)

- store-failure case of §32.8 test 6 and the local-refusal category (contract 1.60 B1, B5)

- Mark a released block defined before searching it under valgrind (R-19)

- Conformance statement and changelog for contract 1.59

- DPoP decline states a reason the CIBA signer does not contradict (R-41, C-12)

- §31.3 rule 2 on scim_targets.create, §29.3 rule 2 on the field (R-29, C-8, C-9)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Conformance statement, sections and changelog for contract 1.58

- Allocation sweep and generated enum and null-body cases for the 1.53-1.58 surface

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- **A write a server dropped unanswered could reach it twice (contract 1.60, P11; R-17).**
  libcurl re-sends a request on its own when a reused connection proves dead before any
  byte of the reply. Every request that is not a `GET` and that the SDK does not itself
  replay now goes on a fresh connection nothing reuses (`CURLOPT_FRESH_CONNECT` plus
  `CURLOPT_FORBID_REUSE`), so it arrives exactly once; `GET`s and the requests §16 retries
  keep the pool.
- **An `_UNKNOWN` enum value was sent as `""`** (contract 1.60, R-22) — see Breaking
  changes.
- **The SSF key cache never expired, and a failed fill was retried on every SET**
  (contract 1.60, P6) — see Breaking changes.
- **`axiam_ssf_poll()` lost the events of a batch aborted by a non-verdict failure**
  (contract 1.59, P1) — see Breaking changes. A replay store that cannot answer (a negative
  return) gives no verdict: `AXIAM_ERR_NETWORK` with no reason code, never `replayed`, the
  SET left unjudged and unrecorded (B1, verified).
- **A `5xx` with an `error` member ended `axiam_ciba_await()` (§33.4, §33.7 rule 5; P8).**
  A `5xx` on `axiam_ciba_poll()` is retried per §16 and transient whatever its body.

- The key cache expires within 10 minutes and a failed fetch counts; emit ssf_unjudged (contract 1.60 P6, §19.1)

- Refuse an _UNKNOWN enum value locally instead of sending "" (contract 1.60 R-22)

- A never-retried write goes on a fresh connection and arrives once (contract 1.60 A6, P11)

- A 5xx on ciba_poll is retried and transient whatever its body (§33.8 t8, P8)

- GET retries follow §16 -- backoff, Retry-After, 408/429, the switch (R-30, C-2)

- A union keeps only its arm's declared members (R-20, C-6)

- Scrub rendered request bodies before release (R-19, C-5)

- Poll returns the SETs it judged when a later SET of the batch cannot be judged (R-1, C-1)

- Free a JSON member whose insertion fails under allocation failure

### Security

- **Request bodies holding a write-only secret are scrubbed before release (§30.5 – §32.5;
  R-19).** Every generated management operation releases its body through
  `axiam_mgmt_body_free()` (zero, then free), and the renderer zeroes the cJSON tree's
  strings, so no copy of `bind_secret`, `credential` or `authorization_header` reaches the
  allocator intact.
- **A key the SSF transmitter removed stops verifying within ten minutes** (P6): the cache
  that held it expires and is never read past its lifetime.
- **A write is never delivered twice by a transport-level re-send** (P11), so a
  non-idempotent management call a server dropped cannot take effect twice.

## [1.0.0-beta17] - 2026-09-25

### Added

- Metadata, resource-scoped role bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Re-vendored contract 1.51** (`CONTRACT.md`, `openapi.json`,
  `management-registry.json`; this SDK vendors no `proto/`). The §27 surface
  regenerated: `CertificateType::Server`, `subject_alt_names` on the leaf
  certificate requests, `server_cert_allowed_names` on the settings DTOs, and
  `inherit` on the three role assign requests and every assignment listing.

- **`axiam_authenticate_device()` — the mTLS device login (CONTRACT.md §6.1
  rules 6–10).** Plan §1.8 / dogfooding finding DF-029: this README used to
  document `POST /api/v1/auth/device` while shipping no symbol that called
  it; it now does. One call, no body, reachable only on a client built with
  `axiam_client_config_set_client_cert()` (client-side `AXIAM_ERR_AUTH`, zero
  wire calls, otherwise). On success the token is adopted as this client's
  credential exactly as `axiam_login()` adopts a cookie session, carried as
  `Authorization: Bearer` on every subsequent call — with an explicit empty
  `Cookie` header, so a stale cookie from an earlier bearer/cookie session on
  the same client object never rides along underneath it. There is no
  refresh token: a later `401` on this credential is `AXIAM_ERR_AUTH` with no
  `§9` refresh attempt.

- **The acting-tenant helper (CONTRACT.md §5.2 rule 1, SHOULD as of 1.51).**
  `axiam_client_config_set_acting_tenant()` (construction-time) and
  `axiam_client_set_acting_tenant()` / `axiam_client_clear_acting_tenant()`
  (on-client). `X-Axiam-Tenant` — distinct from `X-Tenant-ID`, sent
  unconditionally on every request regardless — is sent on every `/api/v1`
  REST call exactly when set, absent byte-for-byte otherwise. The value is
  checked as a UUID client-side before any wire call, and the on-client
  setter is gated on what the client itself knows: refused, zero wire calls,
  when a held login result is not `organization_level`, or names a tenant
  outside `reachable_tenant_ids`. The §17 decision memo key gains the acting
  tenant as a fifth component. Design note: unlike the reference (Rust) SDK's
  per-call handle sharing one session, this SDK mutates the existing
  `axiam_client_t` in place — the granularity every other piece of mutable
  per-request state here already uses; see the README for the full
  reasoning.

- **`axiam_jwt_verify_with_evidence()` / `axiam_jwt_verify_ex_with_evidence()`
  (CONTRACT.md §10.1 rule 9).** The accept-with-evidence counterparts of
  `axiam_jwt_verify()` / `axiam_jwt_verify_ex()`, taking the peer
  certificate's `x5t#S256` thumbprint as an explicit argument from the
  caller's own TLS layer.

- **Manifest additions (CONTRACT.md §27.6.1, contract 1.51).**
  `resources[].metadata` (JSON value equality of the whole object on drift,
  never a key-by-key merge); the two-shape role binding on `groups[]` and the
  new `service_accounts[]` section (`{role_key}` or
  `{role_key, resource_key, inherit_false}`), applied as unassign-then-assign
  on a rebind, carrying the server's `tenant_scope` across and restoring the
  previous binding if the reassign fails; `service_accounts`, reconciled by
  `name` (an ambiguous name fails `plan` before any write), whose `Create`
  outcome carries the one-time `client_secret` on the apply report even when
  a later action of the same apply fails, and which `apply` never rotates to
  reconcile. This port's manifest previously had no role bindings of any
  kind (§27.10's table); group→role bindings are new, built as the substrate
  for the scoped binding, additively reconciled for roles a manifest does
  not name (never removed).

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- README and jwks.h conformance corrections (C-12)

- Mark a TLS round complete before its response leaves

- Close the coverage.yml gate on this port's new branches

- README conformance at contract 1.51, CHANGELOG, examples

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#66) already implement. The README's conformance line
  moves to 1.52.

### Fixed

- Refuse an unrepresentable SubjectAltName before any request (CONTRACT 1.52 N-3, C-12)

- Tenant ids compare as UUIDs, not strings (CONTRACT 1.52 N-5.6, C-12)

- Acting-tenant gate refusal is AXIAM_ERR_AUTHZ (CONTRACT 1.52 N-5.4, C-12)

- SSO/federation completions adopt the session (C-12 question 5)

- Device-auth fake key placeholder trips the private-key CI gate

- A nested resource's parent_id reaches the wire (§13 row 17)

- Resource_type is stated, never silently "folder" (§13 row 17)

- Default verify entry points enforce §10.1 rule 9 (contract 1.51)

- **`axiam_client_set_acting_tenant()` compares `reachable_tenant_ids` as
  UUIDs, not as strings** (CONTRACT.md §5.2 rule 1, contract 1.52 N-5.6,
  C-12). The reach check used `strcmp()`, so an upper-case spelling of a
  reachable tenant id was refused even though it names the exact same
  tenant as the server's lower-case one. `tenant_id` already passed the
  UUID-shape check earlier in the same function, so a case-insensitive
  compare (`axiam_str_ieq()`, already used elsewhere in this file) is
  exactly "same UUID," not a looser match. Every existing fixture used
  all-digit UUIDs, which have no letter to differ in case and so never
  exercised this path; the new tests use a UUID with hex letters.

- **§13 row 17, defect #1: a nested resource's `parent_id` now reaches the
  wire.** The manifest used to create a nested resource tree flat — the
  parent was resolved from `depends_on` for ORDERING only, never sent on the
  child's `Create`. `perform()` now resolves the parent's server id (existing,
  or just created in the same apply) and sends it as `parent_id`.

- **§13 row 17, defect #2: `resource_type` is stated, never silently
  `"folder"`.** A resource entity with no `resource_type` is now refused by
  `axiam_mgmt_manifest_validate()`, client-side, before any request, rather
  than having the SDK invent a value CONTRACT.md never asked for.

- **SSO/federation completions now adopt the session (C-12 question 5's
  stale-principal case).** `axiam_sso_complete()`, `axiam_sso_complete_oauth2()`
  and `axiam_sso_complete_handoff()` establish a new session through the
  cookie jar exactly as a WebAuthn AUTHENTICATE ceremony does — neither
  response carries a `user` object (§12.1 note 6) — but previously did none
  of what that ceremony's completion does: `authenticated` was never set, so
  a client whose ONLY session came from one of these three calls could not
  make an authenticated call at all; and `principal_gate_known`,
  `organization_level` and `reachable_tenant_ids` were left untouched, so a
  login as a restricted organization-level principal followed by one of
  these completions still refused `axiam_client_set_acting_tenant()`
  client-side on the PREVIOUS principal's report. All three now call
  `axiam_client_adopt_session()` on success, exactly as the WebAuthn
  authentication path does: marks the client authenticated, drops any
  device credential (mutual exclusivity), resolves tenant/org ids from the
  Set-Cookie access token when present, and resets the acting-tenant gate to
  "unknown." The §17 memo is now also dropped on intent, before the wire —
  the same convention `axiam_login()` and the WebAuthn ceremonies already
  use. A completion that itself fails (a `400`, or federation's terminal
  `401`) leaves the gate exactly as it was.

### Declined

- **§6.1 rule 7 as a typestate.** The contract lets an SDK express
  "`axiam_authenticate_device()` is unreachable without a certificate"
  either as a runtime check or as a type the caller cannot construct without
  one. This SDK takes the client-side branch (the rule itself names the
  client-side `AuthError` as conforming) rather than making `axiam_client_t`
  generic, or splitting it into certificate-carrying and non-carrying
  variants, for the sake of one operation.

- **`webhooks` in the manifest** (§27.6: "stays listed and unspecified" for
  every SDK — unchanged by this revision).

- **`users`, `scopes` in the manifest, and role → permission grants** — the
  flat-entity tier (dogfooding remediation plan §7.2); deferred until a
  consumer asks.

### Fixed (Breaking)

- **`axiam_jwt_verify()` / `axiam_jwt_verify_ex()` now enforce CONTRACT.md
  §10.1 rule 9.** These are the DEFAULT local-verification entry points —
  `axiam_require_auth()` and every `AXIAM_REQUIRE_*` guard macro call them —
  and they had no transport evidence to check a sender constraint (`cnf`)
  against, so they silently accepted a certificate- or DPoP-bound token as an
  ordinary bearer credential: a device token lifted off a device would have
  opened every guarded route. They now REFUSE any `cnf`-bound token
  (`AXIAM_ERR_AUTH`) — the same defect found and fixed in this port wave in
  the Rust, TypeScript, Go, Python, C# and Java SDKs.

  **Migration:** a resource server that locally verifies a certificate-bound
  or DPoP-bound token through the default entry point and previously got
  `AXIAM_OK` now gets `AXIAM_ERR_AUTH`. Record the peer certificate's
  thumbprint from your TLS layer (`axiam_certificate_thumbprint_s256()`) and
  call `axiam_jwt_verify_with_evidence()` / `axiam_jwt_verify_ex_with_evidence()`
  instead. `axiam_jwt_verify_certificate_binding()`'s standalone behaviour is
  unchanged.

- **`axiam_client_set_acting_tenant()`'s client-side gate refusals are now
  `AXIAM_ERR_AUTHZ`** (CONTRACT.md §5.2 rule 1, contract 1.52 N-5.4, C-12).
  Refusing an acting tenant because the signed-in principal is not
  `organization_level`, or because the tenant is outside
  `reachable_tenant_ids`, used to return `AXIAM_ERR_NETWORK` — this
  taxonomy's connectivity/programming-error member. Both are the client-side
  echo of the `403` the server would answer, which §2 calls `AuthzError`, so
  they now return `AXIAM_ERR_AUTHZ` instead. The UUID-shape check ("not a
  UUID at all") is unchanged: it is a malformed-input refusal, not a gate
  refusal, and stays `AXIAM_ERR_NETWORK`.

  **Migration:** a caller matching on `AXIAM_ERR_NETWORK` to detect this
  specific refusal now sees `AXIAM_ERR_AUTHZ`.

- **A malformed `SubjectAltName` in `axiam_certificates_generate()` /
  `axiam_certificates_sign_csr()` is now refused client-side, before any
  request** (CONTRACT.md §27.13 / §27.4 rule 2, contract 1.52 N-3, C-12).
  `SubjectAltName` is externally tagged (`{"dns": …}` XOR `{"ip": …}`), but
  this SDK's `axiam_mgmt_subject_alt_name_t` represents it as a `kind` enum
  plus one `value` string — a shape that CAN hold a value neither wire form
  expresses: `value == NULL`, or a `kind` outside the two the spec defines.
  Previously, an element with `value == NULL` was silently DROPPED from the
  `subject_alt_names` array (`_build()` returned `NULL` for it and the
  caller's `if (sub) cJSON_AddItemToArray(...)` skipped it), and an element
  with an out-of-range `kind` was silently MIS-TAGGED onto `"dns"`
  (`_build()`'s `switch` `default` arm) — both sent a request that did not
  say what the caller asked for. Both operations now validate every element
  of `subject_alt_names` with the new `axiam_mgmt_subject_alt_name_valid()`
  before building the path or the body, and refuse with `AXIAM_ERR_NETWORK`
  ("SDK programming error", §27.4 rule 2) and zero wire calls if any is
  invalid. Generated by `scripts/gen_management.py` (`_valid()` alongside
  each externally-tagged type's `_parse()`/`_build()`, and a validation loop
  emitted for any operation whose body carries an array of one), not
  hand-patched into `management_ops.c`/`management_models.c`, so the drift
  check (`python3 scripts/gen_management.py --check`) stays green.

  **Migration:** a caller that was (unknowingly) sending a `SubjectAltName`
  with no value set, or a hand-constructed one with an invalid `kind`, and
  got `AXIAM_OK` back with the wrong thing on the wire, now gets
  `AXIAM_ERR_NETWORK` and no request at all.

## [1.0.0-beta16] - 2026-09-19

### Added

- Resource-server helpers (CONTRACT.md §28, contract 1.48)

- **MCP resource-server helpers (CONTRACT.md §28, contract 1.48).** The
  resource-server half of the Model Context Protocol authorization handshake
  — publishing the RFC 9728 protected-resource metadata document and emitting
  the RFC 6750 `WWW-Authenticate` challenge. AXIAM implements none of this;
  §28 is the MCP server's own side, and this SDK implements exactly that.

  `axiam_protected_resource_metadata_json()` / `_path()` / `_url()` and
  `axiam_bearer_challenge()` are pure local computation — no network I/O, so
  §16 retry and §9 single-flight refresh do not apply — each returning a
  malloc'd string on success (freed with `free()`, this SDK's existing
  string-free convention) or `NULL` with `axiam_error_t` describing the §28.2
  / §28.4 rule that refused it. `_url()` is not named in CONTRACT.md §28.7's
  C row, which lists only `_json`/`_path`; it is added here because §28.1
  itself requires an SDK to expose both `metadata_path` and `metadata_url`,
  and the alternative would make an integrator hand-concatenate the resource's
  scheme and authority onto the path a second time.

  `axiam_client_config_set_resource_metadata_url()` is the new opt-in switch
  (`axiam/config.h`): unset, every guard is byte-for-byte what it was before
  this section existed. Setting it makes `expected_audience` mandatory
  (§28.5 rule 2) — `axiam_client_config_validate()` (called from
  `axiam_client_new()`) refuses the pairing at construction, naming both
  options, and validates the URL's own RFC 6750 §3 character-set rule at the
  same point.

  `axiam_require_auth_mcp()` / `axiam_require_access_mcp()` (`axiam/guard.h`)
  are additive over `axiam_require_auth()` / `axiam_require_access()` —
  themselves untouched — mirroring the precedent `axiam_require_access_uma()`
  already set for §20.3: an extra `char **out_challenge` that receives the
  §28.4 challenge value on a 401 (always), and on the one class of 403 §28.5
  rule 5 names (a route's own `scope`, a `no_grant` decision), or `NULL`
  otherwise. `axiam_mcp_check_resource_metadata()` is the §28.5 rule 3
  cross-check other SDKs attach as an optional argument to
  `serve_protected_resource_metadata`; C has no `serve_` function (§28.3,
  §28.7 — no router), so it is a standalone call instead, run once at
  startup.

  README.md documents the CivetWeb adapter this SDK does not ship code for —
  the unauthenticated metadata handler and the guarded-route 401/403 path,
  built entirely on the four functions above.

  `tests/test_mcp.c` and `tests/test_mcp_guard.c` carry CONTRACT.md §28.9's
  five required tests plus the off-by-default regression, against the same
  fixture the TypeScript reference implementation (`axiam-typescript-sdk`,
  contract 1.48) uses.

  Vendored `CONTRACT.md` and `openapi.json` re-synced to contract 1.48 from
  `ilpanich/axiam`'s `claude_dev/mcp-authorization-server-plan.md` branch
  (ahead of `axiam` main until Phase 21 lands). No `proto/` directory exists
  in this repository to re-sync — C implements no gRPC transport (§1.1).

  Refs: `ilpanich/axiam` `claude_dev/mcp-authorization-server-plan.md` T9c
  (T21.9).

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Record the §28.7 C-row fix, the ValidationError mapping and F-28-01 (T21.9 T9d)

- **§28.7's C row is corrected in the contract to name
  `axiam_protected_resource_metadata_url`** (contract 1.49, CONTRACT.md §28.11
  row R-6, T21.9 T9d). This port reported that the row listed only `_json` and
  `_path` although §28.1 requires an SDK to expose `metadata_path` *and*
  `metadata_url`, and shipped the third accessor rather than leave the
  integrator to concatenate the URL by hand. The cross-SDK review confirmed the
  gap, confirmed that it is **C-specific** — §28.7 already spelled the C++ row
  correctly, and every other language returns a value type with all three
  members — and fixed the table. No code change here: this SDK was already
  right and the contract was wrong.

- **The contract now states that "raises the SDK's `ValidationError`" is a
  per-language mapping** (contract 1.49, §28.7, §28.11 row R-10). This port's
  second finding — that §28.2's and §28.4's wording assumes an exception
  mechanism C does not have — is accepted. Mapping a §28 refusal onto this
  SDK's existing `NULL`-return plus `axiam_error_t` out-parameter, with the
  `AXIAM_ERR_NETWORK` kind it already uses for every other client-side
  no-wire-call configuration refusal, is conformant: §28.6 forbids inventing a
  type *for §28*, not using the one a language already has. Six mechanisms
  across the eleven ports, all refusing at construction, all naming both
  options.

- **F-28-01 — `CONTRACT.md` (1.49), `openapi.json` and
  `management-registry.json` re-synced from a merged `main`** (CONTRACT.md
  §28.11 row R-1, contract 1.49's vendoring rule). The phase-branch re-sync
  above left this repository matching neither `ilpanich/axiam`'s tree nor the
  other ten SDKs. All three artefacts are now byte-copies of
  `ilpanich/axiam` `main` @ `e4c62180e`, after Phase 21 landed there:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.49) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  No `proto/` directory exists here to re-sync (§1.1). The §27 management
  surface is regenerated in the same commit with
  `python3 scripts/gen_management.py`, nothing hand-edited: **160 → 162 flat
  operations**. New: `axiam_oauth2_clients_create_registration_token`
  (`POST /api/v1/oauth2-clients/registration-tokens`) and
  `axiam_oauth2_clients_list_registration_tokens` (`GET` on the same path) —
  the T21.4 initial-access tokens for RFC 7591 dynamic client registration —
  with the models `axiam_mgmt_create_registration_token_request_t`,
  `axiam_mgmt_create_registration_token_response_t` (carries the one-time
  `initial_access_token`), `axiam_mgmt_registration_token_response_t` (and its
  `_list_t`), and `axiam_mgmt_cimd_policy_t` (T21.5 client ID metadata
  documents), each with its `_free`. `axiam_mgmt_cimd_policy_t *cimd` is a new
  optional member of `axiam_mgmt_oidc_policy`, `axiam_mgmt_set_org_settings`
  and `axiam_mgmt_tenant_settings_override`, so those three structs grow by
  one pointer — source-compatible for designated or zero initialisation, but
  code that depends on their size must rebuild. The `dcr_*` member docs now say
  "externally registered" and record T21.8's per-mechanism counting. The
  README's conformance statement already names §28 and no contract version, so
  it is unchanged.

### Fixed

- 1.50 — initial_access_token becomes axiam_sensitive_t (#480)

### Breaking

- **`axiam_mgmt_create_registration_token_response_t::initial_access_token` is
  now `axiam_sensitive_t *`, was `char *`** (CONTRACT.md §27.5, contract 1.50,
  #480). The RFC 7591 §1.2 initial access token is returned exactly once and
  never retrievable, but it was missing from the registry's curated
  `(schema, field)` table, so the generator emitted a bare `char *` and the
  credential rendered in the clear wherever the struct was printed or logged —
  the leak §7 rule 1 and §27.5 exist to prevent.
  `management-registry.json` now publishes
  `sensitive_response_fields: ["initial_access_token"]` for
  `oauth2_clients.create_registration_token`, making it the **fifteenth**
  §27.5 operation, and `scripts/gen_management.py` wraps the member like the
  fourteen before it.

  Migration — read the token through the explicit reveal, and let the
  response's `_free` release it:

  ```c
  axiam_mgmt_create_registration_token_response_t *out = NULL;
  axiam_oauth2_clients_create_registration_token(c, &body, &out);
  /* before: const char *token = out->initial_access_token; */
  const char *token = axiam_sensitive_reveal(out->initial_access_token);
  /* ... copy it now; the server will not return it again ... */
  axiam_mgmt_create_registration_token_response_free(out);
  ```

  There is deliberately **no** plain-`char *` accessor kept alongside it: the
  plain accessor is precisely the leak (contract 1.50). The member is freed
  with `axiam_sensitive_free()` by the generated `_free`, parsed with
  `axiam_sensitive_new()` and serialised with `axiam_sensitive_reveal()`, so
  the JSON on the wire is unchanged — `openapi.json` did not move, and there is
  no `proto/` here to move (§1.1). The struct keeps its size and member order;
  only the member's type changes, so a caller that touches the field must be
  recompiled and edited, and one that ignores it need only be recompiled.

- **`CONTRACT.md` (1.50) and `management-registry.json` re-synced from a merged
  `main`** — byte-copies of `ilpanich/axiam` `main` @ `da94e1d04`:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.50) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |

  `openapi.json` (`b75e30eaa3597d2e1063bb50e7c0e469634ba60b`) is unchanged and
  was not touched. The §27 surface is regenerated in the same commit with
  `python3 scripts/gen_management.py`, nothing hand-edited — still **162 flat
  operations**, the one member above being the only generated change (plus the
  §27.5 rule 3 once-only note on
  `axiam_oauth2_clients_create_registration_token`). The README's conformance
  statement names no contract version, so it is unchanged.

## [1.0.0-beta15] - 2026-09-15

### Added

- Sign_csr and forced-setup passkey enrolment (F-1, contract 1.45) (#60)

- **`axiam_certificates_sign_csr()` — sign a caller-supplied CSR instead of
  generating a key pair (CONTRACT.md §27, contract 1.45).** `POST
  /api/v1/certificates/sign-csr`, generated from the vendored management
  registry like every other §27 operation: `axiam_mgmt_sign_certificate_csr_request_t`
  (`issuer_ca_id`, `csr_pem`, `cert_type`, `validity_days`, `metadata`) in,
  `axiam_mgmt_certificate_t` out.

  The response is the **existing** `Certificate`, not `GeneratedCertificate` —
  there is no key to return for a certificate whose private half never left
  the caller's possession, and `Certificate`'s generated model has no slot to
  carry one even if a server sent one by mistake (asserted at the model layer,
  not merely assumed from the operation's signature). The management surface
  moves from 159 to 160 operations across 24 namespaces; the §27 drift-check
  and the surface test's operation count are both current.

- **`axiam_webauthn_setup_register_start()` / `axiam_webauthn_setup_register_finish()`
  — a passkey or security key as the first factor during forced MFA setup**
  (CONTRACT.md §24.1, §24.7, §25.2 rule 2; contract 1.45). The WebAuthn twin of
  `axiam_mfa_setup_enroll()` / `axiam_mfa_setup_confirm()`: `POST
  /api/v1/auth/webauthn/setup/register/start` and `.../setup/register/finish`,
  reached from the same `setup_token` a login's `mfa_setup_required`
  interruption returns, for a user of an MFA-enforcing tenant who would
  otherwise be required to own a TOTP app to finish signing in.

  **Neither call takes a session, and neither will ever be given one.** The
  setup token is the only credential these two accept and it travels in the
  body — this SDK does not attach a session credential to them, and does not
  require one to call them, even when the client already has a session
  configured. A new test asserts this on the transport directly (no
  `Authorization` header, no `Cookie`, on either call), per CONTRACT.md §24.8's
  required test for exactly this pair.

  `axiam_webauthn_setup_register_finish()` adopts credentials **exactly as
  `axiam_mfa_setup_confirm()` does** — it is that same completion of a login,
  by the same path (`axiam_client_parse_login()`), so the two ways to finish a
  forced enrolment leave a client in the same state regardless of which factor
  a user chose. A `403` surfaces the tenant's attestation-policy message
  verbatim, the same way `axiam_webauthn_register_finish()` does (§24.4 rule
  1); a `503` on `start` is not retried (§24.4 rule 2).

  No `SignCertificateCsrRequest`-style hand-written model was needed here: the
  request and response types on both operations already exist
  (`axiam_webauthn_challenge_t`, `axiam_login_result_t`), reused as-is.

### Changed

- Re-vendor CONTRACT.md at 1.46

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `axiam_client_enable_revocation_feed()`, plus
  `axiam_revocation_entry_for()` and the three bounds the contract names, in a
  new `axiam/revocation.h`.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you enable it: a client that does not is byte-for-byte
  the client it was, and never fetches the feed at all. It never fetches on the
  request path after the first call, and a feed that is down is not retried on
  every request (the interval runs from the last *attempt*). And it never fails
  closed: an unreachable feed, a non-`200`, an unparseable body or an unknown
  `alg` all behave exactly as no feed at all, and specifically not as an empty
  list, which would assert that nothing has been revoked. A token with no `sid`
  is never matched against it, and there is no fallback to `jti`.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and
  `axiam_retry_delay_ms` already honoured `Retry-After` as a floor. Both halves
  are asserted through the public surface with a wire count, because a retry
  policy nobody exercises that way is the failure §16.7 exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry is now refused instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is `AXIAM_ERR_AUTH`, not `AXIAM_ERR_NETWORK`: nothing failed in
  transport, and §16.3 retries `AXIAM_ERR_NETWORK` and only that, so the other
  choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client with no certificate never
  reads the member at all.

  `oidc_preferred_endpoint()` is module-private and now returns an
  `axiam_error_kind_t` with the endpoint as an out-parameter; no public
  signature changed.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

### Fixed

- Untrack build-asan/, and ignore every out-of-source build tree

## [1.0.0-beta13] - 2026-09-12

### Added

- Carry the tenant into the §26.2 redirect, and accept a caller-supplied dpop_jkt

- Model the two new RFC 8414 discovery members

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **Two RFC 8414 discovery members (SDK contract 1.42, CONTRACT.md §21.5).**
  `axiam_oidc_config_t` gains `code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`, each with its `_count`.
  AXIAM always honoured both and simply did not advertise them; the first
  OpenID Foundation conformance run found the omission.

  Both are read as OPTIONAL even though `openapi.json` marks them required, and
  §21.5 says why: RFC 8414 defines no default for either, so an absent member
  says nothing — in particular, an absent `code_challenge_methods_supported` is
  NOT `["S256"]`. This struct must keep parsing a discovery document from a
  non-AXIAM OP, and every neighbouring `*_supported` member is already modelled
  the same way. Both are informational: §12.5 pins this SDK to S256 and §5 rule
  3 pins it to `client_secret_post` whatever the lists hold.

  The other three members `OidcDiscoveryDocument` gained across 1.41–1.42
  (`acr_values_supported`, `claims_parameter_supported`,
  `request_parameter_supported`) are deliberately NOT modelled: this struct is
  a curated subset — it does not model `dpop_signing_alg_values_supported`
  either — and widening it further is new surface rather than a re-sync.

- **`axiam_oidc_par_ex()` — RFC 9449 §10.1 `dpop_jkt` on the pushed
  authorization request (SDK contract 1.42, CONTRACT.md §26.1).** Identical to
  `axiam_oidc_par()` with one extra parameter; `axiam_oidc_par()` is now
  literally that call with `dpop_jkt` `NULL`, so no existing caller changes.
  Emitted in the `POST /oauth2/par` form only when set — `NULL` and `""` are
  both "absent", because a blank `dpop_jkt` on the wire is a different
  statement from no `dpop_jkt` and not one any caller means.

  **The caller computes the thumbprint.** CONTRACT.md §21.9 records this SDK as
  declining §21.7.2, and that is unchanged: no proof generator and no proof
  verifier was added, and none will be. This is a pass-through for an
  application that manages its own DPoP key.

  `request_uri` was NOT added to the PAR surface, despite arriving in
  `PushedAuthorizationRequest` this revision. RFC 9126 §2.1 makes it the one
  authorization parameter a client MUST NOT push; upstream models it so the
  server can REFUSE it. A client able to send it is a client able to build the
  chained-request attack. The other nine new optional PAR members
  (`acr_values`, `claims`, `claims_locales`, `display`, `id_token_hint`,
  `login_hint`, `max_age`, `prompt`, `ui_locales`) are 1.41 additive surface
  and are likewise out of scope here.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `axiam_oidc_config_t` gains `mtls_endpoint_aliases` (the new
  `axiam_mtls_endpoint_aliases_t`) plus a `has_mtls_endpoint_aliases` flag, and
  the §12 operations now prefer an alias over the top-level entry of the same
  name on any call made over mutual TLS — that is, from a client configured
  with `axiam_client_config_set_client_cert`. Five operations reach the token
  endpoint (`axiam_oidc_exchange`, `axiam_oidc_refresh`,
  `axiam_login_client_credentials`, `axiam_device_poll`,
  `axiam_token_exchange`), plus `axiam_introspect`, `axiam_revoke`,
  `axiam_device_authorize` and `axiam_oidc_par`.

  A clear flag means "this deployment terminates mutual TLS on the issuer's own
  host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every member of the alias struct
  may be `NULL`, so an endpoint a partial object does not name falls back
  rather than failing the whole document. No alias is synthesised for
  `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`, which are
  front-channel or public. `issuer` does not move, and §12.4 rule 3 still
  compares a token's `iss` against it by exact string — including for a token
  minted at an alias endpoint.

  The new members are appended to `axiam_oidc_config_t`, so existing source
  keeps compiling; a consumer linking against a prebuilt library must rebuild,
  as for any struct-layout change.

### Changed

- Record the 1.40 → 1.42 re-sync in CHANGELOG and README

- AXIAM no longer mints tenant_id, org_id or email into the ID token

- Re-sync the contract at 1.42 and regenerate the §27 surface

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at **SDK contract 1.42**, spanning two revisions (1.40 →
  1.42). The registry grows from **155 to 158 operations**, still across 24
  namespaces: `privacy.list_consents`, `privacy.grant_scope_consent` and
  `privacy.withdraw_scope_consent`, over `/api/v1/account/consents` and
  `/api/v1/account/consents/oidc-scopes[/{client_id}]`. The whole §27 delta is
  generated by `scripts/gen_management.py`; nothing there was hand-written.

  The earlier 1.40 entry below is unchanged and still accurate for what it
  describes.

### Fixed

- Replace, never append, the tenant on a discovered endpoint

- **A tenant-scoped discovery document produced `?tenant_id=A&tenant_id=B`
  (contract 1.42).** AXIAM publishes the tenant INSIDE the advertised token,
  revocation, introspection, device-authorization, PAR and end-session URLs
  whenever the discovery request named a tenant or the deployment sets
  `oauth2_default_tenant_id`. `oidc_endpoint_with_tenant()` appended its own
  unconditionally, so the wire carried two and which one the server read was
  not something a client should have been betting on.

  It now REPLACES: any `tenant_id` the endpoint already carried is dropped and
  the resolved one — the tenant the caller actually authenticated against —
  is set. Every other query parameter survives byte-for-byte in its original
  order, as RFC 6749 §3.1/§3.2 require, and a parameter merely PREFIXED
  `tenant_id` (`tenant_idx=…`) is left alone.

- **PAR dropped the tenant out of its redirect URL, yielding a 401 (contract
  1.42).** §26.2 rule 2 has the redirect carry only `client_id` and
  `request_uri`, and the builder implemented that by discarding the discovered
  `authorization_endpoint`'s whole query. That is right for every
  *authorization* parameter — re-adding one inline beside a `request_uri` is
  the parameter-confusion attack the rule exists to stop — but `tenant_id` is
  not one of those. It is not a member of `PushedAuthorizationRequest`, it was
  never pushed, so no pushed copy exists for an inline value to disagree with:
  it is routing. A browser reaching a tenant-scoped deployment's
  `/oauth2/authorize` without it has no session to match and is answered 401
  instead of a login page.

  The redirect now carries `tenant_id` when — and only when — the discovered
  `authorization_endpoint` carried one, and carries the tenant the push was
  made against rather than the string the document held, since a `request_uri`
  is only valid for the tenant that minted it. No other published parameter is
  restored.

### Breaking

- **The ID token no longer carries `tenant_id`, `org_id` or `email` (SDK
  contract 1.42, OIDC Core §5.4).** This is a SERVER-SIDE change absorbed by
  this re-vendor, not a change of mind in the SDK: AXIAM now mints all three as
  absent, because an ID token is an authentication receipt and OIDC Core §5.4
  places the standard claims in UserInfo and in an ID token whose request asked
  for them.

  **What breaks.** `axiam_id_token_claims_t`'s `email` and `tenant_id` members
  read `NULL` against AXIAM on every login from now on. They used to be
  populated. Nothing errors and nothing logs — code that reached into the ID
  token for either identifier now quietly has none, which is the worst shape a
  behavioural change can take, and is why this sits under a Breaking heading
  rather than in Changed.

  **What did NOT change, deliberately.** Both members stay in the struct and
  are still parsed. Removing them would be a source break stacked on top of a
  behavioural one, and this SDK is a general OIDC relying party: an ID token
  from a non-AXIAM OP may legitimately carry either, and §12.1 forbids
  discarding a claim the SDK was handed. `json_str()` yields `NULL` for an
  absent claim, so the absence surfaces as absence rather than as an
  empty string that reads like a value.

  **Where the identifiers actually are**, in preference order:

  - the **access token's** claims. `axiam_jwt_verify()` returns the verified
    payload as JSON, carrying both `tenant_id` and `org_id`. This is the pair
    the SDK itself uses (`resolve_ids_from_login()` in `src/client.c`), and it
    is unaffected by this change.
  - `axiam_login_result_t`'s `tenant_id` / `principal_tenant_id` / `email`,
    filled straight from the §3 login response body.
  - `axiam_mgmt_resolved_tenant_id()`, for the tenant a §27 call would address.

  A regression test in `tests/test_oidc_idtoken.c` pins both halves: an ID token
  carrying none of the three validates and yields `NULL` (not `""`) for the
  typed members with every other claim intact, and one that does carry them is
  still parsed.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it, so
  `python3 scripts/gen_management.py --check` was red from that release
  onward and a caller could neither read nor set the new policy.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- **The four public login-provider operations (CONTRACT §12.1, contract 1.38).**
  `axiam_sso_providers()`, `axiam_sso_start_oauth2()`,
  `axiam_sso_complete_oauth2()` and `axiam_sso_complete_handoff()` bring §12 to
  thirteen operations, under the names §12.2 reserves for C — the `axiam_`
  prefix is mandatory and all four carry it. They are what a login *page* needs:
  which "Sign in with X" buttons to render, and how to finish the two flows that
  cannot set a `SameSite=Strict` cookie on their own response.
  `axiam_federation_provider_t` models the public provider shape faithfully,
  including the nullable `button_icon` data URL, `has_bundled_mark` and
  `inherited`; `AXIAM_HANDOFF_QUERY_PARAM` and
  `AXIAM_HANDOFF_CODE_TTL_SECONDS` carry the handoff mechanism's two constants.

  Five rules are load-bearing, and each has a test.

  - **An empty list is a success, and the only success there is** (note 9). An
    unknown organization, a known one with no providers, and a request naming no
    organization at all all answer `200` with `count == 0`.
    `axiam_sso_providers()` never turns that into a not-found error and never
    refuses client-side for missing workspace context — a client-side `400`
    would restore exactly the two-valued organization-slug oracle the empty list
    exists to remove.
  - **`protocol` selects the start operation, never `provider_kind`** (note 10).
    It is the wire string rather than an enum, so a protocol the server adds
    later cannot fail the parse of the whole list; an entry with no `id` or no
    `protocol` is dropped rather than failing the listing.
  - **PKCE on the OAuth2 path is generated and held server-side** (note 11). No
    verifier and no challenge is computed or sent.
  - **A handoff `401` is terminal** (note 12). The redemption is issued exactly
    once and never retried.
  - **A `400` is a configuration error** (rule 12a, new at 1.38). §2 puts it on
    the `AXIAM_ERR_NETWORK` row, as distinct from the `AXIAM_ERR_AUTH` a `401`
    gets, and it is not retried.

### Changed

- §12.1: the four public login-provider operations (contract 1.38) (#54)

- Publish the real version, not a Doxyfile literal stuck at alpha8

- **Re-vendored contract 1.38.** `CONTRACT.md`, `openapi.json` and
  `management-registry.json` are byte-for-byte copies of the `sdks/` sources in
  [`ilpanich/axiam`](https://github.com/ilpanich/axiam) (ilpanich/axiam#398);
  `opaque-test-vectors.json` did not change. The §27 management surface was
  regenerated with `scripts/gen_management.py`, as §27.8 requires whenever the
  vendored artifacts move: `openapi.json` gained fields on the federation-config
  schemas.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  every request builds its headers through `tenant_header_value(c)` in
  `src/client.c`; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations, with the `AssignRoleToServiceAccountRequest`,
  `RoleServiceAccountAssignment` and `AddServiceAccountMemberRequest` models they
  need. `axiam_roles_unassign_from_service_account()` takes the same optional
  `resource_id` query parameter as the user and group unassign calls: passing NULL
  removes the *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `axiam_login_result_t` gains `principal_tenant_id`,
  `principal_tenant_slug`, `org_id`, `reachable_tenant_ids` and
  `reachable_tenant_ids_count` — appended LAST, so every existing designated or
  positional initializer still compiles and `{0}` still means "no claim".

  `principal_tenant_id` is filled from `tenant_id` when the server omits it.
  Absent means *equal*, not unknown: a server older than 1.34 cannot switch the
  acting tenant either, so the fallback is the only value the field could have
  had. Read `org_id` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

  `axiam_login_result_dispose()` releases all of them, `reachable_tenant_ids`
  entries included.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenant_scope` /
  `tenant_scope_count` appear on the three assignment request structs and on the
  assignment objects the read paths return. NULL means unrestricted, which is what
  every assignment written before the field existed already meant.

  `reachable_tenant_ids` pairs with it on the login result: a narrowed
  organization-level principal still reports `organization_level == 1`, so an
  application gating a tenant switcher on that flag alone offers tenants the
  server refuses at the header.

- **`axiam_opaque_enrollment_for_self()`** — see below.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `axiam_opaque_enrollment()` had one behaviour for a function documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `axiam_opaque_enrollment_for_self()` seals against the principal tenant captured
  at login (naming it by id and sending no `tenant_slug`, which would otherwise
  out-vote the id server-side) and is what a self-service password change must
  call. It returns `AXIAM_ERR_NETWORK` before any login has completed, because
  there is nothing to seal against then and falling back to the acting tenant is
  the bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). C's optional-array guard is `if (value->field)`, which a pointer to a
  list that filtered down to nothing passes — and that is exactly the shape "no
  tenants named" produces. `scripts/gen_management.py` now emits
  `if (value->tenant_scope && value->tenant_scope_count > 0)` for that one field.

  The allowlist is one field wide on purpose: elsewhere an empty array is
  meaningful — a replacement body clearing a list — and `test_contract_135` pins
  that an `UpdateWebhookRequest` with `events_count == 0` still sends
  `"events":[]`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly acts on
the principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends are left as they are, being out of scope for a
contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Pin actions by digest, attest the release tarball, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary config, and the
  "no tenant" refusal now says so.

  Prefer naming it over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank tenant_slug or org_slug instead of sending it as ""

- **`axiam_client_config_validate` now rejects a blank `tenant_slug` or
  `org_slug`** (CONTRACT.md §5, §5.1, §5.2.1 rule 2), whitespace included. A
  **NULL** pointer stays accepted — that is what "not named" looks like, and it
  is the difference between an unset optional and a blank one.

  The old check tested `tenant_slug[0] != '\0'` only as part of "is a tenant
  present at all", so a config carrying a blank slug **alongside a valid
  `tenant_id`** validated, and the empty slug rode along into the login body.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the
  server resolves nothing — and on `/auth/opaque/login/start` it fails on the
  workspace *before* the tenant's OPAQUE mode is read, so the `404` of §23.4
  rule 10 never arrives, this SDK has no fallback to take, and sign-in fails
  even against a tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- **CONTRACT.md contract 1.31 — list search, the truthful resend, and organization scope.**
  The vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-synced
  from `axiam@main`, and four behaviours follow from them.

  **`axiam_mgmt_page_req_t` gained a third member, `search` (§27.4 rule 4).** All twenty
  paginated operations accept an optional free-text term, matched case-insensitively by
  the **server** against the identifying fields of whatever is being listed — a name or
  username, plus the record id, so a UUID pasted out of a log line finds its row. The
  page's `total` then counts *matches*, not rows.

  It lives beside `offset` and `limit` rather than becoming an extra argument on twenty
  operations, and that is what makes `axiam_mgmt_page_next()` carry it across a whole
  walk. An argument has nowhere to live between one request and the next, so a walk built
  on one would return the matches followed by the unfiltered tail. The member is
  **borrowed, never owned**: nothing copies it and nothing frees it, so it must outlive
  every request derived from it. Appended last, so every existing `{ 0, 50 }` initializer
  still compiles and still means "unfiltered".

  `NULL`, `""` and `"   "` are the same request: no `search` parameter at all. The new
  `axiam_mgmt_page_search()` is that normalisation, exposed because it is the one piece a
  caller can observe going wrong. The term is never truncated — the server caps its
  length, and a client-side cap the server would not have applied is a silently different
  query.

- **`axiam_resend_own_verification()` (§25.1, §25.7).** `POST
  /api/v1/users/me/resend-verification`, session-authenticated, taking **no address** —
  the server reads it off the caller's own record, and the signature deliberately offers
  no way to name a different one. Refused client-side, with no wire call, when there is no
  session.

  It does not replace `axiam_resend_verification()`, and neither is routed to the other.
  The unauthenticated one takes an address from an anonymous caller, so it must answer
  identically whether the address exists, is already verified, or is rate-limited:
  anything else is an oracle for which addresses have accounts. This one is asked by a
  caller already signed in to the account it is asking about, so it tells the truth — a
  `409` maps to `AXIAM_ERR_AUTHZ` and a `429` to `AXIAM_ERR_NETWORK`, and this SDK does
  **not** fall back to the public endpoint on either (§25.7 rule 2). That fallback would
  turn both failures back into a silent success and restore the bug this operation exists
  to fix, with an extra round trip. `AXIAM_OK` means the mail was *enqueued*, not
  delivered.

- **`axiam_login_result_t::organization_level` (§5.2).** `1` when the account that just
  signed in is an organization-level principal — one whose record lives in its
  organization's reserved tenant, so its global grants apply in every tenant there and it
  can act on a different one by sending a different `X-Tenant-ID`, with no re-login.

  An ordinary tenant principal is a principal of exactly one tenant; the same header
  change produces a `403` for it. The flag is what an application checks *before* offering
  a tenant switch, rather than discovering the answer from a failed request. It is derived
  from the response and never asserted: never sent, and `0` when absent or when the value
  is anything but the JSON literal `true` — which is what a server older than contract
  1.31 answers, and the safe direction. Appended **last** to the struct, so every existing
  initializer still compiles and `{0}` still means "no claim".

- **Three §27.11 model additions**, regenerated: `axiam_mgmt_tenant_t::kind` (with the new
  `axiam_mgmt_tenant_kind_t` enum), `axiam_mgmt_mtls_trust_anchor_response_t::
  trusted_anchors` (with its `has_` flag — absent is *not* zero: "the listener trusts no
  CAs" and "there was no listener to ask" are different operational states), and
  `axiam_mgmt_certificate_t::bound_service_account_id`.

  That last one is a **projection**, not a member of the certificate: the server resolves
  it for a whole page in one query, so `axiam_certificates_list()` populates it and
  `axiam_certificates_get()` leaves it `NULL`, with no second request to fill it in
  (§27.11 rule 4). `scripts/gen_management.py` learned to read the registry's
  `response.projected_fields` and fold such a field onto its base struct as optional — the
  server expresses a projection as an `allOf` of the named base and an anonymous object,
  and a generator that reads only for a `$ref` sees a response with no element name at
  all.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#49)

- Contract 1.31: list search, the truthful resend, organization scope (#48)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#47)

- Name the C operations the way CONTRACT.md §27.3 spells them

- Add §27 tests, manifest layer, examples, CI drift-check and docs

- Add the CONTRACT.md §27 management surface to the C SDK

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated enums are now open, and `_from_wire()`'s contract is inverted (§27.11
  rule 1).** Every generated enum gained a trailing `_UNKNOWN` constant, and `_from_wire()`
  now returns `0` and yields it for a value this SDK's copy of the spec does not list,
  where it used to return `-1`.

  Reporting a failure there made the caller drop the whole record — or, through a page
  parse, the whole page — over one field it did not ask about. That is the failure §27.11
  rule 1 exists to prevent, and it is why this is a fix rather than a loosening.

  What the old behaviour was protecting is unchanged: an unrecognised value is still never
  read as one of the **known** constants. `_UNKNOWN` is appended **last**, so it is not the
  zero value a `calloc`'d struct starts at, and `_to_wire()` spells it as the empty string
  — which no server value is, so carrying an unrecognised value back into an update is
  refused by the server rather than written as a spelling it never used. `_from_wire()`
  still returns `-1` for a NULL argument, which is a caller error rather than a server one.

  **A `switch` over one of these enums should gain an `_UNKNOWN` arm.** The existing
  `test_an_unknown_enum_value_is_refused` was rewritten rather than removed, under a name
  that records the inversion, and it kept the two assertions the old one was really
  making.

- **CONTRACT.md §27 — the management API.** 146 operations across 24 namespaces as
  FLAT SYMBOLS (`axiam_users_list()`), which is §27.3's accommodation for languages
  without a value that carries both a receiver and a method table. Generated by
  `scripts/gen_management.py` from the vendored `management-registry.json` and
  `openapi.json`; the output is committed so building needs no Python, and a new CI job
  re-runs the generator with `--check` on every pull request.

  All 146 operations funnel through one `axiam_mgmt_send()` built on
  `axiam_client_send_raw()` — the same seam every other REST call uses — so §3 CSRF, the
  §4 cookie jar, the §5 tenant header and §6 TLS apply by construction (§27.8).

- **`axiam_mgmt_error_class()`** for §27.4 rule 7. A function rather than a struct member
  because `axiam_error_t` is stack-allocated by callers and adding a member would be an
  ABI break. `kind` follows rule 7's parent column: `404` and `409` to `AXIAM_ERR_AUTHZ`,
  `400` and `422` to `AXIAM_ERR_NETWORK`.

- **`axiam/management_manifest.h`** — the §27.6/§27.7 declarative layer: `axiam_mgmt_plan()`
  (which writes nothing) and `axiam_mgmt_apply()` (which stops at the first failure and
  does not roll back, reporting what landed so an operator can resume).

- Three examples: `management_basics`, `management_manifest`, and
  `device_mtls_provisioning` — an operator/device split that provisions an IoT device
  with a `Device` certificate and authenticates it over §6.1 mutual TLS.

- `axiam_error_kind_from_http_status()` is **unchanged**, deliberately. §27's `404`
  mapping differs from it, and that divergence is scoped to the management transport
  rather than imposed on every call in the SDK.

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Compile and test against C23 alongside the C11 floor (#43)

- **C23 is now a built and tested standard, on both gcc and clang.** The CI
  matrix gains a standard axis: it was two compilers at one standard, so the
  compiler axis was covered twice and the language axis not at all. It is now
  gcc and clang at **C11 and C23** — four legs.

  This matters more in C than a version count suggests. Newer C standards
  *remove* things rather than only adding them: K&R declarations are gone in
  C23, `bool`/`true`/`false` became keywords, and an implicit function
  declaration is an error rather than a warning. A consumer whose own project
  sets `-std=c23` would otherwise have been the first person to compile this SDK
  that way.

- **`AXIAM_MIN_C_STANDARD` and `AXIAM_NEWEST_TESTED_C_STANDARD`** in
  `<axiam/axiam.h>`, plus an `#error` guard that refuses a toolchain below the
  floor **at the point of inclusion** — one message naming the problem instead of
  a cascade of syntax errors that reads like a broken SDK.

- **`tests/test_version_policy.c`** — binds `CMAKE_C_STANDARD`, the header macros
  and the CI matrix together. It also asserts the CMake default stays
  *overridable*, which is load-bearing: a plain `set()` silently ignores
  `-DCMAKE_C_STANDARD=23`, and the newest leg would build C11 while reporting
  green.

- **`examples/version_compatibility.c`** — reports the standard in use against
  the supported range.

- **A "Supported C standards" section in the README.**

### Changed

- **`CMAKE_C_STANDARD` is now overridable rather than hardcoded.** It was
  `set(CMAKE_C_STANDARD 11)`, which overrides anything passed on the command
  line; it is now guarded by `if(NOT DEFINED ...)`. **The default is unchanged** —
  `cmake -S . -B build` with no flags still produces exactly the C11 build it
  always did — but `-DCMAKE_C_STANDARD=23` now takes effect, which is what makes
  the second CI leg possible at all.

  The configure step also prints the standard in effect, so a build's log says
  which one it used.

### Fixed

- **A C23 build does not report the same `__STDC_VERSION__` on both compilers,
  and the policy test now accounts for it.** gcc 13 has no `-std=c23`, so
  `CMAKE_C_STANDARD 23` selects `-std=c2x` and the compiler reports the
  pre-ratification `202000L`; clang 18 reports the ratified `202311L`. Both are
  correct C23 builds, so the check is a lower bound rather than an equality —
  an equality passed on clang and failed on gcc for identical, correct builds.
  Documented at the macro and in the README.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour login/start `mode` on a KE2 failure (§23.4 rule 7)

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md at 1.29 and openapi.json at 1.0.0-alpha40

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Name the conformance sections individually
- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- The §22 reactor protocol core over a caller-supplied transport
- WebAuthn (§24), account lifecycle (§25) and PAR (§26)

### Changed

- Re-vendor CONTRACT.md at 1.28

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807)

- **The §22 reactor protocol core, over a caller-supplied transport (CONTRACT
  §22, §22.11).** `include/axiam/reactor.h`, `src/reactor.c`: §22.1–§22.8 and
  §22.14 in full — the §8 v2 verification set on the event (key version, MAC,
  two-sided freshness, nonce), the canonical serialization and HMAC in both
  directions, the §22.5 registry and its namespace-prefix allow-lists, §22.8's
  strictest-wins default, `axiam_reactor_serve`, and the
  `axiam_reactor_router_t` binding table. Contract 1.28 found the earlier
  deferral cut one notch too wide: the part that genuinely needed a vendored
  dependency was the *connection*, and the runtime around it needed none.

- `axiam_amqps_endpoint` — §8b rules 1–5 as a **public, tested function** rather
  than a doc comment (§22.11 rule 3). It refuses every scheme but `amqps://`
  including `amqp://`, with **no loopback exception** (§8b rule 8); requires a
  client certificate and its key together; carries a custom CA bundle for a
  privately-issued broker certificate; and offers no verification-skip parameter
  under any name and no way to express a plaintext fallback.

- `tests/test_reactor.c` (58) and the committed §22.13 reference vectors,
  vendored at `tests/reactor_v2_reference_vectors.json` — generated by the
  server's own sign path, so a byte out of place in the canonical form is caught
  against a number the server computed rather than against this
  implementation's own opinion. Plus four allocation-failure sweeps over the new
  call graphs.

- `examples/reactor.c` — the §8b guard, the binding table, and the runtime over a
  transport skeleton.

- **WebAuthn / passkeys (CONTRACT §24).** `include/axiam/webauthn.h`,
  `src/webauthn.c`: the six relying-party wire operations
  (`axiam_webauthn_register_start` / `_finish`, `_authenticate_start` /
  `_finish`, `_discoverable_start` / `_finish`) plus §24.6a's JSON bridge —
  `axiam_webauthn_request_json()` hands out the challenge in the exact form the
  platform authenticator APIs take, and every `*_finish` accepts the platform's
  response JSON back as a string, byte for byte. §24.6b's linked-API ceremony
  helper is deliberately absent: a C program has no authenticator, and rule 2
  forbids emulating one in software.

- §24.6b rule 5's failure classification, which is required of every SDK
  claiming §24 whether or not it ships a ceremony helper:
  `axiam_webauthn_classify()` and `axiam_webauthn_failure_message()`. The
  classifier never fails — an unrecognised name, `NULL` included, is
  `AXIAM_WEBAUTHN_UNKNOWN`.

- **Account lifecycle and MFA enrolment (CONTRACT §25).**
  `include/axiam/account.h`, `src/account.c`: nine operations — voluntary
  enrolment (`axiam_mfa_enroll` / `axiam_mfa_confirm`), forced enrolment
  (`axiam_mfa_setup_enroll` / `axiam_mfa_setup_confirm`), email verification
  (`axiam_verify_email`, `axiam_resend_verification`) and the password-reset
  triple (`axiam_request_password_reset`, `axiam_password_reset_context`,
  `axiam_confirm_password_reset`). Six of the nine are unauthenticated by
  design.

- **Pushed Authorization Requests, RFC 9126 (CONTRACT §26).** `src/oidc_par.c`:
  `axiam_oidc_par()`, `axiam_pushed_authorization_request_t` and its dispose.
  `axiam_oidc_config_t` gained `pushed_authorization_request_endpoint`; when the
  discovery document does not advertise it the call is refused client-side with
  no wire request, rather than synthesising `/oauth2/par` from the issuer.

- `examples/webauthn_passkeys.c`, `examples/account_lifecycle.c` and
  `examples/par_login.c`; `tests/test_webauthn.c` (29), `tests/test_account.c`
  (27) and `tests/test_oidc_par.c` (19).

- `axiam_url_encode()` in `src/util.c` — RFC 3986 percent-encoding, needed by
  the `reset/context` query and the PAR redirect. A reset token spliced into a
  query raw can end the query early or land in the path, and the 404 that
  produces reads exactly like an expired token.

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `axiam_login_opaque()`
  and `axiam_opaque_enrollment()`, plus `axiam_opaque_available()` for choosing
  the password path up front. `axiam_login_opaque()` fills the same
  `axiam_login_result_t` as `axiam_login()`, MFA-required and MFA-setup branches
  included.

- `include/axiam/opaque.h`, `src/opaque.c`, `examples/opaque_login.c`,
  `tests/test_opaque_binding.c` and `tests/test_opaque_login.c`.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#36)

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement names its sections individually.** `§16–§19` and
  `§24–§26` were ranges where the contract asks for individual naming, since a
  widened range silently turns a true statement into a different claim. §16 and
  §18 are now absent rather than folded in — the contract makes them MUST-level
  and says they are not named — with a note saying so, so their absence does not
  read as a narrowing.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `axiam_login()`'s third outcome is now reachable (§25.2 rule 1): a `403`
  carrying `mfa_setup_required` fills `axiam_login_result_t::mfa_setup_required`
  and `::setup_token` instead of failing generically. Additive here — the
  result is a struct rather than a discriminated union, and both fields already
  existed.

- `axiam_mfa_setup_confirm()` adopts credentials exactly as `axiam_login()`
  does, through the same parser rather than a second one that could drift on
  what "adopted" means, and clears the §17 decision memo. `axiam_mfa_enroll()`
  deliberately does **not** clear it (§25.2 rule 3): the subject has not
  changed, and discarding a warm memo on an unrelated profile action costs a
  round trip on every check that follows.

- Both halves of an MFA enrolment are `axiam_sensitive_t` (§25.3). The
  `otpauth://` URI *contains* the secret, so wrapping `secret_base32` and
  leaving the URI a plain string would wrap nothing — the URI is the field that
  actually gets logged, because it is the one a caller passes to a QR renderer.

- Re-vendored `CONTRACT.md` at 1.28 and `openapi.json`.

- **`axiam_login_opaque()` falls back to `axiam_login()` under
  `opaque_mode: optional` (CONTRACT §23.4 rule 7, contract 1.29).** The
  `login/start` response gains an optional `mode` field carrying the tenant's
  `opaque_mode` — `"optional"` or `"required"` — and it is now the only thing
  that decides what follows a failure to open `KE2`. Under `"optional"` the SDK
  retries over `POST /api/v1/auth/login` with the same credentials before
  reporting anything and returns that call's outcome verbatim; under
  `"required"`, with **no** `mode` field at all (a server older than the field)
  or with a value this SDK does not recognise, it fails closed with
  `AXIAM_ERR_AUTH` and puts no plaintext password on the wire. `KE3` is still
  never sent in either case, and `404` handling is untouched — a tenant with
  OPAQUE disabled remains the distinguishable `AXIAM_ERR_NETWORK` it was.
  Without the `optional` clause, enabling `optional` locks out every user of a
  tenant mid-migration: every account has no registration record the moment an
  operator turns OPAQUE on, and acquires one only when its password is next
  set. `mode` is **not** downgrade protection and is not documented as such —
  a hostile server wanting the plaintext could simply answer `404`.

- Re-vendored `CONTRACT.md` at **1.29** and `openapi.json` at
  **1.0.0-alpha40**, byte-identical to the server repository's `sdks/`.

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so `src/opaque.c` is a `dlopen`/`dlsym` binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam-opaque release page. It is
  resolved at RUN time, so a consumer who never uses OPAQUE needs nothing extra
  at build time and `axiam_opaque_available()` can honestly answer 0. Put the
  library on the loader path or point `AXIAM_OPAQUE_LIBRARY` at it.

- **Your OpenSSL version no longer decides which tenants work.** Argon2id
  arrives as an `EVP_KDF` only in OpenSSL 3.2, so the SRP path had to refuse a
  default-configured (`argon2id`) tenant on anything older — operators either
  upgraded OpenSSL or weakened the tenant to `pbkdf2_sha256`. Key stretching now
  happens inside the native library, so OpenSSL 1.1.1 serves every tenant and
  `axiam_srp_argon2_available()` has no successor.

- `axiam_opaque_enrollment()` takes a client and performs I/O — one
  `register/start` round trip — where `axiam_srp_enrollment()` was pure. OPAQUE's
  envelope is sealed under the server's oblivious PRF, so there is no offline
  computation that produces a valid record. It also loses the `identity`
  argument: a record binds to a credential identifier the server chooses, so
  passing an email where a username was wanted can no longer produce an unusable
  credential, and **renaming a user no longer invalidates it**.

- `${CMAKE_DL_LIBS}` added to the link line (empty on glibc ≥ 2.34).

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- **BREAKING** — SRP-6a. `axiam_login_srp()`, `axiam_srp_enrollment()`,
  `axiam_srp_available()`, `axiam_srp_argon2_available()`,
  `include/axiam/srp.h`, `src/srp.c` and `srp-test-vectors.json` are all gone.
  AXIAM's server-side SRP endpoints are removed in the same release, so keeping
  the client would leave a function that only ever returns 404.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#34)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#33)

## [1.0.0-alpha27] - 2026-08-17

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor CONTRACT.md 1.22 and openapi.json from the server repo
- Drive the SDK's allocation-failure arms, and fix two wild frees they exposed

## [1.0.0-alpha25] - 2026-08-16

### Added

- Subject_token_type is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §12, §12.7, §14 and §15 — the ported deferral (contract 1.11) (#20)
- §20.3 — emit a UMA challenge from the §11 guard (#19)
- §20 UMA 2.0 — Protection API and ticket grant (#18)
- §16 retry, §17 decision memo, §18 close(), §19 telemetry (D5)
- §11 rule 9 decision reason codes; contract 1.7 re-sync (D6) (#16)
- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `axiam_jwt_verify_certificate_binding(claims_json, presented_thumbprint, err)` — the
    rule, applied to the claims `axiam_jwt_verify()` handed back.
  - `axiam_certificate_thumbprint_s256(der, der_len)` — RFC 8705 §3.1 `x5t#S256`:
    base64url, **unpadded**, SHA-256 over the DER certificate. Feed it
    `SSL_get_peer_certificate()` + `i2d_X509()`. Returns a heap string; `free()` it.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `axiam_jwt_verify()` deliberately does **not** apply rule 9: it has no transport to ask
  for a peer certificate. A resource server accepting bound tokens must call both. The
  thumbprint must come from the transport, never from a caller-settable header. A `cnf`
  naming an unimplemented method is **rejected**, never read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `axiam_token_exchange()` can now exchange a token
  minted by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token
  scoped to what the resolved AXIAM user may actually do. No new operation: the same call, plus
  `axiam_token_exchange_params_t::subject_token_type` and the new `AXIAM_TOKEN_TYPE_JWT` macro
  alongside `AXIAM_TOKEN_TYPE_ACCESS_TOKEN`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and a
  wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. NULL still sends `…:access_token`, so every existing caller is unaffected; a
  JWT-shaped subject token does **not** change what is sent, which is asserted by a test.

  The new member is **last** in the struct, so no existing member moved and a zero-initialised
  `params` struct keeps behaving exactly as before.

  Also asserted: an `actor_token` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as a
  different type; the one normative description — `the subject token's issuer is not configured
  for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your token* — reaches
  `err.message` intact; and nothing re-exchanges an exchanged token, which both server paths
  refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.11 → 1.12 plus
  §15.7), which also brings contract 1.12's `/oauth2/*` error rows dispatching on the `error`
  field at any status, and the `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§12 OIDC relying party, §12.7 logout, §14 device grant, §15 token exchange —
  the contract-1.11 port.** These four were deferred in this SDK through
  contract 1.10; [§12.6](CONTRACT.md) reverses that and they ship together.

  `axiam_oidc_discover/begin/exchange/refresh`, `axiam_login_client_credentials`,
  `axiam_introspect`, `axiam_revoke`, `axiam_sso_start/complete`;
  `axiam_logout_url` and `axiam_verify_logout_token`;
  `axiam_device_authorize/poll/login`; `axiam_token_exchange`. All in the new
  `axiam/oidc.h`.

  The deferral was written from persona — this is a device- and IoT-oriented
  SDK and the browser-redirect flow has no natural home in it — which covered
  `oidc_begin` and `oidc_exchange` and none of the other seven operations.
  §14 exists *because* a device cannot show a browser, and §20 had already
  given this SDK a `/oauth2/token` call, so by 1.10 it was speaking OAuth2 at
  the token endpoint without §12's discovery cache or ID-token validation. The
  port removes a divergence rather than adding one.

  What the surface deliberately does not do: it stores no `state`, `nonce` or
  `code_verifier` (§12.3 rule 1 — the caller keeps them, and the `redirect_uri`
  too); it has no way to skip ID-token validation, and §12.4 rule 7's
  all-or-nothing discard means a bad `id_token` takes the access and refresh
  tokens with it; it adopts no token as the client's own credential; and it
  does not retry a grant whose credential is single-use (§16.2).

- **`axiam_sensitive_reveal()` — §7 rule 3's single explicit accessor**, now
  public. §12 returns tokens *to* the caller, and a wrapper a §12 caller can
  never read makes §12 unusable; contract 1.11's §7 table changes the C row to
  say so. `axiam_sensitive_to_string()` is unchanged and still answers
  `"[SENSITIVE]"` whatever the content.

- **`axiam_error_t::id_token_reason`** — the §12.3 rule 3 closed seven-value
  vocabulary (`invalid_alg`, `unknown_kid`, `invalid_signature`,
  `invalid_issuer`, `invalid_audience`, `token_expired`, `nonce_mismatch`).
  A second field rather than a reuse of `oauth_error`: the two carry different
  vocabularies from different clauses, and §14.2's terminal `expired_token` is
  nearly a homograph of §12.4 rule 5's `token_expired`.

- **Config:** `axiam_client_config_set_oidc_client_id`,
  `_set_oidc_client_secret`, `_set_oidc_discovery_ttl` (raised to the
  5-minute floor), `_set_oidc_clock_skew` (clamped down to 60 s, never up).

- **Examples:** `oidc_login.c`, `device_login.c`, `token_exchange.c`.

- **§20.3 challenge emission from the §11 guard.** `axiam_require_access_uma()` takes an
  `axiam_uma_challenger_t` (realm, `as_uri`, PAT) and an out-parameter; on a denial it mints a
  permission ticket for the action that was refused and writes the formatted
  `WWW-Authenticate: UMA` value there for the caller to send and free.

  It is a **separate entry point** rather than a change to `axiam_require_access()` because
  emitting a challenge means minting a credential: a guard that did it by default would turn
  every unauthorized request into a Protection API call, which is a denial-of-service amplifier
  pointed at your own authorization server. An allow mints nothing, and neither does a NULL or
  half-configured challenger. And a **minting failure is not an escalation** — an expired PAT or
  an unreachable Protection API still yields `AXIAM_GUARD_DENIED` with the out-parameter left
  NULL, never a 503 and never an allow. Both are asserted by counting Protection API calls.

  Internally both entry points share one body, so the two cannot drift on the outcome mapping.
  The requested UMA scope is the AXIAM *action*, so the ticket asks for exactly the authority
  just refused and the engine's deny rules keep applying to whatever RPT comes back.

  Paired with the new `examples/uma_resource_server.c` and `examples/uma_client.c`, which run
  both halves — including the trust decision §20.3 keeps in the caller's hands rather than
  auto-exchanging against whatever host a 403 named.

### Changed

- Widen the branch-coverage margin above the 80% floor
- Point at CONTRACT.md §22.11, the deferred reactor runtime (#28)
- Re-vendor CONTRACT.md 1.19 and openapi.json from main (R5.8) (#27)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#25)
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Make the §9 single-flight tests wait for arrivals, not a clock
- Cover the empty subject_token_type branch (§15.7)
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **README now points at CONTRACT.md §22.11 (the deferred reactor runtime).**
  §22.11 carries a SHOULD that these READMEs point at it "so an integrator finds
  the wire chapter rather than concluding reactors are unavailable" — this SDK
  ships no `reactor_serve`, but §22.1–§22.8 binds a hand-rolled integrator on it
  in full, and the §22.13 vectors are the conformance surface. Documentation
  only: no code change, and **no §22 conformance claim** — §22.11's MUST NOT
  forbids claiming the chapter while shipping no runtime, and the conformance
  statement is untouched.

- **Re-vendored `CONTRACT.md` (1.17 → 1.19) and `openapi.json` from
  `ilpanich/axiam@main`.** The vendored copies had drifted; both are now
  byte-identical to the upstream artifacts. **No code change** — nothing in
  1.18 or 1.19 binds this SDK's implemented surface.
  - **§22 Reactors — AMQP extension actors (contract 1.18).** A new chapter
    describing external allow/deny/mutate actors on the AMQP bus. [§22.11](CONTRACT.md)
    defers the *runtime helper* (`reactor_serve`) in Swift, C and C++ for the
    same reason [§8](CONTRACT.md) has never listed them among the SDKs that speak AMQP:
    there is no vendorable AMQP client for these targets. §22.1–§22.8 still
    bind a hand-rolled integrator in full. This SDK ships no reactor runtime
    and is exactly as conformant as it was under 1.17.
  - **SDK-Q10 closed (contract 1.19)** — the gRPC decision gains `reason`
    (field 4) and deprecates `deny_reason`, converging on the REST shape this
    SDK already speaks. This SDK is REST-only, so nothing moves:
    `axiam_check_result_t` already exposes exactly `allowed` + `reason_code` +
    `reason` and has never carried a `resource_type`, which is the shape
    [§11.2](CONTRACT.md) rule 9's amendment now makes canonical for both transports.
  - `openapi.json` picks up the X5.1 server surface (`dpop_bound_access_tokens`,
    `dpop_require_nonce`, `jwks`/`jwks_uri` on client registration,
    `private_key_jwt` as a client-auth method, `CnfClaim.jkt`) and the reactor
    registration health counters (`recent_timeout_count`, `recent_veto_count`).
    No paths added or removed, no schemas added or removed.
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `axiam_token_exchange_params_t::subject_token_type` is now
  required.** It shipped optional, defaulting to `…:access_token` when NULL. That satisfied
  §15.7's "never inspect the subject token" while leaving the rule it serves unenforced: an
  optional member with a default *is* a default the SDK applies whenever the caller says
  nothing. §15.1 now makes it required.

  C cannot demand a struct member at compile time, so the demand lands at the call: a NULL or
  empty `subject_token_type` returns `AXIAM_ERR_AUTH` **client-side, with no wire call**, with a
  message naming the member and both macros. A test covers NULL and `""` — the shape a
  zero-initialised params struct actually has — and asserts zero token calls.

  **Migration** — one line, naming what you were previously getting by silence:

  ```c
  axiam_token_exchange_params_t p = {0};
  p.subject_token      = subject;
  p.subject_token_type = AXIAM_TOKEN_TYPE_ACCESS_TOKEN;  /* <- add this */
  ```

  The member stays **last** in the struct, so nothing moved and a caller who does not recompile
  gets the loud client-side refusal rather than a silently different request.
- **The JWKS verifier now re-fetches once per cooldown window on an unknown
  `kid`** (§12.4 rule 2), instead of failing immediately against a warm cache.
  This fixes key rotation for the §10/§11 guards as well: previously a rotated
  key was unusable until the 300-second cache TTL expired. The window (60 s)
  bounds the fetch amplification an attacker could otherwise drive by
  presenting forged `kid` values — "never re-fetch" and "always re-fetch" are
  both explicitly forbidden.

- `axiam_oidc_refresh` is governed by its own §9-conformant single-flight
  guard, keyed on the refresh token's digest. AXIAM rotates refresh tokens, so
  two threads redeeming one concurrently would produce a winner and an
  `invalid_grant` for a token that was good a millisecond earlier. Distinct
  tokens do not contend. §9 rule 5 permits this dedicated instance rather than
  reusing the §1 cookie-session guard, whose API compares an access token's
  freshness — a comparison with no meaning for a `refresh_token` grant.

### Fixed

- Refuse both-bound tokens; document the §21.7.3 declining posture (#26)
- **CONTRACT.md §10.1 rule 9 conjunction fix, and the §21.7.3 declining posture
  documented (contract 1.16).**

  A `cnf` naming **both** a certificate and a DPoP `jkt` was previously accepted
  on the matching certificate alone, ignoring the `jkt` entirely. Two named
  constraints are a **conjunction**, and this SDK declines §21.7.2 proof
  verification — so it can establish one half and must not answer for the whole.
  Such a token is now refused. The old behaviour would let a caller holding the
  certificate but **not** the DPoP key through a door the operator bolted twice.

  Pure `jkt`-bound tokens were already refused and remain so. The README now
  documents the declining posture, completing §21.7.3's three obligations
  (reject, document, test).

  Not a breaking change for certificate-only deployments: a token naming only
  `x5t#S256` behaves exactly as before, and an unbound token is still accepted
  with or without a certificate.
- **The §9 single-flight tests no longer bet on a clock.** Both burst tests spawned eight
  workers against a flight the fake transport delayed by 60 ms, then asserted `token_calls == 1`
  — that the last worker joined the flight the first one opened. The `pthread_barrier` already
  guaranteed all eight were *running*; what no fixed delay can guarantee is that they have
  reached the *guard* before the leader finishes. Under valgrind, or on a runner with fewer
  cores than threads, the leader returns first and a follower opens a second flight — a failure
  that says nothing about the guard.

  The leader now waits for arrivals instead: each worker bumps `gate_arrived` on its way into
  `axiam_oidc_refresh`, and the transport holds the leader until `gate_expect` workers have
  entered. The 60 ms delay stays as slack for a worker that has entered but not yet parked.
  Nothing weakens: if the guard were broken the followers would reach the transport and
  `token_calls` would say so; a late arrival finds the count satisfied, so nothing deadlocks;
  and the wait is bounded at 10 s so a real regression fails the assertion rather than hanging.

  Ported from the same fix in the C++ SDK (`ilpanich/axiam-cplusplus-sdk#21`), where this
  surfaced as a CI failure. It had not yet bitten here — which is the reason to fix it now
  rather than after it does. Verified with 4/4 clean runs of `test_oidc_singleflight` under
  valgrind pinned to a single core with `taskset`.

### Notes

- Coverage after this change: **96.3% line, 80.2% branch** against gates of 96
  and 80. Both pass, but with materially less headroom than the pre-port
  figures the `coverage.yml` comments were written against — this subsystem
  checks every allocation, and those guards are one-sided by construction.
  Worth knowing before the next change lands on the wrong side of the line.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Conform local token verification to CONTRACT §10.1
- **UMA 2.0 — Protection API and ticket grant (CONTRACT §20).** New `axiam/uma.h`:
  `axiam_uma_discover`, `axiam_uma_register_resource`, `axiam_uma_read_resource`,
  `axiam_uma_update_resource`, `axiam_uma_delete_resource`, `axiam_uma_list_resources`,
  `axiam_uma_request_ticket`, `axiam_uma_exchange_ticket`, and the two local challenge
  helpers `axiam_uma_parse_challenge` / `axiam_uma_challenge_header`. Every out-parameter
  that carries heap memory has a matching `_dispose`/`_free`, and each is safe on a zeroed
  struct so a caller can dispose unconditionally on the error path.

  **This ships while §12 does not, and that is not an inconsistency.** §12.7, §14 and §15
  stay deferred because each needs an OIDC stack this SDK does not have. §20 does not: UMA
  carries its own discovery document, the Protection API is ordinary bearer-authenticated
  REST, and the ticket grant returns an opaque RPT with nothing to validate.

  The load-bearing rules, all asserted in `tests/test_uma.c`:

  - **`axiam_uma_exchange_ticket` is never retried** — not on `5xx`, not on a transport
    failure, not on `invalid_grant`. This is the one documented exception to §16, and a
    security rule rather than a performance one: the ticket is consumed *before* the
    exchange is evaluated, so a retry is a second redemption — the concurrency case whose
    measured residual `ilpanich/axiam#302` records.
  - **`axiam_uma_parse_challenge` performs no exchange.** The `as_uri` names an
    authorization server the caller has not chosen to trust.
  - **The RPT is never adopted**, and `axiam_uma_rpt_t` has no refresh-token member.
  - **`axiam_uma_update_resource` replaces the scope list rather than merging it** — no
    read-modify-write, so omitting a scope removes it.
  - **An absent PAT, ticket, `claim_token`, client secret, or a slug-only tenant is refused
    client-side**, with no wire call, so a request that could not have succeeded never
    spends a ticket.

  The grant's form body carries four secrets and is scrubbed with `axiam_secure_zero`
  before release (§7), rather than left in a freed heap block.

- **Bounded read-only retry (CONTRACT §16).** `check_access`, `can`,
  `batch_check` and the JWKS fetch now retry a transient failure: 3 attempts
  total, 200 ms base, 5 s cap, **full jitter** over `[0, backoff]`, and
  `Retry-After` honored as a **floor** — it can lengthen a wait, never shorten
  one, so a `Retry-After: 0` cannot defeat the backoff. On by default;
  `axiam_client_config_set_retry_enabled(cfg, 0)` gives exactly one attempt for
  a caller who owns their own retry layer. The attempt cap, base and cap are
  deliberately **not** settable: §16.1 permits lowering or disabling, never
  raising, and a caller who can raise them turns one client into the herd a
  backoff exists to prevent.

  Eligibility is "changes no server state", **not** "is a `GET`". The
  authorization check is a `POST` with a body and is the operation this policy
  exists for; `login`, `verify_mfa`, `logout` and `refresh` are never retried,
  both because they change state and because their credentials are single-use.
  `tests/test_d5_conformance.c` asserts that a `503` on `login` still makes
  exactly one request on the wire — the case that catches a retry wired at the
  transport layer instead of the operation layer.

- **Client-side decision memo (CONTRACT §17).** `axiam_client_config_set_decision_memo_ttl`
  enables a bounded, TTL-clamped cache of authorization decisions. **Disabled by
  default**, and `0` means disabled rather than "cache for zero milliseconds". A
  TTL above 5 s is clamped to 5 s rather than rejected, allows and denies are
  cached identically, `reason_code` comes back with the decision, failures are
  never cached, and any credential change clears it.

  **Read-your-own-writes is not guaranteed.** The staleness bound is the TTL in
  both directions — a grant just *added* can still read as denied for up to the
  TTL — which is the direction that surprises people and breaks silently.

- **Deterministic shutdown (CONTRACT §18).** `axiam_client_close()` releases the
  transport, the cookie jar and the JWKS cache, scrubs the CSRF token, and is
  idempotent. It issues **no request**: the server-side session deliberately
  outlives the client object, so a close that logged out would silently end
  every user's session on each deploy. A call on a closed client returns
  `AXIAM_ERR_NETWORK` with a message naming the cause rather than reconnecting
  or reading freed memory. `axiam_client_free()` calls it for you, so existing
  code needs no change.

- **Telemetry hooks (CONTRACT §19).** `axiam_client_config_set_telemetry_hook`
  installs a sink for `request_start`, `request_end`, `retry`, `refresh` and
  `config_clamped` events, so metrics can be wired without this library taking a
  dependency on any metrics package. One `request_start`/`request_end` pair per
  **attempt**, so a caller can count real wire calls from the events. Payloads
  cannot carry a token by construction: `axiam_telemetry_event_t` is a fixed
  struct with no free-form map, and carries the path *template* rather than a
  URL with ids substituted in.

- **Decision reason codes (CONTRACT §11 rule 9).** `axiam_check_result_t` gains
  an owned `reason_code` string, populated by `axiam_check_access`, `axiam_can`
  and every row of `axiam_batch_check`, with `AXIAM_REASON_CODE_ALLOWED`,
  `AXIAM_REASON_CODE_NO_GRANT` and `AXIAM_REASON_CODE_DENIED_BY_RULE` as
  comparison constants. The two refusals are both `allowed == 0` but mean
  opposite things to the user — *ask an admin* versus *an admin already
  decided* — and an application that cannot tell them apart sends people to
  raise tickets that will be refused.

  Deliberately a `char *` and not an enum: §11 rule 9 requires an unrecognised
  code be surfaced verbatim, so a server that adds a fourth code must not become
  a decode failure in every deployed client. A server that omits the field
  yields `NULL` (absent, not an error), and the allow/deny outcome is carried by
  `allowed` alone. Guard behaviour is unchanged — `axiam_require_access` still
  returns `AXIAM_GUARD_DENIED` (403) for both refusals — which
  `tests/test_reason_code.c` asserts alongside the reporting half.

- **ASan+UBSan and valgrind CI job (§13.4 observation 10 / §12.6.1).** `OBS-4`
  was a signed-integer overflow — undefined behaviour on the **token-decode
  path** — that survived three security passes because neither C repository had
  a sanitizer leg: the only jobs were gcc/clang builds plus coverage, and UB is
  exactly what an ordinary build does not report. The new job runs the full
  suite under ASan+UBSan with `-fno-sanitize-recover=all` (so a UBSan diagnostic
  aborts rather than printing and letting the run stay green) and then sweeps
  every test binary under valgrind with `--error-exitcode=9 --leak-check=full`.
  Verified locally before wiring: 23/23 tests pass under the sanitizers, and the
  valgrind sweep reports 0 errors and 0 definite leaks.
- **T-145 / CONTRACT §13 — webhook signature verification.** New `axiam/webhook.h`:
  `axiam_webhook_verify()`, `axiam_webhook_verify_at()` (a `now` seam for tests) and
  `axiam_webhook_verify_headers()` (which also yields the event type and the
  `X-Axiam-Delivery` dedup key). HMAC-SHA256 over `<timestamp>.<raw_body>`,
  constant-time comparison over the decoded MAC bytes (explicit volatile
  accumulator — no `memcmp`, no early return), two-sided 300s freshness window,
  typed statuses that never carry the expected signature.
- `axiam_jwt_verify_ex()` with the `AXIAM_JWT_VERIFY_*` policy flags, for callers
  that deliberately want a weaker check than the strict default.
- `axiam_verify_mfa_sensitive()`, which takes the Sensitive challenge token straight
  from `axiam_login_result_t`.

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#15)
- Device (mTLS) tokens now carry aud=axiam:m2m (#14)
- Service accounts can use login_client_credentials (#13)
- Add ASan+UBSan and valgrind gates (§13.4 observation 10 / §12.6.1) (#12)
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` (the server's `/uma2/*` surface).
- `axiam_error_t` gained `oauth_error[64]`, empty for every failure that is not an OAuth2
  protocol error. §20.4 requires dispatching on the body's `error` field rather than the
  HTTP status — `access_denied` answers `403` on the ticket grant where RFC 8628's answers
  `400` — so the code has to reach the caller. The contract models it as an
  `OAuthProtocolError` sub-type of the authentication error; C has no subtyping, so the
  kind stays `AXIAM_ERR_AUTH` and the code lands in the new field, leaving the §2 taxonomy
  at three kinds rather than gaining a fourth. **This changes `sizeof(axiam_error_t)`**, so
  callers must recompile; the struct is caller-allocated and pre-1.0, so no ABI promise is
  broken.

- **Re-vendored `CONTRACT.md` and `openapi.json`** from `ilpanich/axiam` at
  contract 1.7. Of the sections 1.7 adds, only §11 rule 9 is implemented here;
  §12.7 (logout), §14 (device grant) and §15 (token exchange) all build on a
  §12 OIDC relying-party layer this SDK does not have, and are recorded under
  Scope / follow-ups in the README rather than half-shipped.
- **Source-breaking:** `axiam_login_result_t.challenge_token` and `.setup_token` are
  now `axiam_sensitive_t *` instead of `char *`. Pass them to the new
  `axiam_verify_mfa_sensitive()`; `axiam_verify_mfa()` still accepts a raw string.
- **Behaviour-breaking:** a client used for route guarding must be configured with
  `axiam_client_config_set_tenant_id()` (the token's `tenant_id` claim is a UUID and
  a slug cannot be compared against it). A slug-only client that has not completed a
  login has no tenant binding available and refuses every token.
- **Behaviour-breaking (opt-in): configuring an expected issuer or audience tightens
  acceptance.** A client built with `axiam_client_config_set_expected_issuer()` or
  `..._set_expected_audience()` refuses tokens that previously passed — including
  tokens that carry no `iss`/`aud` claim at all, which fail closed rather than
  being treated as "nothing to check". Clients that set neither (the default)
  behave exactly as before. `AXIAM_JWT_VERIFY_STRICT`'s numeric value changed
  because it gained `AXIAM_JWT_VERIFY_ISSUER_AUDIENCE`; recompile against the new
  header rather than relying on a cached literal.
- Vendored `CONTRACT.md` re-synced with the new §13 (webhook signature verification)
  and §10.1 (minimum local-verification set).

### Fixed

- Enforce token lifetime and tenant binding, require https, wrap MFA tokens

### Security

- **SEC-071 (HIGH) — route guards no longer accept expired or cross-tenant tokens.**
  Local verification is now strict by default: `axiam_jwt_verify()` (and therefore
  `axiam_require_auth` / `axiam_require_access` / `axiam_require_role`) enforces the
  token lifetime — `exp` is mandatory, `nbf` is honoured when present, both with a
  60s `AXIAM_JWT_CLOCK_SKEW_SECS` allowance — and asserts that the `tenant_id` claim
  equals the client's configured tenant. The JWKS trust anchor is organization-wide,
  so a valid signature alone never implied the caller's tenant. Every new check fails
  **closed** (`AXIAM_ERR_AUTH` / HTTP 401), and the authorization server is no longer
  consulted for a token the guard should have refused.
- **CONTRACT §10.1 conformance — optional `iss` / `aud` pinning on local verification.**
  The §10.1 "minimum local-verification set" is now fully satisfied by
  `axiam_jwt_verify()` and the §10/§11 guards. Rules 1–4 and 7 (EdDSA `alg` pin
  before key lookup, mandatory numeric `exp`, `nbf` when present, asserted
  `tenant_id`, the named/bounded `AXIAM_JWT_CLOCK_SKEW_SECS`) were already
  enforced by SEC-071. Rules 5 and 6 are new: `axiam_client_config_set_expected_issuer()`
  and `axiam_client_config_set_expected_audience()` configure the expectations,
  and `AXIAM_JWT_VERIFY_STRICT` now also carries `AXIAM_JWT_VERIFY_ISSUER_AUDIENCE`.
  Both checks are **conditional** — an unset expectation (the default) means the
  claim is not checked, and no issuer is ever assumed. When one *is* configured,
  a token whose claim is absent, of the wrong JSON type, or different is refused
  with `AXIAM_ERR_AUTH` / HTTP 401. `aud` is matched against both the bare-string
  and the array-of-strings forms. A resource server guarding a user-facing API
  should set the audience to `axiam:user`.
- **SEC-073 — a plaintext `http://` base URL is refused at construction** (CONTRACT §6).
  `axiam_client_config_validate()` / `axiam_client_new()` now reject a non-`https`
  base URL, with a loopback exception (`localhost`, `127.0.0.1`, `::1`) for local
  development. There is no flag to disable the check for a routable host.
- **SEC-076 — MFA challenge/setup tokens are held behind `axiam_sensitive_t`** (§7):
  they render as `[SENSITIVE]` and their memory is zeroized on release. Login and
  MFA request bodies (which carry the password and the challenge token) are also
  scrubbed before being freed, and the Sensitive scrub now uses a volatile write
  the compiler may not elide.

### Notes

- **§13.4 observation 8 was mistaken; no change was needed.** It recorded that
  this SDK's §10.1 negative-test set "looks incomplete — `tests/test_jwt_claims.c`
  covers the `exp` cases but not evidently the rest". Auditing the file against
  the mandated list shows the set is **complete**, and each case is substantive
  rather than nominal: expired, absent `exp`, non-numeric `exp`, future `nbf`,
  malformed `nbf`, foreign tenant, absent `tenant_id`, `alg: none`, and an
  HS-signed token bearing the org's EdDSA `kid` — plus issuer and audience
  mismatches, which §10.1 requires only where the SDK supports that
  configuration. The tenant and `alg` cases additionally assert at all three
  guard entry points and that the authz server is never consulted.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6

## [1.0.0-alpha18] - 2026-07-24

### Changed

- C SDK branch coverage 70.9%→82.0% + real TLS/mTLS handshake test (#7)
- C SDK 90% → 98.8% + add gcovr regression gate (Phase D) (#6)

### Fixed

- Pin newest libcurl (8.21.0) to escape stale broken recipe revision
- Bump libcurl 8.6.0 -> 8.11.1 to unblock package-recipes CI

## [1.0.0-alpha16] - 2026-07-22

### Changed

- Adopt CONTRACT 1.3; defer gRPC get_user_info
- Adopt CONTRACT.md 1.3: the new gRPC-only `axiam_get_user_info` operation (CONTRACT §1.1) is
  documented as a deferred follow-up (this SDK ships no gRPC transport in v1) and the
  vendored contract copy is re-synced. Per §1.1 the REST `/oauth2/userinfo` endpoint is not substituted.

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Changed

- Add C examples, README badges, sync CONTRACT §5.1 (#4)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Make version string test resilient to pre-release suffix changes (#3)

## [1.0.0-alpha10] - 2026-07-18

### Added

- Initial greenfield C11 SDK for the AXIAM REST API.
- Client configuration (`axiam_client_config_t`) requiring a base URL and exactly
  one tenant identifier (slug or id) — no default tenant (CONTRACT §5).
- Canonical operations (CONTRACT §1): `axiam_login`, `axiam_verify_mfa`,
  `axiam_refresh`, `axiam_logout`, `axiam_check_access`, `axiam_can`,
  `axiam_batch_check`, with `(action, resource[, scope])` argument order.
- Error taxonomy `axiam_error_t` / `axiam_error_kind_t` with the three kinds
  `AXIAM_ERR_AUTH` / `AXIAM_ERR_AUTHZ` / `AXIAM_ERR_NETWORK` and the HTTP-status
  mapping (CONTRACT §2); messages never carry token material.
- Automatic CSRF forwarding: capture `X-CSRF-Token` from responses, echo on
  state-changing requests (CONTRACT §3).
- Per-client in-memory libcurl cookie engine (CONTRACT §4).
- `X-Tenant-ID` injected on every request (CONTRACT §5).
- Strict TLS always on, custom CA (PEM) as the only escape hatch (CONTRACT §6);
  in-memory client-certificate mTLS via PEM cert + key blobs (CONTRACT §6.1).
- Opaque `axiam_sensitive_t` with `[SENSITIVE]` rendering and no raw getter;
  mTLS private key held behind it (CONTRACT §7).
- Single-flight refresh guard using `pthread_mutex_t` + condition variable, with
  a concurrency test asserting exactly one refresh under load (CONTRACT §9).
- Framework-agnostic route guard `axiam_require_auth` and declarative helpers
  `axiam_require_access` / `axiam_require_role` plus `AXIAM_REQUIRE_*` macros
  (CONTRACT §10, §11), composing on top of JWKS verification.
- JWKS fetch + EdDSA/Ed25519 JWT verification (OpenSSL `EVP_DigestVerify`), 300s
  cache, non-EdDSA algorithms rejected before key lookup, `exp` not checked.
- Function-pointer HTTP transport seam (`axiam_transport_fn`) for testability;
  default libcurl implementation.
- CMake build producing static and shared `axiam` libraries, install rules,
  package config, and a CPack `.tar.gz`; vcpkg overlay port and Conan recipe.
- CI: build (gcc + clang), CTest, TLS-bypass grep gate, recipe validation,
  tag-on-main gate, release upload; Doxygen Pages; gcov/lcov → Coveralls.

### Changed

- Resolve tenant_id/org_id from access-token claim for the refresh body (#2)
- Publish API docs to gh-pages branch

### Deferred

- gRPC transport and §8 AMQP HMAC consumer are out of scope for v1.0.
