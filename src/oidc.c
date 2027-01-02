/*
 * AXIAM C SDK — the nine §12 relying-party operations, plus the discovery cache
 * and PKCE construction they share.
 *
 * See include/axiam/oidc.h for the design notes and for why contract 1.11
 * un-deferred this section here. Three things are worth repeating where the
 * code lives:
 *
 *  - axiam_oidc_begin() touches NO network and does not acquire the transport
 *    (§12.6). It allocates a URL and a verifier the caller frees.
 *  - The five tenant-scoped operations refuse a slug CLIENT-SIDE, with no wire
 *    call (§12.3 rule 4). Sending a slug where the server wants a UUID would
 *    fail anyway; refusing here is about not making the caller read a server
 *    error to learn something the SDK already knew.
 *  - Nothing here adopts a token. Every operation returns one; the client's own
 *    credential is untouched.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "cJSON.h"
#include "oidc_internal.h"

#define PATH_OIDC_DISCOVERY "/.well-known/openid-configuration"
#define PATH_SSO_START      "/api/v1/auth/federation/oidc/start"
#define PATH_SSO_COMPLETE   "/api/v1/auth/federation/oidc/callback"
#define PATH_SSO_PROVIDERS  "/api/v1/auth/federation/providers"
#define PATH_SSO_OAUTH2_START    "/api/v1/auth/federation/oauth2/start"
#define PATH_SSO_OAUTH2_CALLBACK "/api/v1/auth/federation/oauth2/callback"
#define PATH_SSO_HANDOFF         "/api/v1/auth/federation/handoff"

#define FORM_CONTENT_TYPE "application/x-www-form-urlencoded"

/* ------------------------------------------------------------------ */
/* Form bodies                                                        */
/* ------------------------------------------------------------------ */

void oidc_form_init(oidc_form_t *f) {
    memset(f, 0, sizeof(*f));
    f->cap = 512;
    f->buf = malloc(f->cap);
    if (!f->buf) { f->failed = 1; return; }
    f->buf[0] = '\0';
}

static int form_reserve(oidc_form_t *f, size_t extra) {
    if (f->failed) return 0;
    if (f->len + extra + 1 <= f->cap) return 1;
    size_t cap = f->cap;
    while (cap < f->len + extra + 1) cap *= 2;
    char *grown = realloc(f->buf, cap);
    if (!grown) { f->failed = 1; return 0; }
    f->buf = grown;
    f->cap = cap;
    return 1;
}

/* Percent-encode into the buffer, RFC 3986 unreserved set only. */
static void form_append_encoded(oidc_form_t *f, const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; s && s[i]; i++) {
        unsigned char ch = (unsigned char)s[i];
        int unreserved = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                         (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' ||
                         ch == '_' || ch == '~';
        if (!form_reserve(f, 3)) return;
        if (unreserved) {
            f->buf[f->len++] = (char)ch;
        } else {
            f->buf[f->len++] = '%';
            f->buf[f->len++] = hex[ch >> 4];
            f->buf[f->len++] = hex[ch & 0xF];
        }
        f->buf[f->len] = '\0';
    }
}

void oidc_form_add(oidc_form_t *f, const char *key, const char *value) {
    /* §12.1: "MUST omit (rather than send empty/null) any optional field the
     * caller did not supply". Every optional field in this file routes through
     * here, so the rule is enforced in one place rather than at each call. */
    if (!value || !value[0]) return;
    if (f->failed) return;
    if (f->len > 0) {
        if (!form_reserve(f, 1)) return;
        f->buf[f->len++] = '&';
        f->buf[f->len] = '\0';
    }
    form_append_encoded(f, key);
    if (!form_reserve(f, 1)) return;
    f->buf[f->len++] = '=';
    f->buf[f->len] = '\0';
    form_append_encoded(f, value);
}

void oidc_form_dispose(oidc_form_t *f) {
    if (!f || !f->buf) return;
    /* A form body routinely carries a client secret, a refresh token or an
     * authorization code. Scrub before release rather than leaving them in a
     * freed heap block (§7). */
    axiam_secure_zero(f->buf, f->cap);
    free(f->buf);
    memset(f, 0, sizeof(*f));
}

/* ------------------------------------------------------------------ */
/* Guards and small helpers                                           */
/* ------------------------------------------------------------------ */

int oidc_client_unusable(axiam_client_t *c, axiam_error_t *err) {
    if (!c) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return 1;
    }
    pthread_mutex_lock(&c->state_mtx);
    int closed = c->closed;
    pthread_mutex_unlock(&c->state_mtx);
    if (closed) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "client is closed (CONTRACT.md §18.1 rule 4)");
        return 1;
    }
    return 0;
}

int oidc_is_uuid(const char *s) {
    if (!s) return 0;
    static const int groups[] = {8, 4, 4, 4, 12};
    size_t at = 0;
    for (int g = 0; g < 5; g++) {
        for (int i = 0; i < groups[g]; i++) {
            char ch = s[at++];
            int hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                      (ch >= 'A' && ch <= 'F');
            if (!hex) return 0;
        }
        if (g < 4) {
            if (s[at] != '-') return 0;
            at++;
        }
    }
    return s[at] == '\0';
}

const char *oidc_require_tenant_uuid(axiam_client_t *c, const char *explicit_id,
                                     const char *operation, axiam_error_t *err) {
    const char *tenant = (explicit_id && explicit_id[0]) ? explicit_id : c->cfg->tenant_id;
    if (oidc_is_uuid(tenant)) return tenant;
    /*
     * §12.3 rule 4 and §12.1 note 2's "a slug-only client cannot call five of
     * the nine operations". The header and the query parameter legitimately
     * disagree in FORM — X-Tenant-ID carries whatever the client was built
     * with, which may be a slug, while `?tenant_id=` requires a UUID — but a
     * slug is never a valid substitute in the query parameter, and sending one
     * is what this refuses. The remedy is in the message because an operator
     * hitting this needs to know it is a construction choice, not an outage.
     */
    char msg[224];
    snprintf(msg, sizeof(msg),
             "%s requires a tenant_id UUID for the /oauth2 query parameter; this "
             "client has only a tenant slug and a slug is never a substitute "
             "(§12.3 rule 4). Construct the client with tenant_id, or pass one "
             "per call.",
             operation);
    axiam_error_set(err, AXIAM_ERR_AUTH, 0, msg);
    return NULL;
}

const char *oidc_require_client_id(axiam_client_t *c, const char *operation,
                                   axiam_error_t *err) {
    const char *id = c->cfg->oidc_client_id;
    if (id && id[0]) return id;
    char msg[192];
    snprintf(msg, sizeof(msg),
             "%s requires an OIDC client_id; set it with "
             "axiam_client_config_set_oidc_client_id() (§12.1: it is "
             "configuration, not a per-call argument)",
             operation);
    /* §12.1: fail fast with NO wire call. A missing client registration is a
     * deployment mistake, not an authentication outcome. */
    axiam_error_set(err, AXIAM_ERR_AUTH, 0, msg);
    return NULL;
}

const char *oidc_require_client_secret(axiam_client_t *c, const char *operation,
                                       axiam_error_t *err) {
    const char *secret = axiam_sensitive_reveal(c->cfg->oidc_client_secret);
    if (secret && secret[0]) return secret;
    char msg[192];
    snprintf(msg, sizeof(msg),
             "%s is a confidential-client operation and requires an OIDC "
             "client_secret; a public client cannot call it (§12.1 rule 4)",
             operation);
    axiam_error_set(err, AXIAM_ERR_AUTH, 0, msg);
    return NULL;
}

/*
 * Whether this client presents a §6.1 mTLS client certificate, and so whether
 * CONTRACT.md §21.3 rule 2 applies to the calls it makes.
 *
 * The identity is configured once and presented on every request, so "is this
 * call going over mutual TLS" has a whole-client answer here rather than a
 * per-call one.
 */
int oidc_presents_client_certificate(const axiam_client_t *client) {
    return client && client->cfg && client->cfg->client_cert_pem &&
           client->cfg->client_cert_pem[0];
}

/*
 * The endpoint a call should use, preferring its RFC 8705 §5 alias when this
 * client presents a §6.1 certificate (§21.3 rule 2).
 *
 * Three things this deliberately does NOT do, each of them a documented way to
 * get rule 2 wrong:
 *
 *   - An absent `mtls_endpoint_aliases` is never an error. It means "no
 *     separate mTLS host", not "mTLS unsupported" — a deployment running
 *     `client_auth = optional` on one listener serves both populations at the
 *     conventional endpoints and correctly publishes nothing.
 *   - `alias` is always a member of axiam_mtls_endpoint_aliases_t, which
 *     carries only the seven aliasable endpoints, so `authorization_endpoint`,
 *     `end_session_endpoint` and `jwks_uri` have nothing to pass here: they are
 *     front-channel or public, and an mTLS host would raise a
 *     certificate-chooser dialog in the user's browser.
 *   - `issuer` is untouched. It is an identifier, not an endpoint, and §12.4
 *     rule 3 still compares a token's `iss` against `config->issuer` by exact
 *     string — including for a token minted at an alias endpoint.
 *
 * A NULL result for a conditionally-advertised endpoint still means "this
 * server does not support the feature" — the caller raises that, and never
 * concatenates a URL onto the issuer.
 */
/* §6 (contract 1.77): a discovered endpoint is judged by itself, before the first request to
 * it; the refusal names the document member. AXIAM_ERR_AUTH, as for every other value of the
 * document this client cannot use (a network error would be retried). */
static axiam_error_kind_t require_https(const char *endpoint, const char *member,
                                        axiam_error_t *err) {
    if (!endpoint || !endpoint[0] || axiam_url_is_secure(endpoint)) return AXIAM_OK;
    char message[192];
    snprintf(message, sizeof message,
             "the discovery document's %s is not an https URL; no request was sent "
             "(CONTRACT.md \xc2\xa7" "6)",
             member);
    axiam_error_set(err, AXIAM_ERR_AUTH, 0, message);
    return AXIAM_ERR_AUTH;
}

static const char *endpoint_member(const axiam_oidc_config_t *config, const char *top_level) {
    if (top_level == config->token_endpoint) return "token_endpoint";
    if (top_level == config->introspection_endpoint) return "introspection_endpoint";
    if (top_level == config->revocation_endpoint) return "revocation_endpoint";
    if (top_level == config->device_authorization_endpoint) return "device_authorization_endpoint";
    if (top_level == config->pushed_authorization_request_endpoint)
        return "pushed_authorization_request_endpoint";
    if (top_level == config->backchannel_authentication_endpoint)
        return "backchannel_authentication_endpoint";
    return "endpoint";
}

axiam_error_kind_t oidc_preferred_endpoint(const axiam_client_t *client,
                                           const axiam_oidc_config_t *config, const char *alias,
                                           const char *top_level, const char **out_endpoint,
                                           axiam_error_t *err) {
    if (oidc_presents_client_certificate(client) && config->has_mtls_endpoint_aliases && alias &&
        alias[0]) {
        axiam_error_kind_t refused = oidc_assert_usable_mtls_alias(alias, top_level, err);
        if (refused != AXIAM_OK) {
            *out_endpoint = NULL;
            return refused;
        }
        refused = require_https(alias, "mtls_endpoint_aliases member", err);
        *out_endpoint = refused == AXIAM_OK ? alias : NULL;
        return refused;
    }
    axiam_error_kind_t refused =
        require_https(top_level, endpoint_member(config, top_level), err);
    *out_endpoint = refused == AXIAM_OK ? top_level : NULL;
    return refused;
}

/* The scheme of `url`, as a length-delimited slice of `url` itself, or NULL
 * when there is no `://`. Not lowercased and not copied: the two callers below
 * only ever compare it, and a malloc on a validation path is a failure mode the
 * validation does not need. */
static const char *url_scheme(const char *url, size_t *out_len) {
    const char *sep = strstr(url, "://");
    if (!sep || sep == url) return NULL;
    *out_len = (size_t)(sep - url);
    return url;
}

static int scheme_is(const char *scheme, size_t len, const char *want) {
    return scheme && len == strlen(want) && strncasecmp(scheme, want, len) == 0;
}

/*
 * Refuse an `mtls_endpoint_aliases` entry that cannot carry a client
 * certificate (CONTRACT.md §21.3.1 vector C, contract 1.43).
 *
 * Falling back to the top-level endpoint looks like the safe answer and is the
 * dangerous one: the caller asked to authenticate with a certificate, the
 * operator published something unusable, and sending the certificate to the
 * front-channel host authenticates nothing while appearing to work.
 *
 * Two defects, each a refusal on its own:
 *
 *   - NOT AN ABSOLUTE URL. A relative alias resolves against nothing the client
 *     holds, and the base that might seem obvious — the issuer's host — is
 *     precisely the host the alias exists to name a different one from.
 *   - A SCHEME WEAKER THAN THE ENDPOINT IT REPLACES. An alias substitutes for
 *     exactly one top-level endpoint, so that is what it is compared against:
 *     https -> http is a downgrade, while http -> http is a development
 *     deployment, which AXIAM's own build_mtls_aliases supports and this
 *     suite's harness is.
 *
 * The refusal is AXIAM_ERR_AUTH, matching every other "the discovery document
 * advertises something this client cannot use" in this file. It also matters
 * operationally: §16.3 retries AXIAM_ERR_NETWORK and only that, so the other
 * choice would have attempted a permanent, deterministic misconfiguration three
 * times and reported it as transient.
 */
axiam_error_kind_t oidc_assert_usable_mtls_alias(const char *alias, const char *replaces,
                                                 axiam_error_t *err) {
    size_t scheme_len = 0;
    const char *scheme = url_scheme(alias, &scheme_len);
    /* An absolute URL is scheme://authority — a `://` with something before it
     * AND something after it. "https://" alone names no host. */
    if (!scheme || !alias[scheme_len + 3]) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "mtls_endpoint_aliases publishes a value that is not an absolute URL. "
                        "Refusing rather than falling back to the top-level endpoint: this call "
                        "presents a client certificate, and sending it to the front-channel host "
                        "would authenticate nothing while appearing to work "
                        "(CONTRACT.md §21.3.1 vector C)");
        return AXIAM_ERR_AUTH;
    }
    size_t replaced_len = 0;
    const char *replaced_scheme = replaces ? url_scheme(replaces, &replaced_len) : NULL;
    if (scheme_is(replaced_scheme, replaced_len, "https") && !scheme_is(scheme, scheme_len, "https")) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "mtls_endpoint_aliases publishes a cleartext alias in place of an https "
                        "endpoint. That is a downgrade, and mutual TLS over cleartext is a "
                        "contradiction; refusing rather than falling back to the top-level "
                        "endpoint (CONTRACT.md §21.3.1 vector C)");
        return AXIAM_ERR_AUTH;
    }
    return AXIAM_OK;
}

/*
 * True when one `&`-delimited query segment IS the tenant_id parameter —
 * `tenant_id=...`, or the valueless `tenant_id`. Length-bounded rather than
 * strncmp-only so that `tenant_idx=1`, a perfectly legal unrelated parameter,
 * survives.
 */
static int query_pair_is_tenant_id(const char *pair, size_t len) {
    return len >= 9 && strncmp(pair, "tenant_id", 9) == 0 && (len == 9 || pair[9] == '=');
}

/*
 * The endpoint URL with exactly one `tenant_id` on it: the resolved one.
 *
 * REPLACE, NEVER APPEND (contract 1.42). AXIAM's discovery document publishes
 * the tenant INSIDE the advertised token / revocation / introspection /
 * device-authorization / PAR / end-session URLs whenever the discovery request
 * named a tenant or the deployment sets `oauth2_default_tenant_id`. An SDK that
 * appends its own therefore sends `?tenant_id=A&tenant_id=B`, and which of the
 * two the server reads is not something a client should be betting on.
 *
 * Every OTHER query parameter the endpoint carried is preserved byte-for-byte,
 * in its original order: RFC 6749 §3.1/§3.2 require a client to retain the
 * endpoint's own query component, and re-encoding a value the server wrote is
 * how a correctly-escaped parameter becomes a differently-escaped one.
 *
 * The RESOLVED value wins a disagreement. It is the tenant the caller and the
 * session actually authenticated against, and a deterministic override beats a
 * silent mismatch between two tenants in one URL.
 *
 * No fragment handling: RFC 6749 §3.1 forbids a fragment component on these
 * endpoints, so there is none to preserve.
 */
char *oidc_endpoint_with_tenant(const char *endpoint, const char *tenant_uuid) {
    if (!endpoint || !tenant_uuid) return NULL;
    /* Written into the query unencoded, which is only sound for the one shape
     * §12.3 rule 4 allows here. Every caller resolves a UUID first; this keeps
     * a future one from appending anything else. */
    if (!oidc_is_uuid(tenant_uuid)) return NULL;

    const char *q = strchr(endpoint, '?');
    size_t base_len = q ? (size_t)(q - endpoint) : strlen(endpoint);
    const char *query = q ? q + 1 : "";

    /* Worst case is "every existing pair kept": that costs the query's own
     * bytes plus one separator, which strlen(endpoint) + 16 already covers. */
    size_t n = strlen(endpoint) + strlen(tenant_uuid) + 16;
    char *url = malloc(n);
    if (!url) return NULL;

    memcpy(url, endpoint, base_len);
    size_t at = base_len;
    url[at++] = '?';

    for (const char *p = query; *p;) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (!query_pair_is_tenant_id(p, len)) {
            memcpy(url + at, p, len);
            at += len;
            url[at++] = '&';
        }
        p = amp ? amp + 1 : p + len;
    }

    /* §12.1 note 2: tenant_id is a QUERY parameter and never a body field —
     * TokenRequest, IntrospectRequest and RevokeRequest have no such property. */
    snprintf(url + at, n - at, "tenant_id=%s", tenant_uuid);
    return url;
}

/*
 * Whether a discovered endpoint URL already names a tenant. §26.2 rule 2's
 * redirect builder needs this: it drops the endpoint's whole query, so it has
 * to know whether the server put a tenant there.
 */
int oidc_endpoint_names_tenant(const char *endpoint) {
    const char *q = endpoint ? strchr(endpoint, '?') : NULL;
    if (!q) return 0;
    for (const char *p = q + 1; *p;) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (query_pair_is_tenant_id(p, len)) return 1;
        p = amp ? amp + 1 : p + len;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Transport                                                          */
/* ------------------------------------------------------------------ */

/* One round trip against an absolute URL. §5 rule 2 is unconditional, so
 * X-Tenant-ID goes out here even on the /oauth2/ paths where the server reads
 * the tenant only from the query parameter and the header is inert. */
static int oidc_transport_jar(axiam_client_t *c, const char *method, const char *url,
                              const char *content_type, const char *body, int replayable,
                              int present_jar, axiam_http_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    axiam_kv_t *headers = NULL;
    headers = axiam_kv_append(headers, "X-Tenant-ID",
                              c->cfg->tenant_id && c->cfg->tenant_id[0]
                                  ? c->cfg->tenant_id : c->cfg->tenant_slug);
    headers = axiam_kv_append(headers, "Accept", "application/json");
    if (content_type) headers = axiam_kv_append(headers, "Content-Type", content_type);
    /* §12.1 note 8 and rule 3 (contract 1.63): no X-CSRF-Token is added, and an explicit empty
     * Cookie entry withholds the jar -- a cookie login's session cookies never ride an
     * /oauth2/ ... request (§6.1 rule 11; axiam_curl_transport() reads the entry as a signal).
     * §12.1 rule 12b (contract 1.66) is the exception: a federated start and its completion are
     * /api/v1/auth/federation/{*} requests that MUST go through the jar, which carries the
     * `axiam_fed_bind` browser-binding cookie from the one to the other. */
    if (!present_jar) headers = axiam_kv_append(headers, "Cookie", "");

    axiam_http_request_t req = {0};
    req.method = method;
    req.url = url;
    req.headers = headers;
    req.body = body;
    req.body_len = body ? strlen(body) : 0;
    req.replayable = replayable; /* §34.2 P11: 0 = a write never sent twice */

    int rc = axiam_client_exchange(c, &req, resp, 0);
    axiam_kv_free(headers);
    return rc;
}

static int oidc_transport_once(axiam_client_t *c, const char *method, const char *url,
                               const char *content_type, const char *body, int replayable,
                               axiam_http_response_t *resp) {
    return oidc_transport_jar(c, method, url, content_type, body, replayable, 0, resp);
}

int oidc_post(axiam_client_t *c, const char *url, const char *content_type,
              const char *body, int retryable, axiam_http_response_t *resp) {
    return oidc_post_ex(c, url, content_type, body, retryable, 0, resp);
}

int oidc_post_ex(axiam_client_t *c, const char *url, const char *content_type,
                 const char *body, int retryable, time_t deadline,
                 axiam_http_response_t *resp) {
    int budget = (retryable && c->retry_enabled) ? AXIAM_RETRY_MAX_ATTEMPTS : 1;

    /*
     * A local §16 loop rather than client.c's, because these endpoints come out
     * of the discovery document as ABSOLUTE urls and client.c's helper joins a
     * path onto the base URL. Same primitives, same table — §16.1's values are
     * in retry.c and neither loop can raise them.
     */
    unsigned long started_under = axiam_client_session_mark(c);
    int rc = -1;
    for (int attempt = 1; attempt <= budget; attempt++) {
        rc = oidc_transport_once(c, "POST", url, content_type, body, budget > 1, resp);
        if (attempt == budget) break;
        if (!axiam_retry_should_retry(rc != 0, resp->status)) break;
        /* §14.2 rule 9 (contract 1.64): the device loop owns a 429, because its wait is
         * capped at the grant's deadline and counted as one interval. */
        if (retryable == OIDC_RETRY_LOOP_OWNS_429 && rc == 0 && resp->status == 429) break;

        long retry_after = axiam_retry_after_ms(axiam_kv_get(resp->headers, "Retry-After"));
        long delay = axiam_retry_delay_ms(attempt, retry_after, c->jitter_fn(c->jitter_ctx));
        /* §14.2 rule 4 / §14.6 (C164-36): a retry inside a device poll is a poll request, so
         * nothing is sent after the grant's deadline. The full wait (backoff floored at
         * `Retry-After`) is what is checked, and when it would reach the deadline the last
         * answer is returned and the loop's own check ends the flow with `expired_token`. */
        if (deadline && c->clock_fn(c->clock_ctx) + (time_t)((delay + 999L) / 1000L) >= deadline)
            break;
        axiam_http_response_dispose(resp);
        c->sleep_fn(c->sleep_ctx, delay);
        /* §16: a poll's waiting retry is abandoned on a session change. */
        if (retryable == OIDC_RETRY_LOOP_OWNS_429 &&
            axiam_client_session_mark(c) != started_under) {
            memset(resp, 0, sizeof(*resp));
            break;
        }
    }
    return rc;
}

/*
 * One GET, no §16 retry loop.
 *
 * `sso_providers` is the only §12 operation that is a GET, and it is not
 * retried: the two answers it can give are a `200` (an empty list included —
 * §12.1 note 9) and an error the caller is meant to see, and a retried listing
 * would spend the login rate-limit budget that bounds slug guessing.
 */
static int oidc_get(axiam_client_t *c, const char *url, axiam_http_response_t *resp) {
    return oidc_transport_once(c, "GET", url, NULL, NULL, 1, resp);
}

axiam_error_kind_t oidc_map_grant_error(const axiam_http_response_t *resp,
                                        const char *context, axiam_error_t *err) {
    /* C165-25 / §12.1 rule 3: a 3xx is never an OAuth2ErrorResponse. No redirect is
     * followed, and whatever body an intermediary attached to the 3xx is not read:
     * it surfaces as NetworkError, whatever `error` the body carries. */
    if (resp->status >= 300 && resp->status < 400) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp->status, context);
        return AXIAM_ERR_NETWORK;
    }
    cJSON *root = resp->body ? cJSON_Parse(resp->body) : NULL;
    const cJSON *code = root ? cJSON_GetObjectItemCaseSensitive(root, "error") : NULL;
    const cJSON *desc = root ? cJSON_GetObjectItemCaseSensitive(root, "error_description") : NULL;

    if (cJSON_IsString(code) && code->valuestring && code->valuestring[0]) {
        /*
         * §12.3 rule 3: an OAuth2ErrorResponse surfaces as an authentication
         * failure carrying `error` and `error_description`, with the message
         * "<error>: <error_description>". A 400 from /oauth2/token must NOT
         * become the generic §2 400 row — that mapping would erase exactly the
         * field §14.2 rule 5 and §15.3 tell callers to dispatch on.
         *
         * `error_description` is server free text. It is copied into the
         * message because the contract specifies that message shape, and the
         * message is a fixed-size buffer that never receives a token, a secret
         * or a verifier from this SDK — §2's construction rules hold.
         */
        char msg[256];
        if (cJSON_IsString(desc) && desc->valuestring && desc->valuestring[0]) {
            snprintf(msg, sizeof(msg), "%s: %s", code->valuestring, desc->valuestring);
        } else {
            snprintf(msg, sizeof(msg), "%s (%s)", code->valuestring, context);
        }
        axiam_error_set(err, AXIAM_ERR_AUTH, resp->status, msg);
        if (err) {
            snprintf(err->oauth_error, sizeof(err->oauth_error), "%s", code->valuestring);
            /* C165-21: the description in a field of its own (also inside the message). */
            if (cJSON_IsString(desc) && desc->valuestring) {
                snprintf(err->oauth_error_description, sizeof(err->oauth_error_description), "%s",
                         desc->valuestring);
            }
            /* C165-17: Retry-After, ms, 0 when absent or unparseable. */
            long ra = axiam_retry_after_ms(axiam_kv_get(resp->headers, "Retry-After"));
            err->oauth_retry_after_ms = ra > 0 ? ra : 0;
        }
        cJSON_Delete(root);
        return AXIAM_ERR_AUTH;
    }

    cJSON_Delete(root);
    /* Not an OAuth2ErrorResponse — a proxy's HTML 502, say. The ordinary §2
     * status mapping applies rather than an auth error with no code. */
    axiam_error_kind_t kind = axiam_error_kind_from_http_status(resp->status);
    axiam_error_set(err, kind, resp->status, context);
    return kind;
}

axiam_error_kind_t oidc_take_grant_json(int rc, axiam_http_response_t *resp,
                                        const char *context, cJSON **out_root,
                                        axiam_error_t *err) {
    *out_root = NULL;
    if (rc != 0 || resp->status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp->transport_err,
                        resp->transport_msg ? resp->transport_msg : "network failure");
        axiam_http_response_dispose(resp);
        return AXIAM_ERR_NETWORK;
    }
    if (resp->status < 200 || resp->status >= 300) {
        axiam_error_kind_t kind = oidc_map_grant_error(resp, context, err);
        axiam_http_response_dispose(resp);
        return kind;
    }
    *out_root = resp->body ? cJSON_Parse(resp->body) : NULL;
    axiam_http_response_dispose(resp);
    return AXIAM_OK;
}

/* ------------------------------------------------------------------ */
/* §12.1 oidc_discover                                                */
/* ------------------------------------------------------------------ */

/* A JSON array of strings, copied; non-string members are skipped. Shared with
 * oidc_validate.c (declared in oidc_internal.h). */
char **oidc_json_strings(const cJSON *root, const char *name, size_t *out_count) {
    *out_count = 0;
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, name);
    if (!cJSON_IsArray(v)) return NULL;
    int n = cJSON_GetArraySize(v);
    if (n <= 0) return NULL;
    char **items = calloc((size_t)n, sizeof(char *));
    if (!items) return NULL;
    for (int i = 0; i < n; i++) {
        const cJSON *e = cJSON_GetArrayItem(v, i);
        if (cJSON_IsString(e) && e->valuestring) items[(*out_count)++] = axiam_strdup0(e->valuestring);
    }
    return items;
}

static char *json_opt(const cJSON *root, const char *name) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, name);
    if (!cJSON_IsString(v) || !v->valuestring || !v->valuestring[0]) return NULL;
    return axiam_strdup0(v->valuestring);
}

static axiam_error_kind_t parse_discovery(const char *json, axiam_oidc_config_t *out,
                                          axiam_error_t *err) {
    cJSON *root = json ? cJSON_Parse(json) : NULL;
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "oidc discovery: malformed response body");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    out->issuer = json_opt(root, "issuer");
    out->authorization_endpoint = json_opt(root, "authorization_endpoint");
    out->token_endpoint = json_opt(root, "token_endpoint");
    out->jwks_uri = json_opt(root, "jwks_uri");
    out->userinfo_endpoint = json_opt(root, "userinfo_endpoint");
    out->introspection_endpoint = json_opt(root, "introspection_endpoint");
    out->revocation_endpoint = json_opt(root, "revocation_endpoint");
    out->end_session_endpoint = json_opt(root, "end_session_endpoint");
    out->device_authorization_endpoint = json_opt(root, "device_authorization_endpoint");
    /* §26.1: optional, so an absent value is a fact about the server rather
     * than a malformed document. */
    out->pushed_authorization_request_endpoint =
        json_opt(root, "pushed_authorization_request_endpoint");
    /* §21.3 rule 2 / RFC 8705 §5 (contract 1.40): absent means "no separate
     * mTLS host", never "mTLS unsupported", and each member is read
     * independently so a partial object — which RFC 8705 §5 permits — aliases
     * what it names and leaves the rest falling back, rather than failing the
     * whole document. */
    {
        const cJSON *aliases = cJSON_GetObjectItemCaseSensitive(root, "mtls_endpoint_aliases");
        if (cJSON_IsObject(aliases)) {
            out->has_mtls_endpoint_aliases = 1;
            out->mtls_endpoint_aliases.token_endpoint = json_opt(aliases, "token_endpoint");
            out->mtls_endpoint_aliases.userinfo_endpoint = json_opt(aliases, "userinfo_endpoint");
            out->mtls_endpoint_aliases.revocation_endpoint =
                json_opt(aliases, "revocation_endpoint");
            out->mtls_endpoint_aliases.introspection_endpoint =
                json_opt(aliases, "introspection_endpoint");
            out->mtls_endpoint_aliases.device_authorization_endpoint =
                json_opt(aliases, "device_authorization_endpoint");
            out->mtls_endpoint_aliases.pushed_authorization_request_endpoint =
                json_opt(aliases, "pushed_authorization_request_endpoint");
            /* §21.3.1 as amended in contract 1.58: the seventh alias, for CIBA. */
            out->mtls_endpoint_aliases.backchannel_authentication_endpoint =
                json_opt(aliases, "backchannel_authentication_endpoint");
        }
    }
    /* §33.1 / CIBA Core §4: the four CIBA members, each optional. */
    out->backchannel_authentication_endpoint =
        json_opt(root, "backchannel_authentication_endpoint");
    out->backchannel_token_delivery_modes_supported =
        oidc_json_strings(root, "backchannel_token_delivery_modes_supported",
                          &out->backchannel_token_delivery_modes_supported_count);
    out->backchannel_authentication_request_signing_alg_values_supported =
        oidc_json_strings(root, "backchannel_authentication_request_signing_alg_values_supported",
                          &out->backchannel_authentication_request_signing_alg_values_supported_count);
    {
        const cJSON *user_code =
            cJSON_GetObjectItemCaseSensitive(root, "backchannel_user_code_parameter_supported");
        if (cJSON_IsBool(user_code)) {
            out->has_backchannel_user_code_parameter_supported = 1;
            out->backchannel_user_code_parameter_supported = cJSON_IsTrue(user_code) ? 1 : 0;
        }
    }
    out->scopes_supported =
        oidc_json_strings(root, "scopes_supported", &out->scopes_supported_count);
    out->response_types_supported =
        oidc_json_strings(root, "response_types_supported", &out->response_types_supported_count);
    out->id_token_signing_alg_values_supported =
        oidc_json_strings(root, "id_token_signing_alg_values_supported",
                          &out->id_token_signing_alg_values_supported_count);
    /* §21.5 (contract 1.42). Both are marked required in `openapi.json` because
     * AXIAM always publishes them, and both are read as OPTIONAL here: RFC 8414
     * defines no default for either, so an absent member means "this document
     * does not say", not "S256" — and this struct must still parse a discovery
     * document from a non-AXIAM OP. Neither steers a decision: §12.5 pins the
     * challenge method to S256 and §5 rule 3 pins client authentication to
     * `client_secret_post`, whatever these lists hold. */
    out->code_challenge_methods_supported =
        oidc_json_strings(root, "code_challenge_methods_supported",
                          &out->code_challenge_methods_supported_count);
    out->token_endpoint_auth_signing_alg_values_supported =
        oidc_json_strings(root, "token_endpoint_auth_signing_alg_values_supported",
                          &out->token_endpoint_auth_signing_alg_values_supported_count);
    cJSON_Delete(root);

    /* The four §12 cannot work without. The optional endpoints stay NULL and
     * the operations that need them say so by name — a server without an
     * `end_session_endpoint` should fail at axiam_logout_url(), not at
     * discovery, which every other operation depends on. */
    if (!out->issuer || !out->authorization_endpoint || !out->token_endpoint || !out->jwks_uri) {
        axiam_oidc_config_dispose(out);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "oidc discovery: missing issuer / authorization_endpoint / "
                        "token_endpoint / jwks_uri");
        return AXIAM_ERR_NETWORK;
    }
    return AXIAM_OK;
}

static long oidc_discovery_ttl(const axiam_client_t *c) {
    long ttl = c->cfg->oidc_discovery_ttl_s;
    return ttl < AXIAM_OIDC_DISCOVERY_TTL_FLOOR_S ? AXIAM_OIDC_DISCOVERY_TTL_FLOOR_S : ttl;
}

axiam_error_kind_t axiam_issuer_as_configured(const axiam_client_t *c, const char *issuer,
                                              axiam_error_t *err) {
    const char *want = c->cfg->expected_issuer;
    if (!want || (issuer && strcmp(issuer, want) == 0)) return AXIAM_OK;
    axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                    "the discovery document names another issuer than the configured one");
    return AXIAM_ERR_AUTH;
}

axiam_error_kind_t axiam_oidc_discover(axiam_client_t *client, axiam_oidc_config_t *out,
                                       axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    /*
     * §12.3 rule 6's single-flight, in its simplest correct form: the lock is
     * held across the FETCH, not just around the cache read. A second caller
     * arriving mid-fetch blocks here and then finds the cache warm, so a burst
     * of N concurrent callers produces exactly one wire call — which is the
     * observable §9 rule 2 asks for. A more elaborate leader/follower
     * arrangement would buy nothing: there is one document and every waiter
     * wants the same one.
     */
    pthread_mutex_lock(&client->oidc_config_mtx);
    int fresh = client->oidc_config_valid &&
                (time(NULL) - client->oidc_config_fetched_at) < oidc_discovery_ttl(client);
    if (fresh) {
        axiam_error_kind_t copied = oidc_config_copy(&client->oidc_config, out);
        pthread_mutex_unlock(&client->oidc_config_mtx);
        if (copied != AXIAM_OK) {
            axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
            return AXIAM_ERR_NETWORK;
        }
        return AXIAM_OK;
    }

    char *body = NULL;
    /* §16.2 lists the discovery fetch as eligible — it is a pure read. It goes
     * through axiam_client_raw_get, which is the same path the JWKS fetch uses. */
    axiam_error_kind_t kind = axiam_client_raw_get(client, PATH_OIDC_DISCOVERY, &body, err);
    if (kind != AXIAM_OK) {
        pthread_mutex_unlock(&client->oidc_config_mtx);
        return kind;
    }
    kind = parse_discovery(body, out, err);
    free(body);
    if (kind == AXIAM_OK && (kind = axiam_issuer_as_configured(client, out->issuer, err)) != AXIAM_OK)
        axiam_oidc_config_dispose(out);
    if (kind != AXIAM_OK) {
        pthread_mutex_unlock(&client->oidc_config_mtx);
        return kind;
    }

    axiam_oidc_config_dispose(&client->oidc_config);
    if (oidc_config_copy(out, &client->oidc_config) == AXIAM_OK) {
        client->oidc_config_fetched_at = time(NULL);
        client->oidc_config_valid = 1;
    } else {
        /* A cache that could not be populated is simply not populated; the
         * caller's copy is already built and the call succeeds. */
        client->oidc_config_valid = 0;
    }
    pthread_mutex_unlock(&client->oidc_config_mtx);
    return AXIAM_OK;
}

void axiam_oidc_client_dispose(axiam_client_t *c) {
    if (!c) return;
    pthread_mutex_lock(&c->oidc_config_mtx);
    axiam_oidc_config_dispose(&c->oidc_config);
    c->oidc_config_valid = 0;
    pthread_mutex_unlock(&c->oidc_config_mtx);
}

/* ------------------------------------------------------------------ */
/* §12.1 oidc_begin — PKCE, state, nonce                              */
/* ------------------------------------------------------------------ */

/* 32 CSPRNG bytes, base64url without padding — 43 characters, which is both
 * §12.1's RECOMMENDED code_verifier construction and comfortably over the
 * 16-byte floor for `state` and `nonce`. */
static char *random_b64url(void) {
    unsigned char raw[32];
    if (RAND_bytes(raw, (int)sizeof(raw)) != 1) return NULL;
    char *s = axiam_b64url_encode(raw, sizeof(raw)); /* RFC 4648 §5, no padding */
    axiam_secure_zero(raw, sizeof(raw));
    return s;
}

/* §12.1 rule 3: code_challenge = BASE64URL(SHA256(ASCII(verifier))). */
char *oidc_s256_challenge(const char *verifier) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned int len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return NULL;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, verifier, strlen(verifier)) == 1 &&
             EVP_DigestFinal_ex(ctx, digest, &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || len != SHA256_DIGEST_LENGTH) return NULL;
    return axiam_b64url_encode(digest, len);
}

/* Percent-encode a query-parameter value into a growing buffer. */
static void url_add_param(oidc_form_t *q, const char *key, const char *value) {
    oidc_form_add(q, key, value);
}

int oidc_check_idp_hint(const char *idp_hint, const char *operation, axiam_error_t *err) {
    if (!idp_hint) return 0; /* unset */
    size_t n = strlen(idp_hint);
    if (n == 0 || n > AXIAM_IDP_HINT_MAX_BYTES) {
        /* §12.1 rule 2: emptiness and length are the ONLY checks. The value is
         * never trimmed, case-folded, parsed as a UUID or looked up. A local
         * refusal is this SDK's §2 ValidationError: AXIAM_ERR_NETWORK with
         * transport_cause 400 and no request sent. */
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "%s: idp_hint must be 1 to %d bytes when set (no request was sent)", operation,
                 AXIAM_IDP_HINT_MAX_BYTES);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 400, msg);
        return -1;
    }
    return 0;
}

axiam_error_kind_t axiam_oidc_begin(axiam_client_t *client,
                                    const axiam_oidc_config_t *config,
                                    const char *redirect_uri, const char *scope,
                                    axiam_authorization_request_t *out,
                                    axiam_error_t *err) {
    return axiam_oidc_begin_with_hint(client, config, redirect_uri, scope, NULL, out, err);
}

axiam_error_kind_t axiam_oidc_begin_with_hint(axiam_client_t *client,
                                              const axiam_oidc_config_t *config,
                                              const char *redirect_uri, const char *scope,
                                              const char *idp_hint,
                                              axiam_authorization_request_t *out,
                                              axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (!client || !config || !config->authorization_endpoint || !redirect_uri ||
        !redirect_uri[0]) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "oidc_begin requires a discovery document and a redirect_uri");
        return AXIAM_ERR_NETWORK;
    }
    /* §12.1 rule 2 (contract 1.65): refuse a bad hint before anything is drawn
     * or built — no URL on a refusal. */
    if (oidc_check_idp_hint(idp_hint, "oidc_begin", err) != 0) return AXIAM_ERR_NETWORK;
    /* NO closed-client check and NO transport acquisition here: §12.6 makes
     * oidc_begin synchronous and network-free in this SDK specifically, so it
     * must keep working on a client whose transport has been released. */
    const char *client_id = oidc_require_client_id(client, "oidc_begin", err);
    if (!client_id) return AXIAM_ERR_AUTH;

    char *state = random_b64url();
    char *nonce = random_b64url();
    char *verifier = random_b64url();
    char *challenge = verifier ? oidc_s256_challenge(verifier) : NULL;
    if (!state || !nonce || !verifier || !challenge) {
        free(state);
        free(nonce);
        if (verifier) axiam_secure_zero(verifier, strlen(verifier));
        free(verifier);
        free(challenge);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "oidc_begin: could not draw cryptographic randomness");
        return AXIAM_ERR_NETWORK;
    }

    /* §12.1 rule 4: the scope MUST contain `openid`; the helper adds it when
     * the caller omits it. Whole-token matching, so a caller asking for
     * "openid_extra" does not accidentally satisfy the rule. */
    char *scopes = NULL;
    {
        const char *requested = (scope && scope[0]) ? scope : "";
        int has_openid = 0;
        for (const char *p = requested; *p;) {
            const char *sp = strchr(p, ' ');
            size_t n = sp ? (size_t)(sp - p) : strlen(p);
            if (n == 6 && strncmp(p, "openid", 6) == 0) { has_openid = 1; break; }
            p = sp ? sp + 1 : p + n;
        }
        size_t need = strlen(requested) + 8;
        scopes = malloc(need);
        if (scopes) {
            if (has_openid) snprintf(scopes, need, "%s", requested);
            else if (requested[0]) snprintf(scopes, need, "openid %s", requested);
            else snprintf(scopes, need, "openid");
        }
    }

    /* §12.1 rule 5: exactly these eight parameters, and no others of the SDK's
     * own. The endpoint comes from the discovery document, never hardcoded. */
    oidc_form_t q;
    oidc_form_init(&q);
    url_add_param(&q, "response_type", "code");
    url_add_param(&q, "client_id", client_id);
    url_add_param(&q, "redirect_uri", redirect_uri);
    url_add_param(&q, "scope", scopes);
    url_add_param(&q, "state", state);
    url_add_param(&q, "nonce", nonce);
    url_add_param(&q, "code_challenge", challenge);
    url_add_param(&q, "code_challenge_method", "S256");
    /* Contract 1.65 (§12.1 `idp_hint`): the ninth parameter, present only when
     * set. This function accepts no caller-supplied extra parameters, so the
     * hint is necessarily emitted exactly once; there is no kc_idp_hint alias. */
    if (idp_hint) url_add_param(&q, "axiam_idp_hint", idp_hint);

    char *url = NULL;
    if (scopes && !q.failed) {
        size_t n = strlen(config->authorization_endpoint) + q.len + 2;
        url = malloc(n);
        if (url) {
            snprintf(url, n, "%s%c%s", config->authorization_endpoint,
                     strchr(config->authorization_endpoint, '?') ? '&' : '?', q.buf);
        }
    }
    oidc_form_dispose(&q);
    free(scopes);
    free(challenge);

    out->url = url;
    out->state = state;
    out->nonce = nonce;
    out->code_verifier = axiam_sensitive_new(verifier);
    /* The plain copy dies here: from now on the verifier lives only behind the
     * Sensitive handle (§12.5 — secret for its whole lifetime). */
    axiam_secure_zero(verifier, strlen(verifier));
    free(verifier);

    if (!out->url || !out->code_verifier) {
        axiam_authorization_request_dispose(out);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    return AXIAM_OK;
}

/* ------------------------------------------------------------------ */
/* The token-endpoint grants                                          */
/* ------------------------------------------------------------------ */

/* See oidc_internal.h for why `retryable` is a parameter. */
axiam_error_kind_t oidc_token_grant_ex(axiam_client_t *c, oidc_form_t *form,
                                       const axiam_oidc_config_t *config,
                                       const char *tenant_uuid, int retryable,
                                       const char *context, char **out_body,
                                       long *retry_after_ms, time_t deadline,
                                       axiam_error_t *err) {
    *out_body = NULL;
    if (retry_after_ms) *retry_after_ms = -1;
    if (form->failed) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    const char *token_endpoint = NULL;
    axiam_error_kind_t alias_refusal = oidc_preferred_endpoint(
        c, config, config->mtls_endpoint_aliases.token_endpoint, config->token_endpoint,
        &token_endpoint, err);
    if (alias_refusal != AXIAM_OK) return alias_refusal;
    char *url = oidc_endpoint_with_tenant(token_endpoint, tenant_uuid);
    if (!url) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    axiam_http_response_t resp;
    int rc = oidc_post_ex(c, url, FORM_CONTENT_TYPE, form->buf, retryable, deadline, &resp);
    free(url);

    axiam_error_kind_t kind;
    if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
    } else if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
        *out_body = axiam_strdup0(resp.body ? resp.body : "");
        if (!*out_body) {
            kind = AXIAM_ERR_NETWORK;
            axiam_error_set(err, kind, 0, "out of memory");
        }
    } else {
        kind = oidc_map_grant_error(&resp, context, err);
        if (retry_after_ms) {
            *retry_after_ms = axiam_retry_after_ms(axiam_kv_get(resp.headers, "Retry-After"));
        }
    }
    axiam_http_response_dispose(&resp);
    return kind;
}

axiam_error_kind_t oidc_token_grant(axiam_client_t *c, oidc_form_t *form,
                                    const axiam_oidc_config_t *config,
                                    const char *tenant_uuid, int retryable,
                                    const char *context, char **out_body,
                                    axiam_error_t *err) {
    return oidc_token_grant_ex(c, form, config, tenant_uuid, retryable, context, out_body,
                               NULL, 0, err);
}

/* Add `client_id` plus, when the client is confidential, `client_secret`
 * (client_secret_post — §12.1 rule 3 forbids HTTP Basic on the /oauth2 paths). A
 * public client sends no secret field at all. */
static void form_add_client_auth(axiam_client_t *c, oidc_form_t *form, const char *client_id) {
    oidc_form_add(form, "client_id", client_id);
    oidc_form_add(form, "client_secret", axiam_sensitive_reveal(c->cfg->oidc_client_secret));
}

axiam_error_kind_t axiam_oidc_exchange(axiam_client_t *client,
                                       const axiam_oidc_exchange_params_t *params,
                                       axiam_oidc_token_set_t *out, axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out || !params) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    if (!params->code || !params->code[0] || !params->redirect_uri ||
        !params->redirect_uri[0] || !axiam_sensitive_reveal(params->code_verifier)) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "oidc_exchange requires code, code_verifier and the same "
                        "redirect_uri the authorization request carried");
        return AXIAM_ERR_AUTH;
    }
    if (!params->nonce || !params->nonce[0]) {
        /* §12.4 rule 6 is MANDATORY for this operation: the helper always
         * requests `openid`, so the server always issues a nonce, and a caller
         * with nothing to compare against has lost replay protection without
         * noticing. Refusing here is louder than silently skipping the check. */
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "oidc_exchange requires the nonce oidc_begin produced "
                        "(§12.4 rule 6 is mandatory here)");
        return AXIAM_ERR_AUTH;
    }

    const char *client_id = oidc_require_client_id(client, "oidc_exchange", err);
    if (!client_id) return AXIAM_ERR_AUTH;
    const char *tenant = oidc_require_tenant_uuid(client, params->tenant_id, "oidc_exchange", err);
    if (!tenant) return AXIAM_ERR_AUTH;

    axiam_oidc_config_t config;
    axiam_error_kind_t kind = axiam_oidc_discover(client, &config, err);
    if (kind != AXIAM_OK) return kind;

    oidc_form_t form;
    oidc_form_init(&form);
    oidc_form_add(&form, "grant_type", "authorization_code");
    oidc_form_add(&form, "code", params->code);
    oidc_form_add(&form, "code_verifier", axiam_sensitive_reveal(params->code_verifier));
    oidc_form_add(&form, "redirect_uri", params->redirect_uri);
    form_add_client_auth(client, &form, client_id);

    char *body = NULL;
    /* NOT retryable (§16.2): the authorization code is consumed by the attempt. */
    kind = oidc_token_grant(client, &form, &config, tenant, 0, "oidc exchange failed",
                            &body, err);
    oidc_form_dispose(&form);
    if (kind == AXIAM_OK) {
        kind = oidc_parse_token_set(client, body, &config, params->nonce, out, err);
        /* The grant asked for `openid` and expects a nonce: without an id_token none of §12.4
         * can be checked, so the whole answer is refused. */
        if (kind == AXIAM_OK && !out->id_token) {
            axiam_oidc_token_set_dispose(out);
            kind = AXIAM_ERR_AUTH;
            axiam_error_set(err, kind, 0,
                            "id_token validation failed (id_token_missing): the token response "
                            "carries no id_token");
            if (err)
                snprintf(err->id_token_reason, sizeof(err->id_token_reason), "%s",
                         AXIAM_OIDC_REASON_ID_TOKEN_MISSING);
        }
    }
    free(body);
    axiam_oidc_config_dispose(&config);
    return kind;
}

axiam_error_kind_t axiam_login_client_credentials(axiam_client_t *client, const char *scope,
                                                  const char *tenant_id,
                                                  axiam_oidc_token_set_t *out,
                                                  axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    const char *client_id = oidc_require_client_id(client, "login_client_credentials", err);
    if (!client_id) return AXIAM_ERR_AUTH;
    const char *secret = oidc_require_client_secret(client, "login_client_credentials", err);
    if (!secret) return AXIAM_ERR_AUTH;
    const char *tenant =
        oidc_require_tenant_uuid(client, tenant_id, "login_client_credentials", err);
    if (!tenant) return AXIAM_ERR_AUTH;

    axiam_oidc_config_t config;
    axiam_error_kind_t kind = axiam_oidc_discover(client, &config, err);
    if (kind != AXIAM_OK) return kind;

    oidc_form_t form;
    oidc_form_init(&form);
    oidc_form_add(&form, "grant_type", "client_credentials");
    oidc_form_add(&form, "client_id", client_id);
    oidc_form_add(&form, "client_secret", secret);
    /* Optional — and omitted rather than sent empty. A SERVICE ACCOUNT registers
     * no scopes at all, so asking for one answers `invalid_scope` (§12.1); its
     * authorization comes from its assigned roles. */
    oidc_form_add(&form, "scope", scope);

    char *body = NULL;
    kind = oidc_token_grant(client, &form, &config, tenant, 0,
                            "client credentials login failed", &body, err);
    oidc_form_dispose(&form);
    if (kind == AXIAM_OK) {
        /* §12.4 rule 6 is skipped: this grant requests no `openid` scope and
         * had no authorization request to carry a nonce. Rules 1-5 and 7 still
         * apply to any id_token that arrives anyway. */
        kind = oidc_parse_token_set(client, body, &config, NULL, out, err);
    }
    free(body);
    axiam_oidc_config_dispose(&config);
    return kind;
}

/* ------------------------------------------------------------------ */
/* §12.1 introspect / revoke                                          */
/* ------------------------------------------------------------------ */

/* Both are `POST` + form + `?tenant_id=`, both confidential-only, and both map
 * a 401 straight to an auth error WITHOUT entering the §9 refresh guard
 * (§12.3 rule 3: a wrong client secret is not a session expiry, and refreshing
 * cannot help). The single shared body keeps that property from drifting. */
static axiam_error_kind_t oidc_token_admin_call(
    axiam_client_t *client, const char *fallback_path, const axiam_sensitive_t *token,
    const char *token_type_hint, const char *tenant_id, const char *operation,
    int retryable, char **out_body, axiam_error_t *err) {
    *out_body = NULL;
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    const char *raw = axiam_sensitive_reveal(token);
    if (!raw || !raw[0]) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s requires a token", operation);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, msg);
        return AXIAM_ERR_AUTH;
    }
    const char *client_id = oidc_require_client_id(client, operation, err);
    if (!client_id) return AXIAM_ERR_AUTH;
    /* §12.1 rule 4: introspection needs a confidential client; a public one revokes with its
     * client_id alone. */
    const int is_introspect = (strcmp(operation, "introspect") == 0);
    const char *secret = is_introspect
                             ? oidc_require_client_secret(client, operation, err)
                             : axiam_sensitive_reveal(client->cfg->oidc_client_secret);
    if (is_introspect && !secret) return AXIAM_ERR_AUTH;
    if (secret && !secret[0]) secret = NULL;
    const char *tenant = oidc_require_tenant_uuid(client, tenant_id, operation, err);
    if (!tenant) return AXIAM_ERR_AUTH;

    axiam_oidc_config_t config;
    axiam_error_kind_t kind = axiam_oidc_discover(client, &config, err);
    if (kind != AXIAM_OK) return kind;

    /* The document advertises both endpoints; the fallback exists only for a
     * deployment whose discovery omits one, and is joined onto the CLIENT'S BASE
     * URL rather than onto the issuer — §12.7.2 rule 1 makes the same point
     * about `end_session_endpoint`, and the reasoning is identical here: the
     * issuer may legitimately be some other origin behind a proxy. */
    const char *endpoint = NULL;
    axiam_error_kind_t alias_refusal = oidc_preferred_endpoint(
        client, &config,
        is_introspect ? config.mtls_endpoint_aliases.introspection_endpoint
                      : config.mtls_endpoint_aliases.revocation_endpoint,
        is_introspect ? config.introspection_endpoint : config.revocation_endpoint, &endpoint, err);
    if (alias_refusal != AXIAM_OK) {
        axiam_oidc_config_dispose(&config);
        return alias_refusal;
    }
    char *joined = NULL;
    if (!endpoint || !endpoint[0]) {
        size_t blen = strlen(client->cfg->base_url);
        while (blen > 0 && client->cfg->base_url[blen - 1] == '/') blen--;
        joined = malloc(blen + strlen(fallback_path) + 1);
        if (joined) {
            memcpy(joined, client->cfg->base_url, blen);
            strcpy(joined + blen, fallback_path);
        }
        endpoint = joined;
    }
    char *url = endpoint ? oidc_endpoint_with_tenant(endpoint, tenant) : NULL;
    free(joined);
    if (!url) {
        axiam_oidc_config_dispose(&config);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    oidc_form_t form;
    oidc_form_init(&form);
    oidc_form_add(&form, "token", raw);
    oidc_form_add(&form, "token_type_hint", token_type_hint);
    oidc_form_add(&form, "client_id", client_id);
    oidc_form_add(&form, "client_secret", secret);

    /* Zero-initialised for the same reason as in src/oidc_device.c: a poisoned
     * form skips the POST, after which the transport-error arm below still
     * reads and disposes resp. An indeterminate one is a wild free. */
    axiam_http_response_t resp = {0};
    /* §16.2 lists introspection as eligible — it is a read ABOUT a token and
     * mints nothing. Revocation is a mutation and its caller passes 0. */
    int rc = form.failed ? -1
                         : oidc_post(client, url, FORM_CONTENT_TYPE, form.buf, retryable, &resp);
    oidc_form_dispose(&form);
    free(url);
    axiam_oidc_config_dispose(&config);

    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }
    if (resp.status >= 200 && resp.status < 300) {
        *out_body = axiam_strdup0(resp.body ? resp.body : "");
        axiam_http_response_dispose(&resp);
        return *out_body ? AXIAM_OK : AXIAM_ERR_NETWORK;
    }
    char context[96];
    snprintf(context, sizeof(context), "%s failed", operation);
    kind = oidc_map_grant_error(&resp, context, err);
    axiam_http_response_dispose(&resp);
    return kind;
}

/* The `cnf` and `permissions` of an introspection answer. Absent (or null) is left out; anything
 * else is kept as present, so that a bound token is never read as an unbound one. */
static int read_bindings(const cJSON *root, axiam_introspection_result_t *out) {
    const cJSON *cnf = cJSON_GetObjectItemCaseSensitive(root, "cnf");
    if (cnf && !cJSON_IsNull(cnf)) {
        axiam_token_confirmation_t *c = calloc(1, sizeof *c);
        if (!c) return 0;
        out->cnf = c;
        const cJSON *object = cJSON_IsObject(cnf) ? cnf : NULL;
        if (!object) c->other_members = 1;
        const cJSON *m = NULL;
        cJSON_ArrayForEach(m, object) {
            char **to = strcmp(m->string, "x5t#S256") == 0 ? &c->x5t_s256
                        : strcmp(m->string, "jkt") == 0    ? &c->jkt
                                                           : NULL;
            if (!to || !cJSON_IsString(m) || *to) {
                c->other_members = 1;
                continue;
            }
            if (!(*to = axiam_strdup0(m->valuestring))) return 0;
        }
    }
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(root, "permissions");
    if (!list || cJSON_IsNull(list)) return 1;
    if (!cJSON_IsArray(list)) return 0;
    out->has_permissions = 1;
    size_t n = (size_t)cJSON_GetArraySize(list);
    if (n == 0) return 1;
    if (!(out->permissions = calloc(n, sizeof *out->permissions))) return 0;
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, list) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(entry, "resource_id");
        const cJSON *scopes = cJSON_GetObjectItemCaseSensitive(entry, "resource_scopes");
        double exp = 0;
        if (!cJSON_IsString(id) || !cJSON_IsArray(scopes) ||
            !axiam_numeric_date(cJSON_GetObjectItemCaseSensitive(entry, "exp"), &exp))
            return 0;
        axiam_token_permission_t *p = &out->permissions[out->permission_count++];
        p->expires_at = (long long)exp;
        size_t count = (size_t)cJSON_GetArraySize(scopes);
        if (!(p->resource_id = axiam_strdup0(id->valuestring)) ||
            (count && !(p->resource_scopes = calloc(count, sizeof *p->resource_scopes))))
            return 0;
        const cJSON *scope = NULL;
        cJSON_ArrayForEach(scope, scopes) {
            if (!cJSON_IsString(scope) ||
                !(p->resource_scopes[p->resource_scope_count] =
                      axiam_strdup0(scope->valuestring)))
                return 0;
            p->resource_scope_count++;
        }
    }
    return 1;
}

axiam_error_kind_t axiam_introspect(axiam_client_t *client, const axiam_sensitive_t *token,
                                    const char *token_type_hint, const char *tenant_id,
                                    axiam_introspection_result_t *out, axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));

    char *body = NULL;
    axiam_error_kind_t kind =
        oidc_token_admin_call(client, "/oauth2/introspect", token, token_type_hint,
                              tenant_id, "introspect", 1, &body, err);
    if (kind != AXIAM_OK) return kind;

    cJSON *root = body ? cJSON_Parse(body) : NULL;
    free(body);
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "introspect: malformed response body");
        return AXIAM_ERR_NETWORK;
    }
    const cJSON *active = cJSON_GetObjectItemCaseSensitive(root, "active");
    /* `active` is the only guaranteed field: an inactive token answers
     * {"active":false} and nothing else, which is the point of RFC 7662. */
    out->active = cJSON_IsTrue(active) ? 1 : 0;
    out->scope = json_opt(root, "scope");
    out->client_id = json_opt(root, "client_id");
    out->username = json_opt(root, "username");
    out->token_type = json_opt(root, "token_type");
    out->subject = json_opt(root, "sub");
    const cJSON *aud = cJSON_GetObjectItemCaseSensitive(root, "aud");
    out->audience = cJSON_IsString(aud) ? axiam_strdup0(aud->valuestring) : NULL;
    if (!read_bindings(root, out)) {
        cJSON_Delete(root);
        axiam_introspection_result_dispose(out);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "introspect: the answer's cnf or permissions could not be read");
        return AXIAM_ERR_NETWORK;
    }
    out->issuer = json_opt(root, "iss");
    out->jwt_id = json_opt(root, "jti");
    const cJSON *exp = cJSON_GetObjectItemCaseSensitive(root, "exp");
    const cJSON *iat = cJSON_GetObjectItemCaseSensitive(root, "iat");
    double date = 0;
    out->expires_at = axiam_numeric_date(exp, &date) ? (long long)date : 0;
    out->issued_at = axiam_numeric_date(iat, &date) ? (long long)date : 0;
    cJSON_Delete(root);
    return AXIAM_OK;
}

axiam_error_kind_t axiam_revoke(axiam_client_t *client, const axiam_sensitive_t *token,
                                const char *token_type_hint, const char *tenant_id,
                                axiam_error_t *err) {
    axiam_error_reset(err);
    if (!client) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }

    char *body = NULL;
    /* retryable=0: revocation is a mutation, and §16.2 names `oidc_revoke`
     * explicitly among the ineligible operations. */
    axiam_error_kind_t kind =
        oidc_token_admin_call(client, "/oauth2/revoke", token, token_type_hint, tenant_id,
                              "revoke", 0, &body, err);
    /*
     * §12.1 rule 5: any 2xx is success, INCLUDING for a token the server has
     * never issued — RFC 7009 answers 200 for unknown, expired and
     * already-revoked tokens, and that idempotence is the point of the
     * endpoint. A 5xx is still a failure: returning void does not turn a server
     * error into a success (the correction contract 1.5 made to 1.4).
     */
    free(body);
    return kind;
}

/* ------------------------------------------------------------------ */
/* §12.1 sso_start / sso_complete                                     */
/* ------------------------------------------------------------------ */

/* A JSON POST against a path on the client's base URL. The federation pair is
 * the only §12 traffic that is JSON rather than form-encoded, and the only §12
 * traffic that accepts SLUG forms — it carries context in the body per §5.1
 * rather than in a `?tenant_id=` query parameter. */
/*
 * `out_resp`, when non-NULL, receives the raw response ON SUCCESS ONLY and
 * ownership transfers to the CALLER (who must axiam_http_response_dispose()
 * it) -- the two session-establishing completions need the headers (the
 * Set-Cookie access token) to adopt the session exactly as
 * axiam_client_adopt_session() does for a WebAuthn AUTHENTICATE ceremony; every
 * other caller passes NULL and gets the previous behaviour unchanged.
 */
static axiam_error_kind_t oidc_json_post_ex(axiam_client_t *c, const char *path,
                                            const char *json, const char *context,
                                            char **out_body, axiam_http_response_t *out_resp,
                                            axiam_error_t *err) {
    *out_body = NULL;
    size_t blen = strlen(c->cfg->base_url);
    while (blen > 0 && c->cfg->base_url[blen - 1] == '/') blen--;
    char *url = malloc(blen + strlen(path) + 1);
    if (!url) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    memcpy(url, c->cfg->base_url, blen);
    strcpy(url + blen, path);

    /* §12.1 rule 12b (contract 1.66): every caller of this helper is a POST
     * /api/v1/auth/federation/{*} start or completion, sent once (never retried) and
     * THROUGH the §4 jar, so the completion presents the start's `axiam_fed_bind`. */
    axiam_http_response_t resp;
    int rc = oidc_transport_jar(c, "POST", url, "application/json", json, 0, 1, &resp);
    free(url);

    axiam_error_kind_t kind;
    if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
    } else if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
        *out_body = axiam_strdup0(resp.body ? resp.body : "");
    } else {
        kind = axiam_error_kind_from_http_status(resp.status);
        axiam_error_set(err, kind, resp.status, context);
    }
    if (out_resp && kind == AXIAM_OK) {
        *out_resp = resp; /* ownership moves to the caller */
    } else {
        axiam_http_response_dispose(&resp);
    }
    return kind;
}

static axiam_error_kind_t oidc_json_post(axiam_client_t *c, const char *path,
                                         const char *json, const char *context,
                                         char **out_body, axiam_error_t *err) {
    return oidc_json_post_ex(c, path, json, context, out_body, NULL, err);
}

/* The three messages a federation start or completion can report: `context` for a
 * non-2xx answer, then the two malformed-response cases. Each caller keeps its own
 * wording, so the strings an application sees are the ones it always saw. */
typedef struct federation_msgs {
    const char *context;
    const char *bad_body;
    const char *bad_shape;
} federation_msgs_t;

/*
 * The two starts (axiam_sso_start, axiam_sso_start_oauth2) differ only in their
 * path and their messages, so they share this. §5.1: one tenant form and one org
 * form, whichever this client carries. Slugs are valid here — see the note above
 * oidc_json_post. And NO PKCE field anywhere on the OAuth2 path: the verifier is
 * generated and held server-side (§12.1 note 11), so there is nothing for this SDK
 * to compute and nothing it may send.
 */
static axiam_error_kind_t federation_start(axiam_client_t *client, const char *path,
                                           const char *federation_config_id,
                                           const char *redirect_uri,
                                           const federation_msgs_t *msgs,
                                           axiam_sso_start_result_t *out,
                                           axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out || !federation_config_id || !redirect_uri) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    cJSON_AddStringToObject(root, "federation_config_id", federation_config_id);
    cJSON_AddStringToObject(root, "redirect_uri", redirect_uri);
    if (client->cfg->tenant_id && client->cfg->tenant_id[0])
        cJSON_AddStringToObject(root, "tenant_id", client->cfg->tenant_id);
    else if (client->cfg->tenant_slug && client->cfg->tenant_slug[0])
        cJSON_AddStringToObject(root, "tenant_slug", client->cfg->tenant_slug);
    if (client->cfg->org_id && client->cfg->org_id[0])
        cJSON_AddStringToObject(root, "org_id", client->cfg->org_id);
    else if (client->cfg->org_slug && client->cfg->org_slug[0])
        cJSON_AddStringToObject(root, "org_slug", client->cfg->org_slug);
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    char *body = NULL;
    axiam_error_kind_t kind = oidc_json_post(client, path, json, msgs->context, &body, err);
    free(json);
    /* Rule 12a: on the OAuth2 path a 400 means the deployment does not accept this
     * redirect_uri's origin. §2 puts that on the AXIAM_ERR_NETWORK row — the
     * configuration error — as distinct from the AXIAM_ERR_AUTH a 401 gets, and it
     * is not retried. */
    if (kind != AXIAM_OK) return kind;

    cJSON *resp = body ? cJSON_Parse(body) : NULL;
    free(body);
    if (!resp) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, msgs->bad_body);
        return AXIAM_ERR_NETWORK;
    }
    out->authorize_url = json_opt(resp, "authorize_url");
    out->state = json_opt(resp, "state");
    const cJSON *ttl = cJSON_GetObjectItemCaseSensitive(resp, "expires_in_secs");
    out->expires_in_secs =
        cJSON_IsNumber(ttl) ? axiam_lifetime_from_number(ttl->valuedouble) : 0;
    cJSON_Delete(resp);
    /* §12.1 note 7: there is no nonce here and the SDK must not synthesise one —
     * the federation nonce never leaves the server. `state` is round-tripped
     * unmodified into the completion. */
    if (!out->authorize_url || !out->state) {
        axiam_sso_start_result_dispose(out);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, msgs->bad_shape);
        return AXIAM_ERR_NETWORK;
    }
    return AXIAM_OK;
}

/*
 * The three session-establishing completions (axiam_sso_complete,
 * axiam_sso_complete_oauth2, axiam_sso_complete_handoff) share everything but
 * their path, their request body and their messages, so they share this. `root`
 * is consumed; NULL means building it ran out of memory. §12.1 note 6 applies to
 * all three: the response carries NO token material — the session is the
 * Set-Cookie the §4 cookie jar keeps, and a transport substituted without cookie
 * support loses it silently, which is why §4 is a requirement rather than a
 * suggestion.
 */
static axiam_error_kind_t complete_signed_in(axiam_client_t *client, const char *path,
                                             char *json, const federation_msgs_t *msgs,
                                             axiam_sso_complete_result_t *out,
                                             axiam_error_t *err);

static axiam_error_kind_t federation_complete(axiam_client_t *client, const char *path,
                                              cJSON *root, const federation_msgs_t *msgs,
                                              axiam_sso_complete_result_t *out,
                                              axiam_error_t *err) {
    /* §17.1 rule 9: cleared on the caller's INTENT to change subject, not on the
     * server's answer -- exactly as axiam_login() and the WebAuthn ceremonies do
     * it, and before the wire for the same reason: a completion that fails still
     * means this caller is done with whatever principal's decisions were cached. */
    axiam_client_drop_memo(client);

    char *json = root ? cJSON_PrintUnformatted(root) : NULL;
    cJSON_Delete(root);
    if (!json) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    axiam_signin_t signin;
    axiam_signin_begin(client, &signin);
    axiam_error_kind_t kind = complete_signed_in(client, path, json, msgs, out, err);
    axiam_signin_end(&signin);
    return kind;
}

static axiam_error_kind_t complete_signed_in(axiam_client_t *client, const char *path,
                                             char *json, const federation_msgs_t *msgs,
                                             axiam_sso_complete_result_t *out,
                                             axiam_error_t *err) {
    char *body = NULL;
    axiam_http_response_t raw_resp;
    axiam_error_kind_t kind =
        oidc_json_post_ex(client, path, json, msgs->context, &body, &raw_resp, err);
    free(json);
    /* §12.1 note 12: a 401 here is TERMINAL — the handoff code is spent either
     * way — and rule 12a's 400 is a configuration error. Neither is retried, and
     * oidc_json_post_ex is called with retry disabled so neither can be. */
    if (kind != AXIAM_OK) return kind;

    cJSON *resp = body ? cJSON_Parse(body) : NULL;
    free(body);
    if (!resp) {
        axiam_http_response_dispose(&raw_resp);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, msgs->bad_body);
        return AXIAM_ERR_NETWORK;
    }
    out->user_id = json_opt(resp, "user_id");
    out->session_id = json_opt(resp, "session_id");
    out->redirect_uri = json_opt(resp, "redirect_uri");
    const cJSON *ttl = cJSON_GetObjectItemCaseSensitive(resp, "expires_in");
    out->expires_in = cJSON_IsNumber(ttl) ? axiam_lifetime_from_number(ttl->valuedouble) : 0;
    cJSON_Delete(resp);
    if (!out->user_id || !out->session_id) {
        axiam_sso_complete_result_dispose(out);
        axiam_http_response_dispose(&raw_resp);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, msgs->bad_shape);
        return AXIAM_ERR_NETWORK;
    }
    /* CONTRACT.md §5.2 rule 1's gate (C-12 question 5): this completion
     * establishes a NEW session whose response carries no LoginUserInfo at all
     * (§12.1 note 6) -- adopted exactly as axiam_client_adopt_session() adopts a
     * WebAuthn AUTHENTICATE ceremony: marks the client authenticated, drops any
     * device credential (mutual exclusivity), resolves tenant/org ids from the
     * Set-Cookie access token when present, and resets the acting-tenant gate to
     * "unknown" -- never a PREVIOUS session's organization_level/
     * reachable_tenant_ids leaking into this one. */
    int adopted = axiam_client_adopt_session(client, &raw_resp);
    axiam_http_response_dispose(&raw_resp);
    if (adopted != 1) {
        axiam_sso_complete_result_dispose(out);
        return axiam_client_not_adopted(adopted, err);
    }
    return AXIAM_OK;
}

axiam_error_kind_t axiam_sso_start(axiam_client_t *client, const char *federation_config_id,
                                   const char *redirect_uri, axiam_sso_start_result_t *out,
                                   axiam_error_t *err) {
    static const federation_msgs_t msgs = {
        "sso start failed",
        "sso start: malformed response body",
        "sso start: malformed OidcStartResponse",
    };
    return federation_start(client, PATH_SSO_START, federation_config_id, redirect_uri, &msgs,
                            out, err);
}

/* §12.1 rule 12e: both go as they came, and only when given. */
static void add_callback(cJSON *root, const char *callback_config_id, const char *iss) {
    if (!root) return;
    if (callback_config_id)
        cJSON_AddStringToObject(root, "callback_config_id", callback_config_id);
    if (iss) cJSON_AddStringToObject(root, "iss", iss);
}

axiam_error_kind_t axiam_sso_complete(axiam_client_t *client, const char *code,
                                      const char *state, axiam_sso_complete_result_t *out,
                                      axiam_error_t *err) {
    return axiam_sso_complete_from_callback(client, code, state, NULL, NULL, out, err);
}

axiam_error_kind_t axiam_sso_complete_from_callback(axiam_client_t *client, const char *code,
                                                    const char *state,
                                                    const char *callback_config_id,
                                                    const char *iss,
                                                    axiam_sso_complete_result_t *out,
                                                    axiam_error_t *err) {
    static const federation_msgs_t msgs = {
        "sso complete failed",
        "sso complete: malformed response body",
        "sso complete: malformed SsoLoginSuccessResponse",
    };
    axiam_error_reset(err);
    if (!out || !code || !state) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    cJSON *root = cJSON_CreateObject();
    if (root) {
        cJSON_AddStringToObject(root, "code", code);
        cJSON_AddStringToObject(root, "state", state);
    }
    add_callback(root, callback_config_id, iss);
    return federation_complete(client, PATH_SSO_COMPLETE, root, &msgs, out, err);
}

/* ------------------------------------------------------------------ */
/* §12.1 login providers (contract 1.37; rule 12a added at 1.38)       */
/* ------------------------------------------------------------------ */

/* Appends `name=<url-encoded value>` to *url, growing it. Returns 0 on success. */
static int query_append(char **url, size_t *len, size_t *cap, const char *name,
                        const char *value) {
    char *encoded = axiam_url_encode(value);
    if (!encoded) return -1;
    size_t need = *len + strlen(name) + strlen(encoded) + 2 + 1;
    if (need > *cap) {
        size_t next_cap = need * 2;
        char *grown = (char *)realloc(*url, next_cap);
        if (!grown) { free(encoded); return -1; }
        *url = grown;
        *cap = next_cap;
    }
    int written = snprintf(*url + *len, *cap - *len, "%c%s=%s",
                           strchr(*url, '?') ? '&' : '?', name, encoded);
    free(encoded);
    if (written < 0) return -1;
    *len += (size_t)written;
    return 0;
}

axiam_error_kind_t axiam_sso_providers(axiam_client_t *client, const char *org_id,
                                       const char *org_slug, const char *tenant_id,
                                       const char *tenant_slug,
                                       axiam_federation_provider_list_t *out,
                                       axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    /*
     * §12.1 note 9: NOTHING here is required, and nothing is refused
     * client-side. A request naming no workspace at all is still a request and
     * still answers 200 with an empty list — a client-side 400 would restore
     * exactly the two-valued organization-slug oracle the empty list removes.
     */
    const char *eff_org_id = org_id ? org_id : client->cfg->org_id;
    const char *eff_org_slug = org_slug ? org_slug : client->cfg->org_slug;
    const char *eff_tenant_id = tenant_id ? tenant_id : client->cfg->tenant_id;
    const char *eff_tenant_slug = tenant_slug ? tenant_slug : client->cfg->tenant_slug;

    size_t blen = strlen(client->cfg->base_url);
    while (blen > 0 && client->cfg->base_url[blen - 1] == '/') blen--;
    size_t cap = blen + sizeof(PATH_SSO_PROVIDERS) + 64;
    char *url = (char *)malloc(cap);
    if (!url) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    memcpy(url, client->cfg->base_url, blen);
    strcpy(url + blen, PATH_SSO_PROVIDERS);
    size_t len = strlen(url);

    /* §5.1: the UUID form replaces the matching slug form, as everywhere else. */
    int failed = 0;
    if (eff_org_id && eff_org_id[0])
        failed |= query_append(&url, &len, &cap, "org_id", eff_org_id);
    else if (eff_org_slug && eff_org_slug[0])
        failed |= query_append(&url, &len, &cap, "org_slug", eff_org_slug);
    if (!failed) {
        if (eff_tenant_id && eff_tenant_id[0])
            failed |= query_append(&url, &len, &cap, "tenant_id", eff_tenant_id);
        else if (eff_tenant_slug && eff_tenant_slug[0])
            failed |= query_append(&url, &len, &cap, "tenant_slug", eff_tenant_slug);
    }
    if (failed) {
        free(url);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    axiam_http_response_t resp;
    int rc = oidc_get(client, url, &resp);
    free(url);

    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }
    if (resp.status < 200 || resp.status >= 300) {
        axiam_error_kind_t kind = axiam_error_kind_from_http_status(resp.status);
        axiam_error_set(err, kind, resp.status, "sso providers failed");
        axiam_http_response_dispose(&resp);
        return kind;
    }

    cJSON *root = resp.body ? cJSON_Parse(resp.body) : NULL;
    axiam_http_response_dispose(&resp);
    const cJSON *items = root ? cJSON_GetObjectItemCaseSensitive(root, "providers") : NULL;
    if (!root || !cJSON_IsArray(items)) {
        cJSON_Delete(root);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "sso providers: malformed PublicFederationProvidersResponse");
        return AXIAM_ERR_NETWORK;
    }

    int n = cJSON_GetArraySize(items);
    if (n <= 0) {
        /* The empty list is the success (note 9), not a case to signal. */
        cJSON_Delete(root);
        return AXIAM_OK;
    }

    axiam_federation_provider_t *arr =
        (axiam_federation_provider_t *)calloc((size_t)n, sizeof(*arr));
    if (!arr) {
        cJSON_Delete(root);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    size_t kept = 0;
    for (int i = 0; i < n; i++) {
        const cJSON *entry = cJSON_GetArrayItem(items, i);
        if (!cJSON_IsObject(entry)) continue;
        axiam_federation_provider_t *p = &arr[kept];
        p->id = json_opt(entry, "id");
        p->provider_kind = json_opt(entry, "provider_kind");
        p->display_name = json_opt(entry, "display_name");
        /* The wire string, never an enum: a protocol the server adds later must
         * not fail the parse of the whole list (note 10). */
        p->protocol = json_opt(entry, "protocol");
        p->button_icon = json_opt(entry, "button_icon"); /* absent for most */
        const cJSON *mark = cJSON_GetObjectItemCaseSensitive(entry, "has_bundled_mark");
        p->has_bundled_mark = cJSON_IsTrue(mark) ? 1 : 0;
        const cJSON *inh = cJSON_GetObjectItemCaseSensitive(entry, "inherited");
        p->inherited = cJSON_IsTrue(inh) ? 1 : 0;
        if (!p->id || !p->protocol) {
            /* A member with no id or no protocol cannot start a login. Drop it
             * rather than failing the whole listing: the buttons that ARE usable
             * must still render. */
            free(p->id); free(p->provider_kind); free(p->display_name);
            free(p->protocol); free(p->button_icon);
            memset(p, 0, sizeof(*p));
            continue;
        }
        kept++;
    }
    cJSON_Delete(root);

    if (kept == 0) { free(arr); arr = NULL; }
    out->items = arr;
    out->count = kept;
    return AXIAM_OK;
}

axiam_error_kind_t axiam_sso_start_oauth2(axiam_client_t *client,
                                          const char *federation_config_id,
                                          const char *redirect_uri,
                                          axiam_sso_start_result_t *out,
                                          axiam_error_t *err) {
    static const federation_msgs_t msgs = {
        "sso start oauth2 failed",
        "sso start oauth2: malformed response body",
        "sso start oauth2: malformed OAuth2StartResponse",
    };
    return federation_start(client, PATH_SSO_OAUTH2_START, federation_config_id, redirect_uri,
                            &msgs, out, err);
}

axiam_error_kind_t axiam_sso_complete_oauth2(axiam_client_t *client, const char *code,
                                             const char *state,
                                             axiam_sso_complete_result_t *out,
                                             axiam_error_t *err) {
    return axiam_sso_complete_oauth2_from_callback(client, code, state, NULL, NULL, out, err);
}

axiam_error_kind_t axiam_sso_complete_oauth2_from_callback(axiam_client_t *client,
                                                           const char *code, const char *state,
                                                           const char *callback_config_id,
                                                           const char *iss,
                                                           axiam_sso_complete_result_t *out,
                                                           axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out || !code || !state) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    cJSON *root = cJSON_CreateObject();
    if (root) {
        cJSON_AddStringToObject(root, "state", state);
        cJSON_AddStringToObject(root, "code", code);
    }
    add_callback(root, callback_config_id, iss);
    static const federation_msgs_t msgs = {
        "sso complete oauth2 failed",
        "malformed response body",
        "malformed SsoLoginSuccessResponse",
    };
    return federation_complete(client, PATH_SSO_OAUTH2_CALLBACK, root, &msgs, out, err);
}

axiam_error_kind_t axiam_sso_complete_handoff(axiam_client_t *client, const char *code,
                                              axiam_sso_complete_result_t *out,
                                              axiam_error_t *err) {
    axiam_error_reset(err);
    if (!out || !code) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    memset(out, 0, sizeof(*out));
    if (oidc_client_unusable(client, err)) return AXIAM_ERR_NETWORK;

    /* The code is the whole request: no state, no workspace. */
    cJSON *root = cJSON_CreateObject();
    if (root) cJSON_AddStringToObject(root, "code", code);
    static const federation_msgs_t msgs = {
        "sso complete handoff failed",
        "malformed response body",
        "malformed SsoLoginSuccessResponse",
    };
    return federation_complete(client, PATH_SSO_HANDOFF, root, &msgs, out, err);
}
