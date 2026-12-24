#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cJSON.h"
#include <openssl/crypto.h>

#include "internal.h"

/* §19.1 path templates. Constants, never a URL with ids substituted in — a
 * metric label carrying a UUID is a cardinality bomb. */
#define PATH_AUTHZ_CHECK "/api/v1/authz/check"
#define PATH_AUTHZ_BATCH "/api/v1/authz/check/batch"

/* ------------------------------------------------------------------ */
/* Construction                                                       */
/* ------------------------------------------------------------------ */

axiam_client_t *axiam_client_new(const axiam_client_config_t *cfg, axiam_error_t *err) {
    if (axiam_client_config_validate(cfg, err) != AXIAM_OK) return NULL;

    axiam_client_t *c = calloc(1, sizeof(*c));
    if (!c) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return NULL;
    }
    c->cfg = axiam_client_config_clone(cfg);
    if (!c->cfg) {
        free(c);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return NULL;
    }
    /* §5.2 rule 1: the construction-time acting tenant seeds the mutable one
     * axiam_client_set_acting_tenant() rebinds. Already validated as a UUID by
     * axiam_client_config_set_acting_tenant(), so no second check here. */
    c->acting_tenant = axiam_strdup0(c->cfg->acting_tenant);
    pthread_mutex_init(&c->state_mtx, NULL);
    pthread_mutex_init(&c->refresh_mtx, NULL);
    pthread_cond_init(&c->refresh_cond, NULL);
    pthread_mutex_init(&c->jwks_mtx, NULL);
    pthread_cond_init(&c->jwks_cond, NULL);
    pthread_mutex_init(&c->revocation_mtx, NULL);
    /* §10.4 is off until a caller enables it; the interval is only read
     * once it is on, but a sane default keeps the field from being a
     * zero that would poll on every request if the flag ever moved. */
    c->revocation_poll_secs = AXIAM_REVOCATION_DEFAULT_POLL_SECS;
    /* §12: the discovery cache and the oidc_refresh single-flight get their own
     * locks. §9 rule 5 permits (and this SDK takes) a dedicated guard for the
     * OAuth2 token namespace rather than reusing the cookie-session one. */
    pthread_mutex_init(&c->oidc_config_mtx, NULL);
    pthread_mutex_init(&c->oidc_refresh_mtx, NULL);
    pthread_cond_init(&c->oidc_refresh_cond, NULL);
    c->refresh_result = AXIAM_OK;

    /* §16 */
    c->retry_enabled = c->cfg->retry_enabled;
    c->rand_seed = (unsigned int)(time(NULL) ^ (unsigned long)(uintptr_t)c);
    c->jitter_fn = axiam_default_jitter;
    c->jitter_ctx = &c->rand_seed;
    c->sleep_fn = axiam_default_sleep;
    c->sleep_ctx = NULL;
    c->clock_fn = axiam_default_clock;
    c->clock_ctx = NULL;

    /* §17: clamps internally; the config keeps the unclamped request so the
     * event below can name it. */
    axiam_memo_init(&c->memo, c->cfg->decision_memo_ttl_ms);

    /* §19 */
    c->telemetry.fn = c->cfg->telemetry_hook;
    c->telemetry.ctx = c->cfg->telemetry_ctx;

    /* §19.2 rule 6: a setting we lowered is reported, not swallowed. An
     * operator who set a 60-second memo TTL believes their staleness bound is
     * 60 seconds; it is five, and without this nothing anywhere says so.
     * Nothing is emitted when the request was already inside the limit — an
     * event that fires when nothing happened trains its reader to ignore it.
     * The memo TTL is the only clamped setting here: §16.1's table is not
     * configurable in this SDK, only switchable. */
    if (c->cfg->decision_memo_ttl_ms > 0 &&
        c->cfg->decision_memo_ttl_ms != axiam_memo_effective_ttl_ms(&c->memo)) {
        char requested[32];
        char effective[32];
        snprintf(requested, sizeof(requested), "%ldms", c->cfg->decision_memo_ttl_ms);
        snprintf(effective, sizeof(effective), "%ldms",
                 axiam_memo_effective_ttl_ms(&c->memo));
        axiam_telemetry_config_clamped(&c->telemetry, "decision_memo_ttl_ms",
                                       requested, effective, "\xc2\xa7""17.1 rule 2");
    }

    /* §12.4 rule 2: a configured JWKS TTL above 300 s is clamped, and the caller is told. */
    if (c->cfg->jwks_cache_ttl_s > AXIAM_JWKS_CACHE_TTL_SECS) {
        char requested[32];
        char effective[32];
        snprintf(requested, sizeof(requested), "%lds", c->cfg->jwks_cache_ttl_s);
        snprintf(effective, sizeof(effective), "%ds", AXIAM_JWKS_CACHE_TTL_SECS);
        axiam_telemetry_config_clamped(&c->telemetry, "jwks_cache_ttl_s", requested, effective,
                                       "\xc2\xa7""12.4 rule 2");
    }

    if (cfg->transport) {
        c->transport = cfg->transport;
        c->transport_ctx = cfg->transport_ctx;
    } else {
        c->curl_ctx = axiam_curl_ctx_new(c->cfg);
        if (!c->curl_ctx) {
            axiam_client_free(c);
            axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "failed to init HTTP transport");
            return NULL;
        }
        c->transport = axiam_curl_transport;
        c->transport_ctx = c->curl_ctx;
    }
    return c;
}

/* CONTRACT.md §6.2 rules 4 and 5. The bundled transport is the only one this SDK
 * configures; a caller-supplied one (cfg->transport) has no curl_ctx and reports 0. */
static void *pq_curl_ctx(const axiam_client_t *client) {
    axiam_client_t *c = (axiam_client_t *)client;
    pthread_mutex_lock(&c->state_mtx);
    void *ctx = c->closed ? NULL : c->curl_ctx;
    pthread_mutex_unlock(&c->state_mtx);
    return ctx;
}

axiam_post_quantum_kex_t axiam_post_quantum_kex_available(const axiam_client_t *client) {
    axiam_post_quantum_kex_t out = {0};
    if (!client) out.rest = axiam_curl_pq_group_list(0) != NULL;
    else out.rest = axiam_curl_ctx_offers_pq(pq_curl_ctx(client));
    return out;
}

int axiam_client_negotiated_key_exchange_group(const axiam_client_t *client, char *buf,
                                               size_t buf_len) {
    if (!client) return 0;
    return axiam_curl_ctx_kex_group(pq_curl_ctx(client), buf, buf_len);
}

static void jwks_free(struct axiam_jwk *j) {
    while (j) {
        struct axiam_jwk *n = j->next;
        free(j->kid);
        free(j);
        j = n;
    }
}

void axiam_client_close(axiam_client_t *client) {
    if (!client) return;

    /* §18.1 rule 2: idempotent. The flag is checked and set under the same
     * lock, so two threads racing on close cannot both reach the release
     * below — cleanup runs from error paths, and an error path that
     * double-frees hides the original failure. */
    pthread_mutex_lock(&client->state_mtx);
    if (client->closed) {
        pthread_mutex_unlock(&client->state_mtx);
        return;
    }
    client->closed = 1;
    client->cred_epoch++;
    /* §18.1 rule 3: the cookie jar and the CSRF token go with the handles.
     * §18.1 rule 6: the CSRF token is scrubbed rather than merely freed. */
    if (client->csrf_token) {
        axiam_secure_zero(client->csrf_token, strlen(client->csrf_token));
        free(client->csrf_token);
        client->csrf_token = NULL;
    }
    /* §7 / §18.1 rule 3: the device credential is secret material and goes
     * with the other handles -- axiam_sensitive_free() zeroizes it. */
    axiam_sensitive_free(client->device_access_token);
    client->device_access_token = NULL;
    client->device_session = 0;
    pthread_mutex_unlock(&client->state_mtx);

    /* NO REQUEST IS ISSUED HERE (§18.1 rule 5). The server-side session
     * deliberately outlives the client object — that is what lets a process
     * restart and resume — so a close() that logged out would silently end
     * every user's session on each deploy. */
    if (client->curl_ctx) {
        axiam_curl_ctx_free(client->curl_ctx);
        client->curl_ctx = NULL;
    }
    /* The transport pointer goes too: a call that slipped past the closed
     * check must fail on the flag, never dereference a freed ctx. */
    client->transport = NULL;
    client->transport_ctx = NULL;

    pthread_mutex_lock(&client->jwks_mtx);
    jwks_free(client->jwks);
    client->jwks = NULL;
    client->jwks_valid = 0;
    free(client->jwks_etag);
    client->jwks_etag = NULL;
    client->jwks_refetch_cooldown_until = 0;
    pthread_mutex_unlock(&client->jwks_mtx);

    /* §18.1 rule 3: the §12 discovery cache goes with the other handles. It
     * holds no credential — an endpoint map is not a secret — but leaving it
     * behind would let a reopened client serve a document it never re-fetched. */
    axiam_oidc_client_dispose(client);

    axiam_memo_clear(&client->memo);
}

void axiam_client_free(axiam_client_t *client) {
    if (!client) return;
    /* §18.1 rule 1 names axiam_client_free as this SDK's canonical shutdown, so
     * free alone must still be complete: close first when the caller did not. */
    axiam_client_close(client);
    axiam_client_config_free(client->cfg);
    free(client->csrf_token);
    free(client->resolved_tenant_id);
    free(client->resolved_org_id);
    free(client->principal_tenant_id);
    free(client->acting_tenant);
    if (client->reachable_tenant_ids) {
        for (size_t i = 0; i < client->reachable_tenant_ids_count; i++)
            free(client->reachable_tenant_ids[i]);
        free(client->reachable_tenant_ids);
    }
    axiam_uma_config_dispose(&client->uma_config);
    axiam_oidc_config_dispose(&client->oidc_config);
    axiam_memo_destroy(&client->memo);
    pthread_mutex_destroy(&client->state_mtx);
    pthread_mutex_destroy(&client->refresh_mtx);
    pthread_cond_destroy(&client->refresh_cond);
    axiam_revocation_dispose(client);
    pthread_mutex_destroy(&client->revocation_mtx);
    pthread_mutex_destroy(&client->jwks_mtx);
    pthread_cond_destroy(&client->jwks_cond);
    pthread_mutex_destroy(&client->oidc_config_mtx);
    pthread_mutex_destroy(&client->oidc_refresh_mtx);
    pthread_cond_destroy(&client->oidc_refresh_cond);
    free(client);
}

/* §18.1 rule 4: use after close is an error, not undefined. Every entry point
 * runs this first, so a call on a closed client names its cause rather than
 * reconnecting or reading freed memory. */
static int client_is_closed(axiam_client_t *c) {
    if (!c) return 0;
    pthread_mutex_lock(&c->state_mtx);
    int closed = c->closed;
    pthread_mutex_unlock(&c->state_mtx);
    return closed;
}

static axiam_error_kind_t closed_error(axiam_error_t *err) {
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                    "client is closed (CONTRACT.md \xc2\xa7""18.1 rule 4)");
    return AXIAM_ERR_NETWORK;
}

unsigned long axiam_client_refresh_count(const axiam_client_t *client) {
    return client ? client->refresh_count : 0;
}

/* ------------------------------------------------------------------ */
/* Request plumbing                                                   */
/* ------------------------------------------------------------------ */

static char *build_url(const axiam_client_t *c, const char *path) {
    const char *base = c->cfg->base_url;
    size_t blen = strlen(base);
    while (blen > 0 && base[blen - 1] == '/') blen--;
    size_t n = blen + strlen(path) + 1;
    char *url = malloc(n);
    if (!url) return NULL;
    memcpy(url, base, blen);
    strcpy(url + blen, path);
    return url;
}

static const char *tenant_header_value(const axiam_client_t *c) {
    if (c->cfg->tenant_id && c->cfg->tenant_id[0]) return c->cfg->tenant_id;
    return c->cfg->tenant_slug;
}

/* A malloc'd copy of the currently-set acting tenant (NULL if none), taken under
 * the lock that also guards axiam_client_set_acting_tenant()'s writes. Shared by
 * build_headers() and the §17 memo key. */
static char *current_acting_tenant(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    char *copy = axiam_strdup0(c->acting_tenant);
    pthread_mutex_unlock(&c->state_mtx);
    return copy;
}

static axiam_kv_t *build_headers(axiam_client_t *c, int state_changing, int has_body,
                                 int oauth2) {
    axiam_kv_t *h = NULL;
    /* §5: X-Tenant-ID on every request. */
    h = axiam_kv_append(h, "X-Tenant-ID", tenant_header_value(c));
    /* §5.2 rule 1 (contract 1.51): X-Axiam-Tenant is sent on EVERY /api/v1 REST
     * call -- management, check_access/batch_check, refresh, logout, and the
     * self-service and WebAuthn POSTs -- exactly when set, and absent byte for
     * byte as before 1.51 when it is not. §5.2.2 rule 4 forbids clearing or
     * rewriting it for the self-service routes; this function draws no such
     * distinction, so none is made. */
    char *acting = current_acting_tenant(c);
    if (acting) h = axiam_kv_append(h, "X-Axiam-Tenant", acting);
    free(acting);
    /* §6.1 rule 6: a device credential rides as an explicit bearer header, never
     * the cookie jar -- and travels with an EXPLICIT EMPTY Cookie header, which
     * axiam_curl_transport() reads as a signal to withhold the whole jar for
     * this one request (snapshot, clear, perform, restore -- see that
     * function's comment for why a plain empty-header line does not, on its
     * own, suppress libcurl's cookie-engine header). A caller-supplied
     * transport that has no cookie jar at all can ignore an empty Cookie
     * entry with no ill effect: this header exists to name the intent
     * (§6.1 rule 6), not to demand a literal wire byte. */
    char *bearer = NULL;
    /* §6.1 rule 11: no /oauth2/* request carries an adopted credential (GET /oauth2/jwks and
     * /oauth2/revocations go through here; the token, device and PAR endpoints do not). */
    if (!oauth2) {
        pthread_mutex_lock(&c->state_mtx);
        bearer = c->device_access_token
                     ? axiam_strdup0(axiam_sensitive_reveal(c->device_access_token))
                     : NULL;
        pthread_mutex_unlock(&c->state_mtx);
    }
    if (bearer) {
        char value[2048];
        snprintf(value, sizeof(value), "Bearer %s", bearer);
        h = axiam_kv_append(h, "Authorization", value);
        h = axiam_kv_append(h, "Cookie", "");
        axiam_secure_zero(bearer, strlen(bearer));
        axiam_secure_zero(value, sizeof(value));
        free(bearer);
    }
    if (has_body) h = axiam_kv_append(h, "Content-Type", "application/json");
    h = axiam_kv_append(h, "Accept", "application/json");
    /* §3: echo captured CSRF token on state-changing methods. */
    if (state_changing) {
        pthread_mutex_lock(&c->state_mtx);
        if (c->csrf_token) h = axiam_kv_append(h, "X-CSRF-Token", c->csrf_token);
        pthread_mutex_unlock(&c->state_mtx);
    }
    return h;
}

static void capture_csrf(axiam_client_t *c, const axiam_http_response_t *resp,
                         unsigned long sent_under) {
    const char *tok = axiam_kv_get(resp->headers, "X-CSRF-Token");
    if (!tok) return;
    pthread_mutex_lock(&c->state_mtx);
    if (c->cred_epoch == sent_under) {
        free(c->csrf_token);
        c->csrf_token = axiam_strdup0(tok);
    }
    pthread_mutex_unlock(&c->state_mtx);
}

unsigned long axiam_client_epoch(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    unsigned long epoch = c->cred_epoch;
    pthread_mutex_unlock(&c->state_mtx);
    return epoch;
}

unsigned long axiam_client_generation(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    unsigned long generation = c->cred_epoch + c->tenant_switches; /* both only grow */
    pthread_mutex_unlock(&c->state_mtx);
    return generation;
}

static unsigned long credentials_changing(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    unsigned long epoch = ++c->cred_epoch;
    pthread_mutex_unlock(&c->state_mtx);
    return epoch;
}

_Thread_local axiam_send_t *axiam_sending;

int axiam_client_may_send(const axiam_send_t *send) {
    return !send->bound || axiam_client_epoch(send->client) == send->made_under;
}

void axiam_client_sent(axiam_send_t *send) {
    if (!send->changing) return;
    send->after = credentials_changing(send->client);
    send->settled = 1;
}

/* The calls that establish or end a session. */
static int changes_credentials(const char *url) {
    static const char *const PATHS[] = {
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/device",
        "/api/v1/auth/mfa/verify",
        "/api/v1/auth/mfa/setup/confirm",
        "/api/v1/auth/opaque/login/finish",
        "/api/v1/auth/webauthn/authenticate/finish",
        "/api/v1/auth/webauthn/authenticate/discoverable/finish",
        "/api/v1/auth/webauthn/setup/register/finish",
        "/api/v1/auth/federation/handoff",
        "/api/v1/auth/federation/oidc/callback",
        "/api/v1/auth/federation/oauth2/callback",
    };
    for (size_t i = 0; i < sizeof(PATHS) / sizeof(PATHS[0]); i++)
        if (strstr(url, PATHS[i])) return 1;
    return 0;
}

/* The calls that act for the signed-in principal: none is sent after a logout. */
static int needs_session(const char *url) {
    if (!strstr(url, "/api/v1/")) return 0;
    if (!strstr(url, "/api/v1/auth/")) return 1;
    return strstr(url, "/api/v1/auth/refresh") || strstr(url, "/api/v1/auth/mfa/enroll") ||
           strstr(url, "/api/v1/auth/mfa/confirm") ||
           strstr(url, "/api/v1/auth/webauthn/register/");
}

static int exchange_under(axiam_client_t *c, unsigned long made_under,
                          const axiam_http_request_t *req, axiam_http_response_t *resp,
                          int capture) {
    pthread_mutex_lock(&c->state_mtx);
    int refused = c->signed_out && needs_session(req->url);
    pthread_mutex_unlock(&c->state_mtx);
    if (refused) {
        resp->status = 401; /* §9 rule 9: AuthError, with no wire call */
        return 0;
    }
    int changing = changes_credentials(req->url);
    /* §9 rule 8: what acts for the principal goes out under the session it was made in. */
    axiam_send_t send = {0};
    send.client = c;
    send.made_under = made_under;
    send.changing = changing;
    send.bound = needs_session(req->url);
    if (changing) credentials_changing(c);
    unsigned long sent_under = axiam_client_epoch(c);
    if (!axiam_client_may_send(&send)) {
        resp->status = 401; /* AuthError, with no wire call */
        return 0;
    }
    axiam_send_t *outer = axiam_sending;
    axiam_sending = &send;
    int rc = c->transport(c->transport_ctx, req, resp);
    axiam_sending = outer;
    if (changing) sent_under = send.settled ? send.after : credentials_changing(c);
    if (capture) capture_csrf(c, resp, sent_under);
    return rc;
}

int axiam_client_exchange(axiam_client_t *c, const axiam_http_request_t *req,
                          axiam_http_response_t *resp, int capture) {
    return exchange_under(c, axiam_client_epoch(c), req, resp, capture);
}

/* §9 rule 9: whatever the server answered, the client ends up holding nothing. */
static void sign_out(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    c->cred_epoch++;
    c->signed_out = 1;
    c->authenticated = 0;
    if (c->csrf_token) {
        axiam_secure_zero(c->csrf_token, strlen(c->csrf_token));
        free(c->csrf_token);
        c->csrf_token = NULL;
    }
    axiam_sensitive_free(c->device_access_token);
    c->device_access_token = NULL;
    c->device_session = 0;
    void *curl_ctx = c->curl_ctx;
    pthread_mutex_unlock(&c->state_mtx);
    if (curl_ctx) axiam_curl_ctx_clear_cookies(curl_ctx);
}

/* Perform one transport round-trip for a path. state_changing controls CSRF. */
static int transport_once_ex(axiam_client_t *c, unsigned long made_under,
                             const char *method, const char *path,
                             const char *body, int state_changing, int replayable,
                             size_t max_response_bytes, int discard_body,
                             const char *if_none_match, axiam_http_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    char *url = build_url(c, path);
    if (!url) return -1;
    /* Contract 1.63, §6.1 rule 11 / §12.1 rule 3: an /oauth2/ ... request carries no session
     * cookie and no X-CSRF-Token -- the endpoint authenticates by the client and the grant. */
    int oauth2 = strncmp(path, "/oauth2/", 8) == 0;
    axiam_kv_t *headers = build_headers(c, state_changing && !oauth2, body != NULL, oauth2);
    if (oauth2) headers = axiam_kv_append(headers, "Cookie", ""); /* withhold the jar */
    if (if_none_match) headers = axiam_kv_append(headers, "If-None-Match", if_none_match);

    axiam_http_request_t req = {0};
    req.method = method;
    req.url = url;
    req.headers = headers;
    req.body = body;
    req.body_len = body ? strlen(body) : 0;
    req.replayable = replayable;
    req.max_response_bytes = max_response_bytes;
    req.discard_body = discard_body;

    int rc = exchange_under(c, made_under, &req, resp, 1);

    axiam_kv_free(headers);
    free(url);
    return rc;
}

/* The default: a request this SDK never sends twice (§34.2 P11). Only the §16 retry loop
 * below says otherwise. */
static int transport_once(axiam_client_t *c, const char *method, const char *path,
                          const char *body, int state_changing,
                          axiam_http_response_t *resp) {
    return transport_once_ex(c, axiam_client_epoch(c), method, path, body, state_changing, 0, 0, 0,
                             NULL, resp);
}

int axiam_client_send_raw(axiam_client_t *c, const char *method, const char *path,
                          const char *body, axiam_http_response_t *resp) {
    return transport_once(c, method, path, body, 1, resp);
}

int axiam_client_send_raw_capped(axiam_client_t *c, unsigned long made_under,
                                 const char *method, const char *path,
                                 const char *body, size_t max_response_bytes, int discard_body,
                                 axiam_http_response_t *resp) {
    return transport_once_ex(c, made_under, method, path, body, 1, 0, max_response_bytes,
                             discard_body, NULL, resp);
}

int axiam_client_get_conditional(axiam_client_t *c, const char *path, const char *etag,
                                 axiam_http_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    if (!c || !path) return -1;
    if (client_is_closed(c)) return -1;   /* callers name the §18.1 rule 4 cause themselves */
    return transport_once_ex(c, axiam_client_epoch(c), "GET", path, NULL, 0, 0, 0, 0, etag, resp);
}

char *axiam_client_url(const axiam_client_t *c, const char *path) {
    return (c && path) ? build_url(c, path) : NULL;
}

int axiam_client_send_bare(axiam_client_t *c, const char *method, const char *url,
                           axiam_kv_t *headers, const char *body,
                           axiam_http_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    /* The empty Cookie entry is a SIGNAL, not a wire header: axiam_curl_transport()
     * reads it as "withhold the jar for this request" (see the comment there). Without
     * it the request would carry the session cookie, which §28.12.2 rule 3 forbids --
     * so failing to allocate it fails the request rather than sending it anyway. */
    axiam_kv_t *signal = axiam_kv_append(NULL, "Cookie", "");
    if (!signal) {
        axiam_kv_free(headers);
        return -1;
    }
    signal->next = headers;

    axiam_http_request_t req = {0};
    req.method = method;
    req.url = url;
    req.headers = signal;
    req.body = body;
    req.body_len = body ? strlen(body) : 0;

    int rc = c->transport(c->transport_ctx, &req, resp);
    axiam_kv_free(signal);
    return rc;
}

int axiam_client_is_shut(axiam_client_t *c) { return client_is_closed(c); }

axiam_error_kind_t axiam_client_shut_error(axiam_error_t *err) { return closed_error(err); }

void axiam_client_drop_memo(axiam_client_t *c) {
    if (c) axiam_memo_clear(&c->memo);
}

const axiam_client_config_t *axiam_client_config_of(const axiam_client_t *c) {
    return c ? c->cfg : NULL;
}

int axiam_client_has_session(axiam_client_t *c) {
    if (!c) return 0;
    pthread_mutex_lock(&c->state_mtx);
    int has = c->authenticated;
    pthread_mutex_unlock(&c->state_mtx);
    return has;
}

axiam_error_kind_t axiam_client_raw_get(axiam_client_t *c, const char *path,
                                        char **out_body, axiam_error_t *err) {
    if (out_body) *out_body = NULL;
    if (!c || !path) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(c)) return closed_error(err);
    axiam_http_response_t resp;
    int rc = transport_once(c, "GET", path, NULL, 0, &resp);
    axiam_error_kind_t kind;
    if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
    } else if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
        if (out_body) *out_body = axiam_strdup0(resp.body ? resp.body : "");
    } else {
        kind = axiam_error_kind_from_http_status(resp.status);
        axiam_error_set(err, kind, resp.status, "request failed");
    }
    axiam_http_response_dispose(&resp);
    return kind;
}

/* ------------------------------------------------------------------ */
/* Single-flight refresh (§9)                                         */
/* ------------------------------------------------------------------ */

/* The actual refresh transport call (leader only). */
static axiam_error_kind_t session_changed(axiam_error_t *err) {
    axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                    "the session changed under this call (login, logout, close or tenant switch)");
    return AXIAM_ERR_AUTH;
}

static axiam_error_kind_t perform_refresh(axiam_client_t *c, unsigned long epoch,
                                          axiam_error_t *err) {
    /* Prefer the UUIDs resolved from the access-token claims (D-14); fall back
     * to any UUID-form construction options. A slug is never valid here. */
    pthread_mutex_lock(&c->state_mtx);
    const char *tid = c->resolved_tenant_id ? c->resolved_tenant_id : c->cfg->tenant_id;
    const char *oid = c->resolved_org_id ? c->resolved_org_id : c->cfg->org_id;
    char *body = axiam_build_refresh_body(tid, oid);
    pthread_mutex_unlock(&c->state_mtx);
    if (!body) {
        /* Cannot build a refresh (need tenant_id + org_id UUIDs). */
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "cannot refresh: tenant_id and org_id required");
        return AXIAM_ERR_AUTH;
    }
    axiam_http_response_t resp;
    /* Made under `epoch`: a refresh still queued when the session changes is not sent. */
    int rc = transport_once_ex(c, epoch, "POST", "/api/v1/auth/refresh", body, 1, 0, 0, 0, NULL,
                               &resp);
    free(body);
    axiam_error_kind_t kind;
    if (axiam_client_epoch(c) != epoch) {
        /* §9 rule 8: whatever it answered, it says nothing about the session held now. */
        kind = session_changed(err);
    } else if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "refresh transport failure");
    } else if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
    } else {
        /* §9.3: a 401 on refresh means re-authenticate; no retry loop. */
        kind = axiam_error_kind_from_http_status(resp.status);
        if (kind == AXIAM_OK) kind = AXIAM_ERR_AUTH;
        pthread_mutex_lock(&c->state_mtx);
        c->authenticated = 0;
        pthread_mutex_unlock(&c->state_mtx);
        axiam_error_set(err, kind, resp.status, "token refresh failed");
    }
    axiam_http_response_dispose(&resp);
    return kind;
}

/* Coalesce concurrent refreshes: exactly one leader performs the refresh; all
 * other callers block and share its result (§9). */
static axiam_error_kind_t single_flight_refresh(axiam_client_t *c, unsigned long epoch,
                                                axiam_error_t *err) {
    double started = axiam_telemetry_installed(&c->telemetry) ? axiam_now_ms() : 0.0;

    pthread_mutex_lock(&c->refresh_mtx);
    for (;;) {
        /* §9 rule 8: a caller whose session is gone neither joins nor starts a refresh. */
        if (axiam_client_epoch(c) != epoch) {
            pthread_mutex_unlock(&c->refresh_mtx);
            return session_changed(err);
        }
        if (!c->refresh_in_flight) break;
        unsigned long flight = c->refresh_epoch;
        while (c->refresh_in_flight)
            pthread_cond_wait(&c->refresh_cond, &c->refresh_mtx);
        /* A flight of an earlier session says nothing to this caller: it leads its own. */
        if (flight != epoch) continue;
        axiam_error_kind_t r = c->refresh_result;
        pthread_mutex_unlock(&c->refresh_mtx);
        /* §19.1 refresh: the caller waited on somebody else's refresh. The
         * distinction is the whole value of the event — a follower's latency
         * is the leader's, and without the role they are indistinguishable. */
        axiam_telemetry_refresh(&c->telemetry, AXIAM_REFRESH_FOLLOWER,
                                axiam_telemetry_installed(&c->telemetry)
                                    ? axiam_now_ms() - started
                                    : 0.0);
        if (axiam_client_epoch(c) != epoch) return session_changed(err);
        if (r != AXIAM_OK)
            axiam_error_set(err, r, 0, "token refresh failed");
        return r;
    }
    c->refresh_in_flight = 1;
    c->refresh_epoch = epoch;
    pthread_mutex_unlock(&c->refresh_mtx);

    axiam_error_kind_t r = perform_refresh(c, epoch, err);

    pthread_mutex_lock(&c->refresh_mtx);
    c->refresh_in_flight = 0;
    c->refresh_result = r;
    c->refresh_count++;
    pthread_cond_broadcast(&c->refresh_cond);
    pthread_mutex_unlock(&c->refresh_mtx);

    /* §17.1 rule 9: a refresh is a credential change. */
    axiam_memo_clear(&c->memo);
    axiam_telemetry_refresh(&c->telemetry, AXIAM_REFRESH_LEADER,
                            axiam_telemetry_installed(&c->telemetry)
                                ? axiam_now_ms() - started
                                : 0.0);
    return r;
}

/* ------------------------------------------------------------------ */
/* Response parsing helpers                                           */
/* ------------------------------------------------------------------ */

static char *json_dup_str(const cJSON *obj, const char *key) {
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(it) && it->valuestring) return axiam_strdup0(it->valuestring);
    return NULL;
}

/* Lift a string claim into a Sensitive handle (§7) and scrub the plaintext
 * copy left inside the parsed document. Returns NULL when absent. */
static axiam_sensitive_t *json_dup_sensitive(cJSON *obj, const char *key) {
    cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsString(it) || !it->valuestring) return NULL;
    axiam_sensitive_t *s = axiam_sensitive_new(it->valuestring);
    axiam_secure_zero(it->valuestring, strlen(it->valuestring));
    return s;
}

/* Scrub a request body that carried credentials before releasing it (§7). */
static void free_scrubbed(char *body) {
    if (!body) return;
    axiam_secure_zero(body, strlen(body));
    free(body);
}

static long json_get_long(const cJSON *obj, const char *key) {
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsNumber(it)) return axiam_lifetime_from_number(it->valuedouble);
    return 0;
}

/* Decode a string claim out of a compact JWT WITHOUT verifying its signature.
 * Used only to recover the tenant_id/org_id the client must echo in the refresh
 * body (the server re-derives and re-validates the authoritative org_id, so this
 * carries no trust weight). Returns a malloc'd value or NULL. */
static char *jwt_claim_dup(const char *jwt, const char *claim) {
    if (!jwt) return NULL;
    const char *dot1 = strchr(jwt, '.');
    if (!dot1) return NULL;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) return NULL;
    size_t payload_len = (size_t)(dot2 - (dot1 + 1));
    size_t out_len = 0;
    unsigned char *raw = axiam_b64url_decode(dot1 + 1, payload_len, &out_len);
    if (!raw) return NULL;
    char *json = malloc(out_len + 1);
    if (!json) { free(raw); return NULL; }
    memcpy(json, raw, out_len);
    json[out_len] = '\0';
    free(raw);
    cJSON *root = cJSON_Parse(json);
    free(json);
    if (!root) return NULL;
    char *val = json_dup_str(root, claim);
    cJSON_Delete(root);
    return val;
}

/* Recover the axiam_access cookie's value from the response's Set-Cookie
 * headers (a login sets several cookies). Returns a borrowed pointer into the
 * header list, or NULL. */
static const char *access_cookie_from_headers(const axiam_kv_t *headers) {
    for (const axiam_kv_t *kv = headers; kv; kv = kv->next) {
        if (axiam_str_ieq(kv->key, "Set-Cookie") && kv->value &&
            strncmp(kv->value, "axiam_access=", 13) == 0) {
            return kv->value + 13;
        }
    }
    return NULL;
}

/* After a successful login/verify_mfa, resolve tenant_id/org_id from the
 * access-token claims so refresh() can supply the required UUIDs even when the
 * client was constructed with slugs (D-14). Best-effort; leaves prior values
 * on any decode failure. */
static void resolve_ids_from_login(axiam_client_t *c, const axiam_http_response_t *resp) {
    const char *access = access_cookie_from_headers(resp->headers);
    if (!access) return;
    /* The cookie value may carry attributes ("axiam_access=JWT; Path=/; ..."):
     * copy just the token up to the first ';'. */
    size_t tok_len = strcspn(access, ";");
    char *jwt = malloc(tok_len + 1);
    if (!jwt) return;
    memcpy(jwt, access, tok_len);
    jwt[tok_len] = '\0';

    char *tid = jwt_claim_dup(jwt, "tenant_id");
    char *oid = jwt_claim_dup(jwt, "org_id");
    free(jwt);

    pthread_mutex_lock(&c->state_mtx);
    if (tid) { free(c->resolved_tenant_id); c->resolved_tenant_id = tid; }
    if (oid) { free(c->resolved_org_id); c->resolved_org_id = oid; }
    pthread_mutex_unlock(&c->state_mtx);
}

/* ------------------------------------------------------------------ */
/* Auth operations                                                    */
/* ------------------------------------------------------------------ */

void axiam_login_result_dispose(axiam_login_result_t *r) {
    if (!r) return;
    /* §7: the MFA challenge/setup tokens are secrets — zeroized on release. */
    axiam_sensitive_free(r->challenge_token);
    axiam_sensitive_free(r->setup_token);
    free(r->session_id);
    free(r->user_id);
    free(r->username);
    free(r->email);
    free(r->tenant_id);
    free(r->principal_tenant_id);
    free(r->principal_tenant_slug);
    free(r->org_id);
    if (r->reachable_tenant_ids) {
        for (size_t i = 0; i < r->reachable_tenant_ids_count; i++)
            free(r->reachable_tenant_ids[i]);
        free(r->reachable_tenant_ids);
    }
    memset(r, 0, sizeof(*r));
}

/* Copy `user.reachable_tenant_ids` into *ids / *count, keeping its string members.
 * Leaves both untouched when the member is absent, not an array, empty, or keeps no
 * string -- an empty list stays NULL, because a zero-length one would read as
 * "reaches nothing" (§5.2.3). */
static void read_reachable_tenant_ids(const cJSON *user, char ***ids_out, size_t *count_out) {
    const cJSON *reach = cJSON_GetObjectItemCaseSensitive(user, "reachable_tenant_ids");
    if (!cJSON_IsArray(reach)) return;
    size_t n = (size_t) cJSON_GetArraySize(reach);
    if (n == 0) return;
    char **ids = (char **) calloc(n, sizeof(char *));
    if (!ids) return;
    size_t kept = 0;
    for (size_t i = 0; i < n; i++) {
        const cJSON *e = cJSON_GetArrayItem(reach, (int) i);
        if (cJSON_IsString(e) && e->valuestring)
            ids[kept++] = axiam_strdup0(e->valuestring);
    }
    if (kept > 0) {
        *ids_out = ids;
        *count_out = kept;
    } else {
        free(ids);
    }
}

/* CONTRACT.md §5.2.2 / §5.2.3: where this principal LIVES and how far it reaches,
 * read off the login response's `user` object.
 *
 * Two rules are applied here rather than left to the caller, because both are easy to
 * lose and each is the whole point of its field:
 *
 * - An absent `principal_tenant_id` means EQUAL to the acting tenant, not unknown. A
 *   server older than contract 1.34 omits it and cannot switch the acting tenant
 *   either, so `tenant_id` is not a guess there — it is the only value the field could
 *   have had.
 * - An empty `reachable_tenant_ids` stays NULL. A zero-length list would read as
 *   "reaches nothing", the exact opposite of what an omitted field means.
 *
 * The principal tenant is also cached on the client, so a later
 * axiam_opaque_enrollment_for_self() can seal a record against the account's own tenant
 * with no second round trip. */
static void read_principal_scope(axiam_client_t *c, const cJSON *user,
                                 axiam_login_result_t *out) {
    out->principal_tenant_id = json_dup_str(user, "principal_tenant_id");
    if (!out->principal_tenant_id && out->tenant_id)
        out->principal_tenant_id = axiam_strdup0(out->tenant_id);
    out->principal_tenant_slug = json_dup_str(user, "principal_tenant_slug");
    out->org_id = json_dup_str(user, "org_id");

    read_reachable_tenant_ids(user, &out->reachable_tenant_ids,
                              &out->reachable_tenant_ids_count);

    if (out->principal_tenant_id) {
        pthread_mutex_lock(&c->state_mtx);
        free(c->principal_tenant_id);
        c->principal_tenant_id = axiam_strdup0(out->principal_tenant_id);
        pthread_mutex_unlock(&c->state_mtx);
    }
}

/*
 * CONTRACT.md §5.2 rule 1's gate, refreshed on every response that COMPLETES A NEW
 * SESSION -- reset first, unconditionally, then populated ONLY when `user` is
 * non-NULL (a response that actually carries LoginUserInfo: password login,
 * verify_mfa, OPAQUE finish, an MFA or WebAuthn setup completion). A response
 * without one -- WebAuthn AUTHENTICATE, the device mTLS login -- leaves the gate at
 * "nothing to gate on" (principal_gate_known = 0) rather than recording
 * organization_level = false by default, which would refuse a caller the server
 * would admit.
 *
 * This is what makes axiam_client_set_acting_tenant() correct across a credential
 * change on one client object without a fresh axiam_client_t: a previous session's
 * organization_level must never leak into a new one that reports nothing (the
 * defect found in the TypeScript/C#/Go ports — C-4/C-5's lesson).
 */
static void update_principal_gate(axiam_client_t *c, const cJSON *user) {
    pthread_mutex_lock(&c->state_mtx);
    c->organization_level = 0;
    if (c->reachable_tenant_ids) {
        for (size_t i = 0; i < c->reachable_tenant_ids_count; i++)
            free(c->reachable_tenant_ids[i]);
        free(c->reachable_tenant_ids);
        c->reachable_tenant_ids = NULL;
        c->reachable_tenant_ids_count = 0;
    }
    c->principal_gate_known = 0;
    if (user) {
        const cJSON *org_level = cJSON_GetObjectItemCaseSensitive(user, "organization_level");
        c->organization_level = cJSON_IsTrue(org_level) ? 1 : 0;
        read_reachable_tenant_ids(user, &c->reachable_tenant_ids,
                                  &c->reachable_tenant_ids_count);
        c->principal_gate_known = 1;
    }
    pthread_mutex_unlock(&c->state_mtx);
}

/* §5.2 rule 1 / §17.1 rule 9-shaped hygiene: a credential change clears what the
 * PREVIOUS credential was allowed to do. Frees the current acting tenant and drops
 * the gate to "unknown" without asserting a new one -- the caller re-establishes it
 * by logging in again or by calling axiam_client_set_acting_tenant() explicitly. */
static void reset_acting_tenant_and_gate(axiam_client_t *c) {
    pthread_mutex_lock(&c->state_mtx);
    free(c->acting_tenant);
    c->acting_tenant = NULL;
    c->organization_level = 0;
    c->principal_gate_known = 0;
    if (c->reachable_tenant_ids) {
        for (size_t i = 0; i < c->reachable_tenant_ids_count; i++)
            free(c->reachable_tenant_ids[i]);
        free(c->reachable_tenant_ids);
        c->reachable_tenant_ids = NULL;
        c->reachable_tenant_ids_count = 0;
    }
    pthread_mutex_unlock(&c->state_mtx);
}

static axiam_error_kind_t parse_login_like(axiam_client_t *c, axiam_http_response_t *resp,
                                           axiam_login_result_t *out, axiam_error_t *err) {
    long status = resp->status;
    cJSON *root = resp->body ? cJSON_Parse(resp->body) : NULL;

    axiam_error_kind_t kind = AXIAM_OK;
    if (status == 202) {
        /* MFA required — checked before the generic 2xx success branch. */
        if (out) {
            out->mfa_required = 1;
            out->challenge_token = root ? json_dup_sensitive(root, "challenge_token") : NULL;
        }
    } else if (status >= 200 && status < 300) {
        if (out && root) {
            out->authenticated = 1;
            out->session_id = json_dup_str(root, "session_id");
            out->expires_in = json_get_long(root, "expires_in");
            const cJSON *user = cJSON_GetObjectItemCaseSensitive(root, "user");
            if (user) {
                out->user_id = json_dup_str(user, "id");
                out->username = json_dup_str(user, "username");
                out->email = json_dup_str(user, "email");
                out->tenant_id = json_dup_str(user, "tenant_id");
                /* §5.2: derived from the server's own answer, never asserted by the
                 * caller and never sent. Absent -- or anything that is not the JSON
                 * literal true -- means 0, which is what a server older than contract
                 * 1.31 answers and the safe direction in both cases: the application then
                 * offers no cross-tenant action rather than one that would 403. */
                const cJSON *org_level =
                    cJSON_GetObjectItemCaseSensitive(user, "organization_level");
                out->organization_level = cJSON_IsTrue(org_level) ? 1 : 0;
                read_principal_scope(c, user, out);
            }
        }
        pthread_mutex_lock(&c->state_mtx);
        c->authenticated = 1;
        c->signed_out = 0;
        /* §6.1: a cookie-based session (this one) replaces any device
         * credential this client object held -- the two credentials must
         * never both be attached to a request at once, and build_headers()'s
         * bearer block is keyed on device_access_token being non-NULL alone. */
        axiam_sensitive_free(c->device_access_token);
        c->device_access_token = NULL;
        c->device_session = 0;
        pthread_mutex_unlock(&c->state_mtx);
        /* D-14: the login body carries tenant_id/org_slug but not org_id —
         * recover both UUIDs from the access-token cookie for refresh(). */
        resolve_ids_from_login(c, resp);
        /* §5.2 rule 1's gate: this response completes a new session, so refresh
         * it -- populated from `user` when this response carries one, reset to
         * "unknown" when it does not (never a guessed false). */
        update_principal_gate(c, root ? cJSON_GetObjectItemCaseSensitive(root, "user") : NULL);
    } else if (status == 403 && root &&
               cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(root, "mfa_setup_required"))) {
        /* MFA enrollment required — not an authorization denial. */
        if (out) {
            out->mfa_setup_required = 1;
            out->setup_token = json_dup_sensitive(root, "setup_token");
        }
    } else {
        kind = axiam_error_kind_from_http_status(status);
        if (kind == AXIAM_OK) kind = AXIAM_ERR_AUTH;
        axiam_error_set(err, kind, status, "authentication failed");
    }
    if (root) cJSON_Delete(root);
    return kind;
}

axiam_error_kind_t axiam_client_parse_login(axiam_client_t *c, axiam_http_response_t *resp,
                                            axiam_login_result_t *out, axiam_error_t *err) {
    return parse_login_like(c, resp, out, err);
}

void axiam_client_adopt_session(axiam_client_t *c, axiam_http_response_t *resp) {
    if (!c) return;
    pthread_mutex_lock(&c->state_mtx);
    c->authenticated = 1;
    c->signed_out = 0;
    axiam_sensitive_free(c->device_access_token);
    c->device_access_token = NULL;
    c->device_session = 0;
    pthread_mutex_unlock(&c->state_mtx);
    if (resp) resolve_ids_from_login(c, resp);
    /* §5.2 rule 1's gate: this call completes a new session (a §24.3 ceremony
     * adoption, e.g. WebAuthn AUTHENTICATE) whose response carries no
     * LoginUserInfo at all -- reset to "unknown" rather than let a PREVIOUS
     * session's organization_level leak into this one. */
    update_principal_gate(c, NULL);
}

/* POST a login-shaped body (password login, MFA verify, OPAQUE finish) and adopt the
 * answer through parse_login_like(). Takes ownership of `body`, which is scrubbed
 * before it is freed (§7: it carries a password, a challenge token or an
 * opaque_session handle); a NULL body is the builder's out-of-memory. */
static axiam_error_kind_t post_login_like(axiam_client_t *client, const char *path,
                                          char *body, axiam_login_result_t *out,
                                          axiam_error_t *err) {
    if (!body) { axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory"); return AXIAM_ERR_NETWORK; }

    axiam_http_response_t resp;
    int rc = transport_once(client, "POST", path, body, 1, &resp);
    free_scrubbed(body);
    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }
    axiam_error_kind_t kind = parse_login_like(client, &resp, out, err);
    axiam_http_response_dispose(&resp);
    return kind;
}

axiam_error_kind_t axiam_login(axiam_client_t *client, const char *username_or_email,
                               const char *password, axiam_login_result_t *out,
                               axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !username_or_email || !password) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    /* §17.1 rule 9: cleared on the CALLER'S INTENT to change credentials, not
     * on the server's answer. Entries are keyed by subject rather than session,
     * so a login that failed still means this caller is done with the principal
     * whose decisions are cached. */
    axiam_memo_clear(&client->memo);
    /* §7: the body carries the password; post_login_like scrubs it. */
    return post_login_like(client, "/api/v1/auth/login",
                           axiam_build_login_body(username_or_email, password, client->cfg),
                           out, err);
}

/* ------------------------------------------------------------------------
 * OPAQUE, RFC 9807 (CONTRACT.md §23)
 *
 * Two round trips per operation, and no group-guessing dance: SRP had to guess
 * a group before the server named one and restart the exchange if it guessed
 * wrong, whereas KE1 does not depend on the key-stretching function.
 * ---------------------------------------------------------------------- */

#define PATH_OPAQUE_LOGIN_START "/api/v1/auth/opaque/login/start"
#define PATH_OPAQUE_LOGIN_FINISH "/api/v1/auth/opaque/login/finish"
#define PATH_OPAQUE_REGISTER_START "/api/v1/auth/opaque/register/start"

/* Reads a string member of a parsed response, or "" when absent. */
static const char *opaque_json_str(const cJSON *root, const char *name) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, name);
    return (item && cJSON_IsString(item) && item->valuestring) ? item->valuestring : "";
}

/* Reads an optional unsigned cost.
 *
 * The `has_` flag is the point: a field that does not apply to the named
 * function is ABSENT, not zero (§23.4 rule 5), and reading a missing memory_kib
 * as 0 would stretch at the wrong cost and fail against a record that is
 * perfectly good. */
static void opaque_json_cost(const cJSON *root, const char *name, int *has, unsigned *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, name);
    /* Range-checked BEFORE the cast: converting a double outside the target type's range is
     * undefined behaviour in C. NaN fails both comparisons. A cost the server sent that does
     * not fit is treated as absent, as a negative one already was. */
    if (item && cJSON_IsNumber(item) && item->valuedouble >= 0 &&
        item->valuedouble <= (double)UINT_MAX) {
        *has = 1;
        *out = (unsigned)item->valuedouble;
    } else {
        *has = 0;
        *out = 0;
    }
}

/* The key-stretching function and cost the server named for THIS exchange.
 *
 * Never cached across exchanges and never defaulted locally (§23.4 rule 2): a
 * credential enrolled under one cost keeps working after a tenant raises its
 * policy, so a client that guessed would derive a different randomized password
 * and report "invalid password" for one that is entirely correct.
 *
 * The returned struct borrows `ksf` from `root`, which therefore has to outlive
 * it. */
/* §23.4 rule 7's dispatch: the tenant's `opaque_mode`, as `login/start` reports
 * it.
 *
 * The field is `"optional"` or `"required"` — never `"disabled"`, which answers
 * `404` and never reaches here — and it is OPTIONAL on the wire: a server older
 * than the field sends no `mode` at all. Absent, and any value this SDK does not
 * recognise, fails closed and is treated as `"required"`.
 *
 * This is NOT downgrade protection and must not be documented as such. A hostile
 * endpoint that wanted the plaintext would answer `404` to login/start and get
 * the fallback whatever it wrote here. What actually closes that is `required`,
 * enforced server-side: it refuses `/auth/login` for every principal in the
 * tenant, before any credential is examined. `mode` is here for the one thing
 * rule 7 uses it for — telling a mid-migration tenant apart from a closed one.
 */
static int opaque_mode_is_optional(const cJSON *root) {
    return strcmp(opaque_json_str(root, "mode"), "optional") == 0;
}

static void opaque_read_ksf(const cJSON *root, axiam_opaque_ksf_params_t *out) {
    memset(out, 0, sizeof(*out));
    out->ksf = opaque_json_str(root, "ksf");
    opaque_json_cost(root, "memory_kib", &out->has_memory_kib, &out->memory_kib);
    opaque_json_cost(root, "iterations", &out->has_iterations, &out->iterations);
    opaque_json_cost(root, "parallelism", &out->has_parallelism, &out->parallelism);
    opaque_json_cost(root, "log_n", &out->has_log_n, &out->log_n);
    opaque_json_cost(root, "r", &out->has_r, &out->r);
    opaque_json_cost(root, "p", &out->has_p, &out->p);
}

/* One `*_/start` round trip. Returns 0 with *out_root owned by the caller, or
 * fills `err` and returns non-zero.
 *
 * Shared by both OPAQUE paths so the meaning of a failure cannot drift between
 * them. `what` names the endpoint in the malformed-response message only. */
static int opaque_start(axiam_client_t *client, const char *path, char *body,
                        const char *what, cJSON **out_root, axiam_error_t *err) {
    *out_root = NULL;
    if (!body) { axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory"); return -1; }

    axiam_http_response_t resp;
    int rc = transport_once(client, "POST", path, body, 1, &resp);
    /* The body carries KE1 or a RegistrationRequest — both derived from the
     * password, and both §23 material — so the same free_scrubbed the password
     * path uses keeps them out of freed memory. */
    free_scrubbed(body);
    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return -1;
    }

    if (resp.status == 404) {
        /* 404 is a property of the tenant ("OPAQUE is off here"), not of the
         * user, and not a credential failure — so a caller can fall back to
         * axiam_login() without mistaking it for a bad password. */
        axiam_error_set(err, AXIAM_ERR_NETWORK, 404,
                        "OPAQUE: this tenant does not offer OPAQUE (opaque_mode is disabled); "
                        "use axiam_login() instead");
        axiam_http_response_dispose(&resp);
        return -1;
    }
    if (resp.status != 200) {
        axiam_error_kind_t kind = axiam_error_kind_from_http_status(resp.status);
        if (kind == AXIAM_OK) kind = AXIAM_ERR_AUTH;
        char msg[128];
        snprintf(msg, sizeof(msg), "OPAQUE: %s failed", what);
        axiam_error_set(err, kind, resp.status, msg);
        axiam_http_response_dispose(&resp);
        return -1;
    }

    cJSON *root = resp.body ? cJSON_Parse(resp.body) : NULL;
    axiam_http_response_dispose(&resp);
    if (!root) {
        char msg[128];
        snprintf(msg, sizeof(msg), "OPAQUE: the %s response was not the shape §23 defines", what);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, msg);
        return -1;
    }
    *out_root = root;
    return 0;
}

axiam_error_kind_t axiam_login_opaque(axiam_client_t *client, const char *username_or_email,
                                      const char *password, axiam_login_result_t *out,
                                      axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !username_or_email || !password) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    axiam_memo_clear(&client->memo); /* §17.1 rule 9 */

    axiam_opaque_exchange_t x;
    axiam_error_kind_t kind = axiam_opaque_start_login(&x, password, err);
    if (kind != AXIAM_OK) return kind;

    cJSON *started = NULL;
    if (opaque_start(client, PATH_OPAQUE_LOGIN_START,
                     axiam_build_opaque_login_start_body(username_or_email, x.first_message,
                                                         client->cfg),
                     "login/start", &started, err) != 0) {
        /* A no-op once finish has spent the handle; the point is the paths
         * where it has not — a refused KSF, a malformed response, a non-200
         * start. Without it a misconfigured tenant leaks a native allocation
         * once per login attempt. */
        axiam_opaque_exchange_close(&x);
        return err->kind;
    }

    const char *ke2 = opaque_json_str(started, "ke2");
    if (!ke2[0]) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "OPAQUE: login/start returned no `ke2`");
        cJSON_Delete(started);
        axiam_opaque_exchange_close(&x);
        return AXIAM_ERR_NETWORK;
    }

    axiam_opaque_ksf_params_t ksf;
    opaque_read_ksf(started, &ksf);

    char *ke3 = NULL;
    kind = axiam_opaque_exchange_finish(&x, password, ke2, &ksf, &ke3, err);
    char *session = strdup(opaque_json_str(started, "opaque_session"));
    /* Read while `started` is still alive: §23.4 rule 7 dispatches on `mode`,
     * and ONLY on `mode`. AXIAM_ERR_AUTH is the failure to open KE2 — a wrong
     * password, an unknown identity, an account with no registration record and
     * a hostile endpoint, all indistinguishable by design. Every other failure
     * out of finish() is AXIAM_ERR_NETWORK (a refused KSF, an out-of-band cost,
     * out of memory), which is a client-side or configuration fault and gets no
     * fallback: there is no reason to believe a plaintext attempt would fare
     * any better, and it would put the password on the wire to find out. */
    int retry_over_password_login =
        (kind == AXIAM_ERR_AUTH) && opaque_mode_is_optional(started);
    cJSON_Delete(started);
    axiam_opaque_exchange_close(&x);
    if (kind != AXIAM_OK) {
        /* §23.4 rule 7: nothing goes to login/finish once the envelope has
         * failed to open. `out` stays zeroed. */
        free(session);
        if (retry_over_password_login) {
            /* `optional` is the mid-migration state, and under it an account
             * with no record is the ORDINARY case rather than an error: every
             * account has none the moment an operator enables OPAQUE, and one
             * appears only when that account next sets a password. Reporting
             * the failed exchange as final would lock out every user of the
             * tenant — which would make enabling `optional` indistinguishable
             * from enabling `required` with nobody enrolled.
             *
             * The whole retry is axiam_login(), not a second hand-rolled round
             * trip: the caller must get one login result type, one session
             * adoption and one MFA branch whichever path answered. It resets
             * `err` and re-zeroes `out` itself, so its outcome — success or
             * failure — is returned verbatim and the OPAQUE error above is
             * replaced rather than merged into it. */
            return axiam_login(client, username_or_email, password, out, err);
        }
        return kind;
    }
    if (!session) {
        free_scrubbed(ke3);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    char *body = axiam_build_opaque_login_finish_body(session, ke3);
    free(session);
    free_scrubbed(ke3);
    /* Identical adoption to axiam_login(): the union is the same, so the
     * session state, the cached user and the MFA branches are too. An
     * application must be able to keep one result handler when a tenant moves
     * to OPAQUE, which it cannot if a branch is missing here. The body is
     * scrubbed: the opaque_session handle is bearer-equivalent. */
    return post_login_like(client, PATH_OPAQUE_LOGIN_FINISH, body, out, err);
}

/* The shared body of the two enrolment entry points; they differ only in the tenant the
 * record is sealed against. `principal_tenant_id` is NULL for the ordinary case. */
static axiam_error_kind_t opaque_enroll(axiam_client_t *client, const char *password,
                                        const char *principal_tenant_id,
                                        axiam_opaque_enrollment_t *out,
                                        axiam_error_t *err) {
    axiam_opaque_exchange_t x;
    axiam_error_kind_t kind = axiam_opaque_start_registration(&x, password, err);
    if (kind != AXIAM_OK) return kind;

    cJSON *started = NULL;
    if (opaque_start(client, PATH_OPAQUE_REGISTER_START,
                     axiam_build_opaque_register_start_body(x.first_message, client->cfg,
                                                            principal_tenant_id),
                     "register/start", &started, err) != 0) {
        axiam_opaque_exchange_close(&x);
        return err->kind;
    }

    const char *response = opaque_json_str(started, "registration_response");
    if (!response[0]) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "OPAQUE: register/start returned no `registration_response`");
        cJSON_Delete(started);
        axiam_opaque_exchange_close(&x);
        return AXIAM_ERR_NETWORK;
    }

    axiam_opaque_ksf_params_t ksf;
    opaque_read_ksf(started, &ksf);

    char *record = NULL;
    kind = axiam_opaque_exchange_finish(&x, password, response, &ksf, &record, err);
    char *session = strdup(opaque_json_str(started, "opaque_session"));
    cJSON_Delete(started);
    axiam_opaque_exchange_close(&x);
    if (kind != AXIAM_OK) {
        free(session);
        return kind;
    }
    if (!session) {
        free_scrubbed(record);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    /* All-or-nothing: a half-built enrolment would be worse than an error,
     * because the caller would send a record with no session to bind it to. */
    out->opaque_session = session;
    out->registration_record = record;
    return AXIAM_OK;
}

axiam_error_kind_t axiam_opaque_enrollment(axiam_client_t *client, const char *password,
                                           axiam_opaque_enrollment_t *out,
                                           axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !password || !out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);

    return opaque_enroll(client, password, NULL, out, err);
}

axiam_error_kind_t axiam_opaque_enrollment_for_self(axiam_client_t *client,
                                                    const char *password,
                                                    axiam_opaque_enrollment_t *out,
                                                    axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !password || !out) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);

    pthread_mutex_lock(&client->state_mtx);
    char *principal = axiam_strdup0(client->principal_tenant_id);
    pthread_mutex_unlock(&client->state_mtx);

    if (!principal) {
        /* §5.2.2 rule 2: there is nothing to seal against before a login, and falling
         * back to the acting tenant is exactly the bug this entry point exists to
         * prevent. */
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "OPAQUE: no principal tenant is known yet — sign in before "
                        "building a registration record for your own password");
        return AXIAM_ERR_NETWORK;
    }

    axiam_error_kind_t kind = opaque_enroll(client, password, principal, out, err);
    free(principal);
    return kind;
}

axiam_error_kind_t axiam_verify_mfa(axiam_client_t *client, const char *challenge_token,
                                    const char *totp_code, axiam_login_result_t *out,
                                    axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !challenge_token || !totp_code) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    axiam_memo_clear(&client->memo); /* §17.1 rule 9 */
    /* §7: the body carries the challenge token; post_login_like scrubs it. */
    return post_login_like(client, "/api/v1/auth/mfa/verify",
                           axiam_build_mfa_body(challenge_token, totp_code), out, err);
}

axiam_error_kind_t axiam_verify_mfa_sensitive(axiam_client_t *client,
                                              const axiam_sensitive_t *challenge_token,
                                              const char *totp_code,
                                              axiam_login_result_t *out,
                                              axiam_error_t *err) {
    if (!challenge_token) {
        axiam_error_reset(err);
        if (out) memset(out, 0, sizeof(*out));
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    /* The raw value is read through the module-private accessor and never
     * leaves this call (§7). */
    return axiam_verify_mfa(client, (const char *)axiam_sensitive_bytes(challenge_token),
                            totp_code, out, err);
}

axiam_error_kind_t axiam_refresh(axiam_client_t *client, axiam_error_t *err) {
    axiam_error_reset(err);
    if (!client) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    return single_flight_refresh(client, axiam_client_epoch(client), err);
}

axiam_error_kind_t axiam_logout(axiam_client_t *client, axiam_error_t *err) {
    axiam_error_reset(err);
    if (!client) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    axiam_memo_clear(&client->memo); /* §17.1 rule 9, before the wire */
    axiam_http_response_t resp;
    int rc = transport_once(client, "POST", "/api/v1/auth/logout", NULL, 1, &resp);
    axiam_error_kind_t kind;
    if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
    } else if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
    } else {
        kind = axiam_error_kind_from_http_status(resp.status);
        axiam_error_set(err, kind, resp.status, "logout failed");
    }
    axiam_http_response_dispose(&resp);
    sign_out(client);
    /* §5.2 rule 1: a logged-out client holds no session to gate an acting tenant on. */
    reset_acting_tenant_and_gate(client);
    axiam_memo_clear(&client->memo);
    return kind;
}

/* ------------------------------------------------------------------ */
/* §5.2 rule 1 — acting tenant, on-client form                        */
/* ------------------------------------------------------------------ */

axiam_error_kind_t axiam_client_set_acting_tenant(axiam_client_t *client,
                                                  const char *tenant_id,
                                                  axiam_error_t *err) {
    axiam_error_reset(err);
    if (!client || !tenant_id || !tenant_id[0]) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);

    /* The value is a tenant UUID, checked client-side (§5.2 rule 1): the server
     * silently DROPS a header that does not parse and acts on the caller's own
     * tenant instead, so forwarding one would report success about the wrong
     * tenant. Checked before any lock or wire call. */
    if (!oidc_is_uuid(tenant_id)) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "acting tenant must be a UUID (CONTRACT.md \xc2\xa7"
                        "5.2 rule 1) -- the server silently ignores a value "
                        "that is not one");
        return AXIAM_ERR_NETWORK;
    }

    pthread_mutex_lock(&client->state_mtx);
    int gate_known = client->principal_gate_known;
    int org_level = client->organization_level;
    char **reach = client->reachable_tenant_ids;
    size_t reach_count = client->reachable_tenant_ids_count;
    int reach_ok = 1;
    if (gate_known && reach) {
        reach_ok = 0;
        for (size_t i = 0; i < reach_count; i++) {
            /* CONTRACT.md §5.2 rule 1 (contract 1.52 N-5.6, C-12): tenant ids
             * compare as UUIDs, never as strings -- case and formatting MUST NOT
             * decide reach. `tenant_id` already passed the UUID-shape check above, so
             * a case-insensitive compare is exactly "same UUID", not a looser match. */
            if (reach[i] && axiam_str_ieq(reach[i], tenant_id)) { reach_ok = 1; break; }
        }
    }
    pthread_mutex_unlock(&client->state_mtx);

    /* Gate it on what the SDK KNOWS, and let the server decide the rest (§5.2
     * rule 1). A client holding no login result -- gate_known == 0, which
     * covers a service account from client credentials or the device login,
     * and an injected token -- has nothing to gate on: it sends the header as
     * asked, and the server's 403 is the answer. */
    /*
     * CONTRACT.md §5.2 rule 1 (contract 1.52 N-5.4, C-12): a gate refusal is
     * the AuthzError the 403 the server would answer maps to -- not AuthError and
     * not NetworkError, which read as a connectivity or programming mistake rather
     * than what this actually is: the server would refuse this too.
     */
    if (gate_known && !org_level) {
        axiam_error_set(err, AXIAM_ERR_AUTHZ, 0,
                        "acting tenant is meaningful only for an "
                        "organization-level principal (CONTRACT.md \xc2\xa7"
                        "5.2 rule 1); this client's signed-in principal is not one");
        return AXIAM_ERR_AUTHZ;
    }
    if (gate_known && !reach_ok) {
        axiam_error_set(err, AXIAM_ERR_AUTHZ, 0,
                        "acting tenant is outside this principal's "
                        "reachable_tenant_ids (CONTRACT.md \xc2\xa7""5.2.3 rule 4)");
        return AXIAM_ERR_AUTHZ;
    }

    char *copy = axiam_strdup0(tenant_id);
    if (!copy) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    pthread_mutex_lock(&client->state_mtx);
    if (!client->acting_tenant || !axiam_str_ieq(client->acting_tenant, copy))
        client->tenant_switches++;
    free(client->acting_tenant);
    client->acting_tenant = copy;
    pthread_mutex_unlock(&client->state_mtx);
    return AXIAM_OK;
}

void axiam_client_clear_acting_tenant(axiam_client_t *client) {
    if (!client) return;
    pthread_mutex_lock(&client->state_mtx);
    if (client->acting_tenant) client->tenant_switches++;
    free(client->acting_tenant);
    client->acting_tenant = NULL;
    pthread_mutex_unlock(&client->state_mtx);
}

/* ------------------------------------------------------------------ */
/* §6.1 rules 6-10 — the mTLS device login                            */
/* ------------------------------------------------------------------ */

void axiam_device_auth_result_dispose(axiam_device_auth_result_t *r) {
    if (!r) return;
    axiam_sensitive_free(r->access_token); /* §7: zeroized on release */
    r->access_token = NULL;
    free(r->token_type);
    r->token_type = NULL;
    r->expires_in = 0;
}

/*
 * §6.1 rule 6: this call happens BEFORE any credential is adopted, so it must
 * not carry a PRIOR bearer/cookie session along -- the whole point of the
 * device login is that identity comes from the TLS handshake, nothing else.
 * An explicit empty Cookie header withholds the cookie jar (see
 * axiam_curl_transport()'s snapshot/clear/restore); no Authorization header is
 * sent even when a PREVIOUS device login left one, since build_headers()'s
 * bearer block reads the client's CURRENT device_access_token, which this
 * call has not yet replaced.
 */
static int device_login_transport(axiam_client_t *c, axiam_http_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    char *url = build_url(c, "/api/v1/auth/device");
    if (!url) return -1;

    axiam_kv_t *headers = NULL;
    headers = axiam_kv_append(headers, "X-Tenant-ID", tenant_header_value(c));
    char *acting = current_acting_tenant(c);
    if (acting) headers = axiam_kv_append(headers, "X-Axiam-Tenant", acting);
    free(acting);
    headers = axiam_kv_append(headers, "Accept", "application/json");
    headers = axiam_kv_append(headers, "Cookie", ""); /* withhold any stale cookie */

    axiam_http_request_t req = {0};
    req.method = "POST";
    req.url = url;
    req.headers = headers;
    req.body = NULL;
    req.body_len = 0;

    int rc = c->transport(c->transport_ctx, &req, resp);
    axiam_kv_free(headers);
    free(url);
    return rc;
}

axiam_error_kind_t axiam_authenticate_device(axiam_client_t *client,
                                             axiam_device_auth_result_t *out,
                                             axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);

    /*
     * §6.1 rule 7: reachable only on a client configured with a certificate.
     * Without one the server would answer 401 in any case, so going to the
     * wire gains nothing and turns a configuration mistake into an
     * authentication failure -- refused client-side, ZERO wire calls.
     * client_cert_pem is set only at construction (axiam_client_config_set_
     * client_cert()) and never mutated after, so no lock is needed to read it.
     */
    if (!client->cfg->client_cert_pem || !client->cfg->client_cert_pem[0]) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "axiam_authenticate_device: this client was not "
                        "configured with a client certificate (CONTRACT.md "
                        "\xc2\xa7""6.1 rule 7) -- call "
                        "axiam_client_config_set_client_cert() first");
        return AXIAM_ERR_AUTH;
    }

    axiam_http_response_t resp;
    int rc = device_login_transport(client, &resp);
    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }

    if (resp.status != 200) {
        /*
         * §6.1 rule 8: every refusal is a 401 -- unknown, untrusted, expired,
         * revoked or unbound certificate, and a Server-type certificate, all
         * alike -- mapped to AuthError. This IS the login: no §9 refresh
         * guard is entered for it, whatever the status. A 429 (the route's
         * per-client-IP rate limit) is answered by the ordinary §2 status
         * mapping, which puts it under AXIAM_ERR_NETWORK rather than
         * AXIAM_ERR_AUTH -- it is not an authentication failure, and this
         * one-shot call retries nothing (§16.2: this route is not GET-shaped
         * retry-eligible, and rule 8 does not ask for one).
         */
        axiam_error_kind_t kind = axiam_error_kind_from_http_status(resp.status);
        if (resp.status == 401 && kind == AXIAM_OK) kind = AXIAM_ERR_AUTH;
        axiam_error_set(err, kind, resp.status,
                        "device authentication failed (CONTRACT.md \xc2\xa7""6.1 rule 8)");
        axiam_http_response_dispose(&resp);
        return kind;
    }

    cJSON *root = resp.body ? cJSON_Parse(resp.body) : NULL;
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.status,
                        "axiam_authenticate_device: response body is not a JSON object");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }

    axiam_sensitive_t *access_token = json_dup_sensitive(root, "access_token");
    char *token_type = json_dup_str(root, "token_type");
    long expires_in = json_get_long(root, "expires_in");
    cJSON_Delete(root);
    axiam_http_response_dispose(&resp);

    if (!access_token) {
        free(token_type);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 200,
                        "axiam_authenticate_device: response carried no access_token");
        return AXIAM_ERR_NETWORK;
    }

    /*
     * §6.1 rule 6: adopt the token as this client's credential exactly as
     * axiam_login() adopts one -- every subsequent authenticated call this
     * client makes (check_access, the §27 management surface) now carries
     * it, through build_headers()'s bearer block.
     */
    pthread_mutex_lock(&client->state_mtx);
    axiam_sensitive_free(client->device_access_token);
    client->device_access_token = access_token;
    client->device_session = 1;
    client->authenticated = 1;
    client->signed_out = 0;
    pthread_mutex_unlock(&client->state_mtx);

    /* §17.1 rule 9: a credential change clears the memo -- entries are keyed
     * by subject, and this is a different one. */
    axiam_memo_clear(&client->memo);
    /*
     * §5.2 rule 1's gate: this response carries no `user` object at all (it
     * is `{ access_token, token_type, expires_in }` only), so the gate goes
     * to "unknown" -- never a guessed organization_level=false, and never a
     * PREVIOUS session's true leaking into this one. A device token IS a
     * service-account token (§6.1 rule 10); an organization-level service
     * account is a supported design, and this client simply does not know
     * whether this one is -- the acting-tenant setter sends the header as
     * asked and lets the server's 403 decide, per that rule's own clause.
     */
    update_principal_gate(client, NULL);

    if (out) {
        out->access_token = client->device_access_token
                                 ? axiam_sensitive_new(axiam_sensitive_reveal(client->device_access_token))
                                 : NULL;
        out->token_type = token_type;
        out->expires_in = expires_in;
    } else {
        free(token_type);
    }
    return AXIAM_OK;
}

/* ------------------------------------------------------------------ */
/* Authorization operations                                           */
/* ------------------------------------------------------------------ */

void axiam_check_result_dispose(axiam_check_result_t *r) {
    if (!r) return;
    free(r->reason);
    r->reason = NULL;
    free(r->reason_code);
    r->reason_code = NULL;
    r->allowed = 0;
}

static void parse_check_result(const cJSON *obj, axiam_check_result_t *out) {
    if (!out) return;
    const cJSON *allowed = cJSON_GetObjectItemCaseSensitive(obj, "allowed");
    out->allowed = cJSON_IsTrue(allowed) ? 1 : 0;
    out->reason = json_dup_str(obj, "reason");
    /* §11 rule 9. Copied verbatim, with no validation against the three known
       codes: an unrecognised code must reach the caller, and a server that
       omits the field entirely must read as absent rather than as an error
       (json_dup_str yields NULL for both missing and non-string). */
    out->reason_code = json_dup_str(obj, "reason_code");
}

/*
 * One eligible operation, with the §16 budget and the §19 pairs around it.
 *
 * §16.2: eligibility is "changes no server state", NOT "is a GET". The
 * authorization check is a POST with a body and is the single most important
 * operation in that section — an SDK that gated retry on the HTTP verb would
 * retry nothing that matters. This function is therefore called ONLY from the
 * authz paths; login, verify_mfa, logout and refresh reach transport_once
 * directly and make exactly one attempt.
 *
 * One request_start/request_end pair PER ATTEMPT (§19.2 rule 5), with a retry
 * event between consecutive pairs: a caller must be able to count real wire
 * calls from the events, which one pair per logical operation would hide.
 */
static int transport_retrying(axiam_client_t *c, unsigned long epoch, unsigned long sent_under,
                              const char *op,
                              const char *path, const char *body, axiam_http_response_t *resp,
                              int first_attempt, int max_attempts, int *last_attempt) {
    int rc = -1;
    int attempt = first_attempt;

    for (; attempt < first_attempt + max_attempts; attempt++) {
        axiam_telemetry_request_start(&c->telemetry, op, "POST", path, attempt);
        double started = axiam_telemetry_installed(&c->telemetry) ? axiam_now_ms() : 0.0;

        /* replayable: this loop is the §16 retry, and the request is an authorization check. */
        rc = transport_once_ex(c, epoch, "POST", path, body, 1, 1, 0, 0, NULL, resp);

        int transport_failed = (rc != 0);
        long status = resp->status;
        axiam_telemetry_request_end(
            &c->telemetry, op, "POST", path, attempt, status,
            axiam_telemetry_installed(&c->telemetry) ? axiam_now_ms() - started : 0.0,
            (!transport_failed && status >= 200 && status < 300) ? AXIAM_TELEMETRY_SUCCESS
                                                                 : AXIAM_TELEMETRY_FAILURE);

        if (attempt == first_attempt + max_attempts - 1) break;
        if (!axiam_retry_should_retry(transport_failed, status)) break;

        long retry_after = axiam_retry_after_ms(axiam_kv_get(resp->headers, "Retry-After"));
        long delay = axiam_retry_delay_ms(attempt - first_attempt + 1, retry_after,
                                          c->jitter_fn(c->jitter_ctx));

        /* §16.5: a retried-then-succeeded operation is otherwise invisible —
         * the caller sees a slow success and no signal that the server is
         * failing. The reason carries a status or a transport message, never a
         * token. */
        char reason[96];
        if (transport_failed || status == 0) {
            snprintf(reason, sizeof(reason), "transport failure");
        } else {
            snprintf(reason, sizeof(reason), "HTTP %ld", status);
        }
        axiam_telemetry_retry(&c->telemetry, op, attempt, delay, reason);

        axiam_http_response_dispose(resp);
        c->sleep_fn(c->sleep_ctx, delay);
        /* §9 rule 8: not sent again under another session. */
        if (axiam_client_generation(c) != sent_under) {
            memset(resp, 0, sizeof(*resp));
            resp->status = 401;
            rc = 0;
            break;
        }
    }
    if (last_attempt) *last_attempt = attempt;
    return rc;
}

/* Shared POST-with-single-flight-refresh path for authz checks. */
static axiam_error_kind_t authz_post(axiam_client_t *client, unsigned long epoch,
                                     const char *path, const char *body, const char *op,
                                     char **out_body, axiam_error_t *err) {
    axiam_http_response_t resp;
    int budget = client->retry_enabled ? AXIAM_RETRY_MAX_ATTEMPTS : 1;
    int spent = 1;
    unsigned long sent_under = axiam_client_generation(client);
    int rc = transport_retrying(client, epoch, sent_under, op, path, body, &resp, 1, budget,
                                &spent);
    if (rc != 0 || resp.status == 0) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
        axiam_http_response_dispose(&resp);
        return AXIAM_ERR_NETWORK;
    }

    /* §9: on 401 with an active session, refresh once then retry once.
     * §16.2: the two mechanisms compose in one direction only. The §16 budget
     * is NOT reset by a §9 refresh occurring mid-operation — one §9 refresh,
     * one §16 budget, per logical call — so the post-refresh attempt below is
     * exactly one attempt, numbered after the ones already spent. */
    if (resp.status == 401) {
        /* §9 rule 8: no refresh and no replay once a login, logout or close happened. */
        if (axiam_client_generation(client) != sent_under) {
            axiam_http_response_dispose(&resp);
            return session_changed(err);
        }
        int authed, device_session;
        pthread_mutex_lock(&client->state_mtx);
        authed = client->authenticated;
        device_session = client->device_session;
        pthread_mutex_unlock(&client->state_mtx);
        /* §6.1 rule 6: a device credential has no refresh token. A 401 on it
         * is AuthError, full stop -- entering the §9 guard would call
         * POST /auth/refresh for a session that was never established that
         * way, spending a wire call to be told the same thing again. */
        if (authed && !device_session) {
            axiam_http_response_dispose(&resp);
            axiam_error_kind_t rk = single_flight_refresh(client, epoch, err);
            if (rk != AXIAM_OK) return rk; /* no retry loop */
            if (axiam_client_generation(client) != sent_under) return session_changed(err);
            rc = transport_retrying(client, epoch, sent_under, op, path, body, &resp, spent + 1, 1,
                                    NULL);
            if (rc != 0 || resp.status == 0) {
                axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                                resp.transport_msg ? resp.transport_msg : "network failure");
                axiam_http_response_dispose(&resp);
                return AXIAM_ERR_NETWORK;
            }
        }
    }

    axiam_error_kind_t kind;
    if (resp.status >= 200 && resp.status < 300) {
        kind = AXIAM_OK;
        if (out_body) *out_body = axiam_strdup0(resp.body ? resp.body : "");
    } else {
        kind = axiam_error_kind_from_http_status(resp.status);
        axiam_error_set(err, kind, resp.status, "authorization check failed");
    }
    axiam_http_response_dispose(&resp);
    return kind;
}

axiam_error_kind_t axiam_check_access(axiam_client_t *client, const char *action,
                                      const char *resource_id, const char *scope,
                                      const char *subject_id, axiam_check_result_t *out,
                                      axiam_error_t *err) {
    axiam_error_reset(err);
    if (out) memset(out, 0, sizeof(*out));
    if (!client || !action || !resource_id) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);

    /* §17: consulted before the wire, written only after a decision the server
     * actually returned. */
    char *key = NULL;
    if (axiam_memo_enabled(&client->memo) && out) {
        /* §5.2 rule 1 / §17: the acting tenant is part of what a check ANSWERS
         * since contract 1.51 -- see axiam_memo_key()'s doc comment. */
        char *acting = current_acting_tenant(client);
        key = axiam_memo_key(subject_id, resource_id, action, scope, acting);
        free(acting);
        if (key && axiam_memo_get(&client->memo, key, out)) {
            free(key);
            return AXIAM_OK;
        }
    }

    char *body = axiam_build_check_body(action, resource_id, scope, subject_id);
    if (!body) {
        free(key);
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }

    char *resp_body = NULL;
    unsigned long epoch = axiam_client_epoch(client);
    unsigned long asked_under = axiam_client_generation(client);
    axiam_error_kind_t kind =
        authz_post(client, epoch, PATH_AUTHZ_CHECK, body, "check_access", &resp_body, err);
    free(body);
    if (kind == AXIAM_OK && resp_body) {
        cJSON *root = cJSON_Parse(resp_body);
        if (root) { parse_check_result(root, out); cJSON_Delete(root); }
        /* §17.1 rule 7: only a decision the server actually returned. A
         * NetworkError, a 503 or an exhausted §16 budget is never an entry —
         * memoizing a transport failure as a deny would turn a blip into a
         * TTL-long outage, and memoizing it as an allow is unthinkable.
         * Rule 4: allows and denies are stored identically, because asymmetric
         * caching changes the timing of the two outcomes and so leaks which one
         * occurred to anyone who can observe latency. */
        /* §9 rule 10: nor one asked under an earlier session or acting tenant; compared and
         * stored under one lock, so no change can come between. */
        pthread_mutex_lock(&client->state_mtx);
        if (key && client->cred_epoch + client->tenant_switches == asked_under)
            axiam_memo_put(&client->memo, key, out);
        pthread_mutex_unlock(&client->state_mtx);
    }
    free(key);
    free(resp_body);
    return kind;
}

axiam_error_kind_t axiam_can(axiam_client_t *client, const char *action,
                             const char *resource_id, const char *scope,
                             axiam_check_result_t *out, axiam_error_t *err) {
    /* §1: `can` is an alias for check_access (browser/UI gating). */
    return axiam_check_access(client, action, resource_id, scope, NULL, out, err);
}

axiam_error_kind_t axiam_batch_check(axiam_client_t *client, const axiam_check_input_t *checks,
                                     size_t n, axiam_check_result_t *out_results,
                                     size_t *out_count, axiam_error_t *err) {
    axiam_error_reset(err);
    if (out_count) *out_count = 0;
    if (!client || (!checks && n > 0) || !out_results) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (client_is_closed(client)) return closed_error(err);
    char *body = axiam_build_batch_body(checks, n);
    if (!body) { axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory"); return AXIAM_ERR_NETWORK; }

    char *resp_body = NULL;
    /* Deliberately NOT memoized: the memo key is per-check, so a batch would
     * have to be split into n entries with n keys — which is the right design,
     * but it changes what a partial cache hit means (some rows from the wire,
     * some from the memo, one composite result). §17 says nothing about batch,
     * so this SDK does the conservative thing rather than inventing semantics. */
    axiam_error_kind_t kind =
        authz_post(client, axiam_client_epoch(client), PATH_AUTHZ_BATCH, body, "batch_check",
                   &resp_body, err);
    free(body);
    if (kind == AXIAM_OK && resp_body) {
        cJSON *root = cJSON_Parse(resp_body);
        if (root) {
            const cJSON *results = cJSON_GetObjectItemCaseSensitive(root, "results");
            if (cJSON_IsArray(results)) {
                size_t i = 0;
                const cJSON *item = NULL;
                cJSON_ArrayForEach(item, results) {
                    if (i >= n) break; /* results are ordered, same length as input */
                    parse_check_result(item, &out_results[i]);
                    i++;
                }
                if (out_count) *out_count = i;
            }
            cJSON_Delete(root);
        }
    }
    free(resp_body);
    return kind;
}
