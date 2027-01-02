/*
 * CONTRACT.md §27 management API — the hand-written core every generated operation
 * funnels through. See include/axiam/management.h for the §27.3 flat-symbol rationale.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "axiam/management.h"
#include "internal.h"
#include "management_internal.h"

/* ---------------------------------------------------------------- */
/* Rule 7 classification                                            */
/* ---------------------------------------------------------------- */

axiam_mgmt_error_class_t axiam_mgmt_error_class(const axiam_error_t *err) {
    if (!err || err->kind == AXIAM_OK) return AXIAM_MGMT_ERR_NONE;
    switch (err->transport_cause) {
        case 404: return AXIAM_MGMT_ERR_NOT_FOUND;
        case 409: return AXIAM_MGMT_ERR_CONFLICT;
        case 400:
        case 422: return AXIAM_MGMT_ERR_VALIDATION;
        default:  return AXIAM_MGMT_ERR_NONE;
    }
}

/* Whether the last `404` this thread classified carried AXIAM's own body. Kept beside the
 * error, not in it: axiam_error_t is caller-allocated, so a new member would break the ABI. */
static _Thread_local int not_found_from_axiam;

void axiam_mgmt_not_found_reset(void) { not_found_from_axiam = 0; }

int axiam_mgmt_not_found_was_axiam(void) { return not_found_from_axiam; }

static int is_axiam_not_found(const char *body) {
    cJSON *root = body ? cJSON_Parse(body) : NULL;
    const cJSON *code = cJSON_GetObjectItemCaseSensitive(root, "error");
    int is = cJSON_IsObject(root) && cJSON_IsString(code) &&
             strcmp(code->valuestring, "not_found") == 0;
    cJSON_Delete(root);
    return is;
}

void axiam_mgmt_classify(axiam_error_t *err, long status, const char *operation,
                         const char *body) {
    axiam_error_kind_t kind;
    const char *what;
    if (status == 404) not_found_from_axiam = is_axiam_not_found(body);

    /* Rule 7's parent column. This deliberately diverges from
     * axiam_error_kind_from_http_status() on 404 and 422 — see management.h. */
    switch (status) {
        case 404: kind = AXIAM_ERR_AUTHZ;   what = "not found"; break;
        case 409: kind = AXIAM_ERR_AUTHZ;   what = "conflict"; break;
        case 400: kind = AXIAM_ERR_NETWORK; what = "invalid request"; break;
        case 422: kind = AXIAM_ERR_NETWORK; what = "invalid request"; break;
        default:
            kind = axiam_error_kind_from_http_status(status);
            what = "request failed";
            break;
    }

    /* §29.4, §30.4, §31.4: a ValidationError CARRIES the server's `message`, which names
     * the field and the rule -- for a human; this SDK never parses it. The server's
     * message never echoes a secret (§30.3 rule 1, §31.3 rule 1, §32.3 rule 1), and the
     * buffer is bounded either way. */
    const char *detail = NULL;
    cJSON *parsed = NULL;
    if ((status == 400 || status == 422 || status == 409 || status == 403) && body)
        parsed = cJSON_Parse(body);
    /* §27.6.2 item 3 / §27.9: a refusal the manifest reports "as given" carries the server's
     * own `message` -- a 403's (the cap, the missing permission) and a 409's as well as a
     * 400's. It is for a human; nothing here, and no caller, branches on it. */
    if ((status == 400 || status == 422 || status == 403 || status == 409) && parsed) {
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(parsed, "message");
        if (cJSON_IsString(m) && m->valuestring[0]) detail = m->valuestring;
    }
    char msg[256];
    if (detail) {
        snprintf(msg, sizeof msg, "%s: %s (HTTP %ld): %s",
                 operation ? operation : "management", what, status, detail);
    } else {
        snprintf(msg, sizeof msg, "%s: %s (HTTP %ld)",
                 operation ? operation : "management", what, status);
    }
    axiam_error_set(err, kind, status, msg);
    if (axiam_second_factor_required(status, body, err)) {
        cJSON_Delete(parsed);
        return;
    }
    /* §36.4: a `409`'s `reason_code`, and §2's SDK-Q02 `action` / `resource_id` on a
     * `403`, are surfaced as members -- never recovered from `message`, which this SDK
     * does not parse. A member that is absent, or not a string, leaves "" (a server that
     * predates it). The vocabulary is open (§27.13): an unknown value is copied
     * verbatim, truncated only by the buffer. axiam_error_set() has just cleared them. */
    if (err && parsed) {
        const cJSON *rc = cJSON_GetObjectItemCaseSensitive(parsed, "reason_code");
        const cJSON *ac = cJSON_GetObjectItemCaseSensitive(parsed, "action");
        const cJSON *ri = cJSON_GetObjectItemCaseSensitive(parsed, "resource_id");
        if (status == 409 && cJSON_IsString(rc))
            snprintf(err->reason_code, sizeof err->reason_code, "%s", rc->valuestring);
        if (status == 403 && cJSON_IsString(ac))
            snprintf(err->action, sizeof err->action, "%s", ac->valuestring);
        if (status == 403 && cJSON_IsString(ri))
            snprintf(err->resource_id, sizeof err->resource_id, "%s", ri->valuestring);
    }
    cJSON_Delete(parsed);
}

/* ---------------------------------------------------------------- */
/* Paging                                                           */
/* ---------------------------------------------------------------- */

axiam_mgmt_page_req_t axiam_mgmt_page_next(axiam_mgmt_page_req_t req) {
    long limit = req.limit < 1 ? AXIAM_MGMT_DEFAULT_LIMIT : req.limit;
    long offset = req.offset < 0 ? 0 : req.offset;
    axiam_mgmt_page_req_t next;
    next.offset = offset + limit;
    next.limit = limit;
    /* §27.4 rule 4: the term is part of WHICH PAGE this is, so it travels with the walk.
     * Dropping it here would return the matches followed by the unfiltered tail, which
     * reads as a server bug from the caller's side. Copied as a pointer, never as a
     * string -- see the header's note on ownership. */
    next.search = req.search;
    return next;
}

const char *axiam_mgmt_page_search(const char *term) {
    if (!term) return NULL;
    /* Leading whitespace is skipped so an all-whitespace term collapses to "absent",
     * which §27.4 rule 4 makes the SAME request as no term: a search box that fires on
     * every keystroke sends one the moment it is cleared, and "rows containing the empty
     * string" is a different question from "all rows".
     *
     * Trailing whitespace is deliberately left on. Trimming it would mean allocating a
     * copy this SDK would then own and have to free out of a struct the caller declared
     * on the stack; the server trims identically, so the query it answers is the same
     * one. What must NOT happen is truncation -- the server caps the term's length, and a
     * client-side cap the server would not have applied is a silently different query the
     * caller has no way to see. */
    while (*term == ' ' || *term == '\t' || *term == '\n' || *term == '\r' ||
           *term == '\f' || *term == '\v') {
        term++;
    }
    return *term ? term : NULL;
}

void axiam_mgmt_page_query(const axiam_mgmt_page_req_t *page, char *offset_buf, char *limit_buf) {
    long offset = 0, limit = AXIAM_MGMT_DEFAULT_LIMIT;
    if (page) {
        offset = page->offset < 0 ? 0 : page->offset;
        limit = page->limit < 1 ? AXIAM_MGMT_DEFAULT_LIMIT : page->limit;
    }
    snprintf(offset_buf, 24, "%ld", offset);
    snprintf(limit_buf, 24, "%ld", limit);
}

long axiam_mgmt_page_total(const cJSON *envelope, long item_count) {
    if (envelope) {
        const cJSON *t = cJSON_GetObjectItemCaseSensitive(envelope, "total");
        if (!cJSON_IsNumber(t)) t = cJSON_GetObjectItemCaseSensitive(envelope, "total_count");
        /* §27.4 rule 4: `total` is the SERVER's count across every page. Falling back to
         * the item count when the server sent none is the only honest default -- but the
         * two are never conflated when the server DID say. */
        if (cJSON_IsNumber(t)) return axiam_long_from_number(t->valuedouble);
    }
    return item_count;
}

const cJSON *axiam_mgmt_page_items(const cJSON *envelope) {
    if (!envelope) return NULL;
    const cJSON *items = cJSON_GetObjectItemCaseSensitive(envelope, "items");
    if (!cJSON_IsArray(items)) items = cJSON_GetObjectItemCaseSensitive(envelope, "data");
    return cJSON_IsArray(items) ? items : NULL;
}

/* ---------------------------------------------------------------- */
/* Scope resolution (rule 3)                                        */
/* ---------------------------------------------------------------- */

static const char *first_nonempty(const char *a, const char *b) {
    if (a && *a) return a;
    if (b && *b) return b;
    return NULL;
}

#ifdef AXIAM_TESTING
void (*axiam_i_after_scope_id)(void);
#endif

/* The id of the session held now: another thread can be replacing it. What it points to stays
 * until the client is freed. `from`, when given, learns which session it was, under one lock. */
static const char *signed_in_id(axiam_client_t *c, const char *const *id,
                                axiam_mgmt_id_source_t *from) {
    pthread_mutex_lock(&c->state_mtx);
    const char *out = *id;
    /* A second id keeps the first one's session: if it changed between, neither is sent. */
    if (from && !from->session) {
        from->session = 1;
        from->epoch = c->cred_epoch;
    }
    pthread_mutex_unlock(&c->state_mtx);
    return out;
}

const char *axiam_mgmt_org_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope,
                              axiam_mgmt_id_source_t *from) {
    const axiam_client_config_t *cfg = axiam_client_config_of(c);
    const char *id = first_nonempty(scope ? scope->org_id : NULL, cfg ? cfg->org_id : NULL);
    if (!id && c) id = signed_in_id(c, &c->resolved_org_id, from);
#ifdef AXIAM_TESTING
    if (axiam_i_after_scope_id) axiam_i_after_scope_id();
#endif
    return id && *id ? id : NULL;
}

const char *axiam_mgmt_tenant_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope,
                                 axiam_mgmt_id_source_t *from) {
    const axiam_client_config_t *cfg = axiam_client_config_of(c);
    const char *id = first_nonempty(scope ? scope->tenant_id : NULL, cfg ? cfg->tenant_id : NULL);
    if (!id && c) id = signed_in_id(c, &c->resolved_tenant_id, from);
#ifdef AXIAM_TESTING
    if (axiam_i_after_scope_id) axiam_i_after_scope_id();
#endif
    return id && *id ? id : NULL;
}

const char *axiam_mgmt_resolved_org_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope) {
    return axiam_mgmt_org_id(c, scope, NULL);
}

const char *axiam_mgmt_resolved_tenant_id(axiam_client_t *c, const axiam_mgmt_call_scope_t *scope) {
    return axiam_mgmt_tenant_id(c, scope, NULL);
}

/* ---------------------------------------------------------------- */
/* Path building                                                    */
/* ---------------------------------------------------------------- */

int axiam_mgmt_refuse_segment(const char *operation, const char *const *names,
                              const char *const *values, size_t count, axiam_error_t *err) {
    /* The parameters openapi.json declares without `format: uuid` (§27.4 rule 2): text. */
    static const char *const text[] = {"client_id", "kind", "method_id", "token"};
    for (size_t i = 0; i < count; i++) {
        int is_text = 0;
        for (size_t t = 0; t < sizeof text / sizeof text[0]; t++)
            if (strcmp(names[i], text[t]) == 0) is_text = 1;
        if (is_text) {
            if (!axiam_bad_segment(values[i])) continue;
            axiam_local_refusal(err, operation, names[i],
                                "must not be empty, \".\" or \"..\"");
        } else {
            /* A missing implicit id is reported by axiam_mgmt_path()'s caller. */
            if (!values[i] || oidc_is_uuid(values[i])) continue;
            axiam_local_refusal(err, operation, names[i],
                                "must be a UUID (CONTRACT.md \xc2\xa7" "27.4 rule 2)");
        }
        return 1;
    }
    return 0;
}

char *axiam_mgmt_path(const char *template_, const char *const *names,
                      const char *const *values, size_t count) {
    if (!template_) return NULL;

    char *path = axiam_strdup0(template_);
    if (!path) return NULL;

    for (size_t i = 0; i < count; i++) {
        if (!values[i] || !*values[i]) {
            /* A missing implicit scope id. Refusing here is what stops the request from
             * going out with an empty path segment, which the server answers as a 404
             * the caller cannot diagnose. */
            free(path);
            return NULL;
        }

        char placeholder[64];
        snprintf(placeholder, sizeof placeholder, "{%s}", names[i]);

        const char *at = strstr(path, placeholder);
        if (!at) continue;

        char *encoded = axiam_url_encode(values[i]);
        if (!encoded) { free(path); return NULL; }

        size_t head = (size_t) (at - path);
        size_t ph_len = strlen(placeholder);
        size_t tail = strlen(path) - head - ph_len;
        size_t enc_len = strlen(encoded);

        char *next = (char *) malloc(head + enc_len + tail + 1);
        if (!next) { free(encoded); free(path); return NULL; }

        memcpy(next, path, head);
        memcpy(next + head, encoded, enc_len);
        memcpy(next + head + enc_len, at + ph_len, tail);
        next[head + enc_len + tail] = '\0';

        free(encoded);
        free(path);
        path = next;
    }

    return path;
}

char *axiam_mgmt_query(char *path, const char *const *names,
                       const char *const *values, size_t count) {
    if (!path) return NULL;

    size_t need = strlen(path) + 1;
    for (size_t i = 0; i < count; i++) {
        if (!values[i]) continue;
        need += strlen(names[i]) + strlen(values[i]) * 3 + 2;
    }

    char *out = (char *) malloc(need);
    if (!out) { free(path); return NULL; }

    int n = snprintf(out, need, "%s", path);
    if (n < 0 || (size_t) n >= need) { free(out); free(path); return NULL; }
    size_t used = (size_t) n;
    int first = 1;
    for (size_t i = 0; i < count; i++) {
        if (!values[i]) continue;   /* an unset optional query parameter is OMITTED */
        char *encoded = axiam_url_encode(values[i]);
        if (!encoded) { free(out); free(path); return NULL; }
        n = snprintf(out + used, need - used, "%c%s=%s",
                     first ? '?' : '&', names[i], encoded);
        if (n < 0 || (size_t) n >= need - used) {
            free(encoded);
            free(out);
            free(path);
            return NULL;
        }
        used += (size_t) n;
        free(encoded);
        first = 0;
    }

    free(path);
    return out;
}

/* ---------------------------------------------------------------- */
/* JSON helpers                                                     */
/* ---------------------------------------------------------------- */


/* Zero every string value the tree owns. A request body may carry a write-only secret
 * (§27.5, §30.5, §31.5, §32.5: `bind_secret`, `credential`, `authorization_header`, …),
 * and cJSON_Delete() releases its copies as they are. */
static void scrub_tree(cJSON *item) {
    for (; item; item = item->next) {
        if (item->valuestring && !(item->type & cJSON_IsReference))
            axiam_secure_zero(item->valuestring, strlen(item->valuestring));
        if (item->child && !(item->type & cJSON_IsReference)) scrub_tree(item->child);
    }
}

/* The largest body render tries before giving up (a guard, not a limit any real body
 * approaches). */
#define AXIAM_MGMT_RENDER_MAX ((size_t)64 * 1024 * 1024)

char *axiam_mgmt_render(cJSON *body) {
    if (!body) return NULL;
    /* Into a buffer we own, never cJSON_PrintUnformatted(): that one grows its buffer by
     * realloc(), which releases each outgrown copy of the text -- secret included --
     * without scrubbing it. A buffer too small is scrubbed and released here, and the
     * next is twice its size. */
    char *json = NULL;
    for (size_t size = 256; size <= AXIAM_MGMT_RENDER_MAX; size *= 2) {
        json = malloc(size);
        if (!json) break;
        if (cJSON_PrintPreallocated(body, json, (int)size, 0)) break;
        axiam_secure_zero(json, size);
        free(json);
        json = NULL;
    }
    scrub_tree(body);
    cJSON_Delete(body);
    return json;
}

char *axiam_mgmt_union_declared(const cJSON *src, const char *tag, const char *const *tags,
                                const char *const *const *members) {
    if (!cJSON_IsObject(src) || !tag) return NULL;
    const cJSON *t = cJSON_GetObjectItemCaseSensitive(src, tag);
    const char *const *keep = NULL;
    for (size_t i = 0; cJSON_IsString(t) && tags && tags[i]; i++) {
        if (strcmp(tags[i], t->valuestring) == 0) {
            keep = members[i];
            break;
        }
    }
    cJSON *obj = cJSON_CreateObject();
    if (!obj) return NULL;
    for (const cJSON *m = src->child; m; m = m->next) {
        int wanted = m->string && strcmp(m->string, tag) == 0;
        for (size_t i = 0; !wanted && m->string && keep && keep[i]; i++)
            wanted = strcmp(m->string, keep[i]) == 0;
        if (!wanted) continue;
        cJSON *copy = cJSON_Duplicate(m, 1);
        if (!copy || !cJSON_AddItemToObject(obj, m->string, copy)) {
            cJSON_Delete(copy);
            cJSON_Delete(obj);
            return NULL;
        }
    }
    char *text = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    return text;
}

void axiam_mgmt_body_free(char *body_json) {
    if (!body_json) return;
    axiam_secure_zero(body_json, strlen(body_json));
    free(body_json);
}

/* ---------------------------------------------------------------- */
/* The one wire path (§27.8)                                        */
/* ---------------------------------------------------------------- */

/* §16.1's wait before attempt `attempt + 1`: full-jitter backoff, the response's
 * `Retry-After` as a floor. Reported through §19 (§16.5), then `resp` is disposed. */
static void mgmt_retry_wait(axiam_client_t *c, const char *operation, int attempt,
                            axiam_http_response_t *resp, int transport_failed, long status) {
    long retry_after = axiam_retry_after_ms(axiam_kv_get(resp->headers, "Retry-After"));
    long delay = axiam_retry_delay_ms(attempt, retry_after, c->jitter_fn(c->jitter_ctx));
    char reason[32];
    if (transport_failed) snprintf(reason, sizeof reason, "transport failure");
    else snprintf(reason, sizeof reason, "HTTP %ld", status);
    axiam_telemetry_retry(&c->telemetry, operation, attempt, delay, reason);
    axiam_http_response_dispose(resp);
    c->sleep_fn(c->sleep_ctx, delay);
}

static _Thread_local axiam_mgmt_pin_t mgmt_pin;

axiam_mgmt_pin_t axiam_mgmt_pin_begin(axiam_client_t *c) {
    axiam_mgmt_pin_t previous = mgmt_pin;
    if (c && mgmt_pin.client != c) {
        mgmt_pin.client = c;
        mgmt_pin.generation = axiam_client_generation(c);
    }
    return previous;
}

void axiam_mgmt_pin_end(axiam_mgmt_pin_t previous) { mgmt_pin = previous; }

static axiam_error_kind_t session_changed(axiam_error_t *err) {
    axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                    "the session changed under this call (login, logout or close)");
    return AXIAM_ERR_AUTH;
}

/* The one request loop. At most one of `out_json` and `out_bytes` takes a 2xx body. */
static axiam_error_kind_t send_request(axiam_client_t *c,
                                       const char *operation,
                                       const char *method,
                                       const char *path_template,
                                       const char *path,
                                       const char *body_json,
                                       cJSON **out_json,
                                       axiam_mgmt_bytes_t *out_bytes,
                                       int needs_no_session,
                                       const axiam_mgmt_id_source_t *ids,
                                       axiam_error_t *err) {

    if (!c || !method || !path) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "invalid arguments");
        return AXIAM_ERR_NETWORK;
    }
    if (axiam_client_is_shut(c)) return axiam_client_shut_error(err);

    /* Rule 1: no session, no wire call. Checked before the request is built rather than
     * left to the server's 401 -- it costs the caller nothing, cannot be counted against
     * a rate limit, and the message names the operation. */
    /* An operation the registry marks `authenticated: false` is sent without one too, and then
     * with no credential at all. With a session it is an operation like any other. */
    int anonymous = !axiam_client_has_session(c);
    if (anonymous && !needs_no_session) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "%s: no active session -- management operations require an "
                 "authenticated caller (CONTRACT.md 27.4 rule 1)",
                 operation ? operation : "management");
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, msg);
        return AXIAM_ERR_AUTH;
    }

    /* Rule 8: a GET is the only method the §16 policy may replay. Everything else may
     * already have been applied server-side, and no client can tell from a transport
     * failure. A rejected body is never retried either, whatever the method.
     *
     * A GET is retried the §16 way (contract 1.59 R-30): the client's switch decides
     * whether at all, §16.3 which failures (transport, 408, 429, 5xx -- never a 409 or
     * another 4xx), and §16.1 the wait (full-jitter backoff, `Retry-After` as a floor). */
    /* §16.2: two GETs spend a single-use token. Neither is retried, and each goes on a fresh
     * connection, which the transport does for a GET that names its own response bound. */
    int spends_token = strcmp(method, "GET") == 0 &&
                       (out_bytes || strcmp(operation, "privacy.cancel_delete") == 0);
    int retryable = strcmp(method, "GET") == 0 && !spends_token;
    int attempts = (retryable && c->retry_enabled) ? AXIAM_RETRY_MAX_ATTEMPTS : 1;

    axiam_error_kind_t kind = AXIAM_ERR_NETWORK;

    /* An export is a whole archive, far past an ordinary JSON body. */
    size_t max_response = out_bytes ? AXIAM_MAX_EXPORT_RESPONSE_BYTES
                                    : spends_token ? AXIAM_MAX_RESPONSE_BYTES : 0;

    unsigned long sent_under = axiam_client_generation(c);
    unsigned long made_under = axiam_client_epoch(c);
    if (mgmt_pin.client == c) sent_under = mgmt_pin.generation;
    /* §27.4 rule 3: an id of the session goes out under that session or not at all. From here
     * on `made_under` is its epoch, which the transport compares again when it sends. */
    if (ids && ids->session && ids->epoch != made_under) return session_changed(err);
    /* §5.2 rule 4: a password or single-use proof is never sent twice, and its 401 starts no
     * refresh (as if the one replay were already spent). */
    int replayed = anonymous || axiam_client_carries_proof(path_template, body_json);
    for (int attempt = 1; attempt <= attempts; attempt++) {
        /* §9 rules 8 and 10: not sent under another session. */
        if ((attempt > 1 || mgmt_pin.client == c) && axiam_client_generation(c) != sent_under)
            return session_changed(err);
        /* Rule 11: the TEMPLATE, never the substituted path. A metrics label carrying a
         * user id is an unbounded-cardinality series and, on this surface, a slow
         * identifier leak into whatever consumes the telemetry. */
        double started = axiam_now_ms();
        axiam_telemetry_request_start(&c->telemetry, operation, method,
                                      path_template, attempt);

        axiam_http_response_t resp;
        unsigned long mark = axiam_client_refresh_mark(c);
        int rc = axiam_client_send_raw_capped(c, made_under, method, path, body_json, max_response,
                                              out_bytes != NULL, anonymous, &resp);
        long status = (rc == 0) ? resp.status : 0;

        axiam_telemetry_request_end(&c->telemetry, operation, method,
                                    path_template, attempt, status,
                                    axiam_now_ms() - started,
                                    (status >= 200 && status < 300)
                                        ? AXIAM_TELEMETRY_SUCCESS
                                        : AXIAM_TELEMETRY_FAILURE);

        if (rc != 0 || status == 0) {
            if (spends_token) {
                const char *token = strstr(path, "token=");
                axiam_scrub_transport_msg(&resp, token ? token + 6 : strrchr(path, '/') + 1);
            }
            axiam_error_set(err, AXIAM_ERR_NETWORK, resp.transport_err,
                            resp.transport_msg ? resp.transport_msg : "network failure");
            kind = AXIAM_ERR_NETWORK;
            /* A body past the size cap is not a transient failure: the server answered (and a
             * single-use download is already consumed), so repeating it only repeats the cost. */
            if (attempt < attempts && resp.transport_err != AXIAM_TRANSPORT_ERR_BODY_CAP) {
                mgmt_retry_wait(c, operation, attempt, &resp, 1, 0);
                continue;
            }
            axiam_http_response_dispose(&resp);
            return kind;
        }

        if (status >= 200 && status < 300) {
            if (out_bytes) {
                /* Handed over, not copied: no second buffer of personal data to wipe. */
                size_t len = resp.body_len ? resp.body_len : (resp.body ? strlen(resp.body) : 0);
                if (!resp.body) resp.body = calloc(1, 1);
                if (!resp.body) {
                    axiam_error_set(err, AXIAM_ERR_NETWORK, status, "out of memory");
                    axiam_http_response_dispose(&resp);
                    return AXIAM_ERR_NETWORK;
                }
                out_bytes->data = (unsigned char *) resp.body;
                out_bytes->len = len;
                resp.body = NULL;
            } else if (out_json && resp.body && *resp.body) {
                *out_json = cJSON_Parse(resp.body);
                if (!*out_json) {
                    axiam_error_set(err, AXIAM_ERR_NETWORK, status,
                                    "expected a JSON object or array in the response body");
                    axiam_http_response_dispose(&resp);
                    return AXIAM_ERR_NETWORK;
                }
            }
            axiam_http_response_dispose(&resp);
            axiam_error_reset(err);
            return AXIAM_OK;
        }

        /* §9, §27: refresh once and send once more, outside the §16 budget. */
        if (status == 401 && !replayed) {
            int again = axiam_client_after_401(c, made_under, sent_under, mark, err);
            if (again < 0) {
                axiam_http_response_dispose(&resp);
                return err ? err->kind : AXIAM_ERR_AUTH;
            }
            if (again) {
                axiam_http_response_dispose(&resp);
                replayed = 1;
                attempts = attempt + 1;
                continue;
            }
        }

        axiam_mgmt_classify(err, status, operation, resp.body);
        kind = err ? err->kind : AXIAM_ERR_NETWORK;

        /* A 4xx is a decisive answer, not a transport failure: re-sending it just spends
         * the caller's rate limit to be told the same thing again. Only a 5xx, 408, 429
         * or a transport failure is worth another attempt (§16.3), and only on a GET. */
        if (attempt < attempts && axiam_retry_should_retry(0, status)) {
            mgmt_retry_wait(c, operation, attempt, &resp, 0, status);
            continue;
        }
        axiam_http_response_dispose(&resp);
        return kind;
    }

    return kind;
}

axiam_error_kind_t axiam_mgmt_send(axiam_client_t *c, const char *operation, const char *method,
                                   const char *path_template, const char *path,
                                   const char *body_json, cJSON **out_json, axiam_error_t *err) {
    if (out_json) *out_json = NULL;
    return send_request(c, operation, method, path_template, path, body_json, out_json, NULL, 0,
                        NULL, err);
}

axiam_error_kind_t axiam_mgmt_send_scoped(axiam_client_t *c, const axiam_mgmt_id_source_t *ids,
                                          const char *operation, const char *method,
                                          const char *path_template, const char *path,
                                          const char *body_json, cJSON **out_json,
                                          axiam_error_t *err) {
    if (out_json) *out_json = NULL;
    return send_request(c, operation, method, path_template, path, body_json, out_json, NULL, 0,
                        ids, err);
}

axiam_error_kind_t axiam_mgmt_send_public(axiam_client_t *c, const char *operation,
                                          const char *method, const char *path_template,
                                          const char *path, const char *body_json,
                                          cJSON **out_json, axiam_error_t *err) {
    if (out_json) *out_json = NULL;
    return send_request(c, operation, method, path_template, path, body_json, out_json, NULL, 1,
                        NULL, err);
}

axiam_error_kind_t axiam_mgmt_send_bytes(axiam_client_t *c, const axiam_mgmt_id_source_t *ids,
                                         const char *operation, const char *method,
                                         const char *path_template, const char *path,
                                         axiam_mgmt_bytes_t **out, axiam_error_t *err) {
    axiam_mgmt_bytes_t *result = calloc(1, sizeof(*result));
    if (!result) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "out of memory");
        return AXIAM_ERR_NETWORK;
    }
    axiam_error_kind_t rc =
        send_request(c, operation, method, path_template, path, NULL, NULL, result, 0, ids,
                     err);
    if (rc != AXIAM_OK) {
        axiam_mgmt_bytes_free(result);
        return rc;
    }
    *out = result;
    return AXIAM_OK;
}

void axiam_mgmt_bytes_free(axiam_mgmt_bytes_t *bytes) {
    if (!bytes) return;
    if (bytes->data) axiam_secure_zero(bytes->data, bytes->len);
    free(bytes->data);
    free(bytes);
}
