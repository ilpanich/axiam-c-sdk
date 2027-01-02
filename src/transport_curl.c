#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "internal.h"

typedef struct {
    CURL *curl;
    pthread_mutex_t mtx;
    char *ca_pem;                 /* copy for CURLOPT_CAINFO_BLOB */
    char *cert_pem;               /* copy for CURLOPT_SSLCERT_BLOB */
    unsigned char *key_pem;       /* copy for CURLOPT_SSLKEY_BLOB (§7 material) */
    size_t key_len;
    long timeout_ms;
    long auth_deadline_ms;
    long connect_timeout_ms;
    /* CONTRACT.md §6.2: the group list this handle offers (one of PQ_GROUP_LISTS, set with
     * CURLOPT_SSL_EC_CURVES on every request), or NULL when the stack in use cannot offer
     * X25519MLKEM768 and libcurl's default groups are left alone. */
    const char *pq_groups;
    /* §6.2 rule 5: the group the most recent TLS handshake on this handle negotiated, as its
     * NamedGroup name ("X25519MLKEM768", "x25519") or "unknown"; empty until one completes.
     * Guarded by mtx. */
    char kex_group[64];
} curl_ctx_t;

typedef struct {
    char *buf;
    size_t len;     /* bytes held in buf */
    size_t total;   /* bytes read from the wire, counted against cap */
    size_t cap;     /* body bound for this request */
    int discard;    /* count, do not keep: only a prefix is held (C-R3-2) */
    int capped;     /* set when the bound aborted the transfer */
    int wipe;       /* an export: personal data, wiped wherever the SDK releases it */
    size_t size;    /* bytes allocated at buf */
} growbuf_t;

static void growbuf_free(growbuf_t *g) {
    if (g->wipe && g->buf) axiam_secure_zero(g->buf, g->len);
    free(g->buf);
    g->buf = NULL;
}

_Static_assert(AXIAM_TRANSPORT_ERR_BODY_CAP == (int)CURLE_FILESIZE_EXCEEDED,
               "AXIAM_TRANSPORT_ERR_BODY_CAP must equal CURLE_FILESIZE_EXCEEDED");

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    growbuf_t *g = userdata;
    /* size * nmemb cannot overflow in practice, but the sum with len must not be allowed to
     * wrap either. A body past the cap aborts the transfer: returning a count other than
     * size * nmemb makes libcurl fail the request with CURLE_WRITE_ERROR. */
    if (nmemb != 0 && size > SIZE_MAX / nmemb) return 0;
    size_t add = size * nmemb;
    if (add > g->cap || g->total > g->cap - add) {
        g->capped = 1;
        return 0;
    }
    g->total += add;
    /* A body the SDK will discard is counted, not buffered: only a prefix (a JSON error
     * envelope) is kept. */
    size_t keep = add;
    if (g->discard) {
        size_t room = g->len < AXIAM_DISCARD_BODY_KEEP_BYTES ? AXIAM_DISCARD_BODY_KEEP_BYTES - g->len : 0;
        if (keep > room) keep = room;
    }
    if (keep) {
        size_t need = g->len + keep + 1;
        if (need > g->size) {
            /* Doubling: growing per chunk is quadratic wherever realloc has to copy. An
             * export does not use realloc, which would leave a copy behind: it moves to a new
             * block and wipes the old one. */
            size_t size = g->size * 2 > need ? g->size * 2 : need;
            char *nb = g->wipe ? malloc(size) : realloc(g->buf, size);
            if (!nb) return 0;
            if (g->wipe) {
                if (g->buf) memcpy(nb, g->buf, g->len);
                growbuf_free(g);
            }
            g->buf = nb;
            g->size = size;
        }
        memcpy(g->buf + g->len, ptr, keep);
        g->len += keep;
        g->buf[g->len] = '\0';
    }
    return add;
}

/* Capture a named response header's trimmed value into resp->headers under
 * `store_as`. Set-Cookie is captured too (as a linked-list append, since a
 * login sets several cookies) so the access-token JWT can be recovered for
 * org_id/tenant_id resolution (D-14). */
static void capture_header(axiam_http_response_t *resp, const char *buffer, size_t total,
                           const char *match, const char *store_as) {
    size_t klen = strlen(match);
    if (total <= klen || strncasecmp(buffer, match, klen) != 0) return;
    const char *v = buffer + klen;
    size_t vlen = total - klen;
    while (vlen && (*v == ' ' || *v == '\t')) { v++; vlen--; }
    while (vlen && (v[vlen - 1] == '\r' || v[vlen - 1] == '\n' ||
                    v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
    char *val = malloc(vlen + 1);
    if (val) {
        memcpy(val, v, vlen);
        val[vlen] = '\0';
        resp->headers = axiam_kv_append(resp->headers, store_as, val);
        free(val);
    }
}

/* Capture the X-CSRF-Token (§3), Set-Cookie (§4/D-14), ETag and Cache-Control (§12.4 rule 2)
 * response headers. */
static size_t header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    axiam_http_response_t *resp = userdata;
    size_t total = size * nitems;
    capture_header(resp, buffer, total, "X-CSRF-Token:", "X-CSRF-Token");
    capture_header(resp, buffer, total, "Set-Cookie:", "Set-Cookie");
    /* §12.4 rule 2: the JWKS cache's validator and freshness hint. */
    capture_header(resp, buffer, total, "ETag:", "ETag");
    capture_header(resp, buffer, total, "Cache-Control:", "Cache-Control");
    return total;
}

/*
 * CONTRACT.md §6.2 (contracts 1.70 and 1.75): post-quantum key exchange.
 *
 * The list is applied per easy handle with CURLOPT_SSL_EC_CURVES, which libcurl hands to
 * SSL_CTX_set1_groups_list() on the SSL_CTX it creates for this handle's connections --
 * never to a process-global setting (rule 3). It replaces OpenSSL's whole default list, so
 * that list's classical groups are named too. No pure ML-KEM group is ever named (rule 7).
 * The '*' syntax asks for a key share: an X25519 share goes beside the hybrid one, so a
 * classical-only server answers without a HelloRetryRequest, and none goes for the two
 * further hybrid groups.
 *
 * Which lists an OpenSSL accepts is asked of it at run time, best first. Below 3.5 they are
 * all refused (unless a provider supplies the group), nothing is set, and the handshake uses
 * OpenSSL's default classical groups exactly as before.
 */
#define CLASSICAL_GROUPS "secp256r1:secp384r1:secp521r1:x448:ffdhe2048:ffdhe3072"

/* axiam_client_config_set_prefer_strongest_kex() (rule 8), tried first when it is on. */
static const char *const STRONGEST_GROUP_LISTS[] = {
    "*SecP384r1MLKEM1024:*X25519MLKEM768:SecP256r1MLKEM768:*X25519:" CLASSICAL_GROUPS,
};

static const char *const PQ_GROUP_LISTS[] = {
    /* OpenSSL 3.5+ (rule 7). */
    "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:*X25519:" CLASSICAL_GROUPS,
    /* An OpenSSL that has X25519MLKEM768 but not the two further groups, or not the '*'
     * syntax (a provider). */
    "*X25519MLKEM768:*X25519:secp256r1:secp384r1:secp521r1",
    "X25519MLKEM768:X25519:secp256r1:secp384r1:secp521r1",
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* Length of the leading version token of `s` ("3.5.1" of "3.5.1 1 Jul 2025"). */
static size_t version_token_len(const char *s) {
    return strspn(s, "0123456789.");
}

/* The first of `lists` this SSL_CTX accepts, else NULL. */
static const char *accepted_list(SSL_CTX *probe, const char *const *lists, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (SSL_CTX_set1_groups_list(probe, lists[i]) == 1) return lists[i];
    return NULL;
}

const char *axiam_curl_pq_group_list(int strongest) {
    /* libcurl >= 7.73.0 has CURLOPT_SSL_EC_CURVES. */
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
    if (!vi || vi->version_num < 0x074900 || !vi->ssl_version) return NULL;
    /* libcurl must be on OpenSSL -- the library this file probes -- and on the same one: a
     * libcurl on another backend, or on a second copy of OpenSSL, is a stack whose answer
     * this SDK cannot establish, which rule 4 makes `false`. */
    if (strncmp(vi->ssl_version, "OpenSSL/", 8) != 0) return NULL;
    const char *ours = OpenSSL_version(OPENSSL_VERSION);
    if (!ours || strncmp(ours, "OpenSSL ", 8) != 0) return NULL;
    const char *cv = vi->ssl_version + 8;
    const char *ov = ours + 8;
    size_t cn = version_token_len(cv);
    if (cn == 0 || cn != version_token_len(ov) || strncmp(cv, ov, cn) != 0) return NULL;

    /* Ask this OpenSSL whether it accepts the list, on a throwaway SSL_CTX. The error mark
     * keeps the refusal of an unknown group off the calling thread's OpenSSL error queue. */
    SSL_CTX *probe = SSL_CTX_new(TLS_client_method());
    if (!probe) return NULL;
    const char *chosen = NULL;
    ERR_set_mark();
    if (strongest)
        chosen = accepted_list(probe, STRONGEST_GROUP_LISTS, COUNT(STRONGEST_GROUP_LISTS));
    if (!chosen) chosen = accepted_list(probe, PQ_GROUP_LISTS, COUNT(PQ_GROUP_LISTS));
    ERR_pop_to_mark();
    SSL_CTX_free(probe);
    return chosen;
}

/* §6.2 rule 5: what the group reads after a connection whose TLS stack does not name it. */
#define KEX_GROUP_UNKNOWN "unknown"

/* §6.2 rule 5: read the negotiated group off the connection this transfer is about to use.
 * Called from CURLOPT_PREREQFUNCTION, i.e. after the handshake (or on the reused connection)
 * and while the connection is certainly alive, which CURLINFO_TLS_SSL_PTR requires. */
static void record_kex_group(curl_ctx_t *ctx) {
    ctx->kex_group[0] = '\0';
    struct curl_tlssessioninfo *ti = NULL;
    if (curl_easy_getinfo(ctx->curl, CURLINFO_TLS_SSL_PTR, &ti) != CURLE_OK || !ti ||
        ti->backend != CURLSSLBACKEND_OPENSSL || !ti->internals)
        return;
    SSL *ssl = ti->internals;
    const char *name = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    name = SSL_get0_group_name(ssl);
#else
    int nid = SSL_get_negotiated_group(ssl);
    if (nid != 0) name = SSL_group_to_name(ssl, nid);
#endif
    snprintf(ctx->kex_group, sizeof(ctx->kex_group), "%s", name ? name : KEX_GROUP_UNKNOWN);
}

#if LIBCURL_VERSION_NUM >= 0x075000 /* 7.80.0: CURLOPT_PREREQFUNCTION */
static int prereq_cb(void *clientp, char *conn_primary_ip, char *conn_local_ip,
                     int conn_primary_port, int conn_local_port) {
    (void)conn_primary_ip;
    (void)conn_local_ip;
    (void)conn_primary_port;
    (void)conn_local_port;
    record_kex_group(clientp);
    return CURL_PREREQFUNC_OK;
}
#endif

int axiam_curl_ctx_offers_pq(void *vctx) {
    curl_ctx_t *ctx = vctx;
    return ctx && ctx->pq_groups ? 1 : 0;
}

int axiam_curl_ctx_kex_group(void *vctx, char *buf, size_t buf_len) {
    curl_ctx_t *ctx = vctx;
    if (!ctx || !buf || buf_len == 0) return 0;
    pthread_mutex_lock(&ctx->mtx);
    size_t n = strlen(ctx->kex_group);
    int ok = n > 0 && n < buf_len;
    if (ok) memcpy(buf, ctx->kex_group, n + 1);
    pthread_mutex_unlock(&ctx->mtx);
    return ok;
}

void *axiam_curl_ctx_new(const axiam_client_config_t *cfg) {
    curl_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->curl = curl_easy_init();
    if (!ctx->curl) { free(ctx); return NULL; }
    pthread_mutex_init(&ctx->mtx, NULL);
    ctx->auth_deadline_ms = AXIAM_AUTH_DEADLINE_MS;
    if (cfg) {
        ctx->ca_pem = axiam_strdup0(cfg->custom_ca_pem);
        ctx->cert_pem = axiam_strdup0(cfg->client_cert_pem);
        if (cfg->client_key) {
            size_t n = axiam_sensitive_len(cfg->client_key);
            ctx->key_pem = malloc(n + 1);
            if (ctx->key_pem) {
                memcpy(ctx->key_pem, axiam_sensitive_bytes(cfg->client_key), n);
                ctx->key_pem[n] = '\0';
                ctx->key_len = n;
            }
        }
        ctx->timeout_ms = cfg->timeout_ms;
        ctx->connect_timeout_ms = cfg->connect_timeout_ms;
    }
    /* §4: enable the per-handle in-memory cookie engine. */
    curl_easy_setopt(ctx->curl, CURLOPT_COOKIEFILE, "");
    /* §6.2: offer hybrid groups where this stack can. The setopt is tried here once so
     * that a libcurl refusing the option makes the capability query answer `false` rather
     * than every request fail; the per-request setopt below then cannot be refused. */
    const char *groups = axiam_curl_pq_group_list(cfg ? cfg->prefer_strongest_kex : 0);
    if (groups && curl_easy_setopt(ctx->curl, CURLOPT_SSL_EC_CURVES, groups) == CURLE_OK)
        ctx->pq_groups = groups;
    return ctx;
}

void axiam_curl_ctx_limit_timeout(void *vctx, long timeout_ms) {
    curl_ctx_t *ctx = vctx;
    if (ctx->timeout_ms <= 0 || ctx->timeout_ms > timeout_ms) ctx->timeout_ms = timeout_ms;
}

void axiam_curl_ctx_free(void *vctx) {
    curl_ctx_t *ctx = vctx;
    if (!ctx) return;
    if (ctx->curl) curl_easy_cleanup(ctx->curl);
    pthread_mutex_destroy(&ctx->mtx);
    free(ctx->ca_pem);
    free(ctx->cert_pem);
    if (ctx->key_pem) {
        axiam_secure_zero(ctx->key_pem, ctx->key_len); /* scrub key material (§7) */
        free(ctx->key_pem);
    }
    free(ctx);
}

void axiam_curl_ctx_set_auth_deadline(void *vctx, long ms) {
    curl_ctx_t *ctx = vctx;
    ctx->auth_deadline_ms = ms;
}

void axiam_curl_ctx_lock(void *vctx) { pthread_mutex_lock(&((curl_ctx_t *)vctx)->mtx); }

void axiam_curl_ctx_unlock(void *vctx) { pthread_mutex_unlock(&((curl_ctx_t *)vctx)->mtx); }

/* A Netscape-format line: domain, flag, path, secure, expiry, name, value. Returns the field. */
static const char *cookie_field(const char *line, int index, size_t *len) {
    for (int i = 0; i < index && line; i++) {
        line = strchr(line, '\t');
        if (line) line++;
    }
    *len = line ? strcspn(line, "\t") : 0;
    return line ? line : "";
}

static int cookie_named(const char *line, const char *name) {
    size_t n;
    const char *got = cookie_field(line, 5, &n);
    return n == strlen(name) && memcmp(got, name, n) == 0;
}

int axiam_cookie_live(const struct curl_slist *list, const char *name) {
    for (; list; list = list->next) {
        if (!cookie_named(list->data, name)) continue;
        size_t n;
        long long expiry = atoll(cookie_field(list->data, 4, &n));
        if (expiry == 0 || expiry > (long long)time(NULL)) return 1;
    }
    return 0;
}

static struct curl_slist *jar_list(CURL *c) {
    struct curl_slist *list = NULL;
    curl_easy_getinfo(c, CURLINFO_COOKIELIST, &list);
    return list;
}

static void jar_add(CURL *c, const struct curl_slist *list) {
    for (; list; list = list->next) curl_easy_setopt(c, CURLOPT_COOKIELIST, list->data);
}

static void jar_load(CURL *c, const struct curl_slist *list) {
    curl_easy_setopt(c, CURLOPT_COOKIELIST, "ALL");
    jar_add(c, list);
}

static int answer_sets(const axiam_kv_t *headers, const char *line) {
    size_t n;
    const char *name = cookie_field(line, 5, &n);
    for (; headers; headers = headers->next)
        if (axiam_str_ieq(headers->key, "Set-Cookie") && strncmp(headers->value, name, n) == 0 &&
            headers->value[n] == '=')
            return 1;
    return 0;
}

/* What one answer set: what `after` holds that `before` did not, and what the answer names. */
static struct curl_slist *jar_new_entries(const struct curl_slist *after,
                                          const struct curl_slist *before,
                                          const axiam_kv_t *headers) {
    struct curl_slist *out = NULL;
    for (; after; after = after->next) {
        const struct curl_slist *b = before;
        while (b && strcmp(b->data, after->data) != 0) b = b->next;
        if (b && !answer_sets(headers, after->data)) continue;
        struct curl_slist *grown = curl_slist_append(out, after->data);
        if (grown) out = grown;
    }
    return out;
}

/* A cookie or header list holds credentials: zeroed before it is freed. */
void axiam_curl_slist_wipe_free(struct curl_slist *list) {
    for (struct curl_slist *p = list; p; p = p->next)
        if (p->data) axiam_secure_zero(p->data, strlen(p->data));
    curl_slist_free_all(list);
}

/* The three cookies of a session. Not the federation binding cookie, under either name: it
 * belongs to a federated sign-in still to be completed (§12.1 rule 12b). */
static int session_cookie(const char *line) {
    static const char *const SESSION[] = {"axiam_access", "axiam_refresh", "axiam_csrf"};
    for (size_t i = 0; i < COUNT(SESSION); i++)
        if (cookie_named(line, SESSION[i])) return 1;
    return 0;
}

/* Loads `list` into the jar without the session's own cookies. */
static void jar_load_without_session(CURL *c, const struct curl_slist *list) {
    curl_easy_setopt(c, CURLOPT_COOKIELIST, "ALL");
    for (; list; list = list->next)
        if (!session_cookie(list->data)) curl_easy_setopt(c, CURLOPT_COOKIELIST, list->data);
}

struct curl_slist *axiam_curl_ctx_take_cookies(void *vctx) {
    curl_ctx_t *ctx = vctx;
    pthread_mutex_lock(&ctx->mtx);
    struct curl_slist *list = jar_list(ctx->curl);
    curl_easy_setopt(ctx->curl, CURLOPT_COOKIELIST, "ALL");
    pthread_mutex_unlock(&ctx->mtx);
    return list;
}

void axiam_curl_ctx_adopt_locked(void *vctx, const struct curl_slist *staged) {
    /* A logout clears the binding cookie with everything else; a sign-in keeps it. */
    curl_ctx_t *ctx = vctx;
    struct curl_slist *held = jar_list(ctx->curl);
    jar_load_without_session(ctx->curl, held);
    axiam_curl_slist_wipe_free(held);
    jar_add(ctx->curl, staged);
}

void axiam_curl_ctx_clear_cookies(void *vctx) {
    curl_ctx_t *ctx = vctx;
    if (!ctx || !ctx->curl) return;
    pthread_mutex_lock(&ctx->mtx);
    curl_easy_setopt(ctx->curl, CURLOPT_COOKIELIST, "ALL");
    pthread_mutex_unlock(&ctx->mtx);
}

int axiam_curl_transport(void *vctx, const axiam_http_request_t *req,
                         axiam_http_response_t *resp) {
    curl_ctx_t *ctx = vctx;
    if (!ctx || !ctx->curl || !req || !resp) return 1;

    pthread_mutex_lock(&ctx->mtx);

    /* §9 rule 8: asked with the handle held, after any wait for it. */
    axiam_send_t *send = axiam_sending;
    if (send && !axiam_client_may_send(send)) {
        pthread_mutex_unlock(&ctx->mtx);
        send->refused = 1;
        resp->status = 401;
        return 0;
    }

    CURL *c = ctx->curl;
    curl_easy_reset(c);
    /* Re-enable cookie engine after reset; in-memory cookies are preserved. */
    curl_easy_setopt(c, CURLOPT_COOKIEFILE, "");

    growbuf_t body = {0};
    body.cap = req->max_response_bytes ? req->max_response_bytes : AXIAM_MAX_RESPONSE_BYTES;
    body.discard = req->discard_body;
    body.wipe = req->max_response_bytes != 0; /* only the exports ask for their own bound */
    curl_easy_setopt(c, CURLOPT_URL, req->url);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, resp);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "axiam-c-sdk/" AXIAM_VERSION);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);

    /* §6 TLS policy: strict verification, ALWAYS ON. Never 0. */
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    /* §6.3 (contract 1.73): TLS 1.3 floor on this handle, no opt-out. Every request the SDK
     * makes -- REST, JWKS and discovery fetches, §6.1 mTLS -- goes through here; a peer that
     * offers only TLS 1.2 or older fails the handshake. */
    curl_easy_setopt(c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);

    /* §6.2: hybrid groups, on this handle only. Never required (rule 2): a server that
     * picks X25519 or P-256 is answered as before. */
    if (ctx->pq_groups) curl_easy_setopt(c, CURLOPT_SSL_EC_CURVES, ctx->pq_groups);
    ctx->kex_group[0] = '\0';
#if LIBCURL_VERSION_NUM >= 0x075000
    curl_easy_setopt(c, CURLOPT_PREREQFUNCTION, prereq_cb);
    curl_easy_setopt(c, CURLOPT_PREREQDATA, ctx);
#endif

    /* §9 rule 10: a login, refresh or logout always ends, the body included. */
    if (ctx->timeout_ms > 0)
        curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, ctx->timeout_ms);
    else if (send && send->bounded)
        curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, ctx->auth_deadline_ms);
    if (ctx->connect_timeout_ms > 0)
        curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, ctx->connect_timeout_ms);

    /* §6: custom CA added to the verification chain (in-memory blob). */
    if (ctx->ca_pem) {
        struct curl_blob blob;
        blob.data = ctx->ca_pem;
        blob.len = strlen(ctx->ca_pem);
        blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(c, CURLOPT_CAINFO_BLOB, &blob);
    }
    /* §6.1: client identity certificate for mTLS (in-memory blobs, no temp files). */
    if (ctx->cert_pem && ctx->key_pem) {
        struct curl_blob cert_blob;
        cert_blob.data = ctx->cert_pem;
        cert_blob.len = strlen(ctx->cert_pem);
        cert_blob.flags = CURL_BLOB_COPY;
        struct curl_blob key_blob;
        key_blob.data = ctx->key_pem;
        key_blob.len = ctx->key_len;
        key_blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(c, CURLOPT_SSLCERTTYPE, "PEM");
        curl_easy_setopt(c, CURLOPT_SSLCERT_BLOB, &cert_blob);
        curl_easy_setopt(c, CURLOPT_SSLKEYTYPE, "PEM");
        curl_easy_setopt(c, CURLOPT_SSLKEY_BLOB, &key_blob);
    }

    /*
     * §34.2 P11 (contract 1.60, A6; R-17): a write the SDK never retries must reach the
     * server exactly once. libcurl re-sends a request by itself when a REUSED connection
     * turns out dead before any byte of the reply (the server closed an idle keep-alive
     * connection, or read the write and dropped it) -- a second delivery of a write that may
     * already have been applied, which no §16 switch controls. The remedy where the library
     * has no switch is a fresh connection that nothing reuses afterwards: FRESH_CONNECT
     * forbids picking up a pooled connection (so there is no stale one to fail on and be
     * re-sent over), FORBID_REUSE closes this one when the transfer ends (so the next write
     * does not inherit it either). A GET, and a request the SDK itself replays
     * (req->replayable), keep the pool.
     */
    int is_get = req->method && strcasecmp(req->method, "GET") == 0;
    /* An export's GET is single-use: libcurl must not re-send it over a dead pooled
     * connection either. */
    if ((!is_get || req->max_response_bytes) && !req->replayable) {
        curl_easy_setopt(c, CURLOPT_FRESH_CONNECT, 1L);
        curl_easy_setopt(c, CURLOPT_FORBID_REUSE, 1L);
    }

    /* Method + body. */
    if (req->method && strcasecmp(req->method, "GET") == 0) {
        curl_easy_setopt(c, CURLOPT_HTTPGET, 1L);
    } else if (req->method && strcasecmp(req->method, "POST") == 0) {
        curl_easy_setopt(c, CURLOPT_POST, 1L);
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, req->body ? req->body : "");
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE,
                         (long)(req->body ? req->body_len : 0));
    } else {
        curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, req->method ? req->method : "GET");
        if (req->body) {
            curl_easy_setopt(c, CURLOPT_POSTFIELDS, req->body);
            curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)req->body_len);
        }
    }

    /*
     * §6.1 rule 6's withheld cookie. Tried and REJECTED: adding an empty
     * "Cookie:" line via CURLOPT_HTTPHEADER. libcurl's documented
     * "a header with no content suppresses the one libcurl would generate"
     * convention does NOT reach the cookie engine's Cookie header in
     * practice (confirmed against this build's libcurl with CURLOPT_VERBOSE:
     * the engine's Cookie header and a custom empty one are both candidates
     * for the SAME check, `Curl_checkheaders`, and empirically neither
     * suppresses the other here) -- so build_headers() signals the intent
     * with an empty "Cookie" entry in req->headers, and THIS function is
     * what actually withholds it: snapshot every stored cookie
     * (CURLINFO_COOKIELIST), clear the in-memory jar for the DURATION of
     * this one request (CURLOPT_COOKIELIST "ALL"), perform it, then restore
     * every entry so no later request on this handle is affected. The
     * signal header itself is never forwarded to curl_slist -- a literal
     * "Cookie:" line on the wire asks for nothing this mechanism does not
     * already provide.
     */
    int withhold_cookies = 0;
    struct curl_slist *hdrs = NULL;
    for (const axiam_kv_t *kv = req->headers; kv; kv = kv->next) {
        if (strcasecmp(kv->key, "Cookie") == 0 && kv->value[0] == '\0') {
            withhold_cookies = 1;
            continue;
        }
        size_t n = strlen(kv->key) + 2 + strlen(kv->value) + 1;
        char *line = malloc(n);
        if (!line) continue;
        snprintf(line, n, "%s: %s", kv->key, kv->value);
        struct curl_slist *nh = curl_slist_append(hdrs, line);
        axiam_secure_zero(line, n);
        free(line);
        if (nh) hdrs = nh;
    }
    if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);

    /* A sign-in's answer is set aside until the session takes it; a detached request runs on
     * the cookies it was given. Either way the jar ends up as it was. */
    axiam_signin_t *signin = send ? send->signin : NULL;
    struct curl_slist **detached = send ? send->detached : NULL;
    struct curl_slist *saved_cookies = NULL;
    if (withhold_cookies || signin || detached) saved_cookies = jar_list(c);
    if (detached) jar_load(c, *detached);
    else if (withhold_cookies) curl_easy_setopt(c, CURLOPT_COOKIELIST, "ALL");
    else if (signin) jar_load_without_session(c, saved_cookies); /* §9 rule 10 */

    /* §6.3 rule 3: a refused handshake names the protocol version where OpenSSL reports it
     * ("tlsv1 alert protocol version", "unsupported protocol"), which curl_easy_strerror()
     * alone does not. The buffer lives on this stack frame only for the transfer. */
    char errbuf[CURL_ERROR_SIZE];
    errbuf[0] = '\0';
    curl_easy_setopt(c, CURLOPT_ERRORBUFFER, errbuf);
    CURLcode rc = curl_easy_perform(c);
    curl_easy_setopt(c, CURLOPT_ERRORBUFFER, NULL);
    /* A libcurl before 7.80.0, or one on another TLS library, gave prereq_cb nothing to read. */
    if (rc == CURLE_OK && !ctx->kex_group[0] && strncasecmp(req->url, "https://", 8) == 0)
        snprintf(ctx->kex_group, sizeof(ctx->kex_group), "%s", KEX_GROUP_UNKNOWN);

    if (detached) {
        axiam_curl_slist_wipe_free(*detached);
        *detached = jar_list(c);
        jar_load(c, saved_cookies);
    } else if (signin) {
        struct curl_slist *after = jar_list(c);
        axiam_curl_slist_wipe_free(signin->staged);
        signin->staged = jar_new_entries(after, withhold_cookies ? NULL : saved_cookies,
                                         resp->headers);
        axiam_curl_slist_wipe_free(after);
        jar_load(c, saved_cookies);
    } else if (withhold_cookies) {
        jar_add(c, saved_cookies);
    }
    axiam_curl_slist_wipe_free(saved_cookies);

    int ret = 0;
    if (rc != CURLE_OK) {
        resp->status = 0;
        if (body.capped) {
            /* Distinct from a network failure: the peer answered, and a non-idempotent request
             * has already been applied server-side. */
            char msg[200];
            snprintf(msg, sizeof msg,
                     "response body exceeded the %zu-byte size cap; the server processed the "
                     "request, so it was not necessarily lost and must not be blindly repeated",
                     body.cap);
            resp->transport_err = AXIAM_TRANSPORT_ERR_BODY_CAP;
            resp->transport_msg = axiam_strdup0(msg);
        } else if (rc == CURLE_SSL_CONNECT_ERROR && errbuf[0]) {
            char msg[CURL_ERROR_SIZE + 64];
            snprintf(msg, sizeof msg, "%s: %s", curl_easy_strerror(rc), errbuf);
            resp->transport_err = (int)rc;
            resp->transport_msg = axiam_strdup0(msg);
        } else {
            resp->transport_err = (int)rc;
            resp->transport_msg = axiam_strdup0(curl_easy_strerror(rc));
        }
        growbuf_free(&body); /* a transfer that broke off hands back nothing */
        ret = 1;
    } else {
        long status = 0;
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
        resp->status = status;
        if (body.discard && status >= 200 && status < 300) {
            free(body.buf); /* a discarded body is not handed back */
            body.buf = NULL;
        }
        resp->body = body.buf; /* may be NULL if empty */
        resp->body_len = body.buf ? body.len : 0;
        ret = 0;
    }

    axiam_curl_slist_wipe_free(hdrs);
    if (send) axiam_client_sent(send);
    pthread_mutex_unlock(&ctx->mtx);
    return ret;
}
