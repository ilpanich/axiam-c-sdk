/*
 * The optional session-revocation feed poller (CONTRACT.md §10.4, contract
 * 1.44 — AXIAM threats T-39 and T-143).
 *
 * # What this narrows, and what it is not
 *
 * An AXIAM access token is self-contained and valid for up to fifteen minutes,
 * and axiam_jwt_verify() verifies it locally. A logout, a role removal or an
 * account disable therefore does not reach a token already in a caller's hands
 * until it expires — §10.2 records that, and the documented answer has been
 * "route the decision through gRPC introspection instead", which is correct and
 * costs a round trip PER REQUEST.
 *
 * A deployment may publish `GET /oauth2/revocations`: the base64url-unpadded
 * SHA-256 of every session id revoked within the last access-token lifetime. A
 * guard that polls it rejects a revoked session within ONE POLL INTERVAL
 * instead of one token lifetime, for one cacheable fetch per interval.
 *
 * It is NOT a control, and every rule below follows from that:
 *
 *   - Default off. Nothing polls unless the caller enables it.
 *   - Never fail closed. An unreachable feed, a non-200, a body that does not
 *     parse, an `alg` this build does not know — every one of them behaves
 *     exactly as no feed at all. Not as an empty list: an empty list asserts
 *     that nothing has been revoked, which is a guard that silently honours no
 *     revocations while appearing to honour them.
 *   - It only ever rejects. Every §10.1 rule runs first and still decides.
 *   - A token with no `sid` is never matched. There is no session behind a
 *     client-credentials token, an RPT or a token exchange, and hashing `jti`
 *     instead would match nothing while looking like it worked.
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/sha.h>

#include "cJSON.h"
#include "internal.h"

#include "axiam/revocation.h"

/*
 * The only digest the feed publishes, and the only one this poller accepts.
 *
 * A document naming anything else is treated as unusable — exactly as an
 * unreachable feed is — rather than as a list of entries that happen not to
 * match. Silently matching nothing is how a guard ends up reporting that it
 * honours revocations while honouring none.
 */
#define REVOCATION_ALG "SHA-256"

/* base64url without padding (RFC 4648 §5), into a caller-supplied buffer.
 * A 32-byte digest encodes to exactly 43 characters plus the NUL, which is
 * AXIAM_REVOCATION_ENTRY_CAP. */
static void b64url_43(const unsigned char digest[32], char out[44]) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i < 32; i += 3) {
        unsigned v = (unsigned)digest[i] << 16;
        size_t have = 1;
        if (i + 1 < 32) { v |= (unsigned)digest[i + 1] << 8; have = 2; }
        if (i + 2 < 32) { v |= (unsigned)digest[i + 2]; have = 3; }
        out[o++] = alphabet[(v >> 18) & 0x3F];
        out[o++] = alphabet[(v >> 12) & 0x3F];
        if (have > 1) out[o++] = alphabet[(v >> 6) & 0x3F];
        if (have > 2) out[o++] = alphabet[v & 0x3F];
    }
    out[o] = '\0';
}

int axiam_revocation_entry_for(const char *sid, char *out, size_t out_cap) {
    if (!sid || !out || out_cap < AXIAM_REVOCATION_ENTRY_CAP) return -1;
    unsigned char digest[32];
    /* Over the claim's EXACT string — never a parsed-and-re-rendered UUID, or
     * the answer would depend on this SDK's UUID handling rather than on the
     * feed. */
    SHA256((const unsigned char *)sid, strlen(sid), digest);
    char encoded[44];
    b64url_43(digest, encoded);
    memcpy(out, encoded, sizeof(encoded));
    return 0;
}

/* Contract 1.77: the fetch's own timeout (connect, headers and body), and how long the
 * guards before the first answer wait for it. */
#define REVOCATION_FETCH_TIMEOUT_MS 5000L
/* The set's lifetime when a document does not state a usable `ttl`: one access token. */
#define REVOCATION_DEFAULT_TTL_SECS 900.0
#define REVOCATION_REPORT_AFTER 3

int axiam_client_enable_revocation_feed(axiam_client_t *client, int poll_interval_secs) {
    if (!client) return -1;
    if (poll_interval_secs < AXIAM_REVOCATION_MIN_POLL_SECS) {
        /* Clamped, not refused: a caller who asked for something faster gets
         * the fastest thing on offer. The floor exists because the feed is one
         * deployment-wide document and a fleet of guards polling it at a
         * hundred milliseconds is a load source, not a security improvement. */
        poll_interval_secs = AXIAM_REVOCATION_MIN_POLL_SECS;
    }
    pthread_mutex_lock(&client->revocation_mtx);
    client->revocation_on = 1;
    client->revocation_poll_secs = poll_interval_secs;
    pthread_mutex_unlock(&client->revocation_mtx);
    return 0;
}

/* Replace the cached set. Caller holds revocation_mtx. */
static void adopt_entries(axiam_client_t *c, char **entries, size_t count) {
    for (size_t i = 0; i < c->revocation_count; i++) free(c->revocation_entries[i]);
    free(c->revocation_entries);
    c->revocation_entries = entries;
    c->revocation_count = count;
}

/*
 * Parse one document. Returns 1 and adopts the set on success; 0 for every kind
 * of failure, which the caller treats identically — see the file header on why
 * "unusable" must not collapse into "empty". Caller holds revocation_mtx.
 */
static int parse_feed(axiam_client_t *c, const char *body) {
    cJSON *root = cJSON_Parse(body);
    if (!root) return 0;
    int ok = 0;
    char **entries = NULL;
    size_t count = 0;

    const cJSON *alg = cJSON_GetObjectItemCaseSensitive(root, "alg");
    if (!cJSON_IsString(alg) || !alg->valuestring || strcmp(alg->valuestring, REVOCATION_ALG) != 0)
        goto done;

    const cJSON *revoked = cJSON_GetObjectItemCaseSensitive(root, "revoked");
    if (!cJSON_IsArray(revoked)) goto done;

    int size = cJSON_GetArraySize(revoked);
    /* Overflow drops the WHOLE set rather than truncating it: a truncated set
     * is a guard that admits some revoked sessions and reports none, which is
     * worse than one that admits all of them and says the feed is unusable. */
    if (size < 0 || (size_t)size > AXIAM_REVOCATION_MAX_ENTRIES) goto done;

    if (size > 0) {
        entries = calloc((size_t)size, sizeof(*entries));
        if (!entries) goto done;
    }
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, revoked) {
        if (!cJSON_IsString(entry) || !entry->valuestring) continue;
        char *copy = axiam_strdup0(entry->valuestring);
        if (!copy) {
            /* An allocation failure mid-parse is the same answer as a bad
             * document: keep what we had, report unusable. */
            for (size_t i = 0; i < count; i++) free(entries[i]);
            free(entries);
            entries = NULL;
            count = 0;
            goto done;
        }
        entries[count++] = copy;
    }
    adopt_entries(c, entries, count);
    entries = NULL;
    const cJSON *ttl = cJSON_GetObjectItemCaseSensitive(root, "ttl");
    double secs = cJSON_IsNumber(ttl) && ttl->valuedouble > 0 ? ttl->valuedouble
                                                             : REVOCATION_DEFAULT_TTL_SECS;
    c->revocation_ttl_ms = secs * 1000.0;
    ok = 1;

done:
    for (size_t i = 0; entries && i < count; i++) free(entries[i]);
    free(entries);
    cJSON_Delete(root);
    return ok;
}

/* Drop a set that outlived its `ttl`, counted from the last good fetch. Caller holds
 * revocation_mtx. */
static void age_out(axiam_client_t *c) {
    if (!c->revocation_good_ms || axiam_now_ms() - c->revocation_good_ms <= c->revocation_ttl_ms)
        return;
    adopt_entries(c, NULL, 0);
    free(c->revocation_etag);
    c->revocation_etag = NULL;
    c->revocation_good_ms = 0;
}

/* One fetch, on its own thread: it belongs to the feed, not to the request that found the set
 * due. */
static void *fetch_feed(void *arg) {
    axiam_client_t *c = arg;

    pthread_mutex_lock(&c->revocation_mtx);
    age_out(c);
    char *etag = axiam_strdup0(c->revocation_etag);
    pthread_mutex_unlock(&c->revocation_mtx);

    axiam_http_response_t resp;
    int rc = axiam_client_get_feed(c, &c->revocation_curl, REVOCATION_FETCH_TIMEOUT_MS,
                                   AXIAM_REVOCATION_FEED_PATH, etag, &resp);
    long retry_after = rc == 0 ? axiam_retry_after_ms(axiam_kv_get(resp.headers, "Retry-After")) : -1;

    const char *failure = NULL;
    pthread_mutex_lock(&c->revocation_mtx);
    if (rc != 0 || resp.status == 0) {
        failure = "the revocation feed could not be reached";
    } else if (resp.status == 304 && etag) {
        c->revocation_good_ms = axiam_now_ms();
    } else if (resp.status < 200 || resp.status >= 300) {
        failure = "the revocation feed answered with an error status";
    } else if (!resp.body || !parse_feed(c, resp.body)) {
        /* parse_feed leaves the previous set untouched when it returns 0. */
        failure = "the revocation feed's document is not usable";
    } else {
        c->revocation_good_ms = axiam_now_ms();
        const char *tag = axiam_kv_get(resp.headers, "ETag");
        free(c->revocation_etag);
        c->revocation_etag = axiam_strdup0(tag);
    }
    if (retry_after > 0) {
        double next = axiam_now_ms() + (retry_after > 900000 ? 900000 : retry_after);
        if (next > c->revocation_next_ms) c->revocation_next_ms = next;
    }

    /* Three failures in a row are reported once, and so is the next success. */
    int report = 0;
    if (failure) {
        if (++c->revocation_failures == REVOCATION_REPORT_AFTER) report = c->revocation_reported = 1;
    } else {
        report = c->revocation_reported;
        c->revocation_reported = 0;
        c->revocation_failures = 0;
    }
    pthread_mutex_unlock(&c->revocation_mtx);

    if (report) {
        axiam_telemetry_event_t ev = {0};
        ev.kind = AXIAM_TELEMETRY_REVOCATION_FEED;
        ev.operation = "revocation.feed";
        ev.outcome = failure ? AXIAM_TELEMETRY_FAILURE : AXIAM_TELEMETRY_SUCCESS;
        ev.reason = failure;
        axiam_telemetry_emit(&c->telemetry, &ev);
    }
    axiam_http_response_dispose(&resp);
    free(etag);

    pthread_mutex_lock(&c->revocation_mtx);
    c->revocation_flight = 0;
    c->revocation_attempted = 1;
    pthread_cond_broadcast(&c->revocation_cv);
    pthread_mutex_unlock(&c->revocation_mtx);
    return NULL;
}

/* Wait on revocation_cv until `deadline_ms` on the monotonic clock. Caller holds
 * revocation_mtx. */
static void wait_for_first(axiam_client_t *c, double deadline_ms) {
    while (!c->revocation_attempted && c->revocation_flight) {
        double left = deadline_ms - axiam_now_ms();
        if (left <= 0) return;
        struct timespec dl;
        clock_gettime(CLOCK_MONOTONIC, &dl);
        long long ns = dl.tv_nsec + (long long)(left * 1e6);
        dl.tv_sec += (time_t)(ns / 1000000000LL);
        dl.tv_nsec = (long)(ns % 1000000000LL);
        pthread_cond_timedwait(&c->revocation_cv, &c->revocation_mtx, &dl);
    }
}

/*
 * Start a fetch when the set is due and none is running. The interval is measured from the last
 * ATTEMPT, so a feed that is down is not retried on every request. Caller holds
 * revocation_mtx.
 */
static void start_if_due(axiam_client_t *c) {
    double now = axiam_now_ms();
    if (c->revocation_flight || c->revocation_stopped ||
        (c->revocation_next_ms && now < c->revocation_next_ms))
        return;
    if (c->revocation_joinable) {
        /* It has ended: `revocation_flight` is the last thing it changed. */
        pthread_join(c->revocation_thread, NULL);
        c->revocation_joinable = 0;
    }
    c->revocation_next_ms = now + (double)c->revocation_poll_secs * 1000.0;
    c->revocation_flight = 1;
    c->revocation_flight_ms = now;
    if (pthread_create(&c->revocation_thread, NULL, fetch_feed, c) == 0) {
        c->revocation_joinable = 1;
    } else {
        c->revocation_flight = 0;
    }
}

void axiam_revocation_wait_idle(axiam_client_t *c) {
    pthread_mutex_lock(&c->revocation_mtx);
    while (c->revocation_flight) pthread_cond_wait(&c->revocation_cv, &c->revocation_mtx);
    pthread_mutex_unlock(&c->revocation_mtx);
}

void axiam_revocation_stop(axiam_client_t *c) {
    pthread_mutex_lock(&c->revocation_mtx);
    c->revocation_stopped = 1;
    while (c->revocation_flight) pthread_cond_wait(&c->revocation_cv, &c->revocation_mtx);
    int join = c->revocation_joinable;
    pthread_t thread = c->revocation_thread;
    c->revocation_joinable = 0;
    pthread_mutex_unlock(&c->revocation_mtx);
    if (join) pthread_join(thread, NULL);
    if (c->revocation_curl) axiam_curl_ctx_free(c->revocation_curl);
    c->revocation_curl = NULL;
}

int axiam_revocation_is_revoked(axiam_client_t *c, const char *sid) {
    if (!c || !sid || !sid[0]) return 0;
    pthread_mutex_lock(&c->revocation_mtx);
    int on = c->revocation_on;
    if (on) {
        start_if_due(c);
        /* Only the first fetch is waited for; later ones leave the held set to answer. */
        wait_for_first(c, c->revocation_flight_ms + REVOCATION_FETCH_TIMEOUT_MS);
        age_out(c);
    }
    pthread_mutex_unlock(&c->revocation_mtx);
    if (!on) return 0;

    char want[AXIAM_REVOCATION_ENTRY_CAP];
    if (axiam_revocation_entry_for(sid, want, sizeof(want)) != 0) return 0;

    int found = 0;
    pthread_mutex_lock(&c->revocation_mtx);
    /* NULL means "never successfully fetched" and is deliberately distinct from
     * a fetched-but-empty document; both answer "not revoked", but only the
     * second is an assertion about the deployment. */
    for (size_t i = 0; !found && i < c->revocation_count; i++) {
        if (c->revocation_entries[i] && strcmp(c->revocation_entries[i], want) == 0) found = 1;
    }
    pthread_mutex_unlock(&c->revocation_mtx);
    return found;
}

void axiam_revocation_dispose(axiam_client_t *c) {
    if (!c) return;
    for (size_t i = 0; i < c->revocation_count; i++) free(c->revocation_entries[i]);
    free(c->revocation_entries);
    c->revocation_entries = NULL;
    c->revocation_count = 0;
    free(c->revocation_etag);
    c->revocation_etag = NULL;
}
