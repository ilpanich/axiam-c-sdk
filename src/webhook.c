/*
 * Webhook signature verification (CONTRACT.md §13, T-145).
 *
 * v1 = HMAC-SHA256(secret, "<t>.<raw_body>"), hex lowercase.
 * v2 = HMAC-SHA-512(secret,
 *        "axiam-webhook-v2\n<t>\n<delivery id>\n<event type>\n<raw_body>"),
 * which also covers the delivery id and the event type. The comparison is
 * constant-time over the DECODED bytes (an explicit volatile accumulator, no
 * memcmp and no early return), the freshness check is two-sided, and every
 * failure path fails closed without ever revealing the expected MAC.
 */
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/hmac.h>

#include "cJSON.h"
#include "internal.h"

#define AXIAM_WEBHOOK_V1_LEN 32 /* SHA-256 output */
#define AXIAM_WEBHOOK_V2_LEN 64 /* SHA-512 output */

/* The longest delivery id and event type a v2 signature may cover, in bytes. */
#define AXIAM_WEBHOOK_MAX_DELIVERY_ID 128
#define AXIAM_WEBHOOK_MAX_EVENT_TYPE 255

static const char V2_PREFIX[] = "axiam-webhook-v2";

/* ------------------------------------------------------------------ */
/* Small parsing helpers                                              */
/* ------------------------------------------------------------------ */

static int is_ws(char c) { return c == ' ' || c == '\t'; }

/* Iterate the comma-separated `key=value` pairs of a signature header.
 * Advances *cursor and returns 1 while a pair was produced, 0 at the end.
 * Keys/values are returned as (pointer, length) slices with surrounding
 * spaces and tabs trimmed; an element with no '=' is a key with an empty value. */
static int sig_next_pair(const char **cursor, const char **k, size_t *klen,
                         const char **v, size_t *vlen) {
    const char *p = *cursor;
    if (!p || *p == '\0') return 0;

    const char *comma = strchr(p, ',');
    const char *end = comma ? comma : p + strlen(p);
    *cursor = comma ? comma + 1 : end;

    const char *eq = memchr(p, '=', (size_t)(end - p));
    const char *kb = p;
    const char *ke = eq ? eq : end;
    const char *vb = eq ? eq + 1 : end;
    const char *ve = end;

    while (kb < ke && is_ws(*kb)) kb++;
    while (ke > kb && is_ws(ke[-1])) ke--;
    while (vb < ve && is_ws(*vb)) vb++;
    while (ve > vb && is_ws(ve[-1])) ve--;

    *k = kb;
    *klen = (size_t)(ke - kb);
    *v = vb;
    *vlen = (size_t)(ve - vb);
    return 1;
}

static int slice_eq(const char *s, size_t len, const char *lit) {
    return strlen(lit) == len && memcmp(s, lit, len) == 0;
}

/* Strict non-negative decimal parse. Returns 1 on success. Any non-digit, an
 * empty slice, or an out-of-range value is a parse failure (never a silent 0). */
static int parse_unix_seconds(const char *s, size_t len, long long *out) {
    if (len == 0 || len > 19) return 0;
    long long v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        if (v > (LLONG_MAX - (s[i] - '0')) / 10) return 0;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode a hex MAC of exactly `n` bytes. Returns 1 on success; a failed decode
 * fails closed (the caller treats it as a non-matching candidate). */
static int hex_decode_mac(const char *hex, size_t len, unsigned char *out, size_t n) {
    if (len != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

/* Constant-time byte comparison: every byte is always examined and the result
 * is only inspected after the full pass (no memcmp, no early return). */
static int ct_equal(const unsigned char *a, const unsigned char *b, size_t n) {
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* ------------------------------------------------------------------ */
/* Core verification                                                  */
/* ------------------------------------------------------------------ */

/* 1 to `limit` bytes of visible ASCII. */
static int is_signable(const char *s, size_t limit) {
    size_t len = strnlen(s, limit + 1);
    if (len == 0 || len > limit) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7e) return 0;
    }
    return 1;
}

/* One field of the signed payload, followed by `sep`. */
static unsigned char *put_field(unsigned char *at, const char *field, size_t len, char sep) {
    memcpy(at, field, len);
    at[len] = (unsigned char)sep;
    return at + len + 1;
}

/* Compare every `name` candidate of the header with the MAC of the payload, in
 * constant time. The loop never breaks early — the verdict is only read after
 * all candidates. `delivery_id` and `event_type` are NULL for v1. */
static axiam_webhook_status_t check_mac(const axiam_sensitive_t *secret,
                                        const char *signature_header,
                                        const char *name,
                                        const char *t_raw, size_t t_raw_len,
                                        const char *delivery_id, const char *event_type,
                                        const void *body, size_t body_len) {
    int v2 = delivery_id != NULL;
    size_t mac_len = v2 ? AXIAM_WEBHOOK_V2_LEN : AXIAM_WEBHOOK_V1_LEN;
    size_t prefix_len = sizeof(V2_PREFIX) - 1;
    size_t id_len = v2 ? strlen(delivery_id) : 0;
    size_t event_len = v2 ? strlen(event_type) : 0;

    /* Every part but the body is bounded: t by 19 digits, the two values above. */
    size_t head_len = t_raw_len + 1;
    if (v2) head_len += prefix_len + 1 + id_len + 1 + event_len + 1;
    if (body_len > SIZE_MAX - head_len) return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;

    unsigned char *signed_buf = malloc(head_len + body_len);
    if (!signed_buf) return AXIAM_WEBHOOK_ERR_INTERNAL;
    unsigned char *at = signed_buf;
    if (v2) {
        at = put_field(at, V2_PREFIX, prefix_len, '\n');
        at = put_field(at, t_raw, t_raw_len, '\n');
        at = put_field(at, delivery_id, id_len, '\n');
        at = put_field(at, event_type, event_len, '\n');
    } else {
        at = put_field(at, t_raw, t_raw_len, '.');
    }
    if (body_len) memcpy(at, body, body_len);

    unsigned char expected[EVP_MAX_MD_SIZE];
    unsigned int expected_len = 0;
    unsigned char *mac = HMAC(v2 ? EVP_sha512() : EVP_sha256(), axiam_sensitive_bytes(secret),
                              (int)axiam_sensitive_len(secret), signed_buf,
                              head_len + body_len, expected, &expected_len);
    free(signed_buf);
    if (!mac || expected_len != mac_len) {
        axiam_secure_zero(expected, sizeof(expected));
        return AXIAM_WEBHOOK_ERR_INTERNAL;
    }

    int matched = 0;
    const char *cursor = signature_header;
    const char *k = NULL, *v = NULL;
    size_t klen = 0, vlen = 0;
    while (sig_next_pair(&cursor, &k, &klen, &v, &vlen)) {
        if (!slice_eq(k, klen, name)) continue;
        unsigned char candidate[AXIAM_WEBHOOK_V2_LEN];
        int decoded = hex_decode_mac(v, vlen, candidate, mac_len);
        int eq = decoded && ct_equal(candidate, expected, mac_len);
        matched |= eq;
        axiam_secure_zero(candidate, sizeof(candidate));
    }
    axiam_secure_zero(expected, sizeof(expected));
    return matched ? AXIAM_WEBHOOK_OK : AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH;
}

/* The whole algorithm of CONTRACT.md §13.3. On success `*out_timestamp` and
 * `*out_version` are set. */
static axiam_webhook_status_t verify_core(const axiam_sensitive_t *secret,
                                          const char *signature_header,
                                          const void *body, size_t body_len,
                                          const char *delivery_id, const char *event_type,
                                          int require_v2, long tolerance_secs,
                                          long long now_unix, long long *out_timestamp,
                                          int *out_version) {
    if (!secret || !signature_header) return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;
    if (!body && body_len > 0) return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;
    /* A MAC under an empty key can be computed by anybody: it verifies nothing.
     * HMAC() takes the key length as an int. */
    size_t key_len = axiam_sensitive_len(secret);
    if (key_len == 0 || key_len > INT_MAX) return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;
    if (tolerance_secs <= 0) tolerance_secs = AXIAM_WEBHOOK_DEFAULT_TOLERANCE_SECS;

    /* Locate exactly one `t` and at least one `v1` or `v2`. Unknown keys are
     * ignored for forward compatibility, but a header with nothing to verify is
     * a failure — never a silent success. */
    const char *cursor = signature_header;
    const char *k = NULL, *v = NULL;
    size_t klen = 0, vlen = 0;
    const char *t_raw = NULL;
    size_t t_raw_len = 0;
    int t_count = 0, has_v1 = 0, has_v2 = 0;
    while (sig_next_pair(&cursor, &k, &klen, &v, &vlen)) {
        if (slice_eq(k, klen, "t")) {
            if (t_count < 2) t_count++;
            t_raw = v;
            t_raw_len = vlen;
        } else if (slice_eq(k, klen, "v1")) {
            has_v1 = 1;
        } else if (slice_eq(k, klen, "v2")) {
            has_v2 = 1;
        }
    }
    if (t_count != 1 || (!has_v1 && !has_v2)) return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;

    long long ts = 0;
    if (!parse_unix_seconds(t_raw, t_raw_len, &ts))
        return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;

    /* Two-sided freshness: a future-dated `t` is refused like a stale one.
     * Unsigned, so that no pair of values overflows. */
    unsigned long long delta = (ts > now_unix)
                                   ? (unsigned long long)ts - (unsigned long long)now_unix
                                   : (unsigned long long)now_unix - (unsigned long long)ts;
    if (delta > (unsigned long long)tolerance_secs) return AXIAM_WEBHOOK_ERR_STALE_TIMESTAMP;

    axiam_webhook_status_t st;
    int version;
    if (has_v2 && delivery_id && event_type) {
        if (!is_signable(delivery_id, AXIAM_WEBHOOK_MAX_DELIVERY_ID) ||
            !is_signable(event_type, AXIAM_WEBHOOK_MAX_EVENT_TYPE))
            return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;
        /* A wrong v2 is final: falling back to v1 would let a good old v1 carry
         * a changed delivery id or event type. */
        version = AXIAM_WEBHOOK_SIGNATURE_V2;
        st = check_mac(secret, signature_header, "v2", t_raw, t_raw_len, delivery_id,
                       event_type, body, body_len);
    } else {
        if (require_v2) return AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH;
        if (!has_v1) return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;
        version = AXIAM_WEBHOOK_SIGNATURE_V1;
        st = check_mac(secret, signature_header, "v1", t_raw, t_raw_len, NULL, NULL, body,
                       body_len);
    }
    if (st != AXIAM_WEBHOOK_OK) return st;

    if (out_timestamp) *out_timestamp = ts;
    if (out_version) *out_version = version;
    return AXIAM_WEBHOOK_OK;
}

/* Populate a zeroed event from a verified delivery: only signed values go in. */
static axiam_webhook_status_t fill_event(axiam_webhook_event_t *out, int version,
                                         long long ts, const char *delivery_id,
                                         const char *event_type, const void *body,
                                         size_t body_len) {
    out->timestamp = ts;
    if (body_len == SIZE_MAX) return AXIAM_WEBHOOK_ERR_INTERNAL;
    out->body = malloc(body_len + 1);
    if (!out->body) return AXIAM_WEBHOOK_ERR_INTERNAL;
    if (body_len) memcpy(out->body, body, body_len);
    out->body[body_len] = '\0';
    out->body_len = body_len;

    if (version == AXIAM_WEBHOOK_SIGNATURE_V2) {
        out->event_type = axiam_strdup0(event_type);
        out->delivery_id = axiam_strdup0(delivery_id);
        if (!out->event_type || !out->delivery_id) {
            axiam_webhook_event_dispose(out);
            return AXIAM_WEBHOOK_ERR_INTERNAL;
        }
        return AXIAM_WEBHOOK_OK;
    }

    /* v1 covers neither header: the event type can only come from the body. */
    cJSON *root = body_len ? cJSON_ParseWithLength(out->body, body_len) : NULL;
    const cJSON *event = cJSON_GetObjectItemCaseSensitive(root, "event");
    axiam_webhook_status_t st = AXIAM_WEBHOOK_OK;
    if (cJSON_IsString(event)) {
        out->event_type = axiam_strdup0(event->valuestring);
        if (!out->event_type) {
            axiam_webhook_event_dispose(out);
            st = AXIAM_WEBHOOK_ERR_INTERNAL;
        }
    }
    cJSON_Delete(root);
    return st;
}

axiam_webhook_status_t axiam_webhook_verify_at(const axiam_sensitive_t *secret,
                                               const char *signature_header,
                                               const void *body, size_t body_len,
                                               long tolerance_secs,
                                               long long now_unix,
                                               long long *out_timestamp) {
    if (out_timestamp) *out_timestamp = 0;
    return verify_core(secret, signature_header, body, body_len, NULL, NULL, 0,
                       tolerance_secs, now_unix, out_timestamp, NULL);
}

axiam_webhook_status_t axiam_webhook_verify(const axiam_sensitive_t *secret,
                                            const char *signature_header,
                                            const void *body, size_t body_len,
                                            long tolerance_secs,
                                            long long *out_timestamp) {
    return axiam_webhook_verify_at(secret, signature_header, body, body_len,
                                   tolerance_secs, (long long)time(NULL),
                                   out_timestamp);
}

axiam_webhook_status_t axiam_webhook_verify_opts(const axiam_sensitive_t *secret,
                                                 const char *signature_header,
                                                 const void *body, size_t body_len,
                                                 const axiam_webhook_options_t *opts,
                                                 axiam_webhook_event_t *out_event,
                                                 int *out_version) {
    if (out_event) memset(out_event, 0, sizeof(*out_event));
    if (out_version) *out_version = 0;

    axiam_webhook_options_t o = AXIAM_WEBHOOK_OPTIONS_INIT;
    if (opts) {
        /* A size this library does not know may leave a restriction unread. */
        if (opts->struct_size != sizeof(o)) return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;
        o = *opts;
    }

    long long ts = 0;
    int version = 0;
    long long now = o.now_unix ? o.now_unix : (long long)time(NULL);
    axiam_webhook_status_t st =
        verify_core(secret, signature_header, body, body_len, o.delivery_id, o.event_type,
                    o.require_v2, o.tolerance_secs, now, &ts, &version);
    if (st == AXIAM_WEBHOOK_OK && out_event)
        st = fill_event(out_event, version, ts, o.delivery_id, o.event_type, body, body_len);
    if (st == AXIAM_WEBHOOK_OK && out_version) *out_version = version;
    return st;
}

axiam_webhook_status_t axiam_webhook_verify_headers_opts(const axiam_sensitive_t *secret,
                                                         const axiam_kv_t *headers,
                                                         const void *body, size_t body_len,
                                                         const axiam_webhook_options_t *opts,
                                                         axiam_webhook_event_t *out_event,
                                                         int *out_version) {
    if (out_event) memset(out_event, 0, sizeof(*out_event));
    if (out_version) *out_version = 0;

    axiam_webhook_options_t o = AXIAM_WEBHOOK_OPTIONS_INIT;
    if (opts) {
        if (opts->struct_size != sizeof(o) || opts->delivery_id || opts->event_type)
            return AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT;
        o = *opts;
    }

    const char *sig = axiam_kv_get(headers, "X-Axiam-Signature");
    if (!sig) return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;

    const char *delivery_id = axiam_kv_get(headers, "X-Axiam-Delivery");
    const char *event_type = axiam_kv_get(headers, "X-Axiam-Event");
    long long ts = 0;
    int version = 0;
    long long now = o.now_unix ? o.now_unix : (long long)time(NULL);
    axiam_webhook_status_t st =
        verify_core(secret, sig, body, body_len, delivery_id, event_type, o.require_v2,
                    o.tolerance_secs, now, &ts, &version);
    if (st != AXIAM_WEBHOOK_OK) return st;

    /* X-Axiam-Timestamp is redundant with `t=` and is NOT what the MAC covers;
     * when present it must agree, else the delivery is refused. */
    const char *ts_hdr = axiam_kv_get(headers, "X-Axiam-Timestamp");
    if (ts_hdr) {
        long long hdr_ts = 0;
        if (!parse_unix_seconds(ts_hdr, strlen(ts_hdr), &hdr_ts) || hdr_ts != ts)
            return AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE;
    }

    if (out_event)
        st = fill_event(out_event, version, ts, delivery_id, event_type, body, body_len);
    if (st == AXIAM_WEBHOOK_OK && out_version) *out_version = version;
    return st;
}

axiam_webhook_status_t axiam_webhook_verify_headers(const axiam_sensitive_t *secret,
                                                    const axiam_kv_t *headers,
                                                    const void *body, size_t body_len,
                                                    long tolerance_secs,
                                                    axiam_webhook_event_t *out_event) {
    axiam_webhook_options_t o = AXIAM_WEBHOOK_OPTIONS_INIT;
    o.tolerance_secs = tolerance_secs;
    return axiam_webhook_verify_headers_opts(secret, headers, body, body_len, &o, out_event,
                                             NULL);
}

void axiam_webhook_event_dispose(axiam_webhook_event_t *ev) {
    if (!ev) return;
    free(ev->event_type);
    free(ev->delivery_id);
    free(ev->body);
    memset(ev, 0, sizeof(*ev));
}

const char *axiam_webhook_status_str(axiam_webhook_status_t status) {
    switch (status) {
    case AXIAM_WEBHOOK_OK: return "ok";
    case AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT: return "invalid argument";
    case AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE: return "malformed signature header";
    case AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH: return "signature mismatch";
    case AXIAM_WEBHOOK_ERR_STALE_TIMESTAMP: return "timestamp outside the freshness window";
    case AXIAM_WEBHOOK_ERR_INTERNAL: return "internal verification failure";
    }
    return "unknown";
}
