/*
 * AXIAM C SDK — Webhook signature verification (CONTRACT.md §13, T-145).
 *
 * AXIAM signs every webhook delivery with a Stripe-style signed timestamp:
 *
 *   X-Axiam-Timestamp: 1785700000
 *   X-Axiam-Signature: t=1785700000,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]
 *   X-Axiam-Event:     user.created
 *   X-Axiam-Delivery:  <uuid>
 *
 * where `v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and (contract 1.75)
 * `v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n
 * <X-Axiam-Event>\n<raw_body>")`. v2 covers the delivery id and the event type;
 * v1 covers neither. A version occurs twice while a rotated secret is in its
 * grace window.
 *
 * Give axiam_webhook_verify_opts() the two headers as received. When your server is AXIAM
 * 1.8.0 or later, set `require_v2`: without it, somebody who captured a
 * delivery can strip the new signature and replay the body for up to five
 * minutes under another delivery id.
 *
 * IMPORTANT — the body must be the EXACT raw bytes received off the wire.
 * Never re-serialize parsed JSON before verifying: key order and whitespace
 * changes break the MAC.
 *
 * `t=` (not `X-Axiam-Timestamp`) is the value covered by the MAC and is what
 * these helpers parse; axiam_webhook_verify_headers() additionally requires
 * the separate timestamp header, when present, to agree with it.
 *
 * The comparison is constant-time over the decoded MAC bytes, freshness is
 * two-sided (a future-dated timestamp is refused just like a stale one), and
 * every failure is a typed status that never carries the expected signature.
 *
 * Deliveries are at-least-once, so receivers MUST de-duplicate. The SDK ships
 * no store. The key is the webhook plus axiam_webhook_event_t.delivery_id, only
 * from a result verified with v2; keep it at least as long as the webhook
 * retries and never less than 24 hours. Claim the key atomically with a short
 * lease (set-if-absent), do the work, then extend it; release it on failure.
 * Never key on the signature, `t` or the body. With a v1 result there is no
 * safe key.
 */
#ifndef AXIAM_WEBHOOK_H
#define AXIAM_WEBHOOK_H

#include <stddef.h>

#include "axiam/sensitive.h"
#include "axiam/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Default freshness window in seconds (CONTRACT §13). */
#define AXIAM_WEBHOOK_DEFAULT_TOLERANCE_SECS 300

/** Values of `out_version`: which signature was verified. */
#define AXIAM_WEBHOOK_SIGNATURE_V1 1 /**< Timestamp and body only. */
#define AXIAM_WEBHOOK_SIGNATURE_V2 2 /**< Also the delivery id and event type. */

/** Outcome of a webhook verification. Anything other than AXIAM_WEBHOOK_OK
 *  means the delivery MUST be rejected. */
typedef enum axiam_webhook_status {
    AXIAM_WEBHOOK_OK = 0,               /**< Signature valid and fresh. */
    AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT, /**< NULL or empty secret, NULL header/body. */
    AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE, /**< No/duplicate `t`, non-numeric `t`, no
                                            *   signature that can be checked, a delivery id
                                            *   or event type v2 cannot cover, or a
                                            *   timestamp header disagreeing with `t`. */
    AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH,  /**< No supplied signature of the checked
                                            *   version matched, or `require_v2` was not met. */
    AXIAM_WEBHOOK_ERR_STALE_TIMESTAMP,     /**< |now - t| exceeded the tolerance. */
    AXIAM_WEBHOOK_ERR_INTERNAL             /**< HMAC/allocation failure. */
} axiam_webhook_status_t;

/** A verified delivery. Free the heap members with axiam_webhook_event_dispose. */
typedef struct axiam_webhook_event {
    char *event_type;   /**< After v2 the signed X-Axiam-Event. After v1 the body's
                         *   string member "event", and it may be NULL: AXIAM's
                         *   user events have no such member. */
    char *delivery_id;  /**< After v2 the signed X-Axiam-Delivery (dedup key);
                         *   NULL after v1. */
    char *body;         /**< Copy of the raw body, NUL-terminated for convenience. */
    size_t body_len;    /**< Length of body in bytes (excluding the NUL). */
    long long timestamp;/**< The verified `t` value, unix seconds. */
} axiam_webhook_event_t;

/**
 * Inputs of axiam_webhook_verify_opts(). Start from AXIAM_WEBHOOK_OPTIONS_INIT;
 * `struct_size` must be sizeof(axiam_webhook_options_t).
 */
typedef struct axiam_webhook_options {
    size_t struct_size;       /**< sizeof(axiam_webhook_options_t). */
    const char *delivery_id;  /**< X-Axiam-Delivery as received, or NULL. */
    const char *event_type;   /**< X-Axiam-Event as received, or NULL. */
    int require_v2;           /**< Non-zero: refuse what cannot be checked with v2. */
    long tolerance_secs;      /**< <= 0 selects the default. */
    long long now_unix;       /**< 0 selects the current time. */
} axiam_webhook_options_t;

/** Default options: no delivery headers, v1 accepted, 300 s, the current time. */
#define AXIAM_WEBHOOK_OPTIONS_INIT { sizeof(axiam_webhook_options_t), NULL, NULL, 0, 0, 0 }

/** Release the heap members of an event (not the struct itself). Safe on NULL. */
void axiam_webhook_event_dispose(axiam_webhook_event_t *ev);

/**
 * Verify an `X-Axiam-Signature` header against the raw body.
 *
 * It is given no delivery headers, so it checks v1 only: a header carrying only
 * v2 is refused. Use axiam_webhook_verify_opts() for v2.
 *
 * @param secret            the webhook's plaintext secret, behind Sensitive (§7).
 * @param signature_header  the raw `X-Axiam-Signature` value.
 * @param body              raw request body bytes (may be NULL only when body_len is 0).
 * @param body_len          length of body in bytes.
 * @param tolerance_secs    freshness window; <= 0 selects
 *                          AXIAM_WEBHOOK_DEFAULT_TOLERANCE_SECS.
 * @param out_timestamp     optional; receives the verified `t` on success.
 * @return AXIAM_WEBHOOK_OK, or a typed failure.
 */
axiam_webhook_status_t axiam_webhook_verify(const axiam_sensitive_t *secret,
                                            const char *signature_header,
                                            const void *body, size_t body_len,
                                            long tolerance_secs,
                                            long long *out_timestamp);

/**
 * As axiam_webhook_verify(), with the current time injected (unix seconds).
 * This is the seam tests use to exercise the freshness window deterministically.
 */
axiam_webhook_status_t axiam_webhook_verify_at(const axiam_sensitive_t *secret,
                                               const char *signature_header,
                                               const void *body, size_t body_len,
                                               long tolerance_secs,
                                               long long now_unix,
                                               long long *out_timestamp);

/**
 * Verify a delivery with v2 where the header has one and both `delivery_id` and
 * `event_type` are given (a mismatch is then final, whatever v1 says), and with
 * v1 otherwise unless `require_v2` is set.
 *
 * Both values must be visible ASCII (0x21-0x7E), at most 128 and 255 bytes. The
 * `X-Axiam-Timestamp` header is not looked at.
 *
 * @param opts         may be NULL for the defaults.
 * @param out_event    optional; only signed data (see axiam_webhook_event_t).
 *                     Zeroed on failure.
 * @param out_version  optional; AXIAM_WEBHOOK_SIGNATURE_V1 or _V2, 0 on failure.
 * @return AXIAM_WEBHOOK_OK, or a typed failure.
 */
axiam_webhook_status_t axiam_webhook_verify_opts(const axiam_sensitive_t *secret,
                                                 const char *signature_header,
                                                 const void *body, size_t body_len,
                                                 const axiam_webhook_options_t *opts,
                                                 axiam_webhook_event_t *out_event,
                                                 int *out_version);

/**
 * Verify a delivery from its full header list, and on success populate
 * out_event. `X-Axiam-Delivery` and `X-Axiam-Event` are read from the list
 * (names case-insensitive) and checked with v2 where the header has one. It
 * cannot require v2: use axiam_webhook_verify_headers_opts() for that.
 *
 * Requires `X-Axiam-Signature`. When `X-Axiam-Timestamp` is also present it
 * MUST equal the `t=` field, else the delivery is refused as malformed.
 * out_event may be NULL if only the verdict is wanted.
 */
axiam_webhook_status_t axiam_webhook_verify_headers(const axiam_sensitive_t *secret,
                                                    const axiam_kv_t *headers,
                                                    const void *body, size_t body_len,
                                                    long tolerance_secs,
                                                    axiam_webhook_event_t *out_event);

/**
 * axiam_webhook_verify_headers() with options, so that `require_v2` can be
 * demanded. `X-Axiam-Delivery` and `X-Axiam-Event` come from the header list:
 * `opts->delivery_id` and `opts->event_type` must be NULL, else the call is
 * AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT.
 *
 * @param opts         may be NULL for the defaults.
 * @param out_event    optional; zeroed on failure.
 * @param out_version  optional; AXIAM_WEBHOOK_SIGNATURE_V1 or _V2, 0 on failure.
 */
axiam_webhook_status_t axiam_webhook_verify_headers_opts(const axiam_sensitive_t *secret,
                                                         const axiam_kv_t *headers,
                                                         const void *body, size_t body_len,
                                                         const axiam_webhook_options_t *opts,
                                                         axiam_webhook_event_t *out_event,
                                                         int *out_version);

/** Stable, secret-free description of a status (diagnostics). */
const char *axiam_webhook_status_str(axiam_webhook_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_WEBHOOK_H */
