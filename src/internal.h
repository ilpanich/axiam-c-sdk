/*
 * AXIAM C SDK — internal shared declarations (NOT installed).
 *
 * This header exposes module-private structure definitions and helpers shared
 * across translation units, including axiam_sensitive_bytes(). Since contract
 * 1.11 that is no longer the ONLY route to a raw Sensitive value — §12 needs
 * one the caller can use, so §7 rule 3's single explicit accessor
 * (axiam_sensitive_reveal) is public. This one stays because internal code
 * wants `const unsigned char *` rather than a string.
 */
#ifndef AXIAM_INTERNAL_H
#define AXIAM_INTERNAL_H

#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <time.h>

#include "axiam/account.h"
#include "axiam/axiam.h"
#include "axiam/oidc.h"
#include "axiam/opaque.h"
#include "axiam/uma.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Sensitive (module-private raw accessor) ---- */
struct axiam_sensitive {
    unsigned char *data;
    size_t len;
};
/** Module-private: raw bytes of a Sensitive value. NOT a public API (§7). */
const unsigned char *axiam_sensitive_bytes(const axiam_sensitive_t *s);

/* ---- Config ---- */
struct axiam_client_config {
    char *base_url;
    char *tenant_slug;
    char *tenant_id;
    char *org_slug;
    char *org_id;
    /* CONTRACT.md §5.2 rule 1 (contract 1.51), construction-time form. A tenant
     * UUID, validated at set-time (axiam_client_config_set_acting_tenant), NOT at
     * axiam_client_new() -- the same "refuse before any wire call" rule the
     * on-client form applies, applied as early as it can be. NULL = unset =
     * every request before 1.51's X-Axiam-Tenant existed. */
    char *acting_tenant;
    char *custom_ca_pem;      /* owned, may be NULL */
    char *client_cert_pem;    /* owned, may be NULL */
    /* Optional local-verification expectations (CONTRACT §10.1 rules 5/6).
     * NULL = unset = the corresponding claim is not checked. Never defaulted
     * to a hardcoded value. */
    char *expected_issuer;    /* owned, may be NULL */
    char *expected_audience;  /* owned, may be NULL */
    /* Contract 1.75: the multi-value form of the expected audience (owned; NULL when unset),
     * and the two guard opt-outs, both off by default. */
    char **expected_audiences;
    size_t expected_audiences_count;
    int accept_any_tenant_audience;
    int accept_permission_tokens;
    int prefer_strongest_kex; /* §6.2 rule 8 */
    /* CONTRACT §28.5: the MCP resource-server metadata URL. NULL = §28 is
     * off, and off means every guard behaves byte-for-byte as it did before
     * §28 existed. Setting it makes `expected_audience` mandatory (rule 2),
     * enforced in axiam_client_config_validate() rather than here, because
     * the two setters can run in either order. */
    char *resource_metadata_url; /* owned, may be NULL */
    axiam_sensitive_t *client_key; /* mTLS private key behind Sensitive (§7) */
    /* §12 relying-party identity. client_id is not a per-call argument (§12.1):
     * §12.4 rule 4 compares the ID token's `aud` against the SAME value, and
     * two sources could disagree. The secret is behind Sensitive (§12.3 rule 2). */
    char *oidc_client_id;
    axiam_sensitive_t *oidc_client_secret;
    /* §12.3 rule 6 discovery TTL, seconds, AFTER clamping up to the 5-minute
     * floor. 0 = use the floor. */
    long oidc_discovery_ttl_s;
    /* §12.4 rule 5 clock skew, seconds, AFTER clamping into [0, 60]. -1 = the
     * 60-second default; a larger request is clamped DOWN, not rejected. */
    long oidc_clock_skew_s;
    long timeout_ms;
    long connect_timeout_ms;
    axiam_transport_fn transport;
    void *transport_ctx;
    /* §16: on by default. Only ever lowered to 0 — the table is not settable. */
    int retry_enabled;
    /* §17: requested memo TTL in ms, BEFORE clamping. 0 = disabled. Kept
     * unclamped so the §19 config_clamped event can report what was asked
     * for; the effective value lives on the memo. */
    long decision_memo_ttl_ms;
    /* §12.4 rule 2: requested JWKS cache TTL in seconds, BEFORE clamping. 0 = unset. */
    long jwks_cache_ttl_s;
    /* §19 */
    axiam_telemetry_hook_fn telemetry_hook;
    void *telemetry_ctx;
};
axiam_client_config_t *axiam_client_config_clone(const axiam_client_config_t *src);

/* §10.1 "Rule 6 at start-up": AXIAM_OK when the configuration states who a token must be for
 * (an audience, or the opt-out, not both), else a local refusal naming the options. */
axiam_error_kind_t axiam_config_check_audience(const axiam_client_config_t *cfg,
                                               const char *operation, axiam_error_t *err);
/* The configured audiences, whichever form set them. Returns how many (0 = none). */
size_t axiam_config_audiences(const axiam_client_config_t *cfg, const char *const **out);

/* A NumericDate (`exp`, `nbf`, `iat`): a JSON number from 0 to the end of year 9999. Anything
 * else -- negative, huge, infinite, not a number -- is unusable, so no caller ever converts an
 * out-of-range double to an integer. Returns 1 and fills `out` when usable. */
struct cJSON;
int axiam_numeric_date(const struct cJSON *item, double *out);
/* A usable NumericDate in whole seconds, rounded UP: for `nbf` and `iat`, so that a fraction
 * never lets a token live longer (`exp` rounds down, which the plain conversion does). */
static inline long long axiam_date_up(double date) {
    long long whole = (long long)date;
    return (double)whole < date ? whole + 1 : whole;
}
/* §12.4 rule 1a: the algorithms this SDK accepts, fixed at compile time. */
/* The two JWS algorithms the SDK verifies, and the raw public key of each: Ed25519 (`x`) and
 * P-384 (`x` || `y`). */
#define AXIAM_ED25519_KEY_LEN 32
#define AXIAM_P384_KEY_LEN 96
#define AXIAM_JWK_MAX_KEY_LEN 96
/* The key length `alg` needs, or 0 for an algorithm the SDK does not verify. */
size_t axiam_jws_alg_key_len(const char *alg);
/* The key of a JWK into `out` and its length, or 0 for a key the SDK does not use (§12.4
 * rule 1c): another type or curve, an `alg` that does not fit, a bad coordinate. */
size_t axiam_jwk_public_key(const struct cJSON *jwk, unsigned char out[AXIAM_JWK_MAX_KEY_LEN]);
/* 1 when `sig` (JWS form) verifies over `input` with that key. */
int axiam_jws_verify(const unsigned char *pub, size_t pub_len, const char *input, size_t input_len,
                     const unsigned char *sig, size_t sig_len);

/* ---- §19 telemetry dispatch ---- */
typedef struct axiam_telemetry {
    axiam_telemetry_hook_fn fn;
    void *ctx;
} axiam_telemetry_t;

/** 1 when a hook is installed. The whole cost of §19 when one is not. */
int axiam_telemetry_installed(const axiam_telemetry_t *t);
/** Deliver `ev`. No-op when no hook is installed. */
void axiam_telemetry_emit(const axiam_telemetry_t *t, const axiam_telemetry_event_t *ev);
/** Emit a request_start. */
void axiam_telemetry_request_start(const axiam_telemetry_t *t, const char *op,
                                   const char *method, const char *path, int attempt);
/** Emit the request_end closing the pair opened by axiam_telemetry_request_start. */
void axiam_telemetry_request_end(const axiam_telemetry_t *t, const char *op,
                                 const char *method, const char *path, int attempt,
                                 long status, double duration_ms,
                                 axiam_telemetry_outcome_t outcome);
/** Emit a §16.5 retry event. */
void axiam_telemetry_retry(const axiam_telemetry_t *t, const char *op, int attempt,
                           long delay_ms, const char *reason);
/** Emit a §9 refresh event. */
void axiam_telemetry_refresh(const axiam_telemetry_t *t, axiam_refresh_role_t role,
                             double duration_ms);
/** Emit a §19.2 rule 6 config_clamped event. */
void axiam_telemetry_config_clamped(const axiam_telemetry_t *t, const char *setting,
                                    const char *requested, const char *effective,
                                    const char *contract_reference);
/** Emit a §19.1 ssf_unjudged event (contract 1.60): `failure_category` is "key_fetch"
 *  or "replay_store". */
void axiam_telemetry_ssf_unjudged(const axiam_telemetry_t *t, size_t unjudged_count,
                                  const char *failure_category);
/** Monotonic milliseconds, for event durations. */
double axiam_now_ms(void);

/** Upper bound on one HTTP response body the real transport will buffer. The body is held in
 *  memory whole, so an unbounded read lets a hostile or broken peer exhaust the process.
 *  16 MiB: far above an ordinary JSON response (a management listing page or the OpenAPI
 *  discovery document is well under 1 MiB). It is NOT above every AXIAM response: the two
 *  export operations stream a whole archive and use AXIAM_MAX_EXPORT_RESPONSE_BYTES instead.
 *  Past the bound the transfer is aborted and the request fails as a transport error
 *  (AXIAM_TRANSPORT_ERR_BODY_CAP). */
#define AXIAM_MAX_RESPONSE_BYTES ((size_t)16 * 1024 * 1024)

/** The bound for the operations whose response IS an export: `tenants.export_audit` (the
 *  tenant's complete audit trail as NDJSON) and `privacy.download_export` (a single-use
 *  account-export download). The bound is a documented ceiling
 *  rather than "unlimited": 1 GiB. The body is counted against it while it is read and
 *  held in memory whole and handed to the caller. */
#define AXIAM_MAX_EXPORT_RESPONSE_BYTES ((size_t)1024 * 1024 * 1024)

/** `transport_err` the libcurl transport reports when a body exceeded its cap. Equal to
 *  CURLE_FILESIZE_EXCEEDED (asserted in transport_curl.c). The management surface does not
 *  retry it (the server already acted on the request); the §16 authorization check does. */
#define AXIAM_TRANSPORT_ERR_BODY_CAP 63

/** Largest `timeout_ms` the reactor hands on, as the `long` of `axiam_reactor_event_t`:
 *  LONG_MAX, narrower than the long long the wire number is read into on ILP32 and LLP64.
 *  Only a build with the test suite (AXIAM_TESTING) makes it a writable variable, so a suite can
 *  lower it to reproduce a 32-bit `long` on an LP64 build; otherwise it is a constant and the
 *  library exports no such symbol. */
#ifdef AXIAM_TESTING
extern long long axiam_reactor_timeout_limit;
#else
#define axiam_reactor_timeout_limit ((long long)LONG_MAX)
#endif

/** With `discard_body` the transport keeps only this much of a body (a JSON error envelope). */
#define AXIAM_DISCARD_BODY_KEEP_BYTES ((size_t)64 * 1024)

/** §12.1 rule 3 "A secret in a URL": a transport may quote the URL, or the token, in its own
 *  message, which becomes the error text. Replaces such a message. */
void axiam_scrub_transport_msg(axiam_http_response_t *resp, const char *token);

/** axiam_client_send_raw() with its own response-size bound (0: the default). With `raw_body`
 *  the answer is data for the caller, not JSON, and any media type is accepted. With `anonymous`
 *  no credential goes with it: no bearer and no cookie. */
int axiam_client_send_raw_capped(axiam_client_t *c, unsigned long made_under,
                                 const char *method, const char *path,
                                 const char *body, size_t max_response_bytes, int raw_body, int anonymous,
                                 axiam_http_response_t *resp);

/* ---- §16 bounded read-only retry ---- */

/** §16.1: 1 initial attempt + 2 retries. NOT configurable upward. */
#define AXIAM_RETRY_MAX_ATTEMPTS 3
/** §16.1 base delay, milliseconds. */
#define AXIAM_RETRY_BASE_DELAY_MS 200L
/** §16.1 ceiling on any single wait, milliseconds. */
#define AXIAM_RETRY_MAX_DELAY_MS 5000L

/** §16.1 backoff before jitter: min(cap, base << (attempt-1)). */
long axiam_retry_backoff_ms(int attempt);

/**
 * §16.1 wait for `attempt`, given a uniform `fraction` in [0,1] and a
 * `retry_after_ms` of -1 when the server sent no hint.
 *
 * Full jitter: the wait is `backoff * fraction`, i.e. uniform over
 * [0, backoff] — not `backoff ± something`. Retry-After is a FLOOR: it can
 * only lengthen the wait, so a `Retry-After: 0` cannot defeat the backoff.
 */
long axiam_retry_delay_ms(int attempt, long retry_after_ms, double fraction);

/**
 * §16.3: 1 when a completed exchange should be retried. `transport_failed` is
 * nonzero when no HTTP response arrived at all.
 */
int axiam_retry_should_retry(int transport_failed, long status);

/** Parse a Retry-After header (delta-seconds or HTTP-date). -1 when absent or
 *  unparseable — an unparseable hint must not become a zero-length floor. */
long axiam_retry_after_ms(const char *header_value);

/** Uniform fraction in [0,1]. Not cryptographic; §16.1 says it need not be. */
typedef double (*axiam_jitter_fn)(void *ctx);
/** Sleep seam, so a test can observe a delay without taking it. */
typedef void (*axiam_sleep_fn)(void *ctx, long ms);

/**
 * Wall-clock seam, in seconds. The §14.2 rule 4 deadline is the only thing in
 * this SDK whose correctness depends on time PASSING rather than on a duration,
 * and §14.6 requires asserting that polling stops at `expires_in`. With the
 * sleep seam alone a test's clock never advances, so the assertion is
 * unwritable; with both, a 600-second grant runs in microseconds and the
 * intervals themselves become observable. Module-private for the same reason
 * the sleep seam is: a public knob for "what time is it" would be an
 * attractive nuisance.
 */
typedef time_t (*axiam_clock_fn)(void *ctx);

/** Default jitter source (rand_r on a per-client seed). */
double axiam_default_jitter(void *ctx);
/** Default sleep (nanosleep). */
void axiam_default_sleep(void *ctx, long ms);
/** Default clock (time(NULL)). */
time_t axiam_default_clock(void *ctx);

/* ---- §17 client-side decision memo ---- */

/** §17.1 rule 2 ceiling, milliseconds. A larger TTL is clamped, not rejected. */
#define AXIAM_MEMO_MAX_TTL_MS 5000L
/** §17.1 rule 8 entry cap before FIFO eviction. */
#define AXIAM_MEMO_MAX_ENTRIES 1024

struct axiam_memo_entry {
    char *key;
    int allowed;
    char *reason;
    char *reason_code;
    double stored_at_ms;
    struct axiam_memo_entry *next; /* insertion order: head = oldest */
};

typedef struct axiam_memo {
    pthread_mutex_t mtx;
    long ttl_ms; /* AFTER clamping; 0 = disabled */
    size_t count;
    struct axiam_memo_entry *head; /* oldest */
    struct axiam_memo_entry *tail; /* newest */
} axiam_memo_t;

/** Initialise a memo from a requested (unclamped) TTL. */
void axiam_memo_init(axiam_memo_t *m, long requested_ttl_ms);
/** 1 when the memo does anything. 0 for the default configuration. */
int axiam_memo_enabled(const axiam_memo_t *m);
/** The TTL after clamping, milliseconds. */
long axiam_memo_effective_ttl_ms(const axiam_memo_t *m);
/**
 * §17.1 rule 3 key: all four components, absent distinguished from present.
 * Returns a malloc'd string, or NULL on OOM.
 */
char *axiam_memo_key(const char *subject_id, const char *resource_id,
                     const char *action, const char *scope,
                     const char *acting_tenant);
/** Copy a live decision into `out` and return 1, or return 0 on a miss. */
int axiam_memo_get(axiam_memo_t *m, const char *key, axiam_check_result_t *out);
/** Memoize a decision the server actually returned (§17.1 rule 7: successes only). */
void axiam_memo_put(axiam_memo_t *m, const char *key, const axiam_check_result_t *r);
/** Drop every entry (§17.1 rule 9). */
void axiam_memo_clear(axiam_memo_t *m);
/** Entry count, for tests. */
size_t axiam_memo_count(axiam_memo_t *m);
/** Release everything the memo owns. */
void axiam_memo_destroy(axiam_memo_t *m);

/* ---- Client ---- */
struct axiam_jwk {
    char *kid;
    unsigned char x[AXIAM_JWK_MAX_KEY_LEN]; /* raw public key, x_len bytes */
    int x_len;
    struct axiam_jwk *next;
};

/* What a refresh got. */
typedef struct {
    int done;
    long status; /* -1: it was never sent; 0: no HTTP answer */
    char *csrf;
} axiam_flight_answer_t;

struct axiam_known_id {
    struct axiam_known_id *next;
    char *id;
};

struct curl_slist;

/* One sign-in in progress (§9 rule 10). Lives on the stack of the public call; what its
 * answer set is held here until the session takes it in one step. */
typedef struct axiam_signin {
    axiam_client_t *client;
    unsigned long number;      /* order of this sign-in's start */
    unsigned long ended;       /* logouts and closes before it */
    struct curl_slist *staged; /* cookies its last answer set (bundled transport) */
    struct axiam_signin *outer;
} axiam_signin_t;

void axiam_signin_begin(axiam_client_t *c, axiam_signin_t *signin);
void axiam_signin_end(axiam_signin_t *signin);
/* 0 once a logout, close or later sign-in overtook it. */
int axiam_signin_current(const axiam_signin_t *signin);
/* How many logouts and closes there have been. */
/* Moves with every adopted sign-in, logout, close and tenant switch: what a poll belongs to. A
 * sign-in that fails does not move it. */
unsigned long axiam_client_session_mark(axiam_client_t *c);
/* The error of a poll whose session is gone. */
axiam_error_kind_t axiam_client_abandoned(const char *operation, axiam_error_t *err);
/* To be read before a request is sent, for axiam_client_after_401(). */
unsigned long axiam_client_refresh_mark(axiam_client_t *c);
/* §9, a 401 on a call made for the session: 1 send it once more, 0 the 401 stands, -1 *err is
 * set and the call is over. */
int axiam_client_after_401(axiam_client_t *c, unsigned long epoch, unsigned long sent_under,
                           unsigned long refresh_mark, axiam_error_t *err);
/* 1: the request carries a password or a single-use proof, so it is sent once. */
int axiam_client_carries_proof(const char *path, const char *body);
/* As axiam_client_send_raw(), with the §9 reaction for a call that acts for the session and
 * carries no password or proof. Returns AXIAM_OK with *rc and *resp to be read as usual, or the kind
 * *err was set to. */
axiam_error_kind_t axiam_client_send_session(axiam_client_t *c, const char *method,
                                             const char *path, const char *body, int *rc,
                                             axiam_http_response_t *resp, axiam_error_t *err);
#ifdef AXIAM_TESTING
/* A suite's place to change the session between the readings a check's memo entry comes from. */
extern void (*axiam_i_after_memo_key)(void);
/* As above, after a call resolved an organization or tenant id and before it is sent. */
extern void (*axiam_i_after_scope_id)(void);
#endif

struct axiam_client {
    unsigned long ended;           /* logouts and closes; guarded by state_mtx */
    unsigned long commits;         /* sign-ins adopted plus sessions ended: answers from before */
    unsigned long signins_started; /* and after a change are not written */
    unsigned long adopted_signin;
    int detaching;                 /* logouts taking their credentials out of the jar */
    pthread_cond_t detach_cond;    /* with state_mtx */
    axiam_client_config_t *cfg; /* owned clone */
    axiam_transport_fn transport;
    void *transport_ctx;
    void *curl_ctx;             /* owned libcurl ctx when using default transport */

    /* session state */
    int authenticated;          /* set after login/verify_mfa success */
    /* 1 once axiam_guard_init() succeeded. Guarded by state_mtx. */
    int guard_ready;

    /* CONTRACT §9 rules 8 and 9, both guarded by state_mtx. `cred_epoch` changes with every
     * login, adopted credential, logout and close: a request belongs to the value it was sent
     * under. `signed_out` holds from a logout until the next credential. */
    unsigned long cred_epoch;
    unsigned long tenant_switches; /* also guarded by state_mtx */
    int signed_out;
    unsigned long refreshed; /* refreshes that succeeded; guarded by state_mtx */
    /* Of the refresh in flight, both guarded by refresh_mtx: the epoch it was asked in, and the
     * session (`commits`) it is for. A sign-in moves the first when it starts and the second only
     * when it is adopted. */
    unsigned long refresh_epoch;
    unsigned long refresh_session;

    /* CSRF (§3): last captured X-CSRF-Token */
    pthread_mutex_t state_mtx;
    char *csrf_token;

    /* Tenant/org UUIDs resolved from the access-token claims at login (D-14),
     * used to build the refresh body when the client was configured with slugs.
     * Guarded by state_mtx. Both point into `known_ids`. */
    const char *resolved_tenant_id;
    const char *resolved_org_id;
    /* Every id a sign-in resolved, once each, kept until the client is freed: callers hold
     * what axiam_mgmt_resolved_*_id() returned. Guarded by state_mtx. */
    struct axiam_known_id *known_ids;

    /* CONTRACT.md §5.2.2 — the tenant the signed-in principal's record LIVES in, as
     * reported by the login response. Distinct from cfg->tenant_id/tenant_slug, which
     * name the tenant being ACTED ON: the two diverge for an organization-level
     * principal that has selected another one. Read by
     * axiam_opaque_enrollment_for_self(), which must seal a §23 record against the
     * account's own tenant rather than whichever one this client is pointed at.
     * NULL until a login completes. Guarded by state_mtx. */
    char *principal_tenant_id;

    /*
     * CONTRACT.md §5.2 rule 1 (contract 1.51) — the acting tenant, sent as
     * X-Axiam-Tenant when non-NULL. Guarded by state_mtx.
     *
     * This SDK's client is already the single mutable session object every other
     * piece of §5/§9 state above lives on (the CSRF token, the resolved ids, the
     * principal tenant) -- the acting tenant follows that same convention rather
     * than the reference SDK's per-call handle that shares an underlying session.
     * A caller running two tenants concurrently from one login constructs two
     * axiam_client_t instances (cheap: axiam_client_config_clone()) rather than
     * sharing one, exactly the granularity every other piece of mutable
     * per-request state here already uses.
     */
    char *acting_tenant;

    /*
     * CONTRACT.md §5.2 rule 1's gate: what THIS client currently knows about the
     * signed-in principal's reach, so axiam_client_set_acting_tenant() can refuse
     * client-side rather than let the server's 403 be the only answer.
     *
     * `principal_gate_known` is 0 until a response that carries LoginUserInfo (a
     * `user` object) succeeds -- password login, verify_mfa, OPAQUE finish, an MFA
     * or WebAuthn SETUP completion -- and is reset to 0 by any OTHER call that
     * completes a new session without one (WebAuthn AUTHENTICATE, the device mTLS
     * login) and by logout/close. 0 means "nothing to gate on": the setter sends
     * the header as asked and lets the server's 403 decide, per the rule's own
     * "a client holding no login result" clause -- it does NOT mean
     * organization_level is false, which is why this is a separate flag rather
     * than organization_level defaulting to 0 doing double duty.
     *
     * Guarded by state_mtx.
     */
    int principal_gate_known;
    int organization_level;             /* valid only when principal_gate_known */
    char **reachable_tenant_ids;        /* valid only when principal_gate_known; NULL = unrestricted */
    size_t reachable_tenant_ids_count;

    /*
     * CONTRACT.md §6.1 rules 6-10 (contract 1.51) — the mTLS device login's
     * access token, adopted as this client's credential exactly as
     * axiam_login() adopts a cookie session. Unlike that session there is no
     * cookie at all: every subsequent request carries it as an explicit
     * `Authorization: Bearer` header (built in build_headers()), with an
     * explicit empty `Cookie` header so a stale cookie from an earlier
     * bearer/cookie session on this same client object never rides along
     * underneath it (rule 6). NULL when this client holds no device
     * credential. Guarded by state_mtx.
     */
    axiam_sensitive_t *device_access_token;
    /*
     * 1 when the CURRENT credential came from axiam_authenticate_device().
     * There is no refresh token for it (rule 6), so the §9 single-flight
     * guard must never be entered for a 401 on this credential — a later 401
     * is AuthError, full stop, and the caller recovers by calling
     * axiam_authenticate_device() again. Guarded by state_mtx.
     */
    int device_session;

    /* single-flight refresh (§9) */
    pthread_mutex_t refresh_mtx;
    pthread_cond_t refresh_cond;
    int refresh_in_flight;
    int refresh_waiters; /* callers waiting on the flight; guarded by refresh_mtx */
    /* The logout that ended the session of the flight and waits for its answer (§9 rule 9), or
     * NULL. Guarded by refresh_mtx. */
    axiam_flight_answer_t *flight_taker;
    axiam_error_kind_t refresh_result;
    unsigned long refresh_count;

    /* §20 UMA discovery cache, guarded by state_mtx. An endpoint map is not a
     * credential, and re-fetching it on every guarded request is a
     * self-inflicted round trip. */
    axiam_uma_config_t uma_config;
    time_t uma_config_fetched_at;
    int uma_config_valid;

    /* §12 OIDC discovery cache. Per-client-instance, which satisfies §12.3
     * rule 6's origin rule by construction (a client is bound to one base URL
     * for its lifetime) and is NOT keyed on the tenant, because the document
     * carries no tenant-specific content. Guarded by oidc_config_mtx, which is
     * held across the FETCH as well as the copy: that is the single-flight
     * rule 6 requires, in its simplest correct form — a second caller blocks,
     * then finds the cache warm. */
    pthread_mutex_t oidc_config_mtx;
    axiam_oidc_config_t oidc_config;
    time_t oidc_config_fetched_at;
    int oidc_config_valid;

    /* §12.1 / §9 rule 2 single-flight for oidc_refresh, keyed on the refresh
     * token's digest. AXIAM rotates refresh tokens, so two threads racing on
     * one token would spend it twice and the loser would see an invalid_grant
     * for a token that was good a millisecond earlier. Guarded by
     * oidc_refresh_mtx + oidc_refresh_cond. */
    pthread_mutex_t oidc_refresh_mtx;
    pthread_cond_t oidc_refresh_cond;
    struct axiam_oidc_flight *oidc_refresh_flights;
    unsigned long oidc_refresh_count;

    /* JWKS cache */
    pthread_mutex_t jwks_mtx;
    /* §12.4 rule 2: 1 while one thread is fetching the JWKS; the others use the held set or wait
     * on jwks_cond. Both guarded by jwks_mtx; no lock is held across the transport call. */
    int jwks_fetch_in_flight;
    pthread_cond_t jwks_cond;
    struct axiam_jwk *jwks;
    /* §12.4 rule 2 (contract 1.69, D-10): the age's anchor -- the clock reading at the last
     * SUCCESSFUL fetch (a 200 with at least one key, or a 304 to a conditional request). A failed
     * refresh never moves it. */
    time_t jwks_fetched_at;
    int jwks_valid;
    /* The ETag the held set came with (sent as If-None-Match), and the TTL its response
     * advertised through Cache-Control: max-age (0 = none advertised -> the default). Both are
     * replaced only together with a successful 200. */
    char *jwks_etag;
    long jwks_advertised_ttl_s;
    /* §12.4 rule 2: when the unknown-`kid` re-fetch cooldown window closes. An
     * unknown kid inside the window re-consults the cached set with NO network
     * call, so an attacker presenting forged kids cannot drive one JWKS fetch
     * per token. 0 = no window open. */
    time_t jwks_refetch_cooldown_until;

    /* The clock the `exp`, `nbf` and `iat` of a token are read against: time(NULL), a seam of
     * the tests apart from `clock_fn`, which schedules. */
    axiam_clock_fn claim_clock_fn;

    /* CONTRACT.md §10.4 (contract 1.44) — the optional session-revocation feed.
     *
     * `revocation_on` is 0 by default, and with it 0 this client behaves
     * exactly as it did before 1.44: a revoked session's access token verifies
     * locally until it expires, which is the §10.2 posture the feed narrows
     * rather than replaces.
     *
     * `revocation_entries` NULL means "never successfully fetched", which is
     * NOT the same as a fetched-but-empty document, and is why the pointer
     * rather than the count is what "do we know anything" is read from. A
     * document that arrives unusable leaves the previous set in place: a blip
     * must not un-revoke a session the guard already knows about. */
    pthread_mutex_t revocation_mtx;
    int revocation_on;
    char **revocation_entries;
    size_t revocation_count;
    int revocation_poll_secs;
    /* Contract 1.77: one fetch at a time, on a thread of its own; times are monotonic ms. */
    pthread_cond_t revocation_cv;
    pthread_t revocation_thread;
    int revocation_joinable, revocation_flight, revocation_attempted, revocation_stopped;
    int revocation_failures, revocation_reported;
    double revocation_next_ms, revocation_flight_ms, revocation_good_ms, revocation_ttl_ms;
    char *revocation_etag;
    void *revocation_curl; /* the bundled transport's own handle for the feed */

    /* §16 retry. The seams are module-private on purpose: §16.1 forbids
     * raising the table, and a public knob for the jitter source or the sleep
     * would be an attractive nuisance. Tests reach them through internal.h. */
    int retry_enabled;
    axiam_jitter_fn jitter_fn;
    void *jitter_ctx;
    axiam_sleep_fn sleep_fn;
    void *sleep_ctx;
    axiam_clock_fn clock_fn;
    void *clock_ctx;
    unsigned int rand_seed;

    /* §17 decision memo. Disabled unless the config carried a TTL. */
    axiam_memo_t memo;

    /* §19 telemetry. */
    axiam_telemetry_t telemetry;

    /* §18 shutdown flag, guarded by state_mtx and read on every operation. */
    int closed;
};

/* The bundled transport's jar (§9 rules 9 and 10). */
void axiam_curl_ctx_lock(void *ctx);
void axiam_curl_ctx_unlock(void *ctx);
/* Zeroes every entry, then frees the list. */
void axiam_curl_slist_wipe_free(struct curl_slist *list);
/* Empties the jar and returns what it held (free with axiam_curl_slist_wipe_free). */
struct curl_slist *axiam_curl_ctx_take_cookies(void *ctx);
/* Replaces the session's cookies with `staged`; other cookies stay. Caller holds the lock. */
void axiam_curl_ctx_adopt_locked(void *ctx, const struct curl_slist *staged);
/* 1 when `list` holds the named cookie, unexpired. */
int axiam_cookie_live(const struct curl_slist *list, const char *name);

/** §9 rule 10: the total deadline of a login, refresh or logout, the body included, when the
 *  configuration sets no timeout of its own. */
#define AXIAM_AUTH_DEADLINE_MS 30000L
/** Test seam: replaces that default on one handle. */
void axiam_curl_ctx_set_auth_deadline(void *ctx, long ms);

/* ---- Default libcurl transport ---- */
/* Build a libcurl transport context from a config (applies TLS, mTLS, cookie
 * jar). Returns NULL on failure. */
void *axiam_curl_ctx_new(const axiam_client_config_t *cfg);
void  axiam_curl_ctx_free(void *ctx);
/* Empties the bundled transport's cookie jar (§9 rule 9). */
void  axiam_curl_ctx_clear_cookies(void *ctx);
int   axiam_curl_transport(void *ctx, const axiam_http_request_t *req,
                           axiam_http_response_t *resp);
/* CONTRACT.md §6.2: the group list the default transport offers in this runtime (X25519MLKEM768
 * first), or NULL when libcurl's TLS stack cannot offer the hybrid group. No network I/O. */
const char *axiam_curl_pq_group_list(int strongest);
/* Nonzero when this ctx offers X25519MLKEM768 (§6.2 rule 4). */
int   axiam_curl_ctx_offers_pq(void *ctx);
/* Copy the group the last handshake on this ctx negotiated (§6.2 rule 5); 0 when unknown. */
int   axiam_curl_ctx_kex_group(void *ctx, char *buf, size_t buf_len);

/* Internal: perform a non-state-changing GET and return the body on 2xx. */
/**
 * CONTRACT.md §10.4 — is this session revoked, as far as the client's poller
 * knows? 0 whenever the answer is not a confident yes: the feed off, never
 * fetched, unreachable, malformed, or simply not listing this session.
 *
 * Never fails closed, and never blocks the request path on a fetch it does not
 * need. Defined in revocation.c.
 */
int axiam_revocation_is_revoked(axiam_client_t *c, const char *sid);

/* Wait for a running fetch to end (tests). */
void axiam_revocation_wait_idle(axiam_client_t *c);

/* No further fetch; wait for the running one and release its handle. Called by close. */
void axiam_revocation_stop(axiam_client_t *c);

/* One anonymous GET of a public feed over the client's own HTTP stack. With the bundled
 * transport it uses `*own_curl` (made on first use) so that it holds no request back, under
 * `timeout_ms`; a caller's transport is called as it is. 0 when a response arrived. */
int axiam_client_get_feed(axiam_client_t *c, void **own_curl, long timeout_ms, const char *path,
                          const char *etag, axiam_http_response_t *resp);
void axiam_curl_ctx_limit_timeout(void *ctx, long timeout_ms);

/** Release the cached set. Called from axiam_client_free(). */
void axiam_revocation_dispose(axiam_client_t *c);

axiam_error_kind_t axiam_client_raw_get(axiam_client_t *c, const char *path,
                                        char **out_body, axiam_error_t *err);

/* ---- Seam for the §24/§25 translation units ----
 *
 * webauthn.c and account.c live in their own files to keep client.c readable,
 * and these are what they reach through — deliberately a named surface rather
 * than making client.c's statics non-static, so what those units can touch
 * stays enumerable. */

/**
 * One request with a raw body, through the same transport every other REST call
 * uses (so §3 CSRF, §4 cookies, §5 tenant header and §6 TLS all apply).
 *
 * `body` is sent EXACTLY as given — no re-encode. That is what §24.0 needs: an
 * authenticator's signed buffer that round-trips through a JSON model is a
 * buffer that can come out different.
 *
 * Returns 0 when a response arrived (check resp->status), nonzero on transport
 * failure. The caller disposes `resp` either way.
 */
/* The session generation, and one round trip that observes it: a request after a logout is
 * answered 401 here without being sent, and a call that establishes or ends a session moves the
 * generation before and after. `capture` takes the response's CSRF token, unless the session
 * changed while the request was on the wire. */
unsigned long axiam_client_epoch(axiam_client_t *c);
/* As axiam_client_epoch(), but also moved by a switch of acting tenant: what a request has to
 * match to be sent again. */
unsigned long axiam_client_generation(axiam_client_t *c);
int axiam_client_exchange(axiam_client_t *c, const axiam_http_request_t *req,
                          axiam_http_response_t *resp, int capture);

/* One exchange as the bundled transport sees it, for the duration of the call, on the calling
 * thread. A request can wait there for the handle while a login is on it, and would then go out
 * with that login's cookies: the transport asks again once it holds the handle (§9 rule 8). */
typedef struct {
    axiam_client_t *client;
    unsigned long made_under; /* the epoch the caller made the request in */
    int bound;                /* refuse it under any other */
    int changing;             /* it establishes or ends a session */
    int settled;              /* the transport moved the epoch for it */
    unsigned long after;      /* that epoch */
    int bounded;                /* a login, refresh or logout: has a total deadline */
    axiam_signin_t *signin;     /* keep what the answer sets aside, in here */
    struct curl_slist **detached; /* send these cookies instead of the jar's, and keep the
                                     answer's in them */
    int refused;                /* the transport did not send it: the session had changed */
} axiam_send_t;

extern _Thread_local axiam_send_t *axiam_sending;

/* Nonzero unless the request may no longer go out. */
int axiam_client_may_send(const axiam_send_t *send);
/* Called with the handle still held, so that no queued request sees the new cookies and the old
 * epoch. */
void axiam_client_sent(axiam_send_t *send);

int axiam_client_send_raw(axiam_client_t *c, const char *method, const char *path,
                          const char *body, axiam_http_response_t *resp);

/**
 * One request against an ABSOLUTE `url` that is NOT the SDK's session — CONTRACT.md
 * §28.12.2 rule 3, and the same posture for §32.7's JWKS fetch and poll: exactly the
 * caller's `headers` go out, plus the empty `Cookie` signal that makes the default
 * transport withhold its whole cookie jar for this one request. No CSRF token, no device
 * bearer, no tenant header, and (the default transport never follows one) no redirect.
 *
 * Takes ownership of `headers` and frees it. Returns 0 when a response arrived (check
 * resp->status), nonzero on transport failure; the caller disposes `resp` either way.
 */
int axiam_client_send_bare(axiam_client_t *c, const char *method, const char *url,
                           axiam_kv_t *headers, const char *body,
                           axiam_http_response_t *resp);

/**
 * GET `path` through the SDK transport (as axiam_client_raw_get()), keeping the whole response
 * so the caller sees the status and headers, and sending `If-None-Match: <etag>` when `etag`
 * is non-NULL. Returns 0 when a response arrived, nonzero on transport failure; the caller
 * disposes `resp` either way. For the §12.4 rule 2 JWKS refresh.
 */
int axiam_client_get_conditional(axiam_client_t *c, const char *path, const char *etag,
                                 axiam_http_response_t *resp);

/** `path` joined onto the client's base URL (trailing slashes trimmed). malloc'd. */
char *axiam_client_url(const axiam_client_t *c, const char *path);

/** 1 when close() has been called (§18.1 rule 4). */
int axiam_client_is_shut(axiam_client_t *c);
/** The §18.1 rule 4 error, so every operation names the same cause. */
axiam_error_kind_t axiam_client_shut_error(axiam_error_t *err);
/** §17.1 rule 9: drop every memoized decision. */
void axiam_client_drop_memo(axiam_client_t *c);
/** 1 when a prior login/ceremony left this client holding a session. */
int axiam_client_has_session(axiam_client_t *c);
/**
 * The shared LoginSuccessResponse / MfaRequiredResponse / MfaSetupRequired
 * parser, so §25.2 rule 2's `mfa_setup_confirm` adopts credentials through the
 * SAME code path `login` does rather than a second one that can drift.
 */
axiam_error_kind_t axiam_client_parse_login(axiam_client_t *c, axiam_http_response_t *resp,
                                            axiam_login_result_t *out, axiam_error_t *err);
/** Mark the client authenticated after a §24.3 ceremony adoption. */
/* 0 when the sign-in was overtaken and nothing was adopted. */
int axiam_client_adopt_session(axiam_client_t *c, axiam_http_response_t *resp);
/* The error of an axiam_client_adopt_session() that did not return 1. */
axiam_error_kind_t axiam_client_not_adopted(int adopted, axiam_error_t *err);
/** The client's own configuration, for resolving a workspace it was built with. */
const axiam_client_config_t *axiam_client_config_of(const axiam_client_t *c);

/* ---- §12.4 verification seam (implemented in jwks.c) ---- */

/**
 * Signature + `alg` pin only, with the §12.4 reason code written into
 * `out_reason` (invalid_alg / unknown_kid / invalid_signature). This is the
 * SAME verifier the §10 guards use — §12.4 says "extend it, never fork it", so
 * §12 layers rules 3–6 on top of this rather than re-implementing key lookup.
 *
 * `out_claims_json` receives the decoded payload on success (caller frees).
 */
axiam_error_kind_t axiam_jwt_verify_reasoned(axiam_client_t *client, const char *token,
                                             char **out_claims_json,
                                             char *out_reason, size_t reason_cap,
                                             axiam_error_t *err);

/* ---- §12 internals shared across the OIDC translation units ---- */

/** Release the members the client owns for §12 (called from close/free). */
void axiam_oidc_client_dispose(axiam_client_t *c);

/* ---- Small helpers ---- */
char *axiam_strdup0(const char *s); /* strdup that tolerates NULL -> NULL */

/* Every number the server sends that becomes a `long` goes through this. A value the type
 * cannot hold is CLAMPED, not refused: refusing would fail a whole response (a token already
 * issued, a page of objects) over one absurd member. */
long axiam_long_clamped(double d, long lo, long hi);
/* The longest lifetime, in seconds, and the longest poll interval: small enough that the
 * deadline and millisecond arithmetic done with them cannot overflow. */
#define AXIAM_MAX_LIFETIME_S 2147483647L
#define AXIAM_MAX_POLL_INTERVAL_S 2000000L
static inline long axiam_long_from_number(double d) {
    return axiam_long_clamped(d, LONG_MIN, LONG_MAX);
}
static inline long axiam_lifetime_from_number(double d) {
    return axiam_long_clamped(d, 0, AXIAM_MAX_LIFETIME_S);
}
static inline long axiam_interval_from_number(double d) {
    return axiam_long_clamped(d, 0, AXIAM_MAX_POLL_INTERVAL_S);
}
int   axiam_str_ieq(const char *a, const char *b);

/* RFC 4122 textual-form check (defined in oidc.c, shared here for CONTRACT.md §5.2
 * rule 1's client-side acting-tenant validation and §27.4 rule 2's identifier
 * validation): 8-4-4-4-12 hex digits and dashes, case-insensitive. NOT a version/
 * variant check -- the server is the authority on whether a syntactically valid UUID
 * names anything, and this SDK's job is only to refuse what it can already tell will
 * be silently dropped rather than 404/403 against the server. */
int oidc_is_uuid(const char *s);

/*
 * A LOCAL refusal: the request was never sent, because the SDK can already tell it must
 * not send it (CONTRACT.md §27.4 rule 2, §28.12.2 rule 1, §29.2, §31.2, §33.2).
 *
 * This is the C row of "the SDK's local ValidationError" (§28.7: C reports it through its
 * axiam_error_t out-parameter): AXIAM_ERR_NETWORK with transport_cause 400, so
 * axiam_mgmt_error_class() answers AXIAM_MGMT_ERR_VALIDATION exactly as it does for the
 * server's own 400 -- a caller that branches on the class handles both the same way --
 * and a message naming the operation and the member, never a value. "no request was
 * sent" is in the text so a log line can tell the two apart.
 */
void axiam_local_refusal(axiam_error_t *err, const char *operation, const char *field,
                         const char *detail);

/*
 * The origin of an absolute URL (RFC 6454): scheme and host lower-cased, the port made
 * explicit from the scheme's default when the URL names none. A bracketed IPv6 literal
 * keeps its brackets. `has_userinfo` is 1 when the authority carries `user@`.
 */
typedef struct axiam_url_origin {
    char scheme[16];
    char host[256];
    long port;
    int has_userinfo;
} axiam_url_origin_t;

/* Parse `url`'s origin into `out`. Returns 0, or -1 for anything that is not an absolute
 * `scheme://host[:port]...` URL this parser can read (no host, a scheme or host that does
 * not fit, a port that is not 1-65535, an unknown scheme with no explicit port). */
int axiam_url_origin(const char *url, axiam_url_origin_t *out);

/* 1 when `host` (as axiam_url_origin() renders it) is localhost / 127.0.0.1 / [::1]. */
int axiam_host_is_loopback(const char *host);

/* 1 for a path value that is not one segment of its own: "", "." and "..". NULL is 0, the
 * caller says what a missing value means. */
int axiam_bad_segment(const char *value);

/* §12.1 (contract 1.76): drop the held device token when it is `account_id`'s, whose secret
 * was just rotated. Nothing changes for another account's. */
void axiam_client_drop_account_token(axiam_client_t *c, const char *account_id);

/* RFC 3986 percent-encode every byte outside the unreserved set. Returns a
 * malloc'd string, or NULL on OOM/NULL input. Used wherever a caller-supplied
 * value goes into a URL: a token spliced in raw can end the query early or land
 * in the path, and the 404 that produces reads exactly like an expired token. */
char *axiam_url_encode(const char *s);
int   axiam_is_pem(const char *s); /* crude "-----BEGIN" check */

/* Overwrite `n` bytes at `p` with zeroes in a way the compiler may not elide
 * (§7 scrub-before-release). Safe on NULL. */
void  axiam_secure_zero(void *p, size_t n);

/* §6 transport-URL guard: 1 when `url` uses `https://`, or a non-TLS scheme
 * against a loopback authority (localhost / 127.0.0.1 / ::1) — the only
 * development exception. 0 for every other (plaintext / scheme-less) URL. */
int   axiam_url_is_secure(const char *url);
/* The backstop at the places a request leaves the SDK: 1, with `resp` saying why, for an
 * address §6 refuses. */
int   axiam_url_refused(const char *url, axiam_http_response_t *resp);
/* §2 (contract 1.77): sets `err` and returns 1 for the SecondFactorRequired answer. */
int axiam_second_factor_required(long status, const char *body, axiam_error_t *err);
/* §5.2 rule 4: `body` (a JSON object's text, or NULL; consumed and wiped) with the two optional
 * proofs added. NULL when there is nothing to send, or `*failed` on out of memory. */
char *axiam_body_with_proofs(char *body, const axiam_sensitive_t *step_up_token,
                             const axiam_factor_proof_t *factor_proof, int *failed);
/* The response of an authenticator, checked to be a JSON object; NULL sets `err`. */
const char *axiam_webauthn_checked_response(const char *response, const char *operation,
                                            axiam_error_t *err);
/* §12.3 rule 6 (contract 1.77): where the application configured the expected issuer, a
 * discovery document that names another is refused before any of its endpoints is used. */
axiam_error_kind_t axiam_issuer_as_configured(const axiam_client_t *c, const char *issuer,
                                              axiam_error_t *err);
/* §11.2 rule 15. */
#define AXIAM_AUTHZ_BATCH_MAX 100
#define AXIAM_AUTHZ_NAME_MAX_BYTES 256
/* 1 when the `len` bytes are well-formed UTF-8 (RFC 3629). */
int   axiam_utf8_valid(const char *s, size_t len);

/* base64url encode without padding (RFC 4648 §5); malloc'd, or NULL. */
char *axiam_b64url_encode(const unsigned char *data, size_t len);

/* base64url decode; returns malloc'd buffer + sets *out_len, or NULL. */
unsigned char *axiam_b64url_decode(const char *in, size_t in_len, size_t *out_len);
/* The same for a JWS part or JWK member, which carries no padding (RFC 7515 §2). */
unsigned char *axiam_jose_b64url_decode(const char *in, size_t in_len, size_t *out_len);

/* JSON string escaping into a cJSON-built object is used directly; these are
 * the request builders (return malloc'd JSON strings). */
char *axiam_build_login_body(const char *user, const char *password,
                             const axiam_client_config_t *cfg);
char *axiam_build_mfa_body(const char *challenge_token, const char *totp_code);
char *axiam_build_setup_token_body(const char *setup_token);
char *axiam_build_refresh_body(const char *tenant_id, const char *org_id);
char *axiam_build_check_body(const char *action, const char *resource_id,
                             const char *scope, const char *subject_id);
char *axiam_build_batch_body(const axiam_check_input_t *checks, size_t n);

#ifdef __cplusplus
}
#endif


/* ------------------------------------------------------------------------
 * OPAQUE, RFC 9807 (CONTRACT.md §23) — src/opaque.c
 *
 * §23.1 forbids this SDK from implementing OPAQUE, so what is here is a
 * binding: `libaxiam_opaque_ffi` resolved with dlopen(), and the exchange
 * lifecycle around it. The two HTTP calls that use it are axiam_login_opaque()
 * and axiam_opaque_enrollment() in client.c. These declarations are the seam
 * between them, and are internal: nothing here is part of the public ABI.
 * ---------------------------------------------------------------------- */

/**
 * The `libaxiam_opaque_ffi` C ABI, as a vtable.
 *
 * A struct of function pointers rather than direct calls, for one reason: it
 * is what a test can substitute. There is no cryptography in this SDK to test,
 * so what the suite exercises is everything above the ABI — single-use
 * exchanges, the key-stretching function the SERVER named being the one used,
 * which failure means what, and what goes on the wire. Requiring the real
 * shared library would give a suite that runs only where a per-platform
 * release asset happens to be installed, and would be testing `opaque-ke`
 * rather than this SDK.
 *
 * Ownership, which is the same on every entry point:
 *  - every `char *` returned is Rust-allocated and must be released with
 *    `string_free` exactly once, on the failure paths as well as the success
 *    ones;
 *  - `last_error` returns a BORROWED string and must NOT be freed;
 *  - a state handle is CONSUMED by its `*_finish`, success or failure, and is
 *    released by `*_free` only when the exchange was abandoned.
 */
typedef struct axiam_opaque_native {
    int (*available)(void);
    const char *(*last_error)(void);
    void (*string_free)(char *ptr);
    void *(*ksf_argon2id)(unsigned memory_kib, unsigned iterations, unsigned parallelism);
    void *(*ksf_scrypt)(unsigned char log_n, unsigned r, unsigned p);
    void (*ksf_free)(void *ksf);
    void *(*registration_start)(const char *password, char **out_request);
    char *(*registration_finish)(void *state, const char *password,
                                 const char *registration_response, const void *ksf,
                                 char **out_export_key);
    void (*registration_free)(void *state);
    void *(*login_start)(const char *password, char **out_ke1);
    char *(*login_finish)(void *state, const char *password, const char *ke2,
                          const void *ksf, char **out_session_key, char **out_export_key);
    void (*login_free)(void *state);
} axiam_opaque_native_t;

/**
 * The loaded library, or NULL when it is absent.
 *
 * Memoized, failure included: retrying dlopen() on every login is a per-request
 * filesystem walk for a file that is not going to appear.
 */
const axiam_opaque_native_t *axiam_opaque_native(void);

/** The loader's platform rule, injectable so a Linux test can run the macOS one. */
typedef enum axiam_opaque_os {
    AXIAM_OPAQUE_OS_ELF = 0,   /**< glibc & co.: searches the CWD only via an empty/relative LD_LIBRARY_PATH element. */
    AXIAM_OPAQUE_OS_DARWIN = 1 /**< dyld: a bare name may resolve from the CWD. */
} axiam_opaque_os_t;

/**
 * The exact string the loader hands to dlopen() (SB-31, N27). Returns 0 and
 * fills `out`, or -1 when nothing may be loaded at all:
 *  - `override` (AXIAM_OPAQUE_LIBRARY) set: used as given if absolute, refused
 *    if relative;
 *  - otherwise on Darwin: `<sdk_dir>/libaxiam_opaque_ffi.dylib` when `sdk_dir`
 *    is absolute, else refused — never the bare name;
 *  - otherwise on ELF: the bare `libaxiam_opaque_ffi.so`, unless `ld_library_path`
 *    (the LD_LIBRARY_PATH value, read by the caller) has an empty or non-absolute
 *    element — the loader would then search the working directory — in which case
 *    refused.
 */
int axiam_opaque_library_path(axiam_opaque_os_t os, const char *override,
                              const char *sdk_dir, const char *ld_library_path,
                              char *out, size_t out_len);

/** 1 when every element of an LD_LIBRARY_PATH value is absolute (NULL/empty: 1). */
int axiam_opaque_ld_path_is_safe(const char *ld_library_path);

/** The absolute directory of the image that holds this SDK (dladdr + realpath). */
int axiam_opaque_sdk_dir(char *out, size_t out_len);

/** Install a binding, bypassing the loader. Test-only. */
void axiam_opaque_native_set_for_tests(const axiam_opaque_native_t *native);

/** Forget the memoized load. Test-only. */
void axiam_opaque_native_reset_for_tests(void);

/** One in-flight exchange. The state handle is single-use. */
typedef struct axiam_opaque_exchange {
    const axiam_opaque_native_t *lib;
    void *state;          /**< NULL once spent or closed. */
    char *first_message;  /**< RegistrationRequest or KE1, hex; caller-owned. */
    int is_login;         /**< Selects the free/finish pair AND the failure kind. */
} axiam_opaque_exchange_t;

/** Blind `password` to open an enrolment: AXIAM_OK, or NETWORK with `err` set. */
axiam_error_kind_t axiam_opaque_start_registration(axiam_opaque_exchange_t *x,
                                                   const char *password,
                                                   axiam_error_t *err);

/** Blind `password` to open a login: AXIAM_OK, or NETWORK with `err` set. */
axiam_error_kind_t axiam_opaque_start_login(axiam_opaque_exchange_t *x,
                                            const char *password,
                                            axiam_error_t *err);

/**
 * Release an exchange that was never finished, and its first message.
 *
 * Idempotent, and a no-op on the handle once a finish has spent it. Calling it
 * on every path is what keeps a refused key-stretching function from leaking a
 * native allocation per login attempt.
 */
void axiam_opaque_exchange_close(axiam_opaque_exchange_t *x);

/**
 * Complete an exchange, returning the hex RegistrationRecord or KE3.
 *
 * `peer_message` is the server's RegistrationResponse or KE2. The key-stretching
 * handle is built BEFORE the state is spent — see the comment in the definition
 * for why the order is load-bearing.
 *
 * A refused key-stretching function is AXIAM_ERR_NETWORK. A login whose envelope
 * does not open is AXIAM_ERR_AUTH; the enrolment equivalent is
 * AXIAM_ERR_NETWORK, because there is no credential being checked there.
 */
axiam_error_kind_t axiam_opaque_exchange_finish(axiam_opaque_exchange_t *x,
                                                const char *password,
                                                const char *peer_message,
                                                const axiam_opaque_ksf_params_t *ksf,
                                                char **out_hex,
                                                axiam_error_t *err);

/**
 * Build the native key-stretching handle from what the SERVER named.
 *
 * Returns NULL with `err` set for an unrecognised function, a cost the named
 * function needs but the server omitted, or a cost outside the band this SDK
 * will act on. Release the result with `lib->ksf_free`.
 */
void *axiam_opaque_ksf_build(const axiam_opaque_native_t *lib,
                             const axiam_opaque_ksf_params_t *ksf,
                             axiam_error_t *err);

/** POST /api/v1/auth/opaque/login/start body (§23.5) — no `password` field. */
char *axiam_build_opaque_login_start_body(const char *user, const char *ke1,
                                          const axiam_client_config_t *cfg);

/**
 * POST /api/v1/auth/opaque/register/start body (§23.5) — names no account.
 *
 * `principal_tenant_id` is CONTRACT.md §5.2.2 rule 2: pass NULL for the ordinary case
 * (a record for ANOTHER account, sealed against the tenant being acted on), or the
 * principal's own tenant for the caller's own password change. Naming it replaces the
 * workspace fields entirely rather than adding to them — a `tenant_slug` left beside
 * the id would out-vote it server-side, which is the exact confusion the override
 * exists to avoid.
 */
char *axiam_build_opaque_register_start_body(const char *registration_request,
                                             const axiam_client_config_t *cfg,
                                             const char *principal_tenant_id);

/** POST /api/v1/auth/opaque/login/finish body (§23.5). */
char *axiam_build_opaque_login_finish_body(const char *opaque_session, const char *ke3);

/* ---- §28 MCP resource-server helpers — shared with config.c ---- */

/**
 * §28.4's `resource_metadata` rule, applied to a config's own
 * `resource_metadata_url` at construction time (axiam_client_config_validate)
 * rather than at every axiam_bearer_challenge() call: an absolute URL under
 * the same scheme rule as `resource` (query/fragment allowed), carrying none
 * of '"', '\\', a space or a control character. Defined in mcp.c so the rule
 * lives in exactly one place.
 */
axiam_error_kind_t axiam_mcp_validate_resource_metadata_url(const char *url, axiam_error_t *err);

#endif /* AXIAM_INTERNAL_H */
