#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "cJSON.h"
#include "internal.h"

/* CONTRACT.md §10.1 rule 9 (defined further down, alongside
 * axiam_jwt_verify_certificate_binding()) — forward-declared so check_claims()
 * can enforce it at the point every OTHER §10.1 rule already lives. */
static axiam_error_kind_t check_cnf_binding(const cJSON *root,
                                            const char *presented_thumbprint,
                                            axiam_error_t *err);

static const char *usable_etag(const char *etag);

#define AXIAM_MAX_NUMERIC_DATE 253402300799.0 /* 9999-12-31T23:59:59Z */

size_t axiam_jws_alg_key_len(const char *alg) {
    if (!alg) return 0;
    if (strcmp(alg, "EdDSA") == 0) return AXIAM_ED25519_KEY_LEN;
    return strcmp(alg, "ES384") == 0 ? AXIAM_P384_KEY_LEN : 0;
}

/* The public key as an EVP_PKEY. For P-384 `pub` is x || y, and OpenSSL refuses a point that
 * is not on the curve while it decodes the SubjectPublicKeyInfo. */
static EVP_PKEY *public_key(const unsigned char *pub, size_t pub_len) {
    if (pub_len == AXIAM_ED25519_KEY_LEN)
        return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, pub_len);
    static const unsigned char prefix[] = {0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86,
                                           0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
                                           0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04};
    unsigned char spki[sizeof prefix + AXIAM_P384_KEY_LEN];
    if (pub_len != AXIAM_P384_KEY_LEN) return NULL;
    memcpy(spki, prefix, sizeof prefix);
    memcpy(spki + sizeof prefix, pub, AXIAM_P384_KEY_LEN);
    const unsigned char *at = spki;
    return d2i_PUBKEY(NULL, &at, (long)sizeof spki);
}

static size_t coordinate(const cJSON *jwk, const char *name, unsigned char *out, size_t want) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(jwk, name);
    if (!cJSON_IsString(v)) return 0;
    size_t len = 0;
    unsigned char *raw = axiam_jose_b64url_decode(v->valuestring, strlen(v->valuestring), &len);
    int ok = raw && len == want;
    if (ok) memcpy(out, raw, want);
    free(raw);
    return ok ? want : 0;
}

size_t axiam_jwk_public_key(const cJSON *jwk, unsigned char out[AXIAM_JWK_MAX_KEY_LEN]) {
    const cJSON *kty = cJSON_GetObjectItemCaseSensitive(jwk, "kty");
    const cJSON *crv = cJSON_GetObjectItemCaseSensitive(jwk, "crv");
    const cJSON *alg = cJSON_GetObjectItemCaseSensitive(jwk, "alg");
    if (!cJSON_IsString(kty) || !cJSON_IsString(crv)) return 0;
    size_t len = 0;
    if (strcmp(kty->valuestring, "OKP") == 0 && strcmp(crv->valuestring, "Ed25519") == 0)
        len = AXIAM_ED25519_KEY_LEN;
    else if (strcmp(kty->valuestring, "EC") == 0 && strcmp(crv->valuestring, "P-384") == 0)
        len = AXIAM_P384_KEY_LEN;
    /* Each algorithm only with its own key type; a present `alg` that says otherwise, ""
     * and null included, makes the key unusable. */
    if (!len || (alg && (!cJSON_IsString(alg) || axiam_jws_alg_key_len(alg->valuestring) != len)))
        return 0;
    if (len == AXIAM_ED25519_KEY_LEN) return coordinate(jwk, "x", out, len);
    if (!coordinate(jwk, "x", out, len / 2) || !coordinate(jwk, "y", out + len / 2, len / 2))
        return 0;
    EVP_PKEY *key = public_key(out, len);
    EVP_PKEY_free(key);
    return key ? len : 0;
}

/* The JWS form of an ES384 signature, r || s, as the DER OpenSSL takes. Any other length, DER
 * included, is refused. Caller frees with OPENSSL_free(). */
static int es384_der(const unsigned char *sig, size_t sig_len, unsigned char **der) {
    if (sig_len != AXIAM_P384_KEY_LEN) return 0;
    ECDSA_SIG *pair = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig, AXIAM_P384_KEY_LEN / 2, NULL);
    BIGNUM *s = BN_bin2bn(sig + AXIAM_P384_KEY_LEN / 2, AXIAM_P384_KEY_LEN / 2, NULL);
    if (!pair || !r || !s || ECDSA_SIG_set0(pair, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(pair);
        return 0;
    }
    int len = i2d_ECDSA_SIG(pair, der);
    ECDSA_SIG_free(pair);
    return len > 0 ? len : 0;
}

int axiam_jws_verify(const unsigned char *pub, size_t pub_len, const char *input, size_t input_len,
                     const unsigned char *sig, size_t sig_len) {
    const EVP_MD *md = NULL;
    unsigned char *der = NULL;
    if (pub_len == AXIAM_P384_KEY_LEN) {
        int der_len = es384_der(sig, sig_len, &der);
        if (!der_len) return 0;
        md = EVP_sha384();
        sig = der;
        sig_len = (size_t)der_len;
    } else if (sig_len != 64) {
        return 0;
    }
    EVP_PKEY *pkey = public_key(pub, pub_len);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = pkey && ctx && EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1 &&
             EVP_DigestVerify(ctx, sig, sig_len, (const unsigned char *)input, input_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    OPENSSL_free(der);
    return ok;
}

int axiam_numeric_date(const cJSON *item, double *out) {
    /* Two-sided, so that NaN fails it. */
    if (!cJSON_IsNumber(item) ||
        !(item->valuedouble >= 0 && item->valuedouble <= AXIAM_MAX_NUMERIC_DATE))
        return 0;
    *out = item->valuedouble;
    return 1;
}

/* The effective JWKS cache TTL in seconds (§12.4 rule 2, contract 1.69): the configured value,
 * else the Cache-Control max-age the last response advertised, else 300; never more than 300.
 * Caller holds jwks_mtx. */
static long jwks_effective_ttl(const axiam_client_t *c) {
    long ttl = c->cfg ? c->cfg->jwks_cache_ttl_s : 0;
    if (ttl <= 0) ttl = c->jwks_advertised_ttl_s > 0 ? c->jwks_advertised_ttl_s
                        : (c->jwks_advertised_ttl_s < 0 ? 0 : AXIAM_JWKS_CACHE_TTL_SECS);
    if (ttl > AXIAM_JWKS_CACHE_TTL_SECS) ttl = AXIAM_JWKS_CACHE_TTL_SECS;
    return ttl;
}

/* Is the held set still inside its TTL? A clock that moved backwards (negative age) cannot
 * show that it is, so it counts as "refresh due", never as fresh. Caller holds jwks_mtx. */
static int jwks_fresh(const axiam_client_t *c, time_t now) {
    long age = (long)(now - c->jwks_fetched_at);
    return c->jwks_valid && age >= 0 && age < jwks_effective_ttl(c);
}

/* The held keys may verify until exactly TTL + 300 s after the anchor, and not after (§12.4
 * rule 2). They are NOT trusted while now < the anchor: a clock stepped backwards cannot show
 * how old they are, so they answer only after a successful refresh re-anchors them. Caller
 * holds jwks_mtx. */
static int jwks_held_usable(const axiam_client_t *c, time_t now) {
    if (!c->jwks_valid || now < c->jwks_fetched_at) return 0;
    return (long)(now - c->jwks_fetched_at) <= jwks_effective_ttl(c) + AXIAM_JWKS_MAX_STALE_SECS;
}

/* After a backward clock step of X a stored cooldown looks open for X + 60 s. A window can never
 * be longer than the cooldown, so a deadline further out than that is expired. Caller holds
 * jwks_mtx. */
static void jwks_normalize_cooldown(axiam_client_t *c, time_t now) {
    if (c->jwks_refetch_cooldown_until > now + AXIAM_OIDC_JWKS_REFETCH_COOLDOWN_S)
        c->jwks_refetch_cooldown_until = 0;
}

static long parse_max_age(const char *cc);

/* max-age from ANY Cache-Control header of the response (a later one counts when the first has
 * none), or -1. */
static long response_max_age(const axiam_kv_t *headers) {
    for (const axiam_kv_t *h = headers; h; h = h->next) {
        if (!h->key || strcasecmp(h->key, "Cache-Control") != 0) continue;
        long v = parse_max_age(h->value);
        if (v >= 0) return v;
    }
    return -1;
}

/* `Cache-Control: max-age=N` -> N, or -1 when absent/unparsable. The value is only ever the
 * response's own freshness hint; the caller clamps it. */
static long parse_max_age(const char *cc) {
    if (!cc) return -1;
    for (const char *p = cc; *p; p++) {
        if (strncasecmp(p, "max-age=", 8) != 0) continue;
        if (p != cc && p[-1] != ' ' && p[-1] != ',' && p[-1] != '\t') continue;
        const char *d = p + 8;
        if (*d < '0' || *d > '9') return -1;
        long v = 0;
        while (*d >= '0' && *d <= '9') {
            v = v * 10 + (*d - '0');
            if (v > 1000000L) v = 1000000L;
            d++;
        }
        return v;
    }
    return -1;
}

/* Parse a JwksDocument into the client's key cache (Ed25519 and P-384 keys). Returns 1 when the
 * document holds at least one key (usable or not) and the cache was replaced; 0 -- leaving the
 * held set untouched -- for anything else, the empty set included (§12.4 rule 2: "What counts
 * as a successful fetch"). Caller holds jwks_mtx. */
static int parse_jwks(axiam_client_t *c, const char *json, time_t now, const char *etag,
                      long advertised_ttl) {
    cJSON *root = cJSON_Parse(json);
    if (!root) return 0;
    const cJSON *keys = cJSON_GetObjectItemCaseSensitive(root, "keys");
    /* A JWKS document holds at least one JWK: an object with a string `kty` (RFC 7517 §4.1). An
     * empty array, or entries that are not JWK objects, is not a JWKS document -- a failed
     * refresh. A set of valid JWKs none of which is usable still counts (§12.4 rule 2). */
    int have_jwk = 0;
    if (cJSON_IsArray(keys)) {
        const cJSON *e = NULL;
        cJSON_ArrayForEach(e, keys) {
            const cJSON *kt = cJSON_IsObject(e) ? cJSON_GetObjectItemCaseSensitive(e, "kty") : NULL;
            if (cJSON_IsString(kt) && kt->valuestring) { have_jwk = 1; break; }
        }
    }
    if (!have_jwk) { cJSON_Delete(root); return 0; }
    struct axiam_jwk *head = NULL, *tail = NULL;
    const cJSON *k = NULL;
    cJSON_ArrayForEach(k, keys) {
        const cJSON *kid = cJSON_GetObjectItemCaseSensitive(k, "kid");
        /* An entry of another type or algorithm is ignored; the set still loads. */
        unsigned char pub[AXIAM_JWK_MAX_KEY_LEN];
        size_t len = axiam_jwk_public_key(k, pub);
        if (!len) continue;
        struct axiam_jwk *node = calloc(1, sizeof(*node));
        if (!node) continue;
        memcpy(node->x, pub, len);
        node->x_len = (int)len;
        node->kid = (cJSON_IsString(kid) && kid->valuestring)
                        ? axiam_strdup0(kid->valuestring) : NULL;
        if (!tail) head = tail = node;
        else { tail->next = node; tail = node; }
    }
    cJSON_Delete(root);

    /* Swap into cache. */
    struct axiam_jwk *old = c->jwks;
    c->jwks = head;
    c->jwks_fetched_at = now;
    c->jwks_valid = 1;
    free(c->jwks_etag);
    c->jwks_etag = usable_etag(etag) ? axiam_strdup0(etag) : NULL;
    c->jwks_advertised_ttl_s = advertised_ttl;
    while (old) {
        struct axiam_jwk *n = old->next;
        free(old->kid);
        free(old);
        old = n;
    }
    return 1;
}

/* An ETag we are willing to keep and echo back as If-None-Match: at most 256 bytes, no control
 * character (so a hostile validator can never smuggle a header line). Otherwise no conditional
 * request is made. */
static const char *usable_etag(const char *etag) {
    if (!etag || !etag[0]) return NULL;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)etag; *p; p++, n++)
        if (*p < 0x20 || *p == 0x7f || n >= 256) return NULL;
    return etag;
}

/* One refresh attempt (§12.4 rule 2). Success moves the anchor; EVERY failure -- transport
 * error or timeout, any other status, a body that is not a JWKS document, an empty key set --
 * leaves the held keys and the anchor exactly as they were. */
static axiam_error_kind_t jwks_fetch(axiam_client_t *c, axiam_error_t *err) {
    char *etag = NULL;
    pthread_mutex_lock(&c->jwks_mtx);
    if (c->jwks_valid && c->jwks_etag) etag = axiam_strdup0(c->jwks_etag);
    pthread_mutex_unlock(&c->jwks_mtx);

    if (axiam_client_is_shut(c)) return axiam_client_shut_error(err);

    axiam_http_response_t resp;
    int rc = axiam_client_get_conditional(c, "/oauth2/jwks", etag, &resp);
    axiam_error_kind_t kind = AXIAM_OK;
    if (rc != 0 || resp.status == 0) {
        kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.transport_err,
                        resp.transport_msg ? resp.transport_msg : "network failure");
    } else if (resp.status == 304 && etag) {
        /* A 304 to OUR conditional request re-confirms the held set. */
        pthread_mutex_lock(&c->jwks_mtx);
        if (c->jwks_valid) {
            c->jwks_fetched_at = c->clock_fn(c->clock_ctx);
            /* RFC 9111 §4.3.4: the 304's own freshness hint replaces the stored one. */
            long adv = response_max_age(resp.headers);
            if (adv >= 0) c->jwks_advertised_ttl_s = adv == 0 ? -1 : adv;
        } else kind = AXIAM_ERR_NETWORK;
        pthread_mutex_unlock(&c->jwks_mtx);
        if (kind != AXIAM_OK) axiam_error_set(err, kind, 0, "invalid JWKS document");
    } else if (resp.status == 200) {
        long adv = response_max_age(resp.headers);
        /* An advertised max-age of 0 is stored as -1 ("honour 0"), distinct from "none". */
        long stored = adv < 0 ? 0 : (adv == 0 ? -1 : adv);
        pthread_mutex_lock(&c->jwks_mtx);
        int ok = parse_jwks(c, resp.body ? resp.body : "", c->clock_fn(c->clock_ctx),
                            axiam_kv_get(resp.headers, "ETag"), stored);
        pthread_mutex_unlock(&c->jwks_mtx);
        if (!ok) {
            kind = AXIAM_ERR_NETWORK;
            axiam_error_set(err, kind, 0, "invalid JWKS document");
        }
    } else {
        kind = axiam_error_kind_from_http_status(resp.status);
        /* A 2xx other than 200 (203, 206, ...) is not a successful JWKS fetch either. */
        if (kind == AXIAM_OK) kind = AXIAM_ERR_NETWORK;
        axiam_error_set(err, kind, resp.status, "request failed");
    }
    axiam_http_response_dispose(&resp);
    free(etag);
    return kind;
}

/* Make the key set usable for a lookup (§12.4 rule 2). Returns AXIAM_OK when held keys may
 * answer: within the TTL, after a successful refresh, or -- the refresh having failed or being
 * rate-limited -- while the held set is inside TTL + 300 s of its last successful fetch. Past
 * that bound, or with nothing ever fetched, the error is returned and no key is used. A failed
 * refresh -- successful or not, of a cold cache too -- opens the cooldown window, so a failing endpoint costs
 * one fetch per window rather than one per token. */
static axiam_error_kind_t ensure_jwks(axiam_client_t *c, axiam_error_t *err) {
    if (axiam_client_is_shut(c)) return axiam_client_shut_error(err);
    time_t now = c->clock_fn(c->clock_ctx);
    long wait_ms = (c->cfg && c->cfg->timeout_ms > 0) ? c->cfg->timeout_ms : 10000;
    int had_held = 0;
    pthread_mutex_lock(&c->jwks_mtx);
    for (;;) {
        jwks_normalize_cooldown(c, now);
        if (jwks_fresh(c, now)) { pthread_mutex_unlock(&c->jwks_mtx); return AXIAM_OK; }
        int usable = jwks_held_usable(c, now);
        if (usable && (now < c->jwks_refetch_cooldown_until || c->jwks_fetch_in_flight)) {
            pthread_mutex_unlock(&c->jwks_mtx);      /* rate-limited, or someone is refreshing */
            return AXIAM_OK;
        }
        if (now < c->jwks_refetch_cooldown_until) break;   /* nothing usable, rate-limited */
        if (!c->jwks_fetch_in_flight) {
            had_held = c->jwks_valid;
            c->jwks_fetch_in_flight = 1;                 /* this thread claims the fetch */
            pthread_mutex_unlock(&c->jwks_mtx);
            axiam_error_kind_t kind = jwks_fetch(c, err);
            time_t after = c->clock_fn(c->clock_ctx);
            pthread_mutex_lock(&c->jwks_mtx);
            c->jwks_fetch_in_flight = 0;
            /* Every TTL-driven REFRESH of a held set, successful or not, opens the window: an
             * advertised max-age=0 must never mean one fetch per verification. The very first
             * fill is not a refresh: a successful one leaves the unknown-kid re-fetch available;
             * a failed one still opens the window (a cold cache must not fetch per token). */
            if (had_held || kind != AXIAM_OK)
                c->jwks_refetch_cooldown_until = after + AXIAM_OIDC_JWKS_REFETCH_COOLDOWN_S;
            usable = jwks_held_usable(c, after);
            pthread_cond_broadcast(&c->jwks_cond);
            pthread_mutex_unlock(&c->jwks_mtx);
            return (kind == AXIAM_OK || usable) ? AXIAM_OK : kind;
        }
        /* Nothing usable and a fetch is in flight: wait for it, bounded by the request timeout. */
        struct timespec dl;
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += wait_ms / 1000;
        dl.tv_nsec += (wait_ms % 1000) * 1000000L;
        if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
        if (pthread_cond_timedwait(&c->jwks_cond, &c->jwks_mtx, &dl) != 0) break;
        now = c->clock_fn(c->clock_ctx);
    }
    pthread_mutex_unlock(&c->jwks_mtx);
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "JWKS unavailable and the held keys are stale");
    return AXIAM_ERR_NETWORK;
}

/* Find a cached key by kid. A NULL kid matches nothing: there is deliberately NO fallback to the
 * only key of a one-key JWKS (§12.4 rule 2, §10.1 rule 12, §12.7.3 rule 1 from contract 1.69).
 * A kid-less token is ambiguous as soon as a rotation publishes a second key, and a verifier that
 * guesses the key for it accepts a token no rotation-aware verifier would. */
static const struct axiam_jwk *find_key(axiam_client_t *c, const char *kid, size_t len,
                                        time_t now) {
    if (!kid || !jwks_held_usable(c, now)) return NULL;
    for (const struct axiam_jwk *j = c->jwks; j; j = j->next) {
        if ((size_t)j->x_len == len && j->kid && strcmp(j->kid, kid) == 0) return j;
    }
    return NULL;
}

/* The tenant identifier local verification binds a token to (SEC-071).
 * Preference order: the explicitly configured tenant UUID, then the UUID
 * resolved from the access-token claims at login (D-14). A slug is never a
 * valid comparand for the token's `tenant_id` claim, so a slug-only client
 * has no binding available and must fail closed. Returns a heap copy (caller
 * frees) or NULL when no UUID is known. */
static char *expected_tenant_id(axiam_client_t *c) {
    char *out = NULL;
    pthread_mutex_lock(&c->state_mtx);
    if (c->cfg->tenant_id && c->cfg->tenant_id[0])
        out = axiam_strdup0(c->cfg->tenant_id);
    else if (c->resolved_tenant_id && c->resolved_tenant_id[0])
        out = axiam_strdup0(c->resolved_tenant_id);
    pthread_mutex_unlock(&c->state_mtx);
    return out;
}

/* §10.1 rule 6: `aud` may be a bare string or an array of strings; the token is
 * acceptable when the expected audience appears among them. Any other JSON
 * shape (absent, number, object, array without a matching string) is a
 * mismatch and fails closed. */
static int audience_contains(const cJSON *aud, const char *expected) {
    if (cJSON_IsString(aud) && aud->valuestring)
        return strcmp(aud->valuestring, expected) == 0;
    if (cJSON_IsArray(aud)) {
        const cJSON *e = NULL;
        cJSON_ArrayForEach(e, aud) {
            if (cJSON_IsString(e) && e->valuestring &&
                strcmp(e->valuestring, expected) == 0)
                return 1;
        }
    }
    return 0;
}

/* §10.1 rule 6: at least one of the configured audiences. */
static int audience_accepted(const cJSON *aud, const axiam_client_config_t *cfg) {
    const char *const *want = NULL;
    size_t n = axiam_config_audiences(cfg, &want);
    for (size_t i = 0; i < n; i++)
        if (audience_contains(aud, want[i])) return 1;
    return 0;
}

/* §10.1 rule 14, the opt-in: the `permissions` claim an RPT may be admitted with is an array of
 * `{resource_id: UUID, resource_scopes: [string], exp: NumericDate}`. */
static int permissions_well_formed(const cJSON *permissions) {
    if (!cJSON_IsArray(permissions)) return 0;
    const cJSON *entry = NULL;
    cJSON_ArrayForEach(entry, permissions) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(entry, "resource_id");
        const cJSON *scopes = cJSON_GetObjectItemCaseSensitive(entry, "resource_scopes");
        double exp; /* any NumericDate, a fraction included (contract 1.75, "Time claims") */
        if (!cJSON_IsString(id) || !oidc_is_uuid(id->valuestring) || !cJSON_IsArray(scopes) ||
            !axiam_numeric_date(cJSON_GetObjectItemCaseSensitive(entry, "exp"), &exp))
            return 0;
        const cJSON *scope = NULL;
        cJSON_ArrayForEach(scope, scopes)
            if (!cJSON_IsString(scope)) return 0;
    }
    return 1;
}

/* §10.1 rules 10-12 apply whenever ANY claim policy is in force (flags != SIGNATURE_ONLY) --
 * fail closed. The rules must not hinge on a bit that only a caller recompiled against the 1.4.0
 * header can set: a binary built against 1.3.x passes the old AXIAM_JWT_VERIFY_STRICT value (0x7)
 * and gets the rules from this library all the same. The internal ID-token and logout-token paths
 * pass flags 0 and are unaffected. */
static int axiam_access_rules_apply(unsigned flags) { return flags != 0; }

/* Post-signature claim validation (SEC-071). A signature-valid token is NOT
 * yet an authenticated caller: the lifetime must still be inside its window
 * and the token must belong to this client's tenant (the JWKS trust anchor is
 * organization-wide). Every failure path here fails CLOSED. */
static axiam_error_kind_t check_claims(axiam_client_t *client, const char *claims_json,
                                       unsigned flags, const char *presented_thumbprint,
                                       axiam_error_t *err) {
    cJSON *root = claims_json ? cJSON_Parse(claims_json) : NULL;
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token claims");
        return AXIAM_ERR_AUTH;
    }
    axiam_error_kind_t kind = AXIAM_OK;

    /* §10.1 rule 11: a token with a `purpose` member is a purpose token (MFA challenge,
     * WebAuthn state, ...), never an access token -- whatever its value (`null` included) and
     * whatever its `typ` says. Read from the verified payload itself. */
    if (axiam_access_rules_apply(flags) &&
        cJSON_GetObjectItemCaseSensitive(root, "purpose")) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "not an access token (purpose claim present)");
        kind = AXIAM_ERR_AUTH;
        goto done;
    }

    /* `sub` is who every later decision is made for: a token naming nobody authenticates
     * nobody, and its authorization check would fall to the application's own principal. */
    if (axiam_access_rules_apply(flags)) {
        const cJSON *sub = cJSON_GetObjectItemCaseSensitive(root, "sub");
        if (!cJSON_IsString(sub) || !sub->valuestring || !sub->valuestring[0]) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token has no sub claim");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
    }

    /* Rule 14: the presence of `permissions` marks a UMA permission token, whatever it holds. */
    if (axiam_access_rules_apply(flags)) {
        const cJSON *permissions = cJSON_GetObjectItemCaseSensitive(root, "permissions");
        if (permissions && !(client->cfg->accept_permission_tokens &&
                             permissions_well_formed(permissions))) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                            "a UMA permission token is not accepted here");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
    }

    if (flags & AXIAM_JWT_VERIFY_EXPIRY) {
        double now = (double)client->claim_clock_fn(NULL);
        double exp = 0, nbf = 0, iat = 0;
        /* A missing or unusable expiry is an unbounded token. `nbf` and `iat` are optional,
         * but one that is present must be usable. */
        if (!axiam_numeric_date(cJSON_GetObjectItemCaseSensitive(root, "exp"), &exp)) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token has no usable exp claim");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
        if (now > exp + (double)AXIAM_JWT_CLOCK_SKEW_SECS) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token has expired");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
        const cJSON *jnbf = cJSON_GetObjectItemCaseSensitive(root, "nbf");
        const cJSON *jiat = cJSON_GetObjectItemCaseSensitive(root, "iat");
        if ((jnbf && !axiam_numeric_date(jnbf, &nbf)) ||
            (jiat && !axiam_numeric_date(jiat, &iat))) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token has a malformed nbf or iat claim");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
        if (jnbf && now + (double)AXIAM_JWT_CLOCK_SKEW_SECS < nbf) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token is not yet valid");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
    }

    if (flags & AXIAM_JWT_VERIFY_TENANT) {
        char *expected = expected_tenant_id(client);
        if (!expected) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                            "cannot bind token to a tenant: configure tenant_id "
                            "(UUID) on the client");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
        const cJSON *tid = cJSON_GetObjectItemCaseSensitive(root, "tenant_id");
        int ok = cJSON_IsString(tid) && tid->valuestring &&
                 strcmp(tid->valuestring, expected) == 0;
        free(expected);
        if (!ok) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                            "token tenant_id does not match the configured tenant");
            kind = AXIAM_ERR_AUTH;
            goto done;
        }
    }

    if (flags & AXIAM_JWT_VERIFY_ISSUER_AUDIENCE) {
        /* §10.1 rule 5 is CONDITIONAL: an unset expectation means `iss` is not
         * checked. A configured one makes it required — absent, wrong-typed or
         * mismatched all fail closed. It is config-only and never mutated after
         * client construction, so no lock is needed here. */
        const char *want_iss = client->cfg->expected_issuer;
        if (want_iss && want_iss[0]) {
            const cJSON *iss = cJSON_GetObjectItemCaseSensitive(root, "iss");
            if (!cJSON_IsString(iss) || !iss->valuestring ||
                strcmp(iss->valuestring, want_iss) != 0) {
                axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                                "token iss does not match the expected issuer");
                kind = AXIAM_ERR_AUTH;
                goto done;
            }
        }
    }

    /* Rule 6, under every claim policy: a verified identity was minted for this server, unless
     * the application said it takes any audience of its tenant. */
    if (axiam_access_rules_apply(flags) && !client->cfg->accept_any_tenant_audience &&
        !audience_accepted(cJSON_GetObjectItemCaseSensitive(root, "aud"), client->cfg)) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token aud does not contain the expected audience");
        kind = AXIAM_ERR_AUTH;
        goto done;
    }

    /*
     * §10.1 rule 9 (contract 1.15/1.16) — a token carrying `cnf` is NOT a
     * bearer token, and MUST NOT be accepted as one without evidence.
     *
     * This is the defect the same six other ports (Rust, TypeScript, Go,
     * Python, C#, Java) shipped and fixed under this port wave: the DEFAULT
     * entry point (axiam_jwt_verify() / axiam_jwt_verify_ex(), which
     * axiam_require_auth() — the §10/§11 guard every macro and route helper
     * reaches — calls with AXIAM_JWT_VERIFY_STRICT) had no transport to ask
     * and so never asked, silently accepting a certificate-bound token as an
     * ordinary bearer credential. A device token lifted off a device would
     * therefore have opened every guarded route.
     *
     * `presented_thumbprint` is NULL on that default path (verify_core's two
     * callers below both pass NULL), so check_cnf_binding() now REFUSES any
     * token naming a constraint there — exactly the "no evidence" row of the
     * §10.1 rule 9 table. The only way to ACCEPT a cnf-bound token is through
     * the new axiam_jwt_verify_with_evidence() / axiam_jwt_verify_ex_with_
     * evidence(), which take the peer certificate's thumbprint as an explicit
     * argument from the caller's OWN TLS layer — never parsed from a request
     * header, which would make the mechanism decorative.
     *
     * Scoped to whenever a §10.1 policy is in force at all (flags != 0, which
     * is why this lives inside check_claims): the §12.4 ID-token path enters
     * verify_core with flags 0 and so never reaches this, correctly — an ID
     * token's `aud` is the RP's client_id, not `axiam:user`/`axiam:m2m`, and
     * §12 has never claimed anything about sender constraints.
     */
    {
        axiam_error_kind_t ck = check_cnf_binding(root, presented_thumbprint, err);
        if (ck != AXIAM_OK) {
            kind = ck;
            goto done;
        }
    }

    /*
     * §10.4 (contract 1.44) — last, and only ever a rejection. Every rule above
     * has already decided the token is valid; a feed that is off or cannot be
     * read, and a token with no session behind it, all change nothing here.
     *
     * Inside check_claims rather than beside it, so the payload is parsed once
     * and so the §12.4 ID-token path — which enters verify_core with flags 0
     * and applies its own rules — never reaches this at all. Adding a
     * revocation check there would be a §12.4 change nobody asked for.
     *
     * The message names the session rather than the credential: "the session is
     * gone" is not "this token was never valid", and a guard that conflated
     * them would report an expired credential for a logout.
     */
    {
        const cJSON *sid = cJSON_GetObjectItemCaseSensitive(root, "sid");
        if (cJSON_IsString(sid) && sid->valuestring &&
            axiam_revocation_is_revoked(client, sid->valuestring)) {
            axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                            "the session behind this token has been revoked");
            kind = AXIAM_ERR_AUTH;
        }
    }

done:
    cJSON_Delete(root);
    return kind;
}

/* Record a §12.3 rule 3 reason code, when the caller asked for one. */
static void set_reason(char *reason, size_t cap, const char *code) {
    if (reason && cap) snprintf(reason, cap, "%s", code);
}

/*
 * §12.4 rule 2's unknown-`kid` handling, shared by the §10 guards and the §12
 * ID-token path.
 *
 * "One re-fetch then fail", taken literally against a warm cache, is
 * unimplementable without handing an attacker one JWKS fetch per forged `kid`.
 * The rule is per WINDOW: the first unknown `kid` triggers exactly one re-fetch
 * and opens a cooldown; another unknown `kid` inside that window re-consults the
 * cached set with NO network call and fails immediately. Neither weakening is
 * permitted — "never re-fetch" breaks key rotation, "always re-fetch" is a
 * fetch-amplification vector.
 *
 * Returns 1 and fills `pub` when a key was found.
 */
static int lookup_key(axiam_client_t *c, const char *kid, unsigned char *pub, size_t len,
                      axiam_error_t *err) {
    /* A NULL kid can never match, so it is refused before the cooldown logic: otherwise a stream
     * of kid-less tokens would force a re-fetch and burn the window a genuine rotated-key token
     * needs. */
    if (!kid) return 0;
    time_t now = c->clock_fn(c->clock_ctx);
    pthread_mutex_lock(&c->jwks_mtx);
    const struct axiam_jwk *key = find_key(c, kid, len, now);
    if (key) { memcpy(pub, key->x, len); pthread_mutex_unlock(&c->jwks_mtx); return 1; }

    jwks_normalize_cooldown(c, now);
    int may_refetch = now >= c->jwks_refetch_cooldown_until && !c->jwks_fetch_in_flight;
    if (may_refetch) {
        c->jwks_refetch_cooldown_until = now + AXIAM_OIDC_JWKS_REFETCH_COOLDOWN_S;
        c->jwks_fetch_in_flight = 1;
    }
    pthread_mutex_unlock(&c->jwks_mtx);
    if (!may_refetch) return 0;

    /* The attempt counts toward the window whether it succeeds or not. A failed one refuses
     * this token and changes nothing else: the held set and the anchor stay as they were, so it
     * never opens, restarts or extends the stale window. */
    axiam_error_kind_t fk = jwks_fetch(c, err);
    pthread_mutex_lock(&c->jwks_mtx);
    c->jwks_fetch_in_flight = 0;
    pthread_cond_broadcast(&c->jwks_cond);
    pthread_mutex_unlock(&c->jwks_mtx);
    if (fk != AXIAM_OK) return 0;

    now = c->clock_fn(c->clock_ctx);
    pthread_mutex_lock(&c->jwks_mtx);
    key = find_key(c, kid, len, now);
    if (key) memcpy(pub, key->x, len);
    pthread_mutex_unlock(&c->jwks_mtx);
    return key != NULL;
}

static axiam_error_kind_t verify_core(axiam_client_t *client, const char *token,
                                      unsigned flags, const char *presented_thumbprint,
                                      char **out_claims_json,
                                      char *reason, size_t reason_cap,
                                      axiam_error_t *err);

/* §10.1 rule 10: is this JOSE `typ` the access-token type? RFC 9068 §2.1 `at+jwt`, compared
 * ASCII case-insensitively with or without the `application/` prefix (RFC 7515 §4.1.9),
 * exactly as the server compares it. */
static int typ_is_access_token(const char *typ) {
    static const char prefix[] = "application/";
    if (strncasecmp(typ, prefix, sizeof(prefix) - 1) == 0) typ += sizeof(prefix) - 1;
    return strcasecmp(typ, "at+jwt") == 0;
}

axiam_error_kind_t axiam_jwt_verify(axiam_client_t *client, const char *token,
                                    char **out_claims_json, axiam_error_t *err) {
    /* Safe by default: the guards' policy is also the plain entry point's. */
    return axiam_jwt_verify_ex(client, token, AXIAM_JWT_VERIFY_STRICT,
                               out_claims_json, err);
}

axiam_error_kind_t axiam_jwt_verify_ex(axiam_client_t *client, const char *token,
                                       unsigned flags, char **out_claims_json,
                                       axiam_error_t *err) {
    /* No evidence: §10.1 rule 9 refuses any token naming a cnf constraint
     * here (check_claims -> check_cnf_binding, NULL thumbprint). This is the
     * DEFAULT entry point axiam_require_auth() and every §10/§11 guard reach. */
    return verify_core(client, token, flags, NULL, out_claims_json, NULL, 0, err);
}

axiam_error_kind_t axiam_jwt_verify_with_evidence(axiam_client_t *client, const char *token,
                                                  const char *presented_thumbprint,
                                                  char **out_claims_json,
                                                  axiam_error_t *err) {
    return axiam_jwt_verify_ex_with_evidence(client, token, AXIAM_JWT_VERIFY_STRICT,
                                             presented_thumbprint, out_claims_json, err);
}

axiam_error_kind_t axiam_jwt_verify_ex_with_evidence(axiam_client_t *client, const char *token,
                                                     unsigned flags,
                                                     const char *presented_thumbprint,
                                                     char **out_claims_json,
                                                     axiam_error_t *err) {
    return verify_core(client, token, flags, presented_thumbprint, out_claims_json,
                       NULL, 0, err);
}

axiam_error_kind_t axiam_jwt_verify_reasoned(axiam_client_t *client, const char *token,
                                             char **out_claims_json,
                                             char *out_reason, size_t reason_cap,
                                             axiam_error_t *err) {
    /*
     * §12.4 says to EXTEND this verifier, never fork it — so §12's ID-token path
     * enters here, at the same key cache, the same algorithm pin and the same
     * unknown-`kid` cooldown the §10 middleware uses, and layers rules 3 to 6 on
     * top. The flags are 0 because §12.4's claim rules are not §10.1's: an ID
     * token's `aud` is the RP's client_id rather than `axiam:user`, and it
     * carries no `tenant_id` claim to bind. flags == 0 also means check_claims
     * (and so rule 9) is never entered here regardless of the thumbprint
     * argument — correctly: §10.1 rule 9 is an access-token rule.
     */
    if (out_reason && reason_cap) out_reason[0] = '\0';
    return verify_core(client, token, AXIAM_JWT_VERIFY_SIGNATURE_ONLY, NULL, out_claims_json,
                       out_reason, reason_cap, err);
}

static axiam_error_kind_t verify_core(axiam_client_t *client, const char *token,
                                      unsigned flags, const char *presented_thumbprint,
                                      char **out_claims_json,
                                      char *reason, size_t reason_cap,
                                      axiam_error_t *err) {
    axiam_error_reset(err);
    if (out_claims_json) *out_claims_json = NULL;
    /* A claim-checking verification yields an identity, so it is a guard entry point: refuse
     * the CALL, before reading the token, when the audience decision has not been made. */
    if (client && axiam_access_rules_apply(flags)) {
        axiam_error_kind_t ck = axiam_config_check_audience(client->cfg, "axiam_jwt_verify", err);
        if (ck != AXIAM_OK) return ck;
    }
    if (!client || !token) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "missing token");
        return AXIAM_ERR_AUTH;
    }

    /* Split into header.payload.signature. A token that is not three
     * dot-separated parts cannot even have its algorithm established, which is
     * why §12.3 rule 3 folds that case into `invalid_alg`. */
    const char *dot1 = strchr(token, '.');
    if (!dot1) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_ALG);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token");
        return AXIAM_ERR_AUTH;
    }
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_ALG);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token");
        return AXIAM_ERR_AUTH;
    }
    size_t hlen = (size_t)(dot1 - token);
    size_t plen = (size_t)(dot2 - (dot1 + 1));
    const char *sig_b64 = dot2 + 1;
    size_t slen = strlen(sig_b64);

    /* Decode + inspect header: reject any algorithm but EdDSA and ES384 BEFORE key lookup. §12.4 rule 1
     * is explicit that the `alg` is read from the header and checked first — an
     * SDK must not let the token select its own verification algorithm, and the
     * discovery document's `id_token_signing_alg_values_supported` cannot widen
     * this either. */
    size_t hdr_len = 0;
    unsigned char *hdr = axiam_jose_b64url_decode(token, hlen, &hdr_len);
    if (!hdr) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_ALG);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token header");
        return AXIAM_ERR_AUTH;
    }
    cJSON *hjson = cJSON_ParseWithLength((const char *)hdr, hdr_len);
    free(hdr);
    if (!hjson) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_ALG);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token header");
        return AXIAM_ERR_AUTH;
    }
    const cJSON *alg = cJSON_GetObjectItemCaseSensitive(hjson, "alg");
    const cJSON *kid = cJSON_GetObjectItemCaseSensitive(hjson, "kid");
    const cJSON *typ = cJSON_GetObjectItemCaseSensitive(hjson, "typ");
    char *kid_copy = NULL;
    /* §10.1 rules 10 and 12, access-token path only (never the ID token or the logout token,
     * which share this function). Decided from the header BEFORE any key is consulted. A
     * `typ` that is present but not a string is not `at+jwt`; a header with no `typ` is not
     * refused by rule 10. */
    int access_hdr_ok = 1;
    if (axiam_access_rules_apply(flags)) {
        if (typ && !(cJSON_IsString(typ) && typ->valuestring &&
                     typ_is_access_token(typ->valuestring)))
            access_hdr_ok = 0;
        if (!(cJSON_IsString(kid) && kid->valuestring && kid->valuestring[0]))
            access_hdr_ok = 0;
    }
    size_t key_len = cJSON_IsString(alg) ? axiam_jws_alg_key_len(alg->valuestring) : 0;
    if (cJSON_IsString(kid) && kid->valuestring) kid_copy = axiam_strdup0(kid->valuestring);
    cJSON_Delete(hjson);
    if (!key_len) {
        free(kid_copy);
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_ALG);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "unsupported token alg (EdDSA and ES384 only)");
        return AXIAM_ERR_AUTH;
    }
    if (!access_hdr_ok) {
        free(kid_copy);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "not an access token (typ must be at+jwt and kid is required)");
        return AXIAM_ERR_AUTH;
    }

    axiam_error_kind_t kk = ensure_jwks(client, err);
    if (kk != AXIAM_OK) {
        free(kid_copy);
        /* §12.3 rule 3: a JWKS transport failure during the rule-2 re-fetch MAY
         * surface as `unknown_kid` rather than `invalid_signature`, and does —
         * "the key could not be established" is what both mean here. */
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_UNKNOWN_KID);
        return kk;
    }

    unsigned char pub[AXIAM_JWK_MAX_KEY_LEN];
    int have_key = lookup_key(client, kid_copy, pub, key_len, err);
    free(kid_copy);
    if (!have_key) {
        /* Covers "no kid in the header at all" as well as "no key matches it",
         * which §12.3 rule 3 folds into the one code deliberately. */
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_UNKNOWN_KID);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "no matching signing key");
        return AXIAM_ERR_AUTH;
    }

    /* Signing input = header_b64 "." payload_b64 (ASCII bytes of the token). */
    size_t signing_len = hlen + 1 + plen;

    size_t sig_len = 0;
    unsigned char *sig = axiam_jose_b64url_decode(sig_b64, slen, &sig_len);
    if (!sig) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_SIGNATURE);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed signature");
        return AXIAM_ERR_AUTH;
    }

    int verified = axiam_jws_verify(pub, key_len, token, signing_len, sig, sig_len);
    free(sig);

    if (!verified) {
        set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_SIGNATURE);
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "signature verification failed");
        return AXIAM_ERR_AUTH;
    }

    /* The payload is needed whenever the caller wants the claims OR a claim
     * policy is in force — decode it once. */
    char *claims = NULL;
    if (out_claims_json || flags) {
        size_t pdec_len = 0;
        unsigned char *pdec = axiam_jose_b64url_decode(dot1 + 1, plen, &pdec_len);
        if (pdec) {
            claims = malloc(pdec_len + 1);
            if (claims) {
                memcpy(claims, pdec, pdec_len);
                claims[pdec_len] = '\0';
            }
            free(pdec);
        }
        if (!claims && (flags || reason)) {
            /* Undecodable payload: fail closed, whether a §10.1 claim policy is
             * in force or a §12.4 caller is about to apply its own. */
            set_reason(reason, reason_cap, AXIAM_OIDC_REASON_INVALID_SIGNATURE);
            axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token claims");
            return AXIAM_ERR_AUTH;
        }
    }

    if (flags) {
        axiam_error_kind_t ck = check_claims(client, claims, flags, presented_thumbprint, err);
        if (ck != AXIAM_OK) {
            free(claims);
            return ck;
        }
    }

    if (out_claims_json) *out_claims_json = claims;
    else free(claims);
    return AXIAM_OK;
}

/* ------------------------------------------------------------------------
 * CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) tokens
 * (contract 1.15, RFC 8705 §3 / RFC 7800).
 *
 * A token carrying `cnf` is NOT a bearer token. Accepting one without proving
 * the caller holds the named key converts it straight back into one,
 * discarding the whole protection the operator turned on — which is why this
 * is a rule and not a recommendation.
 * ---------------------------------------------------------------------- */

/* Constant-time string comparison.
 *
 * The thumbprint is usually public — it derives from a certificate sent in the
 * clear during the handshake — so this is defence in depth. It matters most
 * for a self-signed client, where the registered thumbprint is the whole
 * credential. Length inequality short-circuits, leaking only the length; both
 * operands are fixed-length base64url SHA-256 digests when well-formed. */
static int ct_streq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++)
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

/*
 * The core of rule 9, operating on an ALREADY-PARSED claims object rather than
 * a JSON string — shared by the public string-taking
 * axiam_jwt_verify_certificate_binding() below and by check_claims(), which
 * already holds `root` from decoding the token and must not parse it twice.
 * Does NOT take ownership of `root` and does not delete it.
 */
static axiam_error_kind_t check_cnf_binding(const cJSON *root,
                                            const char *presented_thumbprint,
                                            axiam_error_t *err) {
    const cJSON *cnf = cJSON_GetObjectItemCaseSensitive(root, "cnf");
    if (!cnf || cJSON_IsNull(cnf)) {
        /* An ordinary bearer token. Accepted with or without a certificate —
         * rule 9 constrains tokens that CLAIM a constraint; it does not make
         * certificates mandatory, and treating it otherwise would break every
         * deployment that does not use mTLS. */
        return AXIAM_OK;
    }

    if (!cJSON_IsObject(cnf)) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "token cnf claim is malformed");
        return AXIAM_ERR_AUTH;
    }

    const cJSON *x5t = cJSON_GetObjectItemCaseSensitive(cnf, "x5t#S256");
    if (!cJSON_IsString(x5t) || !x5t->valuestring || !x5t->valuestring[0]) {
        /* A confirmation naming a method this SDK cannot check — a DPoP `jkt`,
         * say. That is an UNVERIFIABLE constraint, never NO constraint. Read
         * the other way, a sender-constrained token silently degrades to a
         * bearer token the day a newer AXIAM issues a confirmation this SDK
         * predates. Fail closed. */
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "token carries a cnf confirmation naming a method this "
                        "SDK cannot verify");
        return AXIAM_ERR_AUTH;
    }

    /* A `cnf` naming BOTH a certificate and a DPoP key is a CONJUNCTION
     * (contract 1.16): both constraints must hold. This SDK declines §21.7.2
     * proof verification, so it can establish one half and must not answer for
     * the whole — accepting on the certificate alone is exactly the "check
     * whichever we can" the rule forbids, and it would let a caller holding
     * the certificate but NOT the DPoP key through a door the operator bolted
     * twice. */
    const cJSON *jkt = cJSON_GetObjectItemCaseSensitive(cnf, "jkt");
    if (cJSON_IsString(jkt) && jkt->valuestring && jkt->valuestring[0]) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "token names both a certificate and a DPoP key; both "
                        "must hold, and this SDK cannot verify DPoP proofs "
                        "(CONTRACT.md §21.7.3)");
        return AXIAM_ERR_AUTH;
    }

    if (!presented_thumbprint || !presented_thumbprint[0]) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "token is certificate-bound but no client certificate "
                        "was presented");
        return AXIAM_ERR_AUTH;
    }

    if (!ct_streq(x5t->valuestring, presented_thumbprint)) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0,
                        "token is bound to a different client certificate than "
                        "the one presented");
        return AXIAM_ERR_AUTH;
    }
    return AXIAM_OK;
}

axiam_error_kind_t axiam_jwt_verify_certificate_binding(
    const char *claims_json, const char *presented_thumbprint,
    axiam_error_t *err) {
    if (!claims_json) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "no claims to check");
        return AXIAM_ERR_AUTH;
    }

    cJSON *root = cJSON_Parse(claims_json);
    if (!root) {
        axiam_error_set(err, AXIAM_ERR_AUTH, 0, "malformed token claims");
        return AXIAM_ERR_AUTH;
    }

    axiam_error_kind_t kind = check_cnf_binding(root, presented_thumbprint, err);
    cJSON_Delete(root);
    return kind;
}

/* Base64URL WITHOUT padding (RFC 4648 §5 alphabet, RFC 7515 §2 rules).
 *
 * Unpadded is not a style choice: RFC 7515 §2 defines base64url in JOSE as
 * omitting `=`, and a padded value will not compare equal to what AXIAM put in
 * the token. Written here rather than reused from oidc.c's PKCE helper, which
 * is `static` to that translation unit — duplicating twelve lines beats
 * widening an internal helper's linkage across the library.
 *
 * Specialised to a 32-byte SHA-256 digest — which encodes to exactly 43
 * characters — rather than written as a general encoder.
 *
 * That is deliberate. The only caller is the x5t#S256 thumbprint, so `len % 3
 * == 2` is invariant, and a general encoder's "one trailing byte" branch would
 * be PERMANENTLY unreachable: dead code that a branch-coverage gate correctly
 * declines to count as covered, and that no test could ever honestly reach.
 * Fixing the size removes every conditional from the hot loop as a bonus. */
#define THUMBPRINT_DIGEST_LEN 32u
#define THUMBPRINT_B64URL_LEN 43u

static char *thumbprint_b64url(const unsigned char digest[THUMBPRINT_DIGEST_LEN]) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    char *out = malloc(THUMBPRINT_B64URL_LEN + 1);
    if (!out) return NULL;

    size_t o = 0;
    /* 30 of the 32 bytes are ten whole 3-byte groups -> 40 characters. */
    for (size_t i = 0; i < 30; i += 3) {
        unsigned v = ((unsigned)digest[i] << 16) | ((unsigned)digest[i + 1] << 8) |
                     (unsigned)digest[i + 2];
        out[o++] = alphabet[(v >> 18) & 0x3f];
        out[o++] = alphabet[(v >> 12) & 0x3f];
        out[o++] = alphabet[(v >> 6) & 0x3f];
        out[o++] = alphabet[v & 0x3f];
    }
    /* The trailing 2 bytes -> 3 characters, and no '=' padding. */
    unsigned v = ((unsigned)digest[30] << 16) | ((unsigned)digest[31] << 8);
    out[o++] = alphabet[(v >> 18) & 0x3f];
    out[o++] = alphabet[(v >> 12) & 0x3f];
    out[o++] = alphabet[(v >> 6) & 0x3f];

    out[o] = '\0';
    return out;
}

char *axiam_certificate_thumbprint_s256(const unsigned char *der,
                                        size_t der_len) {
    if (!der) return NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return NULL;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, der, der_len) == 1 &&
             EVP_DigestFinal_ex(ctx, digest, &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || len != THUMBPRINT_DIGEST_LEN) return NULL;
    return thumbprint_b64url(digest);
}
