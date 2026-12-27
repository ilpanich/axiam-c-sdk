#include "jwt_fixture.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

static const char B64URL[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

char *jwt_b64url_encode(const unsigned char *data, size_t len) {
    size_t out_cap = 4 * ((len + 2) / 3) + 1;
    char *out = malloc(out_cap);
    if (!out) return NULL;
    size_t o = 0, i = 0;
    while (i + 3 <= len) {
        unsigned v = (unsigned)data[i] << 16 | (unsigned)data[i + 1] << 8 | data[i + 2];
        out[o++] = B64URL[(v >> 18) & 0x3f];
        out[o++] = B64URL[(v >> 12) & 0x3f];
        out[o++] = B64URL[(v >> 6) & 0x3f];
        out[o++] = B64URL[v & 0x3f];
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        unsigned v = (unsigned)data[i] << 16;
        out[o++] = B64URL[(v >> 18) & 0x3f];
        out[o++] = B64URL[(v >> 12) & 0x3f];
    } else if (rem == 2) {
        unsigned v = (unsigned)data[i] << 16 | (unsigned)data[i + 1] << 8;
        out[o++] = B64URL[(v >> 18) & 0x3f];
        out[o++] = B64URL[(v >> 12) & 0x3f];
        out[o++] = B64URL[(v >> 6) & 0x3f];
    }
    out[o] = '\0';
    return out;
}

static char *concat3(const char *a, const char *b, const char *c) {
    size_t n = strlen(a) + strlen(b) + strlen(c) + 1;
    char *s = malloc(n);
    if (s) snprintf(s, n, "%s%s%s", a, b, c);
    return s;
}

/* Shared minting core. `alg` goes into the header verbatim; the signature is
 * chosen from it (see jwt_make_confused in the header for the rationale). */
/* One signing key for the whole process, once jwt_keep_key() was called. */
static int g_keep;
static EVP_PKEY *g_kept;

static int jwt_make_full(const char *kid_header, const char *jwks_kid, const char *typ,
                         const char *alg, const char *payload_json, int decoy_first,
                         char **out_token, char **out_jwks) {
    const char *kid = jwks_kid;
    int rc = -1;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    char *hdr_b64 = NULL, *pl_b64 = NULL, *sig_b64 = NULL, *x_b64 = NULL;
    char *signing_input = NULL, *token = NULL, *jwks = NULL, *decoy_json = NULL;

    if (g_keep && g_kept) {
        if (!EVP_PKEY_up_ref(g_kept)) goto done;
        pkey = g_kept;
    } else {
        if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
            EVP_PKEY_keygen(pctx, &pkey) <= 0)
            goto done;
        if (g_keep && EVP_PKEY_up_ref(pkey)) g_kept = pkey;
    }

    unsigned char pub[32];
    size_t publen = sizeof(pub);
    if (EVP_PKEY_get_raw_public_key(pkey, pub, &publen) <= 0 || publen != 32)
        goto done;
    x_b64 = jwt_b64url_encode(pub, 32);

    /* `typ` and `kid` are individually omittable: CONTRACT 10.1 rules 10 and 12 are about
     * exactly those two header members being absent or wrong. */
    char header[256];
    {
        size_t n = 0;
        if (!test_appendf(header, sizeof(header), &n, "{\"alg\":\"%s\"", alg) ||
            (typ && !test_appendf(header, sizeof(header), &n, ",\"typ\":\"%s\"", typ)) ||
            (kid_header &&
             !test_appendf(header, sizeof(header), &n, ",\"kid\":\"%s\"", kid_header)) ||
            !test_appendf(header, sizeof(header), &n, "}"))
            goto done;
    }
    hdr_b64 = jwt_b64url_encode((const unsigned char *)header, strlen(header));
    pl_b64 = jwt_b64url_encode((const unsigned char *)payload_json, strlen(payload_json));
    if (!hdr_b64 || !pl_b64 || !x_b64) goto done;

    signing_input = concat3(hdr_b64, ".", pl_b64);
    if (!signing_input) goto done;

    if (strcmp(alg, "none") == 0) {
        sig_b64 = jwt_b64url_encode((const unsigned char *)"", 0);
    } else if (strcmp(alg, "HS256") == 0) {
        unsigned char mac[EVP_MAX_MD_SIZE];
        unsigned int maclen = 0;
        if (!HMAC(EVP_sha256(), pub, (int)publen,
                  (const unsigned char *)signing_input, strlen(signing_input),
                  mac, &maclen))
            goto done;
        sig_b64 = jwt_b64url_encode(mac, maclen);
    } else {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        size_t siglen = 0;
        unsigned char *sig = NULL;
        if (!md ||
            EVP_DigestSignInit(md, NULL, NULL, NULL, pkey) <= 0 ||
            EVP_DigestSign(md, NULL, &siglen, (const unsigned char *)signing_input,
                           strlen(signing_input)) <= 0) {
            if (md) EVP_MD_CTX_free(md);
            goto done;
        }
        sig = malloc(siglen);
        if (!sig || EVP_DigestSign(md, sig, &siglen,
                                   (const unsigned char *)signing_input,
                                   strlen(signing_input)) <= 0) {
            EVP_MD_CTX_free(md);
            free(sig);
            goto done;
        }
        EVP_MD_CTX_free(md);
        sig_b64 = jwt_b64url_encode(sig, siglen);
        free(sig);
    }
    if (!sig_b64) goto done;

    token = concat3(signing_input, ".", sig_b64);
    if (!token) goto done;

    if (decoy_first) {
        /* A rotation: a second, unrelated Ed25519 key published BEFORE the signing key. */
        EVP_PKEY *other = NULL;
        EVP_PKEY_CTX *octx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
        unsigned char opub[32];
        size_t oplen = sizeof(opub);
        int ok = octx && EVP_PKEY_keygen_init(octx) > 0 && EVP_PKEY_keygen(octx, &other) > 0 &&
                 EVP_PKEY_get_raw_public_key(other, opub, &oplen) > 0 && oplen == 32;
        EVP_PKEY_free(other);
        EVP_PKEY_CTX_free(octx);
        if (!ok) goto done;
        char *ox = jwt_b64url_encode(opub, 32);
        if (!ox) goto done;
        size_t dn = strlen(ox) + 256;
        decoy_json = malloc(dn);
        if (decoy_json)
            snprintf(decoy_json, dn,
                     "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\","
                     "\"use\":\"sig\",\"kid\":\"rotated-out\",\"x\":\"%s\"},", ox);
        free(ox);
        if (!decoy_json) goto done;
    }
    {
        size_t jn = strlen(x_b64) + strlen(kid) + (decoy_json ? strlen(decoy_json) : 0) + 256;
        jwks = malloc(jn);
        if (!jwks) goto done;
        snprintf(jwks, jn,
                 "{\"keys\":[%s{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\","
                 "\"use\":\"sig\",\"kid\":\"%s\",\"x\":\"%s\"}]}",
                 decoy_json ? decoy_json : "", kid, x_b64);
    }

    *out_token = token;
    *out_jwks = jwks;
    token = NULL;
    jwks = NULL;
    rc = 0;

done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    free(hdr_b64);
    free(pl_b64);
    free(sig_b64);
    free(x_b64);
    free(signing_input);
    free(token);
    free(jwks);
    free(decoy_json);
    return rc;
}

int jwt_make_confused(const char *kid, const char *alg, const char *payload_json,
                      char **out_token, char **out_jwks) {
    return jwt_make_full(kid, kid, "JWT", alg, payload_json, 0, out_token, out_jwks);
}

int jwt_make_hdr(const char *kid_header, const char *typ, const char *payload_json,
                 char **out_token, char **out_jwks) {
    return jwt_make_full(kid_header, "k1", typ, "EdDSA", payload_json, 0, out_token, out_jwks);
}

int jwt_make_rotation(const char *kid_header, const char *signing_kid, const char *typ,
                      const char *payload_json, char **out_token, char **out_jwks) {
    return jwt_make_full(kid_header, signing_kid, typ, "EdDSA", payload_json, 1, out_token,
                         out_jwks);
}

/* An access token as the server mints it from 1.67 on: `typ: at+jwt` (RFC 9068) and a `kid`. */
int jwt_make(const char *kid, const char *payload_json,
             char **out_token, char **out_jwks) {
    return jwt_make_full(kid, kid, "at+jwt", "EdDSA", payload_json, 0, out_token, out_jwks);
}

void jwt_keep_key(void) { g_keep = 1; }
