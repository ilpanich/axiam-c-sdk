/* CONTRACT §34.21, groups "jws" and "possession", through the public verification entry points:
 * axiam_jwt_verify(), axiam_oidc_exchange() (ID token), axiam_verify_logout_token(),
 * axiam_ssf_verify_set() and axiam_jwt_verify_with_evidence(). */
#include <openssl/evp.h>

#include "axiam/axiam.h"
#include "axiam/ssf.h"
#include "conformance_util.h"
#include "internal.h"
#include "jwt_fixture.h"
#include "test_util.h"

#define ISSUER "https://iam.example.test"

static char *g_jwks;
static char g_token_response[4096];

static int transport(void *ctx, const axiam_http_request_t *req, axiam_http_response_t *resp) {
    (void)ctx;
    const char *body = NULL;
    if (strstr(req->url, "/.well-known/openid-configuration"))
        body = "{\"issuer\":\"" ISSUER "\",\"authorization_endpoint\":\"" ISSUER
               "/oauth2/authorize\",\"token_endpoint\":\"" ISSUER
               "/oauth2/token\",\"jwks_uri\":\"" ISSUER "/oauth2/jwks\"}";
    else if (strstr(req->url, "/oauth2/jwks"))
        body = g_jwks;
    else if (strstr(req->url, "/oauth2/token"))
        body = g_token_response;
    resp_fill(resp, body ? 200 : 404, body ? body : "{}", NULL);
    return 0;
}

static long g_now;
static time_t clock_at(void *ctx) {
    (void)ctx;
    return (time_t)g_now;
}

void setUp(void) {}
void tearDown(void) {}

static axiam_client_t *make_client(const char *tenant, const char *issuer) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, ISSUER);
    axiam_client_config_set_tenant_id(cfg, tenant);
    axiam_client_config_set_transport(cfg, transport, NULL);
    axiam_client_config_set_expected_issuer(cfg, issuer);
    axiam_client_config_set_expected_audience(cfg, "axiam:user");
    axiam_client_config_set_oidc_client_id(cfg, "portal");
    axiam_client_config_set_oidc_client_secret(cfg, "s3cret");
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL(c);
    axiam_client_config_free(cfg);
    c->clock_fn = clock_at;
    c->claim_clock_fn = clock_at;
    return c;
}

static void set_jwks(const cJSON *jwks) {
    free(g_jwks);
    g_jwks = cJSON_PrintUnformatted(jwks);
}

static int verify_case(const cJSON *group, const cJSON *c) {
    const char *kind = conf_str(c, "kind");
    const char *token = conf_str(c, "token");
    const cJSON *aud = conf_get(group, "audience");
    set_jwks(conf_get(c, "jwks"));
    axiam_client_t *client = make_client(conf_str(group, "tenant_id"), conf_str(group, "issuer"));
    axiam_error_t err;
    axiam_error_reset(&err);
    axiam_error_kind_t got = AXIAM_ERR_NETWORK;
    if (strcmp(kind, "access_token") == 0) {
        TEST_ASSERT_EQUAL_STRING("axiam:user", conf_str(aud, "access_token"));
        got = axiam_jwt_verify(client, token, NULL, &err);
    } else if (strcmp(kind, "id_token") == 0) {
        snprintf(g_token_response, sizeof g_token_response,
                 "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":900,"
                 "\"id_token\":\"%s\"}",
                 token);
        axiam_sensitive_t *verifier = axiam_sensitive_new("v");
        axiam_oidc_exchange_params_t params = {0};
        params.code = "code";
        params.code_verifier = verifier;
        params.redirect_uri = "https://app.example.test/cb";
        params.nonce = conf_str(group, "nonce");
        axiam_oidc_token_set_t out;
        got = axiam_oidc_exchange(client, &params, &out, &err);
        axiam_oidc_token_set_dispose(&out);
        axiam_sensitive_free(verifier);
    } else if (strcmp(kind, "logout_token") == 0) {
        axiam_verified_logout_token_t out;
        got = axiam_verify_logout_token(client, token, &out, &err);
        axiam_verified_logout_token_dispose(&out);
    } else {
        TEST_ASSERT_EQUAL_STRING("set", kind);
        axiam_ssf_receiver_config_t config = {0};
        config.issuer = conf_str(group, "issuer");
        config.audience = conf_str(aud, "set");
        config.jwks_uri = ISSUER "/oauth2/jwks";
        axiam_ssf_receiver_t *receiver = axiam_ssf_receiver_new(client, &config, &err);
        TEST_ASSERT_NOT_NULL(receiver);
        axiam_security_event_t out;
        axiam_ssf_reason_t reason;
        got = axiam_ssf_verify_set(receiver, token, &out, &reason, &err);
        axiam_security_event_dispose(&out);
        axiam_ssf_receiver_free(receiver);
    }
    axiam_client_free(client);
    return got == AXIAM_OK;
}

static void test_every_jws_case(void) {
    const cJSON *group = conf_group("jws");
    g_now = (long)conf_get(group, "now")->valuedouble;
    const cJSON *c = NULL;
    int wrong = 0;
    cJSON_ArrayForEach(c, conf_get(group, "cases")) {
        int want = conf_expect(c, "accept", "refuse");
        if (verify_case(group, c) != want) {
            printf("jws case fails: %s\n", conf_str(c, "name"));
            wrong++;
        }
    }
    TEST_ASSERT_EQUAL_INT(0, wrong);
}

/* ---- possession (§10.3 rule 5), through the raw-token helper ---- */

static EVP_PKEY *g_key;

static char *b64(const char *s) { return jwt_b64url_encode((const unsigned char *)s, strlen(s)); }

/* A token carrying the verdict: a good signature for "valid", a damaged one for "invalid". */
static char *token_for(const cJSON *verdict) {
    cJSON *claims = cJSON_CreateObject();
    cJSON_AddStringToObject(claims, "iss", ISSUER);
    cJSON_AddStringToObject(claims, "sub", "user-1");
    cJSON_AddStringToObject(claims, "aud", "axiam:user");
    cJSON_AddStringToObject(claims, "tenant_id", AXIAM_TEST_TENANT_ID);
    cJSON_AddNumberToObject(claims, "exp", (double)g_now + 900);
    const cJSON *cnf = conf_get(verdict, "cnf");
    if (cnf) cJSON_AddItemToObject(claims, "cnf", cJSON_Duplicate(cnf, 1));
    char *json = cJSON_PrintUnformatted(claims);
    char *h = b64("{\"alg\":\"EdDSA\",\"typ\":\"at+jwt\",\"kid\":\"k\"}"), *p = b64(json);
    char input[2048], token[2304];
    snprintf(input, sizeof input, "%s.%s", h, p);
    unsigned char sig[64];
    size_t n = sizeof sig;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    TEST_ASSERT_EQUAL_INT(1, EVP_DigestSignInit(md, NULL, NULL, NULL, g_key));
    TEST_ASSERT_EQUAL_INT(
        1, EVP_DigestSign(md, sig, &n, (const unsigned char *)input, strlen(input)));
    EVP_MD_CTX_free(md);
    if (!cJSON_IsTrue(conf_get(verdict, "valid"))) sig[0] ^= 1;
    char *s = jwt_b64url_encode(sig, n);
    snprintf(token, sizeof token, "%s.%s", input, s);
    free(s);
    free(h);
    free(p);
    free(json);
    cJSON_Delete(claims);
    return strdup(token);
}

static void test_every_possession_case(void) {
    const cJSON *group = conf_group("possession");
    g_now = 1798761600;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    TEST_ASSERT_EQUAL_INT(1, EVP_PKEY_keygen_init(ctx));
    TEST_ASSERT_EQUAL_INT(1, EVP_PKEY_keygen(ctx, &g_key));
    EVP_PKEY_CTX_free(ctx);
    unsigned char pub[32];
    size_t pub_len = sizeof pub;
    EVP_PKEY_get_raw_public_key(g_key, pub, &pub_len);
    char *x = jwt_b64url_encode(pub, pub_len), jwks[256];
    snprintf(jwks, sizeof jwks,
             "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"k\",\"x\":\"%s\"}]}", x);
    free(x);
    free(g_jwks);
    g_jwks = strdup(jwks);

    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, conf_get(group, "cases")) {
        const char *name = conf_str(c, "name");
        int want = conf_expect(c, "accept", "refuse");
        const cJSON *verdict = conf_get(c, "verdict");
        const cJSON *cnf = conf_get(verdict, "cnf");
        /* The SDK verifies no DPoP proof (§21.7.3), so it refuses every key-bound token,
         * whatever a proof says: the cases that accept one by its `jkt` do not bind it. */
        if (want && conf_get(cnf, "jkt")) want = 0;
        axiam_client_t *client = make_client(AXIAM_TEST_TENANT_ID, ISSUER);
        /* No verdict is no token. */
        char *token = cJSON_IsObject(verdict) ? token_for(verdict) : NULL;
        axiam_error_t err;
        axiam_error_reset(&err);
        axiam_error_kind_t got = axiam_jwt_verify_with_evidence(
            client, token, conf_str(conf_get(c, "proofs"), "x5t#S256"), NULL, &err);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, got == AXIAM_OK, name);
        free(token);
        axiam_client_free(client);
    }
    EVP_PKEY_free(g_key);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_jws_case);
    RUN_TEST(test_every_possession_case);
    free(g_jwks);
    cJSON_Delete(g_vectors);
    return UNITY_END();
}
