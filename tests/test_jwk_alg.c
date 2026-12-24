/*
 * Contract 1.75, group B (§12.4 rule 1 a-e, CA-07): the matching JWK decides the algorithm, on
 * the path access tokens, ID tokens and logout tokens share. The Security Event Token path has
 * its own cases in test_ssf_receiver.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "jwt_fixture.h"
#include "test_util.h"

static char *g_jwks;
static char *g_token;
static int g_jwks_fetches;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/oauth2/jwks")) {
        g_jwks_fetches++;
        resp_fill(resp, 200, g_jwks, NULL);
    } else {
        resp_fill(resp, 404, NULL, NULL);
    }
    return 0;
}

void setUp(void) {
    char payload[256];
    g_jwks_fetches = 0;
    TEST_ASSERT_EQUAL_INT(0, jwt_make("k1", test_claims(payload, sizeof(payload), "u", NULL),
                                      &g_token, &g_jwks));
}
void tearDown(void) {
    free(g_jwks);
    free(g_token);
}

/* Replace the first `from` in the served JWKS with `to`. */
static void edit_jwks(const char *from, const char *to) {
    char *at = strstr(g_jwks, from);
    TEST_ASSERT_NOT_NULL(at);
    size_t n = strlen(g_jwks) + strlen(to) + 1;
    char *out = malloc(n);
    snprintf(out, n, "%.*s%s%s", (int)(at - g_jwks), g_jwks, to, at + strlen(from));
    free(g_jwks);
    g_jwks = out;
}

static axiam_error_kind_t verify(const char *token) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    axiam_error_kind_t kind = axiam_jwt_verify(c, token, NULL, &err);
    axiam_client_free(c);
    return kind;
}

static void expect_no_usable_key(const char *alg) {
    char to[64];
    snprintf(to, sizeof(to), "\"alg\":%s,", alg);
    edit_jwks("\"alg\":\"EdDSA\",", to);
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_ERR_AUTH, verify(g_token), alg);
}

static void test_a_key_naming_es256_verifies_nothing(void) { expect_no_usable_key("\"ES256\""); }
static void test_a_key_with_an_empty_alg_verifies_nothing(void) { expect_no_usable_key("\"\""); }
static void test_a_key_with_a_null_alg_verifies_nothing(void) { expect_no_usable_key("null"); }
static void test_a_key_with_a_numeric_alg_verifies_nothing(void) { expect_no_usable_key("7"); }

static void test_a_key_without_alg_verifies(void) {
    edit_jwks("\"alg\":\"EdDSA\",", "");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, verify(g_token));
}

static void test_an_unknown_key_type_beside_it_does_not_break_the_set(void) {
    edit_jwks("[", "[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"kid\":\"pq\",\"pub\":\"AAAA\"},");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, verify(g_token));

    char *token = NULL, *jwks = NULL;
    TEST_ASSERT_EQUAL_INT(0, jwt_make_confused("pq", "ML-DSA-65", "{\"sub\":\"u\"}", &token, &jwks));
    free(jwks);
    g_jwks_fetches = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, verify(token));
    TEST_ASSERT_EQUAL_INT(0, g_jwks_fetches);
    free(token);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_key_naming_es256_verifies_nothing);
    RUN_TEST(test_a_key_with_an_empty_alg_verifies_nothing);
    RUN_TEST(test_a_key_with_a_null_alg_verifies_nothing);
    RUN_TEST(test_a_key_with_a_numeric_alg_verifies_nothing);
    RUN_TEST(test_a_key_without_alg_verifies);
    RUN_TEST(test_an_unknown_key_type_beside_it_does_not_break_the_set);
    return UNITY_END();
}
