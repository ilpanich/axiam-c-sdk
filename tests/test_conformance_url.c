/* CONTRACT §34.21, group "url_policy" (§6, https only), against every option of this SDK that
 * takes an HTTP address: the client's base URL and the SSF receiver's jwks_uri and
 * discovery_url. Then a discovery document that names a cleartext endpoint. */
#include "axiam/axiam.h"
#include "axiam/ssf.h"
#include "conformance_util.h"
#include "test_util.h"

static int g_token_requests;

static int transport(void *ctx, const axiam_http_request_t *req, axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/.well-known/openid-configuration")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.test\","
                  "\"authorization_endpoint\":\"https://iam.example.test/oauth2/authorize\","
                  "\"token_endpoint\":\"http://iam.example.test/oauth2/token\","
                  "\"introspection_endpoint\":\"https://iam.example.test/oauth2/introspect\","
                  "\"jwks_uri\":\"https://iam.example.test/oauth2/jwks\"}",
                  NULL);
        return 0;
    }
    if (strstr(req->url, "/oauth2/token")) g_token_requests++;
    resp_fill(resp, 200, "{\"active\":false}", NULL);
    return 0;
}

void setUp(void) {}
void tearDown(void) {}

static axiam_client_t *make_client(const char *base_url) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base_url);
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_oidc_client_id(cfg, "portal");
    axiam_client_config_set_oidc_client_secret(cfg, "s3cret");
    axiam_client_config_set_transport(cfg, transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    return c;
}

static void test_every_url_policy_case(void) {
    axiam_client_t *anchor = make_client("https://iam.example.test");
    TEST_ASSERT_NOT_NULL(anchor);
    const cJSON *c = NULL;
    int wrong = 0;
    cJSON_ArrayForEach(c, conf_get(conf_group("url_policy"), "cases")) {
        const char *url = conf_str(c, "url");
        int want = conf_expect(c, "accept", "refuse");

        axiam_client_t *client = make_client(url);
        int got[3];
        got[0] = client != NULL;
        axiam_client_free(client);
        for (int option = 1; option < 3; option++) {
            axiam_ssf_receiver_config_t config = {0};
            config.issuer = "https://iam.example.test";
            config.audience = "https://receiver.example.test";
            if (option == 1) config.jwks_uri = url;
            else config.discovery_url = url;
            axiam_error_t err;
            axiam_ssf_receiver_t *r = axiam_ssf_receiver_new(anchor, &config, &err);
            got[option] = r != NULL;
            axiam_ssf_receiver_free(r);
        }
        for (int option = 0; option < 3; option++) {
            if (got[option] != want) {
                printf("url_policy fails: \"%s\" at option %d\n", url, option);
                wrong++;
            }
        }
    }
    TEST_ASSERT_EQUAL_INT(0, wrong);
    axiam_client_free(anchor);
}

static void test_a_cleartext_endpoint_of_discovery_gets_no_request(void) {
    axiam_client_t *c = make_client("https://iam.example.test");
    axiam_error_t err;
    axiam_error_reset(&err);
    axiam_oidc_token_set_t tokens;
    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_login_client_credentials(c, NULL, NULL, &tokens, &err));
    TEST_ASSERT_NOT_NULL(strstr(err.message, "token_endpoint"));
    TEST_ASSERT_EQUAL_INT(0, g_token_requests);
    axiam_oidc_token_set_dispose(&tokens);

    /* Each endpoint is judged by itself: the others go on. */
    axiam_introspection_result_t out;
    axiam_sensitive_t *token = axiam_sensitive_new("t");
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_introspect(c, token, NULL, NULL, &out, &err));
    axiam_introspection_result_dispose(&out);
    axiam_sensitive_free(token);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_url_policy_case);
    RUN_TEST(test_a_cleartext_endpoint_of_discovery_gets_no_request);
    cJSON_Delete(g_vectors);
    return UNITY_END();
}
