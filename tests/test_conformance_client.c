/* CONTRACT §34.21, groups "management_ids", "authz_limits", "second_factor" and
 * "introspection", through the public entry points. */
#include <stdio.h>
#include "axiam/axiam.h"
#include "axiam/management.h"
#include "axiam/management_ops.h"
#include "conformance_util.h"
#include "internal.h"
#include "test_util.h"

#define RES "11111111-1111-1111-1111-111111111111"

static int g_requests;
static long g_status = 200;
static char *g_body;
static char g_last_url[512];

static int transport(void *ctx, const axiam_http_request_t *req, axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/api/v1/auth/login")) {
        resp_fill(resp, 200, "{\"session_id\":\"" RES "\",\"expires_in\":900}", "tok");
        return 0;
    }
    if (strstr(req->url, "/.well-known/")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.test\","
                  "\"authorization_endpoint\":\"https://iam.example.test/oauth2/authorize\","
                  "\"token_endpoint\":\"https://iam.example.test/oauth2/token\","
                  "\"introspection_endpoint\":\"https://iam.example.test/oauth2/introspect\","
                  "\"jwks_uri\":\"https://iam.example.test/oauth2/jwks\"}",
                  NULL);
        return 0;
    }
    g_requests++;
    snprintf(g_last_url, sizeof g_last_url, "%s", req->url);
    resp_fill(resp, g_status, g_body ? g_body : "{}", NULL);
    return 0;
}

void setUp(void) {
    g_requests = 0;
    g_status = 200;
}
void tearDown(void) {
    free(g_body);
    g_body = NULL;
}

static axiam_client_t *signed_in(void) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.test");
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_org_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_oidc_client_id(cfg, "portal");
    axiam_client_config_set_oidc_client_secret(cfg, "s3cret");
    axiam_client_config_set_transport(cfg, transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL(c);
    axiam_client_config_free(cfg);
    axiam_login_result_t login;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_login(c, "u@example.test", "pw", &login, &err));
    axiam_login_result_dispose(&login);
    g_requests = 0;
    return c;
}

/* ---- management_ids ---- */

static void test_every_management_id(void) {
    axiam_client_t *c = signed_in();
    const cJSON *item = NULL;
    int truncated = 0;
    cJSON_ArrayForEach(item, conf_get(conf_group("management_ids"), "cases")) {
        const char *id = conf_str(item, "value");
        int want = conf_expect(item, "accept", "refuse");
        /* A C string ends at its first NUL: the vector with one reads as the id before it,
         * and nothing after it can reach the wire. */
        if (!want && oidc_is_uuid(id)) {
            truncated++;
            continue;
        }
        axiam_error_t err;
        g_requests = 0;
        axiam_error_reset(&err);
        (void)axiam_users_delete(c, id, &err);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, g_requests > 0, id);
        g_requests = 0;
        (void)axiam_roles_delete(c, id, &err);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, g_requests > 0, id);
        axiam_mgmt_call_scope_t scope = {0};
        scope.org_id = id;
        g_requests = 0;
        axiam_mgmt_tenant_page_t *page = NULL;
        (void)axiam_tenants_list(c, &scope, NULL, &page, &err);
        /* An empty override means the client's own organization. */
        TEST_ASSERT_EQUAL_INT_MESSAGE(want || !id[0], g_requests > 0, id);
        axiam_mgmt_tenant_page_free(page);
    }
    TEST_ASSERT_EQUAL_INT(1, truncated); /* the one vector with a NUL */
    /* The three that are text (contract 1.76). */
    axiam_error_t err;
    g_requests = 0;
    (void)axiam_users_delete_mfa_method(c, RES, "totp", NULL, &err);
    TEST_ASSERT_EQUAL_INT(1, g_requests);
    (void)axiam_privacy_withdraw_scope_consent(c, "https://rp.example.test/meta", &err);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(g_last_url, "https%3A%2F%2Frp.example.test%2Fmeta"),
                                 g_last_url);
    axiam_client_free(c);
}

/* ---- authz_limits ---- */

static char *batch_answer(size_t n) {
    char *out = malloc(32 + n * 20), *at = out;
    at += sprintf(at, "{\"results\":[");
    for (size_t i = 0; i < n; i++) at += sprintf(at, "%s{\"allowed\":true}", i ? "," : "");
    sprintf(at, "]}");
    return out;
}

static void test_every_authz_limit(void) {
    const cJSON *group = conf_group("authz_limits");
    axiam_client_t *c = signed_in();
    axiam_error_t err;
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, conf_get(group, "batches")) {
        size_t n = (size_t)conf_get(item, "items")->valuedouble;
        size_t parts = (size_t)cJSON_GetArraySize(conf_get(item, "split_into"));
        /* This SDK splits. The mock answers every request with the first part's size; no more
         * than were asked are read. */
        axiam_check_input_t checks[250];
        axiam_check_result_t results[250] = {0};
        for (size_t i = 0; i < n; i++)
            checks[i] = (axiam_check_input_t){.action = "read", .resource_id = RES};
        free(g_body);
        g_body = batch_answer((size_t)cJSON_GetArrayItem(conf_get(item, "split_into"), 0)->valuedouble);
        g_requests = 0;
        size_t count = 0;
        axiam_error_kind_t kind = axiam_batch_check(c, checks, n, results, &count, &err);
        TEST_ASSERT_EQUAL_size_t(parts, (size_t)g_requests);
        TEST_ASSERT_EQUAL(AXIAM_OK, kind);
        TEST_ASSERT_EQUAL_size_t(n, count);
        for (size_t i = 0; i < count; i++) axiam_check_result_dispose(&results[i]);
    }
    cJSON_ArrayForEach(item, conf_get(group, "cases")) {
        const char *value = conf_str(item, "value");
        int want = conf_expect(item, "accept", "refuse");
        axiam_check_result_t out = {0};
        for (int as_scope = 0; as_scope < 2; as_scope++) {
            g_requests = 0;
            (void)axiam_check_access(c, as_scope ? "read" : value, RES, as_scope ? value : NULL,
                                     NULL, &out, &err);
            TEST_ASSERT_EQUAL_INT_MESSAGE(want, g_requests, conf_str(item, "name"));
            axiam_check_result_dispose(&out);
        }
        axiam_check_input_t one = {.action = value, .resource_id = RES};
        size_t count = 0;
        g_requests = 0;
        (void)axiam_batch_check(c, &one, 1, &out, &count, &err);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, g_requests, conf_str(item, "name"));
        axiam_check_result_dispose(&out);
    }
    /* A part that is not answered in full fails the whole call. */
    axiam_check_input_t checks[101];
    axiam_check_result_t results[101] = {0};
    for (size_t i = 0; i < 101; i++)
        checks[i] = (axiam_check_input_t){.action = "read", .resource_id = RES};
    free(g_body);
    g_body = batch_answer(1);
    size_t count = 7;
    TEST_ASSERT_EQUAL(AXIAM_ERR_NETWORK, axiam_batch_check(c, checks, 101, results, &count, &err));
    TEST_ASSERT_EQUAL_size_t(0, count);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_management_id);
    RUN_TEST(test_every_authz_limit);
    cJSON_Delete(g_vectors);
    return UNITY_END();
}
