/* CONTRACT.md §27.4 rule 3: an organization or tenant id taken from the session goes out only
 * under that session's credentials. The seam runs after the id was read and before the request
 * is made: no threads, no sleeps. The client is configured with slugs unless a test says so. */
#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_ops.h"
#include "internal.h"
#include "opaque_fake.h"
#include "test_util.h"

#define ID_A "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
#define ID_C "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
/* {"tenant_id":ID_x,"org_id":ID_x,"jti":"x"} */
#define JWT_A "h.eyJ0ZW5hbnRfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJvcmdfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJqdGkiOiJhIn0.s"
#define JWT_B "h.eyJ0ZW5hbnRfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJvcmdfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJqdGkiOiJiIn0.s"

fake_opaque_t g_fake_opaque;
static axiam_client_t *client;
static int managed, refreshes;
static char last_url[256], last_csrf[32];

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    memset(resp, 0, sizeof(*resp));
    if (strstr(req->url, "/auth/login")) {
        int b = strstr(req->body, "b@example") != NULL;
        resp_fill(resp, 200, "{\"session_id\":\"s\",\"user\":{\"id\":\"u\",\"tenant_id\":\"" ID_A "\"}}", b ? "csrf-b" : "csrf-a");
        resp->headers = axiam_kv_append(resp->headers, "Set-Cookie",
                                        b ? "axiam_access=" JWT_B "; Path=/"
                                          : "axiam_access=" JWT_A "; Path=/");
    } else if (strstr(req->url, "/auth/logout")) {
        resp_fill(resp, 204, NULL, NULL);
    } else if (strstr(req->url, "/auth/refresh")) {
        refreshes++;
        resp_fill(resp, 200, "{\"expires_in\":900}", "csrf-a2");
    } else if (strstr(req->url, "/opaque/register/start")) {
        managed++;
        resp_fill(resp, 200, "{\"opaque_session\":\"h\",\"registration_response\":\"72\","
                             "\"ksf\":\"argon2id\",\"memory_kib\":19456,"
                             "\"iterations\":2,\"parallelism\":1}", NULL);
    } else {
        const char *csrf = axiam_kv_get(req->headers, "X-CSRF-Token");
        managed++;
        snprintf(last_url, sizeof(last_url), "%s", req->url);
        snprintf(last_csrf, sizeof(last_csrf), "%s", csrf ? csrf : "");
        resp_fill(resp, 200, "{}", NULL);
    }
    return 0;
}

static void sign_in(const char *who) {
    axiam_login_result_t res;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_login(client, who, "pw", &res, &err));
    axiam_login_result_dispose(&res);
}

static void sign_in_b(void) {
    axiam_i_after_scope_id = NULL;
    sign_in("b@example.test");
}

static void sign_out(void) {
    axiam_error_t err;
    axiam_i_after_scope_id = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_logout(client, &err));
}

static void refresh(void) {
    axiam_error_t err;
    axiam_i_after_scope_id = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_refresh(client, &err));
}

static void new_client(const char *configured_id) {
    axiam_client_free(client);
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_org_slug(cfg, "org");
    if (configured_id) {
        axiam_client_config_set_tenant_id(cfg, configured_id);
        axiam_client_config_set_org_id(cfg, configured_id);
    }
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_error_t err;
    client = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL_MESSAGE(client, err.message);
    sign_in("a@example.test");
}

void setUp(void) {
    fake_opaque_install();
    managed = refreshes = 0;
    last_url[0] = last_csrf[0] = '\0';
    new_client(NULL);
}

void tearDown(void) {
    axiam_i_after_scope_id = NULL;
    axiam_client_free(client);
    client = NULL;
}

typedef axiam_error_kind_t (*call_fn)(const axiam_mgmt_call_scope_t *scope, axiam_error_t *err);

static axiam_error_kind_t org_read(const axiam_mgmt_call_scope_t *scope, axiam_error_t *err) {
    return axiam_email_config_delete_org(client, scope, err);
}

static axiam_error_kind_t tenant_write(const axiam_mgmt_call_scope_t *scope, axiam_error_t *err) {
    return axiam_email_config_delete_tenant(client, scope, err);
}

static axiam_error_kind_t org_export(const axiam_mgmt_call_scope_t *scope, axiam_error_t *err) {
    axiam_mgmt_bytes_t *out = NULL;
    axiam_error_kind_t k = axiam_tenants_export_audit(client, scope, ID_C, &out, err);
    axiam_mgmt_bytes_free(out);
    return k;
}

static axiam_error_kind_t org_walk(const axiam_mgmt_call_scope_t *scope, axiam_error_t *err) {
    axiam_mgmt_tenant_page_t *out = NULL;
    axiam_error_kind_t k = axiam_tenants_list_all(client, scope, NULL, &out, err);
    axiam_mgmt_tenant_page_free(out);
    return k;
}

static const call_fn CALLS[] = {org_read, tenant_write, org_export, org_walk};
#define CALL_COUNT (sizeof(CALLS) / sizeof(CALLS[0]))

static axiam_error_kind_t enrol_self(axiam_error_t *err) {
    axiam_opaque_enrollment_t e;
    axiam_error_kind_t k = axiam_opaque_enrollment_for_self(client, "pw", &e, err);
    axiam_opaque_enrollment_dispose(&e);
    return k;
}

/* §5.2.2: the body of this one names the principal's tenant, which only the session knows. */
static void test_the_own_enrolment_names_the_tenant_of_its_session_only(void) {
    void (*const changes[])(void) = {sign_in_b, sign_out, refresh};
    for (size_t i = 0; i < 3; i++) {
        axiam_error_t err;
        new_client(NULL);
        managed = 0;
        axiam_i_after_scope_id = changes[i];
        TEST_ASSERT_EQUAL_INT(i < 2 ? AXIAM_ERR_AUTH : AXIAM_OK, enrol_self(&err));
        TEST_ASSERT_NULL(axiam_i_after_scope_id);
        TEST_ASSERT_EQUAL_INT(i < 2 ? 0 : 1, managed);
    }
}

static void refused_after(void (*change)(void)) {
    for (size_t i = 0; i < CALL_COUNT; i++) {
        axiam_error_t err;
        new_client(NULL);
        axiam_i_after_scope_id = change;
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, CALLS[i](NULL, &err));
        TEST_ASSERT_NULL_MESSAGE(axiam_i_after_scope_id, "the session did not change");
        TEST_ASSERT_EQUAL_INT(0, managed);
        TEST_ASSERT_EQUAL_INT(0, refreshes);
    }
}

static void test_an_id_is_not_sent_after_another_sign_in(void) { refused_after(sign_in_b); }
static void test_an_id_is_not_sent_after_a_logout(void) { refused_after(sign_out); }

static void logout_then_sign_in_b(void) {
    sign_out();
    sign_in_b();
}
static void test_an_id_is_not_sent_after_a_logout_and_a_sign_in(void) {
    refused_after(logout_then_sign_in_b);
}

static void test_a_refresh_of_the_same_session_is_no_change(void) {
    for (size_t i = 0; i < CALL_COUNT; i++) {
        axiam_error_t err;
        managed = 0;
        new_client(NULL);
        axiam_i_after_scope_id = refresh;
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, CALLS[i](NULL, &err));
        TEST_ASSERT_TRUE(managed >= 1);
        TEST_ASSERT_NOT_NULL(strstr(last_url, ID_A));
        TEST_ASSERT_EQUAL_STRING("csrf-a2", last_csrf);
    }
    TEST_ASSERT_EQUAL_INT((int)CALL_COUNT, refreshes);
}

/* A walk is pinned to its session whatever its ids are (§9 rule 10), so it is left out. */
static void sent_with(const char *configured_id, const axiam_mgmt_call_scope_t *scope) {
    for (size_t i = 0; i < CALL_COUNT; i++) {
        axiam_error_t err;
        if (CALLS[i] == org_walk) continue;
        managed = 0;
        new_client(configured_id);
        axiam_i_after_scope_id = sign_in_b;
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, CALLS[i](scope, &err));
        TEST_ASSERT_NULL(axiam_i_after_scope_id);
        TEST_ASSERT_EQUAL_INT(1, managed);
        TEST_ASSERT_NOT_NULL(strstr(last_url, ID_C));
        TEST_ASSERT_EQUAL_STRING("csrf-b", last_csrf);
    }
}

static void test_an_id_of_the_scope_or_the_configuration_follows_the_session(void) {
    axiam_mgmt_call_scope_t scope = {0};
    scope.org_id = ID_C;
    scope.tenant_id = ID_C;
    sent_with(NULL, &scope);
    sent_with(ID_C, NULL);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_an_id_is_not_sent_after_another_sign_in);
    RUN_TEST(test_an_id_is_not_sent_after_a_logout);
    RUN_TEST(test_an_id_is_not_sent_after_a_logout_and_a_sign_in);
    RUN_TEST(test_a_refresh_of_the_same_session_is_no_change);
    RUN_TEST(test_the_own_enrolment_names_the_tenant_of_its_session_only);
    RUN_TEST(test_an_id_of_the_scope_or_the_configuration_follows_the_session);
    return UNITY_END();
}
