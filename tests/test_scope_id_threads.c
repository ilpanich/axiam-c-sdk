/* One client, several threads (client.h): management calls that take their organization and
 * tenant id from the sign-in, while other threads sign in and out. The client is configured with
 * slugs, so the sign-in is the only source of the ids. CI runs this suite under ThreadSanitizer
 * and under AddressSanitizer as well. */
#include <pthread.h>
#include <stdatomic.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_ops.h"
#include "internal.h"
#include "test_util.h"

#define TENANT_A "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
#define TENANT_B "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
#define RESOURCE "44444444-4444-4444-4444-444444444444"
/* {"tenant_id":TENANT_x,"org_id":TENANT_x,"jti":"x"} */
#define JWT_A "h.eyJ0ZW5hbnRfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJvcmdfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJqdGkiOiJhIn0.s"
#define JWT_B "h.eyJ0ZW5hbnRfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJvcmdfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJqdGkiOiJiIn0.s"

#define ROUNDS 300

static axiam_client_t *client;
static atomic_int wrong_paths, scoped_calls, done, requests;

/* Whether the id after `marker` in `url` is one a sign-in named; 1 when there is no such id. */
static int names_an_account(const char *url, const char *marker) {
    const char *at = strstr(url, marker);
    if (!at) return 1;
    at += strlen(marker);
    atomic_fetch_add(&scoped_calls, 1);
    return at[36] == '/' && (strncmp(at, TENANT_A, 36) == 0 || strncmp(at, TENANT_B, 36) == 0);
}

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    memset(resp, 0, sizeof(*resp));
    if (!names_an_account(req->url, "/tenants/") || !names_an_account(req->url, "/organizations/"))
        atomic_fetch_add(&wrong_paths, 1);
    if (strstr(req->url, "/auth/login")) {
        int b = strstr(req->body, "b@example") != NULL;
        resp_fill(resp, 200, "{\"session_id\":\"s\",\"user\":{\"id\":\"u\"}}", b ? "csrf-b" : "csrf-a");
        resp->headers = axiam_kv_append(resp->headers, "Set-Cookie",
                                        b ? "axiam_access=" JWT_B "; Path=/"
                                          : "axiam_access=" JWT_A "; Path=/");
    } else if (strstr(req->url, "/auth/logout")) {
        resp_fill(resp, 204, NULL, NULL);
    } else if (strstr(req->url, "/oauth2/revocations")) {
        resp_fill(resp, 200, "{\"alg\":\"SHA-256\",\"ttl\":900,\"revoked\":[]}", NULL);
    } else if (atomic_fetch_add(&requests, 1) % 16 == 0) {
        resp_fill(resp, 503, NULL, NULL); /* the retry and its jitter */
    } else {
        resp_fill(resp, 200, "{\"allowed\":true,\"expires_in\":900}", "csrf-new");
    }
    return 0;
}

static void sign_in(const char *who) {
    axiam_login_result_t res;
    axiam_error_t err;
    (void)axiam_login(client, who, "pw", &res, &err);
    axiam_login_result_dispose(&res);
}

static void sign_out(void) {
    axiam_error_t err;
    (void)axiam_logout(client, &err);
}

static void no_sleep(void *ctx, long ms) {
    (void)ctx;
    (void)ms;
}

void setUp(void) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_org_slug(cfg, "org");
    axiam_client_config_set_decision_memo_ttl(cfg, 5000);
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_error_t err;
    client = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL_MESSAGE(client, err.message);
    client->sleep_fn = no_sleep;
    wrong_paths = scoped_calls = done = 0;
}

void tearDown(void) {
    axiam_client_free(client);
    client = NULL;
}

/* management.h: the pointer stays valid until the client is freed. */
static void test_a_resolved_id_outlives_the_session_it_came_from(void) {
    sign_in("a@example.test");
    const char *tenant = axiam_mgmt_resolved_tenant_id(client, NULL);
    const char *org = axiam_mgmt_resolved_org_id(client, NULL);
    TEST_ASSERT_EQUAL_STRING(TENANT_A, tenant);
    sign_in("b@example.test");
    TEST_ASSERT_EQUAL_STRING(TENANT_B, axiam_mgmt_resolved_tenant_id(client, NULL));
    sign_out();
    TEST_ASSERT_NULL(axiam_mgmt_resolved_tenant_id(client, NULL));
    TEST_ASSERT_NULL(axiam_mgmt_resolved_org_id(client, NULL));
    TEST_ASSERT_EQUAL_STRING(TENANT_A, tenant);
    TEST_ASSERT_EQUAL_STRING(TENANT_A, org);
    /* Signing in again with the same ids keeps no second copy. */
    sign_in("a@example.test");
    TEST_ASSERT_EQUAL_PTR(tenant, axiam_mgmt_resolved_tenant_id(client, NULL));
}

static void *manage(void *arg) {
    (void)arg;
    while (!atomic_load(&done)) {
        axiam_error_t err;
        (void)axiam_email_config_get_tenant(client, NULL, NULL, &err);
        (void)axiam_email_config_get_org(client, NULL, NULL, &err);
    }
    return NULL;
}

/* What else an application does with a shared client. */
static void *use(void *arg) {
    (void)arg;
    while (!atomic_load(&done)) {
        axiam_error_t err;
        axiam_check_result_t res;
        (void)axiam_check_access(client, "read", RESOURCE, NULL, NULL, &res, &err);
        axiam_check_result_dispose(&res);
        (void)axiam_refresh(client, &err);
        (void)axiam_client_refresh_count(client);
        (void)axiam_client_set_acting_tenant(client, RESOURCE, &err);
        axiam_client_clear_acting_tenant(client);
        (void)axiam_revocation_is_revoked(client, "session");
    }
    return NULL;
}

static void test_management_calls_while_others_sign_in_and_out(void) {
    TEST_ASSERT_EQUAL_INT(0, axiam_client_enable_revocation_feed(client, 1));
    sign_in("a@example.test");
    pthread_t threads[4];
    for (int i = 0; i < 4; i++)
        TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[i], NULL, i < 2 ? manage : use, NULL));
    for (int i = 0; i < ROUNDS || atomic_load(&scoped_calls) < ROUNDS; i++) {
        sign_in(i % 2 ? "a@example.test" : "b@example.test");
        if (i % 3 == 0) sign_out();
    }
    atomic_store(&done, 1);
    for (int i = 0; i < 4; i++) pthread_join(threads[i], NULL);
    TEST_ASSERT_EQUAL_INT(0, atomic_load(&wrong_paths));
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_resolved_id_outlives_the_session_it_came_from);
    RUN_TEST(test_management_calls_while_others_sign_in_and_out);
    return UNITY_END();
}
