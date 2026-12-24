/*
 * CONTRACT.md §3a (N12, contract 1.68) — the inbound double-submit CSRF check in the
 * framework-agnostic guard. N20.
 *
 * test_old_entry_points_refuse_a_cookie_credential is the validation test: on the unfixed guard
 * a cookie-sourced credential was admitted by entry points that cannot tell whether the request
 * is state-changing (observed: 200). The rest is the §3a rule 4 four-case vector per guard.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "jwt_fixture.h"
#include "test_util.h"

static int authz_checks;
static char *g_token;
static char *g_jwks;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/oauth2/jwks")) { resp_fill(resp, 200, g_jwks, NULL); return 0; }
    if (strstr(req->url, "/authz/check")) {
        authz_checks++;
        resp_fill(resp, 200, "{\"allowed\":true}", NULL);
        return 0;
    }
    resp_fill(resp, 404, NULL, NULL);
    return 0;
}

static axiam_client_t *make_client(void) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_error_t err;
    axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_guard_init(c, NULL);
    axiam_client_config_free(cfg);
    return c;
}

void setUp(void) {
    char payload[256];
    authz_checks = 0;
    jwt_make("k1", test_claims(payload, sizeof(payload), "user-9", ",\"roles\":[\"admin\"]"),
             &g_token, &g_jwks);
}
void tearDown(void) { free(g_token); free(g_jwks); g_token = g_jwks = NULL; }

static axiam_headers_t *cookie_headers(const char *csrf_cookie, const char *csrf_header) {
    char v[2048];
    if (csrf_cookie) snprintf(v, sizeof v, "axiam_access=%s; axiam_csrf=%s", g_token, csrf_cookie);
    else snprintf(v, sizeof v, "axiam_access=%s", g_token);
    axiam_headers_t *h = axiam_kv_append(NULL, "Cookie", v);
    if (csrf_header) h = axiam_kv_append(h, "X-CSRF-Token", csrf_header);
    return h;
}

static void test_old_entry_points_refuse_a_cookie_credential(void) {
    axiam_client_t *c = make_client();
    const char *roles[] = {"admin"};
    axiam_headers_t *h = cookie_headers("x", NULL);
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_GUARD_ALLOW, axiam_require_auth(c, h));
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_GUARD_ALLOW, axiam_require_role(c, h, roles, 1));
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_GUARD_ALLOW,
        axiam_require_access(c, h, "a", "44444444-4444-4444-4444-444444444444", NULL));
    TEST_ASSERT_EQUAL_INT(0, authz_checks);
    axiam_kv_free(h);
    axiam_client_free(c);
}


static axiam_headers_t *bearer_headers(void) {
    char v[2048];
    snprintf(v, sizeof v, "Bearer %s", g_token);
    return axiam_kv_append(NULL, "Authorization", v);
}

#define RES "44444444-4444-4444-4444-444444444444"

/* The four-case vector of §3a rule 4, once per guard. `run` invokes one guard. */
typedef axiam_guard_status_t (*guard_fn)(axiam_client_t *, const char *, const axiam_headers_t *);

static axiam_guard_status_t g_auth(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    return axiam_require_auth_ex(c, m, h);
}
static axiam_guard_status_t g_role(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    const char *roles[] = {"admin"};
    return axiam_require_role_ex(c, m, h, roles, 1);
}
static axiam_guard_status_t g_access(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    return axiam_require_access_ex(c, m, h, "a", RES, NULL);
}
static axiam_guard_status_t g_uma(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    return axiam_require_access_uma_ex(c, m, h, "a", RES, NULL, NULL, NULL);
}
static axiam_guard_status_t g_auth_mcp(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    return axiam_require_auth_mcp_ex(c, m, h, NULL);
}
static axiam_guard_status_t g_access_mcp(axiam_client_t *c, const char *m, const axiam_headers_t *h) {
    return axiam_require_access_mcp_ex(c, m, h, "a", RES, NULL, NULL);
}

static void four_case(guard_fn g) {
    axiam_client_t *c = make_client();
    axiam_headers_t *h;

    /* 1. POST, cookie, axiam_csrf=x, no X-CSRF-Token -> 403, and no authz call. */
    authz_checks = 0;
    h = cookie_headers("x", NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "POST", h));
    TEST_ASSERT_EQUAL_INT(0, authz_checks);
    axiam_kv_free(h);
    /* 1b. mismatching header -> 403. */
    h = cookie_headers("x", "y");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "POST", h));
    axiam_kv_free(h);
    /* 1c. header present, but no axiam_csrf cookie at all -> 403. */
    h = cookie_headers(NULL, "x");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "DELETE", h));
    axiam_kv_free(h);
    /* 2. same, with X-CSRF-Token: x -> admitted. */
    h = cookie_headers("x", "x");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, g(c, "POST", h));
    axiam_kv_free(h);
    /* 3. Bearer with no CSRF material -> admitted (the Bearer exemption). */
    h = bearer_headers();
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, g(c, "POST", h));
    axiam_kv_free(h);
    /* 4. GET, HEAD, OPTIONS (exact, upper case) with the cookie and no header -> admitted. */
    h = cookie_headers("x", NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, g(c, "GET", h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, g(c, "HEAD", h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, g(c, "OPTIONS", h));
    /* Case-sensitive: "get" and a dotless-i "OPT\xC4\xB1ONS" are not safe methods (N-a). */
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "get", h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "Head", h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "OPT\xC4\xB1ONS", h));
    /* Unknown method: refused, never guessed safe. */
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, NULL, h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, g(c, "", h));
    axiam_kv_free(h);
    axiam_client_free(c);
}

static void test_four_case_require_auth(void)        { four_case(g_auth); }
static void test_four_case_require_role(void)        { four_case(g_role); }
static void test_four_case_require_access(void)      { four_case(g_access); }
static void test_four_case_require_access_uma(void)  { four_case(g_uma); }
static void test_four_case_require_auth_mcp(void)    { four_case(g_auth_mcp); }
static void test_four_case_require_access_mcp(void)  { four_case(g_access_mcp); }

/* The old entry points refuse the cookie but keep admitting Bearer. */
static void test_old_entry_points_still_admit_bearer(void) {
    axiam_client_t *c = make_client();
    const char *roles[] = {"admin"};
    axiam_headers_t *h = bearer_headers();
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, axiam_require_auth(c, h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, axiam_require_role(c, h, roles, 1));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, axiam_require_access(c, h, "a", RES, NULL));
    axiam_kv_free(h);
    axiam_client_free(c);
}

/* The AXIAM_REQUIRE_*_EX macros take the method: a cookie session passes with a matching CSRF
 * header, and the method-less macros still refuse it (N-b). */
static void test_ex_macros_compile_and_work_for_cookie_sessions(void) {
    axiam_client_t *c = make_client();
    const char *roles[] = {"admin"};
    axiam_headers_t *h = cookie_headers("x", "x");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, AXIAM_REQUIRE_AUTH_EX(c, "POST", h));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, AXIAM_REQUIRE_ROLE_EX(c, "POST", h, roles, 1));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_ALLOW, AXIAM_REQUIRE_ACCESS_EX(c, "POST", h, "a", RES, NULL));
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, AXIAM_REQUIRE_AUTH(c, h));
    axiam_kv_free(h);
    h = cookie_headers("x", NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, AXIAM_REQUIRE_AUTH_EX(c, "POST", h));
    axiam_kv_free(h);
    axiam_client_free(c);
}

/* Cookie names match exactly: neither axiam_access nor axiam_csrf is found as a suffix. */
static void test_cookie_names_match_exactly(void) {
    axiam_client_t *c = make_client();
    char v[2048];
    snprintf(v, sizeof v, "x_axiam_access=%s", g_token);
    axiam_headers_t *h = axiam_kv_append(NULL, "Cookie", v);
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_UNAUTHENTICATED, axiam_require_auth_ex(c, "GET", h));
    axiam_kv_free(h);
    /* A decoy x_axiam_csrf=x does not satisfy the double submit. */
    snprintf(v, sizeof v, "axiam_access=%s; x_axiam_csrf=x", g_token);
    h = axiam_kv_append(NULL, "Cookie", v);
    h = axiam_kv_append(h, "X-CSRF-Token", "x");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, axiam_require_auth_ex(c, "POST", h));
    axiam_kv_free(h);
    /* Empty axiam_csrf cookie and empty header never match. */
    snprintf(v, sizeof v, "axiam_access=%s; axiam_csrf=", g_token);
    h = axiam_kv_append(NULL, "Cookie", v);
    h = axiam_kv_append(h, "X-CSRF-Token", "");
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_DENIED, axiam_require_auth_ex(c, "POST", h));
    axiam_kv_free(h);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_old_entry_points_refuse_a_cookie_credential);
    RUN_TEST(test_four_case_require_auth);
    RUN_TEST(test_four_case_require_role);
    RUN_TEST(test_four_case_require_access);
    RUN_TEST(test_four_case_require_access_uma);
    RUN_TEST(test_four_case_require_auth_mcp);
    RUN_TEST(test_four_case_require_access_mcp);
    RUN_TEST(test_old_entry_points_still_admit_bearer);
    RUN_TEST(test_ex_macros_compile_and_work_for_cookie_sessions);
    RUN_TEST(test_cookie_names_match_exactly);
    return UNITY_END();
}
