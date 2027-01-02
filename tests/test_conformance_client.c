/* CONTRACT §34.21, groups "management_ids", "authz_limits", "second_factor" and
 * "introspection", through the public entry points. */
#include <stdio.h>
#include "axiam/axiam.h"
#include "axiam/management.h"
#include "axiam/management_ops.h"
#include "axiam/management_helpers.h"
#include "axiam/webauthn.h"
#include "axiam/oidc.h"
#include "axiam/uma.h"
#include "conformance_util.h"
#include "internal.h"
#include "test_util.h"

#define RES "11111111-1111-1111-1111-111111111111"

static int g_requests;
static int g_fail_from; /* the first request answered 500; 0 for none */
static long g_status = 200;
static char *g_body;
static char g_last_url[512];
static char g_sent[1024];
static char g_authorization[128], g_cookie[256], g_csrf[64];

static void keep(char *to, size_t n, const axiam_http_request_t *req, const char *name) {
    const char *v = axiam_kv_get(req->headers, name);
    snprintf(to, n, "%s", v ? v : "");
}

static int transport(void *ctx, const axiam_http_request_t *req, axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/api/v1/auth/login")) {
        resp_fill(resp, 200, "{\"session_id\":\"" RES "\",\"expires_in\":900}", "tok");
        return 0;
    }
    if (strstr(req->url, "/.well-known/openid")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.test\","
                  "\"authorization_endpoint\":\"https://iam.example.test/oauth2/authorize\","
                  "\"token_endpoint\":\"https://iam.example.test/oauth2/token\","
                  "\"introspection_endpoint\":\"https://iam.example.test/oauth2/introspect\","
                  "\"jwks_uri\":\"https://iam.example.test/oauth2/jwks\"}",
                  NULL);
        return 0;
    }
    if (strstr(req->url, "uma2-configuration")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.test\","
                  "\"token_endpoint\":\"https://iam.example.test/oauth2/token\","
                  "\"resource_registration_endpoint\":\"https://iam.example.test/uma2/rreg/resource_set\","
                  "\"permission_endpoint\":\"https://iam.example.test/uma2/permission\"}",
                  NULL);
        return 0;
    }
    keep(g_authorization, sizeof g_authorization, req, "Authorization");
    keep(g_cookie, sizeof g_cookie, req, "Cookie");
    keep(g_csrf, sizeof g_csrf, req, "X-CSRF-Token");
    g_requests++;
    snprintf(g_sent, sizeof g_sent, "%.*s", (int)(req->body ? req->body_len : 0),
             req->body ? req->body : "");
    snprintf(g_last_url, sizeof g_last_url, "%s", req->url);
    int failing = g_fail_from && g_requests >= g_fail_from;
    resp_fill(resp, failing ? 500 : g_status, g_body ? g_body : "{}", NULL);
    return 0;
}

void setUp(void) {
    g_requests = 0;
    g_status = 200;
    g_fail_from = 0;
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
    /* So does a later part that fails, after one that was answered. */
    free(g_body);
    g_body = batch_answer(100);
    g_requests = 0;
    g_fail_from = 2;
    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_batch_check(c, checks, 101, results, &count, &err));
    TEST_ASSERT_GREATER_OR_EQUAL_INT(2, g_requests);
    TEST_ASSERT_EQUAL_size_t(0, count);
    TEST_ASSERT_FALSE(results[0].allowed);
    g_fail_from = 0;
    /* An unanswered entry of a short answer reads as a refusal. */
    free(g_body);
    g_body = strdup("{}");
    results[0].allowed = 1;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_batch_check(c, checks, 1, results, &count, &err));
    TEST_ASSERT_FALSE(results[0].allowed);
    axiam_client_free(c);
}

/* ---- second_factor ---- */

#define UID "22222222-2222-2222-2222-222222222222"

static axiam_error_kind_t one_change(axiam_client_t *c, int which, const axiam_sensitive_t *pw,
                                     const axiam_sensitive_t *step_up,
                                     const axiam_factor_proof_t *proof) {
    axiam_error_t err;
    axiam_sensitive_t *state = axiam_sensitive_new("st");
    axiam_error_kind_t kind = AXIAM_OK;
    int enabled = 0;
    switch (which) {
        case 0: kind = axiam_mfa_confirm_with_proofs(c, "123456", pw, step_up, proof, &enabled,
                                                     &err); break;
        case 1: kind = axiam_webauthn_register_finish_with_proofs(c, state, "key", "{\"id\":\"a\"}",
                                                                  pw, step_up, proof, NULL, &err);
                break;
        case 2: kind = axiam_users_delete_mfa_method_with_proofs(c, UID, "totp", pw, step_up, proof,
                                                                 &err); break;
        default: kind = axiam_users_reset_mfa_with_proofs(c, UID, pw, step_up, proof, &err); break;
    }
    axiam_sensitive_free(state);
    return kind;
}


static void test_every_second_factor_case(void) {
    axiam_client_t *c = signed_in();
    axiam_sensitive_t *pw = axiam_sensitive_new("pw");
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, conf_get(conf_group("second_factor"), "cases")) {
        const char *name = conf_str(item, "name");
        const char *want = conf_str(item, "expect");
        axiam_error_kind_t expected =
            strcmp(want, "SecondFactorRequired") == 0 ? AXIAM_ERR_SECOND_FACTOR_REQUIRED
            : strcmp(want, "AuthzError") == 0         ? AXIAM_ERR_AUTHZ
            : strcmp(want, "AuthError") == 0          ? AXIAM_ERR_AUTH
                                                      : AXIAM_OK;
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_OK, expected, name);
        g_status = (long)conf_get(item, "status")->valuedouble;
        free(g_body);
        g_body = cJSON_PrintUnformatted(conf_get(item, "body"));
        for (int which = 0; which < 4; which++) {
            g_requests = 0;
            TEST_ASSERT_EQUAL_INT_MESSAGE(expected, one_change(c, which, pw, NULL, NULL), name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(1, g_requests, name);
            TEST_ASSERT_TRUE_MESSAGE(axiam_client_has_session(c), name);
        }
    }
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

static void test_the_proofs_on_the_wire(void) {
    axiam_client_t *c = signed_in();
    axiam_error_t err;
    axiam_sensitive_t *pw = axiam_sensitive_new("pw");
    axiam_sensitive_t *code = axiam_sensitive_new("654321");
    axiam_sensitive_t *state = axiam_sensitive_new("st-2");
    axiam_sensitive_t *token = axiam_sensitive_new("su-1");
    axiam_factor_proof_t *totp = axiam_factor_proof_totp(code);
    axiam_factor_proof_t *key = axiam_factor_proof_webauthn(state, "{\"id\":\"b\"}", &err);
    TEST_ASSERT_NOT_NULL(totp);
    TEST_ASSERT_NOT_NULL(key);
    TEST_ASSERT_NULL(axiam_factor_proof_webauthn(state, "[1]", &err));
    TEST_ASSERT_NULL(axiam_factor_proof_totp(NULL));
    for (int which = 0; which < 4; which++) {
        free(g_body);
        g_body = strdup("{}");
        g_status = 401; /* one request, no refresh */
        g_requests = 0;
        (void)one_change(c, which, pw, NULL, totp);
        TEST_ASSERT_EQUAL_INT(1, g_requests);
        TEST_ASSERT_NOT_NULL(strstr(g_sent, "\"current_password\":\"pw\""));
        TEST_ASSERT_NOT_NULL(strstr(g_sent, "\"factor_proof\":{\"totp_code\":\"654321\"}"));
        TEST_ASSERT_NULL(strstr(g_sent, "step_up_token"));
        g_requests = 0;
        (void)one_change(c, which, NULL, token, key);
        TEST_ASSERT_EQUAL_INT(1, g_requests);
        TEST_ASSERT_NOT_NULL(strstr(g_sent, "\"step_up_token\":\"su-1\""));
        TEST_ASSERT_NOT_NULL(strstr(
            g_sent, "\"factor_proof\":{\"state_token\":\"st-2\",\"response\":{\"id\":\"b\"}}"));
        TEST_ASSERT_NULL(strstr(g_sent, "current_password"));
        cJSON *parsed = cJSON_Parse(g_sent);
        TEST_ASSERT_NOT_NULL_MESSAGE(parsed, g_sent);
        cJSON_Delete(parsed);
        (void)one_change(c, which, pw, NULL, NULL);
        TEST_ASSERT_NULL(strstr(g_sent, "factor_proof"));
        TEST_ASSERT_NULL(strstr(g_sent, "step_up_token"));
    }
    /* The ceremony's start: no body, and it signs nobody in. */
    g_status = 200;
    free(g_body);
    g_body = strdup("{\"challenge\":{\"publicKey\":{}},\"state_token\":\"st-3\"}");
    axiam_webauthn_challenge_t challenge;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_webauthn_step_up_start(c, &challenge, &err));
    TEST_ASSERT_NOT_NULL(strstr(g_last_url, "/api/v1/auth/webauthn/step-up/start"));
    TEST_ASSERT_EQUAL_STRING("", g_sent);
    axiam_webauthn_challenge_dispose(&challenge);
    axiam_factor_proof_free(totp);
    axiam_factor_proof_free(key);
    axiam_sensitive_free(pw);
    axiam_sensitive_free(code);
    axiam_sensitive_free(state);
    axiam_sensitive_free(token);
    axiam_client_free(c);
}

/* ---- introspection ---- */

static void test_every_introspection_case(void) {
    axiam_client_t *c = signed_in();
    axiam_sensitive_t *token = axiam_sensitive_new("opaque");
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, conf_get(conf_group("introspection"), "cases")) {
        const char *name = conf_str(item, "name");
        const cJSON *present = conf_get(item, "present");
        free(g_body);
        g_body = cJSON_PrintUnformatted(conf_get(item, "body"));
        axiam_introspection_result_t out;
        axiam_error_t err;
        TEST_ASSERT_EQUAL_MESSAGE(AXIAM_OK,
                                  axiam_introspect(c, token, NULL, NULL, &out, &err), name);
        const cJSON *aud = cJSON_GetObjectItemCaseSensitive(present, "aud");
        if (aud) TEST_ASSERT_EQUAL_STRING_MESSAGE(aud->valuestring, out.audience, name);
        else TEST_ASSERT_NULL_MESSAGE(out.audience, name);
        const cJSON *cnf = cJSON_GetObjectItemCaseSensitive(present, "cnf");
        TEST_ASSERT_EQUAL_INT_MESSAGE(cnf != NULL, out.cnf != NULL, name);
        if (cnf) {
            const cJSON *x5t = cJSON_GetObjectItemCaseSensitive(cnf, "x5t#S256");
            const cJSON *jkt = cJSON_GetObjectItemCaseSensitive(cnf, "jkt");
            if (x5t) TEST_ASSERT_EQUAL_STRING(x5t->valuestring, out.cnf->x5t_s256);
            else TEST_ASSERT_NULL(out.cnf->x5t_s256);
            if (jkt) TEST_ASSERT_EQUAL_STRING(jkt->valuestring, out.cnf->jkt);
            else TEST_ASSERT_NULL(out.cnf->jkt);
            TEST_ASSERT_FALSE(out.cnf->other_members);
        }
        const cJSON *permissions = cJSON_GetObjectItemCaseSensitive(present, "permissions");
        TEST_ASSERT_EQUAL_INT_MESSAGE(permissions != NULL, out.has_permissions, name);
        TEST_ASSERT_EQUAL_size_t((size_t)cJSON_GetArraySize(permissions), out.permission_count);
        for (size_t i = 0; i < out.permission_count; i++) {
            const cJSON *e = cJSON_GetArrayItem(permissions, (int)i);
            TEST_ASSERT_EQUAL_STRING(conf_str(e, "resource_id"), out.permissions[i].resource_id);
            TEST_ASSERT_EQUAL_size_t(
                (size_t)cJSON_GetArraySize(conf_get(e, "resource_scopes")),
                out.permissions[i].resource_scope_count);
            TEST_ASSERT_EQUAL_INT64((long long)conf_get(e, "exp")->valuedouble,
                                    out.permissions[i].expires_at);
        }
        axiam_introspection_result_dispose(&out);
    }
    /* A `cnf` that cannot be read is never "none". */
    free(g_body);
    g_body = strdup("{\"active\":true,\"cnf\":\"x\"}");
    axiam_introspection_result_t odd;
    axiam_error_t err;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_introspect(c, token, NULL, NULL, &odd, &err));
    TEST_ASSERT_NOT_NULL(odd.cnf);
    TEST_ASSERT_TRUE(odd.cnf->other_members);
    axiam_introspection_result_dispose(&odd);
    axiam_sensitive_free(token);
    axiam_client_free(c);
}

/* ---- a configured issuer and the discovery document (§12.3 rule 6) ---- */

static void test_a_discovery_document_of_another_issuer_is_refused(void) {
    const char *issuers[] = {NULL, "https://iam.example.test", "https://other.example.test"};
    for (size_t i = 0; i < 3; i++) {
        axiam_client_config_t *cfg = axiam_client_config_new();
        axiam_client_config_set_base_url(cfg, "https://iam.example.test");
        axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
        axiam_client_config_set_transport(cfg, transport, NULL);
        axiam_client_config_set_expected_issuer(cfg, issuers[i]);
        axiam_error_t err;
        axiam_client_t *c = axiam_client_new(cfg, &err);
        TEST_ASSERT_NOT_NULL(c);
        axiam_client_config_free(cfg);
        axiam_oidc_config_t doc;
        TEST_ASSERT_EQUAL(i == 2 ? AXIAM_ERR_AUTH : AXIAM_OK, axiam_oidc_discover(c, &doc, &err));
        if (i != 2) axiam_oidc_config_dispose(&doc);
        else TEST_ASSERT_NULL(doc.token_endpoint);
        axiam_client_free(c);
    }
}

/* ---- §20.2 rule 1: the PAT is the only credential ---- */

static void test_a_protection_call_of_a_signed_in_client_carries_the_pat_only(void) {
    axiam_client_t *c = signed_in();
    axiam_sensitive_t *pat = axiam_sensitive_new("the-pat");
    free(g_body);
    g_body = strdup("[]");
    g_status = 401;
    axiam_uma_resource_set_t rs;
    axiam_error_t err;
    (void)axiam_uma_read_resource(c, pat, RES, &rs, &err);
    TEST_ASSERT_EQUAL_INT(1, g_requests); /* no refresh */
    TEST_ASSERT_EQUAL_STRING("Bearer the-pat", g_authorization);
    TEST_ASSERT_EQUAL_STRING("", g_cookie);
    TEST_ASSERT_EQUAL_STRING("", g_csrf);
    axiam_sensitive_free(pat);
    axiam_client_free(c);
}

/* ---- §12.1 rule 12e ---- */

static void test_the_callback_members_go_as_given_or_not_at_all(void) {
    axiam_client_t *c = signed_in();
    free(g_body);
    g_body = strdup("{}");
    g_status = 401;
    axiam_sso_complete_result_t out;
    axiam_error_t err;
    for (int oauth2 = 0; oauth2 < 2; oauth2++) {
        axiam_error_kind_t (*call)(axiam_client_t *, const char *, const char *, const char *,
                                   const char *, axiam_sso_complete_result_t *, axiam_error_t *) =
            oauth2 ? axiam_sso_complete_oauth2_from_callback : axiam_sso_complete_from_callback;
        (void)call(c, "the-code", "the-state", RES, "https://idp.example.test", &out, &err);
        TEST_ASSERT_NOT_NULL(strstr(g_sent, "\"callback_config_id\":\"" RES "\""));
        TEST_ASSERT_NOT_NULL(strstr(g_sent, "\"iss\":\"https:"));
        (void)call(c, "the-code", "the-state", NULL, NULL, &out, &err);
        TEST_ASSERT_NULL(strstr(g_sent, "callback_config_id"));
        TEST_ASSERT_NULL(strstr(g_sent, "\"iss\""));
    }
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_management_id);
    RUN_TEST(test_every_authz_limit);
    RUN_TEST(test_the_callback_members_go_as_given_or_not_at_all);
    RUN_TEST(test_a_discovery_document_of_another_issuer_is_refused);
    RUN_TEST(test_a_protection_call_of_a_signed_in_client_carries_the_pat_only);
    RUN_TEST(test_every_introspection_case);
    RUN_TEST(test_every_second_factor_case);
    RUN_TEST(test_the_proofs_on_the_wire);
    cJSON_Delete(g_vectors);
    return UNITY_END();
}
