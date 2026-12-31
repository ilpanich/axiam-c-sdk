/*
 * Contract 1.76 (§34.20), the management side: the new operations, the new optional members
 * (§27.18) and the path values of a call.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_helpers.h"
#include "axiam/management_ops.h"
#include "management_test_util.h"
#include "internal.h"

#define ID "11111111-1111-4111-8111-111111111111"

#define TEMPLATE                                                                          \
    "{\"kind\":\"%s\",\"source\":\"%s\",\"subject\":\"s\",\"html_body\":\"h\","           \
    "\"text_body\":\"t\",\"placeholders\":[\"a\"],\"required_placeholders\":[]}"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

/* A path value that would leave its segment is refused before anything is sent. */
static void test_an_empty_or_dot_path_value_is_refused_with_no_request(void) {
    static const char *const BAD[] = { "", ".", ".." };
    axiam_client_t *c = mgmt_signed_in_client();
    int before = mgmt_request_count();
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        axiam_mgmt_email_template_view_t *out = NULL;
        axiam_mgmt_bytes_t *body = NULL;
        axiam_error_t err;
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                              axiam_email_templates_get_tenant(c, ID, BAD[i], &out, &err));
        TEST_ASSERT_EQUAL_INT(400, (int) err.transport_cause);
        TEST_ASSERT_NOT_NULL(strstr(err.message, "kind"));
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                              axiam_privacy_download_export(c, BAD[i], &body, &err));
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                              axiam_email_templates_delete_tenant(c, BAD[i], "activation", &err));
    }
    TEST_ASSERT_EQUAL_INT(before, mgmt_request_count());
    axiam_client_free(c);
}

/* Any other value stays one segment: it cannot reach another route. */
static void test_a_path_value_with_reserved_characters_is_one_segment(void) {
    mgmt_mount(404, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_email_templates_delete_tenant(c, ID, "a/../b?c#d", &err);
    TEST_ASSERT_EQUAL_STRING("/api/v1/tenants/" ID "/email-templates/a%2F..%2Fb%3Fc%23d",
                             mgmt_last_path());
    axiam_client_free(c);
}

/* §27.4 rule 2, "Three are text": these three parameters are not UUIDs. */
static void test_the_three_text_parameters_reach_the_wire(void) {
    mgmt_mount(204, "");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_users_delete_mfa_method(c, ID, "totp", NULL, &err));
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), "/mfa-methods/totp"));

    axiam_privacy_withdraw_scope_consent(c, "https://app.example.test/client?v=1", &err);
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(),
                                "/https%3A%2F%2Fapp.example.test%2Fclient%3Fv%3D1"));

    char token[48], want[96];
    long stamp = (long) time(NULL);
    snprintf(token, sizeof token, "exp.%ld+a/b", stamp);
    snprintf(want, sizeof want, "/api/v1/account/export/exp.%ld%%2Ba%%2Fb", stamp);
    axiam_mgmt_bytes_t *body = NULL;
    axiam_privacy_download_export(c, token, &body, &err);
    axiam_mgmt_bytes_free(body);
    TEST_ASSERT_EQUAL_STRING(want, mgmt_last_path());
    axiam_client_free(c);
}

static void test_template_lists_are_bare_arrays_and_decode_unknown_values(void) {
    char body[1024], one[400], two[400];
    snprintf(one, sizeof one, TEMPLATE, "activation", "builtin");
    snprintf(two, sizeof two, TEMPLATE, "a_later_kind", "a_later_source");
    snprintf(body, sizeof body, "[%s,%s]", one, two);
    mgmt_mount(200, body);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_email_template_view_list_t *list = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_email_templates_list_tenant(c, ID, &list, &err));
    TEST_ASSERT_EQUAL_size_t(2, list->count);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_TEMPLATE_KIND_UNKNOWN, list->items[1]->kind);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_TEMPLATE_SOURCE_UNKNOWN, list->items[1]->source);
    axiam_mgmt_email_template_view_list_free(list);
    axiam_client_free(c);
}

/* `set_*` is a replacement: all three texts, or no request (§27.4 rule 5). */
static void test_setting_a_template_needs_all_three_texts(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    int before = mgmt_request_count();
    axiam_mgmt_set_email_template_request_t body = { (char *) "h", (char *) "s", NULL };
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                          axiam_email_templates_set_tenant(c, ID, "activation", &body, NULL, &err));
    TEST_ASSERT_EQUAL_INT(400, (int) err.transport_cause);
    TEST_ASSERT_NOT_NULL(strstr(err.message, "text_body"));
    TEST_ASSERT_EQUAL_INT(before, mgmt_request_count());

    char view[400];
    snprintf(view, sizeof view, TEMPLATE, "activation", "tenant");
    mgmt_mount(200, view);
    body.text_body = (char *) "t";
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_email_templates_set_tenant(c, ID, "activation", &body, NULL, &err));
    TEST_ASSERT_EQUAL_STRING("{\"html_body\":\"h\",\"subject\":\"s\",\"text_body\":\"t\"}",
                             mgmt_last_body());
    axiam_client_free(c);
}

static void test_the_consent_client_query_leaves_out_an_absent_redirect_uri(void) {
    mgmt_mount(200, "{\"client_id\":\"a b\",\"name\":\"n\",\"redirect_origins\":[\"x:\"],"
                    "\"verified\":false}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_consent_client_info_t *out = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_privacy_get_oidc_consent_client(c, "a b", NULL, &out, &err));
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "/account/consents/oidc-client?client_id=a%20b"));
    TEST_ASSERT_NULL(strstr(mgmt_last_url(), "redirect_uri"));
    TEST_ASSERT_EQUAL_size_t(1, out->redirect_origins_count);
    axiam_mgmt_consent_client_info_free(out);
    axiam_client_free(c);
}

static void test_a_lock_report_without_address_history_has_an_empty_one(void) {
    mgmt_mount(200, "{\"id\":\"" ID "\"}");
    mgmt_mount_next(200, "{\"id\":\"" ID "\",\"address_history\":[{\"changed_at\":"
                         "\"2026-01-01T00:00:00Z\",\"old_email\":\"a@x.test\","
                         "\"new_email\":\"b@x.test\"}]}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_account_lock_report_t *report = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_get_lock_report(c, ID, &report, &err));
    TEST_ASSERT_EQUAL_size_t(0, report->address_history_count);
    TEST_ASSERT_NULL(report->address_history);
    axiam_mgmt_account_lock_report_free(report);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_get_lock_report(c, ID, &report, &err));
    TEST_ASSERT_EQUAL_size_t(1, report->address_history_count);
    TEST_ASSERT_EQUAL_STRING("b@x.test", report->address_history[0]->new_email);
    axiam_mgmt_account_lock_report_free(report);
    axiam_client_free(c);
}

/* §30.8, contract 1.76: a zero is not "unset", and an absent member is not sent. */
static void test_link_deletion_grace_days(void) {
    mgmt_mount(200, "{}");
    mgmt_mount_next(200, "{}");
    mgmt_mount_next(200, "{\"link_deletion_grace_days\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;

    axiam_mgmt_update_directory_config_t update;
    memset(&update, 0, sizeof update);
    update.has_link_deletion_grace_days = 1;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_directory_update(c, NULL, &update, NULL, &err));
    TEST_ASSERT_EQUAL_STRING("{\"link_deletion_grace_days\":0}", mgmt_last_body());

    axiam_mgmt_set_directory_config_t set;
    memset(&set, 0, sizeof set);
    set.url = (char *) "ldaps://dc.example";
    set.bind_dn = (char *) "cn=svc";
    set.base_dn = (char *) "dc=example";
    set.user_filter = (char *) "(uid={username})";
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_directory_set(c, NULL, &set, NULL, &err));
    TEST_ASSERT_NULL(strstr(mgmt_last_body(), "link_deletion_grace_days"));

    /* A read-modify-write carries it; a body without it decodes. */
    axiam_mgmt_directory_config_t *got = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_directory_get(c, NULL, &got, &err));
    axiam_mgmt_set_directory_config_t *again = axiam_mgmt_directory_config_to_set(got);
    TEST_ASSERT_EQUAL_INT(1, again->has_link_deletion_grace_days);
    TEST_ASSERT_EQUAL_INT(0, (int) again->link_deletion_grace_days);
    axiam_mgmt_set_directory_config_free(again);
    axiam_mgmt_directory_config_free(got);
    mgmt_mount(200, "{}");
    got = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_directory_get(c, NULL, &got, &err));
    TEST_ASSERT_EQUAL_INT(0, got->has_link_deletion_grace_days);
    axiam_mgmt_directory_config_free(got);
    axiam_client_free(c);
}

/* `algorithm` is an open set and can be absent; so can `tokens_valid_after`. */
static void test_the_new_optional_members_decode_present_and_absent(void) {
    mgmt_mount(200, "[{\"method_id\":\"m\",\"algorithm\":\"ML-LATER\"},{\"method_id\":\"t\"}]");
    mgmt_mount_next(200, "{\"id\":\"" ID "\",\"tokens_valid_after\":\"2026-01-01T00:00:00Z\"}");
    mgmt_mount_next(200, "{\"id\":\"" ID "\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_mfa_method_response_list_t *methods = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_list_mfa_methods(c, ID, &methods, &err));
    TEST_ASSERT_EQUAL_STRING("ML-LATER", methods->items[0]->algorithm);
    TEST_ASSERT_NULL(methods->items[1]->algorithm);
    axiam_mgmt_mfa_method_response_list_free(methods);
    axiam_mgmt_service_account_response_t *sa = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_service_accounts_get(c, ID, &sa, &err));
    TEST_ASSERT_EQUAL_STRING("2026-01-01T00:00:00Z", sa->tokens_valid_after);
    axiam_mgmt_service_account_response_free(sa);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_service_accounts_get(c, ID, &sa, &err));
    TEST_ASSERT_NULL(sa->tokens_valid_after);
    axiam_mgmt_service_account_response_free(sa);
    axiam_client_free(c);
}

/* ---- §27.8 "Raw bodies": the two exports return what the server sent ---------------- */

#define EXPORT_ID "22222222-2222-4222-8222-222222222222"

/* A UTF-8 character, a NUL byte and a trailing newline. */
static const char EXPORT_BODY[] = "{\"n\":\"\xc3\xa9\"}\n\0{}\n";
#define EXPORT_LEN (sizeof EXPORT_BODY - 1)

static struct {
    int calls;       /* requests to an export route */
    long status;     /* what they are answered; 0: the transfer breaks off */
    size_t len;      /* bytes of EXPORT_BODY answered */
    char accept[32]; /* their Accept header */
    size_t max_bytes; /* their response bound: what puts a GET on a fresh connection */
    int well_known;   /* /.well-known/ requests */
    int bearers;      /* ... that carried Authorization */
    int plant;        /* answer with a session cookie and a CSRF token */
    int credentials;  /* other requests with Authorization, or without the jar withheld */
} g_export;

static int export_transport(void *ctx, const axiam_http_request_t *req,
                            axiam_http_response_t *resp) {
    (void) ctx;
    memset(resp, 0, sizeof *resp);
    if (strstr(req->url, "/auth/login")) {
        resp->status = 200;
        resp->body = strdup("{\"authenticated\":true,\"mfa_required\":false}");
        return 0;
    }
    if (strstr(req->url, "/.well-known/")) {
        g_export.well_known++;
        if (axiam_kv_get(req->headers, "Authorization")) g_export.bearers++;
        resp->status = 404;
        return 0;
    }
    if (strstr(req->url, "/auth/logout")) {
        resp->status = 204;
        return 0;
    }
    g_export.calls++;
    g_export.max_bytes = req->max_response_bytes;
    const char *cookie = axiam_kv_get(req->headers, "Cookie");
    if (axiam_kv_get(req->headers, "Authorization") || !cookie || *cookie) g_export.credentials++;
    snprintf(g_export.accept, sizeof g_export.accept, "%s",
             axiam_kv_get(req->headers, "Accept"));
    if (g_export.status == 0) {
        resp->transport_err = 18;
        /* HTTP libraries quote the URL in their errors. */
        size_t len = strlen(req->url) + 32;
        resp->transport_msg = malloc(len);
        snprintf(resp->transport_msg, len, "GET %s: transfer closed", req->url);
        return 1;
    }
    resp->status = g_export.status;
    if (g_export.status != 200) {
        resp->body = strdup("{\"error\":\"not_found\",\"message\":\"no such export\"}");
    } else if (g_export.plant) {
        resp->headers = axiam_kv_append(resp->headers, "Set-Cookie", "axiam_access=planted; Path=/");
        resp->headers = axiam_kv_append(resp->headers, "X-CSRF-Token", "planted");
        resp->body = strdup("{\"status\":\"ok\"}");
    } else if (strstr(req->url, "/health") || strstr(req->url, "/ready")) {
        resp->body = strdup("{\"status\":\"ok\"}");
    } else if (g_export.len) {
        resp->body = malloc(g_export.len + 1);
        memcpy(resp->body, EXPORT_BODY, g_export.len);
        resp->body[g_export.len] = '\0';
        resp->body_len = g_export.len;
    }
    return 0;
}

static axiam_client_t *export_client(long status, size_t len) {
    memset(&g_export, 0, sizeof g_export);
    g_export.status = status;
    g_export.len = len;
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com/");
    axiam_client_config_set_tenant_id(cfg, EXPORT_ID);
    axiam_client_config_set_org_id(cfg, EXPORT_ID);
    axiam_client_config_set_retry_enabled(cfg, 1);
    axiam_client_config_set_transport(cfg, export_transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(c);
    char password[32];
    snprintf(password, sizeof password, "p%ld", (long) time(NULL));
    axiam_login_result_t res;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_login(c, "admin@example.com", password, &res, &err));
    axiam_login_result_dispose(&res);
    return c;
}

static void test_the_exports_return_their_body_byte_for_byte(void) {
    axiam_client_t *c = export_client(200, EXPORT_LEN);
    axiam_error_t err;
    axiam_mgmt_bytes_t *got = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_privacy_download_export(c, "tok", &got, &err));
    TEST_ASSERT_EQUAL_size_t(EXPORT_LEN, got->len);
    TEST_ASSERT_EQUAL_MEMORY(EXPORT_BODY, got->data, EXPORT_LEN);
    TEST_ASSERT_EQUAL_STRING("*/*", g_export.accept);
    axiam_mgmt_bytes_free(got);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_tenants_export_audit(c, NULL, EXPORT_ID, &got, &err));
    TEST_ASSERT_EQUAL_size_t(EXPORT_LEN, got->len);
    TEST_ASSERT_EQUAL_MEMORY(EXPORT_BODY, got->data, EXPORT_LEN);
    axiam_mgmt_bytes_free(got);
    g_export.len = 0; /* an empty body is an empty value */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_tenants_export_audit(c, NULL, EXPORT_ID, &got, &err));
    TEST_ASSERT_EQUAL_size_t(0, got->len);
    TEST_ASSERT_NOT_NULL(got->data);
    axiam_mgmt_bytes_free(got);
    axiam_client_free(c);
}

/* The link is spent once the server has answered: a second GET would report a 404. */
static void test_download_export_is_never_retried(void) {
    static const long STATUS[] = { 503, 0, 404 };
    for (size_t i = 0; i < sizeof STATUS / sizeof STATUS[0]; i++) {
        axiam_client_t *c = export_client(STATUS[i], 0);
        axiam_error_t err;
        axiam_mgmt_bytes_t *got = NULL;
        TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_privacy_download_export(c, "tok", &got, &err));
        TEST_ASSERT_NULL(got);
        TEST_ASSERT_EQUAL_INT(1, g_export.calls);
        TEST_ASSERT_NULL(strstr(err.message, "/account/export/"));
        if (STATUS[i] == 404) TEST_ASSERT_EQUAL_INT(404, (int) err.transport_cause);
        axiam_client_free(c);
    }
}

/* With nowhere to put it the body would be lost, so nothing is sent. */
static void test_an_export_without_an_out_pointer_is_refused(void) {
    axiam_client_t *c = export_client(200, EXPORT_LEN);
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                          axiam_privacy_download_export(c, "tok", NULL, &err));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                          axiam_tenants_export_audit(c, NULL, EXPORT_ID, NULL, &err));
    TEST_ASSERT_EQUAL_INT(0, g_export.calls);
    axiam_mgmt_bytes_free(NULL);
    axiam_client_free(c);
}

/* §16.2: cancel_delete spends a single-use token. */
static void test_cancel_delete_is_never_retried(void) {
    static const long STATUS[] = { 503, 0, 401 };
    for (size_t i = 0; i < sizeof STATUS / sizeof STATUS[0]; i++) {
        axiam_client_t *c = export_client(STATUS[i], 0);
        axiam_error_t err;
        TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_privacy_cancel_delete(c, "tok", &err));
        TEST_ASSERT_EQUAL_INT(1, g_export.calls);
        TEST_ASSERT_TRUE(g_export.max_bytes != 0); /* a fresh connection */
        axiam_client_free(c);
    }
}

/* §12.1 rule 3 "A secret in a URL": the transport's own text quotes the URL, or the token. */
static void test_no_error_shows_a_token_from_a_url(void) {
    char token[32];
    snprintf(token, sizeof token, "tk%ld", (long) time(NULL));
    axiam_client_t *c = export_client(0, 0);
    axiam_error_t err;
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_privacy_cancel_delete(c, token, &err));
    TEST_ASSERT_NULL(strstr(err.message, token));
    axiam_sensitive_t *secret = axiam_sensitive_new(token);
    axiam_password_reset_context_t context;
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_password_reset_context(c, secret, &context, &err));
    TEST_ASSERT_NULL(strstr(err.message, token));
    axiam_sensitive_free(secret);
    axiam_client_free(c);
}

/* §12.1 rule 3 "Discovery": a public document, so no bearer goes with the request. */
static void test_discovery_carries_no_bearer(void) {
    axiam_client_t *c = export_client(200, 0);
    char device[32];
    snprintf(device, sizeof device, "d%ld", (long) time(NULL));
    c->device_access_token = axiam_sensitive_new(device);
    axiam_error_t err;
    axiam_oidc_config_t oidc;
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_oidc_discover(c, &oidc, &err));
    axiam_uma_config_t uma;
    TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_uma_discover(c, &uma, &err));
    TEST_ASSERT_TRUE(g_export.well_known >= 2);
    TEST_ASSERT_EQUAL_INT(0, g_export.bearers);
    axiam_client_free(c);
}

/* §27.4 rule 1: platform.health, platform.ready and privacy.cancel_delete are
 * `authenticated: false` and need no session. */
static axiam_client_t *unsigned_client(long status) {
    memset(&g_export, 0, sizeof g_export);
    g_export.status = status;
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com/");
    axiam_client_config_set_tenant_id(cfg, EXPORT_ID);
    axiam_client_config_set_org_id(cfg, EXPORT_ID);
    axiam_client_config_set_retry_enabled(cfg, 1);
    axiam_client_config_set_transport(cfg, export_transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(c);
    return c;
}

static axiam_error_kind_t call_public(axiam_client_t *c, int which, axiam_error_t *err) {
    if (which == 0) return axiam_platform_health(c, NULL, err);
    if (which == 1) return axiam_platform_ready(c, NULL, err);
    return axiam_privacy_cancel_delete(c, "tok", err);
}

static void test_the_public_operations_need_no_session(void) {
    for (int signed_out = 0; signed_out < 2; signed_out++) {
        for (int which = 0; which < 3; which++) {
            axiam_client_t *c = signed_out ? export_client(200, 0) : unsigned_client(200);
            axiam_error_t err;
            if (signed_out) TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_logout(c, &err));
            g_export.calls = 0;
            g_export.credentials = 0;
            axiam_error_kind_t sent = call_public(c, which, &err);
            TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, sent, err.message);
            TEST_ASSERT_EQUAL_INT(1, g_export.calls);
            TEST_ASSERT_EQUAL_INT(0, g_export.credentials);
            /* A 401 starts no refresh: still one request. */
            g_export.status = 401;
            g_export.calls = 0;
            TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, call_public(c, which, &err));
            TEST_ASSERT_EQUAL_INT(1, g_export.calls);
            /* health and ready keep their retry; cancel_delete is sent once. */
            g_export.status = 503;
            g_export.calls = 0;
            TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, call_public(c, which, &err));
            TEST_ASSERT_EQUAL_INT(which == 2 ? 1 : 3, g_export.calls);
            /* Every other operation is still refused, with no request. */
            g_export.calls = 0;
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH,
                                  axiam_privacy_request_export(c, &err));
            TEST_ASSERT_EQUAL_INT(0, g_export.calls);
            /* A closed client still refuses. */
            axiam_client_close(c);
            TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, call_public(c, which, &err));
            TEST_ASSERT_EQUAL_INT(0, g_export.calls);
            axiam_client_free(c);
        }
    }
}

/* An answer to a call made without a session is nobody's session: nothing of it is kept. */
static void test_an_anonymous_answer_is_not_adopted(void) {
    for (int which = 0; which < 3; which++) {
        axiam_client_t *c = unsigned_client(200);
        axiam_error_t err;
        g_export.plant = 1;
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, call_public(c, which, &err));
        TEST_ASSERT_NULL(c->csrf_token);
        TEST_ASSERT_FALSE(axiam_client_has_session(c));
        axiam_client_free(c);
    }
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_the_exports_return_their_body_byte_for_byte);
    RUN_TEST(test_download_export_is_never_retried);
    RUN_TEST(test_cancel_delete_is_never_retried);
    RUN_TEST(test_no_error_shows_a_token_from_a_url);
    RUN_TEST(test_discovery_carries_no_bearer);
    RUN_TEST(test_the_public_operations_need_no_session);
    RUN_TEST(test_an_anonymous_answer_is_not_adopted);
    RUN_TEST(test_an_export_without_an_out_pointer_is_refused);
    RUN_TEST(test_an_empty_or_dot_path_value_is_refused_with_no_request);
    RUN_TEST(test_a_path_value_with_reserved_characters_is_one_segment);
    RUN_TEST(test_the_three_text_parameters_reach_the_wire);
    RUN_TEST(test_template_lists_are_bare_arrays_and_decode_unknown_values);
    RUN_TEST(test_setting_a_template_needs_all_three_texts);
    RUN_TEST(test_the_consent_client_query_leaves_out_an_absent_redirect_uri);
    RUN_TEST(test_a_lock_report_without_address_history_has_an_empty_one);
    RUN_TEST(test_link_deletion_grace_days);
    RUN_TEST(test_the_new_optional_members_decode_present_and_absent);
    return UNITY_END();
}
