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
        axiam_error_t err;
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                              axiam_email_templates_get_tenant(c, ID, BAD[i], &out, &err));
        TEST_ASSERT_EQUAL_INT(400, (int) err.transport_cause);
        TEST_ASSERT_NOT_NULL(strstr(err.message, "kind"));
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                              axiam_privacy_download_export(c, BAD[i], &err));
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
    axiam_privacy_download_export(c, token, &err);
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

int main(void) {
    UNITY_BEGIN();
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
