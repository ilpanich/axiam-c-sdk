/*
 * CONTRACT.md contract 1.74 (§27.16, §5.2 rule 4, §34.18), against the fake transport:
 *
 * - (a) `users.list_roles` decodes `UserRoleAssignment`: a direct row, a group row with
 *   `group_id` / `group_name`, a group row without them, and an unknown `source` as the
 *   open enumeration's unknown member.
 * - (b) `users.update` sends `current_password` when given, omits it otherwise, and never
 *   renders it in the error text.
 * - (d) `users.delete_mfa_method` and `users.reset_mfa` send `{"current_password": ...}`
 *   only when a password is given, and no body (hence no Content-Type) otherwise.
 * - (f) `federation.oidc_authorize` wraps `current_password` and decodes `state`;
 *   `federation.oidc_callback` decodes `external_account`.
 * - the lock-report operations: `resolve_lock_report` sends `outcome` (+ note) and decodes
 *   `UnlockResponse`; an unknown `outcome` / `status` decodes openly; `invite_provider_link`.
 * - §5.2 rule 4: `axiam_mfa_confirm` and `axiam_webauthn_register_finish` send
 *   `current_password` only when given.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_models.h"
#include "axiam/management_ops.h"
#include "cJSON.h"
#include "management_test_util.h"
#include "test_util.h"

#define UUID "11111111-1111-4111-8111-111111111111"
#define SECRET "hunter2-correct-horse"

#define ROLE \
    "{\"created_at\":\"2026-12-21T00:00:00Z\",\"description\":\"d\",\"id\":\"" UUID "\"," \
    "\"is_global\":false,\"name\":\"auditor\",\"tenant_id\":\"" UUID "\"," \
    "\"updated_at\":\"2026-12-21T00:00:00Z\"}"

#define REPORT(status, outcome_member) \
    "{\"id\":\"" UUID "\",\"tenant_id\":\"" UUID "\",\"user_id\":\"" UUID "\"," \
    "\"change_id\":\"" UUID "\",\"old_email\":\"old@example.com\"," \
    "\"new_email\":\"new@example.com\",\"changed_at\":\"2026-12-20T00:00:00Z\"," \
    "\"reported_at\":\"2026-12-20T01:00:00Z\",\"status\":\"" status "\"," \
    "\"previous_address_restored\":false,\"lock_incomplete\":false" outcome_member "}"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

/* The body of the last request, parsed; the caller deletes it. */
static cJSON *last_body_json(void) {
    cJSON *j = cJSON_Parse(mgmt_last_body());
    TEST_ASSERT_NOT_NULL(j);
    return j;
}

/* ---- §27.16 (a): UserRoleAssignment ------------------------------------- */

static void test_list_roles_decodes_direct_group_and_unknown_sources(void) {
    mgmt_mount(200,
        "[{\"role\":" ROLE ",\"source\":\"direct\"},"
        "{\"role\":" ROLE ",\"source\":\"group\",\"group_id\":\"" UUID "\",\"group_name\":\"ops\"},"
        "{\"role\":" ROLE ",\"source\":\"group\"},"
        "{\"role\":" ROLE ",\"source\":\"delegated\",\"group_id\":null}]");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_user_role_assignment_list_t *list = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_list_roles(c, UUID, &list, &err));

    TEST_ASSERT_NOT_NULL(list);
    TEST_ASSERT_EQUAL_UINT(4, list->count);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_ROLE_SOURCE_DIRECT, list->items[0]->source);
    TEST_ASSERT_NULL(list->items[0]->group_id);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_ROLE_SOURCE_GROUP, list->items[1]->source);
    TEST_ASSERT_EQUAL_STRING(UUID, list->items[1]->group_id);
    TEST_ASSERT_EQUAL_STRING("ops", list->items[1]->group_name);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_ROLE_SOURCE_GROUP, list->items[2]->source);
    TEST_ASSERT_NULL(list->items[2]->group_id);
    TEST_ASSERT_NULL(list->items[2]->group_name);
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_MGMT_USER_ROLE_SOURCE_UNKNOWN, list->items[3]->source,
        "an unrecognised source is the unknown member, never a decode failure (27.13 rule 2)");
    TEST_ASSERT_EQUAL_STRING("auditor", list->items[3]->role->name);
    axiam_mgmt_user_role_assignment_list_free(list);
    axiam_client_free(c);
}

/* ---- §5.2 rule 4 / §27.16 (b): users.update --------------------------------- */

static void test_users_update_sends_current_password_when_given(void) {
    mgmt_mount(200, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_user_request_t body;
    memset(&body, 0, sizeof body);
    body.email = (char *) "new@example.com";
    body.current_password = axiam_sensitive_new(SECRET);
    axiam_mgmt_user_response_t *out = NULL;

    axiam_users_update(c, UUID, &body, &out, &err);

    cJSON *sent = last_body_json();
    TEST_ASSERT_EQUAL_STRING("new@example.com",
        cJSON_GetObjectItemCaseSensitive(sent, "email")->valuestring);
    TEST_ASSERT_EQUAL_STRING(SECRET,
        cJSON_GetObjectItemCaseSensitive(sent, "current_password")->valuestring);
    cJSON_Delete(sent);
    axiam_mgmt_user_response_free(out);
    axiam_sensitive_free(body.current_password);
    axiam_client_free(c);
}

static void test_users_update_omits_current_password_when_absent(void) {
    mgmt_mount(200, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_user_request_t body;
    memset(&body, 0, sizeof body);
    body.email = (char *) "same@example.com";
    axiam_mgmt_user_response_t *out = NULL;

    axiam_users_update(c, UUID, &body, &out, &err);

    cJSON *sent = last_body_json();
    TEST_ASSERT_NULL(cJSON_GetObjectItemCaseSensitive(sent, "current_password"));
    cJSON_Delete(sent);
    axiam_mgmt_user_response_free(out);
    axiam_client_free(c);
}

static void test_a_rejected_update_never_echoes_the_password(void) {
    mgmt_mount(401, "{\"error\":\"authentication_failed\",\"message\":\"wrong " SECRET "\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_user_request_t body;
    memset(&body, 0, sizeof body);
    body.email = (char *) "new@example.com";
    body.current_password = axiam_sensitive_new(SECRET);
    axiam_mgmt_user_response_t *out = NULL;

    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_users_update(c, UUID, &body, &out, &err));

    TEST_ASSERT_NULL(strstr(err.message, SECRET));
    TEST_ASSERT_NULL(out);
    axiam_sensitive_free(body.current_password);
    axiam_client_free(c);
}

/* ---- §27.16 (d): the step-up body of delete_mfa_method and reset_mfa --------- */

static void test_delete_mfa_method_with_a_password_sends_exactly_that_body(void) {
    mgmt_mount(204, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_sensitive_t *pw = axiam_sensitive_new(SECRET);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_delete_mfa_method(c, UUID, UUID, pw, &err));

    TEST_ASSERT_EQUAL_STRING("DELETE", mgmt_last_method());
    TEST_ASSERT_EQUAL_STRING("{\"current_password\":\"" SECRET "\"}", mgmt_last_body());
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

static void test_delete_mfa_method_without_a_password_sends_no_body(void) {
    mgmt_mount(204, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_delete_mfa_method(c, UUID, UUID, NULL, &err));

    TEST_ASSERT_EQUAL_STRING("DELETE", mgmt_last_method());
    /* No body means no Content-Type: the client adds that header only with a body. */
    TEST_ASSERT_EQUAL_STRING("", mgmt_last_body());
    axiam_client_free(c);
}

static void test_reset_mfa_with_a_password_sends_exactly_that_body(void) {
    mgmt_mount(204, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_sensitive_t *pw = axiam_sensitive_new(SECRET);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_reset_mfa(c, UUID, pw, &err));

    TEST_ASSERT_EQUAL_STRING("POST", mgmt_last_method());
    TEST_ASSERT_EQUAL_STRING("{\"current_password\":\"" SECRET "\"}", mgmt_last_body());
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

static void test_reset_mfa_without_a_password_sends_no_body(void) {
    mgmt_mount(204, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_reset_mfa(c, UUID, NULL, &err));

    TEST_ASSERT_EQUAL_STRING("", mgmt_last_body());
    axiam_client_free(c);
}

/* ---- §27.16 (f): oidc_authorize / oidc_callback ------------------------------- */

static void test_oidc_authorize_wraps_the_password_and_decodes_state(void) {
    mgmt_mount(200, "{\"url\":\"https://idp.example/authorize?state=abc\",\"state\":\"abc\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_oidc_authorize_request_t body;
    memset(&body, 0, sizeof body);
    body.config_id = (char *) UUID;
    body.redirect_uri = (char *) "https://console.example/cb";
    body.nonce = (char *) "n-0S6_WzA2Mj";
    body.current_password = axiam_sensitive_new(SECRET);
    axiam_mgmt_oidc_authorize_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_federation_oidc_authorize(c, &body, &out, &err));

    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_STRING("abc", out->state);
    TEST_ASSERT_EQUAL_STRING("https://idp.example/authorize?state=abc", out->url);
    cJSON *sent = last_body_json();
    TEST_ASSERT_EQUAL_STRING(SECRET,
        cJSON_GetObjectItemCaseSensitive(sent, "current_password")->valuestring);
    cJSON_Delete(sent);
    axiam_mgmt_oidc_authorize_response_free(out);
    axiam_sensitive_free(body.current_password);
    axiam_client_free(c);
}

static void test_oidc_callback_decodes_external_account(void) {
    mgmt_mount(200, "{\"user_id\":\"" UUID "\",\"federation_link_id\":\"" UUID "\","
                    "\"newly_provisioned\":false,\"external_account\":\"ada@idp.example\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_oidc_callback_request_t body;
    memset(&body, 0, sizeof body);
    body.code = (char *) "code";
    body.state = (char *) "abc";
    axiam_mgmt_oidc_callback_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_federation_oidc_callback(c, &body, &out, &err));

    TEST_ASSERT_EQUAL_STRING("ada@idp.example", out->external_account);
    TEST_ASSERT_EQUAL_INT(0, out->newly_provisioned);
    axiam_mgmt_oidc_callback_response_free(out);
    axiam_client_free(c);
}

/* ---- lock reports -------------------------------------------------------- */

static void test_resolve_lock_report_sends_outcome_and_note_and_decodes_the_response(void) {
    mgmt_mount(200, "{\"report\":" REPORT("resolved", ",\"outcome\":\"restore_previous\"")
                    ",\"account_status\":\"Active\",\"password_reset_sent\":true}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_unlock_request_t body;
    memset(&body, 0, sizeof body);
    body.outcome = AXIAM_MGMT_UNLOCK_OUTCOME_RESTORE_PREVIOUS;
    body.resolution_note = (char *) "verified by phone";
    axiam_mgmt_unlock_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_resolve_lock_report(c, UUID, &body, &out, &err));

    TEST_ASSERT_EQUAL_STRING("POST", mgmt_last_method());
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), "/account-lock-reports/" UUID "/unlock"));
    cJSON *sent = last_body_json();
    TEST_ASSERT_EQUAL_STRING("restore_previous",
        cJSON_GetObjectItemCaseSensitive(sent, "outcome")->valuestring);
    TEST_ASSERT_EQUAL_STRING("verified by phone",
        cJSON_GetObjectItemCaseSensitive(sent, "resolution_note")->valuestring);
    cJSON_Delete(sent);
    TEST_ASSERT_EQUAL_INT(1, out->password_reset_sent);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ACCOUNT_LOCK_REPORT_STATUS_RESOLVED, out->report->status);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_UNLOCK_OUTCOME_RESTORE_PREVIOUS, out->report->outcome);
    axiam_mgmt_unlock_response_free(out);
    axiam_client_free(c);
}

static void test_resolve_lock_report_omits_an_unset_note(void) {
    mgmt_mount(200, "{\"report\":" REPORT("resolved", "") ",\"account_status\":\"Active\","
                    "\"password_reset_sent\":false}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_unlock_request_t body;
    memset(&body, 0, sizeof body);
    body.outcome = AXIAM_MGMT_UNLOCK_OUTCOME_REJECT_REPORT;
    axiam_mgmt_unlock_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_resolve_lock_report(c, UUID, &body, &out, &err));

    cJSON *sent = last_body_json();
    TEST_ASSERT_EQUAL_STRING("reject_report",
        cJSON_GetObjectItemCaseSensitive(sent, "outcome")->valuestring);
    TEST_ASSERT_NULL(cJSON_GetObjectItemCaseSensitive(sent, "resolution_note"));
    cJSON_Delete(sent);
    axiam_mgmt_unlock_response_free(out);
    axiam_client_free(c);
}

static void test_an_unknown_outcome_and_status_decode_openly(void) {
    mgmt_mount(200, "{\"report\":" REPORT("escalated", ",\"outcome\":\"quarantine\"")
                    ",\"account_status\":\"Active\",\"password_reset_sent\":false}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_unlock_request_t body;
    memset(&body, 0, sizeof body);
    body.outcome = AXIAM_MGMT_UNLOCK_OUTCOME_REJECT_REPORT;
    axiam_mgmt_unlock_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_resolve_lock_report(c, UUID, &body, &out, &err));

    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ACCOUNT_LOCK_REPORT_STATUS_UNKNOWN, out->report->status);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_UNLOCK_OUTCOME_UNKNOWN, out->report->outcome);
    axiam_mgmt_unlock_response_free(out);
    axiam_client_free(c);
}

static void test_an_unknown_outcome_is_never_sent(void) {
    mgmt_mount(200, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_unlock_request_t body;
    memset(&body, 0, sizeof body);
    body.outcome = AXIAM_MGMT_UNLOCK_OUTCOME_UNKNOWN;
    axiam_mgmt_unlock_response_t *out = NULL;
    int before = mgmt_request_count();

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
        axiam_users_resolve_lock_report(c, UUID, &body, &out, &err));

    TEST_ASSERT_EQUAL_INT(before, mgmt_request_count());
    axiam_client_free(c);
}

static void test_list_lock_reports_sends_the_status_filter(void) {
    mgmt_mount(200, "{\"items\":[" REPORT("open", "") "],\"total\":1}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_account_lock_report_page_t *page = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_list_lock_reports(c, "open", NULL, &page, &err));

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "status=open"));
    TEST_ASSERT_EQUAL_UINT(1, page->count);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ACCOUNT_LOCK_REPORT_STATUS_OPEN, page->items[0]->status);
    TEST_ASSERT_EQUAL_INT(0, page->items[0]->has_outcome);
    axiam_mgmt_account_lock_report_page_free(page);
    axiam_client_free(c);
}

static void test_invite_provider_link_decodes_the_invitation(void) {
    mgmt_mount(201, "{\"id\":\"" UUID "\",\"user_id\":\"" UUID "\","
                    "\"federation_config_id\":\"" UUID "\","
                    "\"expires_at\":\"2026-12-22T00:00:00Z\",\"mail_sent\":true}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_federation_link_invitation_request_t body;
    memset(&body, 0, sizeof body);
    body.federation_config_id = (char *) UUID;
    axiam_mgmt_federation_link_invitation_response_t *out = NULL;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_users_invite_provider_link(c, UUID, &body, &out, &err));

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), "/users/" UUID "/federation-link-invitations"));
    TEST_ASSERT_EQUAL_INT(1, out->mail_sent);
    axiam_mgmt_federation_link_invitation_response_free(out);
    axiam_client_free(c);
}

/* ---- §5.2 rule 4: mfa_confirm / webauthn_register_finish ------------------ */

static void test_mfa_confirm_sends_current_password_only_when_given(void) {
    mgmt_mount(200, "{\"mfa_enabled\":true}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    int enabled = 0;
    axiam_sensitive_t *pw = axiam_sensitive_new(SECRET);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_mfa_confirm(c, "123456", pw, &enabled, &err));
    cJSON *with = last_body_json();
    TEST_ASSERT_EQUAL_STRING("123456", cJSON_GetObjectItemCaseSensitive(with, "totp_code")->valuestring);
    TEST_ASSERT_EQUAL_STRING(SECRET, cJSON_GetObjectItemCaseSensitive(with, "current_password")->valuestring);
    cJSON_Delete(with);

    mgmt_mount(200, "{\"mfa_enabled\":true}");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_mfa_confirm(c, "123456", NULL, &enabled, &err));
    cJSON *without = last_body_json();
    TEST_ASSERT_NULL(cJSON_GetObjectItemCaseSensitive(without, "current_password"));
    cJSON_Delete(without);
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

static void test_mfa_confirm_does_not_echo_a_rejected_password(void) {
    mgmt_mount(401, "{\"error\":\"authentication_failed\",\"message\":\"" SECRET "\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_sensitive_t *pw = axiam_sensitive_new(SECRET);

    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_mfa_confirm(c, "123456", pw, NULL, &err));

    TEST_ASSERT_NULL(strstr(err.message, SECRET));
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

static void test_webauthn_register_finish_sends_current_password_only_when_given(void) {
    const char *credential = "{\"id\":\"" UUID "\",\"credential_id\":\"AAEC\",\"name\":\"laptop\","
                             "\"created_at\":\"2026-12-21T00:00:00Z\"}";
    mgmt_mount(200, credential);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_webauthn_credential_t cred;
    axiam_sensitive_t *state = axiam_sensitive_new("state-token");
    axiam_sensitive_t *pw = axiam_sensitive_new(SECRET);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_webauthn_register_finish(
        c, state, "laptop", "{\"id\":\"x\"}", pw, &cred, &err));
    cJSON *with = last_body_json();
    TEST_ASSERT_EQUAL_STRING("laptop", cJSON_GetObjectItemCaseSensitive(with, "credential_name")->valuestring);
    TEST_ASSERT_EQUAL_STRING(SECRET, cJSON_GetObjectItemCaseSensitive(with, "current_password")->valuestring);
    TEST_ASSERT_NOT_NULL(cJSON_GetObjectItemCaseSensitive(with, "response"));
    cJSON_Delete(with);
    axiam_webauthn_credential_dispose(&cred);

    mgmt_mount(200, credential);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_webauthn_register_finish(
        c, state, "laptop", "{\"id\":\"x\"}", NULL, &cred, &err));
    cJSON *without = last_body_json();
    TEST_ASSERT_NULL(cJSON_GetObjectItemCaseSensitive(without, "current_password"));
    cJSON_Delete(without);
    axiam_webauthn_credential_dispose(&cred);
    axiam_sensitive_free(state);
    axiam_sensitive_free(pw);
    axiam_client_free(c);
}

/* ---- the operation count ---------------------------------------------------- */

static void test_the_registry_declares_206_operations(void) {
    /* The generated suite counts one case per operation; this pins the registry total the
     * 1.74 surface is generated from. */
    FILE *f = fopen(AXIAM_REPO_ROOT "/management-registry.json", "rb");
    TEST_ASSERT_NOT_NULL(f);
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t) n + 1);
    TEST_ASSERT_NOT_NULL(buf);
    TEST_ASSERT_EQUAL_INT((int) n, (int) fread(buf, 1, (size_t) n, f));
    buf[n] = 0;
    fclose(f);
    cJSON *reg = cJSON_Parse(buf);
    free(buf);
    TEST_ASSERT_NOT_NULL(reg);
    TEST_ASSERT_EQUAL_INT(206, (int) cJSON_GetObjectItemCaseSensitive(reg, "operation_count")->valuedouble);
    cJSON_Delete(reg);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_list_roles_decodes_direct_group_and_unknown_sources);
    RUN_TEST(test_users_update_sends_current_password_when_given);
    RUN_TEST(test_users_update_omits_current_password_when_absent);
    RUN_TEST(test_a_rejected_update_never_echoes_the_password);
    RUN_TEST(test_delete_mfa_method_with_a_password_sends_exactly_that_body);
    RUN_TEST(test_delete_mfa_method_without_a_password_sends_no_body);
    RUN_TEST(test_reset_mfa_with_a_password_sends_exactly_that_body);
    RUN_TEST(test_reset_mfa_without_a_password_sends_no_body);
    RUN_TEST(test_oidc_authorize_wraps_the_password_and_decodes_state);
    RUN_TEST(test_oidc_callback_decodes_external_account);
    RUN_TEST(test_resolve_lock_report_sends_outcome_and_note_and_decodes_the_response);
    RUN_TEST(test_resolve_lock_report_omits_an_unset_note);
    RUN_TEST(test_an_unknown_outcome_and_status_decode_openly);
    RUN_TEST(test_an_unknown_outcome_is_never_sent);
    RUN_TEST(test_list_lock_reports_sends_the_status_filter);
    RUN_TEST(test_invite_provider_link_decodes_the_invitation);
    RUN_TEST(test_mfa_confirm_sends_current_password_only_when_given);
    RUN_TEST(test_mfa_confirm_does_not_echo_a_rejected_password);
    RUN_TEST(test_webauthn_register_finish_sends_current_password_only_when_given);
    RUN_TEST(test_the_registry_declares_206_operations);
    return UNITY_END();
}
