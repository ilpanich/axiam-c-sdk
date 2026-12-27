/* Contract 1.75, final spec: revoking a registration token (H-063), the status an account had
 * before a lock report, and a federation listing from a server up to 1.7.1. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_ops.h"
#include "management_test_util.h"
#include "test_util.h"

#define ID "11111111-1111-4111-8111-111111111111"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

static axiam_error_kind_t revoke(long status, const char *body, axiam_error_t *err) {
    axiam_client_t *c = mgmt_signed_in_client();
    mgmt_mount(status, body);
    axiam_error_kind_t k = axiam_oauth2_clients_revoke_registration_token(c, ID, err);
    axiam_client_free(c);
    return k;
}

static void test_a_registration_token_is_revoked(void) {
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, revoke(204, NULL, &err), err.message);
}

static void test_a_used_and_an_unknown_token_are_told_apart(void) {
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ,
                          revoke(409, "{\"error\":\"conflict\",\"message\":\"used\"}", &err));
    TEST_ASSERT_EQUAL_INT(409, err.transport_cause);
    mgmt_reset();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ,
                          revoke(404, "{\"error\":\"not_found\",\"message\":\"no\"}", &err));
    TEST_ASSERT_EQUAL_INT(404, err.transport_cause);
}

#define REPORT(status)                                                                        \
    "{\"items\":[{\"id\":\"" ID "\",\"tenant_id\":\"" ID "\",\"user_id\":\"" ID "\","         \
    "\"change_id\":\"" ID "\",\"status\":\"open\",\"changed_at\":\"t\",\"reported_at\":\"t\"," \
    "\"old_email\":\"a@example.test\",\"new_email\":\"b@example.test\"," status               \
    "\"previous_address_restored\":true,\"email_restored\":true,\"lock_incomplete\":false}]," \
    "\"total\":1,\"offset\":0,\"limit\":50}"

static void test_a_lock_report_says_the_status_the_account_had(void) {
    const char *bodies[] = {REPORT("\"previous_status\":\"Inactive\","),
                            REPORT("\"previous_status\":null,")};
    for (int i = 0; i < 2; i++) {
        mgmt_reset();
        axiam_client_t *c = mgmt_signed_in_client();
        mgmt_mount(200, bodies[i]);
        axiam_mgmt_account_lock_report_page_t *page = NULL;
        axiam_error_t err;
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK,
                                      axiam_users_list_lock_reports(c, NULL, NULL, &page, &err),
                                      err.message);
        TEST_ASSERT_EQUAL_INT(i == 0, page->items[0]->has_previous_status);
        if (i == 0)
            TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_STATUS_INACTIVE, page->items[0]->previous_status);
        axiam_mgmt_account_lock_report_page_free(page);
        axiam_client_free(c);
    }
}

/* A server up to 1.7.1 sends neither `manages_accounts` nor the two newer members of the token
 * exchange block. */
static void test_a_federation_listing_from_an_older_server_decodes(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    mgmt_mount(200, "{\"items\":[{\"id\":\"" ID "\",\"protocol\":\"x\",\"token_exchange\":"
                    "{\"enabled\":true,\"accepted_audiences\":[],\"scope_map\":{}}}],"
                    "\"total\":1,\"offset\":0,\"limit\":50}");
    axiam_mgmt_federation_config_response_page_t *page = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK,
                                  axiam_federation_list_configs(c, NULL, &page, &err), err.message);
    TEST_ASSERT_EQUAL_INT(0, page->items[0]->manages_accounts);
    TEST_ASSERT_EQUAL_INT(0, page->items[0]->token_exchange->single_use);
    TEST_ASSERT_EQUAL_size_t(0, page->items[0]->token_exchange->allowed_client_ids_count);
    axiam_mgmt_federation_config_response_page_free(page);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_registration_token_is_revoked);
    RUN_TEST(test_a_used_and_an_unknown_token_are_told_apart);
    RUN_TEST(test_a_lock_report_says_the_status_the_account_had);
    RUN_TEST(test_a_federation_listing_from_an_older_server_decodes);
    return UNITY_END();
}
