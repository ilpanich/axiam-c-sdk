/*
 * CONTRACT §34.21: every group of conformance-vectors.json is either run by a test of this SDK
 * or listed here as not binding it. An unknown group fails.
 */
#include "conformance_util.h"

static const struct {
    const char *group;
    const char *where; /* the test, or why the group does not bind a C SDK */
} GROUPS[] = {
    {"jws", "test_conformance_jws"},
    {"url_policy", "test_conformance_url"},
    {"authz_limits", "test_conformance_client"},
    {"management_ids", "test_conformance_client"},
    {"second_factor", "test_conformance_client"},
    {"introspection", "test_conformance_client"},
    {"possession", "test_conformance_jws"},
    {"revocation_feed", "test_conformance_guard"},
    {"guard_input", "test_conformance_guard"},
    {"mailed_links", "no SDK helper parses a mailed link"},
    {"reactor_events", "test_conformance_reactor"},
    {"dpop_algorithms", "this SDK verifies no DPoP proofs (§21.7.3)"},
    {"manifest_grants", "the manifest reconciles no role to permission grants"},
};

void setUp(void) {}
void tearDown(void) {}

static void test_every_group_is_known(void) {
    (void)conf_group("jws");
    const cJSON *group = NULL;
    cJSON_ArrayForEach(group, conf_get(g_vectors, "groups")) {
        size_t i = 0;
        while (i < sizeof GROUPS / sizeof GROUPS[0] && strcmp(GROUPS[i].group, group->string) != 0) i++;
        TEST_ASSERT_TRUE_MESSAGE(i < sizeof GROUPS / sizeof GROUPS[0], group->string);
    }
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_group_is_known);
    int failed = UNITY_END();
    cJSON_Delete(g_vectors);
    return failed;
}
