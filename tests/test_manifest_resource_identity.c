/* CONTRACT.md §27.6 rule 2: a resource's natural key is its name WITHIN A PARENT. A resource of
 * the same name under another parent is another resource. */
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_manifest.h"
#include "management_test_util.h"
#include "test_util.h"

#define A "10000000-0000-4000-8000-00000000000a"
#define B "10000000-0000-4000-8000-00000000000b"
#define DOCS_A "20000000-0000-4000-8000-00000000000a"
#define DOCS_B "20000000-0000-4000-8000-00000000000b"
#define ROLE "30000000-0000-4000-8000-000000000001"
#define GROUP "40000000-0000-4000-8000-000000000001"

#define ROOT(name, id) "{\"id\":\"" id "\",\"name\":\"" name "\",\"resource_type\":\"folder\"}"
#define CHILD(name, id, parent)                                                                \
    "{\"id\":\"" id "\",\"name\":\"" name "\",\"resource_type\":\"folder\",\"parent_id\":\""    \
    parent "\"}"
#define PAGE(items) "{\"items\":[" items "],\"total\":1}"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

static axiam_mgmt_manifest_entity_t resource(const char *key, const char *name,
                                             const char *parent, const char *metadata) {
    axiam_mgmt_manifest_entity_t e;
    memset(&e, 0, sizeof e);
    e.kind = AXIAM_MGMT_MANIFEST_RESOURCE;
    e.key = key;
    e.name = name;
    e.resource_type = "folder";
    e.depends_on = parent;
    e.metadata_json = metadata;
    return e;
}

static const axiam_mgmt_planned_change_t *change(const axiam_mgmt_plan_t *plan, const char *key) {
    for (size_t i = 0; i < plan->count; i++)
        if (strcmp(plan->changes[i].entity->key, key) == 0) return &plan->changes[i];
    TEST_FAIL_MESSAGE(key);
    return NULL;
}

/* Plans `m` against one page of resources and checks what "docs" comes out as. */
static void expect_docs(const axiam_mgmt_manifest_t *m, const char *page,
                        axiam_mgmt_change_action_t action, const char *id) {
    mgmt_reset();
    mgmt_mount(200, page);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_plan_t *plan = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_mgmt_plan(c, m, &plan, &err), err.message);
    const axiam_mgmt_planned_change_t *docs = change(plan, "docs");
    TEST_ASSERT_EQUAL_INT(action, docs->action);
    if (id) TEST_ASSERT_EQUAL_STRING(id, docs->id);
    else TEST_ASSERT_NULL(docs->id);
    axiam_mgmt_plan_free(plan);
    axiam_client_free(c);
}

static void test_the_match_is_by_name_within_the_parent(void) {
    axiam_mgmt_manifest_entity_t e[3] = {resource("a", "alpha", NULL, NULL),
                                         resource("b", "beta", NULL, NULL),
                                         resource("docs", "docs", "a", "{\"x\":1}")};
    axiam_mgmt_manifest_t m = {e, 3};
    /* Only under the other parent: not this one. */
    expect_docs(&m, PAGE(ROOT("alpha", A) "," ROOT("beta", B) "," CHILD("docs", DOCS_B, B)),
                AXIAM_MGMT_CHANGE_CREATE, NULL);
    /* Under both: the one under the declared parent, whichever is listed first. */
    expect_docs(&m, PAGE(ROOT("alpha", A) "," ROOT("beta", B) "," CHILD("docs", DOCS_B, B) ","
                         CHILD("docs", DOCS_A, A)),
                AXIAM_MGMT_CHANGE_UPDATE, DOCS_A);
}

static void test_a_child_of_a_parent_still_to_be_created_is_a_create(void) {
    axiam_mgmt_manifest_entity_t e[2] = {resource("new", "new-parent", NULL, NULL),
                                         resource("docs", "docs", "new", NULL)};
    axiam_mgmt_manifest_t m = {e, 2};
    expect_docs(&m, PAGE(ROOT("docs", DOCS_A)), AXIAM_MGMT_CHANGE_CREATE, NULL);
}

static void test_a_root_declaration_does_not_match_a_child(void) {
    axiam_mgmt_manifest_entity_t e[1] = {resource("docs", "docs", NULL, NULL)};
    axiam_mgmt_manifest_t m = {e, 1};
    expect_docs(&m, PAGE(ROOT("beta", B) "," CHILD("docs", DOCS_B, B)),
                AXIAM_MGMT_CHANGE_CREATE, NULL);
}

static void test_two_resources_of_one_name_under_one_parent_are_refused(void) {
    axiam_mgmt_manifest_entity_t e[2] = {resource("a", "alpha", NULL, NULL),
                                         resource("docs", "docs", "a", "{\"x\":1}")};
    axiam_mgmt_manifest_t m = {e, 2};
    mgmt_mount(200, PAGE(ROOT("alpha", A) "," CHILD("docs", DOCS_A, A) ","
                         CHILD("docs", DOCS_B, A)));
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_plan_t *plan = NULL;
    axiam_error_t err;
    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_mgmt_plan(c, &m, &plan, &err));
    TEST_ASSERT_NULL(plan);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(err.message, "docs"), err.message);
    TEST_ASSERT_EQUAL_STRING("GET", mgmt_last_method());
    axiam_client_free(c);
}

static void test_two_specs_of_one_name_and_parent_are_refused(void) {
    axiam_mgmt_manifest_entity_t e[3] = {resource("a", "alpha", NULL, NULL),
                                         resource("one", "docs", "a", NULL),
                                         resource("two", "docs", "a", NULL)};
    axiam_mgmt_manifest_t m = {e, 3};
    axiam_error_t err;
    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, axiam_mgmt_manifest_validate(&m, &err));
    /* The same name under two parents is two resources. */
    axiam_mgmt_manifest_entity_t two[4] = {
        resource("a", "alpha", NULL, NULL), resource("b", "beta", NULL, NULL),
        resource("one", "docs", "a", NULL), resource("two", "docs", "b", NULL)};
    axiam_mgmt_manifest_t ok = {two, 4};
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_mgmt_manifest_validate(&ok, &err), err.message);
}

/* One role bound at both "docs": each assignment names the resource under its own parent. */
static void test_bindings_reach_the_resource_under_its_parent(void) {
    static const axiam_mgmt_role_binding_t rb[] = {{"editor", "docsA", 0}, {"editor", "docsB", 0}};
    axiam_mgmt_manifest_entity_t e[6] = {
        resource("a", "alpha", NULL, NULL), resource("b", "beta", NULL, NULL),
        resource("docsA", "docs", "a", NULL), resource("docsB", "docs", "b", NULL)};
    e[4].kind = AXIAM_MGMT_MANIFEST_ROLE;
    e[4].key = "editor";
    e[4].name = "editor";
    e[5].kind = AXIAM_MGMT_MANIFEST_GROUP;
    e[5].key = "eng";
    e[5].name = "eng";
    e[5].roles = rb;
    e[5].roles_count = 2;
    axiam_mgmt_manifest_t m = {e, 6};
    mgmt_mount(200, PAGE(ROOT("alpha", A) "," ROOT("beta", B) "," CHILD("docs", DOCS_A, A) ","
                         CHILD("docs", DOCS_B, B)));
    mgmt_mount_next(200, PAGE("{\"id\":\"" ROLE "\",\"name\":\"editor\",\"is_global\":false}"));
    mgmt_mount_next(200, PAGE("{\"id\":\"" GROUP "\",\"name\":\"eng\"}"));
    mgmt_mount_next(200, "[]");
    mgmt_mount_next(204, NULL);
    mgmt_mount_next(204, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_apply_report_t report;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_mgmt_apply(c, &m, &report, &err), err.message);
    TEST_ASSERT_EQUAL_INT(2, (int)report.bindings_applied);
    int n = mgmt_request_count();
    TEST_ASSERT_NOT_NULL(strstr(mgmt_body_at(n - 2), DOCS_A));
    TEST_ASSERT_NOT_NULL(strstr(mgmt_body_at(n - 1), DOCS_B));
    axiam_mgmt_apply_report_dispose(&report);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_the_match_is_by_name_within_the_parent);
    RUN_TEST(test_a_child_of_a_parent_still_to_be_created_is_a_create);
    RUN_TEST(test_a_root_declaration_does_not_match_a_child);
    RUN_TEST(test_two_resources_of_one_name_under_one_parent_are_refused);
    RUN_TEST(test_two_specs_of_one_name_and_parent_are_refused);
    RUN_TEST(test_bindings_reach_the_resource_under_its_parent);
    return UNITY_END();
}
