/* A manifest plan reads every page of every list it looks up, whatever page size the server
 * answers with, and fails rather than plan from a partial read. */
#include <stdio.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_manifest.h"
#include "management_test_util.h"
#include "test_util.h"

#define TENANT "11111111-1111-4111-8111-111111111111"
#define ID1 "50000000-0000-4000-8000-000000000001"
#define ID2 "50000000-0000-4000-8000-000000000002"
#define ID3 "50000000-0000-4000-8000-000000000003"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

typedef enum { RESOURCE, PERMISSION, ROLE, GROUP, SERVICE_ACCOUNT, SEGMENT, PROFILE, KINDS } kind_t;

static const char *const NAMES[KINDS] = {"resource", "permission",      "role",   "group",
                                         "service account", "segment", "profile"};

static char g_rows[8][1024];
static int g_row_n;

static const char *row(kind_t kind, const char *id, const char *name) {
    char *b = g_rows[g_row_n++ % 8];
    if (kind == SEGMENT)
        snprintf(b, sizeof g_rows[0],
                 "{\"id\":\"%s\",\"tenant_id\":\"" TENANT "\",\"path\":\"/p\",\"name\":\"%s\","
                 "\"site_key\":\"hq\",\"kind\":\"access\",\"vlan_id\":10,\"filter_ids\":[],"
                 "\"enabled\":true,\"version\":1,\"created_by\":\"" TENANT "\",\"updated_by\":\""
                 TENANT "\",\"created_at\":\"2026-10-16T00:00:00Z\","
                 "\"updated_at\":\"2026-10-16T00:00:00Z\"}", id, name);
    else if (kind == PROFILE)
        snprintf(b, sizeof g_rows[0],
                 "{\"segment_id\":\"%s\",\"tenant_id\":\"" TENANT "\","
                 "\"dictionary\":\"axiam-radius-reply/1\",\"session_timeout_secs\":600,"
                 "\"session_timeout_clamped\":false,\"termination_action\":\"radius_request\","
                 "\"service_type\":\"framed_user\",\"version\":1,\"created_by\":\"" TENANT "\","
                 "\"updated_by\":\"" TENANT "\",\"created_at\":\"2026-10-16T00:00:00Z\","
                 "\"updated_at\":\"2026-10-16T00:00:00Z\"}", id);
    else
        snprintf(b, sizeof g_rows[0],
                 "{\"id\":\"%s\",\"name\":\"%s\",\"action\":\"%s\",\"description\":\"d\","
                 "\"resource_type\":\"folder\",\"is_global\":false,\"client_id\":\"c\","
                 "\"status\":\"Active\"}", id, name, name);
    return b;
}

static char g_pages[8][2200];
static int g_page_n;

static const char *page(int total, const char *a, const char *b) {
    char *p = g_pages[g_page_n++ % 8];
    snprintf(p, sizeof g_pages[0], "{\"items\":[%s%s%s],\"total\":%d}", a, b ? "," : "",
             b ? b : "", total);
    return p;
}

/* A manifest that looks `kind` up, for an object named "wanted". */
typedef struct {
    axiam_mgmt_manifest_entity_t e;
    axiam_mgmt_network_segment_spec_t seg;
    axiam_mgmt_network_profile_spec_t prof;
    axiam_mgmt_manifest_t m;
} spec_t;

static const axiam_mgmt_manifest_t *manifest(spec_t *s, kind_t kind) {
    memset(s, 0, sizeof *s);
    if (kind >= SEGMENT) {
        s->seg.key = "s";
        s->seg.site = "hq";
        s->seg.kind = "access";
        s->seg.name = "wanted";
        s->seg.vlan_id = 10;
        s->m.network_segments = &s->seg;
        s->m.network_segments_count = 1;
        if (kind == PROFILE) {
            s->prof.segment = "s";
            s->prof.session_timeout_secs = 600;
            s->m.network_profiles = &s->prof;
            s->m.network_profiles_count = 1;
        }
        return &s->m;
    }
    static const axiam_mgmt_manifest_kind_t KIND[] = {
        AXIAM_MGMT_MANIFEST_RESOURCE, AXIAM_MGMT_MANIFEST_PERMISSION, AXIAM_MGMT_MANIFEST_ROLE,
        AXIAM_MGMT_MANIFEST_GROUP, AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT};
    s->e.kind = KIND[kind];
    s->e.key = "k";
    s->e.name = "wanted";
    if (kind == PERMISSION) s->e.action = "wanted";
    if (kind == RESOURCE) s->e.resource_type = "folder";
    s->e.description = kind == RESOURCE ? NULL : "d";
    s->m.entities = &s->e;
    s->m.count = 1;
    return &s->m;
}

/* The reads before the list under test: the profile's segments. */
static void mount_before(kind_t kind) {
    if (kind != PROFILE) return;
    mgmt_mount(200, page(1, row(SEGMENT, ID2, "wanted"), NULL));
    mgmt_mount(200, "{\"items\":[],\"total\":1}");
}

/* The items of the list under test: the one looked for, and another. */
static const char *wanted(kind_t kind) { return row(kind, ID2, "wanted"); }
static const char *other(kind_t kind) { return row(kind, ID1, "other"); }

static size_t offset_requests(const char *offset) {
    size_t n = 0;
    for (int i = 1; mgmt_url_at(i); i++)
        if (strstr(mgmt_url_at(i), offset)) n++;
    return n;
}

static axiam_error_kind_t plan_of(const axiam_mgmt_manifest_t *m, axiam_mgmt_plan_t **plan,
                                  axiam_client_t **c, axiam_error_t *err) {
    *c = mgmt_signed_in_client();
    *plan = NULL;
    return axiam_mgmt_plan(*c, m, plan, err);
}

static void match_on_the_second_page(kind_t kind) {
    spec_t s;
    mgmt_reset();
    mount_before(kind);
    mgmt_mount(200, page(2, other(kind), NULL));
    mgmt_mount(200, page(2, wanted(kind), NULL));
    mgmt_mount(200, "{\"items\":[],\"total\":2}");
    axiam_mgmt_plan_t *plan;
    axiam_client_t *c;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, plan_of(manifest(&s, kind), &plan, &c, &err),
                                  err.message);
    if (kind >= SEGMENT) {
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_MGMT_CHANGE_CREATE,
                                      plan->network[plan->network_count - 1].action, NAMES[kind]);
    } else {
        TEST_ASSERT_NOT_NULL_MESSAGE(plan->changes[0].id, NAMES[kind]);
        TEST_ASSERT_EQUAL_STRING(ID2, plan->changes[0].id);
    }
    /* The next page starts after what was received, not after what was asked for. */
    TEST_ASSERT_TRUE_MESSAGE(offset_requests("offset=1&") > 0, NAMES[kind]);
    axiam_mgmt_plan_free(plan);
    axiam_client_free(c);
}

static void test_a_match_on_the_second_page_is_found(void) {
    for (int k = 0; k < KINDS; k++) match_on_the_second_page((kind_t)k);
}

static void test_an_ambiguity_split_across_two_pages_is_refused(void) {
    static const kind_t AMBIGUOUS[] = {RESOURCE, SERVICE_ACCOUNT};
    for (int i = 0; i < 2; i++) {
        spec_t s;
        kind_t kind = AMBIGUOUS[i];
        mgmt_reset();
        mgmt_mount(200, page(2, row(kind, ID1, "wanted"), NULL));
        mgmt_mount(200, page(2, row(kind, ID2, "wanted"), NULL));
        axiam_mgmt_plan_t *plan;
        axiam_client_t *c;
        axiam_error_t err;
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_OK, plan_of(manifest(&s, kind), &plan, &c, &err),
                                      NAMES[kind]);
        TEST_ASSERT_NULL(plan);
        TEST_ASSERT_NOT_NULL_MESSAGE(strstr(err.message, "more than one"), err.message);
        axiam_client_free(c);
    }
}

static void test_a_failing_second_page_fails_the_plan(void) {
    for (int k = 0; k < KINDS; k++) {
        spec_t s;
        mgmt_reset();
        mount_before((kind_t)k);
        mgmt_mount(200, page(2, other((kind_t)k), NULL));
        mgmt_mount(400, "{\"error\":\"bad\",\"message\":\"second page\"}");
        axiam_mgmt_plan_t *plan;
        axiam_client_t *c;
        axiam_error_t err;
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_OK, plan_of(manifest(&s, (kind_t)k), &plan, &c, &err),
                                      NAMES[k]);
        TEST_ASSERT_NULL_MESSAGE(plan, NAMES[k]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(400, err.transport_cause, NAMES[k]);
        axiam_client_free(c);
    }
}

static void test_a_page_that_repeats_makes_no_progress_and_fails(void) {
    for (int k = 0; k < KINDS; k++) {
        spec_t s;
        mgmt_reset();
        mount_before((kind_t)k);
        mgmt_mount(200, page(5, other((kind_t)k), NULL));
        mgmt_mount(200, page(5, other((kind_t)k), NULL));
        mgmt_mount(200, "{\"items\":[],\"total\":5}");
        axiam_mgmt_plan_t *plan;
        axiam_client_t *c;
        axiam_error_t err;
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_OK, plan_of(manifest(&s, (kind_t)k), &plan, &c, &err),
                                      NAMES[k]);
        TEST_ASSERT_NOT_NULL_MESSAGE(strstr(err.message, "no progress"), err.message);
        axiam_client_free(c);
    }
}

/* A row that moves between pages while they are read is one row, not two. */
static void test_a_row_seen_twice_is_not_an_ambiguity(void) {
    spec_t s;
    mgmt_mount(200, page(3, row(RESOURCE, ID1, "wanted"), row(RESOURCE, ID2, "b")));
    mgmt_mount(200, page(3, row(RESOURCE, ID1, "wanted"), row(RESOURCE, ID3, "c")));
    axiam_mgmt_plan_t *plan;
    axiam_client_t *c;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, plan_of(manifest(&s, RESOURCE), &plan, &c, &err),
                                  err.message);
    TEST_ASSERT_EQUAL_STRING(ID1, plan->changes[0].id);
    axiam_mgmt_plan_free(plan);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_match_on_the_second_page_is_found);
    RUN_TEST(test_an_ambiguity_split_across_two_pages_is_refused);
    RUN_TEST(test_a_failing_second_page_fails_the_plan);
    RUN_TEST(test_a_page_that_repeats_makes_no_progress_and_fails);
    RUN_TEST(test_a_row_seen_twice_is_not_an_ambiguity);
    return UNITY_END();
}
