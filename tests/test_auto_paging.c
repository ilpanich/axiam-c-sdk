/* Auto-paging against a server that clamps every page to 200 rows, as the AXIAM server does
 * whatever `limit` asks for: every row exactly once, and the walk ends. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_ops.h"
#include "management_test_util.h"
#include "test_util.h"

#define CAP 200

static int g_rows;      /* how many rows each name prefix has */
static int g_ignores;   /* organizations.list of the real server ignores the offset */
static int g_requests;

void setUp(void) {
    mgmt_reset();
    g_rows = 450;
    g_ignores = 0;
    g_requests = 0;
}
void tearDown(void) {}

static long query(const char *url, const char *name, long otherwise) {
    const char *p = strstr(url, name);
    return p ? strtol(p + strlen(name), NULL, 10) : otherwise;
}

/* The list is `bob-*` then `ada-*`; `search=ada` matches the second half. */
static void server(const char *url, long *status, char **body) {
    if (++g_requests > 20) { /* the walk does not end */
        *status = 500;
        return;
    }
    int searching = strstr(url, "search=ada") != NULL;
    long total = searching ? g_rows : 2L * g_rows;
    long offset = query(url, "offset=", 0), limit = query(url, "limit=", 50);
    if (limit > CAP) limit = CAP;
    size_t cap = 64 + (size_t) CAP * 160, n = 0;
    char *b = (char *) malloc(cap);
    n += (size_t) snprintf(b + n, cap - n, "{\"items\":[");
    for (long i = 0, at = g_ignores ? 0 : offset; i < limit && at < total; i++, at++) {
        int ada = searching || at >= g_rows;
        long k = searching || !ada ? at : at - g_rows;
        n += (size_t) snprintf(b + n, cap - n,
                               "%s{\"id\":\"%s-%04ld\",\"name\":\"%s-%04ld\",\"slug\":\"s\","
                               "\"metadata\":{},\"description\":\"d\",\"is_global\":false}",
                               i ? "," : "", ada ? "ada" : "bob", k, ada ? "ada" : "bob", k);
    }
    snprintf(b + n, cap - n, "],\"total\":%ld}", total);
    *status = 200;
    *body = b;
}

static axiam_client_t *client(void) {
    mgmt_respond_with(server);
    return mgmt_signed_in_client();
}

static void every_role_once(const char *search, size_t expected) {
    axiam_client_t *c = client();
    axiam_mgmt_page_req_t req = {0, 500, search};
    axiam_mgmt_role_page_t *all = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_roles_list_all(c, &req, &all, &err),
                                  err.message);
    TEST_ASSERT_EQUAL_size_t(expected, all->count);
    for (size_t i = 0; i < all->count; i++) {
        char want[32];
        int ada = search || i >= (size_t) g_rows;
        snprintf(want, sizeof want, "%s-%04zu", ada ? "ada" : "bob",
                 search || !ada ? i : i - (size_t) g_rows);
        TEST_ASSERT_EQUAL_STRING(want, all->items[i]->name);
    }
    axiam_mgmt_role_page_free(all);
    axiam_client_free(c);
}

static void test_the_walk_yields_every_row_once(void) { every_role_once(NULL, 900); }

static void test_the_walk_with_a_search_term_yields_every_match_once(void) {
    every_role_once("ada", 450);
}

static void organizations(int rows, size_t expected) {
    g_rows = rows;
    g_ignores = 1;
    axiam_client_t *c = client();
    axiam_mgmt_organization_page_t *all = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_organizations_list_all(c, NULL, &all, &err),
                                  err.message);
    TEST_ASSERT_EQUAL_size_t(expected, all->count);
    axiam_mgmt_organization_page_free(all);
    axiam_client_free(c);
}

/* One row whatever the offset: it comes back once. */
static void test_a_list_that_ignores_the_offset_ends(void) {
    g_ignores = 1;
    axiam_client_t *c = client();
    axiam_mgmt_organization_page_t *all = NULL;
    axiam_error_t err;
    axiam_mgmt_page_req_t req = {0, 500, "ada"};
    g_rows = 1;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_organizations_list_all(c, &req, &all, &err),
                                  err.message);
    TEST_ASSERT_EQUAL_size_t(1, all->count);
    axiam_mgmt_organization_page_free(all);
    axiam_client_free(c);
}

/* Even short of `total`, it ends once the offset reaches it. */
static void test_a_repeated_page_short_of_the_total_still_ends(void) { organizations(30, 100); }

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_the_walk_yields_every_row_once);
    RUN_TEST(test_the_walk_with_a_search_term_yields_every_match_once);
    RUN_TEST(test_a_list_that_ignores_the_offset_ends);
    RUN_TEST(test_a_repeated_page_short_of_the_total_still_ends);
    return UNITY_END();
}
