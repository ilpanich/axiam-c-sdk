/*
 * The CONTRACT.md §27.9 required-test list, hand-written.
 *
 * The generated suite next door asserts that all 218 operations reach the right route.
 * These assert the RULES -- the behaviours §27.4 specifies that hold across the whole
 * surface and that no per-operation test would catch.
 */

#include <limits.h>
#include "management_internal.h"
#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_models.h"
#include "axiam/management_ops.h"
#include "cJSON.h"
#include "test_util.h"
#include "management_test_util.h"
#include "internal.h"

#define UUID "11111111-1111-4111-8111-111111111111"
#define OTHER_ORG "22222222-2222-4222-8222-222222222222"

#define TENANT_FIELDS \
    "\"created_at\":\"2026-08-26T00:00:00Z\",\"id\":\"" UUID "\",\"metadata\":{}," \
    "\"organization_id\":\"" UUID "\",\"status\":\"Active\"," \
    "\"updated_at\":\"2026-08-26T00:00:00Z\""

/* A `Tenant` whose `kind` this SDK knows. */
static const char *TENANT_STANDARD_JSON =
    "{" TENANT_FIELDS ",\"name\":\"ordinary\",\"slug\":\"ordinary\",\"kind\":\"standard\"}";

/* The same, with a `kind` only a newer server sends. */
static const char *TENANT_FUTURE_JSON =
    "{" TENANT_FIELDS ",\"name\":\"future\",\"slug\":\"future\",\"kind\":\"sandbox\"}";

/* A row written before organization scope existed: no `kind` at all. */
static const char *TENANT_LEGACY_JSON =
    "{" TENANT_FIELDS ",\"name\":\"legacy\",\"slug\":\"legacy\"}";

#define CERT_FIELDS \
    "\"cert_type\":\"Device\",\"created_at\":\"2026-08-26T00:00:00Z\"," \
    "\"fingerprint\":\"aa:bb\",\"id\":\"" UUID "\",\"issuer_ca_id\":\"" UUID "\"," \
    "\"key_algorithm\":\"Ed25519\",\"metadata\":{}," \
    "\"not_after\":\"2027-08-26T00:00:00Z\",\"not_before\":\"2026-08-26T00:00:00Z\"," \
    "\"public_cert_pem\":\"-----BEGIN CERTIFICATE-----\",\"status\":\"Active\"," \
    "\"subject\":\"CN=device-001\",\"tenant_id\":\"" UUID "\""

/* A `Certificate` as `certificates.list` projects it. */
static const char *CERT_BOUND_JSON =
    "{" CERT_FIELDS ",\"bound_service_account_id\":\"" OTHER_ORG "\"}";

/* The same certificate as `certificates.get` returns it: no projection. */
static const char *CERT_UNBOUND_JSON = "{" CERT_FIELDS "}";

static const char *ROLE_JSON =
    "{\"created_at\":\"2026-08-26T00:00:00Z\",\"description\":\"d\",\"id\":\"" UUID "\","
    "\"is_global\":false,\"name\":\"auditor\",\"tenant_id\":\"" UUID "\","
    "\"updated_at\":\"2026-08-26T00:00:00Z\"}";

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

/* ---- rule 1: no session, no wire call ---------------------------------- */

static void test_without_a_session_nothing_is_sent(void) {
    mgmt_mount(200, ROLE_JSON);
    axiam_client_t *c = mgmt_anonymous_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;

    axiam_error_kind_t rc = axiam_roles_get(c, UUID, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, rc);
    TEST_ASSERT_NULL(out);
    TEST_ASSERT_EQUAL_INT(0, mgmt_request_count());
    TEST_ASSERT_NOT_NULL(strstr(err.message, "roles.get"));
    TEST_ASSERT_NOT_NULL(strstr(err.message, "rule 1"));
    axiam_client_free(c);
}

/*
 * ---- rule 2 / §27.13 (contract 1.52 N-3, C-12): a `SubjectAltName` this
 * SDK's representation cannot honestly express is refused CLIENT-SIDE, with zero
 * wire calls -- not silently dropped from the array it rode in on, and not silently
 * mis-tagged onto "dns". ----
 */

static void test_a_null_valued_subject_alt_name_is_refused_not_dropped(void) {
    mgmt_mount(200, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    int before = mgmt_request_count();
    axiam_error_t err;
    axiam_mgmt_create_certificate_request_t body;
    memset(&body, 0, sizeof(body));
    axiam_mgmt_subject_alt_name_t neither = { AXIAM_MGMT_SUBJECT_ALT_NAME_DNS, NULL };
    axiam_mgmt_subject_alt_name_t *names[1] = { &neither };
    body.subject_alt_names = names;
    body.subject_alt_names_count = 1;
    axiam_mgmt_generated_certificate_t *out = NULL;

    axiam_error_kind_t rc = axiam_certificates_generate(c, &body, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, rc);
    TEST_ASSERT_NULL(out);
    TEST_ASSERT_EQUAL_INT_MESSAGE(before, mgmt_request_count(),
        "a SubjectAltName with neither wire key set must be refused before any "
        "request, not silently dropped from the array");
    TEST_ASSERT_NOT_NULL(strstr(err.message, "certificates.generate"));
    TEST_ASSERT_NOT_NULL(strstr(err.message, "rule 2"));
    axiam_client_free(c);
}

/* Same defect, the other operation that carries `subject_alt_names` on the wire. */
static void test_an_out_of_range_subject_alt_name_kind_is_refused_not_dropped(void) {
    mgmt_mount(200, "{}");
    axiam_client_t *c = mgmt_signed_in_client();
    int before = mgmt_request_count();
    axiam_error_t err;
    axiam_mgmt_sign_certificate_csr_request_t body;
    memset(&body, 0, sizeof(body));
    axiam_mgmt_subject_alt_name_t garbage = {
        (axiam_mgmt_subject_alt_name_kind_t) 99, (char *) "api.example.com" };
    axiam_mgmt_subject_alt_name_t *names[1] = { &garbage };
    body.subject_alt_names = names;
    body.subject_alt_names_count = 1;
    axiam_mgmt_certificate_t *out = NULL;

    axiam_error_kind_t rc = axiam_certificates_sign_csr(c, &body, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, rc);
    TEST_ASSERT_NULL(out);
    TEST_ASSERT_EQUAL_INT_MESSAGE(before, mgmt_request_count(),
        "an out-of-range SubjectAltName kind must be refused before any request, "
        "not silently mis-tagged onto \"dns\"");
    TEST_ASSERT_NOT_NULL(strstr(err.message, "certificates.sign_csr"));
    axiam_client_free(c);
}

/* I4 twin: a request whose SubjectAltName elements ARE well-formed still reaches the
 * wire -- the fix above must not refuse the shape it was already right about. */
static void test_a_well_formed_subject_alt_name_still_reaches_the_wire(void) {
    mgmt_mount(200,
        "{\"cert_type\": \"Server\", \"created_at\": \"2026-08-26T00:00:00Z\", "
        "\"fingerprint\": \"example\", \"id\": \"" UUID "\", \"issuer_ca_id\": \"" UUID "\", "
        "\"key_algorithm\": \"Rsa4096\", \"metadata\": {}, \"not_after\": "
        "\"2026-08-26T00:00:00Z\", \"not_before\": \"2026-08-26T00:00:00Z\", "
        "\"public_cert_pem\": \"example\", \"status\": \"Active\", \"subject\": \"example\", "
        "\"tenant_id\": \"" UUID "\", \"chain_pem\": \"example\", "
        "\"private_key_pem\": \"example\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_certificate_request_t body;
    memset(&body, 0, sizeof(body));
    axiam_mgmt_subject_alt_name_t dns = { AXIAM_MGMT_SUBJECT_ALT_NAME_DNS,
                                          (char *) "api.example.com" };
    axiam_mgmt_subject_alt_name_t *names[1] = { &dns };
    body.subject_alt_names = names;
    body.subject_alt_names_count = 1;
    axiam_mgmt_generated_certificate_t *out = NULL;

    axiam_error_kind_t rc = axiam_certificates_generate(c, &body, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, rc);
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_STRING("POST", mgmt_last_method());
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_body(), "\"dns\":\"api.example.com\""));
    axiam_mgmt_generated_certificate_free(out);
    axiam_client_free(c);
}

/* ---- rule 3: implicit ids, with a per-call override --------------------- */

static void test_org_id_is_implicit_from_the_client(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_ca_certificate_page_t *page = NULL;

    axiam_ca_certificates_list(c, NULL, NULL, &page, &err);

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), UUID));
    axiam_mgmt_ca_certificate_page_free(page);
    axiam_client_free(c);
}

static void test_a_scope_overrides_the_implicit_org_id(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_call_scope_t scope = { OTHER_ORG, NULL };
    axiam_mgmt_ca_certificate_page_t *page = NULL;

    axiam_ca_certificates_list(c, &scope, NULL, &page, &err);

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), OTHER_ORG));
    axiam_mgmt_ca_certificate_page_free(page);
    axiam_client_free(c);
}

/*
 * The flat-symbol form gets rule 3's "no shared object to re-scope" for free.
 * A handle-based SDK has to promise that ->in_org() COPIES; here the override is an
 * argument, so one call's scope cannot reach the next by construction.
 */
static void test_a_scope_does_not_leak_into_the_next_call(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    mgmt_mount_next(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_call_scope_t scope = { OTHER_ORG, NULL };
    axiam_mgmt_ca_certificate_page_t *page = NULL;

    axiam_ca_certificates_list(c, &scope, NULL, &page, &err);
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), OTHER_ORG));
    axiam_mgmt_ca_certificate_page_free(page);

    page = NULL;
    axiam_ca_certificates_list(c, NULL, NULL, &page, &err);
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_path(), UUID));
    axiam_mgmt_ca_certificate_page_free(page);
    axiam_client_free(c);
}

/* ---- rule 4: paging ------------------------------------------------------ */

static void test_page_total_is_not_the_item_count(void) {
    char body[1024];
    snprintf(body, sizeof body, "{\"items\":[%s,%s],\"total\":97}", ROLE_JSON, ROLE_JSON);
    mgmt_mount(200, body);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_page_t *page = NULL;

    axiam_roles_list(c, NULL, &page, &err);

    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_INT(97, (int) page->total);
    TEST_ASSERT_EQUAL_INT(2, (int) page->count);
    axiam_mgmt_role_page_free(page);
    axiam_client_free(c);
}

/* Contract 1.59 R-30 (C-3): §27.4 rule 4's auto-paging form. `_all` walks from the first
 * page to the empty one that ends the walk, advancing `offset` by `limit`, and returns
 * every item in one page whose `total` is the server's. */
static void test_the_auto_pager_walks_to_exhaustion(void) {
    char first[1024], second[1024];
    snprintf(first, sizeof first, "{\"items\":[%s,%s],\"total\":3,\"offset\":0,\"limit\":50}", ROLE_JSON, ROLE_JSON);
    snprintf(second, sizeof second, "{\"items\":[%s],\"total\":3,\"offset\":2,\"limit\":50}", ROLE_JSON);
    mgmt_mount(200, first);
    mgmt_mount_next(200, second);
    mgmt_mount_next(200, "{\"items\":[],\"total\":3,\"offset\":3,\"limit\":50}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_page_t *all = NULL;

    /* NULL: from the first page at the server's default size. */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_roles_list_all(c, NULL, &all, &err));
    TEST_ASSERT_EQUAL_INT(4, mgmt_request_count()); /* sign-in + three pages */
    /* Each page starts after the rows received so far. */
    static const char *const offsets[] = {"offset=0", "offset=2", "offset=3"};
    for (int i = 0; i < 3; i++) {
        TEST_ASSERT_NOT_NULL(strstr(mgmt_url_at(1 + i), offsets[i]));
        TEST_ASSERT_NOT_NULL(strstr(mgmt_url_at(1 + i), "limit=50"));
        TEST_ASSERT_NULL_MESSAGE(strstr(mgmt_url_at(1 + i), "search="), "no term, no key");
    }
    TEST_ASSERT_NOT_NULL(all);
    TEST_ASSERT_EQUAL_INT(3, (int) all->count);
    TEST_ASSERT_EQUAL_INT(3, (int) all->total);
    TEST_ASSERT_EQUAL_INT(0, (int) all->request.offset);
    for (size_t i = 0; i < all->count; i++) TEST_ASSERT_NOT_NULL(all->items[i]);
    axiam_mgmt_role_page_free(all);
    axiam_client_free(c);
}

/* A failure mid-walk is the walk's answer: nothing partial comes back as though it were
 * the whole set (§27.4 rule 4, "never silently truncate"). */
static void test_the_auto_pager_never_returns_a_partial_walk(void) {
    char first[1024];
    snprintf(first, sizeof first, "{\"items\":[%s],\"total\":9,\"offset\":0,\"limit\":1}", ROLE_JSON);
    mgmt_mount(200, first);
    mgmt_mount_next(404, "{\"error\":\"not_found\",\"message\":\"gone\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_page_t *all = (axiam_mgmt_role_page_t *) &err; /* overwritten */
    axiam_mgmt_page_req_t req = {0, 1, NULL};
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ, axiam_roles_list_all(c, &req, &all, &err));
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ERR_NOT_FOUND, axiam_mgmt_error_class(&err));
    TEST_ASSERT_NULL(all);
    TEST_ASSERT_EQUAL_INT(3, mgmt_request_count());
    axiam_client_free(c);
}

static void test_page_next_advances_by_the_limit(void) {
    axiam_mgmt_page_req_t first = { 0, 25 };
    axiam_mgmt_page_req_t second = axiam_mgmt_page_next(first);
    axiam_mgmt_page_req_t third = axiam_mgmt_page_next(second);

    TEST_ASSERT_EQUAL_INT(25, (int) second.offset);
    TEST_ASSERT_EQUAL_INT(25, (int) second.limit);
    TEST_ASSERT_EQUAL_INT(50, (int) third.offset);
}

static void test_page_next_clamps_nonsense(void) {
    axiam_mgmt_page_req_t weird = { -10, 0 };
    axiam_mgmt_page_req_t next = axiam_mgmt_page_next(weird);

    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_DEFAULT_LIMIT, (int) next.limit);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_DEFAULT_LIMIT, (int) next.offset);
}

static void test_paging_reaches_the_query_string(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_page_req_t page_req = { 100, 25 };
    axiam_mgmt_role_page_t *page = NULL;

    axiam_roles_list(c, &page_req, &page, &err);

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "offset=100"));
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "limit=25"));
    axiam_mgmt_role_page_free(page);
    axiam_client_free(c);
}

/* ---- rule 4: search ------------------------------------------------------ */

/*
 * A term on the page request reaches the QUERY STRING.
 *
 * Asserted on the URL rather than on the argument, because a term the SDK accepts and
 * never sends is exactly the failure this test exists for: every caller-side assertion
 * still passes while the server returns the unfiltered set.
 */
static void test_a_search_term_reaches_the_query_string(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_page_req_t page_req = { 0, 25, "ada" };
    axiam_mgmt_role_page_t *page = NULL;

    axiam_roles_list(c, &page_req, &page, &err);

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "search=ada"));
    axiam_mgmt_role_page_free(page);
    axiam_client_free(c);
}

/* With no term, no `search` key is sent at all. `?search=` is a filter matching nothing,
 * which is a different request from not filtering. */
static void test_no_search_term_sends_no_search_key(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_page_req_t page_req = { 0, 25, NULL };
    axiam_mgmt_role_page_t *page = NULL;

    axiam_roles_list(c, &page_req, &page, &err);

    TEST_ASSERT_NULL(strstr(mgmt_last_url(), "search"));
    axiam_mgmt_role_page_free(page);
    axiam_client_free(c);
}

/*
 * An empty or all-whitespace term is the SAME request as none.
 *
 * A search box that fires on every keystroke sends one the moment it is cleared, and
 * "rows containing the empty string" is a different question from "all rows".
 */
static void test_a_blank_search_term_is_the_same_request_as_none(void) {
    const char *blanks[] = { "", "   ", "\t\n " };
    for (size_t i = 0; i < sizeof blanks / sizeof blanks[0]; i++) {
        mgmt_reset();
        mgmt_mount(200, "{\"items\":[],\"total\":0}");
        axiam_client_t *c = mgmt_signed_in_client();
        axiam_error_t err;
        axiam_mgmt_page_req_t page_req = { 0, 25, blanks[i] };
        axiam_mgmt_role_page_t *page = NULL;

        axiam_roles_list(c, &page_req, &page, &err);

        TEST_ASSERT_NULL_MESSAGE(strstr(mgmt_last_url(), "search"),
                                 "a blank term must send no search key");
        axiam_mgmt_role_page_free(page);
        axiam_client_free(c);
    }
}

/*
 * The term is normalised, never TRUNCATED.
 *
 * The server caps its length; re-implementing that cap here would make a client-side
 * truncation the server would not have made into a silently different query the caller
 * cannot see.
 */
static void test_a_search_term_is_not_truncated(void) {
    char term[301];
    memset(term, 'a', sizeof term - 1);
    term[sizeof term - 1] = '\0';

    mgmt_mount(200, "{\"items\":[],\"total\":0}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_page_req_t page_req = { 0, 25, term };
    axiam_mgmt_role_page_t *page = NULL;

    axiam_roles_list(c, &page_req, &page, &err);

    const char *sent = strstr(mgmt_last_url(), "search=");
    TEST_ASSERT_NOT_NULL(sent);
    TEST_ASSERT_EQUAL_INT(300, (int) strspn(sent + strlen("search="), "a"));
    axiam_mgmt_role_page_free(page);
    axiam_client_free(c);
}

/* Normalisation in isolation: leading whitespace is skipped, and blank means absent. */
static void test_page_search_normalises_a_term(void) {
    TEST_ASSERT_NULL(axiam_mgmt_page_search(NULL));
    TEST_ASSERT_NULL(axiam_mgmt_page_search(""));
    TEST_ASSERT_NULL(axiam_mgmt_page_search("   "));
    TEST_ASSERT_NULL(axiam_mgmt_page_search("\t\n\r "));
    TEST_ASSERT_EQUAL_STRING("ada", axiam_mgmt_page_search("ada"));
    TEST_ASSERT_EQUAL_STRING("ada", axiam_mgmt_page_search("   ada"));
}

/*
 * A walk carries the term on EVERY request, not only the first (§27.4 rule 4).
 *
 * Asserted on each request, not on the count: a walk that filtered only its first
 * request returns the matches followed by the unfiltered tail, which reads as a server
 * bug from the caller's side.
 */
static void test_a_walk_carries_the_search_term_on_every_request(void) {
    char body[1024];
    snprintf(body, sizeof body, "{\"items\":[%s],\"total\":3}", ROLE_JSON);
    mgmt_mount(200, body);
    mgmt_mount_next(200, "{\"items\":[],\"total\":3}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_page_req_t req = { 0, 1, "ad" };

    for (;;) {
        axiam_mgmt_role_page_t *page = NULL;
        axiam_roles_list(c, &req, &page, &err);
        TEST_ASSERT_NOT_NULL(strstr(mgmt_last_url(), "search=ad"));
        int empty = !page || page->count == 0;
        /* Derived from the PAGE's own request, which is how a caller walks -- so this
         * asserts the term survived the round trip through the page, not merely that
         * axiam_mgmt_page_next() copies a struct member. */
        if (!empty) req = axiam_mgmt_page_next(page->request);
        axiam_mgmt_role_page_free(page);
        if (empty) break;
    }

    /* The login is the first of the three; the walk is the other two. */
    TEST_ASSERT_EQUAL_INT(3, mgmt_request_count());
    axiam_client_free(c);
}

/* ---- §27.11: model additions -------------------------------------------- */

/*
 * An unrecognised enum value decodes, and does not take the rest of the page with it.
 *
 * The page below carries two tenants and only the second has a `kind` this SDK has never
 * seen. That blast radius is what §27.11 rule 1 is about: the caller asked for both.
 */
static void test_an_unknown_enum_value_does_not_lose_the_page(void) {
    char body[2048];
    snprintf(body, sizeof body,
             "{\"items\":[%s,%s],\"total\":2}",
             TENANT_STANDARD_JSON, TENANT_FUTURE_JSON);
    mgmt_mount(200, body);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_tenant_page_t *page = NULL;

    axiam_tenants_list(c, NULL, NULL, &page, &err);

    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_INT(2, (int) page->count);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_TENANT_KIND_STANDARD, page->items[0]->kind);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_TENANT_KIND_UNKNOWN, page->items[1]->kind);
    axiam_mgmt_tenant_page_free(page);
    axiam_client_free(c);
}

/* An absent `kind` is not an error, and is not invented either (§27.11 rule 1). */
static void test_an_absent_tenant_kind_is_absent(void) {
    char body[1024];
    snprintf(body, sizeof body, "{\"items\":[%s],\"total\":1}", TENANT_LEGACY_JSON);
    mgmt_mount(200, body);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_tenant_page_t *page = NULL;

    axiam_tenants_list(c, NULL, NULL, &page, &err);

    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_INT(0, page->items[0]->has_kind);
    axiam_mgmt_tenant_page_free(page);
    axiam_client_free(c);
}

/*
 * `trusted_anchors` keeps "absent" distinct from zero (§27.11 rule 3).
 *
 * "the listener trusts no CAs" and "there was no listener to ask" are different
 * operational states, and only one of them is a problem.
 */
static void test_trusted_anchors_keeps_absent_distinct_from_zero(void) {
    axiam_mgmt_set_mtls_trust_anchor_t body = { 1 };
    axiam_error_t err;

    /* Nothing was reloaded: a plaintext deployment, or client_auth off. The server says
     * so by omitting the count, and the SDK must not report that as "trusts zero CAs". */
    mgmt_mount(200,
               "{\"ca_certificate_id\":\"" UUID "\",\"message\":\"stored\","
               "\"mtls_trust_anchor\":true,\"restart_required\":true}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_mtls_trust_anchor_response_t *absent = NULL;
    axiam_ca_certificates_set_mtls_trust_anchor(c, NULL, UUID, &body, &absent, &err);
    TEST_ASSERT_NOT_NULL(absent);
    TEST_ASSERT_EQUAL_INT(0, absent->has_trusted_anchors);
    axiam_mgmt_mtls_trust_anchor_response_free(absent);
    axiam_client_free(c);

    /* The listener WAS reloaded and now trusts none. A different operational state, and
     * the only one of the two that is a problem. */
    mgmt_reset();
    mgmt_mount(200,
               "{\"ca_certificate_id\":\"" UUID "\",\"message\":\"reloaded\","
               "\"mtls_trust_anchor\":false,\"restart_required\":false,"
               "\"trusted_anchors\":0}");
    c = mgmt_signed_in_client();
    axiam_mgmt_mtls_trust_anchor_response_t *zero = NULL;
    axiam_ca_certificates_set_mtls_trust_anchor(c, NULL, UUID, &body, &zero, &err);
    TEST_ASSERT_NOT_NULL(zero);
    TEST_ASSERT_EQUAL_INT(1, zero->has_trusted_anchors);
    TEST_ASSERT_EQUAL_INT(0, (int) zero->trusted_anchors);
    axiam_mgmt_mtls_trust_anchor_response_free(zero);
    axiam_client_free(c);
}

/*
 * `bound_service_account_id` is populated by `certificates.list` and NULL on `get`, with
 * no second request to fill it in (§27.11 rule 4).
 */
static void test_the_certificate_projection_is_list_only(void) {
    char body[2048];
    snprintf(body, sizeof body, "{\"items\":[%s],\"total\":1}", CERT_BOUND_JSON);
    mgmt_mount(200, body);
    mgmt_mount_next(200, CERT_UNBOUND_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_certificate_page_t *page = NULL;
    axiam_mgmt_certificate_t *one = NULL;

    axiam_certificates_list(c, NULL, &page, &err);
    axiam_certificates_get(c, UUID, &one, &err);

    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_INT(1, (int) page->count);
    TEST_ASSERT_EQUAL_STRING(OTHER_ORG, page->items[0]->bound_service_account_id);
    TEST_ASSERT_NOT_NULL(one);
    /* NULL means "this read does not carry it", not "there is nothing bound" -- and the
     * SDK does not go and fetch it: two calls in, two requests out. */
    TEST_ASSERT_NULL(one->bound_service_account_id);
    /* Three: the login, the list, the get. Not four -- nothing went back for the
     * projection the `get` did not carry. */
    TEST_ASSERT_EQUAL_INT(3, mgmt_request_count());

    axiam_mgmt_certificate_page_free(page);
    axiam_mgmt_certificate_free(one);
    axiam_client_free(c);
}

/*
 * `certificates.sign_csr` (F-1/C-1, contract 1.45) answers the EXISTING `Certificate` --
 * not `GeneratedCertificate`, whose `private_key_pem` is mandatory. There is no key to
 * return for a CSR-signed certificate, and the type-level guarantee is that
 * `axiam_certificates_sign_csr`'s `out` is `axiam_mgmt_certificate_t **`: had the generator
 * emitted `axiam_mgmt_generated_certificate_t **` instead, this file would not compile.
 */
static void test_sign_csr_answers_a_plain_certificate_not_a_generated_one(void) {
    mgmt_mount(200, CERT_UNBOUND_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_sign_certificate_csr_request_t body;
    memset(&body, 0, sizeof(body));
    body.issuer_ca_id = UUID;
    body.csr_pem = "-----BEGIN CERTIFICATE REQUEST-----";
    body.cert_type = AXIAM_MGMT_CERTIFICATE_TYPE_DEVICE;
    body.validity_days = 90;
    axiam_mgmt_certificate_t *out = NULL;

    axiam_error_kind_t rc = axiam_certificates_sign_csr(c, &body, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, rc);
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_STRING("POST", mgmt_last_method());
    TEST_ASSERT_EQUAL_STRING("/api/v1/certificates/sign-csr", mgmt_last_path());
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_body(), "-----BEGIN CERTIFICATE REQUEST-----"));
    /* No key field to leave null or empty -- the STRUCT has no such member. A
     * `GeneratedCertificate` in this slot would still compile if the field were merely
     * unpopulated; the guarantee here is stronger than that. */
    TEST_ASSERT_NULL(strstr(mgmt_last_body(), "private_key"));

    axiam_mgmt_certificate_free(out);
    axiam_client_free(c);
}

/*
 * The struct-level guarantee above holds because `Certificate`'s generated model has no
 * slot to carry a private key through at all -- proven here at the model layer rather
 * than assumed from the operation's signature: even a response that carried one (a
 * malformed or malicious server) cannot make it out through parse+build, because there is
 * nowhere on the struct for it to land.
 */
axiam_mgmt_certificate_t *axiam_mgmt_certificate_parse(const cJSON *src);
cJSON *axiam_mgmt_certificate_build(const axiam_mgmt_certificate_t *value);

static void test_the_certificate_model_has_no_private_key_field_at_all(void) {
    char src_json[2048];
    snprintf(src_json, sizeof src_json, "{%s,\"private_key_pem\":\"MALICIOUS\"}", CERT_FIELDS);
    cJSON *src = cJSON_Parse(src_json);
    TEST_ASSERT_NOT_NULL(src);

    axiam_mgmt_certificate_t *model = axiam_mgmt_certificate_parse(src);
    TEST_ASSERT_NOT_NULL(model);

    cJSON *rebuilt = axiam_mgmt_certificate_build(model);
    TEST_ASSERT_NOT_NULL(rebuilt);
    TEST_ASSERT_NULL(cJSON_GetObjectItemCaseSensitive(rebuilt, "private_key_pem"));
    char *rebuilt_json = cJSON_PrintUnformatted(rebuilt);
    TEST_ASSERT_NOT_NULL(rebuilt_json);
    TEST_ASSERT_NULL(strstr(rebuilt_json, "MALICIOUS"));
    TEST_ASSERT_NULL(strstr(rebuilt_json, "private_key"));

    free(rebuilt_json);
    cJSON_Delete(rebuilt);
    axiam_mgmt_certificate_free(model);
    cJSON_Delete(src);
}

/* A bare-array endpoint returns a LIST, never a page (§27.4 rule 4). The type system
 * carries the distinction here: there is no `total` to misread. */
static void test_a_bare_array_is_a_list_not_a_page(void) {
    char body[1024];
    snprintf(body, sizeof body, "[%s]", ROLE_JSON);
    mgmt_mount(200, body);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_user_assignment_list_t *list = NULL;

    axiam_error_kind_t rc = axiam_roles_list_users(c, UUID, &list, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, rc);
    TEST_ASSERT_NOT_NULL(list);
    TEST_ASSERT_EQUAL_INT(1, (int) list->count);
    axiam_mgmt_role_user_assignment_list_free(list);
    axiam_client_free(c);
}

/* ---- rule 5: sparse bodies ---------------------------------------------- */

static void test_a_sparse_update_sends_only_what_you_set(void) {
    mgmt_mount(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_role_t body;
    memset(&body, 0, sizeof body);
    body.name = (char *) "renamed";
    axiam_mgmt_role_t *out = NULL;

    axiam_roles_update(c, UUID, &body, &out, &err);

    TEST_ASSERT_EQUAL_STRING("{\"name\":\"renamed\"}", mgmt_last_body());
    axiam_mgmt_role_free(out);
    axiam_client_free(c);
}

/*
 * An optional scalar left alone is OMITTED, and setting it to 0 is NOT the same thing.
 * This is why optional scalars carry a `has_` flag instead of a sentinel: `is_global`
 * false is a value a caller means, and no sentinel could represent both it and "unset".
 */
static void test_an_optional_false_is_sent_not_swallowed(void) {
    mgmt_mount(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_role_t body;
    memset(&body, 0, sizeof body);
    body.is_global = 0;
    body.has_is_global = 1;
    axiam_mgmt_role_t *out = NULL;

    axiam_roles_update(c, UUID, &body, &out, &err);

    TEST_ASSERT_EQUAL_STRING("{\"is_global\":false}", mgmt_last_body());
    axiam_mgmt_role_free(out);
    axiam_client_free(c);
}

static void test_an_empty_sparse_body_sends_nothing(void) {
    mgmt_mount(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_role_t body;
    memset(&body, 0, sizeof body);
    axiam_mgmt_role_t *out = NULL;

    axiam_roles_update(c, UUID, &body, &out, &err);

    TEST_ASSERT_EQUAL_STRING("{}", mgmt_last_body());
    axiam_mgmt_role_free(out);
    axiam_client_free(c);
}

/* ---- rule 6 + rule 7: deletes and the classification table -------------- */

static void test_a_second_delete_is_not_found(void) {
    mgmt_mount(204, NULL);
    mgmt_mount_next(404, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_roles_delete(c, UUID, &err));

    axiam_error_kind_t rc = axiam_roles_delete(c, UUID, &err);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ, rc);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ERR_NOT_FOUND, axiam_mgmt_error_class(&err));
    axiam_client_free(c);
}

/*
 * Rule 7's parent column, which is the counter-intuitive half and the one a port gets
 * wrong. 404 and 409 are AUTHZ -- a multi-tenant server answers 404 for another tenant's
 * object precisely so a caller cannot enumerate it -- while 400/422 are NETWORK.
 */
static void test_every_classification_keeps_its_rule7_parent(void) {
    struct { long status; axiam_error_kind_t kind; axiam_mgmt_error_class_t cls; } cases[] = {
        { 404, AXIAM_ERR_AUTHZ,   AXIAM_MGMT_ERR_NOT_FOUND },
        { 409, AXIAM_ERR_AUTHZ,   AXIAM_MGMT_ERR_CONFLICT },
        { 400, AXIAM_ERR_NETWORK, AXIAM_MGMT_ERR_VALIDATION },
        { 422, AXIAM_ERR_NETWORK, AXIAM_MGMT_ERR_VALIDATION },
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        mgmt_reset();
        mgmt_mount(cases[i].status, NULL);
        axiam_client_t *c = mgmt_signed_in_client();
        axiam_error_t err;
        axiam_mgmt_role_t *out = NULL;

        axiam_error_kind_t rc = axiam_roles_get(c, UUID, &out, &err);

        TEST_ASSERT_EQUAL_INT(cases[i].kind, rc);
        TEST_ASSERT_EQUAL_INT(cases[i].cls, axiam_mgmt_error_class(&err));
        TEST_ASSERT_NULL(out);
        axiam_client_free(c);
    }
}

/* A status rule 7 does not name keeps the §2 mapping and reports no class. */
static void test_an_unrelated_status_has_no_management_class(void) {
    mgmt_mount(403, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;

    axiam_error_kind_t rc = axiam_roles_get(c, UUID, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ, rc);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ERR_NONE, axiam_mgmt_error_class(&err));
    axiam_client_free(c);
}

/* The global §2 mapper is deliberately NOT changed: a bare 404 is still NETWORK there,
 * because that is right for every non-management call in the SDK. */
static void test_the_global_status_mapper_is_untouched(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_error_kind_from_http_status(404));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ, axiam_error_kind_from_http_status(409));
}

static void test_error_class_of_null_and_success_is_none(void) {
    axiam_error_t err;
    axiam_error_reset(&err);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ERR_NONE, axiam_mgmt_error_class(NULL));
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_ERR_NONE, axiam_mgmt_error_class(&err));
}

/* ---- rule 8: only GET is retried ---------------------------------------- */

static void test_a_failed_get_is_retried(void) {
    mgmt_mount(503, NULL);
    mgmt_mount_next(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;

    axiam_error_kind_t rc = axiam_roles_get(c, UUID, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_OK, rc);
    TEST_ASSERT_EQUAL_INT(3, mgmt_request_count());  /* login + two GET attempts */
    axiam_mgmt_role_free(out);
    axiam_client_free(c);
}

static void test_a_failed_write_is_not_retried(void) {
    mgmt_mount(503, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_update_role_t body;
    memset(&body, 0, sizeof body);
    axiam_mgmt_role_t *out = NULL;

    axiam_roles_update(c, UUID, &body, &out, &err);

    TEST_ASSERT_EQUAL_INT(2, mgmt_request_count());  /* login + exactly one attempt */
    axiam_client_free(c);
}

/* A 4xx is a decisive answer, not a transport failure -- re-sending it just spends the
 * caller's rate limit to be told the same thing again. */
static void test_a_rejected_get_is_not_retried(void) {
    mgmt_mount(422, NULL);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;

    axiam_roles_get(c, UUID, &out, &err);

    TEST_ASSERT_EQUAL_INT(2, mgmt_request_count());
    axiam_client_free(c);
}

/* Contract 1.59 R-30 (C-2): rule 8 says a management GET "MAY be retried per §16" --
 * so it is retried the §16 way, not three immediate attempts on a 5xx alone. */
static void test_a_get_retry_waits_the_section_16_backoff(void) {
    mgmt_mount(503, NULL);
    mgmt_mount_next(502, NULL);
    mgmt_mount_next(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_roles_get(c, UUID, &out, &err));
    TEST_ASSERT_EQUAL_INT(4, mgmt_request_count()); /* login + three GET attempts */
    TEST_ASSERT_EQUAL_INT_MESSAGE(2, mgmt_sleep_count(), "a wait before each retry");
    TEST_ASSERT_EQUAL_INT(200, (int) mgmt_sleep_ms(0)); /* base x 2^0, jitter at its top */
    TEST_ASSERT_EQUAL_INT(400, (int) mgmt_sleep_ms(1)); /* base x 2^1 */
    axiam_mgmt_role_free(out);
    axiam_client_free(c);
}

static void test_a_get_is_retried_on_408_and_429_with_retry_after_as_a_floor(void) {
    mgmt_mount(429, "{\"error\":\"rate_limited\"}");
    mgmt_mount_retry_after("3");
    mgmt_mount_next(408, NULL);
    mgmt_mount_next(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_roles_get(c, UUID, &out, &err));
    TEST_ASSERT_EQUAL_INT(4, mgmt_request_count());
    TEST_ASSERT_EQUAL_INT(2, mgmt_sleep_count());
    TEST_ASSERT_EQUAL_INT_MESSAGE(3000, (int) mgmt_sleep_ms(0), "Retry-After floors the wait");
    TEST_ASSERT_EQUAL_INT(400, (int) mgmt_sleep_ms(1));
    axiam_mgmt_role_free(out);
    axiam_client_free(c);

    /* The budget is three attempts in all: a third 503 is the answer. */
    mgmt_reset();
    mgmt_mount(503, NULL);
    mgmt_mount_next(503, NULL);
    mgmt_mount_next(503, NULL);
    mgmt_mount_next(200, ROLE_JSON);
    c = mgmt_signed_in_client();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_roles_get(c, UUID, &out, &err));
    TEST_ASSERT_EQUAL_INT(4, mgmt_request_count());
    TEST_ASSERT_EQUAL_INT(2, mgmt_sleep_count());
    axiam_client_free(c);
}

/* §16.1: the switch that disables retrying is honoured on this surface too. */
static void test_a_get_is_not_retried_when_retry_is_disabled(void) {
    mgmt_mount(503, NULL);
    mgmt_mount_next(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    c->retry_enabled = 0; /* what axiam_client_config_set_retry_enabled(cfg, 0) sets */
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_roles_get(c, UUID, &out, &err));
    TEST_ASSERT_EQUAL_INT(2, mgmt_request_count()); /* login + exactly one attempt */
    TEST_ASSERT_EQUAL_INT(0, mgmt_sleep_count());
    axiam_client_free(c);
}

/* A 409 on a GET is the server telling the truth (rule 8), and a write is never retried,
 * whatever the status. */
static void test_a_conflict_and_a_rate_limited_write_are_not_retried(void) {
    mgmt_mount(409, "{\"error\":\"conflict\",\"message\":\"x\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTHZ, axiam_roles_get(c, UUID, &out, &err));
    TEST_ASSERT_EQUAL_INT(2, mgmt_request_count());
    axiam_client_free(c);

    mgmt_reset();
    mgmt_mount(429, NULL);
    mgmt_mount_retry_after("1");
    c = mgmt_signed_in_client();
    axiam_mgmt_update_role_t body;
    memset(&body, 0, sizeof body);
    axiam_roles_update(c, UUID, &body, &out, &err);
    TEST_ASSERT_EQUAL_INT(2, mgmt_request_count());
    TEST_ASSERT_EQUAL_INT(0, mgmt_sleep_count());
    axiam_client_free(c);
}

/* ---- rule 10: nothing is cached ----------------------------------------- */

static void test_the_same_read_twice_is_two_wire_calls(void) {
    mgmt_mount(200, ROLE_JSON);
    mgmt_mount_next(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *a = NULL, *b = NULL;

    axiam_roles_get(c, UUID, &a, &err);
    axiam_roles_get(c, UUID, &b, &err);

    TEST_ASSERT_EQUAL_INT(3, mgmt_request_count());
    axiam_mgmt_role_free(a);
    axiam_mgmt_role_free(b);
    axiam_client_free(c);
}

/* ---- §27.5: one-time secrets -------------------------------------------- */

/* A Sensitive reaches the wire in the clear -- otherwise the server would receive the
 * literal redaction placeholder as somebody's password. */
static void test_a_secret_reaches_the_wire_unredacted(void) {
    mgmt_mount(200, "{\"id\":\"" UUID "\"}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_user_request_t body;
    memset(&body, 0, sizeof body);
    body.username = (char *) "alice";
    body.email = (char *) "alice@example.com";
    body.password = axiam_sensitive_new("hunter2");
    axiam_mgmt_user_response_t *out = NULL;

    axiam_users_create(c, &body, &out, &err);

    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_body(), "hunter2"));
    TEST_ASSERT_NULL(strstr(mgmt_last_body(), "[SENSITIVE]"));
    axiam_sensitive_free(body.password);
    axiam_mgmt_user_response_free(out);
    axiam_client_free(c);
}

/* ...and the same value stringifies redacted everywhere else (§7 rule 3). */
static void test_the_same_secret_is_redacted_in_an_ordinary_rendering(void) {
    axiam_sensitive_t *s = axiam_sensitive_new("hunter2");

    TEST_ASSERT_EQUAL_STRING("[SENSITIVE]", axiam_sensitive_to_string(s));
    TEST_ASSERT_EQUAL_STRING("hunter2", axiam_sensitive_reveal(s));

    axiam_sensitive_free(s);
}

/* ---- transport edges ----------------------------------------------------- */

static void test_a_non_json_body_is_a_network_error(void) {
    mgmt_mount(200, "not json at all");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;

    axiam_error_kind_t rc = axiam_roles_get(c, UUID, &out, &err);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, rc);
    TEST_ASSERT_NULL(out);
    axiam_client_free(c);
}

/* §27.4 rule 2 (contract 1.77): an id that is not a UUID gets no request at all, so a raw '/'
 * cannot retarget one. */
static void test_a_path_parameter_that_is_not_a_uuid_is_refused(void) {
    mgmt_mount(200, ROLE_JSON);
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_role_t *out = NULL;
    int before = mgmt_request_count();

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_roles_get(c, "a/b", &out, &err));

    TEST_ASSERT_EQUAL_INT(before, mgmt_request_count());
    TEST_ASSERT_NULL(out);
    axiam_client_free(c);
}

/*
 * An unknown enum value DECODES, to a constant of its own — it is never mapped to
 * whichever constant happens to be first (CONTRACT.md §27.11 rule 1).
 *
 * This assertion was inverted in contract 1.31. It used to require `from_wire` to report
 * -1 for an unrecognised value, and the reason that was wrong is blast radius: the caller
 * of a failing parse has no way to keep the rest of the record, so one field of one row on
 * a page took the whole page down — including the rows the caller did ask for.
 *
 * What the old assertion was PROTECTING is still true and still asserted below: the value
 * is not silently read as ACTIVE. `UNKNOWN` is a constant of its own, it is deliberately
 * NOT the zero value a calloc'd struct starts at, and its wire spelling is the empty
 * string — which no server value is, so carrying it back into an update is refused by the
 * server rather than written as a spelling it never used.
 */
static void test_an_unknown_enum_value_decodes_without_becoming_a_known_one(void) {
    axiam_mgmt_user_status_t status;
    TEST_ASSERT_EQUAL_INT(0, axiam_mgmt_user_status_from_wire("Active", &status));
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_STATUS_ACTIVE, status);

    TEST_ASSERT_EQUAL_INT(0, axiam_mgmt_user_status_from_wire("Ascended", &status));
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_USER_STATUS_UNKNOWN, status);
    TEST_ASSERT_TRUE(AXIAM_MGMT_USER_STATUS_UNKNOWN != AXIAM_MGMT_USER_STATUS_ACTIVE);
    TEST_ASSERT_TRUE(AXIAM_MGMT_USER_STATUS_UNKNOWN != 0);

    /* A NULL argument is still a caller error, and still reported. */
    TEST_ASSERT_EQUAL_INT(-1, axiam_mgmt_user_status_from_wire(NULL, &status));

    TEST_ASSERT_EQUAL_STRING("Active", axiam_mgmt_user_status_to_wire(AXIAM_MGMT_USER_STATUS_ACTIVE));
    TEST_ASSERT_EQUAL_STRING("", axiam_mgmt_user_status_to_wire(AXIAM_MGMT_USER_STATUS_UNKNOWN));
}

/* Every free is NULL-safe, so a failed parse's cleanup path is not itself a crash. */
static void test_frees_tolerate_null(void) {
    axiam_mgmt_role_free(NULL);
    axiam_mgmt_role_page_free(NULL);
    axiam_mgmt_role_user_assignment_list_free(NULL);
    TEST_PASS();
}

/* ---- C-R1-2: the response-size bound is per operation ---------------------- */

static void test_export_operations_ask_for_the_export_size_bound(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;

    axiam_mgmt_bytes_t *body = NULL;
    mgmt_mount(200, "{}");
    (void)axiam_tenants_export_audit(c, NULL, UUID, &body, &err);
    axiam_mgmt_bytes_free(body);
    TEST_ASSERT_EQUAL_size_t(AXIAM_MAX_EXPORT_RESPONSE_BYTES, mgmt_last_max_response_bytes());
    TEST_ASSERT_EQUAL_INT(0, mgmt_last_discard_body()); /* §27.8: the body is returned */

    mgmt_mount(200, "{}");
    (void)axiam_privacy_download_export(c, UUID, &body, &err);
    axiam_mgmt_bytes_free(body);
    TEST_ASSERT_EQUAL_size_t(AXIAM_MAX_EXPORT_RESPONSE_BYTES, mgmt_last_max_response_bytes());
    TEST_ASSERT_EQUAL_INT(0, mgmt_last_discard_body());

    /* An ordinary operation keeps the transport default (0 = 16 MiB). */
    mgmt_mount(200, ROLE_JSON);
    axiam_mgmt_role_t *role = NULL;
    (void)axiam_roles_get(c, UUID, &role, &err);
    TEST_ASSERT_EQUAL_size_t(0, mgmt_last_max_response_bytes());
    TEST_ASSERT_EQUAL_INT(0, mgmt_last_discard_body());
    axiam_mgmt_role_free(role);
    axiam_client_free(c);
}

/* ---- C-R3-1: a capped response is not retried by the management surface ---- */

static int g_capped_export_calls;

static int capped_transport(void *ctx, const axiam_http_request_t *req,
                            axiam_http_response_t *resp) {
    (void)ctx;
    memset(resp, 0, sizeof *resp);
    if (strstr(req->url, "/account/export/")) {
        g_capped_export_calls++;
        resp->status = 0;
        resp->transport_err = AXIAM_TRANSPORT_ERR_BODY_CAP;
        resp->transport_msg = strdup("response body exceeded the size cap");
        return 1;
    }
    resp->status = 200; /* the login */
    resp->body = strdup("{\"authenticated\":true,\"mfa_required\":false}");
    return 0;
}

static void capped_no_sleep(void *ctx, long ms) { (void)ctx; (void)ms; }

/* `privacy.download_export` is a single-use GET. With §16 retry ENABLED a transport failure is
 * retried, but a body past the size cap is the one failure that is not: the server answered and
 * has already consumed the token, so a second GET would only turn the cap into a 404. */
static void test_a_capped_download_export_is_sent_once_and_reported_as_the_size_cap(void) {
    g_capped_export_calls = 0;
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com/");
    axiam_client_config_set_tenant_id(cfg, UUID);
    axiam_client_config_set_org_id(cfg, UUID);
    axiam_client_config_set_retry_enabled(cfg, 1);
    axiam_client_config_set_transport(cfg, capped_transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(c);
    c->sleep_fn = capped_no_sleep;
    axiam_login_result_t res;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_login(c, "admin@example.com", "pw", &res, &err));
    axiam_login_result_dispose(&res);

    axiam_mgmt_bytes_t *body = NULL;
    TEST_ASSERT_EQUAL(AXIAM_ERR_NETWORK, axiam_privacy_download_export(c, "tok-1", &body, &err));
    TEST_ASSERT_NULL(body);
    TEST_ASSERT_EQUAL_INT(1, g_capped_export_calls);
    TEST_ASSERT_EQUAL_INT(AXIAM_TRANSPORT_ERR_BODY_CAP, (int)err.transport_cause);
    axiam_client_free(c);
}

/* A number from the server beyond the C type is clamped, never converted out of range. */
/* Generated, and declared only where it is used (as test_management_models_generated.c does). */
axiam_mgmt_certificate_policy_t *axiam_mgmt_certificate_policy_parse(const cJSON *src);

static void test_huge_management_numbers_are_clamped(void) {
    mgmt_mount(200, "{\"items\":[],\"total\":1e300}");
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_mgmt_ca_certificate_page_t *page = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL(AXIAM_OK, axiam_ca_certificates_list(c, NULL, NULL, &page, &err));
    TEST_ASSERT_TRUE(page->total == LONG_MAX);
    axiam_mgmt_ca_certificate_page_free(page);
    axiam_client_free(c);

    cJSON *src = cJSON_Parse("{\"default_cert_validity_days\":1e300,"
                             "\"max_cert_validity_days\":-1e300}");
    axiam_mgmt_certificate_policy_t *p = axiam_mgmt_certificate_policy_parse(src);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_TRUE(p->default_cert_validity_days == LONG_MAX);
    TEST_ASSERT_TRUE(p->max_cert_validity_days == LONG_MIN);
    axiam_mgmt_certificate_policy_free(p);
    cJSON_Delete(src);
}


int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_without_a_session_nothing_is_sent);
    RUN_TEST(test_a_null_valued_subject_alt_name_is_refused_not_dropped);
    RUN_TEST(test_an_out_of_range_subject_alt_name_kind_is_refused_not_dropped);
    RUN_TEST(test_a_well_formed_subject_alt_name_still_reaches_the_wire);
    RUN_TEST(test_org_id_is_implicit_from_the_client);
    RUN_TEST(test_a_scope_overrides_the_implicit_org_id);
    RUN_TEST(test_a_scope_does_not_leak_into_the_next_call);
    RUN_TEST(test_page_total_is_not_the_item_count);
    RUN_TEST(test_the_auto_pager_walks_to_exhaustion);
    RUN_TEST(test_the_auto_pager_never_returns_a_partial_walk);
    RUN_TEST(test_page_next_advances_by_the_limit);
    RUN_TEST(test_page_next_clamps_nonsense);
    RUN_TEST(test_paging_reaches_the_query_string);
    RUN_TEST(test_a_search_term_reaches_the_query_string);
    RUN_TEST(test_no_search_term_sends_no_search_key);
    RUN_TEST(test_a_blank_search_term_is_the_same_request_as_none);
    RUN_TEST(test_a_search_term_is_not_truncated);
    RUN_TEST(test_page_search_normalises_a_term);
    RUN_TEST(test_a_walk_carries_the_search_term_on_every_request);
    RUN_TEST(test_an_unknown_enum_value_does_not_lose_the_page);
    RUN_TEST(test_an_absent_tenant_kind_is_absent);
    RUN_TEST(test_trusted_anchors_keeps_absent_distinct_from_zero);
    RUN_TEST(test_the_certificate_projection_is_list_only);
    RUN_TEST(test_sign_csr_answers_a_plain_certificate_not_a_generated_one);
    RUN_TEST(test_the_certificate_model_has_no_private_key_field_at_all);
    RUN_TEST(test_a_bare_array_is_a_list_not_a_page);
    RUN_TEST(test_a_sparse_update_sends_only_what_you_set);
    RUN_TEST(test_an_optional_false_is_sent_not_swallowed);
    RUN_TEST(test_an_empty_sparse_body_sends_nothing);
    RUN_TEST(test_a_second_delete_is_not_found);
    RUN_TEST(test_every_classification_keeps_its_rule7_parent);
    RUN_TEST(test_an_unrelated_status_has_no_management_class);
    RUN_TEST(test_the_global_status_mapper_is_untouched);
    RUN_TEST(test_error_class_of_null_and_success_is_none);
    RUN_TEST(test_a_failed_get_is_retried);
    RUN_TEST(test_a_failed_write_is_not_retried);
    RUN_TEST(test_a_rejected_get_is_not_retried);
    RUN_TEST(test_a_get_retry_waits_the_section_16_backoff);
    RUN_TEST(test_a_get_is_retried_on_408_and_429_with_retry_after_as_a_floor);
    RUN_TEST(test_a_get_is_not_retried_when_retry_is_disabled);
    RUN_TEST(test_a_conflict_and_a_rate_limited_write_are_not_retried);
    RUN_TEST(test_the_same_read_twice_is_two_wire_calls);
    RUN_TEST(test_a_secret_reaches_the_wire_unredacted);
    RUN_TEST(test_the_same_secret_is_redacted_in_an_ordinary_rendering);
    RUN_TEST(test_a_non_json_body_is_a_network_error);
    RUN_TEST(test_a_path_parameter_that_is_not_a_uuid_is_refused);
    RUN_TEST(test_an_unknown_enum_value_decodes_without_becoming_a_known_one);
    RUN_TEST(test_export_operations_ask_for_the_export_size_bound);
    RUN_TEST(test_a_capped_download_export_is_sent_once_and_reported_as_the_size_cap);
    RUN_TEST(test_frees_tolerate_null);
    RUN_TEST(test_huge_management_numbers_are_clamped);
    return UNITY_END();
}
