/*
 * Contract 1.75, group A: a guard states its audience (§10.1 "Rule 6 at start-up", §11.2
 * rule 12 and §10.1 rule 14), and the range of the signed time claims on an access token.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "jwt_fixture.h"
#include "test_util.h"

#define RESOURCE "44444444-4444-4444-4444-444444444444"
#define OTHER_RESOURCE "55555555-5555-5555-5555-555555555555"

static struct {
    char *jwks;
    int requests;       /* every request, the JWKS one included */
    int checks;
    int tickets;
    int allowed;
} g;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    g.requests++;
    if (strstr(req->url, "/oauth2/jwks")) {
        resp_fill(resp, 200, g.jwks, NULL);
    } else if (strstr(req->url, "/authz/check")) {
        g.checks++;
        resp_fill(resp, 200, g.allowed ? "{\"allowed\":true}" : "{\"allowed\":false}", NULL);
    } else if (strstr(req->url, "/.well-known/uma2-configuration")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.com\","
                  "\"token_endpoint\":\"https://iam.example.com/oauth2/token\","
                  "\"permission_endpoint\":\"https://iam.example.com/uma/permission\","
                  "\"resource_registration_endpoint\":\"https://iam.example.com/uma/rreg\","
                  "\"permission_ticket_lifetime\":60}", NULL);
    } else if (strstr(req->url, "/uma/permission")) {
        g.tickets++;
        resp_fill(resp, 201, "{\"ticket\":\"t-1\"}", NULL);
    } else {
        resp_fill(resp, 404, NULL, NULL);
    }
    return 0;
}

void setUp(void) { memset(&g, 0, sizeof(g)); g.allowed = 1; }
void tearDown(void) { free(g.jwks); g.jwks = NULL; }

/* ---- fixtures ---- */

/* A token for the test tenant, user-9, expiring in 15 minutes unless `members` states an
 * `exp` of its own. */
static char *token_with(const char *typ, const char *tenant, const char *members) {
    char payload[900], exp[40] = "";
    if (!strstr(members, "\"exp\":") || strstr(members, "\"permissions\""))
        snprintf(exp, sizeof(exp), ",\"exp\":%lld", (long long)time(NULL) + 900);
    snprintf(payload, sizeof(payload), "{\"sub\":\"user-9\",\"tenant_id\":\"%s\"%s%s}",
             tenant, exp, members);
    char *token = NULL;
    free(g.jwks);
    TEST_ASSERT_EQUAL_INT(0, jwt_make_hdr("k1", typ, payload, &token, &g.jwks));
    return token;
}
static char *token_of(const char *members) {
    return token_with("at+jwt", AXIAM_TEST_TENANT_ID, members);
}

static axiam_client_config_t *base_config(void) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    return cfg;
}
static axiam_client_t *client_of(axiam_client_config_t *cfg) {
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL_MESSAGE(c, err.message);
    axiam_client_config_free(cfg);
    return c;
}
/* A started guard expecting `aud` (NULL takes the opt-out instead). */
static axiam_client_t *guard_client(const char *aud, int permission_tokens) {
    axiam_client_config_t *cfg = base_config();
    if (aud) axiam_client_config_set_expected_audience(cfg, aud);
    else axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
    axiam_client_config_set_accept_permission_tokens(cfg, permission_tokens);
    axiam_client_t *c = client_of(cfg);
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_guard_init(c, &err), err.message);
    return c;
}

static axiam_headers_t *bearer(const char *token) {
    char v[2048];
    snprintf(v, sizeof(v), "Bearer %s", token);
    return axiam_kv_append(NULL, "Authorization", v);
}

/* require_auth of a token carrying `members`. */
static int auth_status(axiam_client_t *c, char *token) {
    axiam_headers_t *h = bearer(token);
    int st = (int)axiam_require_auth(c, h);
    axiam_kv_free(h);
    free(token);
    return st;
}

/* ---- starting ---- */

/* `cfg` is refused at axiam_guard_init(), every guard then answers 500 to a valid token
 * without a request, and the verify function reports the configuration. */
static void expect_refused(axiam_client_config_t *cfg, const char *names) {
    char *token = token_of(",\"aud\":\"a\",\"roles\":[\"admin\"]");
    axiam_client_t *c = client_of(cfg);
    axiam_headers_t *h = bearer(token);
    const char *roles[] = {"admin"};
    char *challenge = NULL;
    axiam_error_t err;

    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_MISCONFIGURED, axiam_require_auth(c, h)); /* before init */
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_guard_init(c, &err));
    TEST_ASSERT_EQUAL_INT(400, err.transport_cause);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(err.message, names), err.message);

    TEST_ASSERT_EQUAL_INT(500, axiam_require_auth(c, h));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_auth_ex(c, "GET", h));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_role(c, h, roles, 1));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_access(c, h, "a", RESOURCE, NULL));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_access(c, h, "a", "", NULL));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_access_uma(c, h, "a", RESOURCE, NULL, NULL,
                                                        &challenge));
    TEST_ASSERT_EQUAL_INT(500, axiam_require_auth_mcp(c, h, &challenge));
    TEST_ASSERT_NULL(challenge);
    TEST_ASSERT_EQUAL_INT(500, axiam_require_access_mcp(c, h, "a", RESOURCE, "s", &challenge));
    TEST_ASSERT_NULL(challenge);
    TEST_ASSERT_EQUAL_INT(0, g.requests);

    axiam_kv_free(h);
    free(token);
    axiam_client_free(c);
}

/* The verify functions refuse the CALL (not a 401) for a valid token. */
static void expect_verify_refused(axiam_client_config_t *cfg) {
    char *token = token_of(",\"aud\":\"a\"");
    axiam_client_t *c = client_of(cfg);
    axiam_error_t err;
    char *claims = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_jwt_verify(c, token, &claims, &err));
    TEST_ASSERT_EQUAL_INT(400, err.transport_cause);
    TEST_ASSERT_NULL(claims);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                          axiam_jwt_verify_ex(c, token, AXIAM_JWT_VERIFY_EXPIRY, NULL, &err));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK,
                          axiam_jwt_verify_with_evidence(c, token, "t", NULL, &err));
    /* Before the token is read. */
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_jwt_verify(c, "junk", NULL, &err));
    TEST_ASSERT_EQUAL_INT(0, g.requests);
    free(token);
    axiam_client_free(c);
}

/* §28.5 rule 3: the document announces one resource, so the guard admits one audience. */
static void test_a_metadata_url_with_several_audiences_fails(void) {
    static const char *two[] = {"https://mcp.example.com", "axiam:user"};
    static const char *same[] = {"https://mcp.example.com", "https://mcp.example.com"};
    axiam_client_config_t *cfg = base_config();
    axiam_client_config_set_expected_audiences(cfg, two, 2);
    axiam_client_config_set_resource_metadata_url(cfg, "https://mcp.example.com/.well-known/x");
    expect_refused(cfg, "exactly one value");

    cfg = base_config();
    axiam_client_config_set_expected_audiences(cfg, same, 2);
    axiam_client_config_set_resource_metadata_url(cfg, "https://mcp.example.com/.well-known/x");
    axiam_client_t *c = client_of(cfg);
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, axiam_guard_init(c, &err), err.message);
    axiam_client_free(c);
}

/* §11.2 rule 13: with no subject there is no call, since the server would then decide for this
 * application's own account. */
static void test_an_empty_subject_is_refused_without_a_call(void) {
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"sub\":\"\",\"aud\":\"a\",\"tenant_id\":\"%s\",\"exp\":%lld}",
             AXIAM_TEST_TENANT_ID, (long long)time(NULL) + 900);
    char *token = NULL;
    free(g.jwks);
    TEST_ASSERT_EQUAL_INT(0, jwt_make_hdr("k1", "at+jwt", payload, &token, &g.jwks));
    axiam_client_t *c = guard_client("a", 0);
    axiam_headers_t *h = bearer(token);
    TEST_ASSERT_EQUAL_INT(AXIAM_GUARD_UNAUTHENTICATED,
                          axiam_require_access(c, h, "a", RESOURCE, NULL));
    TEST_ASSERT_EQUAL_INT(0, g.checks);
    axiam_kv_free(h);
    free(token);
    axiam_client_free(c);
}

static void test_start_without_audience_or_opt_out_fails(void) {
    const char *blank_member[] = {"a", ""};
    for (int variant = 0; variant < 5; variant++) {
        axiam_client_config_t *cfg = base_config();
        if (variant == 1) axiam_client_config_set_expected_audience(cfg, "");
        if (variant == 2) axiam_client_config_set_expected_audience(cfg, "  ");
        if (variant == 3) axiam_client_config_set_expected_audiences(cfg, blank_member, 0);
        if (variant == 4) axiam_client_config_set_expected_audiences(cfg, blank_member, 2);
        axiam_client_config_t *copy = base_config();
        if (variant == 4) axiam_client_config_set_expected_audiences(copy, blank_member + 1, 1);
        expect_refused(cfg, "or accept_any_tenant_audience");
        expect_verify_refused(copy);
    }
}

static void test_start_with_audience_and_opt_out_fails(void) {
    for (int url = 0; url < 2; url++) {
        axiam_client_config_t *cfg = base_config();
        axiam_client_config_set_expected_audience(cfg, "a");
        axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
        if (url)
            axiam_client_config_set_resource_metadata_url(cfg, "https://mcp.example.com/.well-known/x");
        expect_refused(cfg, "accept_any_tenant_audience, not both");
    }
    /* With the metadata URL the opt-out is no way out: construction already refuses. */
    axiam_client_config_t *cfg = base_config();
    axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
    axiam_client_config_set_resource_metadata_url(cfg, "https://mcp.example.com/.well-known/x");
    axiam_error_t err;
    TEST_ASSERT_NULL(axiam_client_new(cfg, &err));
    TEST_ASSERT_NOT_NULL(strstr(err.message, "accept_any_tenant_audience"));
    axiam_client_config_free(cfg);
}

static void test_the_two_audience_forms_must_name_one_set(void) {
    const char *two[] = {"a", "b"};
    axiam_client_config_t *cfg = base_config();
    axiam_client_config_set_expected_audience(cfg, "a");
    axiam_client_config_set_expected_audiences(cfg, two, 2);
    expect_refused(cfg, "different audiences");

    const char *same[] = {"a", "a"};
    cfg = base_config();
    axiam_client_config_set_expected_audience(cfg, "a");
    axiam_client_config_set_expected_audiences(cfg, same, 2);
    axiam_client_t *c = client_of(cfg);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_guard_init(c, NULL));
    axiam_client_free(c);
}

static void test_null_client(void) {
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_guard_init(NULL, &err));
}

static void test_two_audiences_admit_either(void) {
    const char *two[] = {"a", "b"};
    axiam_client_config_t *cfg = base_config();
    axiam_client_config_set_expected_audiences(cfg, two, 2);
    axiam_client_t *c = client_of(cfg);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_guard_init(c, NULL));
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of(",\"aud\":\"a\"")));
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of(",\"aud\":[\"x\",\"b\"]")));
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_of(",\"aud\":\"c\"")));
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_of("")));
    axiam_client_free(c);
}

static void test_opt_out_relaxes_the_audience_alone(void) {
    axiam_client_t *c = guard_client(NULL, 0);
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of(",\"aud\":\"axiam:m2m\"")));
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of("")));
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_with(
        "at+jwt", "99999999-9999-4999-8999-999999999999", "")));
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_of(",\"exp\":1000")));
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_with("JWT", AXIAM_TEST_TENANT_ID, "")));
    axiam_client_free(c);
}

static void test_a_client_without_a_guard_is_not_affected(void) {
    axiam_client_free(client_of(base_config()));
}

/* The audience is checked under every claim policy, not only with its own flag. */
static void test_partial_policy_still_checks_the_audience(void) {
    axiam_client_t *c = guard_client("a", 0);
    char *token = token_of(",\"aud\":\"b\"");
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH,
                          axiam_jwt_verify_ex(c, token, AXIAM_JWT_VERIFY_EXPIRY, NULL, &err));
    free(token);
    axiam_client_free(c);
}

/* ---- the signed time claims ---- */

static void test_time_claims_out_of_range_are_refused(void) {
    static const char *const values[] = {
        "9007199254740992", "9223372036854775807", "1e300", "1e400", "-1e400", "-1", "\"1\"",
    };
    static const char *const names[] = {"exp", "nbf", "iat"};
    axiam_client_t *c = guard_client("a", 0);
    for (size_t n = 0; n < 3; n++) {
        for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); v++) {
            char members[100], what[80];
            snprintf(members, sizeof(members), ",\"aud\":\"a\",\"%s\":%s", names[n], values[v]);
            snprintf(what, sizeof(what), "%s = %s", names[n], values[v]);
            TEST_ASSERT_EQUAL_INT_MESSAGE(401, auth_status(c, token_of(members)), what);
        }
    }
    axiam_client_free(c);
}

/* ---- rule 14 ---- */

static const char *entry(const char *resource, const char *action, long long exp) {
    static char buf[400];
    snprintf(buf, sizeof(buf),
             ",\"aud\":\"axiam:user\",\"roles\":[\"admin\"],\"scope\":\"admin\",\"permissions\":"
             "[{\"resource_id\":\"%s\",\"resource_scopes\":[\"%s\"],\"exp\":%lld}]",
             resource, action, exp);
    return buf;
}
static const char *valid_entry(void) {
    return entry(RESOURCE, "read", (long long)time(NULL) + 600);
}

static const char *const UNREADABLE[] = {
    "null", "\"read\"", "{}", "[1]", "[{\"resource_id\":\"x\",\"resource_scopes\":[],\"exp\":1}]",
    "[{\"resource_id\":\"" RESOURCE "\",\"resource_scopes\":[1],\"exp\":1}]",
    "[{\"resource_id\":\"" RESOURCE "\",\"resource_scopes\":[],\"exp\":\"1\"}]",
    "[{\"resource_id\":\"" RESOURCE "\",\"resource_scopes\":[],\"exp\":1e300}]",
    "[{\"resource_id\":\"" RESOURCE "\",\"resource_scopes\":[]}]",
};

static char *rpt(const char *permissions) {
    char members[300];
    snprintf(members, sizeof(members), ",\"aud\":\"axiam:user\",\"permissions\":%s", permissions);
    return token_of(members);
}

static void test_a_permission_token_is_refused_by_default(void) {
    for (int opt_out = 0; opt_out < 2; opt_out++) {
        axiam_client_t *c = guard_client(opt_out ? NULL : "axiam:user", 0);
        TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_of(valid_entry())));
        TEST_ASSERT_EQUAL_INT(401, auth_status(c, rpt("[]")));
        for (size_t i = 0; i < sizeof(UNREADABLE) / sizeof(UNREADABLE[0]); i++)
            TEST_ASSERT_EQUAL_INT_MESSAGE(401, auth_status(c, rpt(UNREADABLE[i])), UNREADABLE[i]);
        axiam_client_free(c);
    }
}

static void test_the_opt_in_admits_a_well_formed_claim_only(void) {
    axiam_client_t *c = guard_client("axiam:user", 1);
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of(valid_entry())));
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, rpt("[]")));
    for (size_t i = 0; i < sizeof(UNREADABLE) / sizeof(UNREADABLE[0]); i++)
        TEST_ASSERT_EQUAL_INT_MESSAGE(401, auth_status(c, rpt(UNREADABLE[i])), UNREADABLE[i]);
    /* `exp` is a NumericDate (contract 1.75): 5.0, 1e10 and fractions are all readable. */
    static const char *const readable[] = {"5.0", "1e10", "1.5", "4102444800.25"};
    for (size_t i = 0; i < sizeof(readable) / sizeof(readable[0]); i++) {
        char permissions[200];
        snprintf(permissions, sizeof(permissions),
                 "[{\"resource_id\":\"" RESOURCE "\",\"resource_scopes\":[],\"exp\":%s}]",
                 readable[i]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(200, auth_status(c, rpt(permissions)), readable[i]);
    }
    /* The identity (the verified claims) carries the list; an ordinary one has no member. */
    char *token = token_of(valid_entry()), *claims = NULL;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_jwt_verify(c, token, &claims, &err));
    TEST_ASSERT_NOT_NULL(strstr(claims, "\"permissions\""));
    free(claims);
    free(token);
    TEST_ASSERT_EQUAL_INT(200, auth_status(c, token_of(",\"aud\":\"axiam:user\"")));
    /* The opt-in relaxes rule 14 alone. */
    TEST_ASSERT_EQUAL_INT(401, auth_status(c, token_of(",\"aud\":\"axiam:m2m\",\"permissions\":[]")));
    axiam_client_free(c);
}

/* require_access with `token`; returns the status. */
static int access_status(axiam_client_t *c, const char *token, const char *resource,
                         const char *action) {
    axiam_headers_t *h = bearer(token);
    int st = (int)axiam_require_access(c, h, action, resource, NULL);
    axiam_kv_free(h);
    return st;
}

static void test_require_access_within_the_permissions(void) {
    axiam_client_t *c = guard_client("axiam:user", 1);
    char *token = token_of(valid_entry());

    TEST_ASSERT_EQUAL_INT(200, access_status(c, token, RESOURCE, "read"));
    TEST_ASSERT_EQUAL_INT(1, g.checks);
    g.allowed = 0;
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, RESOURCE, "read"));
    TEST_ASSERT_EQUAL_INT(2, g.checks);

    g.allowed = 1;
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, RESOURCE, "write"));
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, RESOURCE, "rea"));
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, OTHER_RESOURCE, "read"));
    free(token);
    token = token_of(entry(RESOURCE, "read", (long long)time(NULL) - 3600));
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, RESOURCE, "read"));
    free(token);
    token = rpt("[]");
    TEST_ASSERT_EQUAL_INT(403, access_status(c, token, RESOURCE, "read"));
    free(token);
    TEST_ASSERT_EQUAL_INT(2, g.checks); /* none of the refusals asked the server */

    /* A UUID is compared as a value. */
    token = token_of(entry("AAAAAAAA-4444-4444-4444-444444444444", "read",
                           (long long)time(NULL) + 600));
    TEST_ASSERT_EQUAL_INT(200, access_status(c, token,
                                             "aaaaaaaa-4444-4444-4444-444444444444", "read"));
    free(token);
    axiam_client_free(c);
}

static void test_require_role_refuses_a_permission_token(void) {
    axiam_client_t *c = guard_client("axiam:user", 1);
    char *token = token_of(valid_entry());
    axiam_headers_t *h = bearer(token);
    const char *roles[] = {"admin"};
    TEST_ASSERT_EQUAL_INT(403, axiam_require_role(c, h, roles, 1));
    axiam_kv_free(h);
    free(token);
    axiam_client_free(c);
}

/* §20.7: the denial carries a ticket; the RPT for that pair is then admitted by a route that
 * opted in, and is 401 on one that did not. */
static void test_the_uma_loop(void) {
    axiam_client_t *c = guard_client("axiam:user", 1);
    axiam_sensitive_t *pat = axiam_sensitive_new("pat");
    axiam_uma_challenger_t challenger = {"r", "https://iam.example.com", pat};
    char *token = rpt("[]"), *challenge = NULL;
    axiam_headers_t *h = bearer(token);
    TEST_ASSERT_EQUAL_INT(403, axiam_require_access_uma(c, h, "read", RESOURCE, NULL,
                                                        &challenger, &challenge));
    TEST_ASSERT_NOT_NULL(challenge);
    TEST_ASSERT_EQUAL_INT(1, g.tickets);
    TEST_ASSERT_EQUAL_INT(0, g.checks);
    free(challenge);
    axiam_kv_free(h);
    free(token);

    token = token_of(valid_entry());
    TEST_ASSERT_EQUAL_INT(200, access_status(c, token, RESOURCE, "read"));
    axiam_client_free(c);
    c = guard_client("axiam:user", 0);
    TEST_ASSERT_EQUAL_INT(401, access_status(c, token, RESOURCE, "read"));
    free(token);
    axiam_sensitive_free(pat);
    axiam_client_free(c);
}

int main(void) {
    jwt_keep_key();
    UNITY_BEGIN();
    RUN_TEST(test_a_metadata_url_with_several_audiences_fails);
    RUN_TEST(test_an_empty_subject_is_refused_without_a_call);
    RUN_TEST(test_start_without_audience_or_opt_out_fails);
    RUN_TEST(test_start_with_audience_and_opt_out_fails);
    RUN_TEST(test_the_two_audience_forms_must_name_one_set);
    RUN_TEST(test_null_client);
    RUN_TEST(test_two_audiences_admit_either);
    RUN_TEST(test_opt_out_relaxes_the_audience_alone);
    RUN_TEST(test_a_client_without_a_guard_is_not_affected);
    RUN_TEST(test_partial_policy_still_checks_the_audience);
    RUN_TEST(test_time_claims_out_of_range_are_refused);
    RUN_TEST(test_a_permission_token_is_refused_by_default);
    RUN_TEST(test_the_opt_in_admits_a_well_formed_claim_only);
    RUN_TEST(test_require_access_within_the_permissions);
    RUN_TEST(test_require_role_refuses_a_permission_token);
    RUN_TEST(test_the_uma_loop);
    return UNITY_END();
}
