/* The session matrix (CONTRACT.md §9, §16, §17, §18): one client, users A then B, and a test
 * that holds and releases each answer. Order comes from semaphores and seams; nothing sleeps.
 * Row 15 (cancelling a caller) has no test: this API has no cancellation, and cancelling a
 * thread inside the SDK is not supported. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_manifest.h"
#include "axiam/management_ops.h"
#include "internal.h"
#include "opaque_fake.h"
#include "test_util.h"

fake_opaque_t g_fake_opaque;

#define RESOURCE "44444444-4444-4444-4444-444444444444"
#define TENANT_A "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
#define TENANT_B "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
#define TENANT_CFG "11111111-1111-1111-1111-111111111111"
#define ORG_CFG "22222222-2222-2222-2222-222222222222"
/* {"tenant_id":TENANT_x,"org_id":TENANT_x,"jti":"x"} */
#define JWT_A "h.eyJ0ZW5hbnRfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJvcmdfaWQiOiJhYWFhYWFhYS1hYWFhLTRhYWEtOGFhYS1hYWFhYWFhYWFhYWEiLCJqdGkiOiJhIn0.s"
#define JWT_B "h.eyJ0ZW5hbnRfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJvcmdfaWQiOiJiYmJiYmJiYi1iYmJiLTRiYmItOGJiYi1iYmJiYmJiYmJiYmIiLCJqdGkiOiJiIn0.s"

/* ------------------------------------------------------------------ */
/* A transport whose answers can be held                              */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *hold; /* path held once */
    int held_status;  /* 0: transport failure */
    const char *held_body, *held_cookie;
    sem_t entered, release;
} hold_t;

typedef struct {
    char url[256], csrf[64], body[512];
} seen_t;

#define HOLDS 3
static struct {
    pthread_mutex_t mtx;
    hold_t hold[HOLDS];
    seen_t seen[128];
    int n;
    char user; /* whom the next sign-in without a password names */
    const char *once_path, *once_body;
    int once_status;
    const char *always_path; /* every request to it is answered `always_status` */
    int always_status;
    const char *once_header; /* a header of the `once` answer */
} g;

static int sign_in_path(const char *url) {
    return strstr(url, "/auth/login") || strstr(url, "/auth/mfa/verify") ||
           strstr(url, "/auth/mfa/setup/confirm") || strstr(url, "/opaque/login/finish") ||
           strstr(url, "/authenticate/finish") || strstr(url, "/discoverable/finish") ||
           strstr(url, "/setup/register/finish") || strstr(url, "/federation/oidc/callback") ||
           strstr(url, "/federation/oauth2/callback") || strstr(url, "/federation/handoff") ||
           strstr(url, "/auth/device");
}

static void add_cookie(axiam_http_response_t *resp, char user) {
    char cookie[512];
    snprintf(cookie, sizeof(cookie), "axiam_access=%s; Path=/; Max-Age=0",
             user == 'b' ? JWT_B : JWT_A);
    resp->headers = axiam_kv_append(resp->headers, "Set-Cookie", cookie);
}

static void sign_in_answer(axiam_http_response_t *resp, char user) {
    char body[512];
    snprintf(body, sizeof(body),
             "{\"session_id\":\"s\",\"user_id\":\"u\",\"access_token\":\"t\",\"refresh_token\":\"r\","
             "\"token_type\":\"Bearer\",\"expires_in\":900,\"user\":{\"id\":\"%c\","
             "\"tenant_id\":\"%s\",\"organization_level\":true}}",
             user, user == 'b' ? TENANT_B : TENANT_A);
    resp_fill(resp, 200, body, user == 'b' ? "csrf-b" : "csrf-a");
    add_cookie(resp, user);
}

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    const char *url = req->url;
    const char *csrf = axiam_kv_get(req->headers, "X-CSRF-Token");
    memset(resp, 0, sizeof(*resp));

    pthread_mutex_lock(&g.mtx);
    if (g.n < 128) {
        seen_t *s = &g.seen[g.n++];
        snprintf(s->url, sizeof(s->url), "%s", url);
        snprintf(s->csrf, sizeof(s->csrf), "%s", csrf ? csrf : "");
        snprintf(s->body, sizeof(s->body), "%s", req->body ? req->body : "");
    }
    hold_t *h = NULL;
    for (int i = 0; i < HOLDS; i++) {
        if (g.hold[i].hold && strstr(url, g.hold[i].hold)) {
            h = &g.hold[i];
            h->hold = NULL;
            break;
        }
    }
    char user = req->body && strstr(req->body, "b@example") ? 'b'
                : req->body && strstr(req->body, "a@example") ? 'a' : g.user;
    int once = g.once_path && strstr(url, g.once_path);
    if (once) g.once_path = NULL;
    int always = g.always_path && strstr(url, g.always_path) ? g.always_status : 0;
    pthread_mutex_unlock(&g.mtx);

    if (h) {
        sem_post(&h->entered);
        sem_wait(&h->release);
        if (h->held_status == 0) return 1;
        if (h->held_status == 200 && sign_in_path(url) && !h->held_body) {
            sign_in_answer(resp, user);
            return 0;
        }
        resp_fill(resp, h->held_status, h->held_body ? h->held_body : "{\"expires_in\":900}",
                  "stale");
        if (h->held_cookie) resp->headers = axiam_kv_append(resp->headers, "Set-Cookie",
                                                            h->held_cookie);
        return 0;
    }
    if (always) {
        resp_fill(resp, always, strstr(url, "/oauth2/token") ? "{\"error\":\"access_denied\"}" : "{}", NULL);
        return 0;
    }
    if (once) {
        if (g.once_status == 0) return 1;
        resp_fill(resp, g.once_status, g.once_body, NULL);
        return 0;
    }
    if (sign_in_path(url)) {
        sign_in_answer(resp, user);
    } else if (strstr(url, "/opaque/login/start")) {
        resp_fill(resp, 200, "{\"opaque_session\":\"h\",\"ke2\":\"6b\",\"ksf\":\"argon2id\","
                             "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}", NULL);
    } else if (strstr(url, "/opaque/register/start")) {
        resp_fill(resp, 200, "{\"opaque_session\":\"h\",\"registration_response\":\"72\","
                             "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,"
                             "\"parallelism\":1}", NULL);
    } else if (strstr(url, "/auth/logout")) {
        resp_fill(resp, 204, NULL, NULL);
    } else if (strstr(url, "/.well-known/openid-configuration")) {
        resp_fill(resp, 200,
                  "{\"issuer\":\"https://iam.example.com\","
                  "\"authorization_endpoint\":\"https://iam.example.com/oauth2/authorize\","
                  "\"token_endpoint\":\"https://iam.example.com/oauth2/token\","
                  "\"userinfo_endpoint\":\"https://iam.example.com/oauth2/userinfo\","
                  "\"jwks_uri\":\"https://iam.example.com/oauth2/jwks\","
                  "\"revocation_endpoint\":\"https://iam.example.com/oauth2/revoke\","
                  "\"introspection_endpoint\":\"https://iam.example.com/oauth2/introspect\","
                  "\"end_session_endpoint\":\"https://iam.example.com/oauth2/logout\","
                  "\"backchannel_authentication_endpoint\":\"https://iam.example.com/oauth2/bc\","
                  "\"device_authorization_endpoint\":\"https://iam.example.com/oauth2/device_authorization\","
                  "\"response_types_supported\":[\"code\"],"
                  "\"id_token_signing_alg_values_supported\":[\"EdDSA\"],"
                  "\"scopes_supported\":[\"openid\"]}", NULL);
    } else if (strstr(url, "/oauth2/device_authorization")) {
        resp_fill(resp, 200, "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":"
                             "\"https://iam.example.com/device\",\"expires_in\":600,"
                             "\"interval\":5}", NULL);
    } else if (strstr(url, "/oauth2/token")) {
        resp_fill(resp, 400, "{\"error\":\"authorization_pending\"}", NULL);
    } else if (strstr(url, "/auth/refresh")) {
        resp_fill(resp, 200, "{\"expires_in\":900}", NULL);
    } else {
        resp_fill(resp, 200, "{\"allowed\":true,\"items\":[],\"total\":0}", NULL);
    }
    return 0;
}

/* Requests seen whose URL contains `path`, from index `from`. */
static int sent_from(int from, const char *path) {
    int n = 0;
    pthread_mutex_lock(&g.mtx);
    for (int i = from; i < g.n; i++)
        if (strstr(g.seen[i].url, path)) n++;
    pthread_mutex_unlock(&g.mtx);
    return n;
}

static int sent(const char *path) { return sent_from(0, path); }

static seen_t *last_sent(const char *path) {
    for (int i = g.n - 1; i >= 0; i--)
        if (strstr(g.seen[i].url, path)) return &g.seen[i];
    TEST_FAIL_MESSAGE(path);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* The client and its calls                                           */
/* ------------------------------------------------------------------ */

static axiam_client_t *client;

/* What the telemetry hook does, once. */
static void (*g_on_refresh)(void);
static void (*g_on_request_end)(void);

static void telemetry(void *ctx, const axiam_telemetry_event_t *event) {
    (void)ctx;
    void (*fn)(void) = NULL;
    pthread_mutex_lock(&g.mtx);
    if (event->kind == AXIAM_TELEMETRY_REFRESH) {
        fn = g_on_refresh;
        g_on_refresh = NULL;
    } else if (event->kind == AXIAM_TELEMETRY_REQUEST_END) {
        fn = g_on_request_end;
        g_on_request_end = NULL;
    }
    pthread_mutex_unlock(&g.mtx);
    if (fn) fn();
}

static axiam_client_t *new_client(const char *base, int bundled, int slug_only) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base);
    if (slug_only) {
        axiam_client_config_set_tenant_slug(cfg, "acme");
        axiam_client_config_set_org_slug(cfg, "org");
    } else {
        axiam_client_config_set_tenant_id(cfg, TENANT_CFG);
        axiam_client_config_set_org_id(cfg, ORG_CFG);
    }
    axiam_client_config_set_oidc_client_id(cfg, "client");
    axiam_client_config_set_oidc_client_secret(cfg, "secret");
    axiam_client_config_set_decision_memo_ttl(cfg, 5000);
    axiam_client_config_set_telemetry_hook(cfg, telemetry, NULL);
    if (!bundled) {
        /* Not key material: only the PEM shape is checked, and no handshake happens. */
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_config_set_client_cert(
                                            cfg, "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n",
                                            "-----BEGIN FAKE KEY-----\nZmFrZQ==\n"));
        axiam_client_config_set_transport(cfg, fake_transport, NULL);
    }
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL_MESSAGE(c, err.message);
    return c;
}

static axiam_error_kind_t login_as(const char *who) {
    axiam_login_result_t res;
    axiam_error_t err;
    char name[32];
    snprintf(name, sizeof(name), "%s@example.test", who);
    axiam_error_kind_t k = axiam_login(client, name, "pw", &res, &err);
    axiam_login_result_dispose(&res);
    return k;
}

static void login_b(void) { TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b")); }

static axiam_error_kind_t do_logout(void) {
    axiam_error_t err;
    return axiam_logout(client, &err);
}

static void logout(void) { (void)do_logout(); }

static void switch_tenant(void) {
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_set_acting_tenant(client, RESOURCE, &err));
}

static void switch_to_another_tenant(void) {
    axiam_error_t err;
    axiam_i_after_memo_key = NULL;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_set_acting_tenant(client, TENANT_B, &err));
}

static axiam_error_kind_t check(const char *action) {
    axiam_check_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_check_access(client, action, RESOURCE, NULL, NULL, &res, &err);
    axiam_check_result_dispose(&res);
    return k;
}

static axiam_error_kind_t batch(void) {
    axiam_check_input_t in = {0};
    in.action = "a";
    in.resource_id = RESOURCE;
    axiam_check_result_t out[1] = {{0}};
    size_t n = 0;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_batch_check(client, &in, 1, out, &n, &err);
    if (n) axiam_check_result_dispose(&out[0]);
    return k;
}

static axiam_error_kind_t management(void) {
    axiam_mgmt_user_response_page_t *page = NULL;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_users_list(client, NULL, &page, &err);
    axiam_mgmt_user_response_page_free(page);
    return k;
}

static axiam_error_kind_t list_all(void) {
    axiam_mgmt_user_response_page_t *page = NULL;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_users_list_all(client, NULL, &page, &err);
    axiam_mgmt_user_response_page_free(page);
    return k;
}

static axiam_error_kind_t account(void) {
    axiam_mfa_enrollment_t out;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_mfa_enroll(client, &out, &err);
    if (k == AXIAM_OK) axiam_mfa_enrollment_dispose(&out);
    return k;
}

static axiam_error_kind_t passkey_register_start(void) {
    axiam_webauthn_challenge_t out;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_webauthn_register_start(client, &out, &err);
    if (k == AXIAM_OK) axiam_webauthn_challenge_dispose(&out);
    return k;
}

static axiam_error_kind_t refresh(void) {
    axiam_error_t err;
    return axiam_refresh(client, &err);
}

static axiam_error_kind_t check_a(void) { return check("a"); }

/* ---- every sign-in kind ------------------------------------------ */

typedef axiam_error_kind_t (*sign_in_fn)(void);

static axiam_error_kind_t si_password(void) { return login_as("b"); }

static axiam_error_kind_t si_mfa_verify(void) {
    axiam_login_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_verify_mfa(client, "challenge", "123456", &res, &err);
    axiam_login_result_dispose(&res);
    return k;
}

static axiam_error_kind_t si_mfa_setup(void) {
    axiam_sensitive_t *token = axiam_sensitive_new("setup");
    axiam_login_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_mfa_setup_confirm(client, token, "123456", &res, &err);
    axiam_login_result_dispose(&res);
    axiam_sensitive_free(token);
    return k;
}

static axiam_error_kind_t si_opaque(void) {
    axiam_login_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_login_opaque(client, "b@example.test", "pw", &res, &err);
    axiam_login_result_dispose(&res);
    return k;
}

static axiam_error_kind_t passkey(int discoverable) {
    axiam_sensitive_t *state = axiam_sensitive_new("state");
    axiam_webauthn_login_t res;
    axiam_error_t err;
    axiam_error_kind_t k =
        discoverable
            ? axiam_webauthn_discoverable_finish(client, state, "{\"id\":\"k\"}", &res, &err)
            : axiam_webauthn_authenticate_finish(client, state, "{\"id\":\"k\"}", &res, &err);
    axiam_webauthn_login_dispose(&res);
    axiam_sensitive_free(state);
    return k;
}
static axiam_error_kind_t si_passkey(void) { return passkey(0); }
static axiam_error_kind_t si_discoverable(void) { return passkey(1); }

static axiam_error_kind_t si_passkey_setup(void) {
    axiam_sensitive_t *setup = axiam_sensitive_new("setup");
    axiam_sensitive_t *state = axiam_sensitive_new("state");
    axiam_login_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_webauthn_setup_register_finish(client, setup, state, "key",
                                                                "{\"id\":\"k\"}", &res, &err);
    axiam_login_result_dispose(&res);
    axiam_sensitive_free(setup);
    axiam_sensitive_free(state);
    return k;
}

static axiam_error_kind_t sso(int kind) {
    axiam_sso_complete_result_t res = {0};
    axiam_error_t err;
    axiam_error_kind_t k =
        kind == 0 ? axiam_sso_complete(client, "code", "state", &res, &err)
        : kind == 1 ? axiam_sso_complete_oauth2(client, "code", "state", &res, &err)
                    : axiam_sso_complete_handoff(client, "code", &res, &err);
    axiam_sso_complete_result_dispose(&res);
    return k;
}
static axiam_error_kind_t si_sso_oidc(void) { return sso(0); }
static axiam_error_kind_t si_sso_oauth2(void) { return sso(1); }
static axiam_error_kind_t si_sso_handoff(void) { return sso(2); }

static axiam_error_kind_t si_device(void) {
    axiam_device_auth_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_authenticate_device(client, &res, &err);
    axiam_device_auth_result_dispose(&res);
    return k;
}

static const struct {
    const char *name, *path;
    sign_in_fn fn;
    int cookie_session;
} SIGN_INS[] = {
    {"password", "/auth/login", si_password, 1},
    {"mfa verify", "/auth/mfa/verify", si_mfa_verify, 1},
    {"mfa setup confirm", "/auth/mfa/setup/confirm", si_mfa_setup, 1},
    {"opaque", "/opaque/login/finish", si_opaque, 1},
    {"passkey", "/authenticate/finish", si_passkey, 1},
    {"discoverable passkey", "/discoverable/finish", si_discoverable, 1},
    {"passkey setup", "/setup/register/finish", si_passkey_setup, 1},
    {"sso oidc", "/federation/oidc/callback", si_sso_oidc, 1},
    {"sso oauth2", "/federation/oauth2/callback", si_sso_oauth2, 1},
    {"sso handoff", "/federation/handoff", si_sso_handoff, 1},
    {"device certificate", "/auth/device", si_device, 0},
};
#define SIGN_IN_COUNT (sizeof(SIGN_INS) / sizeof(SIGN_INS[0]))

/* ---- running a call on its own thread, its answer held ----------- */

typedef struct {
    axiam_error_kind_t (*fn)(void);
    axiam_error_kind_t out;
    pthread_t thread;
} call_t;

static void *run_call(void *arg) {
    call_t *c = arg;
    c->out = c->fn();
    return NULL;
}

static void start(call_t *c, axiam_error_kind_t (*fn)(void)) {
    c->fn = fn;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&c->thread, NULL, run_call, c));
}

static hold_t *hold(int slot, const char *path, int status) {
    hold_t *h = &g.hold[slot];
    h->hold = path;
    h->held_status = status;
    h->held_body = h->held_cookie = NULL;
    return h;
}

static void held(call_t *c, int slot, axiam_error_kind_t (*fn)(void)) {
    start(c, fn);
    sem_wait(&g.hold[slot].entered);
}

static axiam_error_kind_t finish(call_t *c, int slot) {
    sem_post(&g.hold[slot].release);
    pthread_join(c->thread, NULL);
    return c->out;
}

/* A fresh client signed in as A. */
static void sign_in_a(void) {
    axiam_client_free(client);
    pthread_mutex_lock(&g.mtx);
    g.n = 0;
    g.user = 'b';
    for (int i = 0; i < HOLDS; i++) g.hold[i].hold = NULL;
    pthread_mutex_unlock(&g.mtx);
    g_on_refresh = g_on_request_end = NULL;
    g.once_path = g.always_path = NULL;
    g.once_header = NULL;
    client = new_client("https://iam.example.com", 0, 0);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
}

/* B's session is the one held: its CSRF token goes out and requests are answered. */
static void assert_signed_in_b(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check("after"));
    TEST_ASSERT_EQUAL_STRING("csrf-b", last_sent("/authz/check")->csrf);
}

static void assert_signed_out(void) {
    int before = g.n;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check("after"));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, management());
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, account());
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, refresh());
    TEST_ASSERT_EQUAL_INT_MESSAGE(before, g.n, "a request went out after the session ended");
}

/* ------------------------------------------------------------------ */
/* Rows                                                               */
/* ------------------------------------------------------------------ */

static void test_row01_a_late_refresh_changes_nothing_and_fails_its_waiters(void) {
    for (int status = 200; status <= 401; status += 201) {
        sign_in_a();
        hold(0, "/auth/refresh", status);
        call_t leader, follower;
        held(&leader, 0, refresh);
        start(&follower, refresh);
        /* The follower is waiting on the flight before B signs in. */
        for (;;) {
            pthread_mutex_lock(&client->refresh_mtx);
            int waiting = client->refresh_waiters;
            pthread_mutex_unlock(&client->refresh_mtx);
            if (waiting) break;
            sched_yield();
        }
        login_b();
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&leader, 0));
        pthread_join(follower.thread, NULL);
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, follower.out);
        assert_signed_in_b();
        TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    }
}

static void test_row03_a_logout_during_a_refresh_uses_it_and_restores_nothing(void) {
    sign_in_a();
    hold(0, "/auth/refresh", 200);
    call_t r, out;
    held(&r, 0, refresh);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&r, 0));
    pthread_join(out.thread, NULL);
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    /* The logout carried the token the refresh issued. */
    TEST_ASSERT_EQUAL_STRING("stale", last_sent("/auth/logout")->csrf);
    assert_signed_out();
}

static void row04(axiam_error_kind_t (*fn)(void), const char *path) {
    sign_in_a();
    hold(0, path, 401);
    call_t c;
    held(&c, 0, fn);
    login_b();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    TEST_ASSERT_EQUAL_INT(1, sent(path));
    TEST_ASSERT_EQUAL_INT(0, sent("/auth/refresh"));
    assert_signed_in_b();
}

static void test_row04_a_late_401_is_not_refreshed_or_replayed(void) {
    row04(check_a, "/authz/check");
    row04(batch, "/authz/check/batch");
    row04(management, "/api/v1/users");
    row04(account, "/auth/mfa/enroll");
    row04(passkey_register_start, "/webauthn/register/start");
}

static void test_row05_a_login_between_refresh_and_replay_stops_the_replay(void) {
    sign_in_a();
    g.once_path = "/authz/check";
    g.once_status = 401;
    g.once_body = "{}";
    g_on_refresh = login_b; /* after the refresh, before the replay */
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check_a());
    TEST_ASSERT_EQUAL_INT(1, sent("/authz/check"));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    assert_signed_in_b();
}

static void test_row06_a_logout_answered_after_a_new_login_leaves_it(void) {
    const int statuses[] = {204, 500, 0};
    for (int i = 0; i < 4; i++) {
        sign_in_a();
        hold_t *h = hold(0, "/auth/logout", i < 3 ? statuses[i] : 204);
        if (i == 3) h->held_cookie = "axiam_access=; Path=/; Max-Age=0";
        call_t c;
        held(&c, 0, do_logout);
        login_b();
        (void)finish(&c, 0);
        assert_signed_in_b();
    }
}

static void test_row07_every_logout_outcome_leaves_nothing(void) {
    const int statuses[] = {204, 500, 0};
    for (int i = 0; i < 3; i++) {
        sign_in_a(); /* the access cookie these sign-ins set is already expired */
        g.once_path = "/auth/logout";
        g.once_status = statuses[i];
        logout();
        assert_signed_out();
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b"));
        assert_signed_in_b();
    }
}

static void test_row08_a_sign_in_overtaken_by_a_logout_fails(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        sign_in_a();
        hold(0, SIGN_INS[i].path, 200);
        call_t c;
        held(&c, 0, SIGN_INS[i].fn);
        logout();
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_ERR_AUTH, finish(&c, 0), SIGN_INS[i].name);
        assert_signed_out();
    }
}

static void test_row08_a_login_overtaken_by_a_later_one_fails(void) {
    sign_in_a();
    hold(0, "/auth/mfa/verify", 200);
    g.user = 'a';
    call_t c;
    held(&c, 0, si_mfa_verify);
    login_b();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    assert_signed_in_b();
}

static axiam_error_kind_t si_password_a(void) { return login_as("a"); }

/* §9 test 20: the later sign-in fails and the earlier one succeeds afterwards. It was not
 * overtaken by any adopted sign-in, so it is adopted. */
static void test_row08_an_earlier_login_is_adopted_when_the_later_one_failed(void) {
    sign_in_a();
    hold(0, "/auth/login", 200);
    call_t c;
    held(&c, 0, si_password_a);
    g.once_path = "/auth/login";
    g.once_status = 401;
    g.once_body = "{}";
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, login_as("b"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, finish(&c, 0));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check("after"));
    TEST_ASSERT_EQUAL_STRING("csrf-a", last_sent("/authz/check")->csrf);
}

/* §9 test 20: a challenge answered after a later sign-in was adopted is not stored. */
static void test_row08_a_late_challenge_leaves_the_later_session(void) {
    sign_in_a();
    hold_t *h = hold(0, "/auth/login", 202);
    h->held_body = "{\"challenge_token\":\"c\",\"mfa_required\":true}";
    call_t c;
    held(&c, 0, si_password_a);
    login_b();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    assert_signed_in_b();
}

/* A logout between the two requests of an OPAQUE sign-in: nothing more is sent. */
static void test_row08_opaque_stops_after_a_logout(void) {
    sign_in_a();
    hold_t *h = hold(0, "/opaque/login/start", 200);
    h->held_body = "{\"opaque_session\":\"h\",\"ke2\":\"6b\",\"ksf\":\"argon2id\","
                   "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}";
    call_t c;
    held(&c, 0, si_opaque);
    logout();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    TEST_ASSERT_EQUAL_INT(0, sent("/opaque/login/finish"));
}

static void test_every_sign_in_works_when_nothing_overtakes_it(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        sign_in_a();
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, SIGN_INS[i].fn(), SIGN_INS[i].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, check("after"), SIGN_INS[i].name);
    }
}

/* A's session, with what was recorded about A. */
static void assert_still_a(const char *name) {
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, check("after"), name);
    TEST_ASSERT_EQUAL_STRING_MESSAGE("csrf-a", last_sent("/authz/check")->csrf, name);
    axiam_opaque_enrollment_t e;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK,
                                  axiam_opaque_enrollment_for_self(client, "pw", &e, &err), name);
    axiam_opaque_enrollment_dispose(&e);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(last_sent("/register/start")->body, TENANT_A), name);
}

static void test_row09_an_undecodable_or_challenged_sign_in_changes_nothing(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        sign_in_a();
        g.once_path = SIGN_INS[i].path;
        g.once_status = 200;
        g.once_body = "<html>";
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_OK, SIGN_INS[i].fn(), SIGN_INS[i].name);
        assert_still_a(SIGN_INS[i].name);
    }
    sign_in_a();
    g.once_path = "/auth/login";
    g.once_status = 202;
    g.once_body = "{\"challenge_token\":\"c\",\"mfa_required\":true}";
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b"));
    assert_still_a("mfa challenge");
    g.once_path = "/auth/login";
    g.once_status = 403;
    g.once_body = "{\"mfa_setup_required\":true,\"setup_token\":\"s\"}";
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b"));
    assert_still_a("mfa setup challenge");
}

static void test_row10_a_late_answer_writes_no_csrf_token(void) {
    static const struct {
        const char *path;
        axiam_error_kind_t (*fn)(void);
    } CALLS[] = {
        {"/api/v1/users", management},
        {"/auth/mfa/enroll", account},
        {"/webauthn/register/start", passkey_register_start},
        {"/authz/check", check_a},
    };
    for (size_t i = 0; i < 4; i++) {
        sign_in_a();
        hold(0, CALLS[i].path, 200);
        call_t c;
        held(&c, 0, CALLS[i].fn);
        login_b();
        (void)finish(&c, 0);
        assert_signed_in_b();
    }
}

static void test_row11_a_decision_answered_after_a_login_is_not_served_to_it(void) {
    sign_in_a();
    hold(0, "/authz/check", 200)->held_body = "{\"allowed\":true}";
    call_t c;
    held(&c, 0, check_a);
    login_b();
    (void)finish(&c, 0);
    int before = g.n;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check_a());
    TEST_ASSERT_EQUAL_INT(1, sent_from(before, "/authz/check"));
}

static void test_row11_a_decision_asked_while_a_login_runs_is_dropped_when_it_signs_in(void) {
    sign_in_a();
    hold(0, "/auth/login", 200);
    call_t c;
    held(&c, 0, si_password);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check_a()); /* answered for A, during B's login */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, finish(&c, 0));
    int before = g.n;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check_a());
    TEST_ASSERT_EQUAL_INT(1, sent_from(before, "/authz/check"));
}

static void test_row11_a_tenant_switch_and_a_refresh_drop_decisions(void) {
    sign_in_a();
    hold(0, "/authz/check", 200)->held_body = "{\"allowed\":true}";
    call_t c;
    held(&c, 0, check_a);
    switch_tenant();
    (void)finish(&c, 0);
    int before = g.n;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check_a());
    TEST_ASSERT_EQUAL_INT(1, sent_from(before, "/authz/check"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, refresh());
    before = g.n;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check_a());
    TEST_ASSERT_EQUAL_INT(1, sent_from(before, "/authz/check"));
}

static void (*const CHANGES[])(void) = {login_b, logout, switch_tenant};

#define ONE_USER                                                                              \
    "{\"items\":[{\"id\":\"33333333-3333-4333-8333-333333333333\",\"tenant_id\":\"t\","        \
    "\"username\":\"u\",\"email\":\"e\",\"status\":\"Active\",\"mfa_enabled\":false,"          \
    "\"email_verified_at\":null,\"created_at\":\"2026-01-01T00:00:00Z\","                      \
    "\"updated_at\":\"2026-01-01T00:00:00Z\",\"failed_login_attempts\":0,"                     \
    "\"metadata\":{}}],\"total\":9}"

static void test_row12_a_listing_stops_when_the_session_changes(void) {
    for (int i = 0; i < 3; i++) {
        sign_in_a();
        g.once_path = "/api/v1/users";
        g.once_status = 200;
        g.once_body = ONE_USER;
        g_on_request_end = CHANGES[i];
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, list_all());
        TEST_ASSERT_EQUAL_INT(1, sent("/api/v1/users"));
    }
}

static const axiam_mgmt_manifest_entity_t ENTITIES[] = {
    {.kind = AXIAM_MGMT_MANIFEST_PERMISSION, .key = "p", .name = "p", .action = "a",
     .description = "d"},
    {.kind = AXIAM_MGMT_MANIFEST_ROLE, .key = "r", .name = "r", .description = "d"},
};
static const axiam_mgmt_manifest_t MANIFEST = {.entities = ENTITIES, .count = 2};

static int g_apply;

static axiam_error_kind_t plan_or_apply(void) {
    axiam_error_t err;
    if (g_apply) {
        axiam_mgmt_apply_report_t report;
        axiam_error_kind_t k = axiam_mgmt_apply(client, &MANIFEST, &report, &err);
        axiam_mgmt_apply_report_dispose(&report);
        return k;
    }
    axiam_mgmt_plan_t *plan = NULL;
    axiam_error_kind_t k = axiam_mgmt_plan(client, &MANIFEST, &plan, &err);
    axiam_mgmt_plan_free(plan);
    return k;
}

static void test_row12_a_plan_and_an_apply_stop_when_the_session_changes(void) {
    for (g_apply = 0; g_apply < 2; g_apply++) {
        for (int i = 0; i < 3; i++) {
            sign_in_a();
            g_on_request_end = CHANGES[i]; /* after the first of the reads */
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, plan_or_apply());
            TEST_ASSERT_EQUAL_INT(1, sent("/api/v1/permissions") + sent("/api/v1/roles"));
        }
    }
}

static void test_row13_every_sign_in_leaves_what_a_refresh_needs(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        if (!SIGN_INS[i].cookie_session) continue; /* a device token has no refresh token */
        sign_in_a();
        axiam_client_free(client);
        client = new_client("https://iam.example.com", 0, 1); /* slugs only */
        g.user = 'b';
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, SIGN_INS[i].fn(), SIGN_INS[i].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, refresh(), SIGN_INS[i].name);
        const char *body = last_sent("/auth/refresh")->body;
        TEST_ASSERT_NOT_NULL_MESSAGE(strstr(body, "\"tenant_id\":\"" TENANT_B "\""),
                                     SIGN_INS[i].name);
        TEST_ASSERT_NOT_NULL_MESSAGE(strstr(body, "\"org_id\":\"" TENANT_B "\""),
                                     SIGN_INS[i].name);
    }
}

static void test_row16_a_refused_refresh_is_not_looped_or_reused(void) {
    sign_in_a();
    g.once_path = "/auth/refresh";
    g.once_status = 401;
    g.once_body = "{}";
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, refresh());
    hold(0, "/authz/check", 401);
    call_t c;
    held(&c, 0, check_a);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, refresh()); /* a new request, not the old answer */
    TEST_ASSERT_EQUAL_INT(2, sent("/auth/refresh"));
}

static void test_row16_after_a_late_refresh_the_next_one_is_new(void) {
    sign_in_a();
    hold(0, "/auth/refresh", 200);
    call_t c;
    held(&c, 0, refresh);
    login_b();
    (void)finish(&c, 0);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, refresh());
    TEST_ASSERT_EQUAL_INT(2, sent("/auth/refresh"));
}

/* B's refresh arrives while A's is still in flight: it takes nothing from it. */
static void test_row16_a_new_session_does_not_take_the_old_flight_s_result(void) {
    sign_in_a();
    hold(0, "/auth/refresh", 200);
    call_t old, mine;
    held(&old, 0, refresh);
    login_b();
    start(&mine, refresh);
    for (;;) {
        pthread_mutex_lock(&client->refresh_mtx);
        int waiting = client->refresh_waiters;
        pthread_mutex_unlock(&client->refresh_mtx);
        if (waiting) break;
        sched_yield();
    }
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&old, 0));
    pthread_join(mine.thread, NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, mine.out);
    TEST_ASSERT_EQUAL_INT(2, sent("/auth/refresh"));
}

/* A transport of the caller's own keeps its own cookies: a logout refused with 401 is
 * followed by one refresh and one more logout. */
static void test_row17_a_refused_logout_refreshes_once_on_a_custom_transport(void) {
    sign_in_a();
    g.once_path = "/auth/logout";
    g.once_status = 401;
    g.once_body = "{}";
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, do_logout());
    TEST_ASSERT_EQUAL_INT(2, sent("/auth/logout"));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    assert_signed_out();
}

/* A transport of the caller's own has one jar: after a newer sign-in the cookies in it are
 * that session's, so the logout sends nothing more. */
static void test_row17_a_logout_overtaken_by_a_sign_in_sends_nothing_more(void) {
    sign_in_a();
    g.once_path = "/auth/logout";
    g.once_status = 401;
    g.once_body = "{}";
    hold(0, "/auth/refresh", 200);
    call_t out;
    held(&out, 0, do_logout);
    login_b();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&out, 0));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/logout"));
}

static void (*g_while_waiting)(void);

static void waiting(void *ctx, long ms) {
    (void)ctx;
    (void)ms;
    void (*fn)(void) = g_while_waiting;
    g_while_waiting = NULL;
    if (fn) fn();
}

static void test_row18_a_waiting_retry_is_abandoned(void) {
    const int statuses[] = {429, 503, 0};
    for (int s = 0; s < 3; s++) {
        for (int i = 0; i < 3; i++) {
            sign_in_a();
            client->sleep_fn = waiting;
            g_while_waiting = CHANGES[i];
            g.once_path = "/authz/check";
            g.once_status = statuses[s];
            g.once_body = "{}";
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check_a());
            TEST_ASSERT_EQUAL_INT(1, sent("/authz/check"));
            sign_in_a();
            client->sleep_fn = waiting;
            g_while_waiting = CHANGES[i];
            g.once_path = "/api/v1/users";
            g.once_status = statuses[s];
            g.once_body = "{}";
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, management());
            TEST_ASSERT_EQUAL_INT(1, sent("/api/v1/users"));
        }
    }
}

static void test_row18_a_device_login_stops_polling_after_a_logout(void) {
    sign_in_a();
    client->sleep_fn = waiting;
    g_while_waiting = logout;
    axiam_oidc_token_set_t out = {0};
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH,
                          axiam_device_login(client, NULL, TENANT_CFG, NULL, NULL, &out, &err));
    TEST_ASSERT_EQUAL_INT(0, sent("/oauth2/token"));
}

static time_t ciba_now(void *ctx) { (void)ctx; return 1000; }
static void ciba_sleep(void *ctx, long s) { waiting(ctx, s); }

static void test_row18_a_ciba_wait_stops_polling_after_a_logout(void) {
    sign_in_a();
    g_while_waiting = logout;
    axiam_ciba_initiate_response_t init = {0};
    init.auth_req_id = axiam_sensitive_new("req");
    init.expires_in = 600;
    init.interval = 5;
    init.received_at = 1000;
    axiam_ciba_clock_t clock = {ciba_now, ciba_sleep, NULL};
    axiam_oidc_token_set_t out = {0};
    axiam_error_t err;
    axiam_error_kind_t k = axiam_ciba_await(client, &init, TENANT_CFG, NULL, &clock, &out, &err);
    axiam_sensitive_free(init.auth_req_id);
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_ERR_AUTH, k, err.message);
    TEST_ASSERT_EQUAL_INT(0, sent("/oauth2/token"));
}

/* ------------------------------------------------------------------ */
/* The bundled transport, against a loopback server                   */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *path;  /* prefix of the request path */
    const char *reply; /* whole response */
    int hold;          /* wait on `release` before (or, stall, after) sending */
    int stall;         /* send `reply`, then keep the connection open */
    int used;
} rule_t;

static struct {
    int fd;
    pthread_t thread;
    pthread_mutex_t mtx;
    rule_t rules[16];
    int rules_n;
    char log[64][2048];
    int n;
    sem_t held, release;
    pthread_t workers[64];
    int workers_n;
} s;

static const char OK_EMPTY[] =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n{\"allowed\":true}";

static void *serve(void *arg) {
    int fd = (int)(intptr_t)arg;
    char buf[2048];
    size_t len = 0;
    for (;;) {
        ssize_t r = recv(fd, buf + len, sizeof(buf) - 1 - len, 0);
        if (r <= 0) break;
        len += (size_t)r;
        buf[len] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (!end) continue;
        const char *cl = strstr(buf, "Content-Length:");
        size_t want = cl ? (size_t)atol(cl + 15) : 0;
        if (len >= (size_t)(end + 4 - buf) + want) break;
    }
    buf[len] = '\0';
    pthread_mutex_lock(&s.mtx);
    if (s.n < 64) memcpy(s.log[s.n++], buf, len + 1);
    rule_t rule = {0};
    const char *sp = strchr(buf, ' ');
    for (int i = 0; sp && i < s.rules_n; i++) {
        if (!s.rules[i].used && strncmp(sp + 1, s.rules[i].path, strlen(s.rules[i].path)) == 0) {
            s.rules[i].used = 1;
            rule = s.rules[i];
            break;
        }
    }
    pthread_mutex_unlock(&s.mtx);
    const char *reply = rule.reply ? rule.reply : OK_EMPTY;
    if (rule.hold && !rule.stall) {
        sem_post(&s.held);
        sem_wait(&s.release);
    }
    (void)!send(fd, reply, strlen(reply), MSG_NOSIGNAL);
    if (rule.stall) {
        sem_post(&s.held);
        sem_wait(&s.release);
    }
    close(fd);
    return NULL;
}

static void *accept_loop(void *arg) {
    (void)arg;
    for (;;) {
        int fd = accept(s.fd, NULL, NULL);
        if (fd < 0 || s.workers_n == 64) break;
        pthread_create(&s.workers[s.workers_n++], NULL, serve, (void *)(intptr_t)fd);
    }
    return NULL;
}

static void server_start(void) {
    memset(&s, 0, sizeof(s));
    pthread_mutex_init(&s.mtx, NULL);
    sem_init(&s.held, 0, 0);
    sem_init(&s.release, 0, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s.fd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT_EQUAL_INT(0, bind(s.fd, (struct sockaddr *)&addr, sizeof(addr)));
    TEST_ASSERT_EQUAL_INT(0, listen(s.fd, 16));
    socklen_t len = sizeof(addr);
    getsockname(s.fd, (struct sockaddr *)&addr, &len);
    char base[64];
    snprintf(base, sizeof(base), "http://127.0.0.1:%d", ntohs(addr.sin_port));
    pthread_create(&s.thread, NULL, accept_loop, NULL);
    axiam_client_free(client);
    client = new_client(base, 1, 0);
}

static void server_stop(void) {
    shutdown(s.fd, SHUT_RDWR);
    pthread_join(s.thread, NULL);
    for (int i = 0; i < s.workers_n; i++) pthread_join(s.workers[i], NULL);
    close(s.fd);
    sem_destroy(&s.held);
    sem_destroy(&s.release);
    pthread_mutex_destroy(&s.mtx);
}

static rule_t *rule(const char *path, const char *reply) {
    rule_t *r = &s.rules[s.rules_n++];
    r->path = path;
    r->reply = reply;
    return r;
}

#define BODY_A "{\"session_id\":\"s\",\"user\":{\"id\":\"a\",\"tenant_id\":\"t\"}}"
#define SESSION(user, jwt, age, extra)                                                        \
    "HTTP/1.1 200 OK\r\nConnection: close\r\nX-CSRF-Token: csrf-" user "\r\n"                 \
    "Set-Cookie: axiam_access=" jwt "; Path=/; HttpOnly" age "\r\n"                           \
    "Set-Cookie: axiam_refresh=refresh-" user "; Path=/api/v1/auth; HttpOnly\r\n"             \
    extra
#define LOGIN_A SESSION("a", JWT_A, "", "Content-Length: 52\r\n\r\n" BODY_A)
#define LOGIN_B SESSION("b", JWT_B, "", "Content-Length: 52\r\n\r\n" BODY_A)
#define LOGIN_A_EXPIRED SESSION("a", JWT_A, "; Max-Age=0", "Content-Length: 52\r\n\r\n" BODY_A)
#define ROTATED SESSION("r", JWT_A, "", "Content-Length: 2\r\n\r\n{}")
#define STATUS(line) "HTTP/1.1 " line "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"

/* The i-th request whose path starts with `path`, or NULL. */
static const char *got(const char *path, int i) {
    for (int k = 0; k < s.n; k++) {
        const char *sp = strchr(s.log[k], ' ');
        if (sp && strncmp(sp + 1, path, strlen(path)) == 0 && i-- == 0) return s.log[k];
    }
    return NULL;
}

/* A transport that stops a request after the SDK decided to send it and before libcurl has
 * it, so that a session change can happen there; `g_gate_after`: once libcurl is done with it. */
static sem_t g_at_send, g_send_now;
static const char *g_gate = "/auth/refresh";
static int g_gate_after;

static int gated_transport(void *ctx, const axiam_http_request_t *req,
                           axiam_http_response_t *resp) {
    int gated = strstr(req->url, g_gate) != NULL;
    int rc = gated && g_gate_after ? axiam_curl_transport(ctx, req, resp) : 0;
    if (gated) {
        sem_post(&g_at_send);
        sem_wait(&g_send_now);
    }
    return gated && g_gate_after ? rc : axiam_curl_transport(ctx, req, resp);
}

static void row02(void (*change)(void)) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/login", LOGIN_B);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    client->transport = gated_transport;
    sem_init(&g_at_send, 0, 0);
    sem_init(&g_send_now, 0, 0);
    call_t c;
    start(&c, refresh);
    sem_wait(&g_at_send);
    client->transport = axiam_curl_transport;
    if (change == logout) {
        /* A logout waits for the refresh it finds, so it needs a thread of its own. */
        unsigned long epoch = axiam_client_epoch(client);
        call_t out;
        start(&out, do_logout);
        while (axiam_client_epoch(client) == epoch) sched_yield();
        sem_post(&g_send_now);
        pthread_join(out.thread, NULL);
    } else {
        change();
        sem_post(&g_send_now);
    }
    pthread_join(c.thread, NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, c.out);
    /* No refresh carried B's cookie: B never signed in to a refresh of A's. */
    for (int i = 0; got("/api/v1/auth/refresh", i); i++)
        TEST_ASSERT_NULL(strstr(got("/api/v1/auth/refresh", i), "refresh-b"));
    if (change == logout) {
        /* The unsent refresh is not a refused one: the logout still goes out, as A. */
        TEST_ASSERT_NOT_NULL(got("/api/v1/auth/logout", 0));
        TEST_ASSERT_NOT_NULL(strstr(got("/api/v1/auth/logout", 0), JWT_A));
    }
    server_stop();
    sem_destroy(&g_at_send);
    sem_destroy(&g_send_now);
}

static void test_row02_a_refresh_not_yet_sent_is_not_sent_after_a_login(void) {
    row02(login_b);
}

static void test_row03_a_refresh_not_yet_sent_is_not_sent_after_a_logout(void) {
    row02(logout);
}

static void cookie_row_check(const char *user) {
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check("after"));
    const char *req = got("/api/v1/authz/check", 0);
    TEST_ASSERT_NOT_NULL(req);
    char want[64];
    snprintf(want, sizeof(want), "X-CSRF-Token: csrf-%s", user);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(req, want), req);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(req, user[0] == 'a' ? JWT_A : JWT_B), req);
}

static void row09_bundled(const char *reply) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/login", reply);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    (void)login_as("b");
    cookie_row_check("a");
    server_stop();
}

static void test_row09_the_cookies_of_an_unadopted_sign_in_are_not_kept(void) {
    row09_bundled(SESSION("b", JWT_B, "", "Content-Length: 6\r\n\r\n<html>"));
    row09_bundled("HTTP/1.1 202 Accepted\r\nConnection: close\r\n"
                  "Set-Cookie: axiam_access=" JWT_B "; Path=/\r\nContent-Length: 2\r\n\r\n{}");
}

/* B's answer replaces A's cookies; none of A's stays behind. */
static void test_row09_an_adopted_sign_in_carries_none_of_the_old_cookies(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/login",
         "HTTP/1.1 200 OK\r\nConnection: close\r\nX-CSRF-Token: csrf-b\r\n"
         "Set-Cookie: axiam_access=" JWT_B "; Path=/\r\nContent-Length: 52\r\n\r\n" BODY_A);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, refresh());
    TEST_ASSERT_NULL(strstr(got("/api/v1/auth/refresh", 0), "refresh-a"));
    server_stop();
}

/* A's late management answer, Set-Cookie included, arrives while a logout waits. */
static void test_row10_a_late_answer_leaves_no_cookie_behind(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/users", SESSION("late", JWT_A, "", "Content-Length: 2\r\n\r\n{}"))->hold = 1;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    call_t c, out;
    start(&c, management);
    sem_wait(&s.held);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    sem_post(&s.release);
    pthread_join(c.thread, NULL);
    pthread_join(out.thread, NULL);
    rule("/api/v1/auth/login", STATUS("401 No"));
    (void)login_as("b");
    TEST_ASSERT_NULL(strstr(got("/api/v1/auth/login", 1), "axiam_"));
    server_stop();
}

/* The access cookie expired (Max-Age=0): one refresh with the detached credentials, then
 * one logout, and nothing of it stays in the client. */
static void test_row17_an_expired_session_is_refreshed_once_and_logged_out(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A_EXPIRED);
    rule("/api/v1/auth/refresh", ROTATED);
    rule("/api/v1/auth/logout", STATUS("204 No Content"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, do_logout());
    TEST_ASSERT_NOT_NULL(got("/api/v1/auth/refresh", 0));
    TEST_ASSERT_NOT_NULL(strstr(got("/api/v1/auth/refresh", 0), "refresh-a"));
    TEST_ASSERT_NOT_NULL(got("/api/v1/auth/logout", 0));
    TEST_ASSERT_NULL(got("/api/v1/auth/logout", 1));
    TEST_ASSERT_NOT_NULL(strstr(got("/api/v1/auth/logout", 0), JWT_A));
    TEST_ASSERT_NOT_NULL(strstr(got("/api/v1/auth/logout", 0), "X-CSRF-Token: csrf-r"));
    rule("/api/v1/auth/login", STATUS("401 No"));
    (void)login_as("b");
    TEST_ASSERT_NULL_MESSAGE(strstr(got("/api/v1/auth/login", 1), "axiam_"),
                             got("/api/v1/auth/login", 1));
    server_stop();
}

static void row17_refused(const char *logout_reply, const char *refresh_reply,
                          axiam_error_kind_t want, int logouts) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/logout", logout_reply);
    rule("/api/v1/auth/refresh", refresh_reply);
    rule("/api/v1/auth/logout", STATUS("204 No Content"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    TEST_ASSERT_EQUAL_INT(want, do_logout());
    TEST_ASSERT_NOT_NULL(got("/api/v1/auth/refresh", 0));
    TEST_ASSERT_NULL(got("/api/v1/auth/refresh", 1));
    TEST_ASSERT_NOT_NULL(got("/api/v1/auth/logout", logouts - 1));
    TEST_ASSERT_NULL(got("/api/v1/auth/logout", logouts));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check("after"));
    server_stop();
}

static void test_row17_a_logout_answered_401_refreshes_once(void) {
    row17_refused(STATUS("401 No"), ROTATED, AXIAM_OK, 2);
    row17_refused(STATUS("401 No"), STATUS("401 No"), AXIAM_ERR_AUTH, 1);
    row17_refused(STATUS("401 No"), STATUS("500 No"), AXIAM_ERR_NETWORK, 1);
}

/* A logout while a refresh is on the wire waits for it: the single-use token goes once. */
static void row17_in_flight(const char *refresh_reply, axiam_error_kind_t want,
                            const char *logout_csrf) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/refresh", refresh_reply)->hold = 1;
    rule("/api/v1/auth/logout", STATUS("204 No Content"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    call_t r, out;
    start(&r, refresh);
    sem_wait(&s.held);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    sem_post(&s.release);
    pthread_join(r.thread, NULL);
    pthread_join(out.thread, NULL);
    TEST_ASSERT_EQUAL_INT(want, out.out);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, r.out);
    TEST_ASSERT_NULL(got("/api/v1/auth/refresh", 1));
    if (logout_csrf) {
        TEST_ASSERT_NOT_NULL(got("/api/v1/auth/logout", 0));
        TEST_ASSERT_NOT_NULL(strstr(got("/api/v1/auth/logout", 0), logout_csrf));
    } else {
        TEST_ASSERT_NULL(got("/api/v1/auth/logout", 0));
    }
    server_stop();
}

static void test_row17_a_logout_waits_for_the_refresh_in_flight(void) {
    row17_in_flight(ROTATED, AXIAM_OK, "X-CSRF-Token: csrf-r");
    /* A refused refresh in flight is a failed one like any other: the logout goes out. */
    row17_in_flight(STATUS("401 No"), AXIAM_OK, "X-CSRF-Token: csrf-a");
    /* The refresh failed: the logout still goes out, with the token held. */
    row17_in_flight(STATUS("500 No"), AXIAM_OK, "X-CSRF-Token: csrf-a");
}

/* After a refresh in flight failed, the logout goes out with the access token held "if it
 * holds one" (§9 rule 9): an expired one is not held. */
static void test_row17_no_logout_is_sent_without_an_access_token(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A_EXPIRED);
    rule("/api/v1/auth/refresh", STATUS("500 No"))->hold = 1;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    call_t r, out;
    start(&r, refresh);
    sem_wait(&s.held);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    sem_post(&s.release);
    pthread_join(r.thread, NULL);
    pthread_join(out.thread, NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, out.out);
    TEST_ASSERT_NULL(got("/api/v1/auth/logout", 0));
    server_stop();
}

/* Only a 204 of the logout is success (contract 1.75). */
static void test_row17_only_a_204_is_success(void) {
    const char *replies[] = {STATUS("200 OK"), STATUS("202 Accepted")};
    for (int i = 0; i < 2; i++) {
        server_start();
        rule("/api/v1/auth/login", LOGIN_A);
        rule("/api/v1/auth/logout", replies[i]);
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, do_logout());
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check("after"));
        server_stop();
    }
}

/* A password sign-in between a federated start and its completion keeps the binding cookie,
 * under either of its two names (§12.1 rule 12b). */
static void test_a_sign_in_keeps_the_binding_cookie(void) {
    server_start();
    rule("/api/v1/auth/federation/oidc/start",
         "HTTP/1.1 200 OK\r\nConnection: close\r\n"
         "Set-Cookie: axiam_fed_bind=bound; Path=/; HttpOnly\r\n"
         "Content-Length: 68\r\n\r\n{\"authorize_url\":\"https://idp/a\",\"state\":\"st\",\"expires_in_secs\":600}");
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/federation/oidc/callback", STATUS("401 No"));
    axiam_error_t err;
    axiam_sso_start_result_t started;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_sso_start(client, "fed-1", "https://app.test/cb", &started, &err));
    axiam_sso_start_result_dispose(&started);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    axiam_sso_complete_result_t done;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH,
                          axiam_sso_complete(client, "the-code", "st", &done, &err));
    const char *sent_completion = got("/api/v1/auth/federation/oidc/callback", 0);
    TEST_ASSERT_NOT_NULL(sent_completion);
    TEST_ASSERT_NOT_NULL(strstr(sent_completion, "axiam_fed_bind=bound"));
    server_stop();
}

/* A request's line in the server log whose path contains `path`, the last one. */
static const char *got_last(const char *path) {
    for (int k = s.n - 1; k >= 0; k--)
        if (strstr(s.log[k], path)) return s.log[k];
    return NULL;
}

static void assert_bare(const char *req, const char *name) {
    TEST_ASSERT_NOT_NULL_MESSAGE(req, name);
    TEST_ASSERT_NULL_MESSAGE(strstr(req, "axiam_access="), name);
    TEST_ASSERT_NULL_MESSAGE(strstr(req, "axiam_refresh="), name);
    TEST_ASSERT_NULL_MESSAGE(strstr(req, "axiam_csrf="), name);
    TEST_ASSERT_NULL_MESSAGE(strstr(req, "X-CSRF-Token:"), name);
    TEST_ASSERT_NULL_MESSAGE(strstr(req, "Authorization:"), name);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(req, "axiam_fed_bind=bound"), name);
}

/* §9 rule 10: a sign-in carries nothing of the session before it, the start of an OPAQUE
 * login included; the federation binding cookie stays. */
static void test_a_sign_in_sends_nothing_of_the_previous_session(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        if (SIGN_INS[i].fn == si_device) continue; /* withholds the whole jar */
        server_start();
        rule("/api/v1/auth/login",
             SESSION("a", JWT_A, "",
                     "Set-Cookie: axiam_fed_bind=bound; Path=/; HttpOnly\r\n"
                     "Content-Length: 52\r\n\r\n" BODY_A));
        rule("/api/v1/auth/opaque/login/start",
             "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
             "{\"opaque_session\":\"h\",\"ke2\":\"6b\",\"ksf\":\"argon2id\","
             "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}");
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
        (void)SIGN_INS[i].fn();
        const char *req = got_last(SIGN_INS[i].path);
        TEST_ASSERT_NOT_EQUAL_MESSAGE(s.log[0], req, SIGN_INS[i].name);
        assert_bare(req, SIGN_INS[i].name);
        if (SIGN_INS[i].fn == si_opaque)
            assert_bare(got_last("/opaque/login/start"), "opaque start");
        server_stop();
    }
}

/* The same on a transport of the caller's own, as far as the SDK can reach it. */
static void test_a_sign_in_sends_no_csrf_token_on_a_custom_transport(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) {
        sign_in_a();
        int from = g.n;
        (void)SIGN_INS[i].fn();
        for (int k = from; k < g.n; k++)
            TEST_ASSERT_EQUAL_STRING_MESSAGE("", g.seen[k].csrf, SIGN_INS[i].name);
    }
}

/* Headers, then a body that never comes: each of the three ends at its deadline. */
static void row14(const char *path, axiam_error_kind_t (*fn)(void)) {
    server_start();
    int is_login = strcmp(path, "/api/v1/auth/login") == 0;
    if (!is_login) rule("/api/v1/auth/login", LOGIN_A);
    rule(path, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 64\r\n\r\n")->stall = 1;
    if (!is_login) TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    axiam_curl_ctx_set_auth_deadline(client->curl_ctx, 300);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, fn());
    if (fn == do_logout) TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check("after"));
    sem_post(&s.release);
    server_stop();
}

static void test_row14_a_stalled_body_ends_at_the_deadline(void) {
    TEST_ASSERT_EQUAL_INT(30000, AXIAM_AUTH_DEADLINE_MS);
    row14("/api/v1/auth/login", si_password);
    row14("/api/v1/auth/refresh", refresh);
    row14("/api/v1/auth/logout", do_logout);
}

/* ------------------------------------------------------------------ */
/* A management or account call answered 401 (§9, §27)                */
/* ------------------------------------------------------------------ */

static void answer_401_once(const char *path) {
    g.once_path = path;
    g.once_status = 401;
    g.once_body = "{}";
}

static axiam_error_kind_t delete_mfa_method(const char *password) {
    axiam_sensitive_t *pw = password ? axiam_sensitive_new(password) : NULL;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_users_delete_mfa_method(client, RESOURCE, RESOURCE, pw, &err);
    axiam_sensitive_free(pw);
    return k;
}

static axiam_error_kind_t delete_method(void) { return delete_mfa_method(NULL); }
static axiam_error_kind_t delete_method_step_up(void) { return delete_mfa_method("pw"); }

static axiam_error_kind_t confirm_mfa(const char *password) {
    axiam_sensitive_t *pw = password ? axiam_sensitive_new(password) : NULL;
    int enabled = 0;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_mfa_confirm(client, "123456", pw, &enabled, &err);
    axiam_sensitive_free(pw);
    return k;
}

static axiam_error_kind_t confirm_plain(void) { return confirm_mfa(NULL); }
static axiam_error_kind_t confirm_step_up(void) { return confirm_mfa("pw"); }

static axiam_error_kind_t resend_own(void) {
    axiam_error_t err;
    return axiam_resend_own_verification(client, &err);
}

static axiam_error_kind_t passkey_register_finish(void) {
    axiam_webauthn_credential_t out;
    axiam_error_t err;
    axiam_sensitive_t *state = axiam_sensitive_new("state");
    axiam_error_kind_t k = axiam_webauthn_register_finish(client, state, "key", "{\"id\":\"k\"}",
                                                          NULL, &out, &err);
    if (k == AXIAM_OK) axiam_webauthn_credential_dispose(&out);
    axiam_sensitive_free(state);
    return k;
}

static axiam_error_kind_t federation_callback(void) {
    char code[] = "c", state[] = "s", nonce[] = "n", config[] = "f", redirect[] = "https://app.test/";
    axiam_mgmt_oidc_callback_request_t body = {0};
    body.code = code;
    body.state = state;
    body.nonce = nonce;
    body.config_id = config;
    body.redirect_uri = redirect;
    axiam_mgmt_oidc_callback_response_t *out = NULL;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_federation_oidc_callback(client, &body, &out, &err);
    if (out) axiam_mgmt_oidc_callback_response_free(out);
    return k;
}

static const struct {
    const char *path;
    axiam_error_kind_t (*fn)(void);
} SESSION_CALLS[] = {
    {"/api/v1/users", management},
    {"/mfa-methods/", delete_method},
    {"/auth/mfa/enroll", account},
    {"/webauthn/register/start", passkey_register_start},
    {"/users/me/resend-verification", resend_own},
};

static void test_a_session_call_answered_401_is_refreshed_and_replayed_once(void) {
    for (size_t i = 0; i < sizeof(SESSION_CALLS) / sizeof(SESSION_CALLS[0]); i++) {
        sign_in_a();
        answer_401_once(SESSION_CALLS[i].path);
        (void)SESSION_CALLS[i].fn(); /* the fake's 200 does not fit every operation */
        TEST_ASSERT_EQUAL_INT_MESSAGE(2, sent(SESSION_CALLS[i].path), SESSION_CALLS[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, sent("/auth/refresh"), SESSION_CALLS[i].path);
    }
    sign_in_a();
    answer_401_once("/api/v1/users");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, management());
}

static void test_a_session_call_is_replayed_no_more_than_once(void) {
    for (size_t i = 0; i < sizeof(SESSION_CALLS) / sizeof(SESSION_CALLS[0]); i++) {
        sign_in_a();
        g.always_path = SESSION_CALLS[i].path;
        g.always_status = 401;
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_ERR_AUTH, SESSION_CALLS[i].fn(),
                                      SESSION_CALLS[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(2, sent(SESSION_CALLS[i].path), SESSION_CALLS[i].path);
        TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    }
    /* A refused refresh: nothing is replayed. */
    sign_in_a();
    g.always_path = "/auth/refresh";
    g.always_status = 401;
    answer_401_once("/api/v1/users");
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, management());
    TEST_ASSERT_EQUAL_INT(1, sent("/api/v1/users"));
}

static void test_row05_a_login_before_a_management_replay_stops_it(void) {
    sign_in_a();
    answer_401_once("/api/v1/users");
    g_on_refresh = login_b;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, management());
    TEST_ASSERT_EQUAL_INT(1, sent("/api/v1/users"));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    assert_signed_in_b();
}

/* §5.2 rule 4: a wrong password counts against the lockout, so it is not sent twice. */
static void test_a_request_carrying_the_password_is_not_re_sent(void) {
    const struct {
        const char *path;
        axiam_error_kind_t (*fn)(void);
    } calls[] = {{"/mfa-methods/", delete_method_step_up}, {"/auth/mfa/confirm", confirm_step_up}};
    for (size_t i = 0; i < 2; i++) {
        sign_in_a();
        answer_401_once(calls[i].path);
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, calls[i].fn());
        TEST_ASSERT_EQUAL_INT(1, sent(calls[i].path));
        TEST_ASSERT_EQUAL_INT(0, sent("/auth/refresh"));
    }
}

/* A TOTP code, a WebAuthn answer and a federation code are spent by one attempt, with or
 * without a password beside them. */
static void test_a_single_use_proof_is_not_re_sent(void) {
    const struct {
        const char *path;
        axiam_error_kind_t (*fn)(void);
    } calls[] = {{"/auth/mfa/confirm", confirm_plain},
                 {"/webauthn/register/finish", passkey_register_finish},
                 {"/federation/oidc/callback", federation_callback}};
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        sign_in_a();
        answer_401_once(calls[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_ERR_AUTH, calls[i].fn(), calls[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, sent(calls[i].path), calls[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, sent("/auth/refresh"), calls[i].path);
    }
}

/* A device-certificate token names no session: there is nothing to send. */
static void test_logout_of_a_device_certificate_token_sends_nothing(void) {
    sign_in_a();
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, si_device());
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_logout(client, &err));
    TEST_ASSERT_EQUAL_INT(0, sent("/auth/logout"));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, management());
    TEST_ASSERT_EQUAL_INT(0, sent("/api/v1/users"));
}

/* A 401 for a token already replaced is replayed without another refresh. */
static void test_a_late_401_after_a_refresh_is_replayed_without_another(void) {
    const struct {
        const char *path;
        axiam_error_kind_t (*fn)(void);
    } calls[] = {{"/authz/check", check_a},
                 {"/authz/check/batch", batch},
                 {"/api/v1/users", management},
                 {"/auth/mfa/enroll", account}};
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        sign_in_a();
        hold(0, calls[i].path, 401);
        call_t c;
        held(&c, 0, calls[i].fn);
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, refresh());
        (void)finish(&c, 0);
        TEST_ASSERT_EQUAL_INT_MESSAGE(2, sent(calls[i].path), calls[i].path);
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, sent("/auth/refresh"), calls[i].path);
    }
}

/* The acting tenant and the session mark of a remembered decision are one reading. */
static void test_row11_a_tenant_switch_while_the_key_is_built_is_not_remembered(void) {
    sign_in_a();
    switch_tenant();
    axiam_i_after_memo_key = switch_to_another_tenant;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check("x"));
    axiam_i_after_memo_key = NULL;
    switch_tenant();
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check("x"));
    TEST_ASSERT_EQUAL_INT(2, sent("/authz/check"));
}

/* ------------------------------------------------------------------ */
/* A poll belongs to the session it started under (§16, §18.1)        */
/* ------------------------------------------------------------------ */

static int g_sleeps, g_change_at_sleep;

static void sleeping(void *ctx, long ms) {
    (void)ctx;
    (void)ms;
    if (++g_sleeps == g_change_at_sleep && g_while_waiting) g_while_waiting();
    if (g_sleeps > 8) g.always_status = 400; /* ends a poll that wrongly went on */
}

static axiam_error_kind_t device_wait(void) {
    axiam_oidc_token_set_t out = {0};
    axiam_error_t err;
    axiam_error_kind_t k =
        axiam_device_login(client, NULL, TENANT_CFG, NULL, NULL, &out, &err);
    axiam_oidc_token_set_dispose(&out);
    return k;
}

static void sleeping_s(void *ctx, long s_) { sleeping(ctx, s_ * 1000L); }

static axiam_error_kind_t ciba_wait(void) {
    axiam_ciba_initiate_response_t init = {0};
    init.auth_req_id = axiam_sensitive_new("req");
    init.expires_in = 600;
    init.interval = 5;
    init.received_at = 1000;
    axiam_ciba_clock_t clock = {ciba_now, sleeping_s, NULL};
    axiam_oidc_token_set_t out = {0};
    axiam_error_t err;
    axiam_error_kind_t k = axiam_ciba_await(client, &init, TENANT_CFG, NULL, &clock, &out, &err);
    axiam_sensitive_free(init.auth_req_id);
    axiam_oidc_token_set_dispose(&out);
    return k;
}

static void poll_under(void (*change)(void), int at_sleep) {
    sign_in_a();
    client->sleep_fn = sleeping;
    g_sleeps = 0;
    g_change_at_sleep = at_sleep;
    g_while_waiting = change;
}

static void test_row18_a_poll_is_abandoned_on_a_login_or_tenant_switch(void) {
    void (*const changes[])(void) = {login_b, switch_tenant};
    for (size_t i = 0; i < 2; i++) {
        axiam_error_kind_t (*const polls[])(void) = {device_wait, ciba_wait};
        for (size_t p = 0; p < 2; p++) {
            poll_under(changes[i], 1);
            g.always_path = "/oauth2/token"; /* would end a poll that went on */
            g.always_status = 400;
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, polls[p]());
            TEST_ASSERT_EQUAL_INT(0, sent("/oauth2/token"));
            /* During the wait before a §16 retry, too. */
            poll_under(changes[i], 2);
            g.always_path = "/oauth2/token";
            g.always_status = 503;
            TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, polls[p]());
            TEST_ASSERT_EQUAL_INT(1, sent("/oauth2/token"));
        }
    }
    g_while_waiting = NULL;
}

/* A token that arrives after the change is not handed out. */
static void test_row18_a_poll_answered_after_a_login_hands_out_nothing(void) {
    axiam_error_kind_t (*const polls[])(void) = {device_wait, ciba_wait};
    for (size_t p = 0; p < 2; p++) {
        poll_under(NULL, 0);
        hold_t *h = hold(0, "/oauth2/token", 200);
        h->held_body = "{\"access_token\":\"x\",\"token_type\":\"Bearer\",\"expires_in\":60}";
        call_t c;
        held(&c, 0, polls[p]);
        login_b();
        TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&c, 0));
    }
}

static void failed_login(void) {
    answer_401_once("/auth/login");
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, login_as("b"));
}

static void test_row18_a_failed_sign_in_does_not_abandon_a_poll(void) {
    poll_under(failed_login, 1);
    g.always_path = "/oauth2/token";
    g.always_status = 400;
    TEST_ASSERT_NOT_EQUAL(AXIAM_OK, device_wait());
    TEST_ASSERT_EQUAL_INT(1, sent("/oauth2/token"));
    g_while_waiting = NULL;
}

/* ------------------------------------------------------------------ */
/* The code exchange (§12.4)                                          */
/* ------------------------------------------------------------------ */

static void test_an_exchange_answered_without_an_id_token_is_refused(void) {
    sign_in_a();
    g.once_path = "/oauth2/token";
    g.once_status = 200;
    g.once_body = "{\"access_token\":\"x\",\"token_type\":\"Bearer\",\"expires_in\":60,"
                  "\"refresh_token\":\"r\",\"scope\":\"openid\"}";
    axiam_sensitive_t *verifier = axiam_sensitive_new("verifier");
    axiam_oidc_exchange_params_t params = {0};
    params.code = "code";
    params.code_verifier = verifier;
    params.redirect_uri = "https://app.example/cb";
    params.nonce = "nonce";
    params.tenant_id = TENANT_CFG;
    axiam_oidc_token_set_t out;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_oidc_exchange(client, &params, &out, &err);
    axiam_sensitive_free(verifier);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, k);
    TEST_ASSERT_EQUAL_STRING("id_token_missing", err.id_token_reason);
    TEST_ASSERT_NULL(out.access_token);
    TEST_ASSERT_NULL(out.refresh_token);
}

/* ------------------------------------------------------------------ */
/* A sign-in without its session cookie; a logout whose refresh fails */
/* ------------------------------------------------------------------ */

static void test_row09_a_sign_in_without_the_session_cookie_fails_and_changes_nothing(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/login", "HTTP/1.1 200 OK\r\nConnection: close\r\nX-CSRF-Token: csrf-b\r\n"
                               "Content-Length: 52\r\n\r\n" BODY_A);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, login_as("b"));
    cookie_row_check("a");
    server_stop();
}

/* Run a logout while a refresh is held, and answer the refresh `refresh_status`. */
static axiam_error_kind_t logout_over_a_failing_refresh(int refresh_status, int logout_status_) {
    sign_in_a();
    g.always_path = "/auth/logout";
    g.always_status = logout_status_;
    hold(0, "/auth/refresh", refresh_status);
    call_t r, out;
    held(&r, 0, refresh);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    (void)finish(&r, 0);
    pthread_join(out.thread, NULL);
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/logout"));
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    return out.out;
}

static void test_row17_a_logout_tries_the_held_token_when_the_refresh_fails(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, logout_over_a_failing_refresh(500, 204));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, logout_over_a_failing_refresh(0, 204));
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, logout_over_a_failing_refresh(500, 401));
}

void setUp(void) {
    fake_opaque_install();
    g_apply = 0;
}

void tearDown(void) {
    axiam_client_free(client);
    client = NULL;
}

/* ---- §9 tests 24 and 25 (rule 9) ---------------------------------- */

/* A refresh of A is on the wire, B signs in, then logout is called: it ends B, without waiting
 * for A's answer and without anything of it. `late`: that answer arrives after the logout. */
static void row24(size_t kind, int late) {
    sign_in_a();
    hold(0, "/auth/refresh", 200);
    call_t r, out;
    held(&r, 0, refresh);
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, SIGN_INS[kind].fn(), SIGN_INS[kind].name);
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    /* Bounded, so that a logout that waits for A's refresh fails here instead of hanging. */
    int waited = 0;
    struct timespec ms = {0, 1000000};
    while (late && SIGN_INS[kind].cookie_session && !sent("/auth/logout") && waited < 1000) {
        nanosleep(&ms, NULL);
        waited++;
    }
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, finish(&r, 0));
    pthread_join(out.thread, NULL);
    TEST_ASSERT_LESS_THAN_INT_MESSAGE(1000, waited, "the logout of B waited for A's refresh");
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, out.out, SIGN_INS[kind].name);
    /* A device certificate's token names no session at the server (§6.1 rule 11). */
    TEST_ASSERT_EQUAL_INT_MESSAGE(SIGN_INS[kind].cookie_session, sent("/auth/logout"),
                                  SIGN_INS[kind].name);
    if (SIGN_INS[kind].cookie_session)
        TEST_ASSERT_EQUAL_STRING_MESSAGE("csrf-b", last_sent("/auth/logout")->csrf,
                                         SIGN_INS[kind].name);
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/refresh"));
    assert_signed_out();
}

static void test_row24_a_logout_ends_the_session_held_now(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) row24(i, 0);
}

static void test_row24_also_when_the_earlier_refresh_is_answered_later(void) {
    for (size_t i = 0; i < SIGN_IN_COUNT; i++) row24(i, 1);
}

/* The bundled transport has one request on the wire at a time: A's refresh is answered, and its
 * caller not yet back from the transport. */
static void test_row24_with_the_cookies_of_the_bundled_transport(void) {
    server_start();
    rule("/api/v1/auth/login", LOGIN_A);
    rule("/api/v1/auth/login", LOGIN_B);
    rule("/api/v1/auth/refresh", ROTATED);
    rule("/api/v1/auth/logout", STATUS("204 No Content"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("a"));
    sem_init(&g_at_send, 0, 0);
    sem_init(&g_send_now, 0, 0);
    g_gate_after = 1;
    client->transport = gated_transport;
    call_t r, out;
    start(&r, refresh);
    sem_wait(&g_at_send);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, login_as("b"));
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    sem_post(&g_send_now);
    pthread_join(r.thread, NULL);
    pthread_join(out.thread, NULL);
    g_gate_after = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, r.out);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, out.out);
    const char *logout_sent = got("/api/v1/auth/logout", 0);
    TEST_ASSERT_NOT_NULL(logout_sent);
    TEST_ASSERT_NULL(got("/api/v1/auth/logout", 1));
    TEST_ASSERT_NOT_NULL(strstr(logout_sent, JWT_B));
    TEST_ASSERT_NOT_NULL(strstr(logout_sent, "X-CSRF-Token: csrf-b"));
    server_stop();
    sem_destroy(&g_at_send);
    sem_destroy(&g_send_now);
}

/* A sign-in that failed did not replace A: the refresh on the wire is still A's own. */
static void test_row24_a_failed_sign_in_leaves_the_refresh_to_its_session(void) {
    sign_in_a();
    hold(0, "/auth/refresh", 200);
    call_t r, out;
    held(&r, 0, refresh);
    g.once_path = "/auth/login";
    g.once_status = 401;
    g.once_body = "{}";
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, login_as("b"));
    unsigned long epoch = axiam_client_epoch(client);
    start(&out, do_logout);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    TEST_ASSERT_EQUAL_INT(0, sent("/auth/logout"));
    (void)finish(&r, 0);
    pthread_join(out.thread, NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, out.out);
    TEST_ASSERT_EQUAL_STRING("stale", last_sent("/auth/logout")->csrf);
}

/* Test 25 binds the OPAQUE login and its password fallback. In this API the WebAuthn pair is two
 * calls and the sign-in starts with the finish (rule 10), and every sso_complete is one request.
 * close() while another call runs is not allowed (client.h), so logout is what can interrupt. */
#define OPAQUE_OPTIONAL "{\"opaque_session\":\"h\",\"ke2\":\"6b\",\"ksf\":\"argon2id\","        \
                        "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1,"             \
                        "\"mode\":\"optional\"}"

static axiam_error_kind_t si_opaque_a(void) {
    axiam_login_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_login_opaque(client, "a@example.test", "pw", &res, &err);
    axiam_login_result_dispose(&res);
    return k;
}

static void test_row25_the_fallback_stops_after_a_logout(void) {
    sign_in_a();
    hold(0, "/opaque/login/start", 200)->held_body = OPAQUE_OPTIONAL;
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = 1; /* KE2 does not open: fall back */
    call_t c;
    held(&c, 0, si_opaque);
    logout();
    axiam_error_kind_t k = finish(&c, 0);
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, k);
    TEST_ASSERT_EQUAL_INT(1, sent("/auth/login")); /* the one of sign_in_a() */
    assert_signed_out();
}

/* The fallback is the same sign-in, so it keeps its place in the order (rule 10): one that began
 * after it and was adopted is the later one. */
static void test_row25_the_fallback_keeps_the_place_of_its_start(void) {
    sign_in_a();
    hold(0, "/opaque/login/start", 200)->held_body = OPAQUE_OPTIONAL;
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = 1;
    call_t a, b;
    held(&a, 0, si_opaque_a);
    hold(1, "/auth/login", 200);
    held(&b, 1, si_password);
    hold(2, "/auth/login", 200);
    sem_post(&g.hold[0].release);
    sem_wait(&g.hold[2].entered); /* A's fallback is on the wire */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, finish(&b, 1));
    axiam_error_kind_t k = finish(&a, 2);
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, k);
    assert_signed_in_b();
}

/* A logout while the second request waits for the bundled transport. */
static void row25_queued(const char *second) {
    server_start();
    int fallback = strcmp(second, "/auth/login") == 0;
    static char start_reply[512];
    snprintf(start_reply, sizeof(start_reply),
             "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(OPAQUE_OPTIONAL), OPAQUE_OPTIONAL);
    rule("/api/v1/auth/opaque/login/start", start_reply);
    rule("/api/v1/auth/login", LOGIN_B);
    rule("/api/v1/auth/opaque/login/finish", LOGIN_B);
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = fallback;
    sem_init(&g_at_send, 0, 0);
    sem_init(&g_send_now, 0, 0);
    const char *gate = g_gate;
    g_gate = second;
    client->transport = gated_transport;
    call_t c;
    start(&c, si_opaque);
    sem_wait(&g_at_send);
    logout();
    sem_post(&g_send_now);
    pthread_join(c.thread, NULL);
    g_gate = gate;
    g_fake_opaque.fail[FAKE_LOGIN_FINISH] = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, c.out);
    TEST_ASSERT_NULL_MESSAGE(got("/api/v1/auth/login", 0), second);
    TEST_ASSERT_NULL_MESSAGE(got("/api/v1/auth/opaque/login/finish", 0), second);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check("after"));
    server_stop();
    sem_destroy(&g_at_send);
    sem_destroy(&g_send_now);
}

static void test_row25_a_queued_request_is_not_sent_after_a_logout(void) {
    row25_queued("/opaque/login/finish");
    row25_queued("/auth/login");
}

int main(void) {
    pthread_mutex_init(&g.mtx, NULL);
    for (int i = 0; i < HOLDS; i++) {
        sem_init(&g.hold[i].entered, 0, 0);
        sem_init(&g.hold[i].release, 0, 0);
    }
    UNITY_BEGIN();
    RUN_TEST(test_row01_a_late_refresh_changes_nothing_and_fails_its_waiters);
    RUN_TEST(test_row02_a_refresh_not_yet_sent_is_not_sent_after_a_login);
    RUN_TEST(test_row03_a_refresh_not_yet_sent_is_not_sent_after_a_logout);
    RUN_TEST(test_row03_a_logout_during_a_refresh_uses_it_and_restores_nothing);
    RUN_TEST(test_row04_a_late_401_is_not_refreshed_or_replayed);
    RUN_TEST(test_row05_a_login_between_refresh_and_replay_stops_the_replay);
    RUN_TEST(test_row06_a_logout_answered_after_a_new_login_leaves_it);
    RUN_TEST(test_row07_every_logout_outcome_leaves_nothing);
    RUN_TEST(test_every_sign_in_works_when_nothing_overtakes_it);
    RUN_TEST(test_row08_a_sign_in_overtaken_by_a_logout_fails);
    RUN_TEST(test_row08_a_login_overtaken_by_a_later_one_fails);
    RUN_TEST(test_row08_opaque_stops_after_a_logout);
    RUN_TEST(test_row08_an_earlier_login_is_adopted_when_the_later_one_failed);
    RUN_TEST(test_row08_a_late_challenge_leaves_the_later_session);
    RUN_TEST(test_row09_an_undecodable_or_challenged_sign_in_changes_nothing);
    RUN_TEST(test_row09_the_cookies_of_an_unadopted_sign_in_are_not_kept);
    RUN_TEST(test_row09_an_adopted_sign_in_carries_none_of_the_old_cookies);
    RUN_TEST(test_row10_a_late_answer_writes_no_csrf_token);
    RUN_TEST(test_row10_a_late_answer_leaves_no_cookie_behind);
    RUN_TEST(test_row11_a_decision_answered_after_a_login_is_not_served_to_it);
    RUN_TEST(test_row11_a_decision_asked_while_a_login_runs_is_dropped_when_it_signs_in);
    RUN_TEST(test_row11_a_tenant_switch_and_a_refresh_drop_decisions);
    RUN_TEST(test_row12_a_listing_stops_when_the_session_changes);
    RUN_TEST(test_row12_a_plan_and_an_apply_stop_when_the_session_changes);
    RUN_TEST(test_row13_every_sign_in_leaves_what_a_refresh_needs);
    RUN_TEST(test_row14_a_stalled_body_ends_at_the_deadline);
    RUN_TEST(test_row16_a_refused_refresh_is_not_looped_or_reused);
    RUN_TEST(test_row16_after_a_late_refresh_the_next_one_is_new);
    RUN_TEST(test_row16_a_new_session_does_not_take_the_old_flight_s_result);
    RUN_TEST(test_row17_an_expired_session_is_refreshed_once_and_logged_out);
    RUN_TEST(test_row17_a_logout_answered_401_refreshes_once);
    RUN_TEST(test_row17_a_logout_waits_for_the_refresh_in_flight);
    RUN_TEST(test_row17_a_refused_logout_refreshes_once_on_a_custom_transport);
    RUN_TEST(test_row17_a_logout_overtaken_by_a_sign_in_sends_nothing_more);
    RUN_TEST(test_row17_only_a_204_is_success);
    RUN_TEST(test_row17_no_logout_is_sent_without_an_access_token);
    RUN_TEST(test_a_sign_in_keeps_the_binding_cookie);
    RUN_TEST(test_a_sign_in_sends_nothing_of_the_previous_session);
    RUN_TEST(test_a_sign_in_sends_no_csrf_token_on_a_custom_transport);
    RUN_TEST(test_a_session_call_answered_401_is_refreshed_and_replayed_once);
    RUN_TEST(test_a_session_call_is_replayed_no_more_than_once);
    RUN_TEST(test_row05_a_login_before_a_management_replay_stops_it);
    RUN_TEST(test_a_request_carrying_the_password_is_not_re_sent);
    RUN_TEST(test_a_single_use_proof_is_not_re_sent);
    RUN_TEST(test_logout_of_a_device_certificate_token_sends_nothing);
    RUN_TEST(test_a_late_401_after_a_refresh_is_replayed_without_another);
    RUN_TEST(test_row11_a_tenant_switch_while_the_key_is_built_is_not_remembered);
    RUN_TEST(test_row18_a_poll_is_abandoned_on_a_login_or_tenant_switch);
    RUN_TEST(test_row18_a_poll_answered_after_a_login_hands_out_nothing);
    RUN_TEST(test_row18_a_failed_sign_in_does_not_abandon_a_poll);
    RUN_TEST(test_an_exchange_answered_without_an_id_token_is_refused);
    RUN_TEST(test_row09_a_sign_in_without_the_session_cookie_fails_and_changes_nothing);
    RUN_TEST(test_row17_a_logout_tries_the_held_token_when_the_refresh_fails);
    RUN_TEST(test_row18_a_waiting_retry_is_abandoned);
    RUN_TEST(test_row24_a_logout_ends_the_session_held_now);
    RUN_TEST(test_row24_also_when_the_earlier_refresh_is_answered_later);
    RUN_TEST(test_row24_with_the_cookies_of_the_bundled_transport);
    RUN_TEST(test_row24_a_failed_sign_in_leaves_the_refresh_to_its_session);
    RUN_TEST(test_row25_the_fallback_stops_after_a_logout);
    RUN_TEST(test_row25_the_fallback_keeps_the_place_of_its_start);
    RUN_TEST(test_row25_a_queued_request_is_not_sent_after_a_logout);
    RUN_TEST(test_row18_a_device_login_stops_polling_after_a_logout);
    RUN_TEST(test_row18_a_ciba_wait_stops_polling_after_a_logout);
    return UNITY_END();
}
