/* CONTRACT §34.21, groups "revocation_feed" (§10.4 rule 3) and "guard_input" (§10.1), through
 * the guard's public entry points, and the feed's background fetch of contract 1.77. */
#include <netinet/in.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include "axiam/axiam.h"
#include "conformance_util.h"
#include "internal.h"
#include "jwt_fixture.h"
#include "test_util.h"

static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static char *g_jwks;
static long g_status = 200;
static char g_feed[1024];
static int g_feed_calls;
static int g_delay_ms;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void)ctx;
    if (strstr(req->url, "/oauth2/jwks")) {
        resp_fill(resp, 200, g_jwks, NULL);
        return 0;
    }
    pthread_mutex_lock(&mtx);
    g_feed_calls++;
    long status = g_status;
    int delay = g_delay_ms;
    char body[sizeof g_feed];
    memcpy(body, g_feed, sizeof body);
    pthread_mutex_unlock(&mtx);
    if (delay) usleep((useconds_t)delay * 1000);
    resp_fill(resp, status, body, NULL);
    return 0;
}

static void serve(long status, const char *body) {
    pthread_mutex_lock(&mtx);
    g_status = status;
    snprintf(g_feed, sizeof g_feed, "%s", body);
    pthread_mutex_unlock(&mtx);
}

static int feed_calls(void) {
    pthread_mutex_lock(&mtx);
    int n = g_feed_calls;
    pthread_mutex_unlock(&mtx);
    return n;
}

static char *listing(char *buf, size_t n, const char *sid, int ttl) {
    char entry[AXIAM_REVOCATION_ENTRY_CAP];
    axiam_revocation_entry_for(sid, entry, sizeof entry);
    snprintf(buf, n, "{\"alg\":\"SHA-256\",\"ttl\":%d,\"revoked\":[\"%s\"]}", ttl, entry);
    return buf;
}

static int g_reports[2];
static void on_event(void *ctx, const axiam_telemetry_event_t *ev) {
    (void)ctx;
    if (ev->kind == AXIAM_TELEMETRY_REVOCATION_FEED) g_reports[ev->outcome]++;
}

static axiam_client_t *make_client(void) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_client_config_set_accept_any_tenant_audience(cfg, 1);
    axiam_client_config_set_telemetry_hook(cfg, on_event, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL(c);
    axiam_guard_init(c, NULL);
    axiam_client_config_free(cfg);
    TEST_ASSERT_EQUAL_INT(0, axiam_client_enable_revocation_feed(c, 30));
    return c;
}

static char *token_for(const char *sid) {
    char payload[320], extra[128], *token = NULL, *jwks = NULL;
    snprintf(extra, sizeof extra, ",\"sid\":\"%s\"", sid);
    TEST_ASSERT_EQUAL_INT(
        0, jwt_make("k1", test_claims(payload, sizeof payload, "user-1", extra), &token, &jwks));
    free(g_jwks);
    g_jwks = jwks;
    return token;
}

static int admitted(axiam_client_t *c, const char *sid) {
    char *token = token_for(sid);
    axiam_error_t err;
    axiam_error_reset(&err);
    axiam_error_kind_t kind = axiam_jwt_verify(c, token, NULL, &err);
    free(token);
    return kind == AXIAM_OK;
}

void setUp(void) {
    g_status = 200;
    g_feed_calls = 0;
    g_delay_ms = 0;
    g_reports[0] = g_reports[1] = 0;
}
void tearDown(void) {}

static void test_every_revocation_feed_case(void) {
    const cJSON *group = conf_group("revocation_feed");
    const char *held = conf_str(group, "held_sid");
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, conf_get(group, "cases")) {
        const char *name = conf_str(c, "name");
        int replaced = strcmp(conf_str(c, "set"), "replaced") == 0;
        if (!replaced) TEST_ASSERT_EQUAL_STRING_MESSAGE("kept", conf_str(c, "set"), name);
        char first[256];
        serve(200, listing(first, sizeof first, held, 900));
        axiam_client_t *client = make_client();
        TEST_ASSERT_FALSE_MESSAGE(admitted(client, held), name);

        serve((long)conf_get(c, "status")->valuedouble, conf_str(c, "body"));
        client->revocation_next_ms = 0;
        (void)admitted(client, held); /* starts the fetch */
        axiam_revocation_wait_idle(client);

        const cJSON *sid = NULL;
        cJSON_ArrayForEach(sid, conf_get(c, "revoked"))
            TEST_ASSERT_FALSE_MESSAGE(admitted(client, sid->valuestring), name);
        cJSON_ArrayForEach(sid, conf_get(c, "admitted"))
            TEST_ASSERT_TRUE_MESSAGE(admitted(client, sid->valuestring), name);
        axiam_client_free(client);
    }
}

#define GUARDS 20
#define SID "99999999-9999-4999-8999-999999999999"

typedef struct {
    axiam_client_t *client;
    int revoked;
    double ms;
} guard_t;

static void *ask(void *arg) {
    guard_t *g = arg;
    double start = axiam_now_ms();
    g->revoked = axiam_revocation_is_revoked(g->client, SID);
    g->ms = axiam_now_ms() - start;
    return NULL;
}

static void ask_all(axiam_client_t *c, guard_t *guards) {
    pthread_t threads[GUARDS];
    for (int i = 0; i < GUARDS; i++) {
        guards[i].client = c;
        TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[i], NULL, ask, &guards[i]));
    }
    for (int i = 0; i < GUARDS; i++) pthread_join(threads[i], NULL);
}

static void test_the_first_fetch_is_shared_and_a_later_one_is_not_waited_for(void) {
    char body[256];
    serve(200, listing(body, sizeof body, SID, 900));
    g_delay_ms = 300;
    axiam_client_t *c = make_client();
    guard_t guards[GUARDS];

    ask_all(c, guards); /* before the first answer: one request, one result */
    TEST_ASSERT_EQUAL_INT(1, feed_calls());
    for (int i = 0; i < GUARDS; i++) TEST_ASSERT_TRUE(guards[i].revoked);

    c->revocation_next_ms = 0;
    ask_all(c, guards); /* stale: answered from the held set, without waiting */
    for (int i = 0; i < GUARDS; i++) {
        TEST_ASSERT_TRUE(guards[i].revoked);
        TEST_ASSERT_TRUE(guards[i].ms < 250);
    }
    axiam_revocation_wait_idle(c);
    TEST_ASSERT_EQUAL_INT(2, feed_calls());
    axiam_client_free(c);
}

static void test_a_silent_feed_holds_no_guard_past_the_timeout(void) {
    serve(200, "{}");
    g_delay_ms = 7000;
    axiam_client_t *c = make_client();
    guard_t g = {c, 0, 0};
    ask(&g);
    TEST_ASSERT_FALSE(g.revoked);
    TEST_ASSERT_TRUE(g.ms >= 4500 && g.ms < 6500);
    axiam_client_free(c); /* waits for the caller's transport to return */
}

static void test_the_held_set_ages_out_and_failures_are_reported_once(void) {
    char body[256];
    serve(200, listing(body, sizeof body, SID, 1));
    axiam_client_t *c = make_client();
    TEST_ASSERT_TRUE(axiam_revocation_is_revoked(c, SID));

    serve(500, "");
    for (int i = 0; i < 5; i++) {
        c->revocation_next_ms = 0;
        (void)axiam_revocation_is_revoked(c, SID);
        axiam_revocation_wait_idle(c);
    }
    TEST_ASSERT_EQUAL_INT(1, g_reports[AXIAM_TELEMETRY_FAILURE]);
    TEST_ASSERT_EQUAL_INT(0, g_reports[AXIAM_TELEMETRY_SUCCESS]);
    TEST_ASSERT_TRUE(axiam_revocation_is_revoked(c, SID));
    usleep(1100 * 1000); /* ttl, counted from the last good fetch */
    TEST_ASSERT_FALSE(axiam_revocation_is_revoked(c, SID));

    serve(200, body);
    c->revocation_next_ms = 0;
    (void)axiam_revocation_is_revoked(c, SID);
    axiam_revocation_wait_idle(c);
    TEST_ASSERT_EQUAL_INT(1, g_reports[AXIAM_TELEMETRY_SUCCESS]);
    axiam_client_free(c);
}

/* The bundled transport: the feed is fetched on a handle of its own. */
static void *answer_once(void *arg) {
    int listener = *(int *)arg;
    int s = accept(listener, NULL, NULL);
    if (s < 0) return NULL;
    char request[2048], body[256], response[512];
    ssize_t n = read(s, request, sizeof request);
    listing(body, sizeof body, SID, 900);
    int len = snprintf(response, sizeof response,
                       "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                       strlen(body), body);
    if (n > 0 && write(s, response, (size_t)len) != len) perror("write");
    close(s);
    return NULL;
}

static void test_the_bundled_transport_loads_the_feed(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_ASSERT_EQUAL_INT(0, bind(listener, (struct sockaddr *)&addr, sizeof addr));
    TEST_ASSERT_EQUAL_INT(0, listen(listener, 1));
    socklen_t size = sizeof addr;
    getsockname(listener, (struct sockaddr *)&addr, &size);
    pthread_t thread;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&thread, NULL, answer_once, &listener));

    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", ntohs(addr.sin_port));
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, url);
    axiam_client_config_set_tenant_id(cfg, AXIAM_TEST_TENANT_ID);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL(c);
    axiam_client_config_free(cfg);
    axiam_client_enable_revocation_feed(c, 30);
    TEST_ASSERT_TRUE(axiam_revocation_is_revoked(c, SID));
    pthread_join(thread, NULL);
    close(listener);
    axiam_client_free(c);
}

/* ---- guard_input (§11.2 rule 16) ---- */

static void test_every_guard_input_case(void) {
    const char *sid = "11111111-2222-3333-4444-555555555555";
    char feed[256];
    serve(200, listing(feed, sizeof feed, "nobody", 900));
    axiam_client_t *client = make_client();
    char *good = token_for(sid);
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, conf_get(conf_group("guard_input"), "cases")) {
        const char *name = conf_str(c, "name");
        const char *where = conf_str(c, "where");
        const char *b64 = conf_str(c, "value_b64");
        size_t cap = strlen(b64) + 32;
        char *value = calloc(1, cap), *header = calloc(1, cap + 2048);
        int n = EVP_DecodeBlock((unsigned char *)value, (const unsigned char *)b64,
                                (int)strlen(b64));
        TEST_ASSERT_TRUE_MESSAGE(n > 0, name);
        axiam_headers_t *h = NULL;
        axiam_guard_status_t st;
        if (strcmp(where, "resource_id") == 0) {
            sprintf(header, "Bearer %s", good);
            h = axiam_kv_append(h, "Authorization", header);
            st = axiam_require_access(client, h, "read", value, NULL);
        } else {
            if (strcmp(where, "bearer_token") == 0) {
                sprintf(header, "Bearer %s", value);
                h = axiam_kv_append(h, "Authorization", header);
            } else {
                TEST_ASSERT_EQUAL_STRING_MESSAGE("session_cookie", where, name);
                sprintf(header, "axiam_access=%s", value);
                h = axiam_kv_append(h, "Cookie", header);
            }
            st = axiam_require_auth_ex(client, "GET", h);
        }
        TEST_ASSERT_EQUAL_INT_MESSAGE((int)conf_get(c, "status")->valuedouble,
                                      st == AXIAM_GUARD_UNAUTHENTICATED ? 401
                                      : st == AXIAM_GUARD_BAD_REQUEST   ? 400
                                                                        : (int)st,
                                      name);
        axiam_kv_free(h);
        free(value);
        free(header);
    }
    free(good);
    axiam_client_free(client);
}

int main(void) {
    jwt_keep_key();
    UNITY_BEGIN();
    RUN_TEST(test_every_revocation_feed_case);
    RUN_TEST(test_every_guard_input_case);
    RUN_TEST(test_the_first_fetch_is_shared_and_a_later_one_is_not_waited_for);
    RUN_TEST(test_a_silent_feed_holds_no_guard_past_the_timeout);
    RUN_TEST(test_the_held_set_ages_out_and_failures_are_reported_once);
    RUN_TEST(test_the_bundled_transport_loads_the_feed);
    free(g_jwks);
    cJSON_Delete(g_vectors);
    return UNITY_END();
}
