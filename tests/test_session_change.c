/* CONTRACT.md §9 rules 8 and 9: a session's requests stay with that session, and logout clears
 * the client whatever the server answers. The held request waits on a semaphore: no sleeps. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <sys/socket.h>
#include <unistd.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "internal.h"
#include "test_util.h"

#define RESOURCE "44444444-4444-4444-4444-444444444444"

typedef struct {
    const char *hold;      /* path held once, or NULL */
    sem_t entered, release;
    int held_status;
    int logins, checks, refreshes;
    int logout_status;     /* 0: transport failure */
    char csrf_sent[64];
} fake_t;

static fake_t g;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    fake_t *f = ctx;
    const char *csrf = axiam_kv_get(req->headers, "X-CSRF-Token");
    if (strstr(req->url, "/auth/refresh")) f->refreshes++;
    if (strstr(req->url, "/authz/check")) f->checks++;
    if (f->hold && strstr(req->url, f->hold)) {
        f->hold = NULL;
        sem_post(&f->entered);
        sem_wait(&f->release);
        resp_fill(resp, f->held_status, "{\"expires_in\":900}", "stale");
        return 0;
    }
    if (strstr(req->url, "/auth/login")) {
        resp_fill(resp, 200, "{\"session_id\":\"s\",\"user\":{\"id\":\"u\",\"tenant_id\":\"t\","
                  "\"organization_level\":true}}",
                  f->logins++ == 0 ? "first" : "second");
        return 0;
    }
    if (strstr(req->url, "/auth/logout")) {
        if (f->logout_status == 0) return 1;
        resp_fill(resp, f->logout_status, NULL, NULL);
        return 0;
    }
    snprintf(f->csrf_sent, sizeof(f->csrf_sent), "%s", csrf ? csrf : "");
    resp_fill(resp, 200, "{\"allowed\":true,\"expires_in\":900}", NULL);
    return 0;
}

static axiam_client_t *client;

static axiam_error_kind_t check(void) {
    axiam_check_result_t res;
    axiam_error_t err;
    axiam_error_kind_t k = axiam_check_access(client, "a", RESOURCE, NULL, NULL, &res, &err);
    axiam_check_result_dispose(&res);
    return k;
}

static void login(void) {
    axiam_login_result_t res;
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_login(client, "a@example.test", "pw", &res, &err));
    axiam_login_result_dispose(&res);
}

static void logout(void) {
    axiam_error_t err;
    (void)axiam_logout(client, &err);
}

static void switch_tenant(void) {
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_client_set_acting_tenant(client, RESOURCE, &err));
}

static void *refresher(void *arg) {
    (void)arg;
    axiam_error_t err;
    return (void *)(intptr_t)axiam_refresh(client, &err);
}

static void *checker(void *arg) {
    (void)arg;
    return (void *)(intptr_t)check();
}

void setUp(void) {
    memset(&g, 0, sizeof(g));
    g.logout_status = 204;
    sem_init(&g.entered, 0, 0);
    sem_init(&g.release, 0, 0);
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_id(cfg, "11111111-1111-1111-1111-111111111111");
    axiam_client_config_set_org_id(cfg, "22222222-2222-2222-2222-222222222222");
    axiam_client_config_set_transport(cfg, fake_transport, &g);
    axiam_error_t err;
    client = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    login();
}

void tearDown(void) {
    axiam_client_free(client);
    sem_destroy(&g.entered);
    sem_destroy(&g.release);
}

/* Holds `path` on a second thread, runs `change`, then lets it answer `status`. */
static axiam_error_kind_t overtaken(const char *path, void *(*op)(void *), void (*change)(void),
                                    int status) {
    pthread_t t;
    void *out = NULL;
    g.hold = path;
    g.held_status = status;
    pthread_create(&t, NULL, op, NULL);
    sem_wait(&g.entered);
    change();
    sem_post(&g.release);
    pthread_join(t, &out);
    return (axiam_error_kind_t)(intptr_t)out;
}

static void test_a_refresh_overtaken_by_a_login_changes_nothing(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, overtaken("/auth/refresh", refresher, login, 200));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check());
    TEST_ASSERT_EQUAL_STRING("second", g.csrf_sent);
}

static void test_a_rejected_late_refresh_does_not_end_the_new_session(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, overtaken("/auth/refresh", refresher, login, 401));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check());
}

static void *logouter(void *arg) {
    (void)arg;
    logout();
    return NULL;
}

/* A logout waits for the refresh it finds in flight, so it runs on a thread of its own. */
static void test_a_refresh_overtaken_by_a_logout_restores_nothing(void) {
    pthread_t r, l;
    void *out = NULL;
    g.hold = "/auth/refresh";
    g.held_status = 200;
    pthread_create(&r, NULL, refresher, NULL);
    sem_wait(&g.entered);
    unsigned long epoch = axiam_client_epoch(client);
    pthread_create(&l, NULL, logouter, NULL);
    while (axiam_client_epoch(client) == epoch) sched_yield();
    sem_post(&g.release);
    pthread_join(r, &out);
    pthread_join(l, NULL);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, (axiam_error_kind_t)(intptr_t)out);
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check());
    TEST_ASSERT_EQUAL_INT(0, g.checks);
}

static void test_a_late_401_is_not_replayed_under_the_new_session(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, overtaken("/authz/check", checker, login, 401));
    TEST_ASSERT_EQUAL_INT(1, g.checks);
    TEST_ASSERT_EQUAL_INT(0, g.refreshes);
}

static void test_a_late_401_is_not_replayed_under_another_tenant(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH,
                          overtaken("/authz/check", checker, switch_tenant, 401));
    TEST_ASSERT_EQUAL_INT(1, g.checks);
}

static void logout_leaves_nothing(int status) {
    g.logout_status = status;
    logout();
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, check());
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, axiam_refresh(client, &err));
    TEST_ASSERT_EQUAL_INT(0, g.checks);
    TEST_ASSERT_EQUAL_INT(0, g.refreshes);
    /* and the next login works again */
    login();
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, check());
}

static void test_logout_204_clears(void) { logout_leaves_nothing(204); }
static void test_logout_500_clears(void) { logout_leaves_nothing(500); }
static void test_logout_timeout_clears(void) { logout_leaves_nothing(0); }

/* The bundled transport's jar is emptied too: a logout answered 500 without Set-Cookie. */
static int g_listen;
static int g_third_had_cookie;

static void *server(void *arg) {
    (void)arg;
    for (int i = 0; i < 3; i++) {
        int fd = accept(g_listen, NULL, NULL);
        if (fd < 0) break;
        char buf[4096];
        ssize_t r = recv(fd, buf, sizeof(buf) - 1, 0);
        buf[r < 0 ? 0 : r] = '\0';
        if (i == 2 && strstr(buf, "axiam_refresh=")) g_third_had_cookie = 1;
        const char *answer =
            i == 1 ? "HTTP/1.1 500 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                   : "HTTP/1.1 200 OK\r\nSet-Cookie: axiam_refresh=r1; Path=/api/v1/auth\r\n"
                     "Content-Length: 2\r\nConnection: close\r\n\r\n{}";
        (void)!write(fd, answer, strlen(answer));
        close(fd);
    }
    return NULL;
}

static void test_logout_empties_the_bundled_cookie_jar(void) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_listen = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT_EQUAL_INT(0, bind(g_listen, (struct sockaddr *)&addr, sizeof(addr)));
    TEST_ASSERT_EQUAL_INT(0, listen(g_listen, 4));
    socklen_t len = sizeof(addr);
    getsockname(g_listen, (struct sockaddr *)&addr, &len);
    char base[64];
    snprintf(base, sizeof(base), "http://127.0.0.1:%d", ntohs(addr.sin_port));
    pthread_t t;
    pthread_create(&t, NULL, server, NULL);

    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base);
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_timeout_ms(cfg, 5000);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    axiam_login_result_t res;
    (void)axiam_login(c, "a", "b", &res, &err);
    axiam_login_result_dispose(&res);
    (void)axiam_logout(c, &err);
    (void)axiam_login(c, "a", "b", &res, &err);
    axiam_login_result_dispose(&res);
    pthread_join(t, NULL);
    close(g_listen);
    axiam_client_free(c);
    TEST_ASSERT_FALSE(g_third_had_cookie);
}

/* A request queued in the bundled transport behind a login must not go out with that login's
 * cookies. The server holds the second login; the check is made meanwhile. */
typedef struct {
    int listen_fd;
    sem_t login_held, release, queued;
    int extra_requests;
} queue_t;

static void answer_login(int fd, const char *who) {
    static const char body[] = "{\"session_id\":\"s\",\"user\":{\"id\":\"u\",\"tenant_id\":\"t\"}}";
    char out[512];
    int n = snprintf(out, sizeof(out),
                     "HTTP/1.1 200 OK\r\nSet-Cookie: axiam_access=%s; Path=/\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     who, strlen(body), body);
    (void)!write(fd, out, (size_t)n);
}

static void *queue_server(void *arg) {
    queue_t *q = arg;
    for (int i = 0;; i++) {
        int fd = accept(q->listen_fd, NULL, NULL);
        if (fd < 0) break; /* the test shut the socket down */
        char buf[4096];
        (void)!recv(fd, buf, sizeof(buf) - 1, 0);
        if (i == 0) {
            answer_login(fd, "first");
        } else if (i == 1) {
            sem_post(&q->login_held);
            sem_wait(&q->release);
            answer_login(fd, "second");
        } else {
            static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n"
                                     "Connection: close\r\n\r\n{\"allowed\":true}";
            q->extra_requests++;
            (void)!write(fd, ok, sizeof(ok) - 1);
        }
        close(fd);
    }
    return NULL;
}

static void queued_hook(void *ctx, const axiam_telemetry_event_t *event) {
    if (event->kind == AXIAM_TELEMETRY_REQUEST_START) sem_post(&((queue_t *)ctx)->queued);
}

static void *log_in_again(void *arg) {
    (void)arg;
    login();
    return NULL;
}

static void test_a_queued_request_does_not_go_out_under_the_new_session(void) {
    queue_t q = {0};
    sem_init(&q.login_held, 0, 0);
    sem_init(&q.release, 0, 0);
    sem_init(&q.queued, 0, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    q.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT_EQUAL_INT(0, bind(q.listen_fd, (struct sockaddr *)&addr, sizeof(addr)));
    TEST_ASSERT_EQUAL_INT(0, listen(q.listen_fd, 4));
    socklen_t len = sizeof(addr);
    getsockname(q.listen_fd, (struct sockaddr *)&addr, &len);
    char base[64];
    snprintf(base, sizeof(base), "http://127.0.0.1:%d", ntohs(addr.sin_port));
    pthread_t server_thread, login_thread, check_thread;
    pthread_create(&server_thread, NULL, queue_server, &q);

    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base);
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_timeout_ms(cfg, 10000);
    axiam_client_config_set_telemetry_hook(cfg, queued_hook, &q);
    axiam_error_t err;
    axiam_client_t *fake = client;
    client = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    login();

    pthread_create(&login_thread, NULL, log_in_again, NULL);
    sem_wait(&q.login_held); /* the transport is busy with the second login */
    void *out = NULL;
    pthread_create(&check_thread, NULL, checker, NULL);
    sem_wait(&q.queued); /* the check has been made, under the first session */
    sem_post(&q.release);
    pthread_join(login_thread, NULL);
    pthread_join(check_thread, &out);
    shutdown(q.listen_fd, SHUT_RDWR);
    pthread_join(server_thread, NULL);
    close(q.listen_fd);

    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_AUTH, (int)(intptr_t)out);
    TEST_ASSERT_EQUAL_INT(0, q.extra_requests);
    axiam_client_free(client);
    client = fake;
    sem_destroy(&q.login_held);
    sem_destroy(&q.release);
    sem_destroy(&q.queued);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_refresh_overtaken_by_a_login_changes_nothing);
    RUN_TEST(test_a_rejected_late_refresh_does_not_end_the_new_session);
    RUN_TEST(test_a_refresh_overtaken_by_a_logout_restores_nothing);
    RUN_TEST(test_a_late_401_is_not_replayed_under_the_new_session);
    RUN_TEST(test_a_late_401_is_not_replayed_under_another_tenant);
    RUN_TEST(test_logout_204_clears);
    RUN_TEST(test_logout_500_clears);
    RUN_TEST(test_logout_timeout_clears);
    RUN_TEST(test_logout_empties_the_bundled_cookie_jar);
    RUN_TEST(test_a_queued_request_does_not_go_out_under_the_new_session);
    return UNITY_END();
}
