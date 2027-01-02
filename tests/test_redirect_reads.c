/* CONTRACT.md §12.1 rule 3 "Reads" (contract 1.76): this SDK follows no redirect. Two loopback
 * servers: one answers a read with a 302 to the other, by another port and by another host
 * name; the other counts what reaches it. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "axiam/client.h"
#include "axiam/management.h"
#include "axiam/management_ops.h"
#include "axiam/oidc.h"
#include "internal.h"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

typedef struct {
    int fd;
    int port;
    char location[128]; /* where a GET is sent; empty: this is the target */
    atomic_int fail;    /* a GET: 1 is dropped unanswered, 2 is never answered */
    atomic_int requests;
    pthread_t thread;
} server_t;

/* The whole request: closing with unread bytes would reset the connection under load. */
static int read_request(int fd, char *buf, size_t size) {
    size_t len = 0;
    while (len < size - 1) {
        ssize_t n = recv(fd, buf + len, size - 1 - len, 0);
        if (n <= 0) return 0;
        len += (size_t) n;
        buf[len] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (!end) continue;
        const char *h = strstr(buf, "Content-Length:");
        size_t body = h && h < end ? (size_t) strtoul(h + 15, NULL, 10) : 0;
        if (len >= (size_t) (end + 4 - buf) + body) return 1;
    }
    return 0;
}

static void *serve(void *arg) {
    server_t *s = arg;
    for (;;) {
        int cfd = accept(s->fd, NULL, NULL);
        if (cfd < 0) return NULL; /* the listener was shut down */
        char buf[4096] = {0};
        if (read_request(cfd, buf, sizeof buf)) {
            atomic_fetch_add(&s->requests, 1);
            char resp[512];
            if (s->fail && strncmp(buf, "GET ", 4) == 0) {
                if (s->fail == 2) sleep(1); /* longer than the client's timeout */
                close(cfd);
                continue;
            }
            if (s->location[0] && strncmp(buf, "GET ", 4) == 0) {
                snprintf(resp, sizeof resp,
                         "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n"
                         "Connection: close\r\n\r\n", s->location);
            } else {
                const char *body = "{\"authenticated\":true,\"mfa_required\":false}";
                snprintf(resp, sizeof resp,
                         "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         "Set-Cookie: axiam_access=a; Path=/\r\n"
                         "Content-Length: %zu\r\nConnection: close\r\n\r\n%s", strlen(body), body);
            }
            (void) send(cfd, resp, strlen(resp), MSG_NOSIGNAL);
        }
        close(cfd);
    }
}

static void start(server_t *s) {
    s->fd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT_TRUE(s->fd >= 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_ASSERT_EQUAL_INT(0, bind(s->fd, (struct sockaddr *) &addr, sizeof addr));
    socklen_t len = sizeof addr;
    getsockname(s->fd, (struct sockaddr *) &addr, &len);
    s->port = ntohs(addr.sin_port);
    TEST_ASSERT_EQUAL_INT(0, listen(s->fd, 8));
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&s->thread, NULL, serve, s));
}

static void stop(server_t *s) {
    shutdown(s->fd, SHUT_RDWR);
    pthread_join(s->thread, NULL);
    close(s->fd);
}

static void assert_refused(axiam_error_kind_t rc, const axiam_error_t *err) {
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, rc);
    TEST_ASSERT_NULL(strstr(err->message, "/elsewhere"));
}

static void test_a_redirected_read_is_not_followed(void) {
    /* Other port, other host: both are this machine. */
    static const char *const LOCATIONS[] = {"http://127.0.0.1:%d/elsewhere",
                                            "http://localhost:%d/elsewhere"};
    for (size_t i = 0; i < 2; i++) {
        server_t target = {0}, origin = {0};
        start(&target);
        snprintf(origin.location, sizeof origin.location, LOCATIONS[i], target.port);
        start(&origin);

        char base[64];
        snprintf(base, sizeof base, "http://127.0.0.1:%d", origin.port);
        axiam_client_config_t *cfg = axiam_client_config_new();
        axiam_client_config_set_base_url(cfg, base);
        axiam_client_config_set_tenant_slug(cfg, "acme");
        axiam_client_config_set_timeout_ms(cfg, 5000);
        axiam_error_t err;
        axiam_client_t *c = axiam_client_new(cfg, &err);
        axiam_client_config_free(cfg);
        TEST_ASSERT_NOT_NULL(c);
        char password[32];
        snprintf(password, sizeof password, "p%d", target.port);
        axiam_login_result_t login;
        axiam_error_kind_t signed_in = axiam_login(c, "a@example.test", password, &login, &err);
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, signed_in, err.message);
        axiam_login_result_dispose(&login);

        axiam_mgmt_bytes_t *bytes = NULL; /* a management read */
        assert_refused(axiam_privacy_download_export(c, "t", &bytes, &err), &err);
        char *body = NULL; /* JWKS */
        assert_refused(axiam_client_raw_get(c, "/oauth2/jwks", &body, &err), &err);
        axiam_oidc_config_t discovery;
        assert_refused(axiam_oidc_discover(c, &discovery, &err), &err);

        axiam_client_free(c);
        stop(&origin);
        stop(&target);
        TEST_ASSERT_EQUAL_INT(4, atomic_load(&origin.requests)); /* the sign-in and 3 reads */
        TEST_ASSERT_EQUAL_INT(0, atomic_load(&target.requests));
    }
}

/* §12.1 rule 3 "A secret in a URL", over libcurl: dropped, timed out and refused. */
static void test_no_libcurl_error_shows_a_token_from_a_url(void) {
    server_t origin = {0};
    start(&origin);
    char base[64], token[32];
    snprintf(base, sizeof base, "http://127.0.0.1:%d", origin.port);
    snprintf(token, sizeof token, "tk%dx", origin.port);
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base);
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_timeout_ms(cfg, 300);
    axiam_client_config_set_retry_enabled(cfg, 0);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(c);
    axiam_login_result_t login;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_login(c, "a@example.test", token, &login, &err));
    axiam_login_result_dispose(&login);
    axiam_sensitive_t *secret = axiam_sensitive_new(token);
    for (int mode = 1; mode <= 3; mode++) {
        if (mode == 3) stop(&origin); /* refused */
        else origin.fail = mode;
        axiam_mgmt_bytes_t *bytes = NULL;
        axiam_password_reset_context_t context;
        TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK,
                                  axiam_privacy_download_export(c, token, &bytes, &err));
        TEST_ASSERT_NULL(strstr(err.message, token));
        TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK, axiam_privacy_cancel_delete(c, token, &err));
        TEST_ASSERT_NULL(strstr(err.message, token));
        TEST_ASSERT_NOT_EQUAL_INT(AXIAM_OK,
                                  axiam_password_reset_context(c, secret, &context, &err));
        TEST_ASSERT_NULL(strstr(err.message, token));
    }
    axiam_sensitive_free(secret);
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_a_redirected_read_is_not_followed);
    RUN_TEST(test_no_libcurl_error_shows_a_token_from_a_url);
    return UNITY_END();
}
