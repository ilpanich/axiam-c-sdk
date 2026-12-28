/* Implementation of the §27 test rig -- see management_test_util.h. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "management_test_util.h"

typedef struct {
    long status;
    char *body;
    char *retry_after; /* a `Retry-After` header value, or NULL */
} canned_t;

/* 128: large enough for a manifest test exercising several namespaces' list calls
 * plus several create/assign/unassign calls in one plan()/apply() -- the §27.6.1
 * additions (metadata, resource-scoped bindings, service accounts) need many more
 * queued responses than the four-ish this rig originally sized for. */
static canned_t g_queue[128];
static size_t g_queued;
static size_t g_served;
static mgmt_responder_t g_responder;

void mgmt_respond_with(mgmt_responder_t fn) { g_responder = fn; }

static int g_count;
static char g_method[16];
static char g_url[512];
static char g_path[512];
static char g_body[4096];

/* Every request's URL, in order (index 0 is the login), for a walk's assertions. */
static char g_urls[32][512];
/* ... and every request's method and body (contract 1.62's manifest tests assert on the
 * ORDER of writes and on the body of each, not only on the last one). */
static char g_methods[32][16];
static char g_bodies[32][1024];

/* §16 waits the client asked for: recorded, never slept. */
static long g_sleeps[16];
static int g_sleep_count;

static void queue_push(long status, const char *body) {
    if (g_queued >= sizeof g_queue / sizeof g_queue[0]) return;
    g_queue[g_queued].status = status;
    g_queue[g_queued].body = body ? strdup(body) : NULL;
    g_queued++;
}

void mgmt_reset(void) {
    for (size_t i = 0; i < g_queued; i++) {
        free(g_queue[i].body);
        free(g_queue[i].retry_after);
    }
    memset(g_queue, 0, sizeof g_queue);
    g_queued = 0;
    g_served = 0;
    g_responder = NULL;
    g_count = 0;
    g_method[0] = '\0';
    g_url[0] = '\0';
    g_path[0] = '\0';
    g_body[0] = '\0';
    g_sleep_count = 0;
}

void mgmt_mount(long status, const char *body) {
    /* The login response comes first and is queued by the client factory below; this is
     * the management response that follows it. */
    queue_push(status, body);
}

void mgmt_mount_next(long status, const char *body) { queue_push(status, body); }

void mgmt_mount_retry_after(const char *value) {
    if (g_queued == 0) return;
    free(g_queue[g_queued - 1].retry_after);
    g_queue[g_queued - 1].retry_after = value ? strdup(value) : NULL;
}

int mgmt_sleep_count(void) { return g_sleep_count; }

const char *mgmt_url_at(int i) {
    return (i >= 0 && i < g_count && i < (int) (sizeof g_urls / sizeof g_urls[0])) ? g_urls[i] : NULL;
}

const char *mgmt_method_at(int i) {
    return (i >= 0 && i < g_count && i < (int) (sizeof g_methods / sizeof g_methods[0])) ? g_methods[i] : NULL;
}

const char *mgmt_body_at(int i) {
    return (i >= 0 && i < g_count && i < (int) (sizeof g_bodies / sizeof g_bodies[0])) ? g_bodies[i] : NULL;
}

long mgmt_sleep_ms(int i) { return (i >= 0 && i < g_sleep_count) ? g_sleeps[i] : -1; }

static void fake_sleep(void *ctx, long ms) {
    (void) ctx;
    if (g_sleep_count < (int) (sizeof g_sleeps / sizeof g_sleeps[0])) g_sleeps[g_sleep_count] = ms;
    g_sleep_count++;
}

/* Full jitter drawn at its top: the wait is the whole backoff, so a test can name it. */
static double fake_jitter(void *ctx) {
    (void) ctx;
    return 1.0;
}

/* Split "https://host/a/b?x=1" into the path part, which is what a route assertion
 * cares about -- the host is the fixture's and the query has its own accessor. */
static void record_path(const char *url) {
    g_path[0] = '\0';
    if (!url) return;
    const char *p = strstr(url, "://");
    p = p ? strchr(p + 3, '/') : strchr(url, '/');
    if (!p) return;
    size_t n = strcspn(p, "?");
    if (n >= sizeof g_path) n = sizeof g_path - 1;
    memcpy(g_path, p, n);
    g_path[n] = '\0';
}

static size_t g_max_response;
static int g_discard_body;

static int fake_transport(void *ctx, const axiam_http_request_t *req,
                          axiam_http_response_t *resp) {
    (void) ctx;
    g_count++;
    g_max_response = req->max_response_bytes;
    g_discard_body = req->discard_body;
    snprintf(g_method, sizeof g_method, "%s", req->method ? req->method : "");
    snprintf(g_url, sizeof g_url, "%s", req->url ? req->url : "");
    if (g_count - 1 < (int) (sizeof g_urls / sizeof g_urls[0]))
        snprintf(g_urls[g_count - 1], sizeof g_urls[0], "%s", req->url ? req->url : "");
    snprintf(g_body, sizeof g_body, "%s", req->body ? req->body : "");
    if (g_count - 1 < (int) (sizeof g_methods / sizeof g_methods[0])) {
        snprintf(g_methods[g_count - 1], sizeof g_methods[0], "%s", req->method ? req->method : "");
        snprintf(g_bodies[g_count - 1], sizeof g_bodies[0], "%s", req->body ? req->body : "");
    }
    record_path(req->url);

    memset(resp, 0, sizeof *resp);
    if (g_served < g_queued) {
        resp->status = g_queue[g_served].status;
        if (g_queue[g_served].body) resp->body = strdup(g_queue[g_served].body);
        if (g_queue[g_served].retry_after)
            resp->headers = axiam_kv_append(NULL, "Retry-After", g_queue[g_served].retry_after);
        g_served++;
    } else if (g_responder) {
        g_responder(req->url, &resp->status, &resp->body);
    } else {
        resp->status = 204;
    }
    return 0;
}

static axiam_client_t *make_client_scoped(int sign_in, int scoped);

static axiam_client_t *make_client(int sign_in) { return make_client_scoped(sign_in, 1); }

static axiam_client_t *make_client_scoped(int sign_in, int scoped) {
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com/");
    if (scoped) {
        axiam_client_config_set_tenant_id(cfg, "11111111-1111-4111-8111-111111111111");
        axiam_client_config_set_org_id(cfg, "11111111-1111-4111-8111-111111111111");
    } else {
        /* A slug is a valid §5 tenant identifier but is NOT a {tenant_id} path segment,
         * so this client can log in and still have no UUID for §27 to substitute. */
        axiam_client_config_set_tenant_slug(cfg, "acme");
    }
    axiam_client_config_set_transport(cfg, fake_transport, NULL);
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    if (c) {
        c->sleep_fn = fake_sleep; /* §16 stays ENABLED; only the wait is faked */
        c->jitter_fn = fake_jitter;
    }

    if (c && sign_in) {
        /* The login consumes one queued response; shift the mounted ones behind it. */
        for (size_t i = g_queued; i > 0; i--) g_queue[i] = g_queue[i - 1];
        g_queue[0].status = 200;
        g_queue[0].body = strdup("{\"authenticated\":true,\"mfa_required\":false}");
        g_queue[0].retry_after = NULL;
        g_queued++;

        axiam_login_result_t res;
        axiam_login(c, "admin@example.com", "pw", &res, &err);
        axiam_login_result_dispose(&res);
    }
    return c;
}

axiam_client_t *mgmt_signed_in_client(void) { return make_client(1); }
axiam_client_t *mgmt_anonymous_client(void) { return make_client(0); }
axiam_client_t *mgmt_unscoped_client(void) { return make_client_scoped(1, 0); }

const char *mgmt_last_method(void) { return g_method; }
const char *mgmt_last_path(void) { return g_path; }
const char *mgmt_last_url(void) { return g_url; }
const char *mgmt_last_body(void) { return g_body; }
size_t mgmt_last_max_response_bytes(void) { return g_max_response; }
int mgmt_last_discard_body(void) { return g_discard_body; }
int mgmt_request_count(void) { return g_count; }
