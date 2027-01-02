/*
 * CONTRACT §22.2, §22.3 (contract 1.77): the `reactor_events` vectors through
 * axiam_reactor_verify_event() and through axiam_reactor_serve().
 */
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

#include "axiam/reactor.h"
#include "conformance_util.h"
#include "internal.h"

void setUp(void) {}
void tearDown(void) {}

static axiam_sensitive_t *subkey(const cJSON *group) {
    const char *hex = conf_str(group, "subkey_hex");
    unsigned char raw[32];
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        TEST_ASSERT_EQUAL_INT(1, sscanf(hex + 2 * i, "%2x", &v));
        raw[i] = (unsigned char)v;
    }
    return axiam_sensitive_new_bytes(raw, sizeof raw);
}

/* The body of a case: its parts one after the other, each repeated. */
static char *body_of(const cJSON *c) {
    size_t len = 0, cap = 64;
    char *body = malloc(cap);
    const cJSON *part = NULL;
    cJSON_ArrayForEach(part, conf_get(c, "body_parts")) {
        size_t n = 0;
        unsigned char *raw = axiam_jose_b64url_decode(conf_str(part, "b64"),
                                                      strcspn(conf_str(part, "b64"), "="), &n);
        if (!raw) {
            /* The vectors use the padded, standard alphabet. */
            char *copy = axiam_strdup0(conf_str(part, "b64"));
            for (char *p = copy; *p; p++) *p = *p == '+' ? '-' : *p == '/' ? '_' : *p;
            raw = axiam_jose_b64url_decode(copy, strcspn(copy, "="), &n);
            free(copy);
        }
        TEST_ASSERT_NOT_NULL(raw);
        long repeat = (long)conf_get(part, "repeat")->valuedouble;
        while (len + n * (size_t)repeat + 1 > cap) body = realloc(body, cap *= 2);
        for (long i = 0; i < repeat; i++, len += n) memcpy(body + len, raw, n);
        free(raw);
    }
    body[len] = '\0';
    return body;
}

static void test_every_reactor_event(void) {
    const cJSON *group = conf_group("reactor_events");
    long now = (long)conf_get(group, "now")->valuedouble;
    axiam_sensitive_t *key = subkey(group);
    axiam_reactor_nonce_set_t *seen = axiam_reactor_nonce_set_new();
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, conf_get(group, "cases")) {
        char *body = body_of(c);
        axiam_reactor_verified_t verified;
        axiam_reactor_refusal_t r = axiam_reactor_verify_event(key, body, conf_str(group, "tenant_id"),
                                                               now, seen, &verified);
        TEST_ASSERT_EQUAL_INT_MESSAGE(conf_expect(c, "handle", "refuse"), r == AXIAM_REACTOR_OK,
                                      conf_str(c, "name"));
        axiam_reactor_verified_dispose(&verified);
        free(body);
    }
    axiam_reactor_nonce_set_free(seen);
    axiam_sensitive_free(key);
}

/* A transport that hands out the vectors' bodies, then one genuine event. */
typedef struct {
    char *bodies[64];
    int n, at, published;
    int warnings;
} script_t;

static int script_next(void *ctx, axiam_reactor_delivery_t *out) {
    script_t *s = ctx;
    if (s->at >= s->n) return 0;
    out->body = s->bodies[s->at++];
    out->reply_to = "replies";
    return 1;
}

static void script_publish(void *ctx, const char *destination, const char *correlation_id,
                           const char *body) {
    (void)destination;
    (void)correlation_id;
    (void)body;
    ((script_t *)ctx)->published++;
}

static void count_warning(void *ctx, const char *message) {
    TEST_ASSERT_NOT_NULL(message);
    ((script_t *)ctx)->warnings++;
}

static long vector_now;
static long pinned_clock(void *ctx) {
    (void)ctx;
    return vector_now;
}

static atomic_int g_calls; /* handlers may run beside one another */
static axiam_reactor_decision_t hang_on_first(const axiam_reactor_event_t *event, void *ctx) {
    (void)ctx;
    if (atomic_fetch_add(&g_calls, 1) == 0) usleep((useconds_t)(event->timeout_ms + 400) * 1000);
    return axiam_reactor_allow();
}

/* §22.13 "Limits and survival": more refused messages than a prefetch, a handler that hangs,
 * then genuine events, which are answered. */
static void test_the_runtime_survives_every_delivery(void) {
    const cJSON *group = conf_group("reactor_events");
    vector_now = (long)conf_get(group, "now")->valuedouble;
    script_t script = {0};
    int handled = 0, refused = 0;
    char *late = NULL;
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, conf_get(group, "cases")) {
        if (conf_expect(c, "handle", "refuse")) {
            handled++;
            if (handled == 2) late = body_of(c);
            else script.bodies[script.n++] = body_of(c);
        } else if (strcmp(conf_str(c, "name"), "same_nonce_again") != 0) {
            script.bodies[script.n++] = body_of(c);
            refused++;
        }
    }
    script.bodies[script.n++] = late;

    axiam_sensitive_t *key = subkey(group);
    axiam_reactor_config_t config;
    memset(&config, 0, sizeof config);
    config.tenant_id = conf_str(group, "tenant_id");
    config.signing_key = key;
    config.clock_fn = pinned_clock;
    config.warn_fn = count_warning;
    config.warn_ctx = &script;
    axiam_reactor_transport_t transport = {&script, script_next, script_publish};
    axiam_error_t err;
    TEST_ASSERT_EQUAL_INT(AXIAM_OK,
                          axiam_reactor_serve(&config, &transport, hang_on_first, NULL, &err));
    TEST_ASSERT_EQUAL_INT(handled, atomic_load(&g_calls));
    TEST_ASSERT_EQUAL_INT(handled - 1, script.published); /* all but the one that hung */
    TEST_ASSERT_EQUAL_INT(refused + 1, script.warnings);
    for (int i = 0; i < script.n; i++) free(script.bodies[i]);
    axiam_sensitive_free(key);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_every_reactor_event);
    RUN_TEST(test_the_runtime_survives_every_delivery);
    int failed = UNITY_END();
    cJSON_Delete(g_vectors);
    return failed;
}
