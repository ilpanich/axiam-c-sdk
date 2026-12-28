/* CONTRACT §13 (contract 1.75): the v2 webhook signature, driven by the shared
 * cross-SDK vectors in testdata/webhook-signature-vectors.json. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/hmac.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "test_util.h"
#include "cJSON.h"

#define SECRET "whsec_test_0123456789abcdef"
#define DELIVERY "0197f3a0-0000-7000-8000-000000000001"
#define NOW 1785700000LL

static cJSON *vectors;

void setUp(void) {}
void tearDown(void) {}

static void load_vectors(void) {
    FILE *f = fopen(AXIAM_WEBHOOK_VECTORS, "rb");
    if (!f) { perror(AXIAM_WEBHOOK_VECTORS); exit(1); }
    static char buf[65536];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    vectors = cJSON_Parse(buf);
    if (!vectors) { fputs("unreadable vectors\n", stderr); exit(1); }
}

static const cJSON *cases(void) { return cJSON_GetObjectItemCaseSensitive(vectors, "cases"); }

static const cJSON *case_named(const char *name) {
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, cases()) {
        if (strcmp(cJSON_GetObjectItemCaseSensitive(c, "name")->valuestring, name) == 0) return c;
    }
    TEST_FAIL_MESSAGE(name);
    return NULL;
}

static const char *str(const cJSON *c, const char *member) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(c, member);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static size_t unhex(const char *hex, unsigned char *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    TEST_ASSERT_TRUE(n <= cap);
    for (size_t i = 0; i < n; i++) {
        unsigned int byte = 0;
        TEST_ASSERT_EQUAL_INT(1, sscanf(hex + 2 * i, "%2x", &byte));
        out[i] = (unsigned char)byte;
    }
    return n;
}

static void run_case(const cJSON *c) {
    const char *name = str(c, "name");
    unsigned char body[512];
    size_t body_len = unhex(str(c, "body_hex"), body, sizeof body);
    axiam_sensitive_t *secret = axiam_sensitive_new(str(c, "secret"));

    axiam_webhook_options_t opts = AXIAM_WEBHOOK_OPTIONS_INIT;
    opts.delivery_id = str(c, "delivery_header");
    opts.event_type = str(c, "event_header");
    opts.require_v2 = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "require_v2"));
    opts.tolerance_secs =
        (long)cJSON_GetObjectItemCaseSensitive(vectors, "tolerance_secs")->valuedouble;
    opts.now_unix = (long long)cJSON_GetObjectItemCaseSensitive(c, "now")->valuedouble;

    axiam_webhook_event_t ev;
    int version = -1;
    axiam_webhook_status_t st = axiam_webhook_verify_opts(
        secret, str(c, "signature_header"), body, body_len, &opts, &ev, &version);

    if (strcmp(str(c, "expect"), "accept") != 0) {
        TEST_ASSERT_NOT_EQUAL_MESSAGE(AXIAM_WEBHOOK_OK, st, name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, version, name);
        TEST_ASSERT_NULL_MESSAGE(ev.delivery_id, name);
        TEST_ASSERT_NULL_MESSAGE(ev.event_type, name);
        TEST_ASSERT_NULL_MESSAGE(ev.body, name);
    } else {
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_WEBHOOK_OK, st, name);
        int v2 = strcmp(str(c, "signed_by"), "v2") == 0;
        TEST_ASSERT_EQUAL_INT_MESSAGE(v2 ? AXIAM_WEBHOOK_SIGNATURE_V2 : AXIAM_WEBHOOK_SIGNATURE_V1,
                                      version, name);
        TEST_ASSERT_EQUAL_INT64(NOW, ev.timestamp);
        TEST_ASSERT_EQUAL_UINT(body_len, ev.body_len);
        if (body_len) TEST_ASSERT_EQUAL_MEMORY_MESSAGE(body, ev.body, body_len, name);
        if (v2) {
            TEST_ASSERT_EQUAL_STRING_MESSAGE(opts.delivery_id, ev.delivery_id, name);
            TEST_ASSERT_EQUAL_STRING_MESSAGE(opts.event_type, ev.event_type, name);
        } else {
            TEST_ASSERT_NULL_MESSAGE(ev.delivery_id, name);
            cJSON *json = cJSON_ParseWithLength((const char *)body, body_len);
            const char *event = str(json, "event");
            if (event) TEST_ASSERT_EQUAL_STRING_MESSAGE(event, ev.event_type, name);
            else TEST_ASSERT_NULL_MESSAGE(ev.event_type, name);
            cJSON_Delete(json);
        }
        axiam_webhook_event_dispose(&ev);
    }
    axiam_sensitive_free(secret);
}

/* One test per named vector for the three that must fail before v2 exists. */
static void test_v2_only(void) { run_case(case_named("v2_only")); }
static void test_delivery_id_changed(void) { run_case(case_named("delivery_id_changed")); }
static void test_wrong_v2_good_v1(void) { run_case(case_named("wrong_v2_good_v1")); }

static void test_every_vector(void) {
    TEST_ASSERT_EQUAL_INT(40, cJSON_GetArraySize(cases()));
    const cJSON *c = NULL;
    cJSON_ArrayForEach(c, cases()) run_case(c);
}

/* The values of the "mixed" vector, for the cases the vectors do not hold. */
static axiam_webhook_status_t verify_mixed(const char *header, const char *delivery,
                                           const char *event, int *version) {
    const cJSON *c = case_named("mixed");
    unsigned char body[512];
    size_t body_len = unhex(str(c, "body_hex"), body, sizeof body);
    axiam_sensitive_t *secret = axiam_sensitive_new(SECRET);
    axiam_webhook_options_t opts = AXIAM_WEBHOOK_OPTIONS_INIT;
    opts.delivery_id = delivery;
    opts.event_type = event;
    opts.now_unix = NOW;
    axiam_webhook_status_t st = axiam_webhook_verify_opts(
        secret, header ? header : str(c, "signature_header"), body, body_len, &opts, NULL, version);
    axiam_sensitive_free(secret);
    return st;
}

static void test_delivery_values_outside_the_limits_are_refused(void) {
    char long_id[130], long_event[257];
    memset(long_id, 'a', 129);
    long_id[129] = '\0';
    memset(long_event, 'a', 256);
    long_event[256] = '\0';
    const char *bad_ids[] = {"", "a b", "a\x7f", "a\x80", long_id};
    for (size_t i = 0; i < sizeof bad_ids / sizeof bad_ids[0]; i++)
        TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE,
                              verify_mixed(NULL, bad_ids[i], "user.created", NULL));
    const char *bad_events[] = {"", "a\tb", long_event};
    for (size_t i = 0; i < sizeof bad_events / sizeof bad_events[0]; i++)
        TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE,
                              verify_mixed(NULL, DELIVERY, bad_events[i], NULL));
    /* At the limits the values are signable, so only the MAC refuses them. */
    long_id[128] = '\0';
    long_event[255] = '\0';
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH,
                          verify_mixed(NULL, long_id, long_event, NULL));
}

static void test_second_v2_candidate_and_undecodable_ones(void) {
    const char *good = str(case_named("mixed"), "signature_header");
    const char *v2 = strstr(good, "v2=");
    char header[1024];
    snprintf(header, sizeof header, "t=%lld,v2=zz,v2=%064d,%s", NOW, 0, v2);
    int version = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_OK,
                          verify_mixed(header, DELIVERY, "user.created", &version));
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_SIGNATURE_V2, version);
    /* A v2 of v1's length does not match. */
    snprintf(header, sizeof header, "t=%lld,v2=%064d", NOW, 0);
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH,
                          verify_mixed(header, DELIVERY, "user.created", NULL));
}

static void test_options_are_checked(void) {
    axiam_sensitive_t *secret = axiam_sensitive_new(SECRET);
    axiam_webhook_options_t opts = AXIAM_WEBHOOK_OPTIONS_INIT;
    opts.struct_size = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_opts(secret, "t=1,v1=00", NULL, 0, &opts, NULL, NULL));
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_opts(NULL, "t=1,v1=00", NULL, 0, NULL, NULL, NULL));
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_opts(secret, NULL, NULL, 0, NULL, NULL, NULL));
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_opts(secret, "t=1,v1=00", NULL, 1, NULL, NULL, NULL));
    /* NULL options: the current clock, so an old delivery is stale. */
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_STALE_TIMESTAMP,
        axiam_webhook_verify_opts(secret, "t=1,v1=00", NULL, 0, NULL, NULL, NULL));
    axiam_sensitive_free(secret);
}

/* The header form runs on the current clock, so it is signed here. Names are
 * matched case-insensitively, and only signed data comes back. */
static void test_header_list_reads_the_delivery_headers(void) {
    long long now = (long long)time(NULL);
    char payload[256];
    int n = snprintf(payload, sizeof payload,
                     "axiam-webhook-v2\n%lld\n" DELIVERY "\nuser.created\n{}", now);
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    TEST_ASSERT_NOT_NULL(HMAC(EVP_sha512(), SECRET, (int)strlen(SECRET),
                              (const unsigned char *)payload, (size_t)n, mac, &mac_len));
    char header[200];
    size_t off = 0;
    TEST_APPENDF(header, sizeof header, &off, "t=%lld,v2=", now);
    for (unsigned int i = 0; i < mac_len; i++)
        TEST_APPENDF(header, sizeof header, &off, "%02x", mac[i]);

    axiam_kv_t *h = axiam_kv_append(NULL, "x-axiam-signature", header);
    h = axiam_kv_append(h, "x-axiam-delivery", DELIVERY);
    h = axiam_kv_append(h, "X-AXIAM-EVENT", "user.created");
    axiam_sensitive_t *secret = axiam_sensitive_new(SECRET);
    axiam_webhook_event_t ev;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_OK,
        axiam_webhook_verify_headers(secret, h, "{}", 2, 0, &ev));
    TEST_ASSERT_EQUAL_STRING(DELIVERY, ev.delivery_id);
    TEST_ASSERT_EQUAL_STRING("user.created", ev.event_type);
    axiam_webhook_event_dispose(&ev);
    axiam_kv_free(h);
    axiam_sensitive_free(secret);
}

/* F3: the header-list form can demand v2, so that a stripped signature is refused. */
static void test_header_list_can_require_v2(void) {
    long long now = (long long)time(NULL);
    char payload[256];
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    int n = snprintf(payload, sizeof payload, "%lld.{}", now);
    TEST_ASSERT_NOT_NULL(HMAC(EVP_sha256(), SECRET, (int)strlen(SECRET),
                              (const unsigned char *)payload, (size_t)n, mac, &mac_len));
    char v1[128];
    size_t off = 0;
    TEST_APPENDF(v1, sizeof v1, &off, "t=%lld,v1=", now);
    for (unsigned int i = 0; i < mac_len; i++)
        TEST_APPENDF(v1, sizeof v1, &off, "%02x", mac[i]);

    axiam_kv_t *h = axiam_kv_append(NULL, "x-axiam-signature", v1);
    h = axiam_kv_append(h, "x-axiam-delivery", DELIVERY);
    h = axiam_kv_append(h, "x-axiam-event", "user.created");
    axiam_sensitive_t *secret = axiam_sensitive_new(SECRET);
    axiam_webhook_options_t opts = AXIAM_WEBHOOK_OPTIONS_INIT;
    axiam_webhook_event_t ev;
    int version = -1;

    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_OK,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, NULL, &ev, &version));
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_SIGNATURE_V1, version);
    TEST_ASSERT_NULL(ev.delivery_id);
    axiam_webhook_event_dispose(&ev);

    opts.require_v2 = 1;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_SIGNATURE_MISMATCH,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, &opts, &ev, &version));
    TEST_ASSERT_EQUAL_INT(0, version);
    TEST_ASSERT_NULL(ev.body);

    /* The delivery values come from the list, and from nowhere else. */
    opts.require_v2 = 0;
    opts.delivery_id = DELIVERY;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, &opts, &ev, &version));
    opts.delivery_id = NULL;
    opts.struct_size = 1;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_INVALID_ARGUMENT,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, &opts, NULL, NULL));

    /* The clock can be injected, and the timestamp header still has to agree. */
    opts.struct_size = sizeof opts;
    opts.now_unix = now + 10000;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_STALE_TIMESTAMP,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, &opts, NULL, NULL));
    h = axiam_kv_append(h, "x-axiam-timestamp", "1");
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE,
        axiam_webhook_verify_headers_opts(secret, h, "{}", 2, NULL, &ev, NULL));
    axiam_kv_free(h);

    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_ERR_MALFORMED_SIGNATURE,
        axiam_webhook_verify_headers_opts(secret, NULL, "{}", 2, NULL, &ev, &version));
    axiam_sensitive_free(secret);
}

/* Leading zeros do not make a value that fits too long. */
static void test_a_timestamp_with_leading_zeros_is_read(void) {
    long long now = (long long)time(NULL);
    char t[32], payload[64], header[128];
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    snprintf(t, sizeof t, "%022lld", now);
    int n = snprintf(payload, sizeof payload, "%s.{}", t);
    TEST_ASSERT_NOT_NULL(HMAC(EVP_sha256(), SECRET, (int)strlen(SECRET),
                              (const unsigned char *)payload, (size_t)n, mac, &mac_len));
    size_t off = 0;
    TEST_APPENDF(header, sizeof header, &off, "t=%s,v1=", t);
    for (unsigned int i = 0; i < mac_len; i++)
        TEST_APPENDF(header, sizeof header, &off, "%02x", mac[i]);
    axiam_sensitive_t *secret = axiam_sensitive_new(SECRET);
    long long ts = 0;
    TEST_ASSERT_EQUAL_INT(AXIAM_WEBHOOK_OK,
                          axiam_webhook_verify(secret, header, "{}", 2, 0, &ts));
    TEST_ASSERT_TRUE(ts == now);
    axiam_sensitive_free(secret);
}

int main(void) {
    load_vectors();
    UNITY_BEGIN();
    RUN_TEST(test_v2_only);
    RUN_TEST(test_a_timestamp_with_leading_zeros_is_read);
    RUN_TEST(test_delivery_id_changed);
    RUN_TEST(test_wrong_v2_good_v1);
    RUN_TEST(test_every_vector);
    RUN_TEST(test_delivery_values_outside_the_limits_are_refused);
    RUN_TEST(test_second_v2_candidate_and_undecodable_ones);
    RUN_TEST(test_options_are_checked);
    RUN_TEST(test_header_list_reads_the_delivery_headers);
    RUN_TEST(test_header_list_can_require_v2);
    int rc = UNITY_END();
    cJSON_Delete(vectors);
    return rc;
}
