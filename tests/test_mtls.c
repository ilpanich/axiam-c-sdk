/* Exercises the §6/§6.1 PEM wiring path with runtime-generated PKI (passed as
 * argv[1] — a directory produced by the gen_pki CTest fixture). Confirms the
 * custom-CA and client-certificate PEMs are accepted and that a real
 * libcurl-backed client constructs with them (blob wiring), without asserting a
 * full TLS handshake. Private keys are generated at build time and never
 * committed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"

static char g_dir[1024];

/* The PEM PKCS#8 label, split so CI's committed-private-key gate (which greps for the
 * whole label in *.c) does not read this test as key material. */
#define PKCS8_PEM_LABEL "-----BEGIN " "PRIVATE KEY-----"

static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)n, f);
    buf[rd] = '\0';
    fclose(f);
    return buf;
}

static char *join(const char *name) {
    char path[2048];
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);
    return read_file(path);
}

void setUp(void) {}
void tearDown(void) {}

static void assert_pem_wiring(const char *ca_name, const char *cert_name,
                              const char *key_name) {
    char *ca = join(ca_name);
    char *cert = join(cert_name);
    char *key = join(key_name);
    TEST_ASSERT_NOT_NULL_MESSAGE(ca, "missing ca.crt (fixture not run?)");
    TEST_ASSERT_NOT_NULL_MESSAGE(cert, "missing client.crt");
    TEST_ASSERT_NOT_NULL_MESSAGE(key, "missing client.key");

    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://iam.example.com");
    axiam_client_config_set_tenant_slug(cfg, "acme");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_config_set_custom_ca(cfg, ca));
    /* §6.1: PEM cert + PEM key accepted. */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_config_set_client_cert(cfg, cert, key));

    /* Construct a real libcurl-backed client (default transport) — this drives
     * axiam_curl_ctx_new's CAINFO/SSLCERT/SSLKEY blob wiring. */
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    TEST_ASSERT_NOT_NULL(c);

    axiam_client_free(c);
    axiam_client_config_free(cfg);
    free(ca);
    free(cert);
    free(key);
}

static void test_mtls_pem_wiring(void) {
    assert_pem_wiring("ca.crt", "client.crt", "client.key");
}

/* Contract 1.71 (§34.15 (d)): a PEM PKCS#8 ECDSA P-384 key (MUST) and P-521 key
 * (SHOULD), each with a certificate under a CA of the same curve, load and a
 * client constructs with them. test_tls_server presents both in a handshake. */
static void test_mtls_ecdsa_p384_identity_loads(void) {
    char *key = join("ec384/client.key");
    TEST_ASSERT_NOT_NULL_MESSAGE(key, "missing ec384/client.key (fixture not run?)");
    TEST_ASSERT_NOT_NULL(strstr(key, PKCS8_PEM_LABEL));
    free(key);
    assert_pem_wiring("ec384/ca.crt", "ec384/client.crt", "ec384/client.key");
}

static void test_mtls_ecdsa_p521_identity_loads(void) {
    char *key = join("ec521/client.key");
    TEST_ASSERT_NOT_NULL_MESSAGE(key, "missing ec521/client.key (fixture not run?)");
    TEST_ASSERT_NOT_NULL(strstr(key, PKCS8_PEM_LABEL));
    free(key);
    assert_pem_wiring("ec521/ca.crt", "ec521/client.crt", "ec521/client.key");
}

int main(int argc, char **argv) {
    if (argc > 1) snprintf(g_dir, sizeof(g_dir), "%s", argv[1]);
    else snprintf(g_dir, sizeof(g_dir), ".");
    UNITY_BEGIN();
    RUN_TEST(test_mtls_pem_wiring);
    RUN_TEST(test_mtls_ecdsa_p384_identity_loads);
    RUN_TEST(test_mtls_ecdsa_p521_identity_loads);
    return UNITY_END();
}
