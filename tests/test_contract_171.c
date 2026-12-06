/*
 * CONTRACT.md contract 1.71 (§34.15), ECDSA P-384 and P-521 keys, against the fake
 * transport:
 *
 * - (a)/(b) `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`, and `key_algorithm` decodes
 *   as an OPEN enumeration (§27.13 rule 2, extended from `CertificateType`): an
 *   unrecognised value is `AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN` and never fails the record or
 *   the list it is on.
 * - (c) a request builder sends both new values, and an `_UNKNOWN` value is refused
 *   locally with no wire call (§34.4 R-22).
 * - (f) the decoding half of the tests. The §6.1 half -- a P-384 and a P-521 client
 *   identity loading and being presented -- is in test_mtls.c and test_tls_server.c,
 *   which take the gen_pki fixture.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "axiam/management_models.h"
#include "axiam/management_ops.h"
#include "cJSON.h"
#include "management_test_util.h"
#include "test_util.h"

/* The generated parser is internal (not in a public header); declared here as
 * test_contract_151_models.c declares its own. */
axiam_mgmt_certificate_t *axiam_mgmt_certificate_parse(const cJSON *src);

#define UUID "11111111-1111-4111-8111-111111111111"

#define CERT_JSON(alg) \
    "{\"cert_type\":\"Server\",\"created_at\":\"2026-12-06T00:00:00Z\"," \
    "\"fingerprint\":\"aa:bb\",\"id\":\"" UUID "\",\"issuer_ca_id\":\"" UUID "\"," \
    "\"key_algorithm\":\"" alg "\",\"metadata\":{}," \
    "\"not_after\":\"2027-12-06T00:00:00Z\",\"not_before\":\"2026-12-06T00:00:00Z\"," \
    "\"public_cert_pem\":\"-----BEGIN CERTIFICATE-----\",\"status\":\"Active\"," \
    "\"subject\":\"CN=iam.example.com\",\"tenant_id\":\"" UUID "\"}"

#define CA_JSON(alg) \
    "{\"created_at\":\"2026-12-06T00:00:00Z\",\"fingerprint\":\"aa:bb\"," \
    "\"id\":\"" UUID "\",\"key_algorithm\":\"" alg "\"," \
    "\"not_after\":\"2036-12-06T00:00:00Z\",\"not_before\":\"2026-12-06T00:00:00Z\"," \
    "\"organization_id\":\"" UUID "\",\"public_cert_pem\":\"-----BEGIN CERTIFICATE-----\"," \
    "\"status\":\"Active\",\"subject\":\"CN=AXIAM Root\"}"

void setUp(void) { mgmt_reset(); }
void tearDown(void) {}

static axiam_mgmt_key_algorithm_t decode_certificate(const char *json) {
    cJSON *src = cJSON_Parse(json);
    TEST_ASSERT_NOT_NULL(src);
    axiam_mgmt_certificate_t *model = axiam_mgmt_certificate_parse(src);
    TEST_ASSERT_NOT_NULL_MESSAGE(model,
        "a key_algorithm value MUST NOT fail the whole record (CONTRACT.md "
        "\xc2\xa7""34.15 (b))");
    TEST_ASSERT_EQUAL_STRING("CN=iam.example.com", model->subject);
    axiam_mgmt_key_algorithm_t got = model->key_algorithm;
    axiam_mgmt_certificate_free(model);
    cJSON_Delete(src);
    return got;
}

/* ---- (a)/(b) one Certificate -------------------------------------------------- */

static void test_certificate_decodes_ecdsa_p384(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384,
                          decode_certificate(CERT_JSON("EcdsaP384")));
}

static void test_certificate_decodes_ecdsa_p521(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521,
                          decode_certificate(CERT_JSON("EcdsaP521")));
}

static void test_certificate_decodes_an_unknown_key_algorithm_openly(void) {
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN,
                          decode_certificate(CERT_JSON("MlDsa65")));
}

static void test_key_algorithm_wire_spellings(void) {
    TEST_ASSERT_EQUAL_STRING("EcdsaP384",
        axiam_mgmt_key_algorithm_to_wire(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384));
    TEST_ASSERT_EQUAL_STRING("EcdsaP521",
        axiam_mgmt_key_algorithm_to_wire(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521));
    /* R-22: the unknown constant spells as "", which no server value is, and is never sent. */
    TEST_ASSERT_EQUAL_STRING("",
        axiam_mgmt_key_algorithm_to_wire(AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN));
}

/* ---- (b) a list: one unknown value does not fail the page ---------------------- */

static void test_certificates_list_decodes_every_key_algorithm(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_certificate_page_t *page = NULL;
    mgmt_mount(200, "{\"items\":[" CERT_JSON("EcdsaP384") "," CERT_JSON("EcdsaP521") ","
                    CERT_JSON("MlDsa65") "," CERT_JSON("Ed25519") "],\"total\":4}");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_certificates_list(c, NULL, &page, &err));
    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_size_t(4, page->count);
    TEST_ASSERT_EQUAL_INT(4, (int) page->total);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384, page->items[0]->key_algorithm);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521, page->items[1]->key_algorithm);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN, page->items[2]->key_algorithm);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ED25519, page->items[3]->key_algorithm);
    axiam_mgmt_certificate_page_free(page);
    axiam_client_free(c);
}

static void test_ca_certificates_list_decodes_every_key_algorithm(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_ca_certificate_page_t *page = NULL;
    mgmt_mount(200, "{\"items\":[" CA_JSON("EcdsaP384") "," CA_JSON("EcdsaP521") ","
                    CA_JSON("MlDsa65") "],\"total\":3}");
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_ca_certificates_list(c, NULL, NULL, &page, &err));
    TEST_ASSERT_NOT_NULL(page);
    TEST_ASSERT_EQUAL_size_t(3, page->count);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384, page->items[0]->key_algorithm);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521, page->items[1]->key_algorithm);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN, page->items[2]->key_algorithm);
    axiam_mgmt_ca_certificate_page_free(page);
    axiam_client_free(c);
}

/* ---- (c) requests: both new values are sent, an unknown one never is ------------ */

static void assert_generate_sends(axiam_mgmt_key_algorithm_t alg, const char *wire) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_certificate_request_t body;
    memset(&body, 0, sizeof body);
    body.cert_type = AXIAM_MGMT_CERTIFICATE_TYPE_SERVER;
    body.issuer_ca_id = (char *) UUID;
    body.subject = (char *) "CN=iam.example.com";
    body.key_algorithm = alg;
    body.validity_days = 30;
    axiam_mgmt_generated_certificate_t *out = NULL;
    mgmt_mount(200, CERT_JSON("EcdsaP384"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_certificates_generate(c, &body, &out, &err));
    cJSON *sent = cJSON_Parse(mgmt_last_body());
    TEST_ASSERT_TRUE(cJSON_IsObject(sent));
    const cJSON *member = cJSON_GetObjectItemCaseSensitive(sent, "key_algorithm");
    TEST_ASSERT_TRUE(cJSON_IsString(member));
    TEST_ASSERT_EQUAL_STRING(wire, member->valuestring);
    cJSON_Delete(sent);
    axiam_mgmt_generated_certificate_free(out);
    axiam_client_free(c);
}

static void test_generate_sends_ecdsa_p384(void) {
    assert_generate_sends(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P384, "EcdsaP384");
}

static void test_generate_sends_ecdsa_p521(void) {
    assert_generate_sends(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521, "EcdsaP521");
}

static void test_ca_generate_sends_ecdsa_p521(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_ca_certificate_request_t body;
    memset(&body, 0, sizeof body);
    body.subject = (char *) "CN=AXIAM Root";
    body.key_algorithm = AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521;
    body.validity_days = 3650;
    axiam_mgmt_generated_ca_certificate_t *out = NULL;
    mgmt_mount(200, CA_JSON("EcdsaP521"));
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_ca_certificates_generate(c, NULL, &body, &out, &err));
    TEST_ASSERT_NOT_NULL(strstr(mgmt_last_body(), "\"key_algorithm\":\"EcdsaP521\""));
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_INT(AXIAM_MGMT_KEY_ALGORITHM_ECDSA_P521, out->key_algorithm);
    axiam_mgmt_generated_ca_certificate_free(out);
    axiam_client_free(c);
}

static void test_an_unknown_key_algorithm_is_refused_and_never_sent(void) {
    axiam_client_t *c = mgmt_signed_in_client();
    axiam_error_t err;
    axiam_mgmt_create_certificate_request_t body;
    memset(&body, 0, sizeof body);
    body.cert_type = AXIAM_MGMT_CERTIFICATE_TYPE_DEVICE;
    body.issuer_ca_id = (char *) UUID;
    body.subject = (char *) "CN=device";
    body.key_algorithm = AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN; /* as decoded from "MlDsa65" */
    body.validity_days = 30;
    axiam_mgmt_generated_certificate_t *out = NULL;
    int before = mgmt_request_count();
    TEST_ASSERT_EQUAL_INT(AXIAM_ERR_NETWORK, axiam_certificates_generate(c, &body, &out, &err));
    TEST_ASSERT_NULL(out);
    TEST_ASSERT_EQUAL_INT_MESSAGE(before, mgmt_request_count(), "R-22: never re-sent as \"\"");
    axiam_client_free(c);
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_certificate_decodes_ecdsa_p384);
    RUN_TEST(test_certificate_decodes_ecdsa_p521);
    RUN_TEST(test_certificate_decodes_an_unknown_key_algorithm_openly);
    RUN_TEST(test_key_algorithm_wire_spellings);
    RUN_TEST(test_certificates_list_decodes_every_key_algorithm);
    RUN_TEST(test_ca_certificates_list_decodes_every_key_algorithm);
    RUN_TEST(test_generate_sends_ecdsa_p384);
    RUN_TEST(test_generate_sends_ecdsa_p521);
    RUN_TEST(test_ca_generate_sends_ecdsa_p521);
    RUN_TEST(test_an_unknown_key_algorithm_is_refused_and_never_sent);
    return UNITY_END();
}
