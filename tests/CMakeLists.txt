# ---- vendored Unity test framework ----
add_library(axiam_unity STATIC ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/unity/unity.c)
target_include_directories(axiam_unity PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/unity)

# Tests link against the static library variant plus internal src/third_party
# include paths (some tests reach into internal helpers).
set(AXIAM_TEST_LINK axiam_static axiam_unity OpenSSL::Crypto OpenSSL::SSL Threads::Threads)
set(AXIAM_TEST_INCLUDES
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/cjson
    ${CMAKE_CURRENT_SOURCE_DIR})

# A small JWT/JWKS fixture object shared by the crypto-dependent tests.
add_library(axiam_jwtfix STATIC ${CMAKE_CURRENT_SOURCE_DIR}/jwt_fixture.c)
target_include_directories(axiam_jwtfix PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(axiam_jwtfix PUBLIC OpenSSL::Crypto)

function(axiam_add_test name)
    add_executable(${name} ${ARGN})
    target_include_directories(${name} PRIVATE ${AXIAM_TEST_INCLUDES})
    target_link_libraries(${name} PRIVATE ${AXIAM_TEST_LINK})
    if(AXIAM_ENABLE_COVERAGE)
        target_link_options(${name} PRIVATE --coverage)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

axiam_add_test(test_config test_config.c)

# test_version_policy reads CMakeLists.txt and the CI workflow, so it needs the
# repository root as an absolute path rather than a guess at the working directory
# ctest happens to use.
axiam_add_test(test_version_policy test_version_policy.c)
target_compile_definitions(test_version_policy
    PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
axiam_add_test(test_sensitive test_sensitive.c)
axiam_add_test(test_error test_error.c)
axiam_add_test(test_client_auth test_client_auth.c)
axiam_add_test(test_client_failing_transport test_client_failing_transport.c)
# The single-flight follower test relies on a 60 ms window for the followers to pile up; under
# `ctest -j` with sanitizers it has failed once ("Expected 1 Was 2"). Run it alone (C164-23).
set_tests_properties(test_client_failing_transport PROPERTIES RUN_SERIAL TRUE)
# Contract 1.75: the guards' audience decision, permission tokens and time-claim ranges.
axiam_add_test(test_guard_audience test_guard_audience.c)
target_link_libraries(test_guard_audience PRIVATE axiam_jwtfix)
# Contract 1.75: the JWK decides the algorithm (§12.4 rule 1).
axiam_add_test(test_jwk_alg test_jwk_alg.c)
target_link_libraries(test_jwk_alg PRIVATE axiam_jwtfix)
axiam_add_test(test_authz test_authz.c)
axiam_add_test(test_singleflight test_singleflight.c)
axiam_add_test(test_session_change test_session_change.c)
# The session matrix: one row each, order forced by semaphores and seams.
axiam_add_test(test_session_matrix test_session_matrix.c)
# Management calls beside sign-in and sign-out on a client configured with slugs.
axiam_add_test(test_scope_id_threads test_scope_id_threads.c)
axiam_add_test(test_scope_id_session test_scope_id_session.c)
axiam_add_test(test_refresh_org test_refresh_org.c)
# CONTRACT.md §5.2 rule 1 (contract 1.51): the acting-tenant helper.
axiam_add_test(test_acting_tenant test_acting_tenant.c)
# CONTRACT.md §6.1 rules 6-10 (contract 1.51): the mTLS device login.
axiam_add_test(test_device_auth test_device_auth.c)
axiam_add_test(test_integration_curl test_integration_curl.c)
# CONTRACT.md §6.1 rule 11 / §12.1 rule 3 (contract 1.63): no session cookie, no CSRF header on /oauth2/*.
axiam_add_test(test_oauth2_no_session test_oauth2_no_session.c)
# CONTRACT.md §12.1 rule 12b (contract 1.66): a federated sign-in completes through the jar that started it.
axiam_add_test(test_fed_bind_cookie test_fed_bind_cookie.c)
axiam_add_test(test_webhook test_webhook.c)
# CONTRACT.md §13 (contract 1.75): the shared v2 signature vectors.
axiam_add_test(test_webhook_v2 test_webhook_v2.c)
target_compile_definitions(test_webhook_v2 PRIVATE
    AXIAM_WEBHOOK_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/testdata/webhook-signature-vectors.json")
axiam_add_test(test_mcp test_mcp.c)
axiam_add_test(test_uma test_uma.c)
axiam_add_test(test_uma_branches test_uma_branches.c)

# ---- §23 OPAQUE ----------------------------------------------------------
#
# A REAL shared library exporting the twelve libaxiam_opaque_ffi symbols, so
# src/opaque.c's dlopen()/dlsym() resolution is exercised against a genuine
# dynamic object rather than jumped over. It performs no cryptography — its
# whole job is to be a library that loads. MODULE rather than SHARED because
# nothing links it; it is only ever dlopen()ed.
add_library(axiam_opaque_stub MODULE ${CMAKE_CURRENT_SOURCE_DIR}/opaque_stub.c)
set_target_properties(axiam_opaque_stub PROPERTIES PREFIX "lib")

# The same source with one export renamed: a library that loads and is missing
# a symbol, which the loader must refuse rather than half-adopt.
add_library(axiam_opaque_stub_incomplete MODULE ${CMAKE_CURRENT_SOURCE_DIR}/opaque_stub.c)
target_compile_definitions(axiam_opaque_stub_incomplete PRIVATE AXIAM_OPAQUE_STUB_INCOMPLETE)
set_target_properties(axiam_opaque_stub_incomplete PROPERTIES PREFIX "lib")

# ---- §23 OPAQUE: the binding and the protocol refusals.
# Reaches into internal.h for the native-vtable seam. §23.1 forbids this SDK
# from implementing OPAQUE, so there is no cryptography to test and no
# cross-language vector suite to run — what these cover is everything above the
# ABI, driven by a fake vtable that records frees and outstanding handles.
axiam_add_test(test_opaque_binding test_opaque_binding.c)
axiam_add_test(test_opaque_login test_opaque_login.c)

# The stub paths reach the binding test as compile definitions rather than
# argv, so the suite stays runnable by `ctest` with no arguments.
add_dependencies(test_opaque_binding axiam_opaque_stub axiam_opaque_stub_incomplete)
target_compile_definitions(test_opaque_binding PRIVATE
    AXIAM_OPAQUE_STUB_PATH="$<TARGET_FILE:axiam_opaque_stub>"
    AXIAM_OPAQUE_STUB_INCOMPLETE_PATH="$<TARGET_FILE:axiam_opaque_stub_incomplete>")

# glibc reports the main executable's dladdr name as argv[0], as given. Start the binary by a
# RELATIVE path and require the whole suite (including the SDK-directory test) to still pass.
if(UNIX AND NOT APPLE)
    add_test(NAME test_opaque_binding_relative_launch
        COMMAND sh -c "cd \"$1\" && ./\"$2\"" sh
                "$<TARGET_FILE_DIR:test_opaque_binding>" "$<TARGET_FILE_NAME:test_opaque_binding>")
endif()

# ---- D5: §16 retry, §17 decision memo, §18 close(), §19 telemetry.
# Reaches into internal.h for the injected PRNG / injected sleep seams §16.7
# requires; the assertions themselves go through the public check_access
# surface and count requests on the wire.
axiam_add_test(test_d5_conformance test_d5_conformance.c)

# ---- C2 branch-coverage depth (round 2) ----
axiam_add_test(test_client_branches test_client_branches.c)
axiam_add_test(test_client_null_args test_client_null_args.c)
axiam_add_test(test_util_branches test_util_branches.c)
axiam_add_test(test_json_build test_json_build.c)

# Crypto-dependent tests link the JWT fixture.
axiam_add_test(test_rule9_binding test_rule9_binding.c)

add_executable(test_jwks test_jwks.c)
target_include_directories(test_jwks PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_jwks PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_jwks PRIVATE --coverage)
endif()
add_test(NAME test_jwks COMMAND test_jwks)

# §10.4 (contract 1.44): needs the JWT fixture, like every other test that mints
# a token to verify.
add_executable(test_revocation test_revocation.c)
target_include_directories(test_revocation PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_revocation PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_revocation PRIVATE --coverage)
endif()
add_test(NAME test_revocation COMMAND test_revocation)

add_executable(test_guard test_guard.c)
target_include_directories(test_guard PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_guard PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_guard PRIVATE --coverage)
endif()
add_test(NAME test_guard COMMAND test_guard)

# SEC-071: strict claim validation (exp / nbf / tenant binding) in the local
# verification path both guards and axiam_jwt_verify share.
add_executable(test_jwt_claims test_jwt_claims.c)
target_include_directories(test_jwt_claims PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_jwt_claims PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_jwt_claims PRIVATE --coverage)
endif()
add_test(NAME test_jwt_claims COMMAND test_jwt_claims)

# CONTRACT §10.1 rules 10-12 (contract 1.68, N14): typ, purpose and kid on the access-token path.
add_executable(test_access_token_rules test_access_token_rules.c)
target_include_directories(test_access_token_rules PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_access_token_rules PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_access_token_rules PRIVATE --coverage)
endif()
add_test(NAME test_access_token_rules COMMAND test_access_token_rules)

# §11 rule 9 decision reason codes. Links the JWT fixture because the second
# half of the clause is about the guard, which verifies a real token.
add_executable(test_reason_code test_reason_code.c)
target_include_directories(test_reason_code PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_reason_code PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_reason_code PRIVATE --coverage)
endif()
add_test(NAME test_reason_code COMMAND test_reason_code)

# The §20.3 emit half wired into the §11 guard (axiam_require_access_uma).
add_executable(test_uma_challenge test_uma_challenge.c)
target_include_directories(test_uma_challenge PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_uma_challenge PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_uma_challenge PRIVATE --coverage)
endif()
add_test(NAME test_uma_challenge COMMAND test_uma_challenge)

# §28.9 tests 3-5 + the off-by-default regression: axiam_require_auth_mcp() /
# axiam_require_access_mcp() against a real signed token, like test_uma_challenge.c
# does for §20.3's emit half.
add_executable(test_mcp_guard test_mcp_guard.c)
target_include_directories(test_mcp_guard PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_mcp_guard PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_mcp_guard PRIVATE --coverage)
endif()
add_test(NAME test_mcp_guard COMMAND test_mcp_guard)

# ---- C2 branch-coverage depth (round 2): crypto-dependent branch sweeps ----
add_executable(test_guard_branches test_guard_branches.c)
target_include_directories(test_guard_branches PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_guard_branches PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_guard_branches PRIVATE --coverage)
endif()
add_test(NAME test_guard_branches COMMAND test_guard_branches)

add_executable(test_jwks_default_evidence test_jwks_default_evidence.c)
target_include_directories(test_jwks_default_evidence PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_jwks_default_evidence PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_jwks_default_evidence PRIVATE --coverage)
endif()
add_test(NAME test_jwks_default_evidence COMMAND test_jwks_default_evidence)

add_executable(test_jwks_branches test_jwks_branches.c)
target_include_directories(test_jwks_branches PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_jwks_branches PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_jwks_branches PRIVATE --coverage)
endif()
add_test(NAME test_jwks_branches COMMAND test_jwks_branches)

# CONTRACT.md §12.4 rule 2 "Stale-if-error, bounded" (contract 1.69; D-10).
add_executable(test_jwks_stale_bound test_jwks_stale_bound.c)
target_include_directories(test_jwks_stale_bound PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_jwks_stale_bound PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_jwks_stale_bound PRIVATE --coverage)
endif()
add_test(NAME test_jwks_stale_bound COMMAND test_jwks_stale_bound)

# ---- mTLS PEM wiring test, gated on a runtime-generated PKI fixture ----
set(AXIAM_PKI_DIR ${CMAKE_CURRENT_BINARY_DIR}/pki)
add_test(NAME gen_pki
         COMMAND ${CMAKE_COMMAND} -E env sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/gen_pki.sh ${AXIAM_PKI_DIR})
set_tests_properties(gen_pki PROPERTIES FIXTURES_SETUP AXIAM_PKI)

add_executable(test_mtls test_mtls.c)
target_include_directories(test_mtls PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_mtls PRIVATE ${AXIAM_TEST_LINK})
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_mtls PRIVATE --coverage)
endif()
add_test(NAME test_mtls COMMAND test_mtls ${AXIAM_PKI_DIR})
set_tests_properties(test_mtls PROPERTIES FIXTURES_REQUIRED AXIAM_PKI)

# ---- src/transport_curl.c real-transport sweep (GET, custom method, closed
# port CURLE_* failure, CA/mTLS blob wiring) — also needs the PKI fixture.
add_executable(test_transport_curl_extra test_transport_curl_extra.c)
target_include_directories(test_transport_curl_extra PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_transport_curl_extra PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_transport_curl_extra PRIVATE --coverage)
endif()
add_test(NAME test_transport_curl_extra COMMAND test_transport_curl_extra ${AXIAM_PKI_DIR})
set_tests_properties(test_transport_curl_extra PROPERTIES FIXTURES_REQUIRED AXIAM_PKI)

# ---- C3: real loopback TLS/mTLS handshake round-trip through the default
# libcurl transport (server-auth via CAINFO_BLOB + mTLS via SSLCERT/SSLKEY_BLOB),
# and the §6.3 (contract 1.73) TLS 1.3 floor: TLS 1.2-only server refused, TLS 1.3 accepted.
# Uses an in-process OpenSSL SSL_accept server; needs the PKI fixture. Built the
# same way as test_mtls (raw add_executable) because the test binary takes the
# PKI directory as argv[1], which the axiam_add_test() helper cannot pass.
add_executable(test_tls_server test_tls_server.c)
target_include_directories(test_tls_server PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_tls_server PRIVATE ${AXIAM_TEST_LINK})
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_tls_server PRIVATE --coverage)
endif()
add_test(NAME test_tls_server COMMAND test_tls_server ${AXIAM_PKI_DIR})
set_tests_properties(test_tls_server PROPERTIES FIXTURES_REQUIRED AXIAM_PKI)

# ---- CONTRACT.md §6.2 (contract 1.70): post-quantum key exchange, the three required
# tests against real loopback TLS 1.3 servers. The hybrid-only peer that does not depend on
# the linked OpenSSL is a small Go program (Go's crypto/tls has X25519MLKEM768 from 1.24),
# built here at TEST time when a Go >= 1.24 toolchain is found, and passed as argv[2]; with
# no such toolchain the test still runs every part that needs no Go server, and an in-process
# OpenSSL server stands in where the linked OpenSSL has the group (3.5+).
set(AXIAM_PQ_TLS_SERVER "")
find_program(AXIAM_GO_EXECUTABLE go)
if(AXIAM_GO_EXECUTABLE)
    execute_process(COMMAND ${AXIAM_GO_EXECUTABLE} env GOVERSION
                    OUTPUT_VARIABLE AXIAM_GO_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
                    ERROR_QUIET RESULT_VARIABLE AXIAM_GO_RC)
    string(REGEX MATCH "^go([0-9]+)\\.([0-9]+)" _go_ver "${AXIAM_GO_VERSION}")
    if(AXIAM_GO_RC EQUAL 0 AND _go_ver AND
       (CMAKE_MATCH_1 GREATER 1 OR (CMAKE_MATCH_1 EQUAL 1 AND CMAKE_MATCH_2 GREATER_EQUAL 24)))
        set(AXIAM_PQ_TLS_SERVER ${CMAKE_CURRENT_BINARY_DIR}/pq_tls_server)
        add_test(NAME build_pq_tls_server
                 COMMAND ${CMAKE_COMMAND} -E env GOTOOLCHAIN=local
                         ${AXIAM_GO_EXECUTABLE} build -o ${AXIAM_PQ_TLS_SERVER}
                         ${CMAKE_CURRENT_SOURCE_DIR}/pq_tls_server/main.go)
        set_tests_properties(build_pq_tls_server PROPERTIES FIXTURES_SETUP AXIAM_PQ_SERVER)
        message(STATUS "AXIAM C SDK: §6.2 hybrid-only test server built with ${AXIAM_GO_VERSION}")
    else()
        message(STATUS "AXIAM C SDK: ${AXIAM_GO_VERSION} is older than 1.24; the §6.2 Go test server is skipped")
    endif()
else()
    message(STATUS "AXIAM C SDK: no Go toolchain; the §6.2 Go test server is skipped")
endif()
add_executable(test_pq_kex test_pq_kex.c)
target_include_directories(test_pq_kex PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_pq_kex PRIVATE ${AXIAM_TEST_LINK} ${CMAKE_DL_LIBS})
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_pq_kex PRIVATE --coverage)
endif()
add_test(NAME test_pq_kex COMMAND test_pq_kex ${AXIAM_PKI_DIR} "${AXIAM_PQ_TLS_SERVER}")
if(AXIAM_PQ_TLS_SERVER)
    set_tests_properties(test_pq_kex PROPERTIES FIXTURES_REQUIRED "AXIAM_PKI;AXIAM_PQ_SERVER")
else()
    set_tests_properties(test_pq_kex PROPERTIES FIXTURES_REQUIRED AXIAM_PKI)
endif()

# ---- CONTRACT.md §6.1 rule 6: the device login withholds a stale cookie, against
# a real loopback TLS server and the real libcurl cookie engine (see the file's
# header comment for why a fake transport cannot test this honestly). Same
# raw-executable shape as test_tls_server for the same reason (argv[1] PKI dir).
add_executable(test_device_auth_tls test_device_auth_tls.c)
target_include_directories(test_device_auth_tls PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_device_auth_tls PRIVATE ${AXIAM_TEST_LINK})
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_device_auth_tls PRIVATE --coverage)
endif()
add_test(NAME test_device_auth_tls COMMAND test_device_auth_tls ${AXIAM_PKI_DIR})
set_tests_properties(test_device_auth_tls PROPERTIES FIXTURES_REQUIRED AXIAM_PKI)

# ---- §12 OIDC relying party, §12.7 logout, §14 device grant, §15 token
# exchange (the contract-1.11 port; see CONTRACT.md §12.6).
#
# test_oidc and the grant suites use a scriptable fake transport and assert on
# REQUEST COUNTS, in the spirit §16.7 states outright: a tested surface nobody
# calls is worse than an absent one.
axiam_add_test(test_oidc test_oidc.c)
axiam_add_test(test_mtls_endpoint_aliases test_mtls_endpoint_aliases.c)
# CONTRACT.md §21.3.1 vector A is read verbatim from the vendored CONTRACT.md.
target_compile_definitions(test_mtls_endpoint_aliases
    PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
axiam_add_test(test_oidc_login_providers test_oidc_login_providers.c)

# The ID-token suites need real EdDSA signatures, so they link the JWT fixture.
add_executable(test_oidc_idtoken test_oidc_idtoken.c)
target_include_directories(test_oidc_idtoken PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_oidc_idtoken PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_oidc_idtoken PRIVATE --coverage)
endif()
add_test(NAME test_oidc_idtoken COMMAND test_oidc_idtoken)

add_executable(test_oidc_logout test_oidc_logout.c)
target_include_directories(test_oidc_logout PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_oidc_logout PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_oidc_logout PRIVATE --coverage)
endif()
add_test(NAME test_oidc_logout COMMAND test_oidc_logout)

add_executable(test_logout_kid test_logout_kid.c)
target_include_directories(test_logout_kid PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_logout_kid PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_logout_kid PRIVATE --coverage)
endif()
add_test(NAME test_logout_kid COMMAND test_logout_kid)

axiam_add_test(test_transport_discard test_transport_discard.c)
target_link_options(test_transport_discard PRIVATE -Wl,--wrap=realloc)

axiam_add_test(test_oidc_grants test_oidc_grants.c)

# Contract 1.65 (CONTRACT.md §37.9): native sign-in with a provider ID token, native_nonce.
add_executable(test_native_sign_in test_native_sign_in.c)
target_include_directories(test_native_sign_in PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_native_sign_in PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_native_sign_in PRIVATE --coverage)
endif()
add_test(NAME test_native_sign_in COMMAND test_native_sign_in)

# Contract 1.65 (CONTRACT.md §12.1 / §26.2 rule 8): idp_hint on oidc_begin and oidc_par.
axiam_add_test(test_idp_hint test_idp_hint.c)
# Contract 1.62 (§14.1, §14.6): the device grant authenticates its client at both endpoints.
axiam_add_test(test_device_grant_client_auth test_device_grant_client_auth.c)

# §12.1 / §9 rule 2: oidc_refresh coalesces concurrent redemptions of one
# rotating refresh token. Asserted by counting wire calls under N threads.
add_executable(test_oidc_singleflight test_oidc_singleflight.c)
target_include_directories(test_oidc_singleflight PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_oidc_singleflight PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_oidc_singleflight PRIVATE --coverage)
endif()
add_test(NAME test_oidc_singleflight COMMAND test_oidc_singleflight)

# ilpanich/axiam-c-sdk#91: concurrent cJSON parses / token verifies must not race on the vendored
# parser's error record. Only ThreadSanitizer can see the race; CI's `sanitizers` job builds this
# with -fsanitize=thread.
add_executable(test_cjson_threads test_cjson_threads.c)
target_include_directories(test_cjson_threads PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_cjson_threads PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_cjson_threads PRIVATE --coverage)
endif()
add_test(NAME test_cjson_threads COMMAND test_cjson_threads)

# ---- C2 branch-coverage depth: the §12/§12.7/§14/§15 refusal paths.
axiam_add_test(test_oidc_branches test_oidc_branches.c)

# The other side of every optional-field branch: the shapes a real server sends
# that the happy-path suites never produce.
add_executable(test_oidc_shapes test_oidc_shapes.c)
target_include_directories(test_oidc_shapes PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_oidc_shapes PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_oidc_shapes PRIVATE --coverage)
endif()
add_test(NAME test_oidc_shapes COMMAND test_oidc_shapes)

# Wire-level oddities in the shared request builder, plus the discovery failure
# every one of the nine operations has to surface rather than proceed past.
axiam_add_test(test_oidc_wire test_oidc_wire.c)

# ---- Allocation-failure guards, across src/ ----
#
# Wraps malloc/calloc/realloc at link time (GNU ld --wrap) so tests can make
# the Nth allocation in a call graph fail on demand and assert the guarded
# code reports failure instead of crashing. Scoped to this ONE executable —
# --wrap only rewrites symbol references resolved in this link, so every
# other test binary keeps calling the real allocator untouched.
add_executable(test_alloc_failures test_alloc_failures.c)
target_include_directories(test_alloc_failures PRIVATE ${AXIAM_TEST_INCLUDES})
# axiam_jwtfix: the §12.4 / §12.7.3 sweeps drive a REAL signature verification,
# because the "payload verified but its buffer could not be allocated" arms in
# src/jwks.c and src/oidc_logout.c sit downstream of a successful verify and are
# unreachable with an unsigned fixture.
target_link_libraries(test_alloc_failures PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
target_link_options(test_alloc_failures PRIVATE
    -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_alloc_failures PRIVATE --coverage)
endif()
add_test(NAME test_alloc_failures COMMAND test_alloc_failures)

# ---- §24 WebAuthn, §25 account lifecycle, §26 PAR (contract 1.28) ----
#
# All three are wire-shape suites: what §24.0 is about is that the server's
# options and the authenticator's response cross this SDK unchanged, and the
# only way to assert that is to look at the bytes that went out. test_account
# additionally counts requests, because §25.2 rule 3 ("mfa_enroll does NOT clear
# the decision memo") has no other observable.
axiam_add_test(test_webauthn test_webauthn.c)
axiam_add_test(test_account test_account.c)
axiam_add_test(test_oidc_par test_oidc_par.c)

# ---- §22 reactor protocol core + §8b rules 1–5 (contract 1.28) ----
#
# Run against the COMMITTED §22.13 reference vectors — generated by the server's
# own sign path, so a byte out of place in the canonical form is caught against a
# number the server computed rather than against this implementation's own
# opinion. The vectors travel with the repo so the suite needs no broker, no
# server and no network.
add_executable(test_reactor test_reactor.c)
target_include_directories(test_reactor PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_reactor PRIVATE ${AXIAM_TEST_LINK})
target_compile_definitions(test_reactor PRIVATE
    AXIAM_REACTOR_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/reactor_v2_reference_vectors.json")
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_reactor PRIVATE --coverage)
endif()
add_test(NAME test_reactor COMMAND test_reactor)

# CONTRACT.md §27 management API. management_test_util.c is the shared rig: the fake
# transport sits at the BOTTOM of the real client, so a §27.8 violation (an operation
# opening its own connection) fails these rather than passing them.
axiam_add_test(test_management_generated test_management_generated.c management_test_util.c)
axiam_add_test(test_management_semantics test_management_semantics.c management_test_util.c)

# The contract 1.34 §5.2.2 / 1.35 §5.2.3 rules. Links the management rig AND uses the
# OPAQUE fake: the acting-tenant/principal-tenant distinction shows up on both surfaces,
# and splitting it across two binaries would hide that they are one rule.
axiam_add_test(test_contract_135 test_contract_135.c management_test_util.c)
axiam_add_test(test_management_manifest test_management_manifest.c management_test_util.c)
# CONTRACT.md §27.6.1 (contract 1.51): the manifest additions -- metadata, the
# resource-scoped role binding, and service_accounts.
axiam_add_test(test_manifest_additions test_manifest_additions.c management_test_util.c)
# §13 row 17 defect #2: resource_type silently defaulted to "folder".
axiam_add_test(test_manifest_resource_type_defect test_manifest_resource_type_defect.c management_test_util.c)
# §13 row 17 defect #1: a nested resource's parent_id was never sent.
axiam_add_test(test_manifest_parent_id_defect test_manifest_parent_id_defect.c management_test_util.c)
# §27.6 rule 2: a resource is identified by its name within its parent.
axiam_add_test(test_manifest_resource_identity test_manifest_resource_identity.c management_test_util.c)
# A plan reads every page of every list it looks up.
axiam_add_test(test_manifest_pagination test_manifest_pagination.c management_test_util.c)
# Every auto-paging form against a server that caps each page.
axiam_add_test(test_auto_paging test_auto_paging.c management_test_util.c)
# Contract 1.75, the final spec's members and the registration-token revocation.
axiam_add_test(test_contract_175_vendor test_contract_175_vendor.c management_test_util.c)
axiam_add_test(test_management_models_generated test_management_models_generated.c)
# CONTRACT.md §27.13 (contract 1.51): the two generator defects the re-vendor exposed
# (SubjectAltName's externally-tagged oneOf, and `inherit` defaulting true when absent
# on both listing shapes), plus the open-decoding pin for CertificateType::Server.
axiam_add_test(test_contract_151_models test_contract_151_models.c)
# The §27 allocation-failure sweep. Same --wrap technique as test_alloc_failures above:
# every generated operation's OOM guard is one-sided by construction, so this drives each
# of the 202 call graphs with each of the first N allocations failed in turn.
add_executable(test_management_alloc_generated
    test_management_alloc_generated.c management_test_util.c)
target_include_directories(test_management_alloc_generated PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_management_alloc_generated PRIVATE ${AXIAM_TEST_LINK})
target_link_options(test_management_alloc_generated PRIVATE
    -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_management_alloc_generated PRIVATE --coverage)
endif()
add_test(NAME test_management_alloc_generated COMMAND test_management_alloc_generated)


# ---- Contract 1.53 - 1.58 ----
#
# §28.12 RFC 7592 client configuration: its own recording transport, because what it
# asserts is what is NOT on the request (no session cookie, no CSRF token, no tenant
# header, no device bearer).
axiam_add_test(test_client_registration test_client_registration.c)
# §29 / §30 / §31 / §32.1-§32.5: the four new management namespaces, on the §27 rig.
axiam_add_test(test_directory test_directory.c management_test_util.c)
axiam_add_test(test_saml test_saml.c management_test_util.c)
axiam_add_test(test_scim_targets test_scim_targets.c management_test_util.c)
axiam_add_test(test_ssf_management test_ssf_management.c management_test_util.c)
# §32.8 test 7's documentation check reads the generated header.
target_compile_definitions(test_ssf_management
    PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
# §32.7 the SSF receiver helper: signs its SETs with an Ed25519 key it generates, so it
# links the JWT fixture for the base64url encoder.
add_executable(test_ssf_receiver test_ssf_receiver.c)
target_include_directories(test_ssf_receiver PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_ssf_receiver PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_ssf_receiver PRIVATE --coverage)
endif()
add_test(NAME test_ssf_receiver COMMAND test_ssf_receiver)
# §33 CIBA: real ID tokens (the JWT fixture), and the source path, because the ping
# helper's constant-time comparison is asserted structurally (§33.8 test 11).
add_executable(test_ciba test_ciba.c)
target_include_directories(test_ciba PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_ciba PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
target_compile_definitions(test_ciba PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_ciba PRIVATE --coverage)
endif()
add_test(NAME test_ciba COMMAND test_ciba)
# The allocation-failure sweep over the contract 1.53 - 1.58 additions: the same --wrap
# technique as test_alloc_failures, scoped to this one binary.
add_executable(test_contract_158_alloc test_contract_158_alloc.c)
target_include_directories(test_contract_158_alloc PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_contract_158_alloc PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
target_link_options(test_contract_158_alloc PRIVATE
    -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_contract_158_alloc PRIVATE --coverage)
endif()
add_test(NAME test_contract_158_alloc COMMAND test_contract_158_alloc)
# Contract 1.59 R-19: the rendered §30 / §31 / §32 request bodies carrying a write-only
# secret are scrubbed before they are released. free() and realloc() are wrapped (GNU ld
# --wrap, as above) so every block the library releases is searched for the secret.
add_executable(test_secret_bodies_scrubbed test_secret_bodies_scrubbed.c management_test_util.c)
target_include_directories(test_secret_bodies_scrubbed PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_secret_bodies_scrubbed PRIVATE ${AXIAM_TEST_LINK})
target_link_options(test_secret_bodies_scrubbed PRIVATE -Wl,--wrap=free -Wl,--wrap=realloc)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_secret_bodies_scrubbed PRIVATE --coverage)
endif()
add_test(NAME test_secret_bodies_scrubbed COMMAND test_secret_bodies_scrubbed)
# Contract 1.59 documentation rows (R-29, R-41), pinned against the generated public
# headers and the README a consumer reads.
axiam_add_test(test_contract_159_docs test_contract_159_docs.c)
target_compile_definitions(test_contract_159_docs PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
# Contract 1.60 (§27.15 notes 1, 6, 7 and 8): window_minutes, the two federation members
# and the federation update's explicit-null rule, on the §27 rig.
axiam_add_test(test_contract_160 test_contract_160.c management_test_util.c)
# Contract 1.61 (§27.11 rule 5): Certificate.user_id on both requests and every read.
axiam_add_test(test_contract_161 test_contract_161.c management_test_util.c)
# Contract 1.71 (§34.15 (a)-(c), (f)): KeyAlgorithm's EcdsaP384 / EcdsaP521, open decoding of
# key_algorithm on a record and a list, and R-22 for an unknown value. The §6.1 half (d)/(e)
# is in test_mtls and test_tls_server on the gen_pki fixture's ec384/ec521 trees.
axiam_add_test(test_contract_171 test_contract_171.c management_test_util.c)
# Contract 1.74 (§27.16, §5.2 rule 4): UserRoleAssignment, step-up current_password on
# users.update / delete_mfa_method / reset_mfa / mfa_confirm / webauthn_register_finish,
# the lock-report operations, oidc_authorize state and oidc_callback external_account.
axiam_add_test(test_contract_176 test_contract_176.c management_test_util.c)
# §12.1 rule 3 "Reads": two loopback servers, a redirected read reaches only the first.
axiam_add_test(test_redirect_reads test_redirect_reads.c)
axiam_add_test(test_contract_174 test_contract_174.c management_test_util.c)
target_compile_definitions(test_contract_174
    PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
# Contract 1.62 (§36.8, the `network` namespace): the five required assertions, and §36.4's
# `reason_code` / SDK-Q02's `action` and `resource_id` on the error. Reads
# management-registry.json and the generated sources, so it needs the repository root.
axiam_add_test(test_contract_162_network test_contract_162_network.c management_test_util.c)
target_compile_definitions(test_contract_162_network
    PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
# Contract 1.62 (§27.6.2, §27.9 "Manifest, network"): the network namespace in a manifest.
axiam_add_test(test_manifest_network test_manifest_network.c management_test_util.c)
# C162-01: the shared library's ABI version. Four caller-allocated structs grew in 1.1.0, so
# the SONAME is libaxiam.so.2 from 1.1.0 (the loader refuses a binary built against 1.0.x) and
# libaxiam.so.3 from contract 1.65 (C165-02: members inserted inside nine structs), and
# libaxiam.so.4 from contract 1.71 (§34.15: AXIAM_MGMT_KEY_ALGORITHM_UNKNOWN renumbered),
# libaxiam.so.5 from contract 1.75,
# libaxiam.so.6 for the apply report's restore_error and libaxiam.so.7 for the models of 1.77.
# Reads the dynamic section of the built library; ELF only.
if(AXIAM_BUILD_SHARED AND UNIX AND NOT APPLE)
    add_test(NAME abi_soname
        COMMAND ${CMAKE_COMMAND}
            -DLIB=$<TARGET_FILE:axiam> -DEXPECTED=libaxiam.so.7
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_soname.cmake)
endif()

# CONTRACT.md §3a (N12): the inbound double-submit CSRF check in the framework-agnostic guard (N20).
add_executable(test_guard_csrf test_guard_csrf.c)
target_include_directories(test_guard_csrf PRIVATE ${AXIAM_TEST_INCLUDES})
target_link_libraries(test_guard_csrf PRIVATE ${AXIAM_TEST_LINK} axiam_jwtfix)
if(AXIAM_ENABLE_COVERAGE)
    target_link_options(test_guard_csrf PRIVATE --coverage)
endif()
add_test(NAME test_guard_csrf COMMAND test_guard_csrf)

# CONTRACT §34.21: the shared conformance vectors.
function(axiam_add_conformance_test name)
    axiam_add_test(${name} ${name}.c ${ARGN})
    target_compile_definitions(${name} PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")
endfunction()
axiam_add_conformance_test(test_conformance_groups $<TARGET_OBJECTS:axiam_cjson>)
axiam_add_conformance_test(test_conformance_reactor)

axiam_add_conformance_test(test_conformance_guard)
target_link_libraries(test_conformance_guard PRIVATE axiam_jwtfix)
axiam_add_conformance_test(test_conformance_jws)
target_link_libraries(test_conformance_jws PRIVATE axiam_jwtfix)
axiam_add_conformance_test(test_conformance_url)
axiam_add_conformance_test(test_conformance_client)
