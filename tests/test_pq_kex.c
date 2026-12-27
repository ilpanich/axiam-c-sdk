/* CONTRACT.md §6.2 (contract 1.70): post-quantum key exchange on the bundled libcurl
 * transport, against real loopback TLS 1.3 servers.
 *
 * The three required tests of §6.2, plus the query's own shape:
 *
 *   (1) hybrid-only server -- accepts ONLY X25519MLKEM768. Asserted BY THE CAPABILITY
 *       QUERY, so the test is right in every runtime: where
 *       axiam_post_quantum_kex_available() reports `rest`, the request succeeds and the
 *       negotiated group reads "X25519MLKEM768"; where it does not, the handshake fails.
 *       Two servers are used, whichever can be started:
 *         - pq_tls_server (tests/pq_tls_server/main.go), built at test time when a Go >= 1.24
 *           toolchain is found; Go's crypto/tls has the group whatever OpenSSL the SDK
 *           links, so on OpenSSL 3.0 this is what proves the `false` answer honest;
 *         - an in-process OpenSSL server, when the linked OpenSSL has the group (3.5+).
 *       If neither can be started the test is IGNORED with a message saying so -- never
 *       because the SDK failed.
 *   (2) X25519-only server -- succeeds everywhere, with and without a §6.1 client
 *       certificate, and the negotiated group reads "x25519".
 *   (4) the default order (contract 1.75, rule 7): the supported_groups of the ClientHello,
 *       read by the in-process server, and a SecP256r1MLKEM768-only server.
 *   (5) prefer_strongest_kex (rule 8).
 *   (3) no global state -- OPENSSL_CONF and the groups a fresh, unrelated SSL_CTX offers
 *       are the same after the SDK built a client and completed handshake (1) (or (2)
 *       where no hybrid server could be started) as before.
 *
 * PKI comes from the gen_pki fixture (argv[1]); nothing is committed. argv[2], when
 * present and non-empty, is the built pq_tls_server binary.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "unity.h"
#include "axiam/axiam.h"
#include "internal.h" /* axiam_client_raw_get */
#include "test_util.h"

/* The SDK is linked statically, so its call for the group's name lands here first. */
static int g_group_unnamed;

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
const char *SSL_get0_group_name(SSL *s) {
    const char *(*real)(SSL *) = NULL;
    *(void **)&real = dlsym(RTLD_NEXT, "SSL_get0_group_name");
    return g_group_unnamed || !real ? NULL : real(s);
}
#else
const char *SSL_group_to_name(SSL *s, int id) {
    const char *(*real)(SSL *, int) = NULL;
    *(void **)&real = dlsym(RTLD_NEXT, "SSL_group_to_name");
    return g_group_unnamed || !real ? NULL : real(s, id);
}
#endif

static char g_pki_dir[1024];
static char g_go_server[1024];
static char g_ca_path[1100];
static char g_server_crt[1100];
static char g_server_key[1100];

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

static int bind_listen(int *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }
    if (listen(fd, 4) != 0) { close(fd); return -1; }
    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

/* The `supported_groups` of the ClientHello, in the order sent. */
typedef struct {
    int n;
    unsigned groups[32];
} hello_t;

static int read_hello(SSL *ssl, int *al, void *arg) {
    (void)al;
    hello_t *h = arg;
    const unsigned char *ext = NULL;
    size_t len = 0;
    h->n = 0;
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_supported_groups, &ext, &len) && len >= 2)
        for (size_t i = 2; i + 1 < len && h->n < 32; i += 2)
            h->groups[h->n++] = (unsigned)ext[i] << 8 | ext[i + 1];
    return SSL_CLIENT_HELLO_SUCCESS;
}

/* ---- in-process OpenSSL TLS 1.3 server restricted to one group list ---- */

typedef struct {
    int listen_fd;
    const char *groups;
    int require_client_cert;
    int handshake_ok;
    int saw_client_cert;
    hello_t hello;
} srv_t;

/* Whether the linked OpenSSL can serve `groups` at all. */
static int openssl_can_serve(const char *groups) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    ERR_set_mark();
    int ok = SSL_CTX_set1_groups_list(ctx, groups) == 1;
    ERR_pop_to_mark();
    SSL_CTX_free(ctx);
    return ok;
}

static void *server_thread(void *arg) {
    srv_t *s = arg;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s->listen_fd, &rfds);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    if (select(s->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) return NULL;
    int cfd = accept(s->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval io = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { close(cfd); return NULL; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_client_hello_cb(ctx, read_hello, &s->hello);
    if (SSL_CTX_set1_groups_list(ctx, s->groups) != 1 ||
        SSL_CTX_use_certificate_file(ctx, g_server_crt, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, g_server_key, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        close(cfd);
        return NULL;
    }
    if (s->require_client_cert) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX_load_verify_locations(ctx, g_ca_path, NULL);
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(cfd); return NULL; }
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) == 1) {
        s->handshake_ok = 1;
        X509 *peer = SSL_get1_peer_certificate(ssl);
        if (peer) { s->saw_client_cert = 1; X509_free(peer); }
        char buf[4096];
        (void)SSL_read(ssl, buf, (int)sizeof(buf) - 1);
        static const char resp[] =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 11\r\nConnection: close\r\n\r\n{\"keys\":[]}";
        SSL_write(ssl, resp, (int)sizeof(resp) - 1);
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(cfd);
    return NULL;
}

/* ---- the Go server (hybrid-only peer independent of the linked OpenSSL) ---- */

/* Start pq_tls_server; returns its pid and port, or -1 when it cannot be started. Only
 * called when the binary was built (argv[2]). */
static pid_t start_go_server(const char *group, int *out_port) {
    if (access(g_go_server, X_OK) != 0) return -1;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        execl(g_go_server, g_go_server, "-group", group, "-cert", g_server_crt, "-key",
              g_server_key, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    char line[64] = {0};
    size_t len = 0;
    while (len < sizeof(line) - 1 && !strchr(line, '\n')) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(pfd[0], &rfds);
        struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
        if (select(pfd[0] + 1, &rfds, NULL, NULL, &tv) <= 0) break;
        ssize_t r = read(pfd[0], line + len, sizeof(line) - 1 - len);
        if (r <= 0) break;
        len += (size_t)r;
    }
    close(pfd[0]);
    int port = 0;
    if (sscanf(line, "PORT %d", &port) != 1 || port <= 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    *out_port = port;
    return pid;
}

static void stop_go_server(pid_t pid) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

/* ---- the SDK side ---- */

/* Set by the tests of rule 8: whether the next client prefers the strongest group. */
static int g_prefer_strongest;

static axiam_client_t *new_client(int port, int with_client_cert) {
    char *ca = read_file(g_ca_path);
    TEST_ASSERT_NOT_NULL_MESSAGE(ca, "missing ca.crt (gen_pki fixture not run?)");
    char base[64];
    snprintf(base, sizeof(base), "https://127.0.0.1:%d", port);
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, base);
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_timeout_ms(cfg, 5000);
    axiam_client_config_set_connect_timeout_ms(cfg, 3000);
    axiam_client_config_set_prefer_strongest_kex(cfg, g_prefer_strongest);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_config_set_custom_ca(cfg, ca));
    free(ca);
    if (with_client_cert) {
        char cpath[1200], kpath[1200];
        snprintf(cpath, sizeof(cpath), "%s/client.crt", g_pki_dir);
        snprintf(kpath, sizeof(kpath), "%s/client.key", g_pki_dir);
        char *cert = read_file(cpath);
        char *key = read_file(kpath);
        TEST_ASSERT_NOT_NULL(cert);
        TEST_ASSERT_NOT_NULL(key);
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, axiam_client_config_set_client_cert(cfg, cert, key));
        free(cert);
        free(key);
    }
    axiam_error_t err;
    axiam_client_t *c = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(c);
    return c;
}

typedef struct {
    axiam_error_kind_t kind;
    int offered;        /* the capability query's answer for this client */
    int have_group;
    char group[64];
    int server_handshake_ok;
    int server_saw_cert;
    hello_t hello;
} outcome_t;

static void do_get(axiam_client_t *c, outcome_t *o) {
    o->offered = axiam_post_quantum_kex_available(c).rest;
    char *body = NULL;
    axiam_error_t err;
    o->kind = axiam_client_raw_get(c, "/oauth2/jwks", &body, &err);
    if (o->kind == AXIAM_OK) {
        TEST_ASSERT_NOT_NULL(body);
        TEST_ASSERT_EQUAL_STRING("{\"keys\":[]}", body);
    }
    free(body);
    o->have_group = axiam_client_negotiated_key_exchange_group(c, o->group, sizeof(o->group));
}

static outcome_t run_openssl(const char *groups, int mtls) {
    outcome_t o;
    memset(&o, 0, sizeof(o));
    int port = -1;
    int fd = bind_listen(&port);
    TEST_ASSERT_TRUE_MESSAGE(fd >= 0, "failed to bind loopback listener");
    srv_t s;
    memset(&s, 0, sizeof(s));
    s.listen_fd = fd;
    s.groups = groups;
    s.require_client_cert = mtls;
    pthread_t th;
    pthread_create(&th, NULL, server_thread, &s);
    axiam_client_t *c = new_client(port, mtls);
    do_get(c, &o);
    pthread_join(th, NULL);
    close(fd);
    axiam_client_free(c);
    o.server_handshake_ok = s.handshake_ok;
    o.server_saw_cert = s.saw_client_cert;
    o.hello = s.hello;
    return o;
}

/* Returns 0 when no Go server was built for this run (no Go >= 1.24 at configure time). One
 * that was built and then cannot be started is a test-environment failure, not a skip. */
static int run_go(const char *group, outcome_t *o) {
    memset(o, 0, sizeof(*o));
    if (g_go_server[0] == '\0') return 0;
    int port = -1;
    pid_t pid = start_go_server(group, &port);
    TEST_ASSERT_TRUE_MESSAGE(pid > 0, "pq_tls_server was built but could not be started");
    axiam_client_t *c = new_client(port, 0);
    do_get(c, o);
    axiam_client_free(c);
    stop_go_server(pid);
    return 1;
}

/* §6.2 required test 1, asserted by the capability query. */
static void assert_hybrid_outcome(const outcome_t *o, const char *server) {
    char msg[256];
    snprintf(msg, sizeof(msg), "%s: query rest=%d, request %s, negotiated group %s", server,
             o->offered, o->kind == AXIAM_OK ? "succeeded" : "failed",
             o->have_group ? o->group : "(none)");
    TEST_MESSAGE(msg);
    if (o->offered) {
        snprintf(msg, sizeof(msg), "%s: the query reports rest=1 but the request failed", server);
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, o->kind, msg);
        snprintf(msg, sizeof(msg), "%s: no negotiated group reported", server);
        TEST_ASSERT_TRUE_MESSAGE(o->have_group, msg);
        TEST_ASSERT_EQUAL_STRING("X25519MLKEM768", o->group);
    } else {
        snprintf(msg, sizeof(msg),
                 "%s: the query reports rest=0, yet a hybrid-only server was reached", server);
        TEST_ASSERT_TRUE_MESSAGE(o->kind != AXIAM_OK, msg);
        TEST_ASSERT_FALSE(o->have_group);
    }
}

void setUp(void) {}
void tearDown(void) {}

/* Rule 4's shape: the NULL-client answer is the bundled transport's, a client built
 * with it answers the same, and a caller-supplied transport is reported as 0. */
static int caller_transport(void *ctx, const axiam_http_request_t *req,
                            axiam_http_response_t *resp) {
    (void)ctx;
    (void)req;
    resp->status = 200;
    return 0;
}

static void test_query_shape(void) {
    int runtime = axiam_post_quantum_kex_available(NULL).rest;
    TEST_ASSERT_TRUE(runtime == 0 || runtime == 1);

    axiam_client_t *c = new_client(443, 0);
    TEST_ASSERT_EQUAL_INT(runtime, axiam_post_quantum_kex_available(c).rest);
    char g[64];
    /* No handshake yet: nothing to report. */
    TEST_ASSERT_EQUAL_INT(0, axiam_client_negotiated_key_exchange_group(c, g, sizeof(g)));
    TEST_ASSERT_EQUAL_INT(0, axiam_client_negotiated_key_exchange_group(c, NULL, 0));
    axiam_client_close(c);
    TEST_ASSERT_EQUAL_INT(0, axiam_post_quantum_kex_available(c).rest);
    TEST_ASSERT_EQUAL_INT(0, axiam_client_negotiated_key_exchange_group(c, g, sizeof(g)));
    axiam_client_free(c);
    TEST_ASSERT_EQUAL_INT(0, axiam_client_negotiated_key_exchange_group(NULL, g, sizeof(g)));

    /* Rule 3: the caller's transport is the caller's, and the SDK cannot say what it offers. */
    axiam_client_config_t *cfg = axiam_client_config_new();
    axiam_client_config_set_base_url(cfg, "https://axiam.example");
    axiam_client_config_set_tenant_slug(cfg, "acme");
    axiam_client_config_set_transport(cfg, caller_transport, NULL);
    axiam_error_t err;
    axiam_client_t *own = axiam_client_new(cfg, &err);
    axiam_client_config_free(cfg);
    TEST_ASSERT_NOT_NULL(own);
    TEST_ASSERT_EQUAL_INT(0, axiam_post_quantum_kex_available(own).rest);
    TEST_ASSERT_EQUAL_INT(0, axiam_client_negotiated_key_exchange_group(own, g, sizeof(g)));
    axiam_client_free(own);
}

/* §6.2 required test 1. */
static void test_hybrid_only_server(void) {
    int ran = 0;
    outcome_t o;
    if (run_go("hybrid", &o)) {
        assert_hybrid_outcome(&o, "Go hybrid-only server");
        ran++;
    }
    if (openssl_can_serve("X25519MLKEM768")) {
        o = run_openssl("X25519MLKEM768", 0);
        assert_hybrid_outcome(&o, "OpenSSL hybrid-only server");
        if (o.offered) TEST_ASSERT_TRUE(o.server_handshake_ok);
        /* With a §6.1 client certificate too. */
        o = run_openssl("X25519MLKEM768", 1);
        assert_hybrid_outcome(&o, "OpenSSL hybrid-only server, mTLS");
        if (o.offered) TEST_ASSERT_TRUE(o.server_saw_cert);
        ran++;
    }
    if (!ran) {
        char msg[400];
        snprintf(msg, sizeof(msg),
                 "no hybrid-only TLS server could be started: no Go >= 1.24 toolchain was found "
                 "at configure time and the linked %s has no X25519MLKEM768 (the SDK reports "
                 "rest=%d here)",
                 OpenSSL_version(OPENSSL_VERSION), axiam_post_quantum_kex_available(NULL).rest);
        TEST_IGNORE_MESSAGE(msg);
    }
}

/* §6.2 required test 2: classical fallback works everywhere, with and without mTLS. */
static void test_x25519_only_server(void) {
    outcome_t o = run_openssl("X25519", 0);
    TEST_ASSERT_TRUE_MESSAGE(o.server_handshake_ok, "X25519-only handshake failed server-side");
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, o.kind, "X25519-only server: request failed");
    TEST_ASSERT_TRUE(o.have_group);
    TEST_ASSERT_EQUAL_STRING("x25519", o.group);

    o = run_openssl("X25519", 1);
    TEST_ASSERT_TRUE(o.server_saw_cert);
    TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, o.kind, "X25519-only server, mTLS: request failed");
    TEST_ASSERT_EQUAL_STRING("x25519", o.group);

    if (run_go("x25519", &o)) {
        TEST_ASSERT_EQUAL_INT_MESSAGE(AXIAM_OK, o.kind, "Go X25519-only server: request failed");
        TEST_ASSERT_EQUAL_STRING("x25519", o.group);
    }
}

/* Rule 5: a group the TLS library cannot name reads "unknown", also after a named one. */
static void test_a_group_without_a_name_is_unknown_and_replaces_a_name(void) {
    int port = -1;
    int fd = bind_listen(&port);
    TEST_ASSERT_TRUE_MESSAGE(fd >= 0, "failed to bind loopback listener");
    axiam_client_t *c = new_client(port, 0);
    for (int unnamed = 0; unnamed < 2; unnamed++) {
        outcome_t o;
        memset(&o, 0, sizeof(o));
        srv_t s;
        memset(&s, 0, sizeof(s));
        s.listen_fd = fd;
        s.groups = "X25519";
        pthread_t th;
        pthread_create(&th, NULL, server_thread, &s);
        g_group_unnamed = unnamed;
        do_get(c, &o);
        g_group_unnamed = 0;
        pthread_join(th, NULL);
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, o.kind);
        TEST_ASSERT_TRUE(o.have_group);
        TEST_ASSERT_EQUAL_STRING(unnamed ? "unknown" : "x25519", o.group);
    }
    axiam_client_free(c);
    close(fd);
}

/* ---- §6.2 required tests 4 and 5 (contract 1.75) ---- */

#define X25519MLKEM768 0x11ECu
#define SECP256R1MLKEM768 0x11EBu
#define SECP384R1MLKEM1024 0x11EDu
#define X25519 0x001Du

static int position(const hello_t *h, unsigned group) {
    for (int i = 0; i < h->n; i++)
        if (h->groups[i] == group) return i;
    return -1;
}

static void assert_no_pure_mlkem(const hello_t *h) {
    for (unsigned g = 0x0200; g <= 0x0202; g++) TEST_ASSERT_EQUAL_INT(-1, position(h, g));
}

/* Whether this stack has all three hybrid groups (OpenSSL 3.5+). */
static int has_all_hybrids(void) {
    return openssl_can_serve("X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024");
}

static void test_default_group_order(void) {
    outcome_t o = run_openssl("X25519", 0);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, o.kind);
    assert_no_pure_mlkem(&o.hello);
    if (!o.offered || !has_all_hybrids()) TEST_IGNORE_MESSAGE("no hybrid groups in this stack");
    TEST_ASSERT_EQUAL_INT(0, position(&o.hello, X25519MLKEM768));
    TEST_ASSERT_EQUAL_INT(1, position(&o.hello, SECP256R1MLKEM768));
    TEST_ASSERT_EQUAL_INT(2, position(&o.hello, SECP384R1MLKEM1024));
    TEST_ASSERT_EQUAL_INT(3, position(&o.hello, X25519));

    /* A peer limited to the NIST curves gets a hybrid session (after a retry request). */
    o = run_openssl("SecP256r1MLKEM768", 0);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, o.kind);
    TEST_ASSERT_EQUAL_STRING("SecP256r1MLKEM768", o.group);
}

static void test_prefer_strongest_kex(void) {
    int without = axiam_post_quantum_kex_available(NULL).rest;
    g_prefer_strongest = 1;
    outcome_t o = run_openssl("X25519", 0);
    outcome_t mtls = run_openssl("X25519", 1);
    g_prefer_strongest = 0;
    outcome_t other = run_openssl("X25519", 0);

    /* It is a preference: an X25519-only server is still reached, everywhere. */
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, o.kind);
    TEST_ASSERT_EQUAL_INT(AXIAM_OK, mtls.kind);
    TEST_ASSERT_EQUAL_INT(without, o.offered);
    assert_no_pure_mlkem(&o.hello);
    if (!o.offered || !has_all_hybrids()) TEST_IGNORE_MESSAGE("no hybrid groups in this stack");
    TEST_ASSERT_EQUAL_INT(0, position(&o.hello, SECP384R1MLKEM1024));
    TEST_ASSERT_EQUAL_INT(1, position(&o.hello, X25519MLKEM768));
    TEST_ASSERT_EQUAL_INT(0, position(&mtls.hello, SECP384R1MLKEM1024));
    /* Another client of the same process is untouched. */
    TEST_ASSERT_EQUAL_INT(0, position(&other.hello, X25519MLKEM768));
}

/* ---- §6.2 required test 3 ---- */

/* What a fresh, unrelated SSL_CTX gets from process-global OpenSSL state. An SDK that
 * reached for the group through the global configuration (OPENSSL_CONF, a loaded config
 * file's system_default section, the default library context) would move one of these. A
 * group count of 0 means "OpenSSL's built-in default" and is compared as such. */
typedef struct {
    char *openssl_conf;
    int ngroups;
    int groups[64];
    long min_proto;
    long max_proto;
    uint64_t options;
    char ciphers[2048];
} global_tls_t;

static void snapshot(global_tls_t *g) {
    memset(g, 0, sizeof(*g));
    const char *conf = getenv("OPENSSL_CONF");
    g->openssl_conf = conf ? strdup(conf) : NULL;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    TEST_ASSERT_NOT_NULL(ctx);
    g->min_proto = SSL_CTX_get_min_proto_version(ctx);
    g->max_proto = SSL_CTX_get_max_proto_version(ctx);
    g->options = (uint64_t)SSL_CTX_get_options(ctx);
    SSL *ssl = SSL_new(ctx);
    TEST_ASSERT_NOT_NULL(ssl);
    int n = SSL_get1_groups(ssl, NULL);
    TEST_ASSERT_TRUE(n >= 0 && n <= 64);
    g->ngroups = n > 0 ? SSL_get1_groups(ssl, g->groups) : 0;
    size_t off = 0;
    const char *c;
    for (int i = 0; (c = SSL_get_cipher_list(ssl, i)) != NULL; i++)
        TEST_APPENDF(g->ciphers, sizeof(g->ciphers), &off, "%s:", c);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static void test_no_global_tls_state_changed(void) {
    global_tls_t before, after;
    snapshot(&before);

    /* Build a client and complete handshake 1 -- or handshake 2 where no hybrid-only
     * server can be started in this environment. */
    outcome_t o;
    int handshaken = 0;
    if (openssl_can_serve("X25519MLKEM768")) {
        o = run_openssl("X25519MLKEM768", 0);
        handshaken = o.kind == AXIAM_OK;
    } else if (run_go("hybrid", &o)) {
        handshaken = o.kind == AXIAM_OK;
    }
    if (!handshaken) {
        o = run_openssl("X25519", 0);
        TEST_ASSERT_EQUAL_INT(AXIAM_OK, o.kind);
    }
    (void)axiam_post_quantum_kex_available(NULL);

    snapshot(&after);
    if (before.openssl_conf || after.openssl_conf) {
        TEST_ASSERT_NOT_NULL(before.openssl_conf);
        TEST_ASSERT_NOT_NULL(after.openssl_conf);
        TEST_ASSERT_EQUAL_STRING(before.openssl_conf, after.openssl_conf);
    }
    TEST_ASSERT_EQUAL_INT(before.min_proto, after.min_proto);
    TEST_ASSERT_EQUAL_INT(before.max_proto, after.max_proto);
    TEST_ASSERT_TRUE(before.options == after.options);
    TEST_ASSERT_EQUAL_STRING(before.ciphers, after.ciphers);
    TEST_ASSERT_EQUAL_INT(before.ngroups, after.ngroups);
    if (before.ngroups > 0)
        TEST_ASSERT_EQUAL_INT_ARRAY(before.groups, after.groups, before.ngroups);
    free(before.openssl_conf);
    free(after.openssl_conf);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    snprintf(g_pki_dir, sizeof(g_pki_dir), "%s", argc > 1 ? argv[1] : ".");
    snprintf(g_go_server, sizeof(g_go_server), "%s", argc > 2 ? argv[2] : "");
    snprintf(g_ca_path, sizeof(g_ca_path), "%s/ca.crt", g_pki_dir);
    snprintf(g_server_crt, sizeof(g_server_crt), "%s/server.crt", g_pki_dir);
    snprintf(g_server_key, sizeof(g_server_key), "%s/server.key", g_pki_dir);

    UNITY_BEGIN();
    RUN_TEST(test_query_shape);
    RUN_TEST(test_hybrid_only_server);
    RUN_TEST(test_x25519_only_server);
    RUN_TEST(test_a_group_without_a_name_is_unknown_and_replaces_a_name);
    RUN_TEST(test_default_group_order);
    RUN_TEST(test_prefer_strongest_kex);
    RUN_TEST(test_no_global_tls_state_changed);
    return UNITY_END();
}
