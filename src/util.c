#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <curl/curl.h>
#include <strings.h>

#include "internal.h"

long axiam_long_clamped(double d, long lo, long hi) {
    /* "Convert only if inside": converting a double outside the target type's range is
     * undefined behaviour. (double)LONG_MAX rounds up to 2^63, hence >= and not >. */
    if (d >= (double)hi) return hi;
    if (d <= (double)lo) return lo;
    return isnan(d) ? 0 : (long)d; /* JSON cannot spell NaN */
}

char *axiam_strdup0(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

int axiam_str_ieq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    return strcasecmp(a, b) == 0;
}

int axiam_is_pem(const char *s) {
    if (!s) return 0;
    return strstr(s, "-----BEGIN") != NULL;
}

void axiam_secure_zero(void *p, size_t n) {
    if (!p) return;
    /* A plain memset() before free() is a dead store the compiler may elide;
     * writing through a volatile pointer keeps the scrub observable (§7). */
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

int axiam_utf8_valid(const char *s, size_t len) {
    const unsigned char *p = (const unsigned char *)s, *end = p + len;
    while (p < end) {
        unsigned c = *p++;
        if (c < 0x80) continue;
        int more = (c >= 0xC2 && c <= 0xDF) ? 1 : (c >= 0xE0 && c <= 0xEF) ? 2
                   : (c >= 0xF0 && c <= 0xF4) ? 3 : 0;
        if (!more || end - p < more) return 0;
        /* The first continuation byte excludes overlong forms, surrogates and > U+10FFFF. */
        unsigned lo = c == 0xE0 ? 0xA0 : c == 0xF0 ? 0x90 : 0x80;
        unsigned hi = c == 0xED ? 0x9F : c == 0xF4 ? 0x8F : 0xBF;
        if (*p < lo || *p > hi) return 0;
        for (p++; --more; p++)
            if ((*p & 0xC0) != 0x80) return 0;
    }
    return 1;
}

/* ---- transport-URL scheme guard (§6) ---- */

/* `localhost`, an IPv4 address in 127.0.0.0/8 or ::1 (§6 rule 1). */
static int is_loopback_name(const char *host) {
    if (strcasecmp(host, "localhost") == 0) return 1;
    struct in_addr v4;
    if (inet_pton(AF_INET, host, &v4) == 1) return (ntohl(v4.s_addr) >> 24) == 127;
    size_t n = strlen(host);
    char inner[64];
    if (n < 3 || n - 2 >= sizeof inner || host[0] != '[' || host[n - 1] != ']') return 0;
    memcpy(inner, host + 1, n - 2);
    inner[n - 2] = '\0';
    struct in6_addr v6;
    return inet_pton(AF_INET6, inner, &v6) == 1 && IN6_IS_ADDR_LOOPBACK(&v6);
}

/* §6 (contract 1.77): `https`, or `http` for a loopback host, with no opt-out. The URL is read
 * by libcurl's parser, the one the bundled transport uses; what it does not take, or what has
 * no host, is refused. */
int axiam_url_is_secure(const char *url) {
    const char *sep = url ? strstr(url, "://") : NULL;
    /* An empty authority ("https:///base") is no host, whatever a parser makes of it. */
    if (!sep || sep == url || sep[3] == '\0' || strchr("/?#", sep[3])) return 0;
    CURLU *u = curl_url();
    char *scheme = NULL, *host = NULL;
    int ok = u && curl_url_set(u, CURLUPART_URL, url, 0) == CURLUE_OK &&
             curl_url_get(u, CURLUPART_SCHEME, &scheme, 0) == CURLUE_OK &&
             curl_url_get(u, CURLUPART_HOST, &host, 0) == CURLUE_OK && host[0] &&
             (strcasecmp(scheme, "https") == 0 ||
              (strcasecmp(scheme, "http") == 0 && is_loopback_name(host)));
    curl_free(scheme);
    curl_free(host);
    curl_url_cleanup(u);
    return ok;
}

int axiam_url_refused(const char *url, axiam_http_response_t *resp) {
    if (axiam_url_is_secure(url)) return 0;
    free(resp->transport_msg);
    resp->transport_msg =
        axiam_strdup0("the address is not an https URL; no request was sent (CONTRACT.md \xc2\xa7" "6)");
    return 1;
}

int axiam_host_is_loopback(const char *host) {
    return host && is_loopback_name(host);
}

int axiam_url_origin(const char *url, axiam_url_origin_t *out) {
    if (!url || !out) return -1;
    memset(out, 0, sizeof(*out));
    const char *sep = strstr(url, "://");
    if (!sep || sep == url) return -1;
    size_t scheme_len = (size_t)(sep - url);
    if (scheme_len >= sizeof(out->scheme)) return -1;
    for (size_t i = 0; i < scheme_len; i++) {
        char ch = url[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        out->scheme[i] = ch;
    }

    const char *authority = sep + 3;
    size_t auth_len = strcspn(authority, "/?#");
    const char *host = authority;
    size_t host_len = auth_len;
    for (size_t i = 0; i < auth_len; i++) {
        if (authority[i] == '@') {
            out->has_userinfo = 1;
            host = authority + i + 1;
            host_len = auth_len - i - 1;
        }
    }

    const char *port = NULL;
    size_t port_len = 0;
    if (host_len > 0 && host[0] == '[') {
        const char *close = memchr(host, ']', host_len);
        if (!close) return -1;
        size_t bracketed = (size_t)(close - host) + 1;
        if (bracketed < host_len) {
            if (host[bracketed] != ':') return -1;
            port = host + bracketed + 1;
            port_len = host_len - bracketed - 1;
        }
        host_len = bracketed;
    } else {
        const char *colon = memchr(host, ':', host_len);
        if (colon) {
            port = colon + 1;
            port_len = host_len - (size_t)(colon - host) - 1;
            host_len = (size_t)(colon - host);
        }
    }
    if (host_len == 0 || host_len >= sizeof(out->host)) return -1;
    for (size_t i = 0; i < host_len; i++) {
        char ch = host[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        out->host[i] = ch;
    }

    if (port) {
        /* "host:" with an empty port is the scheme default, as RFC 3986 §3.2.3 says. */
        long value = 0;
        for (size_t i = 0; i < port_len; i++) {
            if (port[i] < '0' || port[i] > '9') return -1;
            value = value * 10 + (port[i] - '0');
            if (value > 65535) return -1;
        }
        if (port_len > 0) {
            if (value == 0) return -1;
            out->port = value;
        }
    }
    if (out->port == 0) {
        if (strcmp(out->scheme, "https") == 0) out->port = 443;
        else if (strcmp(out->scheme, "http") == 0) out->port = 80;
        else return -1;
    }
    return 0;
}

/* ---- header key/value list ---- */

axiam_kv_t *axiam_kv_append(axiam_kv_t *head, const char *key, const char *value) {
    if (!key) return head;
    axiam_kv_t *node = calloc(1, sizeof(*node));
    if (!node) return head;
    node->key = axiam_strdup0(key);
    node->value = axiam_strdup0(value ? value : "");
    node->next = NULL;
    if (!head) return node;
    axiam_kv_t *cur = head;
    while (cur->next) cur = cur->next;
    cur->next = node;
    return head;
}

const char *axiam_kv_get(const axiam_kv_t *head, const char *key) {
    for (const axiam_kv_t *cur = head; cur; cur = cur->next) {
        if (axiam_str_ieq(cur->key, key)) return cur->value;
    }
    return NULL;
}

void axiam_kv_free(axiam_kv_t *head) {
    while (head) {
        axiam_kv_t *next = head->next;
        free(head->key);
        /* A value may be a token or a cookie (§7). */
        if (head->value) axiam_secure_zero(head->value, strlen(head->value));
        free(head->value);
        free(head);
        head = next;
    }
}

void axiam_http_response_dispose(axiam_http_response_t *resp) {
    if (!resp) return;
    free(resp->body);
    resp->body = NULL;
    axiam_kv_free(resp->headers);
    resp->headers = NULL;
    free(resp->transport_msg);
    resp->transport_msg = NULL;
}

/* ---- base64url decode (RFC 4648 §5, padding optional) ---- */

static int b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

unsigned char *axiam_b64url_decode(const char *in, size_t in_len, size_t *out_len) {
    if (!in) return NULL;
    /* Padding is optional, but what is there must complete the last block. */
    size_t pad = 0;
    while (pad < in_len && in[in_len - 1 - pad] == '=') pad++;
    if (pad > 2 || (pad && in_len % 4 != 0)) return NULL;
    in_len -= pad;
    size_t full = in_len / 4;
    size_t rem = in_len % 4;
    if (rem == 1) return NULL; /* invalid length */
    size_t out_cap = full * 3 + (rem ? rem - 1 : 0) + 1;
    unsigned char *out = malloc(out_cap);
    if (!out) return NULL;
    size_t o = 0;
    size_t i = 0;
    while (i + 4 <= in_len) {
        int a = b64url_val((unsigned char)in[i]);
        int b = b64url_val((unsigned char)in[i + 1]);
        int c = b64url_val((unsigned char)in[i + 2]);
        int d = b64url_val((unsigned char)in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) { free(out); return NULL; }
        unsigned v = (unsigned)a << 18 | (unsigned)b << 12 | (unsigned)c << 6 | (unsigned)d;
        out[o++] = (unsigned char)(v >> 16);
        out[o++] = (unsigned char)(v >> 8);
        out[o++] = (unsigned char)v;
        i += 4;
    }
    if (rem == 2) {
        int a = b64url_val((unsigned char)in[i]);
        int b = b64url_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0) { free(out); return NULL; }
        unsigned v = (unsigned)a << 18 | (unsigned)b << 12;
        out[o++] = (unsigned char)(v >> 16);
    } else if (rem == 3) {
        int a = b64url_val((unsigned char)in[i]);
        int b = b64url_val((unsigned char)in[i + 1]);
        int c = b64url_val((unsigned char)in[i + 2]);
        if (a < 0 || b < 0 || c < 0) { free(out); return NULL; }
        unsigned v = (unsigned)a << 18 | (unsigned)b << 12 | (unsigned)c << 6;
        out[o++] = (unsigned char)(v >> 16);
        out[o++] = (unsigned char)(v >> 8);
    }
    out[o] = '\0';
    if (out_len) *out_len = o;
    return out;
}

unsigned char *axiam_jose_b64url_decode(const char *in, size_t in_len, size_t *out_len) {
    if (in && memchr(in, '=', in_len)) return NULL;
    return axiam_b64url_decode(in, in_len, out_len);
}

int axiam_bad_segment(const char *value) {
    return value && (!value[0] || strcmp(value, ".") == 0 || strcmp(value, "..") == 0);
}

char *axiam_url_encode(const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    if (!s) return NULL;
    /* Worst case every byte expands to three. */
    size_t n = strlen(s);
    char *out = malloc(n * 3 + 1);
    if (!out) return NULL;
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        int unreserved = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                         (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' ||
                         ch == '_' || ch == '~';
        if (unreserved) {
            out[at++] = (char)ch;
        } else {
            out[at++] = '%';
            out[at++] = hex[ch >> 4];
            out[at++] = hex[ch & 0xF];
        }
    }
    out[at] = '\0';
    return out;
}

void axiam_local_refusal(axiam_error_t *err, const char *operation, const char *field,
                         const char *detail) {
    char msg[256];
    snprintf(msg, sizeof msg, "%s: %s: %s; no request was sent",
             operation ? operation : "request", field ? field : "body",
             detail ? detail : "refused");
    axiam_error_set(err, AXIAM_ERR_NETWORK, 400, msg);
}

char *axiam_b64url_encode(const unsigned char *data, size_t len) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    char *out = malloc(((len + 2) / 3) * 4 + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned)data[i] << 16;
        size_t have = 1;
        if (i + 1 < len) { v |= (unsigned)data[i + 1] << 8; have = 2; }
        if (i + 2 < len) { v |= (unsigned)data[i + 2]; have = 3; }
        out[o++] = alphabet[(v >> 18) & 0x3F];
        out[o++] = alphabet[(v >> 12) & 0x3F];
        if (have > 1) out[o++] = alphabet[(v >> 6) & 0x3F];
        if (have > 2) out[o++] = alphabet[v & 0x3F];
    }
    out[o] = '\0';
    return out;
}
