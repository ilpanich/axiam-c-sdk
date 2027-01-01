/*
 * Shared loader for tests/testdata/conformance-vectors.json (CONTRACT §34.21). Every group that
 * binds this SDK has a test that runs each of its cases; test_conformance_groups.c fails on a
 * group nobody has looked at.
 */
#ifndef AXIAM_CONFORMANCE_UTIL_H
#define AXIAM_CONFORMANCE_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "unity.h"

static cJSON *g_vectors;

static inline const cJSON *conf_get(const cJSON *o, const char *name) {
    return cJSON_GetObjectItemCaseSensitive(o, name);
}

static inline const char *conf_str(const cJSON *o, const char *name) {
    const cJSON *v = conf_get(o, name);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

/* The group object `name`; loads the file on first use. */
static inline const cJSON *conf_group(const char *name) {
    if (!g_vectors) {
        FILE *f = fopen(AXIAM_REPO_ROOT "/tests/testdata/conformance-vectors.json", "rb");
        TEST_ASSERT_NOT_NULL_MESSAGE(f, "conformance-vectors.json");
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        char *text = malloc((size_t)n + 1);
        TEST_ASSERT_NOT_NULL(text);
        TEST_ASSERT_EQUAL_size_t((size_t)n, fread(text, 1, (size_t)n, f));
        text[n] = '\0';
        fclose(f);
        g_vectors = cJSON_Parse(text);
        free(text);
        TEST_ASSERT_NOT_NULL(g_vectors);
    }
    const cJSON *group = conf_get(conf_get(g_vectors, "groups"), name);
    TEST_ASSERT_NOT_NULL_MESSAGE(group, name);
    return group;
}

/* 1 for `yes`, 0 for `no`; anything else fails the test. */
static inline int conf_expect(const cJSON *c, const char *yes, const char *no) {
    const char *e = conf_str(c, "expect");
    TEST_ASSERT_NOT_NULL(e);
    if (strcmp(e, yes) == 0) return 1;
    TEST_ASSERT_EQUAL_STRING_MESSAGE(no, e, "unknown expect value");
    return 0;
}

#endif
