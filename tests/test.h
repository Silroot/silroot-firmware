/* Tiny assertion harness for the native test executables. Each test file has
 * its own main() and ends with TEST_DONE(). */
#ifndef SILROOT_TEST_H
#define SILROOT_TEST_H

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fail = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_fail++;                                                      \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
        }                                                                  \
    } while (0)

#define CHECK_MSG(cond, ...)                                               \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_fail++;                                                      \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);                  \
            printf(__VA_ARGS__);                                           \
            printf("\n");                                                  \
        }                                                                  \
    } while (0)

#define CHECK_STR_EQ(a, b)                                                 \
    do {                                                                   \
        g_checks++;                                                        \
        if (strcmp((a), (b)) != 0) {                                       \
            g_fail++;                                                      \
            printf("  FAIL %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, \
                   (a), (b));                                              \
        }                                                                  \
    } while (0)

#define TEST_DONE()                                                        \
    do {                                                                   \
        printf("%s: %d checks, %d failures\n", __FILE__, g_checks, g_fail);\
        return g_fail ? 1 : 0;                                             \
    } while (0)

#endif /* SILROOT_TEST_H */
