#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../include/xor.h"

/* Checks remain active in release builds, including when NDEBUG is defined. */
#define STRINGIFY_INNER(value) #value
#define STRINGIFY(value) STRINGIFY_INNER(value)
#define CHECK(condition) do { \
    if (!(condition)) return "line " STRINGIFY(__LINE__) ": " #condition; \
} while (0)

static const char *known_encoding(void)
{
    const uint8_t input[] = {0x41};
    const uint8_t key[] = {0x01};
    uint8_t output[] = {0};
    CHECK(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    CHECK(output[0] == 0x40);
    return NULL;
}

static const char *known_decoding(void)
{
    const uint8_t input[] = {0x40};
    const uint8_t key[] = {0x01};
    uint8_t output[] = {0};
    CHECK(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    CHECK(output[0] == 0x41);
    return NULL;
}

static const char *binary_data(void)
{
    const uint8_t input[] = {0x00, 0x41, 0x42, 0xff};
    const uint8_t key[] = {0x01, 0x02};
    const uint8_t expected[] = {0x01, 0x43, 0x43, 0xfd};
    uint8_t output[sizeof(input)] = {0};
    uint8_t decoded[sizeof(input)] = {0};
    CHECK(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    CHECK(memcmp(output, expected, sizeof(expected)) == 0);
    CHECK(xor_transform(output, decoded, sizeof(output), key, sizeof(key)));
    CHECK(memcmp(decoded, input, sizeof(input)) == 0);
    return NULL;
}

static const char *all_byte_values(void)
{
    uint8_t input[256];
    uint8_t output[256];
    const uint8_t key[] = {0xff};
    size_t i;
    for (i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)i;
    CHECK(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    for (i = 0; i < sizeof(input); ++i) CHECK(output[i] == (uint8_t)(255u - i));
    return NULL;
}

static const char *zero_key_identity(void)
{
    const uint8_t input[] = {0, 1, 0x7f, 0x80, 0xff};
    const uint8_t key[] = {0};
    uint8_t output[sizeof(input)] = {0};
    CHECK(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    CHECK(memcmp(output, input, sizeof(input)) == 0);
    return NULL;
}

static const char *length_and_guards(void)
{
    const uint8_t input[] = {0x00, 0xff, 0x41, 0x00, 0x7f, 0x80, 0x20, 0x42, 0x01};
    const uint8_t key[] = {0x12, 0x34, 0x56};
    uint8_t output[sizeof(input) + 2];
    uint8_t decoded[sizeof(input) + 2];
    size_t length;
    size_t i;
    for (length = 0; length <= sizeof(input); ++length) {
        memset(output, 0xa5, sizeof(output));
        memset(decoded, 0xa5, sizeof(decoded));
        CHECK(xor_transform(input, output + 1, length, key, sizeof(key)));
        CHECK(xor_transform(output + 1, decoded + 1, length, key, sizeof(key)));
        CHECK(memcmp(decoded + 1, input, length) == 0);
        CHECK(output[0] == 0xa5 && decoded[0] == 0xa5);
        for (i = length + 1; i < sizeof(output); ++i) {
            CHECK(output[i] == 0xa5 && decoded[i] == 0xa5);
        }
    }
    return NULL;
}

static const char *in_place(void)
{
    const uint8_t original[] = {0x00, 0x41, 0xff};
    const uint8_t expected[] = {0x01, 0x43, 0xfe};
    const uint8_t key[] = {0x01, 0x02};
    uint8_t buffer[] = {0x00, 0x41, 0xff};
    CHECK(xor_transform(buffer, buffer, sizeof(buffer), key, sizeof(key)));
    CHECK(memcmp(buffer, expected, sizeof(buffer)) == 0);
    CHECK(xor_transform(buffer, buffer, sizeof(buffer), key, sizeof(key)));
    CHECK(memcmp(buffer, original, sizeof(buffer)) == 0);
    return NULL;
}

static const char *empty_input(void)
{
    const uint8_t key[] = {0x01};
    uint8_t guard = 0xaa;
    CHECK(xor_transform(NULL, NULL, 0, key, sizeof(key)));
    CHECK(xor_transform(NULL, &guard, 0, key, sizeof(key)));
    CHECK(guard == 0xaa);
    return NULL;
}

static const char *null_key(void)
{
    const uint8_t input[] = {0x41};
    uint8_t output = 0xaa;
    CHECK(!xor_transform(input, &output, sizeof(input), NULL, 1));
    CHECK(output == 0xaa);
    CHECK(!xor_transform(NULL, NULL, 0, NULL, 1));
    return NULL;
}

static const char *empty_key(void)
{
    const uint8_t input[] = {0x41};
    const uint8_t key[] = {0x01};
    uint8_t output = 0xaa;
    CHECK(!xor_transform(input, &output, sizeof(input), key, 0));
    CHECK(output == 0xaa);
    CHECK(!xor_transform(NULL, NULL, 0, key, 0));
    return NULL;
}

static const char *null_input(void)
{
    const uint8_t key[] = {0x01};
    uint8_t output = 0xaa;
    CHECK(!xor_transform(NULL, &output, 1, key, sizeof(key)));
    CHECK(output == 0xaa);
    return NULL;
}

static const char *null_output(void)
{
    const uint8_t input[] = {0x41};
    const uint8_t key[] = {0x01};
    CHECK(!xor_transform(input, NULL, sizeof(input), key, sizeof(key)));
    return NULL;
}

struct test_case {
    const char *id;
    const char *name;
    const char *(*run)(void);
};

static const struct test_case cases[] = {
    {"XOR-01", "Known encoding vector", known_encoding},
    {"XOR-02", "Known decoding vector", known_decoding},
    {"XOR-03", "Binary data and repeated key", binary_data},
    {"XOR-04", "All 256 byte values", all_byte_values},
    {"XOR-05", "Zero byte key preserves input", zero_key_identity},
    {"XOR-06", "Variable lengths and buffer guards", length_and_guards},
    {"XOR-07", "In-place transformation", in_place},
    {"XOR-08", "Empty input accepts null buffers", empty_input},
    {"XOR-09", "Null key rejected without write", null_key},
    {"XOR-10", "Empty key rejected without write", empty_key},
    {"XOR-11", "Null input rejected without write", null_input},
    {"XOR-12", "Null output rejected", null_output}
};

static void json_string(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    putchar('"');
    while (*p != 0) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar(*p);
        } else if (*p < 32) {
            printf("\\u%04x", (unsigned int)*p);
        } else {
            putchar(*p);
        }
        ++p;
    }
    putchar('"');
}

int main(int argc, char **argv)
{
    const size_t count = sizeof(cases) / sizeof(cases[0]);
    const char *details[sizeof(cases) / sizeof(cases[0])];
    size_t failed = 0;
    size_t i;
    const bool json = argc == 2 && strcmp(argv[1], "--json") == 0;
    if (argc != 1 && !json) {
        fputs("Usage: test_xor [--json]\n", stderr);
        return 2;
    }
    for (i = 0; i < count; ++i) {
        details[i] = cases[i].run();
        if (details[i] != NULL) ++failed;
    }
    if (json) {
        printf("{\"schema_version\":1,\"suite\":\"common/xor\",\"passed\":%zu,\"failed\":%zu,\"tests\":[", count - failed, failed);
        for (i = 0; i < count; ++i) {
            if (i != 0) putchar(',');
            fputs("{\"id\":", stdout); json_string(cases[i].id);
            fputs(",\"name\":", stdout); json_string(cases[i].name);
            fputs(",\"status\":", stdout); json_string(details[i] == NULL ? "PASS" : "FAIL");
            fputs(",\"detail\":", stdout); json_string(details[i] == NULL ? "" : details[i]);
            putchar('}');
        }
        puts("]}");
    } else {
        for (i = 0; i < count; ++i) {
            printf("%s %s - %s%s%s\n", details[i] == NULL ? "PASS" : "FAIL",
                cases[i].id, cases[i].name, details[i] == NULL ? "" : ": ",
                details[i] == NULL ? "" : details[i]);
        }
        if (failed == 0) puts("All XOR tests passed");
        else printf("%zu of %zu XOR tests failed\n", failed, count);
    }
    if (fflush(stdout) != 0 || ferror(stdout)) return 2;
    return failed == 0 ? 0 : 1;
}
