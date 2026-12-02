#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../include/xor.h"

static void test_single_byte(void) {
    uint8_t input[] = {0x41};
    uint8_t key[] = {0x01};
    uint8_t output[] = {0x00};

    assert(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    assert(output[0] == 0x40);

    uint8_t decoded[] = {0x00};
    assert(xor_transform(output, decoded, sizeof(output), key, sizeof(key)));
    assert(decoded[0] == input[0]);
}

static void test_binary_payload(void) {
    uint8_t input[] = {0x00, 0x41, 0x42, 0xFF};
    uint8_t key[] = {0x01, 0x02};
    uint8_t output[sizeof(input)] = {0};
    uint8_t decoded[sizeof(input)] = {0};
    uint8_t expected[] = {0x01, 0x43, 0x43, 0xFD};

    assert(xor_transform(input, output, sizeof(input), key, sizeof(key)));
    for (size_t i = 0; i < sizeof(input); i++) {
        assert(output[i] == expected[i]);
    }

    assert(xor_transform(output, decoded, sizeof(output), key, sizeof(key)));
    for (size_t i = 0; i < sizeof(input); i++) {
        assert(decoded[i] == input[i]);
    }
}

static void test_varied_lengths(void) {
    uint8_t input[] = {0x00, 0xFF, 0x41, 0x00, 0x7F, 0x80, 0x20, 0x42, 0x01};
    uint8_t key[] = {0x12, 0x34, 0x56};

    for (size_t length = 0; length <= sizeof(input); length++) {
        uint8_t output[sizeof(input)] = {0};
        uint8_t decoded[sizeof(input)] = {0};

        assert(xor_transform(input, output, length, key, sizeof(key)));
        assert(xor_transform(output, decoded, length, key, sizeof(key)));

        for (size_t i = 0; i < length; i++) {
            assert(decoded[i] == input[i]);
        }
        for (size_t i = length; i < sizeof(input); i++) {
            assert(output[i] == 0);
            assert(decoded[i] == 0);
        }
    }
}

static void test_in_place(void) {
    uint8_t input[] = {0x00, 0x41, 0xFF};
    uint8_t original[] = {0x00, 0x41, 0xFF};
    uint8_t expected[] = {0x01, 0x43, 0xFE};
    uint8_t key[] = {0x01, 0x02};

    assert(xor_transform(input, input, sizeof(input), key, sizeof(key)));
    for (size_t i = 0; i < sizeof(input); i++) {
        assert(input[i] == expected[i]);
    }

    assert(xor_transform(input, input, sizeof(input), key, sizeof(key)));
    for (size_t i = 0; i < sizeof(input); i++) {
        assert(input[i] == original[i]);
    }
}

static void test_invalid_arguments(void) {
    uint8_t input[] = {0x00, 0x41};
    uint8_t key[] = {0x01, 0x02};
    uint8_t untouched = 0xAA;

    assert(xor_transform(NULL, NULL, 0, key, sizeof(key)));
    assert(!xor_transform(input, &untouched, 1, NULL, 1));
    assert(!xor_transform(input, &untouched, 1, key, 0));
    assert(!xor_transform(NULL, &untouched, 1, key, sizeof(key)));
    assert(!xor_transform(input, NULL, 1, key, sizeof(key)));
    assert(untouched == 0xAA);
}

int main(void) {
    test_single_byte();
    test_binary_payload();
    test_varied_lengths();
    test_in_place();
    test_invalid_arguments();

    puts("All XOR tests passed");
    return 0;
}
