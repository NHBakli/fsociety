all:
	$(MAKE) -C server
	$(MAKE) -C controller
	$(MAKE) -C implant

clean:
	$(MAKE) -C server clean
	$(MAKE) -C controller clean
	$(MAKE) -C implant clean

# Independent native tests: never build or start the application components.
TEST_CC ?= gcc
TEST_CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -Werror

.PHONY: test-common
test-common:
	mkdir -p build/tests
	$(TEST_CC) $(TEST_CFLAGS) common/tests/test_xor.c common/src/xor.c -o build/tests/test_xor
	./build/tests/test_xor
