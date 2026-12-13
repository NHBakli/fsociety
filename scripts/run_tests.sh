#!/usr/bin/env bash
# Fast host-side test gate: no Windows VM required.
#
# Runs, in order:
#   - XOR unit tests
#   - fivenine pure-logic unit tests
#   - fivenine install/uninstall end-to-end against the fake OS backend
#   - C2 resilience test against a simulated agent
#
# Usage: ./scripts/run_tests.sh   (or `make test`)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

HOST_CC="${HOST_CC:-gcc}"
BUILD_DIR="${BUILD_DIR:-/tmp/fsociety-test}"
mkdir -p "$BUILD_DIR"

echo "[*] 1. XOR unit tests"
"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    common/tests/test_xor.c common/src/xor.c \
    -o "$BUILD_DIR/test_xor"
"$BUILD_DIR/test_xor"

echo "[*] 2. fivenine logic unit tests"
"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iimplant/src/modules/fivenine \
    implant/tests/test_fivenine_logic.c \
    implant/src/modules/fivenine/fivenine_logic.c \
    -o "$BUILD_DIR/test_fivenine_logic"
"$BUILD_DIR/test_fivenine_logic"

echo "[*] 2bis. whiterose syscall SSN tests"
"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iimplant/src/modules/whiterose \
    implant/tests/test_wr_syscall.c \
    implant/src/modules/whiterose/wr_syscall.c \
    -o "$BUILD_DIR/test_wr_syscall"
"$BUILD_DIR/test_wr_syscall"

echo "[*] 3. fivenine persistence tests (fake OS backend)"
"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iimplant/src/modules/fivenine \
    implant/tests/test_fivenine.c \
    implant/src/modules/fivenine/fivenine.c \
    implant/src/modules/fivenine/fivenine_logic.c \
    implant/src/modules/fivenine/fivenine_os_fake.c \
    -o "$BUILD_DIR/test_fivenine"
"$BUILD_DIR/test_fivenine"

echo "[*] 4. C2 resilience test (simulated agent)"
make -C server
python3 scripts/c2_restart_test.py

echo "[+] All tests passed."
