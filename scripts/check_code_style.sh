#!/usr/bin/env bash
# Check repository coding standards.
#
# - formatting (when clang-format is available);
# - forbidden string functions;
# - tabs and overlong lines;
# - MinGW payload build with strict flags;
# - persistence demo and XOR/fivenine-logic host tests.
#
# Usage: ./scripts/check_code_style.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CC="${CC:-x86_64-w64-mingw32-gcc}"
HOST_CC="${HOST_CC:-gcc}"
BUILD_DIR="${BUILD_DIR:-/tmp/fsociety-check}"
mkdir -p "$BUILD_DIR"

STRICT_CFLAGS=(
    -std=c17
    -Wall
    -Wextra
    -Werror
    -pedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wformat=2
    -Wundef
    -Wstrict-prototypes
    -Wvla
    -Wcast-qual
    -Wpointer-arith
    -Wwrite-strings
    -D_WIN32_WINNT=0x0601
)

PAYLOAD_SRC=(
    implant/src/main.c
    implant/src/modules/keylog/keylog.c
    implant/src/modules/fivenine/fivenine_logic.c
    implant/src/modules/fivenine/fivenine.c
    implant/src/modules/fivenine/fivenine_os_win.c
    implant/src/modules/config/config.c
    implant/src/modules/handoff/handoff.c
    implant/src/modules/injection/injection.c
    implant/src/modules/whiterose/whiterose.c
    implant/src/modules/whiterose/wr_syscall.c
    implant/src/modules/whiterose/wr_syscall_stub.S
    implant/src/modules/loot/credscan.c
    common/src/xor.c
)
PAYLOAD_INC=(
    -Iimplant/include
    -Iimplant/src
    -Iimplant/src/modules/fivenine
    -Iimplant/src/modules/keylog
    -Iimplant/src/modules/config
    -Iimplant/src/modules/handoff
    -Iimplant/src/modules/injection
    -Iimplant/src/modules/whiterose
    -Icommon/include
)
PAYLOAD_LIBS=(-lwinhttp -ladvapi32 -luser32 -lshell32 -lntdll)

C_FILES=(
    "${PAYLOAD_SRC[@]}"
    implant/src/modules/fivenine/fivenine.h
    implant/src/modules/fivenine/fivenine_logic.h
    implant/src/modules/fivenine/fivenine_logic.c
    implant/src/modules/fivenine/fivenine_os.h
    implant/src/modules/fivenine/fivenine_os_win.c
    implant/src/modules/fivenine/fivenine_os_fake.h
    implant/src/modules/fivenine/fivenine_os_fake.c
    implant/src/modules/config/config.h
    implant/src/modules/handoff/handoff.h
    implant/src/modules/injection/injection.h
    implant/src/modules/injection/reflective_stub.c
    implant/src/modules/whiterose/whiterose.h
    implant/src/modules/whiterose/wr_syscall.h
    implant/include/keylog.h
    implant/include/credscan.h
    implant/tests/persistence_demo.c
    implant/tests/test_fivenine_logic.c
    implant/tests/test_fivenine.c
    implant/tests/test_wr_syscall.c
    implant/tests/test_wr_syscall_win.c
    common/include/xor.h
    common/src/xor.c
    common/include/http.h
    common/src/http.c
    common/include/env.h
    common/src/env.c
    common/tests/test_xor.c
    server/include/controller.h
    server/include/logger.h
    server/include/server.h
    server/include/session.h
    server/include/utils.h
    server/src/controller.c
    server/src/logger.c
    server/src/main.c
    server/src/server.c
    server/src/session.c
    server/src/utils.c
    controller/include/client.h
    controller/include/ui.h
    controller/src/client.c
    controller/src/main.c
)

fail() {
    echo "[!] $*" >&2
    exit 1
}

echo "[*] 1. forbidden string functions"
for file in "${C_FILES[@]}"; do
    if grep -nE '\b(strcpy|strcat|sprintf|gets)\s*\(' "$file" >/dev/null; then
        grep -nE '\b(strcpy|strcat|sprintf|gets)\s*\(' "$file" >&2
        fail "forbidden string function in $file"
    fi
done

echo "[*] 2. tabs and line length"
for file in "${C_FILES[@]}"; do
    if grep -nP '\t' "$file" >/dev/null; then
        grep -nP '\t' "$file" >&2
        fail "tab character(s) in $file"
    fi
    long_lines=$(awk 'length($0) > 100 { print FILENAME ":" FNR ": " length($0) " characters" }' "$file")
    if [[ -n "$long_lines" ]]; then
        printf '%s\n' "$long_lines" >&2
        fail "line(s) longer than 100 characters in $file"
    fi
done

echo "[*] 3. formatting"
if command -v clang-format >/dev/null 2>&1; then
    clang-format --dry-run --Werror "${C_FILES[@]}"
    echo "    clang-format: OK"
else
    echo "    [!] clang-format not installed: formatting not checked"
fi

echo "[*] 4. static analysis"
if command -v cppcheck >/dev/null 2>&1; then
    cppcheck \
        --enable=warning,style,performance,portability \
        --error-exitcode=1 \
        --std=c17 \
        --suppress=missingIncludeSystem \
        --suppress=unusedFunction \
        "${PAYLOAD_SRC[@]}" 2>&1
    echo "    cppcheck: OK"
else
    echo "    [!] cppcheck not installed: analysis not checked"
fi

if command -v clang-tidy >/dev/null 2>&1; then
    echo "    [!] clang-tidy requires compile_commands.json: skipped"
fi

echo "[*] 4bis. GCC -fanalyzer"
if "$CC" -fanalyzer -x c -c /dev/null -o "$BUILD_DIR/analyzer-probe.o" \
    >/dev/null 2>&1; then
    for source in "${PAYLOAD_SRC[@]}"; do
        "$CC" -m64 -DBUILD_DLL \
            -DFS_C2_HOST_ENC='"khmtjtjtk"' -DFS_C2_PORT=8080 \
            "${STRICT_CFLAGS[@]}" -fanalyzer -Wno-analyzer-fd-leak \
            "${PAYLOAD_INC[@]}" -c "$source" \
            -o "$BUILD_DIR/analyzer.o"
    done
    echo "    -fanalyzer: OK"
else
    echo "    [!] -fanalyzer not supported by this compiler: skipped"
fi

echo "[*] 5. payload build (DLL + EXE)"
python3 scripts/gen_reflective_stub.py
"$CC" -m64 -shared -DBUILD_DLL \
    -DFS_C2_HOST_ENC='"khmtjtjtk"' -DFS_C2_PORT=8080 \
    "${STRICT_CFLAGS[@]}" \
    -o "$BUILD_DIR/fsociety-check.dll" \
    "${PAYLOAD_SRC[@]}" "${PAYLOAD_INC[@]}" "${PAYLOAD_LIBS[@]}"

"$CC" -m64 -mwindows \
    -DFS_C2_HOST_ENC='"khmtjtjtk"' -DFS_C2_PORT=8080 \
    "${STRICT_CFLAGS[@]}" \
    -o "$BUILD_DIR/fsociety-check.exe" \
    "${PAYLOAD_SRC[@]}" "${PAYLOAD_INC[@]}" "${PAYLOAD_LIBS[@]}"

x86_64-w64-mingw32-objdump -p "$BUILD_DIR/fsociety-check.dll" \
    > "$BUILD_DIR/exports.txt"
if ! grep -q 'ServiceMain' "$BUILD_DIR/exports.txt"; then
    fail "ServiceMain is not exported by the DLL"
fi

strings "$BUILD_DIR/fsociety-check.dll" > "$BUILD_DIR/strings.txt"
if grep -xE '(SVC_)?(UN)?PERSIST(_MIN)?' "$BUILD_DIR/strings.txt"; then
    fail "persistence command found in clear text in the DLL"
fi

echo "    payload: OK"

echo "[*] 6. persistence demo build"
"$CC" -m64 "${STRICT_CFLAGS[@]}" \
    -o "$BUILD_DIR/fsociety-persistence-marker.exe" \
    implant/tests/persistence_demo.c

"$CC" -m64 "${STRICT_CFLAGS[@]}" \
    "${PAYLOAD_INC[@]}" \
    -o "$BUILD_DIR/test_wr_syscall_win.exe" \
    implant/tests/test_wr_syscall_win.c \
    implant/src/modules/whiterose/wr_syscall.c \
    implant/src/modules/whiterose/wr_syscall_stub.S

echo "[*] 7. host tests"
"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    common/tests/test_xor.c common/src/xor.c \
    -o "$BUILD_DIR/test_xor"
"$BUILD_DIR/test_xor"

"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iimplant/src/modules/fivenine \
    implant/tests/test_fivenine_logic.c \
    implant/src/modules/fivenine/fivenine_logic.c \
    -o "$BUILD_DIR/test_fivenine_logic"
"$BUILD_DIR/test_fivenine_logic"

"$HOST_CC" -std=c17 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iimplant/src/modules/fivenine \
    implant/tests/test_fivenine.c \
    implant/src/modules/fivenine/fivenine.c \
    implant/src/modules/fivenine/fivenine_logic.c \
    implant/src/modules/fivenine/fivenine_os_fake.c \
    -o "$BUILD_DIR/test_fivenine"
"$BUILD_DIR/test_fivenine"

echo "[+] All checks passed."
