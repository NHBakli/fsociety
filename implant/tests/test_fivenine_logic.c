#include <assert.h>
#include <stdbool.h>
#include <stdio.h>

#include "fivenine_logic.h"

static void test_ci_equals(void) {
    assert(fivenine_ci_equals("svchost", "SVCHOST"));
    assert(fivenine_ci_equals("WuAuSeRv", "wuauserv"));
    assert(fivenine_ci_equals("", ""));
    assert(fivenine_ci_equals("svchost", "svchost"));
    assert(!fivenine_ci_equals("svchost", "svchost1"));
    assert(!fivenine_ci_equals("abc", "abd"));
    assert(!fivenine_ci_equals(NULL, "svchost"));
    assert(!fivenine_ci_equals("svchost", NULL));
    assert(!fivenine_ci_equals(NULL, NULL));
}

static void test_ci_contains(void) {
    assert(fivenine_ci_contains("C:\\WebCache\\svchost.dll", "webcache"));
    assert(fivenine_ci_contains("C:\\WebCache\\svchost.dll", "\\WEBcache\\"));
    assert(!fivenine_ci_contains("C:\\Windows\\svchost.dll", "webcache"));
    assert(!fivenine_ci_contains("abc", ""));
    assert(!fivenine_ci_contains(NULL, "abc"));
    assert(!fivenine_ci_contains("abc", NULL));
    assert(!fivenine_ci_contains("abc", "abcd"));
    assert(!fivenine_ci_contains("abc", "abcde"));
}

static void test_is_blocked(void) {
    assert(fivenine_is_blocked("WinDefend"));
    assert(fivenine_is_blocked("windefend"));
    assert(fivenine_is_blocked("wuauserv"));
    assert(fivenine_is_blocked("EventSystem"));
    assert(fivenine_is_blocked(NULL));
    assert(!fivenine_is_blocked("UnicornSvc"));
    assert(!fivenine_is_blocked(""));
}

static void test_dll_is_implant(void) {
    const char *implant = "C:\\Users\\X\\AppData\\Local\\Microsoft\\Windows\\WebCache\\svchost.dll";

    assert(fivenine_dll_is_implant(implant, implant));
    assert(fivenine_dll_is_implant("c:\\users\\x\\appdata\\local\\microsoft\\windows\\webcache\\"
                                   "svchost.dll",
                                   implant));
    assert(fivenine_dll_is_implant("%SystemRoot%\\..\\WebCache\\svchost.dll", NULL));
    assert(!fivenine_dll_is_implant("%SystemRoot%\\System32\\EventSystem.dll", implant));
    assert(!fivenine_dll_is_implant("", implant));
    assert(!fivenine_dll_is_implant(NULL, implant));
}

static void test_candidate_eligible(void) {
    const fivenine_candidate_info_s eligible = {
        .binary_path = "C:\\Windows\\System32\\svchost.exe -k netsvcs",
        .dll = "%SystemRoot%\\System32\\EventSystem.dll",
        .has_dll = true,
        .is_disabled = false,
        .is_auto_start = true,
    };

    assert(fivenine_candidate_eligible(&eligible, false, "C:\\WebCache\\svchost.dll"));
    assert(fivenine_candidate_eligible(&eligible, true, "C:\\WebCache\\svchost.dll"));

    fivenine_candidate_info_s info = eligible;
    info.is_disabled = true;
    assert(!fivenine_candidate_eligible(&info, false, NULL));

    info = eligible;
    info.is_auto_start = false;
    assert(!fivenine_candidate_eligible(&info, true, NULL));
    assert(fivenine_candidate_eligible(&info, false, NULL));

    info = eligible;
    info.binary_path = "C:\\Windows\\System32\\spoolsv.exe";
    assert(!fivenine_candidate_eligible(&info, false, NULL));

    info = eligible;
    info.binary_path = NULL;
    assert(!fivenine_candidate_eligible(&info, false, NULL));

    info = eligible;
    info.has_dll = false;
    info.dll = NULL;
    assert(!fivenine_candidate_eligible(&info, false, NULL));

    info = eligible;
    info.dll = "C:\\WebCache\\svchost.dll";
    assert(!fivenine_candidate_eligible(&info, false, NULL));

    assert(!fivenine_candidate_eligible(NULL, false, NULL));
}

int main(void) {
    test_ci_equals();
    test_ci_contains();
    test_is_blocked();
    test_dll_is_implant();
    test_candidate_eligible();

    puts("All fivenine logic tests passed");
    return 0;
}
