#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "fivenine.h"
#include "fivenine_os_fake.h"

#define IMPLANT_DLL "C:\\Users\\X\\AppData\\Local\\Microsoft\\Windows\\WebCache\\svchost.dll"
#define SVC_NAME "TestSvc"
#define SVC_BINARY "C:\\Windows\\System32\\svchost.exe -k netsvcs"
#define SVC_DLL "C:\\Windows\\System32\\TestSvc.dll"

static void add_eligible_service(void) {
    assert(fvn_fake_add_service(SVC_NAME, SVC_BINARY, SVC_DLL, FVN_START_DEMAND,
                                FVN_SERVICE_STOPPED, true));
}

static void test_install_success(void) {
    fvn_fake_reset();
    add_eligible_service();

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_OK);
    assert(strstr(info, "hijacked") != NULL);

    char dll[FIVENINE_DLL_PATH_MAX] = {0};
    uint32_t start_type = 0;
    uint32_t state = 0;
    bool failure_restart = false;
    assert(fvn_fake_service_get(SVC_NAME, &state, dll, sizeof(dll), &start_type,
                                &failure_restart));
    assert(strcmp(dll, IMPLANT_DLL) == 0);
    assert(start_type == FVN_START_AUTO);
    assert(state == FVN_SERVICE_RUNNING);
    assert(failure_restart);
    assert(fvn_fake_has_backup());
}

static void test_uninstall_success(void) {
    fvn_fake_reset();
    add_eligible_service();

    char info[512] = {0};
    assert(fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info)) ==
           FIVENINE_OK);

    const fivenine_status_e status =
        fivenine_svc_uninstall_ops(fvn_fake_ops(), info, sizeof(info));

    assert(status == FIVENINE_OK);
    assert(strstr(info, "restored") != NULL);

    char dll[FIVENINE_DLL_PATH_MAX] = {0};
    uint32_t start_type = 0;
    uint32_t state = 0;
    bool failure_restart = true;
    assert(fvn_fake_service_get(SVC_NAME, &state, dll, sizeof(dll), &start_type,
                                &failure_restart));
    assert(strcmp(dll, SVC_DLL) == 0);
    assert(start_type == FVN_START_DEMAND);
    assert(state == FVN_SERVICE_STOPPED);
    assert(!failure_restart);
    assert(!fvn_fake_has_backup());
}

static void test_install_not_admin(void) {
    fvn_fake_reset();
    add_eligible_service();
    fvn_fake_set_elevated(false);

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_ERR_NOT_ADMIN);
    assert(!fvn_fake_has_backup());
}

static void test_install_no_candidate(void) {
    fvn_fake_reset();
    assert(fvn_fake_add_service("NoDllSvc", SVC_BINARY, NULL, FVN_START_DEMAND,
                                FVN_SERVICE_STOPPED, false));

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_ERR_NO_CANDIDAT);
    assert(!fvn_fake_has_backup());
}

static void test_install_backup_failure(void) {
    fvn_fake_reset();
    add_eligible_service();
    fvn_fake_fail(FVN_FAKE_FAIL_BACKUP_SAVE);

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_ERR_BACKUP);
    assert(!fvn_fake_has_backup());

    char dll[FIVENINE_DLL_PATH_MAX] = {0};
    assert(fvn_fake_service_get(SVC_NAME, NULL, dll, sizeof(dll), NULL, NULL));
    assert(strcmp(dll, SVC_DLL) == 0);
}

static void test_install_write_failure_rolls_back(void) {
    fvn_fake_reset();
    add_eligible_service();
    fvn_fake_fail(FVN_FAKE_FAIL_SERVICE_WRITE);

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_ERR_MODIFY);
    assert(!fvn_fake_has_backup());
}

static void test_install_start_failure_keeps_backup(void) {
    fvn_fake_reset();
    add_eligible_service();
    fvn_fake_fail(FVN_FAKE_FAIL_START_SERVICE);

    char info[512] = {0};
    const fivenine_status_e status =
        fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info));

    assert(status == FIVENINE_ERR_START);
    assert(strstr(info, "start failed") != NULL);

    char dll[FIVENINE_DLL_PATH_MAX] = {0};
    uint32_t state = 0;
    assert(fvn_fake_service_get(SVC_NAME, &state, dll, sizeof(dll), NULL, NULL));
    assert(strcmp(dll, IMPLANT_DLL) == 0);
    assert(state == FVN_SERVICE_STOPPED);
    assert(fvn_fake_has_backup());
}

static void test_uninstall_no_state(void) {
    fvn_fake_reset();

    char info[512] = {0};
    const fivenine_status_e status = fivenine_svc_uninstall_ops(fvn_fake_ops(), info, sizeof(info));

    assert(status == FIVENINE_ERR_NO_STATE);
}

static void test_uninstall_restore_failure_preserves_backup(void) {
    fvn_fake_reset();
    add_eligible_service();

    char info[512] = {0};
    assert(fivenine_svc_install_ops(fvn_fake_ops(), IMPLANT_DLL, info, sizeof(info)) ==
           FIVENINE_OK);

    fvn_fake_fail(FVN_FAKE_FAIL_SERVICE_WRITE);
    const fivenine_status_e status = fivenine_svc_uninstall_ops(fvn_fake_ops(), info, sizeof(info));

    assert(status == FIVENINE_ERR_MODIFY);
    assert(fvn_fake_has_backup());
}

int main(void) {
    test_install_success();
    test_uninstall_success();
    test_install_not_admin();
    test_install_no_candidate();
    test_install_backup_failure();
    test_install_write_failure_rolls_back();
    test_install_start_failure_keeps_backup();
    test_uninstall_no_state();
    test_uninstall_restore_failure_preserves_backup();

    puts("All fivenine persistence tests passed");
    return 0;
}
