#ifndef FIVENINE_OS_FAKE_H
#define FIVENINE_OS_FAKE_H

#include "fivenine_os.h"

/** Operations the fake can be told to fail on the next call (error tests). */
typedef enum fvn_fake_fail_e {
    FVN_FAKE_FAIL_NONE = 0,
    FVN_FAKE_FAIL_BACKUP_SAVE,
    FVN_FAKE_FAIL_BACKUP_DELETE,
    FVN_FAKE_FAIL_SERVICE_WRITE,
    FVN_FAKE_FAIL_SET_START_TYPE,
    FVN_FAKE_FAIL_START_SERVICE,
    FVN_FAKE_FAIL_STOP_SERVICE
} fvn_fake_fail_e;

/** Reset the fake: no services, no backup, elevated, no injected failure. */
void fvn_fake_reset(void);

/** Set whether the process is considered elevated. */
void fvn_fake_set_elevated(bool elevated);

/** Add a service to the fake service manager. */
bool fvn_fake_add_service(const char *name, const char *binary, const char *dll,
                          uint32_t start_type, uint32_t state, bool has_dll);

/** Inject a one-shot failure for the given operation. */
void fvn_fake_fail(fvn_fake_fail_e op);

/** @return true when a backup record is currently persisted. */
bool fvn_fake_has_backup(void);

/** Read back a service state for assertions. */
bool fvn_fake_service_get(const char *name, uint32_t *state_out, char *dll_out, size_t dll_len,
                          uint32_t *start_type_out, bool *failure_restart_out);

/** @return the fake ops table. */
const fvn_os_ops_s *fvn_fake_ops(void);

#endif /* FIVENINE_OS_FAKE_H */
