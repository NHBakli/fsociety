#include "fivenine_os_fake.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FVN_FAKE_MAX_SERVICES 16

typedef struct fvn_fake_service_s {
    char name[FIVENINE_NAME_MAX];
    char binary[FIVENINE_DLL_PATH_MAX];
    char dll[FIVENINE_DLL_PATH_MAX];
    uint32_t dll_type;
    uint32_t start_type;
    uint32_t state;
    bool has_dll;
    bool failure_restart;
} fvn_fake_service_s;

/*
 * The fake ops table has no context parameter (its signature is fixed by
 * fvn_os_ops_s), so the in-memory model is file-static. This mirrors the
 * documented callback exception in docs/CODE_STANDARDS.md section 11.
 */
static fvn_fake_service_s s_services[FVN_FAKE_MAX_SERVICES];
static size_t s_service_count;
static bool s_elevated = true;
static bool s_has_backup;
static char s_backup_name[FIVENINE_NAME_MAX];
static char s_backup_dll[FIVENINE_DLL_PATH_MAX];
static uint32_t s_backup_start;
static uint32_t s_backup_type;
static fvn_fake_fail_e s_fail_op = FVN_FAKE_FAIL_NONE;

static bool fvn_fake_copy(char *dst, size_t dst_len, const char *src) {
    if (dst == NULL || dst_len == 0U || src == NULL) {
        return false;
    }

    const int written = snprintf(dst, dst_len, "%s", src);
    return written >= 0 && (size_t)written < dst_len;
}

static fvn_fake_service_s *fvn_fake_find(const char *name) {
    if (name == NULL) {
        return NULL;
    }

    for (size_t i = 0U; i < s_service_count; i++) {
        if (strcmp(s_services[i].name, name) == 0) {
            return &s_services[i];
        }
    }
    return NULL;
}

void fvn_fake_reset(void) {
    memset(s_services, 0, sizeof(s_services));
    s_service_count = 0U;
    s_elevated = true;
    s_has_backup = false;
    memset(s_backup_name, 0, sizeof(s_backup_name));
    memset(s_backup_dll, 0, sizeof(s_backup_dll));
    s_backup_start = 0U;
    s_backup_type = 0U;
    s_fail_op = FVN_FAKE_FAIL_NONE;
}

void fvn_fake_set_elevated(bool elevated) {
    s_elevated = elevated;
}

bool fvn_fake_add_service(const char *name, const char *binary, const char *dll,
                          uint32_t start_type, uint32_t state, bool has_dll) {
    if (s_service_count >= FVN_FAKE_MAX_SERVICES) {
        return false;
    }

    fvn_fake_service_s *service = &s_services[s_service_count];
    memset(service, 0, sizeof(*service));
    if (!fvn_fake_copy(service->name, sizeof(service->name), name) ||
        !fvn_fake_copy(service->binary, sizeof(service->binary), binary)) {
        return false;
    }
    if (has_dll && !fvn_fake_copy(service->dll, sizeof(service->dll), dll)) {
        return false;
    }
    service->dll_type = FVN_REG_EXPAND_SZ;
    service->start_type = start_type;
    service->state = state;
    service->has_dll = has_dll;
    s_service_count++;
    return true;
}

void fvn_fake_fail(fvn_fake_fail_e op) {
    s_fail_op = op;
}

bool fvn_fake_has_backup(void) {
    return s_has_backup;
}

bool fvn_fake_service_get(const char *name, uint32_t *state_out, char *dll_out, size_t dll_len,
                          uint32_t *start_type_out, bool *failure_restart_out) {
    const fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL) {
        return false;
    }

    if (state_out != NULL) {
        *state_out = service->state;
    }
    if (dll_out != NULL && dll_len > 0U) {
        (void)fvn_fake_copy(dll_out, dll_len, service->dll);
    }
    if (start_type_out != NULL) {
        *start_type_out = service->start_type;
    }
    if (failure_restart_out != NULL) {
        *failure_restart_out = service->failure_restart;
    }
    return true;
}

static bool fvn_fake_is_elevated(void) {
    return s_elevated;
}

static void *fvn_fake_scm_open(bool enumerate) {
    (void)enumerate;
    return (void *)&s_services;
}

static void fvn_fake_scm_close(void *scm) {
    (void)scm;
}

static bool fvn_fake_enum_services(void *scm, fvn_service_list_s *out) {
    (void)scm;
    if (out == NULL) {
        return false;
    }

    char **names = (char **)calloc(s_service_count, sizeof(char *));
    uint32_t *stopped = (uint32_t *)calloc(s_service_count, sizeof(uint32_t));
    if (names == NULL || stopped == NULL) {
        free(names);
        free(stopped);
        return false;
    }

    for (size_t i = 0U; i < s_service_count; i++) {
        const size_t len = strlen(s_services[i].name) + 1U;
        names[i] = (char *)malloc(len);
        if (names[i] == NULL) {
            goto cleanup;
        }
        (void)fvn_fake_copy(names[i], len, s_services[i].name);
        stopped[i] = (s_services[i].state == FVN_SERVICE_STOPPED) ? 1U : 0U;
    }

    out->names = names;
    out->stopped = stopped;
    out->count = s_service_count;
    return true;

cleanup:
    for (size_t i = 0U; i < s_service_count; i++) {
        free(names[i]);
    }
    free(names);
    free(stopped);
    return false;
}

static bool fvn_fake_query_config(void *scm, const char *name, char *binary_out,
                                  size_t binary_len, uint32_t *start_type_out) {
    (void)scm;
    const fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL || binary_out == NULL || start_type_out == NULL) {
        return false;
    }
    if (!fvn_fake_copy(binary_out, binary_len, service->binary)) {
        return false;
    }
    *start_type_out = service->start_type;
    return true;
}

static bool fvn_fake_service_read_dll(const char *name, char *dll_out, size_t dll_len,
                                      uint32_t *type_out) {
    const fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL || !service->has_dll || dll_out == NULL || dll_len == 0U) {
        return false;
    }
    if (!fvn_fake_copy(dll_out, dll_len, service->dll)) {
        return false;
    }
    if (type_out != NULL) {
        *type_out = service->dll_type;
    }
    return true;
}

static bool fvn_fake_service_write_dll(const char *name, const char *dll, uint32_t type) {
    if (s_fail_op == FVN_FAKE_FAIL_SERVICE_WRITE) {
        return false;
    }

    fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL || dll == NULL || dll[0] == '\0') {
        return false;
    }
    if (!fvn_fake_copy(service->dll, sizeof(service->dll), dll)) {
        return false;
    }
    service->dll_type = type;
    service->has_dll = true;
    return true;
}

static bool fvn_fake_set_start_type(void *scm, const char *name, uint32_t start_type) {
    (void)scm;
    if (s_fail_op == FVN_FAKE_FAIL_SET_START_TYPE) {
        return false;
    }

    fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL) {
        return false;
    }
    service->start_type = start_type;
    return true;
}

static bool fvn_fake_set_failure_restart(void *scm, const char *name, bool enable) {
    (void)scm;
    fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL) {
        return false;
    }
    service->failure_restart = enable;
    return true;
}

static bool fvn_fake_start_service(void *scm, const char *name) {
    (void)scm;
    if (s_fail_op == FVN_FAKE_FAIL_START_SERVICE) {
        return false;
    }

    fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL) {
        return false;
    }
    service->state = FVN_SERVICE_RUNNING;
    return true;
}

static bool fvn_fake_stop_service(void *scm, const char *name) {
    (void)scm;
    if (s_fail_op == FVN_FAKE_FAIL_STOP_SERVICE) {
        return false;
    }

    fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL) {
        return false;
    }
    service->state = FVN_SERVICE_STOPPED;
    return true;
}

static bool fvn_fake_query_status(void *scm, const char *name, uint32_t *state_out) {
    (void)scm;
    const fvn_fake_service_s *service = fvn_fake_find(name);
    if (service == NULL || state_out == NULL) {
        return false;
    }
    *state_out = service->state;
    return true;
}

static bool fvn_fake_backup_save(const fvn_candidate_s *candidate) {
    if (s_fail_op == FVN_FAKE_FAIL_BACKUP_SAVE) {
        return false;
    }
    if (candidate == NULL) {
        return false;
    }

    if (!fvn_fake_copy(s_backup_name, sizeof(s_backup_name), candidate->name) ||
        !fvn_fake_copy(s_backup_dll, sizeof(s_backup_dll), candidate->dll)) {
        return false;
    }
    s_backup_start = candidate->start_type;
    s_backup_type = candidate->dll_type;
    s_has_backup = true;
    return true;
}

static bool fvn_fake_backup_load(char *name_out, size_t name_len, char *dll_out, size_t dll_len,
                                 uint32_t *start_out, uint32_t *type_out) {
    if (!s_has_backup || name_out == NULL || dll_out == NULL || start_out == NULL ||
        type_out == NULL) {
        return false;
    }
    if (!fvn_fake_copy(name_out, name_len, s_backup_name) ||
        !fvn_fake_copy(dll_out, dll_len, s_backup_dll)) {
        return false;
    }
    *start_out = s_backup_start;
    *type_out = s_backup_type;
    return true;
}

static bool fvn_fake_backup_delete(void) {
    if (s_fail_op == FVN_FAKE_FAIL_BACKUP_DELETE) {
        return false;
    }
    s_has_backup = false;
    return true;
}

static uint32_t fvn_fake_last_error(void) {
    return 0U;
}

static void fvn_fake_sleep_ms(uint32_t ms) {
    (void)ms;
}

static const fvn_os_ops_s s_fake_ops = {
    .is_elevated = fvn_fake_is_elevated,
    .scm_open = fvn_fake_scm_open,
    .scm_close = fvn_fake_scm_close,
    .enum_services = fvn_fake_enum_services,
    .query_config = fvn_fake_query_config,
    .service_read_dll = fvn_fake_service_read_dll,
    .service_write_dll = fvn_fake_service_write_dll,
    .set_start_type = fvn_fake_set_start_type,
    .set_failure_restart = fvn_fake_set_failure_restart,
    .start_service = fvn_fake_start_service,
    .stop_service = fvn_fake_stop_service,
    .query_status = fvn_fake_query_status,
    .backup_save = fvn_fake_backup_save,
    .backup_load = fvn_fake_backup_load,
    .backup_delete = fvn_fake_backup_delete,
    .last_error = fvn_fake_last_error,
    .sleep_ms = fvn_fake_sleep_ms,
};

const fvn_os_ops_s *fvn_fake_ops(void) {
    return &s_fake_ops;
}
