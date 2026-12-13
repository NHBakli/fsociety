#ifndef FIVENINE_OS_H
#define FIVENINE_OS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Maximum sizes used by the persistence module. */
enum { FIVENINE_NAME_MAX = 256, FIVENINE_DLL_PATH_MAX = 260 };

/*
 * These values mirror the stable Win32 SERVICE_* / REG_* constants so the
 * platform-neutral core never includes <windows.h>. The Windows backend maps
 * them 1:1.
 */
enum {
    FVN_START_AUTO = 0x2,
    FVN_START_DEMAND = 0x3,
    FVN_START_DISABLED = 0x4
};

enum { FVN_REG_SZ = 1, FVN_REG_EXPAND_SZ = 2 };

enum { FVN_SERVICE_STOPPED = 1, FVN_SERVICE_RUNNING = 4 };

/** A service candidate captured during enumeration. */
typedef struct fvn_candidate_s {
    char name[FIVENINE_NAME_MAX];
    char dll[FIVENINE_DLL_PATH_MAX];
    uint32_t dll_type;
    uint32_t start_type;
} fvn_candidate_s;

/** A list of enumerated service names and their stopped flag. */
typedef struct fvn_service_list_s {
    char **names;      /* owned, one entry per service */
    uint32_t *stopped; /* 1 = stopped, 0 = otherwise */
    size_t count;
} fvn_service_list_s;

/**
 * @brief Platform service and registry operations used by the module.
 *
 * The persistence core depends only on this interface so the whole
 * install/uninstall flow can run against a fake backend on the build host.
 * Handles are opaque pointers owned by the backend.
 */
typedef struct fvn_os_ops_s {
    /** @return true when the process can modify services. */
    bool (*is_elevated)(void);

    /** @return non-NULL opaque SCM handle, or NULL on failure. */
    void *(*scm_open)(bool enumerate);
    /** @brief Release a handle returned by scm_open. */
    void (*scm_close)(void *scm);

    /** @brief Fill out with every service name and its stopped flag. */
    bool (*enum_services)(void *scm, fvn_service_list_s *out);
    /** @brief Read a service binary path and start type by name. */
    bool (*query_config)(void *scm, const char *name, char *binary_out, size_t binary_len,
                         uint32_t *start_type_out);

    /** @brief Read the ServiceDll value of a service. */
    bool (*service_read_dll)(const char *name, char *dll_out, size_t dll_len,
                             uint32_t *type_out);
    /** @brief Write the ServiceDll value of a service. */
    bool (*service_write_dll)(const char *name, const char *dll, uint32_t type);

    /** @brief Change a service start type. */
    bool (*set_start_type)(void *scm, const char *name, uint32_t start_type);
    /** @brief Enable or disable the restart-on-failure action. */
    bool (*set_failure_restart)(void *scm, const char *name, bool enable);

    /** @brief Start a service (already-running counts as success). */
    bool (*start_service)(void *scm, const char *name);
    /** @brief Request a service stop (the caller waits for the state). */
    bool (*stop_service)(void *scm, const char *name);
    /** @brief Read the current service state. */
    bool (*query_status)(void *scm, const char *name, uint32_t *state_out);

    /** @brief Persist the original service state before hijacking. */
    bool (*backup_save)(const fvn_candidate_s *candidate);
    /** @brief Read back the persisted original state. */
    bool (*backup_load)(char *name_out, size_t name_len, char *dll_out, size_t dll_len,
                        uint32_t *start_out, uint32_t *type_out);
    /** @brief Delete the persisted backup. */
    bool (*backup_delete)(void);

    /** @return the backend's last error code (diagnostics only). */
    uint32_t (*last_error)(void);
    /** @brief Sleep for the given number of milliseconds. */
    void (*sleep_ms)(uint32_t ms);
} fvn_os_ops_s;

#endif /* FIVENINE_OS_H */
