#ifndef INJECTION_H
#define INJECTION_H

/** Injection module status codes. */
typedef enum injection_status_e {
    INJECTION_OK = 0,
    INJECTION_ERR_PARAM = -1,
    INJECTION_ERR_PROCESS = -2,
    INJECTION_ERR_MEMORY = -3,
    INJECTION_ERR_THREAD = -4
} injection_status_e;

/**
 * @brief Inject a DLL into a target process through LoadLibraryA.
 *
 * The target process is found by name (for example "explorer.exe"). The
 * injection uses VirtualAllocEx, WriteProcessMemory, then
 * CreateRemoteThread(LoadLibraryA).
 *
 * @param[in] target_process Target process name (non-NULL).
 * @param[in] dll_path       DLL path to load (non-NULL).
 *
 * @return INJECTION_OK on success, otherwise an error code.
 */
injection_status_e injection_into_process(const char *target_process, const char *dll_path);

#endif /* INJECTION_H */
