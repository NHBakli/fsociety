#include "injection.h"

#include <stdbool.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>

/** Maximum wait for the remote thread. */
enum { INJECTION_THREAD_TIMEOUT_MS = 5000 };

typedef union injection_load_library_s {
    FARPROC proc;
    LPTHREAD_START_ROUTINE thread;
} injection_load_library_s;

static bool injection_find_pid(const char *process_name, DWORD *pid_out) {
    if (process_name == NULL || pid_out == NULL) {
        return false;
    }

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return false;
    }

    PROCESSENTRY32 entry = {0};
    entry.dwSize = sizeof(entry);
    bool found = false;

    if (Process32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szExeFile, process_name) == 0) {
                *pid_out = entry.th32ProcessID;
                found = true;
                break;
            }
        } while (Process32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return found;
}

static bool injection_write_path(HANDLE process, const char *dll_path, LPVOID *remote_out) {
    if (process == NULL || dll_path == NULL || remote_out == NULL) {
        return false;
    }

    const size_t path_length = strlen(dll_path) + 1U;
    LPVOID remote =
        VirtualAllocEx(process, NULL, path_length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == NULL) {
        return false;
    }

    if (!WriteProcessMemory(process, remote, dll_path, path_length, NULL)) {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        return false;
    }

    *remote_out = remote;
    return true;
}

static bool injection_resolve_load_library(HANDLE process, LPTHREAD_START_ROUTINE *thread_out) {
    if (process == NULL || thread_out == NULL) {
        return false;
    }

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (kernel32 == NULL) {
        return false;
    }

    injection_load_library_s resolved = {0};
    resolved.proc = GetProcAddress(kernel32, "LoadLibraryA");
    if (resolved.proc == NULL) {
        return false;
    }

    *thread_out = resolved.thread;
    return true;
}

static injection_status_e injection_execute(HANDLE process, const char *dll_path) {
    LPVOID remote = NULL;
    HANDLE thread = NULL;
    bool thread_started = false;
    injection_status_e status = INJECTION_OK;

    if (!injection_write_path(process, dll_path, &remote)) {
        status = INJECTION_ERR_MEMORY;
        goto cleanup;
    }

    LPTHREAD_START_ROUTINE load_library = NULL;
    if (!injection_resolve_load_library(process, &load_library)) {
        status = INJECTION_ERR_THREAD;
        goto cleanup;
    }

    thread = CreateRemoteThread(process, NULL, 0, load_library, remote, 0, NULL);
    if (thread == NULL) {
        status = INJECTION_ERR_THREAD;
        goto cleanup;
    }
    thread_started = true;

    const DWORD wait_result = WaitForSingleObject(thread, INJECTION_THREAD_TIMEOUT_MS);
    if (wait_result == WAIT_OBJECT_0 && remote != NULL) {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        remote = NULL;
    }

cleanup:
    if (thread != NULL) {
        CloseHandle(thread);
        thread = NULL;
    }
    /*
     * If the thread started but did not finish, do not free the remote
     * memory: LoadLibraryA may still read it.
     */
    if (!thread_started && remote != NULL) {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        remote = NULL;
    }

    return status;
}

injection_status_e injection_into_process(const char *target_process, const char *dll_path) {
    if (target_process == NULL || target_process[0] == '\0' || dll_path == NULL ||
        dll_path[0] == '\0') {
        return INJECTION_ERR_PARAM;
    }

    DWORD pid = 0;
    if (!injection_find_pid(target_process, &pid)) {
        return INJECTION_ERR_PROCESS;
    }

    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                     PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
    if (process == NULL) {
        return INJECTION_ERR_PROCESS;
    }

    const injection_status_e status = injection_execute(process, dll_path);
    CloseHandle(process);
    return status;
}
