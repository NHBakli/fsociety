#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <windows.h>

#include "wr_syscall.h"

/*
 * Windows-only diagnostic (whiterose Phase 1): resolve syscall numbers and
 * invoke a couple of syscalls directly, comparing the result with the real
 * ntdll export. Run in the VM only. Harmless: NtClose on an invalid handle and
 * NtQueryInformationProcess on the current process.
 */

typedef long (*nt_close_fn)(HANDLE handle);
typedef long (*nt_query_info_fn)(HANDLE handle, long cls, void *info, unsigned long len,
                                 unsigned long *retlen);

static uint32_t probe(const char *name) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == NULL) {
        printf("%-24s: ntdll.dll not loaded\n", name);
        return 0U;
    }

    union {
        FARPROC proc;
        const uint8_t *bytes;
    } resolved = {0};
    resolved.proc = GetProcAddress(ntdll, name);
    if (resolved.bytes == NULL) {
        printf("%-24s: export not found\n", name);
        return 0U;
    }

    uint32_t ssn = 0U;
    if (wr_sys_ssn_from_stub(resolved.bytes, WR_SYS_STUB_MIN, &ssn)) {
        printf("%-24s: ssn=%u\n", name, (unsigned)ssn);
    } else {
        printf("%-24s: %02X %02X %02X %02X %02X %02X %02X %02X (prologue mismatch)\n",
               name, (unsigned)resolved.bytes[0], (unsigned)resolved.bytes[1],
               (unsigned)resolved.bytes[2], (unsigned)resolved.bytes[3],
               (unsigned)resolved.bytes[4], (unsigned)resolved.bytes[5],
               (unsigned)resolved.bytes[6], (unsigned)resolved.bytes[7]);
    }
    return ssn;
}

static void print_status(const char *label, long value) {
    printf("%s=0x%08X", label, (unsigned)(uint32_t)value);
}

int main(void) {
    static const char *const names[] = {
        "NtWriteVirtualMemory",
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtCreateThreadEx",
        "NtOpenProcess",
    };
    int ssn_failures = 0;

    for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
        if (probe(names[i]) == 0U) {
            ssn_failures++;
        }
    }

    printf("\n-- direct syscall validation --\n");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    int sys_failures = 0;

    /* Indirect syscalls redirect to a `syscall; ret` gadget in ntdll. */
    const uintptr_t gadget = wr_sys_resolve_gadget();
    printf("syscall gadget: %p\n", (const void *)gadget);
    if (gadget == 0U) {
        printf("no syscall;ret gadget found; indirect syscalls unavailable\n");
        return 1;
    }

    /* NtClose: one argument, deterministic error for an invalid handle. */
    {
        uint32_t ssn = wr_sys_resolve_ssn("NtClose");
        union {
            FARPROC proc;
            nt_close_fn fn;
        } resolved = {0};
        resolved.proc = GetProcAddress(ntdll, "NtClose");
        const long direct = (long)wr_sys_dispatch(gadget, ssn, (uintptr_t)(HANDLE)(uintptr_t)-1,
                                                  0U, 0U, 0U, 0U, 0U);
        const long expected = resolved.fn((HANDLE)(uintptr_t)-1);
        print_status("NtClose(-1)   direct", direct);
        print_status("  real", expected);
        printf("  %s\n", direct == expected ? "MATCH" : "MISMATCH");
        if (direct != expected) {
            sys_failures++;
        }
    }

    /* NtQueryInformationProcess: five arguments, exercises the stack argument. */
    {
        uint32_t ssn = wr_sys_resolve_ssn("NtQueryInformationProcess");
        union {
            FARPROC proc;
            nt_query_info_fn fn;
        } resolved = {0};
        resolved.proc = GetProcAddress(ntdll, "NtQueryInformationProcess");
        unsigned char buf_direct[48] = {0};
        unsigned char buf_real[48] = {0};
        unsigned long ret_direct = 0U;
        unsigned long ret_real = 0U;
        const long direct = (long)wr_sys_dispatch(gadget, ssn, (uintptr_t)GetCurrentProcess(),
                                                  0U, (uintptr_t)buf_direct, 48U,
                                                  (uintptr_t)&ret_direct, 0U);
        const long expected = resolved.fn(GetCurrentProcess(), 0L, buf_real, 48U, &ret_real);
        const int same = direct == expected && ret_direct == ret_real &&
                         memcmp(buf_direct, buf_real, sizeof(buf_direct)) == 0;
        print_status("NtQueryInfo   direct", direct);
        print_status("  real", expected);
        printf("  %s\n", same ? "MATCH" : "MISMATCH");
        if (!same) {
            sys_failures++;
        }
    }

    printf("\n%s (SSN %d fail, syscall %d fail)\n",
           ssn_failures == 0 && sys_failures == 0 ? "OK" : "FAILED", ssn_failures,
           sys_failures);
    return ssn_failures == 0 && sys_failures == 0 ? 0 : 1;
}
