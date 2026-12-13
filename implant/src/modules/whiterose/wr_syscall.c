#include "wr_syscall.h"

#ifdef _WIN32
#include <windows.h>
#endif

bool wr_sys_ssn_from_stub(const uint8_t *stub, size_t stub_len, uint32_t *ssn_out) {
    if (stub == NULL || ssn_out == NULL || stub_len < WR_SYS_STUB_MIN) {
        return false;
    }

    /* mov r10, rcx (4C 8B D1); mov eax, imm32 (B8). */
    if (stub[0] != 0x4CU || stub[1] != 0x8BU || stub[2] != 0xD1U || stub[3] != 0xB8U) {
        return false;
    }

    *ssn_out = (uint32_t)stub[WR_SYS_SSN_OFFSET] |
               ((uint32_t)stub[WR_SYS_SSN_OFFSET + 1U] << 8U) |
               ((uint32_t)stub[WR_SYS_SSN_OFFSET + 2U] << 16U) |
               ((uint32_t)stub[WR_SYS_SSN_OFFSET + 3U] << 24U);
    return true;
}

#ifdef _WIN32
/* XOR-obfuscated module name; the clear "ntdll.dll" never appears in the binary. */
static const unsigned char WR_SYS_NTDLL[9] = {0x34, 0x2E, 0x3E, 0x36, 0x36, 0x74, 0x3E, 0x36, 0x36};

uint32_t wr_sys_resolve_ssn(const char *func_name) {
    if (func_name == NULL) {
        return 0U;
    }

    char ntdll_name[16];
    for (size_t i = 0U; i < sizeof(WR_SYS_NTDLL); i++) {
        ntdll_name[i] = (char)(WR_SYS_NTDLL[i] ^ 0x5A);
    }
    ntdll_name[sizeof(WR_SYS_NTDLL)] = '\0';

    HMODULE ntdll = GetModuleHandleA(ntdll_name);
    if (ntdll == NULL) {
        ntdll = LoadLibraryA(ntdll_name);
    }
    if (ntdll == NULL) {
        return 0U;
    }

    /* FARPROC is a function pointer; pun to bytes via a union to stay ISO C. */
    union {
        FARPROC proc;
        const uint8_t *bytes;
    } resolved = {0};
    resolved.proc = GetProcAddress(ntdll, func_name);
    if (resolved.bytes == NULL) {
        return 0U;
    }

    uint32_t ssn = 0U;
    if (!wr_sys_ssn_from_stub(resolved.bytes, WR_SYS_STUB_MIN, &ssn)) {
        return 0U;
    }
    return ssn;
}
#endif /* _WIN32 */
