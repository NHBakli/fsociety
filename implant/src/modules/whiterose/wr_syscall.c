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

/* Load ntdll (it is already mapped in every process) and return its base. */
static HMODULE wr_sys_ntdll_base(void) {
    char ntdll_name[16];
    for (size_t i = 0U; i < sizeof(WR_SYS_NTDLL); i++) {
        ntdll_name[i] = (char)(WR_SYS_NTDLL[i] ^ 0x5A);
    }
    ntdll_name[sizeof(WR_SYS_NTDLL)] = '\0';

    HMODULE ntdll = GetModuleHandleA(ntdll_name);
    if (ntdll == NULL) {
        ntdll = LoadLibraryA(ntdll_name);
    }
    return ntdll;
}

uint32_t wr_sys_resolve_ssn(const char *func_name) {
    if (func_name == NULL) {
        return 0U;
    }

    HMODULE ntdll = wr_sys_ntdll_base();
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

uintptr_t wr_sys_resolve_gadget(void) {
    HMODULE ntdll = wr_sys_ntdll_base();
    if (ntdll == NULL) {
        return 0U;
    }
    const uint8_t *base = (const uint8_t *)(const void *)ntdll;

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return 0U;
    }
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + (DWORD)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 0U;
    }

    /* Scan executable sections for the `syscall; ret` sequence (0F 05 C3). */
    const IMAGE_SECTION_HEADER *section = IMAGE_FIRST_SECTION(nt);
    for (size_t i = 0U; i < (size_t)nt->FileHeader.NumberOfSections; i++) {
        const IMAGE_SECTION_HEADER *sec = &section[i];
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0U) {
            continue;
        }
        const uint8_t *start = base + sec->VirtualAddress;
        size_t size = sec->Misc.VirtualSize;
        if (size == 0U) {
            size = sec->SizeOfRawData;
        }
        for (size_t off = 0U; off + 2U < size; off++) {
            if (start[off] == 0x0FU && start[off + 1U] == 0x05U &&
                start[off + 2U] == 0xC3U) {
                return (uintptr_t)(const void *)(start + off);
            }
        }
    }
    return 0U;
}
#endif /* _WIN32 */
