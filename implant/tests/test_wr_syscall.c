#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "wr_syscall.h"

int main(void) {
    /* mov r10, rcx; mov eax, 0x2A; syscall; ret */
    const uint8_t stub_ok[] = {0x4C, 0x8B, 0xD1, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3};
    /* A non-stub prologue (mov [rsp+8], rbx; push rdi; ...). */
    const uint8_t stub_bad[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83};
    const uint8_t stub_short[] = {0x4C, 0x8B, 0xD1};
    uint32_t ssn = 0U;

    assert(wr_sys_ssn_from_stub(stub_ok, sizeof(stub_ok), &ssn));
    assert(ssn == 0x2AU);
    assert(!wr_sys_ssn_from_stub(stub_bad, sizeof(stub_bad), &ssn));
    assert(!wr_sys_ssn_from_stub(stub_short, sizeof(stub_short), &ssn));
    assert(!wr_sys_ssn_from_stub(NULL, 8U, &ssn));
    assert(!wr_sys_ssn_from_stub(stub_ok, sizeof(stub_ok), NULL));

    printf("All wr_syscall SSN tests passed\n");
    return 0;
}
