#ifndef WR_SYSCALL_H
#define WR_SYSCALL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Direct-syscall helpers (whiterose, Phase 1).
 *
 * Only the stub-prologue parsing (wr_sys_ssn_from_stub) is host-testable. The
 * runtime resolver (wr_sys_resolve_ssn) and the future syscall stub are
 * Windows-only and must be validated in the lab VM before being wired into
 * injection.c. No feature here is presented as validated until it is.
 */

/** x64 ntdll syscall stub prologue: `4C 8B D1 B8 <ssn:u32 LE> 0F 05`. */
enum {
    WR_SYS_SSN_OFFSET = 4,
    WR_SYS_STUB_MIN = 8
};

/**
 * @brief Extract the syscall number from an ntdll syscall stub prologue.
 *
 * @param[in]  stub     Pointer to the function prologue bytes (non-NULL).
 * @param[in]  stub_len Number of available bytes.
 * @param[out] ssn_out  Receives the syscall number (non-NULL).
 *
 * @return true when the prologue matches and the SSN was read.
 */
bool wr_sys_ssn_from_stub(const uint8_t *stub, size_t stub_len, uint32_t *ssn_out);

/**
 * @brief Resolve the syscall number of an ntdll export at runtime (Windows).
 *
 * @param[in] func_name ntdll export name, for example "NtWriteVirtualMemory".
 *
 * @return the syscall number, or 0 when it cannot be resolved.
 */
uint32_t wr_sys_resolve_ssn(const char *func_name);

/**
 * @brief Locate a `syscall; ret` gadget in ntdll at runtime (Windows).
 *
 * The indirect-syscall stubs jump/call this gadget instead of emitting a raw
 * `syscall` (0F 05), so the opcode never appears in this binary.
 *
 * @return the gadget address, or 0 when it cannot be found.
 */
uintptr_t wr_sys_resolve_gadget(void);

#ifdef _WIN32
/**
 * @brief Execute an indirect syscall (x64 asm in wr_syscall_stub.S).
 *
 * Supports up to six syscall arguments. Execution is redirected to the
 * @p gadget (a `syscall; ret` in ntdll) so no `syscall` opcode is emitted here.
 *
 * @param[in] gadget `syscall; ret` address from wr_sys_resolve_gadget().
 * @param[in] ssn    Syscall number.
 * @param[in] a1     First syscall argument.
 * @param[in] a2     Second syscall argument.
 * @param[in] a3     Third syscall argument.
 * @param[in] a4     Fourth syscall argument.
 * @param[in] a5     Fifth syscall argument.
 * @param[in] a6     Sixth syscall argument.
 *
 * @return the syscall NTSTATUS.
 */
int32_t wr_sys_dispatch(uintptr_t gadget, uint32_t ssn, uintptr_t a1, uintptr_t a2,
                        uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6);

/**
 * @brief Create a remote thread via an indirect syscall (NtCreateThreadEx).
 *
 * Dedicated to NtCreateThreadEx, whose 11 arguments exceed the generic six-arg
 * dispatcher: the extra ObjectAttributes/CreateFlags/ZeroBits/StackSize/
 * MaximumStackSize/AttributeList slots are fixed to NULL/0 by the assembly stub.
 * Execution is redirected to @p gadget like wr_sys_dispatch().
 *
 * @param[in]  gadget        `syscall; ret` address from wr_sys_resolve_gadget().
 * @param[in]  ssn           Syscall number.
 * @param[in]  thread_handle Address of a HANDLE that receives the new thread.
 * @param[in]  access        Desired access mask (for example THREAD_ALL_ACCESS).
 * @param[in]  process       Target process handle.
 * @param[in]  start         Thread start routine address.
 * @param[in]  argument      Argument passed to the thread routine.
 *
 * @return the syscall NTSTATUS.
 */
int32_t wr_sys_create_thread(uintptr_t gadget, uint32_t ssn, uintptr_t thread_handle,
                             uintptr_t access, uintptr_t process, uintptr_t start,
                             uintptr_t argument);
#endif /* _WIN32 */

#endif /* WR_SYSCALL_H */
