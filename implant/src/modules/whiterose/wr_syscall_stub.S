/* Direct-syscall dispatcher for x64 Windows (whiterose, Phase 1).
 *
 * Signature: int32_t wr_sys_dispatch(ssn, a1..a6).
 * The C caller passes the syscall number in rcx and up to six arguments in the
 * standard x64 slots. This stub shuffles them into the Windows syscall
 * convention (arg1 in r10, eax = ssn) and shifts the two stack args, then
 * executes `syscall`. The raw 0F 05 opcode is itself a static signal; see the
 * plan (Phase 5) for obfuscation. Not runtime-validated until tested in the VM.
 */
    .intel_syntax noprefix
    .text
    .globl wr_sys_dispatch
wr_sys_dispatch:
    mov    r10, rdx          /* r10 = a1 */
    mov    rdx, r8           /* rdx = a2 */
    mov    r8, r9            /* r8  = a3 */
    mov    r9, [rsp+0x28]    /* r9  = a4 */
    mov    r11, [rsp+0x30]   /* r11 = a5 */
    mov    [rsp+0x28], r11   /* arg5 = a5 */
    mov    r11, [rsp+0x38]   /* r11 = a6 */
    mov    [rsp+0x30], r11   /* arg6 = a6 */
    mov    eax, ecx          /* eax = ssn */
    syscall
    ret

/* NtCreateThreadEx dispatcher: 11 syscall args, of which ObjectAttributes and
 * CreateFlags/ZeroBits/StackSize/MaximumStackSize/AttributeList are fixed to
 * NULL/0. Signature: int32_t wr_sys_create_thread(ssn, thread_handle, access,
 * process, start, argument). Allocates a frame so args 5..11 land at the kernel
 * offsets without clobbering the caller's stack. */
    .globl wr_sys_create_thread
wr_sys_create_thread:
    sub    rsp, 0x60
    mov    r10, rdx                 /* arg1 = thread_handle */
    mov    rdx, r8                  /* arg2 = access */
    xor    r8, r8                   /* arg3 = ObjectAttributes = NULL */
    /* r9 = process (arg4) already set */
    mov    rax, [rsp+0x88]          /* start (caller param 5) */
    mov    [rsp+0x28], rax          /* arg5 = start */
    mov    rax, [rsp+0x90]          /* argument (caller param 6) */
    mov    [rsp+0x30], rax          /* arg6 = argument */
    xor    r11, r11
    mov    [rsp+0x38], r11          /* arg7  = CreateFlags = 0 */
    mov    [rsp+0x40], r11          /* arg8  = ZeroBits = 0 */
    mov    [rsp+0x48], r11          /* arg9  = StackSize = 0 */
    mov    [rsp+0x50], r11          /* arg10 = MaximumStackSize = 0 */
    mov    [rsp+0x58], r11          /* arg11 = AttributeList = NULL */
    mov    eax, ecx                 /* eax = ssn */
    syscall
    add    rsp, 0x60
    ret
