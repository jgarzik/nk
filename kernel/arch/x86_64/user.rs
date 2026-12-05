//! x86-64 Ring 3 transition: `SYSCALL`/`SYSRETQ` entry and exit, initial
//! Ring 3 entry (`iretq`), and user-mode exception interception.

#![allow(non_snake_case)]

use super::cpu::{GS_KERNEL_RSP0, GS_USER_RSP, USER_CODE64, USER_DATA};
use super::trap::{self, Frame};
use crate::ke::thread;
use crate::svc::{self, MAX_SYSCALL_ARGS, capture};
use core::arch::global_asm;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
use nk_ntabi::seh::EXCEPTION_RECORD;
use nk_ntabi::seh::x64::{
    CONTEXT, CONTEXT_CONTROL, CONTEXT_FLOATING_POINT, CONTEXT_FULL, CONTEXT_INTEGER,
    CONTEXT_SEGMENTS, KEXCEPTION_FRAME, KTRAP_FRAME,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INVALID_PARAMETER, STATUS_INVALID_SYSTEM_SERVICE,
    STATUS_NO_CALLBACK_ACTIVE, STATUS_PRIVILEGED_INSTRUCTION, STATUS_STACK_OVERFLOW,
    STATUS_SUCCESS,
};
use nk_ntabi::thread as thread_layout;

const EF_SIZE: usize = size_of::<KEXCEPTION_FRAME>();
const TF_SIZE: usize = size_of::<KTRAP_FRAME>();
const FRAME_TOTAL: usize = EF_SIZE + TF_SIZE;

const _: () = {
    assert!(EF_SIZE == 0x140);
    assert!(TF_SIZE == 0x190);
    assert!(FRAME_TOTAL == 0x2D0);
    assert!(offset_of!(KTRAP_FRAME, PreviousMode) == 0x28);
    assert!(offset_of!(KTRAP_FRAME, MxCsr) == 0x2C);
    assert!(offset_of!(KTRAP_FRAME, Rax) == 0x30);
    assert!(offset_of!(KTRAP_FRAME, Rcx) == 0x38);
    assert!(offset_of!(KTRAP_FRAME, Rdx) == 0x40);
    assert!(offset_of!(KTRAP_FRAME, R8) == 0x48);
    assert!(offset_of!(KTRAP_FRAME, R9) == 0x50);
    assert!(offset_of!(KTRAP_FRAME, R10) == 0x58);
    assert!(offset_of!(KTRAP_FRAME, R11) == 0x60);
    assert!(offset_of!(KTRAP_FRAME, Xmm0) == 0x70);
    assert!(offset_of!(KTRAP_FRAME, Rbx) == 0x140);
    assert!(offset_of!(KTRAP_FRAME, Rdi) == 0x148);
    assert!(offset_of!(KTRAP_FRAME, Rsi) == 0x150);
    assert!(offset_of!(KTRAP_FRAME, Rbp) == 0x158);
    assert!(offset_of!(KTRAP_FRAME, Rip) == 0x168);
    assert!(offset_of!(KTRAP_FRAME, SegCs) == 0x170);
    assert!(offset_of!(KTRAP_FRAME, EFlags) == 0x178);
    assert!(offset_of!(KTRAP_FRAME, Rsp) == 0x180);
    assert!(offset_of!(KTRAP_FRAME, SegSs) == 0x188);
    assert!(offset_of!(KEXCEPTION_FRAME, Xmm6) == 0x30);
    assert!(offset_of!(KEXCEPTION_FRAME, TrapFrame) == 0xD0);
    assert!(offset_of!(KEXCEPTION_FRAME, Rbp) == 0xF8);
    assert!(offset_of!(KEXCEPTION_FRAME, Rbx) == 0x100);
    assert!(offset_of!(KEXCEPTION_FRAME, Rdi) == 0x108);
    assert!(offset_of!(KEXCEPTION_FRAME, Rsi) == 0x110);
    assert!(offset_of!(KEXCEPTION_FRAME, R12) == 0x118);
    assert!(offset_of!(KEXCEPTION_FRAME, R13) == 0x120);
    assert!(offset_of!(KEXCEPTION_FRAME, R14) == 0x128);
    assert!(offset_of!(KEXCEPTION_FRAME, R15) == 0x130);
};

global_asm!(
    r#"
    .text
    .globl nk_syscall_entry
nk_syscall_entry:
    .seh_proc nk_syscall_entry
    swapgs
    mov gs:[{user_rsp}], rsp
    mov rsp, gs:[{kernel_rsp0}]
    sub rsp, {frame_total}
    .seh_stackalloc 0x2D0
    .seh_endprologue
    // `rsp + 0x000` = KEXCEPTION_FRAME (`ef`), `rsp + 0x140` = KTRAP_FRAME (`tf`).
    mov [rsp + 0x140 + 0x30], rax       // tf.Rax = syscall number
    mov [rsp + 0x140 + 0x38], r10       // tf.Rcx = arg0 (ntdll moves rcx -> r10)
    mov [rsp + 0x140 + 0x40], rdx       // tf.Rdx = arg1
    mov [rsp + 0x140 + 0x48], r8        // tf.R8  = arg2
    mov [rsp + 0x140 + 0x50], r9        // tf.R9  = arg3
    mov [rsp + 0x140 + 0x58], r10       // tf.R10 = arg0
    mov [rsp + 0x140 + 0x60], r11       // tf.R11 = user RFLAGS
    mov [rsp + 0x140 + 0x140], rbx      // tf.Rbx
    mov [rsp + 0x140 + 0x148], rdi      // tf.Rdi
    mov [rsp + 0x140 + 0x150], rsi      // tf.Rsi
    mov [rsp + 0x140 + 0x158], rbp      // tf.Rbp
    mov [rsp + 0x140 + 0x168], rcx      // tf.Rip = user RIP
    mov qword ptr [rsp + 0x140 + 0x170], {user_cs}
    mov [rsp + 0x140 + 0x178], r11      // tf.EFlags = user RFLAGS
    mov rax, gs:[{user_rsp}]
    mov [rsp + 0x140 + 0x180], rax      // tf.Rsp = user RSP
    mov qword ptr [rsp + 0x140 + 0x188], {user_ss}
    mov byte ptr [rsp + 0x140 + 0x28], 1 // tf.PreviousMode = UserMode
    stmxcsr dword ptr [rsp + 0x140 + 0x2C]
    mov dword ptr [rsp + 0x140 + 0x00], 0x1F80
    ldmxcsr dword ptr [rsp + 0x140 + 0x00]
    // Save volatile XMM0..5 into KTRAP_FRAME so the `iretq` return path and
    // `context_from_trap` (user APC delivery) never disclose uninitialized
    // kernel stack bytes to Ring 3.
    movups [rsp + 0x140 + 0x70], xmm0
    movups [rsp + 0x140 + 0x80], xmm1
    movups [rsp + 0x140 + 0x90], xmm2
    movups [rsp + 0x140 + 0xA0], xmm3
    movups [rsp + 0x140 + 0xB0], xmm4
    movups [rsp + 0x140 + 0xC0], xmm5

    // Populate KEXCEPTION_FRAME with nonvolatile GPRs and XMM6..15 so context
    // inspection and `NtContinue` work uniformly across syscall frames.
    lea rax, [rsp + 0x140]
    mov [rsp + 0xD0], rax               // ef.TrapFrame = &tf
    mov [rsp + 0xF8], rbp               // ef.Rbp
    mov [rsp + 0x100], rbx              // ef.Rbx
    mov [rsp + 0x108], rdi              // ef.Rdi
    mov [rsp + 0x110], rsi              // ef.Rsi
    mov [rsp + 0x118], r12              // ef.R12
    mov [rsp + 0x120], r13              // ef.R13
    mov [rsp + 0x128], r14              // ef.R14
    mov [rsp + 0x130], r15              // ef.R15
    movups [rsp + 0x30], xmm6
    movups [rsp + 0x40], xmm7
    movups [rsp + 0x50], xmm8
    movups [rsp + 0x60], xmm9
    movups [rsp + 0x70], xmm10
    movups [rsp + 0x80], xmm11
    movups [rsp + 0x90], xmm12
    movups [rsp + 0xA0], xmm13
    movups [rsp + 0xB0], xmm14
    movups [rsp + 0xC0], xmm15

    mov rcx, rax                        // arg0 = &mut KTRAP_FRAME
    mov rdx, rsp                        // arg1 = &mut KEXCEPTION_FRAME
    sub rsp, 32
    cld
    sti
    call {dispatch}
    cli
    add rsp, 32

    // Disposition 2: `NtCallbackReturn` or terminating callback unwind.
    // All Rust frames above `nk_syscall_entry` have returned cleanly; hand
    // `(saved_rsp, status)` directly to `nk_callback_return`.
    cmp al, 2
    jne 3f
    mov rcx, [rsp + 0x140 + 0x38]
    mov edx, dword ptr [rsp + 0x140 + 0x40]
    jmp nk_callback_return
3:

    // If `syscall_dispatch` returned 1 (e.g. NtContinue / user APC),
    // restore the full frame via `iretq`.
    test al, al
    jnz 2f

    // Canonical user-mode RIP check (bits 63..47 must all be zero) and TF==0
    // before `sysretq` (prevents Ring 0 #GP on non-canonical `rcx`).
    mov rcx, [rsp + 0x140 + 0x168]
    mov r10, rcx
    shr r10, 47
    test r10, r10
    jnz 2f
    mov r11, [rsp + 0x140 + 0x178]
    test r11, 0x100                     // TF set -> iretq
    jnz 2f
    cmp word ptr [rsp + 0x140 + 0x170], {user_cs}
    jne 2f
    cmp word ptr [rsp + 0x140 + 0x188], {user_ss}
    jne 2f

    // Fast SYSRETQ return path.
    ldmxcsr dword ptr [rsp + 0x140 + 0x2C]
    movups xmm6, [rsp + 0x30]
    movups xmm7, [rsp + 0x40]
    movups xmm8, [rsp + 0x50]
    movups xmm9, [rsp + 0x60]
    movups xmm10, [rsp + 0x70]
    movups xmm11, [rsp + 0x80]
    movups xmm12, [rsp + 0x90]
    movups xmm13, [rsp + 0xA0]
    movups xmm14, [rsp + 0xB0]
    movups xmm15, [rsp + 0xC0]
    mov r12, [rsp + 0x118]
    mov r13, [rsp + 0x120]
    mov r14, [rsp + 0x128]
    mov r15, [rsp + 0x130]
    mov rbx, [rsp + 0x140 + 0x140]
    mov rdi, [rsp + 0x140 + 0x148]
    mov rsi, [rsp + 0x140 + 0x150]
    mov rbp, [rsp + 0x140 + 0x158]
    mov rax, [rsp + 0x140 + 0x30]       // NTSTATUS return value
    // Sanitize user RFLAGS: allow only user-modifiable flags (no IOPL/NT/VM),
    // force IF=1 and reserved bit 1=1.
    and r11, 0x00250DD5
    or r11, 0x202
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xorps xmm0, xmm0
    xorps xmm1, xmm1
    xorps xmm2, xmm2
    xorps xmm3, xmm3
    xorps xmm4, xmm4
    xorps xmm5, xmm5
    mov rsp, [rsp + 0x140 + 0x180]      // user RSP
    swapgs
    .globl nk_syscall_sysret
nk_syscall_sysret:
    sysretq

2:
    // Full IRETQ return path (restores all GPRs, XMM0..15, and iret frame).
    ldmxcsr dword ptr [rsp + 0x140 + 0x2C]
    movups xmm0, [rsp + 0x140 + 0x70]
    movups xmm1, [rsp + 0x140 + 0x80]
    movups xmm2, [rsp + 0x140 + 0x90]
    movups xmm3, [rsp + 0x140 + 0xA0]
    movups xmm4, [rsp + 0x140 + 0xB0]
    movups xmm5, [rsp + 0x140 + 0xC0]
    movups xmm6, [rsp + 0x30]
    movups xmm7, [rsp + 0x40]
    movups xmm8, [rsp + 0x50]
    movups xmm9, [rsp + 0x60]
    movups xmm10, [rsp + 0x70]
    movups xmm11, [rsp + 0x80]
    movups xmm12, [rsp + 0x90]
    movups xmm13, [rsp + 0xA0]
    movups xmm14, [rsp + 0xB0]
    movups xmm15, [rsp + 0xC0]
    mov r12, [rsp + 0x118]
    mov r13, [rsp + 0x120]
    mov r14, [rsp + 0x128]
    mov r15, [rsp + 0x130]
    mov rax, [rsp + 0x140 + 0x30]
    mov rcx, [rsp + 0x140 + 0x38]
    mov rdx, [rsp + 0x140 + 0x40]
    mov r8,  [rsp + 0x140 + 0x48]
    mov r9,  [rsp + 0x140 + 0x50]
    mov r10, [rsp + 0x140 + 0x58]
    mov r11, [rsp + 0x140 + 0x60]
    mov rbx, [rsp + 0x140 + 0x140]
    mov rdi, [rsp + 0x140 + 0x148]
    mov rsi, [rsp + 0x140 + 0x150]
    mov rbp, [rsp + 0x140 + 0x158]
    add rsp, 0x140 + 0x168
    swapgs
    .globl nk_syscall_iret
nk_syscall_iret:
    iretq
    .seh_endproc

    .globl nk_enter_user_mode
// rcx = user RIP, rdx = user RSP, r8 = initial user RCX (arg0), r9 = initial user RDX (arg1).
// Never returns: transitions to Ring 3 via `swapgs; iretq` with zeroed GPRs
// and default user RFLAGS (`0x202`, IF=1).
nk_enter_user_mode:
    .seh_proc nk_enter_user_mode
    .seh_endprologue
    cli
    mov ax, {user_ss}
    mov ds, ax
    mov es, ax
    xor eax, eax
    mov fs, ax
    push {user_ss}                      // SS
    push rdx                            // RSP
    push 0x202                          // RFLAGS (IF=1, reserved bit 1=1)
    push {user_cs}                      // CS
    push rcx                            // RIP
    mov rcx, r8                         // initial user RCX (arg0)
    mov rdx, r9                         // initial user RDX (arg1)
    xor eax, eax
    xor ebx, ebx
    xor esi, esi
    xor edi, edi
    xor ebp, ebp
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    // Sanitize SIMD/MXCSR state before entering Ring 3 so kernel XMM contents
    // never leak to user mode.
    mov dword ptr [rsp - 4], 0x1F80
    ldmxcsr dword ptr [rsp - 4]
    xorps xmm0, xmm0
    xorps xmm1, xmm1
    xorps xmm2, xmm2
    xorps xmm3, xmm3
    xorps xmm4, xmm4
    xorps xmm5, xmm5
    xorps xmm6, xmm6
    xorps xmm7, xmm7
    xorps xmm8, xmm8
    xorps xmm9, xmm9
    xorps xmm10, xmm10
    xorps xmm11, xmm11
    xorps xmm12, xmm12
    xorps xmm13, xmm13
    xorps xmm14, xmm14
    xorps xmm15, xmm15
    swapgs
    .globl nk_enter_user_iret
nk_enter_user_iret:
    iretq
    .seh_endproc

    .globl nk_call_user_mode
// rcx = *mut CallbackFrame (field 0 = saved_rsp), rdx = user RIP, r8 = user RSP.
// Suspends this kernel call stack and transitions to Ring 3 via `swapgs; iretq`.
// The caller has already pushed a fresh kernel stack segment via
// `thread::push_segment`, so `TSS.RSP0` / `GS_KERNEL_RSP0` point to the top of
// the new 32 KiB segment while this suspended stack stays untouched. Resumed
// when `NtCallbackReturn` invokes `nk_callback_return(saved_rsp, status)`.
nk_call_user_mode:
    .seh_proc nk_call_user_mode
    push rbp
    .seh_pushreg rbp
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    push rsi
    .seh_pushreg rsi
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, 0xB8
    .seh_stackalloc 0xB8
    .seh_endprologue

    movups [rsp + 0x00], xmm6
    movups [rsp + 0x10], xmm7
    movups [rsp + 0x20], xmm8
    movups [rsp + 0x30], xmm9
    movups [rsp + 0x40], xmm10
    movups [rsp + 0x50], xmm11
    movups [rsp + 0x60], xmm12
    movups [rsp + 0x70], xmm13
    movups [rsp + 0x80], xmm14
    movups [rsp + 0x90], xmm15
    stmxcsr dword ptr [rsp + 0xA0]

    mov [rcx], rsp                      // frame.saved_rsp = rsp
    mov r12, rdx                        // user RIP (KiUserCallbackDispatcher)
    mov r13, r8                         // user RSP (UCALLOUT_FRAME)

    cli
    push {user_ss}                      // SS
    push r13                            // RSP
    push 0x202                          // RFLAGS (IF=1, reserved bit 1=1)
    push {user_cs}                      // CS
    push r12                            // RIP
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor edi, edi
    xor ebp, ebp
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    // Sanitize SIMD/MXCSR state before entering Ring 3 callback;
    // callee-saved XMM6..XMM15 and MXCSR were saved in our frame above.
    mov dword ptr [rsp - 4], 0x1F80
    ldmxcsr dword ptr [rsp - 4]
    xorps xmm0, xmm0
    xorps xmm1, xmm1
    xorps xmm2, xmm2
    xorps xmm3, xmm3
    xorps xmm4, xmm4
    xorps xmm5, xmm5
    xorps xmm6, xmm6
    xorps xmm7, xmm7
    xorps xmm8, xmm8
    xorps xmm9, xmm9
    xorps xmm10, xmm10
    xorps xmm11, xmm11
    xorps xmm12, xmm12
    xorps xmm13, xmm13
    xorps xmm14, xmm14
    xorps xmm15, xmm15
    swapgs
    .globl nk_call_user_mode_iret
nk_call_user_mode_iret:
    iretq
    .seh_endproc

    .globl nk_callback_return
// rcx = saved_rsp from CallbackFrame, edx = NTSTATUS to return from nk_call_user_mode.
// Entered with interrupts disabled (cli) after RSP0 and thread state were restored.
nk_callback_return:
    .seh_proc nk_callback_return
    .seh_endprologue
    mov rsp, rcx
    mov eax, edx
    ldmxcsr dword ptr [rsp + 0xA0]
    movups xmm6,  [rsp + 0x00]
    movups xmm7,  [rsp + 0x10]
    movups xmm8,  [rsp + 0x20]
    movups xmm9,  [rsp + 0x30]
    movups xmm10, [rsp + 0x40]
    movups xmm11, [rsp + 0x50]
    movups xmm12, [rsp + 0x60]
    movups xmm13, [rsp + 0x70]
    movups xmm14, [rsp + 0x80]
    movups xmm15, [rsp + 0x90]
    add rsp, 0xB8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    pop rbp
    sti
    ret
    .seh_endproc

    .globl nk_cstar_entry
nk_cstar_entry:
    .seh_proc nk_cstar_entry
    swapgs
    mov rsp, gs:[{kernel_rsp0}]
    sub rsp, 32
    .seh_stackalloc 32
    .seh_endprologue
    cld
    sti
    call {cstar_abort}
    ud2
    .seh_endproc
"#,
    user_rsp = const GS_USER_RSP,
    kernel_rsp0 = const GS_KERNEL_RSP0,
    frame_total = const FRAME_TOTAL,
    user_cs = const USER_CODE64,
    user_ss = const USER_DATA,
    dispatch = sym syscall_dispatch,
    cstar_abort = sym compat_syscall_abort,
);

unsafe extern "C" {
    fn nk_syscall_entry();
    fn nk_cstar_entry();
    fn nk_enter_user_mode(rip: u64, rsp: u64, arg0: u64, arg1: u64) -> !;
    fn nk_call_user_mode(frame: *mut CallbackFrame, user_rip: u64, user_rsp: u64) -> NTSTATUS;
}

/// Abort a thread that somehow reached `IA32_CSTAR` (compatibility-mode `syscall`).
extern "C" fn compat_syscall_abort() -> ! {
    let status = crate::ke::seh::STATUS_ILLEGAL_INSTRUCTION as NTSTATUS;
    crate::ps::user::request_terminate_current_process(status);
    crate::ps::user::notify_thread_exit(status);
    // SAFETY: `nk_cstar_entry` entered directly from ring 3 with no NK guards
    // or callbacks on the kernel stack.
    unsafe { thread::exit() }
}

/// Entry address programmed into `IA32_LSTAR`.
pub fn syscall_entry_addr() -> u64 {
    nk_syscall_entry as *const () as usize as u64
}

/// Entry address programmed into `IA32_CSTAR`.
pub fn cstar_entry_addr() -> u64 {
    nk_cstar_entry as *const () as usize as u64
}

/// Transition the current thread into Ring 3 at `(rip, rsp)` with `arg0` in `rcx`
/// and `arg1` in `rdx`.
///
/// # Safety
/// The current thread must belong to a user address space with valid user
/// mappings at `rip` (executable) and `rsp` (writable stack), at `PASSIVE_LEVEL`
/// with no locks held.
pub unsafe fn enter_user_mode(rip: u64, rsp: u64, arg0: u64, arg1: u64) -> ! {
    // SAFETY: per the contract.
    unsafe { nk_enter_user_mode(rip, rsp, arg0, arg1) }
}

/// Offset from `rsp` to `EXCEPTION_RECORD` (in `KiUserExceptionDispatcher`)
/// and `KCONTINUE_ARGUMENT` (in `KiUserApcDispatcher`) on Windows 10 19041 x64.
const USER_FRAME_EXTRA_OFFSET: u64 = 0x4F0;

use nk_ntabi::user::{KCONTINUE_APC, KCONTINUE_ARGUMENT, KCONTINUE_FLAG_TEST_ALERT};

/// Build a Windows x64 `CONTEXT` from the active syscall trap + exception frames.
fn context_from_trap(tf: &KTRAP_FRAME, ef: &KEXCEPTION_FRAME) -> CONTEXT {
    // SAFETY: `CONTEXT` is all-zero valid.
    let mut c: CONTEXT = unsafe { core::mem::zeroed() };
    c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    c.MxCsr = tf.MxCsr;
    c.FltSave.MxCsr = tf.MxCsr;
    c.FltSave.ControlWord = 0x027F;
    c.FltSave.MxCsr_Mask = 0xFFFF;
    c.SegCs = USER_CODE64;
    c.SegDs = USER_DATA;
    c.SegEs = USER_DATA;
    c.SegFs = 0;
    c.SegGs = USER_DATA;
    c.SegSs = USER_DATA;
    c.EFlags = tf.EFlags;
    c.Rax = tf.Rax;
    c.Rcx = tf.Rcx;
    c.Rdx = tf.Rdx;
    c.Rbx = tf.Rbx;
    c.Rsp = tf.Rsp;
    c.Rbp = tf.Rbp;
    c.Rsi = tf.Rsi;
    c.Rdi = tf.Rdi;
    c.R8 = tf.R8;
    c.R9 = tf.R9;
    c.R10 = tf.R10;
    c.R11 = tf.R11;
    c.R12 = ef.R12;
    c.R13 = ef.R13;
    c.R14 = ef.R14;
    c.R15 = ef.R15;
    c.Rip = tf.Rip;
    c.FltSave.XmmRegisters[0] = tf.Xmm0;
    c.FltSave.XmmRegisters[1] = tf.Xmm1;
    c.FltSave.XmmRegisters[2] = tf.Xmm2;
    c.FltSave.XmmRegisters[3] = tf.Xmm3;
    c.FltSave.XmmRegisters[4] = tf.Xmm4;
    c.FltSave.XmmRegisters[5] = tf.Xmm5;
    c.FltSave.XmmRegisters[6] = ef.Xmm6;
    c.FltSave.XmmRegisters[7] = ef.Xmm7;
    c.FltSave.XmmRegisters[8] = ef.Xmm8;
    c.FltSave.XmmRegisters[9] = ef.Xmm9;
    c.FltSave.XmmRegisters[10] = ef.Xmm10;
    c.FltSave.XmmRegisters[11] = ef.Xmm11;
    c.FltSave.XmmRegisters[12] = ef.Xmm12;
    c.FltSave.XmmRegisters[13] = ef.Xmm13;
    c.FltSave.XmmRegisters[14] = ef.Xmm14;
    c.FltSave.XmmRegisters[15] = ef.Xmm15;
    c
}

/// User-modifiable `RFLAGS` bits (arithmetic flags, TF, DF, RF, AC, ID —
/// excludes IOPL, NT, VM, VIF, VIP and reserved bits).
const USER_EFLAGS_MASK: u32 = 0x0025_0DD5;

/// Safe `MXCSR` mask: exception flags, masks, rounding control, FTZ (excludes
/// reserved upper 16 bits and DAZ bit 6 so `ldmxcsr` can never `#GP`).
const SAFE_MXCSR_MASK: u32 = 0xFFBF;

/// `STATUS_STACK_BUFFER_OVERRUN`: Windows `__fastfail` (`int 0x29`) code.
const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;

/// Whether `va` is a canonical Ring 3 virtual address below `MmUserProbeAddress`.
const fn is_valid_user_va(va: u64) -> bool {
    va < crate::mm::user::USER_PROBE_ADDRESS
}

/// Apply a user-supplied `CONTEXT` to the active syscall trap + exception frames.
///
/// Any non-canonical or kernel-half `Rip`/`Rsp` is sanitized to `0` here as
/// defense-in-depth (callers like `NtContinueEx` reject invalid addresses before
/// mutating the frame).
fn apply_context_to_trap(c: &CONTEXT, tf: &mut KTRAP_FRAME, ef: &mut KEXCEPTION_FRAME) {
    let flags = c.ContextFlags;
    if (flags & (CONTEXT_CONTROL & 0xFF)) != 0 {
        tf.Rip = if is_valid_user_va(c.Rip) { c.Rip } else { 0 };
        tf.Rsp = if is_valid_user_va(c.Rsp) { c.Rsp } else { 0 };
        tf.SegCs = USER_CODE64;
        tf.SegSs = USER_DATA;
        tf.EFlags = (c.EFlags & USER_EFLAGS_MASK) | 0x202;
    }
    if (flags & (CONTEXT_INTEGER & 0xFF)) != 0 {
        tf.Rax = c.Rax;
        tf.Rcx = c.Rcx;
        tf.Rdx = c.Rdx;
        tf.Rbx = c.Rbx;
        tf.Rbp = c.Rbp;
        tf.Rsi = c.Rsi;
        tf.Rdi = c.Rdi;
        tf.R8 = c.R8;
        tf.R9 = c.R9;
        tf.R10 = c.R10;
        tf.R11 = c.R11;
        ef.Rbp = c.Rbp;
        ef.Rbx = c.Rbx;
        ef.Rdi = c.Rdi;
        ef.Rsi = c.Rsi;
        ef.R12 = c.R12;
        ef.R13 = c.R13;
        ef.R14 = c.R14;
        ef.R15 = c.R15;
    }
    if (flags & (CONTEXT_FLOATING_POINT & 0xFF)) != 0 {
        tf.MxCsr = c.MxCsr & SAFE_MXCSR_MASK;
        tf.Xmm0 = c.FltSave.XmmRegisters[0];
        tf.Xmm1 = c.FltSave.XmmRegisters[1];
        tf.Xmm2 = c.FltSave.XmmRegisters[2];
        tf.Xmm3 = c.FltSave.XmmRegisters[3];
        tf.Xmm4 = c.FltSave.XmmRegisters[4];
        tf.Xmm5 = c.FltSave.XmmRegisters[5];
        ef.Xmm6 = c.FltSave.XmmRegisters[6];
        ef.Xmm7 = c.FltSave.XmmRegisters[7];
        ef.Xmm8 = c.FltSave.XmmRegisters[8];
        ef.Xmm9 = c.FltSave.XmmRegisters[9];
        ef.Xmm10 = c.FltSave.XmmRegisters[10];
        ef.Xmm11 = c.FltSave.XmmRegisters[11];
        ef.Xmm12 = c.FltSave.XmmRegisters[12];
        ef.Xmm13 = c.FltSave.XmmRegisters[13];
        ef.Xmm14 = c.FltSave.XmmRegisters[14];
        ef.Xmm15 = c.FltSave.XmmRegisters[15];
    }
}

/// Look up the current user process's `MappedSysDll`, if it is a user process.
fn current_sysdll() -> Option<crate::ps::sysdll::MappedSysDll> {
    let proc_ptr = crate::ps::process::PsGetCurrentProcess();
    if proc_ptr.is_null() || proc_ptr == crate::ps::process::system() {
        return None;
    }
    // SAFETY: `proc_ptr` is the current running process.
    unsafe { crate::ps::process::user_state(proc_ptr) }.map(|s| s.sysdll)
}

/// Set up a `KiUserApcDispatcher` frame on the user stack if a user APC is pending.
/// Returns `true` if `tf` was redirected to `KiUserApcDispatcher`.
fn deliver_user_apc(tf: &mut KTRAP_FRAME, ef: &mut KEXCEPTION_FRAME) -> bool {
    let Some(sysdll) = current_sysdll() else {
        return false;
    };
    let Some((normal, ctx_arg, arg1, arg2)) = crate::ke::apc::pop_user_apc() else {
        return false;
    };
    let mut ctx = context_from_trap(tf, ef);
    ctx.PHome[0] = ctx_arg;
    ctx.PHome[1] = arg1;
    ctx.PHome[2] = arg2;
    ctx.PHome[3] = normal;

    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<KCONTINUE_ARGUMENT>() as u64 + 15) & !15;
    let new_rsp = tf.Rsp.saturating_sub(frame_bytes) & !15;
    let cont_arg = KCONTINUE_ARGUMENT {
        ContinueType: KCONTINUE_APC,
        ContinueFlags: KCONTINUE_FLAG_TEST_ALERT,
        Reserved: [0; 2],
    };
    let ok = crate::mm::user::UserRange::new(new_rsp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(arg_dst) = frame_range.subrange(
                USER_FRAME_EXTRA_OFFSET as usize,
                size_of::<KCONTINUE_ARGUMENT>(),
            ) else {
                return false;
            };
            // SAFETY: `ctx` and `cont_arg` are fully initialized kernel stack values;
            // `ctx_dst` and `arg_dst` are validated user sub-ranges.
            unsafe {
                crate::mm::user::copy_to_user_raw(ctx_dst, (&raw const ctx).cast::<u8>()).is_ok()
                    && crate::mm::user::copy_to_user_raw(
                        arg_dst,
                        (&raw const cont_arg).cast::<u8>(),
                    )
                    .is_ok()
            }
        },
    );
    if !ok {
        crate::ps::user::request_terminate_current_process(STATUS_ACCESS_VIOLATION);
        return false;
    }
    tf.Rsp = new_rsp;
    tf.Rip = sysdll.ki_user_apc_dispatcher;
    tf.SegCs = USER_CODE64;
    tf.SegSs = USER_DATA;
    tf.EFlags = (tf.EFlags & !0x500) | 0x202;
    true
}

fn continue_with_context(
    rq: &capture::Requestor<'_>,
    ctx: &CONTEXT,
    test_alert: bool,
) -> Result<NTSTATUS, NTSTATUS> {
    // Reject non-canonical or kernel-space Rip/Rsp before mutating the trap
    // frame so Ring 0 `iretq` can never `#GP` with user GS active.
    if (ctx.ContextFlags & (CONTEXT_CONTROL & 0xFF)) != 0
        && (!is_valid_user_va(ctx.Rip) || !is_valid_user_va(ctx.Rsp))
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let me = thread::current();
    // SAFETY: active syscall trap and exception frames live on the current thread's kernel stack.
    let (tf_ptr, ef_ptr) = unsafe {
        (
            thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read(),
            thread::active_ef(),
        )
    };
    if tf_ptr == 0 || ef_ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: `tf_ptr` and `ef_ptr` are valid mutable frames belonging to this syscall.
    unsafe {
        let tf = &mut *core::ptr::with_exposed_provenance_mut::<KTRAP_FRAME>(tf_ptr as usize);
        let ef = &mut *core::ptr::with_exposed_provenance_mut::<KEXCEPTION_FRAME>(ef_ptr as usize);
        apply_context_to_trap(ctx, tf, ef);
    }
    if test_alert {
        let _ = crate::ke::apc::test_alert(rq);
    }
    thread::set_force_iret(true);
    Ok(STATUS_SUCCESS)
}

/// [`NtContinue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwcontinue):
/// restore the calling thread's user-mode `CONTEXT` and optionally test for alerts/user APCs.
pub fn continue_thread(
    rq: &capture::Requestor<'_>,
    context_record: capture::UserIn<'_, CONTEXT>,
    test_alert: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    if context_record.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ctx = context_record.read()?;
    continue_with_context(rq, &ctx, test_alert != 0)
}

/// `NtContinueEx`: Windows 10 extended `NtContinue` accepting either a boolean
/// (`0`/`1`) or a pointer to `KCONTINUE_ARGUMENT` as `continue_argument`.
pub fn continue_ex(
    rq: &capture::Requestor<'_>,
    context_record: capture::UserIn<'_, CONTEXT>,
    continue_argument: capture::UserInBuf<'_>,
) -> Result<NTSTATUS, NTSTATUS> {
    if context_record.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ctx = context_record.read()?;
    let test_alert = match continue_argument.addr() {
        0 => false,
        1 => true,
        _ => {
            let arg = continue_argument.read::<KCONTINUE_ARGUMENT>()?;
            (arg.ContinueFlags & KCONTINUE_FLAG_TEST_ALERT) != 0
                || arg.ContinueType == KCONTINUE_APC
        }
    };
    continue_with_context(rq, &ctx, test_alert)
}

/// `NtRaiseException`: raise a user-mode exception (`first_chance != 0` dispatches
/// to `KiUserExceptionDispatcher`; `first_chance == 0` terminates the process).
pub fn raise_exception(
    _rq: &capture::Requestor<'_>,
    exception_record: capture::UserIn<'_, EXCEPTION_RECORD>,
    context_record: capture::UserIn<'_, CONTEXT>,
    first_chance: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    if exception_record.is_null() || context_record.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let exc = exception_record.read()?;
    if crate::kd::trace_miss() {
        let pid = crate::ps::process::PsGetCurrentProcessId().addr();
        let tid = crate::ps::process::PsGetCurrentThreadId().addr();
        kprintln!(
            "user-raise: pid={pid} tid={tid} code={:#010x} addr={:#x} first_chance={first_chance}",
            exc.ExceptionCode,
            exc.ExceptionAddress.addr()
        );
    }
    let ctx = context_record.read()?;
    if first_chance == 0 {
        let pid = crate::ps::process::PsGetCurrentProcessId().addr();
        kprintln!(
            "user: unhandled exception {:#010x} at {:#x} in pid {pid}",
            exc.ExceptionCode,
            exc.ExceptionAddress.addr()
        );
        crate::ps::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(STATUS_SUCCESS);
    }
    let Some(sysdll) = current_sysdll() else {
        crate::ps::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(STATUS_SUCCESS);
    };
    let me = thread::current();
    // SAFETY: active syscall trap and exception frames live on the current thread's kernel stack.
    let (tf_ptr, ef_ptr) = unsafe {
        (
            thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read(),
            thread::active_ef(),
        )
    };
    if tf_ptr == 0 || ef_ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<EXCEPTION_RECORD>() as u64 + 15) & !15;
    let new_rsp = ctx.Rsp.saturating_sub(frame_bytes) & !15;
    let ok = crate::mm::user::UserRange::new(new_rsp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(exc_dst) = crate::mm::user::UserPtr::<EXCEPTION_RECORD>::from_u64(
                new_rsp + USER_FRAME_EXTRA_OFFSET,
            ) else {
                return false;
            };
            // SAFETY: `ctx` is a fully initialized kernel `CONTEXT`; `ctx_dst` is validated.
            unsafe { crate::mm::user::copy_to_user_raw(ctx_dst, (&raw const ctx).cast::<u8>()) }
                .is_ok()
                && crate::mm::user::write_pod_user(exc_dst, &exc).is_ok()
        },
    );
    if !ok {
        crate::ps::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(STATUS_SUCCESS);
    }
    // SAFETY: `tf_ptr` and `ef_ptr` are valid mutable frames belonging to this syscall.
    unsafe {
        let tf = &mut *core::ptr::with_exposed_provenance_mut::<KTRAP_FRAME>(tf_ptr as usize);
        let ef = &mut *core::ptr::with_exposed_provenance_mut::<KEXCEPTION_FRAME>(ef_ptr as usize);
        apply_context_to_trap(&ctx, tf, ef);
        tf.Rip = sysdll.ki_user_exception_dispatcher;
        tf.Rsp = new_rsp;
        tf.SegCs = USER_CODE64;
        tf.SegSs = USER_DATA;
        tf.EFlags = (tf.EFlags & !0x500) | 0x202;
    }
    thread::set_force_iret(true);
    Ok(STATUS_SUCCESS)
}

/// Optional synthetic `KiUserCallbackDispatcher` address used ONLY by
/// `process::create_minimal` kernel self-tests that have no mapped `ntdll.dll`.
static TEST_CALLBACK_DISPATCHER: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "selftest")]
/// Set or clear the fallback callback dispatcher VA for minimal self-test processes.
pub fn set_test_callback_dispatcher(va: u64) {
    TEST_CALLBACK_DISPATCHER.store(va, Ordering::Release);
}

/// Maximum nested `KeUserModeCallback` depth (matches Windows 10's `cmp al, 0x1f; ja`).
const MAX_CALLBACK_NESTING: u8 = 32;

/// Chained kernel callback frame living on the thread's kernel stack during an
/// active `KeUserModeCallback`.
#[repr(C)]
struct CallbackFrame {
    /// Kernel `RSP` saved by `nk_call_user_mode` (must stay at offset 0).
    saved_rsp: u64,
    /// Previous `CallbackFrame` on this thread's stack, or null.
    prev: *mut CallbackFrame,
    /// Saved `KTHREAD.TrapFrame` of the syscall that invoked `KeUserModeCallback`.
    saved_tf: u64,
    /// Saved `active_ef` of the syscall that invoked `KeUserModeCallback`.
    saved_ef: u64,
    /// Saved `PreviousMode` at the time of `KeUserModeCallback`.
    saved_prev_mode: i8,
    _pad: [u8; 7],
    /// Output buffer pointer returned by `NtCallbackReturn`.
    out_buffer: *mut c_void,
    /// Output byte length returned by `NtCallbackReturn`.
    out_length: u32,
    _pad2: u32,
}

/// Windows 10 x64 `UCALLOUT_FRAME` pushed on the user stack for `KiUserCallbackDispatcher`.
#[repr(C)]
struct UCalloutFrame {
    home: [u64; 4],
    buffer: u64,
    length: u32,
    api_number: u32,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
}

const _: () = {
    assert!(size_of::<UCalloutFrame>() == 0x58);
    assert!(offset_of!(UCalloutFrame, buffer) == 0x20);
    assert!(offset_of!(UCalloutFrame, length) == 0x28);
    assert!(offset_of!(UCalloutFrame, api_number) == 0x2C);
    assert!(offset_of!(UCalloutFrame, rip) == 0x30);
    assert!(offset_of!(UCalloutFrame, rsp) == 0x48);
};

/// [`KeUserModeCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// synchronously invoke Ring 3 callback `PEB->KernelCallbackTable[api_number]`
/// via `ntdll!KiUserCallbackDispatcher` and resume when user mode calls
/// `NtCallbackReturn`.
///
/// # Safety
/// `input_buffer` must be readable for `input_length` bytes when `input_length > 0`;
/// `output_buffer` and `output_length` must be valid writable kernel pointers.
pub unsafe extern "C" fn KeUserModeCallback(
    api_number: u32,
    input_buffer: *const c_void,
    input_length: u32,
    output_buffer: *mut *mut c_void,
    output_length: *mut u32,
) -> NTSTATUS {
    if output_buffer.is_null() || output_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if input_length > 0 && input_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if crate::ke::irql::current() != crate::ke::irql::PASSIVE_LEVEL {
        return STATUS_INVALID_PARAMETER;
    }
    let me = thread::current();
    // SAFETY: `me` is the running thread; read its APC-disable and nesting counters.
    let (apc_disable, nesting, tf_ptr, ef_ptr) = unsafe {
        let combined = thread::object_field::<u32>(me, thread_layout::KERNEL_APC_DISABLE).read();
        let nest = thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).read();
        let tf = thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read();
        (combined, nest, tf, thread::active_ef())
    };
    if apc_disable != 0 || tf_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if nesting >= MAX_CALLBACK_NESTING {
        return STATUS_STACK_OVERFLOW;
    }

    let dispatcher = if let Some(sysdll) = current_sysdll() {
        sysdll.ki_user_callback_dispatcher
    } else {
        TEST_CALLBACK_DISPATCHER.load(Ordering::Acquire)
    };
    if dispatcher == 0 || !is_valid_user_va(dispatcher) {
        return STATUS_INVALID_PARAMETER;
    }

    // Use a raw pointer to the active syscall trap frame (never `&mut KTRAP_FRAME`)
    // because `syscall_dispatch` remains suspended on this thread's kernel stack
    // across `KeUserModeCallback` / `NtCallbackReturn`.
    let tf: *mut KTRAP_FRAME = core::ptr::with_exposed_provenance_mut(tf_ptr as usize);
    // SAFETY: `tf` points to the live `KTRAP_FRAME` on this thread's kernel stack.
    let (old_user_rsp, tf_rip, tf_eflags) = unsafe { ((*tf).Rsp, (*tf).Rip, (*tf).EFlags) };
    let aligned_in = (u64::from(input_length) + 15) & !15;
    let frame_bytes = aligned_in + size_of::<UCalloutFrame>() as u64;
    let Some(raw_rsp) = old_user_rsp.checked_sub(frame_bytes) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let new_rsp = raw_rsp & !15;
    let Some(frame_range) = crate::mm::user::UserRange::new(new_rsp as usize, frame_bytes as usize)
    else {
        return STATUS_ACCESS_VIOLATION;
    };

    // Touch user stack pages top-down across `[new_rsp, new_rsp + frame_bytes)`
    // so any `PAGE_GUARD` stack expansion fires in strict descending order
    // (never touching `old_user_rsp` itself, which may sit at an unmapped top boundary).
    let top_page = (new_rsp + frame_bytes - 1) & !0xFFF;
    let bot_page = new_rsp & !0xFFF;
    let mut page = top_page;
    loop {
        let mut probe_byte = [0u8; 1];
        let probe_addr = page.max(new_rsp);
        let Some(probe_range) = frame_range.subrange((probe_addr - new_rsp) as usize, 1) else {
            return STATUS_ACCESS_VIOLATION;
        };
        if crate::mm::user::copy_from_user(&mut probe_byte, probe_range).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
        if page == bot_page {
            break;
        }
        page -= 0x1000;
    }

    let user_buf = new_rsp + size_of::<UCalloutFrame>() as u64;
    if input_length > 0 {
        let Some(buf_dst) = frame_range.subrange(size_of::<UCalloutFrame>(), input_length as usize)
        else {
            return STATUS_ACCESS_VIOLATION;
        };
        // SAFETY: `input_buffer` is readable for `input_length` bytes per contract;
        // `buf_dst` is a validated user sub-range.
        if unsafe { crate::mm::user::copy_to_user_raw(buf_dst, input_buffer.cast::<u8>()) }.is_err()
        {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    let uframe = UCalloutFrame {
        home: [0; 4],
        buffer: user_buf,
        length: input_length,
        api_number,
        rip: tf_rip,
        cs: u64::from(USER_CODE64),
        eflags: u64::from(tf_eflags & USER_EFLAGS_MASK) | 0x202,
        rsp: old_user_rsp,
        ss: u64::from(USER_DATA),
    };
    let Some(uframe_dst) = frame_range.subrange(0, size_of::<UCalloutFrame>()) else {
        return STATUS_ACCESS_VIOLATION;
    };
    // SAFETY: `uframe` is fully initialized with no padding; `uframe_dst` is validated.
    if unsafe { crate::mm::user::copy_to_user_raw(uframe_dst, (&raw const uframe).cast::<u8>()) }
        .is_err()
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let Some(cb_stack) = crate::mm::stack::alloc() else {
        return STATUS_STACK_OVERFLOW;
    };

    let mut kframe = CallbackFrame {
        saved_rsp: 0,
        prev: thread::callback_frame().cast::<CallbackFrame>(),
        saved_tf: tf_ptr,
        saved_ef: ef_ptr,
        saved_prev_mode: thread::ExGetPreviousMode(),
        _pad: [0; 7],
        out_buffer: core::ptr::null_mut(),
        out_length: 0,
        _pad2: 0,
    };

    // Push a fresh 32 KiB kernel stack segment so nested syscalls/traps during
    // this callback run with a full kernel stack and guard page, then publish
    // the new user RSP on the outer trap frame and link `kframe`.
    // SAFETY: `cb_stack` is freshly allocated and exclusively owned by `me`;
    // `tf` and `kframe` stay pinned on this outer stack until `NtCallbackReturn`.
    unsafe {
        if let Err(seg) = thread::push_segment(cb_stack) {
            crate::mm::stack::free(seg);
            return STATUS_STACK_OVERFLOW;
        }
        (*tf).Rsp = new_rsp;
        thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).write(nesting + 1);
        thread::set_callback_frame((&raw mut kframe).cast::<u8>());
    }

    // Suspend this kernel frame and jump to Ring 3 `KiUserCallbackDispatcher`.
    // Resumes right here on our outer stack when Ring 3 invokes `NtCallbackReturn`.
    // SAFETY: `kframe` is pinned on our stack; `dispatcher` and `new_rsp` are validated user VAs.
    let status = unsafe { nk_call_user_mode(&raw mut kframe, dispatcher, new_rsp) };

    // Pop and free the callback kernel stack segment (restoring our outer stack
    // as `TSS.RSP0` / `GS_KERNEL_RSP0`), restore the outer user RSP, and deliver outputs.
    // SAFETY: `nk_call_user_mode` switched RSP back onto our outer stack; `tf`,
    // `output_buffer`, and `output_length` are live and writable per contract.
    unsafe {
        thread::pop_segment(false);
        (*tf).Rsp = old_user_rsp;
        output_buffer.write(kframe.out_buffer);
        output_length.write(kframe.out_length);
    }
    status
}

/// Unlink the innermost active [`CallbackFrame`] on `me` with interrupts
/// disabled (`cli`) and restore the suspended outer kernel frame's thread
/// state (`CALLBACK_NESTING_LEVEL`, `callback_frame`, `TRAP_FRAME`,
/// `active_ef`, `previous_mode`).
///
/// Leaves interrupts disabled so the caller can return disposition `2` to
/// `nk_syscall_entry` / `nk_trap_common`, which jumps to `nk_callback_return`
/// (which re-enables interrupts via `sti; ret`).
///
/// # Safety
/// Must be called on the running thread `me` at an assembly-return boundary
/// (all inner Rust frames above `nk_syscall_entry` / `nk_trap_common` must
/// return immediately with disposition `2` and never execute `sti` first).
unsafe fn pop_callback_frame_cli(me: *mut thread::Thread) -> Option<u64> {
    let frame_ptr = thread::callback_frame().cast::<CallbackFrame>();
    if frame_ptr.is_null() {
        return None;
    }
    // SAFETY: `frame_ptr` points to the live `CallbackFrame` on this thread's
    // kernel stack; restore all thread state with interrupts disabled (`cli`).
    unsafe {
        let saved_rsp = (*frame_ptr).saved_rsp;
        let prev = (*frame_ptr).prev;
        let saved_tf = (*frame_ptr).saved_tf;
        let saved_ef = (*frame_ptr).saved_ef;
        let saved_prev_mode = (*frame_ptr).saved_prev_mode;

        core::arch::asm!("cli", options(nostack));
        let nest = thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).read();
        thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL)
            .write(nest.saturating_sub(1));
        thread::set_callback_frame(prev.cast::<u8>());
        thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(saved_tf);
        thread::swap_active_ef(saved_ef);
        thread::set_previous_mode(saved_prev_mode);
        Some(saved_rsp)
    }
}

/// Complete a terminating user-mode hardware trap or interrupt cleanly.
///
/// If a `KeUserModeCallback` frame is active on the current thread, pops that
/// frame with interrupts disabled, places `(saved_rsp, STATUS_THREAD_IS_TERMINATING)`
/// into `frame.rcx`/`frame.rdx`, and returns `2` so `nk_trap_common` transfers
/// directly to `nk_callback_return` once `trap_handler` has returned.
/// Otherwise notifies thread exit and calls `thread::exit()`.
pub fn finish_user_trap_exit(frame: &mut Frame) -> u8 {
    let me = thread::current();
    // SAFETY: called at the end of `trap_handler` for a Ring 3 trap; if a
    // callback frame is active we return `2` straight to `nk_trap_common`.
    if let Some(saved_rsp) = unsafe { pop_callback_frame_cli(me) } {
        frame.rcx = saved_rsp;
        frame.rdx = u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING as u32);
        return 2;
    }
    super::enable_interrupts();
    // SAFETY: `me` is the running thread at `PASSIVE_LEVEL` with no active
    // callback frames or live NK guards.
    let st = unsafe { thread::exit_status(me) };
    crate::ps::user::notify_thread_exit(st);
    // SAFETY: as above.
    unsafe { thread::exit() }
}

/// Mark the current process terminated with `status` and either unwind an
/// active `KeUserModeCallback` (returning `2`) or exit the thread cleanly.
pub fn terminate_user_trap(frame: &mut Frame, status: NTSTATUS) -> u8 {
    super::enable_interrupts();
    crate::ps::user::request_terminate_current_process(status);
    finish_user_trap_exit(frame)
}

/// [`NtCallbackReturn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// complete the innermost active [`KeUserModeCallback`] on the current thread
/// and resume the suspended kernel call stack with `(output_buffer, output_length, status)`.
///
/// Records outputs in the active `CallbackFrame` and marks the callback return
/// pending on `Thread`; the actual stack switch via `nk_callback_return` runs
/// in `nk_syscall_entry` only after `svc::dispatch`, `seh::system_service`, and
/// `syscall_dispatch` have returned cleanly.
///
/// # Safety
/// Must only be invoked via NT system service slot 5 from Ring 3.
pub unsafe extern "C" fn NtCallbackReturn(
    output_buffer: *mut c_void,
    output_length: u32,
    status: NTSTATUS,
) -> NTSTATUS {
    let frame_ptr = thread::callback_frame().cast::<CallbackFrame>();
    if frame_ptr.is_null() {
        return STATUS_NO_CALLBACK_ACTIVE;
    }
    // SAFETY: `frame_ptr` points to the live `CallbackFrame` on this thread's
    // kernel stack; only this running thread reads or writes its output slots.
    unsafe {
        (*frame_ptr).out_buffer = output_buffer;
        (*frame_ptr).out_length = output_length;
    }
    thread::set_pending_callback_return(status);
    status
}

const _: () = assert!(
    4 + crate::svc::MAX_SERVICE_STACK_ARGS <= MAX_SYSCALL_ARGS,
    "NT service stack_args exceeds MAX_SYSCALL_ARGS - 4"
);

/// C-ABI system-call dispatcher invoked from `nk_syscall_entry`.
/// Returns `0` for fast `sysretq`, or `1` to return via full `iretq`.
///
/// Takes raw `*mut KTRAP_FRAME` / `*mut KEXCEPTION_FRAME` (not `&mut`) so
/// `KeUserModeCallback` / `NtContinue` / `NtRaiseException` can access the
/// live frame via `KTHREAD.TrapFrame` without violating Rust aliasing rules.
extern "C" fn syscall_dispatch(tf: *mut KTRAP_FRAME, ef: *mut KEXCEPTION_FRAME) -> u8 {
    // SAFETY: `tf` and `ef` point to the live stack frames allocated by `nk_syscall_entry`.
    let (nr, arg0, arg1, arg2, arg3, user_rsp) = unsafe {
        (
            (*tf).Rax as u32,
            (*tf).Rcx,
            (*tf).Rdx,
            (*tf).R8,
            (*tf).R9,
            (*tf).Rsp,
        )
    };
    let me = thread::current();
    // SAFETY: `me` is the running thread; save and update its syscall metadata
    // and trap/exception frame pointers around service dispatch.
    let (old_tf, old_ef, old_mode) = unsafe {
        let tf_slot = thread::object_field::<u64>(me, thread_layout::TRAP_FRAME);
        let old_tf = tf_slot.read();
        tf_slot.write(tf.addr() as u64);
        let old_ef = thread::swap_active_ef(ef.addr() as u64);
        thread::object_field::<u32>(me, thread_layout::SYSTEM_CALL_NUMBER).write(nr);
        thread::object_field::<u64>(me, thread_layout::FIRST_ARGUMENT).write(arg0);
        let old_mode = thread::set_previous_mode(USER_MODE);
        (old_tf, old_ef, old_mode)
    };

    let table_id = (nr >> 12) & 0x3;
    let ret_rax: u64 = if table_id == 0 {
        let status: NTSTATUS = match svc::meta(nr) {
            None => STATUS_INVALID_SYSTEM_SERVICE,
            Some(meta) => {
                let mut args = [0usize; MAX_SYSCALL_ARGS];
                args[0] = arg0 as usize;
                args[1] = arg1 as usize;
                args[2] = arg2 as usize;
                args[3] = arg3 as usize;
                let mut copy_ok = true;
                if meta.stack_args > 0 {
                    let count = usize::from(meta.stack_args);
                    let bytes = count * 8;
                    let user_src = user_rsp.wrapping_add(0x28);
                    let src_range = (count <= MAX_SYSCALL_ARGS - 4)
                        .then(|| crate::mm::user::UserRange::new(user_src as usize, bytes))
                        .flatten();
                    match src_range {
                        None => copy_ok = false,
                        Some(range) => {
                            // SAFETY: `count <= MAX_SYSCALL_ARGS - 4` guarantees `args[4..]`
                            // has room for `bytes` bytes; `range` is validated.
                            if unsafe {
                                crate::mm::user::copy_from_user_raw(
                                    (&raw mut args[4]).cast::<u8>(),
                                    range,
                                )
                            }
                            .is_err()
                            {
                                copy_ok = false;
                            }
                        }
                    }
                }
                if !copy_ok {
                    STATUS_ACCESS_VIOLATION
                } else {
                    // SAFETY: `PreviousMode` is `UserMode` and all arguments are
                    // captured/copied per the NT service contract; `system_service`
                    // installs the SEH boundary so unhandled kernel exceptions
                    // stop with `SYSTEM_SERVICE_EXCEPTION`.
                    let st = crate::ke::seh::system_service(|| unsafe { svc::dispatch(nr, &args) });
                    if crate::kd::trace_svc() {
                        kprintln!(
                            "svc: #{nr} {}({:#x}, {:#x}, {:#x}, {:#x}) -> {st:#010x}",
                            meta.name,
                            args[0],
                            args[1],
                            args[2],
                            args[3]
                        );
                    }
                    st
                }
            }
        };
        u64::from(status as u32)
    } else if table_id == 1 {
        match svc::shadow::lookup_shadow(nr) {
            None => u64::from(STATUS_INVALID_SYSTEM_SERVICE as u32),
            Some(call) => {
                let stack_args = call.stack_args();
                let mut args = [0usize; MAX_SYSCALL_ARGS];
                args[0] = arg0 as usize;
                args[1] = arg1 as usize;
                args[2] = arg2 as usize;
                args[3] = arg3 as usize;
                let mut copy_ok = true;
                if stack_args > 0 {
                    let count = usize::from(stack_args);
                    let bytes = count * 8;
                    let user_src = user_rsp.wrapping_add(0x28);
                    let src_range = (count <= MAX_SYSCALL_ARGS - 4)
                        .then(|| crate::mm::user::UserRange::new(user_src as usize, bytes))
                        .flatten();
                    match src_range {
                        None => copy_ok = false,
                        Some(range) => {
                            // SAFETY: `count <= MAX_SYSCALL_ARGS - 4` guarantees `args[4..]`
                            // has room for `bytes` bytes; `range` is validated.
                            if unsafe {
                                crate::mm::user::copy_from_user_raw(
                                    (&raw mut args[4]).cast::<u8>(),
                                    range,
                                )
                            }
                            .is_err()
                            {
                                copy_ok = false;
                            }
                        }
                    }
                }
                if !copy_ok {
                    drop(call);
                    u64::from(STATUS_ACCESS_VIOLATION as u32)
                } else {
                    // SAFETY: `PreviousMode` is `UserMode`, arguments are copied,
                    // and `call` pins the single `ShadowTable` snapshot through return.
                    let ret = unsafe { call.invoke(nr, &args) };
                    if crate::kd::trace_svc() {
                        kprintln!(
                            "w32svc: #{nr:#x}({:#x}, {:#x}, {:#x}, {:#x}) -> {ret:#x}",
                            args[0],
                            args[1],
                            args[2],
                            args[3]
                        );
                    }
                    ret as u64
                }
            }
        }
    } else {
        u64::from(STATUS_INVALID_SYSTEM_SERVICE as u32)
    };

    // `NtCallbackReturn` path: all inner Rust frames (`svc::dispatch`,
    // `seh::system_service`) have returned cleanly. Unlink the `CallbackFrame`
    // with interrupts disabled and return disposition `2` to `nk_syscall_entry`.
    if let Some(cb_status) = thread::take_pending_callback_return() {
        // SAFETY: returning `2` transfers directly to `nk_callback_return` in
        // `nk_syscall_entry` with interrupts disabled.
        if let Some(saved_rsp) = unsafe { pop_callback_frame_cli(me) } {
            // SAFETY: `tf` is live on `nk_syscall_entry`'s stack.
            unsafe {
                (*tf).Rcx = saved_rsp;
                (*tf).Rdx = u64::from(cb_status as u32);
            }
            return 2;
        }
    }

    let mut force_iret = thread::take_force_iret();
    // SAFETY: `me` is the live current `Thread`.
    if !unsafe { thread::is_terminating(me) } {
        if !force_iret {
            // SAFETY: `tf` is live on `nk_syscall_entry`'s stack and no nested
            // callback/syscall is active now.
            unsafe { (*tf).Rax = ret_rax };
        }
        // SAFETY: `tf` and `ef` are exclusively ours after service dispatch returned.
        if crate::ke::apc::user_pending() && unsafe { deliver_user_apc(&mut *tf, &mut *ef) } {
            force_iret = true;
        }
    }

    // If this syscall requested self-termination or another thread marked us
    // terminating while it ran, unwind any active `KeUserModeCallback` first
    // so suspended outer kernel frames run all their destructors,
    // then exit cleanly once `callback_frame()` is null.
    // SAFETY: `me` is the running thread at `PASSIVE_LEVEL` with no locks held.
    if unsafe { thread::is_terminating(me) } {
        // SAFETY: if a callback is active we return `2` straight to `nk_syscall_entry`.
        if let Some(saved_rsp) = unsafe { pop_callback_frame_cli(me) } {
            // SAFETY: `tf` is live on `nk_syscall_entry`'s stack.
            unsafe {
                (*tf).Rcx = saved_rsp;
                (*tf).Rdx = u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING as u32);
            }
            return 2;
        }
        // SAFETY: restore prior mode and frame pointers before exiting.
        unsafe {
            thread::set_previous_mode(if old_mode == USER_MODE {
                KERNEL_MODE
            } else {
                old_mode
            });
            thread::swap_active_ef(old_ef);
            thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(old_tf);
        }
        // SAFETY: `me` is the running thread with zero live guards or callbacks.
        let exit_st = unsafe { thread::exit_status(me) };
        crate::ps::user::notify_thread_exit(exit_st);
        // SAFETY: all syscall guards and SEH frames have unwound and no callback is active.
        unsafe { thread::exit() };
    }

    // SAFETY: `me` is still the running thread; restore prior mode and frame pointers.
    unsafe {
        thread::set_previous_mode(if old_mode == USER_MODE {
            KERNEL_MODE
        } else {
            old_mode
        });
        thread::swap_active_ef(old_ef);
        thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(old_tf);
    }
    u8::from(force_iret)
}

/// Classify a Ring 3 `#GP` as `STATUS_PRIVILEGED_INSTRUCTION` if the faulting
/// opcode is a privileged instruction, else `STATUS_ACCESS_VIOLATION`.
pub fn gp_exception_code(rip: u64) -> u32 {
    let mut bytes = [0u8; 2];
    let Some(range) = crate::mm::user::UserRange::new(rip as usize, bytes.len()) else {
        return STATUS_ACCESS_VIOLATION as u32;
    };
    if crate::mm::user::copy_from_user(&mut bytes, range).is_err() {
        return STATUS_ACCESS_VIOLATION as u32;
    }
    let privileged = matches!(
        bytes[0],
        0xFA // cli
            | 0xFB // sti
            | 0xF4 // hlt
            | 0xE4..=0xE7 // in/out imm8
            | 0xEC..=0xEF // in/out dx
            | 0x6C..=0x6F // ins/outs
    ) || (bytes[0] == 0x0F
        && matches!(
            bytes[1],
            0x00 | 0x01 // sldt/ltr/lgdt/lidt/swapgs
                | 0x06 // clts
                | 0x08 | 0x09 // invd/wbinvd
                | 0x20
                ..=0x23 // mov cr*/dr*
                | 0x30 | 0x32 | 0x33 // wrmsr/rdmsr/rdpmc
        ));
    if privileged {
        STATUS_PRIVILEGED_INSTRUCTION as u32
    } else {
        STATUS_ACCESS_VIOLATION as u32
    }
}

/// Test observer for Ring 3 isolation self-tests (`selftest::user`).
static OBSERVER_ARMED: AtomicBool = AtomicBool::new(false);
static OBSERVER_CODE: AtomicU32 = AtomicU32::new(0);
static OBSERVER_RIP: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO0: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO1: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "selftest")]
/// Arm or disarm the Ring 3 exception observer used by `user.stub`.
pub fn set_exception_observer(armed: bool) {
    if armed {
        OBSERVER_CODE.store(0, Ordering::Relaxed);
        OBSERVER_RIP.store(0, Ordering::Relaxed);
        OBSERVER_INFO0.store(0, Ordering::Relaxed);
        OBSERVER_INFO1.store(0, Ordering::Relaxed);
    }
    OBSERVER_ARMED.store(armed, Ordering::Release);
}

#[cfg(feature = "selftest")]
/// Last user-mode exception recorded while the observer was armed:
/// `(code, rip, info0, info1)`.
pub fn observed_exception() -> (u32, u64, u64, u64) {
    (
        OBSERVER_CODE.load(Ordering::Acquire),
        OBSERVER_RIP.load(Ordering::Acquire),
        OBSERVER_INFO0.load(Ordering::Acquire),
        OBSERVER_INFO1.load(Ordering::Acquire),
    )
}

/// Record a Ring 3 exception for the `user.stub` selftest observer and exit the thread.
fn exit_observer(code: u32, rip: u64, info0: u64, info1: u64) -> ! {
    OBSERVER_CODE.store(code, Ordering::Relaxed);
    OBSERVER_RIP.store(rip, Ordering::Relaxed);
    OBSERVER_INFO0.store(info0, Ordering::Relaxed);
    OBSERVER_INFO1.store(info1, Ordering::Relaxed);
    OBSERVER_ARMED.store(false, Ordering::Release);
    super::enable_interrupts();
    // SAFETY: selftest observer thread holds no NK guards or callbacks.
    unsafe { thread::exit() }
}

/// Dispatch a Ring 3 hardware exception to `ntdll!KiUserExceptionDispatcher`
/// (or report to the `user.stub` observer when armed).
/// Returns `0` for normal `iretq` return, or `2` to unwind an active
/// `KeUserModeCallback` via `nk_callback_return`.
pub fn handle_user_exception(frame: &mut Frame, code: u32, parameters: &[u64]) -> u8 {
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        exit_observer(
            code,
            frame.rip,
            parameters.first().copied().unwrap_or(0),
            parameters.get(1).copied().unwrap_or(0),
        );
    }
    let Some(sysdll) = current_sysdll() else {
        return terminate_user_trap(frame, code as NTSTATUS);
    };
    let ctx = trap::context_of(frame);
    let mut exc = EXCEPTION_RECORD {
        ExceptionCode: code,
        ExceptionFlags: 0,
        ExceptionRecord: core::ptr::null_mut(),
        ExceptionAddress: core::ptr::with_exposed_provenance_mut(frame.rip as usize),
        NumberParameters: parameters.len().min(15) as u32,
        __unusedAlignment: 0,
        ExceptionInformation: [0; 15],
    };
    for (dst, &src) in exc.ExceptionInformation.iter_mut().zip(parameters.iter()) {
        *dst = src;
    }
    // Re-enable interrupts so user stack demand/guard-page faults can resolve cleanly.
    super::enable_interrupts();
    if crate::kd::trace_miss() {
        let pid = crate::ps::process::PsGetCurrentProcessId().addr();
        let tid = crate::ps::process::PsGetCurrentThreadId().addr();
        let info0 = parameters.first().copied().unwrap_or(0);
        let info1 = parameters.get(1).copied().unwrap_or(0);
        let mut mod_off = 0u64;
        let mut mod_buf = [0u8; 64];
        let mut mod_len = 0usize;
        let cur_proc = crate::ps::process::IoGetCurrentProcess();
        // SAFETY: `cur_proc` is the live current `EPROCESS`.
        if let Some(space) = unsafe { crate::ps::process::address_space(cur_proc) } {
            // Keep the address-space read lock held across `mapped_filename`
            // so a concurrent `NtUnmapViewOfSection` cannot drop the VAD's
            // section reference while we inspect it.
            let inner = space.read();
            if let Some(&vad) = inner.vads.find_containing(frame.rip) {
                mod_off = frame.rip.saturating_sub(vad.start);
                if let Some(wname) = crate::mm::view::mapped_filename(&inner, vad) {
                    let start = wname
                        .iter()
                        .rposition(|&c| c == u16::from(b'\\'))
                        .map_or(0, |i| i + 1);
                    for &u in &wname[start..] {
                        if mod_len >= mod_buf.len() {
                            break;
                        }
                        mod_buf[mod_len] = if u < 0x80 { u as u8 } else { b'?' };
                        mod_len += 1;
                    }
                }
            }
        }
        let mname = core::str::from_utf8(&mod_buf[..mod_len]).unwrap_or("");
        kprintln!(
            "user-exc: pid={pid} tid={tid} code={code:#010x} rip={:#x} ({mname}+{mod_off:#x}) rsp={:#x} rax={:#x} rcx={:#x} rdx={:#x} info0={info0:#x} info1={info1:#x}",
            frame.rip,
            frame.rsp,
            frame.rax,
            frame.rcx,
            frame.rdx
        );
    }
    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<EXCEPTION_RECORD>() as u64 + 15) & !15;
    let new_rsp = frame.rsp.saturating_sub(frame_bytes) & !15;
    let ok = crate::mm::user::UserRange::new(new_rsp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(exc_dst) = crate::mm::user::UserPtr::<EXCEPTION_RECORD>::from_u64(
                new_rsp + USER_FRAME_EXTRA_OFFSET,
            ) else {
                return false;
            };
            // SAFETY: `ctx` is a fully initialized kernel `CONTEXT`; `ctx_dst` is validated.
            unsafe { crate::mm::user::copy_to_user_raw(ctx_dst, (&raw const ctx).cast::<u8>()) }
                .is_ok()
                && crate::mm::user::write_pod_user(exc_dst, &exc).is_ok()
        },
    );
    if !ok {
        kprintln!(
            "user: exception {code:#010x} at {:#x} could not push user stack frame",
            frame.rip
        );
        return terminate_user_trap(frame, code as NTSTATUS);
    }
    frame.rip = sysdll.ki_user_exception_dispatcher;
    frame.cs = u64::from(USER_CODE64);
    frame.rsp = new_rsp;
    frame.ss = u64::from(USER_DATA);
    frame.rflags = (frame.rflags & !0x500) | 0x202;
    frame.mxcsr = 0x1F80;
    super::disable_interrupts();
    0
}

/// Deliver a pending user-mode APC when returning from a hardware interrupt to
/// Ring 3, matching ARM64 (`arch/aarch64/trap.rs`) and Windows.
pub fn deliver_user_apc_from_trap(frame: &mut Frame) -> bool {
    let Some(sysdll) = current_sysdll() else {
        return false;
    };
    let Some((normal, ctx_arg, arg1, arg2)) = crate::ke::apc::pop_user_apc() else {
        return false;
    };
    let mut ctx = trap::context_of(frame);
    ctx.PHome[0] = ctx_arg;
    ctx.PHome[1] = arg1;
    ctx.PHome[2] = arg2;
    ctx.PHome[3] = normal;

    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<KCONTINUE_ARGUMENT>() as u64 + 15) & !15;
    let new_rsp = frame.rsp.saturating_sub(frame_bytes) & !15;
    let cont_arg = KCONTINUE_ARGUMENT {
        ContinueType: KCONTINUE_APC,
        ContinueFlags: KCONTINUE_FLAG_TEST_ALERT,
        Reserved: [0; 2],
    };
    let ok = crate::mm::user::UserRange::new(new_rsp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(arg_dst) = frame_range.subrange(
                USER_FRAME_EXTRA_OFFSET as usize,
                size_of::<KCONTINUE_ARGUMENT>(),
            ) else {
                return false;
            };
            // SAFETY: `ctx` and `cont_arg` are fully initialized kernel stack values;
            // `ctx_dst` and `arg_dst` are validated user sub-ranges.
            unsafe {
                crate::mm::user::copy_to_user_raw(ctx_dst, (&raw const ctx).cast::<u8>()).is_ok()
                    && crate::mm::user::copy_to_user_raw(
                        arg_dst,
                        (&raw const cont_arg).cast::<u8>(),
                    )
                    .is_ok()
            }
        },
    );
    if !ok {
        crate::ps::user::request_terminate_current_process(STATUS_ACCESS_VIOLATION);
        return false;
    }
    frame.rip = sysdll.ki_user_apc_dispatcher;
    frame.cs = u64::from(USER_CODE64);
    frame.rsp = new_rsp;
    frame.ss = u64::from(USER_DATA);
    frame.rflags = (frame.rflags & !0x500) | 0x202;
    frame.mxcsr = 0x1F80;
    true
}

/// Handle a Ring 3 `__fastfail` (`int 0x29`, reason code in `frame.rcx`).
///
/// Windows treats `__fastfail` as non-continuable and bypasses user-mode SEH,
/// immediately terminating the faulting process with `STATUS_STACK_BUFFER_OVERRUN`.
pub fn handle_user_fast_fail(frame: &mut Frame) -> u8 {
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        exit_observer(STATUS_STACK_BUFFER_OVERRUN, frame.rip, frame.rcx, 0);
    }
    super::enable_interrupts();
    kprintln!(
        "user: __fastfail(int 0x29) rip={:#x} code={:#x} rsp={:#x}",
        frame.rip,
        frame.rcx,
        frame.rsp
    );
    terminate_user_trap(frame, STATUS_STACK_BUFFER_OVERRUN as NTSTATUS)
}
