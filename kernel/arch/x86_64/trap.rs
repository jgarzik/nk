//! Exceptions and interrupts: entry stubs, the IDT, and the handler.
//!
//! Every vector funnels into one handler with a full register frame. A
//! fault that Windows turns into an exception (an access violation on a
//! user address, a divide error, an illegal instruction, a breakpoint
//! with no debugger, a general protection fault) is handed to the
//! exception dispatcher with the interrupted code's `CONTEXT`, and the
//! code is resumed with whatever a handler made of it. The rest are
//! fatal: a bugcheck with a register dump.

use super::seh::{self, Context};
use super::unwind::Regs;
use crate::kcore::suspend;
use core::arch::global_asm;
use core::cell::UnsafeCell;
use nk_ntabi::seh::x64::{CONTEXT_FULL, CONTEXT_SEGMENTS};

#[cfg(all(target_os = "uefi", target_feature = "sse"))]
compile_error!("kernel x86-64 SEH XMM6..XMM15 capture/restore requires soft-float on uefi");

/// Registers saved by the entry stub, lowest address first.
///
/// Kernel code that an interrupt goes on to run (a driver's DPC, say) may
/// use XMM0-XMM5 and MXCSR freely, so the interrupted code would otherwise
/// find them changed. XMM6-XMM15 every function preserves, under the calling
/// convention; they are here so that a thread's whole user-mode context can
/// be read and changed while the thread is in the kernel.
#[repr(C)]
pub(crate) struct Frame {
    pub xmm: [[u64; 2]; 16],
    /// MXCSR of the interrupted code, in the low 32 bits.
    pub mxcsr: u64,
    /// Scratch: the stub loads the kernel's MXCSR from here.
    scratch: u64,
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub rbp: u64,
    /// The return address into the vector's entry stub: where a stack
    /// walk goes on from, and what names the vector.
    stub: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const DIVIDE_ERROR: u64 = 0;
const DEBUG: u64 = 1;
const NMI: u64 = 2;
const BREAKPOINT: u64 = 3;
const OVERFLOW: u64 = 4;
const BOUND_RANGE: u64 = 5;
const INVALID_OPCODE: u64 = 6;
const DEVICE_NOT_AVAILABLE: u64 = 7;
const DOUBLE_FAULT: u64 = 8;
const SEGMENT_NOT_PRESENT: u64 = 11;
const STACK_SEGMENT: u64 = 12;
const GENERAL_PROTECTION: u64 = 13;
const PAGE_FAULT: u64 = 14;
const X87_FP: u64 = 16;
const ALIGNMENT_CHECK: u64 = 17;
const MACHINE_CHECK: u64 = 18;
const SIMD_FP: u64 = 19;
/// `int 0x29`: `__fastfail`, how MSVC-built code reports fatal corruption
/// (a failed stack-cookie check, for one). The reason code is in rcx.
const FAST_FAIL: u64 = 0x29;
/// `int 0x2d`: Windows `KiDebugServiceTrap`, used by `ntdll!DebugPrint`
/// (`BREAKPOINT_PRINT = 1`) and symbol notifications.
const DEBUG_SERVICE: u64 = 0x2d;

#[cfg(feature = "selftest")]
/// How many breakpoint exceptions have been taken and resumed.
pub(crate) fn breakpoints() -> u32 {
    crate::testhooks::breakpoints()
}

// Every vector has an eight-byte stub that pushes a zero error code where
// the CPU pushes none and calls the common path; the return address the
// call leaves says which stub, so which vector. The common path saves the
// general-purpose registers, then XMM0-XMM15 and MXCSR, gives the handler
// the kernel's own MXCSR (all exceptions masked, round to nearest), and
// calls it with the Windows x64 convention: argument in rcx, 32 bytes of
// shadow space, 16-byte aligned.
//
// Unwind information (`.seh_*`) describes the stack at every instruction:
// a stub's is the CPU's frame and the error code; the common path's is
// its own pushes below an ordinary return address, with rbp as the frame
// register because the stack pointer is re-aligned for the handler. rbp
// is restored last; the two instructions after it each get an entry of
// their own, since x64 unwind codes describe a function's prologue and
// nothing that ends in `iretq` counts as its mirror image.
global_asm!(
    r#"
    .text
    .altmacro
    .macro nk_trap_stub vector
    .balign 8, 0xCC
nk_trap_\vector:
    .seh_proc nk_trap_\vector
    .if (\vector == 8) || ((\vector >= 10) && (\vector <= 14)) || (\vector == 17) || (\vector == 21) || (\vector == 29) || (\vector == 30)
    .seh_pushframe @code
    .else
    .seh_pushframe
    push 0
    .seh_stackalloc 8
    .endif
    .seh_endprologue
    call nk_trap_common
    int3
    .seh_endproc
    .endm

    .balign 8, 0xCC
    .globl nk_trap_stubs
nk_trap_stubs:
    .set nk_trap_vector, 0
    .rept 256
    nk_trap_stub %nk_trap_vector
    .set nk_trap_vector, nk_trap_vector + 1
    .endr
    .balign 8, 0xCC
    .noaltmacro

nk_trap_common:
    .seh_proc nk_trap_common
    push rbp
    .seh_pushreg rbp
    push rax
    .seh_pushreg rax
    push rcx
    .seh_pushreg rcx
    push rdx
    .seh_pushreg rdx
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r8
    .seh_pushreg r8
    push r9
    .seh_pushreg r9
    push r10
    .seh_pushreg r10
    push r11
    .seh_pushreg r11
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, {fp_area}
    .seh_stackalloc {fp_area}
    mov rbp, rsp
    .seh_setframe rbp, 0
    movups xmmword ptr [rsp], xmm0
    .seh_savexmm xmm0, 0
    movups xmmword ptr [rsp + 16], xmm1
    .seh_savexmm xmm1, 16
    movups xmmword ptr [rsp + 32], xmm2
    .seh_savexmm xmm2, 32
    movups xmmword ptr [rsp + 48], xmm3
    .seh_savexmm xmm3, 48
    movups xmmword ptr [rsp + 64], xmm4
    .seh_savexmm xmm4, 64
    movups xmmword ptr [rsp + 80], xmm5
    .seh_savexmm xmm5, 80
    movups xmmword ptr [rsp + 96], xmm6
    .seh_savexmm xmm6, 96
    movups xmmword ptr [rsp + 112], xmm7
    .seh_savexmm xmm7, 112
    movups xmmword ptr [rsp + 128], xmm8
    .seh_savexmm xmm8, 128
    movups xmmword ptr [rsp + 144], xmm9
    .seh_savexmm xmm9, 144
    movups xmmword ptr [rsp + 160], xmm10
    .seh_savexmm xmm10, 160
    movups xmmword ptr [rsp + 176], xmm11
    .seh_savexmm xmm11, 176
    movups xmmword ptr [rsp + 192], xmm12
    .seh_savexmm xmm12, 192
    movups xmmword ptr [rsp + 208], xmm13
    .seh_savexmm xmm13, 208
    movups xmmword ptr [rsp + 224], xmm14
    .seh_savexmm xmm14, 224
    movups xmmword ptr [rsp + 240], xmm15
    .seh_savexmm xmm15, 240
    stmxcsr dword ptr [rsp + {mxcsr_off}]
    mov dword ptr [rsp + {scratch_off}], 0x1F80
    ldmxcsr dword ptr [rsp + {scratch_off}]
    .seh_endprologue
    // Callee-saved `r12d` remembers whether this entry executed `swapgs` so a
    // Ring 0 return (e.g. NMI on `nk_syscall_entry` or a user-return `iretq`)
    // restores `GS_BASE` symmetrically.
    xor r12d, r12d
    test byte ptr [rbp + {cs_off}], 3
    jnz 1f
    // If a Ring 0 fault (e.g. `#GP` on `iretq`) or NMI landed right on
    // `nk_syscall_entry` (before its `swapgs`) or on a user-return
    // `iretq`/`sysretq` (after its `swapgs`), GS holds the user base and must
    // be swapped back to the kernel PCR before calling Rust code.
    mov rax, [rbp + {rip_off}]
    lea rcx, [rip + nk_syscall_entry]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_cstar_entry]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_trap_user_iret]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_syscall_iret]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_syscall_sysret]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_enter_user_iret]
    cmp rax, rcx
    je 1f
    lea rcx, [rip + nk_call_user_mode_iret]
    cmp rax, rcx
    je 1f
    // For `#DB` (vector 1), NMI (vector 2), `#DF` (vector 8), or `#MC`
    // (vector 18), also check `IA32_GS_BASE` bit 63 directly so any Ring 0
    // `swapgs` window (including `mov ss; int3` firing `#DB` at a trap stub
    // before `swapgs`) enters with kernel GS.
    mov rax, [rbp + {stub_off}]
    lea rcx, [rip + nk_trap_stubs]
    sub rax, rcx
    shr rax, 3
    cmp rax, 1
    je 6f
    cmp rax, 2
    je 6f
    cmp rax, 8
    je 6f
    cmp rax, 18
    jne 2f
6:
    mov ecx, 0xC0000101
    rdmsr
    test edx, 0x80000000
    js 2f
1:
    swapgs
    mov r12d, 1
    // Vector 1 (`#DB`) enters on per-CPU `DB_IST`. For a Ring 3 `#DB`, copy
    // `Frame` onto the thread's kernel stack (`gs:[kernel_rsp0]`) before
    // calling `trap_handler` so user exception delivery can enable interrupts,
    // fault, or preempt without ever touching or sharing the IST stack.
    test byte ptr [rbp + {cs_off}], 3
    jz 2f
    mov rax, [rbp + {stub_off}]
    lea rcx, [rip + nk_trap_stubs]
    sub rax, rcx
    shr rax, 3
    cmp rax, 1
    jne 2f
    mov rdi, gs:[{kernel_rsp0}]
    sub rdi, {frame_size}
    mov rsi, rbp
    mov rbp, rdi
    mov rsp, rdi
    mov ecx, {frame_qwords}
    cld
    rep movsq
2:
    mov rcx, rsp
    and rsp, -16
    sub rsp, 32
    cld
    test byte ptr [rip + NK_SMAP_ENABLED], 1
    jz 8f
    clac
8:
    call {handler}
    mov rsp, rbp
    cli
    // Disposition 2: unwind an active `KeUserModeCallback` frame after
    // `trap_handler` has returned cleanly. GS is already kernel PCR.
    cmp al, 2
    jne 7f
    mov rcx, [rbp + {rcx_off}]
    mov edx, dword ptr [rbp + {rdx_off}]
    jmp nk_callback_return
7:
    // Normal Ring 3 returns swap GS immediately before `nk_trap_user_iret`.
    // Ring 0 returns undo `swapgs` iff this entry performed it (`r12d != 0`).
    test byte ptr [rbp + {cs_off}], 3
    jnz 3f
    test r12d, r12d
    jz 3f
    swapgs
3:
    ldmxcsr dword ptr [rsp + {mxcsr_off}]
    movups xmm0, xmmword ptr [rsp]
    movups xmm1, xmmword ptr [rsp + 16]
    movups xmm2, xmmword ptr [rsp + 32]
    movups xmm3, xmmword ptr [rsp + 48]
    movups xmm4, xmmword ptr [rsp + 64]
    movups xmm5, xmmword ptr [rsp + 80]
    movups xmm6, xmmword ptr [rsp + 96]
    movups xmm7, xmmword ptr [rsp + 112]
    movups xmm8, xmmword ptr [rsp + 128]
    movups xmm9, xmmword ptr [rsp + 144]
    movups xmm10, xmmword ptr [rsp + 160]
    movups xmm11, xmmword ptr [rsp + 176]
    movups xmm12, xmmword ptr [rsp + 192]
    movups xmm13, xmmword ptr [rsp + 208]
    movups xmm14, xmmword ptr [rsp + 224]
    movups xmm15, xmmword ptr [rsp + 240]
    add rsp, {fp_area}
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbx
    pop rdx
    pop rcx
    pop rax
    pop rbp
    .seh_endproc
// The stub's return address and the error code are still on the stack.
nk_trap_leave:
    .seh_proc nk_trap_leave
    .seh_pushframe @code
    .seh_stackalloc 8
    .seh_endprologue
    add rsp, 16
    .seh_endproc
// Only the CPU's frame is.
nk_trap_return:
    .seh_proc nk_trap_return
    .seh_pushframe
    .seh_endprologue
    test byte ptr [rsp + 8], 3
    jz 4f
    swapgs
    .globl nk_trap_user_iret
nk_trap_user_iret:
    iretq
4:
    iretq
    .seh_endproc

// For `fp_trap_test`. Load XMM0-XMM5 and MXCSR from the block at rcx, take
// a breakpoint, store what they hold afterwards in the block at rdx.
// A block is six 16-byte registers, then MXCSR.
    .globl nk_fp_trap_probe
nk_fp_trap_probe:
    .seh_proc nk_fp_trap_probe
    sub rsp, 8
    .seh_stackalloc 8
    .seh_endprologue
    stmxcsr dword ptr [rsp]
    movups xmm0, xmmword ptr [rcx]
    movups xmm1, xmmword ptr [rcx + 16]
    movups xmm2, xmmword ptr [rcx + 32]
    movups xmm3, xmmword ptr [rcx + 48]
    movups xmm4, xmmword ptr [rcx + 64]
    movups xmm5, xmmword ptr [rcx + 80]
    ldmxcsr dword ptr [rcx + 96]
    int3
    movups xmmword ptr [rdx], xmm0
    movups xmmword ptr [rdx + 16], xmm1
    movups xmmword ptr [rdx + 32], xmm2
    movups xmmword ptr [rdx + 48], xmm3
    movups xmmword ptr [rdx + 64], xmm4
    movups xmmword ptr [rdx + 80], xmm5
    stmxcsr dword ptr [rdx + 96]
    ldmxcsr dword ptr [rsp]
    add rsp, 8
    ret
    .seh_endproc

// What code run from an interrupt is entitled to do: overwrite every
// volatile vector register. Stores the MXCSR it runs with at rcx.
    .globl nk_fp_clobber
nk_fp_clobber:
    .seh_proc nk_fp_clobber
    .seh_endprologue
    stmxcsr dword ptr [rcx]
    pcmpeqd xmm0, xmm0
    movdqa xmm1, xmm0
    movdqa xmm2, xmm0
    movdqa xmm3, xmm0
    movdqa xmm4, xmm0
    movdqa xmm5, xmm0
    ret
    .seh_endproc
"#,
    handler = sym trap_handler,
    fp_area = const core::mem::offset_of!(Frame, r15),
    mxcsr_off = const core::mem::offset_of!(Frame, mxcsr),
    scratch_off = const core::mem::offset_of!(Frame, scratch),
    cs_off = const core::mem::offset_of!(Frame, cs),
    rip_off = const core::mem::offset_of!(Frame, rip),
    stub_off = const core::mem::offset_of!(Frame, stub),
    rcx_off = const core::mem::offset_of!(Frame, rcx),
    rdx_off = const core::mem::offset_of!(Frame, rdx),
    kernel_rsp0 = const super::cpu::GS_KERNEL_RSP0,
    frame_size = const core::mem::size_of::<Frame>(),
    frame_qwords = const (core::mem::size_of::<Frame>() / 8),
);

const _: () = assert!(core::mem::size_of::<Frame>().is_multiple_of(16));

/// Bytes from one vector's entry stub to the next.
const STUB_SIZE: u64 = 8;
const _: () = assert!(STUB_SIZE == 8);

unsafe extern "C" {
    /// The 256 entry stubs, by vector, `STUB_SIZE` bytes each.
    static nk_trap_stubs: u8;
    #[cfg(feature = "selftest")]
    fn nk_fp_trap_probe(load: *const FpBlock, store: *mut FpBlock);
    fn nk_fp_clobber(mxcsr: *mut u32);
}

/// Address of the first vector's entry stub.
fn stubs() -> u64 {
    &raw const nk_trap_stubs as u64
}

#[cfg(feature = "selftest")]
/// XMM0-XMM5 and MXCSR, as `nk_fp_trap_probe` loads and stores them.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FpBlock {
    xmm: [[u64; 2]; 6],
    mxcsr: u32,
}

#[cfg(feature = "selftest")]
/// MXCSR as the kernel runs: every exception masked, round to nearest.
const KERNEL_MXCSR: u32 = 0x1F80;

#[cfg(feature = "selftest")]
/// An exception must not disturb the vector registers or MXCSR of the
/// code it interrupts, even when the handler (as a driver's code may)
/// uses every volatile one; and the handler must run with the kernel's
/// own MXCSR, not the interrupted code's.
pub(crate) fn fp_trap_test() -> Result<(), &'static str> {
    let mut load = FpBlock {
        xmm: [[0; 2]; 6],
        // Round toward zero: a value no kernel code sets, so finding it
        // again afterwards means it was restored, not merely left alone.
        mxcsr: KERNEL_MXCSR | 0x6000,
    };
    for (i, reg) in load.xmm.iter_mut().enumerate() {
        *reg = [0x1111_1111_1111_1111 * (i as u64 + 1), !(i as u64)];
    }
    let mut store = FpBlock {
        xmm: [[0; 2]; 6],
        mxcsr: 0,
    };
    crate::testhooks::set_fp_clobber(true);
    crate::debug::expect_breakpoint(true);
    // SAFETY: both blocks are live and of the size the probe reads and
    // writes; it restores the caller's MXCSR, and XMM0-XMM5 are volatile.
    unsafe { nk_fp_trap_probe(&raw const load, &raw mut store) };
    crate::debug::expect_breakpoint(false);
    crate::testhooks::set_fp_clobber(false);
    if crate::testhooks::handler_fp_state() != u64::from(KERNEL_MXCSR) {
        return Err("the handler ran with the interrupted code's MXCSR");
    }
    if store.mxcsr != load.mxcsr {
        return Err("MXCSR was not restored after the exception");
    }
    if store.xmm != load.xmm {
        return Err("a volatile vector register was not restored after the exception");
    }
    Ok(())
}

/// The flags a handler's context may change: the arithmetic ones, trap
/// and direction. The rest stay the interrupted code's.
const EDITABLE_FLAGS: u64 = 0xDD5;
/// RFLAGS: trap flag (single-step).
const FLAG_TF: u64 = 0x100;
/// RFLAGS: interrupts enabled.
const FLAG_IF: u64 = 0x200;
/// RFLAGS: resume flag (suppresses instruction breakpoint on the resumed instruction).
const FLAG_RF: u64 = 1 << 16;
/// Page-fault error code: the access was a write; an instruction fetch.
const PF_WRITE: u64 = 2;
const PF_FETCH: u64 = 0x10;
/// The faulting access was made in user mode.
const PF_USER: u64 = 4;

/// The interrupted code as a `CONTEXT`.
pub(super) fn context_of(frame: &Frame) -> Context {
    let mut c = seh::empty_context();
    c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "MXCSR is a 32-bit architectural register stored in a 64-bit Frame slot"
    )]
    let mxcsr = frame.mxcsr as u32;
    c.MxCsr = mxcsr;
    c.FltSave.MxCsr = mxcsr;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "x86-64 CS and SS are 16-bit segment selectors zero-extended in the hardware trap frame"
    )]
    let (seg_cs, seg_ss) = (frame.cs as u16, frame.ss as u16);
    (c.SegCs, c.SegSs) = (seg_cs, seg_ss);
    (c.SegDs, c.SegEs) = (c.SegSs, c.SegSs);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows x64 CONTEXT.EFlags stores the low 32 bits of architectural RFLAGS"
    )]
    let eflags = frame.rflags as u32;
    c.EFlags = eflags;
    let regs = Regs {
        gpr: [
            frame.rax, frame.rcx, frame.rdx, frame.rbx, frame.rsp, frame.rbp, frame.rsi, frame.rdi,
            frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15,
        ],
        rip: frame.rip,
        // With the volatile ones, below.
        xmm: [0; 10],
    };
    seh::set_regs(&mut c, &regs, false);
    for (x, [low, high]) in c.FltSave.XmmRegisters.iter_mut().zip(frame.xmm) {
        (x.Low, x.High) = (low, high as i64);
    }
    c
}

/// Make the interrupted code resume as `c` says: every register, the
/// program counter, the stack pointer and the flags a handler may set.
fn resume_as(frame: &mut Frame, c: &Context) {
    [
        frame.rax, frame.rcx, frame.rdx, frame.rbx, frame.rsp, frame.rbp, frame.rsi, frame.rdi,
        frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15,
    ] = [
        c.Rax, c.Rcx, c.Rdx, c.Rbx, c.Rsp, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12,
        c.R13, c.R14, c.R15,
    ];
    frame.rip = c.Rip;
    frame.rflags = frame.rflags & !EDITABLE_FLAGS | u64::from(c.EFlags) & EDITABLE_FLAGS;
    frame.mxcsr = u64::from(c.MxCsr);
    for (slot, x) in frame.xmm.iter_mut().zip(&c.FltSave.XmmRegisters) {
        *slot = [x.Low, x.High.cast_unsigned()];
    }
}

/// Hand the fault to the exception dispatcher as `code`. Returns if a
/// handler has the code continue; a handler that takes the exception
/// unwinds, and this frame is gone with the rest.
fn deliver(frame: &mut Frame, code: u32, parameters: &[u64]) -> u8 {
    let mut context = context_of(frame);
    // Handlers run as the interrupted code did: with interrupts on, if
    // it had them on.
    let enabled = frame.rflags & FLAG_IF != 0;
    if enabled {
        // SAFETY: interrupted context had IF=1; SEH dispatch runs with interrupts enabled.
        unsafe { super::enable_interrupts() };
    }
    // SAFETY: the context is the interrupted code's, whose frames lie
    // beneath this one; this function and its callers hold nothing a
    // destructor would have to give back.
    unsafe { crate::kcore::seh::fault(&raw mut context, code, parameters) };
    if enabled {
        super::disable_interrupts();
    }
    resume_as(frame, &context);
    0
}

/// Exception codes for x86-64 hardware exceptions delivered to user mode.
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
const STATUS_ARRAY_BOUNDS_EXCEEDED: u32 = 0xC000_008C;
const STATUS_FLOAT_DENORMAL_OPERAND: u32 = 0xC000_008D;
const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xC000_008E;
const STATUS_FLOAT_INEXACT_RESULT: u32 = 0xC000_008F;
const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xC000_0090;
const STATUS_FLOAT_OVERFLOW: u32 = 0xC000_0091;
const STATUS_FLOAT_STACK_CHECK: u32 = 0xC000_0092;
const STATUS_FLOAT_UNDERFLOW: u32 = 0xC000_0093;
/// What the overflow trap, which only x86-64 has, is delivered as.
const STATUS_INTEGER_OVERFLOW: u32 = 0xC000_0095;

/// Read and clear the pending x87 FPU exception status word and map it to
/// the corresponding Windows `STATUS_FLOAT_*` code.
fn x87_exception_code() -> u32 {
    let sw: u16;
    // SAFETY: `fnstsw`/`fnclex` only access the x87 FPU status word on the
    // current CPU without touching memory or raising new exceptions.
    unsafe {
        core::arch::asm!(
            "fnstsw ax",
            "fnclex",
            out("ax") sw,
            options(nomem, nostack),
        );
    }
    if (sw & 0x40) != 0 {
        STATUS_FLOAT_STACK_CHECK
    } else if (sw & 0x01) != 0 {
        STATUS_FLOAT_INVALID_OPERATION
    } else if (sw & 0x02) != 0 {
        STATUS_FLOAT_DENORMAL_OPERAND
    } else if (sw & 0x04) != 0 {
        STATUS_FLOAT_DIVIDE_BY_ZERO
    } else if (sw & 0x08) != 0 {
        STATUS_FLOAT_OVERFLOW
    } else if (sw & 0x10) != 0 {
        STATUS_FLOAT_UNDERFLOW
    } else if (sw & 0x20) != 0 {
        STATUS_FLOAT_INEXACT_RESULT
    } else {
        STATUS_FLOAT_INVALID_OPERATION
    }
}

/// Map unmasked pending SSE/AVX exception flags in `MXCSR` to the
/// corresponding Windows `STATUS_FLOAT_*` code.
pub(crate) const fn simd_exception_code(mxcsr: u32) -> u32 {
    let active = (mxcsr & 0x3F) & !((mxcsr >> 7) & 0x3F);
    if (active & 0x01) != 0 {
        STATUS_FLOAT_INVALID_OPERATION
    } else if (active & 0x02) != 0 {
        STATUS_FLOAT_DENORMAL_OPERAND
    } else if (active & 0x04) != 0 {
        STATUS_FLOAT_DIVIDE_BY_ZERO
    } else if (active & 0x08) != 0 {
        STATUS_FLOAT_OVERFLOW
    } else if (active & 0x10) != 0 {
        STATUS_FLOAT_UNDERFLOW
    } else if (active & 0x20) != 0 {
        STATUS_FLOAT_INEXACT_RESULT
    } else {
        STATUS_FLOAT_INVALID_OPERATION
    }
}

/// Where the entry stubs come to: handle the trap and say how to leave it.
///
/// # Safety
/// Called by the entry stub alone, with the frame it made on this stack and
/// interrupts off.
unsafe extern "C" fn trap_handler(frame: *mut Frame) -> u8 {
    // SAFETY: `nk_trap_common` hands over the frame it made on this stack.
    // The reference is gone before anything else may look at the frame.
    let (vector, from_user) = unsafe {
        let frame = &*frame;
        ((frame.stub - stubs()) / STUB_SIZE, frame.cs & 3 == 3)
    };
    // The APC interrupt's vector is below 32, in the range of the
    // processor's own exceptions, as on Windows: its IRQL is its upper
    // four bits, 1. No exception uses it.
    let interrupt = (vector >= 32 && !matches!(vector, FAST_FAIL | DEBUG_SERVICE))
        || vector == u64::from(super::APC.0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "x86-64 IDT vectors are 0..256"
    )]
    let number = vector as u32;
    if !from_user || matches!(vector, NMI | DOUBLE_FAULT | MACHINE_CHECK) {
        if interrupt {
            super::apic::interrupt(number);
            return 0;
        }
        // SAFETY: the frame is this handler's alone: no one looks for a
        // thread's user frame here.
        return exception(unsafe { &mut *frame }, vector, from_user);
    }
    let outer = suspend::enter_kernel(suspend::UserFrame::trap(frame));
    if vector == DEBUG {
        super::user::capture_debug_status();
    }
    super::user::disarm_debug_regs();
    let mut disposition = 0;
    if interrupt {
        super::apic::interrupt(number);
    } else {
        let hold = suspend::hold_frame();
        // SAFETY: while the frame is held, only this handler touches it.
        disposition = exception(unsafe { &mut *frame }, vector, true);
        if disposition == 0 {
            drop(hold);
        } else {
            // The frame says how to leave the kernel stack, no more what
            // the user registers are.
            hold.abandon();
        }
    }
    if disposition == 0 && (interrupt || suspend::wants_stop()) {
        // SAFETY: the frame is live, and interrupts are off.
        disposition = unsafe { super::user::leave_user_trap(frame) };
    }
    suspend::leave_kernel(outer);
    if disposition == 0 {
        super::user::arm_debug_regs();
    }
    disposition
}

/// Configure the current CPU's trap/exception entry backend selected by
/// [`super::cpu::CpuPolicy`]. Legacy `IdtSwapgs` uses the per-CPU IDT loaded
/// by `idt::load()` plus the `swapgs` boundary check in `nk_trap_common`; a
/// future FRED backend will program `IA32_FRED_*` MSRs and `CR4.FRED` here.
pub(super) fn init_entry_mode(mode: super::cpu::TrapEntryMode) {
    match mode {
        super::cpu::TrapEntryMode::IdtSwapgs => {}
    }
}

/// Under `TrapEntryMode::IdtSwapgs`, ensure `IA32_GS_BASE` points to the
/// kernel PCR if a Ring 0 `#DF` or `#MC` hit inside a `swapgs` boundary window.
#[inline]
fn ensure_kernel_gs_base() {
    if (super::apic::rdmsr(0xC000_0101) >> 63) == 0 {
        // SAFETY: `#DF`/`#MC` entered with user GS_BASE still active; swap to kernel PCR.
        unsafe { core::arch::asm!("swapgs", options(nomem, nostack)) };
    }
}

/// Handle a processor exception, or a software interrupt that stands for
/// one. Entered and left with interrupts off.
fn exception(frame: &mut Frame, vector: u64, from_user: bool) -> u8 {
    use crate::kcore::seh::{
        ACCESS_EXECUTE, ACCESS_READ, ACCESS_WRITE, STATUS_ACCESS_VIOLATION, STATUS_BREAKPOINT,
        STATUS_ILLEGAL_INSTRUCTION, STATUS_IN_PAGE_ERROR, STATUS_INTEGER_DIVIDE_BY_ZERO,
    };
    if (vector == DOUBLE_FAULT || vector == MACHINE_CHECK) && !from_user {
        ensure_kernel_gs_base();
    }
    if vector == DEBUG && !from_user {
        // A deferred Ring 3 `#DB` (via `mov ss` / `pop ss` shadow, CVE-2018-8897)
        // can fire in Ring 0 on the first instruction of `nk_syscall_entry`,
        // `nk_cstar_entry`, or any IDT entry stub while user `DR7` is still
        // armed (and on `syscall`, while RSP still holds the user stack).
        // Running on `DB_IST` with interrupts off, disarm hardware debug state,
        // set `RFLAGS.RF` so `iretq` makes forward progress, and resume.
        let stub_base = stubs();
        let stub_end = stub_base + 256 * STUB_SIZE;
        let is_user_entry = frame.rip == super::user::syscall_entry_addr()
            || frame.rip == super::user::cstar_entry_addr()
            || (frame.rip >= stub_base && frame.rip < stub_end);
        if is_user_entry {
            let zero = 0u64;
            // SAFETY: Ring 0 `#DB` runs on `DB_IST` with interrupts disabled;
            // clearing `DR7` and `DR6` disarms any pending user watchpoint.
            unsafe {
                core::arch::asm!(
                    "mov dr7, {z}",
                    "mov dr6, {z}",
                    z = in(reg) zero,
                    options(nomem, nostack),
                );
            }
            frame.rflags &= !FLAG_TF;
            frame.rflags |= FLAG_RF;
            return 0;
        }
    }
    if vector == BREAKPOINT {
        if from_user {
            frame.rip -= 1;
            return super::user::handle_user_exception(frame, STATUS_BREAKPOINT, &[0]);
        } else {
            // `int3` is a trap: rip already points past it.
            if crate::debug::breakpoint(frame.rip - 1) {
                if crate::testhooks::on_resumed_breakpoint() {
                    let mut mxcsr = 0;
                    // SAFETY: the routine writes one `u32` and volatile registers.
                    unsafe { nk_fp_clobber(&raw mut mxcsr) };
                    crate::testhooks::record_handler_fp_state(u64::from(mxcsr));
                }
                return 0;
            }
            // An exception at the instruction itself, as Windows reports it.
            frame.rip -= 1;
            return deliver(frame, STATUS_BREAKPOINT, &[0]);
        }
    }
    if vector == DEBUG_SERVICE {
        if from_user {
            // SAFETY: Ring 3 `int 0x2d` runs at PASSIVE_LEVEL with interrupts enabled.
            unsafe { super::enable_interrupts() };
        }
        // Windows `ntdll!DebugService` follows `int 0x2d` with a 1-byte `int3`
        // (`0xCC`) padding instruction; skip it when present.
        let mut next = [0u8; 1];
        let next_ok = if from_user {
            crate::memory::user::UserRange::new(crate::rt::usize_from_u64(frame.rip), 1)
                .and_then(|r| crate::memory::user::copy_from_user(&mut next, r).ok())
                .is_some()
        } else if frame.rip >= crate::lib::bootinfo::HHDM_BASE {
            // SAFETY: canonical kernel `rip` points to executable code.
            next[0] = unsafe { (frame.rip as *const u8).read() };
            true
        } else {
            false
        };
        if next_ok && next[0] == 0xCC {
            frame.rip = frame.rip.wrapping_add(1);
        }
        const BREAKPOINT_PRINT: u64 = 1;
        if frame.rax == BREAKPOINT_PRINT {
            let ptr = crate::rt::usize_from_u64(frame.rcx);
            let len = crate::rt::usize_from_u64(frame.rdx).min(512);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Win64 DebugService BREAKPOINT_PRINT passes 32-bit ComponentId and Level in R8D/R9D"
            )]
            let (comp, level) = (frame.r8 as u32, frame.r9 as u32);
            let allow = (from_user && crate::debug::dbgprint_user())
                || crate::rtl::print::debug_filter_passes(comp, level);
            if len > 0 && allow {
                let mut buf = [0u8; 512];
                let copied = if from_user {
                    crate::memory::user::UserRange::new(ptr, len)
                        .and_then(|r| crate::memory::user::copy_from_user(&mut buf[..len], r).ok())
                        .is_some()
                } else if (ptr as u64) >= crate::lib::bootinfo::HHDM_BASE
                    && ptr.checked_add(len).is_some()
                {
                    // SAFETY: canonical kernel `BREAKPOINT_PRINT` caller buffer.
                    unsafe {
                        core::ptr::copy_nonoverlapping(ptr as *const u8, buf.as_mut_ptr(), len);
                    }
                    true
                } else {
                    false
                };
                if copied {
                    let text = core::str::from_utf8(&buf[..len])
                        .unwrap_or("?")
                        .trim_end_matches(['\r', '\n', '\0']);
                    if !text.is_empty() {
                        let pid = crate::process::process::current_pid();
                        crate::debug::print(format_args!("DbgPrint[pid={pid}]: {text}\n"));
                    }
                }
            }
        }
        frame.rax = 0;
        if from_user {
            super::disable_interrupts();
        }
        return 0;
    }
    if vector == NMI && crate::debug::stopping() {
        // Another processor is stopping the system and said so.
        crate::debug::note_stopped();
        super::halt();
    }
    // Hardware NMI (vector 2) and Machine Check (#MC, vector 18) enter on
    // dedicated per-CPU IST stacks and are never recoverable user exceptions:
    // stop immediately before any `from_user` path can enable interrupts or
    // block on an IST stack.
    if matches!(vector, NMI | MACHINE_CHECK) {
        let image = crate::loader::FatalLocation::new(frame.rip);
        if vector == NMI {
            crate::debug::bugcheck_hang(format_args!(
                "0x00000080 NMI_HARDWARE_FAILURE (vector {vector}, error {:#x}) at rip={:#018x} in {image}\n\
                 rsp={:#018x} rflags={:#x} cs={:#x}",
                frame.error, frame.rip, frame.rsp, frame.rflags, frame.cs,
            ));
        }
        crate::debug::bugcheck(format_args!(
            "0x0000009C MACHINE_CHECK_EXCEPTION (vector {vector}, error {:#x}) at rip={:#018x} in {image}\n\
             rsp={:#018x} rflags={:#x} cs={:#x}",
            frame.error, frame.rip, frame.rsp, frame.rflags, frame.cs,
        ));
    }
    let cr2: u64;
    // SAFETY: reading CR2 has no side effects.
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack)) };
    // A stack that overflows faults on the unmapped memory below it. The
    // page fault cannot push its own frame there, so it arrives as a
    // double fault, on the stack kept for that. The stack is the
    // thread's, or the one this processor runs DPC routines on.
    let stacks = [
        super::cpu::kernel_stack(),
        super::cpu::percpu().dpcs().stack().base,
    ];
    let overflow = !from_user
        && matches!(vector, DOUBLE_FAULT | PAGE_FAULT)
        && stacks
            .iter()
            .any(|&base| crate::memory::stack::is_overflow(base, cr2));
    let memory = matches!(vector, GENERAL_PROTECTION | PAGE_FAULT) && !overflow;
    // What a general protection fault reports: no address is known
    // (Windows says a read of -1), and it is always an exception.
    let (address, access, stop) = if vector == PAGE_FAULT {
        let access = match frame.error {
            e if e & PF_FETCH != 0 => ACCESS_EXECUTE,
            e if e & PF_WRITE != 0 => ACCESS_WRITE,
            _ => ACCESS_READ,
        };
        (
            cr2,
            access,
            crate::kcore::seh::memory_fault(cr2, access, frame.rip),
        )
    } else {
        (u64::MAX, ACCESS_READ, None)
    };
    // A kernel-mode page fault on a user-half VA with `AC == 0` outside the
    // user-copy leaf is a SMAP violation: fail immediately on present pages
    // and refuse demand-paging / `PAGE_GUARD` side effects on non-present ones.
    const FLAG_AC: u64 = 1 << 18;
    const PF_PRESENT: u64 = 1 << 0;
    let smap_blocked_user_fault = vector == PAGE_FAULT
        && !from_user
        && (frame.error & PF_FETCH) == 0
        && cr2 < crate::memory::user::USER_PROBE_ADDRESS
        && (frame.rflags & FLAG_AC) == 0
        && super::xstate::has_smap()
        && seh::fixup(frame.rip).is_none();
    if smap_blocked_user_fault && (frame.error & PF_PRESENT) != 0 {
        crate::debug::bugcheck(format_args!(
            "SMAP violation: kernel access to user address {cr2:#018x} at rip={:#018x} (error={:#x})",
            frame.rip, frame.error
        ));
    }
    // A page of a file the memory manager can bring in.
    let mut in_page = None;
    if vector == PAGE_FAULT && !overflow && !smap_blocked_user_fault {
        match crate::memory::fault::page_fault(
            cr2,
            access,
            frame.error & PF_USER != 0,
            frame.rflags & FLAG_IF != 0,
        ) {
            Some(Ok(())) => return 0,
            Some(Err(status)) => in_page = Some(status),
            None => {}
        }
    }
    if memory {
        if from_user {
            let (code, params): (u32, &[u64]) = if let Some(status) = in_page {
                if matches!(
                    status,
                    nk_ntabi::status::STATUS_GUARD_PAGE_VIOLATION
                        | nk_ntabi::status::STATUS_STACK_OVERFLOW
                ) {
                    (status.cast_unsigned(), &[access, address])
                } else {
                    (
                        STATUS_IN_PAGE_ERROR,
                        &[access, address, u64::from(status.cast_unsigned())],
                    )
                }
            } else if vector == GENERAL_PROTECTION {
                let code = super::user::gp_exception_code(frame.rip);
                let params: &[u64] = if code == STATUS_ACCESS_VIOLATION {
                    &[ACCESS_READ, u64::MAX]
                } else {
                    &[]
                };
                (code, params)
            } else {
                (STATUS_ACCESS_VIOLATION, &[access, address])
            };
            return super::user::handle_user_exception(frame, code, params);
        } else {
            // The kernel's own access to user memory that may not be there:
            // return an error for a user VA, and bugcheck on a kernel VA.
            if let Some(resume) = seh::fixup(frame.rip) {
                if address >= crate::memory::user::USER_PROBE_ADDRESS {
                    crate::debug::bugcheck(format_args!(
                        "user-copy fixup faulted on kernel address {address:#018x} at rip={:#018x}",
                        frame.rip
                    ));
                }
                (frame.rip, frame.rax, frame.rdx) = (resume, address, access);
                return 0;
            }
            if let Some(status) = in_page {
                if matches!(
                    status,
                    nk_ntabi::status::STATUS_GUARD_PAGE_VIOLATION
                        | nk_ntabi::status::STATUS_STACK_OVERFLOW
                ) {
                    return deliver(frame, status.cast_unsigned(), &[access, address]);
                }
                return deliver(
                    frame,
                    STATUS_IN_PAGE_ERROR,
                    &[access, address, u64::from(status.cast_unsigned())],
                );
            }
            if stop.is_none() {
                return deliver(frame, STATUS_ACCESS_VIOLATION, &[access, address]);
            }
        }
    }
    if from_user && vector != DOUBLE_FAULT {
        if vector == FAST_FAIL {
            return super::user::handle_user_fast_fail(frame);
        }
        let (code, params): (u32, &[u64]) = match vector {
            DIVIDE_ERROR => (STATUS_INTEGER_DIVIDE_BY_ZERO, &[]),
            DEBUG => {
                // Clear TF so the user exception handler does not single-step itself.
                frame.rflags &= !FLAG_TF;
                (STATUS_SINGLE_STEP, &[])
            }
            OVERFLOW => (STATUS_INTEGER_OVERFLOW, &[]),
            BOUND_RANGE => (STATUS_ARRAY_BOUNDS_EXCEEDED, &[]),
            INVALID_OPCODE => (STATUS_ILLEGAL_INSTRUCTION, &[]),
            DEVICE_NOT_AVAILABLE => (STATUS_FLOAT_INVALID_OPERATION, &[]),
            SEGMENT_NOT_PRESENT | STACK_SEGMENT => {
                (STATUS_ACCESS_VIOLATION, &[ACCESS_READ, u64::MAX])
            }
            X87_FP => (x87_exception_code(), &[]),
            ALIGNMENT_CHECK => (STATUS_DATATYPE_MISALIGNMENT, &[]),
            SIMD_FP => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "MXCSR is a 32-bit architectural register stored in a 64-bit Frame slot"
                )]
                let mxcsr = frame.mxcsr as u32;
                (simd_exception_code(mxcsr), &[])
            }
            _ => (nk_ntabi::status::STATUS_UNSUCCESSFUL.cast_unsigned(), &[]),
        };
        return super::user::handle_user_exception(frame, code, params);
    }
    let what = match vector {
        _ if overflow => "kernel stack overflow",
        DIVIDE_ERROR => return deliver(frame, STATUS_INTEGER_DIVIDE_BY_ZERO, &[]),
        OVERFLOW => return deliver(frame, STATUS_INTEGER_OVERFLOW, &[]),
        INVALID_OPCODE => return deliver(frame, STATUS_ILLEGAL_INSTRUCTION, &[]),
        DOUBLE_FAULT => "double fault",
        PAGE_FAULT => "page fault",
        FAST_FAIL => "driver fast-fail (reason code in rcx)",
        _ => "exception",
    };
    let image = crate::loader::FatalLocation::new(frame.rip);
    let stop = crate::kcore::seh::StopLine(stop);
    crate::debug::bugcheck(format_args!(
        "{stop}{what} (vector {}, error {:#x}) at rip={:#018x} in {image}\n\
         cr2={cr2:#018x} rsp={:#018x} rflags={:#x} cs={:#x}\n\
         rax={:#018x} rbx={:#018x} rcx={:#018x} rdx={:#018x}\n\
         rsi={:#018x} rdi={:#018x} rbp={:#018x} r8 ={:#018x}\n\
         r9 ={:#018x} r10={:#018x} r11={:#018x} r12={:#018x}\n\
         r13={:#018x} r14={:#018x} r15={:#018x}",
        vector,
        frame.error,
        frame.rip,
        frame.rsp,
        frame.rflags,
        frame.cs,
        frame.rax,
        frame.rbx,
        frame.rcx,
        frame.rdx,
        frame.rsi,
        frame.rdi,
        frame.rbp,
        frame.r8,
        frame.r9,
        frame.r10,
        frame.r11,
        frame.r12,
        frame.r13,
        frame.r14,
        frame.r15,
    ))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Gate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    kind: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

/// Present, ring 0, 64-bit interrupt gate.
const INTERRUPT_GATE: u8 = 0x8E;
/// Present, ring 3, 64-bit interrupt gate (software `int` allowed from Ring 3).
const USER_INTERRUPT_GATE: u8 = 0xEE;

struct Idt(UnsafeCell<[Gate; 256]>);

// SAFETY: written once by `init` on the boot CPU before interrupts or
// other CPUs exist, read-only afterwards.
unsafe impl Sync for Idt {}

static IDT: Idt = Idt(UnsafeCell::new(
    [Gate {
        offset_low: 0,
        selector: 0,
        ist: 0,
        kind: 0,
        offset_mid: 0,
        offset_high: 0,
        reserved: 0,
    }; 256],
));

const IDT_LIMIT: u16 = {
    const { assert!(size_of::<[Gate; 256]>() - 1 <= u16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IDT byte limit (size_of::<[Gate; 256]>() - 1) is compile-time asserted to fit in u16"
    )]
    {
        (size_of::<[Gate; 256]>() - 1) as u16
    }
};

/// Build and load the IDT. `code_selector` is the kernel code segment;
/// `db_ist`, `df_ist`, `nmi_ist`, and `mc_ist` are separate interrupt-stack
/// indices for debug (vector 1), double fault (vector 8), NMI (vector 2), and
/// machine check (vector 18).
pub(super) fn init(code_selector: u16, db_ist: u8, df_ist: u8, nmi_ist: u8, mc_ist: u8) {
    // SAFETY: single-threaded early boot; nothing else references the IDT.
    let idt = unsafe { &mut *IDT.0.get() };
    for (vector, gate) in idt.iter_mut().enumerate() {
        let addr = stubs() + vector as u64 * STUB_SIZE;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "x86-64 IDT gate splits the 64-bit stub address into low/mid/high bitfields"
        )]
        let (offset_low, offset_mid) = (addr as u16, (addr >> 16) as u16);
        *gate = Gate {
            offset_low,
            selector: code_selector,
            ist: match vector {
                1 => db_ist,
                2 => nmi_ist,
                8 => df_ist,
                18 => mc_ist,
                _ => 0,
            },
            kind: if matches!(
                vector as u64,
                BREAKPOINT | OVERFLOW | FAST_FAIL | DEBUG_SERVICE
            ) {
                USER_INTERRUPT_GATE
            } else {
                INTERRUPT_GATE
            },
            offset_mid,
            offset_high: (addr >> 32) as u32,
            reserved: 0,
        };
    }
    let pointer = super::cpu::TablePointer {
        limit: IDT_LIMIT,
        base: IDT.0.get() as u64,
    };
    // SAFETY: the IDT is static and fully initialised; every gate targets a
    // stub that saves state and reaches `trap_handler`.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &raw const pointer, options(readonly, nostack))
    };
}

/// Load the IDT `init` built on a processor that is starting up. Every
/// processor shares the one table.
pub(super) fn load() {
    let pointer = super::cpu::TablePointer {
        limit: IDT_LIMIT,
        base: IDT.0.get() as u64,
    };
    // SAFETY: as at the end of `init`.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &raw const pointer, options(readonly, nostack))
    };
}

#[cfg(feature = "selftest")]
/// Execute a breakpoint instruction: the kernel's own, for its tests.
pub(crate) fn breakpoint() {
    crate::debug::expect_breakpoint(true);
    // SAFETY: `int3` traps to the handler above, which resumes after it.
    unsafe { core::arch::asm!("int3", options(nomem, nostack)) };
    crate::debug::expect_breakpoint(false);
}

/// Execute a breakpoint instruction the way a driver's `DbgBreakPoint`
/// does: unannounced.
pub(crate) fn driver_breakpoint() {
    // SAFETY: `int3` traps to the handler above.
    unsafe { core::arch::asm!("int3", options(nomem, nostack)) };
}
