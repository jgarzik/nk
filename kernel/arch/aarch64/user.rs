//! aarch64 EL0 user-mode transition, `svc` system-call dispatch, user-mode
//! exception/APC delivery, `NtContinue`/`NtContinueEx`/`NtRaiseException`,
//! and `KeUserModeCallback`/`NtCallbackReturn`.

#![allow(non_snake_case)]

use super::trap::Frame;
use crate::kcore::suspend::UserFrameKind;
use crate::kcore::thread;
use crate::syscall::{self, MAX_SYSCALL_ARGS, capture};
use core::arch::global_asm;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use nk_ntabi::seh::arm64::{
    CONTEXT, CONTEXT_ARM64, CONTEXT_CONTROL, CONTEXT_FLOATING_POINT, CONTEXT_FULL, CONTEXT_INTEGER,
};
use nk_ntabi::seh::{EXCEPTION_RECORD, USER_EXCEPTION_RECORD};
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_VIOLATION, STATUS_INVALID_PARAMETER,
    STATUS_INVALID_SYSTEM_SERVICE, STATUS_NO_CALLBACK_ACTIVE, STATUS_STACK_OVERFLOW,
};
use nk_ntabi::thread as thread_layout;

/// Placeholder per-thread debug-register storage on aarch64 (zero-sized).
#[derive(Clone, Copy, Default)]
pub(crate) struct DebugRegs;

impl DebugRegs {
    pub(crate) const fn empty() -> Self {
        Self
    }
}

/// Placeholder extended-state context payload on aarch64 (zero-sized).
#[derive(Clone, Copy, Default)]
pub(crate) struct ContextXState;

impl ContextXState {
    #[allow(dead_code)]
    pub(crate) const fn new(_mask: u64, _has_avx_room: bool) -> Self {
        Self
    }

    #[allow(dead_code)]
    pub(crate) const fn mask(&self) -> u64 {
        0
    }

    #[allow(dead_code)]
    pub(crate) fn avx_bytes(&self) -> &[u8] {
        &[]
    }

    #[allow(dead_code)]
    pub(crate) fn avx_bytes_mut(&mut self) -> &mut [u8] {
        &mut []
    }
}

/// Whether `context` requests `CONTEXT_XSTATE` (always false on aarch64).
pub(crate) const fn context_wants_xstate(_context: &CONTEXT) -> bool {
    false
}

/// AVX chunk bounds inside `CONTEXT_EX.XState` (unavailable on aarch64).
pub(crate) const fn xstate_avx_chunk_bounds() -> Option<(usize, usize)> {
    None
}

/// SPSR_EL1 NZCV condition flags (the only bits user mode may alter via `NtContinue`).
const SPSR_NZCV: u64 = 0xF000_0000;

use nk_ntabi::user::{KCONTINUE_APC, KCONTINUE_ARGUMENT, KCONTINUE_FLAG_TEST_ALERT};

global_asm!(
    r#"
    .text
    .globl nk_enter_user_mode
// x0 = user PC, x1 = user SP, x2 = arg0, x3 = arg1, x4 = kernel SP_EL1 top.
// Never returns: transitions to EL0t via `eret` with zeroed GPRs (except x0,
// x1, and x18 = user TEB from TPIDR_EL0) and SPSR_EL1 = 0 (EL0t, DAIF clear).
nk_enter_user_mode:
    .seh_proc nk_enter_user_mode
    .seh_endprologue
    msr daifset, #2
    mov sp, x4
    msr sp_el0, x1
    msr elr_el1, x0
    msr spsr_el1, xzr
    msr fpcr, xzr
    msr fpsr, xzr
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    movi v25.2d, #0
    movi v26.2d, #0
    movi v27.2d, #0
    movi v28.2d, #0
    movi v29.2d, #0
    movi v30.2d, #0
    movi v31.2d, #0
    mov x0, x2
    mov x1, x3
    mrs x18, tpidr_el0
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x16, xzr
    mov x17, xzr
    mov x19, xzr
    mov x20, xzr
    mov x21, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    mov x26, xzr
    mov x27, xzr
    mov x28, xzr
    mov x29, xzr
    mov x30, xzr
    eret
    .seh_endproc

    .globl nk_call_user_mode
// x0 = *mut CallbackFrame (field 0 = saved_sp), x1 = user PC, x2 = user SP,
// x3 = fresh callback kernel stack top (SP_EL1 for nested EL0 traps/SVCs).
// Saves callee-saved kernel registers on the outer SP_EL1, switches SP_EL1 to
// `x3` (a fresh 32 KiB segment), and transitions to EL0t via `eret`. Resumes
// when `NtCallbackReturn` invokes `nk_callback_return(saved_sp, status)`.
nk_call_user_mode:
    .seh_proc nk_call_user_mode
    sub sp, sp, #192
    .seh_stackalloc 192
    stp x19, x20, [sp, #0]
    .seh_save_regp x19, 0
    stp x21, x22, [sp, #16]
    .seh_save_regp x21, 16
    stp x23, x24, [sp, #32]
    .seh_save_regp x23, 32
    stp x25, x26, [sp, #48]
    .seh_save_regp x25, 48
    stp x27, x28, [sp, #64]
    .seh_save_regp x27, 64
    stp x29, x30, [sp, #80]
    .seh_save_fplr 80
    stp d8, d9, [sp, #96]
    .seh_save_fregp d8, 96
    stp d10, d11, [sp, #112]
    .seh_save_fregp d10, 112
    stp d12, d13, [sp, #128]
    .seh_save_fregp d12, 128
    stp d14, d15, [sp, #144]
    .seh_save_fregp d14, 144
    .seh_endprologue
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9, x10, [sp, #160]
    mov x10, #0
    adrp x11, NK_PAN_ENABLED
    ldrb w11, [x11, :lo12:NK_PAN_ENABLED]
    cbz w11, 1f
    mrs x9, s3_0_c4_c2_3
    tbnz x9, #22, 1f
    mov x10, #1
1:
    str x10, [sp, #176]
    mov x9, sp
    str x9, [x0]
    msr daifset, #2
    mov sp, x3
    msr sp_el0, x2
    msr elr_el1, x1
    msr spsr_el1, xzr
    msr fpcr, xzr
    msr fpsr, xzr
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    movi v25.2d, #0
    movi v26.2d, #0
    movi v27.2d, #0
    movi v28.2d, #0
    movi v29.2d, #0
    movi v30.2d, #0
    movi v31.2d, #0
    mrs x18, tpidr_el0
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x16, xzr
    mov x17, xzr
    mov x19, xzr
    mov x20, xzr
    mov x21, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    mov x26, xzr
    mov x27, xzr
    mov x28, xzr
    mov x29, xzr
    mov x30, xzr
    eret
    .seh_endproc

    .globl nk_callback_return
// x0 = saved_sp from CallbackFrame, w1 = NTSTATUS to return from nk_call_user_mode.
// Entered with IRQs masked (`daifset #2`) after thread state has been restored.
nk_callback_return:
    .seh_proc nk_callback_return
    .seh_endprologue
    mov sp, x0
    mov w0, w1
    mrs x18, tpidr_el1
    ldp x9, x10, [sp, #160]
    msr fpcr, x9
    msr fpsr, x10
    adrp x11, NK_PAN_ENABLED
    ldrb w11, [x11, :lo12:NK_PAN_ENABLED]
    cbz w11, 3f
    ldr x10, [sp, #176]
    cbnz x10, 2f
    .inst 0xd500419f
    b 3f
2:
    .inst 0xd500409f
3:
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #192
    ret                                 // IRQs masked, for the caller
    .seh_endproc
"#
);

unsafe extern "C" {
    fn nk_enter_user_mode(pc: u64, sp: u64, arg0: u64, arg1: u64, ksp_top: u64) -> !;
    fn nk_call_user_mode(
        frame: *mut CallbackFrame,
        user_pc: u64,
        user_sp: u64,
        cb_sp_top: u64,
    ) -> NTSTATUS;
}

/// Whether `va` is a valid EL0 user virtual address below `MmUserProbeAddress`.
const fn is_valid_user_va(va: u64) -> bool {
    va < crate::memory::user::USER_PROBE_ADDRESS
}

/// Transition the current thread into EL0 at `(pc, sp)` with `arg0` in `x0`
/// and `arg1` in `x1`.
///
/// # Safety
/// The current thread must belong to a user address space with valid EL0
/// mappings at `pc` (executable) and `sp` (writable stack), at `PASSIVE_LEVEL`
/// with no locks held.
pub(crate) unsafe fn enter_user_mode(pc: u64, sp: u64, arg0: u64, arg1: u64) -> ! {
    let (_, stack_top) = thread::active_stack_bounds();
    let ksp_top = stack_top & !15;
    // SAFETY: per the contract; `ksp_top` is the aligned top of this thread's kernel stack.
    unsafe { nk_enter_user_mode(pc, sp, arg0, arg1, ksp_top) }
}

/// Build an ARM64 `CONTEXT` from an EL0 trap `Frame`.
fn context_from_frame(frame: &Frame) -> CONTEXT {
    let mut c: CONTEXT = nk_pod::zeroed();
    c.ContextFlags = CONTEXT_FULL;
    c.Cpsr = (frame.spsr & SPSR_NZCV) as u32;
    c.X.copy_from_slice(&frame.x[..29]);
    c.Fp = frame.x[29];
    c.Lr = frame.x[30];
    c.Sp = frame.sp;
    c.Pc = frame.elr;
    for (v, [low, high]) in c.V.iter_mut().zip(frame.q) {
        (v.Low, v.High) = (low, high as i64);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ARM64 FPCR and FPSR are 32-bit architectural registers stored in 64-bit Frame slots"
    )]
    let (fpcr, fpsr) = (frame.fpcr as u32, frame.fpsr as u32);
    c.Fpcr = fpcr;
    c.Fpsr = fpsr;
    c
}

/// The context a new thread enters user mode with, but for the loader's
/// initialization before it: a call of `entry(argument0, argument1)` on the
/// stack that ends at `stack_top`.
pub(crate) fn initial_user_context(
    entry: u64,
    stack_top: u64,
    argument0: u64,
    argument1: u64,
) -> CONTEXT {
    let mut c: CONTEXT = nk_pod::zeroed();
    c.ContextFlags = CONTEXT_FULL;
    c.Pc = entry;
    c.Sp = (stack_top - 0x20) & !0xF;
    c.X[0] = argument0;
    c.X[1] = argument1;
    c
}

/// The parts of a context [`read_user_context`] knows.
pub(crate) const CONTEXT_PARTS: u32 = 0xF;

/// `CONTEXT_ARM64_DEBUG_REGISTERS`, without the architecture's bit.
const DEBUG_REGISTERS: u32 = 0x8;

/// Copy the parts of `from` that `parts` names to `into`.
fn copy_context(into: &mut CONTEXT, from: &CONTEXT, parts: u32) {
    if parts & CONTEXT_CONTROL & 0xFF != 0 {
        (into.Pc, into.Sp, into.Cpsr) = (from.Pc, from.Sp, from.Cpsr);
        (into.Fp, into.Lr) = (from.Fp, from.Lr);
    }
    if parts & CONTEXT_INTEGER & 0xFF != 0 {
        into.X = from.X;
    }
    if parts & CONTEXT_FLOATING_POINT & 0xFF != 0 {
        (into.V, into.Fpcr, into.Fpsr) = (from.V, from.Fpcr, from.Fpsr);
    }
    if parts & DEBUG_REGISTERS != 0 {
        (into.Bcr, into.Bvr) = (from.Bcr, from.Bvr);
        (into.Wcr, into.Wvr) = (from.Wcr, from.Wvr);
    }
}

/// Whether `context` asks for what NK does not keep per thread: a hardware
/// breakpoint or watchpoint.
pub(crate) fn context_unsupported(context: &CONTEXT) -> bool {
    context.ContextFlags & DEBUG_REGISTERS != 0
        && context
            .Bcr
            .iter()
            .chain(&context.Wcr)
            .any(|&control| control & 1 != 0)
}

/// Where the running thread's user-mode registers are.
enum OwnFrame {
    /// In the frame of a system call or of another trap: they are the same.
    Trap(*mut Frame),
    /// It has not been in user mode: in the context it will start with, a
    /// user address.
    Start(crate::memory::user::UserPtr<CONTEXT>),
}

fn own_frame() -> Option<OwnFrame> {
    let frame = match crate::kcore::suspend::user_frame() {
        UserFrameKind::None => return None,
        UserFrameKind::Trap(at) => at,
        UserFrameKind::Start(at) => {
            return crate::memory::user::UserPtr::from_u64(at).map(OwnFrame::Start);
        }
        UserFrameKind::SystemCall => {
            let me = thread::CurrentThread::current().ptr();
            // SAFETY: `me` is the running thread.
            unsafe { thread::object_field!(me, thread_layout::TRAP_FRAME, u64).read() }
        }
    };
    (frame != 0).then(|| {
        OwnFrame::Trap(core::ptr::with_exposed_provenance_mut(
            crate::rt::usize_from_u64(frame),
        ))
    })
}

/// Read the parts of the running thread's user-mode registers that
/// `into.ContextFlags` names. False if it has none to read. The caller sees
/// to it that nothing else touches the frame (`kcore::suspend`).
pub(crate) fn read_user_context(into: &mut CONTEXT, _xstate: Option<&mut ContextXState>) -> bool {
    let now = match own_frame() {
        // SAFETY: the frame is live on this thread's stack, and per the
        // contract no reference to it is.
        Some(OwnFrame::Trap(frame)) => context_from_frame(unsafe { &*frame }),
        Some(OwnFrame::Start(context)) => match crate::memory::user::read_pod_user(context) {
            Ok(context) => context,
            Err(_) => return false,
        },
        None => return false,
    };
    copy_context(into, &now, into.ContextFlags);
    into.ContextFlags |= CONTEXT_ARM64;
    true
}

/// Change the running thread's user-mode registers as `from` says, made safe
/// for user mode. As for [`read_user_context`].
pub(crate) fn write_user_context(from: &CONTEXT, _xstate: Option<&ContextXState>) -> bool {
    match own_frame() {
        Some(OwnFrame::Trap(frame)) => {
            // SAFETY: the frame is live on this thread's stack, and per the
            // contract no other reference to it is.
            UserFrame::new(unsafe { &mut *frame }).apply_context(from);
            true
        }
        Some(OwnFrame::Start(context)) => {
            let Ok(mut start) = crate::memory::user::read_pod_user(context) else {
                return false;
            };
            copy_context(&mut start, from, from.ContextFlags);
            crate::memory::user::write_pod_user(context, &start).is_ok()
        }
        None => false,
    }
}

/// The end of a trap from user mode, but for one that ends the thread's
/// kernel stay some other way: do what is left before user mode
/// (`suspend::before_user`), or end the thread. Interrupts are off, on entry
/// and return.
///
/// # Safety
/// `frame` is the live frame of the trap, with no reference to it.
pub(crate) unsafe fn leave_user_trap(frame: *mut Frame) -> u8 {
    let me = thread::CurrentThread::current();
    if !me.is_terminating()
        && (crate::kcore::suspend::wants_stop() || crate::kcore::apc::user_pending())
    {
        // SAFETY: about to return to EL0, at PASSIVE_LEVEL.
        unsafe { super::enable_interrupts() };
        crate::kcore::suspend::before_user(|| {
            // SAFETY: the frame is held for this call.
            deliver_user_apc(unsafe { &mut *frame });
        });
        super::disable_interrupts();
    }
    if me.is_terminating() {
        // SAFETY: per the contract; nothing returns to the frame but the
        // callback return this may set up in it.
        return finish_user_trap_exit(unsafe { &mut *frame });
    }
    0
}

/// Sanitizing view over an EL0 trap `Frame` returning via `eret`.
///
/// Construction masks `SPSR_EL1` to `SPSR_NZCV` (enforcing EL0t mode and
/// unmasked interrupts), and every `Pc`/`Sp` mutation checks [`is_valid_user_va`].
struct UserFrame<'a>(&'a mut Frame);

impl<'a> UserFrame<'a> {
    fn new(frame: &'a mut Frame) -> Self {
        frame.spsr &= SPSR_NZCV;
        Self(frame)
    }

    fn set_pc(&mut self, pc: u64) {
        self.0.elr = if is_valid_user_va(pc) { pc } else { 0 };
    }

    fn set_sp(&mut self, sp: u64) {
        self.0.sp = if is_valid_user_va(sp) { sp } else { 0 };
    }

    fn set_cpsr(&mut self, cpsr: u32) {
        self.0.spsr = u64::from(cpsr) & SPSR_NZCV;
    }

    fn redirect_to(&mut self, dispatcher: u64, new_sp: u64) {
        self.set_pc(dispatcher);
        self.set_sp(new_sp);
        self.0.spsr &= SPSR_NZCV;
    }

    /// Apply a user-supplied ARM64 `CONTEXT` to the EL0 trap `Frame`.
    fn apply_context(&mut self, c: &CONTEXT) {
        let flags = c.ContextFlags;
        if (flags & (CONTEXT_CONTROL & 0xFF)) != 0 {
            self.set_pc(c.Pc);
            self.set_sp(c.Sp);
            self.0.x[29] = c.Fp;
            self.0.x[30] = c.Lr;
            self.set_cpsr(c.Cpsr);
        }
        if (flags & (CONTEXT_INTEGER & 0xFF)) != 0 {
            self.0.x[..29].copy_from_slice(&c.X);
        }
        if (flags & (CONTEXT_FLOATING_POINT & 0xFF)) != 0 {
            for (slot, v) in self.0.q.iter_mut().zip(&c.V) {
                *slot = [v.Low, v.High.cast_unsigned()];
            }
            self.0.fpcr = u64::from(c.Fpcr);
            self.0.fpsr = u64::from(c.Fpsr);
        }
    }
}

/// Push a `KiUserApcDispatcher` frame (`CONTEXT` + `KCONTINUE_ARGUMENT`) onto
/// the EL0 stack below `sp`, returning the new aligned `SP_EL0`.
fn push_apc_frame(sp: u64, ctx: &CONTEXT) -> Option<u64> {
    let extra_offset = crate::rt::usize_from_u64(USER_FRAME_EXTRA_OFFSET);
    let frame_bytes = extra_offset + size_of::<KCONTINUE_ARGUMENT>();
    let writer = crate::memory::user::UserStackWriter::reserve(sp, frame_bytes)?;
    let cont_arg = KCONTINUE_ARGUMENT {
        ContinueType: KCONTINUE_APC,
        ContinueFlags: KCONTINUE_FLAG_TEST_ALERT,
        Reserved: [0; 2],
    };
    writer.write_pod(0, ctx).ok()?;
    writer.write_pod(extra_offset, &cont_arg).ok()?;
    Some(writer.new_sp())
}

/// Push a `KiUserExceptionDispatcher` frame (`CONTEXT` + `USER_EXCEPTION_RECORD`)
/// onto the EL0 stack below `sp`, returning the new aligned `SP_EL0`.
fn push_exception_frame(sp: u64, ctx: &CONTEXT, exc: &USER_EXCEPTION_RECORD) -> Option<u64> {
    let extra_offset = crate::rt::usize_from_u64(USER_FRAME_EXTRA_OFFSET);
    let frame_bytes = extra_offset + size_of::<USER_EXCEPTION_RECORD>();
    let writer = crate::memory::user::UserStackWriter::reserve(sp, frame_bytes)?;
    writer.write_pod(0, ctx).ok()?;
    writer.write_pod(extra_offset, exc).ok()?;
    Some(writer.new_sp())
}

/// Look up the current user process's `MappedSysDll`, if it is a user process.
fn current_sysdll() -> Option<crate::process::sysdll::MappedSysDll> {
    crate::process::process::CurrentProcess::get()?.with(|proc| {
        if proc.is_system() {
            return None;
        }
        proc.user_state().map(|s| s.sysdll)
    })
}

/// Offset from `SP_EL0` to `EXCEPTION_RECORD` / `KCONTINUE_ARGUMENT` on ARM64
/// (right after the 16-byte-aligned `CONTEXT`).
const USER_FRAME_EXTRA_OFFSET: u64 = ((size_of::<CONTEXT>() as u64) + 15) & !15;

/// Deliver a pending user-mode APC by redirecting `frame` to `KiUserApcDispatcher`.
pub(super) fn deliver_user_apc(frame: &mut Frame) -> bool {
    let Some(sysdll) = current_sysdll() else {
        return false;
    };
    let Some((normal, ctx_arg, arg1, arg2)) = crate::kcore::apc::pop_user_apc() else {
        return false;
    };
    let ctx = context_from_frame(frame);
    let Some(new_sp) = push_apc_frame(frame.sp, &ctx) else {
        crate::process::user::request_terminate_current_process(STATUS_ACCESS_VIOLATION);
        return false;
    };
    let mut uf = UserFrame::new(frame);
    uf.redirect_to(sysdll.ki_user_apc_dispatcher, new_sp);
    uf.0.x[0] = ctx_arg;
    uf.0.x[1] = arg1;
    uf.0.x[2] = arg2;
    uf.0.x[3] = normal;
    true
}

#[cfg(feature = "selftest")]
pub(crate) use crate::testhooks::{
    observed_exception, set_exception_observer, set_test_callback_dispatcher,
};

/// Dispatch an EL0 hardware exception (`STATUS_ACCESS_VIOLATION`,
/// `STATUS_PRIVILEGED_INSTRUCTION`, `STATUS_BREAKPOINT`, etc.) either to the
/// `user.stub` observer when armed, to `KiUserExceptionDispatcher`, or by
/// terminating the process when no user dispatcher is mapped.
pub(crate) fn handle_user_exception(frame: &mut Frame, code: u32, params: &[u64]) -> u8 {
    if crate::testhooks::capture_user_observer(
        code,
        frame.elr,
        params.first().copied().unwrap_or(0),
        params.get(1).copied().unwrap_or(0),
    ) {
        // SAFETY: selftest observer thread holds no NK guards or callbacks.
        unsafe { thread::exit() };
    }
    let Some(sysdll) = current_sysdll() else {
        return terminate_user_trap(frame, code as NTSTATUS);
    };
    let ctx = context_from_frame(frame);
    let mut exc = USER_EXCEPTION_RECORD {
        ExceptionCode: code,
        ExceptionFlags: 0,
        ExceptionRecord: capture::UserVa::NULL,
        ExceptionAddress: capture::UserVa::from_u64(frame.elr),
        NumberParameters: u32::try_from(params.len().min(15)).unwrap_or(15),
        __unusedAlignment: 0,
        ExceptionInformation: [0; 15],
    };
    for (slot, &val) in exc.ExceptionInformation.iter_mut().zip(params) {
        *slot = val;
    }
    if crate::debug::trace_miss() {
        crate::debug::calltrace::exception(frame.elr, frame.sp);
    }
    let Some(new_sp) = push_exception_frame(frame.sp, &ctx, &exc) else {
        return terminate_user_trap(frame, code as NTSTATUS);
    };
    let mut uf = UserFrame::new(frame);
    uf.redirect_to(sysdll.ki_user_exception_dispatcher, new_sp);
    uf.0.x[0] = new_sp + USER_FRAME_EXTRA_OFFSET;
    uf.0.x[1] = new_sp;
    0
}

pub(crate) fn continue_with_context(
    rq: &capture::Requestor<'_>,
    ctx: &CONTEXT,
    test_alert: bool,
) -> NtResult {
    if (ctx.ContextFlags & (CONTEXT_CONTROL & 0xFF)) != 0
        && (!is_valid_user_va(ctx.Pc) || !is_valid_user_va(ctx.Sp))
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: active syscall trap frame lives on the current thread's kernel stack.
    let tf_ptr = unsafe { thread::object_field!(me, thread_layout::TRAP_FRAME, u64).read() };
    if tf_ptr == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // Until it is whole, no kernel APC of a context request may see it.
    let _frame = crate::kcore::suspend::hold_frame();
    // SAFETY: `tf_ptr` is the live mutable `Frame` belonging to this `svc` syscall.
    unsafe {
        let frame = &mut *core::ptr::with_exposed_provenance_mut::<Frame>(
            crate::rt::usize_from_u64(tf_ptr),
        );
        UserFrame::new(frame).apply_context(ctx);
    }
    if test_alert {
        crate::kcore::apc::test_alert(rq.mode()).ok();
    }
    thread::set_force_iret(true);
    Ok(NtSuccess::SUCCESS)
}

/// Dispatch an already-captured `NtRaiseException` (`first_chance != 0`
/// redirects to `KiUserExceptionDispatcher`; `first_chance == 0` terminates).
pub(crate) fn raise_exception_captured(
    exc: &EXCEPTION_RECORD,
    ctx: &CONTEXT,
    first_chance: u8,
) -> NtResult {
    if first_chance == 0 {
        let pid = crate::process::process::current_pid();
        kprintln!(
            "user: unhandled exception {:#010x} at {:#x} in pid {pid}",
            exc.ExceptionCode,
            exc.ExceptionAddress.addr()
        );
        crate::process::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(NtSuccess::SUCCESS);
    }
    let Some(sysdll) = current_sysdll() else {
        crate::process::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(NtSuccess::SUCCESS);
    };
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: active syscall trap frame lives on the current thread's kernel stack.
    let tf_ptr = unsafe { thread::object_field!(me, thread_layout::TRAP_FRAME, u64).read() };
    if tf_ptr == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let user_exc = USER_EXCEPTION_RECORD {
        ExceptionCode: exc.ExceptionCode,
        ExceptionFlags: exc.ExceptionFlags,
        ExceptionRecord: capture::UserVa::from_usize(exc.ExceptionRecord.addr()),
        ExceptionAddress: capture::UserVa::from_usize(exc.ExceptionAddress.addr()),
        NumberParameters: exc.NumberParameters,
        __unusedAlignment: 0,
        ExceptionInformation: exc.ExceptionInformation,
    };
    let Some(new_sp) = push_exception_frame(ctx.Sp, ctx, &user_exc) else {
        crate::process::user::request_terminate_current_process(exc.ExceptionCode as NTSTATUS);
        return Ok(NtSuccess::SUCCESS);
    };
    // Until it is whole, no kernel APC of a context request may see it.
    let _frame = crate::kcore::suspend::hold_frame();
    // SAFETY: `tf_ptr` is the live mutable `Frame` belonging to this `svc` syscall.
    unsafe {
        let frame = &mut *core::ptr::with_exposed_provenance_mut::<Frame>(
            crate::rt::usize_from_u64(tf_ptr),
        );
        let mut uf = UserFrame::new(frame);
        uf.apply_context(ctx);
        uf.redirect_to(sysdll.ki_user_exception_dispatcher, new_sp);
        uf.0.x[0] = new_sp + USER_FRAME_EXTRA_OFFSET;
        uf.0.x[1] = new_sp;
    }
    thread::set_force_iret(true);
    Ok(NtSuccess::SUCCESS)
}

/// Chained kernel callback frame living on the thread's kernel stack during an
/// active `KeUserModeCallback`.
#[repr(C)]
struct CallbackFrame {
    /// Kernel `SP_EL1` saved by `nk_call_user_mode` (must stay at offset 0).
    saved_sp: u64,
    /// Previous `CallbackFrame` on this thread's stack, or null.
    prev: *mut CallbackFrame,
    /// Saved `KTHREAD.TrapFrame` of the syscall that invoked `KeUserModeCallback`.
    saved_tf: u64,
    /// Saved `PreviousMode` at the time of `KeUserModeCallback`.
    saved_prev_mode: capture::PreviousMode,
    _pad: [u8; 7],
    /// Output buffer pointer returned by `NtCallbackReturn`.
    out_buffer: *mut c_void,
    /// Output byte length returned by `NtCallbackReturn`.
    out_length: u32,
    _pad2: u32,
}

/// Windows 10 ARM64 `UCALLOUT_FRAME` pushed on the EL0 stack for
/// `KiUserCallbackDispatcher`.
#[repr(C)]
#[derive(Clone, Copy)]
struct UCalloutFrame {
    buffer: u64,
    length: u32,
    api_number: u32,
    machine_sp: u64,
    machine_pc: u64,
}

nk_pod::impl_pod_struct!(UCalloutFrame {
    buffer: u64,
    length: u32,
    api_number: u32,
    machine_sp: u64,
    machine_pc: u64,
});

const _: () = {
    assert!(size_of::<UCalloutFrame>() == 0x20);
    assert!(offset_of!(UCalloutFrame, buffer) == 0x00);
    assert!(offset_of!(UCalloutFrame, length) == 0x08);
    assert!(offset_of!(UCalloutFrame, api_number) == 0x0C);
    assert!(offset_of!(UCalloutFrame, machine_sp) == 0x10);
    assert!(offset_of!(UCalloutFrame, machine_pc) == 0x18);
};

/// [`KeUserModeCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// synchronously invoke EL0 callback `PEB->KernelCallbackTable[api_number]`
/// via `ntdll!KiUserCallbackDispatcher` and resume when user mode calls
/// `NtCallbackReturn`.
///
/// # Safety
/// `input_buffer` must be readable for `input_length` bytes when `input_length > 0`;
/// `output_buffer` and `output_length` must be valid writable kernel pointers.
pub(crate) unsafe extern "C" fn KeUserModeCallback(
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
    if crate::kcore::irql::current() != crate::kcore::irql::PASSIVE_LEVEL {
        return STATUS_INVALID_PARAMETER;
    }
    let me = thread::CurrentThread::current().ptr();
    let apc_disable =
        thread::CurrentThread::get().map_or(0, |ct| ct.thread().combined_apc_disable());
    let nest_slot = thread::object_field!(me, thread_layout::CALLBACK_NESTING_LEVEL, u8);
    // SAFETY: `me` is the running thread; read its callback nesting counter.
    let nesting = unsafe { nest_slot.read() };
    let tf_slot = thread::object_field!(me, thread_layout::TRAP_FRAME, u64);
    // SAFETY: `me` is the running thread; read its active trap frame pointer.
    let tf_ptr = unsafe { tf_slot.read() };
    if apc_disable != 0 || tf_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if nesting >= thread::MAX_CALLBACK_NESTING {
        return STATUS_STACK_OVERFLOW;
    }

    let dispatcher = if let Some(sysdll) = current_sysdll() {
        sysdll.ki_user_callback_dispatcher
    } else {
        crate::testhooks::test_callback_dispatcher()
    };
    if dispatcher == 0 || !is_valid_user_va(dispatcher) {
        return STATUS_INVALID_PARAMETER;
    }

    // Use a raw pointer to the active syscall `Frame` (never `&mut Frame`)
    // because `syscall_dispatch` remains suspended on this thread's kernel stack
    // across `KeUserModeCallback` / `NtCallbackReturn`.
    let frame: *mut Frame =
        core::ptr::with_exposed_provenance_mut(crate::rt::usize_from_u64(tf_ptr));
    // SAFETY: `frame` points to the live `Frame` on this thread's kernel stack;
    // no mutable reference to `frame` exists while reading these fields.
    let frame_ref = unsafe { &*frame };
    let (old_user_sp, frame_elr) = (frame_ref.sp, frame_ref.elr);
    let Some(aligned_in) = (input_length as usize).checked_add(15).map(|n| n & !15) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let Some(frame_bytes) = aligned_in.checked_add(size_of::<UCalloutFrame>()) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let Some(writer) = crate::memory::user::UserStackWriter::reserve(old_user_sp, frame_bytes)
    else {
        return STATUS_ACCESS_VIOLATION;
    };
    if writer.probe_top_down().is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    let new_sp = writer.new_sp();
    let user_buf = new_sp + size_of::<UCalloutFrame>() as u64;
    if input_length > 0 {
        // SAFETY: `input_buffer` is readable for `input_length` bytes per contract.
        if unsafe {
            writer.write_raw(
                size_of::<UCalloutFrame>(),
                input_buffer.cast::<u8>(),
                input_length as usize,
            )
        }
        .is_err()
        {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    let uframe = UCalloutFrame {
        buffer: user_buf,
        length: input_length,
        api_number,
        machine_sp: old_user_sp,
        machine_pc: frame_elr,
    };
    if writer.write_pod(0, &uframe).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }

    let Some(cb_stack) = crate::memory::stack::alloc() else {
        return STATUS_STACK_OVERFLOW;
    };

    let mut kframe = CallbackFrame {
        saved_sp: 0,
        prev: thread::callback_frame().cast::<CallbackFrame>(),
        saved_tf: tf_ptr,
        saved_prev_mode: thread::previous_mode(),
        _pad: [0; 7],
        out_buffer: core::ptr::null_mut(),
        out_length: 0,
        _pad2: 0,
    };

    let cb_top = cb_stack.top();
    // SAFETY: `cb_stack` is freshly allocated and exclusively owned by `me`.
    if let Err(seg) = unsafe { thread::push_segment(cb_stack) } {
        // SAFETY: `seg` was returned unattached from `push_segment` and is exclusively owned.
        unsafe { crate::memory::stack::free(seg) };
        return STATUS_STACK_OVERFLOW;
    }
    // From here to user mode, and from there until the frame is whole again,
    // no kernel APC may come and see or set the registers.
    super::disable_interrupts();
    // Not the one read before: the context may have been set since.
    // SAFETY: `frame` points to this thread's live syscall `Frame`.
    let old_user_sp = unsafe { (*frame).sp };
    // SAFETY: as above.
    unsafe { (*frame).sp = new_sp };
    let outer = crate::kcore::suspend::enter_kernel(crate::kcore::suspend::UserFrame::SYSTEM_CALL);
    let nest_slot = thread::object_field!(me, thread_layout::CALLBACK_NESTING_LEVEL, u8);
    // SAFETY: `me` is the running thread; update its callback nesting counter.
    unsafe { nest_slot.write(nesting + 1) };
    // SAFETY: `kframe` stays pinned on this outer stack until `NtCallbackReturn`.
    unsafe { thread::set_callback_frame((&raw mut kframe).cast::<u8>()) };

    // SAFETY: `kframe` is pinned on our outer stack; `dispatcher` and `new_sp` are
    // validated EL0 addresses; `cb_top` is the top of our newly pushed segment.
    let status = unsafe { nk_call_user_mode(&raw mut kframe, dispatcher, new_sp, cb_top) };

    crate::kcore::suspend::leave_kernel(outer);
    // SAFETY: `frame` remains live on our outer syscall stack.
    unsafe { (*frame).sp = old_user_sp };
    // SAFETY: back at the PASSIVE_LEVEL this was called at.
    unsafe { super::enable_interrupts() };
    // SAFETY: `nk_call_user_mode` switched SP_EL1 back onto our outer stack.
    unsafe { thread::pop_segment(false) };
    // SAFETY: caller guarantees `output_buffer` is a valid writable kernel pointer.
    unsafe { output_buffer.write(kframe.out_buffer) };
    // SAFETY: caller guarantees `output_length` is a valid writable kernel pointer.
    unsafe { output_length.write(kframe.out_length) };
    status
}

/// Unlink the innermost active [`CallbackFrame`] on `me` with IRQs masked
/// (`daifset #2`) and restore the suspended outer kernel frame's thread state.
///
/// Leaves IRQs masked so the caller can return disposition `2` to
/// `nk_trap_common`, which transfers directly to `nk_callback_return` (whose
/// caller unmasks them).
///
/// # Safety
/// Must be called on the running thread `me` at the `trap_handler` return
/// boundary (all inner Rust frames must return immediately with disposition `2`
/// without re-enabling IRQs).
unsafe fn pop_callback_frame_masked(me: *mut thread::Thread) -> Option<u64> {
    let frame_ptr = thread::callback_frame().cast::<CallbackFrame>();
    if frame_ptr.is_null() {
        return None;
    }
    // SAFETY: `frame_ptr` points to the live `CallbackFrame` on this thread's kernel stack.
    let frame_ref = unsafe { &*frame_ptr };
    let saved_sp = frame_ref.saved_sp;
    let prev = frame_ref.prev;
    let saved_tf = frame_ref.saved_tf;
    let saved_prev_mode = frame_ref.saved_prev_mode;

    // SAFETY: caller is at the `trap_handler` return boundary and returns disposition `2`
    // straight into `nk_callback_return`, with IRQs masked.
    unsafe { core::arch::asm!("msr daifset, #2", options(nostack)) };
    let nest_slot = thread::object_field!(me, thread_layout::CALLBACK_NESTING_LEVEL, u8);
    // SAFETY: `me` is the running thread with IRQs masked.
    let nest = unsafe { nest_slot.read() };
    // SAFETY: `me` is the running thread with IRQs masked.
    unsafe { nest_slot.write(nest.saturating_sub(1)) };
    // SAFETY: `prev` was saved from `thread::callback_frame()` when this callback started.
    unsafe { thread::set_callback_frame(prev.cast::<u8>()) };
    let tf_slot = thread::object_field!(me, thread_layout::TRAP_FRAME, u64);
    // SAFETY: `me` is the running thread; restore the suspended outer trap frame pointer.
    unsafe { tf_slot.write(saved_tf) };
    // SAFETY: restore the suspended outer `PreviousMode` on this thread.
    unsafe { thread::set_previous_mode(saved_prev_mode) };
    Some(saved_sp)
}

/// Complete a terminating EL0 hardware trap or interrupt cleanly.
///
/// If a `KeUserModeCallback` frame is active on the current thread, pops that
/// frame with IRQs masked, stores `(saved_sp, STATUS_THREAD_IS_TERMINATING)` in
/// `frame.x[0]`/`frame.x[1]`, and returns `2` so `nk_trap_common` transfers
/// directly to `nk_callback_return` after `trap_handler` returns.
/// Otherwise notifies thread exit and calls `thread::exit()`.
pub(crate) fn finish_user_trap_exit(frame: &mut Frame) -> u8 {
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: called at the end of `trap_handler` for an EL0 trap; if a
    // callback frame is active we return `2` straight to `nk_trap_common`.
    if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
        frame.x[0] = saved_sp;
        frame.x[1] = u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING.cast_unsigned());
        return 2;
    }
    // SAFETY: terminating an EL0 thread at PASSIVE_LEVEL after trap entry.
    unsafe { super::enable_interrupts() };
    let st = thread::CurrentThread::current().exit_status();
    crate::process::user::notify_thread_exit(st);
    // SAFETY: as above.
    unsafe { thread::exit() }
}

/// Mark the current process terminated with `status` and either unwind an
/// active `KeUserModeCallback` (returning `2`) or exit the thread cleanly.
pub(crate) fn terminate_user_trap(frame: &mut Frame, status: NTSTATUS) -> u8 {
    // SAFETY: terminating an EL0 trap at PASSIVE_LEVEL with no masked-IRQ guard held.
    unsafe { super::enable_interrupts() };
    crate::process::user::request_terminate_current_process(status);
    finish_user_trap_exit(frame)
}

/// [`NtCallbackReturn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// complete the innermost active [`KeUserModeCallback`] on the current thread
/// and resume the suspended kernel call stack with `(output_buffer, output_length, status)`.
///
/// Records outputs in the active `CallbackFrame` and marks the callback return
/// pending on `Thread`; the actual stack switch via `nk_callback_return` runs
/// in `nk_trap_common` only after `svc::dispatch`, `seh::system_service`,
/// `syscall_dispatch`, and `trap_handler` have returned cleanly.
///
/// # Safety
/// Must only be invoked via NT system service slot 5 from EL0.
pub(crate) unsafe extern "C" fn NtCallbackReturn(
    output_buffer: *mut c_void,
    output_length: u32,
    status: NTSTATUS,
) -> NTSTATUS {
    let frame_ptr = thread::callback_frame().cast::<CallbackFrame>();
    if frame_ptr.is_null() {
        return STATUS_NO_CALLBACK_ACTIVE;
    }
    // SAFETY: `frame_ptr` points to the live `CallbackFrame` on this thread's
    // kernel stack; only this running thread accesses its output slots.
    unsafe { (*frame_ptr).out_buffer = output_buffer };
    // SAFETY: `frame_ptr` points to this thread's live `CallbackFrame`.
    unsafe { (*frame_ptr).out_length = output_length };
    thread::set_pending_callback_return(status);
    status
}

/// Handle an EL0 `__fastfail` (`brk #0xF003`, reason code in `frame.x[0]`).
///
/// Windows treats `__fastfail` as non-continuable and bypasses user-mode SEH,
/// immediately terminating the faulting process with `STATUS_STACK_BUFFER_OVERRUN`.
pub(crate) fn handle_user_fast_fail(frame: &mut Frame) -> u8 {
    const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;
    if crate::testhooks::capture_user_observer(
        STATUS_STACK_BUFFER_OVERRUN,
        frame.elr,
        frame.x[0],
        0,
    ) {
        // SAFETY: selftest observer thread exits at PASSIVE_LEVEL with no masked-IRQ guard held.
        unsafe { super::enable_interrupts() };
        // SAFETY: selftest observer thread exits at PASSIVE_LEVEL with no guards or callbacks.
        unsafe { thread::exit() };
    }
    // SAFETY: EL0 `__fastfail` at PASSIVE_LEVEL before logging and termination.
    unsafe { super::enable_interrupts() };
    kprintln!(
        "user: __fastfail(brk 0xF003) pc={:#x} code={:#x} sp={:#x}",
        frame.elr,
        frame.x[0],
        frame.sp
    );
    terminate_user_trap(frame, STATUS_STACK_BUFFER_OVERRUN as NTSTATUS)
}

const _: () = assert!(
    4 + crate::syscall::MAX_SERVICE_STACK_ARGS <= MAX_SYSCALL_ARGS,
    "NT service stack_args exceeds MAX_SYSCALL_ARGS - 4"
);

/// Dispatch an EL0 `svc #<nr>` system call using the Windows ARM64 ABI:
/// `nr = ESR_EL1[15:0]`, `args[0..8] = x0..x7`, `args[8..] = [SP_EL0 + (i-8)*8]`,
/// return value written to `x0`.
///
/// Entered and left with interrupts off.
///
/// Returns `0` for normal `eret` return, or `2` when `(frame.x[0], frame.x[1])`
/// hold `(saved_sp, status)` for `nk_trap_common` to hand to `nk_callback_return`.
///
/// # Safety
/// `frame` must point to the live EL0 exception `Frame` on this thread's kernel
/// stack; takes `*mut Frame` (not `&mut`) so `KeUserModeCallback` / `NtContinue`
/// can access `KTHREAD.TrapFrame` without violating Rust aliasing rules.
pub(crate) unsafe fn syscall_dispatch(frame: *mut Frame) -> u8 {
    // SAFETY: `frame` points to the live trap `Frame` on our kernel stack;
    // no mutable reference to `frame` exists while reading the syscall arguments.
    let frame_ref = unsafe { &*frame };
    let mut reg_args = [0usize; 8];
    for (i, slot) in reg_args.iter_mut().enumerate() {
        *slot = crate::rt::usize_from_u64(frame_ref.x[i]);
    }
    let nr = (frame_ref.esr & 0xFFFF) as u32;
    let user_sp = frame_ref.sp;
    let me = thread::CurrentThread::current().ptr();
    let tf_slot = thread::object_field!(me, thread_layout::TRAP_FRAME, u64);
    // SAFETY: `me` is the running thread; read its previous `TrapFrame` pointer.
    let old_tf = unsafe { tf_slot.read() };
    // SAFETY: `me` is the running thread; publish the active syscall `Frame` pointer.
    unsafe { tf_slot.write(frame.expose_provenance() as u64) };
    let old_frame =
        crate::kcore::suspend::enter_kernel(crate::kcore::suspend::UserFrame::SYSTEM_CALL);
    // Not sooner: a kernel APC may want the user frame.
    // SAFETY: a system call begins at PASSIVE_LEVEL with nothing held.
    unsafe { super::enable_interrupts() };
    let nr_slot = thread::object_field!(me, thread_layout::SYSTEM_CALL_NUMBER, u32);
    // SAFETY: `me` is the running thread; record its active system call number.
    unsafe { nr_slot.write(nr) };
    let arg0_slot = thread::object_field!(me, thread_layout::FIRST_ARGUMENT, u64);
    // SAFETY: `me` is the running thread; record its active first syscall argument.
    unsafe { arg0_slot.write(reg_args[0] as u64) };
    // SAFETY: entering an EL0 syscall; set `PreviousMode` to `User` and save prior value.
    let old_mode = unsafe { thread::set_previous_mode(capture::PreviousMode::User) };
    crate::debug::calltrace::enter(
        nr,
        [
            frame_ref.x[0],
            frame_ref.x[1],
            frame_ref.x[2],
            frame_ref.x[3],
        ],
        user_sp,
    );

    let mut args = [0usize; MAX_SYSCALL_ARGS];
    args[..8].copy_from_slice(&reg_args);

    let copy_extra_stack_args = |stack_args_above_4: u8,
                                 args: &mut [usize; MAX_SYSCALL_ARGS]|
     -> bool {
        let total = 4usize + usize::from(stack_args_above_4);
        if total <= 8 {
            return true;
        }
        if total > MAX_SYSCALL_ARGS {
            return false;
        }
        let extra = total - 8;
        let bytes = extra * 8;
        let user_src = user_sp;
        let Some(range) =
            crate::memory::user::UserRange::new(crate::rt::usize_from_u64(user_src), bytes)
        else {
            return false;
        };
        // SAFETY: `total <= MAX_SYSCALL_ARGS` guarantees `args[8..]` has room
        // for `bytes` bytes; `range` is validated.
        unsafe { crate::memory::user::copy_from_user_raw((&raw mut args[8]).cast::<u8>(), range) }
            .is_ok()
    };

    let table_id = (nr >> 12) & 0x3;
    let ret_x0: u64 = if table_id == 0 {
        let status: NTSTATUS = match syscall::meta(nr) {
            None => STATUS_INVALID_SYSTEM_SERVICE,
            Some(meta) => {
                if !copy_extra_stack_args(meta.stack_args, &mut args) {
                    STATUS_ACCESS_VIOLATION
                } else {
                    // SAFETY: `PreviousMode` is `UserMode` and all arguments are
                    // captured/copied per the NT service contract; `system_service`
                    // installs the SEH boundary so unhandled kernel exceptions
                    // stop with `SYSTEM_SERVICE_EXCEPTION`.
                    let st = crate::kcore::seh::system_service(|| unsafe {
                        syscall::dispatch(nr, &args)
                    });
                    if crate::debug::trace_svc() {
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
        u64::from(status.cast_unsigned())
    } else if table_id == 1 {
        match syscall::shadow::lookup_shadow(nr) {
            None => u64::from(STATUS_INVALID_SYSTEM_SERVICE.cast_unsigned()),
            Some(call) => {
                if !copy_extra_stack_args(call.stack_args(), &mut args) {
                    drop(call);
                    u64::from(STATUS_ACCESS_VIOLATION.cast_unsigned())
                } else {
                    // SAFETY: `PreviousMode` is `UserMode`, arguments are copied,
                    // and `call` pins the `ShadowTable` snapshot through return.
                    let ret = unsafe { call.invoke(nr, &args) };
                    if crate::debug::trace_svc() {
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
        u64::from(STATUS_INVALID_SYSTEM_SERVICE.cast_unsigned())
    };
    crate::debug::calltrace::leave(ret_x0);

    // `NtCallbackReturn` path: all inner Rust frames (`svc::dispatch`,
    // `seh::system_service`) have returned cleanly. Unlink the `CallbackFrame`
    // with IRQs masked and return disposition `2` to `nk_trap_common`.
    if let Some(cb_status) = thread::take_pending_callback_return() {
        // SAFETY: returning `2` transfers directly to `nk_callback_return` in
        // `nk_trap_common` with IRQs masked.
        if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe { (*frame).x[0] = saved_sp };
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe { (*frame).x[1] = u64::from(cb_status.cast_unsigned()) };
            crate::kcore::suspend::leave_kernel(old_frame);
            return 2;
        }
    }

    let cur = thread::CurrentThread::current();
    if !cur.is_terminating() {
        if !thread::take_force_iret() {
            // SAFETY: `frame` is exclusively ours after service dispatch returned.
            unsafe { (*frame).x[0] = ret_x0 };
        }
        crate::kcore::suspend::before_user(|| {
            // SAFETY: the frame is held for this call.
            deliver_user_apc(unsafe { &mut *frame });
        });
    }

    // If this syscall requested self-termination or another thread marked us
    // terminating while it ran, unwind any active `KeUserModeCallback` first
    // so suspended outer kernel frames run all their destructors,
    // then exit cleanly once `callback_frame()` is null.
    if cur.is_terminating() {
        // SAFETY: if a callback is active we return `2` straight to `nk_trap_common`.
        if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe { (*frame).x[0] = saved_sp };
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe {
                (*frame).x[1] =
                    u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING.cast_unsigned())
            };
            crate::kcore::suspend::leave_kernel(old_frame);
            return 2;
        }
        // SAFETY: restore saved `PreviousMode` verbatim before exiting.
        unsafe { thread::set_previous_mode(old_mode) };
        let tf_slot = thread::object_field!(me, thread_layout::TRAP_FRAME, u64);
        // SAFETY: restore saved trap frame pointer verbatim before exiting.
        unsafe { tf_slot.write(old_tf) };
        let exit_st = cur.exit_status();
        crate::process::user::notify_thread_exit(exit_st);
        // SAFETY: all syscall guards and SEH frames have unwound and no callback is active.
        unsafe { thread::exit() };
    }

    // Until user mode, so that no kernel APC sees the frame half put away.
    super::disable_interrupts();
    // This path always returns with the whole frame, changed or not.
    crate::kcore::suspend::leave_kernel(old_frame);
    // SAFETY: restore saved `PreviousMode` verbatim.
    unsafe { thread::set_previous_mode(old_mode) };
    let tf_slot = thread::object_field!(me, thread_layout::TRAP_FRAME, u64);
    // SAFETY: restore saved trap frame pointer verbatim.
    unsafe { tf_slot.write(old_tf) };
    0
}
