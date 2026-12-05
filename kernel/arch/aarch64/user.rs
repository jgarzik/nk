//! aarch64 EL0 user-mode transition, `svc` system-call dispatch, user-mode
//! exception/APC delivery, `NtContinue`/`NtContinueEx`/`NtRaiseException`,
//! and `KeUserModeCallback`/`NtCallbackReturn`.

#![allow(non_snake_case)]

use super::trap::Frame;
use crate::ke::thread;
use crate::svc::{self, MAX_SYSCALL_ARGS, capture};
use core::arch::global_asm;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
use nk_ntabi::seh::EXCEPTION_RECORD;
use nk_ntabi::seh::arm64::{
    CONTEXT, CONTEXT_CONTROL, CONTEXT_FLOATING_POINT, CONTEXT_FULL, CONTEXT_INTEGER,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INVALID_PARAMETER, STATUS_INVALID_SYSTEM_SERVICE,
    STATUS_NO_CALLBACK_ACTIVE, STATUS_STACK_OVERFLOW, STATUS_SUCCESS,
};
use nk_ntabi::thread as thread_layout;

/// SPSR_EL1 NZCV condition flags (the only bits user mode may alter via `NtContinue`).
const SPSR_NZCV: u64 = 0xF000_0000;

/// Maximum nested `KeUserModeCallback` depth (matches Windows 10).
const MAX_CALLBACK_NESTING: u8 = 32;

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
    msr daifclr, #2
    ret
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
    va < crate::mm::user::USER_PROBE_ADDRESS
}

/// Transition the current thread into EL0 at `(pc, sp)` with `arg0` in `x0`
/// and `arg1` in `x1`.
///
/// # Safety
/// The current thread must belong to a user address space with valid EL0
/// mappings at `pc` (executable) and `sp` (writable stack), at `PASSIVE_LEVEL`
/// with no locks held.
pub unsafe fn enter_user_mode(pc: u64, sp: u64, arg0: u64, arg1: u64) -> ! {
    let (_, stack_top) = thread::active_stack_bounds();
    let ksp_top = stack_top & !15;
    // SAFETY: per the contract; `ksp_top` is the aligned top of this thread's kernel stack.
    unsafe { nk_enter_user_mode(pc, sp, arg0, arg1, ksp_top) }
}

/// Build an ARM64 `CONTEXT` from an EL0 trap `Frame`.
fn context_from_frame(frame: &Frame) -> CONTEXT {
    // SAFETY: `CONTEXT` is all-zero valid.
    let mut c: CONTEXT = unsafe { core::mem::zeroed() };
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
    c.Fpcr = frame.fpcr as u32;
    c.Fpsr = frame.fpsr as u32;
    c
}

/// Apply a user-supplied ARM64 `CONTEXT` to the active EL0 trap `Frame`.
fn apply_context_to_frame(c: &CONTEXT, frame: &mut Frame) {
    let flags = c.ContextFlags;
    if (flags & (CONTEXT_CONTROL & 0xFF)) != 0 {
        frame.elr = if is_valid_user_va(c.Pc) { c.Pc } else { 0 };
        frame.sp = if is_valid_user_va(c.Sp) { c.Sp } else { 0 };
        frame.x[29] = c.Fp;
        frame.x[30] = c.Lr;
        // Keep EL0t mode and interrupts unmasked; allow only NZCV flags from user context.
        frame.spsr = u64::from(c.Cpsr) & SPSR_NZCV;
    }
    if (flags & (CONTEXT_INTEGER & 0xFF)) != 0 {
        frame.x[..29].copy_from_slice(&c.X);
    }
    if (flags & (CONTEXT_FLOATING_POINT & 0xFF)) != 0 {
        for (slot, v) in frame.q.iter_mut().zip(&c.V) {
            *slot = [v.Low, v.High as u64];
        }
        frame.fpcr = u64::from(c.Fpcr);
        frame.fpsr = u64::from(c.Fpsr);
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

/// Offset from `SP_EL0` to `EXCEPTION_RECORD` / `KCONTINUE_ARGUMENT` on ARM64
/// (right after the 16-byte-aligned `CONTEXT`).
const USER_FRAME_EXTRA_OFFSET: u64 = ((size_of::<CONTEXT>() as u64) + 15) & !15;

/// Deliver a pending user-mode APC by redirecting `frame` to `KiUserApcDispatcher`.
pub(super) fn deliver_user_apc(frame: &mut Frame) -> bool {
    let Some(sysdll) = current_sysdll() else {
        return false;
    };
    let Some((normal, ctx_arg, arg1, arg2)) = crate::ke::apc::pop_user_apc() else {
        return false;
    };
    let ctx = context_from_frame(frame);
    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<KCONTINUE_ARGUMENT>() as u64 + 15) & !15;
    let new_sp = frame.sp.saturating_sub(frame_bytes) & !15;
    let cont_arg = KCONTINUE_ARGUMENT {
        ContinueType: KCONTINUE_APC,
        ContinueFlags: KCONTINUE_FLAG_TEST_ALERT,
        Reserved: [0; 2],
    };
    let ok = crate::mm::user::UserRange::new(new_sp as usize, frame_bytes as usize).is_some_and(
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
            // SAFETY: `ctx` and `cont_arg` are fully initialized kernel values;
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
    frame.sp = new_sp;
    frame.elr = sysdll.ki_user_apc_dispatcher;
    frame.x[0] = ctx_arg;
    frame.x[1] = arg1;
    frame.x[2] = arg2;
    frame.x[3] = normal;
    frame.spsr &= SPSR_NZCV;
    true
}

/// Test observer for EL0 isolation self-tests (`selftest::user`).
static OBSERVER_ARMED: AtomicBool = AtomicBool::new(false);
static OBSERVER_CODE: AtomicU32 = AtomicU32::new(0);
static OBSERVER_PC: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO0: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO1: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "selftest")]
/// Arm or disarm the EL0 exception observer used by `user.stub`.
pub fn set_exception_observer(armed: bool) {
    if armed {
        OBSERVER_CODE.store(0, Ordering::Relaxed);
        OBSERVER_PC.store(0, Ordering::Relaxed);
        OBSERVER_INFO0.store(0, Ordering::Relaxed);
        OBSERVER_INFO1.store(0, Ordering::Relaxed);
    }
    OBSERVER_ARMED.store(armed, Ordering::Release);
}

#[cfg(feature = "selftest")]
/// Last user-mode exception recorded while the observer was armed:
/// `(code, pc, info0, info1)`.
pub fn observed_exception() -> (u32, u64, u64, u64) {
    (
        OBSERVER_CODE.load(Ordering::Acquire),
        OBSERVER_PC.load(Ordering::Acquire),
        OBSERVER_INFO0.load(Ordering::Acquire),
        OBSERVER_INFO1.load(Ordering::Acquire),
    )
}

/// Dispatch an EL0 hardware exception (`STATUS_ACCESS_VIOLATION`,
/// `STATUS_PRIVILEGED_INSTRUCTION`, `STATUS_BREAKPOINT`, etc.) either to the
/// `user.stub` observer when armed, to `KiUserExceptionDispatcher`, or by
/// terminating the process when no user dispatcher is mapped.
pub fn handle_user_exception(frame: &mut Frame, code: u32, params: &[u64]) -> u8 {
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        OBSERVER_CODE.store(code, Ordering::Relaxed);
        OBSERVER_PC.store(frame.elr, Ordering::Relaxed);
        OBSERVER_INFO0.store(params.first().copied().unwrap_or(0), Ordering::Relaxed);
        OBSERVER_INFO1.store(params.get(1).copied().unwrap_or(0), Ordering::Relaxed);
        OBSERVER_ARMED.store(false, Ordering::Release);
        // SAFETY: selftest observer thread holds no NK guards or callbacks.
        unsafe { thread::exit() };
    }
    let Some(sysdll) = current_sysdll() else {
        return terminate_user_trap(frame, code as NTSTATUS);
    };
    let ctx = context_from_frame(frame);
    let mut exc = EXCEPTION_RECORD {
        ExceptionCode: code,
        ExceptionFlags: 0,
        ExceptionRecord: core::ptr::null_mut(),
        ExceptionAddress: core::ptr::with_exposed_provenance_mut(frame.elr as usize),
        NumberParameters: params.len().min(15) as u32,
        __unusedAlignment: 0,
        ExceptionInformation: [0; 15],
    };
    for (slot, &val) in exc.ExceptionInformation.iter_mut().zip(params) {
        *slot = val;
    }
    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<EXCEPTION_RECORD>() as u64 + 15) & !15;
    let new_sp = frame.sp.saturating_sub(frame_bytes) & !15;
    let ok = crate::mm::user::UserRange::new(new_sp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(exc_dst) = crate::mm::user::UserPtr::<EXCEPTION_RECORD>::from_u64(
                new_sp + USER_FRAME_EXTRA_OFFSET,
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
        return terminate_user_trap(frame, code as NTSTATUS);
    }
    frame.sp = new_sp;
    frame.elr = sysdll.ki_user_exception_dispatcher;
    frame.x[0] = new_sp + USER_FRAME_EXTRA_OFFSET;
    frame.x[1] = new_sp;
    frame.spsr &= SPSR_NZCV;
    0
}

fn continue_with_context(
    rq: &capture::Requestor<'_>,
    ctx: &CONTEXT,
    test_alert: bool,
) -> Result<NTSTATUS, NTSTATUS> {
    if (ctx.ContextFlags & (CONTEXT_CONTROL & 0xFF)) != 0
        && (!is_valid_user_va(ctx.Pc) || !is_valid_user_va(ctx.Sp))
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let me = thread::current();
    // SAFETY: active syscall trap frame lives on the current thread's kernel stack.
    let tf_ptr = unsafe { thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read() };
    if tf_ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: `tf_ptr` is the live mutable `Frame` belonging to this `svc` syscall.
    unsafe {
        let frame = &mut *core::ptr::with_exposed_provenance_mut::<Frame>(tf_ptr as usize);
        apply_context_to_frame(ctx, frame);
    }
    if test_alert {
        let _ = crate::ke::apc::test_alert(rq);
    }
    thread::set_force_iret(true);
    Ok(STATUS_SUCCESS)
}

/// [`NtContinue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwcontinue):
/// restore the calling thread's user-mode ARM64 `CONTEXT` and optionally test for alerts/user APCs.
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
    // SAFETY: active syscall trap frame lives on the current thread's kernel stack.
    let tf_ptr = unsafe { thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read() };
    if tf_ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let frame_bytes = (USER_FRAME_EXTRA_OFFSET + size_of::<EXCEPTION_RECORD>() as u64 + 15) & !15;
    let new_sp = ctx.Sp.saturating_sub(frame_bytes) & !15;
    let ok = crate::mm::user::UserRange::new(new_sp as usize, frame_bytes as usize).is_some_and(
        |frame_range| {
            let Some(ctx_dst) = frame_range.subrange(0, size_of::<CONTEXT>()) else {
                return false;
            };
            let Some(exc_dst) = crate::mm::user::UserPtr::<EXCEPTION_RECORD>::from_u64(
                new_sp + USER_FRAME_EXTRA_OFFSET,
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
    // SAFETY: `tf_ptr` is the live mutable `Frame` belonging to this `svc` syscall.
    unsafe {
        let frame = &mut *core::ptr::with_exposed_provenance_mut::<Frame>(tf_ptr as usize);
        apply_context_to_frame(&ctx, frame);
        frame.elr = sysdll.ki_user_exception_dispatcher;
        frame.sp = new_sp;
        frame.x[0] = new_sp + USER_FRAME_EXTRA_OFFSET;
        frame.x[1] = new_sp;
        frame.spsr &= SPSR_NZCV;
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
    saved_prev_mode: i8,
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
struct UCalloutFrame {
    buffer: u64,
    length: u32,
    api_number: u32,
    machine_sp: u64,
    machine_pc: u64,
}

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
    // SAFETY: `me` is the running thread; read its APC-disable, nesting, and trap frame.
    let (apc_disable, nesting, tf_ptr) = unsafe {
        let combined = thread::object_field::<u32>(me, thread_layout::KERNEL_APC_DISABLE).read();
        let nest = thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).read();
        let tf = thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).read();
        (combined, nest, tf)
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

    // Use a raw pointer to the active syscall `Frame` (never `&mut Frame`)
    // because `syscall_dispatch` remains suspended on this thread's kernel stack
    // across `KeUserModeCallback` / `NtCallbackReturn`.
    let frame: *mut Frame = core::ptr::with_exposed_provenance_mut(tf_ptr as usize);
    // SAFETY: `frame` points to the live `Frame` on this thread's kernel stack.
    let (old_user_sp, frame_elr) = unsafe { ((*frame).sp, (*frame).elr) };
    let aligned_in = (u64::from(input_length) + 15) & !15;
    let frame_bytes = aligned_in + size_of::<UCalloutFrame>() as u64;
    let Some(raw_sp) = old_user_sp.checked_sub(frame_bytes) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let new_sp = raw_sp & !15;
    let Some(frame_range) = crate::mm::user::UserRange::new(new_sp as usize, frame_bytes as usize)
    else {
        return STATUS_ACCESS_VIOLATION;
    };

    // Touch user stack pages top-down across `[new_sp, new_sp + frame_bytes)`
    // so any `PAGE_GUARD` stack expansion fires in descending order.
    let top_page = (new_sp + frame_bytes - 1) & !0xFFF;
    let bot_page = new_sp & !0xFFF;
    let mut page = top_page;
    loop {
        let mut probe_byte = [0u8; 1];
        let probe_addr = page.max(new_sp);
        let Some(probe_range) = frame_range.subrange((probe_addr - new_sp) as usize, 1) else {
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

    let user_buf = new_sp + size_of::<UCalloutFrame>() as u64;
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
        buffer: user_buf,
        length: input_length,
        api_number,
        machine_sp: old_user_sp,
        machine_pc: frame_elr,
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
        saved_sp: 0,
        prev: thread::callback_frame().cast::<CallbackFrame>(),
        saved_tf: tf_ptr,
        saved_prev_mode: thread::ExGetPreviousMode(),
        _pad: [0; 7],
        out_buffer: core::ptr::null_mut(),
        out_length: 0,
        _pad2: 0,
    };

    // SAFETY: `cb_stack` is freshly allocated and exclusively owned by `me`;
    // `frame` and `kframe` stay pinned on this outer stack until `NtCallbackReturn`.
    unsafe {
        if let Err(seg) = thread::push_segment(cb_stack) {
            crate::mm::stack::free(seg);
            return STATUS_STACK_OVERFLOW;
        }
        (*frame).sp = new_sp;
        thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).write(nesting + 1);
        thread::set_callback_frame((&raw mut kframe).cast::<u8>());
    }

    // SAFETY: `kframe` is pinned on our outer stack; `dispatcher` and `new_sp` are
    // validated EL0 addresses; `cb_stack.top` is the top of our newly pushed segment.
    let status = unsafe { nk_call_user_mode(&raw mut kframe, dispatcher, new_sp, cb_stack.top) };

    // SAFETY: `nk_call_user_mode` switched SP_EL1 back onto our outer stack;
    // `frame`, `output_buffer`, and `output_length` are live and writable per contract.
    unsafe {
        thread::pop_segment(false);
        (*frame).sp = old_user_sp;
        output_buffer.write(kframe.out_buffer);
        output_length.write(kframe.out_length);
    }
    status
}

/// Unlink the innermost active [`CallbackFrame`] on `me` with IRQs masked
/// (`daifset #2`) and restore the suspended outer kernel frame's thread state.
///
/// Leaves IRQs masked so the caller can return disposition `2` to
/// `nk_trap_common`, which transfers directly to `nk_callback_return` (which
/// unmasks IRQs via `msr daifclr, #2; ret`).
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
    // SAFETY: `frame_ptr` points to the live `CallbackFrame` on this thread's
    // kernel stack; restore all thread state with IRQs masked.
    unsafe {
        let saved_sp = (*frame_ptr).saved_sp;
        let prev = (*frame_ptr).prev;
        let saved_tf = (*frame_ptr).saved_tf;
        let saved_prev_mode = (*frame_ptr).saved_prev_mode;

        core::arch::asm!("msr daifset, #2", options(nostack));
        let nest = thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL).read();
        thread::object_field::<u8>(me, thread_layout::CALLBACK_NESTING_LEVEL)
            .write(nest.saturating_sub(1));
        thread::set_callback_frame(prev.cast::<u8>());
        thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(saved_tf);
        thread::set_previous_mode(saved_prev_mode);
        Some(saved_sp)
    }
}

/// Complete a terminating EL0 hardware trap or interrupt cleanly.
///
/// If a `KeUserModeCallback` frame is active on the current thread, pops that
/// frame with IRQs masked, stores `(saved_sp, STATUS_THREAD_IS_TERMINATING)` in
/// `frame.x[0]`/`frame.x[1]`, and returns `2` so `nk_trap_common` transfers
/// directly to `nk_callback_return` after `trap_handler` returns.
/// Otherwise notifies thread exit and calls `thread::exit()`.
pub fn finish_user_trap_exit(frame: &mut Frame) -> u8 {
    let me = thread::current();
    // SAFETY: called at the end of `trap_handler` for an EL0 trap; if a
    // callback frame is active we return `2` straight to `nk_trap_common`.
    if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
        frame.x[0] = saved_sp;
        frame.x[1] = u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING as u32);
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
/// in `nk_trap_common` only after `svc::dispatch`, `seh::system_service`,
/// `syscall_dispatch`, and `trap_handler` have returned cleanly.
///
/// # Safety
/// Must only be invoked via NT system service slot 5 from EL0.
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
    // kernel stack; only this running thread accesses its output slots.
    unsafe {
        (*frame_ptr).out_buffer = output_buffer;
        (*frame_ptr).out_length = output_length;
    }
    thread::set_pending_callback_return(status);
    status
}

/// Handle an EL0 `__fastfail` (`brk #0xF003`, reason code in `frame.x[0]`).
///
/// Windows treats `__fastfail` as non-continuable and bypasses user-mode SEH,
/// immediately terminating the faulting process with `STATUS_STACK_BUFFER_OVERRUN`.
pub fn handle_user_fast_fail(frame: &mut Frame) -> u8 {
    const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        OBSERVER_CODE.store(STATUS_STACK_BUFFER_OVERRUN, Ordering::Relaxed);
        OBSERVER_PC.store(frame.elr, Ordering::Relaxed);
        OBSERVER_INFO0.store(frame.x[0], Ordering::Relaxed);
        OBSERVER_INFO1.store(0, Ordering::Relaxed);
        OBSERVER_ARMED.store(false, Ordering::Release);
        super::enable_interrupts();
        // SAFETY: selftest observer thread holds no NK guards or callbacks.
        unsafe { thread::exit() };
    }
    super::enable_interrupts();
    kprintln!(
        "user: __fastfail(brk 0xF003) pc={:#x} code={:#x} sp={:#x}",
        frame.elr,
        frame.x[0],
        frame.sp
    );
    terminate_user_trap(frame, STATUS_STACK_BUFFER_OVERRUN as NTSTATUS)
}

const _: () = assert!(
    4 + crate::svc::MAX_SERVICE_STACK_ARGS <= MAX_SYSCALL_ARGS,
    "NT service stack_args exceeds MAX_SYSCALL_ARGS - 4"
);

/// Dispatch an EL0 `svc #<nr>` system call using the Windows ARM64 ABI:
/// `nr = ESR_EL1[15:0]`, `args[0..8] = x0..x7`, `args[8..] = [SP_EL0 + (i-8)*8]`,
/// return value written to `x0`.
///
/// Returns `0` for normal `eret` return, or `2` when `(frame.x[0], frame.x[1])`
/// hold `(saved_sp, status)` for `nk_trap_common` to hand to `nk_callback_return`.
///
/// # Safety
/// `frame` must point to the live EL0 exception `Frame` on this thread's kernel
/// stack; takes `*mut Frame` (not `&mut`) so `KeUserModeCallback` / `NtContinue`
/// can access `KTHREAD.TrapFrame` without violating Rust aliasing rules.
pub unsafe fn syscall_dispatch(frame: *mut Frame) -> u8 {
    // SAFETY: `frame` points to the live trap `Frame` on our kernel stack.
    let (nr, user_sp, reg_args) = unsafe {
        let mut a = [0usize; 8];
        for (i, slot) in a.iter_mut().enumerate() {
            *slot = (*frame).x[i] as usize;
        }
        (((*frame).esr & 0xFFFF) as u32, (*frame).sp, a)
    };
    let me = thread::current();
    // SAFETY: `me` is the running thread; save and update its syscall metadata
    // and trap frame pointer around service dispatch.
    let (old_tf, old_mode) = unsafe {
        let tf_slot = thread::object_field::<u64>(me, thread_layout::TRAP_FRAME);
        let old_tf = tf_slot.read();
        tf_slot.write(frame.addr() as u64);
        thread::object_field::<u32>(me, thread_layout::SYSTEM_CALL_NUMBER).write(nr);
        thread::object_field::<u64>(me, thread_layout::FIRST_ARGUMENT).write(reg_args[0] as u64);
        let old_mode = thread::set_previous_mode(USER_MODE);
        (old_tf, old_mode)
    };

    let mut args = [0usize; MAX_SYSCALL_ARGS];
    args[..8].copy_from_slice(&reg_args);

    let copy_extra_stack_args =
        |stack_args_above_4: u8, args: &mut [usize; MAX_SYSCALL_ARGS]| -> bool {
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
            let Some(range) = crate::mm::user::UserRange::new(user_src as usize, bytes) else {
                return false;
            };
            // SAFETY: `total <= MAX_SYSCALL_ARGS` guarantees `args[8..]` has room
            // for `bytes` bytes; `range` is validated.
            unsafe { crate::mm::user::copy_from_user_raw((&raw mut args[8]).cast::<u8>(), range) }
                .is_ok()
        };

    let table_id = (nr >> 12) & 0x3;
    let ret_x0: u64 = if table_id == 0 {
        let status: NTSTATUS = match svc::meta(nr) {
            None => STATUS_INVALID_SYSTEM_SERVICE,
            Some(meta) => {
                if !copy_extra_stack_args(meta.stack_args, &mut args) {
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
                if !copy_extra_stack_args(call.stack_args(), &mut args) {
                    drop(call);
                    u64::from(STATUS_ACCESS_VIOLATION as u32)
                } else {
                    // SAFETY: `PreviousMode` is `UserMode`, arguments are copied,
                    // and `call` pins the `ShadowTable` snapshot through return.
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
    // with IRQs masked and return disposition `2` to `nk_trap_common`.
    if let Some(cb_status) = thread::take_pending_callback_return() {
        // SAFETY: returning `2` transfers directly to `nk_callback_return` in
        // `nk_trap_common` with IRQs masked.
        if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe {
                (*frame).x[0] = saved_sp;
                (*frame).x[1] = u64::from(cb_status as u32);
            }
            return 2;
        }
    }

    // SAFETY: `me` is the live current `Thread`.
    if !unsafe { thread::is_terminating(me) } {
        if !thread::take_force_iret() {
            // SAFETY: `frame` is exclusively ours after service dispatch returned.
            unsafe { (*frame).x[0] = ret_x0 };
        }
        if crate::ke::apc::user_pending() {
            // SAFETY: `frame` is exclusively ours.
            let _ = unsafe { deliver_user_apc(&mut *frame) };
        }
    }

    // If this syscall requested self-termination or another thread marked us
    // terminating while it ran, unwind any active `KeUserModeCallback` first
    // so suspended outer kernel frames run all their destructors,
    // then exit cleanly once `callback_frame()` is null.
    // SAFETY: `me` is the live current `Thread` at `PASSIVE_LEVEL`.
    if unsafe { thread::is_terminating(me) } {
        // SAFETY: if a callback is active we return `2` straight to `nk_trap_common`.
        if let Some(saved_sp) = unsafe { pop_callback_frame_masked(me) } {
            // SAFETY: `frame` is live on `nk_trap_common`'s stack.
            unsafe {
                (*frame).x[0] = saved_sp;
                (*frame).x[1] = u64::from(nk_ntabi::status::STATUS_THREAD_IS_TERMINATING as u32);
            }
            return 2;
        }
        // SAFETY: restore saved trap frame pointer and `PreviousMode` BEFORE exiting.
        unsafe {
            thread::set_previous_mode(if old_mode == USER_MODE {
                KERNEL_MODE
            } else {
                old_mode
            });
            thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(old_tf);
        }
        // SAFETY: `me` is the running thread with zero live guards or callbacks.
        let exit_st = unsafe { thread::exit_status(me) };
        crate::ps::user::notify_thread_exit(exit_st);
        // SAFETY: all syscall guards and SEH frames have unwound and no callback is active.
        unsafe { thread::exit() };
    }

    // SAFETY: restore saved trap frame pointer and `PreviousMode`.
    unsafe {
        thread::set_previous_mode(if old_mode == USER_MODE {
            KERNEL_MODE
        } else {
            old_mode
        });
        thread::object_field::<u64>(me, thread_layout::TRAP_FRAME).write(old_tf);
    }
    0
}
