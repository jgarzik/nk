//! Structured exception handling on arm64: the assembly the dispatcher
//! (`ke::seh`) stands on, and the conversions between Windows' `CONTEXT`
//! and the register set `crate::lib::unwind` works on.
//!
//! Four routines, each with unwind information and, where the dispatcher
//! must recognise the frame, a language handler of NK's own:
//!
//! - `nk_with_caller_context`: an exported routine that may raise is
//!   entered through it, and is handed a `CONTEXT` describing its caller
//!   as it will be once the call has returned;
//! - `nk_guarded_call`: how NK calls a driver's routine. Its frame holds
//!   the caller's guard record, which its handler acts on;
//! - `nk_call_handler_search`, `nk_call_handler_unwind`: how the
//!   dispatcher calls a language handler. The frame holds the
//!   dispatcher context in use, so that an exception raised inside the
//!   handler finds the dispatch it interrupted;
//! - `nk_restore_context`: resume at the end of an unwind.
//!
//! And `nk_fault_copy`, the one place NK touches memory that may not be
//! there (a requestor's buffer): a fault inside it is not an exception
//! but an error it returns, because the trap handler knows the
//! instructions ([`fixup`]) and resumes the routine at its way out.
//!
//! A frame's base, as a language handler is given it, is the stack
//! pointer its function was entered with.

use crate::lib::unwind::arm64::Regs;
use core::arch::global_asm;
use core::ffi::c_void;
use nk_ntabi::seh::EXCEPTION_RECORD;
use nk_ntabi::seh::arm64::{CONTEXT, CONTEXT_FULL, CONTEXT_UNWOUND_TO_CALL, DISPATCHER_CONTEXT};

pub(crate) type Context = CONTEXT;
pub(crate) type DispatcherContext = DISPATCHER_CONTEXT;
/// What a dispatcher context points to besides the context record
/// (`DISPATCHER_CONTEXT.NonVolatileRegisters`): x19-x29, then d8-d15.
pub(crate) type Nonvolatile = [u64; 19];

/// A language handler.
pub(crate) type Handler =
    unsafe extern "C" fn(*mut EXCEPTION_RECORD, u64, *mut Context, *mut DispatcherContext) -> u32;

/// Bytes below a frame's base (the stack pointer at entry) of the slot
/// where `nk_guarded_call` keeps its guard and the handler-call routines
/// their dispatcher context.
const FRAME_SLOT: u64 = 16;

global_asm!(
    r#"
    .text
    .globl nk_with_caller_context
// x16: a function `extern "C" fn(a0, a1, a2, *mut CONTEXT)`. x0-x2: its
// first three arguments, the caller's own. Calls it with a CONTEXT of
// the caller as it will be when this call has returned: `pc` the return
// address, marked as one, and every other register as it is now. x9,
// x10, x16 and x17, which a call may destroy, are recorded as they
// happen to be.
nk_with_caller_context:
    .seh_proc nk_with_caller_context
    sub sp, sp, #0x3A0
    .seh_stackalloc 0x3A0
    stp x29, x30, [sp]
    .seh_save_fplr 0
    .seh_endprologue
    add x17, sp, #16
    mov x9, #0x390
2:  sub x9, x9, #16
    add x10, x17, x9
    stp xzr, xzr, [x10]
    cbnz x9, 2b
    mov w9, #{flags_low}
    movk w9, #{flags_high}, lsl #16
    str w9, [x17]
    mrs x9, nzcv
    mrs x10, daif
    orr x9, x9, x10
    mrs x10, CurrentEL
    orr x9, x9, x10
    orr x9, x9, #1
    adrp x10, NK_PAN_ENABLED
    ldrb w10, [x10, :lo12:NK_PAN_ENABLED]
    cbz w10, 3f
    mrs x10, s3_0_c4_c2_3
    orr x9, x9, x10
3:
    str w9, [x17, #4]
    stp x0, x1, [x17, #0x08]
    stp x2, x3, [x17, #0x18]
    stp x4, x5, [x17, #0x28]
    stp x6, x7, [x17, #0x38]
    stp x8, x9, [x17, #0x48]
    stp x10, x11, [x17, #0x58]
    stp x12, x13, [x17, #0x68]
    stp x14, x15, [x17, #0x78]
    stp x16, x17, [x17, #0x88]
    stp x18, x19, [x17, #0x98]
    stp x20, x21, [x17, #0xA8]
    stp x22, x23, [x17, #0xB8]
    stp x24, x25, [x17, #0xC8]
    stp x26, x27, [x17, #0xD8]
    stp x28, x29, [x17, #0xE8]
    add x9, sp, #0x3A0
    stp x30, x9, [x17, #0xF8]
    str x30, [x17, #0x108]
    stp q0, q1, [x17, #0x110]
    stp q2, q3, [x17, #0x130]
    stp q4, q5, [x17, #0x150]
    stp q6, q7, [x17, #0x170]
    stp q8, q9, [x17, #0x190]
    stp q10, q11, [x17, #0x1B0]
    stp q12, q13, [x17, #0x1D0]
    stp q14, q15, [x17, #0x1F0]
    stp q16, q17, [x17, #0x210]
    stp q18, q19, [x17, #0x230]
    stp q20, q21, [x17, #0x250]
    stp q22, q23, [x17, #0x270]
    stp q24, q25, [x17, #0x290]
    stp q26, q27, [x17, #0x2B0]
    stp q28, q29, [x17, #0x2D0]
    stp q30, q31, [x17, #0x2F0]
    mrs x9, fpcr
    mrs x10, fpsr
    str w9, [x17, #0x310]
    str w10, [x17, #0x314]
    adrp x10, NK_PAN_ENABLED
    ldrb w10, [x10, :lo12:NK_PAN_ENABLED]
    cbz w10, 4f
    .inst 0xd500419f
4:
    mov x3, x17
    blr x16
    adrp x10, NK_PAN_ENABLED
    ldrb w10, [x10, :lo12:NK_PAN_ENABLED]
    cbz w10, 5f
    ldr w9, [sp, #20]
    tbnz w9, #22, 5f
    .inst 0xd500409f
5:
    .seh_startepilogue
    ldp x29, x30, [sp]
    .seh_save_fplr 0
    add sp, sp, #0x3A0
    .seh_stackalloc 0x3A0
    .seh_endepilogue
    ret
    .seh_endproc

    .globl nk_guarded_call
// x0: a routine. x1-x4: its arguments. x5: the caller's guard record,
// kept at `frame - 16` (`[sp, #32]`) for this routine's handler.
// x6 (`UserAccess`): 0 re-arms PAN, 1 disarms PAN, 2 preserves caller's PAN.
nk_guarded_call:
    .seh_proc nk_guarded_call
    .seh_handler {guard_handler}, @unwind, @except
    stp x29, x30, [sp, #-48]!
    .seh_save_fplr_x 48
    .seh_endprologue
    str x5, [sp, #32]
    mov x11, #0
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 1f
    mrs x11, s3_0_c4_c2_3
    cmp x6, #1
    b.hi 1f
    b.lo 0f
    .inst 0xd500409f
    b 1f
0:
    .inst 0xd500419f
1:
    str x11, [sp, #24]
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    blr x9
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 2f
    ldr x11, [sp, #24]
    tbz x11, #22, 3f
    .inst 0xd500419f
    b 2f
3:
    .inst 0xd500409f
2:
    .seh_startepilogue
    ldp x29, x30, [sp], #48
    .seh_save_fplr_x 48
    .seh_endepilogue
    ret
    .seh_endproc

// x0: the exception record. x1: the frame. x2: the context record.
// x3: the dispatcher context, kept at `frame - 16` (`[sp, #32]`).
// x4: the language handler to call with the first four.
// x5: non-zero when invoking an external handler (disarm PAN), zero for
// internal NK handlers (re-arm PAN even when entered from driver context).
    .macro nk_call_handler name, handler
    .globl \name
\name:
    .seh_proc \name
    .seh_handler \handler, @unwind, @except
    stp x29, x30, [sp, #-48]!
    .seh_save_fplr_x 48
    .seh_endprologue
    str x3, [sp, #32]
    mov x11, #0
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 1f
    mrs x11, s3_0_c4_c2_3
    cbz x5, 0f
    .inst 0xd500409f
    b 1f
0:
    .inst 0xd500419f
1:
    str x11, [sp, #24]
    blr x4
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 2f
    ldr x11, [sp, #24]
    tbz x11, #22, 3f
    .inst 0xd500419f
    b 2f
3:
    .inst 0xd500409f
2:
    .seh_startepilogue
    ldp x29, x30, [sp], #48
    .seh_save_fplr_x 48
    .seh_endepilogue
    ret
    .seh_endproc
    .endm

    nk_call_handler nk_call_handler_search, {nested_handler}
    nk_call_handler nk_call_handler_unwind, {collided_handler}

    .globl nk_fault_copy
    .globl nk_fault_copy_access
    .globl nk_fault_copy_access_end
    .globl nk_fault_copy_fixup
// x0: destination. x1: source. x2: bytes. x3: two words for a fault's
// address and kind. Copies, and returns 0; or, if a byte of either
// range cannot be read or written, fills in the two words and returns 1.
// The trap handler resumes a fault in the two instructions that touch
// the ranges at `nk_fault_copy_fixup`, with the address in x9 and the
// kind in x10.
nk_fault_copy:
    .seh_proc nk_fault_copy
    .seh_endprologue
    cbz x2, 3f
    mov x11, #0
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 5f
    mrs x11, s3_0_c4_c2_3
    .inst 0xd500409f
nk_fault_copy_access:
5:  and x12, x0, #0xFFF
    and x13, x1, #0xFFF
    cmp x12, x13
    csel x12, x12, x13, hi
    mov x13, #0x1000
    sub x12, x13, x12
    cmp x12, x2
    csel x12, x2, x12, hi
    cmp x12, #16
    b.lo 6f
    lsr x13, x12, #4
    sub x2, x2, x13, lsl #4
7:  ldp x9, x10, [x1], #16
    stp x9, x10, [x0], #16
    subs x13, x13, #1
    b.ne 7b
    cbnz x2, 5b
    b 8f
6:  sub x2, x2, x12
2:  ldrb w9, [x1], #1
    strb w9, [x0], #1
    subs x12, x12, #1
    b.ne 2b
    cbnz x2, 5b
nk_fault_copy_access_end:
8:  tbz x11, #22, 3f
    .inst 0xd500419f
3:  mov x0, #0
    ret
nk_fault_copy_fixup:
    tbz x11, #22, 4f
    .inst 0xd500419f
4:  stp x9, x10, [x3]
    mov x0, #1
    ret
    .seh_endproc

    .globl nk_restore_context
// x0: a CONTEXT. Continue at its `pc` with its stack pointer, the
// registers a call preserves and x0. Everything is loaded before the
// stack pointer moves: an interrupt is taken on the current stack, and
// would write over the context once it lay below.
nk_restore_context:
    .seh_proc nk_restore_context
    .seh_endprologue
    mov x16, x0
    ldp x19, x20, [x16, #0xA0]
    ldp x21, x22, [x16, #0xB0]
    ldp x23, x24, [x16, #0xC0]
    ldp x25, x26, [x16, #0xD0]
    ldp x27, x28, [x16, #0xE0]
    ldp x29, x30, [x16, #0xF0]
    ldp q8, q9, [x16, #0x190]
    ldp q10, q11, [x16, #0x1B0]
    ldp q12, q13, [x16, #0x1D0]
    ldp q14, q15, [x16, #0x1F0]
    ldr x0, [x16, #0x08]
    adrp x9, NK_PAN_ENABLED
    ldrb w9, [x9, :lo12:NK_PAN_ENABLED]
    cbz w9, 1f
    ldr w9, [x16, #4]
    tbz w9, #22, 2f
    .inst 0xd500419f
    b 1f
2:
    .inst 0xd500409f
1:
    ldr x17, [x16, #0x108]
    ldr x16, [x16, #0x100]
    mov sp, x16
    br x17
    .seh_endproc
"#,
    flags_low = const (CONTEXT_FULL | CONTEXT_UNWOUND_TO_CALL) & 0xFFFF,
    flags_high = const (CONTEXT_FULL | CONTEXT_UNWOUND_TO_CALL) >> 16,
    guard_handler = sym crate::kcore::seh::guard_handler,
    nested_handler = sym crate::kcore::seh::nested_handler,
    collided_handler = sym crate::kcore::seh::collided_handler,
);

#[cfg(not(feature = "unwind_audit"))]
unsafe extern "C" {
    fn nk_guarded_call(
        routine: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        guard: *const c_void,
        allow_user: u64,
    ) -> usize;
}

#[cfg(feature = "unwind_audit")]
unsafe extern "C-unwind" {
    fn nk_guarded_call(
        routine: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        guard: *const c_void,
        allow_user: u64,
    ) -> usize;
}

unsafe extern "C" {
    fn nk_call_handler_search(
        record: *mut EXCEPTION_RECORD,
        frame: u64,
        context: *mut Context,
        dispatcher: *mut DispatcherContext,
        handler: Handler,
        allow_user: u64,
    ) -> u32;
    fn nk_call_handler_unwind(
        record: *mut EXCEPTION_RECORD,
        frame: u64,
        context: *mut Context,
        dispatcher: *mut DispatcherContext,
        handler: Handler,
        allow_user: u64,
    ) -> u32;
    fn nk_restore_context(context: *const Context) -> !;
    fn nk_fault_copy(to: *mut u8, from: *const u8, len: usize, fault: *mut [u64; 2]) -> u64;
    static nk_fault_copy_access: u8;
    static nk_fault_copy_access_end: u8;
    static nk_fault_copy_fixup: u8;
}

macro_rules! caller_context_exports {
    ($(($entry:ident, $target:ident, ($($arg:ident : $ty:ty),* $(,)?) -> $ret:ty)),* $(,)?) => {
        $(
            global_asm!(concat!(
                ".text\n",
                ".globl ", stringify!($entry), "\n",
                stringify!($entry), ":\n",
                "    .seh_proc ", stringify!($entry), "\n",
                "    .seh_endprologue\n",
                "    adrp x16, ", stringify!($target), "\n",
                "    add x16, x16, :lo12:", stringify!($target), "\n",
                "    b nk_with_caller_context\n",
                "    .seh_endproc\n",
            ));
        )*
        unsafe extern "C" {
            $(
                pub(crate) fn $entry($($arg: $ty),*) -> $ret;
            )*
        }
    };
}

crate::arch::for_each_caller_context_export!(caller_context_exports);

global_asm!(
    r#"
    .text
    .globl nk_entry_ProbeForRead
// Fast-path ProbeForRead avoiding the CONTEXT + Q0-Q31 spill on valid buffers.
nk_entry_ProbeForRead:
    .seh_proc nk_entry_ProbeForRead
    stp x29, x30, [sp, #-48]!
    .seh_save_fplr_x 48
    .seh_endprologue
    stp x0, x1, [sp, #16]
    str x2, [sp, #32]
    mov x11, #0
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 2f
    mrs x11, s3_0_c4_c2_3
    .inst 0xd500419f
2:  str x11, [sp, #40]
    bl nk_probe_for_read_fast
    ldr x11, [sp, #40]
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 3f
    tbnz x11, #22, 3f
    .inst 0xd500409f
3:  cbnz w0, 1f
    .seh_startepilogue
    ldp x29, x30, [sp], #48
    .seh_save_fplr_x 48
    .seh_endepilogue
    ret
1:  ldp x0, x1, [sp, #16]
    ldr x2, [sp, #32]
    ldp x29, x30, [sp], #48
    adrp x16, nk_probe_for_read
    add x16, x16, :lo12:nk_probe_for_read
    b nk_with_caller_context
    .seh_endproc

    .globl nk_entry_ProbeForWrite
// Fast-path ProbeForWrite avoiding the CONTEXT + Q0-Q31 spill on writable buffers.
nk_entry_ProbeForWrite:
    .seh_proc nk_entry_ProbeForWrite
    stp x29, x30, [sp, #-64]!
    .seh_save_fplr_x 64
    .seh_endprologue
    stp x0, x1, [sp, #16]
    str x2, [sp, #32]
    mov x11, #0
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 2f
    mrs x11, s3_0_c4_c2_3
    .inst 0xd500419f
2:  str x11, [sp, #40]
    add x3, sp, #48
    bl nk_probe_for_write_fast
    ldr x11, [sp, #40]
    adrp x12, NK_PAN_ENABLED
    ldrb w12, [x12, :lo12:NK_PAN_ENABLED]
    cbz w12, 3f
    tbnz x11, #22, 3f
    .inst 0xd500409f
3:  cbnz w0, 1f
    .seh_startepilogue
    ldp x29, x30, [sp], #64
    .seh_save_fplr_x 64
    .seh_endepilogue
    ret
1:  cmp w0, #2
    b.eq 4f
    ldp x0, x1, [sp, #16]
    ldr x2, [sp, #32]
    ldp x29, x30, [sp], #64
    adrp x16, nk_probe_for_write
    add x16, x16, :lo12:nk_probe_for_write
    b nk_with_caller_context
4:  ldp x9, x10, [sp, #16]
    add x2, x9, x10
    ldp x0, x1, [sp, #48]
    ldp x29, x30, [sp], #64
    adrp x16, nk_probe_for_write_fault
    add x16, x16, :lo12:nk_probe_for_write_fault
    b nk_with_caller_context
    .seh_endproc
"#
);

unsafe extern "C" {
    pub(crate) fn nk_entry_ProbeForRead(
        address: *const core::ffi::c_void,
        length: usize,
        alignment: u32,
    );
    pub(crate) fn nk_entry_ProbeForWrite(
        address: *mut core::ffi::c_void,
        length: usize,
        alignment: u32,
    );
}

/// The fourth argument of a routine entered through
/// `nk_with_caller_context`, which passes only the first three: the
/// register it arrived in, as the context records it.
pub(crate) fn fourth_argument(context: &Context) -> u64 {
    context.X[3]
}

/// Argument `n` (counting from 0; 4 to 7) of a routine entered through
/// `nk_with_caller_context`: in its register, as the context records
/// it. No routine entered so has more than eight.
///
/// # Safety
/// The routine was called with more than `n` arguments.
pub(crate) unsafe fn stack_argument(context: &Context, n: usize) -> u64 {
    assert!((4..8).contains(&n), "argument {n} is not in a register");
    context.X[n]
}

/// Call `routine` with `args` through the guarded frame.
///
/// # Safety
/// `routine` is the address of an `extern "C"` function that may be
/// called with these arguments; `guard` is null or stays valid until
/// the call returns or is unwound.
pub(crate) unsafe fn guarded_call(
    routine: usize,
    args: [usize; 4],
    guard: *const c_void,
    user_access: crate::kcore::seh::UserAccess,
) -> usize {
    let allow = user_access as u64;
    // SAFETY: per the contract.
    unsafe { nk_guarded_call(routine, args[0], args[1], args[2], args[3], guard, allow) }
}

/// The guard of the `nk_guarded_call` frame at `frame`.
///
/// # Safety
/// `frame` is the establisher frame a walk gave for `nk_guarded_call`.
pub(crate) unsafe fn guard_of(frame: u64) -> *const c_void {
    // SAFETY: per the contract, the slot the routine stored it in.
    unsafe { ((frame - FRAME_SLOT) as *const *const c_void).read() }
}

/// The dispatcher context of the handler-call frame at `frame`.
///
/// # Safety
/// `frame` is the establisher frame a walk gave for one of the
/// handler-call routines.
pub(crate) unsafe fn dispatcher_of(frame: u64) -> *mut DispatcherContext {
    // SAFETY: per the contract, the slot the routine stored it in.
    unsafe { ((frame - FRAME_SLOT) as *const *mut DispatcherContext).read() }
}

/// Call a language handler while searching for one that takes the
/// exception.
///
/// # Safety
/// `handler` is a language handler and the pointers are what it is
/// entitled to: a record, a context and a dispatcher context that stay
/// valid for the call.
pub(crate) unsafe fn call_handler_search(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
    handler: Handler,
    allow_user: bool,
) -> u32 {
    let allow = u64::from(allow_user);
    // SAFETY: per the contract.
    unsafe { nk_call_handler_search(record, frame, context, dispatcher, handler, allow) }
}

/// Call a language handler while unwinding.
///
/// # Safety
/// As [`call_handler_search`].
pub(crate) unsafe fn call_handler_unwind(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
    handler: Handler,
    allow_user: bool,
) -> u32 {
    let allow = u64::from(allow_user);
    // SAFETY: per the contract.
    unsafe { nk_call_handler_unwind(record, frame, context, dispatcher, handler, allow) }
}

/// Continue at `context`: its program counter and stack pointer, the
/// registers a call preserves, and the return-value register.
///
/// # Safety
/// `context` describes a live frame of this stack, at a place its code
/// can be resumed; everything above that frame is abandoned.
pub(crate) unsafe fn restore_context(context: &Context) -> ! {
    // SAFETY: per the contract.
    unsafe { nk_restore_context(context) }
}

/// Copy `len` bytes from `from` to `to`, either of which may be memory
/// that is not mapped or not writable. `Err` is the address that
/// faulted and the kind of access (`ke::seh::ACCESS_*`); some bytes may
/// have been copied by then.
///
/// # Safety
/// Whatever of the two ranges is mapped may be read and written by the
/// caller.
pub(crate) unsafe fn fault_copy(
    to: *mut u8,
    from: *const u8,
    len: usize,
) -> Result<(), (u64, u64)> {
    let mut fault = [0; 2];
    // SAFETY: per the contract; a fault is turned into the result.
    match unsafe { nk_fault_copy(to, from, len, &raw mut fault) } {
        0 => Ok(()),
        _ => Err((fault[0], fault[1])),
    }
}

/// Where the code at `pc` is to resume after a memory fault, if it is
/// the access of [`fault_copy`].
pub(crate) fn fixup(pc: u64) -> Option<u64> {
    let (start, end) = (
        &raw const nk_fault_copy_access as u64,
        &raw const nk_fault_copy_access_end as u64,
    );
    (start..end)
        .contains(&pc)
        .then_some(&raw const nk_fault_copy_fixup as u64)
}

#[cfg(feature = "selftest")]
/// Make `context`'s first argument register hold `value`, and move its
/// stack pointer down by `drop` bytes.
pub(crate) fn repair(c: &mut Context, value: u64, drop: u64) {
    c.X[0] = value;
    c.Sp -= drop;
}

/// A context with every field zero.
pub(crate) fn empty_context() -> Context {
    nk_pod::zeroed()
}

/// The context of the frame `regs` describes: its registers, and the
/// rest zero. Its program counter is a return address.
pub(crate) fn context_of(regs: &Regs) -> Context {
    let mut context = empty_context();
    context.ContextFlags = CONTEXT_FULL;
    set_regs(&mut context, regs, true);
    context
}

/// The registers of `context` an unwind works on.
pub(crate) fn regs(c: &Context) -> Regs {
    let mut x = [0; 12];
    x[..10].copy_from_slice(&c.X[19..]);
    x[10] = c.Fp;
    x[11] = c.Lr;
    let mut d = [0; 8];
    for (out, v) in d.iter_mut().zip(&c.V[8..16]) {
        *out = v.Low;
    }
    Regs {
        x,
        sp: c.Sp,
        pc: c.Pc,
        d,
    }
}

/// Put the registers an unwind produced into `context`, and record
/// whether its program counter is a return address, as Windows does in
/// the context's flags.
pub(crate) fn set_regs(c: &mut Context, r: &Regs, unwound_to_call: bool) {
    c.X[19..].copy_from_slice(&r.x[..10]);
    c.Fp = r.x[10];
    c.Lr = r.x[11];
    c.Sp = r.sp;
    c.Pc = r.pc;
    for (v, value) in c.V[8..16].iter_mut().zip(r.d) {
        v.Low = value;
    }
    if unwound_to_call {
        c.ContextFlags |= CONTEXT_UNWOUND_TO_CALL;
    } else {
        c.ContextFlags &= !CONTEXT_UNWOUND_TO_CALL;
    }
}

pub(crate) fn pc(c: &Context) -> u64 {
    c.Pc
}

pub(crate) fn sp(c: &Context) -> u64 {
    c.Sp
}

/// Make `context` resume at `pc` with `value` as a call's return value.
pub(crate) fn set_resume(c: &mut Context, pc: u64, value: u64, allow_uaccess: bool) {
    const CPSR_PAN: u32 = 1 << 22;
    c.Pc = pc;
    c.X[0] = value;
    if allow_uaccess {
        c.Cpsr &= !CPSR_PAN;
    } else {
        c.Cpsr |= CPSR_PAN;
    }
}

/// What a dispatcher context points to besides the context record: the
/// registers a call preserves, as the frame has them.
pub(crate) fn nonvolatile(c: &Context) -> Nonvolatile {
    let mut out = [0; 19];
    out[..10].copy_from_slice(&c.X[19..]);
    out[10] = c.Fp;
    for (slot, v) in out[11..].iter_mut().zip(&c.V[8..16]) {
        *slot = v.Low;
    }
    out
}

/// A dispatcher context for the handler of one frame.
#[expect(clippy::too_many_arguments, reason = "one per field")]
pub(crate) fn dispatcher_context(
    control_pc: u64,
    image_base: u64,
    function_entry: u64,
    establisher: u64,
    target: u64,
    context: &mut Context,
    handler: u64,
    handler_data: u64,
    scope_index: u32,
    unwound_to_call: bool,
    nonvolatile: &mut Nonvolatile,
) -> DispatcherContext {
    DispatcherContext {
        ControlPc: control_pc,
        ImageBase: image_base,
        FunctionEntry: function_entry as *mut _,
        EstablisherFrame: establisher,
        TargetPc: target,
        ContextRecord: core::ptr::from_mut(context),
        LanguageHandler: handler as *mut c_void,
        HandlerData: handler_data as *mut c_void,
        HistoryTable: core::ptr::null_mut(),
        ScopeIndex: scope_index,
        ControlPcIsUnwound: u8::from(unwound_to_call),
        NonVolatileRegisters: nonvolatile.as_mut_ptr().cast(),
    }
}

/// Make `mine` the dispatcher context `theirs`, an unwind in progress
/// that the walk using `mine` has run into; where `mine` is to resume
/// stays its own.
///
/// # Safety
/// Both point to dispatcher contexts of the dispatcher's.
pub(crate) unsafe fn take_over(mine: *mut DispatcherContext, theirs: *const DispatcherContext) {
    // SAFETY: caller guarantees `mine` points to an initialized `DispatcherContext`.
    let target = unsafe { (*mine).TargetPc };
    // SAFETY: caller guarantees `mine` and `theirs` point to distinct, valid `DispatcherContext` records.
    unsafe { mine.copy_from_nonoverlapping(theirs, 1) };
    // SAFETY: `mine` remains a valid, initialized `DispatcherContext` after the copy.
    unsafe { (*mine).TargetPc = target };
}

/// Where an unwind is to resume, as the dispatcher context says.
pub(crate) fn target(dispatcher: &DispatcherContext) -> u64 {
    dispatcher.TargetPc
}

/// Whether the frame's program counter is a return address.
pub(crate) fn unwound_to_call(dispatcher: &DispatcherContext) -> bool {
    dispatcher.ControlPcIsUnwound != 0
}

/// The frame a filter or a `__finally` block is given: on arm64 not the
/// frame its language handler was given (the stack pointer the function
/// was entered with) but the function's frame pointer, which compiled
/// blocks take as their own (`mov x29, x1`) to reach the function's
/// variables. It is among the registers the dispatcher context points
/// to.
///
/// # Safety
/// `dispatcher` is the context a language handler was called with.
pub(crate) unsafe fn block_frame(dispatcher: &DispatcherContext, _frame: u64) -> u64 {
    let slot = dispatcher
        .NonVolatileRegisters
        .cast::<u64>()
        .wrapping_add(10);
    // SAFETY: caller guarantees `dispatcher` is a live handler context whose
    // `NonVolatileRegisters` array holds preserved x19..=x29 (x29 at index 10).
    unsafe { slot.read() }
}

/// The program counter a handler looks its scopes up by: the call
/// instruction when the frame's own is a return address, which may be
/// the first instruction after the guarded range.
pub(crate) fn scope_pc(dispatcher: &DispatcherContext) -> u64 {
    if unwound_to_call(dispatcher) {
        dispatcher.ControlPc - 4
    } else {
        dispatcher.ControlPc
    }
}

/// Formatter for general-purpose registers in a fatal exception bugcheck.
pub(crate) struct Registers<'a>(pub &'a Context);

impl core::fmt::Display for Registers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let x = &self.0.X;
        write!(
            f,
            "x0 ={:#018x} x1 ={:#018x} x2 ={:#018x} x3 ={:#018x}\n\
             x29={:#018x} x30={:#018x}",
            x[0], x[1], x[2], x[3], self.0.Fp, self.0.Lr,
        )
    }
}
