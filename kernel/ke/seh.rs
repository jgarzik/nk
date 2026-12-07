//! Structured exception handling: raising, finding a handler, unwinding.
//!
//! An exception is an `EXCEPTION_RECORD` and the `CONTEXT` of the code
//! it was raised in. [`dispatch`] walks the stack from that context,
//! frame by frame (`nk_unwind`), and calls the language handler of each
//! function that names one, innermost first, until one takes the
//! exception. Taking it means unwinding: [`unwind`] walks the same
//! frames again, calls their handlers a second time so that `__finally`
//! blocks run, and continues in the frame that took it. Formats and
//! rules are Microsoft's:
//! [x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64),
//! [arm64](https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling).
//!
//! NK's own frames lie on those stacks too, and an unwind discards them
//! like any other: no destructor runs. So this code, and every NK frame
//! an exception can cross, holds nothing across a call into a driver
//! that would need one: no lock, no guard, no owned block. What such a
//! frame does owe is stated in the [`Guard`] it calls the driver with
//! (`doc/design/exceptions.md`).

#![allow(non_snake_case)]

use super::unwind::{self, WalkError};
pub use crate::arch::seh::Context;
use crate::arch::seh::{self as cpu, DispatcherContext, Handler};
use crate::arch::unwind as frames;
use crate::{kd, ldr};
use core::ffi::c_void;
use core::fmt;
use nk_ntabi::seh::{EXCEPTION_MAXIMUM_PARAMETERS, EXCEPTION_POINTERS, EXCEPTION_RECORD};
pub use nk_unwind::dispatch::EXCEPTION_NONCONTINUABLE;
use nk_unwind::dispatch::{
    EXCEPTION_COLLIDED_UNWIND, EXCEPTION_COLLIDED_UNWIND_DISPOSITION, EXCEPTION_CONTINUE_EXECUTION,
    EXCEPTION_CONTINUE_SEARCH, EXCEPTION_NESTED_CALL, EXCEPTION_NESTED_EXCEPTION,
    EXCEPTION_TARGET_UNWIND, EXCEPTION_UNWIND, FilterResult, MemoryFault, Next, STATUS_UNWIND,
    after_filter, after_search_handler, after_unwind_handler, unwind_flags,
};
use nk_unwind::scope::{self, Action, Phase};

pub const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
pub const STATUS_BREAKPOINT: u32 = 0x8000_0003;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
/// A page could not be read in: `ExceptionInformation` holds the access,
/// the address and the read's status.
pub const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
pub const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
pub const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;

/// The first parameter of an access violation: what the access was.
pub const ACCESS_READ: u64 = 0;
pub const ACCESS_WRITE: u64 = 1;
pub const ACCESS_EXECUTE: u64 = 8;

/// How the system stops for an exception nothing handles: which of
/// Windows' bugchecks, by where the exception was raised.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unhandled {
    /// In a system service made on behalf of user mode:
    /// `SYSTEM_SERVICE_EXCEPTION`.
    SystemService,
    /// In a system thread, a worker thread included:
    /// `SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`.
    SystemThread,
    /// Anywhere else, a DPC routine for one, and whenever the stack
    /// cannot be searched: `KMODE_EXCEPTION_NOT_HANDLED`.
    KernelMode,
}

/// What a call into a driver owes if the driver's routine does not
/// return because an exception passed through it.
pub enum Guard {
    /// The call may be unwound, and NK owes nothing then.
    Nothing,
    /// The call may be unwound; `undo(context)` is then called, once, when the
    /// unwind passes. Covers 0 counted NK RAII guards (verifies no uncovered
    /// thread or spin RAII guard is live on entry).
    Undo {
        undo: unsafe fn(*mut c_void),
        context: *mut c_void,
    },
    /// The call may be unwound; `undo(context)` is then called, once, when the
    /// unwind passes and releases exactly `thread_guards` counted thread RAII
    /// guard(s) (verifies `live - thread_guards == prev_covered` on entry and
    /// `live == prev_covered` after `undo` on unwind).
    UndoGuards {
        undo: unsafe fn(*mut c_void),
        context: *mut c_void,
        thread_guards: u32,
    },
    /// No driver's frame lies beneath this call, so no handler can: an
    /// exception that reaches it is unhandled, and the system stops as
    /// Windows does for where the call is made. Nothing is ever unwound
    /// through such a call.
    Base(Unhandled),
    /// Built-in NK procedure inside `ntoskrnl.exe` (such as a static
    /// `ObjectType` procedure): skips the driver SEH frame and keeps hardware
    /// SMAP/PAN armed. Bugchecks immediately if the target lies outside
    /// `ntoskrnl.exe`.
    Builtin,
}

/// Argument list accepted by [`call`]: either `[usize; 4]` (0..=4 register
/// arguments) or a slice `&[usize]` / `&[usize; N]` (0..=10 register arguments).
pub trait CallArgs: sealed::Sealed {
    fn as_args(&self) -> &[usize];
}

impl sealed::Sealed for [usize; 4] {}
impl CallArgs for [usize; 4] {
    #[inline(always)]
    fn as_args(&self) -> &[usize] {
        self
    }
}

impl sealed::Sealed for &[usize] {}
impl CallArgs for &[usize] {
    #[inline(always)]
    fn as_args(&self) -> &[usize] {
        self
    }
}

impl<const N: usize> sealed::Sealed for &[usize; N] {}
impl<const N: usize> CallArgs for &[usize; N] {
    #[inline(always)]
    fn as_args(&self) -> &[usize] {
        self.as_slice()
    }
}

/// Stack packet forwarded through `cpu::guarded_call` to [`dispatch_many`].
#[repr(C)]
struct ManyArgs {
    routine: usize,
    len: usize,
    args: [usize; 10],
}

/// Trampoline invoking `pkt.routine` with `pkt.len` (0..=10) register-sized
/// arguments using the platform C calling convention.
///
/// # Safety
/// `pkt.routine` is a valid C/system-ABI function pointer accepting `pkt.len`
/// register-sized arguments and returning a register-sized value (or `()`).
#[inline(never)]
unsafe extern "C" fn dispatch_many(pkt: &ManyArgs) -> usize {
    let routine = pkt.routine;
    let a = &pkt.args;
    // SAFETY: per caller contract; every scalar/pointer parameter up to 8 bytes
    // occupies one 64-bit register or 8-byte stack slot on Windows x64 and ARM64.
    unsafe {
        match pkt.len {
            0 => core::mem::transmute::<usize, unsafe extern "C" fn() -> usize>(routine)(),
            1 => core::mem::transmute::<usize, unsafe extern "C" fn(usize) -> usize>(routine)(a[0]),
            2 => core::mem::transmute::<usize, unsafe extern "C" fn(usize, usize) -> usize>(
                routine,
            )(a[0], a[1]),
            3 => core::mem::transmute::<usize, unsafe extern "C" fn(usize, usize, usize) -> usize>(
                routine,
            )(a[0], a[1], a[2]),
            4 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(usize, usize, usize, usize) -> usize,
            >(routine)(a[0], a[1], a[2], a[3]),
            5 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(usize, usize, usize, usize, usize) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4]),
            6 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(usize, usize, usize, usize, usize, usize) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4], a[5]),
            7 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(usize, usize, usize, usize, usize, usize, usize) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]),
            8 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]),
            9 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]),
            10 => core::mem::transmute::<
                usize,
                unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(routine)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]),
            n => kd::bugcheck(format_args!("seh::dispatch_many unsupported arity {n}")),
        }
    }
}

/// Call `routine`, a driver's, with up to ten register-sized arguments. Every
/// call NK makes into a driver goes through here: the frame between is one the
/// dispatcher knows, and `guard` says what it is to do there.
///
/// For [`Guard::Nothing`], verifies at runtime that no uncovered
/// NK Rust RAII guard (`Thread::live_guards` or `PerCpu::nk_spin_guards`) is
/// live above the innermost `Guard::Base` / `Guard::Undo` / [`drop_on_unwind`]
/// frame.
///
/// # Safety
/// `routine` is the address of a function of the Windows calling
/// convention that may be called with these arguments now.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub unsafe fn call(routine: usize, args: impl CallArgs, guard: &Guard) -> usize {
    let slice = args.as_args();
    if matches!(guard, Guard::Builtin) {
        if ldr::is_external_address(routine as u64) {
            kd::bugcheck(format_args!(
                "seh::call(Guard::Builtin) target {routine:#x} lies outside ntoskrnl.exe"
            ));
        }
        assert!(slice.len() <= 10, "seh::call supports at most 10 arguments");
        let mut padded = [0usize; 10];
        padded[..slice.len()].copy_from_slice(slice);
        let pkt = ManyArgs {
            routine,
            len: slice.len(),
            args: padded,
        };
        // Route through `cpu::guarded_call(..., allow_user = false)` with
        // `Guard::Builtin` (ignored by `guard_handler`) so SMAP/PAN is
        // re-armed when entered from driver context and restored on return.
        // SAFETY: verified inside `ntoskrnl.exe`; `pkt` and `guard` outlive the call.
        return unsafe {
            cpu::guarded_call(
                (dispatch_many as *const ()).addr(),
                [core::ptr::from_ref(&pkt).addr(), 0, 0, 0],
                core::ptr::from_ref(guard).cast(),
                false,
            )
        };
    }
    if slice.len() <= 4 {
        let mut buf = [0usize; 4];
        buf[..slice.len()].copy_from_slice(slice);
        return with_guard_accounting(routine, guard, || {
            // SAFETY: per caller contract; the guard outlives the call and
            // external driver calls disarm SMAP/PAN below `DISPATCH_LEVEL`.
            unsafe { cpu::guarded_call(routine, buf, core::ptr::from_ref(guard).cast(), true) }
        });
    }
    assert!(slice.len() <= 10, "seh::call supports at most 10 arguments");
    let mut padded = [0usize; 10];
    padded[..slice.len()].copy_from_slice(slice);
    let pkt = ManyArgs {
        routine,
        len: slice.len(),
        args: padded,
    };
    with_guard_accounting(routine, guard, || {
        // SAFETY: `pkt` and `guard` outlive the call; `dispatch_many` holds no
        // Rust destructors and `allow_user = true` disarms SMAP/PAN across the
        // driver callback.
        unsafe {
            cpu::guarded_call(
                (dispatch_many as *const ()).addr(),
                [core::ptr::from_ref(&pkt).addr(), 0, 0, 0],
                core::ptr::from_ref(guard).cast(),
                true,
            )
        }
    })
}

/// Verify that no uncovered thread or per-CPU spin RAII guard is live.
fn assert_no_uncovered_guards(where_: &str, addr: u64) {
    let live = super::thread::live_guards();
    let covered = super::thread::unwind_covered();
    if live != covered {
        kd::bugcheck(format_args!(
            "{where_} at {addr:#x} with {} uncovered thread RAII guard(s) (live={live}, covered={covered})",
            live.saturating_sub(covered),
        ));
    }
    if super::irql::current() >= super::irql::DISPATCH_LEVEL {
        let spin_live = super::percpu::PerCpu::spin_guard_depth();
        let spin_covered = super::percpu::PerCpu::spin_guard_covered();
        if spin_live != spin_covered {
            kd::bugcheck(format_args!(
                "{where_} at {addr:#x} with {} uncovered SpinLock guard(s) (live={spin_live}, covered={spin_covered})",
                spin_live.saturating_sub(spin_covered),
            ));
        }
    }
}

/// Check or update SEH unwind-coverage accounting around `invoke`.
fn with_guard_accounting(routine: usize, guard: &Guard, invoke: impl FnOnce() -> usize) -> usize {
    let live = super::thread::live_guards();
    // Below `DISPATCH_LEVEL` a thread can migrate CPUs and owns zero spin-lock
    // or `>= DISPATCH_LEVEL` IRQL guards, so never read or mutate per-CPU
    // spin-guard counters unless already pinned at `>= DISPATCH_LEVEL`.
    let pinned = super::irql::current() >= super::irql::DISPATCH_LEVEL;
    let spin_live = if pinned {
        super::percpu::PerCpu::spin_guard_depth()
    } else {
        0
    };
    match guard {
        Guard::Nothing => {
            assert_no_uncovered_guards("seh::call(Guard::Nothing)", routine as u64);
            invoke()
        }
        Guard::Undo { .. } => {
            assert_no_uncovered_guards("seh::call(Guard::Undo)", routine as u64);
            invoke()
        }
        Guard::UndoGuards { thread_guards, .. } => {
            let prev_thread = super::thread::unwind_covered();
            let owned = *thread_guards;
            if live < owned || live - owned != prev_thread {
                kd::bugcheck(format_args!(
                    "seh::call(Guard::UndoGuards(thread_guards={owned})) to {routine:#x} with uncovered thread RAII guard(s) (live={live}, covered={prev_thread})",
                ));
            }
            if pinned {
                let spin_covered = super::percpu::PerCpu::spin_guard_covered();
                if spin_live != spin_covered {
                    kd::bugcheck(format_args!(
                        "seh::call(Guard::UndoGuards) to {routine:#x} with {} uncovered SpinLock guard(s) (live={spin_live}, covered={spin_covered})",
                        spin_live.saturating_sub(spin_covered),
                    ));
                }
            }
            let _ = super::thread::swap_unwind_covered(live);
            let r = invoke();
            super::thread::swap_unwind_covered(prev_thread.min(super::thread::live_guards()));
            r
        }
        Guard::Base(_) => {
            let prev_thread = super::thread::swap_unwind_covered(live);
            let prev_spin = pinned.then(|| {
                let cpu = crate::arch::percpu();
                (
                    core::ptr::from_ref(cpu).addr(),
                    super::percpu::PerCpu::swap_spin_guard_covered(spin_live),
                )
            });
            let r = invoke();
            super::thread::swap_unwind_covered(prev_thread.min(super::thread::live_guards()));
            if let Some((enter_cpu, prev)) = prev_spin
                && super::irql::current() >= super::irql::DISPATCH_LEVEL
            {
                let cpu = crate::arch::percpu();
                if core::ptr::from_ref(cpu).addr() == enter_cpu {
                    super::percpu::PerCpu::swap_spin_guard_covered(
                        prev.min(super::percpu::PerCpu::spin_guard_depth()),
                    );
                }
            }
            r
        }
        Guard::Builtin => invoke(),
    }
}

/// Run an NK-internal `extern "C"` thunk behind `guard` without disarming
/// hardware SMAP/PAN.
fn call_nk_thunk<T>(thunk: extern "C" fn(&mut T), slot: &mut T, guard: &Guard) {
    let routine = (thunk as *const ()).addr();
    let slot_addr = core::ptr::from_mut(slot).addr();
    with_guard_accounting(routine, guard, || {
        // SAFETY: `thunk` is a safe `extern "C" fn(&mut T)` and `slot` stays
        // live on this stack frame for the duration of the call; `guard`
        // outlives the call and `allow_user = false` preserves SMAP/PAN.
        unsafe {
            cpu::guarded_call(
                routine,
                [slot_addr, 0, 0, 0],
                core::ptr::from_ref(guard).cast(),
                false,
            )
        }
    });
}

pub use nk_ntabi::{DriverFn, DriverSig};

/// Construct a [`DriverFn<F>`] from a raw code address (for example, a loaded
/// PE driver entry point or a Ring 3 user APC routine address).
///
/// # Safety
/// `addr` must be `0` or a valid code address compatible with signature `F`
/// (or a Ring 3 address dispatched solely to user mode).
#[inline(always)]
pub unsafe fn driver_fn_from_addr<F: DriverSig>(addr: usize) -> DriverFn<F> {
    const {
        assert!(size_of::<DriverFn<F>>() == size_of::<usize>());
    }
    // SAFETY: `DriverFn<F>` is `#[repr(transparent)]` over `Option<F>`, which
    // has the same size and null-niche representation as `usize`.
    unsafe { core::mem::transmute_copy(&addr) }
}

mod sealed {
    pub trait Sealed {}
}

/// Register-sized argument value marshaled across the C ABI to a driver callback.
pub trait Reg: sealed::Sealed + Copy {
    fn to_reg(self) -> usize;
}

/// Register-sized return value unmarshaled from a driver callback.
pub trait Ret: sealed::Sealed + Copy {
    fn from_reg(raw: usize) -> Self;
}

impl sealed::Sealed for () {}
impl Ret for () {
    #[inline(always)]
    fn from_reg(_raw: usize) {}
}

macro_rules! impl_reg_ret_unsigned {
    ($($T:ty),*) => {
        $(
            impl sealed::Sealed for $T {}
            impl Reg for $T {
                #[inline(always)]
                fn to_reg(self) -> usize {
                    self as usize
                }
            }
            impl Ret for $T {
                #[inline(always)]
                fn from_reg(raw: usize) -> Self {
                    raw as $T
                }
            }
        )*
    };
}

macro_rules! impl_reg_ret_signed {
    ($($T:ty),*) => {
        $(
            impl sealed::Sealed for $T {}
            impl Reg for $T {
                #[inline(always)]
                fn to_reg(self) -> usize {
                    (self as isize) as usize
                }
            }
            impl Ret for $T {
                #[inline(always)]
                fn from_reg(raw: usize) -> Self {
                    raw as $T
                }
            }
        )*
    };
}

impl_reg_ret_unsigned!(u8, u16, u32, u64, usize);
impl_reg_ret_signed!(i8, i16, i32, i64, isize);

impl<T> sealed::Sealed for *mut T {}
impl<T> Reg for *mut T {
    #[inline(always)]
    fn to_reg(self) -> usize {
        self.addr()
    }
}
impl<T> Ret for *mut T {
    #[inline(always)]
    fn from_reg(raw: usize) -> Self {
        raw as *mut T
    }
}

impl<T> sealed::Sealed for *const T {}
impl<T> Reg for *const T {
    #[inline(always)]
    fn to_reg(self) -> usize {
        self.addr()
    }
}
impl<T> Ret for *const T {
    #[inline(always)]
    fn from_reg(raw: usize) -> Self {
        raw as *const T
    }
}

/// Sealed ABI descriptor mapping a C/system-ABI function pointer type to its
/// statically typed argument tuple and return type.
pub trait DriverAbi: DriverSig {
    type Args;
    type Out: Ret;
    const ARITY: usize;
    fn pack(args: Self::Args) -> [usize; 10];
}

macro_rules! impl_driver_abi {
    ($arity:expr; $($A:ident : $idx:tt),*) => {
        impl<R: Ret, $($A: Reg),*> DriverAbi for extern "C" fn($($A),*) -> R {
            type Args = ($($A,)*);
            type Out = R;
            const ARITY: usize = $arity;
            #[inline(always)]
            fn pack(args: Self::Args) -> [usize; 10] {
                #[allow(unused_mut)]
                let mut out = [0usize; 10];
                $(out[$idx] = args.$idx.to_reg();)*
                let _ = args;
                out
            }
        }
        impl<R: Ret, $($A: Reg),*> DriverAbi for unsafe extern "C" fn($($A),*) -> R {
            type Args = ($($A,)*);
            type Out = R;
            const ARITY: usize = $arity;
            #[inline(always)]
            fn pack(args: Self::Args) -> [usize; 10] {
                #[allow(unused_mut)]
                let mut out = [0usize; 10];
                $(out[$idx] = args.$idx.to_reg();)*
                let _ = args;
                out
            }
        }
        impl<R: Ret, $($A: Reg),*> DriverAbi for extern "system" fn($($A),*) -> R {
            type Args = ($($A,)*);
            type Out = R;
            const ARITY: usize = $arity;
            #[inline(always)]
            fn pack(args: Self::Args) -> [usize; 10] {
                #[allow(unused_mut)]
                let mut out = [0usize; 10];
                $(out[$idx] = args.$idx.to_reg();)*
                let _ = args;
                out
            }
        }
        impl<R: Ret, $($A: Reg),*> DriverAbi for unsafe extern "system" fn($($A),*) -> R {
            type Args = ($($A,)*);
            type Out = R;
            const ARITY: usize = $arity;
            #[inline(always)]
            fn pack(args: Self::Args) -> [usize; 10] {
                #[allow(unused_mut)]
                let mut out = [0usize; 10];
                $(out[$idx] = args.$idx.to_reg();)*
                let _ = args;
                out
            }
        }
    };
}

impl_driver_abi!(0;);
impl_driver_abi!(1; A0: 0);
impl_driver_abi!(2; A0: 0, A1: 1);
impl_driver_abi!(3; A0: 0, A1: 1, A2: 2);
impl_driver_abi!(4; A0: 0, A1: 1, A2: 2, A3: 3);
impl_driver_abi!(5; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4);
impl_driver_abi!(6; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5);
impl_driver_abi!(7; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6);
impl_driver_abi!(8; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6, A7: 7);
impl_driver_abi!(9; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6, A7: 7, A8: 8);
impl_driver_abi!(10; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6, A7: 7, A8: 8, A9: 9);

/// Typed calling surface for [`DriverFn<F>`], routing every external callback
/// through [`call`].
pub trait DriverCall: Copy {
    type Args;
    type Out: Ret;

    /// Invoke this driver function through [`call`] with statically checked
    /// argument and return types. Returns `None` if null.
    ///
    /// # Safety
    /// The underlying driver function is valid to call with `args` under `guard`.
    unsafe fn call(self, args: Self::Args, guard: &Guard) -> Option<Self::Out>;
}

impl<F: DriverAbi> DriverCall for DriverFn<F> {
    type Args = F::Args;
    type Out = F::Out;

    #[cfg_attr(not(feature = "unwind_audit"), inline)]
    #[cfg_attr(feature = "unwind_audit", inline(always))]
    unsafe fn call(self, args: Self::Args, guard: &Guard) -> Option<Self::Out> {
        let addr = self.addr()?;
        let packed = F::pack(args);
        // SAFETY: per caller contract.
        let raw = unsafe { call(addr, &packed[..F::ARITY], guard) };
        Some(F::Out::from_reg(raw))
    }
}

/// Run `work(&mut guards)` behind an SEH [`Guard::Undo`] frame so `guards` is
/// dropped in place if an SEH unwind discards this Rust stack frame (where Rust
/// `Drop` destructors do not run).
///
/// On normal return, `guards` is dropped cleanly after `work` finishes. Any NK
/// RAII guards inside `guards` are marked SEH-covered for the duration of `work`.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub fn drop_on_unwind<G, R, F: FnOnce(&mut G) -> R>(guards: G, work: F) -> R {
    struct Slot<G, F, R> {
        guards: core::mem::ManuallyDrop<G>,
        work: Option<F>,
        result: Option<R>,
        entry_live: u32,
        prev_thread_covered: u32,
        entry_spin_live: u32,
        prev_spin_covered: Option<(usize, u32)>,
    }
    /// # Safety
    /// `ctx` points to `slot` on `drop_on_unwind`'s stack frame during SEH unwind.
    unsafe fn undo<G, F, R>(ctx: *mut c_void) {
        // SAFETY: `ctx` points to `slot` on `drop_on_unwind`'s stack frame and
        // SEH is unwinding past it so normal-return drop will never run.
        let slot = unsafe { &mut *ctx.cast::<Slot<G, F, R>>() };
        // Restore both `nk_spin_covered` (while still pinned at `>= DISPATCH_LEVEL`
        // on the entering CPU) and `Thread::unwind_covered` BEFORE dropping
        // `guards`, so a `Drop` impl invoking a driver cannot run with an
        // elevated coverage baseline covering un-dropped sibling guards.
        if let Some((enter_cpu, prev)) = slot.prev_spin_covered
            && super::irql::current() >= super::irql::DISPATCH_LEVEL
        {
            let cpu = crate::arch::percpu();
            if core::ptr::from_ref(cpu).addr() == enter_cpu {
                super::percpu::PerCpu::swap_spin_guard_covered(
                    prev.min(super::percpu::PerCpu::spin_guard_depth()),
                );
            }
        }
        super::thread::swap_unwind_covered(
            slot.prev_thread_covered.min(super::thread::live_guards()),
        );
        // SAFETY: `guards` is initialized and dropped at most once.
        unsafe { core::mem::ManuallyDrop::drop(&mut slot.guards) };
        let after_thread = super::thread::live_guards();
        if after_thread != slot.prev_thread_covered {
            kd::bugcheck(format_args!(
                "seh::drop_on_unwind unwind left uncovered thread RAII guard(s) (live={after_thread}, expected={})",
                slot.prev_thread_covered,
            ));
        }
        if let Some((enter_cpu, prev_spin)) = slot.prev_spin_covered
            && super::irql::current() >= super::irql::DISPATCH_LEVEL
        {
            let cpu = crate::arch::percpu();
            if core::ptr::from_ref(cpu).addr() == enter_cpu {
                let after_spin = super::percpu::PerCpu::spin_guard_depth();
                if after_spin != prev_spin {
                    kd::bugcheck(format_args!(
                        "seh::drop_on_unwind unwind left uncovered SpinLock guard(s) (live={after_spin}, expected={prev_spin})",
                    ));
                }
            }
        }
    }
    extern "C" fn run<G, F: FnOnce(&mut G) -> R, R>(slot: &mut Slot<G, F, R>) {
        if let Some(work) = slot.work.take() {
            slot.result = Some(work(&mut slot.guards));
        }
    }
    let entry_live = super::thread::live_guards();
    let prev_thread_covered = super::thread::unwind_covered();
    let pinned = super::irql::current() >= super::irql::DISPATCH_LEVEL;
    let (entry_spin_live, prev_spin_covered) = if pinned {
        let cpu = crate::arch::percpu();
        let depth = super::percpu::PerCpu::spin_guard_depth();
        let prev = super::percpu::PerCpu::swap_spin_guard_covered(depth);
        (depth, Some((core::ptr::from_ref(cpu).addr(), prev)))
    } else {
        (0, None)
    };
    let _ = super::thread::swap_unwind_covered(entry_live);
    let mut slot = Slot {
        guards: core::mem::ManuallyDrop::new(guards),
        work: Some(work),
        result: None,
        entry_live,
        prev_thread_covered,
        entry_spin_live,
        prev_spin_covered,
    };
    let slot_ptr = &raw mut slot;
    let guard = Guard::Undo {
        undo: undo::<G, F, R>,
        context: slot_ptr.cast(),
    };
    let routine = (run::<G, F, R> as *const ()).addr();
    // SAFETY: `run` receives `slot_ptr` (the same raw pointer stored in
    // `guard.context`, with no intervening `&mut slot` reborrow), `slot`
    // and `guard` outlive the call, and `allow_user = false` keeps
    // SMAP/PAN armed.
    unsafe {
        cpu::guarded_call(
            routine,
            [slot_ptr.addr(), 0, 0, 0],
            core::ptr::from_ref(&guard).cast(),
            false,
        );
    }
    let before_thread = super::thread::live_guards();
    let before_spin = if super::irql::current() >= super::irql::DISPATCH_LEVEL {
        super::percpu::PerCpu::spin_guard_depth()
    } else {
        0
    };
    // Restore both coverage baselines BEFORE dropping `slot.guards` (the
    // `Guard::Undo` frame has already popped on normal return) so a `Drop`
    // impl that calls into a driver cannot observe stale coverage for
    // un-dropped sibling guards.
    super::thread::swap_unwind_covered(slot.prev_thread_covered.min(before_thread));
    if let Some((enter_cpu, prev_spin)) = slot.prev_spin_covered
        && super::irql::current() >= super::irql::DISPATCH_LEVEL
    {
        let cpu = crate::arch::percpu();
        if core::ptr::from_ref(cpu).addr() == enter_cpu {
            super::percpu::PerCpu::swap_spin_guard_covered(prev_spin.min(before_spin));
        }
    }
    // SAFETY: `call` returned normally so `undo` did not run.
    unsafe { core::mem::ManuallyDrop::drop(&mut slot.guards) };
    let after_thread = super::thread::live_guards();
    let uncovered_thread = slot.entry_live.saturating_sub(slot.prev_thread_covered);
    let dropped_thread = before_thread.saturating_sub(after_thread);
    if uncovered_thread > 0
        && dropped_thread < uncovered_thread
        && after_thread > slot.prev_thread_covered
    {
        kd::bugcheck(format_args!(
            "seh::drop_on_unwind did not own/drop outer uncovered thread RAII guard(s) (entry_live={}, prev_covered={}, dropped={dropped_thread}, after_live={after_thread})",
            slot.entry_live, slot.prev_thread_covered,
        ));
    }
    if let Some((enter_cpu, prev_spin)) = slot.prev_spin_covered
        && super::irql::current() >= super::irql::DISPATCH_LEVEL
    {
        let cpu = crate::arch::percpu();
        if core::ptr::from_ref(cpu).addr() == enter_cpu {
            let after_spin = super::percpu::PerCpu::spin_guard_depth();
            let uncovered_spin = slot.entry_spin_live.saturating_sub(prev_spin);
            let dropped_spin = before_spin.saturating_sub(after_spin);
            if uncovered_spin > 0 && dropped_spin < uncovered_spin && after_spin > prev_spin {
                kd::bugcheck(format_args!(
                    "seh::drop_on_unwind did not own/drop outer uncovered SpinLock guard(s) (entry_live={}, prev_covered={prev_spin}, dropped={dropped_spin}, after_live={after_spin})",
                    slot.entry_spin_live,
                ));
            }
        }
    }
    match slot.result {
        Some(result) => result,
        None => kd::bugcheck(format_args!("seh::drop_on_unwind closure did not run")),
    }
}

/// Run `work` behind a [`Guard::Undo`] frame so `undo(context)` executes if
/// an SEH unwind discards this Rust stack frame (where Rust `Drop` destructors
/// do not run). On normal return, `undo` is NOT called; the caller performs its
/// normal cleanup directly.
///
/// # Safety
/// `undo` must be safe to call once with `context` during SEH unwind.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub unsafe fn with_undo<R, F: FnOnce() -> R>(
    undo: unsafe fn(*mut c_void),
    context: *mut c_void,
    work: F,
) -> R {
    extern "C" fn run<R, F: FnOnce() -> R>(slot: &mut (Option<F>, Option<R>)) {
        slot.1 = slot.0.take().map(|work| work());
    }
    let mut slot = (Some(work), None);
    let guard = Guard::Undo { undo, context };
    call_nk_thunk(run::<R, F>, &mut slot, &guard);
    match slot.1 {
        Some(result) => result,
        None => kd::bugcheck(format_args!("seh::with_undo closure did not run")),
    }
}

/// Run `service` as a system service made on behalf of user mode: an
/// exception nothing inside it handles stops the system with
/// `SYSTEM_SERVICE_EXCEPTION`, as on Windows.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub fn system_service<R, F: FnOnce() -> R>(service: F) -> R {
    extern "C" fn run<R, F: FnOnce() -> R>(slot: &mut (Option<F>, Option<R>)) {
        slot.1 = slot.0.take().map(|service| service());
    }
    let mut slot = (Some(service), None);
    let guard = Guard::Base(Unhandled::SystemService);
    call_nk_thunk(run::<R, F>, &mut slot, &guard);
    match slot.1 {
        Some(result) => result,
        None => kd::bugcheck(format_args!("a system service did not run")),
    }
}

/// Whether `handler` is one of NK's own internal SEH handlers (which run only
/// NK Rust code and must never disarm hardware SMAP/PAN).
fn is_internal_handler(handler: cpu::Handler) -> bool {
    let addr = (handler as *const ()).addr();
    addr == (guard_handler as *const ()).addr()
        || addr == (nested_handler as *const ()).addr()
        || addr == (collided_handler as *const ()).addr()
}

/// The language handler of the frame [`call`] makes.
///
/// # Safety
/// Called by the dispatcher for that frame.
pub unsafe extern "C" fn guard_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    _dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: the frame is `nk_guarded_call`'s, and its guard a `Guard`
    // of NK's own that the caller keeps until the call is over.
    let guard = unsafe { cpu::guard_of(frame).cast::<Guard>().as_ref() };
    // SAFETY: the dispatcher's record.
    let unwinding = unsafe { (*record).ExceptionFlags } & EXCEPTION_UNWIND != 0;
    match guard {
        Some(Guard::Undo { undo, context }) if unwinding => {
            // SAFETY: what the caller asked to have done in this case.
            unsafe { undo(*context) };
            assert_no_uncovered_guards("seh::guard_handler(Guard::Undo)", frame);
        }
        Some(Guard::UndoGuards {
            undo,
            context,
            thread_guards,
        }) if unwinding => {
            let prev = super::thread::unwind_covered();
            let expected = prev.saturating_sub(*thread_guards);
            super::thread::swap_unwind_covered(expected.min(super::thread::live_guards()));
            // SAFETY: what the caller asked to have done in this case.
            unsafe { undo(*context) };
            assert_no_uncovered_guards("seh::guard_handler(Guard::UndoGuards)", frame);
        }
        Some(Guard::Base(how)) if !unwinding => {
            // SAFETY: the exception being dispatched.
            unsafe { unhandled(*how, record, context, format_args!("no handler")) }
        }
        _ => {}
    }
    EXCEPTION_CONTINUE_SEARCH
}

/// The language handler of the frame the dispatcher calls a handler
/// through while it searches. A second exception, raised inside that
/// handler, meets it: the search for the second is told which frame
/// the first had reached.
///
/// # Safety
/// Called by the dispatcher for that frame.
pub unsafe extern "C" fn nested_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    _context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: the dispatcher's record; the frame is a handler-call
    // frame, which holds the dispatcher context of the search it
    // belongs to; `dispatcher` is the calling search's own.
    unsafe {
        if (*record).ExceptionFlags & EXCEPTION_UNWIND != 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        (*dispatcher).EstablisherFrame = (*cpu::dispatcher_of(frame)).EstablisherFrame;
    }
    EXCEPTION_NESTED_EXCEPTION
}

/// The language handler of the frame the dispatcher calls a handler
/// through while it unwinds. A walk that meets it has run into an
/// unwind in progress, and takes that unwind's frame over: it is handed
/// the dispatcher context that unwind was using.
///
/// # Safety
/// Called by the dispatcher for that frame.
pub unsafe extern "C" fn collided_handler(
    _record: *mut EXCEPTION_RECORD,
    frame: u64,
    _context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: as in `nested_handler`. Where the new walk is to resume
    // stays its own.
    unsafe { cpu::take_over(dispatcher, cpu::dispatcher_of(frame)) };
    EXCEPTION_COLLIDED_UNWIND_DISPOSITION
}

/// A frame's language handler.
#[derive(Clone, Copy)]
struct FrameHandler {
    routine: Handler,
    /// Address of the handler's data.
    data: u64,
    search: bool,
    unwind: bool,
}

/// One frame of a walk: what its language handler is told. The unwound
/// caller context is written into an out-parameter to avoid keeping multiple
/// 1.2 KiB `Context` copies live on the kernel stack during `dispatch`/`unwind`.
struct Frame {
    control_pc: u64,
    image_base: u64,
    /// Address of the function's entry in its image's function table;
    /// zero for a leaf, which has none.
    function_entry: u64,
    establisher: u64,
    handler: Option<FrameHandler>,
    /// That frame was stopped by an interrupt at its program counter,
    /// not left by a call.
    caller_interrupted: bool,
}

/// Undo the frame `context` is in, writing the unwound caller context into
/// `caller`. `interrupted`: its program counter is where an interrupt stopped
/// it, not a return address.
fn frame_of(
    context: &Context,
    caller: &mut Context,
    interrupted: bool,
) -> Result<Frame, WalkError> {
    let stacks = unwind::stacks();
    // SAFETY: `stacks` describes live kernel stacks of the running thread/CPU.
    let mut read = |address| unsafe { unwind::read_slot(&stacks, address) };
    let pc = cpu::pc(context);
    let regs = cpu::regs(context);
    *caller = *context;
    let Some(view) = ldr::pin_module(pc) else {
        // Code in no image cannot be waiting for a call to return. An
        // interrupt can find the processor there: a call through a
        // pointer that leads nowhere faults at its target, with the
        // return address where a call leaves it, as in a leaf.
        if !interrupted {
            return Err(WalkError::NoImage { pc });
        }
        let beneath = frames::leaf(&regs, &mut read).map_err(|_| WalkError::NoImage { pc })?;
        cpu::set_regs(caller, &beneath, true);
        return Ok(Frame {
            control_pc: pc,
            image_base: 0,
            function_entry: 0,
            establisher: cpu::sp(context),
            handler: None,
            caller_interrupted: false,
        });
    };
    let module = *view.module();
    let offset = pc - module.base;
    let failed = |error| WalkError::Unwind {
        module,
        offset,
        error,
    };
    let step = frames::step(
        view.bytes(),
        module.pdata,
        offset as u32,
        &regs,
        !interrupted,
        &mut read,
    )
    .map_err(failed)?;
    drop(view);
    let Some(step) = step else {
        // Only interrupted code can be a leaf.
        if !interrupted {
            return Err(WalkError::NoEntry { module, offset });
        }
        let beneath = frames::leaf(&regs, &mut read).map_err(failed)?;
        cpu::set_regs(caller, &beneath, true);
        return Ok(Frame {
            control_pc: pc,
            image_base: module.base,
            function_entry: 0,
            establisher: cpu::sp(context),
            handler: None,
            caller_interrupted: false,
        });
    };
    cpu::set_regs(caller, &step.regs, !step.interrupted);
    let handler = step.handler.map(|h| FrameHandler {
        // SAFETY: the address the image's unwind data gives for the
        // function's language handler, which is one by the format.
        routine: unsafe { core::mem::transmute::<u64, Handler>(module.base + u64::from(h.rva)) },
        data: module.base + u64::from(h.data_rva),
        search: h.search,
        unwind: h.unwind,
    });
    Ok(Frame {
        control_pc: pc,
        image_base: module.base,
        function_entry: module.base + u64::from(step.entry),
        establisher: step.establisher,
        handler,
        caller_interrupted: step.interrupted,
    })
}

/// Whether `frame`, a frame's base, is a place on the stacks this
/// processor can be running on.
fn on_stack(frame: u64) -> bool {
    frame.is_multiple_of(8)
        && unwind::stacks()
            .iter()
            .flatten()
            .any(|stack| stack.base <= frame && frame <= stack.top)
}

/// The dispatcher context for the handler of `frame`.
fn dispatcher_for(
    frame: &Frame,
    handler: &FrameHandler,
    context: *mut Context,
    target: u64,
    scope_index: u32,
    interrupted: bool,
    nonvolatile: &mut cpu::Nonvolatile,
) -> DispatcherContext {
    cpu::dispatcher_context(
        frame.control_pc,
        frame.image_base,
        frame.function_entry,
        frame.establisher,
        target,
        context,
        handler.routine as *const () as usize as u64,
        handler.data,
        scope_index,
        !interrupted,
        nonvolatile,
    )
}

/// Look for a handler for the exception `record`, raised in the code
/// `context` describes. `interrupted`: the context's program counter is
/// the instruction that faulted, not a return address.
///
/// Returns only if a handler asks for the code to be continued:
/// `context` then holds the registers to continue with, which the
/// handler may have changed. A handler that takes the exception unwinds
/// to itself and this never returns; an exception nothing takes stops
/// the system.
///
/// # Safety
/// `record` and `context` are valid and nothing else uses them;
/// `context` describes a frame of the stack this is called on.
pub unsafe fn dispatch(record: *mut EXCEPTION_RECORD, context: *mut Context, interrupted: bool) {
    // SAFETY: per the contract.
    let mut current = unsafe { *context };
    let mut caller = current;
    let mut interrupted = interrupted;
    // SAFETY: per the contract.
    let mut flags = unsafe { (*record).ExceptionFlags } & EXCEPTION_NONCONTINUABLE;
    // The frame whose handler was running when this exception was
    // raised inside it: until the search has passed it, handlers are
    // told they are being asked a second time.
    let mut nested_frame = 0;
    loop {
        if cpu::pc(&current) == 0 && !interrupted {
            // The end of a stack: a thread's first frame, which returns
            // to address zero. Every thread is a system thread. Code
            // stopped at address zero is something else: a call through
            // a null pointer, whose caller is searched.
            // SAFETY: the exception being dispatched.
            unsafe {
                unhandled(
                    Unhandled::SystemThread,
                    record,
                    context,
                    format_args!("no handler"),
                )
            };
        }
        let mut frame = match frame_of(&current, &mut caller, interrupted) {
            Ok(frame) => frame,
            Err(error) => {
                // SAFETY: `record` and `context` describe the exception being dispatched.
                unsafe { unsearchable(record, context, error) }
            }
        };
        let mut scope_index = 0;
        // Once; again for a frame taken over from an unwind this
        // search ran into.
        loop {
            if !on_stack(frame.establisher) {
                // SAFETY: the exception being dispatched.
                unsafe {
                    unhandled(
                        Unhandled::KernelMode,
                        record,
                        context,
                        format_args!("the frame at {:#x} is off the stack", frame.establisher),
                    )
                };
            }
            let Some(handler) = frame.handler.filter(|h| h.search) else {
                break;
            };
            let mut nonvolatile = cpu::nonvolatile(&current);
            let mut dispatcher = dispatcher_for(
                &frame,
                &handler,
                &raw mut caller,
                0,
                scope_index,
                interrupted,
                &mut nonvolatile,
            );
            let allow_user = !is_internal_handler(handler.routine);
            // SAFETY: per the contract, and the handler is the frame's
            // own; nothing of this function's needs a destructor if the
            // handler unwinds past it.
            let disposition = unsafe {
                (*record).ExceptionFlags = flags;
                let disposition = cpu::call_handler_search(
                    record,
                    frame.establisher,
                    context,
                    &raw mut dispatcher,
                    handler.routine,
                    allow_user,
                );
                flags |= (*record).ExceptionFlags & EXCEPTION_NONCONTINUABLE;
                disposition
            };
            if nested_frame == frame.establisher {
                flags &= !EXCEPTION_NESTED_CALL;
                nested_frame = 0;
            }
            match after_search_handler(disposition, flags) {
                Next::Resume => return,
                Next::NextFrame => break,
                Next::Nested => {
                    flags |= EXCEPTION_NESTED_CALL;
                    nested_frame = nested_frame.max(dispatcher.EstablisherFrame);
                    break;
                }
                Next::Collided => {
                    // SAFETY: the dispatcher context of the unwind in
                    // progress, whose frames lie beneath this one.
                    current = unsafe { *dispatcher.ContextRecord };
                    interrupted = !cpu::unwound_to_call(&dispatcher);
                    scope_index = dispatcher.ScopeIndex;
                    frame = match frame_of(&current, &mut caller, interrupted) {
                        Ok(frame) => frame,
                        Err(error) => {
                            // SAFETY: `record` and `context` describe the exception being dispatched.
                            unsafe { unsearchable(record, context, error) }
                        }
                    };
                }
                // SAFETY: per the contract.
                Next::Raise(status) => unsafe { raise_here(status, record) },
            }
        }
        current = caller;
        interrupted = frame.caller_interrupted;
    }
}

/// Unwind the stack to the frame whose base is `target_frame` and
/// continue there at `target_pc` with `value` as a call's return value:
/// what Windows' `RtlUnwindEx` does. Each frame on the way has its
/// language handler called, so that its `__finally` blocks run; NK's
/// own frames on the way are discarded. `record` is the exception being
/// handled, or null for an unwind that is not for one (`STATUS_UNWIND`).
///
/// # Safety
/// `target_frame` is a frame beneath the caller on this stack and
/// `target_pc` a place its function can be continued at; `record` is
/// null or valid. Nothing in any NK frame between needs a destructor.
pub unsafe fn unwind(
    target_frame: u64,
    target_pc: u64,
    record: *mut EXCEPTION_RECORD,
    value: u64,
) -> ! {
    let mut current = cpu::context_of(&frames::capture());
    let mut caller = current;
    let mut original = current;
    let mut own = new_record(STATUS_UNWIND, 0, cpu::pc(&current), &[]);
    let record = if record.is_null() {
        &raw mut own
    } else {
        record
    };
    // SAFETY: per the contract.
    let flags = unsafe { (*record).ExceptionFlags };
    let mut interrupted = false;
    loop {
        if cpu::pc(&current) == 0 && !interrupted {
            kd::bugcheck(format_args!(
                "0xC0000029 STATUS_INVALID_UNWIND_TARGET: no frame at {target_frame:#x} to unwind to"
            ));
        }
        let mut frame = match frame_of(&current, &mut caller, interrupted) {
            Ok(frame) => frame,
            Err(error) => kd::bugcheck(format_args!("an unwind cannot go on: {error}")),
        };
        let (mut scope_index, mut collided) = (0, 0);
        // Once; again for a frame taken over from an unwind this one
        // ran into.
        loop {
            if !on_stack(frame.establisher) {
                kd::bugcheck(format_args!(
                    "0xC0000028 STATUS_BAD_STACK: unwinding met a frame at {:#x}, off the stack",
                    frame.establisher
                ));
            }
            let Some(handler) = frame.handler.filter(|h| h.unwind) else {
                break;
            };
            let mut nonvolatile = cpu::nonvolatile(&current);
            let mut dispatcher = dispatcher_for(
                &frame,
                &handler,
                &raw mut current,
                target_pc,
                scope_index,
                interrupted,
                &mut nonvolatile,
            );
            let allow_user = !is_internal_handler(handler.routine);
            // SAFETY: per the contract, and the handler is the frame's
            // own.
            let disposition = unsafe {
                (*record).ExceptionFlags =
                    unwind_flags(flags | collided, frame.establisher, Some(target_frame));
                cpu::call_handler_unwind(
                    record,
                    frame.establisher,
                    &raw mut original,
                    &raw mut dispatcher,
                    handler.routine,
                    allow_user,
                )
            };
            match after_unwind_handler(disposition) {
                Next::Collided => {
                    // SAFETY: the dispatcher context of the unwind in
                    // progress, whose frames lie beneath this one.
                    current = unsafe { *dispatcher.ContextRecord };
                    interrupted = !cpu::unwound_to_call(&dispatcher);
                    scope_index = dispatcher.ScopeIndex;
                    collided = EXCEPTION_COLLIDED_UNWIND;
                    frame = match frame_of(&current, &mut caller, interrupted) {
                        Ok(frame) => frame,
                        Err(error) => kd::bugcheck(format_args!("an unwind cannot go on: {error}")),
                    };
                }
                Next::NextFrame => break,
                _ => kd::bugcheck(format_args!(
                    "0xC0000026 STATUS_INVALID_DISPOSITION: a handler answered {disposition} to an unwind"
                )),
            }
        }
        if frame.establisher == target_frame {
            break;
        }
        current = caller;
        interrupted = frame.caller_interrupted;
    }
    let resume_driver_uaccess = ldr::is_external_address(target_pc);
    cpu::set_resume(&mut current, target_pc, value, resume_driver_uaccess);
    // SAFETY: `current` is the target frame as the walk found it, and
    // per the contract it can be continued at `target_pc`.
    unsafe { cpu::restore_context(&current) }
}

/// `_local_unwind`: what compiled code calls to leave a `__try` early,
/// by `goto` or `return`. Unwinds to `target` in the frame `frame`,
/// the caller's own, which runs the `__finally` blocks of the scopes
/// being left.
///
/// # Safety
/// As [`unwind`], with no exception.
pub unsafe extern "C" fn _local_unwind(frame: u64, target: u64) -> ! {
    // SAFETY: per the contract.
    unsafe { unwind(frame, target, core::ptr::null_mut(), 0) }
}

/// Pin the loaded image covering `address` and read the next scope-table entry
/// starting at `address`, releasing the view pin before returning so no
/// `ModuleView` lives across filter, `__finally`, or `RtlUnwindEx` jumps.
fn next_scope_entry(
    address: u64,
    pc: u32,
    phase: Phase,
    index: u32,
) -> Result<Option<(u32, Action)>, nk_unwind::UnwindError> {
    let Some(view) = ldr::pin_module(address) else {
        kd::bugcheck(format_args!(
            "a language handler's data at {address:#x} is in no image"
        ));
    };
    let off = (address - view.module().base) as usize;
    scope::next(&view.bytes()[off..], pc, phase, index)
}

/// `EXCEPTION_FILTER`: the filter expression of a `__except`.
type Filter = unsafe extern "C" fn(*mut EXCEPTION_POINTERS, u64) -> i32;
/// `TERMINATION_HANDLER`: a `__finally` block.
type Termination = unsafe extern "C" fn(u8, u64);

/// `__C_specific_handler`: the language handler of C functions with
/// `__try`. Searching, it asks the filters of the `__except` scopes
/// around the frame's program counter, innermost first, and unwinds to
/// the block of the first that accepts. Unwinding, it runs the
/// `__finally` blocks of the scopes being left. The scope table and its
/// search are `nk_unwind::scope`.
///
/// # Safety
/// Called by the dispatcher, or by a driver's own handler passing on
/// what the dispatcher gave it.
pub unsafe extern "C" fn __C_specific_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: per the contract. The dispatcher context is read once: a
    // driver's handler may have a pointer to it.
    let (given, flags, code) = unsafe {
        (
            dispatcher.read(),
            (*record).ExceptionFlags,
            (*record).ExceptionCode,
        )
    };
    let base = given.ImageBase;
    let handler_data = given.HandlerData as u64;
    let pc = (cpu::scope_pc(&given) - base) as u32;
    let phase = if flags & EXCEPTION_UNWIND == 0 {
        Phase::Search
    } else {
        Phase::Unwind {
            target: (flags & EXCEPTION_TARGET_UNWIND != 0)
                .then(|| (cpu::target(&given) - base) as u32),
        }
    };
    let mut index = given.ScopeIndex;
    loop {
        let (found, action) = match next_scope_entry(handler_data, pc, phase, index) {
            Ok(Some(next)) => next,
            Ok(None) => return EXCEPTION_CONTINUE_SEARCH,
            Err(error) => kd::bugcheck(format_args!(
                "a scope table at {:p} is malformed: {error:?}",
                given.HandlerData
            )),
        };
        index = found + 1;
        let accepted = match action {
            Action::Filter {
                filter,
                jump_target,
            } => {
                let mut pointers = EXCEPTION_POINTERS {
                    ExceptionRecord: record,
                    ContextRecord: context.cast(),
                };
                // SAFETY: the scope's filter, by the table's format, and
                // the dispatcher context this handler was called with.
                let value = unsafe {
                    let filter: Filter = core::mem::transmute(base + u64::from(filter));
                    filter(&raw mut pointers, cpu::block_frame(&given, frame))
                };
                match after_filter(value) {
                    FilterResult::ContinueExecution => return EXCEPTION_CONTINUE_EXECUTION,
                    FilterResult::ContinueSearch => None,
                    FilterResult::ExecuteHandler => Some(jump_target),
                }
            }
            Action::ExecuteHandler { jump_target } => Some(jump_target),
            Action::Finally { handler } => {
                // SAFETY: per the contract; the scope's `__finally`
                // block, by the table's format. Its index is recorded
                // first: an unwind that begins inside the block takes
                // this one over and must not run the block again.
                unsafe {
                    (&raw mut (*dispatcher).ScopeIndex).write(index);
                    let finally: Termination = core::mem::transmute(base + u64::from(handler));
                    finally(1, cpu::block_frame(&given, frame));
                }
                None
            }
            Action::Stop => return EXCEPTION_CONTINUE_SEARCH,
        };
        if let Some(jump_target) = accepted {
            // The `__except` block finds the exception's code where a
            // call would have left its result.
            // SAFETY: this frame's function is on the stack beneath,
            // and the block is where its scope table says to continue.
            unsafe {
                unwind(
                    frame,
                    base + u64::from(jump_target),
                    record,
                    code as i32 as u64,
                )
            }
        }
    }
}

/// A record for the exception `code` raised at `address`.
fn new_record(code: u32, flags: u32, address: u64, parameters: &[u64]) -> EXCEPTION_RECORD {
    let mut information = [0; EXCEPTION_MAXIMUM_PARAMETERS];
    information[..parameters.len()].copy_from_slice(parameters);
    EXCEPTION_RECORD {
        ExceptionCode: code,
        ExceptionFlags: flags,
        ExceptionRecord: core::ptr::null_mut(),
        ExceptionAddress: address as *mut c_void,
        NumberParameters: parameters.len() as u32,
        __unusedAlignment: 0,
        ExceptionInformation: information,
    }
}

/// Raise the exception `code` in the code `context` describes: a caller
/// of the kernel, as `nk_with_caller_context` captured it. `flags` are
/// the record's; an exception that may be continued and is, is raised
/// again, as a fault repeats when its instruction is run again.
///
/// # Safety
/// `context` is valid and describes a frame of this stack; nothing in
/// any NK frame between needs a destructor.
pub unsafe fn raise(context: *mut Context, code: u32, flags: u32, parameters: &[u64]) -> ! {
    // SAFETY: per the contract.
    let address = cpu::pc(unsafe { &*context });
    assert_no_uncovered_guards("seh::raise", address);
    loop {
        let mut record = new_record(code, flags, address, parameters);
        // SAFETY: per the contract.
        unsafe { dispatch(&raw mut record, context, false) };
    }
}

/// Deliver a processor fault as the exception `code`: the trap handler's
/// way in. `context` is the faulting code as the processor stopped it.
/// Returns if a handler asks for the code to be continued, with what it
/// made of `context`.
///
/// # Safety
/// `context` describes the code the trap interrupted, on this stack;
/// the trap handler's own frames hold nothing a destructor must give
/// back.
pub unsafe fn fault(context: *mut Context, code: u32, parameters: &[u64]) {
    // SAFETY: per the contract.
    let pc = cpu::pc(unsafe { &*context });
    if !ldr::is_external_address(pc) {
        assert_no_uncovered_guards("seh::fault", pc);
    }
    let mut record = new_record(code, 0, pc, parameters);
    // SAFETY: per the contract.
    unsafe { dispatch(&raw mut record, context, true) };
}

/// Why a memory fault stops the system instead of becoming an
/// exception: the first line of its bugcheck.
pub struct FaultStop {
    verdict: MemoryFault,
    address: u64,
    access: u64,
    level: u8,
    in_kernel: bool,
}

impl fmt::Display for FaultStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            address,
            access,
            level,
            ..
        } = *self;
        let low = address as u32;
        match self.verdict {
            MemoryFault::KernelAddress => {
                // Windows' second parameter: 0 read, 2 write, 0x10 execute.
                let operation = [(ACCESS_WRITE, 2), (ACCESS_EXECUTE, 0x10)]
                    .iter()
                    .find(|(kind, _)| *kind == access)
                    .map_or(0, |(_, operation)| *operation);
                write!(
                    f,
                    "0x00000050 PAGE_FAULT_IN_NONPAGED_AREA: {low:#010X} (parameter 1 \
                     {address:#018x}, parameter 2 {operation:#x})"
                )
            }
            _ => {
                let (number, name) = if self.in_kernel {
                    (0xA, "IRQL_NOT_LESS_OR_EQUAL")
                } else {
                    (0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL")
                };
                write!(
                    f,
                    "{number:#010X} {name}: {low:#010X} (parameter 1 {address:#018x}): memory \
                     that is not there was touched at IRQL {level} (access {access})"
                )
            }
        }
    }
}

/// The first line of a fatal trap's report: the bugcheck Windows names
/// for it, when it has one.
pub struct StopLine(pub Option<FaultStop>);

impl fmt::Display for StopLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(stop) => writeln!(f, "{stop}"),
            None => Ok(()),
        }
    }
}

/// Decide a memory fault on `address` by the code at `pc`: `None` if it
/// is an access violation to deliver, else why the system stops.
pub fn memory_fault(address: u64, access: u64, pc: u64) -> Option<FaultStop> {
    let level = super::irql::current();
    let verdict = nk_unwind::dispatch::memory_fault(address, level >= super::irql::DISPATCH_LEVEL);
    (verdict != MemoryFault::Exception).then(|| FaultStop {
        verdict,
        address,
        access,
        level,
        in_kernel: ldr::module_containing(pc).is_some_and(|m| m.name() == b"ntoskrnl.exe"),
    })
}

/// Raise `code`, which cannot be continued, in the function this is
/// written in: the dispatcher's own failures. `chained` is the
/// exception being dispatched when it arose.
///
/// # Safety
/// `chained` is null or a valid record.
#[inline(always)]
unsafe fn raise_here(code: u32, chained: *mut EXCEPTION_RECORD) -> ! {
    let mut context = cpu::context_of(&frames::capture());
    loop {
        let mut record = new_record(code, EXCEPTION_NONCONTINUABLE, cpu::pc(&context), &[]);
        record.ExceptionRecord = chained;
        // SAFETY: the context is this function's own frame.
        unsafe { dispatch(&raw mut record, &raw mut context, false) };
    }
}

/// Stop the system: the stack of the exception `record` cannot be
/// searched for a handler. Never a guess: a frame that cannot be undone
/// is named.
///
/// # Safety
/// `record` and `context` must point to the live exception record and context
/// currently being dispatched.
unsafe fn unsearchable(
    record: *mut EXCEPTION_RECORD,
    context: *mut Context,
    error: WalkError,
) -> ! {
    // SAFETY: caller guarantees `record` and `context` describe the exception being dispatched.
    unsafe {
        unhandled(
            Unhandled::KernelMode,
            record,
            context,
            format_args!("the stack cannot be searched: {error}"),
        )
    }
}

/// Stop the system for an exception nothing handled, with Windows'
/// bugcheck for where it was raised. The line begins with the bugcheck's
/// code and the exception's code, which is the low half of the
/// bugcheck's first parameter; the parameter itself follows.
///
/// # Safety
/// `record` and `context` describe the exception being dispatched.
unsafe fn unhandled(
    how: Unhandled,
    record: *mut EXCEPTION_RECORD,
    context: *mut Context,
    why: fmt::Arguments<'_>,
) -> ! {
    // SAFETY: the dispatcher's own record and context.
    let (record, pc, sp) = unsafe { (record.read(), cpu::pc(&*context), cpu::sp(&*context)) };
    let code = record.ExceptionCode;
    let extended = i64::from(code as i32) as u64;
    // Windows widens the code with its sign for two of the three.
    let (number, name, first) = match how {
        Unhandled::SystemService => (0x3Bu32, "SYSTEM_SERVICE_EXCEPTION", u64::from(code)),
        Unhandled::SystemThread => (0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", extended),
        Unhandled::KernelMode => (0x1E, "KMODE_EXCEPTION_NOT_HANDLED", extended),
    };
    let address = record.ExceptionAddress as u64;
    // SAFETY: per the contract; `context` is valid.
    let regs = cpu::Registers(unsafe { &*context });
    let pid = crate::ps::process::PsGetCurrentProcessId().addr();
    let sid = crate::ps::process::PsGetCurrentProcessSessionId();
    kd::bugcheck(format_args!(
        "{number:#010X} {name}: {code:#010X} (parameter 1 {first:#018x}) at {address:#018x} \
         in {}: {why}\n\
         exception flags {:#x}; {} parameters: {:#x} {:#x}\n\
         pid={pid} sid={sid} pc={pc:#018x} in {} sp={sp:#018x}\n\
         {regs}",
        ldr::FatalLocation::new(address),
        record.ExceptionFlags,
        record.NumberParameters,
        record.ExceptionInformation[0],
        record.ExceptionInformation[1],
        ldr::FatalLocation::new(pc),
    ))
}

/// What `ExRaiseStatus` is entered as: raise `status` in the caller.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_raise_status(status: u32, _: usize, _: usize, context: *mut Context) {
    // SAFETY: per the contract, the caller's context.
    unsafe { raise(context, status, EXCEPTION_NONCONTINUABLE, &[]) }
}

/// What `ExRaiseAccessViolation` is entered as.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_raise_access_violation(
    _: usize,
    _: usize,
    _: usize,
    context: *mut Context,
) {
    // SAFETY: per the contract, the caller's context.
    unsafe {
        raise(
            context,
            STATUS_ACCESS_VIOLATION,
            EXCEPTION_NONCONTINUABLE,
            &[],
        )
    }
}

/// What `ExRaiseDatatypeMisalignment` is entered as.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_raise_datatype_misalignment(
    _: usize,
    _: usize,
    _: usize,
    context: *mut Context,
) {
    // SAFETY: per the contract, the caller's context.
    unsafe {
        raise(
            context,
            STATUS_DATATYPE_MISALIGNMENT,
            EXCEPTION_NONCONTINUABLE,
            &[],
        )
    }
}

/// `MmUserProbeAddress`: the first address beyond user space.
const USER_PROBE_ADDRESS: usize = crate::mm::user::USER_PROBE_ADDRESS as usize;

/// The checks `ProbeForRead` and `ProbeForWrite` share. A range of no
/// bytes passes whatever it is. Alignment is looked at first, and a
/// misaligned address raises `STATUS_DATATYPE_MISALIGNMENT`. Returns
/// whether the range lies in user space.
///
/// # Safety
/// `context` is the caller's, from `nk_with_caller_context`.
unsafe fn probe(
    address: usize,
    length: usize,
    alignment: u32,
    context: *mut Context,
) -> Option<crate::mm::user::UserRange> {
    if length == 0 {
        return crate::mm::user::UserRange::new(0, 0);
    }
    if alignment > 1 && address & (alignment as usize - 1) != 0 {
        // SAFETY: per the contract.
        unsafe {
            raise(
                context,
                STATUS_DATATYPE_MISALIGNMENT,
                EXCEPTION_NONCONTINUABLE,
                &[],
            )
        }
    }
    crate::mm::user::UserRange::new(address, length)
}

/// What [`ProbeForRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread)
/// is entered as. The range is not touched. One outside user space is
/// refused the way Windows 10 refuses it, which is not by raising a
/// status but by touching `MmUserProbeAddress`: a memory fault, so an
/// access violation with two parameters that may be continued.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_probe_for_read(
    address: usize,
    length: usize,
    alignment: u32,
    context: *mut Context,
) {
    // SAFETY: per the contract, the caller's context.
    unsafe {
        if probe(address, length, alignment, context).is_none() {
            raise(
                context,
                STATUS_ACCESS_VIOLATION,
                0,
                &[ACCESS_READ, USER_PROBE_ADDRESS as u64],
            );
        }
    }
}

/// What [`ProbeForWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforwrite)
/// is entered as. A range outside user space raises
/// `STATUS_ACCESS_VIOLATION` as `ExRaiseAccessViolation` does, without
/// parameters. One inside has a byte of each page read and written
/// back, and a fault there is the access violation of that fault.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_probe_for_write(
    address: usize,
    length: usize,
    alignment: u32,
    context: *mut Context,
) {
    // SAFETY: per the contract, the caller's context.
    let range = unsafe {
        match probe(address, length, alignment, context) {
            Some(r) => r,
            None => raise(
                context,
                STATUS_ACCESS_VIOLATION,
                EXCEPTION_NONCONTINUABLE,
                &[],
            ),
        }
    };
    if let Err(fault) = crate::mm::user::probe_range(range) {
        // SAFETY: per the contract, the caller's context.
        unsafe {
            raise(
                context,
                STATUS_ACCESS_VIOLATION,
                0,
                &[fault.access, fault.address],
            );
        }
    }
}

/// Analysis-only personality stub for `make unwind-audit` builds
/// (`-C panic=unwind` on `nkkernel` to emit LLVM `__CxxFrameHandler3` FuncInfo
/// tables). Never enabled in booted or shipped kernel images.
#[cfg(feature = "unwind_audit")]
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3(
    _record: usize,
    _frame: u64,
    _context: usize,
    _dispatcher: usize,
) -> u32 {
    EXCEPTION_CONTINUE_SEARCH
}
