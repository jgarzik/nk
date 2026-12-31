//! Structured exception handling: raising, finding a handler, unwinding.
//!
//! An exception is an `EXCEPTION_RECORD` and the `CONTEXT` of the code
//! it was raised in. [`dispatch`] walks the stack from that context,
//! frame by frame (`crate::lib::unwind`), and calls the language handler of
//! each function that names one, innermost first, until one takes the
//! exception. Taking it means unwinding: [`unwind`] walks the same frames
//! again, calls their handlers a second time so that `__finally` blocks run,
//! and continues in the frame that took it. Formats and rules are Microsoft's:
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
pub(crate) use crate::arch::seh::Context;
pub(super) use crate::arch::seh::{self as cpu, DispatcherContext, Handler};
pub(super) use crate::arch::unwind as frames;
pub(crate) use crate::lib::unwind::dispatch::EXCEPTION_NONCONTINUABLE;
pub(super) use crate::lib::unwind::dispatch::{
    EXCEPTION_COLLIDED_UNWIND, EXCEPTION_COLLIDED_UNWIND_DISPOSITION, EXCEPTION_CONTINUE_EXECUTION,
    EXCEPTION_CONTINUE_SEARCH, EXCEPTION_NESTED_CALL, EXCEPTION_NESTED_EXCEPTION,
    EXCEPTION_TARGET_UNWIND, EXCEPTION_UNWIND, FilterResult, MemoryFault, Next, STATUS_UNWIND,
    after_filter, after_search_handler, after_unwind_handler, unwind_flags,
};
pub(super) use crate::lib::unwind::scope::{self, Action, Phase};
pub(super) use crate::{debug, loader};
pub(super) use core::ffi::c_void;
pub(super) use core::fmt;
use nk_ntabi::seh::{EXCEPTION_MAXIMUM_PARAMETERS, EXCEPTION_POINTERS, EXCEPTION_RECORD};

pub(crate) const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
pub(crate) const STATUS_BREAKPOINT: u32 = 0x8000_0003;
pub(crate) const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
/// A page could not be read in: `ExceptionInformation` holds the access,
/// the address and the read's status.
pub(crate) const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
pub(crate) const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
pub(crate) const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;

/// The first parameter of an access violation: what the access was.
pub(crate) const ACCESS_READ: u64 = 0;
pub(crate) const ACCESS_WRITE: u64 = 1;
pub(crate) const ACCESS_EXECUTE: u64 = 8;

/// How the system stops for an exception nothing handles: which of
/// Windows' bugchecks, by where the exception was raised.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unhandled {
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
pub(crate) enum Guard {
    /// The call may be unwound, and NK owes nothing then.
    Nothing,
    /// The call may be unwound; `undo(context)` is then called, once, when the
    /// unwind passes. Covers 0 counted NK RAII guards (verifies no uncovered
    /// thread or spin RAII guard is live on entry).
    Undo {
        undo: unsafe fn(*mut c_void),
        context: *mut c_void,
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
    /// Internal wrapper pushed by `call_driver_guarded` around any caller
    /// [`Guard`] so [`guard_handler`] always balances
    /// `thread::leave_driver_call()` on Pass-2 unwind regardless of whether
    /// the caller passed `Nothing`, `Undo`, or `Base`.
    DriverFrame(*const Guard),
}

/// Argument list accepted by [`call`]: fixed-length arrays `[usize; N]`
/// (`N <= 12`) or an internal [`PackedArgs`] from [`DriverCall`], enforcing
/// the 12-argument ceiling at compile time.
pub(crate) trait CallArgs: sealed::Sealed {
    fn as_args(&self) -> &[usize];
}

/// Internal fixed-capacity argument packet produced by [`DriverCall`].
struct PackedArgs {
    args: [usize; 12],
    len: usize,
}

impl sealed::Sealed for PackedArgs {}
impl CallArgs for PackedArgs {
    #[inline(always)]
    fn as_args(&self) -> &[usize] {
        &self.args[..self.len]
    }
}

macro_rules! impl_call_args_array {
    ($($N:literal),*) => {
        $(
            impl sealed::Sealed for [usize; $N] {}
            impl CallArgs for [usize; $N] {
                #[inline(always)]
                fn as_args(&self) -> &[usize] {
                    self.as_slice()
                }
            }
        )*
    };
}

impl_call_args_array!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);

/// SMAP/PAN policy across a `cpu::guarded_call` frame.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum UserAccess {
    /// Re-arm SMAP/PAN (`clac` / `PAN=1`) for NK internal thunks.
    Disallow = 0,
    /// Disarm SMAP/PAN (`stac` / `PAN=0`) for external driver callbacks.
    Allow = 1,
    /// Keep caller's SMAP/PAN state untouched (for leaf RTL exports entered
    /// from driver context that need unwind cleanup while touching caller
    /// memory; unwind handlers still run with SMAP/PAN armed).
    Preserve = 2,
}

/// Stack packet forwarded through `cpu::guarded_call` to [`dispatch_many`].
#[repr(C)]
struct ManyArgs {
    routine: usize,
    len: usize,
    args: [usize; 12],
}

/// Trampoline invoking `pkt.routine` with `pkt.len` (0..=12) register-sized
/// arguments using the platform C calling convention.
///
/// # Safety
/// `pkt.routine` is a valid C/system-ABI function pointer accepting `pkt.len`
/// register-sized arguments and returning a register-sized value (or `()`).
#[inline(never)]
unsafe extern "C" fn dispatch_many(pkt: &ManyArgs) -> usize {
    let routine = pkt.routine;
    let a = &pkt.args;
    macro_rules! invoke_arity {
        ($($idx:literal : $ty:ty),*) => {{
            // SAFETY: caller guarantees `routine` accepts this exact arity of
            // register-sized C-ABI arguments and returns a register-sized value.
            unsafe {
                let f = core::mem::transmute::<usize, unsafe extern "C" fn($($ty),*) -> usize>(
                    routine,
                );
                f($(a[$idx]),*)
            }
        }};
    }
    // Every scalar/pointer parameter up to 8 bytes occupies one 64-bit register
    // or 8-byte stack slot on Windows x64 and ARM64.
    match pkt.len {
        0 => invoke_arity!(),
        1 => invoke_arity!(0: usize),
        2 => invoke_arity!(0: usize, 1: usize),
        3 => invoke_arity!(0: usize, 1: usize, 2: usize),
        4 => invoke_arity!(0: usize, 1: usize, 2: usize, 3: usize),
        5 => invoke_arity!(0: usize, 1: usize, 2: usize, 3: usize, 4: usize),
        6 => invoke_arity!(0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize),
        7 => invoke_arity!(0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize),
        8 => invoke_arity!(
            0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize, 7: usize
        ),
        9 => invoke_arity!(
            0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize, 7: usize,
            8: usize
        ),
        10 => invoke_arity!(
            0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize, 7: usize,
            8: usize, 9: usize
        ),
        11 => invoke_arity!(
            0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize, 7: usize,
            8: usize, 9: usize, 10: usize
        ),
        12 => invoke_arity!(
            0: usize, 1: usize, 2: usize, 3: usize, 4: usize, 5: usize, 6: usize, 7: usize,
            8: usize, 9: usize, 10: usize, 11: usize
        ),
        n => debug::bugcheck(format_args!("seh::dispatch_many unsupported arity {n}")),
    }
}

/// Call `routine`, a driver's, with up to twelve register-sized arguments. Every
/// call NK makes into a driver goes through here: the frame between is one the
/// dispatcher knows, and `guard` says what it is to do there.
///
/// For [`Guard::Nothing`], verifies at runtime that no uncovered
/// NK Rust RAII guard (`Thread::live_guards` or `PerCpu::nk_spin_guards`) is
/// live above the innermost `Guard::Base` / `Guard::Undo` / [`drop_on_unwind`]
/// frame.
///
/// Invoke an external driver callback via `cpu::guarded_call` with
/// `UserAccess::Allow`, maintaining the thread's `driver_call_depth` counter
/// (matched on unwind in [`guard_handler`] via [`Guard::DriverFrame`]).
///
/// # Safety
/// `routine` is a valid C/system-ABI entry point accepting `args` and `guard`
/// outlives the call.
#[cfg_attr(feature = "unwind_audit", inline(never))]
unsafe fn call_driver_guarded(routine: usize, args: [usize; 4], guard: &Guard) -> usize {
    let wrapped = Guard::DriverFrame(core::ptr::from_ref(guard));
    super::thread::enter_driver_call();
    // SAFETY: per caller contract; `wrapped` and `guard` outlive the call and
    // `UserAccess::Allow` disarms SMAP/PAN across the driver callback,
    // re-arming on return to NK.
    let out = unsafe {
        cpu::guarded_call(
            routine,
            args,
            core::ptr::from_ref(&wrapped).cast(),
            UserAccess::Allow,
        )
    };
    super::thread::leave_driver_call();
    out
}

/// # Safety
/// `routine` is the address of a function of the Windows calling
/// convention that may be called with these arguments now.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) unsafe fn call(routine: usize, args: impl CallArgs, guard: &Guard) -> usize {
    let slice = args.as_args();
    if matches!(guard, Guard::Builtin) {
        if loader::is_external_address(routine as u64) {
            debug::bugcheck(format_args!(
                "seh::call(Guard::Builtin) target {routine:#x} lies outside ntoskrnl.exe"
            ));
        }
        assert!(slice.len() <= 12, "seh::call supports at most 12 arguments");
        let mut padded = [0usize; 12];
        padded[..slice.len()].copy_from_slice(slice);
        let pkt = ManyArgs {
            routine,
            len: slice.len(),
            args: padded,
        };
        // Route through `cpu::guarded_call(..., UserAccess::Disallow)` with
        // `Guard::Builtin` (ignored by `guard_handler`) so SMAP/PAN is
        // re-armed when entered from driver context and restored on return.
        // SAFETY: verified inside `ntoskrnl.exe`; `pkt` and `guard` outlive the call.
        return unsafe {
            cpu::guarded_call(
                (dispatch_many as *const ()).addr(),
                [core::ptr::from_ref(&pkt).to_reg(), 0, 0, 0],
                core::ptr::from_ref(guard).cast(),
                UserAccess::Disallow,
            )
        };
    }
    if slice.len() <= 4 {
        let mut buf = [0usize; 4];
        buf[..slice.len()].copy_from_slice(slice);
        return with_guard_accounting(routine, guard, || {
            // SAFETY: per caller contract; the guard outlives the call and
            // external driver calls (including `StartIo`/completion/DPC) disarm
            // SMAP/PAN so resident locked user VAs work as on Windows, re-arming
            // on return to NK.
            unsafe { call_driver_guarded(routine, buf, guard) }
        });
    }
    let mut padded = [0usize; 12];
    padded[..slice.len()].copy_from_slice(slice);
    let pkt = ManyArgs {
        routine,
        len: slice.len(),
        args: padded,
    };
    with_guard_accounting(routine, guard, || {
        // SAFETY: `pkt` and `guard` outlive the call; `dispatch_many` holds no
        // Rust destructors and `UserAccess::Allow` disarms SMAP/PAN across the
        // driver callback, re-arming on return to NK.
        unsafe {
            call_driver_guarded(
                (dispatch_many as *const ()).addr(),
                [core::ptr::from_ref(&pkt).to_reg(), 0, 0, 0],
                guard,
            )
        }
    })
}

/// Verify that no uncovered thread or per-CPU spin RAII guard is live.
fn assert_no_uncovered_guards(where_: &str, addr: u64) {
    let (live, covered, spin) = {
        let irq = crate::arch::InterruptsOff::new();
        let live = super::thread::live_guards_masked(&irq);
        let covered = super::thread::unwind_covered_masked(&irq);
        let spin = (super::irql::current() >= super::irql::DISPATCH_LEVEL).then(|| {
            (
                super::percpu::PerCpu::spin_guard_depth_masked(&irq),
                super::percpu::PerCpu::spin_guard_covered_masked(&irq),
            )
        });
        (live, covered, spin)
    };
    if live != covered {
        debug::bugcheck(format_args!(
            "{where_} at {addr:#x} with {} uncovered thread RAII guard(s) (live={live}, covered={covered})",
            live.saturating_sub(covered),
        ));
    }
    if let Some((spin_live, spin_covered)) = spin
        && spin_live != spin_covered
    {
        debug::bugcheck(format_args!(
            "{where_} at {addr:#x} with {} uncovered SpinLock guard(s) (live={spin_live}, covered={spin_covered})",
            spin_live.saturating_sub(spin_covered),
        ));
    }
}

/// Check or update SEH unwind-coverage accounting around `invoke`.
fn with_guard_accounting(routine: usize, guard: &Guard, invoke: impl FnOnce() -> usize) -> usize {
    match guard {
        Guard::Nothing => {
            assert_no_uncovered_guards("seh::call(Guard::Nothing)", routine as u64);
            invoke()
        }
        Guard::Undo { .. } => {
            assert_no_uncovered_guards("seh::call(Guard::Undo)", routine as u64);
            invoke()
        }
        Guard::Base(_) => {
            let (prev_thread, prev_spin) = {
                let irq = crate::arch::InterruptsOff::new();
                let (_, prev_thread) = super::thread::cover_live_guards_masked(&irq);
                // Below `DISPATCH_LEVEL` a thread can migrate CPUs and owns zero
                // spin-lock or `>= DISPATCH_LEVEL` IRQL guards.
                let prev_spin =
                    (super::irql::current() >= super::irql::DISPATCH_LEVEL).then(|| {
                        let cpu = crate::arch::percpu();
                        let depth = super::percpu::PerCpu::spin_guard_depth_masked(&irq);
                        (
                            core::ptr::from_ref(cpu).addr(),
                            super::percpu::PerCpu::swap_spin_guard_covered_masked(&irq, depth),
                        )
                    });
                (prev_thread, prev_spin)
            };
            let r = invoke();
            {
                let irq = crate::arch::InterruptsOff::new();
                let _ = super::thread::restore_unwind_covered_masked(&irq, prev_thread);
                if let Some((enter_cpu, prev)) = prev_spin
                    && super::irql::current() >= super::irql::DISPATCH_LEVEL
                {
                    let cpu = crate::arch::percpu();
                    if core::ptr::from_ref(cpu).addr() == enter_cpu {
                        let depth = super::percpu::PerCpu::spin_guard_depth_masked(&irq);
                        super::percpu::PerCpu::swap_spin_guard_covered_masked(
                            &irq,
                            prev.min(depth),
                        );
                    }
                }
            }
            r
        }
        Guard::Builtin | Guard::DriverFrame(_) => invoke(),
    }
}

/// Run an NK-internal `extern "C"` thunk behind `guard` without disarming
/// hardware SMAP/PAN.
fn call_nk_thunk<T>(thunk: extern "C" fn(&mut T), slot: &mut T, guard: &Guard) {
    let routine = (thunk as *const ()).addr();
    let slot_addr = core::ptr::from_mut(slot).to_reg();
    with_guard_accounting(routine, guard, || {
        // SAFETY: `thunk` is a safe `extern "C" fn(&mut T)` and `slot` stays
        // live on this stack frame for the duration of the call; `guard`
        // outlives the call and `UserAccess::Disallow` keeps SMAP/PAN armed.
        unsafe {
            cpu::guarded_call(
                routine,
                [slot_addr, 0, 0, 0],
                core::ptr::from_ref(guard).cast(),
                UserAccess::Disallow,
            )
        }
    });
}

pub(crate) use nk_ntabi::{DriverFn, DriverSig, Reg, Ret};

/// Construct a [`DriverFn<F>`] from a raw code address (for example, a loaded
/// PE driver entry point or a Ring 3 user APC routine address).
///
/// # Safety
/// `addr` must be `0` or a valid code address compatible with signature `F`
/// (or a Ring 3 address dispatched solely to user mode).
#[inline(always)]
pub(crate) unsafe fn driver_fn_from_addr<F: DriverSig>(addr: usize) -> DriverFn<F> {
    const {
        assert!(size_of::<DriverFn<F>>() == size_of::<usize>());
    }
    // SAFETY: `DriverFn<F>` is `#[repr(transparent)]` over `Option<F>`, which
    // has the same size and null-niche representation as `usize`.
    unsafe { core::mem::transmute_copy(&addr) }
}

mod sealed {
    pub(crate) trait Sealed {}
}

/// Sealed ABI descriptor mapping a C/system-ABI function pointer type to its
/// statically typed argument tuple and return type.
pub(crate) trait DriverAbi: DriverSig {
    type Args;
    type Out: Ret;
    const ARITY: usize;
    fn pack(args: Self::Args) -> [usize; 12];
}

macro_rules! impl_driver_abi {
    ($arity:expr; $($A:ident : $idx:tt),*) => {
        impl<R: Ret, $($A: Reg),*> DriverAbi for extern "C" fn($($A),*) -> R {
            type Args = ($($A,)*);
            type Out = R;
            const ARITY: usize = $arity;
            #[inline(always)]
            fn pack(args: Self::Args) -> [usize; 12] {
                #[allow(unused_mut)]
                let mut out = [0usize; 12];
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
            fn pack(args: Self::Args) -> [usize; 12] {
                #[allow(unused_mut)]
                let mut out = [0usize; 12];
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
            fn pack(args: Self::Args) -> [usize; 12] {
                #[allow(unused_mut)]
                let mut out = [0usize; 12];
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
            fn pack(args: Self::Args) -> [usize; 12] {
                #[allow(unused_mut)]
                let mut out = [0usize; 12];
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
impl_driver_abi!(11; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6, A7: 7, A8: 8, A9: 9, A10: 10);
impl_driver_abi!(12; A0: 0, A1: 1, A2: 2, A3: 3, A4: 4, A5: 5, A6: 6, A7: 7, A8: 8, A9: 9, A10: 10, A11: 11);

/// Typed calling surface for [`DriverFn<F>`], routing every external callback
/// through [`call`].
pub(crate) trait DriverCall: Copy {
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
        let packed = PackedArgs {
            args: F::pack(args),
            len: F::ARITY,
        };
        // SAFETY: per caller contract.
        let raw = unsafe { call(addr, packed, guard) };
        Some(F::Out::from_reg(raw))
    }
}

/// Invoke a driver routine behind a non-unwinding [`Guard::Base`] barrier.
///
/// Any unhandled exception raised inside `routine` bugchecks immediately in
/// `guard_handler` (and Pass-2 unwinds targeting past `Guard::Base` bugcheck
/// `STATUS_INVALID_UNWIND_TARGET`), so no exception can ever unwind into the
/// caller's Rust frame. Marked `#[inline(never)]` under `unwind_audit` so its
/// destructor-free frame separates the `Guard::Base` barrier from caller locals.
///
/// # Safety
/// `routine` is a valid C/system-ABI entry point accepting `args`.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) unsafe fn call_base<A: CallArgs>(
    routine: usize,
    args: A,
    unhandled: Unhandled,
) -> usize {
    let guard = Guard::Base(unhandled);
    // SAFETY: per caller contract; `Guard::Base` forbids unwinding past this frame.
    unsafe { call(routine, args, &guard) }
}

/// Run `work(&guards)` behind an SEH [`Guard::Undo`] frame so `guards` is
/// dropped in place if an SEH unwind discards this Rust stack frame (where Rust
/// `Drop` destructors do not run).
///
/// Passing `&G` (rather than `&mut G`) prevents LLVM `noalias` store-sinking
/// across `nk_guarded_call`: callers that update guard state between
/// `seh::call` invocations wrap the mutable fields in interior-mutable
/// [`core::cell::Cell`] / [`core::cell::RefCell`] (`!Freeze`), whose writes
/// flush to the escaped slot before any external call.
///
/// On normal return, `guards` is dropped cleanly after `work` finishes. Any NK
/// RAII guards inside `guards` are marked SEH-covered for the duration of `work`.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) fn drop_on_unwind<G, R, F: FnOnce(&G) -> R>(guards: G, work: F) -> R {
    drop_on_unwind_with(guards, work, UserAccess::Disallow)
}

/// Like [`drop_on_unwind`], but preserves the caller's SMAP/PAN state across
/// `work` instead of re-arming it. Used by leaf RTL exports that allocate
/// kernel pool/heap state while reading or writing caller-supplied memory
/// inside a driver's `__try`. Unwind cleanup (`undo`) still runs with SMAP/PAN
/// armed via the internal `guard_handler`.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) fn drop_on_unwind_preserving_user<G, R, F: FnOnce(&G) -> R>(guards: G, work: F) -> R {
    drop_on_unwind_with(guards, work, UserAccess::Preserve)
}

#[cfg_attr(feature = "unwind_audit", inline(never))]
fn drop_on_unwind_with<G, R, F: FnOnce(&G) -> R>(guards: G, work: F, user_access: UserAccess) -> R {
    struct Slot<G, F, R> {
        guards: core::cell::UnsafeCell<core::mem::ManuallyDrop<G>>,
        work: core::cell::Cell<Option<F>>,
        result: core::cell::Cell<Option<R>>,
        entry_live: u32,
        prev_thread_covered: u32,
        entry_spin_live: u32,
        prev_spin_covered: Option<(usize, u32)>,
    }
    /// # Safety
    /// `ctx` points to `slot` on `drop_on_unwind`'s stack frame during SEH unwind.
    unsafe fn undo<G, F, R>(ctx: *mut c_void) {
        let slot = ctx.cast::<Slot<G, F, R>>();
        // `ctx` points to `slot` on `drop_on_unwind`'s stack frame and SEH is
        // unwinding past it so normal-return drop will never run; read coverage
        // fields without creating a `&mut Slot` overlapping `guards`.
        let prev_spin_slot = slot
            .wrapping_byte_add(core::mem::offset_of!(Slot<G, F, R>, prev_spin_covered))
            .cast::<Option<(usize, u32)>>();
        let prev_thread_slot = slot
            .wrapping_byte_add(core::mem::offset_of!(Slot<G, F, R>, prev_thread_covered))
            .cast::<u32>();
        // SAFETY: `slot` lives on `drop_on_unwind`'s active stack frame during unwind.
        let prev_spin_covered = unsafe { prev_spin_slot.read() };
        // SAFETY: `slot` lives on `drop_on_unwind`'s active stack frame during unwind.
        let prev_thread_covered = unsafe { prev_thread_slot.read() };
        // Restore both `nk_spin_covered` (while still pinned at `>= DISPATCH_LEVEL`
        // on the entering CPU) and `Thread::unwind_covered` BEFORE dropping
        // `guards`, so a `Drop` impl invoking a driver cannot run with an
        // elevated coverage baseline covering un-dropped sibling guards.
        {
            let irq = crate::arch::InterruptsOff::new();
            if let Some((enter_cpu, prev)) = prev_spin_covered
                && super::irql::current() >= super::irql::DISPATCH_LEVEL
            {
                let cpu = crate::arch::percpu();
                if core::ptr::from_ref(cpu).addr() == enter_cpu {
                    let depth = super::percpu::PerCpu::spin_guard_depth_masked(&irq);
                    super::percpu::PerCpu::swap_spin_guard_covered_masked(&irq, prev.min(depth));
                }
            }
            let _ = super::thread::restore_unwind_covered_masked(&irq, prev_thread_covered);
        }
        // SAFETY: `slot` lives on `drop_on_unwind`'s active stack frame; get the `UnsafeCell` pointer.
        let guards_ptr = unsafe { (*slot).guards.get() };
        // SAFETY: `guard_handler` ensures `undo` runs at most once with exclusive access to `guards`.
        let guards_mut = unsafe { &mut *guards_ptr };
        // SAFETY: `guards` is initialized and normal-return drop will never run after SEH unwind.
        unsafe { core::mem::ManuallyDrop::drop(guards_mut) };
        let after_thread = super::thread::live_guards();
        if after_thread != prev_thread_covered {
            debug::bugcheck(format_args!(
                "seh::drop_on_unwind unwind left uncovered thread RAII guard(s) (live={after_thread}, expected={prev_thread_covered})",
            ));
        }
        if let Some((enter_cpu, prev_spin)) = prev_spin_covered
            && super::irql::current() >= super::irql::DISPATCH_LEVEL
        {
            let cpu = crate::arch::percpu();
            if core::ptr::from_ref(cpu).addr() == enter_cpu {
                let after_spin = super::percpu::PerCpu::spin_guard_depth();
                if after_spin != prev_spin {
                    debug::bugcheck(format_args!(
                        "seh::drop_on_unwind unwind left uncovered SpinLock guard(s) (live={after_spin}, expected={prev_spin})",
                    ));
                }
            }
        }
    }
    extern "C" fn run<G, F: FnOnce(&G) -> R, R>(slot: &Slot<G, F, R>) {
        // `Slot` contains `UnsafeCell` / `Cell` (`!Freeze`), so rustc omits
        // LLVM `noalias` and `readonly` on `slot`, forcing interior-mutable
        // writes in `guards` to flush before any external `seh::call`.
        if let Some(work) = slot.work.take() {
            // SAFETY: `slot.guards` is initialized and stays live until
            // `drop_on_unwind` returns or unwinds.
            let guards_ref: &G = unsafe { &*slot.guards.get() };
            slot.result.set(Some(work(guards_ref)));
        }
    }
    let (entry_live, prev_thread_covered, entry_spin_live, prev_spin_covered) = {
        let irq = crate::arch::InterruptsOff::new();
        let (entry_live, prev_thread_covered) = super::thread::cover_live_guards_masked(&irq);
        let (entry_spin_live, prev_spin_covered) =
            if super::irql::current() >= super::irql::DISPATCH_LEVEL {
                let cpu = crate::arch::percpu();
                let depth = super::percpu::PerCpu::spin_guard_depth_masked(&irq);
                let prev = super::percpu::PerCpu::swap_spin_guard_covered_masked(&irq, depth);
                (depth, Some((core::ptr::from_ref(cpu).addr(), prev)))
            } else {
                (0, None)
            };
        (
            entry_live,
            prev_thread_covered,
            entry_spin_live,
            prev_spin_covered,
        )
    };
    let mut slot = Slot {
        guards: core::cell::UnsafeCell::new(core::mem::ManuallyDrop::new(guards)),
        work: core::cell::Cell::new(Some(work)),
        result: core::cell::Cell::new(None),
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
    // `guard.context`, with exposed provenance via `Reg::to_reg`), `slot`
    // and `guard` outlive the call, and `user_access` selects SMAP/PAN policy.
    unsafe {
        cpu::guarded_call(
            routine,
            [slot_ptr.to_reg(), 0, 0, 0],
            core::ptr::from_ref(&guard).cast(),
            user_access,
        );
    }
    // Restore both coverage baselines BEFORE dropping `slot.guards` (the
    // `Guard::Undo` frame has already popped on normal return) so a `Drop`
    // impl that calls into a driver cannot observe stale coverage for
    // un-dropped sibling guards.
    let (before_thread, before_spin) = {
        let irq = crate::arch::InterruptsOff::new();
        let before_thread =
            super::thread::restore_unwind_covered_masked(&irq, slot.prev_thread_covered);
        let before_spin = if let Some((enter_cpu, prev_spin)) = slot.prev_spin_covered
            && super::irql::current() >= super::irql::DISPATCH_LEVEL
        {
            let cpu = crate::arch::percpu();
            let depth = super::percpu::PerCpu::spin_guard_depth_masked(&irq);
            if core::ptr::from_ref(cpu).addr() == enter_cpu {
                super::percpu::PerCpu::swap_spin_guard_covered_masked(&irq, prev_spin.min(depth));
            }
            depth
        } else {
            0
        };
        (before_thread, before_spin)
    };
    // SAFETY: `call` returned normally so `undo` did not run.
    unsafe { core::mem::ManuallyDrop::drop(slot.guards.get_mut()) };
    let uncovered_thread = slot.entry_live.saturating_sub(slot.prev_thread_covered);
    let uncovered_spin = slot
        .prev_spin_covered
        .map_or(0, |(_, prev)| slot.entry_spin_live.saturating_sub(prev));
    if uncovered_thread > 0 || uncovered_spin > 0 {
        let (after_thread, after_spin) = {
            let irq = crate::arch::InterruptsOff::new();
            let after_thread = super::thread::live_guards_masked(&irq);
            let after_spin = if uncovered_spin > 0
                && let Some((enter_cpu, _)) = slot.prev_spin_covered
                && super::irql::current() >= super::irql::DISPATCH_LEVEL
                && core::ptr::from_ref(crate::arch::percpu()).addr() == enter_cpu
            {
                Some(super::percpu::PerCpu::spin_guard_depth_masked(&irq))
            } else {
                None
            };
            (after_thread, after_spin)
        };
        let dropped_thread = before_thread.saturating_sub(after_thread);
        if uncovered_thread > 0
            && dropped_thread < uncovered_thread
            && after_thread > slot.prev_thread_covered
        {
            debug::bugcheck(format_args!(
                "seh::drop_on_unwind did not own/drop outer uncovered thread RAII guard(s) (entry_live={}, prev_covered={}, dropped={dropped_thread}, after_live={after_thread})",
                slot.entry_live, slot.prev_thread_covered,
            ));
        }
        if let (Some((_, prev_spin)), Some(after_spin)) = (slot.prev_spin_covered, after_spin) {
            let dropped_spin = before_spin.saturating_sub(after_spin);
            if dropped_spin < uncovered_spin && after_spin > prev_spin {
                debug::bugcheck(format_args!(
                    "seh::drop_on_unwind did not own/drop outer uncovered SpinLock guard(s) (entry_live={}, prev_covered={prev_spin}, dropped={dropped_spin}, after_live={after_spin})",
                    slot.entry_spin_live,
                ));
            }
        }
    }
    match slot.result.into_inner() {
        Some(result) => result,
        None => debug::bugcheck(format_args!("seh::drop_on_unwind closure did not run")),
    }
}

/// Iterate `iter` behind [`drop_on_unwind`], dropping any remaining unvisited
/// items if an SEH unwind discards the loop frame.
///
/// Wrapping `iter` in [`core::cell::RefCell`] flushes the updated iterator
/// state before `body(item)` invokes any driver callback, preventing LLVM
/// `noalias` store-sinking across `nk_guarded_call`.
#[inline]
pub(crate) fn for_each_drop_on_unwind<I: Iterator>(iter: I, mut body: impl FnMut(I::Item)) {
    drop_on_unwind(core::cell::RefCell::new(iter), |cell| {
        loop {
            let Some(item) = cell.borrow_mut().next() else {
                break;
            };
            body(item);
        }
    });
}

/// Run `work` behind a [`Guard::Undo`] frame so `undo(context)` executes if
/// an SEH unwind discards this Rust stack frame (where Rust `Drop` destructors
/// do not run). On normal return, `undo` is NOT called; the caller performs its
/// normal cleanup directly.
///
/// # Safety
/// `undo` must be safe to call once with `context` during SEH unwind.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) unsafe fn with_undo<R, F: FnOnce() -> R>(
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
        None => debug::bugcheck(format_args!("seh::with_undo closure did not run")),
    }
}

/// Run `service` as a system service made on behalf of user mode: an
/// exception nothing inside it handles stops the system with
/// `SYSTEM_SERVICE_EXCEPTION`, as on Windows.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(crate) fn system_service<R, F: FnOnce() -> R>(service: F) -> R {
    extern "C" fn run<R, F: FnOnce() -> R>(slot: &mut (Option<F>, Option<R>)) {
        slot.1 = slot.0.take().map(|service| service());
    }
    let mut slot = (Some(service), None);
    let guard = Guard::Base(Unhandled::SystemService);
    call_nk_thunk(run::<R, F>, &mut slot, &guard);
    match slot.1 {
        Some(result) => result,
        None => debug::bugcheck(format_args!("a system service did not run")),
    }
}

/// Whether `handler` is one of NK's own internal SEH handlers (which run only
/// NK Rust code and must never disarm hardware SMAP/PAN).
fn is_internal_handler(handler: cpu::Handler) -> bool {
    let addr = (handler as *const ()).addr();
    addr == (guard_handler as *const ()).addr()
        || addr == (nested_handler as *const ()).addr()
        || addr == (collided_handler as *const ()).addr()
        || addr == (super::exports::__C_specific_handler as *const ()).addr()
}

/// The language handler of the frame [`call`] makes.
///
/// # Safety
/// Called by the dispatcher for that frame.
pub(crate) unsafe extern "C" fn guard_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: `frame` is `nk_guarded_call`'s active frame holding its `Guard` pointer.
    let guard_ptr = unsafe { cpu::guard_of(frame) }.cast::<Guard>();
    // SAFETY: `guard_ptr` is null or points to a live `Guard` on `nk_guarded_call`'s frame.
    let raw_guard = unsafe { guard_ptr.as_ref() };
    let (is_driver_frame, guard) = match raw_guard {
        // SAFETY: `Guard::DriverFrame` wraps a live caller `&Guard` from `call_driver_guarded`.
        Some(Guard::DriverFrame(inner)) => (true, unsafe { (*inner).as_ref() }),
        other => (false, other),
    };
    // SAFETY: `record` is the dispatcher's live exception record.
    let unwinding = unsafe { (*record).ExceptionFlags } & EXCEPTION_UNWIND != 0;
    if let Some(Guard::Base(how)) = guard {
        if !unwinding {
            // SAFETY: the exception being dispatched.
            unsafe { unhandled(*how, record, context, format_args!("no handler")) }
        }
        debug::bugcheck(format_args!(
            "0xC0000029 STATUS_INVALID_UNWIND_TARGET: unwind attempted to cross Guard::Base at frame {frame:#x}"
        ));
    }
    if unwinding && (is_driver_frame || matches!(guard, Some(Guard::Undo { .. }))) {
        if !dispatcher.is_null() {
            let scope_slot = dispatcher
                .wrapping_byte_add(core::mem::offset_of!(DispatcherContext, ScopeIndex))
                .cast::<u32>();
            // Recording `ScopeIndex = 1` before running unwind cleanup ensures
            // a collided unwind taking over this frame never runs `undo` or
            // `leave_driver_call()` twice.
            // SAFETY: `dispatcher` is this frame's live `DispatcherContext`.
            if unsafe { scope_slot.read() } != 0 {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            // SAFETY: `dispatcher` is this frame's live `DispatcherContext`.
            unsafe { scope_slot.write(1) };
        }
        if is_driver_frame {
            super::thread::leave_driver_call();
        }
        if let Some(Guard::Undo { undo, context }) = guard {
            // SAFETY: what the caller asked to have done once on unwind.
            unsafe { undo(*context) };
            assert_no_uncovered_guards("seh::guard_handler(Guard::Undo)", frame);
        }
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
pub(crate) unsafe extern "C" fn nested_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    _context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: the dispatcher's record.
    if unsafe { (*record).ExceptionFlags } & EXCEPTION_UNWIND != 0 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: `frame` is a handler-call frame holding the search's dispatcher context.
    let saved = unsafe { cpu::dispatcher_of(frame) };
    let saved_frame_slot = saved
        .wrapping_byte_add(core::mem::offset_of!(DispatcherContext, EstablisherFrame))
        .cast::<u64>();
    // SAFETY: `saved` is the active outer search's live `DispatcherContext`.
    let establisher = unsafe { saved_frame_slot.read() };
    let dst_frame_slot = dispatcher
        .wrapping_byte_add(core::mem::offset_of!(DispatcherContext, EstablisherFrame))
        .cast::<u64>();
    // SAFETY: `dispatcher` is the calling search's live `DispatcherContext`.
    unsafe { dst_frame_slot.write(establisher) };
    EXCEPTION_NESTED_EXCEPTION
}

/// The language handler of the frame the dispatcher calls a handler
/// through while it unwinds. A walk that meets it has run into an
/// unwind in progress, and takes that unwind's frame over: it is handed
/// the dispatcher context that unwind was using.
///
/// # Safety
/// Called by the dispatcher for that frame.
pub(crate) unsafe extern "C" fn collided_handler(
    _record: *mut EXCEPTION_RECORD,
    frame: u64,
    _context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: `frame` is a handler-call frame holding the interrupted unwind's dispatcher context.
    let saved = unsafe { cpu::dispatcher_of(frame) };
    // SAFETY: `dispatcher` and `saved` are live `DispatcherContext` records; where
    // the new walk is to resume stays its own.
    unsafe { cpu::take_over(dispatcher, saved) };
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
    let Some(view) = loader::pin_module(pc) else {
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
    let Ok(rva) = u32::try_from(offset) else {
        return Err(WalkError::NoEntry { module, offset });
    };
    let step = frames::step(
        view.bytes(),
        module.pdata,
        rva,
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
    context: &mut Context,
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

/// Upper bound on SEH frames walked during Pass-1 search or Pass-2 unwind
/// (matching `kcore::unwind::MAX_FRAMES`) so malformed cyclic unwind info
/// bugchecks instead of hanging in Ring 0.
const MAX_SEH_FRAMES: usize = 4096;

/// Whether `a` and `b` lie within the same active stack segment.
fn same_stack_segment(a: u64, b: u64) -> bool {
    unwind::stacks()
        .into_iter()
        .flatten()
        .any(|s| s.base <= a && a <= s.top && s.base <= b && b <= s.top)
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
pub(crate) unsafe fn dispatch(
    record: *mut EXCEPTION_RECORD,
    context: *mut Context,
    interrupted: bool,
) {
    // SAFETY: caller guarantees `context` is valid and exclusively accessed here.
    let mut current = unsafe { *context };
    // SAFETY: caller guarantees `record` is valid and exclusively accessed here.
    let mut flags = unsafe { (*record).ExceptionFlags } & EXCEPTION_NONCONTINUABLE;
    let mut caller = current;
    let mut interrupted = interrupted;
    // The frame whose handler was running when this exception was
    // raised inside it: until the search has passed it, handlers are
    // told they are being asked a second time.
    let mut nested_frame = 0;
    let step = move |cur: &Context, out: &mut Context, intr: bool| match frame_of(cur, out, intr) {
        Ok(frame) => frame,
        Err(error) => {
            // SAFETY: `record` and `context` describe the exception being dispatched.
            unsafe {
                unhandled(
                    Unhandled::KernelMode,
                    record,
                    context,
                    format_args!("the stack cannot be searched: {error}"),
                )
            }
        }
    };
    let mut steps = 0usize;
    let mut prev_establisher = 0u64;
    loop {
        if steps >= MAX_SEH_FRAMES {
            // SAFETY: the exception being dispatched.
            unsafe {
                unhandled(
                    Unhandled::KernelMode,
                    record,
                    context,
                    format_args!("SEH search exceeded {MAX_SEH_FRAMES} frames"),
                )
            };
        }
        steps += 1;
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
        let mut frame = step(&current, &mut caller, interrupted);
        if prev_establisher != 0
            && frame.establisher < prev_establisher
            && same_stack_segment(prev_establisher, frame.establisher)
        {
            // SAFETY: the exception being dispatched.
            unsafe {
                unhandled(
                    Unhandled::KernelMode,
                    record,
                    context,
                    format_args!(
                        "SEH search establisher moved backward ({:#x} -> {:#x})",
                        prev_establisher, frame.establisher
                    ),
                )
            };
        }
        prev_establisher = frame.establisher;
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
                &mut caller,
                0,
                scope_index,
                interrupted,
                &mut nonvolatile,
            );
            let allow_user = !is_internal_handler(handler.routine);
            let flags_slot = record
                .wrapping_byte_add(core::mem::offset_of!(EXCEPTION_RECORD, ExceptionFlags))
                .cast::<u32>();
            // SAFETY: `record` is the live exception record owned by `dispatch`.
            unsafe { flags_slot.write(flags) };
            // SAFETY: `handler.routine` is this frame's language handler; nothing
            // of this function's needs a destructor if the handler unwinds past it.
            let disposition = unsafe {
                cpu::call_handler_search(
                    record,
                    frame.establisher,
                    context,
                    &raw mut dispatcher,
                    handler.routine,
                    allow_user,
                )
            };
            // SAFETY: `record` is the live exception record owned by `dispatch`.
            let updated_flags = unsafe { flags_slot.read() };
            flags |= updated_flags & EXCEPTION_NONCONTINUABLE;
            if nested_frame == frame.establisher {
                flags &= !EXCEPTION_NESTED_CALL;
                nested_frame = 0;
            }
            match after_search_handler(disposition, flags) {
                Next::Resume => return,
                Next::Search => break,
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
                    frame = step(&current, &mut caller, interrupted);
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
pub(crate) unsafe fn unwind(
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
    let mut steps = 0usize;
    let mut prev_establisher = 0u64;
    loop {
        if steps >= MAX_SEH_FRAMES {
            debug::bugcheck(format_args!(
                "0xC0000028 STATUS_BAD_STACK: SEH unwind exceeded {MAX_SEH_FRAMES} frames"
            ));
        }
        steps += 1;
        if cpu::pc(&current) == 0 && !interrupted {
            debug::bugcheck(format_args!(
                "0xC0000029 STATUS_INVALID_UNWIND_TARGET: no frame at {target_frame:#x} to unwind to"
            ));
        }
        let mut frame = match frame_of(&current, &mut caller, interrupted) {
            Ok(frame) => frame,
            Err(error) => debug::bugcheck(format_args!("an unwind cannot go on: {error}")),
        };
        if prev_establisher != 0
            && frame.establisher < prev_establisher
            && same_stack_segment(prev_establisher, frame.establisher)
        {
            debug::bugcheck(format_args!(
                "0xC0000028 STATUS_BAD_STACK: SEH unwind establisher moved backward ({:#x} -> {:#x})",
                prev_establisher, frame.establisher
            ));
        }
        prev_establisher = frame.establisher;
        let (mut scope_index, mut collided) = (0, 0);
        // Once; again for a frame taken over from an unwind this one
        // ran into.
        loop {
            if !on_stack(frame.establisher) {
                debug::bugcheck(format_args!(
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
                &mut current,
                target_pc,
                scope_index,
                interrupted,
                &mut nonvolatile,
            );
            let allow_user = !is_internal_handler(handler.routine);
            let flags_slot = record
                .wrapping_byte_add(core::mem::offset_of!(EXCEPTION_RECORD, ExceptionFlags))
                .cast::<u32>();
            // SAFETY: `record` is the live exception record for this unwind.
            unsafe {
                flags_slot.write(unwind_flags(
                    flags | collided,
                    frame.establisher,
                    Some(target_frame),
                ));
            }
            // SAFETY: `handler.routine` is this frame's unwind language handler.
            let disposition = unsafe {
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
                        Err(error) => {
                            debug::bugcheck(format_args!("an unwind cannot go on: {error}"))
                        }
                    };
                }
                Next::Search => break,
                _ => debug::bugcheck(format_args!(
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
    let resume_driver_uaccess = loader::is_external_address(target_pc);
    cpu::set_resume(&mut current, target_pc, value, resume_driver_uaccess);
    // SAFETY: `current` is the target frame as the walk found it, and
    // per the contract it can be continued at `target_pc`.
    unsafe { cpu::restore_context(&current) }
}

/// Pin the loaded image covering `address` and read the next scope-table entry
/// starting at `address`, releasing the view pin before returning so no
/// `ModuleView` lives across filter, `__finally`, or `RtlUnwindEx` jumps.
/// Also returns the pinned image's byte length so callers can bounds-check
/// target RVAs before jumping.
pub(super) fn next_scope_entry(
    address: u64,
    pc: u32,
    phase: Phase,
    index: u32,
) -> Result<Option<(u32, Action, usize)>, crate::lib::unwind::UnwindError> {
    let Some(view) = loader::pin_module(address) else {
        debug::bugcheck(format_args!(
            "a language handler's data at {address:#x} is in no image"
        ));
    };
    let image_len = view.bytes().len();
    let off = crate::rt::usize_from_u64(address - view.module().base);
    Ok(scope::next(&view.bytes()[off..], pc, phase, index)?
        .map(|(idx, action)| (idx, action, image_len)))
}

/// Validate that `rva` lies within `image_len` bytes of `base` before forming
/// a code address for a `__C_specific_handler` filter, `__finally`, or target.
pub(super) fn checked_scope_addr(base: u64, rva: u32, image_len: usize, what: &str) -> u64 {
    if (rva as usize) >= image_len {
        debug::bugcheck(format_args!(
            "__C_specific_handler {what} RVA {rva:#x} out of bounds for image at {base:#x} (len {image_len:#x})"
        ));
    }
    base.wrapping_add(u64::from(rva))
}

/// `EXCEPTION_FILTER`: the filter expression of a `__except`.
type Filter = unsafe extern "C" fn(*mut EXCEPTION_POINTERS, u64) -> i32;
/// `TERMINATION_HANDLER`: a `__finally` block.
type Termination = unsafe extern "C" fn(u8, u64);

/// Internal body of `__C_specific_handler`; keeps scope-table function-pointer
/// casts confined to `kernel/kcore/seh.rs` while `exports/seh.rs` provides the
/// WDK `extern "C"` ABI entry point.
///
/// # Safety
/// Called by the dispatcher, or by a driver's own handler passing on what the
/// dispatcher gave it.
pub(super) unsafe fn __C_specific_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // The dispatcher context is read once: a driver's handler may have a pointer to it.
    // SAFETY: `dispatcher` is this frame's live `DispatcherContext`.
    let given = unsafe { dispatcher.read() };
    let flags_slot = record
        .wrapping_byte_add(core::mem::offset_of!(EXCEPTION_RECORD, ExceptionFlags))
        .cast::<u32>();
    let code_slot = record
        .wrapping_byte_add(core::mem::offset_of!(EXCEPTION_RECORD, ExceptionCode))
        .cast::<u32>();
    // SAFETY: `record` is the dispatcher's live `EXCEPTION_RECORD`.
    let flags = unsafe { flags_slot.read() };
    // SAFETY: `record` is the dispatcher's live `EXCEPTION_RECORD`.
    let code = unsafe { code_slot.read() };
    let base = given.ImageBase;
    let handler_data = given.HandlerData as u64;
    let Some(pc) = cpu::scope_pc(&given)
        .checked_sub(base)
        .and_then(|d| u32::try_from(d).ok())
    else {
        debug::bugcheck(format_args!(
            "__C_specific_handler pc {:#x} outside image base {base:#x}",
            cpu::scope_pc(&given)
        ))
    };
    let phase = if flags & EXCEPTION_UNWIND == 0 {
        Phase::Search
    } else {
        Phase::Unwind {
            target: (flags & EXCEPTION_TARGET_UNWIND != 0).then(|| {
                let Some(t) = cpu::target(&given)
                    .checked_sub(base)
                    .and_then(|d| u32::try_from(d).ok())
                else {
                    debug::bugcheck(format_args!(
                        "__C_specific_handler target {:#x} outside image base {base:#x}",
                        cpu::target(&given)
                    ));
                };
                t
            }),
        }
    };
    let mut index = given.ScopeIndex;
    loop {
        let (found, action, image_len) = match next_scope_entry(handler_data, pc, phase, index) {
            Ok(Some(next)) => next,
            Ok(None) => return EXCEPTION_CONTINUE_SEARCH,
            Err(error) => debug::bugcheck(format_args!(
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
                let filter_addr = checked_scope_addr(base, filter, image_len, "filter");
                // SAFETY: `given` and `frame` describe this frame's establisher.
                let block_frame = unsafe { cpu::block_frame(&given, frame) };
                let value = if loader::is_external_address(filter_addr) {
                    // SAFETY: `filter_addr` is a validated external driver `__except`
                    // filter; `call_driver_guarded` disarms SMAP/PAN only for the
                    // driver filter and re-arms on return to `__C_specific_handler`.
                    let raw = unsafe {
                        call_driver_guarded(
                            crate::rt::usize_from_u64(filter_addr),
                            [
                                core::ptr::from_mut(&mut pointers).to_reg(),
                                crate::rt::usize_from_u64(block_frame),
                                0,
                                0,
                            ],
                            &Guard::Nothing,
                        )
                    };
                    <i32 as Ret>::from_reg(raw)
                } else {
                    // SAFETY: `filter_addr` is validated inside NK's own image;
                    // keep SMAP/PAN armed.
                    let filter_fn: Filter = unsafe { core::mem::transmute(filter_addr) };
                    // SAFETY: invoking the image's validated `__except` filter.
                    unsafe { filter_fn(&raw mut pointers, block_frame) }
                };
                match after_filter(value) {
                    FilterResult::ContinueExecution => return EXCEPTION_CONTINUE_EXECUTION,
                    FilterResult::ContinueSearch => None,
                    FilterResult::ExecuteHandler => Some(jump_target),
                }
            }
            Action::ExecuteHandler { jump_target } => Some(jump_target),
            Action::Finally { handler } => {
                let finally_addr = checked_scope_addr(base, handler, image_len, "finally");
                let scope_slot = dispatcher
                    .wrapping_byte_add(core::mem::offset_of!(DispatcherContext, ScopeIndex))
                    .cast::<u32>();
                // Record the scope index first so a collided unwind inside `__finally`
                // takes over after this entry and does not re-run it.
                // SAFETY: `dispatcher` is this frame's live `DispatcherContext`.
                unsafe { scope_slot.write(index) };
                // SAFETY: `given` and `frame` describe this frame's establisher.
                let block_frame = unsafe { cpu::block_frame(&given, frame) };
                if loader::is_external_address(finally_addr) {
                    // SAFETY: `finally_addr` is a validated external driver `__finally`
                    // block; disarm SMAP/PAN only for the driver callback.
                    unsafe {
                        call_driver_guarded(
                            crate::rt::usize_from_u64(finally_addr),
                            [1, crate::rt::usize_from_u64(block_frame), 0, 0],
                            &Guard::Nothing,
                        );
                    }
                } else {
                    // SAFETY: `finally_addr` is validated inside NK's own image.
                    let finally: Termination = unsafe { core::mem::transmute(finally_addr) };
                    // SAFETY: invoking the image's validated `__finally` handler.
                    unsafe { finally(1, block_frame) };
                }
                None
            }
            Action::Stop => return EXCEPTION_CONTINUE_SEARCH,
        };
        if let Some(jump_target) = accepted {
            let target_addr = checked_scope_addr(base, jump_target, image_len, "jump_target");
            // The `__except` block finds the exception's code where a
            // call would have left its result.
            // SAFETY: this frame's function is on the stack beneath,
            // and `target_addr` lies within the image's bounds.
            unsafe {
                unwind(
                    frame,
                    target_addr,
                    record,
                    i64::from(code.cast_signed()).cast_unsigned(),
                )
            }
        }
    }
}

/// A record for the exception `code` raised at `address`.
fn new_record(code: u32, flags: u32, address: u64, parameters: &[u64]) -> EXCEPTION_RECORD {
    let mut information = [0; EXCEPTION_MAXIMUM_PARAMETERS];
    let n = parameters.len().min(EXCEPTION_MAXIMUM_PARAMETERS);
    information[..n].copy_from_slice(&parameters[..n]);
    EXCEPTION_RECORD {
        ExceptionCode: code,
        ExceptionFlags: flags,
        ExceptionRecord: core::ptr::null_mut(),
        ExceptionAddress: address as *mut c_void,
        NumberParameters: u32::try_from(n).unwrap_or(u32::MAX),
        __unusedAlignment: 0,
        ExceptionInformation: information,
    }
}

/// Dispatch `record` on `context`, resuming via `restore_context` if a filter
/// returned `EXCEPTION_CONTINUE_EXECUTION` after redirecting `context`'s PC.
///
/// # Safety
/// `context` is valid and describes a frame of this stack; nothing in any NK
/// frame between needs a destructor.
unsafe fn dispatch_or_resume(record: &mut EXCEPTION_RECORD, context: *mut Context, caller_pc: u64) {
    // SAFETY: per the contract.
    unsafe { dispatch(record, context, false) };
    // SAFETY: `context` is valid; resume immediately if a filter redirected PC.
    let ctx_ref = unsafe { &*context };
    if cpu::pc(ctx_ref) != caller_pc {
        // SAFETY: filter requested continuation at the updated `context`.
        unsafe { cpu::restore_context(ctx_ref) };
    }
}

/// Raise the exception `code` in the code `context` describes: a caller
/// of the kernel, as `nk_with_caller_context` captured it. `flags` are
/// the record's; if a continuable exception is continued with a modified
/// PC in `context`, execution resumes there, otherwise it is raised again.
///
/// # Safety
/// `context` is valid and describes a frame of this stack; nothing in
/// any NK frame between needs a destructor.
pub(crate) unsafe fn raise(context: *mut Context, code: u32, flags: u32, parameters: &[u64]) -> ! {
    // SAFETY: per the contract.
    let address = cpu::pc(unsafe { &*context });
    assert_no_uncovered_guards("seh::raise", address);
    loop {
        let mut record = new_record(code, flags, address, parameters);
        // SAFETY: per the contract.
        unsafe { dispatch_or_resume(&mut record, context, address) };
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
pub(crate) unsafe fn fault(context: *mut Context, code: u32, parameters: &[u64]) {
    // SAFETY: per the contract.
    let pc = cpu::pc(unsafe { &*context });
    if !loader::is_external_address(pc) {
        assert_no_uncovered_guards("seh::fault", pc);
    }
    let mut record = new_record(code, 0, pc, parameters);
    // SAFETY: per the contract.
    unsafe { dispatch(&raw mut record, context, true) };
}

/// Why a memory fault stops the system instead of becoming an
/// exception: the first line of its bugcheck.
pub(crate) struct FaultStop {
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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "bugcheck summary intentionally formats the low 32 bits of the faulting address"
        )]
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
pub(crate) struct StopLine(pub Option<FaultStop>);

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
pub(crate) fn memory_fault(address: u64, access: u64, pc: u64) -> Option<FaultStop> {
    let level = super::irql::current();
    let verdict =
        crate::lib::unwind::dispatch::memory_fault(address, level >= super::irql::DISPATCH_LEVEL);
    (verdict != MemoryFault::Exception).then(|| FaultStop {
        verdict,
        address,
        access,
        level,
        in_kernel: !loader::is_external_address(pc),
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
    // SAFETY: `record` is the dispatcher's live exception record.
    let record = unsafe { record.read() };
    // SAFETY: `context` is the dispatcher's live exception context.
    let ctx_ref = unsafe { &*context };
    let (pc, sp) = (cpu::pc(ctx_ref), cpu::sp(ctx_ref));
    let code = record.ExceptionCode;
    let extended = i64::from(code.cast_signed()).cast_unsigned();
    // Windows widens the code with its sign for two of the three.
    let (number, name, first) = match how {
        Unhandled::SystemService => (0x3Bu32, "SYSTEM_SERVICE_EXCEPTION", u64::from(code)),
        Unhandled::SystemThread => (0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", extended),
        Unhandled::KernelMode => (0x1E, "KMODE_EXCEPTION_NOT_HANDLED", extended),
    };
    let address = record.ExceptionAddress as u64;
    let regs = cpu::Registers(ctx_ref);
    let pid = crate::process::process::current_pid();
    let sid = crate::process::process::current_session_id();
    debug::bugcheck(format_args!(
        "{number:#010X} {name}: {code:#010X} (parameter 1 {first:#018x}) at {address:#018x} \
         in {}: {why}\n\
         exception flags {:#x}; {} parameters: {:#x} {:#x}\n\
         pid={pid} sid={sid} pc={pc:#018x} in {} sp={sp:#018x}\n\
         {regs}",
        loader::FatalLocation::new(address),
        record.ExceptionFlags,
        record.NumberParameters,
        record.ExceptionInformation[0],
        record.ExceptionInformation[1],
        loader::FatalLocation::new(pc),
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

/// What `RtlRaiseException` is entered as: preserve the caller's full
/// `EXCEPTION_RECORD` and dispatch from the caller's captured context.
///
/// # Safety
/// Called through `nk_with_caller_context`; `record` is null or readable.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_rtl_raise_exception(
    record: *const EXCEPTION_RECORD,
    _: usize,
    _: usize,
    context: *mut Context,
) {
    // SAFETY: `context` is the caller's live captured context.
    let caller_pc = cpu::pc(unsafe { &*context });
    let supplied = (!record.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `record` is readable.
        unsafe { record.read_unaligned() }
    });
    assert_no_uncovered_guards("seh::nk_rtl_raise_exception", caller_pc);
    let mut copy = match supplied {
        Some(mut r) => {
            r.ExceptionAddress = caller_pc as *mut c_void;
            if r.NumberParameters as usize > EXCEPTION_MAXIMUM_PARAMETERS {
                r.NumberParameters =
                    u32::try_from(EXCEPTION_MAXIMUM_PARAMETERS).unwrap_or(u32::MAX);
            }
            r
        }
        None => new_record(0xC000_0001, EXCEPTION_NONCONTINUABLE, caller_pc, &[]),
    };
    // SAFETY: dispatch `copy` on the caller's `context`.
    unsafe { dispatch(&raw mut copy, context, false) };
    // SAFETY: `context` is the caller's live context, possibly updated by a filter.
    let ctx_ref = unsafe { &*context };
    // SAFETY: a continuable exception was resumed by a filter; restore `context`.
    unsafe { cpu::restore_context(ctx_ref) };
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
const USER_PROBE_ADDRESS: usize =
    crate::rt::usize_from_u64(crate::memory::user::USER_PROBE_ADDRESS);

/// The checks `ProbeForRead` and `ProbeForWrite` share. A range of no
/// bytes passes whatever it is. Alignment is looked at first, returning
/// `Err(STATUS_DATATYPE_MISALIGNMENT)` if misaligned, `Ok(None)` if outside
/// user space, or `Ok(Some(range))` if valid.
fn probe(
    address: usize,
    length: usize,
    alignment: u32,
) -> Result<Option<crate::memory::user::UserRange>, u32> {
    if length == 0 {
        return Ok(crate::memory::user::UserRange::new(0, 0));
    }
    if (address & (alignment.wrapping_sub(1) as usize)) != 0 {
        return Err(STATUS_DATATYPE_MISALIGNMENT);
    }
    Ok(crate::memory::user::UserRange::new(address, length))
}

/// Fast-path validation for [`ProbeForRead`] avoiding `nk_with_caller_context`
/// (1.2 KiB `CONTEXT` zeroing + FP/SIMD register save) on the normal non-raising
/// path. Returns `0` when valid, or `1` to tail-call `nk_with_caller_context`
/// -> [`nk_probe_for_read`].
#[unsafe(no_mangle)]
extern "C" fn nk_probe_for_read_fast(address: usize, length: usize, alignment: u32) -> u32 {
    u32::from(!matches!(probe(address, length, alignment), Ok(Some(_))))
}

/// Fast-path validation and page probing for [`ProbeForWrite`] avoiding
/// `nk_with_caller_context` on the normal non-raising path.
///
/// Returns:
/// - `0`: range is valid and every page is writable; return directly.
/// - `1`: alignment or user-range check failed before touching any page;
///   tail-call `nk_with_caller_context` -> [`nk_probe_for_write`].
/// - `2`: a page probe faulted and `[fault.address, fault.access]` was stored
///   in `fault_out`; tail-call `nk_with_caller_context` ->
///   [`nk_probe_for_write_fault`] without re-probing (preserving single-shot
///   `PAGE_GUARD` semantics).
///
/// # Safety
/// `fault_out` points to a writable `[u64; 2]` buffer on the caller's stack.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_probe_for_write_fast(
    address: usize,
    length: usize,
    alignment: u32,
    fault_out: *mut [u64; 2],
) -> u32 {
    let Ok(Some(range)) = probe(address, length, alignment) else {
        return 1;
    };
    match crate::memory::user::probe_range(range) {
        Ok(()) => 0,
        Err(fault) => {
            // SAFETY: caller provides writable stack storage for `[u64; 2]`.
            unsafe { fault_out.write([fault.address, fault.access]) };
            2
        }
    }
}

/// Slow path for [`ProbeForWrite`] entered via `nk_with_caller_context` after
/// [`nk_probe_for_write_fast`] already observed a page fault at `fault_addr`,
/// dispatching that exact fault first and continuing to probe `[fault_addr,
/// end_addr)` only if an `__except` filter returns `EXCEPTION_CONTINUE_EXECUTION`
/// without redirecting PC.
///
/// # Safety
/// Called through `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_probe_for_write_fault(
    fault_addr: u64,
    fault_access: u64,
    end_addr: usize,
    context: *mut Context,
) {
    // SAFETY: `context` is valid from `nk_with_caller_context`.
    let caller_pc = cpu::pc(unsafe { &*context });
    let mut fault = crate::memory::user::Fault {
        address: fault_addr,
        access: fault_access,
    };
    loop {
        assert_no_uncovered_guards("seh::nk_probe_for_write", caller_pc);
        let mut record = new_record(
            STATUS_ACCESS_VIOLATION,
            0,
            caller_pc,
            &[fault.access, fault.address],
        );
        // SAFETY: dispatch on `context`, resuming if the filter updated PC, or
        // re-probing in case the filter mapped the faulting user page.
        unsafe { dispatch_or_resume(&mut record, context, caller_pc) };
        let at = crate::rt::usize_from_u64(fault.address);
        let rem = end_addr.saturating_sub(at);
        let Some(range) = crate::memory::user::UserRange::new(at, rem) else {
            return;
        };
        match crate::memory::user::probe_range(range) {
            Ok(()) => return,
            Err(next_fault) => fault = next_fault,
        }
    }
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
    let (code, flags, params): (u32, u32, &[u64]) = match probe(address, length, alignment) {
        Ok(Some(_)) => return,
        Ok(None) => (
            STATUS_ACCESS_VIOLATION,
            0,
            &[ACCESS_READ, USER_PROBE_ADDRESS as u64],
        ),
        Err(code) => (code, EXCEPTION_NONCONTINUABLE, &[]),
    };
    // SAFETY: per the contract, the caller's context.
    unsafe { raise(context, code, flags, params) }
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
    let range = match probe(address, length, alignment) {
        Ok(Some(r)) => r,
        other => {
            let code = other.err().unwrap_or(STATUS_ACCESS_VIOLATION);
            // SAFETY: per the contract, the caller's context.
            unsafe { raise(context, code, EXCEPTION_NONCONTINUABLE, &[]) }
        }
    };
    // SAFETY: `context` is valid from `nk_with_caller_context`.
    let caller_pc = cpu::pc(unsafe { &*context });
    loop {
        let Err(fault) = crate::memory::user::probe_range(range) else {
            return;
        };
        assert_no_uncovered_guards("seh::nk_probe_for_write", caller_pc);
        let mut record = new_record(
            STATUS_ACCESS_VIOLATION,
            0,
            caller_pc,
            &[fault.access, fault.address],
        );
        // SAFETY: dispatch on `context`, resuming if the filter updated PC, or
        // re-probing in case the filter mapped the faulting user page.
        unsafe { dispatch_or_resume(&mut record, context, caller_pc) };
    }
}

/// Analysis-only personality stub for `make unwind-audit` builds
/// (`-C panic=unwind` on `nkkernel` to emit LLVM `__CxxFrameHandler3` FuncInfo
/// tables). Never enabled in booted or shipped kernel images.
#[cfg(feature = "unwind_audit")]
#[unsafe(no_mangle)]
pub(crate) extern "C" fn __CxxFrameHandler3(
    _record: usize,
    _frame: u64,
    _context: usize,
    _dispatcher: usize,
) -> u32 {
    EXCEPTION_CONTINUE_SEARCH
}
