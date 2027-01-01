//! Expanding a thread's kernel stack: `KeExpandKernelStackAndCalloutEx`.
//!
//! A caller that needs more stack than may be left (a file system on
//! every create and every transfer to its disk) asks for a size and a
//! routine; the routine runs on the current stack if that has the room,
//! else on a stack segment of its own. The contract is
//! [`KeExpandKernelStackAndCalloutEx`]'s page:
//!
//! - A size above `MAXIMUM_EXPANSION` fails with
//!   `STATUS_INVALID_PARAMETER_3`; a caller at `DISPATCH_LEVEL` that says
//!   it may wait, with `STATUS_INVALID_PARAMETER_4`.
//! - With no memory for a segment the call fails with
//!   `STATUS_NO_MEMORY`; past the most segments a thread may have
//!   (`thread::MAX_SEGMENTS`), with `STATUS_STACK_OVERFLOW`. The routine
//!   has not run then.
//!
//! What the page leaves open is NK's choice:
//!
//! - A size of the WDK's `KERNEL_STACK_SIZE` or more always gets a
//!   segment below `DISPATCH_LEVEL`: Microsoft's fastfat sample asks for
//!   that much and says it "always switches to a new stack". A smaller
//!   one gets a segment if the current stack has not that much left and
//!   `HEADROOM` besides.
//! - At `DISPATCH_LEVEL` no stack is allocated: the routine runs on the
//!   current stack if it has the room, else on a segment the caller set
//!   aside (`KeAllocateCalloutStack`), else the answer is that there is
//!   no memory.
//! - Above `DISPATCH_LEVEL`, where the page allows no call, the system
//!   stops (`IRQL_NOT_LESS_OR_EQUAL`).
//!
//! [`KeExpandKernelStackAndCalloutEx`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcalloutex
//!
//! A segment is a kernel stack like a thread's (`mm::stack`: the same
//! alignment and unmapped guard, and no smaller, so the overflow checks
//! hold on it), switched to by `arch::call_on_stack`, whose unwind information
//! leads a stack walk back to the stack it came from. While the routine
//! runs there the thread's `KTHREAD` stack fields, `IoGetStackLimits`,
//! the overflow check and the unwinder all see the segment
//! (`thread::push_segment`). An exception the routine lets out unwinds
//! across the switch to a handler beneath: the guarded call's undo puts
//! the thread back on its stack as the unwind passes, and the segment,
//! still under the unwind's feet, is never used again: it is freed once
//! neither the stack pointer nor the place a segment in use was entered
//! from is on it, when no frame can be left there, or when the thread
//! ends. The bookkeeping is done at
//! `DISPATCH_LEVEL`, after the segment is allocated, so an APC that
//! expands the stack in between finds it whole.

#![allow(non_snake_case)]

use super::seh::{self, Guard};
use super::{SpinLock, irql, thread};
pub(super) use crate::arch;
#[cfg(feature = "selftest")]
pub(super) use crate::memory::stack::StackBounds;
pub(super) use crate::memory::stack::{self, KernelStack};
pub(super) use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, STATUS_STACK_OVERFLOW, STATUS_SUCCESS};

/// Pre-allocated pool of callout stack segments returned by
/// `KeAllocateCalloutStack` / `KeAllocateCalloutStackEx` and freed by
/// `KeFreeCalloutStack`.
pub(super) struct CalloutStackPool {
    pub(super) stacks: SpinLock<Vec<KernelStack>>,
}

impl CalloutStackPool {
    fn take_fitting(&self, min_bytes: usize) -> Option<KernelStack> {
        let mut g = self.stacks.lock();
        let pos = g
            .iter()
            .position(|s| crate::rt::usize_from_u64(s.top() - s.base()) >= min_bytes)?;
        Some(g.swap_remove(pos))
    }

    fn give_back(&self, seg: KernelStack) {
        self.stacks.lock().push(seg);
    }
}

const STATUS_NO_MEMORY: NTSTATUS = 0xC000_0017_u32 as NTSTATUS;

/// The largest size a caller may ask for: `MAXIMUM_EXPANSION_SIZE` of
/// `ntddk.h`.
pub(crate) const MAXIMUM_EXPANSION: usize = 0x11800;
/// `KERNEL_STACK_SIZE` of the WDK for x64, the size a file system asks
/// for. A thread's stack is that large on Windows, so there no thread has
/// it left.
const FILE_SYSTEM_SIZE: usize = 0x6000;
/// What must be left beyond the size asked for to run a routine on the
/// current stack: NK's own frames under the routine's calls are larger
/// than those a driver was measured with.
const HEADROOM: usize = 0x2000;
/// Room on a segment kept for the frames that switch to it and call the
/// routine: whatever is asked for must fit beneath.
const SWITCH_FRAMES: usize = 0x200;

const STATUS_INVALID_PARAMETER_3: NTSTATUS = 0xC000_00F1_u32 as NTSTATUS;
const STATUS_INVALID_PARAMETER_4: NTSTATUS = 0xC000_00F2_u32 as NTSTATUS;

/// `PEXPAND_STACK_CALLOUT`.
pub(crate) type ExpandStackCallout = unsafe extern "C" fn(*mut c_void);

/// What the routine run on a segment is to call.
struct Callout {
    routine: ExpandStackCallout,
    parameter: *mut c_void,
}

/// The stack pointer, near enough: the address of a local of the caller.
#[inline(always)]
fn stack_pointer() -> usize {
    let here = 0u8;
    core::hint::black_box(&raw const here).addr()
}

/// Run `routine(parameter)` with at least `size` bytes of kernel stack.
///
/// # Safety
/// `routine` may be called with `parameter` now; `context` is null or came from
/// `KeAllocateCalloutStack{,Ex}`.
pub(crate) unsafe fn expand_and_callout_ex(
    routine: ExpandStackCallout,
    parameter: *mut c_void,
    size: usize,
    wait: u8,
    context: *mut c_void,
) -> NTSTATUS {
    if size > MAXIMUM_EXPANSION {
        return STATUS_INVALID_PARAMETER_3;
    }
    let level = irql::current();
    if level > irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: KeExpandKernelStackAndCalloutEx at IRQL {level}"
        ));
    }
    let room = super::unwind::stack_holding(stack_pointer() as u64)
        .map_or(0, |on| stack_pointer() - crate::rt::usize_from_u64(on.base));
    let at_dispatch = level == irql::DISPATCH_LEVEL;
    if at_dispatch && wait != 0 {
        return STATUS_INVALID_PARAMETER_4;
    }
    let in_place = if at_dispatch {
        room >= size
    } else {
        size < FILE_SYSTEM_SIZE && room >= size + HEADROOM
    };
    if in_place {
        // SAFETY: caller guarantees `routine` is callable with `parameter`;
        // route through `seh::call` so SMAP/PAN and uncovered-guard checks
        // match the expanded-stack path.
        unsafe {
            seh::call(
                routine as *const () as usize,
                [parameter.addr(), 0, 0, 0],
                &Guard::Nothing,
            )
        };
        return STATUS_SUCCESS;
    }
    let need = size + SWITCH_FRAMES;
    // SAFETY: `context` is null or a handle from `KeAllocateCalloutStack{,Ex}`,
    // which the caller keeps until this returns.
    let pool = unsafe { context.cast::<CalloutStackPool>().as_ref() };
    let give_back = |segment: KernelStack, lender: Option<&CalloutStackPool>| match lender {
        Some(pool) => pool.give_back(segment),
        // SAFETY: nothing runs on the segment.
        None => unsafe { stack::free(segment) },
    };
    let (segment, lender) = match pool.and_then(|pool| pool.take_fitting(need)) {
        Some(segment) => (segment, pool),
        None if at_dispatch => return STATUS_NO_MEMORY,
        None => match stack::alloc_sized(need) {
            Some(segment) => (segment, None),
            None => return STATUS_NO_MEMORY,
        },
    };
    let top = segment.top();
    // SAFETY: `segment` is a kernel stack nothing else uses.
    if let Err(segment) = unsafe { thread::push_segment(segment) } {
        give_back(segment, lender);
        return STATUS_STACK_OVERFLOW;
    }
    let callout = Callout { routine, parameter };
    // SAFETY: the segment is mapped, the thread's own and unused; the
    // callout outlives the call.
    unsafe { arch::call_on_stack(top, on_segment, (&raw const callout).addr()) };
    // SAFETY: `call_on_stack` returned normally on our original stack.
    if let Some(segment) = unsafe { thread::pop_segment_returning(false) } {
        give_back(segment, lender);
    }
    STATUS_SUCCESS
}

/// What a large callout stack holds beneath the switch's frames.
pub(super) const LARGE_CALLOUT_STACK_BYTES: usize = 0x10000 + SWITCH_FRAMES;

/// Run the callout at `callout` on the segment, guarded: an exception it
/// lets out takes the thread off the segment as the unwind passes.
///
/// # Safety
/// `callout` must be the address of a live `Callout` on the caller's stack
/// that remains valid for the duration of the segment call.
unsafe extern "C" fn on_segment(callout: usize) {
    // SAFETY: caller guarantees `callout` points to a live `Callout` on its stack.
    let callout = unsafe { &*(callout as *const Callout) };
    let guard = Guard::Undo {
        undo: unwound,
        context: core::ptr::null_mut(),
    };
    // SAFETY: per the contract of `KeExpandKernelStackAndCalloutEx`.
    unsafe {
        seh::call(
            callout.routine as *const () as usize,
            [callout.parameter.addr(), 0, 0, 0],
            &guard,
        )
    };
}

/// An unwind passes the routine's call: the thread is going back to the
/// stack it switched from.
///
/// # Safety
/// Called once by the unwind, on the segment.
unsafe fn unwound(_: *mut c_void) {
    // SAFETY: unwinding off the pushed expanded segment.
    unsafe { thread::pop_segment(true) };
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use crate::lib::bootinfo::KERNEL_STACK_SIZE;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// Where the last test callout ran, and the stack limits it was told.
    static SEEN_SP: AtomicUsize = AtomicUsize::new(0);
    static SEEN_LIMITS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
    static SEEN_BASE: AtomicU64 = AtomicU64::new(0);

    /// A callout that notes where it runs and what it is told about its
    /// stack.
    ///
    /// # Safety
    /// Takes any parameter.
    unsafe extern "C" fn note(_: *mut c_void) {
        let sp = stack_pointer();
        SEEN_SP.store(sp, Ordering::Relaxed);
        let (low, high) = crate::kcore::unwind::stack_holding(sp as u64).map_or((0, 0), |stack| {
            (
                crate::rt::usize_from_u64(stack.base),
                crate::rt::usize_from_u64(stack.top),
            )
        });
        SEEN_LIMITS[0].store(low, Ordering::Relaxed);
        SEEN_LIMITS[1].store(high, Ordering::Relaxed);
        let base = thread::object_field!(thread::current(), nk_ntabi::thread::STACK_BASE, u64);
        // SAFETY: a field of the running thread's block.
        SEEN_BASE.store(unsafe { base.read() }, Ordering::Relaxed);
    }

    fn expand(size: usize) -> NTSTATUS {
        SEEN_SP.store(0, Ordering::Relaxed);
        // SAFETY: `note` takes any parameter.
        unsafe {
            crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
                note,
                core::ptr::null_mut(),
                size,
                1,
                core::ptr::null_mut(),
            )
        }
    }

    fn on(stack: StackBounds, address: usize) -> bool {
        (crate::rt::usize_from_u64(stack.base)..crate::rt::usize_from_u64(stack.top))
            .contains(&address)
    }

    /// A file system's 0x6000 runs on a segment, which the thread's stack
    /// fields and `IoGetStackLimits` report while it does; afterwards the
    /// thread is back on its own stack, the segment given back.
    pub(crate) fn switch_test() -> Result<(), &'static str> {
        let own = thread::current_stack();
        let status = expand(FILE_SYSTEM_SIZE);
        let sp = SEEN_SP.load(Ordering::Relaxed);
        let (low, high) = (
            SEEN_LIMITS[0].load(Ordering::Relaxed),
            SEEN_LIMITS[1].load(Ordering::Relaxed),
        );
        if status != STATUS_SUCCESS || sp == 0 {
            return Err("the callout did not run");
        }
        if on(own, sp) {
            return Err("a 0x6000 callout ran on the thread's own stack");
        }
        if !(low..high).contains(&sp) || high - low != crate::rt::usize_from_u64(KERNEL_STACK_SIZE)
        {
            return Err("IoGetStackLimits did not report the segment the callout ran on");
        }
        if SEEN_BASE.load(Ordering::Relaxed) != high as u64 {
            return Err("KTHREAD.StackBase did not report the segment");
        }
        if thread::current_stack() != own || thread::segments_in_use() != 0 {
            return Err("the thread was not back on its own stack afterwards");
        }
        Ok(())
    }

    /// A small size with room to spare runs on the current stack; one
    /// above the maximum fails without running.
    pub(crate) fn inline_test() -> Result<(), &'static str> {
        let own = thread::current_stack();
        if expand(0x800) != STATUS_SUCCESS || !on(own, SEEN_SP.load(Ordering::Relaxed)) {
            return Err("a small callout did not run on the current stack");
        }
        if expand(MAXIMUM_EXPANSION + 1) != STATUS_INVALID_PARAMETER_3
            || SEEN_SP.load(Ordering::Relaxed) != 0
        {
            return Err("a size above the maximum was not refused with STATUS_INVALID_PARAMETER_3");
        }
        // At DISPATCH_LEVEL a caller may not say it can wait; the routine
        // runs where there is room for it, and not at all without.
        let at_dispatch = |size, wait| {
            SEEN_SP.store(0, Ordering::Relaxed);
            let status = seh::drop_on_unwind(irql::raise_to(irql::DISPATCH_LEVEL), |_| {
                // SAFETY: `note` takes a null parameter.
                unsafe {
                    crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
                        note,
                        core::ptr::null_mut(),
                        size,
                        wait,
                        core::ptr::null_mut(),
                    )
                }
            });
            (status, SEEN_SP.load(Ordering::Relaxed) != 0)
        };
        if at_dispatch(0x400, 0) != (STATUS_SUCCESS, true) {
            return Err("a small callout did not run at DISPATCH_LEVEL");
        }
        if at_dispatch(0x400, 1) != (STATUS_INVALID_PARAMETER_4, false) {
            return Err("a waiting callout was not refused at DISPATCH_LEVEL");
        }
        if at_dispatch(MAXIMUM_EXPANSION, 0) != (STATUS_NO_MEMORY, false) {
            return Err("a callout no stack holds did not fail with STATUS_NO_MEMORY");
        }
        Ok(())
    }

    /// Expand to a segment and raise there, for a handler beneath the
    /// switch to catch.
    ///
    /// # Safety
    /// Takes the status to raise.
    pub(crate) unsafe extern "C" fn raise_on_segment(code: usize) {
        /// Raise the status `code`.
        ///
        /// # Safety
        /// Takes any status.
        unsafe extern "C" fn raise(code: *mut c_void) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "selftest passes NTSTATUS (i32) in the low 32 bits of the callout context pointer"
            )]
            let status = code.addr() as i32;
            // SAFETY: the routine takes any status.
            unsafe { arch::seh::nk_entry_ExRaiseStatus(status) };
        }
        // SAFETY: `raise` takes any status.
        unsafe {
            crate::kcore::exports::KeExpandKernelStackAndCalloutEx(
                raise,
                core::ptr::without_provenance_mut(code),
                FILE_SYSTEM_SIZE,
                1,
                core::ptr::null_mut(),
            );
        }
    }

    /// After an exception raised on a segment was handled beneath the
    /// switch: the thread is back on its own stack, and the next expansion
    /// works and gives back the segment the unwind left behind.
    pub(crate) fn after_raise_test() -> Result<(), &'static str> {
        let own = thread::current_stacks().next();
        let base = thread::object_field!(thread::current(), nk_ntabi::thread::STACK_BASE, u64);
        // SAFETY: a field of the running thread's block.
        let base = unsafe { base.read() };
        if Some(thread::current_stack()) != own
            || thread::segments_in_use() != 0
            || own.map(|stack| stack.top) != Some(base)
        {
            return Err("an unwind out of a segment did not put the thread back on its own stack");
        }
        switch_test()
    }

    /// The base of the stack the undo below ran on.
    static UNDO_STACK: AtomicU64 = AtomicU64::new(0);

    /// An undo that expands again while the unwind out of a segment is
    /// still running on that segment.
    ///
    /// # Safety
    /// Called once by the unwind.
    unsafe fn expand_in_undo(_: *mut c_void) {
        let on = super::super::unwind::stack_holding(stack_pointer() as u64);
        UNDO_STACK.store(on.map_or(0, |stack| stack.base), Ordering::Relaxed);
        expand(FILE_SYSTEM_SIZE);
    }

    /// Raise on a segment beneath a frame whose undo expands again.
    ///
    /// # Safety
    /// Takes the status to raise.
    pub(crate) unsafe extern "C" fn raise_expanding_in_unwind(code: usize) {
        UNDO_STACK.store(0, Ordering::Relaxed);
        let guard = Guard::Undo {
            undo: expand_in_undo,
            context: core::ptr::null_mut(),
        };
        // SAFETY: `raise_on_segment` takes any status.
        unsafe {
            seh::call(
                raise_on_segment as *const () as usize,
                [code, 0, 0, 0],
                &guard,
            )
        };
    }

    /// After [`raise_expanding_in_unwind`]: the expansion made during the
    /// unwind ran on a segment of its own, not on the one the unwind was
    /// still running on, and the thread is back on its own stack.
    pub(crate) fn unwind_reuse_test() -> Result<(), &'static str> {
        let undo = UNDO_STACK.load(Ordering::Relaxed);
        let sp = SEEN_SP.load(Ordering::Relaxed) as u64;
        if undo == 0 || sp == 0 {
            return Err("the undo did not run on a stack, or its callout did not run");
        }
        if (undo..undo + KERNEL_STACK_SIZE).contains(&sp) {
            return Err("a segment still under an unwind was used again");
        }
        after_raise_test()
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
