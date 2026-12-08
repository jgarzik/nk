//! Expanding a thread's kernel stack: `KeExpandKernelStackAndCalloutEx`.
//!
//! A caller that needs more stack than may be left (a file system on
//! every create and every transfer to its disk) asks for a size and a
//! routine; the routine runs on the current stack if that has the room,
//! else on a stack segment of its own. The rules are those of Windows'
//! `KiExpandKernelStackAndCalloutSwitchStack`, read in the pinned
//! kernel:
//!
//! - A size above `MAXIMUM_EXPANSION` fails with
//!   `STATUS_INVALID_PARAMETER_3`; above `DISPATCH_LEVEL` the system
//!   stops (`IRQL_NOT_LESS_OR_EQUAL`); at `DISPATCH_LEVEL` a caller that
//!   says it may wait fails with `STATUS_INVALID_PARAMETER_4`.
//! - A size equal to the kernel stack's, or 0x6000 (which is not more
//!   than it), always gets a segment; any other gets one only if the
//!   current stack has less room left.
//!
//! A segment is a kernel stack like a thread's (`mm::stack`: the same
//! size, alignment and unmapped guard, so the overflow checks hold on
//! it), switched to by `arch::call_on_stack`, whose unwind information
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
//!
//! What NK does not do as Windows does: a segment is never larger than a
//! thread's stack, so a size it cannot hold fails with
//! `STATUS_INSUFFICIENT_RESOURCES`, as does one at `DISPATCH_LEVEL` the
//! current stack cannot hold, where Windows may switch; and nesting
//! stops at `thread::MAX_SEGMENTS`, with `STATUS_NO_MEMORY`, Windows'
//! answer when it cannot have a segment.

#![allow(non_snake_case)]

use super::seh::{self, Guard};
use super::{Rank, SpinLock, irql, thread};
use crate::arch;
#[cfg(feature = "selftest")]
use crate::memory::stack::StackBounds;
use crate::memory::stack::{self, KernelStack};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_bootinfo::KERNEL_STACK_SIZE;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// Pre-allocated pool of callout stack segments returned by
/// `KeAllocateCalloutStack` / `KeAllocateCalloutStackEx` and freed by
/// `KeFreeCalloutStack`.
struct CalloutStackPool {
    stacks: SpinLock<Vec<KernelStack>>,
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

/// What Windows answers when it cannot have a segment: `STATUS_NO_MEMORY`.
const STATUS_NO_MEMORY: NTSTATUS = 0xC000_0017_u32 as NTSTATUS;

/// The largest size a caller may ask for.
pub(crate) const MAXIMUM_EXPANSION: usize = 0x11800;
/// The size Windows' file systems ask for, which always gets a segment.
const FILE_SYSTEM_SIZE: usize = 0x6000;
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
    if level == irql::DISPATCH_LEVEL {
        if wait != 0 {
            return STATUS_INVALID_PARAMETER_4;
        }
        if room >= size {
            // SAFETY: caller guarantees `routine` is callable with `parameter`.
            unsafe { routine(parameter) };
            return STATUS_SUCCESS;
        }
        // At DISPATCH_LEVEL, switch onto a caller-supplied pre-allocated callout stack if available.
        let need = size.saturating_add(SWITCH_FRAMES);
        if !context.is_null() {
            // SAFETY: caller supplied a handle from `KeAllocateCalloutStack{,Ex}`.
            let pool = unsafe { &*context.cast::<CalloutStackPool>() };
            if let Some(segment) = pool.take_fitting(need) {
                let top = segment.top();
                // SAFETY: `segment` is a valid exclusive kernel stack from `CalloutStackPool`.
                if let Err(segment) = unsafe { thread::push_segment(segment) } {
                    pool.give_back(segment);
                    return STATUS_NO_MEMORY;
                }
                let callout = Callout { routine, parameter };
                // SAFETY: segment is mapped, owned by this thread while active.
                unsafe { arch::call_on_stack(top, on_segment, (&raw const callout).addr()) };
                // SAFETY: `call_on_stack` returned normally on our original stack.
                if let Some(returned) = unsafe { thread::pop_segment_returning(false) } {
                    pool.give_back(returned);
                }
                return STATUS_SUCCESS;
            }
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let forced = size == crate::rt::usize_from_u64(KERNEL_STACK_SIZE) || size == FILE_SYSTEM_SIZE;
    if !forced && room >= size.saturating_add(0x2000) {
        // SAFETY: caller guarantees `routine` is callable with `parameter`.
        unsafe { routine(parameter) };
        return STATUS_SUCCESS;
    }
    let need = size.saturating_add(SWITCH_FRAMES);
    // Use a pre-allocated callout segment if caller supplied `context`, else
    // allocate a dynamically sized segment (supporting >32 KiB up to `MAXIMUM_EXPANSION`).
    let (segment, from_pool) = if !context.is_null() {
        // SAFETY: caller supplied a handle from `KeAllocateCalloutStack{,Ex}`.
        let pool = unsafe { &*context.cast::<CalloutStackPool>() };
        if let Some(seg) = pool.take_fitting(need) {
            (Some(seg), true)
        } else {
            (stack::alloc_sized(need), false)
        }
    } else {
        (stack::alloc_sized(need), false)
    };
    let Some(segment) = segment else {
        return STATUS_NO_MEMORY;
    };
    let seg_top = segment.top();
    // SAFETY: `segment` is a valid exclusive kernel stack.
    if let Err(segment) = unsafe { thread::push_segment(segment) } {
        if from_pool {
            // SAFETY: `from_pool` implies `context` is a live `CalloutStackPool`.
            unsafe { (*context.cast::<CalloutStackPool>()).give_back(segment) };
        } else {
            // SAFETY: kernel stack is no longer in use by any thread or CPU.
            unsafe { stack::free(segment) };
        }
        return STATUS_NO_MEMORY;
    }
    let callout = Callout { routine, parameter };
    // SAFETY: the segment is mapped, the thread's own and unused; the
    // callout outlives the call.
    unsafe { arch::call_on_stack(seg_top, on_segment, (&raw const callout).addr()) };
    // SAFETY: `call_on_stack` returned normally on our original stack.
    if let Some(returned) = unsafe { thread::pop_segment_returning(false) } {
        if from_pool {
            // SAFETY: `from_pool` implies `context` is a live `CalloutStackPool`.
            unsafe { (*context.cast::<CalloutStackPool>()).give_back(returned) };
        } else {
            // SAFETY: kernel stack is no longer in use by any thread or CPU.
            unsafe { stack::free(returned) };
        }
    }
    STATUS_SUCCESS
}

/// [`KeExpandKernelStackAndCalloutEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keexpandkernelstackandcalloutex):
/// call `routine(parameter)` with at least `size` bytes of stack.
///
/// # Safety
/// `routine` may be called with `parameter` now.
#[deprecated(
    note = "NT export shim; interior code must call `kcore::expand::expand_and_callout_ex`"
)]
pub(crate) unsafe extern "C" fn KeExpandKernelStackAndCalloutEx(
    routine: ExpandStackCallout,
    parameter: *mut c_void,
    size: usize,
    wait: u8,
    context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { expand_and_callout_ex(routine, parameter, size, wait, context) }
}

/// Large callout stack size (64 KiB + switch overhead, matching Windows `LargeStack`).
const LARGE_CALLOUT_STACK_BYTES: usize = 0x10000 + SWITCH_FRAMES;

/// `KeAllocateCalloutStack`: pre-allocate a kernel callout stack segment for
/// later use with `KeExpandKernelStackAndCalloutEx` / [`KeFreeCalloutStack`].
pub(crate) extern "C" fn KeAllocateCalloutStack(large_stack: u8) -> *mut c_void {
    let bytes = if large_stack != 0 {
        LARGE_CALLOUT_STACK_BYTES
    } else {
        crate::rt::usize_from_u64(KERNEL_STACK_SIZE)
    };
    let Some(segment) = stack::alloc_sized(bytes) else {
        return core::ptr::null_mut();
    };
    let pool = Box::new(CalloutStackPool {
        stacks: SpinLock::new(Rank::TableLeaf, alloc::vec![segment]),
    });
    Box::into_raw(pool).cast()
}

/// `KeAllocateCalloutStackEx`: pre-allocate `stack_count` kernel callout stack
/// segments (regular or large) and write the opaque pool handle to `*stack_context`
/// (ABI verified against Win10 `ntoskrnl.exe` / `ntfs.sys`).
///
/// # Safety
/// `stack_context` must be a valid writable pointer.
pub(crate) unsafe extern "C" fn KeAllocateCalloutStackEx(
    stack_type: u32,
    stack_count: u8,
    reserved: usize,
    stack_context: *mut *mut c_void,
) -> NTSTATUS {
    if stack_count == 0 || reserved != 0 || stack_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let bytes = if stack_type != 0 {
        LARGE_CALLOUT_STACK_BYTES
    } else {
        crate::rt::usize_from_u64(KERNEL_STACK_SIZE)
    };
    let Ok(mut stacks) = crate::rt::try_vec_with_capacity(stack_count as usize) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for _ in 0..stack_count {
        let Some(seg) = stack::alloc_sized(bytes) else {
            for s in stacks {
                // SAFETY: kernel stack is no longer in use by any thread or CPU.
                unsafe { stack::free(s) };
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        stacks.push(seg);
    }
    let pool = Box::into_raw(Box::new(CalloutStackPool {
        stacks: SpinLock::new(Rank::TableLeaf, stacks),
    }));
    // SAFETY: per caller contract.
    unsafe { stack_context.write_unaligned(pool.cast()) };
    STATUS_SUCCESS
}

/// `KeFreeCalloutStack`: release a callout stack pool previously returned by
/// [`KeAllocateCalloutStack`] or [`KeAllocateCalloutStackEx`].
///
/// # Safety
/// `context` is null or was returned by `KeAllocateCalloutStack{,Ex}` and has
/// not been freed since.
pub(crate) unsafe extern "C" fn KeFreeCalloutStack(context: *mut c_void) {
    if context.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let pool = unsafe { Box::from_raw(context.cast::<CalloutStackPool>()) };
    let segs = core::mem::take(&mut *pool.stacks.lock());
    for seg in segs {
        // SAFETY: kernel stack is no longer in use by any thread or CPU.
        unsafe { stack::free(seg) };
    }
}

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
        SEEN_SP.store(stack_pointer(), Ordering::Relaxed);
        let (mut low, mut high) = (0, 0);
        // SAFETY: two locals.
        unsafe { crate::io::irpinfo::IoGetStackLimits(&raw mut low, &raw mut high) };
        SEEN_LIMITS[0].store(low, Ordering::Relaxed);
        SEEN_LIMITS[1].store(high, Ordering::Relaxed);
        let base = thread::object_field::<u64>(thread::current(), nk_ntabi::thread::STACK_BASE);
        // SAFETY: a field of the running thread's block.
        SEEN_BASE.store(unsafe { base.read() }, Ordering::Relaxed);
    }

    fn expand(size: usize) -> NTSTATUS {
        SEEN_SP.store(0, Ordering::Relaxed);
        // SAFETY: `note` takes any parameter.
        unsafe {
            KeExpandKernelStackAndCalloutEx(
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
        // `KeExpandKernelStackAndCallout` is documented for IRQL <= DISPATCH_LEVEL
        // and must succeed at DISPATCH_LEVEL when the current stack has room.
        SEEN_SP.store(0, Ordering::Relaxed);
        let dispatch_st = irql::at(irql::DISPATCH_LEVEL, || {
            // SAFETY: `note` takes a null parameter.
            unsafe {
                thread::KeExpandKernelStackAndCallout(Some(note), core::ptr::null_mut(), 0x400)
            }
        });
        if dispatch_st != STATUS_SUCCESS || SEEN_SP.load(Ordering::Relaxed) == 0 {
            return Err("KeExpandKernelStackAndCallout failed at DISPATCH_LEVEL");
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
            KeExpandKernelStackAndCalloutEx(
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
        let base = thread::object_field::<u64>(thread::current(), nk_ntabi::thread::STACK_BASE);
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
