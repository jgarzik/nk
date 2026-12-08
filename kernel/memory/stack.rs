//! Kernel stacks.
//!
//! Every stack is `KERNEL_STACK_SIZE` bytes of ordinary frames mapped in
//! the kernel's dynamic address space, with nothing mapped in the same
//! size below it. Running off the bottom therefore faults instead of
//! writing over whatever lies there, and the architecture layer reports
//! that fault as a stack overflow.
//!
//! The top of a stack is a multiple of twice its size; see
//! `nk_bootinfo::KERNEL_STACK_SIZE` for why.

use super::{OwnedFrame, PAGE_SIZE, free_frames, map};
use nk_bootinfo::KERNEL_STACK_SIZE;
use nk_memory::pt::Prot;

pub(crate) const STACK_PAGES: usize = crate::rt::usize_from_u64(KERNEL_STACK_SIZE) / PAGE_SIZE;

/// Read-only bounds snapshot of a mapped kernel stack: `[base, top)`.
///
/// Copyable so unwinder, overflow diagnostics, and permanent per-CPU/DPC stack
/// descriptors can inspect `[base, top)` without duplicating ownership of the
/// underlying allocation. Freeing requires the non-`Copy` [`KernelStack`] owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StackBounds {
    pub base: u64,
    pub top: u64,
}

impl StackBounds {
    /// Empty sentinel bounds `(0, 0)` (used for unpopulated slots).
    pub(crate) const EMPTY: Self = Self { base: 0, top: 0 };
}

/// Uniquely owned, non-`Copy` mapped kernel stack `[base, top)` with a
/// `KERNEL_STACK_SIZE` unmapped overflow guard directly beneath `base`.
///
/// Ownership prevents double-free at compile time: [`free`] consumes the
/// `KernelStack` by value, while permanent boot/per-CPU stacks explicitly
/// transfer lifetime via [`KernelStack::leak`].
#[derive(Debug)]
pub(crate) struct KernelStack {
    base: core::num::NonZeroU64,
    top: u64,
}

impl KernelStack {
    /// Lowest mapped virtual address of this stack (guard lies directly below).
    #[inline]
    pub(crate) const fn base(&self) -> u64 {
        self.base.get()
    }

    /// One past the highest mapped virtual address of this stack (16-byte aligned).
    #[inline]
    pub(crate) const fn top(&self) -> u64 {
        self.top
    }

    /// Read-only `[base, top)` bounds snapshot.
    #[inline]
    pub(crate) const fn bounds(&self) -> StackBounds {
        StackBounds {
            base: self.base.get(),
            top: self.top,
        }
    }

    /// Permanently hand off ownership of a boot/per-CPU/DPC stack that lives
    /// for the rest of the machine's lifetime, returning its bounds.
    #[inline]
    pub(crate) const fn leak(self) -> StackBounds {
        self.bounds()
    }
}

/// Allocate and map a stack of default size (`KERNEL_STACK_SIZE`). `None` if
/// memory or address space ran out; nothing is left allocated in that case.
pub(crate) fn alloc() -> Option<KernelStack> {
    alloc_sized(crate::rt::usize_from_u64(KERNEL_STACK_SIZE))
}

/// Allocate and map a kernel stack of at least `bytes` (rounded up to page
/// multiples, at least `KERNEL_STACK_SIZE`) with a `KERNEL_STACK_SIZE` unmapped
/// overflow guard directly beneath `base`.
pub(crate) fn alloc_sized(bytes: usize) -> Option<KernelStack> {
    let stack_pages = bytes.div_ceil(PAGE_SIZE).max(STACK_PAGES);
    let total_pages = STACK_PAGES + stack_pages;
    let low = map::alloc_va_aligned(total_pages, 2 * KERNEL_STACK_SIZE)?;
    let base = core::num::NonZeroU64::new(low + KERNEL_STACK_SIZE)?;
    let stack = KernelStack {
        base,
        top: base.get() + (stack_pages * PAGE_SIZE) as u64,
    };
    for page in 0..stack_pages {
        let va = stack.base() + (page * PAGE_SIZE) as u64;
        let mapped = OwnedFrame::alloc().is_some_and(|frame| {
            let ok = map::map(va, frame.pa(), 1, Prot::RW).is_ok();
            if ok {
                frame.into_pa();
            }
            ok
        });
        if !mapped {
            // SAFETY: `stack` was never returned or used by any thread.
            unsafe { release(stack, page) };
            return None;
        }
    }
    Some(stack)
}

/// Unmap the first `mapped_pages` pages of `stack`, free their frames and give
/// back the address space (including the `KERNEL_STACK_SIZE` guard below `base`).
///
/// # Safety
/// Nothing is running on or referencing `stack`.
unsafe fn release(stack: KernelStack, mapped_pages: usize) {
    let base = stack.base();
    let top = stack.top();
    for page in 0..mapped_pages {
        let va = base + (page * PAGE_SIZE) as u64;
        if let Some(frame) = map::translate(va) {
            // SAFETY: the stack's thread is gone, or never ran on it.
            unsafe { map::unmap(va, 1) };
            // SAFETY: `frame` was unmapped above and belongs exclusively to this stack.
            unsafe { free_frames(frame, 1) };
        }
    }
    let stack_pages = crate::rt::usize_from_u64(top - base) / PAGE_SIZE;
    // SAFETY: as above; the whole range the stack was given.
    unsafe { map::free_va(base - KERNEL_STACK_SIZE, STACK_PAGES + stack_pages) };
}

/// Free a stack from [`alloc`] or [`alloc_sized`]. Consumes `stack` by value so
/// it cannot be freed twice.
///
/// # Safety
/// Nothing may be running on or referencing `stack`.
pub(crate) unsafe fn free(stack: KernelStack) {
    let stack_pages = crate::rt::usize_from_u64(stack.top() - stack.base()) / PAGE_SIZE;
    // SAFETY: per the contract.
    unsafe { release(stack, stack_pages) };
}

#[allow(dead_code)]
/// Whether `address` is in the unmapped stretch below the stack whose
/// lowest address is `base`: where an overflowing stack lands.
pub(crate) fn is_overflow(base: u64, address: u64) -> bool {
    nk_bootinfo::below_stack(base, address)
}

#[cfg(feature = "selftest")]
/// A stack has the documented shape, holds data, is unmapped below, and
/// gives everything back when freed.
pub(crate) fn self_test() -> Result<(), &'static str> {
    let frames = super::free_frame_count();
    let stack = alloc().ok_or("cannot allocate a stack")?;
    let second = alloc().ok_or("cannot allocate a second stack")?;
    let check = || {
        if stack.top() - stack.base() != KERNEL_STACK_SIZE
            || !stack.top().is_multiple_of(2 * KERNEL_STACK_SIZE)
        {
            return Err("a stack does not have the documented size and alignment");
        }
        if stack.bounds() == second.bounds()
            || stack.base() < second.top() && second.base() < stack.top()
        {
            return Err("two stacks overlap");
        }
        // SAFETY: top word is inside the mapped stack owned exclusively by this test.
        unsafe { ((stack.top() - 8) as *mut u64).write_volatile(0x1122_3344_5566_7788) };
        // SAFETY: base word is inside the mapped stack owned exclusively by this test.
        unsafe { (stack.base() as *mut u64).write_volatile(!0x1122_3344_5566_7788) };
        // SAFETY: top word was written above and belongs exclusively to this test.
        let top_val = unsafe { ((stack.top() - 8) as *const u64).read_volatile() };
        if top_val != 0x1122_3344_5566_7788 {
            return Err("a stack does not hold what was written to it");
        }
        let below = [stack.base() - 8, stack.base() - KERNEL_STACK_SIZE];
        if below.iter().any(|&va| map::translate(va).is_some()) {
            return Err("memory is mapped below a stack");
        }
        if !is_overflow(stack.base(), below[0]) || !is_overflow(stack.base(), below[1]) {
            return Err("an address just below a stack is not seen as an overflow");
        }
        if is_overflow(stack.base(), stack.base()) || is_overflow(stack.base(), below[1] - 8) {
            return Err("an address outside the guard is seen as an overflow");
        }
        Ok(())
    };
    let verdict = check();
    // SAFETY: kernel stack is no longer in use by any thread or CPU.
    unsafe { free(second) };
    // SAFETY: kernel stack is no longer in use by any thread or CPU.
    unsafe { free(stack) };
    verdict?;
    // Page tables made for the stacks stay; the frames must come back.
    if super::free_frame_count() + (STACK_PAGES as u64) < frames {
        return Err("freeing a stack did not return its frames");
    }
    Ok(())
}
