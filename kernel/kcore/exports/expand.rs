//! WDK driver DDI exports extracted from `kernel/kcore/expand.rs`.

#![allow(non_snake_case)]

use super::super::expand::*;
use super::super::{Rank, SpinLock};
use crate::lib::bootinfo::KERNEL_STACK_SIZE;
use crate::memory::stack::{self};
use alloc::boxed::Box;
use core::ffi::c_void;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// [`KeExpandKernelStackAndCalloutEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcalloutex):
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

/// `KeAllocateCalloutStack`: pre-allocate a kernel callout stack segment for
/// later use with `KeExpandKernelStackAndCalloutEx` / [`KeFreeCalloutStack`].
/// Undocumented: `doc/BUGS.md`.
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
/// segments (regular or large) and write the opaque pool handle to `*stack_context`.
/// Undocumented: `doc/BUGS.md`.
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
