//! WDK driver DDI exports extracted from `kernel/kcore/wait.rs`.

#![allow(non_snake_case)]

use super::super::object::{self, ObjectLock};
use super::super::thread;
use super::super::wait::*;
use crate::kcore::PreviousMode;
use crate::lib::kcore::wait::MAXIMUM_WAIT_OBJECTS;
use core::ffi::c_void;
use nk_ntabi::ke::{DISPATCHER_HEADER, KEVENT, KSEMAPHORE, KWAIT_BLOCK};

/// [`KeInitializeEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeevent).
/// `kind` is 0 for a notification event, 1 for a synchronization event.
///
/// # Safety
/// `event` points to writable storage for a `KEVENT`.
#[deprecated(
    note = "use ke::Event / EventSlot / StaticEvent for NK events or ke::wait::init_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeInitializeEvent(event: *mut KEVENT, kind: u32, state: u8) {
    let kind = if kind == 0 {
        EventKind::Notification
    } else {
        EventKind::Synchronization
    };
    // SAFETY: caller guarantees `event` points to writable `KEVENT` storage.
    unsafe { init_event_raw(event, kind, state != 0) };
}

/// [`KeSetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetevent).
/// Returns the previous signal state. Applies `increment` as a dynamic
/// priority boost to woken threads; `_wait` is ignored.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::set / set_with_boost for NK events or ke::wait::set_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeSetEvent(event: *mut KEVENT, increment: i32, _wait: u8) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { set_event_raw(event, increment) }
}

/// [`KePulseEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kepulseevent):
/// atomically signal `event`, release eligible waiters, and immediately
/// reset the event to non-signalled. Returns the previous signal state
/// (`_wait` is ignored).
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(note = "use ke::wait::pulse_event_raw for driver/OB KEVENT pointers")]
pub(crate) unsafe extern "C" fn KePulseEvent(event: *mut KEVENT, increment: i32, _wait: u8) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { pulse_event_raw(event, increment) }
}

/// [`KeResetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keresetevent).
/// Returns the previous signal state.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::reset for NK events or ke::wait::reset_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeResetEvent(event: *mut KEVENT) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { reset_event_raw(event) }
}

/// [`KeClearEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keclearevent):
/// make the event not signalled.
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::clear for NK events or ke::wait::clear_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeClearEvent(event: *mut KEVENT) {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { clear_event_raw(event) };
}

/// [`KeReadStateEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstateevent).
///
/// # Safety
/// `event` is a live, initialised `KEVENT`.
#[deprecated(
    note = "use ke::Event::is_signaled for NK events or ke::wait::read_state_event_raw for driver KEVENT pointers"
)]
pub(crate) unsafe extern "C" fn KeReadStateEvent(event: *mut KEVENT) -> i32 {
    // SAFETY: caller guarantees `event` points to a live, initialized `KEVENT`.
    unsafe { read_state_event_raw(event) }
}

/// [`KeInitializeSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializesemaphore).
///
/// # Safety
/// `semaphore` points to writable storage for a `KSEMAPHORE`.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::init_semaphore`")]
pub(crate) unsafe extern "C" fn KeInitializeSemaphore(
    semaphore: *mut KSEMAPHORE,
    count: i32,
    limit: i32,
) {
    // SAFETY: per the contract.
    init_semaphore(
        unsafe { &mut *semaphore.cast::<core::mem::MaybeUninit<KSEMAPHORE>>() },
        count,
        limit,
    );
}

/// [`KeReleaseSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasesemaphore).
/// Returns the previous count and applies `increment` as a dynamic priority
/// boost to woken threads (`_wait` is ignored). Going past the limit raises
/// `STATUS_SEMAPHORE_LIMIT_EXCEEDED` on Windows; NK has no exceptions to
/// raise yet, and an unhandled one stops Windows too.
///
/// # Safety
/// `semaphore` is a live, initialised `KSEMAPHORE`.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::try_release_semaphore`")]
pub(crate) unsafe extern "C" fn KeReleaseSemaphore(
    semaphore: *mut KSEMAPHORE,
    increment: i32,
    adjustment: i32,
    _wait: u8,
) -> i32 {
    let header = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Header))
        .cast::<DISPATCHER_HEADER>();
    let limit_slot = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Limit))
        .cast::<i32>();
    let (previous, woken) = {
        // SAFETY: caller guarantees `semaphore` is a live, initialized `KSEMAPHORE`.
        let lock = unsafe { ObjectLock::take(header) };
        let previous = lock.signal_state();
        // SAFETY: `lock` holds `semaphore`'s `ObjectLock`.
        let limit = unsafe { limit_slot.read() };
        match crate::lib::kcore::wait::semaphore_release(previous, adjustment, limit) {
            Some(count) => {
                lock.set_signal_state(count);
            }
            None => crate::debug::bugcheck(format_args!(
                "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_SEMAPHORE_LIMIT_EXCEEDED \
                 (count {previous}, release {adjustment}, limit {limit})"
            )),
        }
        (previous, lock.satisfy())
    };
    let boost = i8::try_from(increment.clamp(0, i32::from(i8::MAX))).unwrap_or(0);
    woken.ready_with_boost(boost);
    previous
}

/// [`KeReadStateSemaphore`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatesemaphore).
///
/// # Safety
/// `semaphore` is a live, initialised `KSEMAPHORE`.
pub(crate) unsafe extern "C" fn KeReadStateSemaphore(semaphore: *mut KSEMAPHORE) -> i32 {
    let header = semaphore
        .wrapping_byte_add(core::mem::offset_of!(KSEMAPHORE, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `semaphore` is a live, initialized `KSEMAPHORE`.
    unsafe { object::read_signal(header) }
}

/// [`KeWaitForSingleObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitforsingleobject).
/// An alertable wait returns `STATUS_ALERTED` when the thread is
/// alerted ([`alert`]). A wait entered at `PASSIVE_LEVEL` runs the
/// kernel APCs queued to its thread and goes on waiting (`_wait_reason` is
/// informational and ignored).
///
/// # Safety
/// `object` is a live dispatcher object that stays valid until this
/// returns; `timeout` is null or points to a due time.
#[deprecated(
    note = "NT export shim; interior code must call `ke::wait::wait` or `ke::wait::wait_as`"
)]
pub(crate) unsafe extern "C" fn KeWaitForSingleObject(
    object: *mut c_void,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
) -> i32 {
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `i64`.
        unsafe { timeout.read_unaligned() }
    });
    // SAFETY: caller guarantees `object` is a live dispatcher object until return.
    let status = unsafe {
        wait_as(
            Some(object.cast()),
            timeout,
            PreviousMode::from_raw(wait_mode),
            alertable != 0,
        )
    };
    status as i32
}

/// [`KeWaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitformultipleobjects).
/// `wait_type` is 0 to wait for all, 1 for any (`_wait_reason` is
/// informational and ignored). More than three objects
/// need the caller's wait blocks; more than 64, or more than three
/// without, stops the system as on Windows.
///
/// # Safety
/// `object` points to `count` pointers to live dispatcher objects that
/// stay valid until this returns; `timeout` is null or points to a due
/// time; `wait_block_array` is null or has room for `count` wait blocks.
#[deprecated(note = "NT export shim; interior code must call `kcore::wait::wait_objects_as`")]
pub(crate) unsafe extern "C" fn KeWaitForMultipleObjects(
    count: u32,
    object: *const *mut c_void,
    wait_type: u32,
    _wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
    wait_block_array: *mut KWAIT_BLOCK,
) -> i32 {
    let count = count as usize;
    if !crate::lib::kcore::wait::count_allowed(count, !wait_block_array.is_null()) {
        crate::debug::bugcheck(format_args!(
            "0x0000000C MAXIMUM_WAIT_OBJECTS_EXCEEDED: a wait on {count} objects"
        ));
    }
    let mut objects = [core::ptr::null_mut::<DISPATCHER_HEADER>(); MAXIMUM_WAIT_OBJECTS];
    let all = wait_type == u32::from(WAIT_ALL);
    for (index, slot) in objects.iter_mut().enumerate().take(count) {
        let elem = object.wrapping_add(index);
        // SAFETY: caller guarantees `object` points to `count` readable object pointers.
        *slot = unsafe { elem.read_unaligned() }.cast();
    }
    if all && crate::lib::kcore::wait::repeated(&objects[..count]) {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `i64`.
        unsafe { timeout.read_unaligned() }
    });
    let blocks = if wait_block_array.is_null() {
        thread::CurrentThread::current().wait_block(0)
    } else {
        wait_block_array
    };
    // SAFETY: caller guarantees all `count` objects stay live and `blocks` has room for `count`.
    let status = unsafe {
        wait_objects_as(
            &objects[..count],
            all,
            timeout,
            blocks,
            PreviousMode::from_raw(wait_mode),
            alertable != 0,
        )
    };
    status as i32
}

/// [`KeDelayExecutionThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread).
/// An alertable delay ends early, with `STATUS_ALERTED`, when the
/// thread is alerted.
///
/// # Safety
/// `interval` points to a due time.
pub(crate) unsafe extern "C" fn KeDelayExecutionThread(
    wait_mode: i8,
    alertable: u8,
    interval: *const i64,
) -> i32 {
    // SAFETY: caller guarantees `interval` points to a readable `i64`.
    let due = unsafe { interval.read_unaligned() };
    delay_as(PreviousMode::from_raw(wait_mode), alertable != 0, due)
}
