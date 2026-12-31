//! WDK driver DDI exports extracted from `kernel/kcore/bugcheck.rs`.

#![allow(non_snake_case)]

use super::super::bugcheck::*;
use super::super::seh::DriverFn;
use crate::lib::kcore::bugcheck::{self as rules};
use core::ffi::c_void;
use nk_ntabi::ke::{
    BUFFER_EMPTY, BUFFER_INSERTED, KBUGCHECK_CALLBACK_RECORD, KBUGCHECK_CALLBACK_ROUTINE,
    KBUGCHECK_REASON_CALLBACK_RECORD, KBUGCHECK_REASON_CALLBACK_ROUTINE, LIST_ENTRY,
};

/// [`KeRegisterBugCheckReasonCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckreasoncallback):
/// have `routine` called for `reason` if the system stops. `FALSE` if
/// the record is not empty (`KeInitializeCallbackRecord`) or is in the
/// list already. Any reason is taken; one the stop does not call for is
/// simply never called.
///
/// # Safety
/// `record` is a callback record that stays valid, with `component`,
/// until it is taken back.
pub(crate) unsafe extern "C" fn KeRegisterBugCheckReasonCallback(
    record: *mut KBUGCHECK_REASON_CALLBACK_RECORD,
    routine: Option<KBUGCHECK_REASON_CALLBACK_ROUTINE>,
    reason: u32,
    component: *mut u8,
) -> u8 {
    let records = RECORDS.lock();
    let state_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            State
        ))
        .cast::<u8>();
    // SAFETY: caller guarantees `record` is a valid callback record; `RECORDS` lock is held.
    if unsafe { state_slot.read() } != BUFFER_EMPTY {
        return 0;
    }
    // SAFETY: `RECORDS` lock is held.
    let head = unsafe { head(&records.reason) };
    let entry = record.cast::<LIST_ENTRY>();
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `head` is an initialized circular list.
    let mut linked = unsafe { head_flink.read() };
    while linked != head {
        if linked == entry {
            return 0;
        }
        let next_slot = linked
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `RECORDS` lock is held; every linked record stays valid until deregistered.
        linked = unsafe { next_slot.read() };
    }
    let routine_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            CallbackRoutine
        ))
        .cast::<DriverFn<KBUGCHECK_REASON_CALLBACK_ROUTINE>>();
    let reason_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            Reason
        ))
        .cast::<u32>();
    let component_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            Component
        ))
        .cast::<*mut u8>();
    let checksum_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            Checksum
        ))
        .cast::<usize>();
    let checksum = rules::checksum(
        routine.map_or(0, |routine| routine as *const () as usize),
        reason,
        component.addr(),
    );
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { routine_slot.write(DriverFn::new(routine)) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { reason_slot.write(reason) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { component_slot.write(component) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { checksum_slot.write(checksum) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { state_slot.write(BUFFER_INSERTED) };
    // After `before`, which is the head for a record that goes
    // first and the last record for one that goes last.
    let before = if rules::at_tail(reason) {
        let head_blink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `RECORDS` lock is held; `head` is an initialized circular list.
        unsafe { head_blink.read() }
    } else {
        head
    };
    let before_flink = before
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `before` is a live list node.
    let after = unsafe { before_flink.read() };
    // SAFETY: `entry` is the caller's writable `KBUGCHECK_REASON_CALLBACK_RECORD` list link.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: after,
            Blink: before,
        });
    }
    // SAFETY: `RECORDS` lock is held; `before` is a live list node.
    unsafe { before_flink.write(entry) };
    let after_blink = after
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `after` is a live list node.
    unsafe { after_blink.write(entry) };
    1
}

/// [`KeDeregisterBugCheckReasonCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckreasoncallback):
/// take a record back. `FALSE`, and nothing done, unless it is
/// registered.
///
/// # Safety
/// `record` is a callback record.
pub(crate) unsafe extern "C" fn KeDeregisterBugCheckReasonCallback(
    record: *mut KBUGCHECK_REASON_CALLBACK_RECORD,
) -> u8 {
    let _records = RECORDS.lock();
    let state_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_REASON_CALLBACK_RECORD,
            State
        ))
        .cast::<u8>();
    // SAFETY: caller guarantees `record` is a valid callback record; `RECORDS` lock is held.
    if unsafe { state_slot.read() } != BUFFER_INSERTED {
        return 0;
    }
    // SAFETY: `RECORDS` lock is held; marking record deregistered before unlinking.
    unsafe { state_slot.write(BUFFER_EMPTY) };
    // SAFETY: `record` was in `BUFFER_INSERTED` state so its `LIST_ENTRY` links are live.
    let entry = unsafe { record.cast::<LIST_ENTRY>().read() };
    let blink_flink = entry
        .Blink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    let flink_blink = entry
        .Flink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `entry.Blink` is a live neighbor in the circular list.
    unsafe { blink_flink.write(entry.Flink) };
    // SAFETY: `RECORDS` lock is held; `entry.Flink` is a live neighbor in the circular list.
    unsafe { flink_blink.write(entry.Blink) };
    1
}

/// [`KeRegisterBugCheckCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckcallback):
/// register a legacy bugcheck callback record.
///
/// # Safety
/// `record` stays valid until deregistered; `buffer` and `component` remain
/// valid while registered.
pub(crate) unsafe extern "C" fn KeRegisterBugCheckCallback(
    record: *mut KBUGCHECK_CALLBACK_RECORD,
    routine: Option<KBUGCHECK_CALLBACK_ROUTINE>,
    buffer: *mut c_void,
    length: u32,
    component: *mut u8,
) -> u8 {
    if record.is_null() {
        return 0;
    }
    let records = RECORDS.lock();
    let state_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, State))
        .cast::<u8>();
    // SAFETY: caller guarantees non-null `record` is a valid callback record; `RECORDS` lock is held.
    if unsafe { state_slot.read() } != BUFFER_EMPTY {
        return 0;
    }
    // SAFETY: `RECORDS` lock is held.
    let head = unsafe { head(&records.plain) };
    let entry = record.cast::<LIST_ENTRY>();
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `head` is an initialized circular list.
    let mut linked = unsafe { head_flink.read() };
    while linked != head {
        if linked == entry {
            return 0;
        }
        let next_slot = linked
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `RECORDS` lock is held; every linked record stays valid until deregistered.
        linked = unsafe { next_slot.read() };
    }
    let routine_slot = record
        .wrapping_byte_add(core::mem::offset_of!(
            KBUGCHECK_CALLBACK_RECORD,
            CallbackRoutine
        ))
        .cast::<DriverFn<KBUGCHECK_CALLBACK_ROUTINE>>();
    let buffer_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, Buffer))
        .cast::<*mut c_void>();
    let length_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, Length))
        .cast::<u32>();
    let component_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, Component))
        .cast::<*mut u8>();
    let checksum_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, Checksum))
        .cast::<usize>();
    let checksum = routine
        .map_or(0, |r| r as *const () as usize)
        .wrapping_add(buffer.addr())
        .wrapping_add(length as usize)
        .wrapping_add(component.addr());
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { routine_slot.write(DriverFn::new(routine)) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { buffer_slot.write(buffer) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { length_slot.write(length) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { component_slot.write(component) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { checksum_slot.write(checksum) };
    // SAFETY: `record` is writable and owned by the list while `RECORDS` is held.
    unsafe { state_slot.write(BUFFER_INSERTED) };
    // SAFETY: `RECORDS` lock is held; `head` is an initialized circular list.
    let after = unsafe { head_flink.read() };
    // SAFETY: `entry` is the caller's writable `KBUGCHECK_CALLBACK_RECORD` list link.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: after,
            Blink: head,
        });
    }
    // SAFETY: `RECORDS` lock is held; `head` is the live list head.
    unsafe { head_flink.write(entry) };
    let after_blink = after
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `after` is a live list node.
    unsafe { after_blink.write(entry) };
    1
}

/// [`KeDeregisterBugCheckCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckcallback):
/// remove a previously registered legacy bugcheck callback record.
///
/// # Safety
/// `record` is a callback record.
pub(crate) unsafe extern "C" fn KeDeregisterBugCheckCallback(
    record: *mut KBUGCHECK_CALLBACK_RECORD,
) -> u8 {
    if record.is_null() {
        return 0;
    }
    let _records = RECORDS.lock();
    let state_slot = record
        .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, State))
        .cast::<u8>();
    // SAFETY: caller guarantees non-null `record` is a valid callback record; `RECORDS` lock is held.
    if unsafe { state_slot.read() } != BUFFER_INSERTED {
        return 0;
    }
    // SAFETY: `RECORDS` lock is held; marking record deregistered before unlinking.
    unsafe { state_slot.write(BUFFER_EMPTY) };
    // SAFETY: `record` was in `BUFFER_INSERTED` state so its `LIST_ENTRY` links are live.
    let entry = unsafe { record.cast::<LIST_ENTRY>().read() };
    let blink_flink = entry
        .Blink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    let flink_blink = entry
        .Flink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `RECORDS` lock is held; `entry.Blink` is a live neighbor in the circular list.
    unsafe { blink_flink.write(entry.Flink) };
    // SAFETY: `RECORDS` lock is held; `entry.Flink` is a live neighbor in the circular list.
    unsafe { flink_blink.write(entry.Blink) };
    1
}
