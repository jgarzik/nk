//! What drivers have to do with stopping the system: `KeBugCheckEx`,
//! the callback records they register for that moment, and
//! `KiBugCheckData`.
//!
//! A record is the driver's memory, linked into one list of the
//! kernel's through its first field. The rules of a record (its states,
//! its checksum, which the stop looks at before it calls anything) are
//! `nk_kcore::bugcheck`. What NK calls when it stops, and what it never
//! calls, is in `doc/design/system.md`, "Stopping the system".

#![allow(non_snake_case, non_upper_case_globals)]

use super::seh::{DriverCall, DriverFn, Guard, Unhandled};
use super::{Rank, SpinLock};
use crate::debug;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_kcore::bugcheck::{self as rules, Walk};
use nk_ntabi::ke::{
    BUFFER_EMPTY, BUFFER_FINISHED, BUFFER_INCOMPLETE, BUFFER_INSERTED, KB_CALLBACK_RESERVED1,
    KB_CALLBACK_TRIAGE_DUMP_DATA, KBUGCHECK_CALLBACK_RECORD, KBUGCHECK_CALLBACK_ROUTINE,
    KBUGCHECK_REASON_CALLBACK_RECORD, KBUGCHECK_REASON_CALLBACK_ROUTINE,
    KBUGCHECK_TRIAGE_DUMP_DATA, LIST_ENTRY,
};

/// `KiBugCheckData`: the code and the four parameters of the stop in
/// progress, where a driver's bugcheck callback reads them through the
/// address its import is bound to. Zero until the system stops with a
/// Windows code and parameters.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): KiBugCheckData words published by stopping CPU for driver callbacks
pub(crate) static KiBugCheckData: crate::export::Variable<[AtomicUsize; 5]> =
    crate::export::Variable::new([const { AtomicUsize::new(0) }; 5]);

/// Note the code and parameters of the stop that has begun. Called by
/// the one processor that stops the system.
pub(crate) fn record(data: [usize; 5]) {
    for (word, value) in KiBugCheckData.0.iter().zip(data) {
        word.store(value, Ordering::Relaxed);
    }
}

/// Stop the system with a Windows bugcheck `code` and four `parameters`.
pub(crate) fn stop(code: u32, parameters: [usize; 4]) -> ! {
    let [p1, p2, p3, p4] = parameters;
    debug::bugcheck_with(
        [code as usize, p1, p2, p3, p4],
        format_args!("{}", rules::Stop { code, parameters }),
    )
}

/// The head of the list of registered records. Its links are null until
/// the first record is registered.
struct Head(crate::object::object::Opaque<LIST_ENTRY>);

/// The registered records, linked through their `Entry`. Held at
/// `HIGH_LEVEL`: a record is registered and taken back at any IRQL.
struct Lists {
    reason: Head,
    plain: Head,
}

static RECORDS: SpinLock<Lists> = SpinLock::new(
    Rank::BugCheckCallbacks,
    Lists {
        reason: Head(crate::object::object::Opaque::new(LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        })),
        plain: Head(crate::object::object::Opaque::new(LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        })),
    },
);

/// The list's head, an empty list made of it if it was never used.
///
/// # Safety
/// The caller holds the list's lock, or is stopping the system.
unsafe fn head(head: &Head) -> *mut LIST_ENTRY {
    let head = head.0.as_ptr();
    let flink_slot = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller holds the list lock or is stopping the system; nothing else touches `head`.
    let is_uninit = unsafe { flink_slot.read() }.is_null();
    if is_uninit {
        // SAFETY: caller holds the list lock or is stopping the system; initializing empty circular list.
        unsafe {
            head.write(LIST_ENTRY {
                Flink: head,
                Blink: head,
            });
        }
    }
    head
}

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

/// Call the routines registered for `reason` with `data`, as the
/// system stops. `finished` says what a called record's state becomes.
///
/// # Safety
/// Every other processor is stopped, and this one is at `HIGH_LEVEL`.
unsafe fn call_reason(reason: u32, data: *mut c_void, length: u32, finished: impl Fn() -> u8) {
    // SAFETY: every other processor is stopped at HIGH_LEVEL; taking `RECORDS` without spinning.
    let records = unsafe { RECORDS.force_lock() };
    // SAFETY: every other processor is stopped at HIGH_LEVEL; initializing list head if needed.
    let head = unsafe { head(&records.reason) };
    let mut previous = head;
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: nothing else runs; `head` is initialized.
    let mut entry = unsafe { head_flink.read() };
    while entry != head && rules::plausible(entry.addr()) {
        let record = entry.cast::<KBUGCHECK_REASON_CALLBACK_RECORD>();
        let routine_slot = record
            .wrapping_byte_add(core::mem::offset_of!(
                KBUGCHECK_REASON_CALLBACK_RECORD,
                CallbackRoutine
            ))
            .cast::<DriverFn<KBUGCHECK_REASON_CALLBACK_ROUTINE>>();
        let blink_slot = entry
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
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
        let reason_slot = record
            .wrapping_byte_add(core::mem::offset_of!(
                KBUGCHECK_REASON_CALLBACK_RECORD,
                Reason
            ))
            .cast::<u32>();
        let state_slot = record
            .wrapping_byte_add(core::mem::offset_of!(
                KBUGCHECK_REASON_CALLBACK_RECORD,
                State
            ))
            .cast::<u8>();
        let flink_slot = entry
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let routine = unsafe { routine_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let blink = unsafe { blink_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let component = unsafe { component_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let checksum = unsafe { checksum_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let rec_reason = unsafe { reason_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let state = unsafe { state_slot.read() };
        let fields = rules::Record {
            blink: blink.addr(),
            routine: routine.addr().unwrap_or(0),
            component: component.addr(),
            checksum,
            reason: rec_reason,
            state,
        };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let next = unsafe { flink_slot.read() };
        match rules::examine(&fields, previous.addr(), reason) {
            Walk::End => return,
            Walk::Skip => {}
            Walk::Call => {
                // The driver's routine. Nothing can handle what it
                // raises: the system is stopping.
                // SAFETY: record checksum and links validated by `rules::examine`; single-CPU stop.
                let _ = unsafe {
                    routine.call(
                        (reason, record, data, length),
                        &Guard::Base(Unhandled::KernelMode),
                    )
                };
                let next_state = finished();
                // SAFETY: `record` is a validated live callback record during single-CPU stop.
                unsafe { state_slot.write(next_state) };
            }
        }
        previous = entry;
        entry = next;
    }
}

/// Call legacy callbacks registered via [`KeRegisterBugCheckCallback`].
///
/// # Safety
/// Every other processor is stopped, and this one is at `HIGH_LEVEL`.
unsafe fn call_plain() {
    // SAFETY: every other processor is stopped at HIGH_LEVEL; taking `RECORDS` without spinning.
    let records = unsafe { RECORDS.force_lock() };
    // SAFETY: every other processor is stopped at HIGH_LEVEL; initializing list head if needed.
    let head = unsafe { head(&records.plain) };
    let mut previous = head;
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: nothing else runs; `head` is initialized.
    let mut entry = unsafe { head_flink.read() };
    while entry != head && rules::plausible(entry.addr()) {
        let record = entry.cast::<KBUGCHECK_CALLBACK_RECORD>();
        let blink_slot = entry
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        let flink_slot = entry
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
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
        let state_slot = record
            .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_CALLBACK_RECORD, State))
            .cast::<u8>();
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let blink = unsafe { blink_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let next = unsafe { flink_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let routine = unsafe { routine_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let buffer = unsafe { buffer_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let length = unsafe { length_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let component = unsafe { component_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let checksum = unsafe { checksum_slot.read() };
        // SAFETY: `entry` is a plausible linked record while all other CPUs are stopped.
        let state = unsafe { state_slot.read() };
        let expected = routine
            .addr()
            .unwrap_or(0)
            .wrapping_add(buffer.addr())
            .wrapping_add(length as usize)
            .wrapping_add(component.addr());
        if blink != previous || state != BUFFER_INSERTED || checksum != expected {
            return;
        }
        // SAFETY: record checksum and links validated above during single-CPU stop.
        let _ = unsafe { routine.call((buffer, length), &Guard::Base(Unhandled::KernelMode)) };
        // SAFETY: `record` is a validated live callback record during single-CPU stop.
        unsafe { state_slot.write(BUFFER_FINISHED) };
        previous = entry;
        entry = next;
    }
}

/// Call the drivers' bugcheck callbacks that Windows calls on a system
/// that writes no crash dump: legacy callbacks (`KeRegisterBugCheckCallback`),
/// those registered as `KbCallbackReserved1`, with no data, then those
/// registered as `KbCallbackTriageDumpData`, each shown the code and
/// parameters of the stop.
///
/// # Safety
/// Called once, by the processor that stops the system, with every
/// other processor stopped, at `HIGH_LEVEL`.
pub(crate) unsafe fn run_callbacks() {
    // SAFETY: caller guarantees every other processor is stopped at HIGH_LEVEL.
    unsafe { call_plain() };
    // SAFETY: caller guarantees every other processor is stopped at HIGH_LEVEL.
    unsafe {
        call_reason(KB_CALLBACK_RESERVED1, core::ptr::null_mut(), 0, || {
            BUFFER_FINISHED
        });
    }
    let word = |index: usize| KiBugCheckData.0[index].load(Ordering::Relaxed);
    let mut triage = KBUGCHECK_TRIAGE_DUMP_DATA {
        DataArray: core::ptr::null_mut(),
        // What Windows passes: the flag for a bugcheck in progress, and
        // room for 32 MiB of ranges.
        Flags: 1,
        MaxVirtMemSize: 0x0200_0000,
        #[expect(
            clippy::cast_possible_truncation,
            reason = "KiBugCheckData[0] stores the u32 BugCheckCode widened to usize"
        )]
        BugCheckCode: word(0) as u32,
        BugCheckParameter1: word(1),
        BugCheckParameter2: word(2),
        BugCheckParameter3: word(3),
        BugCheckParameter4: word(4),
    };
    let triage = &raw mut triage;
    // A record whose routine named ranges is finished; one that named
    // none is incomplete, as on Windows. The ranges would go into a
    // dump, and NK writes none: the next routine starts with none named.
    let finished = || {
        let data_array_slot = triage
            .wrapping_byte_add(core::mem::offset_of!(KBUGCHECK_TRIAGE_DUMP_DATA, DataArray))
            .cast::<*mut c_void>();
        // SAFETY: `triage` is the live stack struct above, which the routine may have written.
        let named = !unsafe { data_array_slot.read_volatile() }.is_null();
        // SAFETY: `triage` is the live stack struct above; reset before the next callback.
        unsafe { data_array_slot.write_volatile(core::ptr::null_mut()) };
        if named {
            BUFFER_FINISHED
        } else {
            BUFFER_INCOMPLETE
        }
    };
    const { assert!(size_of::<KBUGCHECK_TRIAGE_DUMP_DATA>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KBUGCHECK_TRIAGE_DUMP_DATA size asserted <= u32::MAX"
    )]
    let triage_size = size_of::<KBUGCHECK_TRIAGE_DUMP_DATA>() as u32;
    // SAFETY: caller guarantees every other processor is stopped at HIGH_LEVEL.
    unsafe {
        call_reason(
            KB_CALLBACK_TRIAGE_DUMP_DATA,
            triage.cast(),
            triage_size,
            finished,
        );
    }
}
