//! The Windows Notification Facility: named states that components
//! publish and subscribe to.
//!
//! A well-known or permanent state name listed under
//! `\Registry\Machine\System\CurrentControlSet\Control\Notifications`
//! (such as `41C6013DA3BC0875`, subscribed by `sleepstudyhelper.sys`) exists
//! as an empty, quiescent state (change stamp 0, 0 bytes) that drivers can
//! query and subscribe to cleanly. Any name not listed in the registry is
//! unknown and answered with `STATUS_OBJECT_NAME_NOT_FOUND`, matching Windows.

#![allow(non_snake_case)]

use crate::cm;
use crate::ex::pushlock::PushLock;
use crate::mm::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ex::wnf;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

struct DynWnfState {
    name: u64,
    change_stamp: u32,
    data: Vec<u8>,
}

static DYN_STATES: PushLock<Vec<DynWnfState>> = PushLock::new(Vec::new());
static NEXT_WNF_SEQ: AtomicU64 = AtomicU64::new(1);

fn find_dyn(name: u64) -> Option<(u32, Vec<u8>)> {
    let g = DYN_STATES.read();
    g.iter()
        .find(|s| s.name == name)
        .map(|s| (s.change_stamp, s.data.clone()))
}

/// Where the SYSTEM hive lists the well-known and permanent state
/// names, each a value named by the name's digits.
const LISTED: &str = "Machine\\System\\CurrentControlSet\\Control\\Notifications";

const TAG_WNF: u32 = u32::from_le_bytes(*b"WnfS");
const SUB_MAGIC: u64 = 0x574E_4653_5542_0001;

#[repr(C)]
struct Subscription {
    magic: u64,
    state_name: u64,
}

/// Whether `state_name` is a well-known or permanent name listed in the
/// SYSTEM hive's `Control\Notifications` table.
fn is_listed(state_name: u64) -> bool {
    if !wnf::listed_in_system_hive(wnf::lifetime(state_name)) {
        return false;
    }
    let digits = wnf::value_name(state_name);
    let Ok(digits) = core::str::from_utf8(&digits) else {
        return false;
    };
    cm::read(LISTED, digits).is_ok()
}

/// `ZwQueryWnfStateData` (undocumented; `NtQueryWnfStateData`): read
/// the data and change stamp of a state. Listed well-known/permanent states
/// answer with change stamp 0 and 0 bytes; unlisted states answer
/// `STATUS_OBJECT_NAME_NOT_FOUND` without touching output buffers.
///
/// # Safety
/// `state_name` points to a state name; optional out pointers are writable.
pub unsafe extern "C" fn NtQueryWnfStateData(
    state_name: *const u64,
    _type_id: *const c_void,
    _explicit_scope: *const c_void,
    change_stamp: *mut u32,
    _buffer: *mut c_void,
    buffer_size: *mut u32,
) -> NTSTATUS {
    if state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(status) => return status,
    };
    if let Some((stamp, data)) = find_dyn(name) {
        // SAFETY: optional output pointers are writable per the contract.
        unsafe {
            if !change_stamp.is_null()
                && let Err(status) = crate::svc::capture::write(change_stamp, stamp, mode)
            {
                return status;
            }
            if !buffer_size.is_null() {
                let cap = match crate::svc::capture::read(buffer_size, mode) {
                    Ok(v) => v as usize,
                    Err(status) => return status,
                };
                if let Err(status) =
                    crate::svc::capture::write(buffer_size, data.len() as u32, mode)
                {
                    return status;
                }
                if cap < data.len() {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                if !data.is_empty()
                    && !_buffer.is_null()
                    && let Err(status) =
                        crate::svc::capture::copy_to_caller(_buffer.cast(), &data, mode)
                {
                    return status;
                }
            }
        }
        return STATUS_SUCCESS;
    }
    if !is_listed(name) {
        let digits = wnf::value_name(name);
        let digits = core::str::from_utf8(&digits).unwrap_or("?");
        kprintln!("wnf: state {digits} asked for by ZwQueryWnfStateData: NK has no such state");
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // SAFETY: optional output pointers are writable per the contract.
    unsafe {
        if !change_stamp.is_null()
            && let Err(status) = crate::svc::capture::write(change_stamp, 0, mode)
        {
            return status;
        }
        if !buffer_size.is_null()
            && let Err(status) = crate::svc::capture::write(buffer_size, 0, mode)
        {
            return status;
        }
    }
    STATUS_SUCCESS
}

/// `ExSubscribeWnfStateChange` (undocumented): subscribe to notifications for
/// a state name. Listed well-known/permanent states allocate a subscription
/// handle and succeed (NK publishes no sleep/standby transitions, so callbacks
/// do not fire); unlisted states fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
///
/// # Safety
/// `subscription` is writable; `state_name` points to a state name.
pub unsafe extern "C" fn ExSubscribeWnfStateChange(
    subscription: *mut *mut c_void,
    state_name: *const u64,
    _delivery_option: u32,
    _current_change_stamp: u32,
    _callback: *mut c_void,
    _callback_context: *mut c_void,
) -> NTSTATUS {
    if subscription.is_null() || state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = unsafe { state_name.read_unaligned() };
    if !is_listed(name) {
        let digits = wnf::value_name(name);
        let digits = core::str::from_utf8(&digits).unwrap_or("?");
        kprintln!(
            "wnf: state {digits} asked for by ExSubscribeWnfStateChange: NK has no such state"
        );
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let block = pool::alloc(size_of::<Subscription>(), TAG_WNF).cast::<Subscription>();
    if block.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: freshly allocated block; `subscription` checked non-null.
    unsafe {
        block.write(Subscription {
            magic: SUB_MAGIC,
            state_name: name,
        });
        subscription.write_unaligned(block.cast());
    }
    STATUS_SUCCESS
}

/// `ExUnsubscribeWnfStateChange` (undocumented): end a subscription returned
/// by [`ExSubscribeWnfStateChange`]. Null is a no-op; a non-null pointer that
/// is not a live subscription stops the system.
pub extern "C" fn ExUnsubscribeWnfStateChange(subscription: *mut c_void) {
    if subscription.is_null() {
        return;
    }
    if pool::info(subscription.cast()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::kd::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    // SAFETY: validated live pool allocation of `Subscription`.
    let magic = unsafe { (&raw const (*subscription.cast::<Subscription>()).magic).read() };
    if magic != SUB_MAGIC {
        crate::kd::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    // SAFETY: invalidate magic before freeing.
    unsafe { (&raw mut (*subscription.cast::<Subscription>()).magic).write(0) };
    let _ = pool::free(subscription.cast());
}

/// `ExQueryWnfStateData` (undocumented): read the data of a subscribed WNF
/// state.
///
/// # Safety
/// `subscription` came from `ExSubscribeWnfStateChange`; optional out pointers
/// are writable.
pub unsafe extern "C" fn ExQueryWnfStateData(
    subscription: *mut c_void,
    change_stamp: *mut u32,
    _output_buffer: *mut c_void,
    output_buffer_size: *mut u32,
) -> NTSTATUS {
    if subscription.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if pool::info(subscription.cast()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::kd::bugcheck(format_args!(
            "ExQueryWnfStateData: {subscription:p} is not a WNF subscription"
        ));
    }
    // SAFETY: optional output pointers are writable per the contract.
    unsafe {
        if !change_stamp.is_null() {
            change_stamp.write_unaligned(0);
        }
        if !output_buffer_size.is_null() {
            output_buffer_size.write_unaligned(0);
        }
    }
    STATUS_SUCCESS
}

/// `ZwQueryWnfStateNameInformation` (undocumented): query metadata about a
/// WNF state name (existence, subscribers present, quiescence).
///
/// # Safety
/// `state_name` points to a state name; `info_buffer` is writable for
/// `info_buffer_size` bytes.
pub unsafe extern "C" fn NtQueryWnfStateNameInformation(
    state_name: *const u64,
    name_info_class: u32,
    _explicit_scope: *const c_void,
    info_buffer: *mut c_void,
    info_buffer_size: u32,
) -> NTSTATUS {
    if state_name.is_null() || info_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if info_buffer_size < 4 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mode = crate::svc::capture::mode();
    // SAFETY: checked non-null; fault-protected for `UserMode`.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(status) => return status,
    };
    let exists = is_listed(name) || find_dyn(name).is_some();
    let answer = match name_info_class {
        0 => u32::from(exists), // WnfInfoStateNameExist
        1 => 0u32,              // WnfInfoSubscribersPresent
        2 => 1u32,              // WnfInfoIsQuiescent
        _ => return STATUS_INVALID_PARAMETER,
    };
    // SAFETY: checked non-null and >= 4 bytes; fault-protected for `UserMode`.
    match unsafe { crate::svc::capture::write(info_buffer.cast::<u32>(), answer, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// `NtCreateWnfStateName` (7 args / 3 stack): allocate a temporary/volatile
/// WNF state name in NK's in-memory WNF table.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateWnfStateName(
    state_name: *mut u64,
    name_lifetime: u32,
    _data_scope: u32,
    _persist_data: u8,
    _type_id: *const c_void,
    _maximum_state_size: u32,
    _security_descriptor: *const c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    // Encode version=1 (bits 0..4), lifetime (bits 4..6), scope=0, sequence (bits 12..64),
    // XORed with Windows' standard WNF state name key `0x41C64E6DA3BC0074`.
    let raw = 1u64 | (u64::from(name_lifetime & 3) << 4) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    {
        let mut g = DYN_STATES.lock();
        g.push(DynWnfState {
            name: encoded,
            change_stamp: 0,
            data: Vec::new(),
        });
    }
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::write(state_name, encoded, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtDeleteWnfStateName`: remove a dynamically created WNF state name.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtDeleteWnfStateName(state_name: *const u64) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let mut g = DYN_STATES.lock();
    let before = g.len();
    g.retain(|s| s.name != name);
    if g.is_empty() {
        g.shrink_to_fit();
    }
    if g.len() < before {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

/// `NtUpdateWnfStateData`: update an in-memory WNF state (or succeed quietly
/// for listed quiescent states).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtUpdateWnfStateData(
    state_name: *const u64,
    buffer: *const c_void,
    length: u32,
    _type_id: *const c_void,
    _explicit_scope: *const c_void,
    _matching_change_stamp: u32,
    _check_stamp: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() || length > 64 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let payload = if length == 0 || buffer.is_null() {
        Vec::new()
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::capture_bytes(buffer.cast(), length as usize, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        }
    };
    let mut g = DYN_STATES.lock();
    if let Some(entry) = g.iter_mut().find(|s| s.name == name) {
        entry.change_stamp = entry.change_stamp.wrapping_add(1);
        entry.data = payload;
    } else {
        g.push(DynWnfState {
            name,
            change_stamp: 1,
            data: payload,
        });
    }
    STATUS_SUCCESS
}

/// `NtSubscribeWnfStateChange`: subscribe a user-mode process to a WNF state
/// name (quiescent subscription: succeeds without delivering notifications).
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSubscribeWnfStateChange(
    state_name: *const u64,
    _change_stamp: u32,
    _event_mask: u32,
    subscription_id: *mut u64,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    if let Err(st) = unsafe { crate::svc::capture::read(state_name, mode) } {
        return st;
    }
    if !subscription_id.is_null() {
        let id = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(subscription_id, id, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtUnsubscribeWnfStateChange`: cancel a user-mode WNF subscription.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnsubscribeWnfStateChange(state_name: *const u64) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if !state_name.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { crate::svc::capture::read(state_name, mode) };
    }
    STATUS_SUCCESS
}

/// `NtGetCompleteWnfStateSubscription`: dequeue pending user-mode WNF
/// notifications (quiescent: reports no pending notifications).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtGetCompleteWnfStateSubscription(
    _old_descriptor_state_name: *const u64,
    _old_subscription_id: *const u64,
    _old_descriptor_event_mask: u32,
    _old_descriptor_status: u32,
    _new_delivery_descriptor: *mut c_void,
    _descriptor_size: u32,
) -> NTSTATUS {
    STATUS_NO_MORE_ENTRIES
}

/// `NtSetWnfProcessNotificationEvent`: bind the calling process's WNF
/// notification event handle (validates `EVENT_TYPE` handle).
pub extern "C" fn NtSetWnfProcessNotificationEvent(notification_event: *mut c_void) -> NTSTATUS {
    let hmode = crate::svc::capture::handle_mode(crate::svc::capture::mode());
    if notification_event.is_null() {
        return STATUS_SUCCESS;
    }
    match crate::ob::handle::reference_for(
        notification_event as u64,
        Some(&raw const crate::ob::object::EVENT_TYPE),
        0x2,
        hmode,
    ) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

pub use crate::svc::zw::{ZwQueryWnfStateData, ZwQueryWnfStateNameInformation};
