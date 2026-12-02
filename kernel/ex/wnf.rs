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
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

/// Hard maximum WNF state payload size (matches Windows WNF 4 KiB ceiling).
const MAX_WNF_DATA_SIZE: usize = 4096;
/// Aggregate cap on dynamically created WNF states to bound kernel memory.
const MAX_DYN_WNF_STATES: usize = 256;
/// `WNF_DATA_SCOPE`: `WnfDataScopeProcess` (process-private scope).
const WNF_DATA_SCOPE_PROCESS: u32 = 3;
/// `WNF_STATE_NAME_LIFETIME`: `WnfTemporaryStateName` (scoped to creator process).
const WNF_LIFETIME_TEMPORARY: u32 = 3;

struct DynWnfState {
    name: u64,
    owner_pid: u64,
    data_scope: u32,
    lifetime: u32,
    max_size: usize,
    change_stamp: u32,
    data: Vec<u8>,
    key: Option<[u8; 16]>,
}

static DYN_STATES: PushLock<Vec<DynWnfState>> = PushLock::new(Vec::new());
static NEXT_WNF_SEQ: AtomicU64 = AtomicU64::new(1);

/// Return the system-scoped volatile WNF state name associated with a 16-byte
/// key (such as a power-setting GUID), creating it on first lookup.
pub fn get_or_create_system_state(key: [u8; 16]) -> Result<u64, NTSTATUS> {
    let mut g = DYN_STATES.lock();
    if let Some(existing) = g.iter().find(|s| s.key == Some(key)) {
        return Ok(existing.name);
    }
    if g.len() >= MAX_DYN_WNF_STATES {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    // Version=1, lifetime=2 (volatile), data_scope=0 (system), XORed with WNF key.
    let raw = 1u64 | (2u64 << 4) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    g.push(DynWnfState {
        name: encoded,
        owner_pid: 4,
        data_scope: 0,
        lifetime: 2,
        max_size: MAX_WNF_DATA_SIZE,
        change_stamp: 0,
        data: Vec::new(),
        key: Some(key),
    });
    Ok(encoded)
}

fn caller_pid() -> u64 {
    crate::ps::process::PsGetCurrentProcessId() as u64
}

fn can_read_state(s: &DynWnfState, pid: u64, kernel: bool) -> bool {
    kernel
        || s.owner_pid == pid
        || (s.data_scope != WNF_DATA_SCOPE_PROCESS && s.lifetime != WNF_LIFETIME_TEMPORARY)
}

fn can_modify_state(s: &DynWnfState, pid: u64, kernel: bool) -> bool {
    kernel || s.owner_pid == pid
}

/// Reclaim process-scoped and temporary dynamic WNF states when `pid` exits.
pub fn on_process_exit(pid: u64) {
    let mut g = DYN_STATES.lock();
    g.retain(|s| {
        !(s.owner_pid == pid
            && (s.data_scope == WNF_DATA_SCOPE_PROCESS || s.lifetime == WNF_LIFETIME_TEMPORARY))
    });
    if g.is_empty() {
        g.shrink_to_fit();
    }
}

fn find_dyn(name: u64, pid: u64, kernel: bool) -> Result<Option<(u32, Vec<u8>)>, NTSTATUS> {
    let g = DYN_STATES.read();
    let Some(s) = g.iter().find(|s| s.name == name) else {
        return Ok(None);
    };
    if !can_read_state(s, pid, kernel) {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(Some((s.change_stamp, s.data.clone())))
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
    let is_kernel = !crate::svc::capture::is_user(mode);
    match find_dyn(name, caller_pid(), is_kernel) {
        Err(st) => return st,
        Ok(Some((stamp, data))) => {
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
        Ok(None) => {}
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
    let is_kernel = !crate::svc::capture::is_user(mode);
    let dyn_exists = matches!(find_dyn(name, caller_pid(), is_kernel), Ok(Some(_)));
    let exists = is_listed(name) || dyn_exists;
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
/// WNF state name in NK's in-memory WNF table, bounded by creator scope,
/// maximum payload size, and aggregate state quota.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateWnfStateName(
    state_name: *mut u64,
    name_lifetime: u32,
    data_scope: u32,
    _persist_data: u8,
    _type_id: *const c_void,
    maximum_state_size: u32,
    _security_descriptor: *const c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() || name_lifetime > WNF_LIFETIME_TEMPORARY || data_scope > 6 {
        return STATUS_INVALID_PARAMETER;
    }
    let max_size = if maximum_state_size == 0 {
        MAX_WNF_DATA_SIZE
    } else if (maximum_state_size as usize) > MAX_WNF_DATA_SIZE {
        return STATUS_INVALID_PARAMETER;
    } else {
        maximum_state_size as usize
    };
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    // Encode version=1 (bits 0..4), lifetime (bits 4..6), scope (bits 6..10),
    // sequence (bits 12..64), XORed with Windows' standard WNF key `0x41C64E6DA3BC0074`.
    let lifetime = name_lifetime & 3;
    let raw = 1u64 | (u64::from(lifetime) << 4) | (u64::from(data_scope & 0xF) << 6) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    let owner_pid = caller_pid();
    {
        let mut g = DYN_STATES.lock();
        if g.len() >= MAX_DYN_WNF_STATES {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        g.push(DynWnfState {
            name: encoded,
            owner_pid,
            data_scope,
            lifetime,
            max_size,
            change_stamp: 0,
            data: Vec::new(),
            key: None,
        });
    }
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::write(state_name, encoded, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let mut g = DYN_STATES.lock();
            g.retain(|s| s.name != encoded);
            st
        }
    }
}

/// `NtDeleteWnfStateName`: remove a dynamically created WNF state name owned by
/// the calling process (or kernel mode).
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
    let pid = caller_pid();
    let is_kernel = !crate::svc::capture::is_user(mode);
    let mut g = DYN_STATES.lock();
    let Some(pos) = g.iter().position(|s| s.name == name) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if !can_modify_state(&g[pos], pid, is_kernel) {
        return STATUS_ACCESS_DENIED;
    }
    g.swap_remove(pos);
    if g.is_empty() {
        g.shrink_to_fit();
    }
    STATUS_SUCCESS
}

/// `NtUpdateWnfStateData`: update an existing dynamically created WNF state
/// (enforcing creator ownership and `max_size`), or succeed quietly for
/// pre-listed quiescent states. Uncreated names return
/// `STATUS_OBJECT_NAME_NOT_FOUND`.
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
    matching_change_stamp: u32,
    check_stamp: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() || (length as usize) > MAX_WNF_DATA_SIZE {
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
    let pid = caller_pid();
    let is_kernel = !crate::svc::capture::is_user(mode);
    {
        let mut g = DYN_STATES.lock();
        if let Some(entry) = g.iter_mut().find(|s| s.name == name) {
            if !can_modify_state(entry, pid, is_kernel) {
                return STATUS_ACCESS_DENIED;
            }
            if check_stamp != 0 && entry.change_stamp != matching_change_stamp {
                return nk_ntabi::status::STATUS_UNSUCCESSFUL;
            }
            if payload.len() > entry.max_size {
                return STATUS_BUFFER_OVERFLOW;
            }
            entry.change_stamp = entry.change_stamp.wrapping_add(1);
            entry.data = payload;
            return STATUS_SUCCESS;
        }
    }
    if is_listed(name) {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

/// `NtDeleteWnfStateData`: clear the data stored for a dynamic WNF state (or
/// succeed quietly for a registry-listed quiescent state). Uncreated names
/// return `STATUS_OBJECT_NAME_NOT_FOUND`.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtDeleteWnfStateData(
    state_name: *const u64,
    _explicit_scope: *const c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let pid = caller_pid();
    let is_kernel = !crate::svc::capture::is_user(mode);
    {
        let mut g = DYN_STATES.lock();
        if let Some(entry) = g.iter_mut().find(|s| s.name == name) {
            if !can_modify_state(entry, pid, is_kernel) {
                return STATUS_ACCESS_DENIED;
            }
            entry.change_stamp = entry.change_stamp.wrapping_add(1);
            entry.data.clear();
            return STATUS_SUCCESS;
        }
    }
    if is_listed(name) {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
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
