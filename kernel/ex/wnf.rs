//! The Windows Notification Facility: named states that components
//! publish and subscribe to.
//!
//! Supports both registry-listed well-known/permanent state names under
//! `\Registry\Machine\System\CurrentControlSet\Control\Notifications` and
//! dynamically created volatile/temporary state names, including real
//! user-mode notification delivery via `NtSetWnfProcessNotificationEvent`,
//! `NtSubscribeWnfStateChange`, `NtUpdateWnfStateData`, and
//! `NtGetCompleteWnfStateSubscription`.

#![allow(non_snake_case)]

use crate::cm;
use crate::ex::pushlock::PushLock;
use crate::ke::wait;
use crate::mm::pool;
use crate::ob::object::ObRef;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ex::wnf;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

/// Hard maximum WNF state payload size (matches Windows WNF 4 KiB ceiling).
const MAX_WNF_DATA_SIZE: usize = 4096;
/// Aggregate cap on dynamically created WNF states to bound kernel memory.
const MAX_DYN_WNF_STATES: usize = 1024;
/// Aggregate cap on user-mode WNF subscriptions.
const MAX_USER_WNF_SUBS: usize = 2048;
/// `WNF_DATA_SCOPE`: `WnfDataScopeProcess` (process-private scope).
const WNF_DATA_SCOPE_PROCESS: u32 = 3;
/// `WNF_STATE_NAME_LIFETIME`: `WnfTemporaryStateName` (auto-deleted on creator exit).
const WNF_LIFETIME_TEMPORARY: u32 = 3;
/// `WNF_EVENT_DATA_CHANGED`: state data was updated.
const WNF_EVENT_DATA_CHANGED: u32 = 0x01;
/// `WNF_EVENT_DESTROYED`: state name was deleted.
const WNF_EVENT_DESTROYED: u32 = 0x10;

/// `_WNF_DELIVERY_DESCRIPTOR` (48 bytes on x64/arm64, verified against `ntkrnlmp.pdb`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WnfDeliveryDescriptor {
    subscription_id: u64,
    state_name: u64,
    change_stamp: u32,
    state_data_size: u32,
    event_mask: u32,
    type_id: [u8; 16],
    state_data_offset: u32,
}

const _: () = {
    assert!(size_of::<WnfDeliveryDescriptor>() == 48);
};

struct DynWnfState {
    name: u64,
    owner_pid: u64,
    data_scope: u32,
    lifetime: u32,
    max_size: usize,
    change_stamp: u32,
    type_id: [u8; 16],
    data: Vec<u8>,
    key: Option<[u8; 16]>,
}

struct UserWnfSub {
    pid: u64,
    state_name: u64,
    subscription_id: u64,
    event_mask: u32,
    last_delivered_stamp: u32,
    pending_mask: u32,
}

/// Thread-safe owned `KEVENT` object reference stored in `WnfTable`.
struct EventRef(usize);

impl EventRef {
    fn from_obref(r: ObRef) -> Self {
        Self(r.into_raw().expose_provenance())
    }

    fn clone_obref(&self) -> ObRef {
        // SAFETY: `self.0` holds a live referenced `EVENT_TYPE` object under `WNF_TABLE`.
        unsafe { ObRef::new(core::ptr::with_exposed_provenance_mut(self.0)) }
    }
}

impl Drop for EventRef {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: owns one reference from `ObRef::into_raw`.
            unsafe {
                crate::ob::object::dereference(core::ptr::with_exposed_provenance_mut(self.0))
            };
        }
    }
}

struct ProcWnfEvent {
    pid: u64,
    event: EventRef,
}

struct WnfTable {
    states: Vec<DynWnfState>,
    subs: Vec<UserWnfSub>,
    proc_events: Vec<ProcWnfEvent>,
}

impl WnfTable {
    const fn new() -> Self {
        Self {
            states: Vec::new(),
            subs: Vec::new(),
            proc_events: Vec::new(),
        }
    }

    fn event_for(&self, pid: u64) -> Option<ObRef> {
        self.proc_events
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.event.clone_obref())
    }

    fn shrink_if_empty(&mut self) {
        if self.states.is_empty() {
            self.states.shrink_to_fit();
        }
        if self.subs.is_empty() {
            self.subs.shrink_to_fit();
        }
        if self.proc_events.is_empty() {
            self.proc_events.shrink_to_fit();
        }
    }
}

static WNF_TABLE: PushLock<WnfTable> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::WnfTable, WnfTable::new());
static NEXT_WNF_SEQ: AtomicU64 = AtomicU64::new(1);

fn signal_events(events: Vec<ObRef>) {
    for ev in events {
        // SAFETY: `ev` is a live referenced `EVENT_TYPE` whose body starts with `KEVENT`.
        unsafe { wait::KeSetEvent(ev.body().cast::<KEVENT>(), 0, 0) };
    }
}

/// Return the system-scoped volatile WNF state name associated with a 16-byte
/// power-setting GUID (`NtPowerInformation(PowerSettingNotificationName)`),
/// capping user-mode allocations so unprivileged callers cannot exhaust global WNF.
pub fn get_or_create_power_setting_state(key: [u8; 16], is_user: bool) -> Result<u64, NTSTATUS> {
    const MAX_POWER_SETTING_STATES: usize = 128;
    let mut g = WNF_TABLE.lock();
    if let Some(existing) = g.states.iter().find(|s| s.key == Some(key)) {
        return Ok(existing.name);
    }
    let keyed_count = g.states.iter().filter(|s| s.key.is_some()).count();
    if g.states.len() >= MAX_DYN_WNF_STATES || (is_user && keyed_count >= MAX_POWER_SETTING_STATES)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    // Version=1, lifetime=2 (volatile), data_scope=0 (system), XORed with WNF key.
    let raw = 1u64 | (2u64 << 4) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    g.states.push(DynWnfState {
        name: encoded,
        owner_pid: 4,
        data_scope: 0,
        lifetime: 2,
        max_size: MAX_WNF_DATA_SIZE,
        change_stamp: 0,
        type_id: [0; 16],
        data: Vec::new(),
        key: Some(key),
    });
    Ok(encoded)
}

fn caller_pid() -> u64 {
    crate::ps::process::PsGetCurrentProcessId() as u64
}

/// Windows WNF write access right (`WNF_STATE_NAME_WRITE_DATA`) checked against
/// the self-relative `SECURITY_DESCRIPTOR` stored in `Control\Notifications`.
const WNF_WRITE_ACCESS: u32 = 0x0002;
const WNF_GENERIC_MAPPING: nk_se::access::GenericMapping = nk_se::access::GenericMapping {
    read: 0x0002_0001,
    write: 0x0002_0002,
    execute: 0x0002_0000,
    all: 0x001F_0003,
};

fn caller_is_privileged(kernel: bool) -> bool {
    if kernel {
        return true;
    }
    crate::se::token::snapshot_current_effective().is_some_and(|tok| {
        tok.has_sid(&nk_se::token::LOCAL_SYSTEM, false)
            || tok.has_sid(&nk_se::token::ADMINISTRATORS, false)
    })
}

/// Read the registry metadata blob (self-relative `SECURITY_DESCRIPTOR`) for a
/// well-known/permanent WNF state under `Control\Notifications`, if listed.
fn read_listed_sd(state_name: u64) -> Option<Vec<u8>> {
    if !wnf::listed_in_system_hive(wnf::lifetime(state_name)) {
        return None;
    }
    let digits = wnf::value_name(state_name);
    let digits = core::str::from_utf8(&digits).ok()?;
    cm::read(LISTED, digits).ok().map(|(_, data)| data)
}

/// Evaluate whether the current caller may modify a registry-listed
/// (`owner_pid == 0`) system WNF state using its real `Control\Notifications`
/// security descriptor when present, falling back to `privileged` otherwise.
fn can_modify_listed(sd_bytes: Option<&[u8]>, privileged: bool) -> bool {
    if privileged {
        return true;
    }
    let Some(bytes) = sd_bytes else {
        return false;
    };
    let Some(parts) =
        nk_se::parse_relative(bytes).or_else(|| bytes.get(4..).and_then(nk_se::parse_relative))
    else {
        return false;
    };
    let Some(tok) = crate::se::token::snapshot_current_effective() else {
        return false;
    };
    let outcome = nk_se::access::access_check(&nk_se::access::Request {
        token: &tok,
        impersonation_level: None,
        descriptor: &parts,
        desired: WNF_WRITE_ACCESS,
        previously_granted: 0,
        mapping: WNF_GENERIC_MAPPING,
        kernel_mode: false,
    });
    outcome.status == nk_se::access::Status::Success
}

fn can_read_state(s: &DynWnfState, pid: u64, kernel: bool) -> bool {
    kernel || s.owner_pid == 0 || s.owner_pid == pid || s.data_scope != WNF_DATA_SCOPE_PROCESS
}

fn can_modify_state(s: &DynWnfState, pid: u64, privileged: bool, listed_write_ok: bool) -> bool {
    if s.owner_pid == 0 {
        privileged || listed_write_ok
    } else {
        privileged || s.owner_pid == pid
    }
}

/// Reclaim process-scoped and temporary dynamic WNF states, user subscriptions,
/// and the process notification event when `pid` exits, without allocating on
/// the teardown path (`ARCH-3`).
pub fn on_process_exit(pid: u64) {
    // 1. Remove exiting process's subscriptions and drop its process events
    //    one at a time outside `WNF_TABLE.lock()`.
    {
        let mut g = WNF_TABLE.lock();
        g.subs.retain(|sub| sub.pid != pid);
    }
    loop {
        let removed = {
            let mut g = WNF_TABLE.lock();
            g.proc_events
                .iter()
                .position(|pe| pe.pid == pid)
                .map(|idx| g.proc_events.swap_remove(idx))
        };
        match removed {
            Some(ev) => drop(ev),
            None => break,
        }
    }
    // 2. Remove process-scoped / temporary dynamic states one at a time and
    //    signal surviving subscribers outside `WNF_TABLE.lock()`.
    loop {
        let destroyed_name = {
            let mut g = WNF_TABLE.lock();
            let pos = g.states.iter().position(|s| {
                s.owner_pid == pid
                    && (s.data_scope == WNF_DATA_SCOPE_PROCESS
                        || s.lifetime == WNF_LIFETIME_TEMPORARY)
            });
            match pos {
                Some(idx) => {
                    let s = g.states.swap_remove(idx);
                    let name = s.name;
                    // Mark subscribers' pending mask under the lock; signal below.
                    for sub in &mut g.subs {
                        if sub.state_name == name && (sub.event_mask & WNF_EVENT_DESTROYED) != 0 {
                            sub.pending_mask |= WNF_EVENT_DESTROYED;
                        }
                    }
                    Some(name)
                }
                None => {
                    g.shrink_if_empty();
                    None
                }
            }
        };
        let Some(name) = destroyed_name else {
            break;
        };
        // Signal each distinct subscriber process event for `name` without allocating.
        let mut cursor = 0usize;
        loop {
            let next_ev = {
                let g = WNF_TABLE.read();
                let mut found = None;
                while cursor < g.subs.len() {
                    let sub = &g.subs[cursor];
                    cursor += 1;
                    if sub.state_name == name
                        && (sub.event_mask & WNF_EVENT_DESTROYED) != 0
                        && let Some(ev) = g.event_for(sub.pid)
                    {
                        found = Some(ev);
                        break;
                    }
                }
                found
            };
            let Some(ev) = next_ev else {
                break;
            };
            // SAFETY: `ev` is a live referenced `EVENT_TYPE` whose body starts with `KEVENT`.
            unsafe { wait::KeSetEvent(ev.body().cast::<KEVENT>(), 0, 0) };
        }
    }
}

fn find_dyn(name: u64, pid: u64, kernel: bool) -> Result<Option<(u32, Vec<u8>)>, NTSTATUS> {
    let g = WNF_TABLE.read();
    let Some(s) = g.states.iter().find(|s| s.name == name) else {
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
/// answer with change stamp 0 and 0 bytes until updated; unlisted states answer
/// `STATUS_OBJECT_NAME_NOT_FOUND` without touching output buffers.
///
/// # Safety
/// `state_name` points to a state name; optional out pointers are writable.
pub unsafe extern "C" fn NtQueryWnfStateData(
    state_name: *const u64,
    _type_id: *const c_void,
    _explicit_scope: *const c_void,
    change_stamp: *mut u32,
    buffer: *mut c_void,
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
                        && !buffer.is_null()
                        && let Err(status) =
                            crate::svc::capture::copy_to_caller(buffer.cast(), &data, mode)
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
        if crate::kd::trace_miss() {
            let digits = wnf::value_name(name);
            let digits = core::str::from_utf8(&digits).unwrap_or("?");
            kprintln!("wnf: state {digits} asked for by ZwQueryWnfStateData: NK has no such state");
        }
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
/// handle and succeed; unlisted states fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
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
    // SAFETY: pool block is uniquely owned and no longer referenced.
    let _ = unsafe { pool::free(subscription.cast()) };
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
    let has_subs = WNF_TABLE.read().subs.iter().any(|s| s.state_name == name);
    let answer = match name_info_class {
        0 => u32::from(exists),   // WnfInfoStateNameExist
        1 => u32::from(has_subs), // WnfInfoSubscribersPresent
        2 => 1u32,                // WnfInfoIsQuiescent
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
    type_id: *const c_void,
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
    let tid = if type_id.is_null() {
        [0u8; 16]
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::read(type_id.cast::<[u8; 16]>(), mode) } {
            Ok(v) => v,
            Err(st) => return st,
        }
    };
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    // Encode version=1 (bits 0..4), lifetime (bits 4..6), scope (bits 6..10),
    // sequence (bits 12..64), XORed with Windows' standard WNF key `0x41C64E6DA3BC0074`.
    let lifetime = name_lifetime & 3;
    let raw = 1u64 | (u64::from(lifetime) << 4) | (u64::from(data_scope & 0xF) << 6) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    let owner_pid = caller_pid();
    {
        let mut g = WNF_TABLE.lock();
        if g.states.len() >= MAX_DYN_WNF_STATES {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        g.states.push(DynWnfState {
            name: encoded,
            owner_pid,
            data_scope,
            lifetime,
            max_size,
            change_stamp: 0,
            type_id: tid,
            data: Vec::new(),
            key: None,
        });
    }
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::write(state_name, encoded, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let mut g = WNF_TABLE.lock();
            g.states.retain(|s| s.name != encoded);
            g.shrink_if_empty();
            st
        }
    }
}

/// `NtDeleteWnfStateName`: remove a dynamically created WNF state name owned by
/// the calling process (or kernel mode) and notify subscribers of destruction.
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
    let privileged = caller_is_privileged(!crate::svc::capture::is_user(mode));
    let wakes = {
        let mut g = WNF_TABLE.lock();
        let Some(pos) = g.states.iter().position(|s| s.name == name) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if !can_modify_state(&g.states[pos], pid, privileged, false) {
            return STATUS_ACCESS_DENIED;
        }
        g.states.swap_remove(pos);
        let mut notify_pids = Vec::new();
        for sub in &mut g.subs {
            if sub.state_name == name && (sub.event_mask & WNF_EVENT_DESTROYED) != 0 {
                sub.pending_mask |= WNF_EVENT_DESTROYED;
                if !notify_pids.contains(&sub.pid) {
                    notify_pids.push(sub.pid);
                }
            }
        }
        let mut wakes = Vec::new();
        for npid in notify_pids {
            if let Some(ev) = g.event_for(npid) {
                wakes.push(ev);
            }
        }
        g.shrink_if_empty();
        wakes
    };
    signal_events(wakes);
    STATUS_SUCCESS
}

/// `NtUpdateWnfStateData`: update an existing dynamically created WNF state
/// (or materialize a registry-listed state), and wake any subscribed user-mode
/// processes via their WNF notification events.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtUpdateWnfStateData(
    state_name: *const u64,
    buffer: *const c_void,
    length: u32,
    type_id: *const c_void,
    _explicit_scope: *const c_void,
    matching_change_stamp: u32,
    check_stamp: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if state_name.is_null()
        || (length as usize) > MAX_WNF_DATA_SIZE
        || (length > 0 && buffer.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = match unsafe { crate::svc::capture::read(state_name, mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let payload = if length == 0 {
        Vec::new()
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::capture_bytes(buffer.cast(), length as usize, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        }
    };
    let tid = if type_id.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::read(type_id.cast::<[u8; 16]>(), mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let pid = caller_pid();
    let privileged = caller_is_privileged(!crate::svc::capture::is_user(mode));
    let listed_sd = read_listed_sd(name);
    let listed_write_ok = can_modify_listed(listed_sd.as_deref(), privileged);
    let wakes = {
        let mut g = WNF_TABLE.lock();
        let entry_idx = if let Some(idx) = g.states.iter().position(|s| s.name == name) {
            if !can_modify_state(&g.states[idx], pid, privileged, listed_write_ok) {
                return STATUS_ACCESS_DENIED;
            }
            Some(idx)
        } else if listed_sd.is_some() {
            if !listed_write_ok {
                return STATUS_ACCESS_DENIED;
            }
            if g.states.len() >= MAX_DYN_WNF_STATES {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            g.states.push(DynWnfState {
                name,
                owner_pid: 0,
                data_scope: 0,
                lifetime: 0,
                max_size: MAX_WNF_DATA_SIZE,
                change_stamp: 0,
                type_id: tid.unwrap_or([0; 16]),
                data: Vec::new(),
                key: None,
            });
            Some(g.states.len() - 1)
        } else {
            None
        };
        let Some(idx) = entry_idx else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        let entry = &mut g.states[idx];
        if check_stamp != 0 && entry.change_stamp != matching_change_stamp {
            return nk_ntabi::status::STATUS_UNSUCCESSFUL;
        }
        if payload.len() > entry.max_size {
            return STATUS_BUFFER_OVERFLOW;
        }
        entry.change_stamp = entry.change_stamp.wrapping_add(1);
        if let Some(t) = tid {
            entry.type_id = t;
        }
        entry.data = payload;
        let mut notify_pids = Vec::new();
        for sub in &mut g.subs {
            if sub.state_name == name && (sub.event_mask & WNF_EVENT_DATA_CHANGED) != 0 {
                sub.pending_mask |= WNF_EVENT_DATA_CHANGED;
                if !notify_pids.contains(&sub.pid) {
                    notify_pids.push(sub.pid);
                }
            }
        }
        let mut wakes = Vec::new();
        for npid in notify_pids {
            if let Some(ev) = g.event_for(npid) {
                wakes.push(ev);
            }
        }
        wakes
    };
    signal_events(wakes);
    STATUS_SUCCESS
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
    let privileged = caller_is_privileged(!crate::svc::capture::is_user(mode));
    // Probe the registry outside `WNF_TABLE` so `HIVE` is never acquired while
    // holding `WNF_TABLE`.
    let listed_sd = read_listed_sd(name);
    let listed_write_ok = can_modify_listed(listed_sd.as_deref(), privileged);
    let wakes = {
        let mut g = WNF_TABLE.lock();
        if let Some(entry) = g.states.iter_mut().find(|s| s.name == name) {
            if !can_modify_state(entry, pid, privileged, listed_write_ok) {
                return STATUS_ACCESS_DENIED;
            }
            entry.change_stamp = entry.change_stamp.wrapping_add(1);
            entry.data.clear();
            let mut notify_pids = Vec::new();
            for sub in &mut g.subs {
                if sub.state_name == name && (sub.event_mask & WNF_EVENT_DATA_CHANGED) != 0 {
                    sub.pending_mask |= WNF_EVENT_DATA_CHANGED;
                    if !notify_pids.contains(&sub.pid) {
                        notify_pids.push(sub.pid);
                    }
                }
            }
            let mut wakes = Vec::new();
            for npid in notify_pids {
                if let Some(ev) = g.event_for(npid) {
                    wakes.push(ev);
                }
            }
            wakes
        } else if listed_sd.is_some() {
            if !listed_write_ok {
                return STATUS_ACCESS_DENIED;
            }
            return STATUS_SUCCESS;
        } else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };
    signal_events(wakes);
    STATUS_SUCCESS
}

/// `NtSubscribeWnfStateChange`: subscribe the calling process to a WNF state
/// name. If the state already has a newer change stamp than `change_stamp`,
/// immediately queues a delivery and signals the process's WNF notification
/// event.
///
/// # Safety
/// `state_name` and `subscription_id` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSubscribeWnfStateChange(
    state_name: *const u64,
    change_stamp: u32,
    event_mask: u32,
    subscription_id: *mut u64,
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
    let sub_id = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    let wake = {
        let mut g = WNF_TABLE.lock();
        let current_stamp = if let Some(s) = g.states.iter().find(|s| s.name == name) {
            if !can_read_state(s, pid, is_kernel) {
                return STATUS_ACCESS_DENIED;
            }
            Some(s.change_stamp)
        } else {
            None
        };
        let eff_mask = if event_mask == 0 {
            WNF_EVENT_DATA_CHANGED
        } else {
            event_mask
        };
        let initial_pending = match current_stamp {
            Some(stamp) if stamp != change_stamp && (eff_mask & WNF_EVENT_DATA_CHANGED) != 0 => {
                WNF_EVENT_DATA_CHANGED
            }
            _ => 0,
        };
        if let Some(existing) = g
            .subs
            .iter_mut()
            .find(|s| s.pid == pid && s.state_name == name)
        {
            existing.event_mask |= eff_mask;
            existing.last_delivered_stamp = change_stamp;
            existing.pending_mask |= initial_pending;
            let existing_id = existing.subscription_id;
            let wake = if existing.pending_mask != 0 {
                g.event_for(pid)
            } else {
                None
            };
            drop(g);
            if !subscription_id.is_null() {
                // SAFETY: per the contract.
                let res = unsafe { crate::svc::capture::write(subscription_id, existing_id, mode) };
                if let Err(st) = res {
                    return st;
                }
            }
            if let Some(ev) = wake {
                signal_events(alloc::vec![ev]);
            }
            return STATUS_SUCCESS;
        }
        if g.subs.len() >= MAX_USER_WNF_SUBS {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        g.subs.push(UserWnfSub {
            pid,
            state_name: name,
            subscription_id: sub_id,
            event_mask: eff_mask,
            last_delivered_stamp: change_stamp,
            pending_mask: initial_pending,
        });
        if initial_pending != 0 {
            g.event_for(pid)
        } else {
            None
        }
    };
    if !subscription_id.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(subscription_id, sub_id, mode) } {
            let mut g = WNF_TABLE.lock();
            g.subs
                .retain(|s| !(s.pid == pid && s.subscription_id == sub_id));
            g.shrink_if_empty();
            return st;
        }
    }
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
    STATUS_SUCCESS
}

/// `NtUnsubscribeWnfStateChange`: cancel a user-mode WNF subscription for the
/// calling process.
///
/// # Safety
/// `state_name` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnsubscribeWnfStateChange(state_name: *const u64) -> NTSTATUS {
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
    let mut g = WNF_TABLE.lock();
    g.subs.retain(|s| !(s.pid == pid && s.state_name == name));
    g.shrink_if_empty();
    STATUS_SUCCESS
}

/// `NtGetCompleteWnfStateSubscription`: acknowledge a prior delivery (if any)
/// and dequeue the next pending user-mode WNF notification into
/// `new_delivery_descriptor`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtGetCompleteWnfStateSubscription(
    _old_descriptor_state_name: *const u64,
    _old_subscription_id: *const u64,
    _old_descriptor_event_mask: u32,
    _old_descriptor_status: u32,
    new_delivery_descriptor: *mut c_void,
    descriptor_size: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if new_delivery_descriptor.is_null() {
        return STATUS_NO_MORE_ENTRIES;
    }
    if (descriptor_size as usize) < size_of::<WnfDeliveryDescriptor>() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let pid = caller_pid();
    let delivery = {
        let mut g = WNF_TABLE.lock();
        let Some(sub_idx) = g
            .subs
            .iter()
            .position(|s| s.pid == pid && s.pending_mask != 0)
        else {
            return STATUS_NO_MORE_ENTRIES;
        };
        let sub_id = g.subs[sub_idx].subscription_id;
        let state_name = g.subs[sub_idx].state_name;
        let event_mask = g.subs[sub_idx].pending_mask;
        let (change_stamp, type_id, data) = g
            .states
            .iter()
            .find(|s| s.name == state_name)
            .map(|s| (s.change_stamp, s.type_id, s.data.clone()))
            .unwrap_or((0, [0; 16], Vec::new()));
        let prev_stamp = g.subs[sub_idx].last_delivered_stamp;
        let needed = size_of::<WnfDeliveryDescriptor>() + data.len();
        let fits = (descriptor_size as usize) >= needed;
        if fits {
            g.subs[sub_idx].pending_mask = 0;
            g.subs[sub_idx].last_delivered_stamp = change_stamp;
        }
        (
            sub_id,
            state_name,
            event_mask,
            change_stamp,
            prev_stamp,
            type_id,
            data,
            fits,
        )
    };
    let (sub_id, state_name, event_mask, change_stamp, prev_stamp, type_id, data, fits) = delivery;
    let restore_pending = || {
        if fits {
            let mut g = WNF_TABLE.lock();
            if let Some(sub) = g
                .subs
                .iter_mut()
                .find(|s| s.pid == pid && s.subscription_id == sub_id)
            {
                sub.pending_mask |= event_mask;
                sub.last_delivered_stamp = prev_stamp;
            }
        }
    };
    let desc = WnfDeliveryDescriptor {
        subscription_id: sub_id,
        state_name,
        change_stamp,
        state_data_size: data.len() as u32,
        event_mask,
        type_id,
        state_data_offset: if fits && !data.is_empty() {
            size_of::<WnfDeliveryDescriptor>() as u32
        } else {
            0
        },
    };
    // SAFETY: per the contract; `descriptor_size >= size_of::<WnfDeliveryDescriptor>()`.
    if let Err(st) = unsafe {
        crate::svc::capture::write(
            new_delivery_descriptor.cast::<WnfDeliveryDescriptor>(),
            desc,
            mode,
        )
    } {
        restore_pending();
        return st;
    }
    if !fits {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !data.is_empty() {
        // SAFETY: `descriptor_size >= 48 + data.len()`.
        let data_dst = unsafe {
            new_delivery_descriptor
                .cast::<u8>()
                .add(size_of::<WnfDeliveryDescriptor>())
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::copy_to_caller(data_dst, &data, mode) } {
            restore_pending();
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtSetWnfProcessNotificationEvent`: bind (or clear) the calling process's
/// WNF notification `KEVENT` handle.
pub extern "C" fn NtSetWnfProcessNotificationEvent(notification_event: *mut c_void) -> NTSTATUS {
    let hmode = crate::svc::capture::handle_mode(crate::svc::capture::mode());
    let pid = caller_pid();
    if notification_event.is_null() {
        let old = {
            let mut g = WNF_TABLE.lock();
            let pos = g.proc_events.iter().position(|p| p.pid == pid);
            let removed = pos.map(|i| g.proc_events.swap_remove(i));
            g.shrink_if_empty();
            removed
        };
        drop(old);
        return STATUS_SUCCESS;
    }
    let ev_ref = match crate::ob::handle::reference_for(
        notification_event as u64,
        Some(&raw const crate::ob::object::EVENT_TYPE),
        0x2,
        hmode,
    ) {
        Ok((obj, _)) => obj,
        Err(st) => return st,
    };
    let (old, wake) = {
        let mut g = WNF_TABLE.lock();
        let has_pending = g.subs.iter().any(|s| s.pid == pid && s.pending_mask != 0);
        let wake = has_pending.then(|| {
            // SAFETY: `ev_ref` is live.
            unsafe { ObRef::new(ev_ref.body()) }
        });
        let new_er = EventRef::from_obref(ev_ref);
        let old = if let Some(slot) = g.proc_events.iter_mut().find(|p| p.pid == pid) {
            Some(core::mem::replace(&mut slot.event, new_er))
        } else {
            g.proc_events.push(ProcWnfEvent { pid, event: new_er });
            None
        };
        (old, wake)
    };
    drop(old);
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
    STATUS_SUCCESS
}

pub use crate::svc::zw::{ZwQueryWnfStateData, ZwQueryWnfStateNameInformation};
