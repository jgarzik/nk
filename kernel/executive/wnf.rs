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

use crate::executive::pushlock::PushLock;
use crate::memory::pool;
use crate::object::object::ObRef;
use crate::registry;
use crate::syscall::capture::Requestor;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_executive::wnf;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

/// Hard maximum WNF state payload size (matches Windows WNF 4 KiB ceiling).
pub(super) const MAX_WNF_DATA_SIZE: usize = 4096;
/// Aggregate cap on dynamically created WNF states to bound kernel memory.
const MAX_DYN_WNF_STATES: usize = 1024;
/// Aggregate cap on user-mode WNF subscriptions.
const MAX_USER_WNF_SUBS: usize = 2048;
/// `WNF_DATA_SCOPE`: `WnfDataScopeProcess` (process-private scope).
const WNF_DATA_SCOPE_PROCESS: u32 = 3;
/// `WNF_STATE_NAME_LIFETIME`: `WnfTemporaryStateName` (auto-deleted on creator exit).
pub(super) const WNF_LIFETIME_TEMPORARY: u32 = 3;
/// `WNF_EVENT_DATA_CHANGED`: state data was updated.
const WNF_EVENT_DATA_CHANGED: u32 = 0x01;
/// `WNF_EVENT_DESTROYED`: state name was deleted.
const WNF_EVENT_DESTROYED: u32 = 0x10;

/// `_WNF_DELIVERY_DESCRIPTOR` (48 bytes on x64/arm64, verified against `ntkrnlmp.pdb`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct WnfDeliveryDescriptor {
    pub(super) subscription_id: u64,
    pub(super) state_name: u64,
    pub(super) change_stamp: u32,
    pub(super) state_data_size: u32,
    pub(super) event_mask: u32,
    pub(super) type_id: [u8; 16],
    pub(super) state_data_offset: u32,
}

const _: () = {
    assert!(size_of::<WnfDeliveryDescriptor>() == 48);
};

crate::impl_pod_struct!(WnfDeliveryDescriptor {
    subscription_id: u64,
    state_name: u64,
    change_stamp: u32,
    state_data_size: u32,
    event_mask: u32,
    type_id: [u8; 16],
    state_data_offset: u32,
});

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
    sd: Option<crate::security::Copies>,
}

struct UserWnfSub {
    pid: u64,
    state_name: u64,
    subscription_id: u64,
    event_mask: u32,
    last_delivered_stamp: u32,
    pending_mask: u32,
}

struct ProcWnfEvent {
    pid: u64,
    event: ObRef<KEVENT>,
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

    fn event_for(&self, pid: u64) -> Option<ObRef<KEVENT>> {
        self.proc_events
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.event.clone_ref())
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

static WNF_TABLE: PushLock<WnfTable> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::WnfTable,
    WnfTable::new(),
);
// ATOMIC(stat): monotonic WNF change stamp and subscription ID generator
static NEXT_WNF_SEQ: AtomicU64 = AtomicU64::new(1);

fn signal_events(events: &[ObRef<KEVENT>]) {
    for ev in events {
        crate::object::event::signal_event_ref(ev);
    }
}

/// Return the system-scoped volatile WNF state name associated with a 16-byte
/// power-setting GUID (`NtPowerInformation(PowerSettingNotificationName)`),
/// capping user-mode allocations so unprivileged callers cannot exhaust global WNF.
pub(crate) fn get_or_create_power_setting_state(
    key: [u8; 16],
    is_user: bool,
) -> Result<u64, NTSTATUS> {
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
    crate::rt::try_push(
        &mut g.states,
        DynWnfState {
            name: encoded,
            owner_pid: 4,
            data_scope: 0,
            lifetime: 2,
            max_size: MAX_WNF_DATA_SIZE,
            change_stamp: 0,
            type_id: [0; 16],
            data: Vec::new(),
            key: Some(key),
            sd: None,
        },
    )?;
    Ok(encoded)
}

fn caller_pid() -> u64 {
    crate::process::process::current_pid() as u64
}

/// Windows WNF write access right (`WNF_STATE_NAME_WRITE_DATA`) checked against
/// the self-relative `SECURITY_DESCRIPTOR` stored in `Control\Notifications`.
const WNF_WRITE_ACCESS: u32 = 0x0002;
const WNF_GENERIC_MAPPING: nk_security::access::GenericMapping =
    nk_security::access::GenericMapping {
        read: 0x0002_0001,
        write: 0x0002_0002,
        execute: 0x0002_0000,
        all: 0x001F_0003,
    };

fn caller_is_privileged(kernel: bool) -> bool {
    if kernel {
        return true;
    }
    crate::security::token::snapshot_current_effective().is_some_and(|tok| {
        tok.has_sid(&nk_security::token::LOCAL_SYSTEM, false)
            || tok.has_sid(&nk_security::token::ADMINISTRATORS, false)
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
    registry::read(LISTED, digits).ok().map(|(_, data)| data)
}

const WNF_DELETE_ACCESS: u32 = 0x0001_0000;

fn parts_grants_access(
    parts: &nk_security::Parts<'_>,
    caller_tok: Option<&nk_security::token::Token>,
    desired: u32,
) -> bool {
    let Some(tok) = caller_tok else {
        return false;
    };
    let outcome = nk_security::access::access_check_mapped(&nk_security::access::Request {
        token: tok,
        impersonation_level: None,
        descriptor: parts,
        desired,
        previously_granted: 0,
        mapping: WNF_GENERIC_MAPPING,
        kernel_mode: false,
    });
    outcome.status == nk_security::access::Status::Success
}

/// Evaluate whether `caller_tok` may modify a WNF state governed by a
/// self-relative security descriptor (as stored in `Control\Notifications`),
/// mapping unmapped generic rights (`GENERIC_WRITE`, `GENERIC_ALL`) through
/// `WNF_GENERIC_MAPPING`.
fn sd_grants_write(
    sd_bytes: Option<&[u8]>,
    privileged: bool,
    caller_tok: Option<&nk_security::token::Token>,
) -> bool {
    if privileged {
        return true;
    }
    let Some(bytes) = sd_bytes else {
        return false;
    };
    let Some(parts) = nk_security::parse_relative(bytes)
        .or_else(|| bytes.get(4..).and_then(nk_security::parse_relative))
    else {
        return false;
    };
    parts_grants_access(&parts, caller_tok, WNF_WRITE_ACCESS)
}

fn can_read_state(s: &DynWnfState, pid: u64, kernel: bool) -> bool {
    kernel || s.owner_pid == 0 || s.owner_pid == pid || s.data_scope != WNF_DATA_SCOPE_PROCESS
}

fn can_modify_state(
    s: &DynWnfState,
    pid: u64,
    privileged: bool,
    listed_write_ok: bool,
    caller_tok: Option<&nk_security::token::Token>,
) -> bool {
    if s.owner_pid == 0 {
        privileged || listed_write_ok
    } else {
        privileged
            || s.owner_pid == pid
            || s.sd
                .as_ref()
                .is_some_and(|sd| parts_grants_access(&sd.parts(), caller_tok, WNF_WRITE_ACCESS))
    }
}

fn can_delete_state(
    s: &DynWnfState,
    pid: u64,
    privileged: bool,
    caller_tok: Option<&nk_security::token::Token>,
) -> bool {
    if s.owner_pid == 0 {
        privileged
    } else {
        privileged
            || s.owner_pid == pid
            || s.sd
                .as_ref()
                .is_some_and(|sd| parts_grants_access(&sd.parts(), caller_tok, WNF_DELETE_ACCESS))
    }
}

/// Reclaim process-scoped and temporary dynamic WNF states, user subscriptions,
/// and the process notification event when `pid` exits, without allocating on
/// the teardown path.
pub(crate) fn on_process_exit(pid: u64) {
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
            crate::object::event::signal_event_ref(&ev);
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
    registry::read(LISTED, digits).is_ok()
}

/// Result of [`query_wnf_state_data_core`].
pub(super) enum WnfQueryDataResult {
    /// Dynamic state found with `(stamp, data)`.
    Dynamic(u32, Vec<u8>),
    /// Well-known/listed quiescent state (stamp 0, 0 bytes).
    ListedEmpty,
}

/// Core implementation of `NtQueryWnfStateData`.
pub(super) fn query_wnf_state_data_core(
    rq: &Requestor<'_>,
    name: u64,
) -> Result<WnfQueryDataResult, NTSTATUS> {
    let is_kernel = rq.is_kernel();
    if let Some((stamp, data)) = find_dyn(name, caller_pid(), is_kernel)? {
        return Ok(WnfQueryDataResult::Dynamic(stamp, data));
    }
    if !is_listed(name) {
        if crate::debug::trace_miss() {
            let digits = wnf::value_name(name);
            let digits = core::str::from_utf8(&digits).unwrap_or("?");
            kprintln!("wnf: state {digits} asked for by ZwQueryWnfStateData: NK has no such state");
        }
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    Ok(WnfQueryDataResult::ListedEmpty)
}

/// `ExSubscribeWnfStateChange` (undocumented): subscribe to notifications for
/// a state name. Listed well-known/permanent states allocate a subscription
/// handle and succeed; unlisted states fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
///
/// # Safety
/// `subscription` is writable; `state_name` points to a state name.
pub(crate) unsafe extern "C" fn ExSubscribeWnfStateChange(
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
    let Ok(block) = pool::PoolBox::try_new(
        TAG_WNF,
        Subscription {
            magic: SUB_MAGIC,
            state_name: name,
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.into_raw();
    // SAFETY: `subscription` checked non-null per caller contract.
    unsafe { subscription.write_unaligned(raw.cast()) };
    STATUS_SUCCESS
}

/// `ExUnsubscribeWnfStateChange` (undocumented): end a subscription returned
/// by [`ExSubscribeWnfStateChange`]. Null is a no-op; a non-null pointer that
/// is not a live subscription stops the system.
///
/// # Safety
/// `subscription` is null or a live handle returned by
/// [`ExSubscribeWnfStateChange`] that has not already been unsubscribed.
pub(crate) unsafe extern "C" fn ExUnsubscribeWnfStateChange(subscription: *mut c_void) {
    if subscription.is_null() {
        return;
    }
    if pool::info(subscription.addr()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::debug::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    // SAFETY: validated live `PoolBox<Subscription>` owned exclusively by this unsubscribe.
    let mut sub = unsafe { pool::PoolBox::from_raw(subscription.cast::<Subscription>()) };
    if sub.magic != SUB_MAGIC {
        let _ = sub.into_raw();
        crate::debug::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    sub.magic = 0;
    drop(sub);
}

/// `ExQueryWnfStateData` (undocumented): read the data of a subscribed WNF
/// state.
///
/// # Safety
/// `subscription` came from `ExSubscribeWnfStateChange`; optional out pointers
/// are writable.
pub(crate) unsafe extern "C" fn ExQueryWnfStateData(
    subscription: *mut c_void,
    change_stamp: *mut u32,
    _output_buffer: *mut c_void,
    output_buffer_size: *mut u32,
) -> NTSTATUS {
    if subscription.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if pool::info(subscription.addr()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::debug::bugcheck(format_args!(
            "ExQueryWnfStateData: {subscription:p} is not a WNF subscription"
        ));
    }
    if !change_stamp.is_null() {
        // SAFETY: caller guarantees non-null `change_stamp` is writable.
        unsafe { change_stamp.write_unaligned(0) };
    }
    if !output_buffer_size.is_null() {
        // SAFETY: caller guarantees non-null `output_buffer_size` is writable.
        unsafe { output_buffer_size.write_unaligned(0) };
    }
    STATUS_SUCCESS
}

/// Core implementation of `NtQueryWnfStateNameInformation`.
pub(super) fn query_wnf_state_name_information_core(
    rq: &Requestor<'_>,
    name: u64,
    name_info_class: u32,
) -> Result<u32, NTSTATUS> {
    let dyn_exists = matches!(find_dyn(name, caller_pid(), rq.is_kernel()), Ok(Some(_)));
    let exists = is_listed(name) || dyn_exists;
    let has_subs = WNF_TABLE.read().subs.iter().any(|s| s.state_name == name);
    match name_info_class {
        0 => Ok(u32::from(exists)),
        1 => Ok(u32::from(has_subs)),
        2 => Ok(1u32),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

/// Core implementation of `NtCreateWnfStateName` with rollback if `write_name` fails.
pub(super) fn create_wnf_state_name_core(
    name_lifetime: u32,
    data_scope: u32,
    max_size: usize,
    tid: [u8; 16],
    sd: Option<crate::security::Copies>,
    write_name: impl FnOnce(u64) -> Result<(), NTSTATUS>,
) -> NtResult {
    let seq = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    let lifetime = name_lifetime & 3;
    let raw = 1u64 | (u64::from(lifetime) << 4) | (u64::from(data_scope & 0xF) << 6) | (seq << 12);
    let encoded = raw ^ 0x41C6_4E6D_A3BC_0074;
    let owner_pid = caller_pid();
    {
        let mut g = WNF_TABLE.lock();
        if g.states.len() >= MAX_DYN_WNF_STATES {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        crate::rt::try_push(
            &mut g.states,
            DynWnfState {
                name: encoded,
                owner_pid,
                data_scope,
                lifetime,
                max_size,
                change_stamp: 0,
                type_id: tid,
                data: Vec::new(),
                key: None,
                sd,
            },
        )?;
    }
    if let Err(st) = write_name(encoded) {
        let mut g = WNF_TABLE.lock();
        g.states.retain(|s| s.name != encoded);
        g.shrink_if_empty();
        return Err(st.into());
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtDeleteWnfStateName`.
pub(super) fn delete_wnf_state_name_core(rq: &Requestor<'_>, name: u64) -> NtResult {
    let pid = caller_pid();
    let privileged = caller_is_privileged(rq.is_kernel());
    let caller_tok = (!privileged)
        .then(crate::security::token::snapshot_current_effective)
        .flatten();
    let wakes = {
        let mut g = WNF_TABLE.lock();
        let Some(pos) = g.states.iter().position(|s| s.name == name) else {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
        };
        if !can_delete_state(&g.states[pos], pid, privileged, caller_tok.as_ref()) {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        g.states.swap_remove(pos);
        let mut notify_pids = Vec::new();
        for sub in &mut g.subs {
            if sub.state_name == name && (sub.event_mask & WNF_EVENT_DESTROYED) != 0 {
                sub.pending_mask |= WNF_EVENT_DESTROYED;
                if !notify_pids.contains(&sub.pid) {
                    crate::rt::try_push(&mut notify_pids, sub.pid).ok();
                }
            }
        }
        let mut wakes = Vec::new();
        for npid in notify_pids {
            if let Some(ev) = g.event_for(npid) {
                crate::rt::try_push(&mut wakes, ev).ok();
            }
        }
        g.shrink_if_empty();
        wakes
    };
    signal_events(&wakes);
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtUpdateWnfStateData`.
pub(super) fn update_wnf_state_data_core(
    rq: &Requestor<'_>,
    name: u64,
    payload: Vec<u8>,
    tid: Option<[u8; 16]>,
    matching_change_stamp: u32,
    check_stamp: u32,
) -> NtResult {
    let pid = caller_pid();
    let privileged = caller_is_privileged(rq.is_kernel());
    let caller_tok = (!privileged)
        .then(crate::security::token::snapshot_current_effective)
        .flatten();
    let listed_sd = read_listed_sd(name);
    let listed_write_ok = sd_grants_write(listed_sd.as_deref(), privileged, caller_tok.as_ref());
    let wakes = {
        let mut g = WNF_TABLE.lock();
        let entry_idx = if let Some(idx) = g.states.iter().position(|s| s.name == name) {
            if !can_modify_state(
                &g.states[idx],
                pid,
                privileged,
                listed_write_ok,
                caller_tok.as_ref(),
            ) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            Some(idx)
        } else if listed_sd.is_some() {
            if !listed_write_ok {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if g.states.len() >= MAX_DYN_WNF_STATES {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            crate::rt::try_push(
                &mut g.states,
                DynWnfState {
                    name,
                    owner_pid: 0,
                    data_scope: 0,
                    lifetime: 0,
                    max_size: MAX_WNF_DATA_SIZE,
                    change_stamp: 0,
                    type_id: tid.unwrap_or([0; 16]),
                    data: Vec::new(),
                    key: None,
                    sd: None,
                },
            )?;
            Some(g.states.len() - 1)
        } else {
            None
        };
        let Some(idx) = entry_idx else {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
        };
        let entry = &mut g.states[idx];
        if check_stamp != 0 && entry.change_stamp != matching_change_stamp {
            return Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_UNSUCCESSFUL));
        }
        if payload.len() > entry.max_size {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW));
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
                    crate::rt::try_push(&mut notify_pids, sub.pid).ok();
                }
            }
        }
        let mut wakes = Vec::new();
        for npid in notify_pids {
            if let Some(ev) = g.event_for(npid) {
                crate::rt::try_push(&mut wakes, ev).ok();
            }
        }
        wakes
    };
    signal_events(&wakes);
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtDeleteWnfStateData`.
pub(super) fn delete_wnf_state_data_core(rq: &Requestor<'_>, name: u64) -> NtResult {
    let pid = caller_pid();
    let privileged = caller_is_privileged(rq.is_kernel());
    let caller_tok = (!privileged)
        .then(crate::security::token::snapshot_current_effective)
        .flatten();
    let listed_sd = read_listed_sd(name);
    let listed_write_ok = sd_grants_write(listed_sd.as_deref(), privileged, caller_tok.as_ref());
    let wakes = {
        let mut g = WNF_TABLE.lock();
        if let Some(entry) = g.states.iter_mut().find(|s| s.name == name) {
            if !can_modify_state(entry, pid, privileged, listed_write_ok, caller_tok.as_ref()) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            entry.change_stamp = entry.change_stamp.wrapping_add(1);
            entry.data.clear();
            let mut notify_pids = Vec::new();
            for sub in &mut g.subs {
                if sub.state_name == name && (sub.event_mask & WNF_EVENT_DATA_CHANGED) != 0 {
                    sub.pending_mask |= WNF_EVENT_DATA_CHANGED;
                    if !notify_pids.contains(&sub.pid) {
                        crate::rt::try_push(&mut notify_pids, sub.pid).ok();
                    }
                }
            }
            let mut wakes = Vec::new();
            for npid in notify_pids {
                if let Some(ev) = g.event_for(npid) {
                    crate::rt::try_push(&mut wakes, ev).ok();
                }
            }
            wakes
        } else if listed_sd.is_some() {
            if !listed_write_ok {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            return Ok(NtSuccess::SUCCESS);
        } else {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
        }
    };
    signal_events(&wakes);
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtSubscribeWnfStateChange` with rollback if `write_sub_id` fails.
pub(super) fn subscribe_wnf_state_change_core(
    rq: &Requestor<'_>,
    name: u64,
    change_stamp: u32,
    event_mask: u32,
    write_sub_id: impl FnOnce(u64) -> Result<(), NTSTATUS>,
) -> NtResult {
    let pid = caller_pid();
    let is_kernel = rq.is_kernel();
    let sub_id = NEXT_WNF_SEQ.fetch_add(1, Ordering::Relaxed);
    let wake = {
        let mut g = WNF_TABLE.lock();
        let current_stamp = if let Some(s) = g.states.iter().find(|s| s.name == name) {
            if !can_read_state(s, pid, is_kernel) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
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
            write_sub_id(existing_id)?;
            if let Some(ev) = wake {
                signal_events(&[ev]);
            }
            return Ok(NtSuccess::SUCCESS);
        }
        if g.subs.len() >= MAX_USER_WNF_SUBS {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        crate::rt::try_push(
            &mut g.subs,
            UserWnfSub {
                pid,
                state_name: name,
                subscription_id: sub_id,
                event_mask: eff_mask,
                last_delivered_stamp: change_stamp,
                pending_mask: initial_pending,
            },
        )?;
        if initial_pending != 0 {
            g.event_for(pid)
        } else {
            None
        }
    };
    if let Err(st) = write_sub_id(sub_id) {
        let mut g = WNF_TABLE.lock();
        g.subs
            .retain(|s| !(s.pid == pid && s.subscription_id == sub_id));
        g.shrink_if_empty();
        return Err(st.into());
    }
    if let Some(ev) = wake {
        signal_events(&[ev]);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtUnsubscribeWnfStateChange`.
pub(super) fn unsubscribe_wnf_state_change_core(name: u64) -> NtResult {
    let pid = caller_pid();
    let mut g = WNF_TABLE.lock();
    g.subs.retain(|s| !(s.pid == pid && s.state_name == name));
    g.shrink_if_empty();
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtGetCompleteWnfStateSubscription` with pending-mask
/// rollback if `write_delivery` fails.
pub(super) fn get_complete_wnf_state_subscription_core(
    descriptor_size: u32,
    write_delivery: impl FnOnce(WnfDeliveryDescriptor, &[u8], bool) -> Result<(), NTSTATUS>,
) -> NtResult {
    let pid = caller_pid();
    let delivery = {
        let mut g = WNF_TABLE.lock();
        let Some(sub_idx) = g
            .subs
            .iter()
            .position(|s| s.pid == pid && s.pending_mask != 0)
        else {
            return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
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
    #[expect(
        clippy::cast_possible_truncation,
        reason = "WNF payload is capped at MAX_WNF_DATA_SIZE (4 KiB)"
    )]
    let state_data_size = data.len() as u32;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "WnfDeliveryDescriptor is 48 bytes"
    )]
    const DESC_SIZE: u32 = size_of::<WnfDeliveryDescriptor>() as u32;
    let desc = WnfDeliveryDescriptor {
        subscription_id: sub_id,
        state_name,
        change_stamp,
        state_data_size,
        event_mask,
        type_id,
        state_data_offset: if fits && !data.is_empty() {
            DESC_SIZE
        } else {
            0
        },
    };
    if let Err(st) = write_delivery(desc, &data, fits) {
        restore_pending();
        return Err(st.into());
    }
    if !fits {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetWnfProcessNotificationEvent`: bind (or clear) the calling process's
/// WNF notification `KEVENT` handle.
pub(crate) fn set_wnf_process_notification_event(
    rq: &Requestor<'_>,
    notification_event: Handle,
) -> NtResult {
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
        return Ok(NtSuccess::SUCCESS);
    }
    let ev_ref = crate::object::handle::lookup::<
        nk_ntabi::ke::KEVENT,
        crate::object::object::EventModifyState,
    >(notification_event, rq)?
    .into_inner();
    let (old, wake) = {
        let mut g = WNF_TABLE.lock();
        let has_pending = g.subs.iter().any(|s| s.pid == pid && s.pending_mask != 0);
        let wake = has_pending.then(|| ev_ref.clone_ref());
        let old = if let Some(slot) = g.proc_events.iter_mut().find(|p| p.pid == pid) {
            Some(core::mem::replace(&mut slot.event, ev_ref))
        } else {
            crate::rt::try_push(&mut g.proc_events, ProcWnfEvent { pid, event: ev_ref })?;
            None
        };
        (old, wake)
    };
    drop(old);
    if let Some(ev) = wake {
        signal_events(&[ev]);
    }
    Ok(NtSuccess::SUCCESS)
}
