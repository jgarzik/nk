//! Kernel Transaction Manager (KTM): real Transaction Manager (`TmTm`),
//! Resource Manager (`TmRm`), Transaction (`TmTx`), and Enlistment (`TmEn`)
//! kernel objects, 2-Phase Commit (2PC) coordinator built on `nk_tm::state`,
//! and all `Tm*` kernel exports.

#![allow(non_snake_case)]

pub mod syscalls;

use crate::ke::{self, Rank, SpinLock};
use crate::ob::{handle, object};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use nk_ntabi::etw::GUID;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_tm::log::{self, Record, RecoveredEnlistment};
use nk_tm::state::{
    NotifyAction, Outcome, TRANSACTION_NOTIFY_COMMIT, TRANSACTION_NOTIFY_LAST_RECOVER,
    TRANSACTION_NOTIFY_PREPARE, TRANSACTION_NOTIFY_ROLLBACK, TransactionMachine, TxError,
};

/// `PTM_RM_NOTIFICATION` callback registered by [`TmEnableCallbacks`].
pub type TmRmNotification = unsafe extern "C" fn(
    enlistment_object: *mut Enlistment,
    rm_context: *mut c_void,
    transaction_context: *mut c_void,
    transaction_notification: u32,
    tm_virtual_clock: *mut i64,
    argument_length: u32,
    argument: *mut c_void,
) -> NTSTATUS;

/// Queued notification delivered by `NtGetNotificationResourceManager` when a
/// resource manager polls instead of using [`TmEnableCallbacks`].
pub struct QueuedNotification {
    pub transaction_key: usize,
    pub notification: u32,
    pub virtual_clock: i64,
    pub argument: Vec<u8>,
}

/// Body of a `TM_TYPE` (`\ObjectTypes\TmTm`) object.
#[repr(C)]
pub struct TransactionManager {
    pub guid: GUID,
    pub volatile: bool,
    pub virtual_clock: AtomicI64,
    pub log_offset: AtomicU64,
    /// Number of in-flight / unforgotten persisted enlistments (both newly
    /// created and drained into `TmRecoverResourceManager`) pinning the WAL
    /// against premature compaction in [`maybe_compact_log`].
    pub persisted_pins: AtomicUsize,
    pub log_file_name: Vec<u16>,
    pub log_lock: crate::ex::pushlock::PushLock<()>,
    pub state: SpinLock<TmInner>,
}

// SAFETY: `TM_TYPE` bodies are `TransactionManager` initialized before publication.
unsafe impl object::TypedBody for TransactionManager {
    const TYPE: &'static object::ObjectType = &object::TM_TYPE;
}

// SAFETY: `TransactionManager` fields are immutable post-init, atomic, or behind
// `PushLock`/`SpinLock`; drivers never dereference `TransactionManager` directly.
unsafe impl object::SafeBody for TransactionManager {}

pub struct TmInner {
    pub recovered: bool,
    pub rms: Vec<usize>,
    pub recovered_enlistments: Vec<RecoveredEnlistment>,
}

/// Body of an `RM_TYPE` (`\ObjectTypes\TmRm`) object.
#[repr(C)]
pub struct ResourceManager {
    pub guid: GUID,
    pub tm: *mut TransactionManager,
    pub create_options: u32,
    pub description: Vec<u16>,
    pub notify_event: object::Opaque<KEVENT>,
    pub state: SpinLock<RmInner>,
}

// SAFETY: `RM_TYPE` bodies are `ResourceManager` initialized before publication.
unsafe impl object::TypedBody for ResourceManager {
    const TYPE: &'static object::ObjectType = &object::RM_TYPE;
}

// SAFETY: `tm` is immutable and pinned by RM's OB reference; `notify_event` is
// synchronized by dispatcher locks; `state` is guarded by `SpinLock`.
unsafe impl Sync for ResourceManager {}
// SAFETY: `ResourceManager` is `Sync` and NK-private.
unsafe impl object::SafeBody for ResourceManager {}

pub struct RmInner {
    pub callback: Option<TmRmNotification>,
    pub rm_key: usize,
    pub recovered: bool,
    pub notifications: VecDeque<QueuedNotification>,
    /// Materialized recovery enlistments owned by this RM until the RM
    /// completes them (`TmCommitComplete`/`TmRollbackComplete`) or closes its
    /// last handle (`rm_closed`). Each entry holds one OB reference.
    pub recovery_enlistments: Vec<usize>,
}

/// Body of a `TX_TYPE` (`\ObjectTypes\TmTx`) object.
#[repr(C)]
pub struct Transaction {
    pub guid: GUID,
    pub tm: *mut TransactionManager,
    pub isolation_level: u32,
    pub isolation_flags: u32,
    pub done_event: object::Opaque<KEVENT>,
    pub state: SpinLock<TxInner>,
}

// SAFETY: `TX_TYPE` bodies are `Transaction` initialized before publication.
unsafe impl object::TypedBody for Transaction {
    const TYPE: &'static object::ObjectType = &object::TX_TYPE;
}

// SAFETY: `tm` is immutable and pinned by TX's OB reference; `done_event` is
// synchronized by dispatcher locks; `state` is guarded by `SpinLock`.
unsafe impl Sync for Transaction {}
// SAFETY: `Transaction` is `Sync` and NK-private.
unsafe impl object::SafeBody for Transaction {}

pub struct TxInner {
    pub timeout: i64,
    pub description: Vec<u16>,
    pub machine: TransactionMachine,
    /// Non-owning pointers to live `Enlistment` objects; each enlistment
    /// holds an OB reference to `Transaction` and removes itself in `en_deleted`.
    pub enlistments: Vec<(u64, usize)>,
}

/// Body of an `EN_TYPE` (`\ObjectTypes\TmEn`) object.
#[repr(C)]
pub struct Enlistment {
    pub guid: GUID,
    pub tx_guid: GUID,
    pub rm: *mut ResourceManager,
    pub tx: *mut Transaction,
    pub id: u64,
    pub notification_mask: u32,
    pub create_options: u32,
    pub enlistment_key: AtomicUsize,
    pub key_refs: AtomicU32,
    pub persisted: AtomicBool,
    /// Stored outcome & virtual clock for WAL-recovered enlistments (`tx == null`),
    /// so `TmRequestOutcomeEnlistment` / `NtRecoverEnlistment` never dereference
    /// a null transaction pointer (`TM-1`).
    pub recovered_outcome: Outcome,
    pub recovered_vclock: i64,
    pub recovery_info: SpinLock<Vec<u8>>,
}

// SAFETY: `EN_TYPE` bodies are `Enlistment` initialized before publication.
unsafe impl object::TypedBody for Enlistment {
    const TYPE: &'static object::ObjectType = &object::EN_TYPE;
}

// SAFETY: `rm` and `tx` are immutable and pinned by OB references; mutable fields
// are atomic or behind `SpinLock`.
unsafe impl Sync for Enlistment {}
// SAFETY: `Enlistment` is `Sync` and NK-private.
unsafe impl object::SafeBody for Enlistment {}

impl TransactionManager {
    /// Return `true` when this TM is volatile or has completed initial recovery.
    pub fn is_online(&self) -> bool {
        self.volatile || self.log_file_name.is_empty() || self.state.lock().recovered
    }

    /// Replay this TM's persistent WAL log once (`NtRecoverTransactionManager`).
    pub fn recover_log(&self) -> NTSTATUS {
        // SAFETY: `self` is a live `TransactionManager` at `PASSIVE_LEVEL`.
        unsafe { recover_log(core::ptr::from_ref(self).cast_mut()) }
    }
}

impl ResourceManager {
    /// Complete RM recovery (`NtRecoverResourceManager`).
    pub fn recover(&self) -> NTSTATUS {
        // SAFETY: `self` is a live `ResourceManager`.
        unsafe { TmRecoverResourceManager(core::ptr::from_ref(self).cast_mut()) }
    }

    /// Signal this RM's notification event.
    pub fn signal_notify(&self) {
        // SAFETY: `notify_event` was initialized by `KeInitializeEvent` in `create_rm`.
        unsafe { ke::wait::KeSetEvent(self.notify_event.as_ptr(), 0, 0) };
    }

    /// Reset this RM's notification event.
    pub fn reset_notify(&self) {
        // SAFETY: `notify_event` was initialized by `KeInitializeEvent` in `create_rm`.
        unsafe { ke::wait::KeResetEvent(self.notify_event.as_ptr()) };
    }

    /// Wait on this RM's notification event with optional timeout and mode.
    pub fn wait_notify(&self, timeout: Option<i64>, mode: i8) -> u32 {
        // SAFETY: `notify_event` lives inside `self`.
        unsafe {
            ke::wait::wait_as(
                Some(self.notify_event.as_ptr().cast()),
                timeout,
                mode,
                false,
            )
        }
    }
}

impl Transaction {
    /// Dispatch a wave of 2PC notifications outside all locks.
    pub fn dispatch_actions(&self, actions: Vec<NotifyAction>) -> NTSTATUS {
        // SAFETY: `self` is a live `Transaction`.
        unsafe { dispatch_actions(core::ptr::from_ref(self).cast_mut(), actions) }
    }

    /// Wait until this transaction reaches a terminal 2PC state.
    pub fn wait_done(&self, mode: i8) -> u32 {
        // SAFETY: `done_event` lives inside `self`.
        unsafe { ke::wait::wait_as(Some(self.done_event.as_ptr().cast()), None, mode, false) }
    }
}

impl Enlistment {
    /// Return the owning `ResourceManager`'s GUID.
    pub fn rm_guid(&self) -> GUID {
        // SAFETY: `self.rm` is non-null and pinned by `self`'s OB reference.
        unsafe { (*self.rm).guid }
    }

    /// Persist and update this enlistment's recovery info.
    pub fn set_recovery_info(&self, bytes: Vec<u8>) -> NTSTATUS {
        // SAFETY: `self` is a live `Enlistment`.
        unsafe { set_recovery_info(core::ptr::from_ref(self).cast_mut(), bytes) }
    }

    /// Deliver recovered outcome (`NtRecoverEnlistment`).
    pub fn request_outcome(&self) -> NTSTATUS {
        // SAFETY: `self` is a live `Enlistment`.
        unsafe {
            TmRequestOutcomeEnlistment(core::ptr::from_ref(self).cast_mut(), core::ptr::null())
        }
    }

    /// Complete a subordinate 2PC transition with optional virtual clock.
    pub fn complete_op(
        &self,
        clk: Option<i64>,
        op: unsafe extern "C" fn(*mut Enlistment, *const i64) -> NTSTATUS,
    ) -> NTSTATUS {
        let clk_ptr = clk.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
        // SAFETY: `self` is a live `Enlistment`; `clk_ptr` is null or local stack.
        unsafe { op(core::ptr::from_ref(self).cast_mut(), clk_ptr) }
    }
}

/// Allocate and initialize a new `TransactionManager` object.
pub(super) fn create_tm(
    guid: GUID,
    log_file_name: Vec<u16>,
    volatile: bool,
) -> Option<object::ObRef<TransactionManager>> {
    object::create_typed(TransactionManager {
        guid,
        volatile,
        virtual_clock: AtomicI64::new(0),
        log_offset: AtomicU64::new(0),
        persisted_pins: AtomicUsize::new(0),
        log_file_name,
        log_lock: crate::ex::pushlock::PushLock::ranked(
            crate::ex::pushlock::PassiveRank::TmLog,
            (),
        ),
        state: SpinLock::new(
            Rank::TmManager,
            TmInner {
                recovered: false,
                rms: Vec::new(),
                recovered_enlistments: Vec::new(),
            },
        ),
    })
}

/// Allocate and initialize a new `ResourceManager` linked to `tm`.
pub(super) fn create_rm(
    guid: GUID,
    tm_ref: object::ObRef<TransactionManager>,
    create_options: u32,
    description: Vec<u16>,
) -> Option<object::ObRef<ResourceManager>> {
    let tm_ptr = tm_ref.as_ptr();
    let rm = object::create_typed(ResourceManager {
        guid,
        tm: tm_ptr,
        create_options,
        description,
        // SAFETY: `KEVENT` is POD and initialized by `KeInitializeEvent` below.
        notify_event: object::Opaque::new(unsafe { core::mem::zeroed() }),
        state: SpinLock::new(
            Rank::TmResourceManager,
            RmInner {
                callback: None,
                rm_key: 0,
                recovered: false,
                notifications: VecDeque::new(),
                recovery_enlistments: Vec::new(),
            },
        ),
    })?;
    // Transfer `tm_ref`'s OB reference into `rm.tm` (released in `rm_deleted`).
    let _ = tm_ref.into_typed_raw();
    // SAFETY: freshly created `notify_event` inside `rm`.
    unsafe { ke::wait::KeInitializeEvent(rm.notify_event.as_ptr(), 0, 0) };
    // SAFETY: `tm_ptr` is pinned by `rm`'s OB reference.
    unsafe { (*tm_ptr).state.lock().rms.push(rm.as_ptr().addr()) };
    Some(rm)
}

/// Allocate and initialize a new `Transaction` optionally bound to `tm`.
pub(super) fn create_tx(
    guid: GUID,
    tm_ref: Option<object::ObRef<TransactionManager>>,
    isolation_level: u32,
    isolation_flags: u32,
    timeout: i64,
    description: Vec<u16>,
) -> Option<object::ObRef<Transaction>> {
    let tm_ptr = tm_ref
        .as_ref()
        .map_or(core::ptr::null_mut(), object::ObRef::as_ptr);
    let tx = object::create_typed(Transaction {
        guid,
        tm: tm_ptr,
        isolation_level,
        isolation_flags,
        // SAFETY: `KEVENT` is POD and initialized by `KeInitializeEvent` below.
        done_event: object::Opaque::new(unsafe { core::mem::zeroed() }),
        state: SpinLock::new(
            Rank::TmTransaction,
            TxInner {
                timeout,
                description,
                machine: TransactionMachine::new(),
                enlistments: Vec::new(),
            },
        ),
    })?;
    // Transfer `tm_ref`'s OB reference into `tx.tm` (released in `tx_deleted`).
    if let Some(r) = tm_ref {
        let _ = r.into_typed_raw();
    }
    // SAFETY: freshly created `done_event` inside `tx`.
    unsafe { ke::wait::KeInitializeEvent(tx.done_event.as_ptr(), 0, 0) };
    Some(tx)
}

/// Safe wrapper around [`TmCreateEnlistment`] for `tm::syscalls::create_enlistment`.
#[allow(clippy::too_many_arguments)]
pub(super) fn create_enlistment_handle(
    rm: &object::ObRef<ResourceManager>,
    tx: &object::ObRef<Transaction>,
    desired_access: u32,
    oa_attrs: u32,
    explicit_sd: crate::svc::capture::CallerSelfDelimited,
    create_options: u32,
    notification_mask: u32,
    enlistment_key_addr: usize,
    mode: i8,
) -> Result<nk_ntabi::ob::Handle, NTSTATUS> {
    let mut local_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: if mode == nk_ntabi::io::KERNEL_MODE {
            oa_attrs
        } else {
            oa_attrs & !nk_ntabi::ob::OBJ_KERNEL_HANDLE
        },
        SecurityDescriptor: explicit_sd.as_raw().cast_mut().cast(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut k_handle = core::ptr::null_mut();
    // SAFETY: `rm` and `tx` are live OB references; `local_oa.SecurityDescriptor`
    // comes from a validated `CallerInBuf` matching `mode`.
    let st = unsafe {
        TmCreateEnlistment(
            &raw mut k_handle,
            mode,
            desired_access,
            &raw mut local_oa,
            rm.as_ptr(),
            tx.as_ptr(),
            create_options,
            notification_mask,
            core::ptr::with_exposed_provenance_mut(enlistment_key_addr),
        )
    };
    if nt_success(st) {
        Ok(nk_ntabi::ob::Handle::from_raw(k_handle))
    } else {
        Err(st)
    }
}

pub(super) fn register_tm(tm: &object::ObRef<TransactionManager>) {
    TM_REGISTRY
        .lock()
        .tms
        .insert(guid_key(&tm.guid), tm.as_ptr().addr());
}

pub(super) fn register_rm(rm: &object::ObRef<ResourceManager>) {
    TM_REGISTRY
        .lock()
        .rms
        .insert(guid_key(&rm.guid), rm.as_ptr().addr());
}

pub(super) fn register_tx(tx: &object::ObRef<Transaction>) {
    TM_REGISTRY
        .lock()
        .txs
        .insert(guid_key(&tx.guid), tx.as_ptr().addr());
}

pub(super) fn find_tm_by_guid(guid: &GUID) -> Option<object::ObRef<TransactionManager>> {
    let reg = TM_REGISTRY.lock();
    let addr = *reg.tms.get(&guid_key(guid))?;
    let p = core::ptr::with_exposed_provenance_mut::<TransactionManager>(addr);
    // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
    unsafe { object::ObRef::try_new_typed(p) }
}

pub(super) fn find_rm_by_guid(
    guid: &GUID,
    tm: &object::ObRef<TransactionManager>,
) -> Option<object::ObRef<ResourceManager>> {
    let reg = TM_REGISTRY.lock();
    let addr = *reg.rms.get(&guid_key(guid))?;
    let p = core::ptr::with_exposed_provenance_mut::<ResourceManager>(addr);
    // SAFETY: `TM_REGISTRY` keeps `p` alive until unlinked; `rm.tm` is immutable.
    if unsafe { (*p).tm } != tm.as_ptr() {
        return None;
    }
    // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
    unsafe { object::ObRef::try_new_typed(p) }
}

pub(super) fn find_tx_by_guid(guid: &GUID) -> Option<object::ObRef<Transaction>> {
    let reg = TM_REGISTRY.lock();
    let addr = *reg.txs.get(&guid_key(guid))?;
    let p = core::ptr::with_exposed_provenance_mut::<Transaction>(addr);
    // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
    unsafe { object::ObRef::try_new_typed(p) }
}

pub(super) fn find_en_by_guid(
    guid: &GUID,
    rm: &object::ObRef<ResourceManager>,
) -> Option<object::ObRef<Enlistment>> {
    let reg = TM_REGISTRY.lock();
    let addr = *reg.ens.get(&guid_key(guid))?;
    let p = core::ptr::with_exposed_provenance_mut::<Enlistment>(addr);
    // SAFETY: `TM_REGISTRY` keeps `p` alive until unlinked; `en.rm` is immutable.
    if unsafe { (*p).rm } != rm.as_ptr() {
        return None;
    }
    // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
    unsafe { object::ObRef::try_new_typed(p) }
}

pub(super) fn enumerate_tx_guids(
    tm_filter: Option<&object::ObRef<TransactionManager>>,
) -> Vec<[u8; 16]> {
    let reg = TM_REGISTRY.lock();
    reg.txs
        .iter()
        .filter(|&(_, &addr)| match tm_filter {
            Some(tm_body) => {
                let p = core::ptr::with_exposed_provenance::<Transaction>(addr);
                // SAFETY: `TM_REGISTRY` keeps `p` alive; `tm` is immutable.
                unsafe { (*p).tm == tm_body.as_ptr() }
            }
            None => true,
        })
        .map(|(k, _)| *k)
        .collect()
}

pub(super) fn enumerate_tm_guids() -> Vec<[u8; 16]> {
    TM_REGISTRY.lock().tms.keys().copied().collect()
}

pub(super) fn enumerate_rm_guids(tm_body: &object::ObRef<TransactionManager>) -> Vec<[u8; 16]> {
    let reg = TM_REGISTRY.lock();
    reg.rms
        .iter()
        .filter(|&(_, &addr)| {
            let p = core::ptr::with_exposed_provenance::<ResourceManager>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` alive; `tm` is immutable.
            unsafe { (*p).tm == tm_body.as_ptr() }
        })
        .map(|(k, _)| *k)
        .collect()
}

pub(super) fn enumerate_en_guids(rm_body: &object::ObRef<ResourceManager>) -> Vec<[u8; 16]> {
    let reg = TM_REGISTRY.lock();
    reg.ens
        .iter()
        .filter(|&(_, &addr)| {
            let p = core::ptr::with_exposed_provenance::<Enlistment>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` alive; `rm` is immutable.
            unsafe { (*p).rm == rm_body.as_ptr() }
        })
        .map(|(k, _)| *k)
        .collect()
}

/// Convert a `GUID` into a comparable 16-byte key.
pub fn guid_key(g: &GUID) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[0..4].copy_from_slice(&g.Data1.to_le_bytes());
    k[4..6].copy_from_slice(&g.Data2.to_le_bytes());
    k[6..8].copy_from_slice(&g.Data3.to_le_bytes());
    k[8..16].copy_from_slice(&g.Data4);
    k
}

/// Allocate a fresh deterministic-safe UUID via `ExUuidCreate`.
pub fn new_guid() -> GUID {
    let mut g = GUID {
        Data1: 0,
        Data2: 0,
        Data3: 0,
        Data4: [0; 8],
    };
    // SAFETY: local writable `GUID`.
    unsafe {
        let _ = crate::ex::uuid::ExUuidCreate((&raw mut g).cast());
    }
    g
}

struct TmRegistry {
    tms: BTreeMap<[u8; 16], usize>,
    rms: BTreeMap<[u8; 16], usize>,
    txs: BTreeMap<[u8; 16], usize>,
    ens: BTreeMap<[u8; 16], usize>,
}

impl TmRegistry {
    const fn new() -> Self {
        Self {
            tms: BTreeMap::new(),
            rms: BTreeMap::new(),
            txs: BTreeMap::new(),
            ens: BTreeMap::new(),
        }
    }
}

/// Global KTM GUID lookup table for `NtOpen*` and `NtEnumerateTransactionObject`.
static TM_REGISTRY: SpinLock<TmRegistry> = SpinLock::new(Rank::TmRegistry, TmRegistry::new());

/// One active `NtFreezeTransactions` hold tied to its owning process and expiry
/// deadline so a crashed or stalled caller cannot permanently freeze KTM.
struct FreezeHold {
    owner_pid: usize,
    /// Absolute system-time expiry in 100 ns ticks (`u64::MAX` = unbounded).
    expires_at: u64,
}

/// Default safety expiry for `UserMode` freezes when caller passes no `ThawTimeout` (60 s).
const DEFAULT_USER_FREEZE_TICKS: u64 = 60 * 10_000_000;

/// Active KTM freeze holds.
static FREEZERS: SpinLock<Vec<FreezeHold>> = SpinLock::new(Rank::TmFreeze, Vec::new());

/// Static `NotificationEvent` woken when `FREEZERS` becomes empty (zero pool
/// allocation on first freeze).
struct FreezeEventCell(UnsafeCell<KEVENT>);
// SAFETY: initialized once under `FREEZE_EVENT_STATE` before any waiter or
// signaler touches it; dispatcher header operations synchronize internally.
unsafe impl Sync for FreezeEventCell {}

static FREEZE_EVENT_CELL: FreezeEventCell = FreezeEventCell(UnsafeCell::new(
    // SAFETY: `KEVENT` is a `#[repr(C)]` POD struct initialized via `KeInitializeEvent` before use.
    unsafe { core::mem::zeroed() },
));
/// 0 = uninitialized, 1 = initializing, 2 = initialized.
static FREEZE_EVENT_STATE: AtomicU8 = AtomicU8::new(0);

/// Return the global KTM freeze notification event, initializing it once.
fn freeze_event() -> *mut KEVENT {
    if FREEZE_EVENT_STATE.load(Ordering::Acquire) == 2 {
        return FREEZE_EVENT_CELL.0.get();
    }
    if FREEZE_EVENT_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let ev = FREEZE_EVENT_CELL.0.get();
        // SAFETY: exclusive initializer; `NotificationEvent` (0), initially signaled (1).
        unsafe { ke::wait::KeInitializeEvent(ev, 0, 1) };
        FREEZE_EVENT_STATE.store(2, Ordering::Release);
        return ev;
    }
    while FREEZE_EVENT_STATE.load(Ordering::Acquire) != 2 {
        core::hint::spin_loop();
    }
    FREEZE_EVENT_CELL.0.get()
}

/// Prune expired freeze holds and return the earliest remaining expiry deadline
/// (`None` if no active freezes remain).
fn prune_freezers(list: &mut Vec<FreezeHold>, now: u64) -> Option<u64> {
    list.retain(|h| h.expires_at > now);
    if list.is_empty() {
        list.shrink_to_fit();
        return None;
    }
    list.iter().map(|h| h.expires_at).min()
}

/// PID of the active process (`IoGetCurrentProcess`, falling back to
/// `PsGetCurrentProcessId`) used to scope KTM freeze holds per process.
fn current_owner_pid() -> usize {
    let proc = crate::ps::process::IoGetCurrentProcess();
    if proc.is_null() {
        crate::ps::process::PsGetCurrentProcessId().addr()
    } else {
        // SAFETY: `IoGetCurrentProcess` returns the live current `EPROCESS`.
        unsafe { crate::ps::process::PsGetProcessId(proc) }.addr()
    }
}

/// Record a freeze hold for the calling process with optional `thaw_timeout`
/// (NT relative negative or absolute positive 100 ns time) and unsignal the
/// freeze gate so concurrent commits wait.
pub fn freeze_transactions(thaw_timeout: Option<i64>, user_mode: bool) {
    let ev = freeze_event();
    let now = ke::time::system_time();
    let expires_at = match thaw_timeout {
        Some(t) if t < 0 => now.saturating_add(t.unsigned_abs()),
        Some(t) if t > 0 => t as u64,
        Some(_) => now,
        None if user_mode => now.saturating_add(DEFAULT_USER_FREEZE_TICKS),
        None => u64::MAX,
    };
    let owner_pid = current_owner_pid();
    let still_frozen = {
        let mut list = FREEZERS.lock();
        if expires_at > now {
            list.push(FreezeHold {
                owner_pid,
                expires_at,
            });
        }
        prune_freezers(&mut list, now).is_some()
    };
    if still_frozen {
        // SAFETY: `ev` is a permanently live `NotificationEvent`.
        unsafe { ke::wait::KeResetEvent(ev) };
        if FREEZERS.lock().is_empty() {
            // SAFETY: thaw raced right before our reset; re-signal to prevent lost wakeup.
            unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
        }
    }
}

/// Release one freeze hold owned by the calling process, waking blocked commits
/// when no active holds remain. Returns `STATUS_NOT_LOCKED` if the calling
/// process holds no active freeze (never releasing another process's hold).
pub fn thaw_transactions() -> NTSTATUS {
    let now = ke::time::system_time();
    let owner_pid = current_owner_pid();
    let (status, became_empty) = {
        let mut list = FREEZERS.lock();
        let had = !list.is_empty();
        let _ = prune_freezers(&mut list, now);
        if let Some(pos) = list.iter().rposition(|h| h.owner_pid == owner_pid) {
            list.remove(pos);
            let now_empty = list.is_empty();
            if now_empty {
                list.shrink_to_fit();
            }
            (STATUS_SUCCESS, now_empty)
        } else {
            let now_empty = had && list.is_empty();
            if now_empty {
                list.shrink_to_fit();
            }
            (STATUS_NOT_LOCKED, now_empty)
        }
    };
    if became_empty {
        let ev = freeze_event();
        // SAFETY: `ev` is a permanently live `NotificationEvent`.
        unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
    }
    status
}

/// Release all KTM freeze holds owned by exiting process `pid` so a terminated
/// or crashed caller can never leave transactions frozen indefinitely.
pub fn on_process_exit(pid: usize) {
    if pid == 0 {
        return;
    }
    let became_empty = {
        let mut list = FREEZERS.lock();
        let had = !list.is_empty();
        list.retain(|h| h.owner_pid != pid);
        let empty = list.is_empty();
        if empty {
            list.shrink_to_fit();
        }
        had && empty
    };
    if became_empty && FREEZE_EVENT_STATE.load(Ordering::Acquire) == 2 {
        let ev = FREEZE_EVENT_CELL.0.get();
        // SAFETY: `ev` is initialized and permanently live `NotificationEvent`.
        unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
    }
}

/// Block until all active `NtFreezeTransactions` holds have been thawed or
/// expire, returning early if a `UserMode` wait is interrupted.
pub fn wait_until_thawed(mode: i8) -> NTSTATUS {
    loop {
        let now = ke::time::system_time();
        let next_expiry = {
            let mut list = FREEZERS.lock();
            prune_freezers(&mut list, now)
        };
        let Some(expiry) = next_expiry else {
            return STATUS_SUCCESS;
        };
        let ev = freeze_event();
        // SAFETY: `ev` is a permanently live `NotificationEvent`.
        unsafe { ke::wait::KeResetEvent(ev) };
        if prune_freezers(&mut FREEZERS.lock(), ke::time::system_time()).is_none() {
            // SAFETY: thaw/expiry raced right before reset; restore signaled state.
            unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
            return STATUS_SUCCESS;
        }
        let timeout = (expiry != u64::MAX).then(|| {
            let rem = expiry.saturating_sub(ke::time::system_time()).max(1);
            -(rem.min(i64::MAX as u64) as i64)
        });
        // SAFETY: wait on the freeze gate until `thaw_transactions` or expiry.
        let wst = unsafe { ke::wait::wait_as(Some(ev.cast()), timeout, mode, false) };
        if wst != 0 && wst as NTSTATUS != STATUS_TIMEOUT {
            return wst as NTSTATUS;
        }
    }
}

/// Map pure `TxError` to exact Windows `STATUS_TRANSACTION_*` code.
pub fn tx_err_status(err: TxError) -> NTSTATUS {
    match err {
        TxError::AlreadyCommitted => STATUS_TRANSACTION_ALREADY_COMMITTED,
        TxError::AlreadyAborted => STATUS_TRANSACTION_ALREADY_ABORTED,
        TxError::NotActive => STATUS_TRANSACTION_NOT_ACTIVE,
        TxError::InvalidState | TxError::UnknownEnlistment => STATUS_TRANSACTION_INVALID_STATE,
    }
}

/// Register KTM object-type delete procedures (`TM_TYPE`, `RM_TYPE`,
/// `EN_TYPE`, `TX_TYPE`) with the object manager.
pub fn register_object_types() {
    use object::TypeProcedures;
    object::TM_TYPE.register_procedures(TypeProcedures {
        delete: Some(tm_deleted),
        ..Default::default()
    });
    object::RM_TYPE.register_procedures(TypeProcedures {
        close: Some(rm_closed),
        delete: Some(rm_deleted),
        ..Default::default()
    });
    object::EN_TYPE.register_procedures(TypeProcedures {
        delete: Some(en_deleted),
        ..Default::default()
    });
    object::TX_TYPE.register_procedures(TypeProcedures {
        close: Some(tx_closed),
        delete: Some(tx_deleted),
        ..Default::default()
    });
}

// ---- OB delete callbacks ------------------------------------------------

/// # Safety
/// Called by the object manager when the last reference to a `TransactionManager` drops.
pub unsafe extern "C" fn tm_deleted(body: *mut c_void) {
    let tm = body.cast::<TransactionManager>();
    // SAFETY: `tm` is a live `TransactionManager` being torn down.
    let key = unsafe { guid_key(&(*tm).guid) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg.tms.get(&key).copied() == Some(body.addr()) {
            reg.tms.remove(&key);
            if reg.tms.is_empty() {
                reg.tms.clear();
            }
        }
    }
    // SAFETY: exclusive ownership at final reference drop.
    unsafe { core::ptr::drop_in_place(tm) };
}

/// # Safety
/// Called by the object manager when a handle to a `ResourceManager` closes.
/// When the last handle closes (`system_handle_count == 1`), releases any
/// uncompleted recovery enlistments held by the RM (breaking the `rm <-> en`
/// reference cycle without logging `Record::Forget`).
pub unsafe extern "C" fn rm_closed(
    _process: *mut c_void,
    body: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    let rm = body.cast::<ResourceManager>();
    // SAFETY: `rm` is live while its close procedure runs.
    let pending: Vec<usize> =
        unsafe { core::mem::take(&mut (*rm).state.lock().recovery_enlistments) };
    for addr in pending {
        let en = core::ptr::with_exposed_provenance_mut::<u8>(addr);
        // SAFETY: each entry in `recovery_enlistments` holds one OB reference.
        unsafe { object::dereference(en) };
    }
}

/// # Safety
/// Called by the object manager when the last reference to a `ResourceManager` drops.
pub unsafe extern "C" fn rm_deleted(body: *mut c_void) {
    let rm = body.cast::<ResourceManager>();
    // SAFETY: `rm` is a live `ResourceManager` being torn down.
    let (key, tm) = unsafe { (guid_key(&(*rm).guid), (*rm).tm) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg.rms.get(&key).copied() == Some(body.addr()) {
            reg.rms.remove(&key);
            if reg.rms.is_empty() {
                reg.rms.clear();
            }
        }
    }
    if !tm.is_null() {
        // SAFETY: `rm` holds an OB reference to `tm` until dereferenced below.
        unsafe { (*tm).state.lock().rms.retain(|&p| p != body.addr()) };
        // SAFETY: release reference acquired when `rm` was created.
        unsafe { object::dereference(tm.cast()) };
    }
    // SAFETY: exclusive ownership at final reference drop.
    unsafe { core::ptr::drop_in_place(rm) };
}

/// # Safety
/// Called by the object manager when the last reference to a `Transaction` drops.
pub unsafe extern "C" fn tx_deleted(body: *mut c_void) {
    let tx = body.cast::<Transaction>();
    // SAFETY: `tx` is a live `Transaction` being torn down.
    let (key, tm) = unsafe { (guid_key(&(*tx).guid), (*tx).tm) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg.txs.get(&key).copied() == Some(body.addr()) {
            reg.txs.remove(&key);
            if reg.txs.is_empty() {
                reg.txs.clear();
            }
        }
    }
    if !tm.is_null() {
        // SAFETY: release reference acquired when `tx` was created.
        unsafe { object::dereference(tm.cast()) };
    }
    // SAFETY: exclusive ownership at final reference drop.
    unsafe { core::ptr::drop_in_place(tx) };
}

/// # Safety
/// Called by the object manager when a handle to a `Transaction` closes.
/// When the last handle closes (`system_handle_count == 1`) while the
/// transaction is still `Phase::Active` (uncommitted), initiates automatic
/// rollback so enlisted Resource Managers never deadlock waiting forever (TM-1).
pub unsafe extern "C" fn tx_closed(
    _process: *mut c_void,
    body: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    let tx = body.cast::<Transaction>();
    // SAFETY: `tx` is a live `Transaction` kept alive by the close caller's ref.
    let actions = unsafe {
        let mut st = (*tx).state.lock();
        if st.machine.phase() == nk_tm::state::Phase::Active {
            st.machine.begin_rollback().ok()
        } else {
            None
        }
    };
    if let Some(actions) = actions {
        // SAFETY: `tx` is live during `tx_closed`.
        let _ = unsafe { dispatch_actions(tx, actions) };
    }
}

/// # Safety
/// Called by the object manager when the last reference to an `Enlistment` drops.
pub unsafe extern "C" fn en_deleted(body: *mut c_void) {
    let en = body.cast::<Enlistment>();
    // SAFETY: `en` is a live `Enlistment` being torn down.
    let (key, rm, tx, id) = unsafe { (guid_key(&(*en).guid), (*en).rm, (*en).tx, (*en).id) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg.ens.get(&key).copied() == Some(body.addr()) {
            reg.ens.remove(&key);
            if reg.ens.is_empty() {
                reg.ens.clear();
            }
        }
    }
    // If this enlistment was still counted in `tm.persisted_pins` (e.g. closed
    // without a successful `Record::Forget`), release the pin now so the WAL
    // cannot be pinned against compaction forever (`TM-2`).
    // SAFETY: `en`, `tx`, and `rm` are live until dereferenced below.
    unsafe {
        if (*en).persisted.swap(false, Ordering::AcqRel) {
            let tm = if !tx.is_null() {
                (*tx).tm
            } else if !rm.is_null() {
                (*rm).tm
            } else {
                core::ptr::null_mut()
            };
            if !tm.is_null() {
                let _ = (*tm)
                    .persisted_pins
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                        Some(c.saturating_sub(1))
                    });
            }
        }
    }
    if !tx.is_null() {
        // Unlink this enlistment and notify the transaction state machine in
        // one lock hold so an active commit/rollback quorum can never stall
        // waiting for a destroyed enlistment.
        // SAFETY: `en` holds an OB reference to `tx` until dereferenced below.
        let actions = unsafe {
            let mut st = (*tx).state.lock();
            st.enlistments.retain(|&(_, p)| p != body.addr());
            if id != 0 {
                st.machine.remove_enlistment(id)
            } else {
                Vec::new()
            }
        };
        // SAFETY: `tx` is still live and referenced by `en` until below.
        let _ = unsafe { dispatch_actions(tx, actions) };
        // SAFETY: release reference acquired when `en` was created.
        unsafe { object::dereference(tx.cast()) };
    }
    if !rm.is_null() {
        // SAFETY: release reference acquired when `en` was created.
        unsafe { object::dereference(rm.cast()) };
    }
    // SAFETY: exclusive ownership at final reference drop.
    unsafe { core::ptr::drop_in_place(en) };
}

// ---- Notification dispatch ----------------------------------------------

/// Maximum size of a single persistent KTM write-ahead log file (4 MiB).
const MAX_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Return `true` when `tm` is null, volatile, or has completed initial recovery.
///
/// # Safety
/// `tm` is null or a live `TransactionManager`.
pub(crate) unsafe fn is_tm_online(tm: *mut TransactionManager) -> bool {
    if tm.is_null() {
        return true;
    }
    // SAFETY: `tm` is live per caller contract.
    unsafe { (*tm).volatile || (*tm).log_file_name.is_empty() || (*tm).state.lock().recovered }
}

/// Append `record` to `tm`'s WAL while the caller already holds `(*tm).log_lock`.
///
/// # Safety
/// `tm` is a live persistent `TransactionManager` with non-empty `log_file_name`,
/// IRQL is `PASSIVE_LEVEL`, and the caller holds `(*tm).log_lock`.
unsafe fn persist_record_locked(
    tm: *mut TransactionManager,
    path: &str,
    record: &Record,
) -> Result<(), NTSTATUS> {
    // SAFETY: `tm` is live per caller contract.
    if !unsafe { (*tm).state.lock().recovered } {
        return Err(STATUS_TRANSACTIONMANAGER_NOT_ONLINE);
    }
    let frame = log::encode_record(record);
    // SAFETY: `tm` is live and `log_lock` serializes all updates to `log_offset`.
    let off = unsafe { (*tm).log_offset.load(Ordering::Acquire) };
    let Some(end) = off.checked_add(frame.len() as u64) else {
        return Err(STATUS_LOG_FULL);
    };
    if end > MAX_LOG_BYTES as u64 {
        return Err(STATUS_LOG_FULL);
    }
    let req = crate::io::file::OpenRequest {
        desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
        share_access: 0x7,
        disposition: 3,              // FILE_OPEN_IF
        create_options: 0x40 | 0x20, // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        ..crate::io::file::OpenRequest::new(path)
    };
    let (h, _) = crate::io::file::open(&req)?;
    let write_res = match crate::io::file::write_at(h, off as i64, &frame) {
        Ok(res) if res.status == STATUS_SUCCESS && res.information == frame.len() => Ok(()),
        Ok(res) if res.status != STATUS_SUCCESS => Err(res.status),
        Ok(_) => Err(STATUS_IO_DEVICE_ERROR),
        Err(_) => Err(STATUS_IO_DEVICE_ERROR),
    };
    if let Err(st) = write_res {
        crate::io::file::close(h);
        return Err(st);
    }
    let flush_res = match crate::io::file::flush(h) {
        Ok(res) if res.status == STATUS_SUCCESS => Ok(()),
        Ok(res) => Err(res.status),
        Err(_) => Err(STATUS_IO_DEVICE_ERROR),
    };
    crate::io::file::close(h);
    flush_res?;
    // Advance `log_offset` only after both write and flush succeeded durably.
    // SAFETY: `tm` is live and `log_lock` is held.
    unsafe { (*tm).log_offset.store(end, Ordering::Release) };
    Ok(())
}

/// Append a checksummed KTM write-ahead log record to `tm`'s backing file at
/// `PASSIVE_LEVEL`, serialized by `tm.log_lock`.
///
/// No-op (`Ok(())`) for null or volatile TMs. For persistent TMs, fails cleanly
/// without advancing `log_offset` if the TM is offline, IRQL is above
/// `PASSIVE_LEVEL`, the log would exceed `MAX_LOG_BYTES`, or open/write/flush
/// fails.
///
/// # Safety
/// `tm` is null or a live `TransactionManager`.
pub(crate) unsafe fn persist_record(
    tm: *mut TransactionManager,
    record: &Record,
) -> Result<(), NTSTATUS> {
    if tm.is_null() {
        return Ok(());
    }
    // SAFETY: `tm` is live per caller contract.
    let path = unsafe {
        if (*tm).volatile || (*tm).log_file_name.is_empty() {
            return Ok(());
        }
        alloc::string::String::from_utf16_lossy(&(*tm).log_file_name)
    };
    if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
        return Err(STATUS_UNSUCCESSFUL);
    }
    // Serialize WAL appends against concurrent appends and recovery.
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let _log_guard = unsafe { (*tm).log_lock.lock() };
    // SAFETY: `log_lock` is held and `tm` is persistent with non-empty `log_file_name`.
    unsafe { persist_record_locked(tm, &path, record) }
}

/// Persist and update an enlistment's recovery information while holding
/// `(*tm).log_lock` so concurrent `NtSetInformationEnlistment` calls cannot
/// leave the WAL order and in-memory `recovery_info` out of sync.
///
/// # Safety
/// `en` is a live `Enlistment`.
pub(crate) unsafe fn set_recovery_info(en: *mut Enlistment, bytes: Vec<u8>) -> NTSTATUS {
    // SAFETY: `en` is live per caller contract.
    let tm = unsafe {
        if !(*en).tx.is_null() {
            (*(*en).tx).tm
        } else if !(*en).rm.is_null() {
            (*(*en).rm).tm
        } else {
            core::ptr::null_mut()
        }
    };
    if !tm.is_null() {
        // SAFETY: `tm` is live (pinned by `tx`/`rm` reference held by `en`).
        let path = unsafe {
            if (*tm).volatile || (*tm).log_file_name.is_empty() {
                None
            } else {
                Some(alloc::string::String::from_utf16_lossy(
                    &(*tm).log_file_name,
                ))
            }
        };
        if let Some(path) = path {
            if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
                return STATUS_UNSUCCESSFUL;
            }
            // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
            let _log_guard = unsafe { (*tm).log_lock.lock() };
            // SAFETY: `en` is live.
            if unsafe { (*en).persisted.load(Ordering::Acquire) } {
                let rec = Record::RecoveryInfo {
                    // SAFETY: `en` is live.
                    en_guid: guid_key(unsafe { &(*en).guid }),
                    recovery_info: bytes.clone(),
                };
                // SAFETY: `log_lock` is held.
                if let Err(st) = unsafe { persist_record_locked(tm, &path, &rec) } {
                    return st;
                }
            }
            // SAFETY: `en` is live; updating `recovery_info` under `log_lock`
            // keeps memory and WAL record order identical.
            unsafe { *(*en).recovery_info.lock() = bytes };
            return STATUS_SUCCESS;
        }
    }
    // SAFETY: `en` is live.
    unsafe { *(*en).recovery_info.lock() = bytes };
    STATUS_SUCCESS
}

/// Read and replay `tm`'s persistent disk-backed log file once (creating it if
/// absent), restoring `log_offset`, `virtual_clock`, and pending unforgotten
/// enlistments for subsequent `TmRecoverResourceManager` delivery.
///
/// Idempotent once `tm` is already online: repeated recovery or rollforward
/// calls return `STATUS_SUCCESS` without re-reading the log, modifying
/// `log_offset`, or repopulating already-drained `recovered_enlistments`.
///
/// # Safety
/// `tm` is a live `TransactionManager`. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn recover_log(tm: *mut TransactionManager) -> NTSTATUS {
    // SAFETY: `tm` is live per caller contract.
    let path = unsafe {
        if (*tm).volatile || (*tm).log_file_name.is_empty() {
            (*tm).state.lock().recovered = true;
            return STATUS_SUCCESS;
        }
        alloc::string::String::from_utf16_lossy(&(*tm).log_file_name)
    };
    if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
        return STATUS_UNSUCCESSFUL;
    }
    // Serialize recovery against concurrent recovery/rollforward/appends.
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let _log_guard = unsafe { (*tm).log_lock.lock() };
    // SAFETY: `tm` is live.
    if unsafe { (*tm).state.lock().recovered } {
        return STATUS_SUCCESS;
    }
    let req = crate::io::file::OpenRequest {
        desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000,
        share_access: 0x7,
        disposition: 3, // FILE_OPEN_IF
        create_options: 0x40 | 0x20,
        ..crate::io::file::OpenRequest::new(&path)
    };
    let (h, _) = match crate::io::file::open(&req) {
        Ok(pair) => pair,
        Err(st) => return st,
    };
    let mut data = Vec::new();
    let mut chunk = alloc::vec![0u8; 4096];
    let mut off = 0i64;
    loop {
        match crate::io::file::read_at(h, off, &mut chunk) {
            Ok(res) if res.status == STATUS_SUCCESS && res.information > 0 => {
                let n = res.information.min(chunk.len());
                if data.len().saturating_add(n) > MAX_LOG_BYTES {
                    crate::io::file::close(h);
                    return STATUS_LOG_FULL;
                }
                data.extend_from_slice(&chunk[..n]);
                off += n as i64;
                if n < chunk.len() {
                    break;
                }
            }
            Ok(res) if res.status == STATUS_END_OF_FILE || res.information == 0 => break,
            Ok(res) => {
                crate::io::file::close(h);
                return res.status;
            }
            Err(_) => {
                crate::io::file::close(h);
                return STATUS_UNSUCCESSFUL;
            }
        }
    }
    crate::io::file::close(h);
    let replayed = log::replay(&data);
    // Compact a fully drained WAL (zero pending enlistments) back to 0 bytes so
    // long-running persistent TMs do not hit `STATUS_LOG_FULL` across restarts.
    let mut final_offset = replayed.valid_bytes as u64;
    if replayed.pending.is_empty()
        && replayed.valid_bytes > 0
        && let Ok((ch, _)) = crate::io::file::open(&req)
    {
        let eof_bytes = 0i64.to_le_bytes();
        let _ = crate::io::file::set_information(
            ch, 20, /* FileEndOfFileInformation */
            &eof_bytes,
        );
        let _ = crate::io::file::flush(ch);
        crate::io::file::close(ch);
        final_offset = 0;
    }
    // SAFETY: `tm` is live.
    unsafe {
        (*tm).log_offset.store(final_offset, Ordering::Release);
        let _ = (*tm)
            .virtual_clock
            .fetch_max(replayed.max_virtual_clock, Ordering::AcqRel);
        let mut st = (*tm).state.lock();
        st.recovered = true;
        st.recovered_enlistments = replayed.pending;
    }
    STATUS_SUCCESS
}

/// Compact `tm`'s WAL file if its length has grown past half of `MAX_LOG_BYTES`
/// and no active unforgotten enlistments remain in `TM_REGISTRY` for `tm`.
///
/// # Safety
/// `tm` is null or a live `TransactionManager` at `PASSIVE_LEVEL`.
unsafe fn maybe_compact_log(tm: *mut TransactionManager) {
    if tm.is_null() || ke::irql::current() > ke::irql::PASSIVE_LEVEL {
        return;
    }
    // SAFETY: per the contract.
    let path = unsafe {
        if (*tm).volatile
            || (*tm).log_file_name.is_empty()
            || (*tm).log_offset.load(Ordering::Acquire) < (MAX_LOG_BYTES / 2) as u64
        {
            return;
        }
        alloc::string::String::from_utf16_lossy(&(*tm).log_file_name)
    };
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let _log_guard = unsafe { (*tm).log_lock.lock() };
    // Re-check under `log_lock` that there are no pending recovered enlistments
    // or in-flight/live persisted enlistments pinning this TM's WAL.
    // SAFETY: `tm` is live.
    let has_pending_recovered = unsafe { !(*tm).state.lock().recovered_enlistments.is_empty() };
    if has_pending_recovered {
        return;
    }
    // SAFETY: `tm` is live; `persisted_pins` is incremented before `persist_record(Enlist)`
    // and before draining `recovered_enlistments`, and decremented only after
    // `persist_record(Forget)` succeeds.
    if unsafe { (*tm).persisted_pins.load(Ordering::Acquire) } != 0 {
        return;
    }
    let req = crate::io::file::OpenRequest {
        desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000,
        share_access: 0x7,
        disposition: 3, // FILE_OPEN_IF
        create_options: 0x40 | 0x20,
        ..crate::io::file::OpenRequest::new(&path)
    };
    if let Ok((h, _)) = crate::io::file::open(&req) {
        let eof_bytes = 0i64.to_le_bytes();
        let _ =
            crate::io::file::set_information(h, 20 /* FileEndOfFileInformation */, &eof_bytes);
        let _ = crate::io::file::flush(h);
        crate::io::file::close(h);
        // SAFETY: `log_lock` serializes `log_offset`.
        unsafe { (*tm).log_offset.store(0, Ordering::Release) };
    }
}

/// Persist a single `Record::Forget` for `en` if it was previously logged to a
/// persistent TM's WAL.
///
/// # Safety
/// `en` is a live `Enlistment`.
unsafe fn forget_enlistment(en: *mut Enlistment) -> NTSTATUS {
    // SAFETY: `en` is live per caller contract.
    unsafe {
        if !(*en).persisted.load(Ordering::Acquire) {
            return STATUS_SUCCESS;
        }
        let tm = if !(*en).tx.is_null() {
            (*(*en).tx).tm
        } else if !(*en).rm.is_null() {
            (*(*en).rm).tm
        } else {
            (*en).persisted.store(false, Ordering::Release);
            return STATUS_SUCCESS;
        };
        if tm.is_null() || (*tm).volatile || (*tm).log_file_name.is_empty() {
            (*en).persisted.store(false, Ordering::Release);
            return STATUS_SUCCESS;
        }
        if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
            return STATUS_UNSUCCESSFUL;
        }
        let path = alloc::string::String::from_utf16_lossy(&(*tm).log_file_name);
        // Serialize the `persisted` check + WAL Forget write + clear under
        // `log_lock` so a failed Forget never transiently clears `persisted`
        // for a concurrent caller (`NtSetInformationEnlistment` or retry).
        let persisted_cleared = {
            let _log_guard = (*tm).log_lock.lock();
            if !(*en).persisted.load(Ordering::Acquire) {
                false
            } else {
                match persist_record_locked(
                    tm,
                    &path,
                    &Record::Forget {
                        en_guid: guid_key(&(*en).guid),
                    },
                ) {
                    Ok(()) => {
                        (*en).persisted.store(false, Ordering::Release);
                        true
                    }
                    Err(st) => return st,
                }
            }
        };
        if !persisted_cleared {
            return STATUS_SUCCESS;
        }
        let _ = (*tm)
            .persisted_pins
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                Some(c.saturating_sub(1))
            });
        // Release the RM's ownership reference on a completed recovery
        // enlistment (caller still holds a live reference to `en`).
        if (*en).tx.is_null() && !(*en).rm.is_null() {
            let removed = {
                let mut st = (*(*en).rm).state.lock();
                if let Some(pos) = st.recovery_enlistments.iter().position(|&p| p == en.addr()) {
                    st.recovery_enlistments.swap_remove(pos);
                    true
                } else {
                    false
                }
            };
            if removed {
                object::dereference(en.cast());
            }
        }
        maybe_compact_log(tm);
        STATUS_SUCCESS
    }
}

/// Persist `Record::Forget` for any persisted enlistment on `tx` whose
/// notification mask does not subscribe to `outcome` (and therefore will never
/// receive `COMMIT`/`ROLLBACK` or call `TmCommitComplete`/`TmRollbackComplete`).
///
/// # Safety
/// `tx` is a live `Transaction`.
unsafe fn forget_unnotified_enlistments(tx: *mut Transaction, outcome: Outcome) {
    let needed = match outcome {
        Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
        Outcome::Aborted => TRANSACTION_NOTIFY_ROLLBACK,
        Outcome::Undetermined => return,
    };
    let skipped: Vec<*mut Enlistment> = {
        // SAFETY: `tx` is live per caller contract.
        let inner = unsafe { (*tx).state.lock() };
        let mut out = Vec::new();
        for &(_, addr) in &inner.enlistments {
            let en = core::ptr::with_exposed_provenance_mut::<Enlistment>(addr);
            // SAFETY: `tx.state` prevents `en_deleted` from freeing `en` until unlinked.
            if unsafe {
                ((*en).notification_mask & needed) == 0
                    && (*en).persisted.load(Ordering::Acquire)
                    && object::try_reference(en.cast())
            } {
                out.push(en);
            }
        }
        out
    };
    for en in skipped {
        // SAFETY: we hold a temporary OB reference to `en`.
        let _ = unsafe { forget_enlistment(en) };
        // SAFETY: drop temporary OB reference.
        unsafe { object::dereference(en.cast()) };
    }
}

/// Dispatch a wave of 2PC notifications for `tx` outside all locks, persisting
/// any prepare/commit/rollback WAL record before notifying resource managers.
///
/// # Safety
/// `tx` is a live `Transaction` object (caller holds a reference).
pub unsafe fn dispatch_actions(tx: *mut Transaction, actions: Vec<NotifyAction>) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { dispatch_actions_inner(tx, actions, true) }
}

/// # Safety
/// `tx` is a live `Transaction` object (caller holds a reference).
unsafe fn dispatch_actions_inner(
    tx: *mut Transaction,
    actions: Vec<NotifyAction>,
    persist_wave: bool,
) -> NTSTATUS {
    if actions.is_empty() {
        // SAFETY: `tx` is live per caller contract.
        let (finished, outcome) = unsafe {
            let st = (*tx).state.lock();
            (st.machine.is_finished(), st.machine.outcome())
        };
        if finished {
            if persist_wave {
                // SAFETY: `tx` is live.
                unsafe { forget_unnotified_enlistments(tx, outcome) };
            }
            // SAFETY: `done_event` lives in `tx`.
            unsafe { ke::wait::KeSetEvent((*tx).done_event.as_ptr(), 0, 0) };
        }
        return STATUS_SUCCESS;
    }
    // Resolve enlistment pointers and take temporary OB references under `tx.state`.
    let targets: Vec<(*mut Enlistment, u32)> = {
        // SAFETY: `tx` is live.
        let inner = unsafe { (*tx).state.lock() };
        #[expect(
            clippy::disallowed_methods,
            reason = "collects live transaction enlistments on commit/rollback notification"
        )]
        let mut out = Vec::with_capacity(actions.len());
        for act in actions {
            if let Some(&(_, addr)) = inner
                .enlistments
                .iter()
                .find(|&&(id, _)| id == act.enlistment_id)
            {
                let en = core::ptr::with_exposed_provenance_mut::<Enlistment>(addr);
                // SAFETY: `tx.state` prevents `en_deleted` from freeing `en` until unlinked.
                if unsafe { object::try_reference(en.cast()) } {
                    out.push((en, act.mask));
                }
            }
        }
        out
    };
    // Read TM virtual clock once for this wave.
    // SAFETY: `tx` and `(*tx).tm` are live.
    let vclock = unsafe {
        if (*tx).tm.is_null() {
            0
        } else {
            (*(*tx).tm).virtual_clock.fetch_add(1, Ordering::AcqRel) + 1
        }
    };
    // Write durable WAL record for prepare/commit/rollback waves BEFORE
    // notifying resource managers so a crash mid-delivery still recovers and a
    // failed WAL write never delivers a non-durable commit.
    let wave_mask = targets.iter().fold(0u32, |acc, &(_, m)| acc | m);
    if persist_wave {
        // SAFETY: `tx` and `(*tx).tm` are live.
        let persist_res = unsafe {
            let tm = (*tx).tm;
            if !tm.is_null() {
                let tx_guid = guid_key(&(*tx).guid);
                if wave_mask & TRANSACTION_NOTIFY_COMMIT != 0 {
                    persist_record(
                        tm,
                        &Record::Commit {
                            tx_guid,
                            virtual_clock: vclock,
                        },
                    )
                } else if wave_mask & TRANSACTION_NOTIFY_ROLLBACK != 0 {
                    persist_record(
                        tm,
                        &Record::Rollback {
                            tx_guid,
                            virtual_clock: vclock,
                        },
                    )
                } else if wave_mask & TRANSACTION_NOTIFY_PREPARE != 0 {
                    persist_record(
                        tm,
                        &Record::Prepare {
                            tx_guid,
                            virtual_clock: vclock,
                        },
                    )
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        };
        if let Err(st) = persist_res {
            let notify_rollback = wave_mask & TRANSACTION_NOTIFY_COMMIT != 0;
            if wave_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_PREPARE) != 0 {
                // SAFETY: `tx` is live; transition prepared RMs subscribed to
                // rollback into `RollingBack` so their subsequent
                // `TmRollbackComplete` calls succeed (`TM-2`), and signal
                // `done_event` if no rollback acks are needed.
                let finished = unsafe {
                    let mut st_tx = (*tx).state.lock();
                    st_tx.machine.fail_durability(notify_rollback);
                    st_tx.machine.is_finished()
                };
                if finished {
                    // SAFETY: `done_event` lives in `tx`.
                    unsafe { ke::wait::KeSetEvent((*tx).done_event.as_ptr(), 0, 0) };
                }
            }
            // If WAL `Commit` failed after RMs were already prepared, deliver
            // `TRANSACTION_NOTIFY_ROLLBACK` to every prepared RM subscribed to
            // rollback so they release locks and roll back local state.
            for (en, _) in targets {
                if notify_rollback {
                    // SAFETY: we hold a temporary OB reference to `en`.
                    let subscribed =
                        unsafe { ((*en).notification_mask & TRANSACTION_NOTIFY_ROLLBACK) != 0 };
                    if subscribed {
                        // SAFETY: `en` is live and referenced.
                        unsafe {
                            deliver_enlistment_notification(en, TRANSACTION_NOTIFY_ROLLBACK, vclock)
                        };
                    }
                }
                // SAFETY: drop temporary OB references taken above.
                unsafe { object::dereference(en.cast()) };
            }
            return st;
        }
        if wave_mask & TRANSACTION_NOTIFY_COMMIT != 0 {
            // SAFETY: `tx` is live.
            unsafe { forget_unnotified_enlistments(tx, Outcome::Committed) };
        } else if wave_mask & TRANSACTION_NOTIFY_ROLLBACK != 0 {
            // SAFETY: `tx` is live.
            unsafe { forget_unnotified_enlistments(tx, Outcome::Aborted) };
        }
    }
    // Signal `done_event` if the transaction already reached a terminal state.
    // SAFETY: `tx` is live per caller contract.
    let (finished, already_aborted) = unsafe {
        let st_tx = (*tx).state.lock();
        (
            st_tx.machine.is_finished(),
            st_tx.machine.outcome() == Outcome::Aborted
                || matches!(
                    st_tx.machine.phase(),
                    nk_tm::state::Phase::RollingBack | nk_tm::state::Phase::RolledBack
                ),
        )
    };
    if finished {
        // SAFETY: `done_event` lives in `tx`.
        unsafe { ke::wait::KeSetEvent((*tx).done_event.as_ptr(), 0, 0) };
    }
    for (en, mask) in targets {
        // Skip delivering stale PrePrepare/Prepare notifications if a
        // concurrent rollback already transitioned `tx` to RollingBack/Aborted (`TM-4`).
        let stale_prepare = already_aborted
            && (mask & (nk_tm::state::TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE))
                != 0;
        if !stale_prepare {
            // SAFETY: we hold a temporary OB reference to `en`.
            unsafe { deliver_enlistment_notification(en, mask, vclock) };
        }
        // SAFETY: drop temporary OB reference taken above.
        unsafe { object::dereference(en.cast()) };
    }
    STATUS_SUCCESS
}

/// Deliver a single 2PC notification (`mask`) to `en`'s resource manager
/// (either via its registered callback or by queueing on `rm.notifications`).
///
/// # Safety
/// `en` is a live referenced `Enlistment`.
unsafe fn deliver_enlistment_notification(en: *mut Enlistment, mask: u32, vclock: i64) {
    // SAFETY: `en` holds a live reference to `rm`.
    let (rm, en_key) = unsafe { ((*en).rm, (*en).enlistment_key.load(Ordering::Acquire)) };
    let (cb, rm_key) = {
        // SAFETY: `rm` is live.
        let mut rm_st = unsafe { (*rm).state.lock() };
        if let Some(cb) = rm_st.callback {
            (Some(cb), rm_st.rm_key)
        } else {
            rm_st.notifications.push_back(QueuedNotification {
                transaction_key: en_key,
                notification: mask,
                virtual_clock: vclock,
                argument: Vec::new(),
            });
            (None, 0)
        }
    };
    if let Some(cb) = cb {
        let mut clk = vclock;
        // SAFETY: RM callback registered via `TmEnableCallbacks`, invoked outside all locks.
        let _ = unsafe {
            cb(
                en,
                core::ptr::with_exposed_provenance_mut(rm_key),
                core::ptr::with_exposed_provenance_mut(en_key),
                mask,
                &raw mut clk,
                0,
                core::ptr::null_mut(),
            )
        };
    } else {
        // SAFETY: wake any thread polling `NtGetNotificationResourceManager`.
        unsafe { ke::wait::KeSetEvent((*rm).notify_event.as_ptr(), 0, 0) };
    }
}

/// Apply a state transition on `en`'s transaction and dispatch any resulting wave.
///
/// # Safety
/// `en` is a live `Enlistment`.
unsafe fn advance_enlistment(
    en: *mut Enlistment,
    virtual_clock: *const i64,
    f: impl FnOnce(&mut TransactionMachine, u64) -> Result<Vec<NotifyAction>, TxError>,
) -> NTSTATUS {
    if en.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        let tx = (*en).tx;
        if tx.is_null() {
            // Materialized recovery enlistment (`TmRecoverResourceManager`):
            // no live in-memory transaction state machine to advance; caller
            // will emit `Record::Forget` on completion.
            if !virtual_clock.is_null() && !(*en).rm.is_null() && !(*(*en).rm).tm.is_null() {
                let clk = virtual_clock.read_unaligned();
                let _ = (*(*(*en).rm).tm)
                    .virtual_clock
                    .fetch_max(clk, Ordering::AcqRel);
            }
            return STATUS_SUCCESS;
        }
        if !virtual_clock.is_null() && !(*tx).tm.is_null() {
            let clk = virtual_clock.read_unaligned();
            let _ = (*(*tx).tm).virtual_clock.fetch_max(clk, Ordering::AcqRel);
        }
        object::reference(tx.cast());
        let id = (*en).id;
        let res = {
            let mut st = (*tx).state.lock();
            f(&mut st.machine, id)
        };
        match res {
            Ok(actions) => {
                let st = dispatch_actions(tx, actions);
                object::dereference(tx.cast());
                st
            }
            Err(e) => {
                object::dereference(tx.cast());
                tx_err_status(e)
            }
        }
    }
}

// ---- Kernel-mode `Tm*` exports ------------------------------------------

/// [`TmCreateEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcreateenlistment):
/// enlist `resource_manager` in `transaction` with `notification_mask` and
/// `enlistment_key`, returning a handle in `enlistment_handle`.
///
/// # Safety
/// `enlistment_handle` is writable; `resource_manager` and `transaction` are
/// live `RM_TYPE` and `TX_TYPE` objects.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn TmCreateEnlistment(
    enlistment_handle: *mut *mut c_void,
    access_mode: i8,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    resource_manager: *mut ResourceManager,
    transaction: *mut Transaction,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: *mut c_void,
) -> NTSTATUS {
    if enlistment_handle.is_null() || resource_manager.is_null() || transaction.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager;
    let tx = transaction;
    // Persistent TMs must complete `NtRecoverTransactionManager` before accepting
    // enlistments so WAL appends never overwrite unrecovered log records.
    // SAFETY: `tx` is live per caller contract.
    if !unsafe { is_tm_online((*tx).tm) } {
        return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
    }
    let attrs = if object_attributes.is_null() {
        nk_ntabi::ob::OBJ_KERNEL_HANDLE // default for kernel callers without OA
    } else {
        // SAFETY: kernel-mode OA pointer.
        unsafe { (*object_attributes).Attributes }
    };
    // Capture/validate security descriptor BEFORE persisting `Record::Enlist`
    // or enrolling `en` in `tx.state` so invalid caller descriptors never
    // leave a WAL record or transient state-machine participant behind.
    let explicit_sd = if object_attributes.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: `TmCreateEnlistment` receives a kernel `OBJECT_ATTRIBUTES` wrapper
        // whose `SecurityDescriptor` pointer obeys `access_mode`.
        unsafe { (&raw const (*object_attributes).SecurityDescriptor).read_unaligned() }
            .cast_const()
    };
    // SAFETY: `explicit_sd` obeys `access_mode`.
    let created_sd = match unsafe {
        crate::se::assign_created_sd_with_parent(
            None,
            explicit_sd,
            false,
            object::EN_TYPE.generic_mapping(),
            access_mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let Some(body) = object::create(&object::EN_TYPE, size_of::<Enlistment>()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let en = body.cast::<Enlistment>();
    let guid = new_guid();
    // Initialize the `Enlistment` object BEFORE enrolling in `tx`'s state
    // machine so enrollment and object publication happen atomically under a
    // single `tx.state` lock acquisition (zero gap where a concurrent commit
    // could observe a state-machine participant without a published object).
    // SAFETY: `body` is fresh zeroed pool storage; `rm` and `tx` are live.
    unsafe {
        object::reference(rm.cast());
        object::reference(tx.cast());
        en.write(Enlistment {
            guid,
            tx_guid: (*tx).guid,
            rm,
            tx,
            id: 0,
            notification_mask,
            create_options,
            enlistment_key: AtomicUsize::new(enlistment_key.expose_provenance()),
            key_refs: AtomicU32::new(1),
            persisted: AtomicBool::new(false),
            recovered_outcome: Outcome::Undetermined,
            recovered_vclock: 0,
            recovery_info: SpinLock::new(Rank::TmEnlistment, Vec::new()),
        });
    }
    if let Some(ref sd_bytes) = created_sd {
        // SAFETY: `body` is a newly created live `EN_TYPE` object not yet enrolled in `tx`.
        if !unsafe { crate::ob::security::set(body, sd_bytes) } {
            // SAFETY: not yet enrolled in `tx`; clear `(*en).tx` before dropping so
            // `en_deleted` only releases `rm`, and release `tx` explicitly.
            unsafe {
                (*en).tx = core::ptr::null_mut();
                object::dereference(tx.cast());
                object::dereference(body);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    // Persist `Record::Enlist` on non-volatile TMs BEFORE enrolling/publishing
    // `en` into `tx.state` so a concurrent Commit can never log `Record::Commit`
    // before `Record::Enlist`. Pin `persisted_pins` BEFORE `persist_record` so
    // `maybe_compact_log` can never truncate the WAL while this enlistment is
    // being created or before it reaches `TM_REGISTRY`.
    let tracks_outcome =
        (notification_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK)) != 0;
    // SAFETY: `rm` and `tx` are live (held by `en`'s OB references).
    let persist_st = unsafe {
        let tm = (*tx).tm;
        if tracks_outcome && !tm.is_null() && !(*tm).volatile && !(*tm).log_file_name.is_empty() {
            (*tm).persisted_pins.fetch_add(1, Ordering::AcqRel);
            match persist_record(
                tm,
                &Record::Enlist {
                    rm_guid: guid_key(&(*rm).guid),
                    tx_guid: guid_key(&(*tx).guid),
                    en_guid: guid_key(&guid),
                    notification_mask,
                    recovery_info: Vec::new(),
                },
            ) {
                Ok(()) => {
                    (*en).persisted.store(true, Ordering::Release);
                    STATUS_SUCCESS
                }
                Err(st) => {
                    let _ =
                        (*tm)
                            .persisted_pins
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                                Some(c.saturating_sub(1))
                            });
                    st
                }
            }
        } else {
            STATUS_SUCCESS
        }
    };
    if !nt_success(persist_st) {
        // SAFETY: not yet enrolled in `tx`; clear `(*en).tx` before dropping so
        // `en_deleted` only releases `rm`, and release `tx` explicitly.
        unsafe {
            (*en).tx = core::ptr::null_mut();
            object::dereference(tx.cast());
            object::dereference(body);
        }
        return persist_st;
    }
    // SAFETY: `tx` and `en` are live; enroll and publish together under one lock.
    let enroll_res = unsafe {
        let mut st = (*tx).state.lock();
        match st.machine.enlist(notification_mask) {
            Ok(en_id) => {
                (*en).id = en_id;
                st.enlistments.push((en_id, body.addr()));
                Ok(())
            }
            Err(e) => Err(e),
        }
    };
    if let Err(e) = enroll_res {
        // SAFETY: forget any persisted WAL Enlist before tearing down `body`.
        unsafe {
            let _ = forget_enlistment(en);
            (*en).tx = core::ptr::null_mut();
            object::dereference(tx.cast());
            object::dereference(body);
        }
        return tx_err_status(e);
    }
    TM_REGISTRY.lock().ens.insert(guid_key(&guid), body.addr());
    let kernel_handle = handle::is_kernel_handle_open(access_mode, attrs);
    let h_attrs = nk_ob::handles::Attributes {
        inherit: (attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
        protect_from_close: false,
    };
    let access = object::EN_TYPE.resolve_access(desired_access);
    // SAFETY: `body` is a live `EN_TYPE` object.
    match unsafe { handle::open_with(body, access, h_attrs, kernel_handle) } {
        Ok(h) => {
            // Drop creation reference; handle owns the reference now.
            // SAFETY: `body` is referenced by the newly opened handle.
            unsafe { object::dereference(body) };
            // SAFETY: per caller contract.
            unsafe {
                enlistment_handle
                    .write_unaligned(core::ptr::with_exposed_provenance_mut(h as usize));
            }
            STATUS_SUCCESS
        }
        Err(_) => {
            // Forget any WAL Enlist record before tearing down `body`.
            // SAFETY: `en` is live until dereferenced below.
            let _ = unsafe { forget_enlistment(en) };
            // SAFETY: release creation reference; triggers `en_deleted`.
            unsafe { object::dereference(body) };
            STATUS_INSUFFICIENT_RESOURCES
        }
    }
}

/// [`TmEnableCallbacks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmenablecallbacks):
/// register an RM notification callback on `resource_manager`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub unsafe extern "C" fn TmEnableCallbacks(
    resource_manager: *mut ResourceManager,
    callback_routine: Option<TmRmNotification>,
    rm_key: *mut c_void,
) -> NTSTATUS {
    if resource_manager.is_null() || callback_routine.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager;
    // SAFETY: per caller contract.
    let mut st = unsafe { (*rm).state.lock() };
    st.callback = callback_routine;
    st.rm_key = rm_key.expose_provenance();
    STATUS_SUCCESS
}

/// [`TmPrePrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmprepreparecomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmPrePrepareComplete(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        advance_enlistment(enlistment, tm_virtual_clock, |m, id| {
            m.pre_prepare_complete(id)
        })
    }
}

/// [`TmPrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmpreparecomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmPrepareComplete(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { advance_enlistment(enlistment, tm_virtual_clock, |m, id| m.prepare_complete(id)) }
}

/// [`TmCommitComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcommitcomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmCommitComplete(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st =
        unsafe { advance_enlistment(enlistment, tm_virtual_clock, |m, id| m.commit_complete(id)) };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment) };
    }
    st
}

/// [`TmRollbackComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackcomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmRollbackComplete(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe {
        advance_enlistment(enlistment, tm_virtual_clock, |m, id| {
            m.rollback_complete(id)
        })
    };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment) };
    }
    st
}

/// [`TmRollbackEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackenlistment).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmRollbackEnlistment(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe {
        advance_enlistment(enlistment, tm_virtual_clock, |m, id| {
            m.rollback_enlistment(id)
        })
    };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // Initiating RM has exited the 2PC protocol (it will not receive a
        // subsequent `TRANSACTION_NOTIFY_ROLLBACK` or call `TmRollbackComplete`).
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment) };
    }
    st
}

/// [`TmReadOnlyEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreadonlyenlistment).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmReadOnlyEnlistment(
    enlistment: *mut Enlistment,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe { advance_enlistment(enlistment, tm_virtual_clock, |m, id| m.read_only(id)) };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // Read-only RM leaves the 2PC protocol cleanly and must not reappear
        // as pending on subsequent crash recovery.
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment) };
    }
    st
}

/// [`TmRecoverResourceManager`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrecoverresourcemanager):
/// complete RM recovery and deliver `TRANSACTION_NOTIFY_LAST_RECOVER`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub unsafe extern "C" fn TmRecoverResourceManager(
    resource_manager: *mut ResourceManager,
) -> NTSTATUS {
    if resource_manager.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager;
    // Persistent TMs must recover their log before RMs can recover against them.
    // SAFETY: `rm` is a live `ResourceManager` holding a reference to `(*rm).tm`.
    if !unsafe { is_tm_online((*rm).tm) } {
        return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
    }
    // Drain any pending recovered enlistments for this RM from its parent TM's
    // replayed on-disk log before acquiring `rm.state`, pinning `persisted_pins`
    // while still holding `tm.state` so `maybe_compact_log` cannot truncate the
    // WAL between draining and each enlistment's `TmCommitComplete`/`TmRollbackComplete`.
    // SAFETY: `rm` is a live `ResourceManager` holding a reference to `(*rm).tm`.
    let recovered: Vec<RecoveredEnlistment> = unsafe {
        let tm = (*rm).tm;
        if tm.is_null() {
            Vec::new()
        } else {
            let my_guid = guid_key(&(*rm).guid);
            let mut tm_st = (*tm).state.lock();
            let mut mine = Vec::new();
            let mut keep = Vec::new();
            for entry in core::mem::take(&mut tm_st.recovered_enlistments) {
                if entry.rm_guid == my_guid {
                    mine.push(entry);
                } else {
                    keep.push(entry);
                }
            }
            tm_st.recovered_enlistments = keep;
            if !mine.is_empty() {
                (*tm).persisted_pins.fetch_add(mine.len(), Ordering::AcqRel);
            }
            mine
        }
    };
    let guid_from_bytes = |b: &[u8; 16]| GUID {
        Data1: u32::from_le_bytes(b[0..4].try_into().unwrap_or([0; 4])),
        Data2: u16::from_le_bytes(b[4..6].try_into().unwrap_or([0; 2])),
        Data3: u16::from_le_bytes(b[6..8].try_into().unwrap_or([0; 2])),
        Data4: b[8..16].try_into().unwrap_or([0; 8]),
    };
    // Materialize a live `EN_TYPE` recovery enlistment for each entry, publish it
    // in `TM_REGISTRY.ens` (for `NtOpenEnlistment` in polling RMs), and record
    // ownership in `rm.recovery_enlistments` until `TmCommitComplete`/
    // `TmRollbackComplete` logs `Record::Forget` or `rm_closed` runs.
    let materialize = |entry: &RecoveredEnlistment| -> Option<*mut Enlistment> {
        let body = object::create(&object::EN_TYPE, size_of::<Enlistment>())?;
        let en = body.cast::<Enlistment>();
        let g = guid_from_bytes(&entry.en_guid);
        let txg = guid_from_bytes(&entry.tx_guid);
        // SAFETY: `body` is fresh zeroed pool storage; `rm` is live.
        unsafe {
            object::reference(rm.cast());
            en.write(Enlistment {
                guid: g,
                tx_guid: txg,
                rm,
                tx: core::ptr::null_mut(),
                id: 0,
                notification_mask: entry.notification_mask,
                create_options: 0,
                enlistment_key: AtomicUsize::new(0),
                key_refs: AtomicU32::new(1),
                persisted: AtomicBool::new(true),
                recovered_outcome: entry.outcome,
                recovered_vclock: entry.virtual_clock,
                recovery_info: SpinLock::new(Rank::TmEnlistment, entry.recovery_info.clone()),
            });
            let _ = crate::se::assign_default_sd(body, false);
            TM_REGISTRY.lock().ens.insert(entry.en_guid, body.addr());
            (*rm).state.lock().recovery_enlistments.push(body.addr());
        }
        Some(en)
    };
    let (cb, rm_key) = {
        // SAFETY: per caller contract.
        let mut st = unsafe { (*rm).state.lock() };
        st.recovered = true;
        if let Some(cb) = st.callback {
            (Some(cb), st.rm_key)
        } else {
            (None, 0)
        }
    };
    if let Some(cb) = cb {
        for mut entry in recovered {
            let mask = match entry.outcome {
                Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
            };
            let mut clk = entry.virtual_clock;
            let arg_len = entry.recovery_info.len() as u32;
            let arg_ptr = if arg_len == 0 {
                core::ptr::null_mut()
            } else {
                entry.recovery_info.as_mut_ptr().cast()
            };
            let en_ptr = match materialize(&entry) {
                Some(en) => {
                    // Hold a temporary reference across `cb` so synchronous
                    // `TmCommitComplete`/`TmRollbackComplete` releasing the RM's
                    // ownership reference cannot free `en` before `cb` returns.
                    // SAFETY: `en` is live.
                    unsafe { object::reference(en.cast()) };
                    en
                }
                None => core::ptr::null_mut(),
            };
            // SAFETY: invoke registered RM callback outside all locks.
            // Do NOT log `Record::Forget` here: only `TmCommitComplete` /
            // `TmRollbackComplete` / `TmReadOnlyEnlistment` forgets a recovered
            // enlistment, preserving durability if the RM completes asynchronously
            // (`STATUS_PENDING`) or crashes before finishing recovery.
            let _ = unsafe {
                cb(
                    en_ptr,
                    core::ptr::with_exposed_provenance_mut(rm_key),
                    core::ptr::null_mut(),
                    mask,
                    &raw mut clk,
                    arg_len,
                    arg_ptr,
                )
            };
            if !en_ptr.is_null() {
                // SAFETY: drop temporary callback-duration reference.
                unsafe { object::dereference(en_ptr.cast()) };
            }
        }
        let mut clk = 0i64;
        // SAFETY: invoke registered RM callback outside all locks.
        let _ = unsafe {
            cb(
                core::ptr::null_mut(),
                core::ptr::with_exposed_provenance_mut(rm_key),
                core::ptr::null_mut(),
                TRANSACTION_NOTIFY_LAST_RECOVER,
                &raw mut clk,
                0,
                core::ptr::null_mut(),
            )
        };
    } else {
        // Polling RM: materialize recovery enlistments so the RM can open them
        // via `NtOpenEnlistment` and complete them via `NtCommitComplete` /
        // `NtRollbackComplete`. Never log `Record::Forget` until completion.
        for entry in &recovered {
            let _ = materialize(entry);
        }
        {
            // SAFETY: per caller contract.
            let mut st = unsafe { (*rm).state.lock() };
            for entry in &recovered {
                let mask = match entry.outcome {
                    Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                    Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
                };
                st.notifications.push_back(QueuedNotification {
                    transaction_key: 0,
                    notification: mask,
                    virtual_clock: entry.virtual_clock,
                    argument: entry.recovery_info.clone(),
                });
            }
            st.notifications.push_back(QueuedNotification {
                transaction_key: 0,
                notification: TRANSACTION_NOTIFY_LAST_RECOVER,
                virtual_clock: 0,
                argument: Vec::new(),
            });
        }
        // SAFETY: signal RM notification event for polling callers.
        unsafe { ke::wait::KeSetEvent((*rm).notify_event.as_ptr(), 0, 0) };
    }
    STATUS_SUCCESS
}

/// [`TmReferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `key` is writable.
pub unsafe extern "C" fn TmReferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    key: *mut *mut c_void,
) -> NTSTATUS {
    if enlistment.is_null() || key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment;
    // SAFETY: per caller contract.
    unsafe {
        (*en).key_refs.fetch_add(1, Ordering::AcqRel);
        let k = (*en).enlistment_key.load(Ordering::Acquire);
        key.write_unaligned(core::ptr::with_exposed_provenance_mut(k));
    }
    STATUS_SUCCESS
}

/// [`TmDereferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmdereferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `last_reference` is null or writable.
pub unsafe extern "C" fn TmDereferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    last_reference: *mut u8,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment;
    // SAFETY: per caller contract.
    let prev = unsafe {
        (*en)
            .key_refs
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                Some(c.saturating_sub(1))
            })
            .unwrap_or(0)
    };
    if !last_reference.is_null() {
        // SAFETY: per caller contract.
        unsafe { last_reference.write_unaligned(u8::from(prev <= 1)) };
    }
    STATUS_SUCCESS
}

/// [`TmRequestOutcomeEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrequestoutcomeenlistment):
/// deliver the transaction's known outcome (`COMMIT` or `ROLLBACK`) to `enlistment`.
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmRequestOutcomeEnlistment(
    enlistment: *mut Enlistment,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment;
    // SAFETY: per caller contract.
    unsafe {
        let tx = (*en).tx;
        if tx.is_null() {
            // WAL-recovered enlistment with no live `Transaction`: deliver the
            // persisted outcome directly (`TM-1`).
            let mask = match (*en).recovered_outcome {
                Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
            };
            deliver_enlistment_notification(en, mask, (*en).recovered_vclock);
            return STATUS_SUCCESS;
        }
        let outcome = (*tx).state.lock().machine.outcome();
        let mask = match outcome {
            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
            Outcome::Aborted => TRANSACTION_NOTIFY_ROLLBACK,
            Outcome::Undetermined => return STATUS_SUCCESS,
        };
        let act = NotifyAction {
            enlistment_id: (*en).id,
            mask,
        };
        let _ = dispatch_actions_inner(tx, alloc::vec![act], false);
    }
    STATUS_SUCCESS
}

/// [`TmGetTransactionId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmgettransactionid).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object; `transaction_id` is writable.
pub unsafe extern "C" fn TmGetTransactionId(
    transaction: *mut Transaction,
    transaction_id: *mut GUID,
) {
    if transaction.is_null() || transaction_id.is_null() {
        return;
    }
    let tx = transaction;
    // SAFETY: per caller contract.
    unsafe { transaction_id.write_unaligned((*tx).guid) };
}

/// [`TmIsTransactionActive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmistransactionactive).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object.
pub unsafe extern "C" fn TmIsTransactionActive(transaction: *mut Transaction) -> u8 {
    if transaction.is_null() {
        return 0;
    }
    let tx = transaction;
    // SAFETY: per caller contract.
    u8::from(unsafe { (*tx).state.lock().machine.is_active() })
}

/// [`TmIsKTMCommitCoordinator`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmisktmcommitcoordinator):
/// NK's KTM is always the commit coordinator for local transactions.
pub extern "C" fn TmIsKTMCommitCoordinator(transaction: *mut Transaction) -> u8 {
    u8::from(!transaction.is_null())
}

/// [`TmCurrentTransaction`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcurrenttransaction):
/// return the current thread's active transaction object, or null if none.
pub extern "C" fn TmCurrentTransaction() -> *mut Transaction {
    core::ptr::null_mut()
}
