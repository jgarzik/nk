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
use core::ffi::c_void;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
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

/// Open a persistent TM's backing WAL file once using the caller's `Requestor`
/// (enforcing `rq`'s mode and forcing access checks for `UserMode`) and
/// bind the resulting `FILE_OBJECT` to a private [`KernelFile`] so Ring 3
/// cannot close or tamper with it while later WAL I/O never re-opens by name.
pub(super) fn open_log_file(
    rq: &crate::svc::capture::Requestor<'_>,
    log_name: &[u16],
) -> Result<crate::io::file::KernelFile, NTSTATUS> {
    let req = crate::io::file::OpenRequest {
        desired_access: 0x8000_0000 | 0x4000_0000 | 0x0010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
        share_access: 0x7,
        disposition: 3,              // FILE_OPEN_IF
        create_options: 0x40 | 0x20, // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        ..crate::io::file::OpenRequest::new("")
    };
    let extra = crate::io::file::Extra {
        location_flags: if rq.is_user() {
            nk_ntabi::io::SL_FORCE_ACCESS_CHECK
        } else {
            0
        },
        force_kernel_handle: true,
        ..Default::default()
    };
    let (kf, _) = crate::io::file::KernelFile::open_wide(&req, log_name, &extra, rq)?;
    Ok(kf)
}

/// Body of a `TM_TYPE` (`\ObjectTypes\TmTm`) object.
#[repr(C)]
pub struct TransactionManager {
    pub guid: GUID,
    pub volatile: bool,
    // ATOMIC(stat): KTM transaction manager virtual clock counter
    pub virtual_clock: AtomicI64,
    /// Number of in-flight / unforgotten persisted enlistments (both newly
    /// created and drained into `TmRecoverResourceManager`) pinning the WAL
    /// against premature compaction in [`maybe_compact_log`].
    // ATOMIC(lock): pin count preventing premature WAL truncation while enlistments recover
    pub persisted_pins: AtomicUsize,
    pub log_file_name: Vec<u16>,
    /// Private kernel-table handle to the WAL file, authorized at TM creation.
    pub(super) log_file: Option<crate::io::file::KernelFile>,
    /// WAL append lock owning the durable append byte offset (`log_offset`).
    pub log_lock: crate::ex::pushlock::PushLock<u64>,
    pub state: SpinLock<TmInner>,
}

// SAFETY: `TM_TYPE` bodies are `TransactionManager` initialized before publication.
unsafe impl object::TypedBody for TransactionManager {
    const TYPE: &'static object::ObjectType = &object::TM_TYPE;
}

crate::define_right!(TransactionManager =>
    pub(super) struct TmQueryInfo = 0x0001;
    pub(super) struct TmSetInfo = 0x0002;
    pub(super) struct TmRecover = 0x0004;
    pub(super) struct TmCreateRm = 0x0010;
    pub(super) struct TmBindTransaction = 0x0020;
);

// SAFETY: `TransactionManager` fields are immutable post-init, atomic, or behind
// `PushLock`/`SpinLock`; drivers never dereference `TransactionManager` directly.
unsafe impl object::SafeBody for TransactionManager {}

// SAFETY: `tm_deleted` acquires `TM_REGISTRY` and removes this TM before freeing.
unsafe impl object::WeakGuarded<TmRegistry> for TransactionManager {}

pub struct TmInner {
    pub recovered: bool,
    pub rms: Vec<object::Weak<ResourceManager, TmInner>>,
    pub recovered_enlistments: Vec<RecoveredEnlistment>,
}

/// Body of an `RM_TYPE` (`\ObjectTypes\TmRm`) object.
#[repr(C)]
pub struct ResourceManager {
    pub(super) guid: GUID,
    tm: object::ObRef<TransactionManager>,
    pub(super) create_options: u32,
    pub(super) description: Vec<u16>,
    pub(super) notify_event: object::Opaque<KEVENT>,
    pub(super) state: SpinLock<RmInner>,
}

// SAFETY: `RM_TYPE` bodies are `ResourceManager` initialized before publication.
unsafe impl object::TypedBody for ResourceManager {
    const TYPE: &'static object::ObjectType = &object::RM_TYPE;
}

crate::define_right!(ResourceManager =>
    pub(super) struct RmQueryInfo = 0x0001;
    pub(super) struct RmSetInfo = 0x0002;
    pub(super) struct RmRecover = 0x0004;
    pub(super) struct RmEnlist = 0x0008;
    pub(super) struct RmGetNotification = 0x0010;
);

// SAFETY: `ResourceManager` is `Send + Sync` (auto-checked by the compiler) and NK-private.
unsafe impl object::SafeBody for ResourceManager {}

// SAFETY: `rm_deleted` acquires `TM_REGISTRY` and removes this RM before freeing.
unsafe impl object::WeakGuarded<TmRegistry> for ResourceManager {}

// SAFETY: `rm_deleted` acquires `rm.tm.state` and removes this RM before freeing.
unsafe impl object::WeakGuarded<TmInner> for ResourceManager {}

pub(super) struct RmInner {
    pub(super) callback: ke::seh::DriverFn<TmRmNotification>,
    pub(super) rm_key: usize,
    pub(super) recovered: bool,
    pub(super) notifications: VecDeque<QueuedNotification>,
    /// Materialized recovery enlistments owned by this RM until the RM
    /// completes them (`TmCommitComplete`/`TmRollbackComplete`) or closes its
    /// last handle (`rm_closed`).
    pub(super) recovery_enlistments: Vec<object::ObRef<Enlistment>>,
}

/// Body of a `TX_TYPE` (`\ObjectTypes\TmTx`) object.
#[repr(C)]
pub struct Transaction {
    pub(super) guid: GUID,
    tm: Option<object::ObRef<TransactionManager>>,
    pub(super) isolation_level: u32,
    pub(super) isolation_flags: u32,
    pub(super) done_event: object::Opaque<KEVENT>,
    pub(super) state: SpinLock<TxInner>,
}

// SAFETY: `TX_TYPE` bodies are `Transaction` initialized before publication.
unsafe impl object::TypedBody for Transaction {
    const TYPE: &'static object::ObjectType = &object::TX_TYPE;
}

crate::define_right!(Transaction =>
    pub(super) struct TxQueryInfo = 0x0001;
    pub(super) struct TxSetInfo = 0x0002;
    pub(super) struct TxEnlist = 0x0004;
    pub(super) struct TxCommit = 0x0008;
    pub(super) struct TxRollback = 0x0010;
);

// SAFETY: `Transaction` is `Send + Sync` (auto-checked by the compiler) and NK-private.
unsafe impl object::SafeBody for Transaction {}

// SAFETY: `tx_deleted` acquires `TM_REGISTRY` and removes this TX before freeing.
unsafe impl object::WeakGuarded<TmRegistry> for Transaction {}

pub(super) struct TxInner {
    pub(super) timeout: i64,
    pub(super) description: Vec<u16>,
    pub(super) machine: TransactionMachine,
    /// Lock-witnessed weak references to live `Enlistment` objects; each
    /// enlistment holds an OB reference to `Transaction` and removes itself
    /// in `en_deleted`.
    pub(super) enlistments: Vec<(u64, object::Weak<Enlistment, TxInner>)>,
}

/// Mutable enlistment recovery payload and WAL persistence flag guarded by
/// `Enlistment::state` (`Rank::TmEnlistment`).
pub(super) struct EnlistmentState {
    pub(super) persisted: bool,
    pub(super) recovery_info: Vec<u8>,
}

/// Body of an `EN_TYPE` (`\ObjectTypes\TmEn`) object.
#[repr(C)]
pub struct Enlistment {
    pub(super) guid: GUID,
    pub(super) tx_guid: GUID,
    rm: object::ObRef<ResourceManager>,
    tx: Option<object::ObRef<Transaction>>,
    // ATOMIC(stat): monotonic KTM enlistment ID
    id: AtomicU64,
    pub(super) notification_mask: u32,
    pub(super) create_options: u32,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): enlistment key pointer published/cleared atomically
    pub(super) enlistment_key: AtomicUsize,
    // ATOMIC(lock): KTM enlistment key reference count
    pub(super) key_refs: AtomicU32,
    /// Stored outcome & virtual clock for WAL-recovered enlistments (`tx.is_none()`),
    /// so `TmRequestOutcomeEnlistment` / `NtRecoverEnlistment` never dereference
    /// a null transaction pointer.
    pub(super) recovered_outcome: Outcome,
    pub(super) recovered_vclock: i64,
    pub(super) state: SpinLock<EnlistmentState>,
}

// SAFETY: `EN_TYPE` bodies are `Enlistment` initialized before publication.
unsafe impl object::TypedBody for Enlistment {
    const TYPE: &'static object::ObjectType = &object::EN_TYPE;
}

crate::define_right!(Enlistment =>
    pub(super) struct EnQueryInfo = 0x0001;
    pub(super) struct EnSetInfo = 0x0002;
    pub(super) struct EnRecover = 0x0004;
    pub(super) struct EnSubordinateRights = 0x0008;
    pub(super) struct EnSuperiorRights = 0x0010;
);

// SAFETY: `Enlistment` is `Send + Sync` (auto-checked by the compiler) and NK-private.
unsafe impl object::SafeBody for Enlistment {}

// SAFETY: `en_deleted` acquires `TM_REGISTRY` and removes this enlistment before freeing.
unsafe impl object::WeakGuarded<TmRegistry> for Enlistment {}

// SAFETY: `en_deleted` acquires `tx.state` and removes this enlistment before freeing.
unsafe impl object::WeakGuarded<TxInner> for Enlistment {}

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
    pub fn wait_notify(
        &self,
        timeout: Option<i64>,
        mode: crate::svc::capture::PreviousMode,
    ) -> u32 {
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
    pub fn wait_done(&self, mode: crate::svc::capture::PreviousMode) -> u32 {
        // SAFETY: `done_event` lives inside `self`.
        unsafe { ke::wait::wait_as(Some(self.done_event.as_ptr().cast()), None, mode, false) }
    }
}

/// Subordinate 2PC completion operation for [`Enlistment::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnlistmentOp {
    PrePrepare,
    Prepare,
    Commit,
    Rollback,
    RollbackEnlistment,
    ReadOnly,
}

impl Enlistment {
    /// Return the owning `ResourceManager`'s GUID.
    pub fn rm_guid(&self) -> GUID {
        self.rm.guid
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
    pub fn complete(&self, op: EnlistmentOp, clk: Option<i64>) -> NTSTATUS {
        let clk_ptr = clk.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
        let en = core::ptr::from_ref(self).cast_mut();
        // SAFETY: `self` is a live `Enlistment`; `clk_ptr` is null or local stack.
        unsafe {
            match op {
                EnlistmentOp::PrePrepare => TmPrePrepareComplete(en, clk_ptr),
                EnlistmentOp::Prepare => TmPrepareComplete(en, clk_ptr),
                EnlistmentOp::Commit => TmCommitComplete(en, clk_ptr),
                EnlistmentOp::Rollback => TmRollbackComplete(en, clk_ptr),
                EnlistmentOp::RollbackEnlistment => TmRollbackEnlistment(en, clk_ptr),
                EnlistmentOp::ReadOnly => TmReadOnlyEnlistment(en, clk_ptr),
            }
        }
    }
}

/// Allocate and initialize a new `TransactionManager` object.
pub(super) fn create_tm(
    guid: GUID,
    log_file_name: Vec<u16>,
    volatile: bool,
    log_file: Option<crate::io::file::KernelFile>,
) -> Option<object::ObRef<TransactionManager>> {
    object::create_in_place(object::InitValue(TransactionManager {
        guid,
        volatile,
        virtual_clock: AtomicI64::new(0),
        persisted_pins: AtomicUsize::new(0),
        log_file_name,
        log_file,
        log_lock: crate::ex::pushlock::PushLock::ranked(crate::ex::pushlock::PassiveRank::TmLog, 0),
        state: SpinLock::new(
            Rank::TmManager,
            TmInner {
                recovered: false,
                rms: Vec::new(),
                recovered_enlistments: Vec::new(),
            },
        ),
    }))
}

/// Allocate and initialize a new `ResourceManager` linked to `tm`.
pub(super) fn create_rm(
    guid: GUID,
    tm_ref: object::ObRef<TransactionManager>,
    create_options: u32,
    description: Vec<u16>,
) -> Option<object::ObRef<ResourceManager>> {
    let rm = object::create_in_place(object::InitPinned::infallible(
        ResourceManager {
            guid,
            tm: tm_ref,
            create_options,
            description,
            notify_event: object::Opaque::zeroed(),
            state: SpinLock::new(
                Rank::TmResourceManager,
                RmInner {
                    callback: ke::seh::DriverFn::new(None),
                    rm_key: 0,
                    recovered: false,
                    notifications: VecDeque::new(),
                    recovery_enlistments: Vec::new(),
                },
            ),
        },
        |placed| {
            placed.init_event(|r| &r.notify_event, 0, 0);
            Ok(())
        },
    ))?;
    {
        let mut st = rm.tm.state.lock();
        let (inner, witness) = st.split_mut();
        inner.rms.push(object::Weak::new(&rm, witness));
    }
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
    object::create_in_place(object::InitPinned::infallible(
        Transaction {
            guid,
            tm: tm_ref,
            isolation_level,
            isolation_flags,
            done_event: object::Opaque::zeroed(),
            state: SpinLock::new(
                Rank::TmTransaction,
                TxInner {
                    timeout,
                    description,
                    machine: TransactionMachine::new(),
                    enlistments: Vec::new(),
                },
            ),
        },
        |placed| {
            placed.init_event(|t| &t.done_event, 0, 0);
            Ok(())
        },
    ))
}

/// Safe helper for `tm::syscalls::create_enlistment` using an already-captured
/// [`CapturedObjectAttributes`](crate::svc::capture::CapturedObjectAttributes).
#[allow(clippy::too_many_arguments)]
pub(super) fn create_enlistment_handle(
    rm: &object::ObRef<ResourceManager>,
    tx: &object::ObRef<Transaction>,
    desired_access: u32,
    oa: Option<&crate::svc::capture::CapturedObjectAttributes>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key_addr: usize,
    rq: &crate::svc::capture::Requestor<'_>,
) -> Result<handle::PendingHandle, NTSTATUS> {
    let oa_attrs = oa.map_or(0, |a| a.attributes());
    let created_sd = crate::se::assign_created_sd_from_oa(
        oa,
        false,
        &object::EN_TYPE.generic_mapping_copy(),
        rq,
    )?;
    create_enlistment_inner(
        rm,
        tx,
        rq,
        desired_access,
        oa_attrs,
        created_sd,
        create_options,
        notification_mask,
        enlistment_key_addr,
    )
}

pub(super) fn register_tm(tm: &object::ObRef<TransactionManager>) -> Result<(), NTSTATUS> {
    use alloc::collections::btree_map::Entry;
    let mut reg = TM_REGISTRY.lock();
    let (inner, witness) = reg.split_mut();
    match inner.tms.entry(guid_key(&tm.guid)) {
        Entry::Vacant(v) => {
            v.insert(object::Weak::new(tm, witness));
            Ok(())
        }
        Entry::Occupied(_) => Err(STATUS_OBJECT_NAME_COLLISION),
    }
}

pub(super) fn register_rm(rm: &object::ObRef<ResourceManager>) -> Result<(), NTSTATUS> {
    use alloc::collections::btree_map::Entry;
    let parent_tm = guid_key(&rm.tm.guid);
    let mut reg = TM_REGISTRY.lock();
    let (inner, witness) = reg.split_mut();
    match inner.rms.entry(guid_key(&rm.guid)) {
        Entry::Vacant(v) => {
            v.insert((object::Weak::new(rm, witness), parent_tm));
            Ok(())
        }
        Entry::Occupied(_) => Err(STATUS_OBJECT_NAME_COLLISION),
    }
}

pub(super) fn register_tx(tx: &object::ObRef<Transaction>) -> Result<(), NTSTATUS> {
    use alloc::collections::btree_map::Entry;
    let parent_tm = tx.tm.as_ref().map(|t| guid_key(&t.guid));
    let mut reg = TM_REGISTRY.lock();
    let (inner, witness) = reg.split_mut();
    match inner.txs.entry(guid_key(&tx.guid)) {
        Entry::Vacant(v) => {
            v.insert((object::Weak::new(tx, witness), parent_tm));
            Ok(())
        }
        Entry::Occupied(_) => Err(STATUS_OBJECT_NAME_COLLISION),
    }
}

pub(super) fn find_tm_by_guid(guid: &GUID) -> Option<object::ObRef<TransactionManager>> {
    let reg = TM_REGISTRY.lock();
    reg.tms.get(&guid_key(guid)).and_then(|w| {
        // SAFETY: `w` resides in `TM_REGISTRY.tms` and is unlinked in
        // `tm_deleted` under `TM_REGISTRY` before freeing.
        unsafe { w.upgrade(reg.witness()) }
    })
}

pub(super) fn find_rm_by_guid(
    guid: &GUID,
    tm: &object::ObRef<TransactionManager>,
) -> Option<object::ObRef<ResourceManager>> {
    let want_tm = guid_key(&tm.guid);
    let candidate = {
        let reg = TM_REGISTRY.lock();
        let (weak, parent_tm) = reg.rms.get(&guid_key(guid))?;
        if *parent_tm != want_tm {
            return None;
        }
        // SAFETY: `weak` resides in `TM_REGISTRY.rms` and is unlinked in
        // `rm_deleted` under `TM_REGISTRY` before freeing.
        unsafe { weak.upgrade(reg.witness()) }
    };
    candidate.filter(|rm_ref| rm_ref.tm.as_ptr() == tm.as_ptr())
}

pub(super) fn find_tx_by_guid(guid: &GUID) -> Option<object::ObRef<Transaction>> {
    let reg = TM_REGISTRY.lock();
    reg.txs.get(&guid_key(guid)).and_then(|(w, _)| {
        // SAFETY: `w` resides in `TM_REGISTRY.txs` and is unlinked in
        // `tx_deleted` under `TM_REGISTRY` before freeing.
        unsafe { w.upgrade(reg.witness()) }
    })
}

pub(super) fn find_en_by_guid(
    guid: &GUID,
    rm: &object::ObRef<ResourceManager>,
) -> Option<object::ObRef<Enlistment>> {
    let want_rm = guid_key(&rm.guid);
    let candidate = {
        let reg = TM_REGISTRY.lock();
        let (weak, parent_rm) = reg.ens.get(&guid_key(guid))?;
        if *parent_rm != want_rm {
            return None;
        }
        // SAFETY: `weak` resides in `TM_REGISTRY.ens` and is unlinked in
        // `en_deleted` under `TM_REGISTRY` before freeing.
        unsafe { weak.upgrade(reg.witness()) }
    };
    candidate.filter(|en_ref| en_ref.rm.as_ptr() == rm.as_ptr())
}

pub(super) fn enumerate_tx_guids(
    tm_filter: Option<&object::ObRef<TransactionManager>>,
) -> Vec<[u8; 16]> {
    let want_tm = tm_filter.map(|t| guid_key(&t.guid));
    let reg = TM_REGISTRY.lock();
    reg.txs
        .iter()
        .filter(|&(_, &(_, parent_tm))| match want_tm {
            Some(want) => parent_tm == Some(want),
            None => true,
        })
        .map(|(k, _)| *k)
        .collect()
}

pub(super) fn enumerate_tm_guids() -> Vec<[u8; 16]> {
    TM_REGISTRY.lock().tms.keys().copied().collect()
}

pub(super) fn enumerate_rm_guids(tm_body: &object::ObRef<TransactionManager>) -> Vec<[u8; 16]> {
    let want_tm = guid_key(&tm_body.guid);
    let reg = TM_REGISTRY.lock();
    reg.rms
        .iter()
        .filter(|&(_, &(_, parent_tm))| parent_tm == want_tm)
        .map(|(k, _)| *k)
        .collect()
}

pub(super) fn enumerate_en_guids(rm_body: &object::ObRef<ResourceManager>) -> Vec<[u8; 16]> {
    let want_rm = guid_key(&rm_body.guid);
    let reg = TM_REGISTRY.lock();
    reg.ens
        .iter()
        .filter(|&(_, &(_, parent_rm))| parent_rm == want_rm)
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

type GuidKey = [u8; 16];
type RegWeak<T> = object::Weak<T, TmRegistry>;

struct TmRegistry {
    tms: BTreeMap<GuidKey, RegWeak<TransactionManager>>,
    rms: BTreeMap<GuidKey, (RegWeak<ResourceManager>, GuidKey)>,
    txs: BTreeMap<GuidKey, (RegWeak<Transaction>, Option<GuidKey>)>,
    ens: BTreeMap<GuidKey, (RegWeak<Enlistment>, GuidKey)>,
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

/// Global `NotificationEvent` woken when `FREEZERS` becomes empty, initialized
/// once during boot by [`init`] so freezing never allocates from the pool.
static FREEZE_EVENT: nk_ke::BootOnce<object::ObRef<KEVENT>> = nk_ke::BootOnce::new();

/// Initialize KTM's global freeze notification event (initially signaled).
pub fn init() -> Result<(), &'static str> {
    let ev = crate::ob::create_notification_event_ref()
        .ok_or("cannot allocate KTM freeze notification event")?;
    crate::ob::event::signal_event_ref(&ev);
    let _ = FREEZE_EVENT.try_init(ev);
    Ok(())
}

/// Return the global KTM freeze notification event.
fn freeze_event() -> *mut KEVENT {
    FREEZE_EVENT.get().as_ptr()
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
    let proc = crate::ps::process::current_ptr();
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
    if became_empty && let Some(ev) = FREEZE_EVENT.try_get() {
        crate::ob::event::signal_event_ref(ev);
    }
}

/// Block until all active `NtFreezeTransactions` holds have been thawed or
/// expire, returning early if a `UserMode` wait is interrupted.
pub fn wait_until_thawed(mode: crate::svc::capture::PreviousMode) -> NTSTATUS {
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
    // SAFETY: called once during single-threaded early boot before concurrent KTM object creation.
    unsafe {
        object::Kind::<TransactionManager>::new().register(TypeProcedures {
            delete: Some(tm_deleted),
            ..Default::default()
        });
        object::Kind::<ResourceManager>::new().register(TypeProcedures {
            close: Some(rm_closed),
            delete: Some(rm_deleted),
            ..Default::default()
        });
        object::Kind::<Enlistment>::new().register(TypeProcedures {
            delete: Some(en_deleted),
            ..Default::default()
        });
        object::Kind::<Transaction>::new().register(TypeProcedures {
            close: Some(tx_closed),
            delete: Some(tx_deleted),
            ..Default::default()
        });
    }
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
        if reg
            .tms
            .get(&key)
            .is_some_and(|w| w.matches_addr(body.addr()))
        {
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
    let pending: Vec<object::ObRef<Enlistment>> =
        unsafe { core::mem::take(&mut (*rm).state.lock().recovery_enlistments) };
    drop(pending);
}

/// # Safety
/// Called by the object manager when the last reference to a `ResourceManager` drops.
pub unsafe extern "C" fn rm_deleted(body: *mut c_void) {
    let rm = body.cast::<ResourceManager>();
    // SAFETY: `rm` is a live `ResourceManager` being torn down.
    let key = unsafe { guid_key(&(*rm).guid) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg
            .rms
            .get(&key)
            .is_some_and(|(w, _)| w.matches_addr(body.addr()))
        {
            reg.rms.remove(&key);
            if reg.rms.is_empty() {
                reg.rms.clear();
            }
        }
    }
    // SAFETY: `rm` holds an `ObRef<TransactionManager>` until `drop_in_place(rm)` below.
    unsafe {
        (&*rm)
            .tm
            .state
            .lock()
            .rms
            .retain(|w| !w.matches_addr(body.addr()))
    };
    // SAFETY: exclusive ownership at final reference drop; drops `rm.tm`.
    unsafe { core::ptr::drop_in_place(rm) };
}

/// # Safety
/// Called by the object manager when the last reference to a `Transaction` drops.
pub unsafe extern "C" fn tx_deleted(body: *mut c_void) {
    let tx = body.cast::<Transaction>();
    // SAFETY: `tx` is a live `Transaction` being torn down.
    let key = unsafe { guid_key(&(*tx).guid) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg
            .txs
            .get(&key)
            .is_some_and(|(w, _)| w.matches_addr(body.addr()))
        {
            reg.txs.remove(&key);
            if reg.txs.is_empty() {
                reg.txs.clear();
            }
        }
    }
    // SAFETY: exclusive ownership at final reference drop; drops `tx.tm`.
    unsafe { core::ptr::drop_in_place(tx) };
}

/// # Safety
/// Called by the object manager when a handle to a `Transaction` closes.
/// When the last handle closes (`system_handle_count == 1`) while the
/// transaction is still `Phase::Active` (uncommitted), initiates automatic
/// rollback so enlisted Resource Managers never deadlock waiting forever.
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
    let (key, id) = unsafe { (guid_key(&(*en).guid), (*en).id.load(Ordering::Acquire)) };
    {
        let mut reg = TM_REGISTRY.lock();
        if reg
            .ens
            .get(&key)
            .is_some_and(|(w, _)| w.matches_addr(body.addr()))
        {
            reg.ens.remove(&key);
            if reg.ens.is_empty() {
                reg.ens.clear();
            }
        }
    }
    // If this enlistment was still counted in `tm.persisted_pins` (e.g. closed
    // without a successful `Record::Forget`), release the pin now so the WAL
    // cannot be pinned against compaction forever.
    // SAFETY: `en`, `en.tx`, and `en.rm` are live until `drop_in_place(en)` below.
    let pending_dispatch = unsafe {
        if core::mem::replace(&mut (*en).state.lock().persisted, false) {
            let en_ref = &*en;
            let tm = match en_ref.tx.as_ref() {
                Some(tx) => tx
                    .tm
                    .as_ref()
                    .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
                None => en_ref.rm.tm.as_ptr(),
            };
            if !tm.is_null() {
                let _ = (*tm)
                    .persisted_pins
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                        Some(c.saturating_sub(1))
                    });
            }
        }
        if id != 0
            && let Some(tx_ref) = (*en).tx.take()
        {
            // Unlink this enlistment and notify the transaction state machine in
            // one lock hold so an active commit/rollback quorum can never stall
            // waiting for a destroyed enlistment.
            let actions = {
                let mut st = tx_ref.state.lock();
                st.enlistments.retain(|(_, w)| !w.matches_addr(body.addr()));
                st.machine.remove_enlistment(id)
            };
            Some((tx_ref, actions))
        } else {
            None
        }
    };
    // SAFETY: exclusive ownership at final reference drop; drops `en.rm` and remaining fields
    // before any RM notification callback runs.
    unsafe { core::ptr::drop_in_place(en) };
    if let Some((tx_ref, actions)) = pending_dispatch {
        let tx_ptr = tx_ref.as_ptr();
        ke::seh::drop_on_unwind(tx_ref, |_| {
            // SAFETY: `tx_ptr` is pinned by `tx_ref` inside `drop_on_unwind`.
            let _ = unsafe { dispatch_actions(tx_ptr, actions) };
        });
    }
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
/// `tm` is a live persistent `TransactionManager` with an open `log_file`,
/// IRQL is `PASSIVE_LEVEL`, and the caller holds `(*tm).log_lock`.
unsafe fn persist_record_locked(
    tm: *mut TransactionManager,
    log_offset: &mut u64,
    file: &crate::io::file::KernelFile,
    record: &Record,
) -> Result<(), NTSTATUS> {
    // SAFETY: `tm` is live per caller contract.
    if !unsafe { (*tm).state.lock().recovered } {
        return Err(STATUS_TRANSACTIONMANAGER_NOT_ONLINE);
    }
    let frame = log::encode_record(record);
    let off = *log_offset;
    let Some(end) = off.checked_add(frame.len() as u64) else {
        return Err(STATUS_LOG_FULL);
    };
    if end > MAX_LOG_BYTES as u64 {
        return Err(STATUS_LOG_FULL);
    }
    let write_res = match file.write_at(off as i64, &frame) {
        Ok(res) if res.status == STATUS_SUCCESS && res.information == frame.len() => Ok(()),
        Ok(res) if res.status != STATUS_SUCCESS => Err(res.status),
        Ok(_) => Err(STATUS_IO_DEVICE_ERROR),
        Err(_) => Err(STATUS_IO_DEVICE_ERROR),
    };
    write_res?;
    let flush_res = match file.flush() {
        Ok(res) if res.status == STATUS_SUCCESS => Ok(()),
        Ok(res) => Err(res.status),
        Err(_) => Err(STATUS_IO_DEVICE_ERROR),
    };
    flush_res?;
    // Advance `log_offset` only after both write and flush succeeded durably.
    *log_offset = end;
    Ok(())
}

/// Append a checksummed KTM write-ahead log record to `tm`'s backing file at
/// `PASSIVE_LEVEL`, serialized by `tm.log_lock`.
///
/// No-op (`Ok(())`) for null or volatile TMs. For persistent TMs, fails cleanly
/// without advancing `log_offset` if the TM is offline, IRQL is above
/// `PASSIVE_LEVEL`, the log would exceed `MAX_LOG_BYTES`, or write/flush fails.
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
    let Some(file) = (unsafe {
        if (*tm).volatile {
            None
        } else {
            (*tm).log_file.as_ref()
        }
    }) else {
        return Ok(());
    };
    if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
        return Err(STATUS_UNSUCCESSFUL);
    }
    // Serialize WAL appends against concurrent appends and recovery.
    // Wrap `log_lock` in `drop_on_unwind` so an SEH unwind inside the
    // underlying filesystem driver stack releases the lock cleanly.
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let log_guard = unsafe { (*tm).log_lock.lock() };
    ke::seh::drop_on_unwind(log_guard, |log_offset| {
        // SAFETY: `log_lock` is held and `file` is owned by `tm` for its lifetime.
        unsafe { persist_record_locked(tm, log_offset, file, record) }
    })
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
        let en_ref = &*en;
        match en_ref.tx.as_ref() {
            Some(tx) => tx
                .tm
                .as_ref()
                .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
            None => en_ref.rm.tm.as_ptr(),
        }
    };
    if !tm.is_null() {
        // SAFETY: `tm` is live (pinned by `tx`/`rm` reference held by `en`).
        let log_file = unsafe {
            if (*tm).volatile {
                None
            } else {
                (*tm).log_file.as_ref()
            }
        };
        if let Some(h) = log_file {
            if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
                return STATUS_UNSUCCESSFUL;
            }
            // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
            let log_guard = unsafe { (*tm).log_lock.lock() };
            return ke::seh::drop_on_unwind((log_guard, bytes), |(log_offset, bytes)| {
                // SAFETY: `en` is live.
                if unsafe { (*en).state.lock().persisted } {
                    let rec = Record::RecoveryInfo {
                        // SAFETY: `en` is live.
                        en_guid: guid_key(unsafe { &(*en).guid }),
                        recovery_info: bytes.clone(),
                    };
                    // SAFETY: `log_lock` is held.
                    if let Err(st) = unsafe { persist_record_locked(tm, log_offset, h, &rec) } {
                        return st;
                    }
                }
                // SAFETY: `en` is live; updating `recovery_info` under `log_lock`
                // keeps memory and WAL record order identical.
                unsafe { (*en).state.lock().recovery_info = core::mem::take(bytes) };
                STATUS_SUCCESS
            });
        }
    }
    // SAFETY: `en` is live.
    unsafe { (*en).state.lock().recovery_info = bytes };
    STATUS_SUCCESS
}

/// Read and replay `tm`'s persistent disk-backed log file once, restoring
/// `log_offset`, `virtual_clock`, and pending unforgotten enlistments for
/// subsequent `TmRecoverResourceManager` delivery.
///
/// Idempotent once `tm` is already online: repeated recovery or rollforward
/// calls return `STATUS_SUCCESS` without re-reading the log, modifying
/// `log_offset`, or repopulating already-drained `recovered_enlistments`.
///
/// # Safety
/// `tm` is a live `TransactionManager`. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn recover_log(tm: *mut TransactionManager) -> NTSTATUS {
    // SAFETY: `tm` is live per caller contract.
    let Some(file) = (unsafe {
        if (*tm).volatile || (*tm).log_file.is_none() {
            (*tm).state.lock().recovered = true;
            return STATUS_SUCCESS;
        }
        (*tm).log_file.as_ref()
    }) else {
        return STATUS_SUCCESS;
    };
    if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
        return STATUS_UNSUCCESSFUL;
    }
    // Serialize recovery against concurrent recovery/rollforward/appends.
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let log_guard = unsafe { (*tm).log_lock.lock() };
    ke::seh::drop_on_unwind(
        (log_guard, Vec::new(), alloc::vec![0u8; 4096]),
        |(log_offset, data, chunk)| {
            // SAFETY: `tm` is live.
            if unsafe { (*tm).state.lock().recovered } {
                return STATUS_SUCCESS;
            }
            let mut off = 0i64;
            loop {
                match file.read_at(off, chunk) {
                    Ok(res) if res.status == STATUS_SUCCESS && res.information > 0 => {
                        let n = res.information.min(chunk.len());
                        if data.len().saturating_add(n) > MAX_LOG_BYTES {
                            return STATUS_LOG_FULL;
                        }
                        data.extend_from_slice(&chunk[..n]);
                        off += n as i64;
                        if n < chunk.len() {
                            break;
                        }
                    }
                    Ok(res) if res.status == STATUS_END_OF_FILE || res.information == 0 => break,
                    Ok(res) => return res.status,
                    Err(_) => return STATUS_UNSUCCESSFUL,
                }
            }
            let replayed = log::replay(data);
            // Compact a fully drained WAL (zero pending enlistments) back to 0 bytes so
            // long-running persistent TMs do not hit `STATUS_LOG_FULL` across restarts.
            let mut final_offset = replayed.valid_bytes as u64;
            if replayed.pending.is_empty() && replayed.valid_bytes > 0 {
                let eof_bytes = 0i64.to_le_bytes();
                let outcome = log::compact_empty_log(
                    final_offset,
                    || {
                        matches!(
                            file.set_information(20 /* FileEndOfFileInformation */, &eof_bytes),
                            Ok(r) if nt_success(r.status)
                        )
                    },
                    || matches!(file.flush(), Ok(r) if nt_success(r.status)),
                );
                final_offset = outcome.next_offset;
            }
            **log_offset = final_offset;
            // SAFETY: `tm` is live.
            unsafe {
                let _ = (*tm)
                    .virtual_clock
                    .fetch_max(replayed.max_virtual_clock, Ordering::AcqRel);
                let mut st = (*tm).state.lock();
                st.recovered = true;
                st.recovered_enlistments = replayed.pending;
            }
            STATUS_SUCCESS
        },
    )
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
    let Some(h) = (unsafe {
        if (*tm).volatile || *(*tm).log_lock.read() < (MAX_LOG_BYTES / 2) as u64 {
            return;
        }
        (*tm).log_file.as_ref()
    }) else {
        return;
    };
    // SAFETY: `tm` is live and IRQL is `PASSIVE_LEVEL`.
    let log_guard = unsafe { (*tm).log_lock.lock() };
    ke::seh::drop_on_unwind(log_guard, |log_offset| {
        let cur_offset = **log_offset;
        if cur_offset < (MAX_LOG_BYTES / 2) as u64 {
            return;
        }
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
        let eof_bytes = 0i64.to_le_bytes();
        let outcome = log::compact_empty_log(
            cur_offset,
            || {
                matches!(
                    h.set_information(20 /* FileEndOfFileInformation */, &eof_bytes),
                    Ok(r) if nt_success(r.status)
                )
            },
            || matches!(h.flush(), Ok(r) if nt_success(r.status)),
        );
        if outcome.truncated {
            **log_offset = outcome.next_offset;
        }
    });
}

/// Persist a single `Record::Forget` for `en` if it was previously logged to a
/// persistent TM's WAL.
///
/// # Safety
/// `en` is a live `Enlistment`.
unsafe fn forget_enlistment(en: *mut Enlistment) -> NTSTATUS {
    // SAFETY: `en` is live per caller contract.
    unsafe {
        if !(*en).state.lock().persisted {
            return STATUS_SUCCESS;
        }
        let en_ref = &*en;
        let tm = match en_ref.tx.as_ref() {
            Some(tx) => tx
                .tm
                .as_ref()
                .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
            None => en_ref.rm.tm.as_ptr(),
        };
        let Some(h) = (if tm.is_null() || (*tm).volatile {
            None
        } else {
            (*tm).log_file.as_ref()
        }) else {
            (*en).state.lock().persisted = false;
            return STATUS_SUCCESS;
        };
        if ke::irql::current() > ke::irql::PASSIVE_LEVEL {
            return STATUS_UNSUCCESSFUL;
        }
        // Serialize the `persisted` check + WAL Forget write + clear under
        // `log_lock` so a failed Forget never transiently clears `persisted`
        // for a concurrent caller (`NtSetInformationEnlistment` or retry).
        let log_guard = (*tm).log_lock.lock();
        let persisted_cleared = match ke::seh::drop_on_unwind(log_guard, |log_offset| {
            if !(*en).state.lock().persisted {
                Ok(false)
            } else {
                match persist_record_locked(
                    tm,
                    log_offset,
                    h,
                    &Record::Forget {
                        en_guid: guid_key(&(*en).guid),
                    },
                ) {
                    Ok(()) => {
                        (*en).state.lock().persisted = false;
                        Ok(true)
                    }
                    Err(st) => Err(st),
                }
            }
        }) {
            Ok(cleared) => cleared,
            Err(st) => return st,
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
        if (*en).tx.is_none() {
            let removed = {
                let mut st = (&*en).rm.state.lock();
                st.recovery_enlistments
                    .iter()
                    .position(|r| r.as_ptr() == en)
                    .map(|pos| st.recovery_enlistments.swap_remove(pos))
            };
            drop(removed);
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
    let candidates: Vec<object::ObRef<Enlistment>> = {
        // SAFETY: `tx` is live per caller contract.
        let inner = unsafe { (*tx).state.lock() };
        let witness = inner.witness();
        let mut out = Vec::new();
        for (_, w) in &inner.enlistments {
            // SAFETY: `w` resides in `tx.state.enlistments` and is unlinked in
            // `en_deleted` under `tx.state` before freeing.
            if let Some(en_ref) = unsafe { w.upgrade(witness) } {
                out.push(en_ref);
            }
        }
        out
    };
    for en_ref in candidates {
        if (en_ref.notification_mask & needed) == 0 && en_ref.state.lock().persisted {
            // SAFETY: `en_ref` keeps the enlistment live across `forget_enlistment`.
            let _ = unsafe { forget_enlistment(en_ref.as_ptr()) };
        }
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
    let targets: VecDeque<(object::ObRef<Enlistment>, u32)> = {
        // SAFETY: `tx` is live.
        let inner = unsafe { (*tx).state.lock() };
        let witness = inner.witness();
        let mut out = VecDeque::new();
        let _ = out.try_reserve_exact(actions.len());
        for act in actions {
            if let Some((_, weak)) = inner
                .enlistments
                .iter()
                .find(|(id, _)| *id == act.enlistment_id)
                // SAFETY: `weak` resides in `tx.state.enlistments` and is
                // unlinked in `en_deleted` under `tx.state` before freeing.
                && let Some(en_ref) = unsafe { weak.upgrade(witness) }
            {
                out.push_back((en_ref, act.mask));
            }
        }
        out
    };
    // Read TM virtual clock once for this wave.
    // SAFETY: `tx` and `(*tx).tm` are live.
    let vclock = unsafe {
        match (*tx).tm.as_ref() {
            None => 0,
            Some(tm) => tm.virtual_clock.fetch_add(1, Ordering::AcqRel) + 1,
        }
    };
    // Write durable WAL record for prepare/commit/rollback waves BEFORE
    // notifying resource managers so a crash mid-delivery still recovers and a
    // failed WAL write never delivers a non-durable commit.
    let wave_mask = targets.iter().fold(0u32, |acc, (_, m)| acc | *m);
    if persist_wave {
        // SAFETY: `tx` and `(*tx).tm` are live.
        let persist_res = unsafe {
            if let Some(tm_ref) = (*tx).tm.as_ref() {
                let tm = tm_ref.as_ptr();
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
                // `TmRollbackComplete` calls succeed, and signal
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
            ke::seh::drop_on_unwind(targets, |targets| {
                while let Some((en_ptr, subscribed)) = targets.front().map(|(en, _)| {
                    let subscribed = notify_rollback
                        && (en.notification_mask & TRANSACTION_NOTIFY_ROLLBACK) != 0;
                    (en.as_ptr(), subscribed)
                }) {
                    if subscribed {
                        // SAFETY: `en_ptr` is live and pinned by `targets.front()`.
                        unsafe {
                            deliver_enlistment_notification(
                                en_ptr,
                                TRANSACTION_NOTIFY_ROLLBACK,
                                vclock,
                            )
                        };
                    }
                    let _ = targets.pop_front();
                }
            });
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
    ke::seh::drop_on_unwind(targets, |targets| {
        while let Some((en_ptr, mask)) = targets.front().map(|(en, mask)| (en.as_ptr(), *mask)) {
            // Skip delivering stale PrePrepare/Prepare notifications if a
            // concurrent rollback already transitioned `tx` to RollingBack/Aborted.
            let stale_prepare = already_aborted
                && (mask
                    & (nk_tm::state::TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE))
                    != 0;
            if !stale_prepare {
                // SAFETY: `en_ptr` is live and pinned by `targets.front()`.
                unsafe { deliver_enlistment_notification(en_ptr, mask, vclock) };
            }
            let _ = targets.pop_front();
        }
    });
    STATUS_SUCCESS
}

/// Unwinding signature of `PTM_RM_NOTIFICATION` used inside [`rm_notify_trampoline`].
type TmRmNotificationUnwind = unsafe extern "C" fn(
    enlistment_object: *mut Enlistment,
    rm_context: *mut c_void,
    transaction_context: *mut c_void,
    transaction_notification: u32,
    tm_virtual_clock: *mut i64,
    argument_length: u32,
    argument: *mut c_void,
) -> NTSTATUS;

struct RmNotifyArgs {
    callback: usize,
    enlistment: *mut Enlistment,
    rm_context: *mut c_void,
    transaction_context: *mut c_void,
    notification: u32,
    virtual_clock: *mut i64,
    argument_length: u32,
    argument: *mut c_void,
}

/// Trampoline invoked under [`ke::seh::call`] to forward all seven
/// `PTM_RM_NOTIFICATION` arguments (more than `seh::call`'s four register args).
///
/// # Safety
/// `args` points to a live `RmNotifyArgs` whose `callback` is a valid RM
/// notification routine callable with the packaged arguments.
unsafe extern "C" fn rm_notify_trampoline(args: *mut RmNotifyArgs) -> usize {
    // SAFETY: per caller contract; `args` lives on the caller's stack frame
    // across `ke::seh::call` and contains no `Drop` fields.
    unsafe {
        let a = &*args;
        let cb = core::mem::transmute::<usize, TmRmNotificationUnwind>(a.callback);
        cb(
            a.enlistment,
            a.rm_context,
            a.transaction_context,
            a.notification,
            a.virtual_clock,
            a.argument_length,
            a.argument,
        ) as usize
    }
}

/// Invoke a registered RM notification callback through [`ke::seh::call`] so
/// driver SEH exceptions unwind cleanly without skipping NK cleanup.
///
/// # Safety
/// `callback` is a registered `TmRmNotification` address and all pointer
/// arguments are valid for the duration of the callback; no uncovered NK RAII
/// guards or unguarded `Drop` locals may live above the caller's SEH frame.
#[allow(clippy::too_many_arguments)]
unsafe fn invoke_rm_callback(
    callback: usize,
    enlistment: *mut Enlistment,
    rm_context: *mut c_void,
    transaction_context: *mut c_void,
    notification: u32,
    virtual_clock: *mut i64,
    argument_length: u32,
    argument: *mut c_void,
) -> NTSTATUS {
    let mut args = RmNotifyArgs {
        callback,
        enlistment,
        rm_context,
        transaction_context,
        notification,
        virtual_clock,
        argument_length,
        argument,
    };
    // SAFETY: `rm_notify_trampoline` forwards all 7 args to `callback` under
    // `Guard::Nothing`; callers wrap any live `Drop` locals in `drop_on_unwind`.
    unsafe {
        ke::seh::call(
            rm_notify_trampoline as *const () as usize,
            [(&raw mut args).addr(), 0, 0, 0],
            &ke::seh::Guard::Nothing,
        ) as NTSTATUS
    }
}

/// Deliver a single 2PC notification (`mask`) to `en`'s resource manager
/// (either via its registered callback or by queueing on `rm.notifications`).
///
/// # Safety
/// `en` is a live referenced `Enlistment`.
unsafe fn deliver_enlistment_notification(en: *mut Enlistment, mask: u32, vclock: i64) {
    // SAFETY: `en` holds a live reference to `rm`.
    let (rm, en_key) = unsafe {
        (
            (*en).rm.as_ptr(),
            (*en).enlistment_key.load(Ordering::Acquire),
        )
    };
    let (cb, rm_key) = {
        // SAFETY: `rm` is live.
        let mut rm_st = unsafe { (*rm).state.lock() };
        if let Some(cb_addr) = rm_st.callback.addr() {
            (Some(cb_addr), rm_st.rm_key)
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
    if let Some(cb_addr) = cb {
        let mut clk = vclock;
        // SAFETY: RM callback registered via `TmEnableCallbacks`, invoked outside all locks via SEH.
        let _ = unsafe {
            invoke_rm_callback(
                cb_addr,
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
        let Some(tx_ref) = (*en).tx.as_ref().cloned() else {
            // Materialized recovery enlistment (`TmRecoverResourceManager`):
            // no live in-memory transaction state machine to advance; caller
            // will emit `Record::Forget` on completion.
            if !virtual_clock.is_null() {
                let clk = virtual_clock.read_unaligned();
                let _ = (&*en).rm.tm.virtual_clock.fetch_max(clk, Ordering::AcqRel);
            }
            return STATUS_SUCCESS;
        };
        if !virtual_clock.is_null()
            && let Some(tm) = tx_ref.tm.as_ref()
        {
            let clk = virtual_clock.read_unaligned();
            let _ = tm.virtual_clock.fetch_max(clk, Ordering::AcqRel);
        }
        let id = (*en).id.load(Ordering::Acquire);
        let res = {
            let mut st = tx_ref.state.lock();
            f(&mut st.machine, id)
        };
        match res {
            Ok(actions) => {
                let tx_ptr = tx_ref.as_ptr();
                ke::seh::drop_on_unwind(tx_ref, |_| dispatch_actions(tx_ptr, actions))
            }
            Err(e) => tx_err_status(e),
        }
    }
}

// ---- Kernel-mode `Tm*` exports ------------------------------------------

/// Internal helper shared by `TmCreateEnlistment` and `create_enlistment_handle`.
#[allow(clippy::too_many_arguments)]
fn create_enlistment_inner(
    rm: &object::ObRef<ResourceManager>,
    tx: &object::ObRef<Transaction>,
    rq: &crate::svc::capture::Requestor<'_>,
    desired_access: u32,
    attrs: u32,
    created_sd: Option<Vec<u8>>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key_addr: usize,
) -> Result<handle::PendingHandle, NTSTATUS> {
    // Persistent TMs must complete `NtRecoverTransactionManager` before accepting
    // enlistments so WAL appends never overwrite unrecovered log records.
    // SAFETY: `tx.tm` holds a live `TransactionManager` reference when `Some`.
    if !unsafe {
        is_tm_online(
            tx.tm
                .as_ref()
                .map_or(core::ptr::null_mut(), object::ObRef::as_ptr),
        )
    } {
        return Err(STATUS_TRANSACTIONMANAGER_NOT_ONLINE);
    }
    let guid = new_guid();
    let Some(en_ref) = object::create_in_place(object::InitValue(Enlistment {
        guid,
        tx_guid: tx.guid,
        rm: rm.clone(),
        tx: Some(tx.clone()),
        id: AtomicU64::new(0),
        notification_mask,
        create_options,
        enlistment_key: AtomicUsize::new(enlistment_key_addr),
        key_refs: AtomicU32::new(1),
        recovered_outcome: Outcome::Undetermined,
        recovered_vclock: 0,
        state: SpinLock::new(
            Rank::TmEnlistment,
            EnlistmentState {
                persisted: false,
                recovery_info: Vec::new(),
            },
        ),
    })) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let en = en_ref.as_ptr();
    if let Some(ref sd_bytes) = created_sd
        && !crate::ob::security::set_typed(&en_ref, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let tracks_outcome =
        (notification_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK)) != 0;
    // SAFETY: `rm` and `tx` are live (held by `en_ref`).
    let persist_st = unsafe {
        let tm = tx
            .tm
            .as_ref()
            .map_or(core::ptr::null_mut(), object::ObRef::as_ptr);
        if tracks_outcome && !tm.is_null() && !(*tm).volatile && !(*tm).log_file_name.is_empty() {
            (*tm).persisted_pins.fetch_add(1, Ordering::AcqRel);
            match persist_record(
                tm,
                &Record::Enlist {
                    rm_guid: guid_key(&rm.guid),
                    tx_guid: guid_key(&tx.guid),
                    en_guid: guid_key(&guid),
                    notification_mask,
                    recovery_info: Vec::new(),
                },
            ) {
                Ok(()) => {
                    en_ref.state.lock().persisted = true;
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
        return Err(persist_st);
    }
    let enroll_res = {
        let mut st = tx.state.lock();
        let (inner, witness) = st.split_mut();
        match inner.machine.enlist(notification_mask) {
            Ok(en_id) => {
                en_ref.id.store(en_id, Ordering::Release);
                inner
                    .enlistments
                    .push((en_id, object::Weak::new(&en_ref, witness)));
                Ok(())
            }
            Err(e) => Err(e),
        }
    };
    if let Err(e) = enroll_res {
        // SAFETY: forget any persisted WAL Enlist before `en_ref` drops.
        unsafe {
            let _ = forget_enlistment(en);
        }
        return Err(tx_err_status(e));
    }
    let open_res = (|| -> Result<handle::PendingHandle, NTSTATUS> {
        use alloc::collections::btree_map::Entry;
        {
            let parent_rm = guid_key(&rm.guid);
            let mut reg = TM_REGISTRY.lock();
            let (inner, witness) = reg.split_mut();
            match inner.ens.entry(guid_key(&guid)) {
                Entry::Vacant(v) => {
                    v.insert((object::Weak::new(&en_ref, witness), parent_rm));
                }
                Entry::Occupied(_) => return Err(STATUS_OBJECT_NAME_COLLISION),
            }
        }
        let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
        let h_attrs = nk_ob::handles::Attributes {
            inherit: (attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
            protect_from_close: false,
        };
        let access = object::EN_TYPE.resolve_access(desired_access);
        handle::PendingHandle::reserve_typed(&en_ref, access, h_attrs, kernel_handle)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
    })();
    match open_res {
        Ok(h) => {
            drop(en_ref);
            Ok(h)
        }
        Err(st) => {
            // SAFETY: `en` is live while `en_ref` is held.
            let _ = unsafe { forget_enlistment(en) };
            drop(en_ref);
            Err(st)
        }
    }
}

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
    let attrs = if object_attributes.is_null() {
        nk_ntabi::ob::OBJ_KERNEL_HANDLE // default for kernel callers without OA
    } else {
        // SAFETY: kernel-mode OA pointer.
        unsafe { (*object_attributes).Attributes }
    };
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
    // SAFETY: `resource_manager` and `transaction` are live per caller contract,
    // and `access_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let (rm_ref, tx_ref, rq) = unsafe {
        (
            object::ObRef::new_typed(resource_manager),
            object::ObRef::new_typed(transaction),
            crate::svc::capture::Requestor::from_mode(crate::svc::capture::PreviousMode::from_raw(
                access_mode,
            )),
        )
    };
    match create_enlistment_inner(
        &rm_ref,
        &tx_ref,
        &rq,
        desired_access,
        attrs,
        created_sd,
        create_options,
        notification_mask,
        enlistment_key.expose_provenance(),
    )
    .and_then(handle::PendingHandle::publish)
    {
        Ok(h) => {
            // SAFETY: per caller contract.
            unsafe {
                enlistment_handle
                    .write_unaligned(core::ptr::with_exposed_provenance_mut(h.as_usize()));
            }
            STATUS_SUCCESS
        }
        Err(st) => st,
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
    st.callback = ke::seh::DriverFn::new(callback_routine);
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
    // SAFETY: `rm` is a live `ResourceManager` per caller contract; take a
    // counted `ObRef` so `rm_ref.tm` and `rm_ref.state` are accessed safely.
    let rm_ref = unsafe { object::ObRef::new_typed(rm) };
    // Persistent TMs must recover their log before RMs can recover against them.
    // SAFETY: `rm_ref.tm` is a live `TransactionManager`.
    if !unsafe { is_tm_online(rm_ref.tm.as_ptr()) } {
        return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
    }
    // Drain any pending recovered enlistments for this RM from its parent TM's
    // replayed on-disk log before acquiring `rm.state`, pinning `persisted_pins`
    // while still holding `tm.state` so `maybe_compact_log` cannot truncate the
    // WAL between draining and each enlistment's `TmCommitComplete`/`TmRollbackComplete`.
    let recovered: VecDeque<RecoveredEnlistment> = {
        let my_guid = guid_key(&rm_ref.guid);
        let mut tm_st = rm_ref.tm.state.lock();
        let mut mine = VecDeque::new();
        let mut keep = Vec::new();
        for entry in core::mem::take(&mut tm_st.recovered_enlistments) {
            if entry.rm_guid == my_guid {
                mine.push_back(entry);
            } else {
                keep.push(entry);
            }
        }
        tm_st.recovered_enlistments = keep;
        if !mine.is_empty() {
            rm_ref
                .tm
                .persisted_pins
                .fetch_add(mine.len(), Ordering::AcqRel);
        }
        mine
    };
    struct RestorePending {
        tm: object::ObRef<TransactionManager>,
        entries: VecDeque<RecoveredEnlistment>,
    }
    impl Drop for RestorePending {
        fn drop(&mut self) {
            if self.entries.is_empty() {
                return;
            }
            let restored = self.entries.len();
            let mut tm_st = self.tm.state.lock();
            tm_st.recovered_enlistments.extend(self.entries.drain(..));
            // Balance `persisted_pins` while still holding `tm.state` so
            // `maybe_compact_log` never observes both empty pending records
            // and zero pins.
            let _ = self
                .tm
                .persisted_pins
                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(restored))
                });
        }
    }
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
    let materialize = |rm_ref: &object::ObRef<ResourceManager>,
                       entry: &RecoveredEnlistment|
     -> Result<object::ObRef<Enlistment>, NTSTATUS> {
        let g = guid_from_bytes(&entry.en_guid);
        let txg = guid_from_bytes(&entry.tx_guid);
        let en_ref = object::create_in_place(object::InitValue(Enlistment {
            guid: g,
            tx_guid: txg,
            rm: rm_ref.clone(),
            tx: None,
            id: AtomicU64::new(0),
            notification_mask: entry.notification_mask,
            create_options: 0,
            enlistment_key: AtomicUsize::new(0),
            key_refs: AtomicU32::new(1),
            recovered_outcome: entry.outcome,
            recovered_vclock: entry.virtual_clock,
            state: SpinLock::new(
                Rank::TmEnlistment,
                EnlistmentState {
                    persisted: false,
                    recovery_info: entry.recovery_info.clone(),
                },
            ),
        }))
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        // Assign default SD before publishing in `TM_REGISTRY.ens`; fail closed
        // on pool exhaustion instead of exposing an unlabeled enlistment.
        // SAFETY: `en_ref` is a fresh live `EN_TYPE` object.
        if !unsafe { crate::se::assign_default_sd(en_ref.as_ptr().cast(), false) } {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let parent_rm = guid_key(&rm_ref.guid);
        {
            use alloc::collections::btree_map::Entry;
            let mut reg = TM_REGISTRY.lock();
            let (inner, witness) = reg.split_mut();
            match inner.ens.entry(entry.en_guid) {
                Entry::Vacant(v) => {
                    v.insert((object::Weak::new(&en_ref, witness), parent_rm));
                }
                Entry::Occupied(_) => {
                    drop(reg);
                    drop(en_ref);
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
            }
        }
        // Only transfer the WAL `persisted_pins` ownership onto `en_ref` once
        // publication has succeeded; earlier failures leave the entry in
        // `RestorePending` so its drop releases the pin exactly once.
        en_ref.state.lock().persisted = true;
        en_ref
            .rm
            .state
            .lock()
            .recovery_enlistments
            .push(en_ref.clone_ref());
        Ok(en_ref)
    };
    let (cb, rm_key) = {
        let st = rm_ref.state.lock();
        if let Some(cb_addr) = st.callback.addr() {
            (Some(cb_addr), st.rm_key)
        } else {
            (None, 0)
        }
    };
    let pending = RestorePending {
        tm: rm_ref.tm.clone(),
        entries: recovered,
    };
    if let Some(cb_addr) = cb {
        ke::seh::drop_on_unwind(
            (
                rm_ref,
                pending,
                None::<object::ObRef<Enlistment>>,
                None::<Vec<u8>>,
            ),
            |(rm_ref, pending, active_en, active_arg)| {
                while let Some(entry) = pending.entries.front() {
                    let en_ref = match materialize(rm_ref, entry) {
                        Ok(en) => en,
                        Err(st) => return st,
                    };
                    // Pop immediately once materialized: `en_ref` now owns its
                    // WAL pin and `rm.recovery_enlistments` entry.
                    let Some(entry) = pending.entries.pop_front() else {
                        break;
                    };
                    let mask = match entry.outcome {
                        Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                        Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
                    };
                    let mut clk = entry.virtual_clock;
                    *active_arg = Some(entry.recovery_info);
                    let (arg_len, arg_ptr) = match active_arg.as_mut() {
                        Some(buf) if !buf.is_empty() => (buf.len() as u32, buf.as_mut_ptr().cast()),
                        _ => (0, core::ptr::null_mut()),
                    };
                    // Keep our temporary reference alive inside `drop_on_unwind`
                    // across `cb` so synchronous `TmCommitComplete`/`TmRollbackComplete`
                    // releasing the RM's ownership reference cannot free `en` before
                    // `cb` returns, and an unwinding callback still releases the ref.
                    let en_ptr = en_ref.as_ptr();
                    *active_en = Some(en_ref);
                    // SAFETY: invoke registered RM callback outside all locks via SEH.
                    // Do NOT log `Record::Forget` here: only `TmCommitComplete` /
                    // `TmRollbackComplete` / `TmReadOnlyEnlistment` forgets a recovered
                    // enlistment, preserving durability if the RM completes asynchronously
                    // (`STATUS_PENDING`) or crashes before finishing recovery.
                    let _ = unsafe {
                        invoke_rm_callback(
                            cb_addr,
                            en_ptr,
                            core::ptr::with_exposed_provenance_mut(rm_key),
                            core::ptr::null_mut(),
                            mask,
                            &raw mut clk,
                            arg_len,
                            arg_ptr,
                        )
                    };
                    *active_en = None;
                    *active_arg = None;
                }
                rm_ref.state.lock().recovered = true;
                let mut clk = 0i64;
                // SAFETY: invoke registered RM callback outside all locks via SEH.
                let _ = unsafe {
                    invoke_rm_callback(
                        cb_addr,
                        core::ptr::null_mut(),
                        core::ptr::with_exposed_provenance_mut(rm_key),
                        core::ptr::null_mut(),
                        TRANSACTION_NOTIFY_LAST_RECOVER,
                        &raw mut clk,
                        0,
                        core::ptr::null_mut(),
                    )
                };
                STATUS_SUCCESS
            },
        )
    } else {
        // Polling RM: materialize recovery enlistments so the RM can open them
        // via `NtOpenEnlistment` and complete them via `NtCommitComplete` /
        // `NtRollbackComplete`. Never log `Record::Forget` until completion.
        let mut pending = pending;
        let mut delivered = Vec::new();
        let mut first_err: Option<NTSTATUS> = None;
        while let Some(entry) = pending.entries.front() {
            match materialize(&rm_ref, entry) {
                Ok(_en) => {
                    if let Some(entry) = pending.entries.pop_front() {
                        let mask = match entry.outcome {
                            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                            Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
                        };
                        delivered.push(QueuedNotification {
                            transaction_key: 0,
                            notification: mask,
                            virtual_clock: entry.virtual_clock,
                            argument: entry.recovery_info,
                        });
                    }
                }
                Err(st) => {
                    first_err = Some(st);
                    break;
                }
            }
        }
        // Restore any unmaterialized entries and balance WAL pins before returning.
        drop(pending);
        let notify = !delivered.is_empty() || first_err.is_none();
        {
            let mut st = rm_ref.state.lock();
            st.notifications.extend(delivered);
            if first_err.is_none() {
                st.recovered = true;
                st.notifications.push_back(QueuedNotification {
                    transaction_key: 0,
                    notification: TRANSACTION_NOTIFY_LAST_RECOVER,
                    virtual_clock: 0,
                    argument: Vec::new(),
                });
            }
        }
        if notify {
            // SAFETY: signal RM notification event for polling callers.
            unsafe { ke::wait::KeSetEvent(rm_ref.notify_event.as_ptr(), 0, 0) };
        }
        first_err.unwrap_or(STATUS_SUCCESS)
    }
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
        let Some(tx) = (*en).tx.as_ref() else {
            // WAL-recovered enlistment with no live `Transaction`: deliver the
            // persisted outcome directly.
            let mask = match (*en).recovered_outcome {
                Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
            };
            deliver_enlistment_notification(en, mask, (*en).recovered_vclock);
            return STATUS_SUCCESS;
        };
        let outcome = tx.state.lock().machine.outcome();
        let mask = match outcome {
            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
            Outcome::Aborted => TRANSACTION_NOTIFY_ROLLBACK,
            Outcome::Undetermined => return STATUS_SUCCESS,
        };
        let act = NotifyAction {
            enlistment_id: (*en).id.load(Ordering::Acquire),
            mask,
        };
        let _ = dispatch_actions_inner(tx.as_ptr(), alloc::vec![act], false);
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
