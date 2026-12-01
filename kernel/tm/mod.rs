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
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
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
    enlistment_object: *mut c_void,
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
    pub log_file_name: Vec<u16>,
    pub log_lock: crate::ex::pushlock::PushLock<()>,
    pub state: SpinLock<TmInner>,
}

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
    pub notify_event: KEVENT,
    pub state: SpinLock<RmInner>,
}

pub struct RmInner {
    pub callback: Option<TmRmNotification>,
    pub rm_key: usize,
    pub recovered: bool,
    pub notifications: VecDeque<QueuedNotification>,
}

/// Body of a `TX_TYPE` (`\ObjectTypes\TmTx`) object.
#[repr(C)]
pub struct Transaction {
    pub guid: GUID,
    pub tm: *mut TransactionManager,
    pub isolation_level: u32,
    pub isolation_flags: u32,
    pub done_event: KEVENT,
    pub state: SpinLock<TxInner>,
}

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
    pub rm: *mut ResourceManager,
    pub tx: *mut Transaction,
    pub id: u64,
    pub notification_mask: u32,
    pub create_options: u32,
    pub enlistment_key: AtomicUsize,
    pub key_refs: AtomicU32,
    pub persisted: AtomicBool,
    pub recovery_info: SpinLock<Vec<u8>>,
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
/// Never held simultaneously with any per-object `SpinLock` (all share `Rank::FsContexts`).
static TM_REGISTRY: SpinLock<TmRegistry> = SpinLock::new(Rank::FsContexts, TmRegistry::new());

/// Per-thread current transaction table (`ETHREAD` addr -> `Transaction` addr)
/// used by `TmCurrentTransaction`.
static CURRENT_TX: SpinLock<BTreeMap<usize, usize>> =
    SpinLock::new(Rank::FsContexts, BTreeMap::new());

/// Global freeze depth for `NtFreezeTransactions` / `NtThawTransactions`.
static FREEZE_COUNT: AtomicU32 = AtomicU32::new(0);
/// Permanently allocated `NotificationEvent` woken when `FREEZE_COUNT` drops to 0.
static FREEZE_EVENT: AtomicPtr<KEVENT> = AtomicPtr::new(core::ptr::null_mut());

/// Lazily allocate and initialize the global KTM freeze notification event.
fn freeze_event() -> *mut KEVENT {
    let cur = FREEZE_EVENT.load(Ordering::Acquire);
    if !cur.is_null() {
        return cur;
    }
    // SAFETY: `KEVENT` is POD and initialized via `KeInitializeEvent` before publishing.
    let ev = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(unsafe {
        core::mem::zeroed::<KEVENT>()
    }));
    // SAFETY: freshly allocated `KEVENT`, `NotificationEvent` (0), initially signaled (1).
    unsafe { ke::wait::KeInitializeEvent(ev, 0, 1) };
    match FREEZE_EVENT.compare_exchange(
        core::ptr::null_mut(),
        ev,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => ev,
        Err(existing) => {
            // SAFETY: we lost the init race; nobody saw `ev`.
            drop(unsafe { alloc::boxed::Box::from_raw(ev) });
            existing
        }
    }
}

/// Increment freeze depth and unsignal the freeze gate so concurrent commits wait.
pub fn freeze_transactions() {
    let ev = freeze_event();
    FREEZE_COUNT.fetch_add(1, Ordering::SeqCst);
    // SAFETY: `ev` is a permanently live `NotificationEvent`.
    unsafe { ke::wait::KeResetEvent(ev) };
    if FREEZE_COUNT.load(Ordering::SeqCst) == 0 {
        // SAFETY: thaw raced right before our reset; re-signal to prevent lost wakeup.
        unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
    }
}

/// Decrement freeze depth, waking blocked commits when depth reaches zero.
/// Returns `STATUS_NOT_LOCKED` if transactions are not currently frozen.
pub fn thaw_transactions() -> NTSTATUS {
    loop {
        let cur = FREEZE_COUNT.load(Ordering::SeqCst);
        if cur == 0 {
            return STATUS_NOT_LOCKED;
        }
        if FREEZE_COUNT
            .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            if cur == 1 {
                let ev = freeze_event();
                // SAFETY: `ev` is a permanently live `NotificationEvent`.
                unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
            }
            return STATUS_SUCCESS;
        }
    }
}

/// Block until all active `NtFreezeTransactions` holds have been thawed,
/// returning early if a `UserMode` wait is interrupted (e.g. thread termination).
pub fn wait_until_thawed(mode: i8) -> NTSTATUS {
    loop {
        if FREEZE_COUNT.load(Ordering::SeqCst) == 0 {
            return STATUS_SUCCESS;
        }
        let ev = freeze_event();
        // SAFETY: `ev` is a permanently live `NotificationEvent`.
        unsafe { ke::wait::KeResetEvent(ev) };
        if FREEZE_COUNT.load(Ordering::SeqCst) == 0 {
            // SAFETY: thaw raced right before reset; restore signaled state.
            unsafe { ke::wait::KeSetEvent(ev, 0, 0) };
            return STATUS_SUCCESS;
        }
        // SAFETY: wait on the freeze gate until `thaw_transactions` sets `ev`.
        let wst = unsafe { ke::wait::wait_as(Some(ev.cast()), None, mode, false) };
        if wst != 0 {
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
    // SAFETY: `tm` is live.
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
        ..crate::io::file::OpenRequest::new(&path)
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
    // SAFETY: `tm` is live.
    unsafe {
        (*tm)
            .log_offset
            .store(replayed.valid_bytes as u64, Ordering::Release);
        let _ = (*tm)
            .virtual_clock
            .fetch_max(replayed.max_virtual_clock, Ordering::AcqRel);
        let mut st = (*tm).state.lock();
        st.recovered = true;
        st.recovered_enlistments = replayed.pending;
    }
    STATUS_SUCCESS
}

/// Persist a single `Record::Forget` for `en` if it was previously logged to a
/// persistent TM's WAL.
///
/// # Safety
/// `en` is a live `Enlistment`.
unsafe fn forget_enlistment(en: *mut Enlistment) -> NTSTATUS {
    // SAFETY: `en` is live per caller contract.
    unsafe {
        if !(*en).persisted.swap(false, Ordering::AcqRel) {
            return STATUS_SUCCESS;
        }
        if (*en).tx.is_null() {
            return STATUS_SUCCESS;
        }
        match persist_record(
            (*(*en).tx).tm,
            &Record::Forget {
                en_guid: guid_key(&(*en).guid),
            },
        ) {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => {
                (*en).persisted.store(true, Ordering::Release);
                st
            }
        }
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
            unsafe { ke::wait::KeSetEvent(&raw mut (*tx).done_event, 0, 0) };
        }
        return STATUS_SUCCESS;
    }
    // Resolve enlistment pointers and take temporary OB references under `tx.state`.
    let targets: Vec<(*mut Enlistment, u32)> = {
        // SAFETY: `tx` is live.
        let inner = unsafe { (*tx).state.lock() };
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
            if wave_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_PREPARE) != 0 {
                // SAFETY: `tx` is live; abort before any RM receives Commit so
                // synchronous waiters see `Outcome::Aborted` instead of stalling.
                unsafe {
                    (*tx).state.lock().machine.fail_durability();
                    ke::wait::KeSetEvent(&raw mut (*tx).done_event, 0, 0);
                }
            }
            for (en, _) in targets {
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
    let finished = unsafe { (*tx).state.lock().machine.is_finished() };
    if finished {
        // SAFETY: `done_event` lives in `tx`.
        unsafe { ke::wait::KeSetEvent(&raw mut (*tx).done_event, 0, 0) };
    }
    for (en, mask) in targets {
        // SAFETY: we hold a temporary OB reference to `en`, which holds a ref to `rm`.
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
                    en.cast(),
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
            unsafe { ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0) };
        }
        // SAFETY: drop temporary OB reference taken above.
        unsafe { object::dereference(en.cast()) };
    }
    STATUS_SUCCESS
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
            return STATUS_TRANSACTION_INVALID_STATE;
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
    _access_mode: i8,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    resource_manager: *mut c_void,
    transaction: *mut c_void,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: *mut c_void,
) -> NTSTATUS {
    if enlistment_handle.is_null() || resource_manager.is_null() || transaction.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager.cast::<ResourceManager>();
    let tx = transaction.cast::<Transaction>();
    // Persistent TMs must complete `NtRecoverTransactionManager` before accepting
    // enlistments so WAL appends never overwrite unrecovered log records.
    // SAFETY: `tx` is live per caller contract.
    if !unsafe { is_tm_online((*tx).tm) } {
        return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
    }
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
            rm,
            tx,
            id: 0,
            notification_mask,
            create_options,
            enlistment_key: AtomicUsize::new(enlistment_key.expose_provenance()),
            key_refs: AtomicU32::new(1),
            persisted: AtomicBool::new(false),
            recovery_info: SpinLock::new(Rank::FsContexts, Vec::new()),
        });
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
        // SAFETY: not enrolled in `tx`; clear `(*en).tx` before dropping so
        // `en_deleted` only releases `rm`, and release `tx` explicitly.
        unsafe {
            (*en).tx = core::ptr::null_mut();
            object::dereference(tx.cast());
            object::dereference(body);
        }
        return tx_err_status(e);
    }
    TM_REGISTRY.lock().ens.insert(guid_key(&guid), body.addr());
    // Persist enlistment creation on non-volatile TMs outside all spinlocks,
    // but only when the enlistment subscribes to Commit or Rollback outcomes
    // (otherwise it can never call CommitComplete/RollbackComplete to forget).
    let tracks_outcome =
        (notification_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK)) != 0;
    // SAFETY: `rm` and `tx` are live (held by `en`'s OB references).
    let persist_st = unsafe {
        let tm = (*tx).tm;
        if tracks_outcome && !tm.is_null() && !(*tm).volatile && !(*tm).log_file_name.is_empty() {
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
                Err(st) => st,
            }
        } else {
            STATUS_SUCCESS
        }
    };
    if !nt_success(persist_st) {
        // SAFETY: release creation reference; triggers `en_deleted`.
        unsafe { object::dereference(body) };
        return persist_st;
    }
    let attrs = if object_attributes.is_null() {
        0x200u32 // OBJ_KERNEL_HANDLE default for kernel callers
    } else {
        // SAFETY: kernel-mode OA pointer.
        unsafe { (*object_attributes).Attributes }
    };
    let kernel_handle = (attrs & 0x200) != 0;
    let h_attrs = nk_ob::handles::Attributes {
        inherit: (attrs & 0x2) != 0,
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
    resource_manager: *mut c_void,
    callback_routine: Option<TmRmNotification>,
    rm_key: *mut c_void,
) -> NTSTATUS {
    if resource_manager.is_null() || callback_routine.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager.cast::<ResourceManager>();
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
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| {
            m.pre_prepare_complete(id)
        })
    }
}

/// [`TmPrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmpreparecomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmPrepareComplete(
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| {
            m.prepare_complete(id)
        })
    }
}

/// [`TmCommitComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcommitcomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmCommitComplete(
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe {
        advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| {
            m.commit_complete(id)
        })
    };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment.cast()) };
    }
    st
}

/// [`TmRollbackComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackcomplete).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmRollbackComplete(
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe {
        advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| {
            m.rollback_complete(id)
        })
    };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment.cast()) };
    }
    st
}

/// [`TmRollbackEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackenlistment).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmRollbackEnlistment(
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st = unsafe {
        advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| {
            m.rollback_enlistment(id)
        })
    };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // Initiating RM has exited the 2PC protocol (it will not receive a
        // subsequent `TRANSACTION_NOTIFY_ROLLBACK` or call `TmRollbackComplete`).
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment.cast()) };
    }
    st
}

/// [`TmReadOnlyEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreadonlyenlistment).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub unsafe extern "C" fn TmReadOnlyEnlistment(
    enlistment: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    let st =
        unsafe { advance_enlistment(enlistment.cast(), tm_virtual_clock, |m, id| m.read_only(id)) };
    if st == STATUS_SUCCESS && !enlistment.is_null() {
        // Read-only RM leaves the 2PC protocol cleanly and must not reappear
        // as pending on subsequent crash recovery.
        // SAFETY: `enlistment` is live per caller contract.
        return unsafe { forget_enlistment(enlistment.cast()) };
    }
    st
}

/// [`TmRecoverResourceManager`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrecoverresourcemanager):
/// complete RM recovery and deliver `TRANSACTION_NOTIFY_LAST_RECOVER`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub unsafe extern "C" fn TmRecoverResourceManager(resource_manager: *mut c_void) -> NTSTATUS {
    if resource_manager.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let rm = resource_manager.cast::<ResourceManager>();
    // Persistent TMs must recover their log before RMs can recover against them.
    // SAFETY: `rm` is a live `ResourceManager` holding a reference to `(*rm).tm`.
    if !unsafe { is_tm_online((*rm).tm) } {
        return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
    }
    // Drain any pending recovered enlistments for this RM from its parent TM's
    // replayed on-disk log before acquiring `rm.state`.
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
            mine
        }
    };
    let (cb, rm_key) = {
        // SAFETY: per caller contract.
        let mut st = unsafe { (*rm).state.lock() };
        st.recovered = true;
        if let Some(cb) = st.callback {
            (Some(cb), st.rm_key)
        } else {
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
            // SAFETY: invoke registered RM callback outside all locks.
            let _ = unsafe {
                cb(
                    core::ptr::null_mut(),
                    core::ptr::with_exposed_provenance_mut(rm_key),
                    core::ptr::null_mut(),
                    mask,
                    &raw mut clk,
                    arg_len,
                    arg_ptr,
                )
            };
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
        // SAFETY: signal RM notification event for polling callers.
        unsafe { ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0) };
    }
    STATUS_SUCCESS
}

/// [`TmReferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `key` is writable.
pub unsafe extern "C" fn TmReferenceEnlistmentKey(
    enlistment: *mut c_void,
    key: *mut *mut c_void,
) -> NTSTATUS {
    if enlistment.is_null() || key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment.cast::<Enlistment>();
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
    enlistment: *mut c_void,
    last_reference: *mut u8,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment.cast::<Enlistment>();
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
    enlistment: *mut c_void,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let en = enlistment.cast::<Enlistment>();
    // SAFETY: per caller contract.
    unsafe {
        let tx = (*en).tx;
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
pub unsafe extern "C" fn TmGetTransactionId(transaction: *mut c_void, transaction_id: *mut GUID) {
    if transaction.is_null() || transaction_id.is_null() {
        return;
    }
    let tx = transaction.cast::<Transaction>();
    // SAFETY: per caller contract.
    unsafe { transaction_id.write_unaligned((*tx).guid) };
}

/// [`TmIsTransactionActive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmistransactionactive).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object.
pub unsafe extern "C" fn TmIsTransactionActive(transaction: *mut c_void) -> u8 {
    if transaction.is_null() {
        return 0;
    }
    let tx = transaction.cast::<Transaction>();
    // SAFETY: per caller contract.
    u8::from(unsafe { (*tx).state.lock().machine.is_active() })
}

/// [`TmIsKTMCommitCoordinator`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmisktmcommitcoordinator):
/// NK's KTM is always the commit coordinator for local transactions.
pub extern "C" fn TmIsKTMCommitCoordinator(transaction: *mut c_void) -> u8 {
    u8::from(!transaction.is_null())
}

/// [`TmCurrentTransaction`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcurrenttransaction):
/// return the current thread's active transaction object, or null if none.
pub extern "C" fn TmCurrentTransaction() -> *mut c_void {
    let tid = crate::ps::KeGetCurrentThread().addr();
    CURRENT_TX.lock().get(&tid).copied().map_or(
        core::ptr::null_mut(),
        core::ptr::with_exposed_provenance_mut,
    )
}
