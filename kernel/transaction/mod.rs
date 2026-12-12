//! Kernel Transaction Manager (KTM): real Transaction Manager (`TmTm`),
//! Resource Manager (`TmRm`), Transaction (`TmTx`), and Enlistment (`TmEn`)
//! kernel objects, 2-Phase Commit (2PC) coordinator built on `nk_transaction::state`,
//! and all `Tm*` kernel exports.

#![allow(non_snake_case)]

pub(crate) mod clfs;
pub(crate) mod syscalls;

use crate::kcore::seh::Reg;
use crate::kcore::{self, Rank, SpinLock};
use crate::object::{handle, object};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use nk_ntabi::clfs::{CLFS_CONTEXT_MODE, CLFS_LSN};
use nk_ntabi::etw::GUID;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_transaction::log::{self, Record, RecoveredEnlistment};
use nk_transaction::state::{
    NotifyAction, Outcome, TRANSACTION_NOTIFY_COMMIT, TRANSACTION_NOTIFY_LAST_RECOVER,
    TRANSACTION_NOTIFY_PREPARE, TRANSACTION_NOTIFY_ROLLBACK, TransactionMachine, TxError,
};

/// `PTM_RM_NOTIFICATION` callback registered by [`TmEnableCallbacks`].
pub(crate) type TmRmNotification = unsafe extern "C" fn(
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
pub(crate) struct QueuedNotification {
    pub transaction_key: usize,
    pub notification: u32,
    pub virtual_clock: i64,
    pub argument: Vec<u8>,
}

/// `STATUS_LOG_START_OF_LOG` (`0xC01A_001B`, `ntstatus.h`).
const STATUS_LOG_START_OF_LOG: NTSTATUS = 0xC01A_001Bu32.cast_signed();

/// Invoke a dynamically resolved `clfs.sys` routine returning `NTSTATUS`
/// through [`kcore::seh::call`] under an explicit SEH [`kcore::seh::Guard`].
fn call_clfs_status_guarded(
    routine: usize,
    args: impl kcore::seh::CallArgs,
    guard: &kcore::seh::Guard,
) -> NTSTATUS {
    // SAFETY: `routine` is a resolved, module-pinned `clfs.sys` export invoked
    // with ABI-checked register arguments under `guard`.
    let raw = unsafe { kcore::seh::call(routine, args, guard) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "CLFS routines return a 32-bit NTSTATUS in the low 32 bits of the return register"
    )]
    {
        raw as NTSTATUS
    }
}

/// Invoke a dynamically resolved `clfs.sys` routine returning `NTSTATUS`
/// through [`kcore::seh::call`].
///
/// Callers must ensure no uncovered Rust `Drop` locals or NK RAII guards live
/// above the caller's SEH unwind frame.
pub(super) fn call_clfs_status(routine: usize, args: impl kcore::seh::CallArgs) -> NTSTATUS {
    call_clfs_status_guarded(routine, args, &kcore::seh::Guard::Nothing)
}

/// Invoke a `clfs.sys` teardown routine behind a non-unwinding `Guard::Base`
/// barrier so `Drop` / `tm_deleted` / `object::delete` cleanup can never be
/// skipped by an SEH unwind from `clfs.sys`.
#[cfg_attr(feature = "unwind_audit", inline(never))]
pub(super) fn call_clfs_status_base(routine: usize, args: impl kcore::seh::CallArgs) -> NTSTATUS {
    call_clfs_status_guarded(
        routine,
        args,
        &kcore::seh::Guard::Base(kcore::seh::Unhandled::KernelMode),
    )
}

/// Invoke `clfs.sys!ClfsReadLogRecord`, copying the returned marshalling-area
/// record buffer into an owned `Vec<u8>` before returning.
pub(super) fn clfs_read_first(
    routine: usize,
    marshal: usize,
    first_lsn: &mut CLFS_LSN,
    context_mode: CLFS_CONTEXT_MODE,
    read_ctx_out: &mut usize,
) -> Result<Option<(u8, Vec<u8>)>, NTSTATUS> {
    let mut buf_ptr: *mut c_void = core::ptr::null_mut();
    let mut buf_len: u32 = 0;
    let mut rec_type: u8 = 0;
    let mut undo_next = CLFS_LSN::NULL;
    let mut prev = CLFS_LSN::NULL;
    let st = call_clfs_status(
        routine,
        [
            marshal,
            core::ptr::from_mut(first_lsn).to_reg(),
            context_mode as usize,
            core::ptr::from_mut(&mut buf_ptr).to_reg(),
            core::ptr::from_mut(&mut buf_len).to_reg(),
            core::ptr::from_mut(&mut rec_type).to_reg(),
            core::ptr::from_mut(&mut undo_next).to_reg(),
            core::ptr::from_mut(&mut prev).to_reg(),
            core::ptr::from_mut(read_ctx_out).to_reg(),
        ],
    );
    if st == STATUS_END_OF_FILE || st == STATUS_NO_MORE_ENTRIES || st == STATUS_LOG_START_OF_LOG {
        return Ok(None);
    }
    if !nt_success(st) {
        return Err(st);
    }
    let len = buf_len as usize;
    if buf_ptr.is_null() || len == 0 {
        return Ok(Some((rec_type, Vec::new())));
    }
    if len > MAX_LOG_BYTES {
        return Err(STATUS_LOG_FULL);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    data.resize(len, 0);
    // SAFETY: `ClfsReadLogRecord` returned a valid marshalling read buffer of `len` bytes
    // disjoint from our freshly allocated `data` buffer.
    unsafe { core::ptr::copy_nonoverlapping(buf_ptr.cast::<u8>(), data.as_mut_ptr(), len) };
    Ok(Some((rec_type, data)))
}

/// Invoke `clfs.sys!ClfsReadNextLogRecord`, copying the returned record buffer
/// into an owned `Vec<u8>` before returning.
pub(super) fn clfs_read_next(
    routine: usize,
    read_ctx: usize,
    record_type: &mut u8,
    record_lsn: &mut CLFS_LSN,
) -> Result<Option<Vec<u8>>, NTSTATUS> {
    let mut buf_ptr: *mut c_void = core::ptr::null_mut();
    let mut buf_len: u32 = 0;
    let mut undo_next = CLFS_LSN::NULL;
    let mut prev = CLFS_LSN::NULL;
    let st = call_clfs_status(
        routine,
        [
            read_ctx,
            core::ptr::from_mut(&mut buf_ptr).to_reg(),
            core::ptr::from_mut(&mut buf_len).to_reg(),
            core::ptr::from_mut(record_type).to_reg(),
            0,
            core::ptr::from_mut(&mut undo_next).to_reg(),
            core::ptr::from_mut(&mut prev).to_reg(),
            core::ptr::from_mut(record_lsn).to_reg(),
        ],
    );
    if st == STATUS_END_OF_FILE || st == STATUS_NO_MORE_ENTRIES || st == STATUS_LOG_START_OF_LOG {
        return Ok(None);
    }
    if !nt_success(st) {
        return Err(st);
    }
    let len = buf_len as usize;
    if buf_ptr.is_null() || len == 0 {
        return Ok(Some(Vec::new()));
    }
    if len > MAX_LOG_BYTES {
        return Err(STATUS_LOG_FULL);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    data.resize(len, 0);
    // SAFETY: `ClfsReadNextLogRecord` returned a valid marshalling read buffer of `len` bytes
    // disjoint from our freshly allocated `data` buffer.
    unsafe { core::ptr::copy_nonoverlapping(buf_ptr.cast::<u8>(), data.as_mut_ptr(), len) };
    Ok(Some(data))
}

/// Backing persistent WAL storage for a [`TransactionManager`].
pub(super) enum TmLogBackend {
    None,
    Direct(crate::io::file::KernelFile),
    Clfs(alloc::boxed::Box<clfs::ClfsLog>),
}

impl TmLogBackend {
    fn is_persistent(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Durable log cursor guarded by [`TransactionManager::log_lock`].
///
/// For `TmLogBackend::Direct`, `last_lsn` holds the append byte offset; for
/// `TmLogBackend::Clfs`, `base_lsn` and `last_lsn` hold CLFS `CLFS_LSN.Internal`
/// values.
#[derive(Clone, Copy, Default)]
pub(crate) struct LogCursor {
    pub(crate) last_lsn: u64,
    pub(crate) base_lsn: u64,
}

/// Open a persistent TM's backing WAL file once using the caller's `Requestor`
/// (enforcing `rq`'s mode and forcing access checks for `UserMode`) and
/// bind the resulting `FILE_OBJECT` to a private [`KernelFile`] so Ring 3
/// cannot close or tamper with it while later WAL I/O never re-opens by name.
fn open_direct_log_file(
    rq: &crate::syscall::capture::Requestor<'_>,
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

/// Open a persistent TM's log backend: uses `clfs.sys` natively whenever
/// `clfs.sys` is loaded, falling back to a direct [`KernelFile`] WAL otherwise.
pub(super) fn open_tm_log(
    rq: &crate::syscall::capture::Requestor<'_>,
    log_name: &[u16],
) -> Result<(TmLogBackend, LogCursor), NTSTATUS> {
    if let Some((api, pin)) = clfs::ClfsApi::resolve() {
        let (log, base_lsn, last_lsn) = clfs::ClfsLog::open(api, pin, Some(rq), log_name)?;
        return Ok((
            TmLogBackend::Clfs(alloc::boxed::Box::new(log)),
            LogCursor { last_lsn, base_lsn },
        ));
    }
    let kf = open_direct_log_file(rq, log_name)?;
    Ok((TmLogBackend::Direct(kf), LogCursor::default()))
}

/// Body of a `TM_TYPE` (`\ObjectTypes\TmTm`) object.
#[repr(C)]
pub(crate) struct TransactionManager {
    pub guid: GUID,
    pub volatile: bool,
    // ATOMIC(stat): KTM transaction manager virtual clock counter
    pub virtual_clock: AtomicI64,
    /// Number of in-flight / unforgotten persisted enlistments (both newly
    /// created and drained into `TmRecoverResourceManager`) pinning the WAL
    /// against premature compaction in [`TransactionManager::maybe_compact_log`].
    // ATOMIC(lock): pin count preventing premature WAL truncation while enlistments recover
    pub persisted_pins: AtomicUsize,
    pub log_file_name: Vec<u16>,
    /// Private persistent WAL backend (`clfs.sys` stream or direct `KernelFile`).
    pub(super) log_backend: TmLogBackend,
    /// WAL serializer owning the durable LSN / append-offset cursor.
    pub log_lock: crate::executive::pushlock::PushLock<LogCursor>,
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

pub(crate) struct TmInner {
    pub recovered: bool,
    pub rms: Vec<object::Weak<ResourceManager, TmInner>>,
    pub recovered_enlistments: Vec<RecoveredEnlistment>,
}

/// Body of an `RM_TYPE` (`\ObjectTypes\TmRm`) object.
#[repr(C)]
pub(crate) struct ResourceManager {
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
    pub(super) callback: kcore::seh::DriverFn<TmRmNotification>,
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
pub(crate) struct Transaction {
    /// Set when the transaction reaches its outcome, committed or rolled
    /// back, and stays set. First in the body: it is what a wait on a
    /// handle to the transaction waits on
    /// (`object::event::waitable_dispatcher`).
    pub(super) done_event: object::Opaque<KEVENT>,
    pub(super) guid: GUID,
    tm: Option<object::ObRef<TransactionManager>>,
    pub(super) isolation_level: u32,
    pub(super) isolation_flags: u32,
    pub(super) state: SpinLock<TxInner>,
}

const _: () = assert!(core::mem::offset_of!(Transaction, done_event) == 0);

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

/// Caller-supplied opaque KTM enlistment key pointer (preserved without
/// provenance exposure across `TmCreateEnlistment` / `TmReferenceEnlistmentKey`).
struct EnlistmentKey(*mut c_void);

/// Body of an `EN_TYPE` (`\ObjectTypes\TmEn`) object.
#[repr(C)]
pub(crate) struct Enlistment {
    pub(super) guid: GUID,
    pub(super) tx_guid: GUID,
    rm: object::ObRef<ResourceManager>,
    tx: Option<object::ObRef<Transaction>>,
    // ATOMIC(stat): monotonic KTM enlistment ID
    id: AtomicU64,
    pub(super) notification_mask: u32,
    pub(super) create_options: u32,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): enlistment key pointer published/cleared atomically
    pub(super) enlistment_key: core::sync::atomic::AtomicPtr<c_void>,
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
    pub(crate) fn is_online(&self) -> bool {
        self.volatile || self.log_file_name.is_empty() || self.state.lock().recovered
    }
}

impl ResourceManager {
    /// Signal this RM's notification event.
    pub(crate) fn signal_notify(&self) {
        // SAFETY: `notify_event` was initialized in place via `InitPinned::init_event`.
        unsafe { kcore::wait::set_event_raw(self.notify_event.as_ptr(), 0) };
    }

    /// Reset this RM's notification event.
    pub(crate) fn reset_notify(&self) {
        // SAFETY: `notify_event` was initialized in place via `InitPinned::init_event`.
        unsafe { kcore::wait::reset_event_raw(self.notify_event.as_ptr()) };
    }

    /// Wait on this RM's notification event with optional timeout and mode.
    pub(crate) fn wait_notify(
        &self,
        timeout: Option<i64>,
        mode: crate::syscall::capture::PreviousMode,
    ) -> u32 {
        // SAFETY: `notify_event` lives inside `self`.
        unsafe {
            kcore::wait::wait_as(
                Some(self.notify_event.as_ptr().cast()),
                timeout,
                mode,
                false,
            )
        }
    }
}

impl Transaction {
    /// Signal this transaction's completion event.
    fn signal_done(&self) {
        // SAFETY: `done_event` was initialized in place via `InitPinned::init_event`.
        unsafe { kcore::wait::set_event_raw(self.done_event.as_ptr(), 0) };
    }

    /// Wait until this transaction reaches a terminal 2PC state.
    pub(crate) fn wait_done(&self, mode: crate::syscall::capture::PreviousMode) -> u32 {
        // SAFETY: `done_event` lives inside `self`.
        unsafe { kcore::wait::wait_as(Some(self.done_event.as_ptr().cast()), None, mode, false) }
    }
}

/// Subordinate 2PC completion operation for [`Enlistment::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnlistmentOp {
    PrePrepare,
    Prepare,
    Commit,
    Rollback,
    RollbackEnlistment,
    ReadOnly,
}

impl Enlistment {
    /// Return the owning `ResourceManager`'s GUID.
    pub(crate) fn rm_guid(&self) -> GUID {
        self.rm.guid
    }

    /// Return the parent `TransactionManager` governing this enlistment's WAL.
    fn tm(&self) -> Option<&TransactionManager> {
        match self.tx.as_ref() {
            Some(tx) => tx.tm.as_deref(),
            None => Some(&self.rm.tm),
        }
    }
}

/// Allocate and initialize a new `TransactionManager` object.
pub(super) fn create_tm(
    guid: GUID,
    log_file_name: Vec<u16>,
    volatile: bool,
    log_backend: TmLogBackend,
    initial_cursor: LogCursor,
) -> Option<object::ObRef<TransactionManager>> {
    object::create_in_place(object::InitValue(TransactionManager {
        guid,
        volatile,
        virtual_clock: AtomicI64::new(0),
        persisted_pins: AtomicUsize::new(0),
        log_file_name,
        log_backend,
        log_lock: crate::executive::pushlock::PushLock::ranked(
            crate::executive::pushlock::PassiveRank::TmLog,
            initial_cursor,
        ),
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
                    callback: kcore::seh::DriverFn::new(None),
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
/// [`CapturedObjectAttributes`](crate::syscall::capture::CapturedObjectAttributes).
#[allow(clippy::too_many_arguments)]
pub(super) fn create_enlistment_handle(
    rm: &object::ObRef<ResourceManager>,
    tx: &object::ObRef<Transaction>,
    desired_access: u32,
    oa: Option<&crate::syscall::capture::CapturedObjectAttributes>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key_addr: usize,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<handle::PendingHandle, NTSTATUS> {
    let oa_attrs = oa.map_or(0, |a| a.attributes());
    let created_sd = crate::security::assign_created_sd_from_oa(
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
        EnlistmentKey(
            crate::syscall::capture::UserVa::from_usize(enlistment_key_addr).as_mut_ptr(),
        ),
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
pub(crate) fn guid_key(g: &GUID) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[0..4].copy_from_slice(&g.Data1.to_le_bytes());
    k[4..6].copy_from_slice(&g.Data2.to_le_bytes());
    k[6..8].copy_from_slice(&g.Data3.to_le_bytes());
    k[8..16].copy_from_slice(&g.Data4);
    k
}

/// Allocate a fresh monotonic local UUID.
pub(crate) fn new_guid() -> GUID {
    let g = crate::executive::uuid::create();
    GUID {
        Data1: g.Data1,
        Data2: g.Data2,
        Data3: g.Data3,
        Data4: g.Data4,
    }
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
static FREEZE_EVENT: kcore::StaticEvent = kcore::StaticEvent::new();

/// Initialize KTM's global freeze notification event (initially signaled).
pub(crate) fn init() -> Result<(), &'static str> {
    let _ = FREEZE_EVENT.get_or_init(kcore::EventKind::Notification, true);
    Ok(())
}

/// Return the global KTM freeze notification event.
fn freeze_event() -> core::pin::Pin<&'static kcore::Event> {
    FREEZE_EVENT.get()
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

/// PID of the active process (`with_active_address_space`, falling back to
/// `current_pid`) used to scope KTM freeze holds per process.
fn current_owner_pid() -> usize {
    crate::process::process::with_active_address_space(|p| usize::try_from(p.pid()).unwrap_or(0))
        .unwrap_or_else(crate::process::process::current_pid)
}

/// Record a freeze hold for the calling process with optional `thaw_timeout`
/// (NT relative negative or absolute positive 100 ns time) and unsignal the
/// freeze gate so concurrent commits wait.
pub(crate) fn freeze_transactions(thaw_timeout: Option<i64>, user_mode: bool) {
    let ev = freeze_event();
    let now = kcore::time::system_time();
    let expires_at = match thaw_timeout {
        Some(t) if t < 0 => now.saturating_add(t.unsigned_abs()),
        Some(t) if t > 0 => t.cast_unsigned(),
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
        ev.reset();
        if FREEZERS.lock().is_empty() {
            ev.set();
        }
    }
}

/// Release one freeze hold owned by the calling process, waking blocked commits
/// when no active holds remain. Returns `STATUS_NOT_LOCKED` if the calling
/// process holds no active freeze (never releasing another process's hold).
pub(crate) fn thaw_transactions() -> NTSTATUS {
    let now = kcore::time::system_time();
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
        freeze_event().set();
    }
    status
}

/// Release all KTM freeze holds owned by exiting process `pid` so a terminated
/// or crashed caller can never leave transactions frozen indefinitely.
pub(crate) fn on_process_exit(pid: usize) {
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
        ev.set();
    }
}

/// Block until all active `NtFreezeTransactions` holds have been thawed or
/// expire, returning early if a `UserMode` wait is interrupted.
pub(crate) fn wait_until_thawed(mode: crate::syscall::capture::PreviousMode) -> NTSTATUS {
    loop {
        let now = kcore::time::system_time();
        let next_expiry = {
            let mut list = FREEZERS.lock();
            prune_freezers(&mut list, now)
        };
        let Some(expiry) = next_expiry else {
            return STATUS_SUCCESS;
        };
        let ev = freeze_event();
        ev.reset();
        if prune_freezers(&mut FREEZERS.lock(), kcore::time::system_time()).is_none() {
            ev.set();
            return STATUS_SUCCESS;
        }
        let timeout = (expiry != u64::MAX).then(|| {
            let rem = expiry.saturating_sub(kcore::time::system_time()).max(1);
            -(rem.min(i64::MAX as u64) as i64)
        });
        let wst = ev.wait_as(timeout, mode, false);
        if wst != 0 && wst as NTSTATUS != STATUS_TIMEOUT {
            return wst as NTSTATUS;
        }
    }
}

/// Map pure `TxError` to exact Windows `STATUS_TRANSACTION_*` code.
pub(crate) fn tx_err_status(err: TxError) -> NTSTATUS {
    match err {
        TxError::AlreadyCommitted => STATUS_TRANSACTION_ALREADY_COMMITTED,
        TxError::AlreadyAborted => STATUS_TRANSACTION_ALREADY_ABORTED,
        TxError::NotActive => STATUS_TRANSACTION_NOT_ACTIVE,
        TxError::InvalidState | TxError::UnknownEnlistment => STATUS_TRANSACTION_INVALID_STATE,
    }
}

/// Register KTM object-type delete procedures (`TM_TYPE`, `RM_TYPE`,
/// `EN_TYPE`, `TX_TYPE`) with the object manager.
pub(crate) fn register_object_types() {
    use object::TypeProcedures;
    // SAFETY: called once during single-threaded early boot before concurrent KTM object creation.
    unsafe {
        object::Kind::<TransactionManager>::new().register(TypeProcedures {
            delete: Some(tm_deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent KTM object creation.
    unsafe {
        object::Kind::<ResourceManager>::new().register(TypeProcedures {
            close: Some(rm_closed),
            delete: Some(rm_deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent KTM object creation.
    unsafe {
        object::Kind::<Enlistment>::new().register(TypeProcedures {
            delete: Some(en_deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent KTM object creation.
    unsafe {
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
pub(crate) unsafe extern "C" fn tm_deleted(body: *mut c_void) {
    let tm = body.cast::<TransactionManager>();
    let key = {
        // SAFETY: `tm` is a live `TransactionManager` being torn down; borrow ends
        // before `drop_in_place(tm)` below.
        let tm_ref = unsafe { &*tm };
        guid_key(&tm_ref.guid)
    };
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
pub(crate) unsafe extern "C" fn rm_closed(
    _process: *mut c_void,
    body: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    // SAFETY: `body` is a live `ResourceManager` while its close procedure runs.
    let rm = unsafe { &*body.cast::<ResourceManager>() };
    let pending: Vec<object::ObRef<Enlistment>> =
        core::mem::take(&mut rm.state.lock().recovery_enlistments);
    drop(pending);
}

/// # Safety
/// Called by the object manager when the last reference to a `ResourceManager` drops.
pub(crate) unsafe extern "C" fn rm_deleted(body: *mut c_void) {
    let rm = body.cast::<ResourceManager>();
    {
        // SAFETY: `rm` is a live `ResourceManager` being torn down and holds an
        // `ObRef<TransactionManager>`; borrow ends before `drop_in_place(rm)` below.
        let rm_ref = unsafe { &*rm };
        let key = guid_key(&rm_ref.guid);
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
        rm_ref
            .tm
            .state
            .lock()
            .rms
            .retain(|w| !w.matches_addr(body.addr()));
    }
    // SAFETY: exclusive ownership at final reference drop; drops `rm.tm`.
    unsafe { core::ptr::drop_in_place(rm) };
}

/// # Safety
/// Called by the object manager when the last reference to a `Transaction` drops.
pub(crate) unsafe extern "C" fn tx_deleted(body: *mut c_void) {
    let tx = body.cast::<Transaction>();
    let key = {
        // SAFETY: `tx` is a live `Transaction` being torn down; borrow ends
        // before `drop_in_place(tx)` below.
        let tx_ref = unsafe { &*tx };
        guid_key(&tx_ref.guid)
    };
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
pub(crate) unsafe extern "C" fn tx_closed(
    _process: *mut c_void,
    body: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    // SAFETY: `body` is a live `Transaction` kept alive by the close caller's ref.
    let tx = unsafe { &*body.cast::<Transaction>() };
    let actions = {
        let mut st = tx.state.lock();
        if st.machine.phase() == nk_transaction::state::Phase::Active {
            st.machine.begin_rollback().ok()
        } else {
            None
        }
    };
    if let Some(actions) = actions {
        let _ = tx.dispatch_actions(actions);
    }
}

/// # Safety
/// Called by the object manager when the last reference to an `Enlistment` drops.
pub(crate) unsafe extern "C" fn en_deleted(body: *mut c_void) {
    let en = body.cast::<Enlistment>();
    let id = {
        // SAFETY: `en` is a live `Enlistment` being torn down; borrow ends
        // before taking `en.tx` and calling `drop_in_place(en)` below.
        let en_ref = unsafe { &*en };
        let key = guid_key(&en_ref.guid);
        let id = en_ref.id.load(Ordering::Acquire);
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
        if core::mem::replace(&mut en_ref.state.lock().persisted, false)
            && let Some(tm) = en_ref.tm()
        {
            tm.persisted_pins
                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(1))
                })
                .ok();
        }
        id
    };
    let taken_tx = if id != 0 {
        // SAFETY: exclusive ownership at final reference drop after unlinking from
        // `TM_REGISTRY`; `&mut` borrow ends before `drop_in_place(en)` below.
        unsafe { &mut *en }.tx.take()
    } else {
        None
    };
    let pending_dispatch = taken_tx.map(|tx_ref| {
        // Unlink this enlistment and notify the transaction state machine in
        // one lock hold so an active commit/rollback quorum can never stall
        // waiting for a destroyed enlistment.
        let actions = {
            let mut st = tx_ref.state.lock();
            st.enlistments.retain(|(_, w)| !w.matches_addr(body.addr()));
            st.machine.remove_enlistment(id)
        };
        (tx_ref, actions)
    });
    // SAFETY: exclusive ownership at final reference drop; drops `en.rm` and remaining fields
    // before any RM notification callback runs.
    unsafe { core::ptr::drop_in_place(en) };
    if let Some((tx_ref, actions)) = pending_dispatch {
        kcore::seh::drop_on_unwind(tx_ref, |tx| {
            let _ = tx.dispatch_actions(actions);
        });
    }
}

// ---- WAL, 2PC dispatch, and recovery cores ------------------------------

/// Maximum size of a single persistent KTM write-ahead log file (4 MiB).
const MAX_LOG_BYTES: usize = 4 * 1024 * 1024;

impl TransactionManager {
    /// Append `record` to this TM's WAL while the caller already holds `self.log_lock`
    /// inside a [`core::cell::RefCell`] covered by [`kcore::seh::drop_on_unwind`].
    fn persist_record_locked(
        &self,
        cursor_cell: &core::cell::RefCell<crate::executive::pushlock::WriteGuard<'_, LogCursor>>,
        record: &Record,
    ) -> Result<(), NTSTATUS> {
        if !self.state.lock().recovered {
            return Err(STATUS_TRANSACTIONMANAGER_NOT_ONLINE);
        }
        let frame = log::encode_record(record);
        kcore::seh::drop_on_unwind(frame, |frame| match &self.log_backend {
            TmLogBackend::None => Ok(()),
            TmLogBackend::Clfs(clfs_log) => {
                let new_lsn = clfs_log.append_bytes(frame)?;
                let mut guard = cursor_cell.borrow_mut();
                guard.last_lsn = new_lsn;
                if guard.base_lsn == 0 {
                    guard.base_lsn = new_lsn;
                }
                Ok(())
            }
            TmLogBackend::Direct(file) => {
                let off = cursor_cell.borrow().last_lsn;
                let Some(end) = off.checked_add(frame.len() as u64) else {
                    return Err(STATUS_LOG_FULL);
                };
                if end > MAX_LOG_BYTES as u64 {
                    return Err(STATUS_LOG_FULL);
                }
                let write_res = match file.write_at(off as i64, frame) {
                    Ok(res) if res.status == STATUS_SUCCESS && res.information == frame.len() => {
                        Ok(())
                    }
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
                // Advance `last_lsn` (byte offset) only after both write and flush succeeded durably.
                cursor_cell.borrow_mut().last_lsn = end;
                Ok(())
            }
        })
    }

    /// Append a checksummed KTM write-ahead log record to this TM's backing log at
    /// `PASSIVE_LEVEL`, serialized by `self.log_lock`.
    ///
    /// No-op (`Ok(())`) for volatile TMs. For persistent TMs, fails cleanly
    /// without advancing `last_lsn` if the TM is offline, IRQL is above
    /// `PASSIVE_LEVEL`, the log would exceed `MAX_LOG_BYTES`, or write/flush fails.
    fn persist_record(&self, record: &Record) -> Result<(), NTSTATUS> {
        if self.volatile || !self.log_backend.is_persistent() {
            return Ok(());
        }
        if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL {
            return Err(STATUS_UNSUCCESSFUL);
        }
        // Serialize WAL appends against concurrent appends and recovery.
        // Wrap `log_lock` in `drop_on_unwind` so an SEH unwind inside `clfs.sys`
        // or the underlying filesystem driver stack releases the lock cleanly.
        let log_guard = self.log_lock.lock();
        kcore::seh::drop_on_unwind(core::cell::RefCell::new(log_guard), |cursor_cell| {
            self.persist_record_locked(cursor_cell, record)
        })
    }

    /// Read and replay this TM's persistent disk-backed log once, restoring
    /// `last_lsn`, `base_lsn`, `virtual_clock`, and pending unforgotten enlistments
    /// for subsequent `TmRecoverResourceManager` delivery (`NtRecoverTransactionManager`).
    ///
    /// Idempotent once `self` is already online: repeated recovery or rollforward
    /// calls return `STATUS_SUCCESS` without re-reading the log, modifying
    /// the cursor, or repopulating already-drained `recovered_enlistments`.
    pub(crate) fn recover_log(&self) -> NTSTATUS {
        if self.volatile || !self.log_backend.is_persistent() {
            self.state.lock().recovered = true;
            return STATUS_SUCCESS;
        }
        if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL {
            return STATUS_UNSUCCESSFUL;
        }
        // Serialize recovery against concurrent recovery/rollforward/appends.
        let log_guard = self.log_lock.lock();
        kcore::seh::drop_on_unwind(
            (
                core::cell::RefCell::new(log_guard),
                core::cell::RefCell::new(Vec::new()),
                core::cell::RefCell::new(alloc::vec![0u8; 4096]),
            ),
            |(cursor_cell, data, chunk)| {
                if self.state.lock().recovered {
                    return STATUS_SUCCESS;
                }
                let replayed = match &self.log_backend {
                    TmLogBackend::None => {
                        self.state.lock().recovered = true;
                        return STATUS_SUCCESS;
                    }
                    TmLogBackend::Clfs(clfs_log) => {
                        let (raw_records, mut base_lsn, last_lsn) =
                            match clfs_log.read_all_records() {
                                Ok(v) => v,
                                Err(st) => return st,
                            };
                        let decoded = raw_records
                            .iter()
                            .filter_map(|buf| log::decode_record(buf).map(|(rec, _)| rec));
                        let replayed = log::replay_records(decoded);
                        if replayed.pending.is_empty()
                            && last_lsn > base_lsn
                            && (CLFS_LSN { Internal: last_lsn }).is_valid()
                            && clfs_log.advance_base(last_lsn).is_ok()
                        {
                            base_lsn = last_lsn;
                        }
                        {
                            let mut cur = cursor_cell.borrow_mut();
                            cur.base_lsn = base_lsn;
                            cur.last_lsn = last_lsn;
                        }
                        replayed
                    }
                    TmLogBackend::Direct(file) => {
                        let mut off = 0i64;
                        loop {
                            let read_res = {
                                let mut chunk_buf = chunk.borrow_mut();
                                file.read_at(off, &mut chunk_buf)
                            };
                            match read_res {
                                Ok(res) if res.status == STATUS_SUCCESS && res.information > 0 => {
                                    let chunk_buf = chunk.borrow();
                                    let n = res.information.min(chunk_buf.len());
                                    let mut data_buf = data.borrow_mut();
                                    if data_buf.len().saturating_add(n) > MAX_LOG_BYTES {
                                        return STATUS_LOG_FULL;
                                    }
                                    data_buf.extend_from_slice(&chunk_buf[..n]);
                                    off += n as i64;
                                    if n < chunk_buf.len() {
                                        break;
                                    }
                                }
                                Ok(res)
                                    if res.status == STATUS_END_OF_FILE || res.information == 0 =>
                                {
                                    break;
                                }
                                Ok(res) => return res.status,
                                Err(_) => return STATUS_UNSUCCESSFUL,
                            }
                        }
                        let replayed = log::replay(&data.borrow());
                        // Compact a fully drained WAL (zero pending enlistments) back to 0 bytes so
                        // long-running persistent TMs do not hit `STATUS_LOG_FULL` across restarts.
                        let mut final_offset = replayed.valid_bytes as u64;
                        if replayed.pending.is_empty() && replayed.valid_bytes > 0 {
                            let eof_bytes = 0i64.to_le_bytes();
                            let outcome = log::compact_empty_log(
                                final_offset,
                                || {
                                    matches!(
                                        file.set_information(
                                            20, /* FileEndOfFileInformation */
                                            &eof_bytes
                                        ),
                                        Ok(r) if nt_success(r.status)
                                    )
                                },
                                || matches!(file.flush(), Ok(r) if nt_success(r.status)),
                            );
                            final_offset = outcome.next_offset;
                        }
                        cursor_cell.borrow_mut().last_lsn = final_offset;
                        replayed
                    }
                };
                let _ = self
                    .virtual_clock
                    .fetch_max(replayed.max_virtual_clock, Ordering::AcqRel);
                let mut st = self.state.lock();
                st.recovered = true;
                st.recovered_enlistments = replayed.pending;
                STATUS_SUCCESS
            },
        )
    }

    /// Compact or advance base LSN on this TM's log when no active unforgotten
    /// enlistments remain for this TM.
    fn maybe_compact_log(&self) {
        if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL
            || self.volatile
            || !self.log_backend.is_persistent()
            || self.persisted_pins.load(Ordering::Acquire) != 0
        {
            return;
        }
        {
            let cur = *self.log_lock.read();
            match &self.log_backend {
                TmLogBackend::None => return,
                TmLogBackend::Direct(_) if cur.last_lsn < (MAX_LOG_BYTES / 2) as u64 => return,
                TmLogBackend::Clfs(_) if cur.last_lsn <= cur.base_lsn => return,
                _ => {}
            }
        }
        let log_guard = self.log_lock.lock();
        kcore::seh::drop_on_unwind(core::cell::RefCell::new(log_guard), |cursor_cell| {
            // Re-check under `log_lock` that there are no pending recovered enlistments
            // or in-flight/live persisted enlistments pinning this TM's WAL.
            if !self.state.lock().recovered_enlistments.is_empty() {
                return;
            }
            // `persisted_pins` is incremented before `persist_record(Enlist)`
            // and before draining `recovered_enlistments`, and decremented only after
            // `persist_record(Forget)` succeeds.
            if self.persisted_pins.load(Ordering::Acquire) != 0 {
                return;
            }
            let cur = **cursor_cell.borrow();
            match &self.log_backend {
                TmLogBackend::None => {}
                TmLogBackend::Clfs(clfs_log) => {
                    if cur.last_lsn > cur.base_lsn
                        && (CLFS_LSN {
                            Internal: cur.last_lsn,
                        })
                        .is_valid()
                        && clfs_log.advance_base(cur.last_lsn).is_ok()
                    {
                        cursor_cell.borrow_mut().base_lsn = cur.last_lsn;
                    }
                }
                TmLogBackend::Direct(h) => {
                    if cur.last_lsn < (MAX_LOG_BYTES / 2) as u64 {
                        return;
                    }
                    let eof_bytes = 0i64.to_le_bytes();
                    let outcome = log::compact_empty_log(
                        cur.last_lsn,
                        || {
                            matches!(
                                h.set_information(20 /* FileEndOfFileInformation */, &eof_bytes),
                                Ok(r) if nt_success(r.status)
                            )
                        },
                        || matches!(h.flush(), Ok(r) if nt_success(r.status)),
                    );
                    if outcome.truncated {
                        cursor_cell.borrow_mut().last_lsn = outcome.next_offset;
                    }
                }
            }
        });
    }
}

impl Transaction {
    /// Persist `Record::Forget` for any persisted enlistment on `self` whose
    /// notification mask does not subscribe to `outcome` (and therefore will never
    /// receive `COMMIT`/`ROLLBACK` or call `TmCommitComplete`/`TmRollbackComplete`).
    fn forget_unnotified_enlistments(&self, outcome: Outcome) {
        let needed = match outcome {
            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
            Outcome::Aborted => TRANSACTION_NOTIFY_ROLLBACK,
            Outcome::Undetermined => return,
        };
        let candidates: Vec<object::ObRef<Enlistment>> = {
            let inner = self.state.lock();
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
        kcore::seh::drop_on_unwind(candidates, |candidates| {
            for en_ref in candidates {
                if (en_ref.notification_mask & needed) == 0 && en_ref.state.lock().persisted {
                    let _ = en_ref.forget();
                }
            }
        });
    }

    /// Dispatch a wave of 2PC notifications for `self` outside all locks, persisting
    /// any prepare/commit/rollback WAL record before notifying resource managers.
    pub(crate) fn dispatch_actions(&self, actions: Vec<NotifyAction>) -> NTSTATUS {
        self.dispatch_actions_inner(actions, true)
    }

    fn dispatch_actions_inner(&self, actions: Vec<NotifyAction>, persist_wave: bool) -> NTSTATUS {
        if actions.is_empty() {
            let (finished, outcome) = {
                let st = self.state.lock();
                (st.machine.is_finished(), st.machine.outcome())
            };
            if finished {
                if persist_wave {
                    self.forget_unnotified_enlistments(outcome);
                }
                self.signal_done();
            }
            return STATUS_SUCCESS;
        }
        // Resolve enlistment pointers and take temporary OB references under `self.state`.
        let targets: Vec<(object::ObRef<Enlistment>, u32)> = {
            let inner = self.state.lock();
            let witness = inner.witness();
            let mut out = Vec::new();
            out.try_reserve_exact(actions.len()).ok();
            for act in actions {
                if let Some((_, weak)) = inner
                    .enlistments
                    .iter()
                    .find(|(id, _)| *id == act.enlistment_id)
                    // SAFETY: `weak` resides in `tx.state.enlistments` and is
                    // unlinked in `en_deleted` under `tx.state` before freeing.
                    && let Some(en_ref) = unsafe { weak.upgrade(witness) }
                {
                    out.push((en_ref, act.mask));
                }
            }
            out
        };
        // Cover `targets` across both WAL filesystem I/O (`persist_record`,
        // `forget_unnotified_enlistments`) and RM callback delivery so an SEH
        // unwind never leaks `ObRef<Enlistment>` entries.
        kcore::seh::drop_on_unwind(targets, |targets| {
            // Read TM virtual clock once for this wave.
            let vclock = match self.tm.as_deref() {
                None => 0,
                Some(tm) => tm.virtual_clock.fetch_add(1, Ordering::AcqRel) + 1,
            };
            // Write durable WAL record for prepare/commit/rollback waves BEFORE
            // notifying resource managers so a crash mid-delivery still recovers and a
            // failed WAL write never delivers a non-durable commit.
            let wave_mask = targets.iter().fold(0u32, |acc, (_, m)| acc | *m);
            if persist_wave {
                let persist_res = if let Some(tm) = self.tm.as_deref() {
                    let tx_guid = guid_key(&self.guid);
                    if wave_mask & TRANSACTION_NOTIFY_COMMIT != 0 {
                        tm.persist_record(&Record::Commit {
                            tx_guid,
                            virtual_clock: vclock,
                        })
                    } else if wave_mask & TRANSACTION_NOTIFY_ROLLBACK != 0 {
                        tm.persist_record(&Record::Rollback {
                            tx_guid,
                            virtual_clock: vclock,
                        })
                    } else if wave_mask & TRANSACTION_NOTIFY_PREPARE != 0 {
                        tm.persist_record(&Record::Prepare {
                            tx_guid,
                            virtual_clock: vclock,
                        })
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                };
                if let Err(st) = persist_res {
                    let notify_rollback = wave_mask & TRANSACTION_NOTIFY_COMMIT != 0;
                    if wave_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_PREPARE) != 0 {
                        // Transition prepared RMs subscribed to rollback into
                        // `RollingBack` so their subsequent `TmRollbackComplete`
                        // calls succeed, and signal `done_event` if no rollback
                        // acks are needed.
                        let finished = {
                            let mut st_tx = self.state.lock();
                            st_tx.machine.fail_durability(notify_rollback);
                            st_tx.machine.is_finished()
                        };
                        if finished {
                            self.signal_done();
                        }
                    }
                    // If WAL `Commit` failed after RMs were already prepared, deliver
                    // `TRANSACTION_NOTIFY_ROLLBACK` to every prepared RM subscribed to
                    // rollback so they release locks and roll back local state.
                    for (en, _) in targets {
                        if notify_rollback
                            && (en.notification_mask & TRANSACTION_NOTIFY_ROLLBACK) != 0
                        {
                            en.deliver_notification(TRANSACTION_NOTIFY_ROLLBACK, vclock);
                        }
                    }
                    return st;
                }
                if wave_mask & TRANSACTION_NOTIFY_COMMIT != 0 {
                    self.forget_unnotified_enlistments(Outcome::Committed);
                } else if wave_mask & TRANSACTION_NOTIFY_ROLLBACK != 0 {
                    self.forget_unnotified_enlistments(Outcome::Aborted);
                }
            }
            // Signal `done_event` if the transaction already reached a terminal state.
            let (finished, already_aborted) = {
                let st_tx = self.state.lock();
                (
                    st_tx.machine.is_finished(),
                    st_tx.machine.outcome() == Outcome::Aborted
                        || matches!(
                            st_tx.machine.phase(),
                            nk_transaction::state::Phase::RollingBack
                                | nk_transaction::state::Phase::RolledBack
                        ),
                )
            };
            if finished {
                self.signal_done();
            }
            for (en, mask) in targets {
                // Skip delivering stale PrePrepare/Prepare notifications if a
                // concurrent rollback already transitioned `self` to RollingBack/Aborted.
                let stale_prepare = already_aborted
                    && (*mask
                        & (nk_transaction::state::TRANSACTION_NOTIFY_PREPREPARE
                            | TRANSACTION_NOTIFY_PREPARE))
                        != 0;
                if !stale_prepare {
                    en.deliver_notification(*mask, vclock);
                }
            }
            STATUS_SUCCESS
        })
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
    enlistment: *const Enlistment,
    rm_context: usize,
    transaction_context: usize,
    notification: u32,
    virtual_clock: &mut i64,
    argument_length: u32,
    argument: *mut c_void,
) -> NTSTATUS {
    // SAFETY: `ke::seh::call` forwards all 7 args to `callback` under
    // `Guard::Nothing`; callers wrap any live `Drop` locals in `drop_on_unwind`.
    let raw = unsafe {
        kcore::seh::call(
            callback,
            [
                enlistment.addr(),
                rm_context,
                transaction_context,
                notification as usize,
                core::ptr::from_mut(virtual_clock).addr(),
                argument_length as usize,
                argument.addr(),
            ],
            &kcore::seh::Guard::Nothing,
        )
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT callback returns a 32-bit NTSTATUS in the low 32 bits of the return register"
    )]
    {
        raw as NTSTATUS
    }
}

impl Enlistment {
    /// Persist and update this enlistment's recovery information while holding
    /// `tm.log_lock` so concurrent `NtSetInformationEnlistment` calls cannot
    /// leave the WAL order and in-memory `recovery_info` out of sync.
    pub(crate) fn set_recovery_info(&self, bytes: Vec<u8>) -> NTSTATUS {
        if let Some(tm) = self.tm()
            && !tm.volatile
            && tm.log_backend.is_persistent()
        {
            if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL {
                return STATUS_UNSUCCESSFUL;
            }
            let log_guard = tm.log_lock.lock();
            return kcore::seh::drop_on_unwind(
                (
                    core::cell::RefCell::new(log_guard),
                    core::cell::RefCell::new(bytes),
                ),
                |(cursor_cell, bytes)| {
                    if self.state.lock().persisted {
                        let rec = Record::RecoveryInfo {
                            en_guid: guid_key(&self.guid),
                            recovery_info: bytes.borrow().clone(),
                        };
                        if let Err(st) = tm.persist_record_locked(cursor_cell, &rec) {
                            return st;
                        }
                    }
                    // Updating `recovery_info` under `log_lock` keeps memory and
                    // WAL record order identical.
                    self.state.lock().recovery_info = core::mem::take(&mut *bytes.borrow_mut());
                    STATUS_SUCCESS
                },
            );
        }
        self.state.lock().recovery_info = bytes;
        STATUS_SUCCESS
    }

    /// Persist a single `Record::Forget` for `self` if it was previously logged
    /// to a persistent TM's WAL.
    fn forget(&self) -> NTSTATUS {
        if !self.state.lock().persisted {
            return STATUS_SUCCESS;
        }
        let Some(tm) = self.tm() else {
            self.state.lock().persisted = false;
            return STATUS_SUCCESS;
        };
        if tm.volatile || !tm.log_backend.is_persistent() {
            self.state.lock().persisted = false;
            return STATUS_SUCCESS;
        }
        if kcore::irql::current() > kcore::irql::PASSIVE_LEVEL {
            return STATUS_UNSUCCESSFUL;
        }
        // Serialize the `persisted` check + WAL Forget write + clear under
        // `log_lock` so a failed Forget never transiently clears `persisted`
        // for a concurrent caller (`NtSetInformationEnlistment` or retry).
        let log_guard = tm.log_lock.lock();
        let persisted_cleared =
            match kcore::seh::drop_on_unwind(core::cell::RefCell::new(log_guard), |cursor_cell| {
                if !self.state.lock().persisted {
                    Ok(false)
                } else {
                    match tm.persist_record_locked(
                        cursor_cell,
                        &Record::Forget {
                            en_guid: guid_key(&self.guid),
                        },
                    ) {
                        Ok(()) => {
                            self.state.lock().persisted = false;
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
        tm.persisted_pins
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                Some(c.saturating_sub(1))
            })
            .ok();
        // Release the RM's ownership reference on a completed recovery
        // enlistment (caller still holds a live reference to `self`).
        if self.tx.is_none() {
            let removed = {
                let mut st = self.rm.state.lock();
                st.recovery_enlistments
                    .iter()
                    .position(|r| core::ptr::eq(r.as_ptr(), self))
                    .map(|pos| st.recovery_enlistments.swap_remove(pos))
            };
            drop(removed);
        }
        tm.maybe_compact_log();
        STATUS_SUCCESS
    }

    /// Deliver a single 2PC notification (`mask`) to this enlistment's resource
    /// manager (either via its registered callback or by queueing on `rm.notifications`).
    fn deliver_notification(&self, mask: u32, vclock: i64) {
        let en_key = self.enlistment_key.load(Ordering::Acquire).addr();
        let (cb, rm_key) = {
            let mut rm_st = self.rm.state.lock();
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
            // SAFETY: RM callback registered via `TmEnableCallbacks`, invoked
            // outside all locks via SEH; `self` is live for the call and no
            // uncovered `Drop` locals live in this frame.
            let _ = unsafe {
                invoke_rm_callback(
                    cb_addr,
                    core::ptr::from_ref(self),
                    rm_key,
                    en_key,
                    mask,
                    &mut clk,
                    0,
                    core::ptr::null_mut(),
                )
            };
        } else {
            self.rm.signal_notify();
        }
    }

    /// Apply a state transition on this enlistment's transaction and dispatch any
    /// resulting wave.
    fn advance(
        &self,
        virtual_clock: Option<i64>,
        f: impl FnOnce(&mut TransactionMachine, u64) -> Result<Vec<NotifyAction>, TxError>,
    ) -> NTSTATUS {
        let Some(tx_ref) = self.tx.as_ref().cloned() else {
            // Materialized recovery enlistment (`TmRecoverResourceManager`):
            // no live in-memory transaction state machine to advance; caller
            // will emit `Record::Forget` on completion.
            if let Some(clk) = virtual_clock {
                let _ = self.rm.tm.virtual_clock.fetch_max(clk, Ordering::AcqRel);
            }
            return STATUS_SUCCESS;
        };
        if let Some(clk) = virtual_clock
            && let Some(tm) = tx_ref.tm.as_deref()
        {
            let _ = tm.virtual_clock.fetch_max(clk, Ordering::AcqRel);
        }
        let id = self.id.load(Ordering::Acquire);
        let res = {
            let mut st = tx_ref.state.lock();
            f(&mut st.machine, id)
        };
        match res {
            Ok(actions) => kcore::seh::drop_on_unwind(tx_ref, |tx| tx.dispatch_actions(actions)),
            Err(e) => tx_err_status(e),
        }
    }

    /// Complete a subordinate 2PC transition with optional virtual clock.
    pub(crate) fn complete(&self, op: EnlistmentOp, clk: Option<i64>) -> NTSTATUS {
        let (st, should_forget) = match op {
            EnlistmentOp::PrePrepare => {
                (self.advance(clk, |m, id| m.pre_prepare_complete(id)), false)
            }
            EnlistmentOp::Prepare => (self.advance(clk, |m, id| m.prepare_complete(id)), false),
            EnlistmentOp::Commit => (self.advance(clk, |m, id| m.commit_complete(id)), true),
            EnlistmentOp::Rollback => (self.advance(clk, |m, id| m.rollback_complete(id)), true),
            EnlistmentOp::RollbackEnlistment => {
                // Initiating RM exits the 2PC protocol (it will not receive a
                // subsequent `TRANSACTION_NOTIFY_ROLLBACK` or call `TmRollbackComplete`).
                (self.advance(clk, |m, id| m.rollback_enlistment(id)), true)
            }
            EnlistmentOp::ReadOnly => {
                // Read-only RM leaves the 2PC protocol cleanly and must not
                // reappear as pending on subsequent crash recovery.
                (self.advance(clk, |m, id| m.read_only(id)), true)
            }
        };
        if should_forget && st == STATUS_SUCCESS {
            return self.forget();
        }
        st
    }

    /// Deliver the transaction's known outcome (`COMMIT` or `ROLLBACK`) to this
    /// enlistment (`NtRecoverEnlistment` / `TmRequestOutcomeEnlistment`).
    pub(crate) fn request_outcome(&self) -> NTSTATUS {
        let Some(tx) = self.tx.as_deref() else {
            // WAL-recovered enlistment with no live `Transaction`: deliver the
            // persisted outcome directly.
            let mask = match self.recovered_outcome {
                Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
            };
            self.deliver_notification(mask, self.recovered_vclock);
            return STATUS_SUCCESS;
        };
        let outcome = tx.state.lock().machine.outcome();
        let mask = match outcome {
            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
            Outcome::Aborted => TRANSACTION_NOTIFY_ROLLBACK,
            Outcome::Undetermined => return STATUS_SUCCESS,
        };
        let act = NotifyAction {
            enlistment_id: self.id.load(Ordering::Acquire),
            mask,
        };
        let _ = tx.dispatch_actions_inner(alloc::vec![act], false);
        STATUS_SUCCESS
    }
}

impl ResourceManager {
    /// Complete RM recovery and deliver any recovered enlistments followed by
    /// `TRANSACTION_NOTIFY_LAST_RECOVER` (`NtRecoverResourceManager` /
    /// `TmRecoverResourceManager`).
    pub(crate) fn recover(rm_ref: object::ObRef<Self>) -> NTSTATUS {
        // Persistent TMs must recover their log before RMs can recover against them.
        if !rm_ref.tm.is_online() {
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
            entries: core::cell::RefCell<VecDeque<RecoveredEnlistment>>,
        }
        impl Drop for RestorePending {
            fn drop(&mut self) {
                let entries = self.entries.get_mut();
                if entries.is_empty() {
                    return;
                }
                let restored = entries.len();
                let mut tm_st = self.tm.state.lock();
                tm_st.recovered_enlistments.extend(entries.drain(..));
                // Balance `persisted_pins` while still holding `tm.state` so
                // `maybe_compact_log` never observes both empty pending records
                // and zero pins.
                self.tm
                    .persisted_pins
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                        Some(c.saturating_sub(restored))
                    })
                    .ok();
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
                enlistment_key: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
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
            if !unsafe { crate::security::assign_default_sd(en_ref.as_ptr().cast(), false) } {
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
            entries: core::cell::RefCell::new(recovered),
        };
        if let Some(cb_addr) = cb {
            kcore::seh::drop_on_unwind(
                (
                    rm_ref,
                    pending,
                    core::cell::Cell::new(None::<object::ObRef<Enlistment>>),
                    core::cell::Cell::new(None::<Vec<u8>>),
                ),
                |(rm_ref, pending, active_en, active_arg)| {
                    while let Some(en_ref) = {
                        let borrow = pending.entries.borrow();
                        match borrow.front() {
                            Some(entry) => match materialize(rm_ref, entry) {
                                Ok(en) => Some(en),
                                Err(st) => return st,
                            },
                            None => None,
                        }
                    } {
                        // Pop immediately once materialized: `en_ref` now owns its
                        // WAL pin and `rm.recovery_enlistments` entry.
                        let Some(mut entry) = pending.entries.borrow_mut().pop_front() else {
                            break;
                        };
                        let mask = match entry.outcome {
                            Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                            Outcome::Aborted | Outcome::Undetermined => TRANSACTION_NOTIFY_ROLLBACK,
                        };
                        let mut clk = entry.virtual_clock;
                        let (arg_len, arg_ptr) = if entry.recovery_info.is_empty() {
                            (0, core::ptr::null_mut())
                        } else {
                            (
                                u32::try_from(entry.recovery_info.len()).unwrap_or(u32::MAX),
                                entry.recovery_info.as_mut_ptr().cast(),
                            )
                        };
                        active_arg.set(Some(entry.recovery_info));
                        // Keep our temporary reference alive inside `drop_on_unwind`
                        // across `cb` so synchronous `TmCommitComplete`/`TmRollbackComplete`
                        // releasing the RM's ownership reference cannot free `en` before
                        // `cb` returns, and an unwinding callback still releases the ref.
                        let en_ptr = en_ref.as_ptr().cast_const();
                        active_en.set(Some(en_ref));
                        // SAFETY: invoke registered RM callback outside all locks via SEH.
                        // Do NOT log `Record::Forget` here: only `TmCommitComplete` /
                        // `TmRollbackComplete` / `TmReadOnlyEnlistment` forgets a recovered
                        // enlistment, preserving durability if the RM completes asynchronously
                        // (`STATUS_PENDING`) or crashes before finishing recovery.
                        let _ = unsafe {
                            invoke_rm_callback(
                                cb_addr, en_ptr, rm_key, 0, mask, &mut clk, arg_len, arg_ptr,
                            )
                        };
                        active_en.set(None);
                        active_arg.set(None);
                    }
                    rm_ref.state.lock().recovered = true;
                    let mut clk = 0i64;
                    // SAFETY: invoke registered RM callback outside all locks via SEH.
                    let _ = unsafe {
                        invoke_rm_callback(
                            cb_addr,
                            core::ptr::null(),
                            rm_key,
                            0,
                            TRANSACTION_NOTIFY_LAST_RECOVER,
                            &mut clk,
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
            while let Some(entry) = pending.entries.get_mut().front() {
                match materialize(&rm_ref, entry) {
                    Ok(_en) => {
                        if let Some(entry) = pending.entries.get_mut().pop_front() {
                            let mask = match entry.outcome {
                                Outcome::Committed => TRANSACTION_NOTIFY_COMMIT,
                                Outcome::Aborted | Outcome::Undetermined => {
                                    TRANSACTION_NOTIFY_ROLLBACK
                                }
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
                rm_ref.signal_notify();
            }
            first_err.unwrap_or(STATUS_SUCCESS)
        }
    }
}

// ---- Kernel-mode `Tm*` exports ------------------------------------------

/// Internal helper shared by `TmCreateEnlistment` and `create_enlistment_handle`.
#[allow(clippy::too_many_arguments)]
fn create_enlistment_inner(
    rm: &object::ObRef<ResourceManager>,
    tx: &object::ObRef<Transaction>,
    rq: &crate::syscall::capture::Requestor<'_>,
    desired_access: u32,
    attrs: u32,
    created_sd: Option<Vec<u8>>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: EnlistmentKey,
) -> Result<handle::PendingHandle, NTSTATUS> {
    // Persistent TMs must complete `NtRecoverTransactionManager` before accepting
    // enlistments so WAL appends never overwrite unrecovered log records.
    if !tx.tm.as_deref().is_none_or(TransactionManager::is_online) {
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
        enlistment_key: core::sync::atomic::AtomicPtr::new(enlistment_key.0),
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
    struct PersistedPinGuard<'a> {
        pins: Option<&'a AtomicUsize>,
        armed: core::cell::Cell<bool>,
    }
    impl Drop for PersistedPinGuard<'_> {
        fn drop(&mut self) {
            if self.armed.get()
                && let Some(pins) = self.pins
            {
                pins.try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(1))
                })
                .ok();
            }
        }
    }
    let tracks_outcome =
        (notification_mask & (TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK)) != 0;
    let persist_tm = tracks_outcome
        .then(|| tx.tm.as_deref())
        .flatten()
        .filter(|tm| !tm.volatile && !tm.log_file_name.is_empty());
    let pin_guard = PersistedPinGuard {
        pins: persist_tm.map(|tm| &tm.persisted_pins),
        armed: core::cell::Cell::new(false),
    };
    // Cover `en_ref`, `created_sd`, and `pin_guard` across WAL filesystem I/O so an
    // SEH unwind rolls back `persisted_pins` and drops owned objects cleanly.
    kcore::seh::drop_on_unwind(
        (en_ref, created_sd, pin_guard),
        |(en_ref, created_sd, pin_guard)| {
            if let Some(sd_bytes) = created_sd
                && !crate::object::security::set_typed(en_ref, sd_bytes)
            {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            if let Some(tm) = persist_tm {
                tm.persisted_pins.fetch_add(1, Ordering::AcqRel);
                pin_guard.armed.set(true);
                match tm.persist_record(&Record::Enlist {
                    rm_guid: guid_key(&rm.guid),
                    tx_guid: guid_key(&tx.guid),
                    en_guid: guid_key(&guid),
                    notification_mask,
                    recovery_info: Vec::new(),
                }) {
                    Ok(()) => {
                        en_ref.state.lock().persisted = true;
                        // Ownership of the pin now belongs to `en_ref` (`en_deleted`/`forget`).
                        pin_guard.armed.set(false);
                    }
                    Err(st) => return Err(st),
                }
            }
            let enroll_res = {
                let mut st = tx.state.lock();
                let (inner, witness) = st.split_mut();
                match inner.machine.enlist(notification_mask) {
                    Ok(en_id) => {
                        en_ref.id.store(en_id, Ordering::Release);
                        inner
                            .enlistments
                            .push((en_id, object::Weak::new(en_ref, witness)));
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            };
            if let Err(e) = enroll_res {
                let _ = en_ref.forget();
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
                            v.insert((object::Weak::new(en_ref, witness), parent_rm));
                        }
                        Entry::Occupied(_) => return Err(STATUS_OBJECT_NAME_COLLISION),
                    }
                }
                let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
                let h_attrs = nk_object::handles::Attributes {
                    inherit: (attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
                    protect_from_close: false,
                };
                let access = object::EN_TYPE.resolve_access(desired_access);
                handle::PendingHandle::reserve_typed(en_ref, access, h_attrs, kernel_handle)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
            })();
            match open_res {
                Ok(h) => Ok(h),
                Err(st) => {
                    let _ = en_ref.forget();
                    Err(st)
                }
            }
        },
    )
}

/// [`TmCreateEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcreateenlistment):
/// enlist `resource_manager` in `transaction` with `notification_mask` and
/// `enlistment_key`, returning a handle in `enlistment_handle`.
///
/// # Safety
/// `enlistment_handle` is writable; `resource_manager` and `transaction` are
/// live `RM_TYPE` and `TX_TYPE` objects.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn TmCreateEnlistment(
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
    let (attrs, explicit_sd) = if object_attributes.is_null() {
        (nk_ntabi::ob::OBJ_KERNEL_HANDLE, core::ptr::null())
    } else {
        // SAFETY: `object_attributes` is a readable kernel `OBJECT_ATTRIBUTES` per caller contract.
        let oa = unsafe { object_attributes.read_unaligned() };
        (oa.Attributes, oa.SecurityDescriptor.cast_const())
    };
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    // SAFETY: `explicit_sd` obeys `mode`.
    let created_sd = match unsafe {
        crate::security::assign_created_sd_with_parent(
            None,
            explicit_sd,
            false,
            object::EN_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm_ref = unsafe { object::ObRef::new_typed(resource_manager) };
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx_ref = unsafe { object::ObRef::new_typed(transaction) };
    // SAFETY: `mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(mode) };
    let res = kcore::seh::drop_on_unwind((rm_ref, tx_ref), |(rm_ref, tx_ref)| {
        create_enlistment_inner(
            rm_ref,
            tx_ref,
            &rq,
            desired_access,
            attrs,
            created_sd,
            create_options,
            notification_mask,
            EnlistmentKey(enlistment_key),
        )
        .and_then(handle::PendingHandle::publish)
    });
    match res {
        Ok(h) => {
            // SAFETY: `enlistment_handle` is writable per caller contract.
            unsafe { enlistment_handle.write_unaligned(h.as_raw()) };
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
pub(crate) unsafe extern "C" fn TmEnableCallbacks(
    resource_manager: *mut ResourceManager,
    callback_routine: Option<TmRmNotification>,
    rm_key: *mut c_void,
) -> NTSTATUS {
    if resource_manager.is_null() || callback_routine.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm = unsafe { &*resource_manager };
    let mut st = rm.state.lock();
    st.callback = kcore::seh::DriverFn::new(callback_routine);
    st.rm_key = rm_key.addr();
    STATUS_SUCCESS
}

macro_rules! tm_complete_export {
    ($doc:literal, $name:ident, $op:expr) => {
        #[doc = $doc]
        ///
        /// # Safety
        /// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
        pub(crate) unsafe extern "C" fn $name(
            enlistment: *mut Enlistment,
            tm_virtual_clock: *const i64,
        ) -> NTSTATUS {
            if enlistment.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let clk = if tm_virtual_clock.is_null() {
                None
            } else {
                // SAFETY: `tm_virtual_clock` is readable per caller contract.
                Some(unsafe { tm_virtual_clock.read_unaligned() })
            };
            // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
            let en = unsafe { object::ObRef::new_typed(enlistment) };
            kcore::seh::drop_on_unwind(en, |en| en.complete($op, clk))
        }
    };
}

tm_complete_export!(
    "[`TmPrePrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmprepreparecomplete).",
    TmPrePrepareComplete,
    EnlistmentOp::PrePrepare
);
tm_complete_export!(
    "[`TmPrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmpreparecomplete).",
    TmPrepareComplete,
    EnlistmentOp::Prepare
);
tm_complete_export!(
    "[`TmCommitComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcommitcomplete).",
    TmCommitComplete,
    EnlistmentOp::Commit
);
tm_complete_export!(
    "[`TmRollbackComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackcomplete).",
    TmRollbackComplete,
    EnlistmentOp::Rollback
);
tm_complete_export!(
    "[`TmRollbackEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackenlistment).",
    TmRollbackEnlistment,
    EnlistmentOp::RollbackEnlistment
);
tm_complete_export!(
    "[`TmReadOnlyEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreadonlyenlistment).",
    TmReadOnlyEnlistment,
    EnlistmentOp::ReadOnly
);

/// [`TmRecoverResourceManager`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrecoverresourcemanager):
/// complete RM recovery and deliver `TRANSACTION_NOTIFY_LAST_RECOVER`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub(crate) unsafe extern "C" fn TmRecoverResourceManager(
    resource_manager: *mut ResourceManager,
) -> NTSTATUS {
    if resource_manager.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm_ref = unsafe { object::ObRef::new_typed(resource_manager) };
    ResourceManager::recover(rm_ref)
}

/// [`TmReferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `key` is writable.
pub(crate) unsafe extern "C" fn TmReferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    key: *mut *mut c_void,
) -> NTSTATUS {
    if enlistment.is_null() || key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { &*enlistment };
    en.key_refs.fetch_add(1, Ordering::AcqRel);
    let k = en.enlistment_key.load(Ordering::Acquire);
    // SAFETY: `key` is writable per caller contract.
    unsafe { key.write_unaligned(k) };
    STATUS_SUCCESS
}

/// [`TmDereferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmdereferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `last_reference` is null or writable.
pub(crate) unsafe extern "C" fn TmDereferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    last_reference: *mut u8,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { &*enlistment };
    let prev = en
        .key_refs
        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            Some(c.saturating_sub(1))
        })
        .unwrap_or(0);
    if !last_reference.is_null() {
        // SAFETY: `last_reference` is writable per caller contract.
        unsafe { last_reference.write_unaligned(u8::from(prev <= 1)) };
    }
    STATUS_SUCCESS
}

/// [`TmRequestOutcomeEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrequestoutcomeenlistment):
/// deliver the transaction's known outcome (`COMMIT` or `ROLLBACK`) to `enlistment`.
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub(crate) unsafe extern "C" fn TmRequestOutcomeEnlistment(
    enlistment: *mut Enlistment,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { object::ObRef::new_typed(enlistment) };
    kcore::seh::drop_on_unwind(en, |en| en.request_outcome())
}

/// [`TmGetTransactionId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmgettransactionid).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object; `transaction_id` is writable.
pub(crate) unsafe extern "C" fn TmGetTransactionId(
    transaction: *mut Transaction,
    transaction_id: *mut GUID,
) {
    if transaction.is_null() || transaction_id.is_null() {
        return;
    }
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx = unsafe { &*transaction };
    // SAFETY: `transaction_id` is writable per caller contract.
    unsafe { transaction_id.write_unaligned(tx.guid) };
}

/// [`TmIsTransactionActive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmistransactionactive).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object.
pub(crate) unsafe extern "C" fn TmIsTransactionActive(transaction: *mut Transaction) -> u8 {
    if transaction.is_null() {
        return 0;
    }
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx = unsafe { &*transaction };
    u8::from(tx.state.lock().machine.is_active())
}

/// [`TmIsKTMCommitCoordinator`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmisktmcommitcoordinator):
/// NK's KTM is always the commit coordinator for local transactions.
pub(crate) extern "C" fn TmIsKTMCommitCoordinator(transaction: *mut Transaction) -> u8 {
    u8::from(!transaction.is_null())
}

/// [`TmCurrentTransaction`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcurrenttransaction):
/// return the current thread's active transaction object, or null if none.
pub(crate) extern "C" fn TmCurrentTransaction() -> *mut Transaction {
    core::ptr::null_mut()
}
