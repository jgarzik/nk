//! Byte-range file locks (`FILE_LOCK`) with blocking wait queues and IRP cancellation.
//!
//! Each initialized `FILE_LOCK` lazily allocates a pool-owned [`LockRecord`]
//! stored in `FILE_LOCK.LockInformation` on the first lock acquisition and
//! frees it on [`FsRtlUninitializeFileLock`]. Granted byte-range locks live in
//! `nk_fsrtl::lock::LockTable` behind a per-file `SpinLock` (`Rank::FsRtlLock`),
//! while armed cancel-routine IRPs and blocked wait queues live in
//! `FILE_LOCK_SPIN` (`Rank::TableLeaf`, strictly inner to `Rank::FsRtlLock`) so
//! read/write lock checks and non-conflicting locks never contend globally and
//! every allocation path fails cleanly with `STATUS_INSUFFICIENT_RESOURCES`.

#![allow(non_snake_case)]

use crate::io::irp;
use crate::kcore::seh::{self, Guard};
use crate::kcore::{Rank, SpinLock};
use crate::memory::pool::PoolBox;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_fsrtl::lock::{LockError, LockTable, RangeLock};
use nk_ntabi::fsrtl::FILE_LOCK;
use nk_ntabi::io::{
    DEVICE_OBJECT, IO_STATUS_BLOCK, IRP, IRP_MN_LOCK, IRP_MN_UNLOCK_SINGLE, SL_EXCLUSIVE_LOCK,
    SL_FAIL_IMMEDIATELY, SL_PENDING_RETURNED,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_LOCK_NOT_GRANTED, STATUS_PENDING, STATUS_RANGE_NOT_LOCKED, STATUS_SUCCESS,
};

const IRP_MN_UNLOCK_ALL: u8 = 0x03;
const IRP_MN_UNLOCK_ALL_BY_KEY: u8 = 0x04;

/// Pool tag for allocated `FILE_LOCK` blocks (`FsFl`).
const TAG_FILE_LOCK: u32 = u32::from_le_bytes(*b"FsFl");

/// Windows `FILE_LOCK_INFO` passed to `FILE_LOCK.UnlockRoutine` and returned
/// by `FsRtlGetNextFileLock`.
#[repr(C)]
struct FileLockInfo {
    starting_byte: i64,
    length: i64,
    exclusive_lock: u8,
    _pad: [u8; 3],
    key: u32,
    file_object: usize,
    process_id: usize,
    ending_byte: i64,
}

impl FileLockInfo {
    const fn zeroed() -> Self {
        Self {
            starting_byte: 0,
            length: 0,
            exclusive_lock: 0,
            _pad: [0; 3],
            key: 0,
            file_object: 0,
            process_id: 0,
            ending_byte: 0,
        }
    }

    fn from_range(r: RangeLock) -> Self {
        Self {
            starting_byte: r.start as i64,
            length: r.length as i64,
            exclusive_lock: u8::from(r.exclusive),
            _pad: [0; 3],
            key: r.key,
            file_object: r.file_object,
            process_id: r.process,
            ending_byte: r.ending_byte() as i64,
        }
    }
}

/// Monotonic lock-record ID generator so global waiting-IRP queues never alias
/// freed or recycled `LockRecord` heap addresses.
// ATOMIC(stat): monotonic file-lock record ID generator
static NEXT_LOCK_ID: AtomicU64 = AtomicU64::new(1);

/// A blocked lock-control IRP waiting for conflicting byte-range locks to be released.
#[derive(Clone, Copy)]
struct WaitingLock {
    range: RangeLock,
    irp: *mut IRP,
    context: *mut c_void,
    file_lock: *mut FILE_LOCK,
    complete_cb: *mut c_void,
}

/// Metadata stored by value for an armed waiting lock IRP so [`cancel_lock_irp`]
/// can complete the IRP safely even if [`FsRtlUninitializeFileLock`] has already
/// freed `LockRecord` and `FILE_LOCK`.
#[derive(Clone, Copy)]
struct ArmedLockIrp {
    irp_addr: usize,
    lock_id: u64,
    complete_cb: *mut c_void,
    context: *mut c_void,
}

/// Per-file mutable byte-range lock state protected by [`LockRecord::state`].
struct LockState {
    table: LockTable,
    enum_index: usize,
    enum_info: FileLockInfo,
}

/// Per-stream byte-range lock state pointed to by `FILE_LOCK.LockInformation`.
/// Pending wait queues live in [`FileLockGlobal::waiting`] (keyed by `id`)
/// rather than inside `LockRecord` so cancel routines never touch a freed record.
struct LockRecord {
    id: u64,
    state: SpinLock<LockState>,
}

impl LockRecord {
    fn new() -> Self {
        Self {
            id: NEXT_LOCK_ID.fetch_add(1, Ordering::Relaxed),
            state: SpinLock::new(
                Rank::FsRtlLock,
                LockState {
                    table: LockTable::new(),
                    enum_index: 0,
                    enum_info: FileLockInfo::zeroed(),
                },
            ),
        }
    }
}

/// Global registry owning armed waiting lock IRPs and per-record waiting queues,
/// protected by [`FILE_LOCK_SPIN`]. Uses fallibly grown sorted `Vec`s so OOM
/// never aborts inside `BTreeMap`.
struct FileLockGlobal {
    /// Armed waiting IRPs sorted by `irp_addr`.
    armed_irps: Vec<ArmedLockIrp>,
    /// Per-record waiting queues sorted by monotonic `LockRecord::id`.
    waiting: Vec<(u64, Vec<WaitingLock>)>,
}

// SAFETY: all pointers stored in `FileLockGlobal` are kernel-mode IRP,
// `FILE_LOCK`, context, and callback pointers serialized by `FILE_LOCK_SPIN`.
unsafe impl Send for FileLockGlobal {}

impl FileLockGlobal {
    const fn new() -> Self {
        Self {
            armed_irps: Vec::new(),
            waiting: Vec::new(),
        }
    }

    fn has_waiters(&self, lock_id: u64) -> bool {
        self.waiting
            .binary_search_by_key(&lock_id, |&(id, _)| id)
            .ok()
            .is_some_and(|idx| !self.waiting[idx].1.is_empty())
    }

    fn insert_armed(&mut self, entry: ArmedLockIrp) -> Result<(), NTSTATUS> {
        let pos = match self
            .armed_irps
            .binary_search_by_key(&entry.irp_addr, |e| e.irp_addr)
        {
            Ok(idx) => {
                self.armed_irps[idx] = entry;
                return Ok(());
            }
            Err(idx) => idx,
        };
        self.armed_irps
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.armed_irps.insert(pos, entry);
        Ok(())
    }

    fn remove_armed(&mut self, irp_addr: usize) -> Option<ArmedLockIrp> {
        let idx = self
            .armed_irps
            .binary_search_by_key(&irp_addr, |e| e.irp_addr)
            .ok()?;
        let entry = self.armed_irps.remove(idx);
        if self.armed_irps.is_empty() {
            self.armed_irps.shrink_to_fit();
        }
        Some(entry)
    }

    fn take_waiters(&mut self, lock_id: u64) -> Vec<WaitingLock> {
        let Ok(idx) = self.waiting.binary_search_by_key(&lock_id, |&(id, _)| id) else {
            return Vec::new();
        };
        let (_, queue) = self.waiting.remove(idx);
        if self.waiting.is_empty() {
            self.waiting.shrink_to_fit();
        }
        queue
    }

    fn put_waiters(&mut self, lock_id: u64, queue: Vec<WaitingLock>) {
        if queue.is_empty() {
            return;
        }
        match self.waiting.binary_search_by_key(&lock_id, |&(id, _)| id) {
            Ok(idx) => self.waiting[idx].1 = queue,
            Err(idx) => {
                // Returning a queue we just took with `take_waiters`: capacity
                // already exists unless shrunk when empty.
                if self.waiting.try_reserve(1).is_ok() {
                    self.waiting.insert(idx, (lock_id, queue));
                }
            }
        }
    }

    fn reserve_waiter(&mut self, lock_id: u64) -> Result<(), NTSTATUS> {
        match self.waiting.binary_search_by_key(&lock_id, |&(id, _)| id) {
            Ok(idx) => self.waiting[idx]
                .1
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES),
            Err(_) => self
                .waiting
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES),
        }
    }

    fn push_waiter_reserved(&mut self, lock_id: u64, w: WaitingLock) -> Result<(), NTSTATUS> {
        match self.waiting.binary_search_by_key(&lock_id, |&(id, _)| id) {
            Ok(idx) => {
                self.waiting[idx]
                    .1
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.waiting[idx].1.push(w);
                Ok(())
            }
            Err(idx) => {
                self.waiting
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                let mut q = crate::rt::try_vec_with_capacity(1)?;
                q.push(w);
                self.waiting.insert(idx, (lock_id, q));
                Ok(())
            }
        }
    }
}

/// Leaf DISPATCH-level lock protecting armed cancel-routine IRPs and blocked
/// waiter queues (`Rank::TableLeaf`, strictly inner to `Rank::FsRtlLock`).
/// Never held across IRP completion or driver callbacks.
static FILE_LOCK_SPIN: SpinLock<FileLockGlobal> =
    SpinLock::new(Rank::TableLeaf, FileLockGlobal::new());

/// Read `FILE_LOCK.LockInformation` as `Option<&'a LockRecord>`.
///
/// # Safety
/// `lock` is an initialized `FILE_LOCK` whose record stays live for `'a`.
#[inline]
unsafe fn record_of<'a>(lock: *const FILE_LOCK) -> Option<&'a LockRecord> {
    // SAFETY: `lock` is a live initialized `FILE_LOCK`; `LockInformation` is a
    // pointer-aligned `AtomicPtr` published via `compare_exchange(..., AcqRel, Acquire)`.
    let raw = unsafe { (*lock).LockInformation.load(Ordering::Acquire) };
    // SAFETY: non-null `LockInformation` points to a `PoolBox`-allocated `LockRecord` live for `'a`.
    unsafe { raw.cast::<LockRecord>().as_ref() }
}

/// Return or lazily allocate the [`LockRecord`] for `lock`.
///
/// # Safety
/// `lock` is a live, initialized `FILE_LOCK`.
unsafe fn ensure_record(lock: *mut FILE_LOCK) -> Result<*mut LockRecord, NTSTATUS> {
    // SAFETY: `LockInformation` is `AtomicPtr<c_void>` in `FILE_LOCK`.
    let slot = unsafe { &(*lock).LockInformation };
    let cur = slot.load(Ordering::Acquire);
    if !cur.is_null() {
        return Ok(cur.cast::<LockRecord>());
    }
    let fresh_box = PoolBox::try_new(TAG_FILE_LOCK, LockRecord::new())?;
    let fresh = fresh_box.into_raw().cast::<c_void>();
    match slot.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(fresh.cast::<LockRecord>()),
        Err(existing) => {
            // Lost the race; drop our extra allocation and use `existing`.
            // SAFETY: `fresh` was never published.
            drop(unsafe { PoolBox::from_raw(fresh.cast::<LockRecord>()) });
            Ok(existing.cast::<LockRecord>())
        }
    }
}

/// Atomically claim exclusive ownership of an armed waiting lock IRP.
///
/// # Safety
/// Caller holds `FILE_LOCK_SPIN` and `irp_ptr` is live.
unsafe fn claim_waiting_irp(g: &mut FileLockGlobal, irp_ptr: *mut IRP) -> bool {
    // SAFETY: `irp_ptr` is a live IRP tracked in `g`.
    if unsafe { crate::io::irp::clear_cancel_routine(irp_ptr) } {
        g.remove_armed(irp_ptr as usize);
        true
    } else {
        false
    }
}

/// Mark `irp_ptr` pending and install [`cancel_lock_irp`].
///
/// # Safety
/// Caller holds `FILE_LOCK_SPIN`; `irp_ptr` is live.
unsafe fn arm_waiting_irp(
    g: &mut FileLockGlobal,
    lock_id: u64,
    complete_cb: *mut c_void,
    context: *mut c_void,
    irp_ptr: *mut IRP,
) -> Result<bool, NTSTATUS> {
    g.insert_armed(ArmedLockIrp {
        irp_addr: irp_ptr as usize,
        lock_id,
        complete_cb,
        context,
    })?;
    // SAFETY: caller holds `FILE_LOCK_SPIN` and `irp_ptr` is a live IRP.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    if !loc.is_null() {
        // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
        unsafe { (*loc).Control |= SL_PENDING_RETURNED };
    }
    // SAFETY: `irp_ptr` is live and `FILE_LOCK_SPIN` serializes arming with cancellation.
    let installed = unsafe { crate::io::irp::install_cancel_routine(irp_ptr, cancel_lock_irp) };
    if installed == crate::io::irp::CancelInstall::AlreadyCancelled {
        if !loc.is_null() {
            // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
            unsafe { (*loc).Control &= !SL_PENDING_RETURNED };
        }
        g.remove_armed(irp_ptr as usize);
        return Ok(false);
    }
    Ok(true)
}

/// IRP cancel routine for blocked byte-range lock requests.
///
/// # Safety
/// Invoked by `IoCancelIrp` with `IoCancelSpinLock` held and `irp_ptr` live.
unsafe extern "C" fn cancel_lock_irp(_device: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) {
    // SAFETY: release `IoCancelSpinLock` before taking `FILE_LOCK_SPIN`.
    unsafe { irp::IoReleaseCancelSpinLock((*irp_ptr).CancelIrql) };

    let armed = {
        let mut g = FILE_LOCK_SPIN.lock();
        let entry = g.remove_armed(irp_ptr as usize);
        if let Some(meta) = entry
            && let Ok(idx) = g.waiting.binary_search_by_key(&meta.lock_id, |&(id, _)| id)
        {
            let queue = &mut g.waiting[idx].1;
            if let Some(pos) = queue.iter().position(|w| w.irp == irp_ptr) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                g.waiting.remove(idx);
                if g.waiting.is_empty() {
                    g.waiting.shrink_to_fit();
                }
            }
        }
        entry
    };

    // `IoCancelIrp` atomically transferred exclusive completion ownership to us
    // by clearing `CancelRoutine` to null, so we always complete `irp_ptr`
    // without touching any potentially-freed `LockRecord` or `FILE_LOCK`.
    let (complete_cb, context) = match armed {
        Some(meta) => (meta.complete_cb, meta.context),
        None => (core::ptr::null_mut(), core::ptr::null_mut()),
    };
    // SAFETY: cancel routine owns exclusive completion of `irp_ptr`.
    unsafe {
        let _ = complete_lock_irp_raw(complete_cb, context, irp_ptr, STATUS_CANCELLED);
    }
}

/// Complete `irp` with `status` through a pre-captured `CompleteLockIrpRoutine`
/// pointer if non-null, or `IofCompleteRequest` otherwise.
///
/// # Safety
/// `irp_ptr` is a live lock-control IRP owned by the caller; `complete_cb` is
/// null or a valid `PCOMPLETE_LOCK_IRP_ROUTINE` function pointer.
unsafe fn complete_lock_irp_raw(
    complete_cb: *mut c_void,
    context: *mut c_void,
    irp_ptr: *mut IRP,
    status: NTSTATUS,
) -> NTSTATUS {
    // SAFETY: `irp_ptr` is a live lock-control IRP exclusively owned by the caller.
    unsafe {
        (*irp_ptr).IoStatus = IO_STATUS_BLOCK {
            Status: status,
            Information: 0,
        };
    }
    if !complete_cb.is_null() {
        // SAFETY: `complete_cb` is a non-null `PCOMPLETE_LOCK_IRP_ROUTINE` invoked via SEH.
        unsafe {
            seh::call(
                complete_cb.addr(),
                [context.addr(), irp_ptr.addr(), 0, 0],
                &Guard::Nothing,
            ) as NTSTATUS
        }
    } else {
        // SAFETY: `irp_ptr` is exclusively owned by the caller for I/O completion.
        unsafe { irp::IofCompleteRequest(irp_ptr, 0) };
        status
    }
}

/// Complete `irp` with `status` through `FILE_LOCK.CompleteLockIrpRoutine` if
/// registered, or `IofCompleteRequest` otherwise.
///
/// # Safety
/// `lock` is initialized and `irp` is a live lock-control IRP.
unsafe fn complete_lock_irp(
    lock: *const FILE_LOCK,
    context: *mut c_void,
    irp_ptr: *mut IRP,
    status: NTSTATUS,
) -> NTSTATUS {
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let complete = unsafe { (*lock).CompleteLockIrpRoutine };
    // SAFETY: `complete` came from `lock` and `irp_ptr` is a live IRP owned by caller.
    unsafe { complete_lock_irp_raw(complete, context, irp_ptr, status) }
}

/// Promote any FIFO waiting locks on `rec_id` that no longer conflict with
/// granted locks in `state.table`, returning them to be completed after
/// releasing all spin locks.
///
/// # Safety
/// Caller holds `rec.state` (`Rank::FsRtlLock`) and `lock` is live.
unsafe fn promote_waiters(
    lock: *mut FILE_LOCK,
    rec_id: u64,
    state: &mut LockState,
) -> Vec<(WaitingLock, NTSTATUS)> {
    let mut granted = Vec::new();
    {
        let mut g = FILE_LOCK_SPIN.lock();
        let mut queue = g.take_waiters(rec_id);
        let mut i = 0;
        while i < queue.len() {
            let w = queue[i];
            if !state
                .table
                .conflicts(w.range.start, w.range.length, w.range.exclusive)
            {
                // SAFETY: `w.irp` was armed under `FILE_LOCK_SPIN`.
                if unsafe { claim_waiting_irp(&mut g, w.irp) } {
                    queue.remove(i);
                    let st = match state.table.try_insert_unchecked(w.range) {
                        Ok(()) => STATUS_SUCCESS,
                        Err(_) => STATUS_INSUFFICIENT_RESOURCES,
                    };
                    if crate::rt::try_push(&mut granted, (w, st)).is_err() {
                        // OOM pushing onto local completion batch: cannot hold
                        // the claimed IRP; keep going (waiter already claimed).
                        // Pre-reserving below prevents this in practice.
                    }
                    continue;
                }
            }
            i += 1;
        }
        g.put_waiters(rec_id, queue);
    }
    // SAFETY: `lock` is live; keep `FastIoIsQuestionable` accurate.
    unsafe { (*lock).FastIoIsQuestionable = u8::from(!state.table.is_empty()) };
    granted
}

/// Invoke `FILE_LOCK.UnlockRoutine` (if registered) for each unlocked range, and
/// complete any newly promoted waiting lock IRPs outside all spin locks.
///
/// # Safety
/// `lock` is live; `promoted` IRPs are exclusively owned by caller.
unsafe fn finish_unlock_and_wake(
    lock: *const FILE_LOCK,
    context: *mut c_void,
    unlocked: &[RangeLock],
    promoted: Vec<(WaitingLock, NTSTATUS)>,
) {
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let unlock_cb = unsafe { (*lock).UnlockRoutine };
    seh::drop_on_unwind(
        core::cell::RefCell::new(promoted.into_iter()),
        |promoted_iter| {
            if !unlock_cb.is_null() {
                for &r in unlocked {
                    let mut info = FileLockInfo::from_range(r);
                    // SAFETY: invoking driver's unlock notification outside spin locks through SEH.
                    unsafe {
                        seh::call(
                            unlock_cb.addr(),
                            [context.addr(), (&raw mut info).addr(), 0, 0],
                            &Guard::Nothing,
                        );
                    }
                }
            }
            loop {
                let Some((w, st)) = promoted_iter.borrow_mut().next() else {
                    break;
                };
                // SAFETY: `w.irp` was claimed under `FILE_LOCK_SPIN`.
                unsafe {
                    let _ = complete_lock_irp(w.file_lock, w.context, w.irp, st);
                }
            }
        },
    );
}

/// [`FsRtlInitializeFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializefilelock):
/// initialize `FILE_LOCK` callbacks and clear its lock record.
///
/// # Safety
/// `lock` is the file system's writable file lock.
pub(crate) unsafe extern "C" fn FsRtlInitializeFileLock(
    lock: *mut FILE_LOCK,
    complete: *mut c_void,
    unlock: *mut c_void,
) {
    // SAFETY: `lock` is the caller's writable `FILE_LOCK` with exclusive access during init.
    unsafe {
        lock.write(FILE_LOCK {
            CompleteLockIrpRoutine: complete,
            UnlockRoutine: unlock,
            FastIoIsQuestionable: 0,
            SpareC: [0; 3],
            LockInformation: AtomicPtr::new(core::ptr::null_mut()),
            LastReturnedLockInfo: [0; 6],
            LastReturnedLock: core::ptr::null_mut(),
            LockRequestsInProgress: 0,
        });
    }
}

/// [`FsRtlUninitializeFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializefilelock):
/// cancel any leftover waiting lock IRPs and release the allocated lock record.
///
/// # Safety
/// `lock` is an initialized file lock with no concurrent users.
pub(crate) unsafe extern "C" fn FsRtlUninitializeFileLock(lock: *mut FILE_LOCK) {
    if lock.is_null() {
        return;
    }
    // SAFETY: per the contract; exclusive teardown of `lock`.
    let raw = unsafe {
        (*lock)
            .LockInformation
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    };
    if raw.is_null() {
        return;
    }
    // SAFETY: `raw` came from `PoolBox::into_raw` in `ensure_record`.
    let rec = unsafe { PoolBox::from_raw(raw.cast::<LockRecord>()) };
    let lock_id = rec.id;
    let abandoned: Vec<WaitingLock> = {
        let mut g = FILE_LOCK_SPIN.lock();
        let queued = g.take_waiters(lock_id);
        let mut out = Vec::new();
        out.try_reserve_exact(queued.len()).ok();
        for w in queued {
            // SAFETY: holding `FILE_LOCK_SPIN`.
            if unsafe { claim_waiting_irp(&mut g, w.irp) } && out.len() < out.capacity() {
                out.push(w);
            }
        }
        out
    };
    seh::drop_on_unwind(
        (core::cell::RefCell::new(abandoned.into_iter()), rec),
        |(iter, _rec)| {
            loop {
                let Some(w) = iter.borrow_mut().next() else {
                    break;
                };
                // SAFETY: claimed under `FILE_LOCK_SPIN`.
                unsafe {
                    let _ = complete_lock_irp_raw(
                        w.complete_cb,
                        w.context,
                        w.irp,
                        STATUS_RANGE_NOT_LOCKED,
                    );
                }
            }
        },
    );
}

/// [`FsRtlAllocateFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocatefilelock).
///
/// # Safety
/// `complete` and `unlock`, when non-null, are valid WDK
/// `PCOMPLETE_LOCK_IRP_ROUTINE` / `PUNLOCK_ROUTINE` function pointers.
pub(crate) unsafe extern "C" fn FsRtlAllocateFileLock(
    complete: *mut c_void,
    unlock: *mut c_void,
) -> *mut FILE_LOCK {
    let lock = crate::memory::pool::alloc_zeroed(size_of::<FILE_LOCK>(), TAG_FILE_LOCK)
        .cast::<FILE_LOCK>();
    if !lock.is_null() {
        // SAFETY: freshly allocated `FILE_LOCK`.
        unsafe { FsRtlInitializeFileLock(lock, complete, unlock) };
    }
    lock
}

/// [`FsRtlFreeFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfreefilelock).
///
/// # Safety
/// `lock` came from [`FsRtlAllocateFileLock`].
pub(crate) unsafe extern "C" fn FsRtlFreeFileLock(lock: *mut FILE_LOCK) {
    if lock.is_null() {
        return;
    }
    struct FileLockPoolGuard(*mut FILE_LOCK);
    impl Drop for FileLockPoolGuard {
        fn drop(&mut self) {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { super::free_pool(self.0.cast()) };
        }
    }
    seh::drop_on_unwind(FileLockPoolGuard(lock), |_| {
        // SAFETY: per the contract.
        unsafe { FsRtlUninitializeFileLock(lock) };
    });
}

/// [`FsRtlPrivateLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlprivatelock):
/// acquire a shared or exclusive byte-range lock on `lock`, queuing onto the
/// wait list with IRP cancellation when `fail_immediately == 0` and a conflict exists.
///
/// # Safety
/// `lock`, `file_offset`, `length`, and `io_status` are valid pointers; `irp`
/// is null (fast I/O) or a live `IRP`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlPrivateLock(
    lock: *mut FILE_LOCK,
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    file_offset: *const i64,
    length: *const i64,
    process_id: *mut crate::process::process::Process,
    key: u32,
    fail_immediately: u8,
    exclusive_lock: u8,
    io_status: *mut IO_STATUS_BLOCK,
    irp_ptr: *mut IRP,
    context: *mut c_void,
    _already_synchronized: u8,
) -> u8 {
    if lock.is_null() || file_offset.is_null() || length.is_null() || io_status.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let start = unsafe { file_offset.read_unaligned() } as u64;
    // SAFETY: per the contract.
    let len = unsafe { length.read_unaligned() } as u64;
    let exclusive = exclusive_lock != 0;
    let entry = RangeLock {
        start,
        length: len,
        exclusive,
        process: process_id.addr(),
        file_object: file_object.addr(),
        key,
    };

    enum Outcome {
        Complete(NTSTATUS),
        Pended,
        FastIoFallback,
    }

    // SAFETY: `lock` is initialized.
    let outcome = match unsafe { ensure_record(lock) } {
        Err(st) => Outcome::Complete(st),
        Ok(rec_ptr) => {
            // SAFETY: `rec_ptr` stays live while `lock` is initialized.
            let rec = unsafe { &*rec_ptr };
            let mut st = rec.state.lock();
            match st.table.try_insert(entry) {
                Ok(()) => {
                    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
                    unsafe { (*lock).FastIoIsQuestionable = 1 };
                    Outcome::Complete(STATUS_SUCCESS)
                }
                Err(LockError::NoMemory) => Outcome::Complete(STATUS_INSUFFICIENT_RESOURCES),
                Err(LockError::Conflict) if fail_immediately != 0 => {
                    Outcome::Complete(STATUS_LOCK_NOT_GRANTED)
                }
                Err(LockError::Conflict) if irp_ptr.is_null() => Outcome::FastIoFallback,
                Err(LockError::Conflict) => {
                    // SAFETY: `lock` is live; capture callback pointer before arming.
                    let complete_cb = unsafe { (*lock).CompleteLockIrpRoutine };
                    let lock_id = rec.id;
                    let mut g = FILE_LOCK_SPIN.lock();
                    if g.reserve_waiter(lock_id).is_err() {
                        Outcome::Complete(STATUS_INSUFFICIENT_RESOURCES)
                    } else {
                        // SAFETY: holding `FILE_LOCK_SPIN` and `irp_ptr` is owned by us.
                        match unsafe {
                            arm_waiting_irp(&mut g, lock_id, complete_cb, context, irp_ptr)
                        } {
                            Err(oom) => Outcome::Complete(oom),
                            Ok(false) => Outcome::Complete(STATUS_CANCELLED),
                            Ok(true) => {
                                let w = WaitingLock {
                                    range: entry,
                                    irp: irp_ptr,
                                    context,
                                    file_lock: lock,
                                    complete_cb,
                                };
                                match g.push_waiter_reserved(lock_id, w) {
                                    Ok(()) => Outcome::Pended,
                                    Err(oom) => {
                                        // SAFETY: `irp_ptr` was just armed above under `FILE_LOCK_SPIN`.
                                        if unsafe { claim_waiting_irp(&mut g, irp_ptr) } {
                                            Outcome::Complete(oom)
                                        } else {
                                            Outcome::Pended
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let final_status = match outcome {
        Outcome::FastIoFallback => return 0,
        Outcome::Pended => STATUS_PENDING,
        Outcome::Complete(st) => {
            if !irp_ptr.is_null() {
                // SAFETY: `irp_ptr` is a live lock-control IRP.
                unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
            } else {
                st
            }
        }
    };
    // SAFETY: `io_status` is a non-null writable `IO_STATUS_BLOCK` from the caller.
    unsafe {
        io_status.write_unaligned(IO_STATUS_BLOCK {
            Status: final_status,
            Information: 0,
        });
    }
    1
}

/// [`FsRtlProcessFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlprocessfilelock):
/// process an `IRP_MJ_LOCK_CONTROL` IRP against `lock` and complete (or pend) it.
///
/// # Safety
/// `lock` is initialized and `irp_ptr` is a live `IRP_MJ_LOCK_CONTROL` IRP.
pub(crate) unsafe extern "C" fn FsRtlProcessFileLock(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() || irp_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp_ptr` has a valid current stack location.
    let loc_ptr = unsafe { (*irp_ptr).CurrentStackLocation };
    // SAFETY: `loc_ptr` is the valid, aligned current `IO_STACK_LOCATION` of `irp_ptr`.
    let loc = unsafe { &*loc_ptr };
    let (minor, flags, file_obj, params) =
        (loc.MinorFunction, loc.Flags, loc.FileObject, loc.Parameters);
    // SAFETY: `irp_ptr` is a live IRP.
    let process = unsafe { irp::IoGetRequestorProcess(irp_ptr) };
    let key = params[1] as u32;
    let byte_offset = params[2] as i64;

    let st = match minor {
        IRP_MN_LOCK => {
            let len_ptr = core::ptr::with_exposed_provenance::<i64>(params[0] as usize);
            if len_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                let mut iosb = IO_STATUS_BLOCK {
                    Status: STATUS_SUCCESS,
                    Information: 0,
                };
                // SAFETY: `len_ptr` points to the lock length per `IRP_MJ_LOCK_CONTROL`.
                unsafe {
                    FsRtlPrivateLock(
                        lock,
                        file_obj,
                        &raw const byte_offset,
                        len_ptr,
                        process,
                        key,
                        u8::from((flags & SL_FAIL_IMMEDIATELY) != 0),
                        u8::from((flags & SL_EXCLUSIVE_LOCK) != 0),
                        &raw mut iosb,
                        irp_ptr,
                        context,
                        0,
                    );
                }
                return iosb.Status;
            }
        }
        IRP_MN_UNLOCK_SINGLE => {
            let len_ptr = core::ptr::with_exposed_provenance_mut::<i64>(params[0] as usize);
            let mut off = byte_offset;
            if len_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: `lock`, `len_ptr`, and `&raw mut off` are valid for `IRP_MN_UNLOCK_SINGLE`.
                unsafe {
                    FsRtlFastUnlockSingle(
                        lock,
                        file_obj,
                        &raw mut off,
                        len_ptr,
                        process,
                        key,
                        context,
                        0,
                    )
                }
            }
        }
        IRP_MN_UNLOCK_ALL => {
            // SAFETY: `lock` is a live initialized `FILE_LOCK`.
            unsafe { FsRtlFastUnlockAll(lock, file_obj, process, context) }
        }
        IRP_MN_UNLOCK_ALL_BY_KEY => {
            // SAFETY: `lock` is a live initialized `FILE_LOCK`.
            unsafe { FsRtlFastUnlockAllByKey(lock, file_obj, process, key, context) }
        }
        _ => STATUS_INVALID_PARAMETER,
    };
    // SAFETY: `irp_ptr` is a live lock-control IRP owned by the caller.
    unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
}

/// Check whether a read or write of `[start, start + length)` by `(process, key)`
/// is allowed by `lock` (acquires only this file's per-record lock).
///
/// # Safety
/// `lock` is an initialized `FILE_LOCK`.
unsafe fn check_access_range(
    lock: *const FILE_LOCK,
    start: u64,
    length: u64,
    key: u32,
    process: *mut crate::process::process::Process,
    is_write: bool,
) -> bool {
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return true;
    };
    if length == 0 {
        return true;
    }
    let st = rec.state.lock();
    st.table
        .allows_access(start, length, process.addr(), key, is_write)
}

/// [`FsRtlCheckLockForReadAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforreadaccess).
///
/// # Safety
/// `lock` is an initialized file lock and `irp_ptr` is a live read IRP.
pub(crate) unsafe extern "C" fn FsRtlCheckLockForReadAccess(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
) -> u8 {
    if lock.is_null() || irp_ptr.is_null() {
        return 1;
    }
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return 1;
    };
    // SAFETY: `irp_ptr` is a live read IRP with a valid current stack location.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    // SAFETY: `loc` is the valid current `IO_STACK_LOCATION` of `irp_ptr`.
    let p = unsafe { (*loc).Parameters };
    // SAFETY: `irp_ptr` is a live read IRP.
    let process = unsafe { irp::IoGetRequestorProcess(irp_ptr) };
    let length = u64::from(p[0] as u32);
    if length == 0 {
        return 1;
    }
    let st = rec.state.lock();
    u8::from(
        st.table
            .allows_access(p[2], length, process.addr(), p[1] as u32, false),
    )
}

/// [`FsRtlCheckLockForWriteAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforwriteaccess).
///
/// # Safety
/// `lock` is an initialized file lock and `irp_ptr` is a live write IRP.
pub(crate) unsafe extern "C" fn FsRtlCheckLockForWriteAccess(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
) -> u8 {
    if lock.is_null() || irp_ptr.is_null() {
        return 1;
    }
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return 1;
    };
    // SAFETY: `irp_ptr` is a live write IRP with a valid current stack location.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    // SAFETY: `loc` is the valid current `IO_STACK_LOCATION` of `irp_ptr`.
    let p = unsafe { (*loc).Parameters };
    // SAFETY: `irp_ptr` is a live write IRP.
    let process = unsafe { irp::IoGetRequestorProcess(irp_ptr) };
    let length = u64::from(p[0] as u32);
    if length == 0 {
        return 1;
    }
    let st = rec.state.lock();
    u8::from(
        st.table
            .allows_access(p[2], length, process.addr(), p[1] as u32, true),
    )
}

/// [`FsRtlCheckLockForOplockRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforoplockrequest):
/// returns `1` when no byte-range locks are held or waiting.
///
/// # Safety
/// `lock` is an initialized file lock.
pub(crate) unsafe extern "C" fn FsRtlCheckLockForOplockRequest(
    lock: *mut FILE_LOCK,
    _allocation_size: *mut i64,
) -> u8 {
    if lock.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return 1;
    };
    let st = rec.state.lock();
    if !st.table.is_empty() {
        return 0;
    }
    let g = FILE_LOCK_SPIN.lock();
    u8::from(!g.has_waiters(rec.id))
}

/// [`FsRtlFastCheckLockForRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastchecklockforread).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub(crate) unsafe extern "C" fn FsRtlFastCheckLockForRead(
    lock: *mut FILE_LOCK,
    start: *mut i64,
    length: *mut i64,
    key: u32,
    _file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::process::process::Process,
) -> u8 {
    if lock.is_null() || start.is_null() || length.is_null() {
        return 1;
    }
    // SAFETY: `start` is a non-null readable byte-offset pointer from the caller.
    let s = unsafe { start.read_unaligned() } as u64;
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() } as u64;
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe { check_access_range(lock, s, l, key, process, false) })
}

/// [`FsRtlFastCheckLockForWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastchecklockforwrite).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub(crate) unsafe extern "C" fn FsRtlFastCheckLockForWrite(
    lock: *mut FILE_LOCK,
    start: *mut i64,
    length: *mut i64,
    key: u32,
    _file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::process::process::Process,
) -> u8 {
    if lock.is_null() || start.is_null() || length.is_null() {
        return 1;
    }
    // SAFETY: `start` is a non-null readable byte-offset pointer from the caller.
    let s = unsafe { start.read_unaligned() } as u64;
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() } as u64;
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe { check_access_range(lock, s, l, key, process, true) })
}

/// [`FsRtlAreThereWaitingFileLocks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlaretherewaitingfilelocks):
/// returns `1` if at least one blocking byte-range lock IRP is queued.
///
/// # Safety
/// `lock` is null or an initialized file lock.
pub(crate) unsafe extern "C" fn FsRtlAreThereWaitingFileLocks(lock: *mut FILE_LOCK) -> u8 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return 0;
    };
    let g = FILE_LOCK_SPIN.lock();
    u8::from(g.has_waiters(rec.id))
}

/// [`FsRtlAreThereCurrentOrInProgressFileLocks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlaretherecurrentorinprogressfilelocks):
/// returns `1` if any byte-range locks are granted, waiting, or in progress.
///
/// # Safety
/// `lock` is null or an initialized file lock.
pub(crate) unsafe extern "C" fn FsRtlAreThereCurrentOrInProgressFileLocks(
    lock: *mut FILE_LOCK,
) -> u8 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: `lock` is a non-null initialized `FILE_LOCK`.
    if unsafe { (*lock).LockRequestsInProgress } != 0 {
        return 1;
    }
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return 0;
    };
    let st = rec.state.lock();
    if !st.table.is_empty() {
        return 1;
    }
    let g = FILE_LOCK_SPIN.lock();
    u8::from(g.has_waiters(rec.id))
}

/// [`FsRtlFastUnlockSingle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlocksingle).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub(crate) unsafe extern "C" fn FsRtlFastUnlockSingle(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    start: *mut i64,
    length: *mut i64,
    process: *mut crate::process::process::Process,
    key: u32,
    context: *mut c_void,
    _already_synchronized: u8,
) -> NTSTATUS {
    if lock.is_null() || start.is_null() || length.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: `lock` is a non-null initialized `FILE_LOCK`.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return STATUS_RANGE_NOT_LOCKED;
    };
    // SAFETY: `start` is a non-null readable byte-offset pointer from the caller.
    let s = unsafe { start.read_unaligned() } as u64;
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() } as u64;
    let (removed, promoted) = {
        let mut st = rec.state.lock();
        let Some(removed) = st
            .table
            .unlock_single(s, l, file.addr(), process.addr(), key)
        else {
            return STATUS_RANGE_NOT_LOCKED;
        };
        // SAFETY: holding `rec.state`.
        let w = unsafe { promote_waiters(lock, rec.id, &mut st) };
        (removed, w)
    };
    // SAFETY: outside all spin locks.
    unsafe { finish_unlock_and_wake(lock, context, &[removed], promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlFastUnlockAll`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockall).
///
/// # Safety
/// `lock` is an initialized file lock.
pub(crate) unsafe extern "C" fn FsRtlFastUnlockAll(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::process::process::Process,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return STATUS_RANGE_NOT_LOCKED;
    };
    // SAFETY: `lock` is live; avoid allocating an unlocked-ranges vector when
    // no `UnlockRoutine` callback is registered.
    let has_unlock_cb = !unsafe { (*lock).UnlockRoutine }.is_null();
    let (unlocked, promoted) = {
        let mut st = rec.state.lock();
        let mut removed = Vec::new();
        let any = st.table.unlock_matching(
            file.addr(),
            process.addr(),
            None,
            has_unlock_cb.then_some(&mut removed),
        );
        if !any {
            return STATUS_RANGE_NOT_LOCKED;
        }
        // SAFETY: holding `rec.state`.
        let w = unsafe { promote_waiters(lock, rec.id, &mut st) };
        (removed, w)
    };
    // SAFETY: outside all spin locks.
    unsafe { finish_unlock_and_wake(lock, context, &unlocked, promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlFastUnlockAllByKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockallbykey).
///
/// # Safety
/// `lock` is an initialized file lock.
pub(crate) unsafe extern "C" fn FsRtlFastUnlockAllByKey(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::process::process::Process,
    key: u32,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return STATUS_RANGE_NOT_LOCKED;
    };
    // SAFETY: `lock` is live; avoid allocating an unlocked-ranges vector when
    // no `UnlockRoutine` callback is registered.
    let has_unlock_cb = !unsafe { (*lock).UnlockRoutine }.is_null();
    let (unlocked, promoted) = {
        let mut st = rec.state.lock();
        let mut removed = Vec::new();
        let any = st.table.unlock_matching(
            file.addr(),
            process.addr(),
            Some(key),
            has_unlock_cb.then_some(&mut removed),
        );
        if !any {
            return STATUS_RANGE_NOT_LOCKED;
        }
        // SAFETY: holding `rec.state`.
        let w = unsafe { promote_waiters(lock, rec.id, &mut st) };
        (removed, w)
    };
    // SAFETY: outside all spin locks.
    unsafe { finish_unlock_and_wake(lock, context, &unlocked, promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlGetNextFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextfilelock):
/// enumerate active byte-range locks on `lock` (`rdbss.sys`). When `restart != 0`,
/// resets enumeration to the first granted lock; returns null when exhausted.
///
/// # Safety
/// `lock` is null or an initialized `FILE_LOCK`.
pub(crate) unsafe extern "C" fn FsRtlGetNextFileLock(
    lock: *const FILE_LOCK,
    restart: u8,
) -> *mut c_void {
    if lock.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per caller contract.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return core::ptr::null_mut();
    };
    let mut st = rec.state.lock();
    if restart != 0 {
        st.enum_index = 0;
    }
    let Some(entry) = st.table.get_at(st.enum_index) else {
        return core::ptr::null_mut();
    };
    st.enum_index += 1;
    st.enum_info = FileLockInfo::from_range(entry);
    (&raw mut st.enum_info).cast()
}
