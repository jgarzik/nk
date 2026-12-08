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
/// `lock` is a live initialized `FILE_LOCK` whose record stays live for `'a`.
#[inline]
unsafe fn record_of<'a>(lock: *const FILE_LOCK) -> Option<&'a LockRecord> {
    let slot_ptr = lock
        .wrapping_byte_add(core::mem::offset_of!(FILE_LOCK, LockInformation))
        .cast::<AtomicPtr<c_void>>();
    // SAFETY: `lock` is a live initialized `FILE_LOCK`; `LockInformation` is a
    // pointer-aligned `AtomicPtr<c_void>`.
    let raw = unsafe { &*slot_ptr }.load(Ordering::Acquire);
    // SAFETY: non-null `LockInformation` points to a `PoolBox`-allocated `LockRecord`
    // live while `lock` stays initialized.
    unsafe { raw.cast::<LockRecord>().as_ref() }
}

/// Return or lazily allocate the [`LockRecord`] for `lock`.
///
/// # Safety
/// `lock` is a live initialized `FILE_LOCK` whose record stays live for `'a`.
unsafe fn ensure_record<'a>(lock: *mut FILE_LOCK) -> Result<&'a LockRecord, NTSTATUS> {
    let slot_ptr = lock
        .wrapping_byte_add(core::mem::offset_of!(FILE_LOCK, LockInformation))
        .cast::<AtomicPtr<c_void>>();
    // SAFETY: `lock` is a live initialized `FILE_LOCK`; `LockInformation` is a
    // pointer-aligned `AtomicPtr<c_void>`.
    let slot = unsafe { &*slot_ptr };
    let cur = slot.load(Ordering::Acquire);
    let rec_ptr = if !cur.is_null() {
        cur
    } else {
        let fresh_box = PoolBox::try_new(TAG_FILE_LOCK, LockRecord::new())?;
        let fresh = fresh_box.into_raw().cast::<c_void>();
        match slot.compare_exchange(
            core::ptr::null_mut(),
            fresh,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => fresh,
            Err(existing) => {
                // Lost the race; drop our extra allocation and use `existing`.
                // SAFETY: `fresh` was never published.
                drop(unsafe { PoolBox::from_raw(fresh.cast::<LockRecord>()) });
                existing
            }
        }
    };
    // SAFETY: `rec_ptr` points to a published `PoolBox`-allocated `LockRecord`
    // live while `lock` remains initialized.
    Ok(unsafe { &*rec_ptr.cast::<LockRecord>() })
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

/// IRP cancel routine for blocked byte-range lock requests.
///
/// # Safety
/// Invoked by `IoCancelIrp` with `IoCancelSpinLock` held and `irp_ptr` live.
unsafe extern "C" fn cancel_lock_irp(_device: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) {
    // SAFETY: `irp_ptr` is a live IRP; release `IoCancelSpinLock` before taking `FILE_LOCK_SPIN`.
    irp::release_cancel_lock(unsafe { (*irp_ptr).CancelIrql });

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

/// Extract the 32-bit `ULONG` stored in the low half of an 8-byte
/// `IO_STACK_LOCATION::Parameters` slot (upper 32 bits are ABI padding).
#[inline]
const fn param_u32(slot: u64) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG parameter occupies the low 32 bits of the 8-byte IO_STACK_LOCATION slot"
    )]
    {
        slot as u32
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
        let raw = unsafe {
            seh::call(
                complete_cb.addr(),
                [context.addr(), irp_ptr.addr(), 0, 0],
                &Guard::Nothing,
            )
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
        )]
        {
            raw as NTSTATUS
        }
    } else {
        // SAFETY: `irp_ptr` is exclusively owned by the caller for I/O completion.
        unsafe { irp::complete(irp_ptr, 0) };
        status
    }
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

/// Cancel any leftover waiting lock IRPs and release the allocated lock record.
///
/// # Safety
/// `lock` is null or an initialized file lock with no concurrent users.
unsafe fn uninit_file_lock(lock: *mut FILE_LOCK) {
    if lock.is_null() {
        return;
    }
    let slot_ptr = lock
        .wrapping_byte_add(core::mem::offset_of!(FILE_LOCK, LockInformation))
        .cast::<AtomicPtr<c_void>>();
    // SAFETY: `lock` is a live initialized `FILE_LOCK` with exclusive teardown access.
    let raw = unsafe { &*slot_ptr }.swap(core::ptr::null_mut(), Ordering::AcqRel);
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

/// [`FsRtlUninitializeFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializefilelock):
/// cancel any leftover waiting lock IRPs and release the allocated lock record.
///
/// # Safety
/// `lock` is an initialized file lock with no concurrent users.
pub(crate) unsafe extern "C" fn FsRtlUninitializeFileLock(lock: *mut FILE_LOCK) {
    // SAFETY: `lock` satisfies the exclusive teardown contract.
    unsafe { uninit_file_lock(lock) };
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
    let lock =
        crate::memory::pool::PoolBlock::try_alloc_zeroed(size_of::<FILE_LOCK>(), TAG_FILE_LOCK)
            .map_or(core::ptr::null_mut(), |b| b.into_raw().cast::<FILE_LOCK>());
    if !lock.is_null() {
        // SAFETY: `lock` is a freshly allocated, zeroed `FILE_LOCK`.
        unsafe { (*lock).CompleteLockIrpRoutine = complete };
        // SAFETY: `lock` is a freshly allocated, zeroed `FILE_LOCK`.
        unsafe { (*lock).UnlockRoutine = unlock };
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
        // SAFETY: `lock` is exclusively owned during teardown.
        unsafe { uninit_file_lock(lock) };
    });
}

/// Acquire a shared or exclusive byte-range lock on `lock`, queuing onto the
/// wait list with IRP cancellation when `!fail_immediately` and a conflict exists.
///
/// # Safety
/// `lock` is a live initialized `FILE_LOCK`; `irp_ptr` is null (fast I/O) or a live `IRP`.
#[allow(clippy::too_many_arguments)]
unsafe fn private_lock(
    lock: *mut FILE_LOCK,
    file_addr: usize,
    start: u64,
    length: u64,
    proc_addr: usize,
    key: u32,
    fail_immediately: bool,
    exclusive: bool,
    irp_ptr: *mut IRP,
    context: *mut c_void,
) -> Option<NTSTATUS> {
    let entry = RangeLock {
        start,
        length,
        exclusive,
        process: proc_addr,
        file_object: file_addr,
        key,
    };

    enum Outcome {
        Complete(NTSTATUS),
        Pended,
        FastIoFallback,
    }

    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let outcome = match unsafe { ensure_record(lock) } {
        Err(st) => Outcome::Complete(st),
        Ok(rec) => {
            let mut st = rec.state.lock();
            match st.table.try_insert(entry) {
                Ok(()) => {
                    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
                    unsafe { (*lock).FastIoIsQuestionable = 1 };
                    Outcome::Complete(STATUS_SUCCESS)
                }
                Err(LockError::NoMemory) => Outcome::Complete(STATUS_INSUFFICIENT_RESOURCES),
                Err(LockError::Conflict) if fail_immediately => {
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
                    } else if let Err(oom) = g.insert_armed(ArmedLockIrp {
                        irp_addr: irp_ptr as usize,
                        lock_id,
                        complete_cb,
                        context,
                    }) {
                        Outcome::Complete(oom)
                    } else {
                        // SAFETY: holding `FILE_LOCK_SPIN` and `irp_ptr` is a live IRP.
                        let loc = unsafe { (*irp_ptr).CurrentStackLocation };
                        if !loc.is_null() {
                            // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
                            unsafe { (*loc).Control |= SL_PENDING_RETURNED };
                        }
                        // SAFETY: `irp_ptr` is live and `FILE_LOCK_SPIN` serializes arming with cancellation.
                        let installed = unsafe {
                            crate::io::irp::install_cancel_routine(irp_ptr, cancel_lock_irp)
                        };
                        if installed == crate::io::irp::CancelInstall::AlreadyCancelled {
                            if !loc.is_null() {
                                // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
                                unsafe { (*loc).Control &= !SL_PENDING_RETURNED };
                            }
                            g.remove_armed(irp_ptr as usize);
                            Outcome::Complete(STATUS_CANCELLED)
                        } else {
                            let w = WaitingLock {
                                range: entry,
                                irp: irp_ptr,
                                context,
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
    };

    match outcome {
        Outcome::FastIoFallback => None,
        Outcome::Pended => Some(STATUS_PENDING),
        Outcome::Complete(st) => {
            if !irp_ptr.is_null() {
                // SAFETY: `lock` is a live initialized `FILE_LOCK`.
                let complete = unsafe { (*lock).CompleteLockIrpRoutine };
                // SAFETY: `irp_ptr` is a live lock-control IRP.
                Some(unsafe { complete_lock_irp_raw(complete, context, irp_ptr, st) })
            } else {
                Some(st)
            }
        }
    }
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
    // SAFETY: `file_offset` is a non-null readable byte-offset pointer.
    let start = unsafe { file_offset.read_unaligned() }.cast_unsigned();
    // SAFETY: `length` is a non-null readable byte-length pointer.
    let len = unsafe { length.read_unaligned() }.cast_unsigned();
    // SAFETY: `lock` is initialized and `irp_ptr` is null or a live IRP.
    let Some(final_status) = (unsafe {
        private_lock(
            lock,
            file_object.addr(),
            start,
            len,
            process_id.addr(),
            key,
            fail_immediately != 0,
            exclusive_lock != 0,
            irp_ptr,
            context,
        )
    }) else {
        return 0;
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
    let view = unsafe { irp::DrvIrp::from_driver(irp_ptr) };
    let process = irp::requestor_process(&view);
    let key = param_u32(params[1]);
    let byte_offset = params[2];

    let st = match minor {
        IRP_MN_LOCK => {
            let len_ptr =
                core::ptr::with_exposed_provenance::<i64>(crate::rt::usize_from_u64(params[0]));
            if len_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: `len_ptr` points to the lock length per `IRP_MJ_LOCK_CONTROL`.
                let len = unsafe { len_ptr.read_unaligned() }.cast_unsigned();
                // SAFETY: `lock` is initialized and `irp_ptr` is a live lock-control IRP.
                let status = unsafe {
                    private_lock(
                        lock,
                        file_obj.addr(),
                        byte_offset,
                        len,
                        process.addr(),
                        key,
                        (flags & SL_FAIL_IMMEDIATELY) != 0,
                        (flags & SL_EXCLUSIVE_LOCK) != 0,
                        irp_ptr,
                        context,
                    )
                };
                return status.unwrap_or(STATUS_LOCK_NOT_GRANTED);
            }
        }
        IRP_MN_UNLOCK_SINGLE => {
            let len_ptr =
                core::ptr::with_exposed_provenance::<i64>(crate::rt::usize_from_u64(params[0]));
            if len_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: `len_ptr` points to the lock length per `IRP_MN_UNLOCK_SINGLE`.
                let len = unsafe { len_ptr.read_unaligned() }.cast_unsigned();
                // SAFETY: `lock` is a live initialized `FILE_LOCK`.
                unsafe {
                    unlock(
                        lock,
                        UnlockOp::Single {
                            file_addr: file_obj.addr(),
                            start: byte_offset,
                            length: len,
                            proc_addr: process.addr(),
                            key,
                        },
                        context,
                    )
                }
            }
        }
        IRP_MN_UNLOCK_ALL => {
            // SAFETY: `lock` is a live initialized `FILE_LOCK`.
            unsafe {
                unlock(
                    lock,
                    UnlockOp::Matching {
                        file_addr: file_obj.addr(),
                        proc_addr: process.addr(),
                        key: None,
                    },
                    context,
                )
            }
        }
        IRP_MN_UNLOCK_ALL_BY_KEY => {
            // SAFETY: `lock` is a live initialized `FILE_LOCK`.
            unsafe {
                unlock(
                    lock,
                    UnlockOp::Matching {
                        file_addr: file_obj.addr(),
                        proc_addr: process.addr(),
                        key: Some(key),
                    },
                    context,
                )
            }
        }
        _ => STATUS_INVALID_PARAMETER,
    };
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let complete = unsafe { (*lock).CompleteLockIrpRoutine };
    // SAFETY: `irp_ptr` is a live lock-control IRP owned by the caller.
    unsafe { complete_lock_irp_raw(complete, context, irp_ptr, st) }
}

/// Check whether a read or write of `[start, start + length)` by `(proc_addr, key)`
/// is allowed by `lock` (acquires only this file's per-record lock).
///
/// # Safety
/// `lock` is a live initialized `FILE_LOCK`.
unsafe fn check_access_range(
    lock: *const FILE_LOCK,
    start: u64,
    length: u64,
    key: u32,
    proc_addr: usize,
    is_write: bool,
) -> bool {
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return true;
    };
    if length == 0 {
        return true;
    }
    let st = rec.state.lock();
    st.table
        .allows_access(start, length, proc_addr, key, is_write)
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
    // SAFETY: `irp_ptr` is a live read IRP.
    let view = unsafe { irp::DrvIrp::from_driver(irp_ptr) };
    let Some(loc) = view.current_location() else {
        return 1;
    };
    let p = loc.parameters();
    let process = irp::requestor_process(&view);
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe {
        check_access_range(
            lock,
            p[2],
            u64::from(param_u32(p[0])),
            param_u32(p[1]),
            process.addr(),
            false,
        )
    })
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
    // SAFETY: `irp_ptr` is a live write IRP.
    let view = unsafe { irp::DrvIrp::from_driver(irp_ptr) };
    let Some(loc) = view.current_location() else {
        return 1;
    };
    let p = loc.parameters();
    let process = irp::requestor_process(&view);
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe {
        check_access_range(
            lock,
            p[2],
            u64::from(param_u32(p[0])),
            param_u32(p[1]),
            process.addr(),
            true,
        )
    })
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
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
    let s = unsafe { start.read_unaligned() }.cast_unsigned();
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() }.cast_unsigned();
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe { check_access_range(lock, s, l, key, process.addr(), false) })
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
    let s = unsafe { start.read_unaligned() }.cast_unsigned();
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() }.cast_unsigned();
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    u8::from(unsafe { check_access_range(lock, s, l, key, process.addr(), true) })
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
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

/// Byte-range unlock operation selector for [`unlock`].
enum UnlockOp {
    Single {
        file_addr: usize,
        start: u64,
        length: u64,
        proc_addr: usize,
        key: u32,
    },
    Matching {
        file_addr: usize,
        proc_addr: usize,
        key: Option<u32>,
    },
}

/// Unlocked byte ranges to pass to `FILE_LOCK.UnlockRoutine` without heap
/// allocation on the single-range path.
enum UnlockedRanges {
    One(RangeLock),
    Many(Vec<RangeLock>),
}

impl UnlockedRanges {
    fn as_slice(&self) -> &[RangeLock] {
        match self {
            Self::One(r) => core::slice::from_ref(r),
            Self::Many(v) => v.as_slice(),
        }
    }
}

/// Unlock one or more byte-range locks, promote any unblocked FIFO waiting lock
/// IRPs, invoke `FILE_LOCK.UnlockRoutine` (if registered), and complete promoted
/// IRPs outside all spin locks.
///
/// # Safety
/// `lock` is a live initialized `FILE_LOCK`.
unsafe fn unlock(lock: *mut FILE_LOCK, op: UnlockOp, context: *mut c_void) -> NTSTATUS {
    // SAFETY: `lock` is a non-null initialized `FILE_LOCK`.
    let Some(rec) = (unsafe { record_of(lock) }) else {
        return STATUS_RANGE_NOT_LOCKED;
    };
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    let unlock_cb = unsafe { (*lock).UnlockRoutine };
    let (unlocked, promoted) = {
        let mut st = rec.state.lock();
        let unlocked = match op {
            UnlockOp::Single {
                file_addr,
                start,
                length,
                proc_addr,
                key,
            } => {
                let Some(removed) = st
                    .table
                    .unlock_single(start, length, file_addr, proc_addr, key)
                else {
                    return STATUS_RANGE_NOT_LOCKED;
                };
                UnlockedRanges::One(removed)
            }
            UnlockOp::Matching {
                file_addr,
                proc_addr,
                key,
            } => {
                let mut removed = Vec::new();
                let any = st.table.unlock_matching(
                    file_addr,
                    proc_addr,
                    key,
                    (!unlock_cb.is_null()).then_some(&mut removed),
                );
                if !any {
                    return STATUS_RANGE_NOT_LOCKED;
                }
                UnlockedRanges::Many(removed)
            }
        };
        let mut granted = Vec::new();
        {
            let mut g = FILE_LOCK_SPIN.lock();
            let mut queue = g.take_waiters(rec.id);
            let mut i = 0;
            while i < queue.len() {
                let w = queue[i];
                if !st
                    .table
                    .conflicts(w.range.start, w.range.length, w.range.exclusive)
                {
                    // SAFETY: `w.irp` was armed under `FILE_LOCK_SPIN`.
                    if unsafe { claim_waiting_irp(&mut g, w.irp) } {
                        queue.remove(i);
                        let status = match st.table.try_insert_unchecked(w.range) {
                            Ok(()) => STATUS_SUCCESS,
                            Err(_) => STATUS_INSUFFICIENT_RESOURCES,
                        };
                        if crate::rt::try_push(&mut granted, (w, status)).is_err() {
                            // OOM pushing onto local completion batch: cannot hold
                            // the claimed IRP; keep going (waiter already claimed).
                        }
                        continue;
                    }
                }
                i += 1;
            }
            g.put_waiters(rec.id, queue);
        }
        // SAFETY: `lock` is live; keep `FastIoIsQuestionable` accurate.
        unsafe { (*lock).FastIoIsQuestionable = u8::from(!st.table.is_empty()) };
        (unlocked, granted)
    };
    seh::drop_on_unwind(
        core::cell::RefCell::new(promoted.into_iter()),
        |promoted_iter| {
            if !unlock_cb.is_null() {
                for &r in unlocked.as_slice() {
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
                let Some((w, status)) = promoted_iter.borrow_mut().next() else {
                    break;
                };
                // SAFETY: `w.irp` was claimed under `FILE_LOCK_SPIN`; `w.complete_cb` was captured from `lock`.
                unsafe {
                    let _ = complete_lock_irp_raw(w.complete_cb, w.context, w.irp, status);
                }
            }
        },
    );
    STATUS_SUCCESS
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
    // SAFETY: `start` is a non-null readable byte-offset pointer from the caller.
    let s = unsafe { start.read_unaligned() }.cast_unsigned();
    // SAFETY: `length` is a non-null readable byte-length pointer from the caller.
    let l = unsafe { length.read_unaligned() }.cast_unsigned();
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    unsafe {
        unlock(
            lock,
            UnlockOp::Single {
                file_addr: file.addr(),
                start: s,
                length: l,
                proc_addr: process.addr(),
                key,
            },
            context,
        )
    }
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    unsafe {
        unlock(
            lock,
            UnlockOp::Matching {
                file_addr: file.addr(),
                proc_addr: process.addr(),
                key: None,
            },
            context,
        )
    }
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
    unsafe {
        unlock(
            lock,
            UnlockOp::Matching {
                file_addr: file.addr(),
                proc_addr: process.addr(),
                key: Some(key),
            },
            context,
        )
    }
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
    // SAFETY: `lock` is a live initialized `FILE_LOCK`.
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
