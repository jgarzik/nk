//! Byte-range file locks (`FILE_LOCK`) with blocking wait queues and IRP cancellation.
//!
//! Each initialized `FILE_LOCK` lazily allocates a heap-owned [`LockRecord`]
//! stored in `FILE_LOCK.LockInformation` on the first lock acquisition and
//! frees it on [`FsRtlUninitializeFileLock`]. Exclusive and shared byte-range
//! locks are tracked per `(file_object, process, key)` with standard NT
//! overlap/conflict rules, blocking wait queues when `fail_immediately == 0`,
//! IRP cancellation at `DISPATCH_LEVEL`, FIFO wakeups on unlock, and IRP
//! completion via `CompleteLockIrpRoutine` (or `IofCompleteRequest`).

#![allow(non_snake_case)]

use crate::io::irp;
use crate::ke::seh::{self, Guard};
use crate::ke::{Rank, SpinLock};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::fsrtl::FILE_LOCK;
use nk_ntabi::io::{
    DEVICE_OBJECT, IO_STATUS_BLOCK, IRP, IRP_MN_LOCK, IRP_MN_UNLOCK_SINGLE, SL_EXCLUSIVE_LOCK,
    SL_FAIL_IMMEDIATELY, SL_PENDING_RETURNED,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_CANCELLED, STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_RANGE_NOT_LOCKED,
    STATUS_SUCCESS,
};

const IRP_MN_UNLOCK_ALL: u8 = 0x03;
const IRP_MN_UNLOCK_ALL_BY_KEY: u8 = 0x04;
const STATUS_LOCK_NOT_GRANTED: NTSTATUS = 0xC000_0055u32 as i32;

/// Pool tag for allocated `FILE_LOCK` blocks (`FsFl`).
const TAG_FILE_LOCK: u32 = u32::from_le_bytes(*b"FsFl");

/// Windows `FILE_LOCK_INFO` passed to `FILE_LOCK.UnlockRoutine`.
#[repr(C)]
struct FileLockInfo {
    starting_byte: i64,
    length: i64,
    exclusive_lock: u8,
    _pad: [u8; 3],
    key: u32,
    file_object: *mut c_void,
    process_id: *mut c_void,
    ending_byte: i64,
}

/// A single granted byte-range lock entry.
#[derive(Clone, Copy)]
struct RangeLock {
    start: u64,
    length: u64,
    exclusive: bool,
    process: usize,
    file_object: usize,
    key: u32,
}

impl RangeLock {
    #[inline]
    fn overlaps(&self, start: u64, length: u64) -> bool {
        if self.length == 0 || length == 0 {
            return false;
        }
        let self_end = self.start.saturating_add(self.length);
        let req_end = start.saturating_add(length);
        self.start < req_end && start < self_end
    }

    fn to_info(self) -> FileLockInfo {
        let end = if self.length == 0 {
            self.start
        } else {
            self.start.saturating_add(self.length - 1)
        };
        FileLockInfo {
            starting_byte: self.start as i64,
            length: self.length as i64,
            exclusive_lock: u8::from(self.exclusive),
            _pad: [0; 3],
            key: self.key,
            file_object: self.file_object as *mut c_void,
            process_id: self.process as *mut c_void,
            ending_byte: end as i64,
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
    lock_id: u64,
    complete_cb: *mut c_void,
    context: *mut c_void,
}

/// Per-stream byte-range lock state pointed to by `FILE_LOCK.LockInformation`.
/// Pending wait queues live in [`FileLockGlobal::waiting_by_id`] (keyed by `id`)
/// rather than inside `LockRecord` so cancel routines never touch a freed record.
struct LockRecord {
    id: u64,
    locks: Vec<RangeLock>,
    enum_index: usize,
    enum_info: FileLockInfo,
}

impl LockRecord {
    fn new() -> Self {
        Self {
            id: NEXT_LOCK_ID.fetch_add(1, Ordering::Relaxed),
            locks: Vec::new(),
            enum_index: 0,
            enum_info: FileLockInfo {
                starting_byte: 0,
                length: 0,
                exclusive_lock: 0,
                _pad: [0; 3],
                key: 0,
                file_object: core::ptr::null_mut(),
                process_id: core::ptr::null_mut(),
                ending_byte: 0,
            },
        }
    }

    fn conflicts(&self, start: u64, length: u64, exclusive: bool) -> bool {
        self.locks
            .iter()
            .any(|e| e.overlaps(start, length) && (exclusive || e.exclusive))
    }
}

/// Global registry owning armed waiting lock IRPs and per-record waiting queues,
/// protected by [`FILE_LOCK_SPIN`].
struct FileLockGlobal {
    /// Armed waiting IRPs: `irp_addr -> ArmedLockIrp`.
    armed_irps: BTreeMap<usize, ArmedLockIrp>,
    /// Per-record waiting queues keyed by monotonic `LockRecord::id`.
    waiting_by_id: BTreeMap<u64, Vec<WaitingLock>>,
}

// SAFETY: all pointers stored in `FileLockGlobal` are kernel-mode IRP,
// `FILE_LOCK`, context, and callback pointers serialized by `FILE_LOCK_SPIN`.
unsafe impl Send for FileLockGlobal {}

impl FileLockGlobal {
    const fn new() -> Self {
        Self {
            armed_irps: BTreeMap::new(),
            waiting_by_id: BTreeMap::new(),
        }
    }

    fn has_waiters(&self, lock_id: u64) -> bool {
        self.waiting_by_id
            .get(&lock_id)
            .is_some_and(|v| !v.is_empty())
    }

    fn remove_armed(&mut self, irp_addr: usize) -> Option<ArmedLockIrp> {
        let entry = self.armed_irps.remove(&irp_addr);
        if self.armed_irps.is_empty() {
            self.armed_irps.clear();
        }
        entry
    }
}

/// Leaf DISPATCH-level lock protecting all `LockRecord` granted lists, waiting
/// queues, and armed cancel-routine IRPs. Never held across IRP completion or
/// driver callbacks.
static FILE_LOCK_SPIN: SpinLock<FileLockGlobal> =
    SpinLock::new(Rank::TableLeaf, FileLockGlobal::new());

/// Read `FILE_LOCK.LockInformation` as `*mut LockRecord` (may be null).
///
/// # Safety
/// `lock` is an initialized `FILE_LOCK`.
#[inline]
unsafe fn record_of(lock: *const FILE_LOCK) -> *mut LockRecord {
    // SAFETY: per the contract; `LockInformation` is a pointer-aligned field
    // published via `AtomicPtr::compare_exchange(..., AcqRel, Acquire)`.
    unsafe {
        AtomicPtr::from_ptr(&raw mut (*lock.cast_mut()).LockInformation)
            .load(Ordering::Acquire)
            .cast()
    }
}

/// Return or lazily allocate the [`LockRecord`] for `lock`.
///
/// # Safety
/// `lock` is a live, initialized `FILE_LOCK`.
unsafe fn ensure_record(lock: *mut FILE_LOCK) -> *mut LockRecord {
    // SAFETY: `LockInformation` is a pointer-sized aligned field in `FILE_LOCK`.
    let slot = unsafe { AtomicPtr::from_ptr(&raw mut (*lock).LockInformation) };
    let cur = slot.load(Ordering::Acquire);
    if !cur.is_null() {
        return cur.cast::<LockRecord>();
    }
    let fresh = Box::into_raw(Box::new(LockRecord::new())).cast::<c_void>();
    match slot.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => fresh.cast::<LockRecord>(),
        Err(existing) => {
            // Lost the race; drop our extra allocation and use `existing`.
            // SAFETY: `fresh` was never published.
            drop(unsafe { Box::from_raw(fresh.cast::<LockRecord>()) });
            existing.cast::<LockRecord>()
        }
    }
}

/// Atomically claim exclusive ownership of an armed waiting lock IRP.
///
/// # Safety
/// Caller holds `FILE_LOCK_SPIN` and `irp_ptr` is live.
unsafe fn claim_waiting_irp(g: &mut FileLockGlobal, irp_ptr: *mut IRP) -> bool {
    // SAFETY: SeqCst pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
    let prev = unsafe {
        AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine)
            .swap(core::ptr::null_mut(), Ordering::SeqCst)
    };
    if !prev.is_null() {
        g.remove_armed(irp_ptr as usize);
        true
    } else {
        false
    }
}

/// Mark `irp_ptr` pending and install [`cancel_lock_irp`]. Returns `false` if
/// already cancelled before arming.
///
/// # Safety
/// Caller holds `FILE_LOCK_SPIN`; `irp_ptr` is live.
unsafe fn arm_waiting_irp(
    g: &mut FileLockGlobal,
    lock_id: u64,
    complete_cb: *mut c_void,
    context: *mut c_void,
    irp_ptr: *mut IRP,
) -> bool {
    g.armed_irps.insert(
        irp_ptr as usize,
        ArmedLockIrp {
            lock_id,
            complete_cb,
            context,
        },
    );
    // SAFETY: caller holds `FILE_LOCK_SPIN`; `irp_ptr` is live.
    unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        if !loc.is_null() {
            (*loc).Control |= SL_PENDING_RETURNED;
        }
        // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
        AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine).store(
            cancel_lock_irp as *const () as *mut c_void,
            Ordering::SeqCst,
        );
        if crate::io::irp::cancel_flag(irp_ptr).load(Ordering::SeqCst) != 0 {
            // SeqCst: pairs with `IoCancelIrp`'s `swap(null, SeqCst)` to reclaim cancellation.
            let prev = AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine)
                .swap(core::ptr::null_mut(), Ordering::SeqCst);
            if !prev.is_null() {
                if !loc.is_null() {
                    (*loc).Control &= !SL_PENDING_RETURNED;
                }
                g.remove_armed(irp_ptr as usize);
                return false;
            }
            return true;
        }
    }
    true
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
        if let Some(meta) = entry {
            let mut drop_key = false;
            if let Some(queue) = g.waiting_by_id.get_mut(&meta.lock_id) {
                if let Some(pos) = queue.iter().position(|w| w.irp == irp_ptr) {
                    queue.remove(pos);
                }
                drop_key = queue.is_empty();
            }
            if drop_key {
                g.waiting_by_id.remove(&meta.lock_id);
                if g.waiting_by_id.is_empty() {
                    g.waiting_by_id.clear();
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
    // SAFETY: per the contract.
    unsafe {
        (*irp_ptr).IoStatus = IO_STATUS_BLOCK {
            Status: status,
            Information: 0,
        };
        if !complete_cb.is_null() {
            seh::call(
                complete_cb.addr(),
                [context.addr(), irp_ptr.addr(), 0, 0],
                &Guard::Nothing,
            ) as NTSTATUS
        } else {
            irp::IofCompleteRequest(irp_ptr, 0);
            status
        }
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
    // SAFETY: per the contract.
    let complete = unsafe { (&raw const (*lock).CompleteLockIrpRoutine).read_unaligned() };
    // SAFETY: per the contract.
    unsafe { complete_lock_irp_raw(complete, context, irp_ptr, status) }
}

/// Promote any FIFO waiting locks on `rec` that no longer conflict with granted
/// locks, returning them to be completed after releasing `FILE_LOCK_SPIN`.
///
/// # Safety
/// Caller holds `FILE_LOCK_SPIN`; `lock` and `rec` are live.
unsafe fn promote_waiters(
    g: &mut FileLockGlobal,
    lock: *mut FILE_LOCK,
    rec: &mut LockRecord,
) -> Vec<WaitingLock> {
    let mut granted = Vec::new();
    let mut queue = g.waiting_by_id.remove(&rec.id).unwrap_or_default();
    let mut i = 0;
    while i < queue.len() {
        let w = queue[i];
        if !rec.conflicts(w.range.start, w.range.length, w.range.exclusive) {
            // SAFETY: `w.irp` was armed under `FILE_LOCK_SPIN`.
            if unsafe { claim_waiting_irp(g, w.irp) } {
                queue.remove(i);
                rec.locks.push(w.range);
                granted.push(w);
                continue;
            }
        }
        i += 1;
    }
    if !queue.is_empty() {
        g.waiting_by_id.insert(rec.id, queue);
    } else if g.waiting_by_id.is_empty() {
        g.waiting_by_id.clear();
    }
    // SAFETY: `lock` is live; keep `FastIoIsQuestionable` accurate.
    unsafe {
        (&raw mut (*lock).FastIoIsQuestionable).write(u8::from(!rec.locks.is_empty()));
    }
    granted
}

/// Invoke `FILE_LOCK.UnlockRoutine` (if registered) for each unlocked range, and
/// complete any newly promoted waiting lock IRPs outside `FILE_LOCK_SPIN`.
///
/// # Safety
/// `lock` is live; `promoted` IRPs are exclusively owned by caller.
unsafe fn finish_unlock_and_wake(
    lock: *const FILE_LOCK,
    context: *mut c_void,
    unlocked: Vec<RangeLock>,
    promoted: Vec<WaitingLock>,
) {
    // SAFETY: per caller contract.
    let unlock_cb = unsafe { (&raw const (*lock).UnlockRoutine).read_unaligned() };
    seh::drop_on_unwind(
        (unlocked.into_iter(), promoted.into_iter()),
        |(unlocked_iter, promoted_iter)| {
            if !unlock_cb.is_null() {
                for r in unlocked_iter {
                    let mut info = r.to_info();
                    // SAFETY: invoking driver's unlock notification outside `FILE_LOCK_SPIN`
                    // through SEH.
                    unsafe {
                        seh::call(
                            unlock_cb.addr(),
                            [context.addr(), (&raw mut info).addr(), 0, 0],
                            &Guard::Nothing,
                        );
                    }
                }
            }
            for w in promoted_iter {
                // SAFETY: `w.irp` was claimed under `FILE_LOCK_SPIN`.
                unsafe {
                    let _ = complete_lock_irp(w.file_lock, w.context, w.irp, STATUS_SUCCESS);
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
pub unsafe extern "C" fn FsRtlInitializeFileLock(
    lock: *mut FILE_LOCK,
    complete: *mut c_void,
    unlock: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        (&raw mut (*lock).CompleteLockIrpRoutine).write_unaligned(complete);
        (&raw mut (*lock).LockInformation).write_unaligned(core::ptr::null_mut());
        (&raw mut (*lock).FastIoIsQuestionable).write(0);
        (&raw mut (*lock).UnlockRoutine).write_unaligned(unlock);
        (&raw mut (*lock).LockRequestsInProgress).write_unaligned(0);
    }
}

/// [`FsRtlUninitializeFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializefilelock):
/// cancel any leftover waiting lock IRPs and release the allocated lock record.
///
/// # Safety
/// `lock` is an initialized file lock with no concurrent users.
pub unsafe extern "C" fn FsRtlUninitializeFileLock(lock: *mut FILE_LOCK) {
    if lock.is_null() {
        return;
    }
    // SAFETY: per the contract; exclusive teardown of `lock`.
    let raw = unsafe {
        let slot = AtomicPtr::from_ptr(&raw mut (*lock).LockInformation);
        slot.swap(core::ptr::null_mut(), Ordering::AcqRel)
    };
    if raw.is_null() {
        return;
    }
    let rec_ptr = raw.cast::<LockRecord>();
    let abandoned: Vec<WaitingLock> = {
        let mut g = FILE_LOCK_SPIN.lock();
        // SAFETY: `rec_ptr` was unlinked from `lock` and is exclusively owned here.
        let lock_id = unsafe { (*rec_ptr).id };
        let queued = g.waiting_by_id.remove(&lock_id).unwrap_or_default();
        if g.waiting_by_id.is_empty() {
            g.waiting_by_id.clear();
        }
        let mut out = Vec::new();
        for w in queued {
            // SAFETY: holding `FILE_LOCK_SPIN`.
            if unsafe { claim_waiting_irp(&mut g, w.irp) } {
                out.push(w);
            }
        }
        out
    };
    // SAFETY: `rec_ptr` came from `Box::into_raw` in `ensure_record`.
    let rec = unsafe { Box::from_raw(rec_ptr) };
    seh::drop_on_unwind((abandoned.into_iter(), rec), |(iter, _rec)| {
        for w in iter {
            // SAFETY: claimed under `FILE_LOCK_SPIN`.
            unsafe {
                let _ =
                    complete_lock_irp_raw(w.complete_cb, w.context, w.irp, STATUS_RANGE_NOT_LOCKED);
            }
        }
    });
}

/// [`FsRtlAllocateFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocatefilelock).
pub extern "C" fn FsRtlAllocateFileLock(
    complete: *mut c_void,
    unlock: *mut c_void,
) -> *mut FILE_LOCK {
    let lock =
        crate::mm::pool::alloc_zeroed(size_of::<FILE_LOCK>(), TAG_FILE_LOCK).cast::<FILE_LOCK>();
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
pub unsafe extern "C" fn FsRtlFreeFileLock(lock: *mut FILE_LOCK) {
    if lock.is_null() {
        return;
    }
    struct FileLockPoolGuard(*mut FILE_LOCK);
    impl Drop for FileLockPoolGuard {
        fn drop(&mut self) {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            let _ = unsafe { crate::mm::pool::free(self.0.cast()) };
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
pub unsafe extern "C" fn FsRtlPrivateLock(
    lock: *mut FILE_LOCK,
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    file_offset: *const i64,
    length: *const i64,
    process_id: *mut crate::ps::process::Process,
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
    let proc_addr = process_id.addr();
    let fo_addr = file_object.addr();
    let entry = RangeLock {
        start,
        length: len,
        exclusive,
        process: proc_addr,
        file_object: fo_addr,
        key,
    };

    // SAFETY: `lock` is initialized.
    let rec_ptr = unsafe { ensure_record(lock) };

    enum Outcome {
        Complete(NTSTATUS),
        Pended,
        FastIoFallback,
    }

    let outcome = {
        let mut g = FILE_LOCK_SPIN.lock();
        // SAFETY: `rec_ptr` is live while `lock` is initialized and guarded by `FILE_LOCK_SPIN`.
        let rec = unsafe { &mut *rec_ptr };
        if !rec.conflicts(start, len, exclusive) {
            rec.locks.push(entry);
            // SAFETY: `lock` is live.
            unsafe { (&raw mut (*lock).FastIoIsQuestionable).write(1) };
            Outcome::Complete(STATUS_SUCCESS)
        } else if fail_immediately != 0 {
            Outcome::Complete(STATUS_LOCK_NOT_GRANTED)
        } else if irp_ptr.is_null() {
            // Fast I/O cannot block; tell the caller to take the IRP path.
            Outcome::FastIoFallback
        } else {
            // SAFETY: `lock` is live; capture callback pointer before arming.
            let complete_cb =
                unsafe { (&raw const (*lock).CompleteLockIrpRoutine).read_unaligned() };
            let lock_id = rec.id;
            // SAFETY: holding `FILE_LOCK_SPIN` and `irp_ptr` is owned by us.
            if unsafe { arm_waiting_irp(&mut g, lock_id, complete_cb, context, irp_ptr) } {
                g.waiting_by_id
                    .entry(lock_id)
                    .or_default()
                    .push(WaitingLock {
                        range: entry,
                        irp: irp_ptr,
                        context,
                        file_lock: lock,
                        complete_cb,
                    });
                Outcome::Pended
            } else {
                Outcome::Complete(STATUS_CANCELLED)
            }
        }
    };

    match outcome {
        Outcome::FastIoFallback => 0,
        Outcome::Pended => {
            // SAFETY: per the contract.
            unsafe {
                io_status.write_unaligned(IO_STATUS_BLOCK {
                    Status: STATUS_PENDING,
                    Information: 0,
                });
            }
            1
        }
        Outcome::Complete(st) => {
            let final_status = if !irp_ptr.is_null() {
                // SAFETY: `irp_ptr` is a live lock-control IRP.
                unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
            } else {
                st
            };
            // SAFETY: per the contract.
            unsafe {
                io_status.write_unaligned(IO_STATUS_BLOCK {
                    Status: final_status,
                    Information: 0,
                });
            }
            1
        }
    }
}

/// [`FsRtlProcessFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlprocessfilelock):
/// process an `IRP_MJ_LOCK_CONTROL` IRP against `lock` and complete (or pend) it.
///
/// # Safety
/// `lock` is initialized and `irp_ptr` is a live `IRP_MJ_LOCK_CONTROL` IRP.
pub unsafe extern "C" fn FsRtlProcessFileLock(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() || irp_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp_ptr` has a valid current stack location.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    // SAFETY: per the contract.
    let (minor, flags, file_obj, params) = unsafe {
        (
            (*loc).MinorFunction,
            (*loc).Flags,
            (*loc).FileObject,
            (*loc).Parameters,
        )
    };
    // SAFETY: `irp_ptr` is a live IRP.
    let process = unsafe { irp::IoGetRequestorProcess(irp_ptr) };
    let key = params[1] as u32;
    let byte_offset = params[2] as i64;

    match minor {
        IRP_MN_LOCK => {
            let len_ptr = core::ptr::with_exposed_provenance::<i64>(params[0] as usize);
            if len_ptr.is_null() {
                // SAFETY: `irp_ptr` is live.
                return unsafe {
                    complete_lock_irp(lock, context, irp_ptr, STATUS_INVALID_PARAMETER)
                };
            }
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
            iosb.Status
        }
        IRP_MN_UNLOCK_SINGLE => {
            let len_ptr = core::ptr::with_exposed_provenance_mut::<i64>(params[0] as usize);
            let mut off = byte_offset;
            let st = if len_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: per the contract.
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
            };
            // SAFETY: `irp_ptr` is live.
            unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
        }
        IRP_MN_UNLOCK_ALL => {
            // SAFETY: per the contract.
            let st = unsafe { FsRtlFastUnlockAll(lock, file_obj, process, context) };
            // SAFETY: `irp_ptr` is live.
            unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
        }
        IRP_MN_UNLOCK_ALL_BY_KEY => {
            // SAFETY: per the contract.
            let st = unsafe { FsRtlFastUnlockAllByKey(lock, file_obj, process, key, context) };
            // SAFETY: `irp_ptr` is live.
            unsafe { complete_lock_irp(lock, context, irp_ptr, st) }
        }
        _ => {
            // SAFETY: `irp_ptr` is live.
            unsafe { complete_lock_irp(lock, context, irp_ptr, STATUS_INVALID_PARAMETER) }
        }
    }
}

/// Check whether a read or write of `[start, start + length)` by `(process, key)`
/// is allowed by `lock`.
///
/// # Safety
/// `lock` is an initialized `FILE_LOCK`.
unsafe fn check_access_range(
    lock: *const FILE_LOCK,
    start: u64,
    length: u64,
    key: u32,
    process: *mut crate::ps::process::Process,
    is_write: bool,
) -> bool {
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() || length == 0 {
        return true;
    }
    let proc_addr = process.addr();
    let _g = FILE_LOCK_SPIN.lock();
    // SAFETY: `rec_ptr` is live while `lock` is initialized and guarded by `FILE_LOCK_SPIN`.
    let rec = unsafe { &*rec_ptr };
    !rec.locks.iter().any(|e| {
        e.overlaps(start, length)
            && (is_write || e.exclusive)
            && !(e.process == proc_addr && e.key == key)
    })
}

/// [`FsRtlCheckLockForReadAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforreadaccess).
///
/// # Safety
/// `lock` is an initialized file lock and `irp_ptr` is a live read IRP.
pub unsafe extern "C" fn FsRtlCheckLockForReadAccess(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
) -> u8 {
    if lock.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() || irp_ptr.is_null() {
        return 1;
    }
    // SAFETY: `irp_ptr` has a valid current stack location.
    let (length, key, start, process) = unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        let p = (*loc).Parameters;
        (
            u64::from(p[0] as u32),
            p[1] as u32,
            p[2],
            irp::IoGetRequestorProcess(irp_ptr),
        )
    };
    // SAFETY: per the contract.
    u8::from(unsafe { check_access_range(lock, start, length, key, process, false) })
}

/// [`FsRtlCheckLockForWriteAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforwriteaccess).
///
/// # Safety
/// `lock` is an initialized file lock and `irp_ptr` is a live write IRP.
pub unsafe extern "C" fn FsRtlCheckLockForWriteAccess(
    lock: *mut FILE_LOCK,
    irp_ptr: *mut IRP,
) -> u8 {
    if lock.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() || irp_ptr.is_null() {
        return 1;
    }
    // SAFETY: `irp_ptr` has a valid current stack location.
    let (length, key, start, process) = unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        let p = (*loc).Parameters;
        (
            u64::from(p[0] as u32),
            p[1] as u32,
            p[2],
            irp::IoGetRequestorProcess(irp_ptr),
        )
    };
    // SAFETY: per the contract.
    u8::from(unsafe { check_access_range(lock, start, length, key, process, true) })
}

/// [`FsRtlCheckLockForOplockRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchecklockforoplockrequest):
/// returns `1` when no byte-range locks are held or waiting.
///
/// # Safety
/// `lock` is an initialized file lock.
pub unsafe extern "C" fn FsRtlCheckLockForOplockRequest(
    lock: *mut FILE_LOCK,
    _allocation_size: *mut i64,
) -> u8 {
    if lock.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return 1;
    }
    let g = FILE_LOCK_SPIN.lock();
    // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
    let rec = unsafe { &*rec_ptr };
    u8::from(rec.locks.is_empty() && !g.has_waiters(rec.id))
}

/// [`FsRtlFastCheckLockForRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastchecklockforread).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub unsafe extern "C" fn FsRtlFastCheckLockForRead(
    lock: *mut FILE_LOCK,
    start: *mut i64,
    length: *mut i64,
    key: u32,
    _file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::ps::process::Process,
) -> u8 {
    if lock.is_null() || start.is_null() || length.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let (s, l) = unsafe {
        (
            start.read_unaligned() as u64,
            length.read_unaligned() as u64,
        )
    };
    // SAFETY: per the contract.
    u8::from(unsafe { check_access_range(lock, s, l, key, process, false) })
}

/// [`FsRtlFastCheckLockForWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastchecklockforwrite).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub unsafe extern "C" fn FsRtlFastCheckLockForWrite(
    lock: *mut FILE_LOCK,
    start: *mut i64,
    length: *mut i64,
    key: u32,
    _file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::ps::process::Process,
) -> u8 {
    if lock.is_null() || start.is_null() || length.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let (s, l) = unsafe {
        (
            start.read_unaligned() as u64,
            length.read_unaligned() as u64,
        )
    };
    // SAFETY: per the contract.
    u8::from(unsafe { check_access_range(lock, s, l, key, process, true) })
}

/// [`FsRtlAreThereWaitingFileLocks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlaretherewaitingfilelocks):
/// returns `1` if at least one blocking byte-range lock IRP is queued.
///
/// # Safety
/// `lock` is null or an initialized file lock.
pub unsafe extern "C" fn FsRtlAreThereWaitingFileLocks(lock: *mut FILE_LOCK) -> u8 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return 0;
    }
    let g = FILE_LOCK_SPIN.lock();
    // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
    u8::from(g.has_waiters(unsafe { (*rec_ptr).id }))
}

/// [`FsRtlAreThereCurrentOrInProgressFileLocks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlaretherecurrentorinprogressfilelocks):
/// returns `1` if any byte-range locks are granted, waiting, or in progress.
///
/// # Safety
/// `lock` is null or an initialized file lock.
pub unsafe extern "C" fn FsRtlAreThereCurrentOrInProgressFileLocks(lock: *mut FILE_LOCK) -> u8 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    if unsafe { (&raw const (*lock).LockRequestsInProgress).read_unaligned() } != 0 {
        return 1;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return 0;
    }
    let g = FILE_LOCK_SPIN.lock();
    // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
    let rec = unsafe { &*rec_ptr };
    u8::from(!rec.locks.is_empty() || g.has_waiters(rec.id))
}

/// [`FsRtlFastUnlockSingle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlocksingle).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub unsafe extern "C" fn FsRtlFastUnlockSingle(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    start: *mut i64,
    length: *mut i64,
    process: *mut crate::ps::process::Process,
    key: u32,
    context: *mut c_void,
    _already_synchronized: u8,
) -> NTSTATUS {
    if lock.is_null() || start.is_null() || length.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let (s, l) = unsafe {
        (
            start.read_unaligned() as u64,
            length.read_unaligned() as u64,
        )
    };
    let proc_addr = process.addr();
    let fo_addr = file.addr();
    let (unlocked, promoted) = {
        let mut g = FILE_LOCK_SPIN.lock();
        // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
        let rec = unsafe { &mut *rec_ptr };
        if let Some(pos) = rec.locks.iter().position(|e| {
            e.start == s
                && e.length == l
                && e.process == proc_addr
                && e.file_object == fo_addr
                && e.key == key
        }) {
            let removed = rec.locks.swap_remove(pos);
            // SAFETY: holding `FILE_LOCK_SPIN`.
            let w = unsafe { promote_waiters(&mut g, lock, rec) };
            (alloc::vec![removed], w)
        } else {
            return STATUS_RANGE_NOT_LOCKED;
        }
    };
    // SAFETY: outside `FILE_LOCK_SPIN`.
    unsafe { finish_unlock_and_wake(lock, context, unlocked, promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlFastUnlockAll`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockall).
///
/// # Safety
/// `lock` is an initialized file lock.
pub unsafe extern "C" fn FsRtlFastUnlockAll(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::ps::process::Process,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    let proc_addr = process.addr();
    let fo_addr = file.addr();
    let (unlocked, promoted) = {
        let mut g = FILE_LOCK_SPIN.lock();
        // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
        let rec = unsafe { &mut *rec_ptr };
        let mut removed = Vec::new();
        let mut i = 0;
        while i < rec.locks.len() {
            if rec.locks[i].process == proc_addr && rec.locks[i].file_object == fo_addr {
                removed.push(rec.locks.swap_remove(i));
            } else {
                i += 1;
            }
        }
        if removed.is_empty() {
            return STATUS_RANGE_NOT_LOCKED;
        }
        // SAFETY: holding `FILE_LOCK_SPIN`.
        let w = unsafe { promote_waiters(&mut g, lock, rec) };
        (removed, w)
    };
    // SAFETY: outside `FILE_LOCK_SPIN`.
    unsafe { finish_unlock_and_wake(lock, context, unlocked, promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlFastUnlockAllByKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockallbykey).
///
/// # Safety
/// `lock` is an initialized file lock.
pub unsafe extern "C" fn FsRtlFastUnlockAllByKey(
    lock: *mut FILE_LOCK,
    file: *mut nk_ntabi::io::FILE_OBJECT,
    process: *mut crate::ps::process::Process,
    key: u32,
    context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec_ptr = unsafe { record_of(lock) };
    if rec_ptr.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    let proc_addr = process.addr();
    let fo_addr = file.addr();
    let (unlocked, promoted) = {
        let mut g = FILE_LOCK_SPIN.lock();
        // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
        let rec = unsafe { &mut *rec_ptr };
        let mut removed = Vec::new();
        let mut i = 0;
        while i < rec.locks.len() {
            if rec.locks[i].process == proc_addr
                && rec.locks[i].file_object == fo_addr
                && rec.locks[i].key == key
            {
                removed.push(rec.locks.swap_remove(i));
            } else {
                i += 1;
            }
        }
        if removed.is_empty() {
            return STATUS_RANGE_NOT_LOCKED;
        }
        // SAFETY: holding `FILE_LOCK_SPIN`.
        let w = unsafe { promote_waiters(&mut g, lock, rec) };
        (removed, w)
    };
    // SAFETY: outside `FILE_LOCK_SPIN`.
    unsafe { finish_unlock_and_wake(lock, context, unlocked, promoted) };
    STATUS_SUCCESS
}

/// [`FsRtlGetNextFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextfilelock):
/// enumerate active byte-range locks on `lock` (`rdbss.sys`). When `restart != 0`,
/// resets enumeration to the first granted lock; returns null when exhausted.
///
/// # Safety
/// `lock` is null or an initialized `FILE_LOCK`.
pub unsafe extern "C" fn FsRtlGetNextFileLock(lock: *const FILE_LOCK, restart: u8) -> *mut c_void {
    if lock.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per caller contract.
    let rec_ptr = unsafe { record_of(lock.cast_mut()) };
    if rec_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let _g = FILE_LOCK_SPIN.lock();
    // SAFETY: `rec_ptr` is live and guarded by `FILE_LOCK_SPIN`.
    let rec = unsafe { &mut *rec_ptr };
    if restart != 0 {
        rec.enum_index = 0;
    }
    let Some(&entry) = rec.locks.get(rec.enum_index) else {
        return core::ptr::null_mut();
    };
    rec.enum_index += 1;
    rec.enum_info = entry.to_info();
    (&raw mut rec.enum_info).cast()
}
