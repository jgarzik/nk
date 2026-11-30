//! Byte-range file locks (`FILE_LOCK`).
//!
//! Each initialized `FILE_LOCK` lazily allocates a heap-owned [`LockRecord`]
//! stored in `FILE_LOCK.LockInformation` on the first lock acquisition and
//! frees it on [`FsRtlUninitializeFileLock`]. Exclusive and shared byte-range
//! locks are tracked per `(file_object, process, key)` with standard NT
//! overlap/conflict rules and IRP completion via `CompleteLockIrpRoutine` (or
//! `IofCompleteRequest` when no completion callback is registered).

#![allow(non_snake_case)]

use crate::io::irp;
use crate::ke::{Rank, SpinLock};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::fsrtl::FILE_LOCK;
use nk_ntabi::io::{
    IO_STATUS_BLOCK, IRP, IRP_MN_LOCK, IRP_MN_UNLOCK_SINGLE, SL_EXCLUSIVE_LOCK, SL_FAIL_IMMEDIATELY,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_RANGE_NOT_LOCKED, STATUS_SUCCESS,
};

const IRP_MN_UNLOCK_ALL: u8 = 0x03;
const IRP_MN_UNLOCK_ALL_BY_KEY: u8 = 0x04;
const STATUS_LOCK_NOT_GRANTED: NTSTATUS = 0xC000_0055u32 as i32;

/// Pool tag for allocated `FILE_LOCK` blocks (`FsFl`).
const TAG_FILE_LOCK: u32 = u32::from_le_bytes(*b"FsFl");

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
}

/// Per-stream byte-range lock state pointed to by `FILE_LOCK.LockInformation`.
struct LockRecord {
    locks: SpinLock<Vec<RangeLock>>,
}

impl LockRecord {
    fn new() -> Self {
        Self {
            locks: SpinLock::new(Rank::FsContexts, Vec::new()),
        }
    }
}

/// Read `FILE_LOCK.LockInformation` as `*const LockRecord` (may be null).
///
/// # Safety
/// `lock` is an initialized `FILE_LOCK`.
#[inline]
unsafe fn record_of(lock: *const FILE_LOCK) -> *const LockRecord {
    // SAFETY: per the contract.
    unsafe { (&raw const (*lock).LockInformation).read_unaligned().cast() }
}

/// Return or lazily allocate the [`LockRecord`] for `lock`.
///
/// # Safety
/// `lock` is a live, initialized `FILE_LOCK`.
unsafe fn ensure_record(lock: *mut FILE_LOCK) -> &'static LockRecord {
    // SAFETY: `LockInformation` is a pointer-sized aligned field in `FILE_LOCK`.
    let slot = unsafe { AtomicPtr::from_ptr(&raw mut (*lock).LockInformation) };
    let cur = slot.load(Ordering::Acquire);
    if !cur.is_null() {
        // SAFETY: `cur` was installed by `ensure_record` and remains valid until
        // `FsRtlUninitializeFileLock`.
        return unsafe { &*cur.cast::<LockRecord>() };
    }
    let fresh = Box::into_raw(Box::new(LockRecord::new())).cast::<c_void>();
    match slot.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {
            // SAFETY: just installed `fresh`.
            unsafe { &*fresh.cast::<LockRecord>() }
        }
        Err(existing) => {
            // Lost the race; drop our extra allocation and use `existing`.
            // SAFETY: `fresh` was never published.
            drop(unsafe { Box::from_raw(fresh.cast::<LockRecord>()) });
            // SAFETY: `existing` was installed by the winning thread.
            unsafe { &*existing.cast::<LockRecord>() }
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
    unsafe {
        (*irp_ptr).IoStatus = IO_STATUS_BLOCK {
            Status: status,
            Information: 0,
        };
        let complete = (&raw const (*lock).CompleteLockIrpRoutine).read_unaligned();
        if !complete.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, *mut IRP) -> NTSTATUS =
                core::mem::transmute(complete);
            f(context, irp_ptr)
        } else {
            irp::IofCompleteRequest(irp_ptr, 0);
            status
        }
    }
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
/// release any allocated byte-range lock record.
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
    if !raw.is_null() {
        // SAFETY: `raw` came from `Box::into_raw` in `ensure_record`.
        drop(unsafe { Box::from_raw(raw.cast::<LockRecord>()) });
    }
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
    // SAFETY: per the contract.
    unsafe { FsRtlUninitializeFileLock(lock) };
    let _ = crate::mm::pool::free(lock.cast());
}

/// [`FsRtlPrivateLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlprivatelock):
/// acquire a shared or exclusive byte-range lock on `lock`.
///
/// # Safety
/// `lock`, `file_offset`, `length`, and `io_status` are valid pointers; `irp`
/// is null (fast I/O) or a live `IRP`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlPrivateLock(
    lock: *mut FILE_LOCK,
    file_object: *mut c_void,
    file_offset: *const i64,
    length: *const i64,
    process_id: *mut c_void,
    key: u32,
    _fail_immediately: u8,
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

    // SAFETY: `lock` is initialized.
    let rec = unsafe { ensure_record(lock) };
    let st = {
        let mut guard = rec.locks.lock();
        let conflict = guard
            .iter()
            .any(|e| e.overlaps(start, len) && (exclusive || e.exclusive));
        if conflict {
            STATUS_LOCK_NOT_GRANTED
        } else {
            guard.push(RangeLock {
                start,
                length: len,
                exclusive,
                process: proc_addr,
                file_object: fo_addr,
                key,
            });
            STATUS_SUCCESS
        }
    };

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

/// [`FsRtlProcessFileLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlprocessfilelock):
/// process an `IRP_MJ_LOCK_CONTROL` IRP against `lock` and complete it.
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
            (*loc).FileObject.cast::<c_void>(),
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
    process: *mut c_void,
    is_write: bool,
) -> bool {
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() || length == 0 {
        return true;
    }
    let proc_addr = process.addr();
    // SAFETY: `rec` is live for the lifetime of `lock`.
    let guard = unsafe { &*rec }.locks.lock();
    !guard.iter().any(|e| {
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
/// returns `1` when no conflicting byte-range locks are held.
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
    let rec = unsafe { record_of(lock) };
    if rec.is_null() {
        return 1;
    }
    // SAFETY: `rec` is live.
    u8::from(unsafe { &*rec }.locks.lock().is_empty())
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
    _file: *mut c_void,
    process: *mut c_void,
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
    _file: *mut c_void,
    process: *mut c_void,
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

/// `FsRtlAreThereWaitingFileLocks` (`ntifs.h`): no lock request waits
/// asynchronously in this synchronous implementation.
///
/// # Safety
/// `lock` is null or an initialized file lock.
pub unsafe extern "C" fn FsRtlAreThereWaitingFileLocks(_lock: *mut FILE_LOCK) -> u8 {
    0
}

/// [`FsRtlFastUnlockSingle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlocksingle).
///
/// # Safety
/// `lock`, `start`, and `length` are valid pointers.
pub unsafe extern "C" fn FsRtlFastUnlockSingle(
    lock: *mut FILE_LOCK,
    file: *mut c_void,
    start: *mut i64,
    length: *mut i64,
    process: *mut c_void,
    key: u32,
    _context: *mut c_void,
    _already_synchronized: u8,
) -> NTSTATUS {
    if lock.is_null() || start.is_null() || length.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() {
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
    // SAFETY: `rec` is live.
    let mut guard = unsafe { &*rec }.locks.lock();
    if let Some(pos) = guard.iter().position(|e| {
        e.start == s
            && e.length == l
            && e.process == proc_addr
            && e.file_object == fo_addr
            && e.key == key
    }) {
        guard.swap_remove(pos);
        STATUS_SUCCESS
    } else {
        STATUS_RANGE_NOT_LOCKED
    }
}

/// [`FsRtlFastUnlockAll`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockall).
///
/// # Safety
/// `lock` is an initialized file lock.
pub unsafe extern "C" fn FsRtlFastUnlockAll(
    lock: *mut FILE_LOCK,
    file: *mut c_void,
    process: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    let proc_addr = process.addr();
    let fo_addr = file.addr();
    // SAFETY: `rec` is live.
    let mut guard = unsafe { &*rec }.locks.lock();
    let before = guard.len();
    guard.retain(|e| !(e.process == proc_addr && e.file_object == fo_addr));
    if guard.len() < before {
        STATUS_SUCCESS
    } else {
        STATUS_RANGE_NOT_LOCKED
    }
}

/// [`FsRtlFastUnlockAllByKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfastunlockallbykey).
///
/// # Safety
/// `lock` is an initialized file lock.
pub unsafe extern "C" fn FsRtlFastUnlockAllByKey(
    lock: *mut FILE_LOCK,
    file: *mut c_void,
    process: *mut c_void,
    key: u32,
    _context: *mut c_void,
) -> NTSTATUS {
    if lock.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    // SAFETY: per the contract.
    let rec = unsafe { record_of(lock) };
    if rec.is_null() {
        return STATUS_RANGE_NOT_LOCKED;
    }
    let proc_addr = process.addr();
    let fo_addr = file.addr();
    // SAFETY: `rec` is live.
    let mut guard = unsafe { &*rec }.locks.lock();
    let before = guard.len();
    guard.retain(|e| !(e.process == proc_addr && e.file_object == fo_addr && e.key == key));
    if guard.len() < before {
        STATUS_SUCCESS
    } else {
        STATUS_RANGE_NOT_LOCKED
    }
}
