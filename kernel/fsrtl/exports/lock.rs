//! WDK driver DDI exports extracted from `kernel/fsrtl/lock.rs`.

#![allow(non_snake_case)]

use super::super::lock::*;
use crate::io::irp;
use crate::kcore::seh::{self};
use core::ffi::c_void;
use core::sync::atomic::AtomicPtr;
use nk_ntabi::fsrtl::FILE_LOCK;
use nk_ntabi::io::{
    IO_STATUS_BLOCK, IRP, IRP_MN_LOCK, IRP_MN_UNLOCK_SINGLE, SL_EXCLUSIVE_LOCK, SL_FAIL_IMMEDIATELY,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_LOCK_NOT_GRANTED, STATUS_RANGE_NOT_LOCKED,
};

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
            unsafe { super::super::free_pool(self.0.cast()) };
        }
    }
    seh::drop_on_unwind(FileLockPoolGuard(lock), |_| {
        // SAFETY: `lock` is exclusively owned during teardown.
        unsafe { uninit_file_lock(lock) };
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
