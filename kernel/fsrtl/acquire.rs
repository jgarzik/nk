//! Taking a file system's file for what the kernel does on its behalf:
//! a flush of the cache manager's (`FsRtlAcquireFileForCcFlushEx`,
//! `FsRtlReleaseFileForCcFlush`) and the lazy writer's deletion of a
//! cache map (`FsRtlAcquireFileExclusive`, `FsRtlReleaseFile`).
//!
//! As the pinned kernel does it: inside a critical region kept until
//! the release, first the file system's own filter callback for the
//! operation (the copy `fsrtl::filter` keeps), whose
//! `STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY` means it did the work;
//! then the routine of its fast-I/O dispatch table, if the table is long
//! enough to hold it; and when there is none, or a flush's routine
//! answers `STATUS_INVALID_DEVICE_REQUEST`, the default on the FCB
//! header's resources. A failed acquisition leaves the critical region.
//! The post-operation callback, if the file system has one, follows a
//! pre-operation callback that succeeded.
//!
//! The device asked is the file system's own (the volume device of a
//! mounted file, else the file's device); NK attaches no filter to a
//! file system, so no other device's callbacks lie between.

use crate::kcore::mutex::{enter_critical_region, leave_critical_region};
use crate::kcore::seh::{self, Guard};
use crate::memory::flush::FlushAcquire;
use core::ffi::c_void;
use nk_ntabi::fsrtl::*;
use nk_ntabi::io::{DEVICE_OBJECT, FAST_IO_DISPATCH, FILE_OBJECT};
use nk_ntabi::status::*;

/// Offsets in `FAST_IO_DISPATCH`.
const FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION: usize = 0x58;
const FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION: usize = 0x60;
const FAST_IO_ACQUIRE_FOR_MOD_WRITE: usize = 0x78;
const FAST_IO_RELEASE_FOR_MOD_WRITE: usize = 0xC8;
const FAST_IO_ACQUIRE_FOR_CC_FLUSH: usize = 0xD0;
const FAST_IO_RELEASE_FOR_CC_FLUSH: usize = 0xD8;

/// The routine at `offset` of a table whose first `ULONG` is its size,
/// if the table is long enough to hold it and it is set.
///
/// # Safety
/// `table` is null or such a table.
unsafe fn routine(table: *const u8, offset: usize) -> Option<usize> {
    if table.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    unsafe {
        let size = table.cast::<u32>().read() as usize;
        if size < offset + 8 {
            return None;
        }
        let r = table.add(offset).cast::<usize>().read();
        (r != 0).then_some(r)
    }
}

/// What an operation is: its number, its pre-callback's offset, its
/// fast-I/O routine's, and the default.
struct Operation {
    code: u8,
    pre: usize,
    fast_io: usize,
    /// The fast-I/O routine returns a status (a flush's), or nothing.
    fast_io_status: bool,
    default: unsafe fn(*mut FSRTL_COMMON_FCB_HEADER),
    acquire: bool,
}

/// SEH unwind cleanup for [`run`]: leave the critical region entered on an
/// acquire operation if a driver callback raises an exception.
///
/// # Safety
/// Called by `ke::seh::call` only when `op.acquire` entered a critical region.
unsafe fn leave_critical_region_unwind(_context: *mut c_void) {
    leave_critical_region();
}

/// Top of the device stack associated with `file` (`IoGetRelatedDeviceObject`),
/// honoring any attached filesystem filters above the base volume device.
///
/// # Safety
/// `file` is an open file object.
unsafe fn target_device(file: *mut FILE_OBJECT) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract; `IoGetRelatedDeviceObject` walks `AttachedDevice`
    // above the mounted volume's `VPB.DeviceObject` (or `file.DeviceObject`).
    unsafe { crate::io::fs::IoGetRelatedDeviceObject(file) }
}

/// Run `op` on `file`. Returns the status.
///
/// # Safety
/// `file` is an open file object of a file system, at or below
/// `APC_LEVEL`.
unsafe fn run(file: *mut FILE_OBJECT, op: &Operation, parameters: [u64; 5]) -> NTSTATUS {
    // SAFETY: per the contract; the driver's tables are read as the
    // kernel reads them, by their sizes.
    unsafe {
        if op.acquire {
            enter_critical_region();
        }
        // Both acquire (if callback unwinds) and release (so the critical
        // region entered by the matching acquire is always left on unwind)
        // need `leave_critical_region_unwind`.
        let guard = Guard::Undo {
            undo: leave_critical_region_unwind,
            context: core::ptr::null_mut(),
        };
        let base = target_device(file);
        let driver = (*base).DriverObject;
        let ext = (*driver).DriverExtension;
        let callbacks = if ext.is_null() {
            core::ptr::null()
        } else {
            (*ext).FsFilterCallbacks.cast::<u8>().cast_const()
        };
        let fast_io = (*driver)
            .FastIoDispatch
            .cast::<FAST_IO_DISPATCH>()
            .cast::<u8>();
        let mut data = FS_FILTER_CALLBACK_DATA {
            SizeOfFsFilterCallbackData: size_of::<FS_FILTER_CALLBACK_DATA>() as u32,
            Operation: op.code,
            Reserved: 0,
            DeviceObject: base.cast(),
            FileObject: file.cast(),
            Parameters: parameters,
        };
        let mut context: *mut c_void = core::ptr::null_mut();
        let pre = routine(callbacks, op.pre);
        let post = routine(callbacks, op.pre + 8);
        let mut status = STATUS_SUCCESS;
        let mut done = false;
        if let Some(pre) = pre {
            status = seh::call(
                pre,
                [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                &guard,
            ) as i32;
            if status == STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY {
                status = STATUS_SUCCESS;
                done = true;
            } else if matches!(
                status,
                STATUS_FILE_LOCKED_WITH_ONLY_READERS | STATUS_FILE_LOCKED_WITH_WRITERS
            ) || nt_error(status)
            {
                done = true;
            }
        }
        let pre_succeeded = pre.is_some() && !nt_error(status);
        if !done {
            status = STATUS_INVALID_DEVICE_REQUEST;
            if let Some(fast) = routine(fast_io, op.fast_io) {
                let returned = seh::call(fast, [file.addr(), base.addr(), 0, 0], &guard);
                if op.fast_io_status {
                    status = returned as i32;
                } else {
                    status = STATUS_SUCCESS;
                }
            }
            if status == STATUS_INVALID_DEVICE_REQUEST {
                (op.default)((*file).FsContext.cast());
                status = STATUS_SUCCESS;
            }
        }
        if pre_succeeded && let Some(post) = post {
            seh::call(
                post,
                [
                    (&raw mut data).addr(),
                    status as u32 as usize,
                    context.addr(),
                    0,
                ],
                &guard,
            );
        }
        if (op.acquire && nt_error(status)) || !op.acquire {
            leave_critical_region();
        }
        status
    }
}

/// The default acquisition for a flush: the main resource exclusive,
/// or shared again by a thread that holds it shared, then the paging
/// resource shared.
///
/// # Safety
/// `header` is null or a file's FCB header.
unsafe fn take_for_flush(header: *mut FSRTL_COMMON_FCB_HEADER) {
    use crate::executive::resource::*;
    if header.is_null() {
        return;
    }
    // SAFETY: per the contract; raw field reads avoid `&FSRTL_COMMON_FCB_HEADER`.
    unsafe {
        let resource = (&raw const (*header).Resource).read();
        if !resource.is_null() {
            if ExIsResourceAcquiredSharedLite(resource) != 0 {
                ExAcquireResourceSharedLite(resource, 1);
            } else {
                ExAcquireResourceExclusiveLite(resource, 1);
            }
        }
        let paging = (&raw const (*header).PagingIoResource).read();
        if !paging.is_null() {
            ExAcquireResourceSharedLite(paging, 1);
        }
    }
}

/// The default release for a flush: the paging resource, then the main.
///
/// # Safety
/// The thread took them as [`take_for_flush`] does.
unsafe fn give_for_flush(header: *mut FSRTL_COMMON_FCB_HEADER) {
    use crate::executive::resource::ExReleaseResourceLite;
    if header.is_null() {
        return;
    }
    // SAFETY: per the contract; raw field reads avoid `&FSRTL_COMMON_FCB_HEADER`.
    unsafe {
        let paging = (&raw const (*header).PagingIoResource).read();
        if !paging.is_null() {
            ExReleaseResourceLite(paging);
        }
        let resource = (&raw const (*header).Resource).read();
        if !resource.is_null() {
            ExReleaseResourceLite(resource);
        }
    }
}

/// The default exclusive acquisition: the main resource.
///
/// # Safety
/// As [`take_for_flush`].
unsafe fn take_exclusive(header: *mut FSRTL_COMMON_FCB_HEADER) {
    if header.is_null() {
        return;
    }
    // SAFETY: per the contract; raw field read avoids `&FSRTL_COMMON_FCB_HEADER`.
    unsafe {
        let resource = (&raw const (*header).Resource).read();
        if !resource.is_null() {
            crate::executive::resource::ExAcquireResourceExclusiveLite(resource, 1);
        }
    }
}

/// The default release of [`take_exclusive`].
///
/// # Safety
/// The thread holds the main resource.
unsafe fn give_exclusive(header: *mut FSRTL_COMMON_FCB_HEADER) {
    if header.is_null() {
        return;
    }
    // SAFETY: per the contract; raw field read avoids `&FSRTL_COMMON_FCB_HEADER`.
    unsafe {
        let resource = (&raw const (*header).Resource).read();
        if !resource.is_null() {
            crate::executive::resource::ExReleaseResourceLite(resource);
        }
    }
}

/// `FsRtlAcquireFileForCcFlushEx`: take `file` for a flush of the cache
/// manager's. Success leaves the thread in a critical region until
/// [`release_for_cc_flush`].
///
/// # Safety
/// `file` is a live open file object at or below `APC_LEVEL`.
pub(crate) unsafe fn acquire_for_cc_flush(file: *mut FILE_OBJECT) -> NTSTATUS {
    const OP: Operation = Operation {
        code: FS_FILTER_ACQUIRE_FOR_CC_FLUSH,
        pre: PRE_ACQUIRE_FOR_CC_FLUSH,
        fast_io: FAST_IO_ACQUIRE_FOR_CC_FLUSH,
        fast_io_status: true,
        default: take_for_flush,
        acquire: true,
    };
    // SAFETY: per caller contract.
    unsafe { run(file, &OP, [0; 5]) }
}

/// `FsRtlReleaseFileForCcFlush`.
///
/// # Safety
/// `file` is a live open file object previously acquired with [`acquire_for_cc_flush`].
pub(crate) unsafe fn release_for_cc_flush(file: *mut FILE_OBJECT) {
    const OP: Operation = Operation {
        code: FS_FILTER_RELEASE_FOR_CC_FLUSH,
        pre: PRE_RELEASE_FOR_CC_FLUSH,
        fast_io: FAST_IO_RELEASE_FOR_CC_FLUSH,
        fast_io_status: true,
        default: give_for_flush,
        acquire: false,
    };
    // SAFETY: per caller contract.
    unsafe { run(file, &OP, [0; 5]) };
}

/// What the memory manager's flush is given when the cache manager has
/// it take the file (`MmFlushSection` asked to acquire).
pub(crate) const CC_FLUSH: FlushAcquire = FlushAcquire {
    acquire: acquire_for_cc_flush,
    release: release_for_cc_flush,
};

/// `FsRtlAcquireFileExclusive`: take `file` exclusive, as for a section
/// of no particular kind (`SyncTypeOther`); on success the thread stays in a
/// critical region until [`release_file`].
///
/// # Safety
/// `file` is a live open file object at or below `APC_LEVEL`.
pub(crate) unsafe fn acquire_file_exclusive(file: *mut FILE_OBJECT) -> NTSTATUS {
    const OP: Operation = Operation {
        code: FS_FILTER_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        pre: PRE_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        fast_io: FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION,
        fast_io_status: false,
        default: take_exclusive,
        acquire: true,
    };
    // SAFETY: per caller contract.
    unsafe { run(file, &OP, [u64::from(SYNC_TYPE_OTHER), 0, 0, 0, 0]) }
}

/// `FsRtlAcquireFileForNtCreateSection`: synchronize section creation on `file`
/// with `SyncTypeCreateSection` and `page_protection`. Success leaves the thread
/// in a critical region until [`release_file`].
///
/// # Safety
/// `file` is a live open file object at or below `APC_LEVEL`.
pub(crate) unsafe fn acquire_for_nt_create_section(
    file: *mut FILE_OBJECT,
    page_protection: u32,
) -> NTSTATUS {
    const OP: Operation = Operation {
        code: FS_FILTER_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        pre: PRE_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        fast_io: FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION,
        fast_io_status: false,
        default: take_exclusive,
        acquire: true,
    };
    let param0 = u64::from(SYNC_TYPE_CREATE_SECTION) | (u64::from(page_protection) << 32);
    // SAFETY: per caller contract.
    unsafe { run(file, &OP, [param0, 0, 0, 0, 0]) }
}

/// `FsRtlReleaseFile`.
///
/// # Safety
/// `file` is a live open file object previously acquired with
/// [`acquire_file_exclusive`] or [`acquire_for_nt_create_section`].
pub(crate) unsafe fn release_file(file: *mut FILE_OBJECT) {
    const OP: Operation = Operation {
        code: FS_FILTER_RELEASE_FOR_SECTION_SYNCHRONIZATION,
        pre: PRE_RELEASE_FOR_SECTION_SYNCHRONIZATION,
        fast_io: FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION,
        fast_io_status: false,
        default: give_exclusive,
        acquire: false,
    };
    // SAFETY: per caller contract.
    unsafe { run(file, &OP, [0; 5]) };
}

/// `FsRtlAcquireFileForModWriteEx`: acquire `file` for the mapped-page writer
/// up to `ending_offset`. Returns the resource to pass to
/// [`release_for_mod_write`] on success (inside a critical region).
///
/// # Safety
/// `file` is a live open file object at or below `APC_LEVEL`.
pub(crate) unsafe fn acquire_for_mod_write(
    file: *mut FILE_OBJECT,
    ending_offset: i64,
) -> Result<*mut nk_ntabi::ex::ERESOURCE, NTSTATUS> {
    use crate::executive::resource::ExAcquireResourceSharedLite;
    // SAFETY: `file` is a live open file object at <= APC_LEVEL.
    unsafe {
        enter_critical_region();
        let guard = Guard::Undo {
            undo: leave_critical_region_unwind,
            context: core::ptr::null_mut(),
        };
        let base = target_device(file);
        let driver = (*base).DriverObject;
        let ext = (*driver).DriverExtension;
        let callbacks = if ext.is_null() {
            core::ptr::null()
        } else {
            (*ext).FsFilterCallbacks.cast::<u8>().cast_const()
        };
        let fast_io = (*driver)
            .FastIoDispatch
            .cast::<FAST_IO_DISPATCH>()
            .cast::<u8>();
        let mut end_off = ending_offset;
        let mut resource: *mut nk_ntabi::ex::ERESOURCE = core::ptr::null_mut();
        let mut data = FS_FILTER_CALLBACK_DATA {
            SizeOfFsFilterCallbackData: size_of::<FS_FILTER_CALLBACK_DATA>() as u32,
            Operation: FS_FILTER_ACQUIRE_FOR_MODIFIED_PAGE_WRITER,
            Reserved: 0,
            DeviceObject: base.cast(),
            FileObject: file.cast(),
            Parameters: [
                (&raw mut end_off).addr() as u64,
                (&raw mut resource).addr() as u64,
                0,
                0,
                0,
            ],
        };
        let mut context: *mut c_void = core::ptr::null_mut();
        let pre = routine(callbacks, PRE_ACQUIRE_FOR_MODIFIED_PAGE_WRITER);
        let post = routine(callbacks, PRE_ACQUIRE_FOR_MODIFIED_PAGE_WRITER + 8);
        let mut status = STATUS_SUCCESS;
        let mut done = false;
        if let Some(pre_fn) = pre {
            status = seh::call(
                pre_fn,
                [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                &guard,
            ) as i32;
            if status == STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY {
                status = STATUS_SUCCESS;
                done = true;
            } else if matches!(
                status,
                STATUS_FILE_LOCKED_WITH_ONLY_READERS | STATUS_FILE_LOCKED_WITH_WRITERS
            ) || nt_error(status)
            {
                done = true;
            }
        }
        let pre_succeeded = pre.is_some() && !nt_error(status);
        if !done {
            status = STATUS_INVALID_DEVICE_REQUEST;
            if let Some(fast) = routine(fast_io, FAST_IO_ACQUIRE_FOR_MOD_WRITE) {
                status = seh::call(
                    fast,
                    [
                        file.addr(),
                        (&raw mut end_off).addr(),
                        (&raw mut resource).addr(),
                        base.addr(),
                    ],
                    &guard,
                ) as i32;
            }
            if status == STATUS_INVALID_DEVICE_REQUEST {
                let header = (*file).FsContext.cast::<FSRTL_COMMON_FCB_HEADER>();
                if !header.is_null() {
                    let paging = (&raw const (*header).PagingIoResource).read();
                    let res = if !paging.is_null() {
                        paging
                    } else {
                        (&raw const (*header).Resource).read()
                    };
                    if !res.is_null() {
                        ExAcquireResourceSharedLite(res, 1);
                        resource = res;
                    }
                }
                status = STATUS_SUCCESS;
            }
        }
        if pre_succeeded && let Some(post_fn) = post {
            seh::call(
                post_fn,
                [
                    (&raw mut data).addr(),
                    status as u32 as usize,
                    context.addr(),
                    0,
                ],
                &guard,
            );
        }
        if nt_error(status) {
            leave_critical_region();
            Err(status)
        } else {
            Ok(resource)
        }
    }
}

/// `FsRtlReleaseFileForModWrite`: release the resource acquired by
/// [`acquire_for_mod_write`] and leave the critical region.
///
/// # Safety
/// `file` is live and matches the preceding [`acquire_for_mod_write`];
/// `resource` is the pointer returned by that call.
pub(crate) unsafe fn release_for_mod_write(
    file: *mut FILE_OBJECT,
    resource: *mut nk_ntabi::ex::ERESOURCE,
) {
    use crate::executive::resource::ExReleaseResourceLite;
    // SAFETY: `file` is live and matches the preceding `acquire_for_mod_write`.
    unsafe {
        let base = target_device(file);
        let driver = (*base).DriverObject;
        let ext = (*driver).DriverExtension;
        let callbacks = if ext.is_null() {
            core::ptr::null()
        } else {
            (*ext).FsFilterCallbacks.cast::<u8>().cast_const()
        };
        let fast_io = (*driver)
            .FastIoDispatch
            .cast::<FAST_IO_DISPATCH>()
            .cast::<u8>();
        let mut data = FS_FILTER_CALLBACK_DATA {
            SizeOfFsFilterCallbackData: size_of::<FS_FILTER_CALLBACK_DATA>() as u32,
            Operation: FS_FILTER_RELEASE_FOR_MODIFIED_PAGE_WRITER,
            Reserved: 0,
            DeviceObject: base.cast(),
            FileObject: file.cast(),
            Parameters: [resource.addr() as u64, 0, 0, 0, 0],
        };
        let mut context: *mut c_void = core::ptr::null_mut();
        let pre = routine(callbacks, PRE_RELEASE_FOR_MODIFIED_PAGE_WRITER);
        let post = routine(callbacks, PRE_RELEASE_FOR_MODIFIED_PAGE_WRITER + 8);
        let mut status = STATUS_SUCCESS;
        let mut done = false;
        let guard = Guard::Undo {
            undo: leave_critical_region_unwind,
            context: core::ptr::null_mut(),
        };
        if let Some(pre_fn) = pre {
            status = seh::call(
                pre_fn,
                [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                &guard,
            ) as i32;
            if status == STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY {
                status = STATUS_SUCCESS;
                done = true;
            } else if matches!(
                status,
                STATUS_FILE_LOCKED_WITH_ONLY_READERS | STATUS_FILE_LOCKED_WITH_WRITERS
            ) || nt_error(status)
            {
                done = true;
            }
        }
        let pre_succeeded = pre.is_some() && !nt_error(status);
        if !done {
            status = STATUS_INVALID_DEVICE_REQUEST;
            if let Some(fast) = routine(fast_io, FAST_IO_RELEASE_FOR_MOD_WRITE) {
                status =
                    seh::call(fast, [file.addr(), resource.addr(), base.addr(), 0], &guard) as i32;
            }
            if status == STATUS_INVALID_DEVICE_REQUEST {
                if !resource.is_null() {
                    ExReleaseResourceLite(resource);
                }
                status = STATUS_SUCCESS;
            }
        }
        if pre_succeeded && let Some(post_fn) = post {
            seh::call(
                post_fn,
                [
                    (&raw mut data).addr(),
                    status as u32 as usize,
                    context.addr(),
                    0,
                ],
                &guard,
            );
        }
        leave_critical_region();
    }
}
