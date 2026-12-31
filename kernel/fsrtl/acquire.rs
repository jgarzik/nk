//! Taking a file system's file for what the kernel does on its behalf:
//! a flush of the cache manager's (`FsRtlAcquireFileForCcFlushEx`,
//! `FsRtlReleaseFileForCcFlush`) and the lazy writer's deletion of a
//! cache map (`FsRtlAcquireFileExclusive`, `FsRtlReleaseFile`).
//!
//! Per WDK `ntifs.h` filter-callback ordering: inside a critical region
//! kept until release, first the file system's own filter callback for
//! the operation (the copy `fsrtl::filter` keeps), whose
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
use crate::object::object::ObRef;
use core::ffi::c_void;
use nk_ntabi::fsrtl::*;
use nk_ntabi::io::{
    DEVICE_OBJECT, FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION, FAST_IO_ACQUIRE_FOR_CC_FLUSH,
    FAST_IO_ACQUIRE_FOR_MOD_WRITE, FAST_IO_DISPATCH, FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION,
    FAST_IO_RELEASE_FOR_CC_FLUSH, FAST_IO_RELEASE_FOR_MOD_WRITE, FILE_OBJECT, fast_io_offset,
};
use nk_ntabi::status::*;

/// The routine at `offset` of a table whose first `ULONG` is its size,
/// if the table is long enough to hold it and it is set.
///
/// # Safety
/// `table` is null or such a table.
unsafe fn routine(table: *const u8, offset: usize) -> Option<usize> {
    if table.is_null() {
        return None;
    }
    // SAFETY: `table` is a non-null callback table whose leading `u32` gives its byte size.
    let size = unsafe { table.cast::<u32>().read() } as usize;
    if size < offset + 8 {
        return None;
    }
    // SAFETY: `size >= offset + 8` ensures the pointer slot at `offset` lies within `table`.
    let r = unsafe { table.wrapping_add(offset).cast::<usize>().read() };
    (r != 0).then_some(r)
}

/// What an operation is: its number, its pre-callback's offset, its
/// fast-I/O routine's, the default, and (for acquire operations) the matching
/// default release used if a post-operation callback unwinds.
struct Operation {
    code: u8,
    pre: usize,
    fast_io: usize,
    /// The fast-I/O routine returns a status (a flush's), or nothing.
    fast_io_status: bool,
    default: unsafe fn(*mut FSRTL_COMMON_FCB_HEADER),
    release_default: Option<unsafe fn(*mut FSRTL_COMMON_FCB_HEADER)>,
    acquire: bool,
}

/// Stack context passed to [`unwind_acquire`] when an acquire post-callback
/// raises after kernel-level FCB resources have already been acquired.
#[repr(C)]
struct AcquireUndo {
    release_default: Option<unsafe fn(*mut FSRTL_COMMON_FCB_HEADER)>,
    header: *mut FSRTL_COMMON_FCB_HEADER,
    resource: *mut nk_ntabi::ex::ERESOURCE,
}

/// SEH unwind cleanup for file acquire/release callbacks: release any
/// kernel-acquired FCB resource recorded in `context` and leave the critical
/// region.
///
/// # Safety
/// Called by `kcore::seh::call` on unwind. `context` is null or points to a
/// stack-resident [`AcquireUndo`] whose resources are held by the unwinding
/// frame.
unsafe fn unwind_acquire(context: *mut c_void) {
    if !context.is_null() {
        // SAFETY: `context` points to the unwinding frame's stack `AcquireUndo`.
        let undo = unsafe { context.cast::<AcquireUndo>().read() };
        if let Some(release) = undo.release_default {
            // SAFETY: `undo.header` was acquired by the matching default helper.
            unsafe { release(undo.header) };
        }
        if !undo.resource.is_null() {
            // SAFETY: `undo.resource` was acquired before the post-callback raised.
            drop(unsafe {
                crate::executive::resource::ResourceGuard::from_raw_for_thread(
                    undo.resource,
                    crate::kcore::thread::current_id(),
                )
            });
        }
    }
    leave_critical_region();
}

/// Top of the device stack associated with `file` (`IoGetRelatedDeviceObject`),
/// honoring any attached filesystem filters above the base volume device.
///
/// # Safety
/// `file` is an open file object.
unsafe fn target_device(file: *mut FILE_OBJECT) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract; `related_device` walks `AttachedDevice`
    // above the mounted volume's `VPB.DeviceObject` (or `file.DeviceObject`).
    unsafe { crate::io::file::related_device(file) }
}

/// Byte size of `FS_FILTER_CALLBACK_DATA` for its `SizeOfFsFilterCallbackData` header field.
#[expect(
    clippy::cast_possible_truncation,
    reason = "FS_FILTER_CALLBACK_DATA is a fixed-size ABI struct well under u32::MAX"
)]
const FS_FILTER_CALLBACK_DATA_SIZE: u32 = size_of::<FS_FILTER_CALLBACK_DATA>() as u32;

/// Extract a 32-bit `NTSTATUS` from the low 32 bits of an `seh::call` return register.
#[inline]
const fn status_from_reg(raw: usize) -> NTSTATUS {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
    )]
    {
        raw as NTSTATUS
    }
}

/// Run `op` on `file`. Returns the status.
///
/// # Safety
/// `file` is an open file object of a file system, at or below
/// `APC_LEVEL`.
unsafe fn run(file: *mut FILE_OBJECT, op: &Operation, parameters: [u64; 5]) -> NTSTATUS {
    if op.acquire {
        enter_critical_region();
    }
    // Both acquire (if callback unwinds) and release (so the critical
    // region entered by the matching acquire is always left on unwind)
    // need `unwind_acquire`.
    let guard = Guard::Undo {
        undo: unwind_acquire,
        context: core::ptr::null_mut(),
    };
    // SAFETY: `file` is a live open `FILE_OBJECT` at `<= APC_LEVEL`.
    let base = unsafe { target_device(file) };
    // SAFETY: `base` is the live related `DEVICE_OBJECT` for `file`.
    let driver = unsafe { (*base).DriverObject };
    // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
    let ext = unsafe { (*driver).DriverExtension };
    let callbacks = if ext.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: `ext` is the non-null `DRIVER_EXTENSION` of `driver`.
        unsafe { (*ext).FsFilterCallbacks }
            .cast::<u8>()
            .cast_const()
    };
    // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
    let fast_io = unsafe { (*driver).FastIoDispatch }
        .cast::<FAST_IO_DISPATCH>()
        .cast::<u8>();
    let mut data = FS_FILTER_CALLBACK_DATA {
        SizeOfFsFilterCallbackData: FS_FILTER_CALLBACK_DATA_SIZE,
        Operation: op.code,
        Reserved: 0,
        DeviceObject: base.cast(),
        FileObject: file.cast(),
        Parameters: parameters,
    };
    let mut context: *mut c_void = core::ptr::null_mut();
    // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
    let pre = unsafe { routine(callbacks, op.pre) };
    // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
    let post = unsafe { routine(callbacks, op.pre + 8) };
    let mut status = STATUS_SUCCESS;
    let mut done = false;
    if let Some(pre) = pre {
        // SAFETY: `pre` is a registered driver pre-operation filter callback invoked via SEH.
        status = status_from_reg(unsafe {
            seh::call(
                pre,
                [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                &guard,
            )
        });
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
    let mut acquired_default = false;
    let pre_succeeded = pre.is_some() && !nt_error(status);
    if !done {
        status = STATUS_INVALID_DEVICE_REQUEST;
        // SAFETY: `fast_io` is null or a size-prefixed `FAST_IO_DISPATCH` table.
        if let Some(fast) = unsafe { routine(fast_io, op.fast_io) } {
            // SAFETY: `fast` is a registered driver fast-I/O callback invoked via SEH.
            let returned = unsafe { seh::call(fast, [file.addr(), base.addr(), 0, 0], &guard) };
            if op.fast_io_status {
                status = status_from_reg(returned);
            } else {
                status = STATUS_SUCCESS;
            }
        }
        if status == STATUS_INVALID_DEVICE_REQUEST {
            // SAFETY: `file` is a live open `FILE_OBJECT`.
            let header = unsafe { (*file).FsContext }.cast();
            // SAFETY: `header` is `file`'s FCB common header for the default operation.
            unsafe { (op.default)(header) };
            acquired_default = true;
            status = STATUS_SUCCESS;
        }
    }
    if pre_succeeded && let Some(post) = post {
        // SAFETY: `file` is a live open `FILE_OBJECT`.
        let header = unsafe { (*file).FsContext }.cast();
        let mut undo = AcquireUndo {
            release_default: if op.acquire && acquired_default {
                op.release_default
            } else {
                None
            },
            header,
            resource: core::ptr::null_mut(),
        };
        let post_guard = Guard::Undo {
            undo: unwind_acquire,
            context: (&raw mut undo).cast(),
        };
        // SAFETY: `post` is a registered driver post-operation filter callback invoked via SEH.
        unsafe {
            seh::call(
                post,
                [
                    (&raw mut data).addr(),
                    status.cast_unsigned() as usize,
                    context.addr(),
                    0,
                ],
                &post_guard,
            )
        };
    }
    if (op.acquire && nt_error(status)) || !op.acquire {
        leave_critical_region();
    }
    status
}

/// The default acquisition for a flush: the main resource exclusive,
/// or shared again by a thread that holds it shared, then the paging
/// resource shared.
///
/// # Safety
/// `header` is null or a file's FCB header.
unsafe fn take_for_flush(header: *mut FSRTL_COMMON_FCB_HEADER) {
    use crate::executive::resource::{self, ResourceGuard};
    use crate::lib::executive::resource::Shared;
    if header.is_null() {
        return;
    }
    let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let res = unsafe { (*header).Resource };
    if !res.is_null() {
        // SAFETY: `res` is the initialized main `ERESOURCE` of `header`.
        let shared = unsafe { resource::is_acquired_shared(res) } != 0;
        let how = shared.then_some(Shared::Plain);
        // SAFETY: `res` is an initialized `ERESOURCE` at `<= APC_LEVEL`.
        if let Some(guard) = unsafe { ResourceGuard::acquire(res, true, how, &crit) } {
            let _ = guard.into_raw();
        }
    }
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let paging = unsafe { (*header).PagingIoResource };
    if !paging.is_null() {
        // SAFETY: `paging` is the initialized paging `ERESOURCE` of `header`.
        let guard = unsafe { ResourceGuard::acquire(paging, true, Some(Shared::Plain), &crit) };
        if let Some(guard) = guard {
            let _ = guard.into_raw();
        }
    }
}

/// The default release for a flush: the paging resource, then the main.
///
/// # Safety
/// The thread took them as [`take_for_flush`] does.
unsafe fn give_for_flush(header: *mut FSRTL_COMMON_FCB_HEADER) {
    if header.is_null() {
        return;
    }
    let me = crate::kcore::thread::current_id();
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let paging = unsafe { (*header).PagingIoResource };
    if !paging.is_null() {
        // SAFETY: `paging` was acquired by `take_for_flush`.
        drop(unsafe { crate::executive::resource::ResourceGuard::from_raw_for_thread(paging, me) });
    }
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let resource = unsafe { (*header).Resource };
    if !resource.is_null() {
        // SAFETY: `resource` was acquired by `take_for_flush`.
        drop(unsafe {
            crate::executive::resource::ResourceGuard::from_raw_for_thread(resource, me)
        });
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
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let resource = unsafe { (*header).Resource };
    if !resource.is_null() {
        let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
        // SAFETY: `resource` is the initialized main `ERESOURCE` of `header`.
        if let Some(guard) = unsafe {
            crate::executive::resource::ResourceGuard::acquire(resource, true, None, &crit)
        } {
            let _ = guard.into_raw();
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
    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
    let resource = unsafe { (*header).Resource };
    if !resource.is_null() {
        // SAFETY: `resource` was acquired by `take_exclusive`.
        drop(unsafe {
            crate::executive::resource::ResourceGuard::from_raw_for_thread(
                resource,
                crate::kcore::thread::current_id(),
            )
        });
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
        fast_io: fast_io_offset(FAST_IO_ACQUIRE_FOR_CC_FLUSH),
        fast_io_status: true,
        default: take_for_flush,
        release_default: Some(give_for_flush),
        acquire: true,
    };
    // SAFETY: caller provides a live open `FILE_OBJECT` at <= APC_LEVEL.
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
        fast_io: fast_io_offset(FAST_IO_RELEASE_FOR_CC_FLUSH),
        fast_io_status: true,
        default: give_for_flush,
        release_default: None,
        acquire: false,
    };
    // SAFETY: caller provides the `FILE_OBJECT` previously acquired via `acquire_for_cc_flush`.
    unsafe { run(file, &OP, [0; 5]) };
}

/// What the memory manager's flush is given when the cache manager has
/// it take the file (`MmFlushSection` asked to acquire).
pub(crate) const CC_FLUSH: FlushAcquire = FlushAcquire {
    acquire: acquire_for_cc_flush,
    release: release_for_cc_flush,
};

/// RAII guard for a file acquired via `FsRtlAcquireFileExclusive` or
/// `FsRtlAcquireFileForNtCreateSection`, releasing it (`FsRtlReleaseFile`) on
/// drop.
///
/// Holds an owned `ObRef<FILE_OBJECT>` so the file object remains valid until
/// after `FsRtlReleaseFile` returns, even if callers move their own reference.
#[must_use]
pub(crate) struct FileAcquired {
    file: ObRef<FILE_OBJECT>,
}

impl FileAcquired {
    /// `FsRtlAcquireFileExclusive`: acquire `file` exclusive (`SyncTypeOther`);
    /// on success the thread stays in a critical region until this guard drops.
    pub(crate) fn acquire_exclusive(file: &ObRef<FILE_OBJECT>) -> Result<Self, NTSTATUS> {
        const OP: Operation = Operation {
            code: FS_FILTER_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
            pre: PRE_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
            fast_io: fast_io_offset(FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION),
            fast_io_status: false,
            default: take_exclusive,
            release_default: Some(give_exclusive),
            acquire: true,
        };
        // SAFETY: `file` owns a live `FILE_OBJECT` reference at <= APC_LEVEL.
        let st = unsafe { run(file.as_ptr(), &OP, [u64::from(SYNC_TYPE_OTHER), 0, 0, 0, 0]) };
        if nt_error(st) {
            Err(st)
        } else {
            Ok(Self { file: file.clone() })
        }
    }

    /// `FsRtlAcquireFileForNtCreateSection`: synchronize section creation on
    /// `file` with `SyncTypeCreateSection` and `page_protection`.
    pub(crate) fn acquire_for_nt_create_section(
        file: &ObRef<FILE_OBJECT>,
        page_protection: u32,
    ) -> Result<Self, nk_ntabi::status::NtError> {
        const OP: Operation = Operation {
            code: FS_FILTER_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
            pre: PRE_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
            fast_io: fast_io_offset(FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION),
            fast_io_status: false,
            default: take_exclusive,
            release_default: Some(give_exclusive),
            acquire: true,
        };
        let param0 = u64::from(SYNC_TYPE_CREATE_SECTION) | (u64::from(page_protection) << 32);
        // SAFETY: `file` owns a live `FILE_OBJECT` reference at <= APC_LEVEL.
        let st = unsafe { run(file.as_ptr(), &OP, [param0, 0, 0, 0, 0]) };
        if let Err(err) = nk_ntabi::status::NtSuccess::from_status(st)
            && nt_error(err.as_raw())
        {
            Err(err)
        } else {
            Ok(Self { file: file.clone() })
        }
    }
}

impl Drop for FileAcquired {
    fn drop(&mut self) {
        const OP: Operation = Operation {
            code: FS_FILTER_RELEASE_FOR_SECTION_SYNCHRONIZATION,
            pre: PRE_RELEASE_FOR_SECTION_SYNCHRONIZATION,
            fast_io: fast_io_offset(FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION),
            fast_io_status: false,
            default: give_exclusive,
            release_default: None,
            acquire: false,
        };
        // SAFETY: `self.file` owns a live `FILE_OBJECT` acquired when `self` was created.
        unsafe { run(self.file.as_ptr(), &OP, [0; 5]) };
    }
}

/// RAII guard for a file acquired for the mapped-page writer
/// (`FsRtlAcquireFileForModWriteEx`), calling `FsRtlReleaseFileForModWrite` on
/// drop.
#[must_use]
pub(crate) struct ModWriteAcquired {
    file: ObRef<FILE_OBJECT>,
    resource: *mut nk_ntabi::ex::ERESOURCE,
}

impl ModWriteAcquired {
    /// `FsRtlAcquireFileForModWriteEx`: acquire `file` for the mapped-page
    /// writer up to `ending_offset`, keeping the thread in a critical region
    /// until this guard drops.
    pub(crate) fn acquire(file: &ObRef<FILE_OBJECT>, ending_offset: i64) -> Result<Self, NTSTATUS> {
        let file_ptr = file.as_ptr();
        enter_critical_region();
        let guard = Guard::Undo {
            undo: unwind_acquire,
            context: core::ptr::null_mut(),
        };
        // SAFETY: `file` owns a live `FILE_OBJECT` reference at `<= APC_LEVEL`.
        let base = unsafe { target_device(file_ptr) };
        // SAFETY: `base` is the live related `DEVICE_OBJECT` for `file_ptr`.
        let driver = unsafe { (*base).DriverObject };
        // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
        let ext = unsafe { (*driver).DriverExtension };
        let callbacks = if ext.is_null() {
            core::ptr::null()
        } else {
            // SAFETY: `ext` is the non-null `DRIVER_EXTENSION` of `driver`.
            unsafe { (*ext).FsFilterCallbacks }
                .cast::<u8>()
                .cast_const()
        };
        // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
        let fast_io = unsafe { (*driver).FastIoDispatch }
            .cast::<FAST_IO_DISPATCH>()
            .cast::<u8>();
        let mut end_off = ending_offset;
        let mut resource: *mut nk_ntabi::ex::ERESOURCE = core::ptr::null_mut();
        let mut data = FS_FILTER_CALLBACK_DATA {
            SizeOfFsFilterCallbackData: FS_FILTER_CALLBACK_DATA_SIZE,
            Operation: FS_FILTER_ACQUIRE_FOR_MODIFIED_PAGE_WRITER,
            Reserved: 0,
            DeviceObject: base.cast(),
            FileObject: file_ptr.cast(),
            Parameters: [
                (&raw mut end_off).addr() as u64,
                (&raw mut resource).addr() as u64,
                0,
                0,
                0,
            ],
        };
        let mut context: *mut c_void = core::ptr::null_mut();
        // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
        let pre = unsafe { routine(callbacks, PRE_ACQUIRE_FOR_MODIFIED_PAGE_WRITER) };
        // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
        let post = unsafe { routine(callbacks, PRE_ACQUIRE_FOR_MODIFIED_PAGE_WRITER + 8) };
        let mut status = STATUS_SUCCESS;
        let mut done = false;
        if let Some(pre_fn) = pre {
            // SAFETY: `pre_fn` is a registered driver pre-operation filter callback invoked via SEH.
            status = status_from_reg(unsafe {
                seh::call(
                    pre_fn,
                    [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                    &guard,
                )
            });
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
            // SAFETY: `fast_io` is null or a size-prefixed `FAST_IO_DISPATCH` table.
            let fast = unsafe { routine(fast_io, fast_io_offset(FAST_IO_ACQUIRE_FOR_MOD_WRITE)) };
            if let Some(fast) = fast {
                // SAFETY: `fast` is a registered driver fast-I/O callback invoked via SEH.
                status = status_from_reg(unsafe {
                    seh::call(
                        fast,
                        [
                            file_ptr.addr(),
                            (&raw mut end_off).addr(),
                            (&raw mut resource).addr(),
                            base.addr(),
                        ],
                        &guard,
                    )
                });
            }
            if status == STATUS_INVALID_DEVICE_REQUEST {
                // SAFETY: `file_ptr` is a live `FILE_OBJECT`.
                let header = unsafe { (*file_ptr).FsContext }.cast::<FSRTL_COMMON_FCB_HEADER>();
                if !header.is_null() {
                    // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
                    let paging = unsafe { (*header).PagingIoResource };
                    let res = if !paging.is_null() {
                        paging
                    } else {
                        // SAFETY: `header` is a non-null live `FSRTL_COMMON_FCB_HEADER`.
                        unsafe { (*header).Resource }
                    };
                    if !res.is_null() {
                        let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
                        // SAFETY: `res` is an initialized `ERESOURCE` belonging to `header`.
                        if let Some(guard) = unsafe {
                            crate::executive::resource::ResourceGuard::acquire(
                                res,
                                true,
                                Some(crate::lib::executive::resource::Shared::Plain),
                                &crit,
                            )
                        } {
                            resource = guard.into_raw();
                        }
                    }
                }
                status = STATUS_SUCCESS;
            }
        }
        if pre_succeeded && let Some(post_fn) = post {
            let mut undo = AcquireUndo {
                release_default: None,
                header: core::ptr::null_mut(),
                resource: if nt_error(status) {
                    core::ptr::null_mut()
                } else {
                    resource
                },
            };
            let post_guard = Guard::Undo {
                undo: unwind_acquire,
                context: (&raw mut undo).cast(),
            };
            // SAFETY: `post_fn` is a registered driver post-operation filter callback invoked via SEH.
            unsafe {
                seh::call(
                    post_fn,
                    [
                        (&raw mut data).addr(),
                        status.cast_unsigned() as usize,
                        context.addr(),
                        0,
                    ],
                    &post_guard,
                )
            };
        }
        if nt_error(status) {
            leave_critical_region();
            Err(status)
        } else {
            Ok(Self {
                file: file.clone(),
                resource,
            })
        }
    }
}

impl Drop for ModWriteAcquired {
    fn drop(&mut self) {
        let file = self.file.as_ptr();
        let resource = self.resource;
        // SAFETY: `self.file` owns the live `FILE_OBJECT` acquired by `ModWriteAcquired::acquire`.
        let base = unsafe { target_device(file) };
        // SAFETY: `base` is the live related `DEVICE_OBJECT` for `file`.
        let driver = unsafe { (*base).DriverObject };
        // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
        let ext = unsafe { (*driver).DriverExtension };
        let callbacks = if ext.is_null() {
            core::ptr::null()
        } else {
            // SAFETY: `ext` is the non-null `DRIVER_EXTENSION` of `driver`.
            unsafe { (*ext).FsFilterCallbacks }
                .cast::<u8>()
                .cast_const()
        };
        // SAFETY: `driver` is the live `DRIVER_OBJECT` owning `base`.
        let fast_io = unsafe { (*driver).FastIoDispatch }
            .cast::<FAST_IO_DISPATCH>()
            .cast::<u8>();
        let mut data = FS_FILTER_CALLBACK_DATA {
            SizeOfFsFilterCallbackData: FS_FILTER_CALLBACK_DATA_SIZE,
            Operation: FS_FILTER_RELEASE_FOR_MODIFIED_PAGE_WRITER,
            Reserved: 0,
            DeviceObject: base.cast(),
            FileObject: file.cast(),
            Parameters: [resource.addr() as u64, 0, 0, 0, 0],
        };
        let mut context: *mut c_void = core::ptr::null_mut();
        // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
        let pre = unsafe { routine(callbacks, PRE_RELEASE_FOR_MODIFIED_PAGE_WRITER) };
        // SAFETY: `callbacks` is null or a size-prefixed `FS_FILTER_CALLBACKS` table.
        let post = unsafe { routine(callbacks, PRE_RELEASE_FOR_MODIFIED_PAGE_WRITER + 8) };
        let mut status = STATUS_SUCCESS;
        let mut done = false;
        let guard = Guard::Undo {
            undo: unwind_acquire,
            context: core::ptr::null_mut(),
        };
        if let Some(pre_fn) = pre {
            // SAFETY: `pre_fn` is a registered driver pre-operation filter callback invoked via SEH.
            status = status_from_reg(unsafe {
                seh::call(
                    pre_fn,
                    [(&raw mut data).addr(), (&raw mut context).addr(), 0, 0],
                    &guard,
                )
            });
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
            // SAFETY: `fast_io` is null or a size-prefixed `FAST_IO_DISPATCH` table.
            let fast = unsafe { routine(fast_io, fast_io_offset(FAST_IO_RELEASE_FOR_MOD_WRITE)) };
            if let Some(fast) = fast {
                // SAFETY: `fast` is a registered driver fast-I/O callback invoked via SEH.
                status = status_from_reg(unsafe {
                    seh::call(fast, [file.addr(), resource.addr(), base.addr(), 0], &guard)
                });
            }
            if status == STATUS_INVALID_DEVICE_REQUEST {
                if !resource.is_null() {
                    // SAFETY: `resource` was acquired by `ModWriteAcquired::acquire`.
                    drop(unsafe {
                        crate::executive::resource::ResourceGuard::from_raw_for_thread(
                            resource,
                            crate::kcore::thread::current_id(),
                        )
                    });
                }
                status = STATUS_SUCCESS;
            }
        }
        if pre_succeeded && let Some(post_fn) = post {
            // SAFETY: `post_fn` is a registered driver post-operation filter callback invoked via SEH.
            unsafe {
                seh::call(
                    post_fn,
                    [
                        (&raw mut data).addr(),
                        status.cast_unsigned() as usize,
                        context.addr(),
                        0,
                    ],
                    &guard,
                )
            };
        }
        leave_critical_region();
    }
}
