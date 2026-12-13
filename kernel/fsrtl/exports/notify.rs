//! WDK driver DDI exports extracted from `kernel/fsrtl/notify.rs`.

#![allow(non_snake_case)]

use super::super::notify::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::io::{IRP, UNICODE_STRING};
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

/// [`FsRtlNotifyInitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyinitializesync):
/// allocate and initialize a recursive `REAL_NOTIFY_SYNC` object in `*sync`.
///
/// # Safety
/// `sync` is writable.
pub(crate) unsafe extern "C" fn FsRtlNotifyInitializeSync(sync: *mut *mut c_void) {
    // SAFETY: `sync` is a writable caller output pointer.
    unsafe { sync.write_unaligned(new_sync()) };
}

/// [`FsRtlNotifyUninitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyuninitializesync):
/// free the `REAL_NOTIFY_SYNC` object.
///
/// # Safety
/// `sync` points to null or an unheld `REAL_NOTIFY_SYNC`.
pub(crate) unsafe extern "C" fn FsRtlNotifyUninitializeSync(sync: *mut *mut c_void) {
    // SAFETY: `sync` is a readable caller pointer to `REAL_NOTIFY_SYNC`.
    let object = unsafe { sync.read_unaligned() };
    if !object.is_null() {
        // SAFETY: `object` came from `FsRtlNotifyInitializeSync` and is unheld.
        unsafe { super::super::free_pool(object.cast()) };
        // SAFETY: `sync` is a writable caller pointer.
        unsafe { sync.write_unaligned(core::ptr::null_mut()) };
    }
}

/// [`FsRtlNotifyFullChangeDirectory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfullchangedirectory):
/// register or service a directory change notification watch.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and optional `notify_irp`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFullChangeDirectory(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
    full_directory_name: *const UNICODE_STRING,
    watch_tree: u8,
    ignore_buffer: u8,
    completion_filter: u32,
    notify_irp: *mut IRP,
    traverse_callback: *mut c_void,
    subject_context: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe {
        notify_filter_change_directory(
            notify_sync,
            notify_list,
            fs_context,
            full_directory_name,
            watch_tree,
            ignore_buffer,
            completion_filter,
            notify_irp,
            traverse_callback,
            subject_context,
            core::ptr::null_mut(),
            STATUS_SUCCESS,
        );
    }
}

/// [`FsRtlNotifyFilterChangeDirectory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfilterchangedirectory):
/// register a directory watch on `notify_list`, complete immediately if buffered
/// changes already exist, or pend `notify_irp` with a cancel routine.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and optional `notify_irp`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterChangeDirectory(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
    full_directory_name: *const UNICODE_STRING,
    watch_tree: u8,
    ignore_buffer: u8,
    completion_filter: u32,
    notify_irp: *mut IRP,
    traverse_callback: *mut c_void,
    subject_context: *mut c_void,
    filter_callback: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe {
        notify_filter_change_directory(
            notify_sync,
            notify_list,
            fs_context,
            full_directory_name,
            watch_tree,
            ignore_buffer,
            completion_filter,
            notify_irp,
            traverse_callback,
            subject_context,
            filter_callback,
            STATUS_SUCCESS,
        );
    }
}

/// `FsRtlNotifyFilterChangeDirectoryLite` (undocumented; Win10 `ntfs.sys`):
/// the Lite form of [`FsRtlNotifyFilterChangeDirectory`], whose
/// `notify_list` belongs to one directory. Its arguments, as the pinned
/// kernel reads them:
/// - `notify_sync`: the address of the file system's `PNOTIFY_SYNC`
///   ([`lite_sync`])
/// - `flags`: bit 0 watch the tree; bit 1 ignore the buffer; bit 2
///   extended (`FILE_NOTIFY_EXTENDED_INFORMATION`) records, which NK does
///   not make (`STATUS_NOT_SUPPORTED`)
/// - `completion_filter`; then `notify_irp`, `traverse_callback`,
///   `subject_context`, `filter_callback`
///
/// No IRP means the directory is being deleted (Windows'
/// `FsRtlCheckNotifyForDeleteLite`): every watch on the list is marked, and
/// its pending and later IRPs complete with `STATUS_DELETE_PENDING`. The
/// watches stay on the list until cleanup.
///
/// # Safety
/// `notify_sync` is the address of a pointer-aligned `PNOTIFY_SYNC` that
/// only `FsRtlNotify*` routines write; `notify_list` is the file system's;
/// `notify_irp` is null or a directory-control IRP the caller owns.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterChangeDirectoryLite(
    notify_sync: *mut *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
    flags: u32,
    completion_filter: u32,
    notify_irp: *mut IRP,
    traverse_callback: *mut c_void,
    subject_context: *mut c_void,
    filter_callback: *mut c_void,
) {
    const LITE_WATCH_TREE: u32 = 1;
    const LITE_IGNORE_BUFFER: u32 = 2;
    const LITE_EXTENDED: u32 = 4;
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // SAFETY: `notify_sync` is a pointer-aligned variable only these routines write.
    let sync = lite_sync(unsafe { AtomicPtr::from_ptr(notify_sync) });
    if notify_irp.is_null() {
        if sync.is_null() {
            return;
        }
        let mut deleted = Vec::new();
        {
            // SAFETY: `sync` is an initialized `REAL_NOTIFY_SYNC`.
            let _sync = unsafe { NotifySyncGuard::acquire(sync) };
            // SAFETY: holding `sync`; `notify_list` is a valid head of NK watches.
            let mut cur = unsafe { (*notify_list).Flink };
            while !cur.is_null() && cur != notify_list {
                // SAFETY: `cur` is a live `NotifyChange` on `notify_list` under `sync`.
                let node = unsafe { &mut *cur.cast::<NotifyChange>() };
                node.deleted = true;
                deleted.extend(drain_watch_irps(node.watch_id).into_iter().map(|irp| {
                    NotifyCompletion {
                        irp,
                        status: STATUS_DELETE_PENDING,
                        information: 0,
                    }
                }));
                cur = node.list_entry.Flink;
            }
        }
        // SAFETY: IRPs claimed from their watches.
        unsafe { complete_all(deleted) };
        return;
    }
    // SAFETY: `notify_irp` is a non-null IRP the caller owns.
    let file = unsafe { crate::io::irp::DrvIrp::from_driver(notify_irp) }
        .current_location()
        .map_or(core::ptr::null_mut(), |loc| loc.file_object());
    // SAFETY: a directory-control IRP's file object is live while the IRP is.
    let cleaned_up = !file.is_null()
        && unsafe { (*file).Flags.load(Ordering::Acquire) } & nk_ntabi::io::FO_CLEANUP_COMPLETE
            != 0;
    let refuse = if sync.is_null() {
        STATUS_INSUFFICIENT_RESOURCES
    } else if flags & LITE_EXTENDED != 0 {
        STATUS_NOT_SUPPORTED
    } else if cleaned_up {
        STATUS_NOTIFY_CLEANUP
    } else {
        STATUS_SUCCESS
    };
    // SAFETY: per caller contract; a Lite watch has no directory name.
    unsafe {
        notify_filter_change_directory(
            sync,
            notify_list,
            fs_context,
            core::ptr::null(),
            u8::from(flags & LITE_WATCH_TREE != 0),
            u8::from(flags & LITE_IGNORE_BUFFER != 0),
            completion_filter,
            notify_irp,
            traverse_callback,
            subject_context,
            filter_callback,
            refuse,
        );
    }
}

/// [`FsRtlNotifyFullReportChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfullreportchange).
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFullReportChange(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    full_target_name: *const UNICODE_STRING,
    target_name_offset: u16,
    stream_name: *const UNICODE_STRING,
    normalized_parent_name: *const UNICODE_STRING,
    filter_match: u32,
    action: u32,
    target_context: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe {
        notify_filter_report_change(
            notify_sync,
            notify_list,
            full_target_name,
            target_name_offset,
            stream_name,
            normalized_parent_name,
            filter_match,
            action,
            target_context,
            core::ptr::null_mut(),
            None,
        );
    }
}

/// [`FsRtlNotifyFilterReportChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfilterreportchange):
/// match a reported file-system change against every watch on `notify_list`,
/// completing waiting IRPs or buffering records when no IRP is waiting.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterReportChange(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    full_target_name: *const UNICODE_STRING,
    target_name_offset: u16,
    stream_name: *const UNICODE_STRING,
    normalized_parent_name: *const UNICODE_STRING,
    filter_match: u32,
    action: u32,
    target_context: *mut c_void,
    filter_context: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe {
        notify_filter_report_change(
            notify_sync,
            notify_list,
            full_target_name,
            target_name_offset,
            stream_name,
            normalized_parent_name,
            filter_match,
            action,
            target_context,
            filter_context,
            None,
        );
    }
}

/// `FsRtlNotifyFilterReportChangeLiteEx` (undocumented; Win10 `ntfs.sys`):
/// report a change to the watches on one directory's Lite list. Its
/// arguments, as the pinned kernel reads them: the address of the file
/// system's `PNOTIFY_SYNC` ([`lite_sync`]), the list, the target's own name
/// and its stream name (records carry `name[:stream]`), `filter_match`,
/// `action`, `target_context`, `filter_context`, `flags` (bit 0: the target
/// is in this directory, not below a child), and extended information that
/// only extended watches use; NK makes none
/// ([`FsRtlNotifyFilterChangeDirectoryLite`]).
///
/// # Safety
/// `notify_sync` is the address of a pointer-aligned `PNOTIFY_SYNC` that
/// only `FsRtlNotify*` routines write; `notify_list` is the file system's;
/// the names are readable `UNICODE_STRING`s (`stream_name` may be null).
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterReportChangeLiteEx(
    notify_sync: *mut *mut c_void,
    notify_list: *mut LIST_ENTRY,
    target_name: *const UNICODE_STRING,
    stream_name: *const UNICODE_STRING,
    filter_match: u32,
    action: u32,
    target_context: *mut c_void,
    filter_context: *mut c_void,
    flags: u32,
    _extended_info: *mut c_void,
) {
    const LITE_DIRECT: u32 = 1;
    if notify_sync.is_null() {
        return;
    }
    // SAFETY: `notify_sync` is a pointer-aligned variable only these routines write.
    let sync = lite_sync(unsafe { AtomicPtr::from_ptr(notify_sync) });
    // SAFETY: per caller contract.
    unsafe {
        notify_filter_report_change(
            sync,
            notify_list,
            target_name,
            0,
            stream_name,
            core::ptr::null(),
            filter_match,
            action,
            target_context,
            filter_context,
            Some(flags & LITE_DIRECT != 0),
        );
    }
}

/// [`FsRtlNotifyCleanup`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifycleanup):
/// unlink the watch matching `fs_context`, complete all its pending IRPs with
/// `STATUS_NOTIFY_CLEANUP`, and free the watch node.
///
/// # Safety
/// Caller supplies valid `notify_sync` and `notify_list`.
pub(crate) unsafe extern "C" fn FsRtlNotifyCleanup(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // Fast lock-free check if no watches exist.
    let flink_ptr = notify_list
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `notify_list` is a valid `LIST_ENTRY` head whose `Flink` is pointer-aligned.
    if unsafe { AtomicPtr::from_ptr(flink_ptr) }.load(Ordering::Acquire) == notify_list {
        return;
    }

    let mut to_complete = Vec::new();

    {
        // SAFETY: `notify_sync` is initialized.
        let _sync = unsafe { NotifySyncGuard::acquire(notify_sync) };

        // SAFETY: holding `notify_sync` and `notify_list` is a valid `LIST_ENTRY` head.
        if let Some(node_ptr) = unsafe { find_node(notify_list, fs_context) } {
            let watch_id = {
                // SAFETY: `node_ptr` is a live `NotifyChange` synchronized by `notify_sync`.
                let node = unsafe { &mut *node_ptr };
                node.cleanup_seen = true;
                node.watch_id
            };
            for irp_ptr in drain_watch_irps(watch_id) {
                to_complete.push(NotifyCompletion {
                    irp: irp_ptr,
                    status: STATUS_NOTIFY_CLEANUP,
                    information: 0,
                });
            }
            // SAFETY: holding `notify_sync`; `node_ptr` is currently linked in `notify_list`.
            unsafe { remove_entry(node_ptr) };
            // SAFETY: `node_ptr` was allocated via `Box::into_raw` and is now unlinked.
            drop(unsafe { Box::from_raw(node_ptr) });
        }
    }

    // SAFETY: claimed IRPs.
    unsafe { complete_all(to_complete) };
}
