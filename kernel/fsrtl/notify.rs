//! Real directory change notification (`FsRtlNotify*ChangeDirectory*`,
//! `FsRtlNotify*ReportChange*`, `FsRtlNotifyCleanup`).
//!
//! Each volume's file system owns a `REAL_NOTIFY_SYNC` (0x48 bytes, recursive
//! `FAST_MUTEX`) and a `LIST_ENTRY` head (`NotifyList`). Each watched open
//! handle creates one [`NotifyChange`] node linked at offset 0 into
//! `NotifyList`, holding its watched directory path, completion filter,
//! buffered `FILE_NOTIFY_INFORMATION` records, and pending notify IRPs.
//!
//! Pending IRPs carry an IRP cancel routine coordinated via
//! [`ACTIVE_NOTIFY_IRPS`] (`Rank::FsContexts`, 23) so `cancel_notify_irp` runs
//! safely at `DISPATCH_LEVEL` without touching the passive `FAST_MUTEX`.

#![allow(non_snake_case)]

use crate::io::irp;
use crate::ke::mutex::{
    ExAcquireFastMutexUnsafe, ExReleaseFastMutexUnsafe, KeInitializeGuardedMutex,
};
use crate::ke::{Rank, SpinLock};
use crate::mm::pool;
use crate::ps::KeGetCurrentThread;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_fsrtl::notify::{NotifyBuffer, match_watch_path};
use nk_ntabi::io::{DEVICE_OBJECT, IRP, SL_PENDING_RETURNED, UNICODE_STRING};
use nk_ntabi::ke::{FAST_MUTEX, LIST_ENTRY};
use nk_ntabi::status::*;

/// The pool tag of `REAL_NOTIFY_SYNC`.
const TAG: u32 = u32::from_le_bytes(*b"FSrN");

/// Maximum buffered notification bytes when no IRP is waiting.
const DEFAULT_BUFFER_LIMIT: usize = 64 * 1024;

/// The pinned kernel's `REAL_NOTIFY_SYNC` (0x48 bytes).
#[repr(C)]
struct Sync {
    mutex: FAST_MUTEX,
    owner: *mut c_void,
    count: u32,
}

const _: () = assert!(size_of::<Sync>() == 0x48);

/// Callback signatures for `FsRtlNotifyFilterChangeDirectory`.
type TraverseCallbackFn = unsafe extern "C" fn(
    notify_context: *mut c_void,
    target_context: *mut c_void,
    subject_context: *mut c_void,
) -> u8;

type FilterCallbackFn =
    unsafe extern "C" fn(notify_context: *mut c_void, filter_context: *mut c_void) -> u8;

/// Heap-allocated watch node linked directly into the file system's `NotifyList`.
/// `list_entry` MUST remain at offset 0 so `LIST_ENTRY` pointers cast cleanly.
#[repr(C)]
struct NotifyChange {
    list_entry: LIST_ENTRY,
    fs_context: *mut c_void,
    full_dir_name: Vec<u16>,
    watch_tree: bool,
    ignore_buffer: bool,
    completion_filter: u32,
    buffer: NotifyBuffer,
    pending_irps: Vec<*mut IRP>,
    subject_context: *mut c_void,
    traverse_callback: *mut c_void,
    filter_callback: *mut c_void,
    cleanup_seen: bool,
}

/// Set of currently armed pending notify IRP addresses (`irp as usize`),
/// coordinating `cancel_notify_irp` (at `DISPATCH_LEVEL`) with normal report
/// completion and cleanup (at `PASSIVE_LEVEL`/`APC_LEVEL`).
static ACTIVE_NOTIFY_IRPS: SpinLock<BTreeSet<usize>> =
    SpinLock::new(Rank::FsContexts, BTreeSet::new());

struct NotifyCompletion {
    irp: *mut IRP,
    status: NTSTATUS,
    information: usize,
}

/// Acquire `REAL_NOTIFY_SYNC` recursively.
///
/// # Safety
/// `sync` is an initialized `REAL_NOTIFY_SYNC` pointer; IRQL <= `APC_LEVEL`.
unsafe fn acquire_sync(sync: *mut c_void) {
    let s = sync.cast::<Sync>();
    let me = KeGetCurrentThread();
    // SAFETY: per caller contract.
    unsafe {
        if (&raw const (*s).owner).read() != me {
            ExAcquireFastMutexUnsafe(&raw mut (*s).mutex);
            (&raw mut (*s).owner).write(me);
        }
        (&raw mut (*s).count).write((*s).count + 1);
    }
}

/// Release one recursion level of `REAL_NOTIFY_SYNC`.
///
/// # Safety
/// Caller currently holds `sync`.
unsafe fn release_sync(sync: *mut c_void) {
    let s = sync.cast::<Sync>();
    // SAFETY: per caller contract.
    unsafe {
        let count = (*s).count.saturating_sub(1);
        (&raw mut (*s).count).write(count);
        if count == 0 {
            (&raw mut (*s).owner).write(core::ptr::null_mut());
            ExReleaseFastMutexUnsafe(&raw mut (*s).mutex);
        }
    }
}

/// Read a `UNICODE_STRING` (or return empty slice if null/empty) into a `Vec<u16>`.
///
/// # Safety
/// `ustr` is null or a valid kernel `UNICODE_STRING` with readable `Buffer`.
unsafe fn read_unicode(ustr: *const UNICODE_STRING) -> Vec<u16> {
    if ustr.is_null() {
        return Vec::new();
    }
    // SAFETY: per caller contract.
    unsafe {
        let len_bytes = (*ustr).Length as usize;
        let buf = (*ustr).Buffer;
        if len_bytes == 0 || buf.is_null() {
            return Vec::new();
        }
        let n = len_bytes / 2;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(buf.add(i).read_unaligned());
        }
        out
    }
}

/// Mark `irp_ptr` pending, register it in [`ACTIVE_NOTIFY_IRPS`], and arm
/// [`cancel_notify_irp`]. Returns `false` if already cancelled.
///
/// # Safety
/// `irp_ptr` is a live IRP owned by the caller.
unsafe fn arm_notify_irp(irp_ptr: *mut IRP) -> bool {
    let mut active = ACTIVE_NOTIFY_IRPS.lock();
    active.insert(irp_ptr as usize);
    // SAFETY: matches `IoCancelIrp` SeqCst cancel protocol.
    unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        if !loc.is_null() {
            (*loc).Control |= SL_PENDING_RETURNED;
        }
        AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine).store(
            cancel_notify_irp as *const () as *mut c_void,
            Ordering::SeqCst,
        );
        if core::ptr::read_volatile(&raw const (*irp_ptr).Cancel) != 0 {
            let prev = AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine)
                .swap(core::ptr::null_mut(), Ordering::SeqCst);
            if !prev.is_null() {
                active.remove(&(irp_ptr as usize));
                return false;
            }
            // `IoCancelIrp` already grabbed the routine and will complete it.
            return true;
        }
    }
    true
}

/// Attempt to claim exclusive ownership of a pending notify IRP (returns `true`
/// if we won against `cancel_notify_irp`).
///
/// # Safety
/// `irp_ptr` was previously armed by [`arm_notify_irp`].
unsafe fn claim_notify_irp(irp_ptr: *mut IRP) -> bool {
    let mut active = ACTIVE_NOTIFY_IRPS.lock();
    // SAFETY: matches `IoCancelIrp` SeqCst cancel protocol.
    let prev = unsafe {
        AtomicPtr::from_ptr(&raw mut (*irp_ptr).CancelRoutine)
            .swap(core::ptr::null_mut(), Ordering::SeqCst)
    };
    if !prev.is_null() {
        active.remove(&(irp_ptr as usize));
        true
    } else {
        false
    }
}

/// IRP cancel routine for pending directory change notification IRPs.
///
/// # Safety
/// Invoked by `IoCancelIrp` with `IoCancelSpinLock` held and `irp_ptr` live.
unsafe extern "C" fn cancel_notify_irp(_device: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) {
    // SAFETY: release `IoCancelSpinLock` before acquiring `ACTIVE_NOTIFY_IRPS`.
    unsafe { irp::IoReleaseCancelSpinLock((*irp_ptr).CancelIrql) };
    let owned = ACTIVE_NOTIFY_IRPS.lock().remove(&(irp_ptr as usize));
    if owned {
        // SAFETY: we exclusively own `irp_ptr`.
        unsafe {
            (*irp_ptr).IoStatus.Status = STATUS_CANCELLED;
            (*irp_ptr).IoStatus.Information = 0;
            irp::IofCompleteRequest(irp_ptr, 1);
        }
    }
}

/// Obtain a mutable slice over the IRP's writable output buffer (`SystemBuffer`,
/// or `UserBuffer` for kernel-mode callers without a `SystemBuffer`).
///
/// # Safety
/// `irp_ptr` is a live directory-control IRP owned by the caller.
unsafe fn irp_output_slice<'a>(irp_ptr: *mut IRP) -> Option<&'a mut [u8]> {
    // SAFETY: per caller contract.
    unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        let len = if loc.is_null() {
            0
        } else {
            (*loc).Parameters[0] as usize
        };
        if len == 0 {
            return None;
        }
        let buf = if !(*irp_ptr).SystemBuffer.is_null() {
            (*irp_ptr).SystemBuffer.cast::<u8>()
        } else if !(*irp_ptr).MdlAddress.is_null() {
            crate::io::mdl::MmMapLockedPagesSpecifyCache(
                (*irp_ptr).MdlAddress,
                0, // KernelMode
                1, // MmCached
                core::ptr::null_mut(),
                0,
                16, // NormalPagePriority
            )
            .cast::<u8>()
        } else if (*irp_ptr).RequestorMode == 0 && !(*irp_ptr).UserBuffer.is_null() {
            (*irp_ptr).UserBuffer.cast::<u8>()
        } else {
            core::ptr::null_mut()
        };
        if buf.is_null() {
            None
        } else {
            Some(core::slice::from_raw_parts_mut(buf, len))
        }
    }
}

/// Complete a batch of notify IRPs outside `REAL_NOTIFY_SYNC`.
///
/// # Safety
/// Every IRP in `items` has been claimed and is exclusively owned by caller.
unsafe fn complete_all(items: Vec<NotifyCompletion>) {
    for item in items {
        // SAFETY: caller owns `item.irp`.
        unsafe {
            (*item.irp).IoStatus.Status = item.status;
            (*item.irp).IoStatus.Information = item.information;
            irp::IofCompleteRequest(item.irp, 1);
        }
    }
}

/// Pop the first still-claimable pending IRP from `node.pending_irps`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC`.
unsafe fn pop_claimable_irp(node: &mut NotifyChange) -> Option<*mut IRP> {
    while !node.pending_irps.is_empty() {
        let irp_ptr = node.pending_irps.remove(0);
        // SAFETY: `irp_ptr` was armed when pushed.
        if unsafe { claim_notify_irp(irp_ptr) } {
            return Some(irp_ptr);
        }
    }
    None
}

/// Find an existing [`NotifyChange`] node in `list` matching `fs_context`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC` and `list` is a valid doubly-linked `LIST_ENTRY` head.
unsafe fn find_node(list: *mut LIST_ENTRY, fs_context: *mut c_void) -> Option<*mut NotifyChange> {
    // SAFETY: per caller contract.
    unsafe {
        let mut cur = (*list).Flink;
        while !cur.is_null() && cur != list {
            let node = cur.cast::<NotifyChange>();
            if (*node).fs_context == fs_context {
                return Some(node);
            }
            cur = (*cur).Flink;
        }
    }
    None
}

/// Append `node` at the tail of `list`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC`; `list` and `node` are valid and `node` is unlinked.
unsafe fn insert_tail(list: *mut LIST_ENTRY, node: *mut NotifyChange) {
    // SAFETY: standard doubly-linked circular `LIST_ENTRY` insertion.
    unsafe {
        let entry = &raw mut (*node).list_entry;
        let blink = (*list).Blink;
        (*entry).Flink = list;
        (*entry).Blink = blink;
        (*blink).Flink = entry;
        (*list).Blink = entry;
    }
}

/// Remove `node` from its doubly-linked `LIST_ENTRY`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC`; `node` is currently linked.
unsafe fn remove_entry(node: *mut NotifyChange) {
    // SAFETY: standard doubly-linked circular `LIST_ENTRY` unlink.
    unsafe {
        let entry = &raw mut (*node).list_entry;
        let flink = (*entry).Flink;
        let blink = (*entry).Blink;
        (*blink).Flink = flink;
        (*flink).Blink = blink;
        (*entry).Flink = entry;
        (*entry).Blink = entry;
    }
}

/// [`FsRtlNotifyInitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyinitializesync):
/// allocate and initialize a recursive `REAL_NOTIFY_SYNC` object in `*sync`.
///
/// # Safety
/// `sync` is writable.
pub unsafe extern "C" fn FsRtlNotifyInitializeSync(sync: *mut *mut c_void) {
    let object = pool::alloc(size_of::<Sync>(), TAG).cast::<Sync>();
    // SAFETY: per caller contract; `object` is a fresh pool block.
    unsafe {
        if !object.is_null() {
            KeInitializeGuardedMutex(&raw mut (*object).mutex);
            (&raw mut (*object).owner).write(core::ptr::null_mut());
            (&raw mut (*object).count).write(0);
        }
        sync.write_unaligned(object.cast());
    }
}

/// [`FsRtlNotifyUninitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyuninitializesync):
/// free the `REAL_NOTIFY_SYNC` object.
///
/// # Safety
/// `sync` points to null or an unheld `REAL_NOTIFY_SYNC`.
pub unsafe extern "C" fn FsRtlNotifyUninitializeSync(sync: *mut *mut c_void) {
    // SAFETY: per caller contract.
    unsafe {
        let object = sync.read_unaligned();
        if !object.is_null() {
            let _ = pool::free(object.cast());
            sync.write_unaligned(core::ptr::null_mut());
        }
    }
}

/// [`FsRtlNotifyFullChangeDirectory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfullchangedirectory):
/// register or service a directory change notification watch.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and optional `notify_irp`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlNotifyFullChangeDirectory(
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
        FsRtlNotifyFilterChangeDirectory(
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
pub unsafe extern "C" fn FsRtlNotifyFilterChangeDirectory(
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
    if notify_sync.is_null() || notify_list.is_null() {
        if !notify_irp.is_null() {
            // SAFETY: live IRP owned by caller.
            unsafe {
                (*notify_irp).IoStatus.Status = STATUS_INVALID_PARAMETER;
                (*notify_irp).IoStatus.Information = 0;
                irp::IofCompleteRequest(notify_irp, 1);
            }
        }
        return;
    }

    // SAFETY: caller's `full_directory_name` is readable before acquiring lock.
    let dir_name = unsafe { read_unicode(full_directory_name) };
    let mut immediate: Option<NotifyCompletion> = None;

    // SAFETY: `notify_sync` is an initialized `REAL_NOTIFY_SYNC`.
    unsafe { acquire_sync(notify_sync) };

    // SAFETY: holding `notify_sync`.
    unsafe {
        if let Some(node_ptr) = find_node(notify_list, fs_context) {
            let node = &mut *node_ptr;
            if !notify_irp.is_null() {
                if node.cleanup_seen {
                    immediate = Some(NotifyCompletion {
                        irp: notify_irp,
                        status: STATUS_NOTIFY_CLEANUP,
                        information: 0,
                    });
                } else if node.buffer.has_pending() {
                    if node.ignore_buffer || node.buffer.is_overflowed() {
                        let _ = node.buffer.drain_into(&mut []);
                        immediate = Some(NotifyCompletion {
                            irp: notify_irp,
                            status: STATUS_NOTIFY_ENUM_DIR,
                            information: 0,
                        });
                    } else if let Some(dst) = irp_output_slice(notify_irp) {
                        match node.buffer.drain_into(dst) {
                            Some(n) => {
                                immediate = Some(NotifyCompletion {
                                    irp: notify_irp,
                                    status: STATUS_SUCCESS,
                                    information: n,
                                });
                            }
                            None => {
                                immediate = Some(NotifyCompletion {
                                    irp: notify_irp,
                                    status: STATUS_NOTIFY_ENUM_DIR,
                                    information: 0,
                                });
                            }
                        }
                    } else {
                        let _ = node.buffer.drain_into(&mut []);
                        immediate = Some(NotifyCompletion {
                            irp: notify_irp,
                            status: STATUS_NOTIFY_ENUM_DIR,
                            information: 0,
                        });
                    }
                } else if arm_notify_irp(notify_irp) {
                    node.pending_irps.push(notify_irp);
                } else {
                    immediate = Some(NotifyCompletion {
                        irp: notify_irp,
                        status: STATUS_CANCELLED,
                        information: 0,
                    });
                }
            }
        } else if !notify_irp.is_null() {
            // Create a new watch node and link it into `notify_list`.
            let buf_limit = if ignore_buffer != 0 {
                0
            } else {
                let loc = (*notify_irp).CurrentStackLocation;
                let irp_len = if loc.is_null() {
                    0
                } else {
                    (*loc).Parameters[0] as usize
                };
                if irp_len == 0 {
                    0
                } else {
                    irp_len.min(DEFAULT_BUFFER_LIMIT)
                }
            };
            let mut node = Box::new(NotifyChange {
                list_entry: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                fs_context,
                full_dir_name: dir_name,
                watch_tree: watch_tree != 0,
                ignore_buffer: ignore_buffer != 0 || buf_limit == 0,
                completion_filter,
                buffer: NotifyBuffer::new(buf_limit),
                pending_irps: Vec::new(),
                subject_context,
                traverse_callback,
                filter_callback,
                cleanup_seen: false,
            });
            if arm_notify_irp(notify_irp) {
                node.pending_irps.push(notify_irp);
                let raw = Box::into_raw(node);
                insert_tail(notify_list, raw);
            } else {
                immediate = Some(NotifyCompletion {
                    irp: notify_irp,
                    status: STATUS_CANCELLED,
                    information: 0,
                });
            }
        }
    }

    // SAFETY: balanced with `acquire_sync`.
    unsafe { release_sync(notify_sync) };

    if let Some(c) = immediate {
        // File systems (e.g. `fastfat.sys`) always return `STATUS_PENDING` after
        // calling `FsRtlNotifyFullChangeDirectory`, so mark `SL_PENDING_RETURNED`
        // before completing even on immediate completions.
        // SAFETY: `c.irp` is exclusively owned by us.
        unsafe {
            let loc = (*c.irp).CurrentStackLocation;
            if !loc.is_null() {
                (*loc).Control |= SL_PENDING_RETURNED;
            }
            complete_all(alloc::vec![c]);
        }
    }
}

/// `FsRtlNotifyFilterChangeDirectoryLite` (9 args, used by Win10 `ntfs.sys` for
/// lightweight / extended directory change notifications and dismount flush).
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and optional `notify_irp`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlNotifyFilterChangeDirectoryLite(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
    full_directory_name: *const UNICODE_STRING,
    completion_filter: u32,
    notify_irp: *mut IRP,
    filter_callback: *mut c_void,
    subject_context: *mut c_void,
    _filter_context: *mut c_void,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // When `ntfs.sys` calls with `fs_context == null && notify_irp == null`,
    // complete all watches on `notify_list` with `STATUS_NOTIFY_CLEANUP` (volume dismount).
    if fs_context.is_null() && notify_irp.is_null() {
        let mut to_complete = Vec::new();
        // SAFETY: `notify_sync` is initialized.
        unsafe { acquire_sync(notify_sync) };
        // SAFETY: holding `notify_sync`.
        unsafe {
            let mut cur = (*notify_list).Flink;
            while !cur.is_null() && cur != notify_list {
                let next = (*cur).Flink;
                let node_ptr = cur.cast::<NotifyChange>();
                while let Some(irp_ptr) = pop_claimable_irp(&mut *node_ptr) {
                    to_complete.push(NotifyCompletion {
                        irp: irp_ptr,
                        status: STATUS_NOTIFY_CLEANUP,
                        information: 0,
                    });
                }
                remove_entry(node_ptr);
                drop(Box::from_raw(node_ptr));
                cur = next;
            }
        }
        // SAFETY: balanced with `acquire_sync`.
        unsafe { release_sync(notify_sync) };
        // SAFETY: claimed IRPs.
        unsafe { complete_all(to_complete) };
        return;
    }

    // Standard lite watch: delegate to `FsRtlNotifyFilterChangeDirectory` (with `watch_tree`
    // derived from `SL_WATCH_TREE = 0x01` in `notify_irp`'s current stack location).
    let watch_tree = if !notify_irp.is_null() {
        // SAFETY: live IRP.
        unsafe {
            let loc = (*notify_irp).CurrentStackLocation;
            if !loc.is_null() {
                u8::from(((*loc).Flags & 0x01) != 0)
            } else {
                0
            }
        }
    } else {
        0
    };
    // SAFETY: per caller contract.
    unsafe {
        FsRtlNotifyFilterChangeDirectory(
            notify_sync,
            notify_list,
            fs_context,
            full_directory_name,
            watch_tree,
            0,
            completion_filter,
            notify_irp,
            core::ptr::null_mut(),
            subject_context,
            filter_callback,
        );
    }
}

/// [`FsRtlNotifyFullReportChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyfullreportchange).
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlNotifyFullReportChange(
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
        FsRtlNotifyFilterReportChange(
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
pub unsafe extern "C" fn FsRtlNotifyFilterReportChange(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    full_target_name: *const UNICODE_STRING,
    _target_name_offset: u16,
    stream_name: *const UNICODE_STRING,
    _normalized_parent_name: *const UNICODE_STRING,
    filter_match: u32,
    action: u32,
    target_context: *mut c_void,
    filter_context: *mut c_void,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // Fast lock-free empty check: avoid acquiring the mutex on every file op
    // when no directory watches are active on the volume.
    // SAFETY: `notify_list` is a valid `LIST_ENTRY` head.
    if unsafe { (&raw const (*notify_list).Flink).read_volatile() == notify_list } {
        return;
    }

    // SAFETY: readable caller strings.
    let target = unsafe { read_unicode(full_target_name) };
    // SAFETY: readable caller string.
    let stream = unsafe { read_unicode(stream_name) };
    let stream_opt = (!stream.is_empty()).then_some(stream.as_slice());

    let mut completions = Vec::new();

    // SAFETY: `notify_sync` is initialized.
    unsafe { acquire_sync(notify_sync) };

    // SAFETY: holding `notify_sync`.
    unsafe {
        let mut cur = (*notify_list).Flink;
        while !cur.is_null() && cur != notify_list {
            let next = (*cur).Flink;
            let node = &mut *cur.cast::<NotifyChange>();

            if !node.cleanup_seen
                && (filter_match == 0 || (node.completion_filter & filter_match) != 0)
            {
                let rel_opt = if node.full_dir_name.is_empty() && !target.is_empty() {
                    Some(target.clone())
                } else {
                    match_watch_path(&node.full_dir_name, node.watch_tree, &target, stream_opt)
                };
                if let Some(rel) = rel_opt {
                    let mut allow = true;
                    if !node.traverse_callback.is_null() && !target_context.is_null() {
                        let cb: TraverseCallbackFn = core::mem::transmute(node.traverse_callback);
                        allow = cb(node.fs_context, target_context, node.subject_context) != 0;
                    }
                    if allow && !node.filter_callback.is_null() && !filter_context.is_null() {
                        let cb: FilterCallbackFn = core::mem::transmute(node.filter_callback);
                        allow = cb(node.fs_context, filter_context) != 0;
                    }
                    if allow {
                        if let Some(irp_ptr) = pop_claimable_irp(node) {
                            if node.ignore_buffer {
                                completions.push(NotifyCompletion {
                                    irp: irp_ptr,
                                    status: STATUS_NOTIFY_ENUM_DIR,
                                    information: 0,
                                });
                            } else if let Some(dst) = irp_output_slice(irp_ptr) {
                                match NotifyBuffer::pack_single(dst, action, &rel) {
                                    Some(n) => completions.push(NotifyCompletion {
                                        irp: irp_ptr,
                                        status: STATUS_SUCCESS,
                                        information: n,
                                    }),
                                    None => completions.push(NotifyCompletion {
                                        irp: irp_ptr,
                                        status: STATUS_NOTIFY_ENUM_DIR,
                                        information: 0,
                                    }),
                                }
                            } else {
                                completions.push(NotifyCompletion {
                                    irp: irp_ptr,
                                    status: STATUS_NOTIFY_ENUM_DIR,
                                    information: 0,
                                });
                            }
                        } else if node.ignore_buffer {
                            node.buffer.mark_overflow();
                        } else {
                            let _ = node.buffer.push_record(action, &rel);
                        }
                    }
                }
            }
            cur = next;
        }
    }

    // SAFETY: balanced with `acquire_sync`.
    unsafe { release_sync(notify_sync) };

    // SAFETY: claimed IRPs.
    unsafe { complete_all(completions) };
}

/// `FsRtlNotifyFilterReportChangeLiteEx` (10 args, used by Win10 `ntfs.sys`).
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlNotifyFilterReportChangeLiteEx(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    full_target_name: *const UNICODE_STRING,
    target_name_offset: u16,
    filter_match: u32,
    action: u32,
    target_context: *mut c_void,
    filter_context: *mut c_void,
    _flags: u32,
    _extended_info: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe {
        FsRtlNotifyFilterReportChange(
            notify_sync,
            notify_list,
            full_target_name,
            target_name_offset,
            core::ptr::null(),
            core::ptr::null(),
            filter_match,
            action,
            target_context,
            filter_context,
        );
    }
}

/// [`FsRtlNotifyCleanup`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifycleanup):
/// unlink the watch matching `fs_context`, complete all its pending IRPs with
/// `STATUS_NOTIFY_CLEANUP`, and free the watch node.
///
/// # Safety
/// Caller supplies valid `notify_sync` and `notify_list`.
pub unsafe extern "C" fn FsRtlNotifyCleanup(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // Fast lock-free check if no watches exist.
    // SAFETY: `notify_list` is a valid `LIST_ENTRY` head.
    if unsafe { (&raw const (*notify_list).Flink).read_volatile() == notify_list } {
        return;
    }

    let mut to_complete = Vec::new();

    // SAFETY: `notify_sync` is initialized.
    unsafe { acquire_sync(notify_sync) };

    // SAFETY: holding `notify_sync`.
    unsafe {
        if let Some(node_ptr) = find_node(notify_list, fs_context) {
            let node = &mut *node_ptr;
            node.cleanup_seen = true;
            while let Some(irp_ptr) = pop_claimable_irp(node) {
                to_complete.push(NotifyCompletion {
                    irp: irp_ptr,
                    status: STATUS_NOTIFY_CLEANUP,
                    information: 0,
                });
            }
            remove_entry(node_ptr);
            drop(Box::from_raw(node_ptr));
        }
    }

    // SAFETY: balanced with `acquire_sync`.
    unsafe { release_sync(notify_sync) };

    // SAFETY: claimed IRPs.
    unsafe { complete_all(to_complete) };
}
