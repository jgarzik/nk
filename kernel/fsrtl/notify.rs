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
//! [`ACTIVE_NOTIFY_IRPS`] (`Rank::TableLeaf`) so `cancel_notify_irp` runs
//! safely at `DISPATCH_LEVEL` without touching the passive `FAST_MUTEX`.

#![allow(non_snake_case)]

use crate::io::irp;
use crate::kcore::mutex::{
    ExAcquireFastMutexUnsafe, ExReleaseFastMutexUnsafe, KeInitializeGuardedMutex,
};
use crate::kcore::seh::{self, Guard};
use crate::kcore::thread;
use crate::kcore::{Rank, SpinLock, thread::Thread};
use crate::memory::pool;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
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
    owner: *mut Thread,
    count: u32,
}

const _: () = assert!(size_of::<Sync>() == 0x48);

/// Heap-allocated watch node linked directly into the file system's `NotifyList`.
/// `list_entry` MUST remain at offset 0 so `LIST_ENTRY` pointers cast cleanly.
///
/// Pending notify IRPs for this watch are owned by [`ACTIVE_NOTIFY_IRPS`] keyed
/// by `watch_id`, so `cancel_notify_irp` (at `DISPATCH_LEVEL`) and report /
/// cleanup (at `PASSIVE_LEVEL`/`APC_LEVEL`) share one lock and atomically unlink
/// cancelled IRPs before completion without touching `NotifyChange` memory.
#[repr(C)]
struct NotifyChange {
    list_entry: LIST_ENTRY,
    watch_id: u64,
    fs_context: *mut c_void,
    full_dir_name: Vec<u16>,
    watch_tree: bool,
    ignore_buffer: bool,
    completion_filter: u32,
    buffer: NotifyBuffer,
    subject_context: *mut c_void,
    traverse_callback: *mut c_void,
    filter_callback: *mut c_void,
    cleanup_seen: bool,
}

// ATOMIC(stat): monotonic directory-notify watch ID generator
static NEXT_WATCH_ID: AtomicU64 = AtomicU64::new(1);

/// Shared pending-IRP ownership table protecting both per-watch pending queues
/// and armed cancel-routine state under [`ACTIVE_NOTIFY_IRPS`].
struct NotifyIrpTable {
    /// Armed IRP address (`irp as usize`) -> owning `watch_id`.
    armed: BTreeMap<usize, u64>,
    /// Per-watch FIFO queue of pending armed IRP addresses (`watch_id` -> IRPs).
    queues: BTreeMap<u64, Vec<usize>>,
}

impl NotifyIrpTable {
    const fn new() -> Self {
        Self {
            armed: BTreeMap::new(),
            queues: BTreeMap::new(),
        }
    }

    fn unlink_from_queue(&mut self, watch_id: u64, irp_addr: usize) {
        if let Some(q) = self.queues.get_mut(&watch_id) {
            if let Some(pos) = q.iter().position(|&a| a == irp_addr) {
                q.remove(pos);
            }
            if q.is_empty() {
                self.queues.remove(&watch_id);
            }
        }
    }
}

/// Shared spinlock owning all armed directory-change notify IRPs and per-watch
/// pending queues, coordinating `cancel_notify_irp` (at `DISPATCH_LEVEL`) with
/// report completion and cleanup (at `PASSIVE_LEVEL`/`APC_LEVEL`).
static ACTIVE_NOTIFY_IRPS: SpinLock<NotifyIrpTable> =
    SpinLock::new(Rank::TableLeaf, NotifyIrpTable::new());

struct NotifyCompletion {
    irp: *mut IRP,
    status: NTSTATUS,
    information: usize,
}

/// RAII guard for a `REAL_NOTIFY_SYNC` recursive lock.
#[must_use]
struct NotifySyncGuard(*mut c_void);

impl NotifySyncGuard {
    /// Acquire `REAL_NOTIFY_SYNC` recursively; one recursion level is released on drop.
    ///
    /// # Safety
    /// `sync` is an initialized `REAL_NOTIFY_SYNC` pointer; IRQL <= `APC_LEVEL`.
    unsafe fn acquire(sync: *mut c_void) -> Self {
        let s = sync.cast::<Sync>();
        let me = thread::current();
        // SAFETY: `sync` is an initialized `REAL_NOTIFY_SYNC`; enter a kernel critical
        // region on the outer 0->1 acquisition (matching WDK `FsRtlEnterFileSystem`)
        // and access `owner` atomically so concurrent callers never race.
        unsafe {
            let owner = AtomicPtr::from_ptr(&raw mut (*s).owner);
            if owner.load(Ordering::Acquire) != me {
                crate::kcore::mutex::enter_critical_region();
                ExAcquireFastMutexUnsafe(&raw mut (*s).mutex);
                owner.store(me, Ordering::Release);
            }
            (&raw mut (*s).count).write((*s).count + 1);
        }
        Self(sync)
    }
}

impl Drop for NotifySyncGuard {
    fn drop(&mut self) {
        let s = self.0.cast::<Sync>();
        // SAFETY: `self.0` was acquired by `NotifySyncGuard::acquire`.
        unsafe {
            let count = (*s).count.saturating_sub(1);
            (&raw mut (*s).count).write(count);
            if count == 0 {
                AtomicPtr::from_ptr(&raw mut (*s).owner)
                    .store(core::ptr::null_mut(), Ordering::Release);
                ExReleaseFastMutexUnsafe(&raw mut (*s).mutex);
                crate::kcore::mutex::leave_critical_region();
            }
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
        let Ok(mut out) = crate::rt::try_vec_with_capacity(n) else {
            return Vec::new();
        };
        for i in 0..n {
            out.push(buf.add(i).read_unaligned());
        }
        out
    }
}

/// Mark `irp_ptr` pending, enqueue it under `watch_id` in [`ACTIVE_NOTIFY_IRPS`],
/// and arm [`cancel_notify_irp`]. Returns `false` if already cancelled and
/// claimed by this thread (caller must complete it with `STATUS_CANCELLED`).
///
/// # Safety
/// `irp_ptr` is a live IRP owned by the caller.
unsafe fn arm_notify_irp(watch_id: u64, irp_ptr: *mut IRP) -> bool {
    let irp_addr = irp_ptr.expose_provenance();
    let mut table = ACTIVE_NOTIFY_IRPS.lock();
    table.armed.insert(irp_addr, watch_id);
    table.queues.entry(watch_id).or_default().push(irp_addr);
    // SAFETY: matches `IoCancelIrp` SeqCst cancel protocol.
    unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        if !loc.is_null() {
            (*loc).Control |= SL_PENDING_RETURNED;
        }
        if crate::io::irp::install_cancel_routine(irp_ptr, cancel_notify_irp)
            == crate::io::irp::CancelInstall::AlreadyCancelled
        {
            if !loc.is_null() {
                (*loc).Control &= !SL_PENDING_RETURNED;
            }
            table.armed.remove(&irp_addr);
            table.unlink_from_queue(watch_id, irp_addr);
            return false;
        }
    }
    true
}

/// IRP cancel routine for pending directory change notification IRPs.
/// Unlinks the IRP from both `armed` and its watch's pending queue under
/// [`ACTIVE_NOTIFY_IRPS`] before completing it, so report/cleanup can never
/// observe a cancelled or freed IRP pointer.
///
/// # Safety
/// Invoked by `IoCancelIrp` with `IoCancelSpinLock` held and `irp_ptr` live.
unsafe extern "C" fn cancel_notify_irp(_device: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) {
    // SAFETY: release `IoCancelSpinLock` before acquiring `ACTIVE_NOTIFY_IRPS`.
    unsafe { irp::IoReleaseCancelSpinLock((*irp_ptr).CancelIrql) };
    let irp_addr = irp_ptr.addr();
    let owned = {
        let mut table = ACTIVE_NOTIFY_IRPS.lock();
        if let Some(watch_id) = table.armed.remove(&irp_addr) {
            table.unlink_from_queue(watch_id, irp_addr);
            true
        } else {
            false
        }
    };
    if owned {
        // SAFETY: we exclusively own `irp_ptr` and removed it from the queue.
        unsafe {
            (*irp_ptr).IoStatus.Status = STATUS_CANCELLED;
            (*irp_ptr).IoStatus.Information = 0;
            irp::IofCompleteRequest(irp_ptr, 1);
        }
    }
}

/// Obtain a mutable foreign byte view over the IRP's writable output buffer
/// (`SystemBuffer`, MDL mapping, or `UserBuffer` for kernel-mode callers).
///
/// # Safety
/// `irp_ptr` is a live directory-control IRP owned by the caller.
unsafe fn irp_output_view<'a>(
    irp_ptr: *mut IRP,
) -> Option<crate::foreign::ForeignSliceMut<'a, u8>> {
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
        } else if crate::io::irp::requestor_mode(irp_ptr).is_kernel()
            && !(*irp_ptr).UserBuffer.is_null()
        {
            (*irp_ptr).UserBuffer.cast::<u8>()
        } else {
            core::ptr::null_mut()
        };
        crate::foreign::ForeignSliceMut::from_raw(buf, len)
    }
}

/// Complete a batch of notify IRPs outside `REAL_NOTIFY_SYNC`.
///
/// # Safety
/// Every IRP in `items` has been claimed and is exclusively owned by caller.
unsafe fn complete_all(items: Vec<NotifyCompletion>) {
    seh::for_each_drop_on_unwind(items.into_iter(), |item| {
        // SAFETY: caller owns `item.irp`.
        unsafe {
            (*item.irp).IoStatus.Status = item.status;
            (*item.irp).IoStatus.Information = item.information;
            irp::IofCompleteRequest(item.irp, 1);
        }
    });
}

/// Atomically pop and claim the first still-live pending IRP for `watch_id`
/// under [`ACTIVE_NOTIFY_IRPS`].
///
/// Every IRP remaining in `queues[watch_id]` is guaranteed live while
/// `ACTIVE_NOTIFY_IRPS` is held because `cancel_notify_irp` must acquire the
/// same lock and remove the IRP before completing it.
fn pop_claimable_irp(watch_id: u64) -> Option<*mut IRP> {
    let mut table = ACTIVE_NOTIFY_IRPS.lock();
    loop {
        let irp_addr = {
            let q = table.queues.get_mut(&watch_id)?;
            if q.is_empty() {
                table.queues.remove(&watch_id);
                return None;
            }
            let addr = q.remove(0);
            if q.is_empty() {
                table.queues.remove(&watch_id);
            }
            addr
        };
        let irp_ptr = core::ptr::with_exposed_provenance_mut::<IRP>(irp_addr);
        // SAFETY: `irp_ptr` was armed and has not been completed because
        // `cancel_notify_irp` cannot run `IofCompleteRequest` until it acquires
        // `ACTIVE_NOTIFY_IRPS` and removes `irp_addr` from `armed`.
        // SAFETY: `irp_ptr` is a live pended IRP tracked in `ACTIVE_NOTIFY_IRPS`.
        if unsafe { crate::io::irp::clear_cancel_routine(irp_ptr) } {
            table.armed.remove(&irp_addr);
            return Some(irp_ptr);
        }
        // `IoCancelIrp` already grabbed `cancel_notify_irp`; leave `irp_addr`
        // in `armed` so `cancel_notify_irp` completes it with `STATUS_CANCELLED`.
    }
}

/// Drain and claim every still-live pending IRP for `watch_id` (used during
/// cleanup and volume dismount).
fn drain_watch_irps(watch_id: u64) -> Vec<*mut IRP> {
    let mut claimed = Vec::new();
    while let Some(irp_ptr) = pop_claimable_irp(watch_id) {
        claimed.push(irp_ptr);
    }
    claimed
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
    // SAFETY: standard doubly-linked circular `LIST_ENTRY` insertion; publish
    // `(*blink).Flink` with `Release` so lock-free empty checks (`Acquire`)
    // never observe a stale empty list on weakly ordered architectures.
    unsafe {
        let entry = &raw mut (*node).list_entry;
        let blink = (*list).Blink;
        (*entry).Flink = list;
        (*entry).Blink = blink;
        (*list).Blink = entry;
        AtomicPtr::from_ptr(&raw mut (*blink).Flink).store(entry, Ordering::Release);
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
        (*flink).Blink = blink;
        AtomicPtr::from_ptr(&raw mut (*blink).Flink).store(flink, Ordering::Release);
        (*entry).Flink = entry;
        (*entry).Blink = entry;
    }
}

/// [`FsRtlNotifyInitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyinitializesync):
/// allocate and initialize a recursive `REAL_NOTIFY_SYNC` object in `*sync`.
///
/// # Safety
/// `sync` is writable.
pub(crate) unsafe extern "C" fn FsRtlNotifyInitializeSync(sync: *mut *mut c_void) {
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
pub(crate) unsafe extern "C" fn FsRtlNotifyUninitializeSync(sync: *mut *mut c_void) {
    // SAFETY: per caller contract.
    unsafe {
        let object = sync.read_unaligned();
        if !object.is_null() {
            super::free_pool(object.cast());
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

    {
        // SAFETY: `notify_sync` is an initialized `REAL_NOTIFY_SYNC`.
        let _sync = unsafe { NotifySyncGuard::acquire(notify_sync) };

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
                            node.buffer.clear();
                            immediate = Some(NotifyCompletion {
                                irp: notify_irp,
                                status: STATUS_NOTIFY_ENUM_DIR,
                                information: 0,
                            });
                        } else if let Some(mut dst) = irp_output_view(notify_irp) {
                            match node.buffer.drain_into(&mut dst) {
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
                            node.buffer.clear();
                            immediate = Some(NotifyCompletion {
                                irp: notify_irp,
                                status: STATUS_NOTIFY_ENUM_DIR,
                                information: 0,
                            });
                        }
                    } else if arm_notify_irp(node.watch_id, notify_irp) {
                        // Armed and queued under `ACTIVE_NOTIFY_IRPS`.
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
                let watch_id = NEXT_WATCH_ID.fetch_add(1, Ordering::Relaxed);
                let node = Box::new(NotifyChange {
                    list_entry: LIST_ENTRY {
                        Flink: core::ptr::null_mut(),
                        Blink: core::ptr::null_mut(),
                    },
                    watch_id,
                    fs_context,
                    full_dir_name: dir_name,
                    watch_tree: watch_tree != 0,
                    ignore_buffer: ignore_buffer != 0 || buf_limit == 0,
                    completion_filter,
                    buffer: NotifyBuffer::new(buf_limit),
                    subject_context,
                    traverse_callback,
                    filter_callback,
                    cleanup_seen: false,
                });
                if arm_notify_irp(watch_id, notify_irp) {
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
    }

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
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterChangeDirectoryLite(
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
        {
            // SAFETY: `notify_sync` is initialized.
            let _sync = unsafe { NotifySyncGuard::acquire(notify_sync) };
            // SAFETY: holding `notify_sync`.
            unsafe {
                let mut cur = (*notify_list).Flink;
                while !cur.is_null() && cur != notify_list {
                    let next = (*cur).Flink;
                    let node_ptr = cur.cast::<NotifyChange>();
                    for irp_ptr in drain_watch_irps((*node_ptr).watch_id) {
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
        }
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
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterReportChange(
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
    if unsafe {
        AtomicPtr::from_ptr(&raw mut (*notify_list).Flink).load(Ordering::Acquire) == notify_list
    } {
        return;
    }

    /// Snapshot of one matching watch collected before invoking driver callbacks
    /// so no `&mut NotifyChange` reference is held across a recursive callback.
    struct NotifyCandidate {
        watch_id: u64,
        fs_context: *mut c_void,
        subject_context: *mut c_void,
        traverse_callback: *const c_void,
        filter_callback: *const c_void,
        rel: Vec<u16>,
    }

    /// Releases `REAL_NOTIFY_SYNC` and drops owned buffers if a driver
    /// traverse/filter callback raises.
    struct NotifyReportGuard {
        _sync: NotifySyncGuard,
        completions: core::cell::RefCell<Vec<NotifyCompletion>>,
        target: Vec<u16>,
        stream: Vec<u16>,
        candidates: core::cell::RefCell<Vec<NotifyCandidate>>,
    }

    // SAFETY: readable caller strings.
    let target = unsafe { read_unicode(full_target_name) };
    // SAFETY: readable caller string.
    let stream = unsafe { read_unicode(stream_name) };

    // SAFETY: `notify_sync` is initialized.
    let sync = unsafe { NotifySyncGuard::acquire(notify_sync) };

    let completions = seh::drop_on_unwind(
        NotifyReportGuard {
            _sync: sync,
            completions: core::cell::RefCell::new(Vec::new()),
            target,
            stream,
            candidates: core::cell::RefCell::new(Vec::new()),
        },
        |g| {
            // Phase 1: snapshot matching watches under `notify_sync` with no
            // driver callbacks invoked while borrowing any `NotifyChange`.
            {
                let mut candidates = g.candidates.borrow_mut();
                // SAFETY: holding `notify_sync`.
                let mut cur = unsafe { (*notify_list).Flink };
                while !cur.is_null() && cur != notify_list {
                    // SAFETY: `cur` is a live `NotifyChange` node on `notify_list`.
                    let (next, node) = unsafe { ((*cur).Flink, &*cur.cast::<NotifyChange>()) };
                    if !node.cleanup_seen
                        && (filter_match == 0 || (node.completion_filter & filter_match) != 0)
                    {
                        let rel = if node.full_dir_name.is_empty() && !g.target.is_empty() {
                            Some(g.target.clone())
                        } else {
                            let stream_opt = (!g.stream.is_empty()).then_some(g.stream.as_slice());
                            match_watch_path(
                                &node.full_dir_name,
                                node.watch_tree,
                                &g.target,
                                stream_opt,
                            )
                        };
                        if let Some(rel) = rel {
                            candidates.push(NotifyCandidate {
                                watch_id: node.watch_id,
                                fs_context: node.fs_context,
                                subject_context: node.subject_context,
                                traverse_callback: node.traverse_callback,
                                filter_callback: node.filter_callback,
                                rel,
                            });
                        }
                    }
                    cur = next;
                }
            }

            // Phase 2: evaluate callbacks with no `&mut NotifyChange` alive,
            // then re-locate each watch by `watch_id` before mutating it.
            let n_candidates = g.candidates.borrow().len();
            for idx in 0..n_candidates {
                let (watch_id, fs_context, subject_context, traverse_cb, filter_cb) = {
                    let candidates = g.candidates.borrow();
                    let c = &candidates[idx];
                    (
                        c.watch_id,
                        c.fs_context,
                        c.subject_context,
                        c.traverse_callback,
                        c.filter_callback,
                    )
                };
                let mut allow = true;
                // SAFETY: driver callbacks invoked via `seh::call` with `NotifyReportGuard` active.
                unsafe {
                    if !traverse_cb.is_null() && !target_context.is_null() {
                        allow = (seh::call(
                            traverse_cb.addr(),
                            [
                                fs_context.addr(),
                                target_context.addr(),
                                subject_context.addr(),
                                0,
                            ],
                            &Guard::Nothing,
                        ) as u8)
                            != 0;
                    }
                    if allow && !filter_cb.is_null() && !filter_context.is_null() {
                        allow = (seh::call(
                            filter_cb.addr(),
                            [fs_context.addr(), filter_context.addr(), 0, 0],
                            &Guard::Nothing,
                        ) as u8)
                            != 0;
                    }
                }
                if allow {
                    let rel = core::mem::take(&mut g.candidates.borrow_mut()[idx].rel);
                    let mut completions = g.completions.borrow_mut();
                    // SAFETY: still holding `notify_sync`; re-find watch by `watch_id`
                    // in case a recursive callback mutated `notify_list`.
                    unsafe {
                        let mut cur = (*notify_list).Flink;
                        while !cur.is_null() && cur != notify_list {
                            let node_ptr = cur.cast::<NotifyChange>();
                            let next = (*cur).Flink;
                            if (*node_ptr).watch_id == watch_id && !(*node_ptr).cleanup_seen {
                                let node = &mut *node_ptr;
                                if let Some(irp_ptr) = pop_claimable_irp(node.watch_id) {
                                    if node.ignore_buffer {
                                        completions.push(NotifyCompletion {
                                            irp: irp_ptr,
                                            status: STATUS_NOTIFY_ENUM_DIR,
                                            information: 0,
                                        });
                                    } else if let Some(mut dst) = irp_output_view(irp_ptr) {
                                        match NotifyBuffer::pack_single(&mut dst, action, &rel) {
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
                                break;
                            }
                            cur = next;
                        }
                    }
                }
            }
            core::mem::take(&mut *g.completions.borrow_mut())
        },
    );

    // SAFETY: claimed IRPs.
    unsafe { complete_all(completions) };
}

/// `FsRtlNotifyFilterReportChangeLiteEx` (10 args, used by Win10 `ntfs.sys`).
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlNotifyFilterReportChangeLiteEx(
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
pub(crate) unsafe extern "C" fn FsRtlNotifyCleanup(
    notify_sync: *mut c_void,
    notify_list: *mut LIST_ENTRY,
    fs_context: *mut c_void,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // Fast lock-free check if no watches exist.
    // SAFETY: `notify_list` is a valid `LIST_ENTRY` head.
    if unsafe {
        AtomicPtr::from_ptr(&raw mut (*notify_list).Flink).load(Ordering::Acquire) == notify_list
    } {
        return;
    }

    let mut to_complete = Vec::new();

    {
        // SAFETY: `notify_sync` is initialized.
        let _sync = unsafe { NotifySyncGuard::acquire(notify_sync) };

        // SAFETY: holding `notify_sync`.
        unsafe {
            if let Some(node_ptr) = find_node(notify_list, fs_context) {
                let node = &mut *node_ptr;
                node.cleanup_seen = true;
                for irp_ptr in drain_watch_irps(node.watch_id) {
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
    }

    // SAFETY: claimed IRPs.
    unsafe { complete_all(to_complete) };
}
