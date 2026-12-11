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
use crate::kcore::mutex::{CriticalRegionGuard, FastMutexUnsafeGuard, init_fast_mutex};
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
use nk_ntabi::io::{DEVICE_OBJECT, IO_STATUS_BLOCK, IRP, SL_PENDING_RETURNED, UNICODE_STRING};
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
    /// The directory is being deleted (`FsRtlNotifyFilterChangeDirectoryLite`
    /// with no IRP): a new IRP on the watch fails with `STATUS_DELETE_PENDING`.
    deleted: bool,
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
struct NotifySyncGuard {
    sync: *mut c_void,
    // Dropped in declaration order after `Drop::drop` clears `owner`:
    // release `FAST_MUTEX` first, then leave the critical region.
    _mutex: Option<FastMutexUnsafeGuard>,
    _crit: Option<CriticalRegionGuard>,
}

impl NotifySyncGuard {
    /// Acquire `REAL_NOTIFY_SYNC` recursively; one recursion level is released on drop.
    ///
    /// # Safety
    /// `sync` is an initialized `REAL_NOTIFY_SYNC` pointer; IRQL <= `APC_LEVEL`.
    unsafe fn acquire(sync: *mut c_void) -> Self {
        let s = sync.cast::<Sync>();
        let me = thread::CurrentThread::current().ptr();
        let owner_ptr = s
            .wrapping_byte_add(core::mem::offset_of!(Sync, owner))
            .cast::<*mut Thread>();
        // SAFETY: `sync` is an initialized `REAL_NOTIFY_SYNC`; `owner` is pointer-aligned
        // and accessed atomically so concurrent callers never race.
        let owner = unsafe { AtomicPtr::from_ptr(owner_ptr) };
        let (mutex, crit) = if owner.load(Ordering::Acquire) != me {
            let crit = CriticalRegionGuard::enter();
            let mutex_ptr = s
                .wrapping_byte_add(core::mem::offset_of!(Sync, mutex))
                .cast::<FAST_MUTEX>();
            // SAFETY: `sync` is an initialized `REAL_NOTIFY_SYNC` at <= APC_LEVEL in a critical region.
            let mutex = unsafe { FastMutexUnsafeGuard::acquire(mutex_ptr) };
            owner.store(me, Ordering::Release);
            (Some(mutex), Some(crit))
        } else {
            (None, None)
        };
        // SAFETY: current thread owns `s.mutex`, giving exclusive access to `count`.
        unsafe { (*s).count += 1 };
        Self {
            sync,
            _mutex: mutex,
            _crit: crit,
        }
    }
}

impl Drop for NotifySyncGuard {
    fn drop(&mut self) {
        let s = self.sync.cast::<Sync>();
        let count = {
            // SAFETY: current thread owns `s.mutex`, giving exclusive access to `count`.
            let c = unsafe { &mut (*s).count };
            *c = c.saturating_sub(1);
            *c
        };
        if count == 0 {
            let owner_ptr = s
                .wrapping_byte_add(core::mem::offset_of!(Sync, owner))
                .cast::<*mut Thread>();
            // SAFETY: `s.owner` is pointer-aligned and accessed atomically.
            let owner = unsafe { AtomicPtr::from_ptr(owner_ptr) };
            owner.store(core::ptr::null_mut(), Ordering::Release);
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
    // SAFETY: `ustr` is a non-null readable kernel `UNICODE_STRING`.
    let u = unsafe { &*ustr };
    let len_bytes = u.Length as usize;
    let buf = u.Buffer;
    if len_bytes == 0 || buf.is_null() {
        return Vec::new();
    }
    let n = len_bytes / 2;
    let Ok(mut out) = crate::rt::try_vec_with_capacity(n) else {
        return Vec::new();
    };
    for i in 0..n {
        // SAFETY: `buf` points to at least `n` readable `u16` code units per `UNICODE_STRING.Length`.
        out.push(unsafe { buf.wrapping_add(i).read_unaligned() });
    }
    out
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
    // SAFETY: `irp_ptr` is a live IRP owned by the caller.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    if !loc.is_null() {
        // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
        unsafe { (*loc).Control |= SL_PENDING_RETURNED };
    }
    // SAFETY: matches `IoCancelIrp` SeqCst cancel protocol for live `irp_ptr`.
    let installed = unsafe { crate::io::irp::install_cancel_routine(irp_ptr, cancel_notify_irp) };
    if installed == crate::io::irp::CancelInstall::AlreadyCancelled {
        if !loc.is_null() {
            // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
            unsafe { (*loc).Control &= !SL_PENDING_RETURNED };
        }
        table.armed.remove(&irp_addr);
        table.unlink_from_queue(watch_id, irp_addr);
        return false;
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
    // SAFETY: `irp_ptr` is live; release `IoCancelSpinLock` before acquiring `ACTIVE_NOTIFY_IRPS`.
    irp::release_cancel_lock(unsafe { (*irp_ptr).CancelIrql });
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
            (*irp_ptr).IoStatus = IO_STATUS_BLOCK {
                Status: STATUS_CANCELLED,
                Information: 0,
            };
        }
        // SAFETY: we exclusively own `irp_ptr` for completion.
        unsafe { irp::complete(irp_ptr, 1) };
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
    // SAFETY: `irp_ptr` is a live directory-control IRP owned by the caller.
    let irp = unsafe { &*irp_ptr };
    let (loc, sys_buf, mdl, user_buf) = (
        irp.CurrentStackLocation,
        irp.SystemBuffer,
        irp.MdlAddress,
        irp.UserBuffer,
    );
    let len = if loc.is_null() {
        0
    } else {
        // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
        crate::rt::usize_from_u64(unsafe { (*loc).Parameters[0] })
    };
    if len == 0 {
        return None;
    }
    let buf = if !sys_buf.is_null() {
        sys_buf.cast::<u8>()
    } else if !mdl.is_null() {
        // SAFETY: `mdl` is a non-null locked MDL attached to `irp_ptr`.
        unsafe {
            crate::io::mdl::map_locked_pages(
                mdl,
                crate::syscall::capture::PreviousMode::Kernel,
                1, // MmCached
                false,
            )
        }
        .cast::<u8>()
    } else if !user_buf.is_null()
        // SAFETY: `irp_ptr` is a live IRP owned by the caller.
        && unsafe { crate::io::irp::requestor_mode(irp_ptr) }.is_kernel()
    {
        user_buf.cast::<u8>()
    } else {
        core::ptr::null_mut()
    };
    // SAFETY: `buf` is null or a writable kernel buffer of at least `len` bytes for `irp_ptr`.
    unsafe { crate::foreign::ForeignSliceMut::from_raw(buf, len) }
}

/// Complete a batch of notify IRPs outside `REAL_NOTIFY_SYNC`.
///
/// # Safety
/// Every IRP in `items` has been claimed and is exclusively owned by caller.
unsafe fn complete_all(items: Vec<NotifyCompletion>) {
    seh::for_each_drop_on_unwind(items.into_iter(), |item| {
        // SAFETY: caller exclusively owns `item.irp`.
        unsafe {
            (*item.irp).IoStatus = IO_STATUS_BLOCK {
                Status: item.status,
                Information: item.information,
            };
        }
        // SAFETY: caller exclusively owns `item.irp` for completion.
        unsafe { irp::complete(item.irp, 1) };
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
    // SAFETY: caller holds `REAL_NOTIFY_SYNC` and `list` is a valid `LIST_ENTRY` head.
    let mut cur = unsafe { (*list).Flink };
    while !cur.is_null() && cur != list {
        let node = cur.cast::<NotifyChange>();
        // SAFETY: `node` is a live `NotifyChange` linked into `list` under `REAL_NOTIFY_SYNC`.
        if unsafe { (*node).fs_context } == fs_context {
            return Some(node);
        }
        // SAFETY: `cur` is a live `LIST_ENTRY` on `list` under `REAL_NOTIFY_SYNC`.
        cur = unsafe { (*cur).Flink };
    }
    None
}

/// Append `node` at the tail of `list`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC`; `list` and `node` are valid and `node` is unlinked.
unsafe fn insert_tail(list: *mut LIST_ENTRY, node: *mut NotifyChange) {
    let entry = node
        .wrapping_byte_add(core::mem::offset_of!(NotifyChange, list_entry))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller holds `REAL_NOTIFY_SYNC`; `list` is a valid circular `LIST_ENTRY` head.
    let blink = unsafe { (*list).Blink };
    // SAFETY: `node` is an unlinked `NotifyChange` owned under `REAL_NOTIFY_SYNC`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: list,
            Blink: blink,
        });
    }
    // SAFETY: caller holds `REAL_NOTIFY_SYNC`; `list` is a valid circular `LIST_ENTRY` head.
    unsafe { (*list).Blink = entry };
    let blink_flink = blink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `blink` is a live `LIST_ENTRY` on `list`; publish `Flink` with `Release`
    // so lock-free empty checks (`Acquire`) never observe a stale empty list.
    unsafe { AtomicPtr::from_ptr(blink_flink) }.store(entry, Ordering::Release);
}

/// Remove `node` from its doubly-linked `LIST_ENTRY`.
///
/// # Safety
/// Caller holds `REAL_NOTIFY_SYNC`; `node` is currently linked.
unsafe fn remove_entry(node: *mut NotifyChange) {
    let entry = node
        .wrapping_byte_add(core::mem::offset_of!(NotifyChange, list_entry))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller holds `REAL_NOTIFY_SYNC`; `entry` is a live linked `LIST_ENTRY`.
    let e = unsafe { &*entry };
    let (flink, blink) = (e.Flink, e.Blink);
    // SAFETY: `flink` is a live `LIST_ENTRY` on the same list under `REAL_NOTIFY_SYNC`.
    unsafe { (*flink).Blink = blink };
    let blink_flink = blink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `blink` is a live `LIST_ENTRY` on the same list; publish with `Release`.
    unsafe { AtomicPtr::from_ptr(blink_flink) }.store(flink, Ordering::Release);
    // SAFETY: `entry` is unlinked and exclusively owned under `REAL_NOTIFY_SYNC`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: entry,
            Blink: entry,
        });
    }
}

/// [`FsRtlNotifyInitializeSync`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyinitializesync):
/// allocate and initialize a recursive `REAL_NOTIFY_SYNC` object in `*sync`.
///
/// # Safety
/// `sync` is writable.
pub(crate) unsafe extern "C" fn FsRtlNotifyInitializeSync(sync: *mut *mut c_void) {
    // SAFETY: `sync` is a writable caller output pointer.
    unsafe { sync.write_unaligned(new_sync()) };
}

/// A new, unheld `REAL_NOTIFY_SYNC`; null without memory.
fn new_sync() -> *mut c_void {
    let object = pool::PoolBlock::try_alloc(size_of::<Sync>(), TAG)
        .map_or(core::ptr::null_mut(), |b| b.into_raw().cast::<Sync>());
    if !object.is_null() {
        let mutex_ptr = object
            .wrapping_byte_add(core::mem::offset_of!(Sync, mutex))
            .cast::<FAST_MUTEX>();
        // SAFETY: `object` is a freshly allocated, unshared `Sync` pool block.
        init_fast_mutex(unsafe { &mut *mutex_ptr.cast::<core::mem::MaybeUninit<FAST_MUTEX>>() });
        // SAFETY: `object` is a freshly allocated, unshared `Sync` pool block.
        unsafe { (*object).owner = core::ptr::null_mut() };
        // SAFETY: `object` is a freshly allocated, unshared `Sync` pool block.
        unsafe { (*object).count = 0 };
    }
    object.cast()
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
        unsafe { super::free_pool(object.cast()) };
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

/// Core directory-watch registration/service implementation shared by the
/// `FsRtlNotify*ChangeDirectory*` DDIs.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and optional `notify_irp`.
#[allow(clippy::too_many_arguments)]
unsafe fn notify_filter_change_directory(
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
    refuse: NTSTATUS,
) {
    let refuse = if notify_sync.is_null() || notify_list.is_null() {
        STATUS_INVALID_PARAMETER
    } else {
        refuse
    };
    let mut immediate: Option<NotifyCompletion> = None;
    if refuse != STATUS_SUCCESS {
        if notify_irp.is_null() {
            return;
        }
        immediate = Some(NotifyCompletion {
            irp: notify_irp,
            status: refuse,
            information: 0,
        });
    } else {
        // SAFETY: caller's `full_directory_name` is readable before acquiring lock.
        let dir_name = unsafe { read_unicode(full_directory_name) };
        // SAFETY: `notify_sync` is an initialized `REAL_NOTIFY_SYNC`.
        let _sync = unsafe { NotifySyncGuard::acquire(notify_sync) };

        // SAFETY: holding `notify_sync` and `notify_list` is a valid `LIST_ENTRY` head.
        if let Some(node_ptr) = unsafe { find_node(notify_list, fs_context) } {
            // SAFETY: `node_ptr` is a live `NotifyChange` synchronized by `notify_sync`.
            let node = unsafe { &mut *node_ptr };
            if !notify_irp.is_null() {
                if node.cleanup_seen {
                    immediate = Some(NotifyCompletion {
                        irp: notify_irp,
                        status: STATUS_NOTIFY_CLEANUP,
                        information: 0,
                    });
                } else if node.deleted {
                    immediate = Some(NotifyCompletion {
                        irp: notify_irp,
                        status: STATUS_DELETE_PENDING,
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
                    } else if let Some(mut dst) = {
                        // SAFETY: `notify_irp` is a live directory-control IRP owned by caller.
                        unsafe { irp_output_view(notify_irp) }
                    } {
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
                // SAFETY: `notify_irp` is a live IRP owned by caller.
                } else if unsafe { arm_notify_irp(node.watch_id, notify_irp) } {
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
                // SAFETY: `notify_irp` is a live IRP owned by caller.
                let loc = unsafe { (*notify_irp).CurrentStackLocation };
                let irp_len = if loc.is_null() {
                    0
                } else {
                    // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `notify_irp`.
                    crate::rt::usize_from_u64(unsafe { (*loc).Parameters[0] })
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
                deleted: false,
            });
            // SAFETY: `notify_irp` is a live IRP owned by caller.
            if unsafe { arm_notify_irp(watch_id, notify_irp) } {
                let raw = Box::into_raw(node);
                // SAFETY: holding `notify_sync`; `notify_list` is valid and `raw` is unlinked.
                unsafe { insert_tail(notify_list, raw) };
            } else {
                immediate = Some(NotifyCompletion {
                    irp: notify_irp,
                    status: STATUS_CANCELLED,
                    information: 0,
                });
            }
        }
    }

    if let Some(c) = immediate {
        // File systems (e.g. `fastfat.sys`) always return `STATUS_PENDING` after
        // calling `FsRtlNotifyFullChangeDirectory`, so mark `SL_PENDING_RETURNED`
        // before completing even on immediate completions.
        // SAFETY: `c.irp` is a live IRP exclusively owned by us.
        let loc = unsafe { (*c.irp).CurrentStackLocation };
        if !loc.is_null() {
            // SAFETY: `loc` is the non-null current `IO_STACK_LOCATION` of `c.irp`.
            unsafe { (*loc).Control |= SL_PENDING_RETURNED };
        }
        // SAFETY: `c.irp` is exclusively owned by us for completion.
        unsafe { complete_all(alloc::vec![c]) };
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

/// The `REAL_NOTIFY_SYNC` in a Lite routine's `NotifySync` variable.
/// Unlike the documented routines, the Lite ones take the address of the
/// file system's `PNOTIFY_SYNC` and make the sync on first use, as Windows'
/// `FsRtlNotifyFilterChangeDirectoryLite` does (a new sync, then a
/// compare-and-swap into the caller's variable). Null without memory.
fn lite_sync(slot: &AtomicPtr<c_void>) -> *mut c_void {
    let current = slot.load(Ordering::Acquire);
    if !current.is_null() {
        return current;
    }
    let fresh = new_sync();
    if fresh.is_null() {
        return fresh;
    }
    match slot.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => fresh,
        Err(winner) => {
            // SAFETY: `fresh` came from `new_sync`, was never published, and is unheld.
            unsafe { super::free_pool(fresh.cast()) };
            winner
        }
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

/// Core directory-change report implementation shared by the
/// `FsRtlNotify*ReportChange*` DDIs.
///
/// # Safety
/// Caller supplies valid `notify_sync`, `notify_list`, and `full_target_name`.
#[allow(clippy::too_many_arguments)]
unsafe fn notify_filter_report_change(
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
    lite: Option<bool>,
) {
    if notify_sync.is_null() || notify_list.is_null() {
        return;
    }
    // Fast lock-free empty check: avoid acquiring the mutex on every file op
    // when no directory watches are active on the volume.
    let flink_ptr = notify_list
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `notify_list` is a valid `LIST_ENTRY` head whose `Flink` is pointer-aligned.
    if unsafe { AtomicPtr::from_ptr(flink_ptr) }.load(Ordering::Acquire) == notify_list {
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
                    // SAFETY: `cur` is a live `NotifyChange` node on `notify_list` under `notify_sync`.
                    let node = unsafe { &*cur.cast::<NotifyChange>() };
                    let next = node.list_entry.Flink;
                    if !node.cleanup_seen
                        && (filter_match == 0 || (node.completion_filter & filter_match) != 0)
                    {
                        let rel = if let Some(direct) = lite {
                            // A Lite list is one directory's: the record names
                            // the target (and `:stream`), and a change below a
                            // child reaches only a watch of the tree.
                            (direct || node.watch_tree).then(|| {
                                let mut rel = g.target.clone();
                                if !g.stream.is_empty() {
                                    rel.push(u16::from(b':'));
                                    rel.extend_from_slice(&g.stream);
                                }
                                rel
                            })
                        } else if node.full_dir_name.is_empty() && !g.target.is_empty() {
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
                // Lite: the traverse check is for a change below a child only.
                if !traverse_cb.is_null() && !target_context.is_null() && lite != Some(true) {
                    // SAFETY: driver traverse callback invoked via `seh::call` with `NotifyReportGuard` active.
                    allow = (unsafe {
                        seh::call(
                            traverse_cb.addr(),
                            [
                                fs_context.addr(),
                                target_context.addr(),
                                subject_context.addr(),
                                0,
                            ],
                            &Guard::Nothing,
                        )
                    } & 0xFF)
                        != 0;
                }
                if allow && !filter_cb.is_null() && !filter_context.is_null() {
                    // SAFETY: driver filter callback invoked via `seh::call` with `NotifyReportGuard` active.
                    allow = (unsafe {
                        seh::call(
                            filter_cb.addr(),
                            [fs_context.addr(), filter_context.addr(), 0, 0],
                            &Guard::Nothing,
                        )
                    } & 0xFF)
                        != 0;
                }
                if allow {
                    let rel = core::mem::take(&mut g.candidates.borrow_mut()[idx].rel);
                    let mut completions = g.completions.borrow_mut();
                    // SAFETY: still holding `notify_sync`; re-find watch by `watch_id`
                    // in case a recursive callback mutated `notify_list`.
                    let mut cur = unsafe { (*notify_list).Flink };
                    while !cur.is_null() && cur != notify_list {
                        let node_ptr = cur.cast::<NotifyChange>();
                        // SAFETY: `node_ptr` is a live `NotifyChange` on `notify_list` under `notify_sync`.
                        let node = unsafe { &mut *node_ptr };
                        let next = node.list_entry.Flink;
                        if node.watch_id == watch_id && !node.cleanup_seen {
                            if let Some(irp_ptr) = pop_claimable_irp(node.watch_id) {
                                if node.ignore_buffer {
                                    completions.push(NotifyCompletion {
                                        irp: irp_ptr,
                                        status: STATUS_NOTIFY_ENUM_DIR,
                                        information: 0,
                                    });
                                } else if let Some(mut dst) = {
                                    // SAFETY: `irp_ptr` is a live claimed notify IRP.
                                    unsafe { irp_output_view(irp_ptr) }
                                } {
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
            core::mem::take(&mut *g.completions.borrow_mut())
        },
    );

    // SAFETY: claimed IRPs.
    unsafe { complete_all(completions) };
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
