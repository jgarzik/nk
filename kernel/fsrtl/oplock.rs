//! Real opportunistic locks (`FsRtlOplockFsctrl{,Ex}`, `FsRtlCheckOplock{,Ex,Ex2}`,
//! `FsRtlOplockBreak{H,ToNone,ToNoneEx}`, oplock keys, and break-wait queues).
//!
//! Each file system embeds an opaque `OPLOCK` (`*mut c_void`) in its FCB,
//! initially null. On the first oplock request, NK allocates a heap-owned
//! [`OplockObject`] containing the pure [`nk_fsrtl::oplock::OplockMachine`] and
//! pending IRP/waiter lists, storing its pointer in `*oplock`. All oplock
//! state transitions and IRP list mutations run under [`OPLOCK_LOCK`]
//! (`Rank::TableLeaf`, `DISPATCH_LEVEL`); IRP completions, event signals, and
//! driver callbacks always run after dropping [`OPLOCK_LOCK`].

#![allow(non_snake_case)]

use crate::io::irp;
use crate::ke::seh::{self, Guard};
use crate::ke::wait;
use crate::ke::{Rank, SpinLock};
use crate::ob::object;
use crate::ps::process;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{MaybeUninit, size_of};
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_fsrtl::oplock::{
    AckKind, AckOutcome, BreakCompletion, CheckOp, CheckOutcome, FILE_OPLOCK_BROKEN_TO_LEVEL_2,
    FILE_OPLOCK_BROKEN_TO_NONE, FLAG_OPLOCK_KEY_CHECK_ONLY, LEVEL_R, OUTPUT_FLAG_ACK_REQUIRED,
    OplockKey, OplockKind, OplockMachine, RejectReason, RequestOutcome, RequestParams,
};
use nk_ntabi::io::{
    DEVICE_OBJECT, FILE_OBJECT, IO_SECURITY_CONTEXT, IO_STACK_LOCATION, IRP, IRP_MJ_CLEANUP,
    IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_LOCK_CONTROL, IRP_MJ_READ,
    IRP_MJ_SET_INFORMATION, IRP_MJ_WRITE, SL_PENDING_RETURNED,
};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

// FSCTL codes for oplock operations.
const FSCTL_REQUEST_OPLOCK_LEVEL_1: u32 = 0x0009_0000;
const FSCTL_REQUEST_OPLOCK_LEVEL_2: u32 = 0x0009_0004;
const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
const FSCTL_OPLOCK_BREAK_ACKNOWLEDGE: u32 = 0x0009_000C;
const FSCTL_OPBATCH_ACK_CLOSE_PENDING: u32 = 0x0009_0010;
const FSCTL_OPLOCK_BREAK_NOTIFY: u32 = 0x0009_0014;
const FSCTL_OPLOCK_BREAK_ACK_NO_2: u32 = 0x0009_0050;
const FSCTL_REQUEST_FILTER_OPLOCK: u32 = 0x0009_005C;
const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;

const REQUEST_OPLOCK_CURRENT_VERSION: u16 = 1;
const REQUEST_OPLOCK_INPUT_FLAG_REQUEST: u32 = 0x0000_0001;
const REQUEST_OPLOCK_INPUT_FLAG_ACK: u32 = 0x0000_0002;
const REQUEST_OPLOCK_INPUT_FLAG_COMPLETE_ACK_ON_CLOSE: u32 = 0x0000_0004;

const OPLOCK_FSCTRL_FLAG_ALL_KEYS_MATCH: u32 = 0x0000_0001;
const OPLOCK_NOTIFY_BREAK_WAIT_INTERIM_TIMEOUT: NTSTATUS = 0x0000_0108;

/// `GUID_ECP_OPLOCK_KEY` (`{48850596-3050-4be7-9863-fe2a2662538b}`).
const GUID_ECP_OPLOCK_KEY: [u8; 16] = [
    0x96, 0x05, 0x85, 0x48, 0x50, 0x30, 0xE7, 0x4B, 0x98, 0x63, 0xFE, 0x2A, 0x26, 0x62, 0x53, 0x8B,
];

/// `GUID_ECP_DUAL_OPLOCK_KEY` (`{0fb8a50a-478a-4e28-b9f4-953067a83c36}`).
const GUID_ECP_DUAL_OPLOCK_KEY: [u8; 16] = [
    0x0A, 0xA5, 0xB8, 0x0F, 0x8A, 0x47, 0x28, 0x4E, 0xB9, 0xF4, 0x95, 0x30, 0x67, 0xA8, 0x3C, 0x36,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct RequestOplockInputBuffer {
    structure_version: u16,
    structure_length: u16,
    requested_oplock_level: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RequestOplockOutputBuffer {
    structure_version: u16,
    structure_length: u16,
    original_oplock_level: u32,
    new_oplock_level: u32,
    flags: u32,
    access_mode: u32,
    share_mode: u16,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DualOplockKeyEcpContext {
    parent_key: OplockKey,
    target_key: OplockKey,
    parent_key_set: u8,
    target_key_set: u8,
}

/// Callback signature for `FsRtlCheckOplock*` and `FsRtlOplockBreak*` async wait completion.
type WaitCompleteFn = unsafe extern "C" fn(context: *mut c_void, irp: *mut IRP);

struct PendingIrp {
    irp: *mut IRP,
}

enum Waiter {
    Async {
        irp: *mut IRP,
        context: *mut c_void,
        completion: WaitCompleteFn,
    },
    Notify {
        irp: *mut IRP,
    },
    Sync {
        event: *mut KEVENT,
    },
}

struct OplockObject {
    machine: OplockMachine,
    /// Pending oplock holder IRPs keyed by `irp as u64`.
    pending_irps: Vec<PendingIrp>,
    /// Waiters blocked on an in-progress oplock break acknowledgement.
    waiters: Vec<Waiter>,
    /// Referenced `EPROCESS` pointers for active/breaking holders so
    /// [`FsRtlOplockGetAnyBreakOwnerProcess`] can safely take a reference
    /// under `OPLOCK_LOCK` without UAF if the owning process exits.
    holder_procs: Vec<*mut u8>,
}

/// Prune `obj.holder_procs` to only processes still referenced by active or
/// breaking holders in `obj.machine`, returning the dropped `EPROCESS` pointers
/// to be dereferenced after releasing `OPLOCK_LOCK`.
fn prune_holder_procs(obj: &mut OplockObject) -> Vec<*mut u8> {
    let mut dropped = Vec::new();
    let mut i = 0;
    while i < obj.holder_procs.len() {
        let p = obj.holder_procs[i];
        if obj.machine.has_process(p.addr() as u64) {
            i += 1;
        } else {
            obj.holder_procs.swap_remove(i);
            dropped.push(p);
        }
    }
    dropped
}

/// Drop `EPROCESS` references collected outside `OPLOCK_LOCK`.
///
/// # Safety
/// Every pointer in `procs` holds one OB reference owned by the caller.
unsafe fn deref_procs(procs: Vec<*mut u8>) {
    for p in procs {
        // SAFETY: per caller contract; `PROCESS_TYPE` uses `deletes_at_passive`.
        unsafe { object::dereference(p) };
    }
}

/// Global oplock subsystem state guarded by [`OPLOCK_LOCK`].
struct OplockGlobal {
    /// Live `OplockObject` pointers so IRP cancel routines and `OPLOCK`
    /// lookups can validate that a pointer came from `get_or_create_object`
    /// without dereferencing a freed or foreign `OplockObject`.
    objects: BTreeSet<usize>,
}

impl OplockGlobal {
    const fn new() -> Self {
        Self {
            objects: BTreeSet::new(),
        }
    }
}

/// Leaf DISPATCH-level lock protecting all oplock state machines, pending IRP
/// lists, waiter queues, and per-file-object oplock keys.
static OPLOCK_LOCK: SpinLock<OplockGlobal> = SpinLock::new(Rank::TableLeaf, OplockGlobal::new());

/// Atomically clear an IRP's cancel routine; returns `true` if we claimed
/// exclusive completion ownership (cancel routine will NOT run).
///
/// # Safety
/// `irp` is a live IRP.
unsafe fn claim_irp_for_completion(irp: *mut IRP) -> bool {
    // SAFETY: SeqCst pairs with `IoCancelIrp`'s `AtomicPtr::swap(null, SeqCst)` Dekker.
    let prev = unsafe {
        AtomicPtr::from_ptr(&raw mut (*irp).CancelRoutine)
            .swap(core::ptr::null_mut(), Ordering::SeqCst)
    };
    !prev.is_null()
}

/// Mark `irp` pending and install [`cancel_oplock_irp`]; returns `false` if the
/// IRP was already cancelled before installation (caller must cancel it).
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
unsafe fn mark_pending_and_arm_cancel(irp: *mut IRP) -> bool {
    // SAFETY: per caller contract; matches `IoCancelIrp` SeqCst protocol.
    unsafe {
        let loc = (*irp).CurrentStackLocation;
        if !loc.is_null() {
            (*loc).Control |= SL_PENDING_RETURNED;
        }
        // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
        AtomicPtr::from_ptr(&raw mut (*irp).CancelRoutine).store(
            cancel_oplock_irp as *const () as *mut c_void,
            Ordering::SeqCst,
        );
        if crate::io::irp::cancel_flag(irp).load(Ordering::SeqCst) != 0 {
            // SeqCst: pairs with `IoCancelIrp`'s `swap(null, SeqCst)` to reclaim cancellation.
            let prev = AtomicPtr::from_ptr(&raw mut (*irp).CancelRoutine)
                .swap(core::ptr::null_mut(), Ordering::SeqCst);
            if !prev.is_null() {
                if !loc.is_null() {
                    (*loc).Control &= !SL_PENDING_RETURNED;
                }
                return false;
            }
            return true;
        }
        true
    }
}

/// Complete a list of broken oplock holder IRPs outside `OPLOCK_LOCK`.
///
/// # Safety
/// Every IRP in `completions` has already had its cancel routine cleared and is
/// exclusively owned by the caller.
/// Dereferences pruned holder `EPROCESS` pointers on normal return or SEH unwind.
struct ProcDerefGuard(Vec<*mut u8>);

impl Drop for ProcDerefGuard {
    fn drop(&mut self) {
        let procs = core::mem::take(&mut self.0);
        if !procs.is_empty() {
            // SAFETY: pruned under `OPLOCK_LOCK`.
            unsafe { deref_procs(procs) };
        }
    }
}

/// Unlinks a stack `Waiter::Sync` entry from `obj.waiters` (or waits if another
/// thread already drained it) so an SEH unwind never leaves a dangling stack
/// `KEVENT` pointer on `obj.waiters`.
struct SyncWaiterGuard {
    oplock: *mut *mut c_void,
    event: *mut KEVENT,
    armed: bool,
}

impl Drop for SyncWaiterGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let removed = {
            let g = OPLOCK_LOCK.lock();
            // SAFETY: holding `OPLOCK_LOCK`.
            if let Some(obj) = unsafe { get_object(&g, self.oplock) } {
                let before = obj.waiters.len();
                obj.waiters
                    .retain(|w| !matches!(w, Waiter::Sync { event } if *event == self.event));
                obj.waiters.len() != before
            } else {
                false
            }
        };
        if !removed {
            // Another thread already drained our `Waiter::Sync` and will signal
            // `self.event`; wait so the stack `KEVENT` stays live until signalled.
            // SAFETY: stack `KEVENT` initialized before arming.
            unsafe {
                wait::KeWaitForSingleObject(self.event.cast(), 0, 0, 0, core::ptr::null());
            }
        }
    }
}

/// Complete drained oplock-break IRPs outside `OPLOCK_LOCK`.
///
/// # Safety
/// Every IRP in `completions` is live and exclusively owned by the caller.
unsafe fn finish_break_completions(completions: Vec<(*mut IRP, BreakCompletion)>) {
    seh::drop_on_unwind(completions.into_iter(), |iter| {
        for (irp_ptr, bc) in iter {
            // SAFETY: we own `irp_ptr` exclusively.
            unsafe {
                let loc = (*irp_ptr).CurrentStackLocation;
                if bc.handle_closed {
                    (*irp_ptr).IoStatus.Status = STATUS_OPLOCK_HANDLE_CLOSED;
                    (*irp_ptr).IoStatus.Information = 0;
                } else if bc.granular {
                    let out_len = if loc.is_null() {
                        0
                    } else {
                        (*loc).Parameters[0] as usize
                    };
                    if !(*irp_ptr).SystemBuffer.is_null()
                        && out_len >= size_of::<RequestOplockOutputBuffer>()
                    {
                        let out = RequestOplockOutputBuffer {
                            structure_version: REQUEST_OPLOCK_CURRENT_VERSION,
                            structure_length: size_of::<RequestOplockOutputBuffer>() as u16,
                            original_oplock_level: bc.original_level,
                            new_oplock_level: bc.new_level,
                            flags: if bc.ack_required {
                                OUTPUT_FLAG_ACK_REQUIRED
                            } else {
                                0
                            },
                            access_mode: 0,
                            share_mode: 0,
                            _pad: 0,
                        };
                        (*irp_ptr)
                            .SystemBuffer
                            .cast::<RequestOplockOutputBuffer>()
                            .write_unaligned(out);
                        (*irp_ptr).IoStatus.Information = size_of::<RequestOplockOutputBuffer>();
                    } else {
                        (*irp_ptr).IoStatus.Information = 0;
                    }
                    (*irp_ptr).IoStatus.Status = STATUS_SUCCESS;
                } else {
                    (*irp_ptr).IoStatus.Status = STATUS_SUCCESS;
                    (*irp_ptr).IoStatus.Information = if (bc.new_level & LEVEL_R) != 0 {
                        FILE_OPLOCK_BROKEN_TO_LEVEL_2
                    } else {
                        FILE_OPLOCK_BROKEN_TO_NONE
                    };
                }
                irp::IofCompleteRequest(irp_ptr, 1);
            }
        }
    });
}

/// Wake a drained list of oplock break waiters outside `OPLOCK_LOCK`.
///
/// # Safety
/// Every waiter in `waiters` is live and exclusively owned by the caller.
unsafe fn wake_waiters(waiters: Vec<Waiter>) {
    seh::drop_on_unwind(waiters.into_iter(), |iter| {
        for w in iter {
            match w {
                Waiter::Async {
                    irp: irp_ptr,
                    context,
                    completion,
                } => {
                    // SAFETY: `completion` is a valid driver callback and `irp_ptr` is owned.
                    unsafe {
                        seh::call(
                            completion as *const () as usize,
                            [context.addr(), irp_ptr.addr(), 0, 0],
                            &Guard::Nothing,
                        );
                    }
                }
                Waiter::Notify { irp: irp_ptr } => {
                    // SAFETY: `irp_ptr` is exclusively owned.
                    unsafe {
                        (*irp_ptr).IoStatus.Status = STATUS_SUCCESS;
                        (*irp_ptr).IoStatus.Information = 0;
                        irp::IofCompleteRequest(irp_ptr, 1);
                    }
                }
                Waiter::Sync { event } => {
                    // SAFETY: synchronous waiter keeps stack `KEVENT` live until signalled.
                    unsafe {
                        wait::KeSetEvent(event, 1, 0);
                    }
                }
            }
        }
    });
}

/// Pop all claimed IRPs matching `breaks` from `obj.pending_irps`.
///
/// # Safety
/// Caller holds `OPLOCK_LOCK` and `obj` is a valid `OplockObject`.
unsafe fn collect_break_irps(
    obj: &mut OplockObject,
    breaks: Vec<BreakCompletion>,
) -> Vec<(*mut IRP, BreakCompletion)> {
    #[expect(
        clippy::disallowed_methods,
        reason = "collects IRP completions already owned by oplock state under OPLOCK_LOCK"
    )]
    let mut out = Vec::with_capacity(breaks.len());
    for bc in breaks {
        if let Some(pos) = obj
            .pending_irps
            .iter()
            .position(|p| p.irp as usize as u64 == bc.id)
        {
            let irp_ptr = obj.pending_irps[pos].irp;
            // SAFETY: live IRP on our pending list.
            if unsafe { claim_irp_for_completion(irp_ptr) } {
                obj.pending_irps.remove(pos);
                out.push((irp_ptr, bc));
            }
        }
    }
    out
}

/// Drain all claimable waiters from `obj.waiters` (called when no breaks remain).
///
/// # Safety
/// Caller holds `OPLOCK_LOCK` and `obj` is a valid `OplockObject`.
unsafe fn drain_claimable_waiters(obj: &mut OplockObject) -> Vec<Waiter> {
    #[expect(
        clippy::disallowed_methods,
        reason = "collects claimable waiters already queued in OplockObject under OPLOCK_LOCK"
    )]
    let mut out = Vec::with_capacity(obj.waiters.len());
    let mut i = 0;
    while i < obj.waiters.len() {
        let can_claim = match &obj.waiters[i] {
            Waiter::Async { irp: p, .. } | Waiter::Notify { irp: p } => {
                // SAFETY: live pending waiter IRP.
                unsafe { claim_irp_for_completion(*p) }
            }
            Waiter::Sync { .. } => true,
        };
        if can_claim {
            out.push(obj.waiters.remove(i));
        } else {
            i += 1;
        }
    }
    out
}

/// IRP cancel routine for both pending oplock holder IRPs and async/notify waiters.
///
/// # Safety
/// Invoked by `IoCancelIrp` with `IoCancelSpinLock` held and `irp_ptr` live.
unsafe extern "C" fn cancel_oplock_irp(_device: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) {
    // SAFETY: `IoCancelIrp` holds `IoCancelSpinLock` at `CancelIrql`; release it
    // before acquiring `OPLOCK_LOCK` to preserve lock ordering.
    unsafe { irp::IoReleaseCancelSpinLock((*irp_ptr).CancelIrql) };

    let mut waiters_to_wake = Vec::new();
    let mut dropped_procs = Vec::new();
    let mut cancelled_async: Option<(*mut c_void, WaitCompleteFn)> = None;
    let irp_id = irp_ptr as usize as u64;

    {
        let g = OPLOCK_LOCK.lock();
        for &obj_addr in &g.objects {
            // SAFETY: `obj_addr` is live while registered in `g.objects` under `OPLOCK_LOCK`.
            let obj = unsafe { &mut *(obj_addr as *mut OplockObject) };
            if let Some(pos) = obj.pending_irps.iter().position(|p| p.irp == irp_ptr) {
                obj.pending_irps.remove(pos);
                let wake = obj.machine.cancel_holder(irp_id);
                dropped_procs = prune_holder_procs(obj);
                if wake {
                    // SAFETY: holding `OPLOCK_LOCK`.
                    waiters_to_wake = unsafe { drain_claimable_waiters(obj) };
                }
                break;
            }
            if let Some(pos) = obj.waiters.iter().position(|w| match w {
                Waiter::Async { irp: p, .. } | Waiter::Notify { irp: p } => *p == irp_ptr,
                Waiter::Sync { .. } => false,
            }) {
                if let Waiter::Async {
                    context,
                    completion,
                    ..
                } = obj.waiters.remove(pos)
                {
                    cancelled_async = Some((context, completion));
                }
                break;
            }
        }
    }

    // `IoCancelIrp` atomically cleared `CancelRoutine` to null before calling us,
    // transferring exclusive completion ownership even if `FsRtlUninitializeOplock`
    // concurrently unlinked `obj` from `g.objects`.
    seh::drop_on_unwind(
        (waiters_to_wake, ProcDerefGuard(dropped_procs)),
        |(waiters, _procs)| {
            // SAFETY: cancel routine claimed exclusive ownership of `irp_ptr`.
            unsafe {
                (*irp_ptr).IoStatus.Status = STATUS_CANCELLED;
                (*irp_ptr).IoStatus.Information = 0;
                if let Some((context, completion)) = cancelled_async {
                    // Invoke the filesystem's `OplockWaitCompleteRoutine` so it cleans
                    // up its `IRP_CONTEXT` allocated in `PostIrpRoutine`.
                    seh::call(
                        completion as *const () as usize,
                        [context.addr(), irp_ptr.addr(), 0, 0],
                        &Guard::Nothing,
                    );
                } else {
                    irp::IofCompleteRequest(irp_ptr, 1);
                }
            }
            let to_wake = core::mem::take(waiters);
            if !to_wake.is_empty() {
                // SAFETY: drained under `OPLOCK_LOCK`.
                unsafe { wake_waiters(to_wake) };
            }
        },
    );
}

/// Extract an oplock key from an IRP's ECP list (if any) and record it for
/// `file_obj`, or return an already-recorded key for `file_obj`.
///
/// # Safety
/// `irp` may be null or a valid IRP; `file_obj` may be null or a valid `FILE_OBJECT`.
unsafe fn resolve_oplock_key(
    g: &mut OplockGlobal,
    irp_ptr: *mut IRP,
    file_obj: *mut FILE_OBJECT,
    is_parent: bool,
) -> Option<OplockKey> {
    if !irp_ptr.is_null() {
        let mut ecp_list: *mut c_void = core::ptr::null_mut();
        // SAFETY: `FsRtlGetEcpListFromIrp` tolerates any live IRP.
        let st = unsafe {
            super::device::FsRtlGetEcpListFromIrp(irp_ptr.cast(), (&raw mut ecp_list).cast())
        };
        if st == STATUS_SUCCESS && !ecp_list.is_null() {
            let mut ctx: *mut c_void = core::ptr::null_mut();
            let mut ctx_sz: u32 = 0;
            // Try `GUID_ECP_DUAL_OPLOCK_KEY` first.
            // SAFETY: valid ECP list pointer.
            let st_dual = unsafe {
                super::ecp::FsRtlFindExtraCreateParameter(
                    ecp_list.cast(),
                    GUID_ECP_DUAL_OPLOCK_KEY.as_ptr().cast(),
                    &raw mut ctx,
                    &raw mut ctx_sz,
                )
            };
            if st_dual == STATUS_SUCCESS
                && !ctx.is_null()
                && (ctx_sz as usize) >= size_of::<DualOplockKeyEcpContext>()
            {
                // SAFETY: verified size.
                let dual = unsafe { ctx.cast::<DualOplockKeyEcpContext>().read_unaligned() };
                if dual.target_key_set != 0 {
                    // SAFETY: `file_obj` is null or live per caller contract; `OPLOCK_LOCK` is held.
                    if let Some(ext) = unsafe { crate::io::file::ext_raw(file_obj) } {
                        // SAFETY: `OPLOCK_LOCK` is held by caller.
                        unsafe { *ext.oplock_key_slot() = Some(dual.target_key) };
                    }
                }
                if is_parent && dual.parent_key_set != 0 {
                    return Some(dual.parent_key);
                }
                if !is_parent && dual.target_key_set != 0 {
                    return Some(dual.target_key);
                }
            }
            // Fallback to `GUID_ECP_OPLOCK_KEY`.
            ctx = core::ptr::null_mut();
            ctx_sz = 0;
            // SAFETY: valid ECP list pointer.
            let st_single = unsafe {
                super::ecp::FsRtlFindExtraCreateParameter(
                    ecp_list.cast(),
                    GUID_ECP_OPLOCK_KEY.as_ptr().cast(),
                    &raw mut ctx,
                    &raw mut ctx_sz,
                )
            };
            if st_single == STATUS_SUCCESS && !ctx.is_null() && (ctx_sz as usize) >= 16 {
                // SAFETY: verified size >= 16.
                let key = unsafe { ctx.cast::<OplockKey>().read_unaligned() };
                // SAFETY: `file_obj` is null or live per caller contract; `OPLOCK_LOCK` is held.
                if let Some(ext) = unsafe { crate::io::file::ext_raw(file_obj) } {
                    // SAFETY: `OPLOCK_LOCK` is held by caller.
                    unsafe { *ext.oplock_key_slot() = Some(key) };
                }
                return Some(key);
            }
        }
    }
    let _ = g;
    // SAFETY: `file_obj` is null or live per caller contract; `OPLOCK_LOCK` is held.
    unsafe { crate::io::file::ext_raw(file_obj).and_then(|ext| *ext.oplock_key_slot()) }
}

/// Ensure `*oplock` points to an allocated `OplockObject` under `OPLOCK_LOCK`.
///
/// # Safety
/// Caller holds `OPLOCK_LOCK` and `oplock` points to a valid `OPLOCK` field.
unsafe fn get_or_create_object<'a>(
    g: &mut OplockGlobal,
    oplock: *mut *mut c_void,
) -> &'a mut OplockObject {
    // SAFETY: per caller contract.
    let existing = unsafe { oplock.read_unaligned() };
    if !existing.is_null() {
        if !g.objects.contains(&existing.addr()) {
            crate::kd::bugcheck(format_args!(
                "fsrtl::oplock: unknown OPLOCK object {existing:p}"
            ));
        }
        // SAFETY: `existing` is registered in `g.objects` and guarded by `OPLOCK_LOCK`.
        return unsafe { &mut *existing.cast::<OplockObject>() };
    }
    let obj = Box::new(OplockObject {
        machine: OplockMachine::new(),
        pending_irps: Vec::new(),
        waiters: Vec::new(),
        holder_procs: Vec::new(),
    });
    let raw = Box::into_raw(obj);
    // SAFETY: write back opaque pointer to caller's `OPLOCK` field.
    unsafe { oplock.write_unaligned(raw.cast()) };
    g.objects.insert(raw.addr());
    // SAFETY: `raw` is live until `FsRtlUninitializeOplock`.
    unsafe { &mut *raw }
}

/// Read an existing `OplockObject` if `*oplock` is non-null, validating it is
/// currently registered in `g.objects`.
///
/// # Safety
/// Caller holds `OPLOCK_LOCK` and `oplock` points to a valid `OPLOCK` field.
unsafe fn get_object<'a>(
    g: &OplockGlobal,
    oplock: *const *mut c_void,
) -> Option<&'a mut OplockObject> {
    if oplock.is_null() {
        return None;
    }
    // SAFETY: per caller contract.
    let ptr = unsafe { oplock.read_unaligned() };
    if ptr.is_null() {
        None
    } else {
        if !g.objects.contains(&ptr.addr()) {
            crate::kd::bugcheck(format_args!("fsrtl::oplock: unknown OPLOCK object {ptr:p}"));
        }
        // SAFETY: `ptr` is registered in `g.objects` and guarded by `OPLOCK_LOCK`.
        Some(unsafe { &mut *ptr.cast::<OplockObject>() })
    }
}

/// [`FsRtlInitializeOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializeoplock):
/// initialize an `OPLOCK` pointer to null (no-op if already zeroed, matching Windows).
///
/// # Safety
/// `oplock` is null or points to the file system's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlInitializeOplock(oplock: *mut *mut c_void) {
    if !oplock.is_null() {
        // SAFETY: per caller contract.
        unsafe { oplock.write_unaligned(core::ptr::null_mut()) };
    }
}

/// [`FsRtlUninitializeOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializeoplock):
/// complete any pending oplock IRPs / waiters and free the internal state.
///
/// # Safety
/// `oplock` points to the file system's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlUninitializeOplock(oplock: *mut *mut c_void) {
    if oplock.is_null() {
        return;
    }
    let (to_complete, to_wake, to_deref, boxed_ptr, empty_objects) = {
        let mut g = OPLOCK_LOCK.lock();
        // SAFETY: per caller contract.
        let ptr = unsafe { oplock.read_unaligned() };
        if ptr.is_null() {
            return;
        }
        // SAFETY: clear caller's `OPLOCK` field under `OPLOCK_LOCK`.
        unsafe { oplock.write_unaligned(core::ptr::null_mut()) };
        let addr = ptr.addr();
        if !g.objects.remove(&addr) {
            crate::kd::bugcheck(format_args!(
                "FsRtlUninitializeOplock: unknown OPLOCK object {ptr:p}"
            ));
        }
        let empty_objects = if g.objects.is_empty() {
            core::mem::take(&mut g.objects)
        } else {
            BTreeSet::new()
        };
        // SAFETY: `ptr` was allocated by `Box::into_raw` in `get_or_create_object`
        // and verified present in `g.objects`.
        let obj = unsafe { &mut *ptr.cast::<OplockObject>() };
        let breaks = obj.machine.uninitialize();
        // SAFETY: holding `OPLOCK_LOCK`.
        let irps = unsafe { collect_break_irps(obj, breaks) };
        // SAFETY: holding `OPLOCK_LOCK`.
        let waiters = unsafe { drain_claimable_waiters(obj) };
        let procs = core::mem::take(&mut obj.holder_procs);
        (
            irps,
            waiters,
            procs,
            ptr.cast::<OplockObject>(),
            empty_objects,
        )
    };
    drop(empty_objects);
    // SAFETY: `boxed_ptr` is unlinked from `g.objects` and `*oplock`.
    let boxed = unsafe { Box::from_raw(boxed_ptr) };
    seh::drop_on_unwind(
        (to_complete, to_wake, ProcDerefGuard(to_deref), boxed),
        |(completions, waiters, _procs, _boxed)| {
            // SAFETY: claimed/drained under `OPLOCK_LOCK`.
            unsafe {
                finish_break_completions(core::mem::take(completions));
                wake_waiters(core::mem::take(waiters));
            }
        },
    );
}

/// [`FsRtlOplockFsctrl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockfsctrl).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live FSCTL IRP.
pub unsafe extern "C" fn FsRtlOplockFsctrl(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { FsRtlOplockFsctrlEx(oplock, irp_ptr, open_count, 0) }
}

/// [`FsRtlOplockFsctrlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockfsctrlex):
/// process oplock request and break-acknowledgement FSCTLs.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live FSCTL IRP.
pub unsafe extern "C" fn FsRtlOplockFsctrlEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
    flags: u32,
) -> NTSTATUS {
    if oplock.is_null() || irp_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    // SAFETY: caller contract for FSCTL IRP.
    let (fsctl, in_len, out_len, sys_buf, file_obj) = unsafe {
        let loc = (*irp_ptr).CurrentStackLocation;
        if loc.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        (
            (*loc).Parameters[2] as u32,
            (*loc).Parameters[1] as usize,
            (*loc).Parameters[0] as usize,
            (*irp_ptr).SystemBuffer,
            (*loc).FileObject,
        )
    };
    let file_id = file_obj as usize as u64;
    let proc_id = process::PsGetCurrentProcess() as usize as u64;
    let irp_id = irp_ptr as usize as u64;

    let complete_now = |st: NTSTATUS, info: usize| -> NTSTATUS {
        // SAFETY: `irp_ptr` is not yet pended and is owned by caller.
        unsafe {
            (*irp_ptr).IoStatus.Status = st;
            (*irp_ptr).IoStatus.Information = info;
            irp::IofCompleteRequest(irp_ptr, 1);
        }
        st
    };

    // Determine whether this is a request, an ack, or a break-notify.
    enum Action {
        Request(OplockKind),
        Ack(AckKind),
        BreakNotify,
    }

    let action = match fsctl {
        FSCTL_REQUEST_OPLOCK_LEVEL_1 => Action::Request(OplockKind::Level1),
        FSCTL_REQUEST_OPLOCK_LEVEL_2 => Action::Request(OplockKind::Level2),
        FSCTL_REQUEST_BATCH_OPLOCK => Action::Request(OplockKind::Batch),
        FSCTL_REQUEST_FILTER_OPLOCK => Action::Request(OplockKind::Filter),
        FSCTL_OPLOCK_BREAK_ACKNOWLEDGE => Action::Ack(AckKind::LegacyAck),
        FSCTL_OPLOCK_BREAK_ACK_NO_2 => Action::Ack(AckKind::LegacyAckNo2),
        FSCTL_OPBATCH_ACK_CLOSE_PENDING => Action::Ack(AckKind::LegacyClosePending),
        FSCTL_OPLOCK_BREAK_NOTIFY => Action::BreakNotify,
        FSCTL_REQUEST_OPLOCK => {
            if sys_buf.is_null()
                || in_len < size_of::<RequestOplockInputBuffer>()
                || out_len < size_of::<RequestOplockOutputBuffer>()
            {
                return complete_now(STATUS_INVALID_PARAMETER, 0);
            }
            // SAFETY: verified buffer size.
            let inp = unsafe { sys_buf.cast::<RequestOplockInputBuffer>().read_unaligned() };
            if inp.structure_version != REQUEST_OPLOCK_CURRENT_VERSION
                || (inp.structure_length as usize) < size_of::<RequestOplockInputBuffer>()
            {
                return complete_now(STATUS_INVALID_PARAMETER, 0);
            }
            let is_req = (inp.flags & REQUEST_OPLOCK_INPUT_FLAG_REQUEST) != 0;
            let is_ack = (inp.flags & REQUEST_OPLOCK_INPUT_FLAG_ACK) != 0;
            if is_req && !is_ack {
                Action::Request(OplockKind::Granular(inp.requested_oplock_level))
            } else if is_ack && !is_req {
                Action::Ack(AckKind::GranularAck {
                    new_id: irp_id,
                    requested_level: inp.requested_oplock_level,
                    complete_on_close: (inp.flags
                        & REQUEST_OPLOCK_INPUT_FLAG_COMPLETE_ACK_ON_CLOSE)
                        != 0,
                })
            } else {
                return complete_now(STATUS_INVALID_PARAMETER, 0);
            }
        }
        _ => return complete_now(STATUS_INVALID_DEVICE_REQUEST, 0),
    };

    match action {
        Action::BreakNotify => {
            let status = {
                let g = OPLOCK_LOCK.lock();
                // SAFETY: holding `OPLOCK_LOCK`.
                let Some(obj) = (unsafe { get_object(&g, oplock) }) else {
                    drop(g);
                    return complete_now(STATUS_SUCCESS, 0);
                };
                if !obj.machine.is_breaking() {
                    drop(g);
                    return complete_now(STATUS_SUCCESS, 0);
                }
                // SAFETY: `irp_ptr` is owned by us.
                if unsafe { mark_pending_and_arm_cancel(irp_ptr) } {
                    obj.waiters.push(Waiter::Notify { irp: irp_ptr });
                    STATUS_PENDING
                } else {
                    STATUS_CANCELLED
                }
            };
            if status == STATUS_CANCELLED {
                return complete_now(STATUS_CANCELLED, 0);
            }
            STATUS_PENDING
        }

        Action::Ack(ack) => {
            let (status, waiters_to_wake, dropped_procs) = {
                let g = OPLOCK_LOCK.lock();
                // SAFETY: holding `OPLOCK_LOCK`.
                let Some(obj) = (unsafe { get_object(&g, oplock) }) else {
                    drop(g);
                    return complete_now(STATUS_INVALID_OPLOCK_PROTOCOL, 0);
                };
                match obj.machine.acknowledge(file_id, ack) {
                    AckOutcome::InvalidProtocol => {
                        (STATUS_INVALID_OPLOCK_PROTOCOL, Vec::new(), Vec::new())
                    }
                    AckOutcome::CompletedToNone { wake_waiters } => {
                        let w = if wake_waiters {
                            // SAFETY: holding `OPLOCK_LOCK`.
                            unsafe { drain_claimable_waiters(obj) }
                        } else {
                            Vec::new()
                        };
                        let procs = prune_holder_procs(obj);
                        (STATUS_SUCCESS, w, procs)
                    }
                    AckOutcome::ContinuedWithLevel { wake_waiters, .. } => {
                        if matches!(ack, AckKind::LegacyAck) {
                            obj.machine.set_holder_id(file_id, irp_id);
                        }
                        let w = if wake_waiters {
                            // SAFETY: holding `OPLOCK_LOCK`.
                            unsafe { drain_claimable_waiters(obj) }
                        } else {
                            Vec::new()
                        };
                        // SAFETY: `irp_ptr` becomes the new pending oplock IRP.
                        if unsafe { mark_pending_and_arm_cancel(irp_ptr) } {
                            obj.pending_irps.push(PendingIrp { irp: irp_ptr });
                            (STATUS_PENDING, w, Vec::new())
                        } else {
                            let _ = obj.machine.cancel_holder(irp_id);
                            let procs = prune_holder_procs(obj);
                            (STATUS_CANCELLED, w, procs)
                        }
                    }
                }
            };
            if !waiters_to_wake.is_empty() {
                // SAFETY: drained under `OPLOCK_LOCK`.
                unsafe { wake_waiters(waiters_to_wake) };
            }
            if !dropped_procs.is_empty() {
                // SAFETY: pruned under `OPLOCK_LOCK`.
                unsafe { deref_procs(dropped_procs) };
            }
            if status == STATUS_PENDING {
                STATUS_PENDING
            } else {
                complete_now(status, 0)
            }
        }

        Action::Request(kind) => {
            let all_keys_match = (flags & OPLOCK_FSCTRL_FLAG_ALL_KEYS_MATCH) != 0;
            loop {
                let (outcome, break_irps, sync_event_needed) = {
                    let mut g = OPLOCK_LOCK.lock();
                    // SAFETY: holding `OPLOCK_LOCK`.
                    let key = unsafe {
                        resolve_oplock_key(&mut g, core::ptr::null_mut(), file_obj, false)
                    };
                    // SAFETY: holding `OPLOCK_LOCK`.
                    let obj = unsafe { get_or_create_object(&mut g, oplock) };
                    let req = RequestParams {
                        id: irp_id,
                        file_id,
                        process_id: proc_id,
                        key,
                        kind,
                        open_count,
                        all_keys_match,
                    };
                    match obj.machine.request(req) {
                        RequestOutcome::Granted => {
                            // SAFETY: `irp_ptr` is owned by us.
                            if unsafe { mark_pending_and_arm_cancel(irp_ptr) } {
                                let proc_ptr = proc_id as usize as *mut u8;
                                if !proc_ptr.is_null() && !obj.holder_procs.contains(&proc_ptr) {
                                    // SAFETY: `PsGetCurrentProcess()` is live; retain an OB
                                    // reference while this process holds an oplock on `obj`.
                                    unsafe { object::reference(proc_ptr) };
                                    obj.holder_procs.push(proc_ptr);
                                }
                                obj.pending_irps.push(PendingIrp { irp: irp_ptr });
                                (Ok(()), Vec::new(), false)
                            } else {
                                let _ = obj.machine.cancel_holder(irp_id);
                                (Err(STATUS_CANCELLED), Vec::new(), false)
                            }
                        }
                        RequestOutcome::Rejected(reason) => {
                            let st = match reason {
                                RejectReason::NotGranted => STATUS_OPLOCK_NOT_GRANTED,
                                RejectReason::InvalidProtocol => STATUS_INVALID_OPLOCK_PROTOCOL,
                                RejectReason::InvalidParameter => STATUS_INVALID_PARAMETER,
                            };
                            (Err(st), Vec::new(), false)
                        }
                        RequestOutcome::BreakNeeded { breaks, must_wait } => {
                            // SAFETY: holding `OPLOCK_LOCK`.
                            let irps = unsafe { collect_break_irps(obj, breaks) };
                            (Ok(()), irps, must_wait)
                        }
                    }
                };
                if !break_irps.is_empty() {
                    // SAFETY: claimed under `OPLOCK_LOCK`.
                    unsafe { finish_break_completions(break_irps) };
                }
                if sync_event_needed {
                    // Wait for the exclusive holder we just broke to acknowledge, then re-try.
                    let mut ev = MaybeUninit::<KEVENT>::zeroed();
                    // SAFETY: stack event, waited on before returning.
                    unsafe { wait::KeInitializeEvent(ev.as_mut_ptr(), 0, 0) };
                    let should_wait = {
                        let g = OPLOCK_LOCK.lock();
                        // SAFETY: holding `OPLOCK_LOCK`.
                        if let Some(obj) = unsafe { get_object(&g, oplock) }
                            && obj.machine.is_breaking()
                        {
                            obj.waiters.push(Waiter::Sync {
                                event: ev.as_mut_ptr(),
                            });
                            true
                        } else {
                            false
                        }
                    };
                    if should_wait {
                        // SAFETY: stack event registered in `obj.waiters`.
                        unsafe {
                            wait::KeWaitForSingleObject(
                                ev.as_mut_ptr().cast(),
                                0,
                                0,
                                0,
                                core::ptr::null(),
                            );
                        }
                    }
                    continue;
                }
                return match outcome {
                    Ok(()) => STATUS_PENDING,
                    Err(st) => complete_now(st, 0),
                };
            }
        }
    }
}

/// Classify an IRP into a pure [`CheckOp`] for `FsRtlCheckOplock*`.
///
/// # Safety
/// `irp_ptr` is a live IRP at its current stack location.
unsafe fn classify_irp(irp_ptr: *mut IRP) -> (CheckOp, *mut FILE_OBJECT) {
    // SAFETY: per caller contract.
    unsafe {
        let loc: *const IO_STACK_LOCATION = (*irp_ptr).CurrentStackLocation;
        if loc.is_null() {
            return (CheckOp::Read, core::ptr::null_mut());
        }
        let fo = (*loc).FileObject;
        let op = match (*loc).MajorFunction {
            IRP_MJ_CREATE => {
                let sec_ctx = (*loc).Parameters[0] as *const IO_SECURITY_CONTEXT;
                let desired = if sec_ctx.is_null() {
                    0
                } else {
                    (*sec_ctx).DesiredAccess
                };
                let options = (*loc).Parameters[1] as u32;
                let disp = options >> 24;
                let is_overwrite = matches!(disp, 0 | 4 | 5); // SUPERSEDE, OVERWRITE, OVERWRITE_IF
                let is_write = (desired & 0x4001_0006) != 0; // WRITE_DATA | APPEND | DELETE | GENERIC_WRITE
                CheckOp::Create {
                    is_write_or_delete: is_write,
                    is_overwrite_or_supersede: is_overwrite,
                    is_share_conflict: false,
                }
            }
            IRP_MJ_READ => CheckOp::Read,
            IRP_MJ_WRITE => CheckOp::Write,
            IRP_MJ_SET_INFORMATION => {
                let info_class = (*loc).Parameters[1] as u32;
                // FileRenameInformation(10), FileLinkInformation(11), FileDispositionInformation(13),
                // FileDispositionInformationEx(64), FileRenameInformationEx(65)
                if matches!(info_class, 10 | 11 | 13 | 64 | 65) {
                    CheckOp::RenameOrDelete
                } else if matches!(info_class, 19 | 20 | 39) {
                    // Allocation / EndOfFile / ValidDataLength
                    CheckOp::Write
                } else {
                    CheckOp::Read
                }
            }
            IRP_MJ_LOCK_CONTROL => CheckOp::LockControl,
            IRP_MJ_CLEANUP | IRP_MJ_CLOSE => CheckOp::Cleanup,
            _ => CheckOp::Read,
        };
        (op, fo)
    }
}

/// Core implementation shared by `FsRtlCheckOplock{,Ex,Ex2}` and `FsRtlOplockBreak{H,ToNone,ToNoneEx}`.
///
/// # Safety
/// All pointer arguments satisfy the corresponding `FsRtl*` DDI contracts.
#[allow(clippy::too_many_arguments)]
unsafe fn check_or_break_impl(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    explicit_op: Option<CheckOp>,
    flags: u32,
    context: *mut c_void,
    completion_routine: *mut c_void,
    post_irp_routine: *mut c_void,
    timeout: i64,
    notify_context: *mut c_void,
    notify_routine: *mut c_void,
) -> NTSTATUS {
    if oplock.is_null() {
        return STATUS_SUCCESS;
    }

    let (op, file_obj) = if let Some(op) = explicit_op {
        let fo = if irp_ptr.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: live IRP.
            unsafe {
                let loc = (*irp_ptr).CurrentStackLocation;
                if loc.is_null() {
                    core::ptr::null_mut()
                } else {
                    (*loc).FileObject
                }
            }
        };
        (op, fo)
    } else if irp_ptr.is_null() {
        return STATUS_SUCCESS;
    } else {
        // SAFETY: live IRP.
        unsafe { classify_irp(irp_ptr) }
    };

    let file_id = file_obj as usize as u64;
    let is_parent = (flags & nk_fsrtl::oplock::FLAG_PARENT_OBJECT) != 0;

    // Key-check-only flag: record any ECP oplock key on `file_obj` and return immediately.
    if (flags & FLAG_OPLOCK_KEY_CHECK_ONLY) != 0 {
        let mut g = OPLOCK_LOCK.lock();
        // SAFETY: holding `OPLOCK_LOCK`.
        let _ = unsafe { resolve_oplock_key(&mut g, irp_ptr, file_obj, is_parent) };
        return STATUS_SUCCESS;
    }

    // Check and initiate any required breaks under `OPLOCK_LOCK`.
    enum WaitAction {
        Return(NTSTATUS),
        WaitAsync,
        WaitSync,
    }

    let mut sync_event = MaybeUninit::<KEVENT>::zeroed();

    let (break_irps, wait_action, waiters_to_wake, dropped_procs) = {
        let mut g = OPLOCK_LOCK.lock();
        // SAFETY: holding `OPLOCK_LOCK`.
        let caller_key = unsafe { resolve_oplock_key(&mut g, irp_ptr, file_obj, is_parent) };
        if matches!(op, CheckOp::Cleanup)
            // SAFETY: `file_obj` is null or live per caller contract; `OPLOCK_LOCK` is held.
            && let Some(ext) = unsafe { crate::io::file::ext_raw(file_obj) }
        {
            // SAFETY: holding `OPLOCK_LOCK`.
            unsafe { *ext.oplock_key_slot() = None };
        }
        // SAFETY: holding `OPLOCK_LOCK`.
        let Some(obj) = (unsafe { get_object(&g, oplock) }) else {
            return STATUS_SUCCESS;
        };

        match obj.machine.check(op, file_id, caller_key, flags) {
            CheckOutcome::Proceed => {
                let pruned = prune_holder_procs(obj);
                (
                    Vec::new(),
                    WaitAction::Return(STATUS_SUCCESS),
                    Vec::new(),
                    pruned,
                )
            }
            CheckOutcome::Broken {
                breaks,
                must_wait,
                complete_if_oplocked,
            } => {
                // SAFETY: holding `OPLOCK_LOCK`.
                let irps = unsafe { collect_break_irps(obj, breaks) };
                let pruned = prune_holder_procs(obj);
                // If cleanup removed the last breaking holder, wake any waiters.
                let woken = if !obj.machine.is_breaking() && !obj.waiters.is_empty() {
                    // SAFETY: holding `OPLOCK_LOCK`.
                    unsafe { drain_claimable_waiters(obj) }
                } else {
                    Vec::new()
                };
                if complete_if_oplocked {
                    (
                        irps,
                        WaitAction::Return(STATUS_OPLOCK_BREAK_IN_PROGRESS),
                        woken,
                        pruned,
                    )
                } else if !must_wait {
                    (irps, WaitAction::Return(STATUS_SUCCESS), woken, pruned)
                } else if !completion_routine.is_null() && !irp_ptr.is_null() {
                    (irps, WaitAction::WaitAsync, woken, pruned)
                } else {
                    // Register synchronous waiter BEFORE dropping `OPLOCK_LOCK` so we
                    // cannot miss a concurrent acknowledgement!
                    // SAFETY: stack event stays alive until `KeWaitForSingleObject` completes.
                    unsafe { wait::KeInitializeEvent(sync_event.as_mut_ptr(), 0, 0) };
                    obj.waiters.push(Waiter::Sync {
                        event: sync_event.as_mut_ptr(),
                    });
                    (irps, WaitAction::WaitSync, woken, pruned)
                }
            }
        }
    };

    let sync_armed = matches!(wait_action, WaitAction::WaitSync);
    let sync_event_ptr = sync_event.as_mut_ptr();
    seh::drop_on_unwind(
        (
            break_irps,
            waiters_to_wake,
            ProcDerefGuard(dropped_procs),
            SyncWaiterGuard {
                oplock,
                event: sync_event_ptr,
                armed: sync_armed,
            },
        ),
        |(break_irps, waiters_to_wake, _procs, sync_guard)| {
            if !break_irps.is_empty() {
                let to_complete = core::mem::take(break_irps);
                // SAFETY: claimed under `OPLOCK_LOCK`.
                unsafe { finish_break_completions(to_complete) };
            }
            if !waiters_to_wake.is_empty() {
                let to_wake = core::mem::take(waiters_to_wake);
                // SAFETY: drained under `OPLOCK_LOCK`.
                unsafe { wake_waiters(to_wake) };
            }

            match wait_action {
                WaitAction::Return(st) => st,
                WaitAction::WaitAsync => {
                    // Invoke caller's `PostIrpRoutine` before pending (WDK contract).
                    if !post_irp_routine.is_null() {
                        // SAFETY: invoking caller's `POPLOCK_FS_PREPOST_IRP` through SEH.
                        unsafe {
                            seh::call(
                                post_irp_routine.addr(),
                                [context.addr(), irp_ptr.addr(), 0, 0],
                                &Guard::Nothing,
                            );
                        }
                    }
                    // SAFETY: caller supplied a valid `POPLOCK_WAIT_COMPLETE_ROUTINE`.
                    let comp_fn: WaitCompleteFn =
                        unsafe { core::mem::transmute(completion_routine) };
                    let immediate_complete = {
                        let g = OPLOCK_LOCK.lock();
                        // SAFETY: holding `OPLOCK_LOCK`.
                        let obj_opt = unsafe { get_object(&g, oplock) };
                        if let Some(obj) = obj_opt
                            && obj.machine.is_breaking()
                        {
                            // SAFETY: `irp_ptr` is owned by caller.
                            if unsafe { mark_pending_and_arm_cancel(irp_ptr) } {
                                obj.waiters.push(Waiter::Async {
                                    irp: irp_ptr,
                                    context,
                                    completion: comp_fn,
                                });
                                false
                            } else {
                                // Already cancelled after `post_fn` ran; invoke `comp_fn`
                                // with `STATUS_CANCELLED` so the caller frees its context.
                                drop(g);
                                // SAFETY: `irp_ptr` was cancelled before being armed; mark pending
                                // and invoke `comp_fn` per WDK `STATUS_PENDING` contract.
                                unsafe {
                                    let loc = (*irp_ptr).CurrentStackLocation;
                                    if !loc.is_null() {
                                        (*loc).Control |= SL_PENDING_RETURNED;
                                    }
                                    (*irp_ptr).IoStatus.Status = STATUS_CANCELLED;
                                    (*irp_ptr).IoStatus.Information = 0;
                                    seh::call(
                                        comp_fn as *const () as usize,
                                        [context.addr(), irp_ptr.addr(), 0, 0],
                                        &Guard::Nothing,
                                    );
                                }
                                return STATUS_PENDING;
                            }
                        } else {
                            true
                        }
                    };
                    if immediate_complete {
                        // SAFETY: mark pending so caller's `STATUS_PENDING` contract holds,
                        // then invoke `comp_fn` through SEH.
                        unsafe {
                            let loc = (*irp_ptr).CurrentStackLocation;
                            if !loc.is_null() {
                                (*loc).Control |= SL_PENDING_RETURNED;
                            }
                            seh::call(
                                comp_fn as *const () as usize,
                                [context.addr(), irp_ptr.addr(), 0, 0],
                                &Guard::Nothing,
                            );
                        }
                    }
                    STATUS_PENDING
                }
                WaitAction::WaitSync => {
                    loop {
                        let to_ptr = if timeout != 0 && !notify_routine.is_null() {
                            &raw const timeout
                        } else {
                            core::ptr::null()
                        };
                        // SAFETY: stack `KEVENT` registered in `obj.waiters`.
                        let st = unsafe {
                            wait::KeWaitForSingleObject(sync_event_ptr.cast(), 0, 0, 0, to_ptr)
                        };
                        if st == STATUS_TIMEOUT && !notify_routine.is_null() {
                            // SAFETY: invoking caller's interim-timeout notification callback
                            // through SEH; `sync_guard` unlinks `sync_event` on unwind.
                            let _ = unsafe {
                                seh::call(
                                    notify_routine.addr(),
                                    [
                                        notify_context.addr(),
                                        OPLOCK_NOTIFY_BREAK_WAIT_INTERIM_TIMEOUT as usize,
                                        0,
                                        0,
                                    ],
                                    &Guard::Nothing,
                                )
                            };
                            continue;
                        }
                        sync_guard.armed = false;
                        break;
                    }
                    STATUS_SUCCESS
                }
            }
        },
    )
}

/// [`FsRtlCheckOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
pub unsafe extern "C" fn FsRtlCheckOplock(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            0,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlCheckOplockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplockex).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
pub unsafe extern "C" fn FsRtlCheckOplockEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlCheckOplockEx2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplockex2):
/// 10-argument Win10+ oplock check with wait timeout and interim notify callback.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlCheckOplockEx2(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    _flags_ex2: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
    timeout: i64,
    notify_context: *mut c_void,
    notify_routine: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            flags,
            context,
            completion,
            post,
            timeout,
            notify_context,
            notify_routine,
        )
    }
}

/// [`FsRtlCheckUpperOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckupperoplock):
/// layered/redirector oplock state check (`rdbss.sys`). Delegates to
/// [`FsRtlCheckOplockEx`] with caller's `flags`; `_new_lower_oplock_state` is
/// unused while no lower filesystem oplock is stacked beneath `rdbss`.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp_ptr` is null or a live IRP.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn FsRtlCheckUpperOplock(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    _new_lower_oplock_state: u32,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { FsRtlCheckOplockEx(oplock, irp_ptr, flags, context, completion, post) }
}

/// [`FsRtlUpperOplockFsctrl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlupperoplockfsctrl):
/// layered/redirector oplock FSCTL handler (`rdbss.sys`). Delegates to
/// [`FsRtlOplockFsctrlEx`]; `_lower_oplock_state` is unused while no lower
/// filesystem oplock is stacked beneath `rdbss`.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp_ptr` is a live IRP.
pub unsafe extern "C" fn FsRtlUpperOplockFsctrl(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
    _lower_oplock_state: u32,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { FsRtlOplockFsctrlEx(oplock, irp_ptr, open_count, flags) }
}

/// [`FsRtlOplockBreakH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockbreakh):
/// break any handle-caching (`Batch`, `Filter`, `RH`, `RWH`) oplocks on the file.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub unsafe extern "C" fn FsRtlOplockBreakH(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakHandle),
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockBreakToNone`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockbreaktonone).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub unsafe extern "C" fn FsRtlOplockBreakToNone(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakToNone),
            0,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockBreakToNoneEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockbreaktononeex).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub unsafe extern "C" fn FsRtlOplockBreakToNoneEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakToNone),
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockIsFastIoPossible`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockisfastiopossible).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlOplockIsFastIoPossible(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.is_fast_io_possible()),
        None => 1,
    }
}

/// [`FsRtlCurrentOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlCurrentOplock(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_any()),
        None => 0,
    }
}

/// [`FsRtlCurrentBatchOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentbatchoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlCurrentBatchOplock(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_batch()),
        None => 0,
    }
}

/// [`FsRtlCurrentOplockH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentoplockh).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlCurrentOplockH(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_handle()),
        None => 0,
    }
}

/// [`FsRtlOplockGetAnyBreakOwnerProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockgetanybreakownerprocess):
/// return a referenced `PEPROCESS` for a holder whose oplock is currently breaking,
/// or null if no break is pending.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub unsafe extern "C" fn FsRtlOplockGetAnyBreakOwnerProcess(
    oplock: *const *mut c_void,
) -> *mut c_void {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    let Some(obj) = (unsafe { get_object(&g, oplock) }) else {
        return core::ptr::null_mut();
    };
    let Some(addr) = obj.machine.any_break_owner_process() else {
        return core::ptr::null_mut();
    };
    let Some(&proc_ptr) = obj.holder_procs.iter().find(|p| p.addr() == addr as usize) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `obj.holder_procs` holds a live OB reference to `proc_ptr` while
    // `OPLOCK_LOCK` is held; `object::reference` is a lock-free atomic increment.
    // Caller must `ObDereferenceObject` the returned pointer per WDK contract.
    unsafe { object::reference(proc_ptr) };
    proc_ptr.cast()
}

/// [`FsRtlOplockIsSharedRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockissharedrequest).
///
/// # Safety
/// `irp` is an `IRP_MJ_FILE_SYSTEM_CONTROL` IRP at its current stack location.
pub unsafe extern "C" fn FsRtlOplockIsSharedRequest(irp_ptr: *mut IRP) -> u8 {
    if irp_ptr.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    unsafe {
        let loc: *const IO_STACK_LOCATION = (*irp_ptr).CurrentStackLocation;
        if loc.is_null() || (*loc).MajorFunction != IRP_MJ_FILE_SYSTEM_CONTROL {
            return 0;
        }
        let code = (*loc).Parameters[2] as u32;
        match code {
            FSCTL_REQUEST_OPLOCK => {
                if (*irp_ptr).SystemBuffer.is_null() || ((*loc).Parameters[1] as usize) < 8 {
                    return 0;
                }
                let input = (*irp_ptr).SystemBuffer.cast::<u32>();
                u8::from(input.add(1).read_unaligned() & 4 == 0)
            }
            FSCTL_REQUEST_OPLOCK_LEVEL_2 => 1,
            _ => 0,
        }
    }
}

/// [`FsRtlOplockKeysEqual`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockkeysequal):
/// compare the oplock keys associated with two file objects.
///
/// # Safety
/// `fo1` and `fo2` are null or live `FILE_OBJECT` pointers.
pub unsafe extern "C" fn FsRtlOplockKeysEqual(fo1: *mut c_void, fo2: *mut c_void) -> u8 {
    if fo1.is_null() || fo2.is_null() {
        return 0;
    }
    if fo1 == fo2 {
        return 1;
    }
    let _g = OPLOCK_LOCK.lock();
    // SAFETY: `fo1` and `fo2` are live `FILE_OBJECT`s per caller contract; `OPLOCK_LOCK` is held.
    let (k1, k2) = unsafe {
        let k1 = crate::io::file::ext_raw(fo1.cast()).and_then(|e| *e.oplock_key_slot());
        let k2 = crate::io::file::ext_raw(fo2.cast()).and_then(|e| *e.oplock_key_slot());
        (k1, k2)
    };
    match (k1, k2) {
        (Some(a), Some(b)) => u8::from(a == b),
        _ => 0,
    }
}
