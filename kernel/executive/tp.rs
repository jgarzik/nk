//! User-mode threadpool kernel primitives required by `ntdll.dll`:
//! - `WAIT_COMPLETION_PACKET_TYPE` (`Nt{Create,Associate,Cancel}WaitCompletionPacket`)
//! - `TIMER_TYPE` over `KTIMER2` (`Nt{Create,Set,Cancel}Timer2`)
//! - `WORKER_FACTORY_TYPE` (`NtCreateWorkerFactory`, `Nt{Query,Set}InformationWorkerFactory`,
//!   `NtReleaseWorkerFactoryWorker`, `NtWorkerFactoryWorkerReady`,
//!   `NtWaitForWorkViaWorkerFactory`, `NtShutdownWorkerFactory`)

#![allow(non_snake_case)]

use crate::executive::pushlock::PushLock;
use crate::io::completion::{self, FileIoCompletionInformation};
use crate::kcore::object::{self as ke_obj, ObjectLock, WAIT_WCP};
use crate::kcore::spinlock::{Rank, SpinLock};
use crate::kcore::timer2;
use crate::lib::object::handles::Attributes;
use crate::object::{
    handle,
    object::{self, ObRef},
};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor, UserVa};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::ke::{
    DISPATCHER_HEADER, KTIMER2, KWAIT_BLOCK, WAIT_BLOCK_ACTIVE, WAIT_BLOCK_INACTIVE,
};
use nk_ntabi::ob::{Handle, OBJ_EXCLUSIVE, OBJ_INHERIT};
use nk_ntabi::status::*;

/// Register wait-completion-packet, Timer2, and worker-factory delete
/// procedures with the object manager.
pub(crate) fn register_object_types() {
    use object::TypeProcedures;
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<WaitCompletionPacket>::new().register(TypeProcedures {
            close: Some(wcp_closed),
            delete: Some(wcp_deleted),
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<UserTimer>::new().register(TypeProcedures {
            delete: Some(timer2_deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<UserTimer2>::new().register(TypeProcedures {
            delete: Some(timer2_deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<WorkerFactory>::new().register(TypeProcedures {
            delete: Some(wf_deleted),
            ..Default::default()
        });
    }
}

/// `SYNCHRONIZE` standard access right required on wait-completion target objects.
const SYNCHRONIZE: u32 = 0x0010_0000;

// ---- WaitCompletionPacket -------------------------------------------------

struct WcpPayload {
    associated: bool,
    generation: u64,
    iocp: Option<ObRef<completion::IoCompletion>>,
    target: Option<ObRef>,
    key: usize,
    apc_context: usize,
    io_status: NTSTATUS,
    io_info: usize,
}

/// Body of a `WAIT_COMPLETION_PACKET_TYPE` object.
#[repr(C)]
pub(crate) struct WaitCompletionPacket {
    wait_block: object::Opaque<KWAIT_BLOCK>,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): intrusive wait-completion wake list handoff
    wake_link: AtomicPtr<WaitCompletionPacket>,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): wait association generation distinguishing stale completions
    wait_gen: AtomicU64,
    /// Passive-level serializer for `NtAssociateWaitCompletionPacket` and
    /// `NtCancelWaitCompletionPacket` so concurrent associate/cancel calls
    /// never race on `wait_block` and never suffer a lost cancel (never
    /// acquired by `fire_wcp` at `DISPATCH_LEVEL`).
    op_lock: PushLock<()>,
    state: SpinLock<WcpPayload>,
}

// SAFETY: `WAIT_COMPLETION_PACKET_TYPE` bodies are `WaitCompletionPacket` initialized before publication.
unsafe impl object::TypedBody for WaitCompletionPacket {
    const TYPE: &'static object::ObjectType = &object::WAIT_COMPLETION_PACKET_TYPE;
}

crate::define_right!(WaitCompletionPacket =>
    struct WcpModifyState = 0x0001;
);

// SAFETY: `WaitCompletionPacket` stores its FFI `KWAIT_BLOCK` inside `Opaque`
// and uses atomics / locks for all other fields, so `&WaitCompletionPacket`
// is sound across all live references.
unsafe impl object::SafeBody for WaitCompletionPacket {}

/// Chain `wcp` onto `Woken::wcps` under the target dispatcher object's `ObjectLock`.
///
/// # Safety
/// `wcp` is a live `WaitCompletionPacket` whose `wait_block` was just unlinked by `satisfy`;
/// `next` is null or another live `WaitCompletionPacket` in the same chain.
pub(crate) unsafe fn set_wcp_wake_link(wcp: *mut core::ffi::c_void, next: *mut core::ffi::c_void) {
    let wcp = wcp.cast::<WaitCompletionPacket>();
    let next = next.cast::<WaitCompletionPacket>();
    // SAFETY: per the contract.
    unsafe {
        (*wcp).wake_link.store(next, Ordering::Relaxed);
    }
}

/// Read and clear `wcp`'s intrusive `wake_link` inside `Woken::ready`.
///
/// # Safety
/// `wcp` is a live `WaitCompletionPacket` owned by `Woken`.
pub(crate) unsafe fn take_wcp_wake_link(wcp: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    let wcp = wcp.cast::<WaitCompletionPacket>();
    // SAFETY: per the contract.
    unsafe {
        (*wcp)
            .wake_link
            .swap(core::ptr::null_mut(), Ordering::Relaxed)
            .cast()
    }
}

/// Post a fired `WaitCompletionPacket` to its associated I/O completion port
/// and release the self-reference held while linked on its target object.
/// Called from `ke::object::Woken::ready` after releasing `ObjectLock`.
///
/// # Safety
/// `wcp` is a live `WaitCompletionPacket` whose `wait_block` was unlinked by `satisfy`.
pub(crate) unsafe fn fire_wcp(wcp: *mut core::ffi::c_void) {
    let wcp = wcp.cast::<WaitCompletionPacket>();
    // Drop `target` and `iocp` `ObRef`s OUTSIDE `wcp.state` (`Rank::WaitCompletion`)
    // so final deletion never runs while holding a Band 1 spinlock.
    // SAFETY: per the contract.
    let (to_post, _dropped_target) = unsafe {
        let mut guard = (*wcp).state.lock();
        if !guard.associated {
            (None, None)
        } else {
            guard.associated = false;
            let iocp = guard.iocp.take();
            let target = guard.target.take();
            (
                Some((
                    iocp,
                    guard.key,
                    guard.apc_context,
                    guard.io_status,
                    guard.io_info,
                )),
                target,
            )
        }
    };
    drop(_dropped_target);
    if let Some((Some(iocp), key, apc_context, status, info)) = to_post {
        let _ = iocp.post(key, apc_context, status, info);
    }
    // Release the self-reference taken when `wait_block` was linked.
    // SAFETY: matched with `wcp_ref.clone_ref().into_typed_raw()` in `NtAssociateWaitCompletionPacket`.
    drop(unsafe { ObRef::<WaitCompletionPacket>::adopt_typed(wcp) });
}

/// `WAIT_COMPLETION_PACKET_TYPE`'s close procedure: when the last handle to a
/// wait completion packet closes, cancel any active wait association so the
/// self-reference cycle (`wcp -> target -> wcp.wait_block`) is broken and no
/// stale completion posts after handle close (matching Windows 10 19045.2006).
///
/// # Safety
/// Called by OB with a live `WaitCompletionPacket` object pointer.
pub(crate) unsafe extern "C" fn wcp_closed(
    _process: *mut c_void,
    object: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    // SAFETY: OB holds a live reference across `CloseProcedure`.
    let wcp = unsafe { &*object.cast::<WaitCompletionPacket>() };
    let _ = cancel_wcp_object(wcp).ok();
}

/// `WAIT_COMPLETION_PACKET_TYPE`'s delete procedure.
///
/// # Safety
/// `body` is a `WaitCompletionPacket` with zero remaining references.
pub(crate) unsafe extern "C" fn wcp_deleted(body: *mut c_void) {
    // SAFETY: per the contract; no active link can exist while refcount is 0.
    unsafe {
        core::ptr::drop_in_place(body.cast::<WaitCompletionPacket>());
    }
}

/// What a wait completion packet waits on for `target`: what a wait on
/// its handle waits on (the object itself, a port's readiness, a file
/// object's event). Nothing for an object that cannot be waited on, and
/// nothing for a mutant or a completion port, which Windows refuses:
/// taking a mutant needs a thread to own it, and a completion port is
/// where packets go, not what one waits for.
fn waited_header(target: &object::ObRef) -> Option<*mut DISPATCHER_HEADER> {
    let refused = [
        &raw const object::MUTANT_TYPE,
        &raw const object::IO_COMPLETION_TYPE,
    ];
    if refused
        .iter()
        .any(|&ty| core::ptr::eq(target.object_type(), ty))
    {
        return None;
    }
    target.waitable_dispatcher().map(|header| header.cast())
}

/// Core implementation of `NtCreateWaitCompletionPacket`.
pub(super) fn create_wait_completion_packet_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
) -> Result<handle::PendingHandle, NtError> {
    if let Some(a) = oa.as_ref() {
        a.validate_for(&object::WAIT_COMPLETION_PACKET_TYPE)?;
    }
    rq.check_desired_access(desired_access)?;
    let attrs = oa.map_or(0, |a| a.attributes());
    let Some(held) = object::create_in_place(object::InitPinned::infallible(
        WaitCompletionPacket {
            wait_block: object::Opaque::zeroed(),
            wake_link: AtomicPtr::new(core::ptr::null_mut()),
            wait_gen: AtomicU64::new(0),
            op_lock: PushLock::ranked(crate::executive::pushlock::PassiveRank::WcpOp, ()),
            state: SpinLock::new(
                Rank::WaitCompletion,
                WcpPayload {
                    associated: false,
                    generation: 0,
                    iocp: None,
                    target: None,
                    key: 0,
                    apc_context: 0,
                    io_status: 0,
                    io_info: 0,
                },
            ),
        },
        |placed| {
            let state_slot = placed
                .get()
                .wait_block
                .as_ptr()
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, BlockState))
                .cast::<u8>();
            // SAFETY: `wait_block` lies inside the unpublished, pinned OB slot.
            unsafe { state_slot.write(WAIT_BLOCK_INACTIVE) };
            Ok(())
        },
    )) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    handle::PendingHandle::reserve_typed(
        &held,
        desired_access,
        Attributes::inheritable((attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )
}

/// Core implementation of `NtAssociateWaitCompletionPacket`: returns `true`
/// if the target object was already signaled.
#[allow(clippy::too_many_arguments)]
pub(super) fn associate_wait_completion_packet_core(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    iocp_handle: Handle,
    target_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> Result<bool, NtError> {
    let wcp_ref = handle::lookup::<WaitCompletionPacket, WcpModifyState>(wcp_handle, rq)?;
    let iocp_ref = handle::lookup::<completion::IoCompletion, completion::IoCompletionModifyState>(
        iocp_handle,
        rq,
    )?
    .into_inner();
    let (target_ref, _) = handle::reference_for(target_handle.as_u64(), None, SYNCHRONIZE, rq)?;
    let Some(target_hdr) = waited_header(&target_ref) else {
        if crate::debug::trace_miss() {
            let pid = crate::process::process::current_pid();
            let name = alloc::string::String::from_utf16_lossy(target_ref.object_type().name());
            kprintln!(
                "wait-miss: pid={pid} NtAssociateWaitCompletionPacket on a {name} object -> \
                 0xc00000f1"
            );
        }
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };

    // Serialize associate/cancel on `op_lock` (released before dropping any
    // `ObRef` or posting to IOCP) so `wait_block` is never mutated concurrently
    // and cancels never race past an in-flight link.
    let (signaled_now, iocp_owned, dropped_target) = {
        let _op = wcp_ref.op_lock.lock();

        // Populate WCP payload BEFORE linking under `ObjectLock` so if `satisfy` fires
        // immediately on another CPU, `fire_wcp` sees a complete payload.
        let assoc_gen = {
            let mut guard = wcp_ref.state.lock();
            if guard.associated {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            guard.generation = guard.generation.wrapping_add(1);
            guard.associated = true;
            guard.iocp = Some(iocp_ref);
            guard.target = Some(target_ref);
            guard.key = key_context.addr();
            guard.apc_context = apc_context.addr();
            guard.io_status = io_status;
            guard.io_info = io_status_information;
            guard.generation
        };

        // Check target signal state / link wait block under `ObjectLock` (no spinlock held!).
        let signaled_now = {
            // SAFETY: `target_hdr` is a live dispatcher object held inside `wcp.state`.
            let lock = unsafe { ObjectLock::take(target_hdr) };
            if lock.signal_state() > 0 {
                // SAFETY: `lock` owns `target_hdr`'s dispatcher lock and `signal_state > 0`.
                unsafe { lock.take_object(ke_obj::TakeReason::Wcp) };
                true
            } else {
                let block = wcp_ref.wait_block.as_ptr();
                // SAFETY: `op_lock` serializes mutation of `wcp_ref.wait_block` while unlinked.
                unsafe { (*block).WaitType = WAIT_WCP };
                // SAFETY: `op_lock` serializes mutation of `wcp_ref.wait_block` while unlinked.
                unsafe { (*block).WaitKey = 0 };
                // SAFETY: `op_lock` serializes mutation of `wcp_ref.wait_block` while unlinked.
                unsafe { (*block).Thread = wcp_ref.as_ptr().cast() };
                // SAFETY: `op_lock` serializes mutation of `wcp_ref.wait_block` while unlinked.
                unsafe { (*block).Object = target_hdr.cast() };
                wcp_ref.wait_gen.store(assoc_gen, Ordering::Release);
                // Self-reference keeps `wcp` alive while linked on `target_hdr`.
                let _ = wcp_ref.clone_ref().into_typed_raw();
                // SAFETY: `block` is initialized, inactive, and pinned inside `wcp_ref`.
                unsafe { lock.link(block) };
                false
            }
        };

        if signaled_now {
            // Clear `associated` and retrieve `iocp_ref`/`target_ref` to drop
            // OUTSIDE both `wcp.state` and `wcp.op_lock`.
            let mut guard = wcp_ref.state.lock();
            guard.associated = false;
            let target = guard.target.take();
            let iocp = guard.iocp.take();
            (true, iocp, target)
        } else {
            (false, None, None)
        }
    };
    drop(dropped_target);

    if signaled_now {
        if let Some(iocp_owned) = iocp_owned {
            let post_st = iocp_owned.post(
                key_context.addr(),
                apc_context.addr(),
                io_status,
                io_status_information,
            );
            NtSuccess::from_status(post_st)?;
        }
        return Ok(true);
    }

    Ok(false)
}

/// `NtCancelWaitCompletionPacket`: cancel an active association.
pub(crate) fn cancel_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    _remove_signaled_packet: u8,
) -> NtResult {
    let wcp_ref = handle::lookup::<WaitCompletionPacket, WcpModifyState>(wcp_handle, rq)?;
    cancel_wcp_object(&wcp_ref)
}

/// Cancel an active association on `wcp`, unlinking its wait block and dropping
/// its self-reference and target/IOCP references outside all locks.
fn cancel_wcp_object(wcp: &WaitCompletionPacket) -> NtResult {
    // Hold `op_lock` across peek + unlink + state clear so no concurrent
    // associate can write `wait_block`, and drop all `ObRef`s AFTER `op_lock`.
    let (res, target_ref, dropped_iocp, dropped_target) = {
        let _op = wcp.op_lock.lock();
        let (target_ref, snap_gen): (Option<ObRef>, u64) = {
            let guard = wcp.state.lock();
            if !guard.associated {
                return Err(nk_ntabi::nt_err!(STATUS_CANCELLED));
            }
            (guard.target.clone(), guard.generation)
        };
        let Some(target_ref) = target_ref else {
            return Ok(NtSuccess::PENDING);
        };
        let Some(target_hdr) = waited_header(&target_ref) else {
            return Ok(NtSuccess::PENDING);
        };
        let unlinked = {
            // SAFETY: `target_hdr` is a live dispatcher object held by `target_ref`.
            let lock = unsafe { ObjectLock::take(target_hdr) };
            let block = wcp.wait_block.as_ptr();
            // SAFETY: `op_lock` prevents concurrent associate; `lock` serializes dispatcher state.
            let state = unsafe { (*block).BlockState };
            // SAFETY: `op_lock` prevents concurrent associate; `lock` serializes dispatcher state.
            let obj = unsafe { (*block).Object };
            if state == WAIT_BLOCK_ACTIVE
                && obj == target_hdr.cast()
                && wcp.wait_gen.load(Ordering::Acquire) == snap_gen
            {
                // SAFETY: `block` is active and linked on `target_hdr` under `lock`.
                unsafe { lock.unlink(block) };
                true
            } else {
                false
            }
        };
        let (dropped_iocp, dropped_target) = if unlinked {
            let mut guard = wcp.state.lock();
            if guard.generation == snap_gen {
                guard.associated = false;
                (guard.iocp.take(), guard.target.take())
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        (unlinked, Some(target_ref), dropped_iocp, dropped_target)
    };
    drop(dropped_iocp);
    drop(dropped_target);
    drop(target_ref);
    if res {
        // SAFETY: balances the self-reference taken when `wait_block` was linked.
        drop(unsafe {
            ObRef::<WaitCompletionPacket>::adopt_typed(core::ptr::from_ref(wcp).cast_mut())
        });
        Ok(NtSuccess::SUCCESS)
    } else {
        Ok(NtSuccess::PENDING)
    }
}

// ---- Timer (`TIMER_TYPE`) and IR/Timer2 (`IR_TIMER_TYPE`) -----------------

/// Body of a `TIMER_TYPE` object (`NtCreateTimer`): starts with `KTIMER2` -> `KTIMER` -> `DISPATCHER_HEADER`.
#[repr(C)]
pub(crate) struct UserTimer {
    timer: object::Opaque<KTIMER2>,
}

// SAFETY: `TIMER_TYPE` bodies are `UserTimer` initialized before publication.
unsafe impl object::TypedBody for UserTimer {
    const TYPE: &'static object::ObjectType = &object::TIMER_TYPE;
}

crate::define_right!(UserTimer =>
    struct ClassicTimerModifyState = 0x0002;
);

// SAFETY: `UserTimer`'s only field is `Opaque<KTIMER2>`, synchronized by
// `ke::timer` / `ke::timer2`, so `&UserTimer` is sound across all live refs.
unsafe impl object::SafeBody for UserTimer {}

impl UserTimer {
    /// Allocate and initialize a `TIMER_TYPE` object, unnamed or named `leaf`.
    fn create(leaf: Option<&[u16]>, t2_attrs: u32) -> Option<ObRef<Self>> {
        let init = object::InitPinned::infallible(
            Self {
                timer: object::Opaque::zeroed(),
            },
            |placed| {
                placed.init_timer2(|t| &t.timer, t2_attrs);
                Ok(())
            },
        );
        match leaf {
            Some(l) => object::create_named_in_place(l, init),
            None => object::create_in_place(init),
        }
    }
}

/// Body of an `IR_TIMER_TYPE` object (`NtCreateTimer2` / `NtCreateIRTimer`):
/// starts with `KTIMER2` -> `KTIMER` -> `DISPATCHER_HEADER`.
#[repr(C)]
pub(crate) struct UserTimer2 {
    timer: object::Opaque<KTIMER2>,
}

// SAFETY: `IR_TIMER_TYPE` bodies are `UserTimer2` initialized before publication.
unsafe impl object::TypedBody for UserTimer2 {
    const TYPE: &'static object::ObjectType = &object::IR_TIMER_TYPE;
}

crate::define_right!(UserTimer2 =>
    struct TimerModifyState = 0x0002;
);

// SAFETY: `UserTimer2`'s only field is `Opaque<KTIMER2>`, synchronized by
// `ke::timer` / `ke::timer2`, so `&UserTimer2` is sound across all live refs.
unsafe impl object::SafeBody for UserTimer2 {}

impl UserTimer2 {
    /// Allocate and initialize an `IR_TIMER_TYPE` object, unnamed or named `leaf`.
    fn create(leaf: Option<&[u16]>, t2_attrs: u32) -> Option<ObRef<Self>> {
        let init = object::InitPinned::infallible(
            Self {
                timer: object::Opaque::zeroed(),
            },
            |placed| {
                placed.init_timer2(|t| &t.timer, t2_attrs);
                Ok(())
            },
        );
        match leaf {
            Some(l) => object::create_named_in_place(l, init),
            None => object::create_in_place(init),
        }
    }
}

/// Delete procedure shared by `TIMER_TYPE` (`UserTimer`) and `IR_TIMER_TYPE`
/// (`UserTimer2`): cancel the underlying `KTIMER`/`KTIMER2` and wait out any
/// in-flight expiry on another processor before `ob` frees the body.
///
/// # Safety
/// `body` is a `UserTimer` or `UserTimer2` (both starting with `KTIMER`) with
/// zero remaining references.
pub(crate) unsafe extern "C" fn timer2_deleted(body: *mut c_void) {
    // SAFETY: `UserTimer2` starts with `Timer2` -> `KTIMER` initialized with a
    // null callback (so `KeSetTimer2` passes no DPC), and refcount is 0 so
    // nothing can re-arm it.
    unsafe {
        crate::kcore::timer::cancel_and_settle(body.cast::<nk_ntabi::ke::KTIMER>());
    }
}

/// Core implementation of `NtCreateTimer2`.
pub(super) fn create_timer2_core(
    rq: &Requestor<'_>,
    oa: Option<CapturedObjectAttributes>,
    attributes: u32,
    desired_access: u32,
) -> Result<handle::PendingHandle, NtError> {
    if let Some(a) = oa.as_ref() {
        a.validate_for(&object::IR_TIMER_TYPE)?;
    }
    rq.check_desired_access(desired_access)?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let sd = crate::security::assign_created_sd_for_type(
        oa.as_ref(),
        &object::IR_TIMER_TYPE,
        false,
        rq,
    )?;
    let Some(held) = UserTimer2::create(None, attributes) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&held, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    handle::PendingHandle::reserve_typed(
        &held,
        desired_access,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )
}

/// Core implementation of `NtSetTimer2`.
pub(super) fn set_timer2_core(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due: i64,
    per: i64,
) -> NtResult {
    // Validate `period` before calling `KeSetTimer2`, which bugchecks on
    // negative or out-of-range periods from trusted kernel callers.
    if crate::lib::executive::timer::period_ms(per).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive; `per` was validated above.
    unsafe {
        let _ = timer2::set(held.timer.as_ptr(), due, per);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelTimer2`: cancel an `IR_TIMER_TYPE` object.
pub(super) fn cancel_timer2_core(rq: &Requestor<'_>, timer_handle: Handle) -> NtResult {
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive.
    unsafe {
        let _ = timer2::cancel(held.timer.as_ptr());
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtCreateIRTimer`.
pub(super) fn create_ir_timer_core(
    rq: &Requestor<'_>,
    id: u32,
    desired_access: u32,
) -> Result<handle::PendingHandle, NtError> {
    check_ir_timer_access(id, rq.is_kernel())?;
    create_timer2_core(
        rq,
        None,
        crate::lib::executive::timer::NOTIFICATION,
        desired_access,
    )
}

/// Core implementation of `NtSetIRTimer` (set).
pub(super) fn set_ir_timer_core(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due: i64,
) -> Result<bool, NtError> {
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `UserTimer2` alive (`KTIMER` at offset 0, no DPC).
    let prev = unsafe {
        crate::kcore::timer::set(
            held.timer.as_ptr().cast::<nk_ntabi::ke::KTIMER>(),
            due,
            0,
            core::ptr::null_mut(),
        )
    };
    Ok(prev)
}

/// Core implementation of `NtSetIRTimer` (cancel).
pub(super) fn cancel_ir_timer_core(
    rq: &Requestor<'_>,
    timer_handle: Handle,
) -> Result<bool, NtError> {
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive.
    let was_set = unsafe { timer2::cancel(held.timer.as_ptr()) };
    Ok(was_set)
}

/// Windows' `ExpCheckIRTimerAccess`: whether the caller may make an IR
/// timer of identifier `id`. A user-mode caller needs the kind's service
/// SID in its token, or, for a kind without one, wake-timer access and an
/// instance the kind has. A kernel-mode caller naming a kind with a service
/// SID, or an instance the kind does not have, is a fast fail.
fn check_ir_timer_access(id: u32, kernel_mode: bool) -> Result<(), nk_ntabi::status::NtError> {
    let (kind, instance_ok) = crate::lib::executive::timer::ir_timer(id)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if kernel_mode {
        if kind.service_sid.is_some() || !instance_ok {
            crate::debug::bugcheck(format_args!(
                "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: a kernel-mode IR timer {id:#x} ({}) \
                 it may not have (parameter 1 0x0000000000000005)",
                kind.name
            ));
        }
        return Ok(());
    }
    let Some(token) = crate::security::token::snapshot_current_effective() else {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    };
    let allowed = match kind.service_sid {
        Some(text) => crate::lib::security::sddl::parse_sid(text)
            .is_ok_and(|sid| crate::security::token_is_member(&token, &sid)),
        None => instance_ok && may_set_wake_timers(&token),
    };
    if allowed {
        Ok(())
    } else {
        Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED))
    }
}

/// Windows' `ExpCheckWakeTimerAccess` for a user-mode caller: access 1
/// against [`crate::lib::executive::timer::WAKE_TIMER_SDDL`].
fn may_set_wake_timers(token: &crate::lib::security::token::Token) -> bool {
    let Ok(bytes) =
        crate::lib::security::sddl::parse(crate::lib::executive::timer::WAKE_TIMER_SDDL)
    else {
        return false;
    };
    let Some(descriptor) = crate::lib::security::parse_relative(&bytes) else {
        return false;
    };
    let gm = object::TIMER_TYPE.generic_mapping_copy();
    let outcome =
        crate::lib::security::access::access_check(&crate::lib::security::access::Request {
            token,
            impersonation_level: (token.token_type
                == crate::lib::security::token::TokenType::Impersonation)
                .then_some(token.impersonation_level),
            descriptor: &descriptor,
            desired: 1,
            previously_granted: 0,
            mapping: crate::lib::security::access::GenericMapping {
                read: gm.GenericRead,
                write: gm.GenericWrite,
                execute: gm.GenericExecute,
                all: gm.GenericAll,
            },
            kernel_mode: false,
        });
    outcome.status == crate::lib::security::access::Status::Success
}

/// Core implementation of `NtCreateTimer`.
pub(super) fn create_timer_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    timer_type: u32,
) -> Result<
    (
        handle::PendingHandle,
        crate::object::PendingName<UserTimer>,
        bool,
    ),
    NtError,
> {
    if timer_type > 1 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            oa.validate_for(&object::TIMER_TYPE)?;
            if oa.attributes() & OBJ_EXCLUSIVE != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
            }
            let cloned_name = match oa.name() {
                Some(n) => crate::rt::try_clone_slice(n)?,
                None => alloc::vec::Vec::new(),
            };
            (oa.root(), cloned_name, oa.attributes())
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    rq.check_desired_access(desired_access)?;
    let sd =
        crate::security::assign_created_sd_for_type(oa.as_ref(), &object::TIMER_TYPE, false, rq)?;
    let start = crate::object::resolve_namespace_root(
        nk_ntabi::ob::Handle::from_raw(root),
        name.is_empty(),
        rq,
    )?;
    let t2_attrs = if timer_type == 0 {
        crate::lib::executive::timer::NOTIFICATION
    } else {
        0
    };
    let leaf = (!name.is_empty()).then(|| crate::object::leaf(&name));
    let Some(obj) = UserTimer::create(leaf, t2_attrs) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&obj, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let inserted = if name.is_empty() {
        crate::object::Inserted::unnamed(obj)
    } else {
        crate::object::insert_named_typed(start.as_ref(), &name, obj, attributes, rq)?
    };
    drop(start);
    let (final_obj, granted, existed) =
        inserted.authorize_or_resolve(desired_access, attributes, rq)?;
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    let pending = handle::PendingHandle::reserve_typed(
        &final_obj,
        granted,
        Attributes::inheritable((attributes & OBJ_INHERIT) != 0),
        kernel_handle,
    )?;
    Ok((pending, final_obj, existed))
}

/// Core implementation of `NtOpenTimer`.
pub(super) fn open_timer_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<handle::PendingHandle, NtError> {
    oa.validate_for(&object::TIMER_TYPE)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let Some(wide) = oa.into_name() else {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    };
    let (held, granted) = crate::object::open_by_name_typed::<UserTimer>(
        nk_ntabi::ob::Handle::from_raw(root),
        &wide,
        oa_attrs,
        desired_access,
        rq,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes::inheritable(oa_attrs & OBJ_INHERIT != 0),
        kernel_handle,
    )
}

/// Core implementation of `NtSetTimer` / `NtSetTimerEx`.
pub(super) fn set_timer_core(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due: i64,
    period: i32,
) -> Result<bool, NtError> {
    let held = handle::lookup::<UserTimer, ClassicTimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `UserTimer` alive (`KTIMER` at offset 0, no DPC).
    // Call `KeSetTimerEx` directly with the millisecond `period` so the full
    // `0..=i32::MAX` ms legacy range is preserved without 100ns overflow.
    let prev = unsafe {
        crate::kcore::timer::set(
            held.timer.as_ptr().cast::<nk_ntabi::ke::KTIMER>(),
            due,
            period,
            core::ptr::null_mut(),
        )
    };
    Ok(prev)
}

/// Core implementation of `NtCancelTimer`.
pub(super) fn cancel_timer_core(rq: &Requestor<'_>, timer_handle: Handle) -> Result<bool, NtError> {
    let held = handle::lookup::<UserTimer, ClassicTimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive.
    let was_set = unsafe { timer2::cancel(held.timer.as_ptr()) };
    Ok(was_set)
}

// ---- WorkerFactory (`WORKER_FACTORY_TYPE`) --------------------------------

/// Lifecycle phase of a thread spawned by a `WorkerFactory`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerPhase {
    /// Spawned by the factory; has not yet called `NtWorkerFactoryWorkerReady`
    /// or entered `NtWaitForWorkViaWorkerFactory`.
    Starting,
    /// Running user work (ready and not currently blocked in wait).
    Active,
    /// Currently blocked inside `NtWaitForWorkViaWorkerFactory`.
    Waiting,
}

/// Live worker thread owned by a `WorkerFactory`.
struct WorkerMember {
    thread_addr: usize,
    phase: WorkerPhase,
}

/// Synchronized state machine of a `WorkerFactory`, protected by
/// `Rank::WorkerFactory (49)` (outer to `IoCompletion (52)`).
struct WorkerFactoryState {
    timeout: i64,
    min_threads: u32,
    max_threads: u32,
    /// In-flight `ps::user::create_thread` calls reserved against `max_threads`
    /// before the spawned `Thread` pointer is registered in `workers`.
    spawning: u32,
    /// Live worker threads owned by this factory, removed only on thread exit
    /// (`on_thread_exit`) or factory teardown (`wf_deleted`).
    workers: Vec<WorkerMember>,
    /// Non-member threads currently blocked inside `NtWaitForWorkViaWorkerFactory`.
    external_waiters: u32,
    release_count: u32,
    pending_workers: u32,
    binding_count: u32,
    shutdown: bool,
    paused: bool,
    create_queued: bool,
    last_thread_creation_status: NTSTATUS,
}

impl WorkerFactoryState {
    fn total_workers(&self) -> u32 {
        u32::try_from(self.workers.len())
            .unwrap_or(u32::MAX)
            .saturating_add(self.spawning)
    }

    fn starting_workers(&self) -> u32 {
        let starting = u32::try_from(
            self.workers
                .iter()
                .filter(|w| w.phase == WorkerPhase::Starting)
                .count(),
        )
        .unwrap_or(u32::MAX);
        self.spawning.saturating_add(starting)
    }

    fn waiting_workers(&self) -> u32 {
        let member_waiting = u32::try_from(
            self.workers
                .iter()
                .filter(|w| w.phase == WorkerPhase::Waiting)
                .count(),
        )
        .unwrap_or(u32::MAX);
        member_waiting.saturating_add(self.external_waiters)
    }

    fn member_mut(&mut self, thread_addr: usize) -> Option<&mut WorkerMember> {
        self.workers
            .iter_mut()
            .find(|w| w.thread_addr == thread_addr)
    }
}

/// Body of a `WORKER_FACTORY_TYPE` object.
pub(crate) struct WorkerFactory {
    iocp: ObRef<completion::IoCompletion>,
    process: ObRef<crate::process::process::Process>,
    start_routine: u64,
    start_param: u64,
    stack_reserve: u64,
    stack_commit: u64,
    state: SpinLock<WorkerFactoryState>,
    wake: object::Opaque<nk_ntabi::ke::KEVENT>,
    create_work: object::Opaque<nk_ntabi::ex::WORK_QUEUE_ITEM>,
}

impl WorkerFactory {
    /// Signal the factory's synchronization wake event outside `self.state`.
    fn signal_wake(&self) {
        // SAFETY: `self.wake` is an initialized `KEVENT` inside a live `WorkerFactory`.
        unsafe { crate::kcore::wait::set_event_raw(self.wake.as_ptr(), 0) };
    }
    /// Borrow the `IoCompletion` port owned by this worker factory.
    #[inline]
    pub(crate) fn iocp_ref(&self) -> &ObRef<crate::io::completion::IoCompletion> {
        &self.iocp
    }
}

// SAFETY: `WORKER_FACTORY_TYPE` bodies are `WorkerFactory` initialized before publication.
unsafe impl object::TypedBody for WorkerFactory {
    const TYPE: &'static object::ObjectType = &object::WORKER_FACTORY_TYPE;
}

crate::define_right!(WorkerFactory =>
    struct WfReleaseWorker = 0x0001;
    struct WfSetInfo = 0x0002;
    struct WfWait = 0x0004;
    struct WfQueryInfo = 0x0008;
    struct WfShutdown = 0x0010;
);

// SAFETY: `WorkerFactory` stores all interior-mutable FFI fields in `Opaque<T>`
// and synchronizes all mutable state behind `SpinLock<WorkerFactoryState>`, so
// `&WorkerFactory` is sound across all live references.
unsafe impl object::SafeBody for WorkerFactory {}

/// `WORKER_FACTORY_TYPE`'s delete procedure.
///
/// # Safety
/// `body` is a `WorkerFactory` with zero remaining references.
pub(crate) unsafe extern "C" fn wf_deleted(body: *mut c_void) {
    // SAFETY: caller guarantees `body` is a live `WorkerFactory` with zero remaining refs.
    let wf = unsafe { &*body.cast::<WorkerFactory>() };
    wf.iocp.unbind_worker_factory(wf);
    // SAFETY: `wf` reference is no longer used and `body` has zero remaining refs.
    unsafe { core::ptr::drop_in_place(body.cast::<WorkerFactory>()) };
}

/// Maximum worker threads a single `WorkerFactory` may spawn.
const MAX_WORKER_FACTORY_THREADS: u32 = 128;

/// Spawn one worker thread for which `st.spawning` was already reserved under
/// `wf.state`. Always releases the `st.spawning` reservation before returning.
fn spawn_reserved_worker(wf: &ObRef<WorkerFactory>) -> bool {
    let spawned = crate::process::user::create_thread(
        &wf.process,
        wf.start_routine,
        wf.start_param,
        wf.stack_reserve,
        wf.stack_commit,
        false,
        true, // start suspended until membership is recorded
        None,
    );
    match spawned {
        Ok(th_ref) => {
            let th_ptr = th_ref.as_ptr();
            let th_addr = th_ptr.addr();
            let pushed = {
                let mut st = wf.state.lock();
                st.spawning = st.spawning.saturating_sub(1);
                if st.workers.try_reserve(1).is_ok() {
                    st.workers.push(WorkerMember {
                        thread_addr: th_addr,
                        phase: WorkerPhase::Starting,
                    });
                    st.last_thread_creation_status = STATUS_SUCCESS;
                    true
                } else {
                    st.last_thread_creation_status = STATUS_INSUFFICIENT_RESOURCES;
                    false
                }
            };
            let registered = if pushed {
                let attached = th_ref.bind_worker_factory(wf.clone().into_untyped());
                if !attached {
                    let mut st = wf.state.lock();
                    if let Some(pos) = st.workers.iter().position(|w| w.thread_addr == th_addr) {
                        st.workers.swap_remove(pos);
                    }
                }
                attached
            } else {
                false
            };
            if !registered {
                th_ref.request_terminate(STATUS_INSUFFICIENT_RESOURCES);
            }
            let _ = th_ref.resume();
            registered
        }
        Err(err_st) => {
            let mut st = wf.state.lock();
            st.spawning = st.spawning.saturating_sub(1);
            st.last_thread_creation_status = err_st.as_raw();
            false
        }
    }
}

/// Ensure at least `target` worker threads exist (or are spawning) for `wf`.
fn ensure_workers(wf: &ObRef<WorkerFactory>, target: u32) {
    loop {
        let reserved = {
            let mut st = wf.state.lock();
            if st.shutdown {
                false
            } else {
                let limit = st.max_threads.clamp(1, MAX_WORKER_FACTORY_THREADS);
                let desired = target.min(limit);
                if st.total_workers() < desired {
                    st.spawning += 1;
                    true
                } else {
                    false
                }
            }
        };
        if !reserved {
            break;
        }
        if !spawn_reserved_worker(wf) {
            break;
        }
    }
}

/// Spawn a replacement worker thread when work remains queued (IOCP packets or
/// pending worker releases) and no worker is waiting or currently starting.
fn maybe_spawn_worker_for_backlog(wf: &ObRef<WorkerFactory>) {
    let reserved = {
        let mut st = wf.state.lock();
        if st.shutdown || st.paused || st.waiting_workers() > 0 || st.starting_workers() > 0 {
            false
        } else {
            let has_work = st.release_count > 0 || wf.iocp.depth() > 0;
            let limit = st.max_threads.clamp(1, MAX_WORKER_FACTORY_THREADS);
            if has_work && st.total_workers() < limit {
                st.spawning += 1;
                true
            } else {
                false
            }
        }
    };
    if reserved {
        let _ = spawn_reserved_worker(wf);
    }
}

/// Called from `ps::user::notify_thread_exit` when any user-mode thread exits.
/// Marks the thread exited in its `worker_factory` slot and, if it belonged to
/// a `WorkerFactory`, removes its membership and spawns a replacement if work
/// is queued and no other worker is waiting or starting.
///
/// # Safety
/// `thread` is the exiting running `Thread`.
pub(crate) unsafe fn on_thread_exit(thread: *mut crate::kcore::thread::Thread) {
    // SAFETY: `thread` is the running thread; pairs with `bind_worker_factory`
    // under `Thread`'s `ObjectLock`.
    let Some(wf_raw) = (unsafe { (*thread).take_worker_factory_on_exit() }) else {
        return;
    };
    let Ok(wf_ref) = wf_raw.downcast::<WorkerFactory>() else {
        return;
    };
    let th_addr = thread.addr();
    {
        let mut st = wf_ref.state.lock();
        if let Some(pos) = st.workers.iter().position(|w| w.thread_addr == th_addr) {
            st.workers.swap_remove(pos);
        }
    }
    maybe_spawn_worker_for_backlog(&wf_ref);
}

/// `PASSIVE_LEVEL` work item that spawns a worker thread for a `WorkerFactory`
/// when a completion packet arrived on its IOCP at `DISPATCH_LEVEL`.
///
/// # Safety
/// `param` is a live `WORKER_FACTORY_TYPE` body pointer transferred via
/// [`ObRef::into_typed_raw`] in [`on_iocp_packet`].
unsafe extern "C" fn wf_deferred_create(param: *mut c_void) {
    // SAFETY: per the contract; adopts the reference queued by `on_iocp_packet`.
    let wf_ref = unsafe { ObRef::<WorkerFactory>::adopt_typed(param.cast::<WorkerFactory>()) };
    let reserved = {
        let mut st = wf_ref.state.lock();
        // `ExQueueWorkItem` has already dequeued `wf.create_work` before
        // invoking this routine; clear `create_queued` under `wf.state` before
        // checking `iocp.depth()` so no concurrent `DISPATCH_LEVEL` arrival can
        // be lost between clearing the flag and inspecting the queue.
        st.create_queued = false;
        if st.shutdown || st.paused || st.waiting_workers() > 0 || st.starting_workers() > 0 {
            false
        } else {
            let limit = st.max_threads.clamp(1, MAX_WORKER_FACTORY_THREADS);
            if wf_ref.iocp.depth() > 0 && st.total_workers() < limit {
                st.spawning += 1;
                true
            } else {
                false
            }
        }
    };
    if reserved {
        let _ = spawn_reserved_worker(&wf_ref);
    }
}

/// Called by [`completion::post`] when a packet is posted to an `IoCompletion`
/// bound to a `WorkerFactory` (`ExpWorkerFactoryCheckCreate`). If no worker is
/// currently waiting or starting, spawns one (directly at `PASSIVE_LEVEL`, or
/// via `ExQueueWorkItem` when called at `DISPATCH_LEVEL`).
pub(crate) fn on_iocp_packet(wf_ref: ObRef<WorkerFactory>) {
    enum Action {
        None,
        SpawnNow,
        QueueWork,
    }
    // Sample caller IRQL before taking `wf_ref.state`, which raises to `DISPATCH_LEVEL`.
    let at_passive = crate::kcore::irql::current() == 0;
    let action = {
        let mut st = wf_ref.state.lock();
        let limit = st.max_threads.clamp(1, MAX_WORKER_FACTORY_THREADS);
        if st.shutdown
            || st.paused
            || st.waiting_workers() > 0
            || st.starting_workers() > 0
            || st.total_workers() >= limit
            || st.create_queued
        {
            Action::None
        } else if at_passive {
            st.spawning += 1;
            Action::SpawnNow
        } else {
            st.create_queued = true;
            Action::QueueWork
        }
    };
    match action {
        Action::None => {}
        Action::SpawnNow => {
            let _ = spawn_reserved_worker(&wf_ref);
        }
        Action::QueueWork => {
            let item = wf_ref.create_work.as_ptr();
            let raw = wf_ref.into_typed_raw();
            // SAFETY: `create_queued` flipped `false -> true` under `wf.state`,
            // granting exclusive access to `wf.create_work`.
            unsafe {
                item.write(nk_ntabi::ex::WORK_QUEUE_ITEM {
                    List: nk_ntabi::ke::LIST_ENTRY {
                        Flink: core::ptr::null_mut(),
                        Blink: core::ptr::null_mut(),
                    },
                    WorkerRoutine: crate::kcore::seh::DriverFn::some(wf_deferred_create),
                    Parameter: raw.cast(),
                });
            }
            // SAFETY: `item` is initialized and pinned inside `wf` whose reference `raw`
            // is adopted by `wf_deferred_create`.
            unsafe {
                crate::executive::work::queue_raw(item, 0 /* CriticalWorkQueue */)
            };
        }
    }
}

/// Core implementation of `NtCreateWorkerFactory`: creates the object,
/// reserves the handle, invokes `publish_handle`, and only binds to IOCP +
/// spawns an initial worker after handle publication succeeds.
#[allow(clippy::too_many_arguments)]
pub(super) fn create_worker_factory_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    iocp_handle: Handle,
    process_handle: Handle,
    start_routine: UserVa,
    start_param: UserVa,
    max_thread_count: u32,
    stack_reserve: usize,
    stack_commit: usize,
    publish_handle: impl FnOnce(handle::PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    if let Some(a) = oa.as_ref() {
        a.validate_for(&object::WORKER_FACTORY_TYPE)?;
    }
    rq.check_desired_access(desired_access)?;
    let iocp = handle::lookup::<completion::IoCompletion, completion::IoCompletionModifyState>(
        iocp_handle,
        rq,
    )?
    .into_inner();
    let process = handle::lookup::<
        crate::process::process::Process,
        crate::process::process::ProcessCreateThread,
    >(process_handle, rq)?
    .into_inner();
    let Some(held) = object::create_in_place(object::InitPinned::infallible(
        WorkerFactory {
            iocp,
            process,
            start_routine: start_routine.addr() as u64,
            start_param: start_param.addr() as u64,
            stack_reserve: stack_reserve as u64,
            stack_commit: stack_commit as u64,
            state: SpinLock::new(
                Rank::WorkerFactory,
                WorkerFactoryState {
                    timeout: -300_000_000, // 30s default idle timeout
                    min_threads: 0,
                    max_threads: if max_thread_count == 0 {
                        64
                    } else {
                        max_thread_count.clamp(1, MAX_WORKER_FACTORY_THREADS)
                    },
                    spawning: 0,
                    workers: Vec::new(),
                    external_waiters: 0,
                    release_count: 0,
                    pending_workers: 0,
                    binding_count: 0,
                    shutdown: false,
                    paused: false,
                    create_queued: false,
                    last_thread_creation_status: STATUS_SUCCESS,
                },
            ),
            wake: object::Opaque::zeroed(),
            create_work: object::Opaque::zeroed(),
        },
        |placed| {
            placed.init_event(|wf| &wf.wake, 1 /* SynchronizationEvent */, 0);
            Ok(())
        },
    )) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    let attrs = oa.map_or(0, |a| a.attributes());
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        desired_access,
        Attributes::inheritable((attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )?;
    publish_handle(pending)?;
    // Bind to IOCP and spawn an initial worker only after handle write-back succeeds
    // so a faulting `wf_handle` never leaves a bound factory or orphan threads.
    held.iocp.bind_worker_factory(&held);
    if held.iocp.depth() > 0 {
        ensure_workers(&held, 1);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `WORKER_FACTORY_BASIC_INFORMATION` (120 bytes on x64 Windows 10).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct WorkerFactoryBasicInformation {
    timeout: i64,
    retry_timeout: i64,
    idle_timeout: i64,
    paused: u8,
    timer_set: u8,
    queued_to_ex_worker: u8,
    may_create: u8,
    create_in_progress: u8,
    inserted_into_queue: u8,
    shutdown: u8,
    _pad0: u8,
    binding_count: u32,
    thread_minimum: u32,
    thread_maximum: u32,
    pending_worker_count: u32,
    waiting_worker_count: u32,
    total_worker_count: u32,
    release_count: u32,
    _pad_align: u32,
    infinite_wait_goal: i64,
    start_routine: UserVa,
    start_parameter: UserVa,
    process_id: Handle,
    stack_reserve: usize,
    stack_commit: usize,
    last_thread_creation_status: NTSTATUS,
    _pad1: u32,
}

crate::impl_pod_struct!(WorkerFactoryBasicInformation {
    timeout: i64,
    retry_timeout: i64,
    idle_timeout: i64,
    paused: u8,
    timer_set: u8,
    queued_to_ex_worker: u8,
    may_create: u8,
    create_in_progress: u8,
    inserted_into_queue: u8,
    shutdown: u8,
    _pad0: u8,
    binding_count: u32,
    thread_minimum: u32,
    thread_maximum: u32,
    pending_worker_count: u32,
    waiting_worker_count: u32,
    total_worker_count: u32,
    release_count: u32,
    _pad_align: u32,
    infinite_wait_goal: i64,
    start_routine: UserVa,
    start_parameter: UserVa,
    process_id: Handle,
    stack_reserve: usize,
    stack_commit: usize,
    last_thread_creation_status: NTSTATUS,
    _pad1: u32,
});

/// Core implementation of `NtQueryInformationWorkerFactory`.
pub(super) fn query_information_worker_factory_core(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    class: u32,
) -> Result<WorkerFactoryBasicInformation, NtError> {
    const WORKER_FACTORY_BASIC_INFORMATION: u32 = 7;
    let held = handle::lookup::<WorkerFactory, WfQueryInfo>(wf_handle, rq)?;
    if class != WORKER_FACTORY_BASIC_INFORMATION {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let wf: &WorkerFactory = &held;
    let pid = wf.process.pid();
    let st = wf.state.lock();
    #[expect(clippy::cast_possible_truncation, reason = "64-bit target")]
    let (stack_reserve, stack_commit) = (wf.stack_reserve as usize, wf.stack_commit as usize);
    Ok(WorkerFactoryBasicInformation {
        timeout: st.timeout,
        retry_timeout: 0,
        idle_timeout: st.timeout,
        paused: u8::from(st.paused),
        timer_set: 0,
        queued_to_ex_worker: u8::from(st.create_queued),
        may_create: u8::from(!st.shutdown && !st.paused),
        create_in_progress: u8::from(st.spawning > 0),
        inserted_into_queue: 0,
        shutdown: u8::from(st.shutdown),
        _pad0: 0,
        binding_count: st.binding_count,
        thread_minimum: st.min_threads,
        thread_maximum: st.max_threads,
        pending_worker_count: st.pending_workers,
        waiting_worker_count: st.waiting_workers(),
        total_worker_count: st.total_workers(),
        release_count: st.release_count,
        _pad_align: 0,
        infinite_wait_goal: 0,
        start_routine: UserVa::from_u64(wf.start_routine),
        start_parameter: UserVa::from_u64(wf.start_param),
        process_id: Handle::from_u64(pid),
        stack_reserve,
        stack_commit,
        last_thread_creation_status: st.last_thread_creation_status,
        _pad1: 0,
    })
}

/// Captured command for `NtSetInformationWorkerFactory`.
pub(super) enum WorkerFactorySetCommand {
    Timeout(i64),
    ThreadMinimum(u32),
    ThreadMaximum(u32),
    Paused(u8),
    BindingCount(u32),
    AdjustThreadGoal(u32),
    NoOp,
}

/// Core implementation of `NtSetInformationWorkerFactory`.
pub(super) fn set_information_worker_factory_core(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    read_cmd: impl FnOnce() -> Result<WorkerFactorySetCommand, NtError>,
) -> NtResult {
    let held = handle::lookup::<WorkerFactory, WfSetInfo>(wf_handle, rq)?;
    match read_cmd()? {
        WorkerFactorySetCommand::Timeout(v) => {
            held.state.lock().timeout = v;
        }
        WorkerFactorySetCommand::ThreadMinimum(v) => {
            held.state.lock().min_threads = v.min(MAX_WORKER_FACTORY_THREADS);
            ensure_workers(&held, v);
        }
        WorkerFactorySetCommand::ThreadMaximum(v) => {
            held.state.lock().max_threads = v.clamp(1, MAX_WORKER_FACTORY_THREADS);
        }
        WorkerFactorySetCommand::Paused(v) => {
            held.state.lock().paused = v != 0;
            if v == 0 {
                maybe_spawn_worker_for_backlog(&held);
            }
        }
        WorkerFactorySetCommand::BindingCount(v) => {
            held.state.lock().binding_count = v;
            if v > 0 {
                ensure_workers(&held, 1);
            }
        }
        WorkerFactorySetCommand::AdjustThreadGoal(v) => {
            if v > 0 {
                ensure_workers(&held, v);
            }
        }
        WorkerFactorySetCommand::NoOp => {}
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtReleaseWorkerFactoryWorker`: release a waiting worker thread (or spawn
/// one if none is currently waiting) to drain user-mode threadpool work items.
pub(crate) fn release_worker_factory_worker(rq: &Requestor<'_>, wf_handle: Handle) -> NtResult {
    let held = handle::lookup::<WorkerFactory, WfReleaseWorker>(wf_handle, rq)?;
    let spawn_reserved = {
        let mut st = held.state.lock();
        if st.shutdown {
            return Ok(NtSuccess::SUCCESS);
        }
        st.release_count = st.release_count.saturating_add(1);
        let limit = st.max_threads.clamp(1, MAX_WORKER_FACTORY_THREADS);
        if !st.paused
            && st.waiting_workers() < st.release_count
            && st.starting_workers() == 0
            && st.total_workers() < limit
        {
            st.spawning += 1;
            true
        } else {
            false
        }
    };
    held.signal_wake();
    if spawn_reserved {
        let _ = spawn_reserved_worker(&held);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtWorkerFactoryWorkerReady`: called by a newly spawned worker thread before waiting.
pub(crate) fn worker_factory_worker_ready(rq: &Requestor<'_>, wf_handle: Handle) -> NtResult {
    let held = handle::lookup::<WorkerFactory, WfWait>(wf_handle, rq)?;
    let me = crate::kcore::thread::current_id();
    let mut st = held.state.lock();
    if let Some(member) = st.member_mut(me)
        && member.phase == WorkerPhase::Starting
    {
        member.phase = WorkerPhase::Active;
    }
    Ok(NtSuccess::SUCCESS)
}

/// Result of [`wait_for_work_via_worker_factory_core`].
pub(super) enum WorkerFactoryWaitOutcome {
    /// Dequeued `count` IOCP packets into the caller-provided `entries` buffer.
    Packets(usize),
    /// Woke via a worker-release token (caller writes 1 zero mini-packet).
    Release,
    /// Terminal or interrupt status (`STATUS_ABANDONED_WAIT_0`, `STATUS_TIMEOUT`,
    /// `STATUS_ALERTED`, `STATUS_USER_APC`).
    Status(NTSTATUS),
}

/// Core implementation of `NtWaitForWorkViaWorkerFactory` after handling any
/// deferred ALPC send.
pub(super) fn wait_for_work_via_worker_factory_core(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    entries: &mut [FileIoCompletionInformation],
) -> Result<WorkerFactoryWaitOutcome, NtError> {
    let held = handle::lookup::<WorkerFactory, WfWait>(wf_handle, rq)?;
    let wf: &WorkerFactory = &held;
    let me = crate::kcore::thread::current_id();
    let timeout = {
        let mut st = wf.state.lock();
        if let Some(member) = st.member_mut(me)
            && member.phase == WorkerPhase::Starting
        {
            member.phase = WorkerPhase::Active;
        }
        st.timeout
    };
    let deadline = (timeout != 0)
        .then(|| crate::lib::kcore::wait::deadline(timeout, crate::kcore::time::system_time()));
    let objs = [
        wf.iocp.ready_event(),
        wf.wake.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    loop {
        let popped = wf.iocp.try_pop(entries);
        if popped > 0 {
            maybe_spawn_worker_for_backlog(&held);
            return Ok(WorkerFactoryWaitOutcome::Packets(popped));
        }

        enum Step {
            Shutdown,
            Release { wake_more: bool },
            RetryPop,
            Wait { is_member: bool },
        }
        let step = {
            let mut st = wf.state.lock();
            if st.shutdown {
                Step::Shutdown
            } else if st.release_count > 0 {
                st.release_count -= 1;
                Step::Release {
                    wake_more: st.release_count > 0,
                }
            } else if wf.iocp.depth() > 0 {
                Step::RetryPop
            } else if let Some(member) = st.member_mut(me) {
                member.phase = WorkerPhase::Waiting;
                Step::Wait { is_member: true }
            } else {
                st.external_waiters += 1;
                Step::Wait { is_member: false }
            }
        };
        let is_member = match step {
            Step::Shutdown => {
                wf.signal_wake();
                return Ok(WorkerFactoryWaitOutcome::Status(STATUS_ABANDONED_WAIT_0));
            }
            Step::Release { wake_more } => {
                if wake_more {
                    wf.signal_wake();
                }
                maybe_spawn_worker_for_backlog(&held);
                return Ok(WorkerFactoryWaitOutcome::Release);
            }
            Step::RetryPop => continue,
            Step::Wait { is_member } => is_member,
        };

        // SAFETY: `objs` are live dispatcher headers; `blocks` has 2 slots.
        let st_wait = unsafe {
            crate::kcore::wait::wait_objects(
                &objs,
                false,
                deadline,
                blocks.as_mut_ptr().cast(),
                Some(rq.mode()),
            )
        };

        let return_early = {
            let mut st = wf.state.lock();
            if is_member {
                if let Some(member) = st.member_mut(me) {
                    member.phase = WorkerPhase::Active;
                }
            } else {
                st.external_waiters = st.external_waiters.saturating_sub(1);
            }
            if st_wait == STATUS_TIMEOUT as u32 {
                !(st.shutdown || st.release_count > 0 || wf.iocp.depth() > 0)
            } else {
                st_wait == STATUS_ALERTED as u32 || st_wait == STATUS_USER_APC as u32
            }
        };
        if return_early {
            if st_wait == STATUS_ALERTED as u32 || st_wait == STATUS_USER_APC as u32 {
                maybe_spawn_worker_for_backlog(&held);
            }
            return Ok(WorkerFactoryWaitOutcome::Status(st_wait as NTSTATUS));
        }
    }
}

/// Core implementation of `NtShutdownWorkerFactory`.
pub(super) fn shutdown_worker_factory_core(
    rq: &Requestor<'_>,
    wf_handle: Handle,
) -> Result<(), NtError> {
    let held = handle::lookup::<WorkerFactory, WfShutdown>(wf_handle, rq)?;
    held.state.lock().shutdown = true;
    held.signal_wake();
    Ok(())
}
