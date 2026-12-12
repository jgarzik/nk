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
use crate::object::{
    handle,
    object::{self, ObRef},
};
use crate::syscall::capture::{Requestor, UserIn, UserInBuf, UserOut, UserOutBuf, UserVa};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::ke::{
    DISPATCHER_HEADER, KTIMER2, KWAIT_BLOCK, WAIT_BLOCK_ACTIVE, WAIT_BLOCK_INACTIVE,
};
use nk_ntabi::ob::{
    Handle, OBJ_EXCLUSIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK, OBJ_PERMANENT, OBJECT_ATTRIBUTES,
};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

/// Register wait-completion-packet, Timer2, and worker-factory delete
/// procedures with the object manager.
pub(crate) fn register_object_types() {
    use object::TypeProcedures;
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<WaitCompletionPacket>::new().register(TypeProcedures {
            delete: Some(wcp_deleted),
            delete_at_dispatch: true,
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
/// `wcp` is a live `WaitCompletionPacket` whose `wait_block` was just unlinked by `satisfy`.
pub(crate) unsafe fn set_wcp_wake_link(
    wcp: *mut WaitCompletionPacket,
    next: *mut WaitCompletionPacket,
) {
    // SAFETY: per the contract.
    unsafe {
        (*wcp).wake_link.store(next, Ordering::Relaxed);
    }
}

/// Read and clear `wcp`'s intrusive `wake_link` inside `Woken::ready`.
///
/// # Safety
/// `wcp` is a live `WaitCompletionPacket` owned by `Woken`.
pub(crate) unsafe fn take_wcp_wake_link(
    wcp: *mut WaitCompletionPacket,
) -> *mut WaitCompletionPacket {
    // SAFETY: per the contract.
    unsafe {
        (*wcp)
            .wake_link
            .swap(core::ptr::null_mut(), Ordering::Relaxed)
    }
}

/// Post a fired `WaitCompletionPacket` to its associated I/O completion port
/// and release the self-reference held while linked on its target object.
/// Called from `ke::object::Woken::ready` after releasing `ObjectLock`.
///
/// # Safety
/// `wcp` is a live `WaitCompletionPacket` whose `wait_block` was unlinked by `satisfy`.
pub(crate) unsafe fn fire_wcp(wcp: *mut WaitCompletionPacket) {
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

/// `NtCreateWaitCompletionPacket`: create a `WAIT_COMPLETION_PACKET_TYPE` object.
pub(crate) fn create_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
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
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        desired_access,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(wcp_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAssociateWaitCompletionPacket`: associate a `WaitCompletionPacket` with
/// a target dispatcher object and an I/O completion port.
#[allow(clippy::too_many_arguments)]
pub(crate) fn associate_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    iocp_handle: Handle,
    target_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
    already_signaled: UserOut<'_, u8>,
) -> NtResult {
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
            if post_st != STATUS_SUCCESS {
                return Err(post_st.into());
            }
        }
        already_signaled.write_opt(1u8)?;
        return Ok(NtSuccess::SUCCESS);
    }

    already_signaled.write_opt(0u8)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelWaitCompletionPacket`: cancel an active association.
pub(crate) fn cancel_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    _remove_signaled_packet: u8,
) -> NtResult {
    let wcp_ref = handle::lookup::<WaitCompletionPacket, WcpModifyState>(wcp_handle, rq)?;
    // Hold `op_lock` across peek + unlink + state clear so no concurrent
    // associate can write `wait_block`, and drop all `ObRef`s AFTER `op_lock`.
    let (res, target_ref, dropped_iocp, dropped_target) = {
        let _op = wcp_ref.op_lock.lock();
        let (target_ref, snap_gen): (Option<ObRef>, u64) = {
            let guard = wcp_ref.state.lock();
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
            let block = wcp_ref.wait_block.as_ptr();
            // SAFETY: `op_lock` prevents concurrent associate; `lock` serializes dispatcher state.
            let state = unsafe { (*block).BlockState };
            // SAFETY: `op_lock` prevents concurrent associate; `lock` serializes dispatcher state.
            let obj = unsafe { (*block).Object };
            if state == WAIT_BLOCK_ACTIVE
                && obj == target_hdr.cast()
                && wcp_ref.wait_gen.load(Ordering::Acquire) == snap_gen
            {
                // SAFETY: `block` is active and linked on `target_hdr` under `lock`.
                unsafe { lock.unlink(block) };
                true
            } else {
                false
            }
        };
        let (dropped_iocp, dropped_target) = if unlinked {
            let mut guard = wcp_ref.state.lock();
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
        drop(unsafe { ObRef::<WaitCompletionPacket>::adopt_typed(wcp_ref.as_ptr()) });
        Ok(NtSuccess::SUCCESS)
    } else {
        Ok(NtSuccess::PENDING)
    }
}

// ---- Timer2 (`TIMER_TYPE`) ------------------------------------------------

/// Body of a `TIMER_TYPE` object: starts with `KTIMER2` -> `KTIMER` -> `DISPATCHER_HEADER`.
#[repr(C)]
pub(crate) struct UserTimer2 {
    timer: object::Opaque<KTIMER2>,
}

// SAFETY: `TIMER_TYPE` bodies are `UserTimer2` initialized before publication.
unsafe impl object::TypedBody for UserTimer2 {
    const TYPE: &'static object::ObjectType = &object::TIMER_TYPE;
}

crate::define_right!(UserTimer2 =>
    struct TimerModifyState = 0x0002;
);

// SAFETY: `UserTimer2`'s only field is `Opaque<KTIMER2>`, synchronized by
// `ke::timer` / `ke::timer2`, so `&UserTimer2` is sound across all live refs.
unsafe impl object::SafeBody for UserTimer2 {}

impl UserTimer2 {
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

/// `TIMER_TYPE`'s delete procedure: cancel the underlying `KTIMER2` and wait
/// out any in-flight expiry on another processor before `ob` frees the body.
///
/// # Safety
/// `body` is a `UserTimer2` with zero remaining references.
pub(crate) unsafe extern "C" fn timer2_deleted(body: *mut c_void) {
    // SAFETY: `UserTimer2` starts with `Timer2` -> `KTIMER` initialized with a
    // null callback (so `KeSetTimer2` passes no DPC), and refcount is 0 so
    // nothing can re-arm it.
    unsafe {
        crate::kcore::timer::cancel_and_settle(body.cast::<nk_ntabi::ke::KTIMER>());
    }
}

/// `NtCreateTimer2`: create a user-mode `TIMER_TYPE` object backed by `KTIMER2`.
pub(crate) fn create_timer2(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    reserved1: UserVa,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    attributes: u32,
    desired_access: u32,
) -> NtResult {
    reserved1.ignore("NtCreateTimer2 Reserved1 is unused per NT contract");
    let oa = object_attributes.capture_oa()?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TIMER_TYPE.generic_mapping_copy(),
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
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        desired_access,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(timer_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimer2`: arm a `TIMER_TYPE` object with `due_time` and `period`.
pub(crate) fn set_timer2(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due_time: UserIn<'_, i64>,
    period: UserIn<'_, i64>,
    parameters: UserVa,
) -> NtResult {
    parameters.ignore("NtSetTimer2 optional T2_SET_PARAMETERS is not used");
    let due = due_time.read()?;
    let per = period.read_opt()?.unwrap_or(0);
    // Validate `period` before calling `KeSetTimer2`, which bugchecks on
    // negative or out-of-range periods from trusted kernel callers.
    if nk_executive::timer::period_ms(per).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive; `per` was validated above.
    unsafe {
        let _ = timer2::set(held.timer.as_ptr(), due, per);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelTimer2`: cancel a `TIMER_TYPE` object.
pub(crate) fn cancel_timer2(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    parameters: UserVa,
) -> NtResult {
    parameters.ignore("NtCancelTimer2 optional T2_CANCEL_PARAMETERS is not used");
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive.
    unsafe {
        let _ = timer2::cancel(held.timer.as_ptr());
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateIRTimer(TimerHandle, Reserved, DesiredAccess)`: create an
/// interrupt-relative notification timer (imported by `winlogon.exe` and
/// the thread pool). As in Windows, which forwards it to `NtCreateTimer2`,
/// `Reserved` points to the timer's identifier (a null one is identifier 0,
/// which names no kind), and the caller must be allowed that kind.
pub(crate) fn create_ir_timer<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: UserOut<'s, Handle>,
    reserved: UserIn<'s, u32>,
    desired_access: u32,
) -> NtResult {
    let id = reserved.read_opt()?.unwrap_or(0);
    check_ir_timer_access(id, rq.is_kernel())?;
    create_timer(rq, timer_handle, desired_access, UserIn::null(rq), 0)
}

/// Windows' `ExpCheckIRTimerAccess`: whether the caller may make an IR
/// timer of identifier `id`. A user-mode caller needs the kind's service
/// SID in its token, or, for a kind without one, wake-timer access and an
/// instance the kind has. A kernel-mode caller naming a kind with a service
/// SID, or an instance the kind does not have, is a fast fail.
fn check_ir_timer_access(id: u32, kernel_mode: bool) -> Result<(), nk_ntabi::status::NtError> {
    let (kind, instance_ok) = nk_executive::timer::ir_timer(id)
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
        Some(text) => nk_security::sddl::parse_sid(text)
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
/// against [`nk_executive::timer::WAKE_TIMER_SDDL`].
fn may_set_wake_timers(token: &nk_security::token::Token) -> bool {
    let Ok(bytes) = nk_security::sddl::parse(nk_executive::timer::WAKE_TIMER_SDDL) else {
        return false;
    };
    let Some(descriptor) = nk_security::parse_relative(&bytes) else {
        return false;
    };
    let gm = object::TIMER_TYPE.generic_mapping_copy();
    let outcome = nk_security::access::access_check(&nk_security::access::Request {
        token,
        impersonation_level: (token.token_type == nk_security::token::TokenType::Impersonation)
            .then_some(token.impersonation_level),
        descriptor: &descriptor,
        desired: 1,
        previously_granted: 0,
        mapping: nk_security::access::GenericMapping {
            read: gm.GenericRead,
            write: gm.GenericWrite,
            execute: gm.GenericExecute,
            all: gm.GenericAll,
        },
        kernel_mode: false,
    });
    outcome.status == nk_security::access::Status::Success
}

/// `NtSetIRTimer`: arm or cancel an interrupt-relative timer (imported by
/// `winlogon.exe`).
pub(crate) fn set_ir_timer<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: Handle,
    due_time: UserIn<'s, i64>,
) -> NtResult {
    if due_time.is_null() {
        return cancel_timer(rq, timer_handle, UserOut::null(rq));
    }
    set_timer(
        rq,
        timer_handle,
        due_time,
        UserVa::NULL,
        UserVa::NULL,
        0,
        0,
        UserOut::null(rq),
    )
}

/// `NtCreateTimer`: create or open a `TIMER_TYPE` object (`NotificationTimer=0`
/// or `SynchronizationTimer=1`), optionally named in the object namespace.
pub(crate) fn create_timer(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    timer_type: u32,
) -> NtResult {
    if timer_type > 1 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            if oa.attributes() & OBJ_OPENLINK != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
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
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TIMER_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let start = crate::object::resolve_namespace_root(
        nk_ntabi::ob::Handle::from_raw(root),
        name.is_empty(),
        rq,
    )?;
    let t2_attrs = if timer_type == 0 {
        nk_executive::timer::NOTIFICATION
    } else {
        0
    };
    let leaf = (!name.is_empty()).then(|| crate::object::leaf(&name));
    let Some(obj) = UserTimer2::create(leaf, t2_attrs) else {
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
        crate::object::insert_named_typed(
            start.as_ref(),
            &name,
            obj,
            attributes & OBJ_PERMANENT != 0,
            attributes & OBJ_OPENIF != 0,
            rq,
        )?
    };
    drop(start);
    let (final_obj, granted, existed) = inserted.authorize_or_resolve(
        desired_access,
        rq,
        (attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    let pending = handle::PendingHandle::reserve_typed(
        &final_obj,
        granted,
        Attributes {
            inherit: (attributes & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(timer_handle)?;
    final_obj.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenTimer`: open an existing named `TIMER_TYPE` object.
pub(crate) fn open_timer(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let Some(oa) = object_attributes.capture_oa()? else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let Some(wide) = oa.into_name() else {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    };
    let (held, granted) = crate::object::open_by_name_typed::<UserTimer2>(
        nk_ntabi::ob::Handle::from_raw(root),
        &wide,
        oa_attrs,
        desired_access,
        rq,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes {
            inherit: oa_attrs & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(timer_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimer`: arm a `TIMER_TYPE` object (`period` in milliseconds).
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_timer(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due_time: UserIn<'_, i64>,
    timer_apc_routine: UserVa,
    timer_context: UserVa,
    _resume_timer: u8,
    period: i32,
    previous_state: UserOut<'_, u8>,
) -> NtResult {
    timer_context.ignore("NtSetTimer rejects non-null TimerApcRoutine; context is unused");
    if period < 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !timer_apc_routine.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let due = due_time.read()?;
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `UserTimer2` alive (`KTIMER` at offset 0, no DPC).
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
    previous_state.write_opt(u8::from(prev))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimerEx`: arm a `TIMER_TYPE` object via `TIMER_SET_COALESCABLE_TIMER_INFO`.
pub(crate) fn set_timer_ex<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: Handle,
    timer_set_information_class: u32,
    timer_set_information: UserInBuf<'s>,
    timer_set_information_length: u32,
) -> NtResult {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TimerSetCoalescableInfo {
        due_time: i64,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        wake_context: *mut c_void,
        period: u32,
        tolerable_delay: u32,
        previous_state: *mut u8,
    }
    crate::impl_from_bytes_struct!(TimerSetCoalescableInfo {
        due_time: i64,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        wake_context: *mut c_void,
        period: u32,
        tolerable_delay: u32,
        previous_state: *mut u8,
    });
    if timer_set_information_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    if (timer_set_information_length as usize) < size_of::<TimerSetCoalescableInfo>() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let info = timer_set_information.capture::<TimerSetCoalescableInfo>()?;
    let due = info.due_time;
    if !info.apc_routine.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    if info.period > i32::MAX as u32 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let period = info.period as i32;
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `UserTimer2` alive (`KTIMER` at offset 0, no DPC).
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
    let prev_field = crate::nested_out!(TimerSetCoalescableInfo, previous_state: *mut u8);
    info.nested_user_out(prev_field).write_opt(u8::from(prev))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelTimer`: cancel a `TIMER_TYPE` object and optionally report its prior state.
pub(crate) fn cancel_timer(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    current_state: UserOut<'_, u8>,
) -> NtResult {
    let held = handle::lookup::<UserTimer2, TimerModifyState>(timer_handle, rq)?;
    // SAFETY: `held` keeps the `KTIMER2` alive.
    let was_set = unsafe { timer2::cancel(held.timer.as_ptr()) };
    current_state.write_opt(u8::from(was_set))?;
    Ok(NtSuccess::SUCCESS)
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
                let attached = th_ref.bind_worker_factory(wf.clone());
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
            st.last_thread_creation_status = err_st;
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
    let Some(wf_ref) = (unsafe { (*thread).take_worker_factory_on_exit() }) else {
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

/// `NtCreateWorkerFactory`: create a `WORKER_FACTORY_TYPE` object bound to an
/// I/O completion port and target user process.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    iocp_handle: Handle,
    process_handle: Handle,
    start_routine: UserVa,
    start_param: UserVa,
    max_thread_count: u32,
    stack_reserve: usize,
    stack_commit: usize,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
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
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(wf_handle)?;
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
struct WorkerFactoryBasicInformation {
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

/// `NtQueryInformationWorkerFactory`: supports `WorkerFactoryBasicInformation` (7).
pub(crate) fn query_information_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    const WORKER_FACTORY_BASIC_INFORMATION: u32 = 7;
    let held = handle::lookup::<WorkerFactory, WfQueryInfo>(wf_handle, rq)?;
    if class != WORKER_FACTORY_BASIC_INFORMATION {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "WorkerFactoryBasicInformation fits in u32"
    )]
    let needed = size_of::<WorkerFactoryBasicInformation>() as u32;
    return_length.write_opt(needed)?;
    if length < needed {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let wf: &WorkerFactory = &held;
    let pid = wf.process.pid();
    let info = {
        let st = wf.state.lock();
        #[expect(clippy::cast_possible_truncation, reason = "64-bit target")]
        let (stack_reserve, stack_commit) = (wf.stack_reserve as usize, wf.stack_commit as usize);
        WorkerFactoryBasicInformation {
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
        }
    };
    information.write(info)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetInformationWorkerFactory`: configure worker factory parameters.
pub(crate) fn set_information_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    class: u32,
    information: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    const WF_TIMEOUT: u32 = 0;
    const WF_IDLE_TIMEOUT: u32 = 2;
    const WF_BINDING_COUNT: u32 = 3;
    const WF_THREAD_MINIMUM: u32 = 4;
    const WF_THREAD_MAXIMUM: u32 = 5;
    const WF_PAUSED: u32 = 6;
    const WF_ADJUST_THREAD_GOAL: u32 = 8;
    let held = handle::lookup::<WorkerFactory, WfSetInfo>(wf_handle, rq)?;
    match class {
        WF_TIMEOUT | WF_IDLE_TIMEOUT => {
            if length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<i64>()?;
            held.state.lock().timeout = v;
            Ok(NtSuccess::SUCCESS)
        }
        WF_THREAD_MINIMUM => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<u32>()?;
            held.state.lock().min_threads = v.min(MAX_WORKER_FACTORY_THREADS);
            ensure_workers(&held, v);
            Ok(NtSuccess::SUCCESS)
        }
        WF_THREAD_MAXIMUM => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<u32>()?;
            held.state.lock().max_threads = v.clamp(1, MAX_WORKER_FACTORY_THREADS);
            Ok(NtSuccess::SUCCESS)
        }
        WF_PAUSED => {
            if length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<u8>()?;
            held.state.lock().paused = v != 0;
            if v == 0 {
                maybe_spawn_worker_for_backlog(&held);
            }
            Ok(NtSuccess::SUCCESS)
        }
        WF_BINDING_COUNT => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<u32>()?;
            held.state.lock().binding_count = v;
            if v > 0 {
                ensure_workers(&held, 1);
            }
            Ok(NtSuccess::SUCCESS)
        }
        WF_ADJUST_THREAD_GOAL => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let v = information.read::<u32>()?;
            if v > 0 {
                ensure_workers(&held, v);
            }
            Ok(NtSuccess::SUCCESS)
        }
        // Known Windows 10 classes that are informational/soft hints (`RetryTimeout = 1`,
        // `ThreadSoftMaximum = 9`, `ThreadCpuSets = 10`, `LongRunning = 11`,
        // `SendFirstMessage = 12`, `Node = 13`, `AllowShutdown = 14`).
        1 | 9..=14 => Ok(NtSuccess::SUCCESS),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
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

/// `WORKER_FACTORY_DEFERRED_WORK`: optional ALPC message queued by
/// `ntdll!TpCallbackSendAlpcMessageOnCompletion` to be sent atomically as the
/// worker thread returns to [`NtWaitForWorkViaWorkerFactory`].
#[repr(C)]
#[derive(Clone, Copy)]
struct WorkerFactoryDeferredWork {
    alpc_send_message: *const nk_ntabi::alpc::PORT_MESSAGE,
    alpc_send_message_port: *mut c_void,
    alpc_send_message_flags: u32,
    flags: u32,
}

crate::impl_from_bytes_struct!(WorkerFactoryDeferredWork {
    alpc_send_message: *const nk_ntabi::alpc::PORT_MESSAGE,
    alpc_send_message_port: *mut c_void,
    alpc_send_message_flags: u32,
    flags: u32,
});

/// `NtWaitForWorkViaWorkerFactory`: block a worker thread until packets arrive
/// on the worker factory's I/O completion port, a release token is posted via
/// `NtReleaseWorkerFactoryWorker`, or shutdown/timeout occurs.
pub(crate) fn wait_for_work_via_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    mut mini_packets: UserOutBuf<'_>,
    count: u32,
    packets_returned: UserOut<'_, u32>,
    deferred_work: UserInBuf<'_>,
) -> NtResult {
    if count == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !deferred_work.is_null() {
        let dw = deferred_work.read::<WorkerFactoryDeferredWork>()?;
        // `WORKER_FACTORY_DEFERRED_WORK.Flags` bit 0 (`0x1`) indicates an
        // active deferred ALPC send; `ntdll!TppWorkerThread` reuses the struct
        // across iterations with stale pointers when `Flags == 0`.
        if (dw.flags & 1) != 0
            && !dw.alpc_send_message.is_null()
            && !dw.alpc_send_message_port.is_null()
        {
            // SAFETY: `dw.alpc_send_message` comes from the single captured
            // `WorkerFactoryDeferredWork` snapshot `dw` with `Flags & 1 != 0`.
            let send_msg = unsafe {
                crate::syscall::capture::UserInOut::new(dw.alpc_send_message.cast_mut(), rq)
            };
            crate::alpc::alpc_send_wait_receive_port(
                rq,
                Handle::from_raw(dw.alpc_send_message_port),
                dw.alpc_send_message_flags,
                send_msg,
                crate::syscall::capture::UserInOut::null(rq),
                crate::syscall::capture::UserMsgOut::null(rq),
                crate::syscall::capture::UserInOut::null(rq),
                crate::syscall::capture::UserInOut::null(rq),
                crate::syscall::capture::UserIn::null(rq),
            )
            .ok();
        }
    }
    let held = handle::lookup::<WorkerFactory, WfWait>(wf_handle, rq)?;
    let wf: &WorkerFactory = &held;
    let me = crate::kcore::thread::current_id();
    let capped = (count as usize).min(64);
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    let timeout = {
        let mut st = wf.state.lock();
        // A newly spawned worker reaching `NtWaitForWorkViaWorkerFactory` is
        // now running (even if it did not call `NtWorkerFactoryWorkerReady`
        // first or immediately dequeues a packet without sleeping).
        if let Some(member) = st.member_mut(me)
            && member.phase == WorkerPhase::Starting
        {
            member.phase = WorkerPhase::Active;
        }
        st.timeout
    };
    let deadline = (timeout != 0)
        .then(|| nk_kcore::wait::deadline(timeout, crate::kcore::time::system_time()));
    let objs = [
        wf.iocp.ready_event(),
        wf.wake.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    loop {
        let popped = wf.iocp.try_pop(&mut entries[..capped]);
        if popped > 0 {
            maybe_spawn_worker_for_backlog(&held);
            let src = FileIoCompletionInformation::as_bytes_slice(&entries[..popped]);
            mini_packets.copy_from_slice(src)?;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "popped is bounded by capped <= 64"
            )]
            packets_returned.write(popped as u32)?;
            return Ok(NtSuccess::SUCCESS);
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
                // `ntdll!TppWorkerThread` exits cleanly on `STATUS_ABANDONED_WAIT_0`
                // (0x80) and `STATUS_TIMEOUT` (0x102), whereas any unrecognized error
                // status causes it to loop and call `NtWaitForWorkViaWorkerFactory` again.
                return Ok(NtSuccess::ABANDONED_WAIT_0);
            }
            Step::Release { wake_more } => {
                if wake_more {
                    wf.signal_wake();
                }
                maybe_spawn_worker_for_backlog(&held);
                // `ntdll!TppWorkerThread` indexes `mini_packets[packets_returned - 1]`
                // unconditionally on `STATUS_SUCCESS` and treats `KeyContext == NULL`
                // as a worker-release wake to drain the user-mode pool queue.
                mini_packets.write(FileIoCompletionInformation::ZERO)?;
                packets_returned.write(1u32)?;
                return Ok(NtSuccess::SUCCESS);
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

        // Transition out of `Waiting` and re-check for work atomically under
        // `wf.state` so a packet or release arriving while `waiting_workers > 0`
        // can never be stranded when the last worker times out.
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
                // Re-check shutdown, release tokens, and IOCP depth under
                // `wf.state` before deciding to exit on timeout.
                !(st.shutdown || st.release_count > 0 || wf.iocp.depth() > 0)
            } else {
                st_wait == STATUS_ALERTED as u32 || st_wait == STATUS_USER_APC as u32
            }
        };
        if return_early {
            if st_wait == STATUS_ALERTED as u32 || st_wait == STATUS_USER_APC as u32 {
                maybe_spawn_worker_for_backlog(&held);
            }
            return NtSuccess::from_status(st_wait as NTSTATUS);
        }
    }
}

/// `NtShutdownWorkerFactory`: mark the worker factory shut down and wake any waiting workers.
pub(crate) fn shutdown_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    pending_worker_count: UserOut<'_, u32>,
) -> NtResult {
    let held = handle::lookup::<WorkerFactory, WfShutdown>(wf_handle, rq)?;
    held.state.lock().shutdown = true;
    held.signal_wake();
    pending_worker_count.write_opt(0u32)?;
    Ok(NtSuccess::SUCCESS)
}
