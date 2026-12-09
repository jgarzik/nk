//! System threads, as drivers create them.
//!
//! Every thread belongs to the System process (`process`), so the
//! process a driver names is not looked at.

#![allow(non_snake_case)]

pub(crate) mod cid;
pub(crate) mod create;
pub(crate) mod info;
pub(crate) mod job;
pub(crate) mod notify;
#[expect(
    clippy::module_inception,
    reason = "inner module retains pre-rename filename"
)]
pub(crate) mod process;
pub(crate) mod session;
pub(crate) mod silo;
pub(crate) mod sysdll;
pub(crate) mod user;
pub(crate) mod win32;

use crate::kcore::seh::{self, Guard, Unhandled};
use crate::kcore::thread;
use crate::object::{handle, object};
use crate::syscall::capture;
use core::ffi::c_void;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_object::handles::Attributes;

/// Register process, silo-context, job, and Win32k object-type procedures
/// with the object manager during early boot.
pub(crate) fn register_object_types() {
    use object::TypeProcedures;
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<process::Process>::new().register(TypeProcedures {
            delete: Some(process::deleted),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::SILO_CONTEXT_PAGED_TYPE.register_procedures(TypeProcedures {
            delete: Some(silo::context_deleted),
            own_front: silo::CONTEXT_RECORD,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::SILO_CONTEXT_NONPAGED_TYPE.register_procedures(TypeProcedures {
            delete: Some(silo::context_deleted),
            own_front: silo::CONTEXT_RECORD,
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<job::Job>::new().register(TypeProcedures {
            delete: Some(job::deleted),
            close: Some(job::closing),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::WINDOW_STATION_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::winsta::open),
            close: Some(win32::winsta::close),
            delete: Some(win32::winsta::delete),
            parse: Some(win32::winsta_parse),
            okay_to_close: Some(win32::winsta::okay_to_close),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::DESKTOP_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::desktop::open),
            close: Some(win32::desktop::close),
            delete: Some(win32::desktop::delete),
            okay_to_close: Some(win32::desktop::okay_to_close),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::COMPOSITION_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::composition::open),
            close: Some(win32::composition::close),
            delete: Some(win32::composition::delete),
            okay_to_close: Some(win32::composition::okay_to_close),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::RAW_INPUT_MANAGER_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::raw_input::open),
            close: Some(win32::raw_input::close),
            delete: Some(win32::raw_input::delete),
            okay_to_close: Some(win32::raw_input::okay_to_close),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::CORE_MESSAGING_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::core_messaging::open),
            close: Some(win32::core_messaging::close),
            delete: Some(win32::core_messaging::delete),
            okay_to_close: Some(win32::core_messaging::okay_to_close),
            ..Default::default()
        });
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::ACTIVATION_TYPE.register_procedures(TypeProcedures {
            open: Some(win32::activation::open),
            close: Some(win32::activation::close),
            delete: Some(win32::activation::delete),
            okay_to_close: Some(win32::activation::okay_to_close),
            ..Default::default()
        });
    }
    object::Kind::<session::SessionObject>::new().register_plain();
}

/// `KSTART_ROUTINE`.
pub(crate) type StartRoutine = unsafe extern "C" fn(*mut c_void);

/// What a new system thread is to run.
struct Start {
    routine: StartRoutine,
    context: usize,
}

/// Pending system-thread startup records indexed by slot number so
/// `system_thread` never casts an integer argument back into a raw pointer.
static PENDING_STARTS: crate::kcore::SpinLock<alloc::vec::Vec<Option<Start>>> =
    crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, alloc::vec::Vec::new());

fn store_start(start: Start) -> Result<usize, NTSTATUS> {
    let mut slots = PENDING_STARTS.lock();
    if let Some(idx) = slots.iter().position(Option::is_none) {
        slots[idx] = Some(start);
        return Ok(idx);
    }
    if slots.try_reserve(1).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let idx = slots.len();
    slots.push(Some(start));
    Ok(idx)
}

fn take_start(slot: usize) -> Option<Start> {
    let mut slots = PENDING_STARTS.lock();
    let val = slots.get_mut(slot).and_then(Option::take);
    if slots.iter().all(Option::is_none) {
        slots.clear();
        slots.shrink_to_fit();
    }
    val
}

fn system_thread(slot: usize) {
    let Start { routine, context } =
        take_start(slot).expect("system_thread started without pending Start slot");
    // SAFETY: the routine the driver gave, at PASSIVE_LEVEL in a thread
    // of its own, with the context it gave. It is the thread's first
    // driver frame: an exception it lets out is unhandled.
    unsafe {
        seh::call(
            routine as *const () as usize,
            [context, 0, 0, 0],
            &Guard::Base(Unhandled::SystemThread),
        )
    };
    // A routine that returns has ended its thread.
}

/// [`NtTerminateThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminatethread):
/// terminate the calling thread (`thread_handle` null or `-2`) or request
/// termination of another thread referenced by `thread_handle` (`THREAD_TERMINATE`).
pub(crate) fn terminate_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    if thread_handle.is_null() || thread_handle == nk_ntabi::ob::Handle::CURRENT_THREAD {
        // Defer actual exit to the syscall/trap boundary in every mode so Rust
        // service/Zw frames, active `KeUserModeCallback` frames, and any live
        // NK guards unwind cleanly.
        thread::CurrentThread::current().request_terminate(exit_status);
        return Ok(NtSuccess::SUCCESS);
    }
    let target = handle::lookup::<thread::Thread, thread::ThreadTerminate>(thread_handle, rq)?;
    target.request_terminate(exit_status);
    Ok(NtSuccess::SUCCESS)
}

/// Create a system thread and optionally write its handle and `CLIENT_ID`.
///
/// # Safety
/// `thread_handle`, `object_attributes`, `client_id` are null or valid kernel
/// pointers; `start_routine` may be called with `start_context` in a new thread.
pub(crate) unsafe fn create_system_thread_raw(
    thread_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: *mut c_void,
    client_id: *mut c_void,
    start_routine: Option<StartRoutine>,
    start_context: *mut c_void,
) -> NTSTATUS {
    let Some(routine) = start_routine else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `create_system_thread_raw` is kernel-mode.
    let rq = unsafe { capture::Requestor::kernel() };
    let oa_attrs = if !object_attributes.is_null() {
        // SAFETY: caller guarantees non-null `object_attributes` points to a kernel `OBJECT_ATTRIBUTES`.
        unsafe { (*object_attributes.cast::<OBJECT_ATTRIBUTES>()).Attributes }
    } else {
        0
    };
    let target_proc = if !process_handle.is_null() {
        match handle::lookup::<process::Process, handle::NoAccess>(
            nk_ntabi::ob::Handle::from_raw(process_handle),
            &rq,
        ) {
            Ok(p) => Some(p.into_inner()),
            Err(st) => return st,
        }
    } else {
        None
    };
    let kernel_handle = if target_proc.is_none() {
        true
    } else {
        handle::is_kernel_handle_open(&rq, oa_attrs)
    };
    let setup = |th: &object::ObRef<thread::Thread>| {
        let proc_pid = if let Some(ref p) = target_proc {
            // SAFETY: `th` is an unstarted thread; assign it to `p` before scheduling.
            unsafe { thread::assign_process(th, p) };
            // System threads inside a user process (e.g. `win32k` RIT/MIT
            // in `csrss.exe`) still carry `MISC_FLAG_SYSTEM_THREAD`.
            th.atomic_u32(nk_ntabi::thread::field::MISC_FLAGS).fetch_or(
                nk_ntabi::thread::MISC_FLAG_SYSTEM_THREAD,
                core::sync::atomic::Ordering::AcqRel,
            );
            p.pid()
        } else {
            // SAFETY: `process::system()` is the forever-live System `EPROCESS`.
            unsafe { &*process::system() }.pid()
        };
        if !client_id.is_null() {
            let cid = client_id.cast::<CLIENT_ID>();
            let cid_val = CLIENT_ID {
                UniqueProcess: nk_ntabi::ob::Handle::from_u64(proc_pid),
                UniqueThread: nk_ntabi::ob::Handle::from_usize(process::thread_tid(th)),
            };
            // SAFETY: caller guarantees non-null `client_id` is a valid writable kernel pointer.
            unsafe { cid.write_unaligned(cid_val) };
        }
        if thread_handle.is_null() {
            return STATUS_SUCCESS;
        }
        let open_res = th.open_handle_with_reason(
            desired_access,
            nk_object::handles::Attributes {
                inherit: (oa_attrs & 0x2) != 0,
                protect_from_close: false,
            },
            kernel_handle,
            0,
        );
        match open_res {
            Ok(handle) => {
                // SAFETY: caller guarantees non-null `thread_handle` is writable.
                unsafe { thread_handle.write_unaligned(handle as *mut c_void) };
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    };
    // SAFETY: caller guarantees `routine` may be called with `start_context` in a new thread.
    unsafe { create_system_thread(routine, start_context, setup) }
}

/// [`PsCreateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread).
/// The handle is a kernel handle whatever the object attributes say:
/// there is no other kind, and it is granted the access asked for.
/// Attributes, process and client id are not looked at.
///
/// # Safety
/// `thread_handle` points to room for a handle; `start_routine` may be
/// called with `start_context` in a new thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::create_system_thread_raw` or `create_system_thread`"
)]
pub(crate) unsafe extern "C" fn PsCreateSystemThread(
    thread_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: *mut c_void,
    client_id: *mut c_void,
    start_routine: Option<StartRoutine>,
    start_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller upholds `thread_handle`, `object_attributes`, and `start_routine` contracts.
    unsafe {
        create_system_thread_raw(
            thread_handle,
            desired_access,
            object_attributes,
            process_handle,
            client_id,
            start_routine,
            start_context,
        )
    }
}

/// [`PsCreateSystemThreadEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread):
/// extended variant of [`PsCreateSystemThread`] (`vmbus.sys`). Optional
/// `_attribute_list`, `_create_flags`, and `_silo` (NK runs only the host silo)
/// are ignored; delegates directly to [`create_system_thread_raw`].
///
/// # Safety
/// Same safety contract as [`PsCreateSystemThread`].
pub(crate) unsafe extern "C" fn PsCreateSystemThreadEx(
    thread_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: *mut c_void,
    client_id: *mut c_void,
    start_routine: Option<StartRoutine>,
    start_context: *mut c_void,
    _attribute_list: *mut c_void,
    _create_flags: u32,
    _silo: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        create_system_thread_raw(
            thread_handle,
            desired_access,
            object_attributes,
            process_handle,
            client_id,
            start_routine,
            start_context,
        )
    }
}

/// Create a system thread that runs `routine(context)`. `announce` is
/// given the thread object, to make the creator's handle to it and hand
/// the handle over, and says whether it could. The thread is started
/// after that, as Windows readies a new thread last: it finds its
/// handle where its creator wanted it, and a thread that could not be
/// given one never runs, so a failure is reported only for work that
/// was not done.
///
/// # Safety
/// `routine` may be called with `context` in a new thread.
pub(crate) unsafe fn create_system_thread(
    routine: StartRoutine,
    context: *mut c_void,
    announce: impl FnOnce(&object::ObRef<thread::Thread>) -> NTSTATUS,
) -> NTSTATUS {
    let Ok(slot) = store_start(Start {
        routine,
        context: context.addr(),
    }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let created = thread::create_unstarted(
        system_thread,
        slot,
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    );
    let Ok(new) = created else {
        let _ = take_start(slot);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let status = announce(&new);
    if nt_success(status) {
        thread::Thread::begin(&new);
    } else {
        new.discard();
        let _ = take_start(slot);
    }
    drop(new);
    status
}

/// [`PsTerminateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-psterminatesystemthread):
/// end the calling thread.
///
/// # Safety
/// Caller must run at `PASSIVE_LEVEL` in a system thread with no live NK locks
/// or Rust RAII guards on the stack (this call never returns).
pub(crate) unsafe extern "C" fn PsTerminateSystemThread(exit_status: NTSTATUS) -> NTSTATUS {
    thread::CurrentThread::current().set_exit_status(exit_status);
    // SAFETY: WDK contract requires drivers calling `PsTerminateSystemThread`
    // to have released all locks and kernel resources at `PASSIVE_LEVEL`.
    unsafe { thread::exit() }
}

/// Access check for opening a process or thread handle, honoring
/// `SeDebugPrivilege` as Windows `PsOpenProcess` / `PsOpenThread` /
/// `AlpcpOpenSenderProcess` do.
pub(crate) fn check_process_or_thread_access<T>(
    obj: &object::ObRef<T>,
    desired_access: u32,
    rq: &capture::Requestor<'_>,
) -> Result<u32, NTSTATUS> {
    match obj.check_access(desired_access, rq.mode(), false) {
        Ok(g) => Ok(g),
        Err(STATUS_ACCESS_DENIED) => {
            if rq.has_privilege(nk_security::token::SE_DEBUG_PRIVILEGE) {
                Ok(obj.object_type().resolve_access(desired_access))
            } else {
                Err(STATUS_ACCESS_DENIED)
            }
        }
        Err(st) => Err(st),
    }
}

/// [`NtOpenProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenprocess):
/// open a handle to an existing process identified by `client_id`.
pub(crate) fn open_process(
    rq: &capture::Requestor<'_>,
    process_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: capture::UserIn<'_, OBJECT_ATTRIBUTES>,
    client_id: capture::UserIn<'_, CLIENT_ID>,
) -> NtResult {
    use nk_ntabi::ob::OBJ_INHERIT;
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let has_name = oa.name().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_MIX));
    }
    if has_name || client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cid = client_id.read()?;
    let pid = cid.UniqueProcess.as_u64();
    let tid = cid.UniqueThread.as_u64();
    let target = if tid != 0 {
        let th = cid::lookup_thread(tid)?;
        let th_pid = process::thread_pid(&th) as u64;
        if pid != 0 && th_pid != pid {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
        }
        let p = process::thread_process(&th);
        // SAFETY: `th` holds a reference to a live `ETHREAD`, whose process stays
        // live at least as long as the thread.
        unsafe { object::ObRef::new_typed(p) }
    } else {
        cid::lookup_process(pid)?
    };
    let granted = check_process_or_thread_access(&target, desired_access, rq)?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa.attributes());
    let pending = handle::PendingHandle::reserve_typed(
        &target,
        granted,
        Attributes {
            inherit: (oa.attributes() & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(process_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtOpenThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenthread):
/// open a handle to an existing thread identified by `client_id`.
pub(crate) fn open_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: capture::UserIn<'_, OBJECT_ATTRIBUTES>,
    client_id: capture::UserIn<'_, CLIENT_ID>,
) -> NtResult {
    use nk_ntabi::ob::OBJ_INHERIT;
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let has_name = oa.name().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_MIX));
    }
    if has_name || client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cid = client_id.read()?;
    let pid = cid.UniqueProcess.as_u64();
    let tid = cid.UniqueThread.as_u64();
    let target = cid::lookup_thread(tid)?;
    if pid != 0 {
        let th_pid = process::thread_pid(&target) as u64;
        if th_pid != pid {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
        }
    }
    let granted = check_process_or_thread_access(&target, desired_access, rq)?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa.attributes());
    let pending = handle::PendingHandle::reserve_typed(
        &target,
        granted,
        Attributes {
            inherit: (oa.attributes() & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(thread_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`ZwClose`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwclose).
pub(crate) fn close(rq: &capture::Requestor<'_>, handle: nk_ntabi::ob::Handle) -> NtResult {
    NtSuccess::from_status(handle::close_for(handle.as_u64(), rq))
}

/// `ZwAlertThread` (`ntifs.h`):
/// alert the thread a handle names.
pub(crate) fn alert_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
) -> NtResult {
    let thread = handle::lookup::<thread::Thread, thread::ThreadAlert>(thread_handle, rq)?;
    // SAFETY: a thread, referenced by the look-up until the alert is made.
    unsafe { crate::kcore::wait::alert(thread.as_ptr(), rq.mode()) };
    Ok(NtSuccess::SUCCESS)
}

/// Run `set` on the thread `thread_handle` names, referenced meanwhile,
/// or say why the handle gave no thread.
fn with_thread<R: handle::Right<thread::Thread>>(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    set: impl FnOnce(&thread::Thread) -> NTSTATUS,
) -> NtResult {
    let body = handle::lookup::<thread::Thread, R>(thread_handle, rq)?;
    NtSuccess::from_status(set(&body))
}

pub(crate) fn set_information_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: capture::UserInBuf<'_>,
    length: u32,
) -> NtResult {
    use nk_process::info::{self, ThreadSet};
    let Some(tset) = ThreadSet::from_raw(class) else {
        return if !info::can_be_set(class) {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS))
        } else {
            Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
        };
    };
    match tset {
        ThreadSet::Priority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let priority = information.read::<i32>()?;
            if !info::priority_allowed(priority) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if priority >= 16 {
                rq.require_privilege(nk_security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            let prio_u8 =
                u8::try_from(priority).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                thread.set_priority(prio_u8);
                STATUS_SUCCESS
            })
        }
        ThreadSet::BasePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let increment = information.read::<i32>()?;
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                if !info::base_increment_allowed(increment) {
                    return STATUS_INVALID_PARAMETER;
                }
                thread.set_base_priority(increment);
                STATUS_SUCCESS
            })
        }
        ThreadSet::ImpersonationToken => {
            if length as usize != size_of::<*mut c_void>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let token = information.read::<nk_ntabi::ob::Handle>()?;
            with_thread::<thread::ThreadSetThreadToken>(rq, thread_handle, |thread| {
                crate::security::impersonate::set_thread_impersonation_token(rq, thread, token)
            })
        }
        ThreadSet::HideFromDebugger => {
            if length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                thread.set_hide_from_debugger(true);
                STATUS_SUCCESS
            })
        }
        ThreadSet::ZeroTlsCell => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let slot = information.read::<u32>()?;
            if !nk_process::tls::valid_zero_tls_slot(slot) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |target| {
                let proc_ptr = target
                    .atomic_ptr(nk_ntabi::thread::field::PROCESS)
                    .load(core::sync::atomic::Ordering::Acquire)
                    .cast::<process::Process>();
                if proc_ptr.is_null() {
                    return STATUS_SUCCESS;
                }
                // SAFETY: `proc_ptr` is the owning `Process` of the live `target` thread (`SafeBody`).
                let proc = unsafe { &*proc_ptr };
                let pid = proc.pid();
                let threads = cid::snapshot_process_threads(pid);
                let run_zero = |att: &process::Attached<'_>| {
                    let tls_off = core::mem::offset_of!(nk_ntabi::user::TEB, TlsSlots);
                    let exp_off = core::mem::offset_of!(nk_ntabi::user::TEB, TlsExpansionSlots);
                    for th_ref in &threads {
                        let state = th_ref.state();
                        let teb_va = crate::rt::usize_from_u64(
                            th_ref
                                .atomic_u64(nk_ntabi::thread::field::TEB)
                                .load(core::sync::atomic::Ordering::Acquire),
                        );
                        if state == nk_ntabi::thread::state::TERMINATED || teb_va == 0 {
                            continue;
                        }
                        let user = capture::UserHalf::attached(att);
                        let exp_base = if slot >= nk_process::tls::TLS_MINIMUM_AVAILABLE {
                            teb_va
                                .checked_add(exp_off)
                                .and_then(|va| user.user_in::<usize>(va).read().ok())
                        } else {
                            None
                        };
                        if let Some(cell_va) =
                            nk_process::tls::zero_tls_cell_va(slot, teb_va, tls_off, exp_base)
                        {
                            user.user_out::<u64>(cell_va).write(0u64).ok();
                        }
                    }
                };
                process::with_attached_process(proc, run_zero);
                STATUS_SUCCESS
            })
        }
        ThreadSet::IdealProcessor => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let cpu = information.read::<u32>()?;
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                let topo = crate::kcore::smp::topology();
                let ga = thread.affinity();
                let max_in_group = u32::from(topo.group_size(ga.group));
                if cpu == 64 {
                    return STATUS_SUCCESS;
                }
                let Ok(num) = u8::try_from(cpu) else {
                    return STATUS_INVALID_PARAMETER;
                };
                if cpu >= max_in_group || (ga.mask & (1u64 << num)) == 0 {
                    return STATUS_INVALID_PARAMETER;
                }
                let flat = topo.index_from_number(ga.group, num, 0);
                if flat == nk_kcore::topology::INVALID_INDEX
                    || !crate::kcore::smp::is_online(flat as usize)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                let _ = thread.set_ideal_processor(flat);
                STATUS_SUCCESS
            })
        }
        ThreadSet::GroupInformation => {
            if length as usize != size_of::<nk_ntabi::interrupt::GROUP_AFFINITY>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let ga = information.read::<nk_ntabi::interrupt::GROUP_AFFINITY>()?;
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                match thread.set_group_affinity(ga) {
                    Ok(()) => STATUS_SUCCESS,
                    Err(st) => st,
                }
            })
        }
        ThreadSet::IdealProcessorEx => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let raw = information.read::<[u8; 4]>()?;
            let group = u16::from_le_bytes([raw[0], raw[1]]);
            let cpu = raw[2];
            let reserved = raw[3];
            let flat = crate::kcore::smp::topology().index_from_number(group, cpu, reserved);
            if flat == nk_kcore::topology::INVALID_INDEX
                || !crate::kcore::smp::is_online(flat as usize)
            {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                let ga = thread.affinity();
                if group != ga.group || cpu >= 64 || (ga.mask & (1u64 << cpu)) == 0 {
                    return STATUS_INVALID_PARAMETER;
                }
                let _ = thread.set_ideal_processor(flat);
                STATUS_SUCCESS
            })
        }
        ThreadSet::NameInformation => {
            if length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let name = information.capture_unicode_string()?;
            if name.len() > 4096 {
                return Err(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG));
            }
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                thread.set_name(name);
                STATUS_SUCCESS
            })
        }
    }
}

#[cfg(feature = "selftest")]
/// What `ZwSetInformationThread` does to a thread's priorities and
/// what it refuses, the thread being another one that waits. Returns
/// the calls made.
pub(crate) fn thread_information_test() -> Result<u32, &'static str> {
    use crate::kcore::wait;
    use core::sync::atomic::{AtomicBool, Ordering};
    use nk_ntabi::thread::{BASE_PRIORITY, PRIORITY, SATURATION};
    static DONE: AtomicBool = AtomicBool::new(false);
    fn idles(_: usize) {
        while !DONE.load(Ordering::Acquire) {
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
    }
    DONE.store(false, Ordering::Release);
    let other = thread::create_referenced(idles, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)
        .map_err(|_| "no memory for a thread")?;
    // SAFETY: a thread this test holds a reference to until the end.
    let Ok(opened) = (unsafe { handle::open(other.cast(), 0x001F_FFFF) }) else {
        DONE.store(true, Ordering::Release);
        // SAFETY: the reference taken above.
        unsafe { object::dereference(other.cast()) };
        return Err("no memory for a handle");
    };
    let opened = nk_ntabi::ob::Handle::from_u64(opened);
    let set = |to: nk_ntabi::ob::Handle, class: u32, value: i32, length: u32| {
        // SAFETY: the value is a local of four bytes; no call reads
        // more.
        unsafe {
            crate::syscall::zw::ZwSetInformationThread(to, class, (&raw const value).cast(), length)
        }
    };
    // SAFETY: the referenced thread.
    let priority = |new: i32| unsafe { thread::KeSetPriorityThread(other.cast(), new) };
    let kept = || {
        let prio_slot = thread::object_field!(other, PRIORITY, u8);
        // SAFETY: `other` is kept alive by our reference; read its `PRIORITY` byte.
        let prio = unsafe { prio_slot.read() };
        let base_slot = thread::object_field!(other, BASE_PRIORITY, u8);
        // SAFETY: `other` is kept alive by our reference; read its `BASE_PRIORITY` byte.
        let base = unsafe { base_slot.read() };
        let sat_slot = thread::object_field!(other, SATURATION, i8);
        // SAFETY: `other` is kept alive by our reference; read its `SATURATION` byte.
        let sat = unsafe { sat_slot.read() };
        (prio, base, sat)
    };
    use nk_process::info::{THREAD_BASE_PRIORITY as BASE, THREAD_PRIORITY as SET};
    let normal = i32::from(thread::NORMAL_PRIORITY);
    // The priority, set through the handle, is what KeSetPriorityThread
    // then finds; the base priority is not touched by either.
    let through_handle = (
        priority(normal + 1),
        set(opened, SET, normal + 2, 4),
        priority(normal + 1),
        kept(),
    );
    // Refused, in the order Windows refuses: a bad priority before a
    // bad handle, a bad length before both.
    let refused = [
        set(opened, SET, 0, 4),
        set(opened, SET, 32, 4),
        set(opened, SET, normal, 2),
        set(nk_ntabi::ob::Handle::NULL, SET, 0, 4),
        set(nk_ntabi::ob::Handle::NULL, SET, normal, 2),
        set(nk_ntabi::ob::Handle::NULL, SET, normal, 4),
        set(nk_ntabi::ob::Handle::NULL, BASE, 3, 4),
        set(opened, BASE, 3, 4),
        set(opened, BASE, 1, 8),
        set(opened, 0x7FFF, normal, 4),
        set(opened, 6, normal, 4),
        set(opened, 4, normal, 4),
        set(nk_ntabi::ob::Handle::CURRENT_PROCESS, SET, normal, 4),
    ];
    let untouched = kept();
    // One step up: the base is 9 and the priority, which was set one
    // above the old base, stays one above the new.
    let stepped = (set(opened, BASE, 1, 4), kept(), priority(normal));
    // Back to no step from under the base: counted from the base.
    let back = (set(opened, BASE, 0, 4), kept());
    // The time-critical and idle steps pin the thread.
    let pinned = (
        set(opened, BASE, 16, 4),
        kept(),
        set(opened, BASE, -16, 4),
        kept(),
        set(opened, BASE, 0, 4),
        kept(),
    );
    DONE.store(true, Ordering::Release);
    // SAFETY: `other` is a live referenced thread dispatcher object; wait for its exit.
    unsafe { wait::wait(Some(other.cast()), None) };
    // SAFETY: release the reference returned by `create_referenced`.
    unsafe { object::dereference(other.cast()) };
    handle::close(opened.as_u64());
    let n = thread::NORMAL_PRIORITY;
    if through_handle != (normal, STATUS_SUCCESS, normal + 2, (n + 1, n, 0)) {
        return Err("a priority set through a handle is not the thread's priority");
    }
    let expected = [
        STATUS_INVALID_PARAMETER,
        STATUS_INVALID_PARAMETER,
        STATUS_INFO_LENGTH_MISMATCH,
        STATUS_INVALID_PARAMETER,
        STATUS_INFO_LENGTH_MISMATCH,
        STATUS_INVALID_HANDLE,
        STATUS_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER,
        STATUS_INFO_LENGTH_MISMATCH,
        STATUS_INVALID_INFO_CLASS,
        STATUS_INVALID_INFO_CLASS,
        STATUS_NOT_IMPLEMENTED,
        STATUS_OBJECT_TYPE_MISMATCH,
    ];
    if refused != expected || untouched != (n + 1, n, 0) {
        return Err("a call that sets nothing did not fail as it fails on Windows");
    }
    if stepped != (STATUS_SUCCESS, (n + 2, n + 1, 0), normal + 2) {
        return Err("a step of the base priority did not move the base and the priority by one");
    }
    if back != (STATUS_SUCCESS, (n, n, 0)) {
        return Err("a base priority set back did not bring the thread back to it");
    }
    let (high, low) = ((15, 15, 1), (1, 1, -1));
    if pinned
        != (
            STATUS_SUCCESS,
            high,
            STATUS_SUCCESS,
            low,
            STATUS_SUCCESS,
            (n, n, 0),
        )
    {
        return Err("the time-critical and idle steps did not pin the thread at 15 and 1");
    }
    Ok(27)
}

/// `ETHREAD.CrossThreadFlags` of `thread`, changed by atomic operations
/// only, as Windows changes them.
fn cross_thread_flags(thread: &thread::Thread) -> &core::sync::atomic::AtomicU32 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; aligned 32-bit field.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(thread::object_field!(
            core::ptr::from_ref(thread).cast_mut(),
            nk_ntabi::thread::CROSS_THREAD_FLAGS,
        ))
    }
}

/// Whether `thread` has `HARD_ERRORS_ARE_DISABLED` set.
pub(crate) fn thread_hard_errors_disabled(thread: &thread::Thread) -> bool {
    use core::sync::atomic::Ordering;
    cross_thread_flags(thread).load(Ordering::Relaxed) & nk_ntabi::thread::HARD_ERRORS_ARE_DISABLED
        != 0
}

/// Set or clear `HARD_ERRORS_ARE_DISABLED` on `thread`.
pub(crate) fn set_thread_hard_errors_disabled(thread: &thread::Thread, disabled: bool) {
    use core::sync::atomic::Ordering;
    use nk_ntabi::thread::HARD_ERRORS_ARE_DISABLED;
    let flags = cross_thread_flags(thread);
    if disabled {
        flags.fetch_or(HARD_ERRORS_ARE_DISABLED, Ordering::Relaxed);
    } else {
        flags.fetch_and(!HARD_ERRORS_ARE_DISABLED, Ordering::Relaxed);
    }
}

/// Set whether the current thread's hard errors are enabled, returning the prior setting.
pub(crate) fn set_thread_hard_error_mode(enable: bool) -> bool {
    let current = thread::CurrentThread::current();
    let was = !thread_hard_errors_disabled(&current);
    set_thread_hard_errors_disabled(&current, !enable);
    was
}

/// `PsGetThreadHardErrorsAreDisabled` (`ntifs.h`): whether `thread`
/// asked for no hard-error message.
///
/// # Safety
/// `thread` is a live thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::thread_hard_errors_disabled`"
)]
pub(crate) unsafe extern "C" fn PsGetThreadHardErrorsAreDisabled(
    thread: *mut thread::Thread,
) -> u8 {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    u8::from(thread_hard_errors_disabled(unsafe { &*thread }))
}

/// `PsSetThreadHardErrorsAreDisabled` (`ntifs.h`): set or clear the
/// flag `PsGetThreadHardErrorsAreDisabled` reads.
///
/// # Safety
/// `thread` is a live thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::set_thread_hard_errors_disabled`"
)]
pub(crate) unsafe extern "C" fn PsSetThreadHardErrorsAreDisabled(
    thread: *mut thread::Thread,
    disabled: u8,
) {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    set_thread_hard_errors_disabled(unsafe { &*thread }, disabled != 0);
}

/// [`IoSetThreadHardErrorMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetthreadharderrormode):
/// whether the calling thread's hard errors are shown from now on;
/// returns whether they were. NK shows none in any case: the flag is
/// kept for whoever reads it.
#[deprecated(
    note = "NT export shim; interior code must call `process::set_thread_hard_error_mode`"
)]
pub(crate) extern "C" fn IoSetThreadHardErrorMode(enable: u8) -> u8 {
    u8::from(set_thread_hard_error_mode(enable != 0))
}

/// `PsGetHostSilo` (`ntddk.h`): the host silo, which NK's silo routines
/// name by null (`silo`).
pub(crate) extern "C" fn PsGetHostSilo() -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsQueryProcessAttributesByToken`: report whether a token belongs to a
/// packaged or AppContainer process. NK runs no UWP/AppContainer processes, so
/// both optional outputs are cleared to `FALSE` (`0`).
///
/// # Safety
/// `is_packaged` and `is_app_container` are null or writable `BOOLEAN` pointers.
pub(crate) unsafe extern "C" fn PsQueryProcessAttributesByToken(
    _token: *mut c_void,
    is_packaged: *mut u8,
    is_app_container: *mut u8,
) -> nk_ntabi::status::NTSTATUS {
    if !is_packaged.is_null() {
        // SAFETY: caller guarantees non-null `is_packaged` is a writable `BOOLEAN` pointer.
        unsafe { is_packaged.write(0) };
    }
    if !is_app_container.is_null() {
        // SAFETY: caller guarantees non-null `is_app_container` is a writable `BOOLEAN` pointer.
        unsafe { is_app_container.write(0) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `PsGetEffectiveContainerId`: return the 16-byte container GUID for a thread.
/// NK runs in the host silo with no containers, so this writes `GUID_NULL`.
///
/// # Safety
/// `container_id` must be non-null and writable for 16 bytes.
pub(crate) unsafe extern "C" fn PsGetEffectiveContainerId(
    _flags: u32,
    _thread: *mut thread::Thread,
    container_id: *mut [u8; 16],
) -> nk_ntabi::status::NTSTATUS {
    if container_id.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `container_id` is writable for 16 bytes.
    unsafe { container_id.write_unaligned([0u8; 16]) };
    nk_ntabi::status::STATUS_SUCCESS
}
