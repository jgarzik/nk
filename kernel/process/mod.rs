//! System threads, as drivers create them.
//!
//! Every thread belongs to the System process (`process`), so the
//! process a driver names is not looked at.

#![allow(non_snake_case)]

pub(crate) mod cid;
pub(crate) mod create;
pub(crate) mod debug;
pub(crate) mod exports;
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
pub(crate) mod syscalls;
pub(crate) mod sysdll;
pub(crate) mod user;
pub(crate) mod win32;

use crate::kcore::seh::{self, Guard, Unhandled};
use crate::kcore::thread;
use crate::lib::object::handles::Attributes;
use crate::object::{handle, object};
use crate::syscall::capture;
use core::ffi::c_void;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;

/// Register process, silo-context, job, and Win32k object-type procedures
/// with the object manager during early boot.
pub(crate) fn register_object_types() {
    debug::register_object_type();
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
            own_front: win32::WIN32_OBJECT_FRONT,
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
            own_front: win32::WIN32_OBJECT_FRONT,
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
            own_front: win32::WIN32_OBJECT_FRONT,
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
            own_front: win32::WIN32_OBJECT_FRONT,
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
            own_front: win32::WIN32_OBJECT_FRONT,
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
            own_front: win32::WIN32_OBJECT_FRONT,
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

fn store_start(start: Start) -> Result<usize, NtError> {
    let mut slots = PENDING_STARTS.lock();
    if let Some(idx) = slots.iter().position(Option::is_none) {
        slots[idx] = Some(start);
        return Ok(idx);
    }
    if slots.try_reserve(1).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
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
/// Internal helper shared by [`PsCreateSystemThread`], [`PsCreateSystemThreadEx`],
/// and kernel-internal system-thread creation (`rq: None` requires null `process_handle`).
///
/// # Safety
/// `thread_handle`, `object_attributes`, `client_id` are null or valid kernel
/// pointers; `start_routine` may be called with `start_context` in a new thread.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn create_system_thread_raw(
    rq: Option<&capture::Requestor<'_>>,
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
    let oa_attrs = if !object_attributes.is_null() {
        // SAFETY: caller guarantees non-null `object_attributes` points to a kernel `OBJECT_ATTRIBUTES`.
        unsafe { (*object_attributes.cast::<OBJECT_ATTRIBUTES>()).Attributes }
    } else {
        0
    };
    let target_proc = if !process_handle.is_null() {
        let Some(rq) = rq else {
            return STATUS_INVALID_PARAMETER;
        };
        match handle::lookup::<process::Process, handle::NoAccess>(
            nk_ntabi::ob::Handle::from_raw(process_handle),
            rq,
        ) {
            Ok(p) => Some(p.into_inner()),
            Err(st) => return st.as_raw(),
        }
    } else {
        None
    };
    let kernel_handle = if target_proc.is_none() {
        true
    } else {
        rq.is_none_or(|r| handle::is_kernel_handle_open(r, oa_attrs))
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
            crate::lib::object::handles::Attributes::inheritable((oa_attrs & 0x2) != 0),
            kernel_handle,
            0,
        );
        match open_res {
            Ok(handle) => {
                // SAFETY: caller guarantees non-null `thread_handle` is writable.
                unsafe { thread_handle.write_unaligned(handle as *mut c_void) };
                STATUS_SUCCESS
            }
            Err(status) => status.as_raw(),
        }
    };
    // SAFETY: caller guarantees `routine` may be called with `start_context` in a new thread.
    unsafe { create_system_thread(routine, start_context, setup) }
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

/// Access check for opening a process or thread handle, honoring
/// `SeDebugPrivilege` as Windows `PsOpenProcess` / `PsOpenThread` /
/// `AlpcpOpenSenderProcess` do.
pub(crate) fn check_process_or_thread_access<T>(
    obj: &object::ObRef<T>,
    desired_access: u32,
    rq: &capture::Requestor<'_>,
) -> Result<u32, NtError> {
    match obj.check_access(desired_access, rq.mode(), false) {
        Ok(g) => Ok(g),
        Err(e) if e == nk_ntabi::nt_err!(STATUS_ACCESS_DENIED) => {
            if rq.has_privilege(crate::lib::security::token::SE_DEBUG_PRIVILEGE) {
                Ok(obj.object_type().resolve_access(desired_access))
            } else {
                Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED))
            }
        }
        Err(st) => Err(st),
    }
}

/// Core implementation of `NtOpenProcess` after parameter capture.
fn open_process_core(
    rq: &capture::Requestor<'_>,
    desired_access: u32,
    oa_attrs: u32,
    cid: CLIENT_ID,
) -> Result<handle::PendingHandle, NtError> {
    use nk_ntabi::ob::OBJ_INHERIT;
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
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    handle::PendingHandle::reserve_typed(
        &target,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )
}

/// Core implementation of `NtOpenThread` after parameter capture.
fn open_thread_core(
    rq: &capture::Requestor<'_>,
    desired_access: u32,
    oa_attrs: u32,
    cid: CLIENT_ID,
) -> Result<handle::PendingHandle, NtError> {
    use nk_ntabi::ob::OBJ_INHERIT;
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
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    handle::PendingHandle::reserve_typed(
        &target,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )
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
    alert(&thread, rq);
    Ok(NtSuccess::SUCCESS)
}

/// Alert `thread`, in the mode of the caller.
pub(super) fn alert(thread: &object::ObRef<thread::Thread>, rq: &capture::Requestor<'_>) {
    // SAFETY: a thread, referenced for the call.
    unsafe { crate::kcore::wait::alert(thread.as_ptr(), rq.mode()) };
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

/// Owned input captured for `NtSetInformationThread`.
enum ThreadSetInput {
    Priority(i32),
    BasePriority(i32),
    ImpersonationToken(nk_ntabi::ob::Handle),
    HideFromDebugger,
    ZeroTlsCell(u32),
    IdealProcessor(u32),
    IoPriority(u32),
    PagePriority(u32),
    ActualBasePriority(i32),
    GroupInformation(nk_ntabi::interrupt::GROUP_AFFINITY),
    IdealProcessorEx([u8; 4]),
    NameInformation(alloc::vec::Vec<u16>),
}

fn set_information_thread_core(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    input: ThreadSetInput,
) -> NtResult {
    use crate::lib::process::info;
    match input {
        ThreadSetInput::Priority(priority) => {
            if !info::priority_allowed(priority) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if priority >= 16 {
                rq.require_privilege(crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            let prio_u8 =
                u8::try_from(priority).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                thread.set_priority(prio_u8);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::BasePriority(increment) => {
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                if !info::base_increment_allowed(increment) {
                    return STATUS_INVALID_PARAMETER;
                }
                thread.set_base_priority(increment);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::ImpersonationToken(token) => {
            with_thread::<thread::ThreadSetThreadToken>(rq, thread_handle, |thread| {
                crate::security::impersonate::set_thread_impersonation_token(rq, thread, token)
            })
        }
        ThreadSetInput::HideFromDebugger => {
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                thread.set_hide_from_debugger(true);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::ZeroTlsCell(slot) => {
            if !crate::lib::process::tls::valid_zero_tls_slot(slot) {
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
                        let exp_base = if slot >= crate::lib::process::tls::TLS_MINIMUM_AVAILABLE {
                            teb_va
                                .checked_add(exp_off)
                                .and_then(|va| user.user_in::<usize>(va).read().ok())
                        } else {
                            None
                        };
                        if let Some(cell_va) = crate::lib::process::tls::zero_tls_cell_va(
                            slot, teb_va, tls_off, exp_base,
                        ) {
                            user.user_out::<u64>(cell_va).write(0u64).ok();
                        }
                    }
                };
                process::with_attached_process(proc, run_zero);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::IdealProcessor(cpu) => {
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
                if flat == crate::lib::kcore::topology::INVALID_INDEX
                    || !crate::kcore::smp::is_online(flat as usize)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                let _ = thread.set_ideal_processor(flat);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::IoPriority(priority) => {
            // `IO_PRIORITY_HINT`: 0..=2 unprivileged, 3 (`IoPriorityHigh`)
            // requires `SeIncreaseBasePriorityPrivilege`, 4 (`IoPriorityCritical`)
            // is kernel-only, >= 5 invalid.
            if priority >= 5 || (rq.is_user() && priority >= 4) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if priority >= 3 {
                rq.require_privilege(crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                thread.set_io_priority(priority);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::PagePriority(priority) => {
            // `MEMORY_PRIORITY_INFORMATION.MemoryPriority`: 0..=5 (5 = Normal).
            if priority > 5 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                thread.set_page_priority(priority);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::ActualBasePriority(priority) => {
            if !info::priority_allowed(priority) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if priority >= 16 {
                rq.require_privilege(crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            let prio_u8 =
                u8::try_from(priority).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
            with_thread::<thread::ThreadSetLimitedInformation>(rq, thread_handle, |thread| {
                let _ = thread.set_actual_base_priority(prio_u8);
                STATUS_SUCCESS
            })
        }
        ThreadSetInput::GroupInformation(ga) => {
            with_thread::<thread::ThreadSetInformation>(rq, thread_handle, |thread| {
                match thread.set_group_affinity(ga) {
                    Ok(()) => STATUS_SUCCESS,
                    Err(st) => st,
                }
            })
        }
        ThreadSetInput::IdealProcessorEx(raw) => {
            let group = u16::from_le_bytes([raw[0], raw[1]]);
            let cpu = raw[2];
            let reserved = raw[3];
            let flat = crate::kcore::smp::topology().index_from_number(group, cpu, reserved);
            if flat == crate::lib::kcore::topology::INVALID_INDEX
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
        ThreadSetInput::NameInformation(name) => {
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
    let priority =
        |new: i32| unsafe { crate::kcore::exports::KeSetPriorityThread(other.cast(), new) };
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
    use crate::lib::process::info::{THREAD_BASE_PRIORITY as BASE, THREAD_PRIORITY as SET};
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
