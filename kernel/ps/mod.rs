//! System threads, as drivers create them.
//!
//! Every thread belongs to the System process (`process`), so the
//! process a driver names is not looked at.

#![allow(non_snake_case)]

pub mod cid;
pub mod create;
pub mod info;
pub mod job;
pub mod notify;
pub mod process;
pub mod session;
pub mod silo;
pub mod sysdll;
pub mod user;
pub mod win32;

use crate::ke::seh::{self, Guard, Unhandled};
use crate::ke::thread;
use crate::ob::{handle, object};
use crate::svc::capture;
use alloc::boxed::Box;
use core::ffi::c_void;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_ob::handles::Attributes;

/// Register process, silo-context, job, and Win32k object-type procedures
/// with the object manager during early boot.
pub fn register_object_types() {
    use object::TypeProcedures;
    object::PROCESS_TYPE.register_procedures(TypeProcedures {
        delete: Some(process::deleted),
        ..Default::default()
    });
    object::SILO_CONTEXT_PAGED_TYPE.register_procedures(TypeProcedures {
        delete: Some(silo::context_deleted),
        own_front: silo::CONTEXT_RECORD,
        ..Default::default()
    });
    object::SILO_CONTEXT_NONPAGED_TYPE.register_procedures(TypeProcedures {
        delete: Some(silo::context_deleted),
        own_front: silo::CONTEXT_RECORD,
        ..Default::default()
    });
    object::JOB_TYPE.register_procedures(TypeProcedures {
        delete: Some(job::deleted),
        close: Some(job::closing),
        ..Default::default()
    });
    object::WINDOW_STATION_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::winsta::open),
        close: Some(win32::winsta::close),
        delete: Some(win32::winsta::delete),
        parse: Some(win32::winsta_parse),
        okay_to_close: Some(win32::winsta::okay_to_close),
        ..Default::default()
    });
    object::DESKTOP_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::desktop::open),
        close: Some(win32::desktop::close),
        delete: Some(win32::desktop::delete),
        okay_to_close: Some(win32::desktop::okay_to_close),
        ..Default::default()
    });
    object::COMPOSITION_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::composition::open),
        close: Some(win32::composition::close),
        delete: Some(win32::composition::delete),
        okay_to_close: Some(win32::composition::okay_to_close),
        ..Default::default()
    });
    object::RAW_INPUT_MANAGER_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::raw_input::open),
        close: Some(win32::raw_input::close),
        delete: Some(win32::raw_input::delete),
        okay_to_close: Some(win32::raw_input::okay_to_close),
        ..Default::default()
    });
    object::CORE_MESSAGING_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::core_messaging::open),
        close: Some(win32::core_messaging::close),
        delete: Some(win32::core_messaging::delete),
        okay_to_close: Some(win32::core_messaging::okay_to_close),
        ..Default::default()
    });
    object::ACTIVATION_TYPE.register_procedures(TypeProcedures {
        open: Some(win32::activation::open),
        close: Some(win32::activation::close),
        delete: Some(win32::activation::delete),
        okay_to_close: Some(win32::activation::okay_to_close),
        ..Default::default()
    });
}

/// `KSTART_ROUTINE`.
pub type StartRoutine = unsafe extern "C" fn(*mut c_void);

/// What a new system thread is to run.
struct Start {
    routine: StartRoutine,
    context: *mut c_void,
}

fn system_thread(start: usize) {
    // SAFETY: the box `PsCreateSystemThread` leaked for this thread.
    // Taken apart and freed before the routine runs: a routine usually
    // ends its thread itself and never returns here.
    let Start { routine, context } = *unsafe { Box::from_raw(start as *mut Start) };
    // SAFETY: the routine the driver gave, at PASSIVE_LEVEL in a thread
    // of its own, with the context it gave. It is the thread's first
    // driver frame: an exception it lets out is unhandled.
    unsafe {
        seh::call(
            routine as usize,
            [context.addr(), 0, 0, 0],
            &Guard::Base(Unhandled::SystemThread),
        )
    };
    // A routine that returns has ended its thread.
}

/// [`NtTerminateThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminatethread):
/// terminate the calling thread (`thread_handle` null or `-2`) or request
/// termination of another thread referenced by `thread_handle` (`THREAD_TERMINATE`).
pub extern "C" fn NtTerminateThread(
    thread_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> NTSTATUS {
    const THREAD_TERMINATE: u32 = 0x0001;
    if thread_handle.is_null() || thread_handle == nk_ntabi::ob::Handle::CURRENT_THREAD {
        let me = thread::current();
        // SAFETY: `me` is the running thread.
        unsafe { thread::set_exit_status(me, exit_status) };
        user::notify_thread_exit(exit_status);
        thread::exit();
    }
    let mode = capture::handle_mode(capture::mode());
    let (target, _) =
        match handle::reference_typed::<thread::Thread>(thread_handle, THREAD_TERMINATE, mode) {
            Ok(found) => found,
            Err(st) => return st,
        };
    let th = target.as_ptr();
    if th == thread::current() {
        drop(target);
        // SAFETY: `th` is the running thread.
        unsafe { thread::set_exit_status(th, exit_status) };
        user::notify_thread_exit(exit_status);
        thread::exit();
    }
    // SAFETY: `target` holds a live reference to `th`, and `th != current()`.
    unsafe { thread::request_terminate(th, exit_status) };
    STATUS_SUCCESS
}

/// [`PsCreateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread).
/// The handle is a kernel handle whatever the object attributes say:
/// there is no other kind, and it is granted the access asked for.
/// Attributes, process and client id are not looked at.
///
/// # Safety
/// `thread_handle` points to room for a handle; `start_routine` may be
/// called with `start_context` in a new thread.
pub unsafe extern "C" fn PsCreateSystemThread(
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
    let target_proc = if !process_handle.is_null() {
        match handle::reference_typed::<process::Process>(
            nk_ntabi::ob::Handle::from_raw(process_handle),
            0,
            nk_ob::handles::Mode::Kernel,
        ) {
            Ok((p, _)) => Some(p),
            Err(st) => return st,
        }
    } else {
        None
    };
    let oa_attrs = if !object_attributes.is_null() {
        // SAFETY: kernel-mode `OBJECT_ATTRIBUTES` pointer.
        unsafe { (*object_attributes.cast::<nk_ntabi::ob::OBJECT_ATTRIBUTES>()).Attributes }
    } else {
        0
    };
    let kernel_handle = if target_proc.is_none() {
        true
    } else {
        handle::is_kernel_handle_open(nk_ntabi::io::KERNEL_MODE, oa_attrs)
    };
    // SAFETY: per the contract.
    unsafe {
        create_system_thread(routine, start_context, |thread| {
            let proc_body = if let Some(ref p) = target_proc {
                thread::assign_process(thread.cast(), p.as_ptr());
                // System threads inside a user process (e.g. `win32k` RIT/MIT
                // in `csrss.exe`) still carry `MISC_FLAG_SYSTEM_THREAD`.
                let flags =
                    thread::object_field::<u32>(thread.cast(), nk_ntabi::thread::MISC_FLAGS);
                flags.write(flags.read() | nk_ntabi::thread::MISC_FLAG_SYSTEM_THREAD);
                p.as_ptr()
            } else {
                process::system()
            };
            if !client_id.is_null() {
                let cid = client_id.cast::<CLIENT_ID>();
                cid.write_unaligned(CLIENT_ID {
                    UniqueProcess: process::PsGetProcessId(proc_body),
                    UniqueThread: process::PsGetThreadId(thread.cast()),
                });
            }
            if thread_handle.is_null() {
                return STATUS_SUCCESS;
            }
            match handle::open_with(
                thread,
                desired_access,
                nk_ob::handles::Attributes {
                    inherit: (oa_attrs & 0x2) != 0,
                    protect_from_close: false,
                },
                kernel_handle,
            ) {
                Ok(handle) => {
                    thread_handle.write_unaligned(handle as *mut c_void);
                    STATUS_SUCCESS
                }
                Err(status) => status,
            }
        })
    }
}

/// [`PsCreateSystemThreadEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread):
/// extended variant of [`PsCreateSystemThread`] (`vmbus.sys`). Optional
/// `_attribute_list`, `_create_flags`, and `_silo` (NK runs only the host silo)
/// are ignored; delegates directly to [`PsCreateSystemThread`].
///
/// # Safety
/// Same safety contract as [`PsCreateSystemThread`].
pub unsafe extern "C" fn PsCreateSystemThreadEx(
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
        PsCreateSystemThread(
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
pub unsafe fn create_system_thread(
    routine: StartRoutine,
    context: *mut c_void,
    announce: impl FnOnce(*mut u8) -> NTSTATUS,
) -> NTSTATUS {
    let start = Box::into_raw(Box::new(Start { routine, context }));
    let created = thread::create_unstarted(
        system_thread,
        start as usize,
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    );
    let Ok(new) = created else {
        // SAFETY: the thread was not created, so the box is still ours.
        drop(unsafe { Box::from_raw(start) });
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let status = announce(new.cast());
    // SAFETY: a thread from `create_unstarted`, started or taken back
    // once; one taken back never ran, so the box is still ours. Then
    // the reference `create_unstarted` gave.
    unsafe {
        if nt_success(status) {
            thread::begin(new);
        } else {
            thread::discard(new);
            drop(Box::from_raw(start));
        }
        object::dereference(new.cast());
    }
    status
}

/// [`PsTerminateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-psterminatesystemthread):
/// end the calling thread.
pub extern "C" fn PsTerminateSystemThread(_exit_status: NTSTATUS) -> NTSTATUS {
    thread::exit()
}

/// Access check for opening a process or thread handle, honoring
/// `SeDebugPrivilege` as Windows `PsOpenProcess` / `PsOpenThread` /
/// `AlpcpOpenSenderProcess` do.
///
/// # Safety
/// `body` must be a live `EPROCESS` or `ETHREAD`.
pub unsafe fn check_process_or_thread_access(
    body: *mut u8,
    desired_access: u32,
    mode: i8,
) -> Result<u32, NTSTATUS> {
    // SAFETY: per the contract.
    match unsafe { crate::ob::check_access(body, desired_access, mode, false) } {
        Ok(g) => Ok(g),
        Err(STATUS_ACCESS_DENIED) => {
            let has_debug = crate::se::access::SeSinglePrivilegeCheck(
                nk_ntabi::se::LUID {
                    LowPart: nk_se::token::SE_DEBUG_PRIVILEGE as u32,
                    HighPart: 0,
                },
                mode,
            ) != 0;
            if has_debug {
                // SAFETY: per the contract.
                let ty = unsafe { object::type_of(body) };
                Ok(ty.resolve_access(desired_access))
            } else {
                Err(STATUS_ACCESS_DENIED)
            }
        }
        Err(st) => Err(st),
    }
}

/// [`NtOpenProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenprocess):
/// open a handle to an existing process identified by `client_id`.
///
/// # Safety
/// Pointer arguments must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenProcess(
    process_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    client_id: *const CLIENT_ID,
) -> NTSTATUS {
    use nk_ntabi::ob::OBJ_INHERIT;
    let mode = capture::mode();
    // SAFETY: per the contract; `capture_object_attributes` probes user pointers.
    let Some(oa) = (match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let has_name = oa.name.as_ref().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return STATUS_INVALID_PARAMETER_MIX;
    }
    if has_name || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let cid = match unsafe { capture::read(client_id, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let pid = cid.UniqueProcess.addr() as u64;
    let tid = cid.UniqueThread.addr() as u64;
    let target = if tid != 0 {
        let th = match cid::lookup_thread(tid) {
            Ok(t) => t,
            Err(st) => return st,
        };
        // SAFETY: `th` holds a reference to a live `ETHREAD`.
        let th_pid = unsafe { process::PsGetThreadProcessId(th.as_ptr()).addr() as u64 };
        if pid != 0 && th_pid != pid {
            return STATUS_INVALID_CID;
        }
        // SAFETY: `th` holds a reference to a live `ETHREAD`, whose process stays
        // live at least as long as the thread.
        unsafe {
            let p = process::PsGetThreadProcess(th.as_ptr());
            object::ObRef::new_typed(p)
        }
    } else {
        match cid::lookup_process(pid) {
            Ok(p) => p,
            Err(st) => return st,
        }
    };
    // SAFETY: `target` holds a live reference to the target `EPROCESS`.
    let granted = match unsafe {
        check_process_or_thread_access(target.as_ptr().cast(), desired_access, mode)
    } {
        Ok(g) => g,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `target` holds a reference for the duration of `open_with`.
    let h = match unsafe {
        handle::open_with(
            target.as_ptr().cast(),
            granted,
            Attributes {
                inherit: (oa.attributes & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `capture::write` probes user pointers.
    let wr = unsafe { capture::write(process_handle, nk_ntabi::ob::Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtOpenThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenthread):
/// open a handle to an existing thread identified by `client_id`.
///
/// # Safety
/// Pointer arguments must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenThread(
    thread_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    client_id: *const CLIENT_ID,
) -> NTSTATUS {
    use nk_ntabi::ob::OBJ_INHERIT;
    let mode = capture::mode();
    // SAFETY: per the contract; `capture_object_attributes` probes user pointers.
    let Some(oa) = (match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let has_name = oa.name.as_ref().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return STATUS_INVALID_PARAMETER_MIX;
    }
    if has_name || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let cid = match unsafe { capture::read(client_id, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let pid = cid.UniqueProcess.addr() as u64;
    let tid = cid.UniqueThread.addr() as u64;
    let target = match cid::lookup_thread(tid) {
        Ok(t) => t,
        Err(st) => return st,
    };
    if pid != 0 {
        // SAFETY: `target` holds a reference to a live `ETHREAD`.
        let th_pid = unsafe { process::PsGetThreadProcessId(target.as_ptr()).addr() as u64 };
        if th_pid != pid {
            return STATUS_INVALID_CID;
        }
    }
    // SAFETY: `target` holds a live reference to the target `ETHREAD`.
    let granted = match unsafe {
        check_process_or_thread_access(target.as_ptr().cast(), desired_access, mode)
    } {
        Ok(g) => g,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `target` holds a reference for the duration of `open_with`.
    let h = match unsafe {
        handle::open_with(
            target.as_ptr().cast(),
            granted,
            Attributes {
                inherit: (oa.attributes & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `capture::write` probes user pointers.
    let wr = unsafe { capture::write(thread_handle, nk_ntabi::ob::Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// [`ZwClose`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwclose).
pub extern "C" fn NtClose(handle: nk_ntabi::ob::Handle) -> NTSTATUS {
    let mode = crate::svc::capture::handle_mode(crate::svc::capture::mode());
    handle::close_for(handle.as_u64(), mode)
}

/// `THREAD_ALERT`: the right to alert a thread.
const THREAD_ALERT: u32 = 0x4;

/// `ZwAlertThread` (`ntifs.h`):
/// alert the thread a handle names, in kernel mode, which is the mode
/// of a caller of the `Zw` routine (`ke::wait::alert`). The handle
/// must name a thread.
pub extern "C" fn NtAlertThread(thread_handle: nk_ntabi::ob::Handle) -> NTSTATUS {
    let prev = crate::svc::capture::mode();
    let found = handle::reference_typed::<thread::Thread>(
        thread_handle,
        THREAD_ALERT,
        crate::svc::capture::handle_mode(prev),
    );
    match found {
        Ok((thread, _)) => {
            // SAFETY: a thread, referenced by the look-up until the
            // alert is made.
            unsafe { crate::ke::wait::alert(thread.as_ptr(), prev) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `THREAD_SET_LIMITED_INFORMATION`: the right the priority classes
/// ask of the handle.
const THREAD_SET_LIMITED_INFORMATION: u32 = 0x400;
/// `THREAD_SET_THREAD_TOKEN`: the right the impersonation token class
/// asks of the thread's handle.
const THREAD_SET_THREAD_TOKEN: u32 = 0x80;

/// Run `set` on the thread `thread_handle` names, referenced meanwhile,
/// or say why the handle gave no thread.
fn with_thread(
    thread_handle: nk_ntabi::ob::Handle,
    access: u32,
    set: impl FnOnce(*mut thread::Thread) -> NTSTATUS,
) -> NTSTATUS {
    let mode = crate::svc::capture::handle_mode(crate::svc::capture::mode());
    let found = handle::reference_typed::<thread::Thread>(thread_handle, access, mode);
    match found {
        Ok((body, _)) => set(body.as_ptr()),
        Err(status) => status,
    }
}

/// [`ZwSetInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationthread):
/// set something about the thread a handle names, by information
/// class. Each class checks in the order Windows 10 does, so that a
/// call wrong in two ways fails the way it fails there.
///
/// | Class | Sets | Checks, in order |
/// | --- | --- | --- |
/// | `ThreadPriority` | the thread's priority (`KeSetPriorityThread`) | the length is 4 (`STATUS_INFO_LENGTH_MISMATCH`); the priority is 1 to 31 (`STATUS_INVALID_PARAMETER`); the handle |
/// | `ThreadBasePriority` | the base priority, as a step from the process's, and the priority with it (`ke::thread::set_base_priority`) | the length is 4; the handle; the step is one there is (`STATUS_INVALID_PARAMETER`) |
///
/// | `ThreadImpersonationToken` | the token the thread impersonates, or none for a null handle (`se::impersonate`) | the length is a handle's; the thread's handle; the token's handle; the token is an impersonation token (`STATUS_BAD_TOKEN_TYPE`) |
///
/// A class Windows never sets is `STATUS_INVALID_INFO_CLASS`
/// (`nk_ps::info::can_be_set`). The classes Windows sets and NK does
/// not are `STATUS_NOT_IMPLEMENTED`: the ledger's "partial". Both
/// kernel-mode callers and user-mode syscalls enter here; `PreviousMode`
/// drives parameter capture and handle access checks.
///
/// # Safety
/// `information` points to `length` readable bytes.
pub unsafe extern "C" fn NtSetInformationThread(
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: *const c_void,
    length: u32,
) -> NTSTATUS {
    use nk_ps::info;
    let mode = crate::svc::capture::mode();
    // A class whose information is one 32-bit number.
    let number = || -> Result<Option<i32>, NTSTATUS> {
        if length != 4 {
            return Ok(None);
        }
        // SAFETY: per the contract; fault-protected for `UserMode`.
        unsafe { crate::svc::capture::read(information.cast::<i32>(), mode) }.map(Some)
    };
    match class {
        info::THREAD_PRIORITY => {
            let Some(priority) = (match number() {
                Ok(v) => v,
                Err(status) => return status,
            }) else {
                return STATUS_INFO_LENGTH_MISMATCH;
            };
            if !info::priority_allowed(priority) {
                return STATUS_INVALID_PARAMETER;
            }
            if priority >= 16 && crate::svc::capture::is_user(mode) {
                let ok = crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            with_thread(thread_handle, THREAD_SET_LIMITED_INFORMATION, |thread| {
                // SAFETY: a thread, referenced by the look-up.
                unsafe { thread::set_priority(thread, priority as u8) };
                STATUS_SUCCESS
            })
        }
        info::THREAD_BASE_PRIORITY => {
            let Some(increment) = (match number() {
                Ok(v) => v,
                Err(status) => return status,
            }) else {
                return STATUS_INFO_LENGTH_MISMATCH;
            };
            with_thread(thread_handle, THREAD_SET_LIMITED_INFORMATION, |thread| {
                if !info::base_increment_allowed(increment) {
                    return STATUS_INVALID_PARAMETER;
                }
                // SAFETY: a thread, referenced by the look-up; its
                // process is the System process, whose base is 8.
                unsafe { thread::set_base_priority(thread, increment) };
                STATUS_SUCCESS
            })
        }
        info::THREAD_IMPERSONATION_TOKEN => {
            if length as usize != size_of::<*mut c_void>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let token = match unsafe {
                crate::svc::capture::read(information.cast::<nk_ntabi::ob::Handle>(), mode)
            } {
                Ok(t) => t,
                Err(status) => return status,
            };
            with_thread(thread_handle, THREAD_SET_THREAD_TOKEN, |thread| {
                // SAFETY: a thread, referenced by the look-up.
                unsafe { crate::se::impersonate::set_thread_impersonation_token(thread, token) }
            })
        }
        nk_ntabi::user::THREAD_HIDE_FROM_DEBUGGER_CLASS => {
            const THREAD_SET_INFORMATION: u32 = 0x0020;
            if length != 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            with_thread(thread_handle, THREAD_SET_INFORMATION, |thread| {
                // SAFETY: `thread` is referenced by the lookup.
                unsafe { thread::set_hide_from_debugger(thread, true) };
                STATUS_SUCCESS
            })
        }
        10 => {
            // `ThreadZeroTlsCell` (class 10): zero a TLS slot index across
            // every live thread of the target thread's owning process (`ABI-2`).
            const THREAD_SET_INFORMATION: u32 = 0x0020;
            const TLS_MINIMUM_AVAILABLE: u32 = 64;
            const TLS_EXPANSION_SLOTS: u32 = 1024;
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let slot = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(status) => return status,
            };
            if slot >= TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS {
                return STATUS_INVALID_PARAMETER;
            }
            with_thread(thread_handle, THREAD_SET_INFORMATION, |target| {
                // SAFETY: `target` is referenced by the handle lookup.
                let proc_body = unsafe {
                    thread::object_field::<*mut u8>(target, nk_ntabi::thread::PROCESS).read()
                };
                if proc_body.is_null() {
                    return STATUS_SUCCESS;
                }
                // SAFETY: `proc_body` is the owning `EPROCESS` of the live `target` thread.
                let pid = unsafe {
                    proc_body
                        .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                        .cast::<u64>()
                        .read()
                };
                let threads = cid::snapshot_process_threads(pid);
                let me_proc = process::PsGetCurrentProcess().cast::<u8>();
                let need_attach = me_proc != proc_body;
                let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::uninit();
                if need_attach {
                    // SAFETY: `proc_body` is kept live by `target` (which pins its process).
                    unsafe {
                        process::KeStackAttachProcess(proc_body.cast(), apc_state.as_mut_ptr());
                    }
                }
                let tls_off = core::mem::offset_of!(nk_ntabi::user::TEB, TlsSlots);
                let exp_off = core::mem::offset_of!(nk_ntabi::user::TEB, TlsExpansionSlots);
                for th_ref in &threads {
                    let th = th_ref.as_ptr();
                    // SAFETY: `th_ref` keeps `th` alive.
                    let (state, teb) = unsafe {
                        (
                            thread::object_field::<u8>(th, nk_ntabi::thread::STATE).read(),
                            thread::object_field::<*mut nk_ntabi::user::TEB>(
                                th,
                                nk_ntabi::thread::TEB,
                            )
                            .read(),
                        )
                    };
                    if state == nk_ntabi::thread::state::TERMINATED || teb.is_null() {
                        continue;
                    }
                    let teb_va = teb.addr();
                    if slot < TLS_MINIMUM_AVAILABLE {
                        if let Some(cell_va) = teb_va
                            .checked_add(tls_off)
                            .and_then(|base| base.checked_add((slot as usize) * 8))
                        {
                            // SAFETY: attached to target process; `capture::write` probes user VA.
                            let _ = unsafe {
                                capture::write(
                                    core::ptr::with_exposed_provenance_mut::<u64>(cell_va),
                                    0u64,
                                    nk_ntabi::io::USER_MODE,
                                )
                            };
                        }
                    } else if let Some(exp_ptr_va) = teb_va.checked_add(exp_off) {
                        // SAFETY: attached to target process; `capture::read` probes user VA.
                        if let Ok(exp_base) = unsafe {
                            capture::read::<usize>(
                                core::ptr::with_exposed_provenance(exp_ptr_va),
                                nk_ntabi::io::USER_MODE,
                            )
                        } && exp_base != 0
                            && let Some(cell_va) =
                                exp_base.checked_add(((slot - TLS_MINIMUM_AVAILABLE) as usize) * 8)
                        {
                            // SAFETY: attached to target process; `capture::write` probes user VA.
                            let _ = unsafe {
                                capture::write(
                                    core::ptr::with_exposed_provenance_mut::<u64>(cell_va),
                                    0u64,
                                    nk_ntabi::io::USER_MODE,
                                )
                            };
                        }
                    }
                }
                if need_attach {
                    // SAFETY: balances `KeStackAttachProcess` above.
                    unsafe { process::KeUnstackDetachProcess(apc_state.as_mut_ptr()) };
                }
                STATUS_SUCCESS
            })
        }
        nk_ntabi::user::THREAD_IDEAL_PROCESSOR_CLASS => {
            const THREAD_SET_INFORMATION: u32 = 0x0020;
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let cpu = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(status) => return status,
            };
            let online = crate::ke::smp::online_count() as u32;
            if cpu >= online && cpu != 64 {
                return STATUS_INVALID_PARAMETER;
            }
            with_thread(thread_handle, THREAD_SET_INFORMATION, |thread| {
                if cpu < online {
                    // SAFETY: `thread` is referenced by the lookup.
                    unsafe {
                        let _ = thread::set_ideal_processor(thread, cpu);
                    }
                }
                STATUS_SUCCESS
            })
        }
        nk_ntabi::user::THREAD_IDEAL_PROCESSOR_EX_CLASS => {
            const THREAD_SET_INFORMATION: u32 = 0x0020;
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // `PROCESSOR_NUMBER`: `{ Group: u16, Number: u8, Reserved: u8 }`.
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let raw = match unsafe { capture::read(information.cast::<[u8; 4]>(), mode) } {
                Ok(v) => v,
                Err(status) => return status,
            };
            let group = u16::from_le_bytes([raw[0], raw[1]]);
            let cpu = u32::from(raw[2]);
            let online = crate::ke::smp::online_count() as u32;
            if group != 0 || cpu >= online {
                return STATUS_INVALID_PARAMETER;
            }
            with_thread(thread_handle, THREAD_SET_INFORMATION, |thread| {
                // SAFETY: `thread` is referenced by the lookup.
                unsafe {
                    let _ = thread::set_ideal_processor(thread, cpu);
                }
                STATUS_SUCCESS
            })
        }
        nk_ntabi::user::THREAD_NAME_INFORMATION_CLASS => {
            if length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; `capture_unicode_string` probes user pointers.
            let name = match unsafe {
                capture::capture_unicode_string(
                    information.cast::<nk_ntabi::io::UNICODE_STRING>(),
                    mode,
                )
            } {
                Ok(n) => n,
                Err(status) => return status,
            };
            if name.len() > 4096 {
                return STATUS_NAME_TOO_LONG;
            }
            with_thread(thread_handle, THREAD_SET_LIMITED_INFORMATION, |thread| {
                // SAFETY: `thread` is referenced by the lookup.
                unsafe { thread::set_name(thread, name) };
                STATUS_SUCCESS
            })
        }
        class if !info::can_be_set(class) => STATUS_INVALID_INFO_CLASS,
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

#[cfg(feature = "selftest")]
/// What `ZwSetInformationThread` does to a thread's priorities and
/// what it refuses, the thread being another one that waits. Returns
/// the calls made.
pub fn thread_information_test() -> Result<u32, &'static str> {
    use crate::ke::wait;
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
        unsafe { ZwSetInformationThread(to, class, (&raw const value).cast(), length) }
    };
    // SAFETY: the referenced thread.
    let priority = |new: i32| unsafe { thread::KeSetPriorityThread(other.cast(), new) };
    let kept = || {
        // SAFETY: the referenced thread's block; single bytes.
        unsafe {
            (
                thread::object_field::<u8>(other, PRIORITY).read(),
                thread::object_field::<u8>(other, BASE_PRIORITY).read(),
                thread::object_field::<i8>(other, SATURATION).read(),
            )
        }
    };
    use nk_ps::info::{THREAD_BASE_PRIORITY as BASE, THREAD_PRIORITY as SET};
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
    // SAFETY: the thread, referenced until here; the wait is for its
    // end.
    unsafe {
        wait::wait(Some(other.cast()), None);
        object::dereference(other.cast());
    }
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

/// [`KeGetCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentthread).
/// In-line code on x86-64; a call on arm64.
pub extern "C" fn KeGetCurrentThread() -> *mut thread::Thread {
    thread::current()
}

/// `ETHREAD.CrossThreadFlags` of `thread`, changed by atomic operations
/// only, as Windows changes them.
///
/// # Safety
/// `thread` is a live thread.
unsafe fn cross_thread_flags<'a>(thread: *mut thread::Thread) -> &'a core::sync::atomic::AtomicU32 {
    // SAFETY: per the contract: an aligned 32-bit field of its block.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(thread::object_field(
            thread,
            nk_ntabi::thread::CROSS_THREAD_FLAGS,
        ))
    }
}

/// `PsGetThreadHardErrorsAreDisabled` (`ntifs.h`): whether `thread`
/// asked for no hard-error message.
///
/// # Safety
/// `thread` is a live thread.
pub unsafe extern "C" fn PsGetThreadHardErrorsAreDisabled(thread: *mut thread::Thread) -> u8 {
    use core::sync::atomic::Ordering;
    // SAFETY: per the contract.
    let flags = unsafe { cross_thread_flags(thread) }.load(Ordering::Relaxed);
    u8::from(flags & nk_ntabi::thread::HARD_ERRORS_ARE_DISABLED != 0)
}

/// `PsSetThreadHardErrorsAreDisabled` (`ntifs.h`): set or clear the
/// flag `PsGetThreadHardErrorsAreDisabled` reads.
///
/// # Safety
/// `thread` is a live thread.
pub unsafe extern "C" fn PsSetThreadHardErrorsAreDisabled(
    thread: *mut thread::Thread,
    disabled: u8,
) {
    use core::sync::atomic::Ordering;
    use nk_ntabi::thread::HARD_ERRORS_ARE_DISABLED;
    // SAFETY: per the contract.
    let flags = unsafe { cross_thread_flags(thread) };
    if disabled != 0 {
        flags.fetch_or(HARD_ERRORS_ARE_DISABLED, Ordering::Relaxed);
    } else {
        flags.fetch_and(!HARD_ERRORS_ARE_DISABLED, Ordering::Relaxed);
    }
}

/// [`IoSetThreadHardErrorMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetthreadharderrormode):
/// whether the calling thread's hard errors are shown from now on;
/// returns whether they were. NK shows none in any case: the flag is
/// kept for whoever reads it.
pub extern "C" fn IoSetThreadHardErrorMode(enable: u8) -> u8 {
    let current = thread::current();
    // SAFETY: the calling thread is live.
    unsafe {
        let was = PsGetThreadHardErrorsAreDisabled(current) == 0;
        PsSetThreadHardErrorsAreDisabled(current, u8::from(enable == 0));
        u8::from(was)
    }
}

/// `PsGetHostSilo` (`ntddk.h`): the host silo, which NK's silo routines
/// name by null (`silo`).
pub extern "C" fn PsGetHostSilo() -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsQueryProcessAttributesByToken`: report whether a token belongs to a
/// packaged or AppContainer process. NK runs no UWP/AppContainer processes, so
/// both optional outputs are cleared to `FALSE` (`0`).
///
/// # Safety
/// `is_packaged` and `is_app_container` are null or writable `BOOLEAN` pointers.
pub unsafe extern "C" fn PsQueryProcessAttributesByToken(
    _token: *mut c_void,
    is_packaged: *mut u8,
    is_app_container: *mut u8,
) -> nk_ntabi::status::NTSTATUS {
    // SAFETY: per the contract, non-null output pointers are writable.
    unsafe {
        if !is_packaged.is_null() {
            is_packaged.write(0);
        }
        if !is_app_container.is_null() {
            is_app_container.write(0);
        }
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `PsGetEffectiveContainerId`: return the 16-byte container GUID for a thread.
/// NK runs in the host silo with no containers, so this writes `GUID_NULL`.
///
/// # Safety
/// `container_id` must be non-null and writable for 16 bytes.
pub unsafe extern "C" fn PsGetEffectiveContainerId(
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

pub use crate::svc::zw::{
    ZwAlertThread, ZwClose, ZwOpenProcess, ZwOpenThread, ZwSetInformationThread,
};
