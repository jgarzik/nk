//! Events and waits by handle: `ZwCreateEvent`, `ZwOpenEvent`,
//! `ZwWaitForSingleObject`.
//!
//! An event made here is an object-manager object whose body is a
//! `KEVENT`; the handle is the only thing that holds it. A wait by
//! handle is a wait on the object the handle names, for the types
//! whose body begins with what a thread can wait on: an event, a
//! thread, the process.

#![allow(non_snake_case)]

use super::handle;
#[cfg(feature = "selftest")]
use super::handle::OBJ_KERNEL_HANDLE;
use super::object::{self, ObRef, ObjectType};
use crate::ke::wait;
use core::ffi::c_void;
#[cfg(feature = "selftest")]
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;

/// `SYNCHRONIZE`: the right to wait on an object.
const SYNCHRONIZE: u32 = 0x0010_0000;
use nk_ntabi::ob::{
    OBJ_EXCLUSIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK, OBJ_PERMANENT,
};

/// [`ZwCreateEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwcreateevent):
/// a new event (`event_type` 0 for a notification event, 1 for a
/// synchronization event) and a handle to it, granted the access asked
/// for: a kernel handle with `OBJ_KERNEL_HANDLE` or without, as every
/// handle made in the System process is on Windows.
///
/// With a name in the attributes, the event is entered in the
/// namespace at that path (from the root or from `RootDirectory`): a
/// temporary event loses its name when its last handle closes, a
/// permanent one (`OBJ_PERMANENT`) keeps it until made temporary; a
/// collision fails with `STATUS_OBJECT_NAME_COLLISION`, or with
/// `OBJ_OPENIF` opens an existing event and returns
/// `STATUS_OBJECT_NAME_EXISTS`. `OBJ_EXCLUSIVE` is refused with
/// `STATUS_NOT_IMPLEMENTED` (the gap the ledger's "partial" stands
/// for). A security descriptor in the attributes is not looked at:
/// nothing checks access to an object.
///
/// # Safety
/// `event_handle` points to room for a handle; `object_attributes` is
/// null or points to an `OBJECT_ATTRIBUTES`.
pub unsafe extern "C" fn NtCreateEvent(
    event_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    event_type: u32,
    initial_state: u8,
) -> NTSTATUS {
    if event_type > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let oa =
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(status) => return status,
        };
    let (root, name, attributes, sd_ptr) = match oa {
        Some(oa) => {
            if oa.attributes & OBJ_OPENLINK != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            (
                oa.root,
                oa.name.unwrap_or_default(),
                oa.attributes,
                oa.security_descriptor,
            )
        }
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            core::ptr::null_mut(),
        ),
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let assigned_sd = unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::EVENT_TYPE.generic_mapping(), mode)
    };
    let (body, existed, granted) = match assigned_sd {
        Ok(sd_bytes) => {
            let start = match super::resolve_namespace_root(root, name.is_empty(), mode) {
                Ok(start) => start,
                Err(status) => return status,
            };
            let made = super::create_event_with_sd_as(
                start.as_ref().map(ObRef::body),
                &name,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_EXCLUSIVE != 0,
                attributes & OBJ_OPENIF != 0,
                event_type,
                initial_state,
                sd_bytes.as_deref(),
                mode,
            );
            drop(start);
            let (body, existed) = match made {
                Ok(made) => made,
                Err(status) => return status,
            };
            let granted = if existed {
                // SAFETY: `body` is a live referenced event; `check_access` enforces
                // both `OBJ_EXCLUSIVE` and the object's DACL.
                match unsafe {
                    super::check_access(
                        body,
                        desired_access,
                        mode,
                        attributes & OBJ_FORCE_ACCESS_CHECK != 0,
                    )
                } {
                    Ok(g) => g,
                    Err(st) => {
                        // SAFETY: releasing the reference from `create_event`.
                        unsafe { object::dereference(body) };
                        return st;
                    }
                }
            } else {
                object::EVENT_TYPE.resolve_access(desired_access)
            };
            (body, existed, granted)
        }
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            // SAFETY: no parse context needed for opening an existing event.
            match unsafe {
                super::open_by_name(
                    root,
                    &name,
                    attributes,
                    Some(&object::EVENT_TYPE),
                    desired_access,
                    mode,
                    core::ptr::null_mut(),
                )
            } {
                Ok((held, granted)) => (held.into_raw(), true, granted),
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => return sd_err,
                Err(st) => return st,
            }
        }
        Err(status) => return status,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
    // SAFETY: the reference `create_event` returned is given up once
    // the handle, if there is one, holds the event.
    unsafe {
        let opened = handle::open_with(
            body,
            granted,
            Attributes {
                inherit: attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        );
        if opened.is_err() && !existed && !name.is_empty() {
            // No handle was ever open: undo the namespace entry.
            super::make_temporary(body);
        }
        object::dereference(body);
        match opened {
            Ok(opened) => {
                if let Err(status) =
                    crate::svc::capture::write(event_handle, opened as *mut c_void, mode)
                {
                    let _ = handle::close_for(opened, crate::svc::capture::handle_mode(mode));
                    return status;
                }
                if existed {
                    STATUS_OBJECT_NAME_EXISTS
                } else {
                    STATUS_SUCCESS
                }
            }
            Err(status) => status,
        }
    }
}

/// [`ZwOpenEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenevent):
/// a handle, granted the access asked for, to the event the attributes
/// name (absolute, or relative to `RootDirectory`). A name that leads
/// to nothing is what the namespace says of it
/// (`STATUS_OBJECT_NAME_NOT_FOUND`, `STATUS_OBJECT_PATH_NOT_FOUND`); to
/// an object that is not an event, `STATUS_OBJECT_TYPE_MISMATCH`.
/// `mountmgr.sys` asks for an event the session manager makes on
/// Windows, which no one makes on NK: it is not found.
///
/// # Safety
/// `event_handle` points to room for a handle; `object_attributes`
/// points to an `OBJECT_ATTRIBUTES` whose name is a counted string.
pub unsafe extern "C" fn NtOpenEvent(
    event_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let Some(oa) =
        (match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(status) => return status,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    if oa.attributes & OBJ_OPENLINK != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(wide) = oa.name else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    let root = oa.root;
    let given = oa.attributes;
    // SAFETY: no parse context is needed for opening an event object.
    let (held, granted) = match unsafe {
        super::open_by_name(
            root,
            &wide,
            given,
            Some(&object::EVENT_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(found) => found,
        Err(status) => {
            if crate::kd::trace_miss() {
                kprintln!(
                    "ob-miss: NtOpenEvent(\"{}\") -> {:#x}",
                    alloc::string::String::from_utf16_lossy(&wide),
                    status as u32
                );
            }
            return status;
        }
    };
    let body = held.body();
    let kernel_handle = handle::is_kernel_handle_open(mode, given);
    // SAFETY: the look-up's reference, given up once the handle, if
    // there is one, holds the event.
    unsafe {
        let opened = handle::open_with(
            body,
            granted,
            Attributes {
                inherit: given & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        );
        drop(held);
        match opened {
            Ok(opened) => {
                if let Err(status) =
                    crate::svc::capture::write(event_handle, opened as *mut c_void, mode)
                {
                    let _ = handle::close_for(opened, crate::svc::capture::handle_mode(mode));
                    return status;
                }
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }
}

/// Return the dispatcher header pointer to wait on for an object of type `ty`:
/// most waitable objects begin with `DISPATCHER_HEADER`; `FILE_OBJECT` waits on
/// its embedded `FILE_OBJECT.Event` (matching Windows `IoFileObjectType.DefaultObject`).
///
/// # Safety
/// `body` must point to a live object of type `ty`.
pub(super) unsafe fn waitable_dispatcher(body: *mut u8, ty: &ObjectType) -> Option<*mut c_void> {
    if core::ptr::eq(ty, &raw const object::FILE_TYPE) {
        // SAFETY: `body` is a live `FILE_OBJECT`.
        return Some(unsafe {
            (&raw mut (*body.cast::<nk_ntabi::io::FILE_OBJECT>()).Event).cast()
        });
    }
    [
        &raw const object::EVENT_TYPE,
        &raw const object::THREAD_TYPE,
        &raw const object::PROCESS_TYPE,
        &raw const object::TIMER_TYPE,
        &raw const object::MUTANT_TYPE,
        &raw const object::SEMAPHORE_TYPE,
        &raw const object::ALPC_PORT_TYPE,
        &raw const object::JOB_TYPE,
    ]
    .iter()
    .any(|&known| core::ptr::eq(ty, known))
    .then(|| body.cast())
}

/// [`ZwWaitForSingleObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwwaitforsingleobject):
/// wait, in kernel mode, on the object a handle names, which stays
/// referenced for the wait. Returns what the wait returns
/// (`STATUS_SUCCESS`, `STATUS_TIMEOUT`, `STATUS_ALERTED` if alertable),
/// or why the handle gave no object.
///
/// Events, threads and the process can be waited on. A handle to an
/// object of another type, which Windows would wait on through the
/// type's default object, stops the system by name: the ledger's
/// "partial".
///
/// # Safety
/// `timeout` is null or points to a due time.
pub unsafe extern "C" fn NtWaitForSingleObject(
    handle: *mut c_void,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract; fault-protected for `UserMode`.
        match unsafe { crate::svc::capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(status) => return status,
        }
    };
    let held = match handle::reference_for(
        handle as u64,
        None,
        SYNCHRONIZE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok((held, _)) => held,
        Err(status) => return status,
    };
    let body = held.body();
    // SAFETY: the object is referenced until the wait is over; its
    // type says its body is a dispatcher object.
    unsafe {
        let ty = object::type_of(body);
        let Some(disp) = waitable_dispatcher(body, ty) else {
            return STATUS_INVALID_HANDLE;
        };
        wait::wait_as(Some(disp.cast()), timeout_val, mode, alertable != 0) as NTSTATUS
    }
}

const EVENT_MODIFY_STATE: u32 = 0x2;

/// [`NtSetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetevent).
///
/// # Safety
/// `previous_state` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtSetEvent(
    event_handle: *mut c_void,
    previous_state: *mut i32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(event_handle),
        EVENT_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` keeps the `KEVENT` alive.
    let prev = unsafe { wait::KeSetEvent(held.as_ptr(), 0, 0) };
    if !previous_state.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(previous_state, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// [`NtResetEvent`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntresetevent).
///
/// # Safety
/// `previous_state` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtResetEvent(
    event_handle: *mut c_void,
    previous_state: *mut i32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(event_handle),
        EVENT_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` keeps the `KEVENT` alive.
    let prev = unsafe { wait::KeResetEvent(held.as_ptr()) };
    if !previous_state.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(previous_state, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtSetEventBoostPriority`: set event with priority boost (NK does not apply boosts).
pub extern "C" fn NtSetEventBoostPriority(event_handle: *mut c_void) -> NTSTATUS {
    // SAFETY: `previous_state` is null.
    unsafe { NtSetEvent(event_handle, core::ptr::null_mut()) }
}

/// `NtClearEvent`: reset an event without returning its previous state.
pub extern "C" fn NtClearEvent(event_handle: *mut c_void) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(event_handle),
        EVENT_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` keeps the `KEVENT` alive.
    unsafe { wait::KeClearEvent(held.as_ptr()) };
    STATUS_SUCCESS
}

/// [`NtWaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntwaitformultipleobjects).
///
/// # Safety
/// `handles` and `timeout` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtWaitForMultipleObjects(
    count: u32,
    handles: *const *mut c_void,
    wait_type: u32,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    const MAX_WAIT: usize = 64;
    let n = count as usize;
    if n == 0 || n > MAX_WAIT || wait_type > 1 || handles.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let mut raw_handles = [core::ptr::null_mut::<c_void>(); MAX_WAIT];
    // SAFETY: per the contract; `copy_from_caller` probes user pointers.
    let cp = unsafe {
        crate::svc::capture::copy_from_caller(
            core::slice::from_raw_parts_mut(
                raw_handles.as_mut_ptr().cast::<u8>(),
                n * size_of::<*mut c_void>(),
            ),
            handles.cast::<u8>(),
            mode,
        )
    };
    if let Err(st) = cp {
        return st;
    }
    let hmode = crate::svc::capture::handle_mode(mode);
    let Ok(mut refs) = crate::rt::try_vec_with_capacity::<ObRef>(n) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(mut ptrs) = crate::rt::try_vec_with_capacity::<*mut c_void>(n) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for &h in &raw_handles[..n] {
        let (held, _) = match handle::reference_for(h as u64, None, SYNCHRONIZE, hmode) {
            Ok(found) => found,
            Err(st) => return st,
        };
        // SAFETY: `held` is a live object.
        let ty = unsafe { object::type_of(held.body()) };
        // SAFETY: `held` is a live object of type `ty`.
        let Some(p) = (unsafe { waitable_dispatcher(held.body(), ty) }) else {
            return STATUS_INVALID_HANDLE;
        };
        if wait_type == 0 && ptrs.contains(&p) {
            return STATUS_INVALID_PARAMETER_2;
        }
        ptrs.push(p);
        refs.push(held);
    }
    // SAFETY: `KWAIT_BLOCK` is all-zero valid.
    let mut blocks: [nk_ntabi::ke::KWAIT_BLOCK; MAX_WAIT] = unsafe { core::mem::zeroed() };
    let due_ptr = timeout_val
        .as_ref()
        .map_or(core::ptr::null(), core::ptr::from_ref);
    // SAFETY: `refs` keeps all dispatcher objects alive for the duration of the wait;
    // `blocks` has `MAX_WAIT >= n` entries.
    let status = unsafe {
        wait::KeWaitForMultipleObjects(
            count,
            ptrs.as_ptr(),
            wait_type,
            0,
            mode,
            alertable,
            due_ptr,
            blocks.as_mut_ptr(),
        )
    };
    drop(refs);
    status
}

/// [`NtCreateMutant`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatemutant).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateMutant(
    mutant_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    initial_owner: u8,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract.
    let oa =
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(st) => return st,
        };
    let (root, name, attributes, sd_ptr) = match oa {
        Some(oa) => {
            if oa.attributes & OBJ_OPENLINK != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            (
                oa.root,
                oa.name.unwrap_or_default(),
                oa.attributes,
                oa.security_descriptor,
            )
        }
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            core::ptr::null_mut(),
        ),
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let assigned_sd = match unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::MUTANT_TYPE.generic_mapping(), mode)
    } {
        Ok(sd) => sd,
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            // SAFETY: no parse context needed for mutant opens.
            match unsafe {
                super::open_by_name(
                    root,
                    &name,
                    attributes,
                    Some(&object::MUTANT_TYPE),
                    desired_access,
                    mode,
                    core::ptr::null_mut(),
                )
            } {
                Ok((held, granted)) => {
                    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
                    // SAFETY: `held` keeps the mutant alive while opening the handle.
                    let opened = unsafe {
                        handle::open_with(
                            held.body(),
                            granted,
                            Attributes {
                                inherit: attributes & OBJ_INHERIT != 0,
                                protect_from_close: false,
                            },
                            kernel_handle,
                        )
                    };
                    return match opened {
                        Ok(h) => {
                            // SAFETY: per the contract.
                            if let Err(st) = unsafe {
                                crate::svc::capture::write(mutant_handle, h as *mut c_void, mode)
                            } {
                                let _ =
                                    handle::close_for(h, crate::svc::capture::handle_mode(mode));
                                return st;
                            }
                            STATUS_OBJECT_NAME_EXISTS
                        }
                        Err(st) => st,
                    };
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => return sd_err,
                Err(st) => return st,
            }
        }
        Err(st) => return st,
    };
    let start = match super::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let leaf_name = super::leaf(&name);
    let body = if name.is_empty() {
        object::create(&object::MUTANT_TYPE, size_of::<nk_ntabi::ke::KMUTANT>())
    } else {
        object::create_named(
            &object::MUTANT_TYPE,
            size_of::<nk_ntabi::ke::KMUTANT>(),
            leaf_name,
        )
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: fresh zeroed `KMUTANT` storage.
    unsafe { crate::ke::mutex::init_mutant(body.cast(), initial_owner != 0) };
    if let Some(ref bytes) = assigned_sd {
        // SAFETY: `body` is a freshly created mutant not yet in the namespace.
        if !unsafe { super::security::set(body, bytes) } {
            if initial_owner != 0 {
                // SAFETY: `body` was initialized above.
                let _ = unsafe { crate::ke::mutex::try_release_mutant(body.cast()) };
            }
            // SAFETY: releasing our only reference.
            unsafe { object::dereference(body) };
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a freshly created mutant not yet visible in the namespace (OB-5).
        unsafe { object::set_exclusive(body, crate::ps::process::current_process_seq()) };
    }
    let (final_body, existed) = if name.is_empty() {
        (body, false)
    } else {
        // SAFETY: `body` is a fresh named `MUTANT_TYPE` object.
        match unsafe {
            super::insert_named_as(
                start.as_ref().map(ObRef::body),
                &name,
                body,
                &object::MUTANT_TYPE,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_OPENIF != 0,
                mode,
            )
        } {
            Ok((b, ex)) => {
                if ex {
                    // Existing object returned; release initial ownership if we took it on `body`.
                    if initial_owner != 0 {
                        // SAFETY: `body` was initialized above.
                        let _ = unsafe { crate::ke::mutex::try_release_mutant(body.cast()) };
                    }
                    // SAFETY: `body` was not inserted.
                    unsafe { object::dereference(body) };
                }
                (b, ex)
            }
            Err(st) => {
                if initial_owner != 0 {
                    // SAFETY: `body` was initialized above.
                    let _ = unsafe { crate::ke::mutex::try_release_mutant(body.cast()) };
                }
                // SAFETY: `body` was not inserted.
                unsafe { object::dereference(body) };
                return st;
            }
        }
    };
    let granted = if existed {
        // SAFETY: `final_body` is a live referenced mutant.
        match unsafe {
            super::check_access(
                final_body,
                desired_access,
                mode,
                attributes & OBJ_FORCE_ACCESS_CHECK != 0,
            )
        } {
            Ok(g) => g,
            Err(st) => {
                // SAFETY: releasing our reference.
                unsafe { object::dereference(final_body) };
                return st;
            }
        }
    } else {
        object::MUTANT_TYPE.resolve_access(desired_access)
    };
    drop(start);
    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
    // SAFETY: `final_body` carries one caller reference.
    unsafe {
        let opened = handle::open_with(
            final_body,
            granted,
            Attributes {
                inherit: attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        );
        if opened.is_err() && !existed && !name.is_empty() {
            super::make_temporary(final_body);
        }
        object::dereference(final_body);
        match opened {
            Ok(h) => {
                if let Err(st) = crate::svc::capture::write(mutant_handle, h as *mut c_void, mode) {
                    let _ = handle::close_for(h, crate::svc::capture::handle_mode(mode));
                    return st;
                }
                if existed {
                    STATUS_OBJECT_NAME_EXISTS
                } else {
                    STATUS_SUCCESS
                }
            }
            Err(st) => st,
        }
    }
}

/// `NtOpenMutant`: open an existing named `MUTANT_TYPE` object.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenMutant(
    mutant_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract.
    let Some(oa) =
        (match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(st) => return st,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(wide) = oa.name else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    // SAFETY: `parse_context` is null for mutant opens.
    let (held, granted) = match unsafe {
        super::open_by_name(
            oa.root,
            &wide,
            oa.attributes,
            Some(&object::MUTANT_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(found) => found,
        Err(st) => {
            if crate::kd::trace_miss() {
                kprintln!(
                    "ob-miss: NtOpenMutant(\"{}\") -> {:#x}",
                    alloc::string::String::from_utf16_lossy(&wide),
                    st as u32
                );
            }
            return st;
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `held` keeps the mutant alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: oa.attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { crate::svc::capture::write(mutant_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, crate::svc::capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtReleaseMutant`: release a `MUTANT_TYPE` object owned by the calling thread.
///
/// # Safety
/// `previous_count` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtReleaseMutant(
    mutant_handle: *mut c_void,
    previous_count: *mut i32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KMUTANT>(
        nk_ntabi::ob::Handle::from_raw(mutant_handle),
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `KMUTANT`.
    let prev = match unsafe { crate::ke::mutex::try_release_mutant(held.as_ptr()) } {
        Ok(p) => p,
        Err(st) => return st,
    };
    if !previous_count.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(previous_count, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtCreateSemaphore`: create a `SEMAPHORE_TYPE` (`KSEMAPHORE`) object.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateSemaphore(
    semaphore_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    initial_count: i32,
    maximum_count: i32,
) -> NTSTATUS {
    if maximum_count <= 0 || initial_count < 0 || initial_count > maximum_count {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract.
    let oa =
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(st) => return st,
        };
    let (root, name, attributes, sd_ptr) = match oa {
        Some(oa) => {
            if oa.attributes & OBJ_OPENLINK != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            (
                oa.root,
                oa.name.unwrap_or_default(),
                oa.attributes,
                oa.security_descriptor,
            )
        }
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            core::ptr::null_mut(),
        ),
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let assigned_sd = match unsafe {
        crate::se::assign_created_sd(
            sd_ptr,
            false,
            object::SEMAPHORE_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            // SAFETY: no parse context needed for semaphore opens.
            match unsafe {
                super::open_by_name(
                    root,
                    &name,
                    attributes,
                    Some(&object::SEMAPHORE_TYPE),
                    desired_access,
                    mode,
                    core::ptr::null_mut(),
                )
            } {
                Ok((held, granted)) => {
                    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
                    // SAFETY: `held` keeps the semaphore alive while opening the handle.
                    let opened = unsafe {
                        handle::open_with(
                            held.body(),
                            granted,
                            Attributes {
                                inherit: attributes & OBJ_INHERIT != 0,
                                protect_from_close: false,
                            },
                            kernel_handle,
                        )
                    };
                    return match opened {
                        Ok(h) => {
                            // SAFETY: per the contract.
                            if let Err(st) = unsafe {
                                crate::svc::capture::write(semaphore_handle, h as *mut c_void, mode)
                            } {
                                let _ =
                                    handle::close_for(h, crate::svc::capture::handle_mode(mode));
                                return st;
                            }
                            STATUS_OBJECT_NAME_EXISTS
                        }
                        Err(st) => st,
                    };
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => return sd_err,
                Err(st) => return st,
            }
        }
        Err(st) => return st,
    };
    let start = match super::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let leaf_name = super::leaf(&name);
    let body = if name.is_empty() {
        object::create(
            &object::SEMAPHORE_TYPE,
            size_of::<nk_ntabi::ke::KSEMAPHORE>(),
        )
    } else {
        object::create_named(
            &object::SEMAPHORE_TYPE,
            size_of::<nk_ntabi::ke::KSEMAPHORE>(),
            leaf_name,
        )
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: fresh zeroed `KSEMAPHORE` storage.
    unsafe { wait::KeInitializeSemaphore(body.cast(), initial_count, maximum_count) };
    if let Some(ref bytes) = assigned_sd {
        // SAFETY: `body` is a freshly created semaphore not yet in the namespace.
        if !unsafe { super::security::set(body, bytes) } {
            // SAFETY: releasing our only reference.
            unsafe { object::dereference(body) };
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a freshly created semaphore not yet visible in the namespace (OB-5).
        unsafe { object::set_exclusive(body, crate::ps::process::current_process_seq()) };
    }
    let (final_body, existed) = if name.is_empty() {
        (body, false)
    } else {
        // SAFETY: `body` is a fresh named `SEMAPHORE_TYPE` object.
        match unsafe {
            super::insert_named_as(
                start.as_ref().map(ObRef::body),
                &name,
                body,
                &object::SEMAPHORE_TYPE,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_OPENIF != 0,
                mode,
            )
        } {
            Ok((b, ex)) => {
                if ex {
                    // SAFETY: `body` was not inserted.
                    unsafe { object::dereference(body) };
                }
                (b, ex)
            }
            Err(st) => {
                // SAFETY: `body` was not inserted.
                unsafe { object::dereference(body) };
                return st;
            }
        }
    };
    let granted = if existed {
        // SAFETY: `final_body` is a live referenced semaphore.
        match unsafe {
            super::check_access(
                final_body,
                desired_access,
                mode,
                attributes & OBJ_FORCE_ACCESS_CHECK != 0,
            )
        } {
            Ok(g) => g,
            Err(st) => {
                // SAFETY: releasing our reference.
                unsafe { object::dereference(final_body) };
                return st;
            }
        }
    } else {
        object::SEMAPHORE_TYPE.resolve_access(desired_access)
    };
    drop(start);
    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
    // SAFETY: `final_body` carries one caller reference.
    unsafe {
        let opened = handle::open_with(
            final_body,
            granted,
            Attributes {
                inherit: attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        );
        if opened.is_err() && !existed && !name.is_empty() {
            super::make_temporary(final_body);
        }
        object::dereference(final_body);
        match opened {
            Ok(h) => {
                if let Err(st) =
                    crate::svc::capture::write(semaphore_handle, h as *mut c_void, mode)
                {
                    let _ = handle::close_for(h, crate::svc::capture::handle_mode(mode));
                    return st;
                }
                if existed {
                    STATUS_OBJECT_NAME_EXISTS
                } else {
                    STATUS_SUCCESS
                }
            }
            Err(st) => st,
        }
    }
}

/// `NtOpenSemaphore`: open an existing named `SEMAPHORE_TYPE` object.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenSemaphore(
    semaphore_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract.
    let Some(oa) =
        (match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(oa) => oa,
            Err(st) => return st,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(wide) = oa.name else {
        return STATUS_OBJECT_NAME_INVALID;
    };
    // SAFETY: `parse_context` is null for semaphore opens.
    let (held, granted) = match unsafe {
        super::open_by_name(
            oa.root,
            &wide,
            oa.attributes,
            Some(&object::SEMAPHORE_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(found) => found,
        Err(st) => {
            if crate::kd::trace_miss() {
                kprintln!(
                    "ob-miss: NtOpenSemaphore(\"{}\") -> {:#x}",
                    alloc::string::String::from_utf16_lossy(&wide),
                    st as u32
                );
            }
            return st;
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `held` keeps the semaphore alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: oa.attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { crate::svc::capture::write(semaphore_handle, h as *mut c_void, mode) }
    {
        let _ = handle::close_for(h, crate::svc::capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtReleaseSemaphore`: increment a `SEMAPHORE_TYPE` object's count.
///
/// # Safety
/// `previous_count` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtReleaseSemaphore(
    semaphore_handle: *mut c_void,
    release_count: i32,
    previous_count: *mut i32,
) -> NTSTATUS {
    const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KSEMAPHORE>(
        nk_ntabi::ob::Handle::from_raw(semaphore_handle),
        SEMAPHORE_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `KSEMAPHORE`.
    let prev = match unsafe { wait::try_release_semaphore(held.as_ptr(), release_count) } {
        Ok(p) => p,
        Err(st) => return st,
    };
    if !previous_count.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(previous_count, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtPulseEvent`: signal an event to release waiting threads and immediately
/// reset it to non-signaled.
///
/// # Safety
/// `previous_state` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtPulseEvent(
    event_handle: *mut c_void,
    previous_state: *mut i32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(event_handle),
        EVENT_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `KEVENT`.
    let prev = unsafe {
        let p = crate::ke::wait::KeSetEvent(held.as_ptr(), 0, 0);
        crate::ke::wait::KeResetEvent(held.as_ptr());
        p
    };
    if !previous_state.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(previous_state, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtSignalAndWaitForSingleObject`: signal `signal_handle` (event, semaphore,
/// or mutant) and wait on `wait_handle`.
///
/// # Safety
/// `timeout` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtSignalAndWaitForSingleObject(
    signal_handle: *mut c_void,
    wait_handle: *mut c_void,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
    let mode = crate::svc::capture::mode();
    let (sig, info) = match handle::reference_for(
        signal_handle as u64,
        None,
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `sig` is a live referenced object.
    let ty = unsafe { object::type_of(sig.body()) };
    if core::ptr::eq(ty, &raw const object::EVENT_TYPE) {
        if mode != nk_ntabi::io::KERNEL_MODE && (info.granted & EVENT_MODIFY_STATE) == 0 {
            return nk_ntabi::status::STATUS_ACCESS_DENIED;
        }
        // SAFETY: `sig` is a `KEVENT`.
        unsafe { crate::ke::wait::KeSetEvent(sig.body().cast(), 0, 0) };
    } else if core::ptr::eq(ty, &raw const object::SEMAPHORE_TYPE) {
        if mode != nk_ntabi::io::KERNEL_MODE && (info.granted & SEMAPHORE_MODIFY_STATE) == 0 {
            return nk_ntabi::status::STATUS_ACCESS_DENIED;
        }
        // SAFETY: `sig` is a `KSEMAPHORE`; `try_release_semaphore` returns
        // `STATUS_SEMAPHORE_LIMIT_EXCEEDED` instead of bugchecking when full.
        if let Err(st) = unsafe { crate::ke::wait::try_release_semaphore(sig.body().cast(), 1) } {
            return st;
        }
    } else if core::ptr::eq(ty, &raw const object::MUTANT_TYPE) {
        // Windows does not require an extra modify right to release a mutant.
        // SAFETY: `sig` is a `KMUTANT`.
        if let Err(st) = unsafe { crate::ke::mutex::try_release_mutant(sig.body().cast()) } {
            return st;
        }
    } else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    drop(sig);
    // SAFETY: per the contract.
    unsafe { NtWaitForSingleObject(wait_handle, alertable, timeout) }
}

/// `NtQueryMutant`: query `MutantBasicInformation` (class 0).
///
/// # Safety
/// Output pointers must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryMutant(
    mutant_handle: *mut c_void,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    const MUTANT_QUERY_STATE: u32 = 0x0001;
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MutantBasicInformation {
        current_count: i32,
        owned_by_caller: u8,
        abandoned_state: u8,
        _pad: [u8; 2],
    }
    let needed = size_of::<MutantBasicInformation>() as u32;
    let mode = crate::svc::capture::mode();
    if info_len < needed {
        if !return_len.is_null() {
            // SAFETY: per the contract.
            let _ = unsafe { crate::svc::capture::write(return_len, needed, mode) };
        }
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KMUTANT>(
        nk_ntabi::ob::Handle::from_raw(mutant_handle),
        MUTANT_QUERY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `KMUTANT`.
    let (count, owned, abandoned) = unsafe {
        let m = held.as_ptr();
        let count = (*m).Header.SignalState;
        let owner = (*m).OwnerThread;
        let cur = crate::ke::thread::current().cast::<c_void>();
        (
            count,
            u8::from(!owner.is_null() && owner == cur),
            (*m).MutantFlags & 1,
        )
    };
    let out = MutantBasicInformation {
        current_count: count,
        owned_by_caller: owned,
        abandoned_state: abandoned,
        _pad: [0; 2],
    };
    let res =
        // SAFETY: per the contract.
        unsafe { crate::svc::capture::write(info.cast::<MutantBasicInformation>(), out, mode) };
    if let Err(st) = res {
        return st;
    }
    if !return_len.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(return_len, needed, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtQueryEvent` (slot 86, 5 args / 1 stack): return `EVENT_BASIC_INFORMATION`
/// (`EventType: u32`, `EventState: i32`).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryEvent(
    event_handle: *mut c_void,
    event_information_class: u32,
    event_information: *mut u8,
    event_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const EVENT_QUERY_STATE: u32 = 0x0001;
    let mode = crate::svc::capture::mode();
    if event_information_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    let (held, _) = match handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(event_handle),
        EVENT_QUERY_STATE,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { crate::svc::capture::write(return_length, 8u32, mode) };
    }
    if event_information_length < 8 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: `held` is a live `KEVENT` whose first field is `DISPATCHER_HEADER`.
    let (ev_type, ev_state) = unsafe {
        let hdr = held.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
        let ty = u32::from((*hdr).Type != 0);
        let st = crate::ke::object::signal(hdr).load(core::sync::atomic::Ordering::Acquire);
        (ty, st)
    };
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ev_type.to_le_bytes());
    out[4..8].copy_from_slice(&ev_state.to_le_bytes());
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::copy_to_caller(event_information, &out, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

pub use crate::svc::zw::{ZwCreateEvent, ZwOpenEvent, ZwWaitForSingleObject};

/// [`IoCreateNotificationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatenotificationevent):
/// open or create a named notification `KEVENT` in the object namespace, writing
/// its kernel handle to `*event_handle` and returning the `KEVENT` body pointer.
///
/// # Safety
/// `event_name` is null (unnamed event) or points to a readable `UNICODE_STRING`;
/// `event_handle` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoCreateNotificationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut *mut c_void,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: event_name.cast_mut(),
        Attributes: 0x40 | 0x80 | handle::OBJ_KERNEL_HANDLE, // OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_KERNEL_HANDLE
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut h: *mut c_void = core::ptr::null_mut();
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        ZwCreateEvent(
            &raw mut h,
            0x001F_0003, // EVENT_ALL_ACCESS
            &raw const oa,
            0, // NotificationEvent
            1, // Initially signalled (per WDM IoCreateNotificationEvent spec)
        )
    };
    if !nt_success(st) {
        return core::ptr::null_mut();
    }
    let Ok((obj_ref, _)) = handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(h),
        0,
        nk_ob::handles::Mode::Kernel,
    ) else {
        let _ = handle::close_for(h.addr() as u64, nk_ob::handles::Mode::Kernel);
        return core::ptr::null_mut();
    };
    let ptr = obj_ref.as_ptr();
    // The returned pointer is kept alive by `*event_handle` until `ZwClose`.
    drop(obj_ref);
    // SAFETY: per the contract.
    unsafe { event_handle.write(h) };
    ptr
}

/// [`IoCreateSynchronizationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesynchronizationevent):
/// open or create a named synchronization `KEVENT` (initially signaled),
/// writing its kernel handle to `*event_handle` and returning the `KEVENT`.
///
/// # Safety
/// `event_name` is null or a readable `UNICODE_STRING`; `event_handle` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoCreateSynchronizationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut *mut c_void,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: event_name.cast_mut(),
        Attributes: 0x40 | 0x80 | handle::OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut h: *mut c_void = core::ptr::null_mut();
    // SAFETY: valid kernel pointers.
    let st = unsafe {
        ZwCreateEvent(
            &raw mut h,
            0x001F_0003,
            &raw const oa,
            1, // SynchronizationEvent
            1, // Initially signaled per WDM spec
        )
    };
    if !nt_success(st) {
        return core::ptr::null_mut();
    }
    let Ok((obj_ref, _)) = handle::reference_typed::<nk_ntabi::ke::KEVENT>(
        nk_ntabi::ob::Handle::from_raw(h),
        0,
        nk_ob::handles::Mode::Kernel,
    ) else {
        let _ = handle::close_for(h.addr() as u64, nk_ob::handles::Mode::Kernel);
        return core::ptr::null_mut();
    };
    let ptr = obj_ref.as_ptr();
    drop(obj_ref);
    // SAFETY: per the contract.
    unsafe { event_handle.write(h) };
    ptr
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// Events made and waited on through handles, as a driver does it, and
    /// the other things a handle can be waited on for. Returns the waits
    /// made.
    pub fn self_test() -> Result<u32, &'static str> {
        use crate::ke::{thread, time};
        const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
        let attributes = |flags: u32| OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: core::ptr::null(),
            Attributes: flags,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let create = |given: Option<&OBJECT_ATTRIBUTES>, kind: u32, state: u8| {
            let mut opened = core::ptr::dangling_mut::<c_void>();
            let given = given.map_or(core::ptr::null(), core::ptr::from_ref);
            // SAFETY: locals that outlive the call.
            let status =
                unsafe { ZwCreateEvent(&raw mut opened, EVENT_ALL_ACCESS, given, kind, state) };
            (status, opened)
        };
        let wait_on = |opened: *mut c_void, alertable: u8, ms: Option<i64>| {
            let due = ms.map(|ms| -ms * 10_000);
            let timeout = due.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
            // SAFETY: the due time is a local.
            unsafe { ZwWaitForSingleObject(opened, alertable, timeout) }
        };
        let close = |opened: *mut c_void| handle::close(opened as u64);
        let kernel = attributes(OBJ_KERNEL_HANDLE);

        // A notification event, signalled, through a kernel handle.
        let (status, event) = create(Some(&kernel), 0, 1);
        if status != STATUS_SUCCESS || (event as i64) >= 0 {
            return Err("an event could not be created with a kernel handle");
        }
        let mut body = core::ptr::null_mut();
        // SAFETY: the output is a local; the reference is dropped below.
        let found = unsafe {
            handle::ObReferenceObjectByHandle(
                event,
                EVENT_ALL_ACCESS,
                object::ExEventObjectType.value(),
                KERNEL_MODE,
                &raw mut body,
                core::ptr::null_mut(),
            )
        };
        if found != STATUS_SUCCESS {
            close(event);
            return Err("the handle of a new event does not name an event object");
        }
        let asked = time::interrupt_time();
        // SAFETY: the event, referenced above until the end of the block.
        let notification = unsafe {
            let signalled = wait_on(event, 0, Some(0));
            wait::KeResetEvent(body.cast());
            let reset = [wait_on(event, 0, Some(0)), wait_on(event, 0, Some(20))];
            let waited = time::interrupt_time() - asked;
            wait::KeSetEvent(body.cast(), 0, 0);
            let set = [wait_on(event, 0, None), wait_on(event, 0, None)];
            object::dereference(body.cast());
            (signalled, reset, waited >= 200_000, set)
        };
        let closed = close(event);
        if notification != (0, [STATUS_TIMEOUT; 2], true, [0; 2]) || closed != STATUS_SUCCESS {
            return Err("a wait by handle did not follow the event's state and the time limit");
        }

        // A synchronization event satisfies one wait. No attributes: the
        // handle is a kernel handle all the same.
        let (status, event) = create(None, 1, 1);
        let kernel_handle = (event as i64) < 0;
        let once = [wait_on(event, 0, Some(0)), wait_on(event, 0, Some(0))];
        let closed = close(event);
        if status != STATUS_SUCCESS || !kernel_handle || closed != STATUS_SUCCESS {
            return Err("an event could not be created without object attributes");
        }
        if once != [0, STATUS_TIMEOUT] {
            return Err("a synchronization event by handle did not satisfy exactly one wait");
        }

        // Named events: temporary, collision, OBJ_OPENIF, ZwOpenEvent,
        // permanent + ZwMakeTemporaryObject, and what is still refused.
        let named: alloc::vec::Vec<u16> = "\\NkNamedEvent".encode_utf16().collect();
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: (named.len() * 2) as u16,
            MaximumLength: (named.len() * 2) as u16,
            Buffer: named.as_ptr().cast_mut(),
        };
        let with_name = |flags: u32| OBJECT_ATTRIBUTES {
            ObjectName: &raw const name,
            ..attributes(flags)
        };
        let open = |given: &OBJECT_ATTRIBUTES| {
            let mut opened = core::ptr::dangling_mut::<c_void>();
            // SAFETY: locals that outlive the call.
            let status = unsafe { ZwOpenEvent(&raw mut opened, EVENT_ALL_ACCESS, given) };
            (status, opened)
        };
        let (status, first) = create(Some(&with_name(OBJ_KERNEL_HANDLE)), 0, 1);
        if status != STATUS_SUCCESS {
            return Err("a named event could not be created");
        }
        let collision = create(Some(&with_name(OBJ_KERNEL_HANDLE)), 0, 0).0;
        let (existed, second) = create(Some(&with_name(OBJ_KERNEL_HANDLE | OBJ_OPENIF)), 0, 0);
        let (opened_status, third) = open(&with_name(OBJ_KERNEL_HANDLE));
        let waited = (wait_on(second, 0, Some(0)), wait_on(third, 0, Some(0)));
        close(first);
        close(second);
        close(third);
        // Temporary: the name is gone once the last handle closes.
        let gone = open(&with_name(OBJ_KERNEL_HANDLE)).0;
        if collision != STATUS_OBJECT_NAME_COLLISION
            || existed != STATUS_OBJECT_NAME_EXISTS
            || opened_status != STATUS_SUCCESS
            || waited != (0, 0)
            || gone != STATUS_OBJECT_NAME_NOT_FOUND
        {
            return Err("a temporary named event did not follow Windows' rules");
        }
        // Permanent: outlives its handle until ZwMakeTemporaryObject.
        let (status, perm) = create(Some(&with_name(OBJ_KERNEL_HANDLE | OBJ_PERMANENT)), 0, 0);
        if status != STATUS_SUCCESS {
            return Err("a permanent named event could not be created");
        }
        close(perm);
        let (reopened_status, reopened) = open(&with_name(OBJ_KERNEL_HANDLE));
        if reopened_status != STATUS_SUCCESS {
            return Err("a permanent named event lost its name with its handle");
        }
        let made_temp = super::super::directory::ZwMakeTemporaryObject(reopened);
        close(reopened);
        let gone_after = open(&with_name(OBJ_KERNEL_HANDLE)).0;
        if made_temp != STATUS_SUCCESS || gone_after != STATUS_OBJECT_NAME_NOT_FOUND {
            return Err("a permanent event made temporary kept its name after close");
        }

        // What is refused, and that a refusal writes no handle.
        let short = OBJECT_ATTRIBUTES {
            Length: 24,
            ..attributes(0)
        };
        let untouched = core::ptr::dangling_mut::<c_void>();
        let (excl_status, excl_handle) =
            create(Some(&with_name(OBJ_KERNEL_HANDLE | OBJ_EXCLUSIVE)), 0, 0);
        if excl_status != STATUS_SUCCESS {
            return Err("OBJ_EXCLUSIVE event creation failed");
        }
        close(excl_handle);

        let refused = [
            create(Some(&kernel), 2, 0),
            create(Some(&short), 0, 0),
            create(Some(&attributes(0x1)), 0, 0),
            create(Some(&with_name(OBJ_OPENLINK)), 0, 0),
        ];
        let expected = [
            STATUS_INVALID_PARAMETER,
            STATUS_INVALID_PARAMETER,
            STATUS_INVALID_PARAMETER,
            STATUS_INVALID_PARAMETER,
        ];
        if refused
            .iter()
            .zip(expected)
            .any(|(got, status)| *got != (status, untouched))
        {
            return Err("an event that cannot be made was not refused, or a handle was written");
        }

        // A thread through its handle: not signalled until it has ended.
        fn sleeper(_: usize) {
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-300_000)) };
        }
        let started =
            thread::create_referenced(sleeper, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: a thread this test holds a reference to, which it gives
        // up once the handle holds the thread.
        let opened = unsafe {
            let opened = handle::open(started.cast(), SYNCHRONIZE);
            object::dereference(started.cast());
            opened.map_err(|_| "no memory for a handle")? as *mut c_void
        };
        let of_thread = [wait_on(opened, 0, Some(0)), wait_on(opened, 0, None)];
        let again = wait_on(opened, 0, Some(0));
        close(opened);
        if of_thread != [STATUS_TIMEOUT, 0] || again != 0 {
            return Err("a wait on a thread's handle did not last until the thread ended");
        }

        // The process never ends; null is no handle; and a wait by handle
        // is alertable when asked to be.
        let process = wait_on(-1i64 as *mut c_void, 0, Some(0));
        let nothing = wait_on(core::ptr::null_mut(), 0, Some(0));
        let (status, event) = create(Some(&kernel), 0, 0);
        if status != STATUS_SUCCESS {
            return Err("no memory for an event");
        }
        let alerts = [
            crate::ps::ZwAlertThread(-2i64 as *mut c_void),
            wait_on(event, 0, Some(0)),
            wait_on(event, 1, Some(0)),
            wait_on(event, 1, Some(0)),
        ];
        close(event);
        if process != STATUS_TIMEOUT || nothing != STATUS_INVALID_HANDLE {
            return Err("a wait on the process or on no handle did not say so");
        }
        if alerts != [0, STATUS_TIMEOUT, STATUS_ALERTED, STATUS_TIMEOUT] {
            return Err("an alertable wait by handle was not alerted, or another was");
        }
        Ok(16)
    }
}
#[cfg(feature = "selftest")]
pub use embedded_tests::*;
