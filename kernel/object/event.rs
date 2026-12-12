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
use crate::kcore::wait;
use crate::syscall::capture::{Requestor, UserIn, UserInBuf, UserOut, UserOutBuf};
use alloc::vec::Vec;
use core::ffi::c_void;
#[cfg(feature = "selftest")]
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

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
/// `STATUS_OBJECT_NAME_EXISTS`. `OBJ_EXCLUSIVE` records the owning process,
/// and an explicit or inherited security descriptor is attached via
/// `se::assign_created_sd_from_oa`.
pub(crate) fn create_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    event_type: u32,
    initial_state: u8,
) -> NtResult {
    if event_type > 1 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let (pending, held, existed, named) =
        create_event_core(rq, oa, desired_access, event_type, initial_state)?;
    if let Err(st) = pending.publish_to(event_handle) {
        if !existed && named {
            // No handle was ever published: undo the namespace entry
            // (including `OBJ_PERMANENT`) so no orphan name leaks.
            super::make_temporary_ref(&held);
        }
        return Err(st.into());
    }
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

fn create_event_core(
    rq: &Requestor<'_>,
    oa: Option<crate::syscall::capture::CapturedObjectAttributes>,
    desired_access: u32,
    event_type: u32,
    initial_state: u8,
) -> Result<
    (
        handle::PendingHandle,
        ObRef<nk_ntabi::ke::KEVENT>,
        bool,
        bool,
    ),
    NTSTATUS,
> {
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            if oa.attributes() & OBJ_OPENLINK != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            (
                oa.root(),
                match oa.name() {
                    Some(n) => crate::rt::try_clone_slice(n)?,
                    None => Vec::new(),
                },
                oa.attributes(),
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    let assigned_sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::EVENT_TYPE.generic_mapping_copy(),
        rq,
    );
    let (held, existed, granted) = match assigned_sd {
        Ok(sd_bytes) => {
            let start = super::resolve_namespace_root(
                nk_ntabi::ob::Handle::from_raw(root),
                name.is_empty(),
                rq,
            )?;
            let made = super::create_event_with_sd_ref(
                start.as_ref(),
                &name,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_EXCLUSIVE != 0,
                attributes & OBJ_OPENIF != 0,
                event_type,
                initial_state,
                sd_bytes.as_deref(),
                rq,
            );
            drop(start);
            let (held, existed) = made?;
            let granted = if existed {
                super::check_access_typed(
                    &held,
                    desired_access,
                    rq,
                    attributes & OBJ_FORCE_ACCESS_CHECK != 0,
                )?
            } else {
                object::EVENT_TYPE.resolve_access(desired_access)
            };
            (held, existed, granted)
        }
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            match super::open_by_name_typed::<nk_ntabi::ke::KEVENT>(
                Handle::from_raw(root),
                &name,
                attributes,
                desired_access,
                rq,
            ) {
                Ok((held, granted)) => (held, true, granted),
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
                    return Err(sd_err);
                }
                Err(st) => return Err(st),
            }
        }
        Err(status) => return Err(status),
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    // Keep `held` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    );
    if pending.is_err() && !existed && !name.is_empty() {
        // No handle was ever open: undo the namespace entry.
        super::make_temporary_ref(&held);
    }
    Ok((pending?, held, existed, !name.is_empty()))
}

/// [`ZwOpenEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenevent):
/// a handle, granted the access asked for, to the event the attributes
/// name (absolute, or relative to `RootDirectory`). A name that leads
/// to nothing is what the namespace says of it
/// (`STATUS_OBJECT_NAME_NOT_FOUND`, `STATUS_OBJECT_PATH_NOT_FOUND`); to
/// an object that is not an event, `STATUS_OBJECT_TYPE_MISMATCH`.
/// `mountmgr.sys` asks for an event the session manager makes on
/// Windows, which no one makes on NK: it is not found.
pub(crate) fn open_event(
    rq: &Requestor<'_>,
    event_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if oa.attributes() & OBJ_OPENLINK != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let root = oa.root();
    let given = oa.attributes();
    let wide = oa.into_name().ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let (held, granted) = match super::open_by_name(
        Handle::from_raw(root),
        &wide,
        given,
        Some(&object::EVENT_TYPE),
        desired_access,
        rq,
        super::ParseContext::None,
    ) {
        Ok(found) => found,
        Err(status) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtOpenEvent(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&wide),
                    status.cast_unsigned()
                );
            }
            return Err(status.into());
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, given);
    let pending = handle::PendingHandle::reserve_untyped(
        &held,
        granted,
        Attributes {
            inherit: given & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    );
    drop(held);
    pending?.publish_to(event_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// What a wait on a handle to an object with no wait state of its own
/// waits on. Windows gives every such type one event in common (the
/// type's `DefaultObject`), which is always signaled: the wait is
/// satisfied at once and takes nothing, and a wait for all that holds
/// two such handles, of one type or two, holds one object twice.
static DEFAULT_OBJECT: crate::kcore::StaticEvent = crate::kcore::StaticEvent::new();

/// Return the dispatcher header pointer to wait on for an object of type `ty`:
/// most waitable objects begin with `DISPATCHER_HEADER`; `FILE_OBJECT` waits on
/// its embedded `FILE_OBJECT.Event` (matching Windows `IoFileObjectType.DefaultObject`).
/// A completion port begins with the event that is signaled while a packet
/// is queued: a wait on its handle is satisfied then and takes no packet.
/// A transaction begins with the event its outcome sets. A section, a
/// wait completion packet, a token, a registry key and a memory
/// partition, which have no wait state, are waited on by
/// [`DEFAULT_OBJECT`], as measured on Windows 10; a type Windows was not
/// seen to wait on has no answer here.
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
    if [
        &raw const object::SECTION_TYPE,
        &raw const object::WAIT_COMPLETION_PACKET_TYPE,
        &raw const object::TOKEN_TYPE,
        &raw const object::KEY_TYPE,
        &raw const object::PARTITION_TYPE,
    ]
    .iter()
    .any(|&shared| core::ptr::eq(ty, shared))
    {
        let event = DEFAULT_OBJECT.get_or_init(crate::kcore::EventKind::Notification, true);
        return Some(event.as_header_ptr().cast());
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
        &raw const object::IO_COMPLETION_TYPE,
        &raw const object::TX_TYPE,
    ]
    .iter()
    .any(|&known| core::ptr::eq(ty, known))
    .then(|| body.cast())
}

/// What a wait on several handles waits on for `held`, one of them: what a
/// wait on its handle alone does, except that a wait for all of the
/// handles (`all`) takes no completion port. Windows refuses one there,
/// alone or among others, as it refuses an object that cannot be waited
/// on.
pub(super) fn waited_among(
    held: &ObRef,
    all: bool,
) -> Option<*mut nk_ntabi::ke::DISPATCHER_HEADER> {
    if all && core::ptr::eq(held.object_type(), &raw const object::IO_COMPLETION_TYPE) {
        return None;
    }
    held.waitable_dispatcher().map(|header| header.cast())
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
pub(crate) fn wait_for_single_object(
    rq: &Requestor<'_>,
    handle: Handle,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    wait_for_single_object_inner(rq, handle, alertable, timeout_val)
}

/// Interior implementation of `wait_for_single_object` / `ObWaitForSingleObject`
/// taking an already-captured timeout value.
pub(super) fn wait_for_single_object_inner(
    rq: &Requestor<'_>,
    handle: Handle,
    alertable: u8,
    timeout_val: Option<i64>,
) -> NtResult {
    let (held, _) = handle::reference_for(handle.as_u64(), None, SYNCHRONIZE, rq)?;
    let Some(disp) = held.waitable_dispatcher() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    let mode = rq.mode();
    // SAFETY: `held` keeps the dispatcher object alive for the duration of the wait.
    NtSuccess::from_status(unsafe {
        wait::wait_as(Some(disp.cast()), timeout_val, mode, alertable != 0) as NTSTATUS
    })
}

const EVENT_MODIFY_STATE: u32 = 0x2;

/// Signal a live [`KEVENT`] held by an [`ObRef`], returning its previous state.
pub(crate) fn signal_event_ref(ev: &ObRef<nk_ntabi::ke::KEVENT>) -> i32 {
    // SAFETY: `ev` holds a reference keeping the initialized `KEVENT` alive.
    unsafe { wait::set_event_raw(ev.as_ptr(), 0) }
}

/// Whether a live [`KEVENT`] held by an [`ObRef`] is signalled.
pub(crate) fn event_ref_signaled(ev: &ObRef<nk_ntabi::ke::KEVENT>) -> bool {
    // SAFETY: `ev` holds a reference keeping the initialized `KEVENT` alive.
    unsafe { wait::read_state_event_raw(ev.as_ptr()) != 0 }
}

/// Reset a live [`KEVENT`] held by an [`ObRef`], returning its previous state.
pub(crate) fn reset_event_ref(ev: &ObRef<nk_ntabi::ke::KEVENT>) -> i32 {
    // SAFETY: `ev` holds a reference keeping the initialized `KEVENT` alive.
    unsafe { wait::reset_event_raw(ev.as_ptr()) }
}

/// Block indefinitely at `<= APC_LEVEL` until the live [`KEVENT`] held by
/// `ev` becomes signaled.
pub(crate) fn wait_event_ref(ev: &ObRef<nk_ntabi::ke::KEVENT>) {
    // SAFETY: `ev` holds a reference keeping the initialized `KEVENT` alive
    // for the duration of the kernel-mode wait.
    unsafe { wait::wait(Some(ev.as_ptr().cast()), None) };
}

/// [`NtSetEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetevent).
pub(crate) fn set_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(event_handle, rq)?;
    let prev = signal_event_ref(&held);
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtResetEvent`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntresetevent).
pub(crate) fn reset_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(event_handle, rq)?;
    let prev = reset_event_ref(&held);
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetEventBoostPriority`: set event with priority boost (NK does not apply boosts).
pub(crate) fn set_event_boost_priority<'s>(
    rq: &'s Requestor<'s>,
    event_handle: Handle,
) -> NtResult {
    set_event(rq, event_handle, UserOut::null(rq))
}

/// `NtClearEvent`: reset an event without returning its previous state.
pub(crate) fn clear_event(rq: &Requestor<'_>, event_handle: Handle) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(event_handle, rq)?;
    // SAFETY: `held` keeps the `KEVENT` alive.
    unsafe { wait::clear_event_raw(held.as_ptr()) };
    Ok(NtSuccess::SUCCESS)
}

/// The most handles one wait takes (`MAXIMUM_WAIT_OBJECTS`).
pub(super) const MAXIMUM_WAIT_HANDLES: usize = 64;

/// Judge how many handles a wait on several is given and which kind of
/// wait it is, in Windows' order and with its statuses: the count first
/// (`STATUS_INVALID_PARAMETER_1`), then the kind
/// (`STATUS_INVALID_PARAMETER_3`), both before any handle or pointer is
/// looked at. Returns the count and whether the wait is for all.
pub(super) fn wait_shape(count: u32, wait_type: u32) -> Result<(usize, bool), NtError> {
    let count = count as usize;
    if count == 0 || count > MAXIMUM_WAIT_HANDLES {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_1));
    }
    match wait_type {
        0 => Ok((count, true)),
        1 => Ok((count, false)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3)),
    }
}

/// Wait on the objects `handles` name, for `all` of them or any: what
/// `NtWaitForMultipleObjects`, `NtWaitForMultipleObjects32` and
/// `ObWaitForMultipleObjects` do once they have the handles. As Windows
/// 10 answers, measured from user mode:
///
/// - The handles are looked up in the order given, and the first that
///   fails gives the status: `STATUS_INVALID_HANDLE` for one that names
///   nothing or names an object that cannot be waited on,
///   `STATUS_ACCESS_DENIED` for one without `SYNCHRONIZE`.
/// - The two values that stand for the caller's own process and thread
///   name nothing here, though a wait on one handle takes them.
/// - Only when every handle has given its object is a wait for all
///   refused for holding one object twice, by one handle or by two:
///   `STATUS_INVALID_PARAMETER_MIX`. A wait for any may hold it twice.
///
/// `handles` holds at most [`MAXIMUM_WAIT_HANDLES`].
pub(super) fn wait_on_handles(
    rq: &Requestor<'_>,
    handles: &[Handle],
    all: bool,
    wait_mode: crate::syscall::capture::PreviousMode,
    alertable: bool,
    timeout: Option<i64>,
) -> NtResult {
    let n = handles.len();
    let Ok(mut refs) = crate::rt::try_vec_with_capacity::<ObRef>(n) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    let Ok(mut ptrs) = crate::rt::try_vec_with_capacity::<*mut nk_ntabi::ke::DISPATCHER_HEADER>(n)
    else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    for &h in handles {
        if handle::stands_for_caller(h.as_u64()) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        }
        let (held, _) = handle::reference_for(h.as_u64(), None, SYNCHRONIZE, rq)?;
        let Some(p) = waited_among(&held, all) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        };
        ptrs.push(p);
        refs.push(held);
    }
    if all && nk_kcore::wait::repeated(&ptrs) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_MIX));
    }
    let mut blocks = [const { core::mem::MaybeUninit::<nk_ntabi::ke::KWAIT_BLOCK>::zeroed() };
        MAXIMUM_WAIT_HANDLES];
    // SAFETY: `refs` keeps every object alive for the wait; no object is
    // there twice in a wait for all; `blocks` is zeroed and has room for
    // `MAXIMUM_WAIT_HANDLES >= n` wait blocks.
    let status = unsafe {
        wait::wait_objects_as(
            &ptrs,
            all,
            timeout,
            blocks.as_mut_ptr().cast(),
            wait_mode,
            alertable,
        ) as i32
    };
    drop(refs);
    NtSuccess::from_status(status)
}

/// [`NtWaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntwaitformultipleobjects).
/// The count and the kind of wait are judged before the caller's memory
/// is read, and the caller's memory before any handle is looked up.
pub(crate) fn wait_for_multiple_objects(
    rq: &Requestor<'_>,
    count: u32,
    handles: UserInBuf<'_>,
    wait_type: u32,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let (n, all) = wait_shape(count, wait_type)?;
    let mut raw_handles = [Handle::NULL; MAXIMUM_WAIT_HANDLES];
    handles.copy_to_slice(nk_pod::as_bytes_slice_mut(&mut raw_handles[..n]))?;
    let timeout_val = timeout.read_opt()?;
    wait_on_handles(
        rq,
        &raw_handles[..n],
        all,
        rq.mode(),
        alertable != 0,
        timeout_val,
    )
}

/// `NtWaitForMultipleObjects32`: `NtWaitForMultipleObjects` for a caller
/// whose handles are 32 bits wide, which is all that differs: the array
/// holds `count` 32-bit values and everything else, the statuses
/// included, is the same (measured on Windows 10 from a 64-bit process).
/// Each value is widened with its sign, so the two values that stand for
/// the caller's process and thread stay what they are, and are refused.
pub(crate) fn wait_for_multiple_objects32(
    rq: &Requestor<'_>,
    count: u32,
    handles: UserInBuf<'_>,
    wait_type: u32,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let (n, all) = wait_shape(count, wait_type)?;
    let mut narrow = [0i32; MAXIMUM_WAIT_HANDLES];
    handles.copy_to_slice(nk_pod::as_bytes_slice_mut(&mut narrow[..n]))?;
    let timeout_val = timeout.read_opt()?;
    let mut raw_handles = [Handle::NULL; MAXIMUM_WAIT_HANDLES];
    for (wide, &narrow) in raw_handles.iter_mut().zip(&narrow[..n]) {
        *wide = Handle::from_u64(i64::from(narrow).cast_unsigned());
    }
    wait_on_handles(
        rq,
        &raw_handles[..n],
        all,
        rq.mode(),
        alertable != 0,
        timeout_val,
    )
}

/// [`NtCreateMutant`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatemutant).
pub(crate) fn create_mutant(
    rq: &Requestor<'_>,
    mutant_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    initial_owner: u8,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            if oa.attributes() & OBJ_OPENLINK != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            (
                oa.root(),
                match oa.name() {
                    Some(n) => crate::rt::try_clone_slice(n)?,
                    None => Vec::new(),
                },
                oa.attributes(),
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    let assigned_sd = match crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::MUTANT_TYPE.generic_mapping_copy(),
        rq,
    ) {
        Ok(sd) => sd,
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            match super::open_by_name(
                Handle::from_raw(root),
                &name,
                attributes,
                Some(&object::MUTANT_TYPE),
                desired_access,
                rq,
                super::ParseContext::None,
            ) {
                Ok((held, granted)) => {
                    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
                    let pending = handle::PendingHandle::reserve_untyped(
                        &held,
                        granted,
                        Attributes {
                            inherit: attributes & OBJ_INHERIT != 0,
                            protect_from_close: false,
                        },
                        kernel_handle,
                    )?;
                    pending.publish_to(mutant_handle)?;
                    return Ok(NtSuccess::OBJECT_NAME_EXISTS);
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
                    return Err(sd_err.into());
                }
                Err(st) => return Err(st.into()),
            }
        }
        Err(st) => return Err(st.into()),
    };
    let start =
        super::resolve_namespace_root(nk_ntabi::ob::Handle::from_raw(root), name.is_empty(), rq)?;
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
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    // SAFETY: fresh zeroed `KMUTANT` storage.
    unsafe { crate::kcore::mutex::init_mutant(body.cast(), initial_owner != 0) };
    if let Some(ref bytes) = assigned_sd {
        // SAFETY: `body` is a freshly created mutant not yet in the namespace.
        if !unsafe { super::security::set(body, bytes) } {
            if initial_owner != 0 {
                // SAFETY: `body` was initialized above.
                unsafe { crate::kcore::mutex::try_release_mutant(body.cast()) }.ok();
            }
            // SAFETY: releasing our only reference.
            unsafe { object::dereference(body) };
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    }
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a freshly created mutant not yet visible in the namespace.
        unsafe { object::set_exclusive(body, crate::process::process::current_process_seq()) };
    }
    // SAFETY: `body` is a fresh `MUTANT_TYPE` object with one caller reference.
    let created = unsafe { ObRef::adopt_typed(body.cast::<nk_ntabi::ke::KMUTANT>()) };
    let (final_ob, existed) = if name.is_empty() {
        (created, false)
    } else {
        // SAFETY: `created` is a fresh named `MUTANT_TYPE` object; keep any
        // `OBJ_OPENIF` match name-pinned through access check and handle open.
        match unsafe {
            super::insert_named_ref(
                start.as_ref(),
                &name,
                created.as_ptr().cast(),
                &object::MUTANT_TYPE,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_OPENIF != 0,
                rq.mode(),
            )
        } {
            Ok(None) => (created, false),
            Ok(Some(existing)) => {
                // Existing object returned; release initial ownership on our unused mutant before dropping it.
                if initial_owner != 0 {
                    // SAFETY: `created` was initialized above.
                    unsafe { crate::kcore::mutex::try_release_mutant(created.as_ptr()) }.ok();
                }
                drop(created);
                match existing.downcast::<nk_ntabi::ke::KMUTANT>() {
                    Ok(typed) => (typed, true),
                    Err(_) => return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH)),
                }
            }
            Err(st) => {
                if initial_owner != 0 {
                    // SAFETY: `created` was initialized above.
                    unsafe { crate::kcore::mutex::try_release_mutant(created.as_ptr()) }.ok();
                }
                drop(created);
                return Err(st.into());
            }
        }
    };
    let granted = if existed {
        super::check_access_typed(
            &final_ob,
            desired_access,
            rq,
            attributes & OBJ_FORCE_ACCESS_CHECK != 0,
        )?
    } else {
        object::MUTANT_TYPE.resolve_access(desired_access)
    };
    drop(start);
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    // Keep `final_ob` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &final_ob,
        granted,
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    );
    let publish_res = match pending {
        Ok(pending) => pending.publish_to(mutant_handle),
        Err(st) => Err(st),
    };
    if let Err(st) = publish_res {
        if !existed {
            if initial_owner != 0 {
                // SAFETY: release initial ownership on the unused mutant.
                unsafe { crate::kcore::mutex::try_release_mutant(final_ob.as_ptr()) }.ok();
            }
            if !name.is_empty() {
                super::make_temporary_ref(&final_ob);
            }
        }
        return Err(st.into());
    }
    drop(final_ob);
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenMutant`: open an existing named `MUTANT_TYPE` object.
pub(crate) fn open_mutant(
    rq: &Requestor<'_>,
    mutant_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let wide = oa.into_name().ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let (held, granted) = match super::open_by_name(
        Handle::from_raw(root),
        &wide,
        oa_attrs,
        Some(&object::MUTANT_TYPE),
        desired_access,
        rq,
        super::ParseContext::None,
    ) {
        Ok(found) => found,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtOpenMutant(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&wide),
                    st.cast_unsigned()
                );
            }
            return Err(st.into());
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_untyped(
        &held,
        granted,
        Attributes {
            inherit: oa_attrs & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(mutant_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtReleaseMutant`: release a `MUTANT_TYPE` object owned by the calling thread.
pub(crate) fn release_mutant(
    rq: &Requestor<'_>,
    mutant_handle: Handle,
    previous_count: UserOut<'_, i32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KMUTANT, handle::NoAccess>(mutant_handle, rq)?;
    // SAFETY: `held` is a live `KMUTANT`.
    let prev = unsafe { crate::kcore::mutex::try_release_mutant(held.as_ptr()) }?;
    previous_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateSemaphore`: create a `SEMAPHORE_TYPE` (`KSEMAPHORE`) object.
pub(crate) fn create_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    initial_count: i32,
    maximum_count: i32,
) -> NtResult {
    if maximum_count <= 0 || initial_count < 0 || initial_count > maximum_count {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let (root, name, attributes) = match oa.as_ref() {
        Some(oa) => {
            if oa.attributes() & OBJ_OPENLINK != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            (
                oa.root(),
                match oa.name() {
                    Some(n) => crate::rt::try_clone_slice(n)?,
                    None => Vec::new(),
                },
                oa.attributes(),
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    let assigned_sd = match crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::SEMAPHORE_TYPE.generic_mapping_copy(),
        rq,
    ) {
        Ok(sd) => sd,
        Err(sd_err) if attributes & OBJ_OPENIF != 0 && !name.is_empty() => {
            match super::open_by_name(
                Handle::from_raw(root),
                &name,
                attributes,
                Some(&object::SEMAPHORE_TYPE),
                desired_access,
                rq,
                super::ParseContext::None,
            ) {
                Ok((held, granted)) => {
                    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
                    let pending = handle::PendingHandle::reserve_untyped(
                        &held,
                        granted,
                        Attributes {
                            inherit: attributes & OBJ_INHERIT != 0,
                            protect_from_close: false,
                        },
                        kernel_handle,
                    )?;
                    pending.publish_to(semaphore_handle)?;
                    return Ok(NtSuccess::OBJECT_NAME_EXISTS);
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
                    return Err(sd_err.into());
                }
                Err(st) => return Err(st.into()),
            }
        }
        Err(st) => return Err(st.into()),
    };
    let start =
        super::resolve_namespace_root(nk_ntabi::ob::Handle::from_raw(root), name.is_empty(), rq)?;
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
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    // SAFETY: fresh zeroed `KSEMAPHORE` storage.
    wait::init_semaphore(
        unsafe { &mut *body.cast::<core::mem::MaybeUninit<nk_ntabi::ke::KSEMAPHORE>>() },
        initial_count,
        maximum_count,
    );
    if let Some(ref bytes) = assigned_sd {
        // SAFETY: `body` is a freshly created semaphore not yet in the namespace.
        if !unsafe { super::security::set(body, bytes) } {
            // SAFETY: releasing our only reference.
            unsafe { object::dereference(body) };
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    }
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a freshly created semaphore not yet visible in the namespace.
        unsafe { object::set_exclusive(body, crate::process::process::current_process_seq()) };
    }
    // SAFETY: `body` is a fresh `SEMAPHORE_TYPE` object with one caller reference.
    let created = unsafe { ObRef::<nk_ntabi::ke::KSEMAPHORE>::adopt_typed(body.cast()) };
    let inserted = if name.is_empty() {
        super::Inserted::unnamed(created)
    } else {
        super::insert_named_typed(
            start.as_ref(),
            &name,
            created,
            attributes & OBJ_PERMANENT != 0,
            attributes & OBJ_OPENIF != 0,
            rq,
        )?
    };
    drop(start);
    let (final_ob, granted, existed) = inserted.authorize_or_resolve(
        desired_access,
        rq,
        attributes & OBJ_FORCE_ACCESS_CHECK != 0,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    // Keep `final_ob` (and any lookup `name_pin`) alive across reservation.
    let pending = handle::PendingHandle::reserve_typed(
        &final_ob,
        granted,
        Attributes {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(semaphore_handle)?;
    final_ob.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenSemaphore`: open an existing named `SEMAPHORE_TYPE` object.
pub(crate) fn open_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let wide = oa.into_name().ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let (held, granted) = match super::open_by_name(
        Handle::from_raw(root),
        &wide,
        oa_attrs,
        Some(&object::SEMAPHORE_TYPE),
        desired_access,
        rq,
        super::ParseContext::None,
    ) {
        Ok(found) => found,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "ob-miss: pid={} NtOpenSemaphore(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&wide),
                    st.cast_unsigned()
                );
            }
            return Err(st.into());
        }
    };
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_untyped(
        &held,
        granted,
        Attributes {
            inherit: oa_attrs & OBJ_INHERIT != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(semaphore_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtReleaseSemaphore`: increment a `SEMAPHORE_TYPE` object's count.
pub(crate) fn release_semaphore(
    rq: &Requestor<'_>,
    semaphore_handle: Handle,
    release_count: i32,
    previous_count: UserOut<'_, i32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KSEMAPHORE, object::SemaphoreModifyState>(
        semaphore_handle,
        rq,
    )?;
    // SAFETY: `held` is a live `KSEMAPHORE`.
    let prev = unsafe { wait::try_release_semaphore(held.as_ptr(), release_count) }?;
    previous_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPulseEvent`: signal an event to release waiting threads and immediately
/// reset it to non-signaled.
pub(crate) fn pulse_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    previous_state: UserOut<'_, i32>,
) -> NtResult {
    let held = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(event_handle, rq)?;
    let prev = signal_event_ref(&held);
    reset_event_ref(&held);
    previous_state.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSignalAndWaitForSingleObject`: signal `signal_handle` (event, semaphore,
/// or mutant) and wait on `wait_handle`.
pub(crate) fn signal_and_wait_for_single_object(
    rq: &Requestor<'_>,
    signal_handle: Handle,
    wait_handle: Handle,
    alertable: u8,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
    let timeout_val = timeout.read_opt()?;
    let (sig, info) = handle::reference_for(signal_handle.as_u64(), None, 0, rq)?;
    enum SignalKind {
        Event,
        Semaphore,
        Mutant,
    }
    let ty = sig.object_type();
    let kind = if core::ptr::eq(ty, &raw const object::EVENT_TYPE) {
        if rq.is_user() && (info.granted & EVENT_MODIFY_STATE) == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        SignalKind::Event
    } else if core::ptr::eq(ty, &raw const object::SEMAPHORE_TYPE) {
        if rq.is_user() && (info.granted & SEMAPHORE_MODIFY_STATE) == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        SignalKind::Semaphore
    } else if core::ptr::eq(ty, &raw const object::MUTANT_TYPE) {
        SignalKind::Mutant
    } else {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
    };
    // Resolve and validate `wait_handle` before mutating `signal_handle` so
    // an invalid/unwaitable wait target or denied `SYNCHRONIZE` right leaves
    // `signal_handle` untouched.
    let (wait_obj, _) = handle::reference_for(wait_handle.as_u64(), None, SYNCHRONIZE, rq)?;
    let Some(disp) = wait_obj.waitable_dispatcher() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    match kind {
        SignalKind::Event => {
            // SAFETY: `sig` is a `KEVENT`.
            unsafe { crate::kcore::wait::set_event_raw(sig.cast(), 0) };
        }
        SignalKind::Semaphore => {
            // SAFETY: `sig` is a `KSEMAPHORE`; `try_release_semaphore` returns
            // `STATUS_SEMAPHORE_LIMIT_EXCEEDED` instead of bugchecking when full.
            unsafe { crate::kcore::wait::try_release_semaphore(sig.cast(), 1) }?;
        }
        SignalKind::Mutant => {
            // Windows does not require an extra modify right to release a mutant.
            // SAFETY: `sig` is a `KMUTANT`.
            unsafe { crate::kcore::mutex::try_release_mutant(sig.cast()) }?;
        }
    }
    drop(sig);
    let mode = rq.mode();
    // SAFETY: `wait_obj` keeps the dispatcher object alive for the duration of the wait.
    NtSuccess::from_status(unsafe {
        wait::wait_as(Some(disp.cast()), timeout_val, mode, alertable != 0) as NTSTATUS
    })
}

/// `NtQueryMutant`: query `MutantBasicInformation` (class 0).
pub(crate) fn query_mutant(
    rq: &Requestor<'_>,
    mutant_handle: Handle,
    info_class: u32,
    mut info: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    if info_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MutantBasicInformation {
        current_count: i32,
        owned_by_caller: u8,
        abandoned_state: u8,
        _pad: [u8; 2],
    }
    crate::impl_pod_struct!(MutantBasicInformation {
        current_count: i32,
        owned_by_caller: u8,
        abandoned_state: u8,
        _pad: [u8; 2],
    });
    let needed = u32::try_from(size_of::<MutantBasicInformation>()).unwrap_or(u32::MAX);
    if info_len < needed {
        return_len.write_opt(needed).ok();
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let held =
        handle::lookup::<nk_ntabi::ke::KMUTANT, object::MutantQueryState>(mutant_handle, rq)?;
    let cur = crate::kcore::thread::CurrentThread::current()
        .ptr()
        .cast::<c_void>();
    let m = held.as_ptr();
    let hdr = m
        .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::ke::KMUTANT, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: `held` is a live `KMUTANT`; hold `ObjectLock` for a consistent
    // snapshot of `SignalState`, `OwnerThread`, and `MutantFlags`.
    let lock = unsafe { crate::kcore::object::ObjectLock::take(hdr) };
    // SAFETY: `held` is a live `KMUTANT` and `ObjectLock` is held.
    let owner = unsafe { (*m).OwnerThread };
    let count = lock.signal_state();
    let owned = u8::from(!owner.is_null() && owner == cur);
    // SAFETY: `held` is a live `KMUTANT` and `ObjectLock` is held.
    let abandoned = unsafe { (*m).MutantFlags } & 1;
    drop(lock);
    let out = MutantBasicInformation {
        current_count: count,
        owned_by_caller: owned,
        abandoned_state: abandoned,
        _pad: [0; 2],
    };
    info.write(out)?;
    return_len.write_opt(needed)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryEvent` (slot 86, 5 args / 1 stack): return `EVENT_BASIC_INFORMATION`
/// (`EventType: u32`, `EventState: i32`).
pub(crate) fn query_event(
    rq: &Requestor<'_>,
    event_handle: Handle,
    event_information_class: u32,
    mut event_information: UserOutBuf<'_>,
    event_information_length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if event_information_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let held = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventQueryState>(event_handle, rq)?;
    return_length.write_opt(8u32).ok();
    if event_information_length < 8 {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let hdr = held.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: `held` is a live `KEVENT` whose first field is `DISPATCHER_HEADER`.
    let hdr_type = unsafe { (*hdr).Type.load(core::sync::atomic::Ordering::Relaxed) };
    let ev_type = u32::from((hdr_type & !nk_ntabi::ke::OBJECT_LOCK) != 0);
    // SAFETY: `held` is a live `KEVENT` whose `DISPATCHER_HEADER` is initialized.
    let ev_state = unsafe { crate::kcore::object::read_signal(hdr) };
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ev_type.to_le_bytes());
    out[4..8].copy_from_slice(&ev_state.to_le_bytes());
    event_information.copy_from_slice(&out)?;
    Ok(NtSuccess::SUCCESS)
}

/// Shared safe implementation of [`IoCreateNotificationEvent`] (`event_type == 0`)
/// and [`IoCreateSynchronizationEvent`] (`event_type == 1`).
fn create_io_event(
    rq: &Requestor<'_>,
    oa_in: UserIn<'_, OBJECT_ATTRIBUTES>,
    h_out: UserOut<'_, Handle>,
    event_type: u32,
) -> *mut nk_ntabi::ke::KEVENT {
    let Ok(oa) = oa_in.capture_oa() else {
        return core::ptr::null_mut();
    };
    let Ok((pending, obj_ref, existed, named)) =
        create_event_core(rq, oa, 0x001F_0003, event_type, 1)
    else {
        return core::ptr::null_mut();
    };
    let ptr = obj_ref.as_ptr();
    if pending.publish_to(h_out).is_err() {
        if !existed && named {
            super::make_temporary_ref(&obj_ref);
        }
        return core::ptr::null_mut();
    }
    // The returned pointer is kept alive by `*event_handle` until `ZwClose`.
    drop(obj_ref);
    ptr
}

/// [`IoCreateNotificationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatenotificationevent):
/// open or create a named notification `KEVENT` in the object namespace, writing
/// its kernel handle to `*event_handle` and returning the `KEVENT` body pointer.
///
/// # Safety
/// `event_name` is null (unnamed event) or points to a readable `UNICODE_STRING`;
/// `event_handle` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateNotificationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut Handle,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let oa = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: core::ptr::null_mut(),
        ObjectName: event_name.cast_mut(),
        Attributes: 0x40 | 0x80 | handle::OBJ_KERNEL_HANDLE, // OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_KERNEL_HANDLE
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    // SAFETY: kernel-mode export with valid local `oa` and caller pointers per contract.
    let rq = unsafe { Requestor::kernel() };
    // SAFETY: local `oa` is valid for the duration of `create_io_event`.
    let oa_in = unsafe { UserIn::new(&raw const oa, &rq) };
    // SAFETY: caller guarantees `event_handle` is a writable kernel pointer.
    let h_out = unsafe { UserOut::new(event_handle, &rq) };
    create_io_event(&rq, oa_in, h_out, 0)
}

/// [`IoCreateSynchronizationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesynchronizationevent):
/// open or create a named synchronization `KEVENT` (initially signaled),
/// writing its kernel handle to `*event_handle` and returning the `KEVENT`.
///
/// # Safety
/// `event_name` is null or a readable `UNICODE_STRING`; `event_handle` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateSynchronizationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut Handle,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let oa = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: core::ptr::null_mut(),
        ObjectName: event_name.cast_mut(),
        Attributes: 0x40 | 0x80 | handle::OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    // SAFETY: kernel-mode export with valid local `oa` and caller pointers per contract.
    let rq = unsafe { Requestor::kernel() };
    // SAFETY: local `oa` is valid for the duration of `create_io_event`.
    let oa_in = unsafe { UserIn::new(&raw const oa, &rq) };
    // SAFETY: caller guarantees `event_handle` is a writable kernel pointer.
    let h_out = unsafe { UserOut::new(event_handle, &rq) };
    create_io_event(&rq, oa_in, h_out, 1)
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;
    use crate::syscall::zw::{ZwCreateEvent, ZwOpenEvent, ZwWaitForSingleObject};

    /// Events made and waited on through handles, as a driver does it, and
    /// the other things a handle can be waited on for. Returns the waits
    /// made.
    pub(crate) fn self_test() -> Result<u32, &'static str> {
        use crate::kcore::{thread, time};
        const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
        let attributes = |flags: u32| OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
            RootDirectory: core::ptr::null_mut(),
            ObjectName: core::ptr::null(),
            Attributes: flags,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let create = |given: Option<&OBJECT_ATTRIBUTES>, kind: u32, state: u8| {
            let mut opened = Handle::from_raw(core::ptr::dangling_mut::<c_void>());
            let given = given.map_or(core::ptr::null(), core::ptr::from_ref);
            // SAFETY: locals that outlive the call.
            let status =
                unsafe { ZwCreateEvent(&raw mut opened, EVENT_ALL_ACCESS, given, kind, state) };
            (status, opened)
        };
        let wait_on = |opened: Handle, alertable: u8, ms: Option<i64>| {
            let due = ms.map(|ms| -ms * 10_000);
            let timeout = due.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
            // SAFETY: the due time is a local.
            unsafe { ZwWaitForSingleObject(opened, alertable, timeout) }
        };
        let close = |opened: Handle| handle::close(opened.as_u64());
        let kernel = attributes(OBJ_KERNEL_HANDLE);

        // A notification event, signalled, through a kernel handle.
        let (status, event) = create(Some(&kernel), 0, 1);
        if status != STATUS_SUCCESS || (event.as_u64() as i64) >= 0 {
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
        let signalled = wait_on(event, 0, Some(0));
        // SAFETY: `body` is a live referenced event until dereferenced below.
        unsafe { wait::reset_event_raw(body.cast()) };
        let reset = [wait_on(event, 0, Some(0)), wait_on(event, 0, Some(20))];
        let waited = time::interrupt_time() - asked;
        // SAFETY: `body` is a live referenced event until dereferenced below.
        unsafe { wait::set_event_raw(body.cast(), 0) };
        let set = [wait_on(event, 0, None), wait_on(event, 0, None)];
        // SAFETY: releases the reference acquired by `ObReferenceObjectByHandle` above.
        unsafe { object::dereference(body.cast()) };
        let notification = (signalled, reset, waited >= 200_000, set);
        let closed = close(event);
        if notification != (0, [STATUS_TIMEOUT; 2], true, [0; 2]) || closed != STATUS_SUCCESS {
            return Err("a wait by handle did not follow the event's state and the time limit");
        }

        // A synchronization event satisfies one wait. No attributes: the
        // handle is a kernel handle all the same.
        let (status, event) = create(None, 1, 1);
        let kernel_handle = (event.as_u64() as i64) < 0;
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
        let name_len = u16::try_from(named.len() * 2).map_err(|_| "event name overflow")?;
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: name_len,
            MaximumLength: name_len,
            Buffer: named.as_ptr().cast_mut(),
        };
        let with_name = |flags: u32| OBJECT_ATTRIBUTES {
            ObjectName: &raw const name,
            ..attributes(flags)
        };
        let open = |given: &OBJECT_ATTRIBUTES| {
            let mut opened = Handle::from_raw(core::ptr::dangling_mut::<c_void>());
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
        let made_temp = crate::syscall::zw::ZwMakeTemporaryObject(reopened);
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
        let untouched = Handle::from_raw(core::ptr::dangling_mut::<c_void>());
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
        // SAFETY: `started` is a live referenced thread created above.
        let opened = unsafe { handle::open(started.cast(), SYNCHRONIZE) };
        // SAFETY: transfers ownership to the handle (or drops on error).
        unsafe { object::dereference(started.cast()) };
        let opened = Handle::from_u64(opened.map_err(|_| "no memory for a handle")?);
        let of_thread = [wait_on(opened, 0, Some(0)), wait_on(opened, 0, None)];
        let again = wait_on(opened, 0, Some(0));
        close(opened);
        if of_thread != [STATUS_TIMEOUT, 0] || again != 0 {
            return Err("a wait on a thread's handle did not last until the thread ended");
        }

        // The process never ends; null is no handle; and a wait by handle
        // is alertable when asked to be.
        let process = wait_on(Handle::CURRENT_PROCESS, 0, Some(0));
        let nothing = wait_on(Handle::NULL, 0, Some(0));
        let (status, event) = create(Some(&kernel), 0, 0);
        if status != STATUS_SUCCESS {
            return Err("no memory for an event");
        }
        let alerts = [
            crate::syscall::zw::ZwAlertThread(Handle::CURRENT_THREAD),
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
pub(crate) use embedded_tests::*;
