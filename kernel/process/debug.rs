//! Debug objects (`DEBUG_OBJECT_TYPE`): where a debugger waits for what
//! happens in the processes it debugs.
//!
//! NK attaches no debugger to a process (`NtDebugActiveProcess` is absent),
//! so there is never anything to report: a debug object is never signalled,
//! and a wait on it runs into its time-out, as on Windows for a debugger
//! that debugs nothing.

use crate::object::handle::PendingHandle;
use crate::object::object::{self, ObRef, Opaque};
use crate::object::{handle, named};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

/// Body of a `DEBUG_OBJECT_TYPE` object.
#[repr(C)]
pub(crate) struct DebugObject {
    /// Signalled while there is something to report. First in the body: it
    /// is what a wait on a handle waits on
    /// (`object::event::waitable_dispatcher`).
    events: Opaque<KEVENT>,
}

const _: () = assert!(core::mem::offset_of!(DebugObject, events) == 0);

// SAFETY: a `DEBUG_OBJECT_TYPE` body is a `DebugObject` before it is published.
unsafe impl object::TypedBody for DebugObject {
    const TYPE: &'static object::ObjectType = &object::DEBUG_OBJECT_TYPE;
}

// SAFETY: a `DebugObject` is NK's own; its event is behind `Opaque` and the
// dispatcher's lock.
unsafe impl object::SafeBody for DebugObject {}

crate::define_right!(DebugObject =>
    struct DebugReadEvent = 0x0001;
    struct DebugSetInformation = 0x0004;
);

/// `NtCreateDebugObject`'s flag: the debugged end with the debugger.
const DEBUG_KILL_ON_CLOSE: u32 = 1;
/// `NtSetInformationDebugObject`'s one class, that flag as a `ULONG`.
pub(super) const DEBUG_OBJECT_FLAGS: u32 = 1;
/// `sizeof(DBGUI_WAIT_STATE_CHANGE)`.
pub(crate) const STATE_CHANGE_SIZE: usize = 0xB8;

impl DebugObject {
    fn make(name: Option<&[u16]>) -> Option<ObRef<Self>> {
        let body = object::InitPinned::infallible(
            Self {
                events: Opaque::zeroed(),
            },
            |placed| {
                placed.init_event(|debug| &debug.events, 0 /* NotificationEvent */, 0);
                Ok(())
            },
        );
        match name {
            Some(name) => object::create_named_in_place(name, body),
            None => object::create_in_place(body),
        }
    }
}

/// Register `DEBUG_OBJECT_TYPE` with the object manager.
pub(super) fn register_object_type() {
    object::Kind::<DebugObject>::new().register_plain();
}

/// `NtCreateDebugObject`. Whether the debugged end with the debugger is
/// checked and forgotten: there are none.
pub(super) fn create(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    publish: impl FnOnce(PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    if flags & !DEBUG_KILL_ON_CLOSE != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let existed = named::create(rq, desired_access, oa, DebugObject::make, publish)?;
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtSetInformationDebugObject(DebugObjectFlags)`.
pub(super) fn set_flags(rq: &Requestor<'_>, debug: Handle, flags: u32) -> NtResult {
    if flags & !DEBUG_KILL_ON_CLOSE != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    handle::lookup::<DebugObject, DebugSetInformation>(debug, rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtWaitForDebugEvent`. There is no event to return.
pub(super) fn wait(
    rq: &Requestor<'_>,
    debug: Handle,
    alertable: bool,
    timeout: Option<i64>,
) -> NtResult {
    let held = handle::lookup::<DebugObject, DebugReadEvent>(debug, rq)?;
    let events = held.events.as_ptr();
    // SAFETY: `held` keeps the object and the event in it, which was made
    // with it.
    let ended =
        unsafe { crate::kcore::wait::wait_as(Some(events.cast()), timeout, rq.mode(), alertable) };
    match NtSuccess::from_status(ended.cast_signed())? {
        // Nothing signals it. Never tell of an event that was not written.
        NtSuccess::SUCCESS => Err(nk_ntabi::nt_err!(STATUS_DEBUGGER_INACTIVE)),
        ended => Ok(ended),
    }
}
