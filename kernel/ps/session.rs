//! Process session tracking (`MM_SESSION_SPACE` layout subset).
//!
//! Each session gets a permanent `Session` record whose `session_id` lives at
//! offset 8 (matching Windows 10 `_MM_SESSION_SPACE.SessionId`). `EPROCESS.Session`
//! points to the process's `Session` record (null for the System process).

use crate::ex::pushlock::PushLock;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::status::*;

/// Minimal `_MM_SESSION_SPACE`-compatible header stored at `EPROCESS.Session`.
#[repr(C)]
pub struct Session {
    pub reference_count: AtomicU32,
    pub flags: u32,
    /// Exact `_MM_SESSION_SPACE.SessionId` offset (8).
    pub session_id: u32,
    pub process_refs: AtomicU32,
}

const _: () = {
    assert!(offset_of!(Session, session_id) == 8);
};

/// Table of allocated sessions (entries live until machine shutdown, so raw
/// pointers stored in `EPROCESS.Session` remain valid forever).
static SESSIONS: PushLock<Vec<(u32, usize)>> = PushLock::new(Vec::new());

/// Look up or allocate the permanent [`Session`] record for `session_id`.
pub fn get_or_create(session_id: u32) -> *mut Session {
    {
        let table = SESSIONS.read();
        if let Some(&(_, ptr)) = table.iter().find(|&&(id, _)| id == session_id) {
            return core::ptr::with_exposed_provenance_mut(ptr);
        }
    }
    let mut table = SESSIONS.lock();
    if let Some(&(_, ptr)) = table.iter().find(|&&(id, _)| id == session_id) {
        return core::ptr::with_exposed_provenance_mut(ptr);
    }
    let boxed = Box::new(Session {
        reference_count: AtomicU32::new(1),
        flags: 0,
        session_id,
        process_refs: AtomicU32::new(0),
    });
    let raw = Box::into_raw(boxed);
    table.push((session_id, raw.expose_provenance()));
    raw
}

/// Read the session ID from an `EPROCESS.Session` pointer (`0` if null).
///
/// # Safety
/// `session` must be null or a pointer returned by [`get_or_create`].
pub unsafe fn id_of(session: *mut c_void) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Session` entries are permanent and `session_id` is immutable.
    unsafe { (*session.cast::<Session>()).session_id }
}

/// Assign `proc_body` (`EPROCESS`) to `session_id`: updates `EPROCESS.Session`,
/// `PEB.SessionId` (if a user process with a mapped PEB), and the process's
/// primary token session ID.
///
/// # Safety
/// `proc_body` must be a live `EPROCESS`.
pub unsafe fn set_process_session(proc_body: *mut u8, session_id: u32) -> NTSTATUS {
    let sess = get_or_create(session_id);
    // SAFETY: per the contract.
    unsafe {
        super::process::set_session_ptr(proc_body, sess.cast());
        (*sess).process_refs.fetch_add(1, Ordering::Relaxed);

        // Update primary token's session ID as well (Windows keeps them aligned).
        let tok = super::process::PsReferencePrimaryToken(proc_body.cast());
        if !tok.is_null() {
            crate::se::token::set_session_id(tok.cast(), session_id);
            crate::ob::object::dereference(tok.cast());
        }

        // Update `PEB.SessionId` if this is a user process with a mapped PEB.
        super::user::update_peb_session_id(proc_body, session_id);
    }
    STATUS_SUCCESS
}

/// Body of a `SESSION_TYPE` kernel object (`\KernelObjects\Session<N>`).
#[repr(C)]
struct SessionObject {
    session_id: u32,
}

/// Parse trailing session number from `...\Session<N>` (case-insensitive).
fn parse_session_id_from_name(wide: &[u16]) -> Option<u32> {
    let s = alloc::string::String::from_utf16_lossy(wide);
    let leaf = s.rsplit('\\').next()?;
    let rest = leaf.strip_prefix("Session").or_else(|| {
        (leaf.len() >= 7 && leaf[..7].eq_ignore_ascii_case("session")).then(|| &leaf[7..])
    })?;
    if rest.is_empty() {
        return None;
    }
    rest.parse::<u32>().ok()
}

/// `NtOpenSession`: open a named `SESSION_TYPE` kernel object (e.g.
/// `\KernelObjects\Session0`), lazily publishing the permanent session object
/// if it matches a valid session name.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtOpenSession(
    session_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    const OBJ_INHERIT: u32 = 0x2;
    const OBJ_KERNEL_HANDLE: u32 = 0x200;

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

    // SAFETY: `parse_context` is null for session opens.
    let found = unsafe {
        crate::ob::open_by_name(
            oa.root,
            &wide,
            oa.attributes,
            Some(&crate::ob::object::SESSION_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    };
    let (held, granted) = match found {
        Ok(ok) => ok,
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => {
            let Some(sid) = parse_session_id_from_name(&wide) else {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            };
            let start = match crate::ob::resolve_namespace_root(oa.root, false, mode) {
                Ok(s) => s,
                Err(st) => return st,
            };
            let leaf = crate::ob::leaf(&wide);
            let Some(body) = crate::ob::object::create_named(
                &crate::ob::object::SESSION_TYPE,
                core::mem::size_of::<SessionObject>(),
                leaf,
            ) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            // SAFETY: fresh `SessionObject` storage.
            unsafe {
                body.cast::<SessionObject>()
                    .write(SessionObject { session_id: sid })
            };
            // SAFETY: `body` is a fresh named `SESSION_TYPE` object; permanent + OPENIF.
            let final_body = match unsafe {
                crate::ob::insert_named(
                    start.as_ref().map(crate::ob::object::ObRef::body),
                    &wide,
                    body,
                    &crate::ob::object::SESSION_TYPE,
                    true,
                    true,
                )
            } {
                Ok((b, existed)) => {
                    if existed {
                        // SAFETY: `body` was not inserted.
                        unsafe { crate::ob::object::dereference(body) };
                    }
                    b
                }
                Err(st) => {
                    // SAFETY: `body` was not inserted.
                    unsafe { crate::ob::object::dereference(body) };
                    return st;
                }
            };
            drop(start);
            // SAFETY: `final_body` carries one reference returned by `insert_named`.
            let held = unsafe { crate::ob::object::ObRef::adopt(final_body) };
            let granted = crate::ob::object::SESSION_TYPE.resolve_access(desired_access);
            (held, granted)
        }
        Err(st) => return st,
    };

    let kernel_handle =
        !crate::svc::capture::is_user(mode) || (oa.attributes & OBJ_KERNEL_HANDLE) != 0;
    // SAFETY: `held` keeps the session object alive.
    let h = match unsafe {
        crate::ob::handle::open_with(
            held.body(),
            granted,
            nk_ob::handles::Attributes {
                inherit: (oa.attributes & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { crate::svc::capture::write(session_handle, h as *mut c_void, mode) } {
        let _ = crate::ob::handle::close_for(h, crate::svc::capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}
