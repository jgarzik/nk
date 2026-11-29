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
