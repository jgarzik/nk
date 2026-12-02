//! Process session tracking (`MM_SESSION_SPACE` layout subset) and active
//! console session identity.
//!
//! Each session gets a permanent `Session` record whose `session_id` lives at
//! offset 8 (matching Windows 10 `_MM_SESSION_SPACE.SessionId`). `EPROCESS.Session`
//! points to the process's `Session` record (null for the System process).
//!
//! On x86-64, each session owns a dedicated PDPT frame installed into PML4 slot
//! 498 (`0xFFFF_F900_0000_0000..0xFFFF_F980_0000_0000`) of every member
//! process's address space, giving hardware-enforced per-session kernel mappings
//! (`MmMapViewInSessionSpace{,Ex}`, `MmCommitSessionMappedView`,
//! `MmUnmapViewInSessionSpace`).

use crate::arch;
use crate::ex::pushlock::PushLock;
use crate::mm::session::SessionViews;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use nk_ntabi::status::*;

/// Minimal `_MM_SESSION_SPACE`-compatible header stored at `EPROCESS.Session`,
/// followed by NK's per-session PDPT and session view state.
#[repr(C)]
pub struct Session {
    pub reference_count: AtomicU32,
    pub flags: u32,
    /// Exact `_MM_SESSION_SPACE.SessionId` offset (8).
    pub session_id: u32,
    pub process_refs: AtomicU32,
    /// Physical address of this session's PDPT frame (installed at x86-64
    /// PML4 slot 498 for every process in this session).
    pub pdpt: u64,
    /// Per-session virtual address allocator and live session views.
    pub views: PushLock<SessionViews>,
}

const _: () = {
    assert!(offset_of!(Session, session_id) == 8);
};

/// Table of live sessions (Session 0 lives for the life of the machine;
/// non-zero sessions are reclaimed when their last member process exits).
static SESSIONS: PushLock<Vec<(u32, usize)>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::Sessions, Vec::new());

/// Session ID of the active local interactive console session (Session 0
/// initially; updated to Session 1 when interactive session boots or via
/// `RtlSetActiveConsoleId`).
static ACTIVE_CONSOLE_ID: AtomicU32 = AtomicU32::new(0);
/// Foreground process ID of the active console session.
static CONSOLE_FOREGROUND_PID: AtomicU64 = AtomicU64::new(0);

/// Return the active local console session ID.
pub fn active_console_id() -> u32 {
    ACTIVE_CONSOLE_ID.load(Ordering::Acquire)
}

/// Set the active local console session ID and mirror it to `KUSER_SHARED_DATA`.
pub fn set_active_console_id(session_id: u32) {
    ACTIVE_CONSOLE_ID.store(session_id, Ordering::Release);
    crate::ke::time::set_shared_active_console_id(session_id);
}

/// Set the active console session's foreground PID and mirror it to `KUSER_SHARED_DATA`.
pub fn set_console_foreground_pid(pid: u64) {
    CONSOLE_FOREGROUND_PID.store(pid, Ordering::Release);
    crate::ke::time::set_shared_console_foreground_pid(pid);
}

/// Look up or allocate the [`Session`] record for `session_id` and increment
/// its `process_refs` atomically under [`SESSIONS`] so it cannot be reclaimed
/// before the caller publishes `EPROCESS.Session`.
fn acquire_session_for_process(session_id: u32) -> *mut Session {
    let mut table = SESSIONS.lock();
    if let Some(&(_, ptr)) = table.iter().find(|&&(id, _)| id == session_id) {
        let raw: *mut Session = core::ptr::with_exposed_provenance_mut(ptr);
        // SAFETY: `raw` is live while `SESSIONS` is locked.
        unsafe { (*raw).process_refs.fetch_add(1, Ordering::AcqRel) };
        return raw;
    }
    let pdpt = crate::mm::alloc_frames(1).expect("out of memory for session PDPT");
    let boxed = Box::new(Session {
        reference_count: AtomicU32::new(1),
        flags: 0,
        session_id,
        process_refs: AtomicU32::new(1),
        pdpt,
        views: PushLock::ranked(
            crate::ex::pushlock::PassiveRank::SessionViews,
            SessionViews::new(),
        ),
    });
    let raw = Box::into_raw(boxed);
    table.push((session_id, raw.expose_provenance()));
    raw
}

/// Decrement `process_refs` on `sess`, reclaiming non-zero sessions once their
/// last member process has exited.
///
/// # Safety
/// `sess` must be null or a live `Session` whose `process_refs` includes the
/// caller's process.
unsafe fn release_session_for_process(sess: *mut Session) {
    if sess.is_null() {
        return;
    }
    let reclaimed: Option<*mut Session> = {
        let mut table = SESSIONS.lock();
        // SAFETY: `sess` is kept alive by our `process_refs` count until decremented here.
        let (sid, prev, ref_cnt) = unsafe {
            (
                (*sess).session_id,
                (*sess).process_refs.fetch_sub(1, Ordering::AcqRel),
                (*sess).reference_count.load(Ordering::Acquire),
            )
        };
        if sid != 0 && prev == 1 && ref_cnt == 1 {
            let addr = sess.addr();
            if let Some(pos) = table.iter().position(|&(id, ptr)| id == sid && ptr == addr) {
                table.swap_remove(pos);
                if table.is_empty() {
                    table.shrink_to_fit();
                }
                Some(sess)
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(dead) = reclaimed {
        // SAFETY: `dead` was removed from `SESSIONS` with zero member processes.
        unsafe {
            let sid = (*dead).session_id;
            let pdpt = (*dead).pdpt;
            crate::svc::shadow::on_session_exit(sid);
            super::win32::on_session_exit(sid);
            crate::ldr::on_session_exit(sid, pdpt);
            {
                let mut views = (*dead).views.lock();
                crate::mm::session::tear_down_views(pdpt, &mut views);
            }
            crate::mm::session::free_session_pdpt(pdpt);
            drop(Box::from_raw(dead));
        }
    }
}

/// Return the session ID of the current (or attached) process, or `None` if it
/// belongs to no session (e.g. the System process).
pub fn current_session_id() -> Option<u32> {
    let sess = current_session();
    if sess.is_null() {
        None
    } else {
        // SAFETY: current process holds a `process_refs` pin on `sess`.
        Some(unsafe { (*sess).session_id })
    }
}

#[cfg(feature = "selftest")]
/// Pool `(blocks, bytes)` held permanently by allocated session records and
/// their view-table arrays (excluded from per-test leak checks).
pub fn storage() -> (usize, usize) {
    let table = SESSIONS.read();
    let mut blocks = usize::from(table.capacity() != 0);
    let mut bytes = table.capacity() * size_of::<(u32, usize)>();
    for &(_, ptr) in table.iter() {
        blocks += 1;
        bytes += size_of::<Session>();
        let sess: *const Session = core::ptr::with_exposed_provenance(ptr);
        // SAFETY: `sess` is a permanent `Session` record.
        let (vb, vbytes) = unsafe { (*sess).views.lock().storage() };
        blocks += vb;
        bytes += vbytes;
    }
    let (sb, sbytes) = crate::mm::session::system_views_storage();
    (blocks + sb, bytes + sbytes)
}

/// Return the [`Session`] pointer of the current (or attached) process, or null
/// if the process belongs to no session (e.g. the System process).
pub fn current_session() -> *mut Session {
    let proc_ptr = super::process::PsGetCurrentProcess();
    if proc_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `PsGetCurrentProcess` returns a live `EPROCESS`.
    unsafe {
        proc_ptr
            .cast::<u8>()
            .add(nk_ntabi::process::SESSION)
            .cast::<*mut Session>()
            .read()
    }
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

/// Monotonic session-ID counter for `PROCESS_CREATE_FLAGS_CREATE_SESSION` and
/// `SystemSessionCreate` (`0` for the first Session 0 leader, `1` for the first
/// interactive user session, etc.).
static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(0);

/// Allocate the next session ID (`0`, `1`, `2`, ...) and advance
/// `KUSER_SHARED_DATA.ActiveConsoleId` when creating an interactive session.
pub fn alloc_session_id() -> u32 {
    let sid = NEXT_SESSION_ID.fetch_add(1, Ordering::AcqRel);
    if sid > 0 {
        set_active_console_id(sid);
    }
    sid
}

/// Assign `proc_body` (`EPROCESS`) to `session_id`: installs the session's
/// PDPT in PML4 slot 498, updates `EPROCESS.Session`, `PEB.SessionId` (if a
/// user process with a mapped PEB), and the process's primary token session ID.
///
/// # Safety
/// `proc_body` must be a live `EPROCESS`.
pub unsafe fn set_process_session(proc_body: *mut u8, session_id: u32) -> NTSTATUS {
    let sess = acquire_session_for_process(session_id);
    // SAFETY: per the contract.
    let old_sess = unsafe {
        let old = proc_body
            .add(nk_ntabi::process::SESSION)
            .cast::<*mut Session>()
            .read();
        if proc_body != super::process::system()
            && let Some(space) = super::process::address_space(proc_body)
        {
            // Serialize PML4[498] installation and `EPROCESS.Session` publication
            // under the process's address-space lock, then broadcast an SMP CR3
            // reload to every CPU currently running `space.root()`.
            let _guard = space.lock();
            super::process::set_session_ptr(proc_body, sess.cast());
            arch::set_session_pdpt(space.root(), (*sess).pdpt);
        } else {
            super::process::set_session_ptr(proc_body, sess.cast());
        }

        // Update primary token's session ID as well (Windows keeps them aligned).
        let tok = super::process::PsReferencePrimaryToken(proc_body.cast());
        if !tok.is_null() {
            crate::se::token::set_session_id(tok.cast(), session_id);
            crate::ob::object::dereference(tok.cast());
        }

        // Update `PEB.SessionId` if this is a user process with a mapped PEB.
        super::user::update_peb_session_id(proc_body, session_id);
        old
    };
    if !old_sess.is_null() {
        // SAFETY: `old_sess` was previously held by `proc_body`.
        unsafe { release_session_for_process(old_sess) };
    }
    STATUS_SUCCESS
}

/// Detach an exiting `EPROCESS` from its session (called from `process::deleted`
/// after its `AddressSpace` is dropped so no PML4 still references `Session::pdpt`).
///
/// # Safety
/// `proc_body` is an `EPROCESS` being deleted with exclusive ownership.
pub unsafe fn leave_process_session(proc_body: *mut u8) {
    // SAFETY: per the contract.
    let old_sess = unsafe {
        let slot = proc_body
            .add(nk_ntabi::process::SESSION)
            .cast::<*mut Session>();
        let prev = slot.read();
        slot.write(core::ptr::null_mut());
        prev
    };
    if !old_sess.is_null() {
        // SAFETY: `old_sess` was owned by `proc_body`.
        unsafe { release_session_for_process(old_sess) };
    }
}

/// Body of a `SESSION_TYPE` kernel object (`\KernelObjects\Session<N>`).
#[repr(C)]
struct SessionObject {
    session_id: u32,
    state: AtomicU32,
    sequence: AtomicU32,
}

/// Parse trailing session number from `...\Session<N>` (case-insensitive).
fn parse_session_id_from_name(wide: &[u16]) -> Option<u32> {
    let s = alloc::string::String::from_utf16_lossy(wide);
    let leaf = s.rsplit('\\').next()?;
    let prefix = leaf.get(..7)?;
    if !prefix.eq_ignore_ascii_case("session") {
        return None;
    }
    let rest = &leaf[7..];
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
    use nk_ntabi::ob::OBJ_INHERIT;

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
            // Only `KernelMode` or a caller with `SeCreatePermanentPrivilege`
            // may lazily publish a permanent `\KernelObjects\Session<N>` object.
            if crate::svc::capture::is_user(mode) {
                let ok = crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_CREATE_PERMANENT_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }
            const KERNEL_OBJECTS_PREFIX: &str = "\\KernelObjects\\";
            let prefix: Vec<u16> = KERNEL_OBJECTS_PREFIX.encode_utf16().collect();
            let under_kernel_objects = oa.root.is_null()
                && wide
                    .get(..prefix.len())
                    .is_some_and(|head| nk_rtl::names_equal(head, &prefix));
            if !under_kernel_objects {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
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
                body.cast::<SessionObject>().write(SessionObject {
                    session_id: sid,
                    state: AtomicU32::new(1),
                    sequence: AtomicU32::new(0),
                })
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

    let kernel_handle = crate::ob::handle::is_kernel_handle_open(mode, oa.attributes);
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

/// `NtNotifyChangeSession`: update a session object's state and sequence
/// number in response to `LSM` (`lsm.dll`) session lifecycle notifications.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "C" fn NtNotifyChangeSession(
    session_handle: *mut c_void,
    change_sequence_number: u32,
    change_time_stamp: *const i64,
    event: u32,
    new_state: u32,
    _previous_state: u32,
    payload: *const c_void,
    payload_size: u32,
) -> NTSTATUS {
    const IO_SESSION_EVENT_CONNECTED: u32 = 3;
    const SESSION_MODIFY_ACCESS: u32 = 0x0002;

    let mode = crate::svc::capture::mode();
    if crate::svc::capture::is_user(mode)
        && crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        ) == 0
    {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if !change_time_stamp.is_null() {
        // SAFETY: fault-protected read of caller's timestamp.
        if let Err(st) = unsafe { crate::svc::capture::read(change_time_stamp, mode) } {
            return st;
        }
    }
    if payload_size > 0 {
        if payload.is_null() || payload_size > 65536 {
            return STATUS_INVALID_PARAMETER;
        }
        if crate::svc::capture::is_user(mode)
            && let Err(st) =
                crate::svc::capture::probe_read(payload.addr(), payload_size as usize, 1, mode)
        {
            return st;
        }
    }
    let req_access = if crate::svc::capture::is_user(mode) {
        SESSION_MODIFY_ACCESS
    } else {
        0
    };
    let (held, _) = match crate::ob::handle::reference_for(
        session_handle as u64,
        Some(&raw const crate::ob::object::SESSION_TYPE),
        req_access,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(ok) => ok,
        Err(st) => return st,
    };
    // SAFETY: `held` keeps the `SessionObject` alive.
    let obj = unsafe { &*held.body().cast::<SessionObject>() };
    obj.state.store(new_state, Ordering::Release);
    obj.sequence
        .store(change_sequence_number, Ordering::Release);
    if event == IO_SESSION_EVENT_CONNECTED && obj.session_id != 0 {
        set_active_console_id(obj.session_id);
    }
    STATUS_SUCCESS
}
