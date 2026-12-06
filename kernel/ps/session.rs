//! Process session tracking (`MM_SESSION_SPACE` layout subset) and active
//! console session identity.
//!
//! Each session owns a reference-counted [`Session`] record whose `session_id`
//! lives at offset 8 (matching Windows 10 `_MM_SESSION_SPACE.SessionId`).
//! `EPROCESS.Session` points to the process's `Session` record (null for the
//! System process or a detached session leader); `Session` is the single
//! canonical owner of per-session PDPT, views, Win32k shadow tables, Win32k
//! callout dispatcher, and session-space region heaps.
//!
//! Session 0 lives for the life of the machine; non-zero sessions are removed
//! from [`SESSIONS`] when their last member process leaves and torn down once
//! the final [`SessionRef`] drops (`reference_count == 0`).
//!
//! On x86-64, each session owns a dedicated PDPT frame installed into PML4 slot
//! 498 (`0xFFFF_F900_0000_0000..0xFFFF_F980_0000_0000`) of every member
//! process's address space, giving hardware-enforced per-session kernel mappings
//! (`MmMapViewInSessionSpace{,Ex}`, `MmCommitSessionMappedView`,
//! `MmUnmapViewInSessionSpace`).

use crate::arch;
use crate::ex::pushlock::PushLock;
use crate::mm::session::SessionViews;
use crate::svc::shadow::ShadowTable;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::offset_of;
use core::ops::Deref;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use nk_ntabi::status::*;

/// Zero-sized lock tag for fields guarded by [`SESSIONS`].
struct SessionsLock;

/// Newtype for [`SESSIONS`]'s table so [`LockRead`] / [`LockWrite`] are bound
/// directly to [`SESSIONS`]'s push-lock guards.
struct SessionsTable(Vec<(u32, usize)>);

// SAFETY: `SESSIONS` is the singleton `PushLock<SessionsTable>` for `SessionsLock`.
unsafe impl nk_ke::LockRead<SessionsLock> for crate::ex::pushlock::ReadGuard<'_, SessionsTable> {}
// SAFETY: `SESSIONS` is the singleton `PushLock<SessionsTable>` for `SessionsLock`.
unsafe impl nk_ke::LockRead<SessionsLock> for crate::ex::pushlock::WriteGuard<'_, SessionsTable> {}
// SAFETY: as above.
unsafe impl nk_ke::LockWrite<SessionsLock> for crate::ex::pushlock::WriteGuard<'_, SessionsTable> {}

/// Minimal `_MM_SESSION_SPACE`-compatible header stored at `EPROCESS.Session`,
/// followed by NK's canonical per-session state (PDPT, views, Win32k shadow
/// tables, Win32k callout pointer, and session-space region heaps).
#[repr(C)]
pub struct Session {
    /// Total live references: `1` owned by [`SESSIONS`] while member processes
    /// exist (permanently for Session 0), plus `1` per active [`SessionRef`].
    /// `Session` and its `pdpt` are freed only when this count reaches `0`.
    // ATOMIC(lock): Session object lifetime reference count
    reference_count: AtomicU32,
    pub flags: u32,
    /// Exact `_MM_SESSION_SPACE.SessionId` offset (8).
    pub session_id: u32,
    /// Member process count mutated exclusively under [`SESSIONS`].
    process_refs: nk_ke::LockedCell<u32, SessionsLock>,
    /// Physical address of this session's PDPT frame (installed at x86-64
    /// PML4 slot 498 for every process in this session).
    pub pdpt: u64,
    /// Per-session virtual address allocator and live session views.
    pub views: PushLock<SessionViews>,
    /// Per-session Win32k shadow service tables (`[0]` = primary table 1,
    /// `[1]` = filtered table 2).
    pub shadow_tables: PushLock<[Option<Arc<ShadowTable>>; 2]>,
    /// Per-session registered Win32k callout routine (`PsEstablishWin32Callouts`),
    /// or `0` if none is established for this session.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): per-session Win32k callout routine published atomically
    win32_callout: AtomicUsize,
    /// Per-session region-backed kernel heaps (`(heap_base, KernelHeap meta ptr)`).
    pub region_heaps: PushLock<Vec<(usize, usize)>>,
}

impl Session {
    /// Read the registered Win32k callout routine address for this session (`0` if none).
    #[inline]
    pub fn win32_callout(&self) -> usize {
        self.win32_callout.load(Ordering::Acquire)
    }

    /// Install the Win32k callout routine address for this session.
    ///
    /// # Safety
    /// `addr` must be `0` or a valid `Win32CalloutFn` code address that remains
    /// mapped for as long as it is registered.
    #[inline]
    pub unsafe fn set_win32_callout(&self, addr: usize) {
        self.win32_callout.store(addr, Ordering::Release);
    }
}

const _: () = {
    assert!(offset_of!(Session, session_id) == 8);
};

/// Counted reference pinning a live [`Session`] (and its hardware `pdpt` frame)
/// against concurrent reclamation while the caller uses session views, images,
/// shadow tables, callouts, or region heaps.
pub struct SessionRef(*mut Session);

// SAFETY: `Session` fields are synchronized via `PushLock`s and atomics.
unsafe impl Send for SessionRef {}
// SAFETY: as above.
unsafe impl Sync for SessionRef {}

impl Deref for SessionRef {
    type Target = Session;
    #[inline]
    fn deref(&self) -> &Session {
        // SAFETY: `self` owns a positive `reference_count` pin on `self.0`.
        unsafe { &*self.0 }
    }
}

impl SessionRef {
    /// Convert into a raw non-zero provenance address without decrementing
    /// `reference_count` (paired with [`SessionRef::from_raw`]).
    pub fn into_raw(self) -> usize {
        let this = core::mem::ManuallyDrop::new(self);
        this.0.expose_provenance()
    }

    /// Reconstruct a [`SessionRef`] previously converted via [`SessionRef::into_raw`].
    ///
    /// # Safety
    /// `raw` must be a non-zero address returned by [`SessionRef::into_raw`]
    /// and not yet reconstructed.
    pub unsafe fn from_raw(raw: usize) -> Self {
        Self(core::ptr::with_exposed_provenance_mut(raw))
    }
}

impl Clone for SessionRef {
    fn clone(&self) -> Self {
        // SAFETY: `self` already holds a live reference, so count >= 1.
        unsafe { (*self.0).reference_count.fetch_add(1, Ordering::AcqRel) };
        Self(self.0)
    }
}

impl Drop for SessionRef {
    fn drop(&mut self) {
        // SAFETY: `self` owns one `reference_count` on `self.0`.
        let prev = unsafe { (*self.0).reference_count.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: last reference dropped after removal from `SESSIONS`.
            unsafe { teardown_and_free(self.0) };
        }
    }
}

/// Tear down every per-session resource owned by `dead` and free `dead` + its
/// PDPT frame.
///
/// # Safety
/// `dead` has been removed from [`SESSIONS`] and its `reference_count` reached `0`.
unsafe fn teardown_and_free(dead: *mut Session) {
    // SAFETY: exclusive ownership; no process or `SessionRef` points to `dead`.
    unsafe {
        let sid = (*dead).session_id;
        let pdpt = (*dead).pdpt;
        (*dead).win32_callout.store(0, Ordering::Release);
        crate::svc::shadow::drain_session_tables(&(*dead).shadow_tables);
        crate::rtl::heap::tear_down_session_heaps(&(*dead).region_heaps);
        crate::ldr::on_session_exit(sid, pdpt);
        crate::mm::session::tear_down_views(pdpt, &(*dead).views);
        crate::mm::session::free_session_pdpt(pdpt);
        drop(Box::from_raw(dead));
    }
}

/// Table of live sessions (Session 0 lives for the life of the machine;
/// non-zero sessions are reclaimed when their last member process exits and
/// all [`SessionRef`] borrows drop).
static SESSIONS: PushLock<SessionsTable> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::Sessions,
    SessionsTable(Vec::new()),
);

/// Session ID of the active local interactive console session (Session 0
/// initially; updated to Session 1 when interactive session boots or via
/// `RtlSetActiveConsoleId`).
// ATOMIC(stat): active console session ID
static ACTIVE_CONSOLE_ID: AtomicU32 = AtomicU32::new(0);

/// Return the active local console session ID.
pub fn active_console_id() -> u32 {
    ACTIVE_CONSOLE_ID.load(Ordering::Acquire)
}

/// Set the active local console session ID and mirror it to `KUSER_SHARED_DATA`.
pub fn set_active_console_id(session_id: u32) {
    ACTIVE_CONSOLE_ID.store(session_id, Ordering::Release);
    crate::ke::time::set_shared_active_console_id(session_id);
}

/// Set the active console session's foreground PID in `KUSER_SHARED_DATA`.
pub fn set_console_foreground_pid(pid: u64) {
    crate::ke::time::set_shared_console_foreground_pid(pid);
}

/// Look up or allocate the [`Session`] record for `session_id` and increment
/// its `process_refs` atomically under [`SESSIONS`] so it cannot be reclaimed
/// before the caller publishes `EPROCESS.Session`.
fn acquire_session_for_process(session_id: u32) -> Result<*mut Session, NTSTATUS> {
    let mut table = SESSIONS.lock();
    if let Some(&(_, ptr)) = table.0.iter().find(|&&(id, _)| id == session_id) {
        let raw: *mut Session = core::ptr::with_exposed_provenance_mut(ptr);
        // SAFETY: `raw` is live while `SESSIONS` is locked.
        unsafe { (*raw).process_refs.update(&mut table, |n| n + 1) };
        return Ok(raw);
    }
    if table.0.try_reserve(1).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let Some(pdpt) = crate::mm::alloc_frames(1) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let boxed = Box::new(Session {
        reference_count: AtomicU32::new(1),
        flags: 0,
        session_id,
        process_refs: nk_ke::LockedCell::new(1),
        pdpt,
        views: PushLock::ranked(
            crate::ex::pushlock::PassiveRank::SessionViews,
            SessionViews::new(),
        ),
        shadow_tables: PushLock::ranked(
            crate::ex::pushlock::PassiveRank::ShadowTables,
            [None, None],
        ),
        win32_callout: AtomicUsize::new(0),
        region_heaps: PushLock::ranked(crate::ex::pushlock::PassiveRank::RegionHeaps, Vec::new()),
    });
    let raw = Box::into_raw(boxed);
    table.0.push((session_id, raw.expose_provenance()));
    Ok(raw)
}

/// Decrement `process_refs` on `sess`, removing non-zero sessions from
/// [`SESSIONS`] once their last member process leaves and dropping the table's
/// `reference_count` (tearing down immediately if no [`SessionRef`] remains).
///
/// # Safety
/// `sess` must be null or a live `Session` whose `process_refs` includes the
/// caller's process.
unsafe fn release_session_for_process(sess: *mut Session) {
    if sess.is_null() {
        return;
    }
    let detached: Option<*mut Session> = {
        let mut table = SESSIONS.lock();
        // SAFETY: `sess` is kept alive by our `process_refs` count until decremented here.
        let (sid, prev) = unsafe {
            let prev = *(*sess).process_refs.get(&table);
            (*sess).process_refs.set(&mut table, prev - 1);
            ((*sess).session_id, prev)
        };
        if sid != 0 && prev == 1 {
            let addr = sess.addr();
            if let Some(pos) = table
                .0
                .iter()
                .position(|&(id, ptr)| id == sid && ptr == addr)
            {
                table.0.swap_remove(pos);
                if table.0.is_empty() {
                    table.0.shrink_to_fit();
                }
                Some(sess)
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(dead) = detached {
        // Drop the table's `reference_count`; if any `SessionRef` is still
        // alive, its `Drop` will run `teardown_and_free(dead)` instead.
        // SAFETY: `dead` was just removed from `SESSIONS` which owned 1 ref.
        let prev_ref = unsafe { (*dead).reference_count.fetch_sub(1, Ordering::AcqRel) };
        if prev_ref == 1 {
            // SAFETY: zero references remain.
            unsafe { teardown_and_free(dead) };
        }
    }
}

/// Return the session ID of the current (or attached) process, or `None` if it
/// belongs to no session (e.g. the System process). Wait-free and safe at any
/// IRQL.
pub fn current_session_id() -> Option<u32> {
    let proc_ptr = super::process::current_ptr();
    if proc_ptr.is_null() {
        return None;
    }
    // SAFETY: `PsGetCurrentProcess` returns a live `EPROCESS`.
    unsafe { super::process::session_id_opt(proc_ptr.cast()) }
}

#[cfg(feature = "selftest")]
/// Pool `(blocks, bytes)` held permanently by allocated session records and
/// their view-table arrays (excluded from per-test leak checks).
pub fn storage() -> (usize, usize) {
    let table = SESSIONS.read();
    let mut blocks = usize::from(table.0.capacity() != 0);
    let mut bytes = table.0.capacity() * size_of::<(u32, usize)>();
    for &(_, ptr) in table.0.iter() {
        blocks += 1;
        bytes += size_of::<Session>();
        let sess: *const Session = core::ptr::with_exposed_provenance(ptr);
        // SAFETY: `sess` is live while `SESSIONS` is read-locked.
        let (vb, vbytes) = unsafe { (*sess).views.lock().storage() };
        blocks += vb;
        bytes += vbytes;
        // SAFETY: as above.
        let rh_cap = unsafe { (*sess).region_heaps.read().capacity() };
        if rh_cap != 0 {
            blocks += 1;
            bytes += rh_cap * size_of::<(usize, usize)>();
        }
    }
    let (sb, sbytes) = crate::mm::session::system_views_storage();
    (blocks + sb, bytes + sbytes)
}

/// Acquire a counted [`SessionRef`] for `session_id` if that session is
/// currently live, or `None` otherwise.
pub fn session_ref(session_id: u32) -> Option<SessionRef> {
    let table = SESSIONS.read();
    let &(_, ptr) = table.0.iter().find(|&&(id, _)| id == session_id)?;
    let raw: *mut Session = core::ptr::with_exposed_provenance_mut(ptr);
    // SAFETY: `raw` is live while `SESSIONS.read()` is held.
    let bumped = unsafe {
        (*raw)
            .reference_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c > 0).then_some(c + 1)
            })
            .is_ok()
    };
    bumped.then_some(SessionRef(raw))
}

/// Acquire a counted [`SessionRef`] for the current (or attached) process's
/// session, or `None` if the process belongs to no session.
///
/// Synchronized under `SESSIONS.read()` so `release_session_for_process`
/// (which acquires `SESSIONS.lock()` exclusively before dropping the session's
/// last reference) can never free the session beneath this lookup.
pub fn current_session_ref() -> Option<SessionRef> {
    let proc_ptr = super::process::current_ptr();
    if proc_ptr.is_null() {
        return None;
    }
    let _guard = SESSIONS.read();
    // SAFETY: `proc_ptr` is a live `EPROCESS`; `SESSIONS.read()` prevents any
    // concurrent `release_session_for_process` from freeing `raw` before we
    // bump `reference_count`.
    let raw = unsafe { super::process::load_session_ptr(proc_ptr.cast()) }.cast::<Session>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is live while `SESSIONS.read()` is held.
    let bumped = unsafe {
        (*raw)
            .reference_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c > 0).then_some(c + 1)
            })
            .is_ok()
    };
    bumped.then_some(SessionRef(raw))
}

/// Clear every session's `win32_callout` (selftest-only cleanup helper).
#[cfg(feature = "selftest")]
pub(super) fn clear_all_win32_callouts_for_test() {
    let table = SESSIONS.read();
    for &(_, ptr) in table.0.iter() {
        let sess: *const Session = core::ptr::with_exposed_provenance(ptr);
        // SAFETY: `sess` is live while `SESSIONS.read()` is held.
        unsafe { (*sess).win32_callout.store(0, Ordering::Release) };
    }
}

/// Monotonic session-ID counter for `PROCESS_CREATE_FLAGS_CREATE_SESSION` and
/// `SystemSessionCreate` (`0` for the first Session 0 leader, `1` for the first
/// interactive user session, etc.).
// ATOMIC(stat): monotonic session ID generator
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
/// PDPT in PML4 slot 498, updates `EPROCESS.Session`, `Process::session_id`,
/// `PEB.SessionId` (if a user process with a mapped PEB), and the process's
/// primary token session ID.
///
/// # Safety
/// `proc_body` must be a live `EPROCESS`.
pub unsafe fn set_process_session(
    proc_body: *mut super::process::Process,
    session_id: u32,
) -> NTSTATUS {
    let sess = match acquire_session_for_process(session_id) {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: per the contract; swap `EPROCESS.Session` atomically inside
    // `space.lock()` so concurrent `set_process_session` / `detach_process_session`
    // calls can never double-release the same `old_sess`.
    let old_sess = unsafe {
        let old = if proc_body != super::process::system()
            && let Some(space) = super::process::address_space(proc_body)
        {
            let _guard = space.lock();
            let prev = super::process::swap_session_ptr(proc_body, sess.cast());
            super::process::set_session_id_opt(proc_body, Some(session_id));
            arch::set_session_pdpt(space.root(), (*sess).pdpt);
            prev
        } else {
            let prev = super::process::swap_session_ptr(proc_body, sess.cast());
            super::process::set_session_id_opt(proc_body, Some(session_id));
            prev
        };

        // Update primary token's session ID as well (Windows keeps them aligned).
        let tok = super::process::PsReferencePrimaryToken(proc_body);
        if !tok.is_null() {
            (&*tok).set_session_id(session_id);
            crate::ob::object::dereference(tok.cast());
        }

        // Update `PEB.SessionId` if this is a user process with a mapped PEB.
        super::user::update_peb_session_id(proc_body, session_id);
        old.cast::<Session>()
    };
    if !old_sess.is_null() {
        // SAFETY: `old_sess` was atomically taken from `proc_body`.
        unsafe { release_session_for_process(old_sess) };
    }
    STATUS_SUCCESS
}

/// Detach a live `EPROCESS` from its current session (`SystemSessionDetach`):
/// clears `EPROCESS.Session`, unmaps PML4[498] (if non-System), resets cached
/// session ID, and releases the process's `process_refs` pin on the old session.
///
/// # Safety
/// `proc_body` must be a live `EPROCESS`.
pub unsafe fn detach_process_session(proc_body: *mut super::process::Process) {
    // SAFETY: per the contract; swap atomically under `space.lock()`.
    let old_sess = unsafe {
        if proc_body != super::process::system()
            && let Some(space) = super::process::address_space(proc_body)
        {
            let _guard = space.lock();
            let prev = super::process::swap_session_ptr(proc_body, core::ptr::null_mut());
            super::process::set_session_id_opt(proc_body, None);
            arch::set_session_pdpt(space.root(), 0);
            prev
        } else {
            let prev = super::process::swap_session_ptr(proc_body, core::ptr::null_mut());
            super::process::set_session_id_opt(proc_body, None);
            prev
        }
    }
    .cast::<Session>();
    if !old_sess.is_null() {
        // SAFETY: `old_sess` was atomically taken from `proc_body`.
        unsafe { release_session_for_process(old_sess) };
    }
}

/// Detach an exiting `EPROCESS` from its session (called from `process::deleted`
/// after its `AddressSpace` is dropped so no PML4 still references `Session::pdpt`).
///
/// # Safety
/// `proc_body` is an `EPROCESS` being deleted with exclusive ownership.
pub unsafe fn leave_process_session(proc_body: *mut super::process::Process) {
    // SAFETY: per the contract.
    let old_sess = unsafe {
        let prev = super::process::swap_session_ptr(proc_body, core::ptr::null_mut());
        super::process::set_session_id_opt(proc_body, None);
        prev
    }
    .cast::<Session>();
    if !old_sess.is_null() {
        // SAFETY: `old_sess` was owned by `proc_body`.
        unsafe { release_session_for_process(old_sess) };
    }
}

/// Body of a `SESSION_TYPE` kernel object (`\KernelObjects\Session<N>`).
#[repr(C)]
pub(super) struct SessionObject {
    session_id: u32,
}

// SAFETY: `SESSION_TYPE` bodies are `SessionObject` initialized before publication.
unsafe impl crate::ob::object::TypedBody for SessionObject {
    const TYPE: &'static crate::ob::object::ObjectType = &crate::ob::object::SESSION_TYPE;
}

crate::define_right!(SessionObject =>
    struct SessionModifyAccess = 0x0002;
);

// SAFETY: `SessionObject` is NK-private with immutable `session_id` and atomic
// `state`/`sequence`.
unsafe impl crate::ob::object::SafeBody for SessionObject {}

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
pub(crate) fn open_session(
    rq: &crate::svc::capture::Requestor<'_>,
    session_handle: crate::svc::capture::UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: crate::svc::capture::UserIn<'_, nk_ntabi::ob::OBJECT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    use nk_ntabi::ob::OBJ_INHERIT;

    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let wide = oa.into_name().ok_or(STATUS_OBJECT_NAME_INVALID)?;

    let found =
        crate::ob::open_by_name_typed::<SessionObject>(root, &wide, oa_attrs, desired_access, rq);
    let (held, granted) = match found {
        Ok(ok) => ok,
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => {
            if rq.is_user()
                && !crate::se::access::has_privilege_id(
                    nk_se::token::SE_CREATE_PERMANENT_PRIVILEGE,
                    rq,
                )
            {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            const KERNEL_OBJECTS_PREFIX: &str = "\\KernelObjects\\";
            let prefix: Vec<u16> = KERNEL_OBJECTS_PREFIX.encode_utf16().collect();
            let under_kernel_objects = root.is_null()
                && wide
                    .get(..prefix.len())
                    .is_some_and(|head| nk_rtl::names_equal(head, &prefix));
            if !under_kernel_objects {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            let sid = parse_session_id_from_name(&wide).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
            let start = crate::ob::resolve_namespace_root(root, false, rq)?;
            let leaf = crate::ob::leaf(&wide);
            let obj = crate::ob::object::create_named_in_place(
                leaf,
                crate::ob::object::InitValue(SessionObject { session_id: sid }),
            )
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            // SAFETY: caller passed `SeCreatePermanentPrivilege` above; kernel
            // creates the `\KernelObjects\Session*` entry on demand.
            let kern_rq = unsafe { crate::svc::capture::Requestor::kernel() };
            let inserted =
                crate::ob::insert_named_typed(start.as_ref(), &wide, obj, true, true, &kern_rq)?;
            drop(start);
            let (held, granted, _) = inserted.authorize_or_resolve(
                desired_access,
                rq,
                (oa_attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
            )?;
            (held, granted)
        }
        Err(st) => return Err(st),
    };

    let kernel_handle = crate::ob::handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = crate::ob::handle::PendingHandle::reserve_typed(
        &held,
        granted,
        nk_ob::handles::Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(session_handle)?;
    Ok(STATUS_SUCCESS)
}

/// `NtNotifyChangeSession`: validate `LSM` (`lsm.dll`) session lifecycle
/// notifications and update `active_console_id` on `IO_SESSION_EVENT_CONNECTED`
/// (session state/sequence numbers are not queried by NK; see `doc/design/absent.md`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_session(
    rq: &crate::svc::capture::Requestor<'_>,
    session_handle: nk_ntabi::ob::Handle,
    change_sequence_number: u32,
    change_time_stamp: crate::svc::capture::UserIn<'_, i64>,
    event: u32,
    new_state: u32,
    _previous_state: u32,
    payload: crate::svc::capture::UserInBuf<'_>,
    payload_size: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    const IO_SESSION_EVENT_CONNECTED: u32 = 3;

    if rq.is_user() && !crate::se::access::has_privilege_id(nk_se::token::SE_TCB_PRIVILEGE, rq) {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    let _ = change_time_stamp.read_opt()?;
    if payload_size > 0 {
        if payload.is_null() || payload_size > 65536 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if rq.is_user() {
            payload.probe_read(payload_size as usize, 1)?;
        }
    }
    let held = crate::ob::handle::lookup::<SessionObject, SessionModifyAccess>(session_handle, rq)?;
    let _ = (new_state, change_sequence_number);
    if event == IO_SESSION_EVENT_CONNECTED && held.session_id != 0 {
        set_active_console_id(held.session_id);
    }
    Ok(STATUS_SUCCESS)
}
