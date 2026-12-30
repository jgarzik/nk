//! Win32k kernel callout registration (`PsEstablishWin32Callouts`), GUI thread
//! conversion (`PsConvertToGuiThread`), and process/thread Win32 exit callouts.
//!
//! On Windows 10 19045 x86-64, `win32k!DriverEntry` calls
//! `PsEstablishWin32Callouts(W32CalloutDispatchThunk)` once with a single
//! unified dispatch function:
//! `NTSTATUS fn(PVOID Context, ULONG CalloutType, PVOID Params)`.
//!
//! No header and no public symbol gives the callouts' numbers or parameters.
//! In the window-system scenarios Microsoft's `win32k.sys` takes 0 to 2, 8
//! to 0x0A, 0x0C, 0x0D, 0x0F, 0x10 and 0x1B to 0x1D as NK sends them, and its
//! window stations, desktops and GUI threads work; most others are not
//! exercised (`doc/BUGS.md`). Callout 6 is as seen at the calls Windows'
//! kernel makes when a job is restricted, joined and deleted. The first two:
//! - `0`: Process callout (`WIN32_PROCESS_CALLOUT_PARAMS { process, initialize }`)
//! - `1`: Thread callout  (`WIN32_THREAD_CALLOUT_PARAMS  { thread, callout_type }`)
//!   where `callout_type == 0` initializes and `1` exits.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::status::*;

/// `Process::win32_callout_state` values.
const WIN32_STATE_UNINIT: u8 = 0;
const WIN32_STATE_INITING: u8 = 1;
const WIN32_STATE_READY: u8 = 2;
const WIN32_STATE_EXITED: u8 = 3;

/// Per-object `own_front` prefix for Win32k OB object types recording the
/// session in which the object was created (`0` = unset, `sid + 1` = session
/// `sid`). Kept before `OBJECT_HEADER` so no Windows ABI offset changes.
#[repr(C, align(16))]
struct Win32ObjectPrefix {
    // ATOMIC(protocol(Lock-Free Publication and Claims)): creating session id + 1 published once at object creation, read on delete
    session_plus_one: AtomicU64,
    _pad: u64,
}

/// Aligned byte size of [`Win32ObjectPrefix`] registered as `own_front` on
/// Win32k OB object types (`WINDOW_STATION_TYPE`, `DESKTOP_TYPE`,
/// `COMPOSITION_TYPE`, `RAW_INPUT_MANAGER_TYPE`, `CORE_MESSAGING_TYPE`,
/// `ACTIVATION_TYPE`).
pub(super) const WIN32_OBJECT_FRONT: usize = core::mem::size_of::<Win32ObjectPrefix>();

/// Whether `ty` is one of the Win32k OB object types that registers
/// [`WIN32_OBJECT_FRONT`].
fn is_win32_object_type(ty: &'static crate::object::object::ObjectType) -> bool {
    use crate::object::object;
    core::ptr::eq(ty, &raw const object::WINDOW_STATION_TYPE)
        || core::ptr::eq(ty, &raw const object::DESKTOP_TYPE)
        || core::ptr::eq(ty, &raw const object::COMPOSITION_TYPE)
        || core::ptr::eq(ty, &raw const object::RAW_INPUT_MANAGER_TYPE)
        || core::ptr::eq(ty, &raw const object::CORE_MESSAGING_TYPE)
        || core::ptr::eq(ty, &raw const object::ACTIVATION_TYPE)
}

/// Record the creating session on a freshly allocated Win32k OB object so
/// deferred deletion (e.g. `ObDereferenceObjectDeferDelete` on a System worker
/// thread) still dispatches its `win32k` delete callout in that session.
///
/// # Safety
/// `body` is a live OB object of type `ty`.
pub(crate) unsafe fn record_created_session(
    ty: &'static crate::object::object::ObjectType,
    body: *mut u8,
) {
    if !is_win32_object_type(ty) {
        return;
    }
    let Some(sid) = super::session::current_session_id() else {
        return;
    };
    // SAFETY: `body` is a live OB object whose type registered `WIN32_OBJECT_FRONT`.
    let raw = unsafe { crate::object::object::own_record(body) };
    // SAFETY: `raw` is 16-byte aligned and zero-initialized inside `body`'s pool block.
    let prefix = unsafe { &*raw.cast::<Win32ObjectPrefix>() };
    prefix
        .session_plus_one
        .compare_exchange(0, u64::from(sid) + 1, Ordering::AcqRel, Ordering::Relaxed)
        .ok();
}

/// Read the recorded owning session for a Win32k OB object, if any.
///
/// # Safety
/// `body` is a live (or deleting) Win32k OB object whose type registered
/// [`WIN32_OBJECT_FRONT`].
unsafe fn object_session(body: *mut c_void) -> Option<u32> {
    if body.is_null() {
        return None;
    }
    // SAFETY: `body` is a Win32k OB object whose type registered `WIN32_OBJECT_FRONT`.
    let raw = unsafe { crate::object::object::own_record(body.cast()) };
    // SAFETY: `raw` is 16-byte aligned inside `body`'s pool block.
    let encoded = unsafe { &*raw.cast::<Win32ObjectPrefix>() }
        .session_plus_one
        .load(Ordering::Acquire);
    if encoded == 0 {
        None
    } else {
        u32::try_from(encoded - 1).ok()
    }
}

/// Run `tell` inside `session`, attaching to a live member process of `session`
/// when the calling thread is in a different session (or System). Returns
/// `STATUS_SUCCESS` when `session` has no live process left.
fn in_session(session: Option<u32>, tell: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
    if super::session::current_session_id() == session {
        return tell();
    }
    let mut member = None;
    super::cid::for_each_user_process(|process| {
        if process.session_id_opt() == session {
            member = Some(process.clone_ref());
        }
        member.is_none()
    });
    member.map_or(STATUS_SUCCESS, |member| {
        crate::kcore::seh::drop_on_unwind(member, |member| {
            super::process::with_attached_process(member, |_| tell())
        })
    })
}

/// Callout 0 (`PsW32CalloutProcess`): process creation / GUI conversion / exit.
pub(crate) const CALLOUT_PROCESS: u32 = 0;
/// Callout 1 (`PsW32CalloutThread`): thread GUI conversion / exit.
pub(crate) const CALLOUT_THREAD: u32 = 1;
/// Callout 2 (`PsW32CalloutGlobalAtomTable`): query the current window
/// station's `RTL_ATOM_TABLE` handle (`params: *mut *mut c_void`).
pub(crate) const CALLOUT_GLOBAL_ATOM_TABLE: u32 = 2;
/// Callout 6: what becomes of a job with user-interface limits.
const CALLOUT_JOB: u32 = 6;
/// Callout `0x20`: error reporting starts for a
/// process; the parameter is the `EPROCESS` itself.
const CALLOUT_WER_START: u32 = 0x20;

/// Parameter block for [`CALLOUT_PROCESS`].
#[repr(C)]
pub(crate) struct Win32ProcessCalloutParams {
    pub process: *mut c_void,
    pub initialize: u32,
    pub _pad: u32,
}

/// Parameter block for [`CALLOUT_THREAD`].
#[repr(C)]
pub(crate) struct Win32ThreadCalloutParams {
    pub thread: *mut c_void,
    /// `0` = `PsW32ThreadCalloutInitialize`, `1` = `PsW32ThreadCalloutExit`.
    pub callout_type: u32,
    pub _pad: u32,
}

/// Parameter block for [`CALLOUT_JOB`].
#[repr(C)]
struct Win32JobCalloutParams {
    job: *mut c_void,
    kind: u32,
    _pad: u32,
    /// The limits (`JOB_OBJECT_UILIMIT_*`), or the `EPROCESS`.
    data: usize,
}

const _: () = {
    assert!(core::mem::offset_of!(Win32JobCalloutParams, kind) == 0x8);
    assert!(core::mem::offset_of!(Win32JobCalloutParams, data) == 0x10);
};

/// What [`job_changed`] tells of a job.
pub(super) enum JobChange<'a> {
    /// Its user-interface limits are set, or lifted with 0.
    Limits(u32),
    /// A process with a Win32 part joins it.
    Joined(&'a super::process::Process),
    /// It is deleted.
    Deleted,
}

/// Global (non-session / System process) Win32k callout routine used only by
/// callers outside any session; session-scoped callouts live directly on
/// `ps::session::Session::win32_callout`.
// ATOMIC(protocol(Lock-Free Publication and Claims)): fallback Win32k callout table published atomically
pub(super) static GLOBAL_WIN32_CALLOUT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// Look up the Win32k callout dispatcher for the current session (falling back
/// to a non-session global registration or Session 0's `win32k.sys` callout,
/// since `win32k!DriverEntry` calls `PsEstablishWin32Callouts` once on initial
/// load and `invoke_callout` verifies `win32k.sys` is mapped in the caller's
/// session before calling any session-space address).
fn current_callout_ptr() -> *mut c_void {
    let cur = super::session::current_session_ref();
    if let Some(ref sess) = cur {
        let a = sess.win32_callout();
        if !a.is_null() {
            return a;
        }
        let g = GLOBAL_WIN32_CALLOUT.load(Ordering::Acquire);
        if !g.is_null() {
            return g;
        }
        if sess.session_id != 0 {
            return super::session::session_ref(0)
                .map_or(core::ptr::null_mut(), |s0| s0.win32_callout());
        }
        return core::ptr::null_mut();
    }
    let g = GLOBAL_WIN32_CALLOUT.load(Ordering::Acquire);
    if !g.is_null() {
        return g;
    }
    super::session::session_ref(0).map_or(core::ptr::null_mut(), |s0| s0.win32_callout())
}

#[cfg(feature = "selftest")]
/// Clear any registered Win32 callout (for kernel self-tests only).
pub(crate) fn clear_for_test() {
    GLOBAL_WIN32_CALLOUT.store(core::ptr::null_mut(), Ordering::Release);
    super::session::clear_all_win32_callouts_for_test();
}

/// Invoke the registered Win32k callout dispatcher if one is established,
/// pinning the current [`super::session::SessionRef`] across the callout and
/// releasing it via an SEH undo guard on exception unwind. Without a
/// dispatcher there is nothing to tell, and the answer is success.
///
/// # Safety
/// `params` must match the parameter layout expected for `callout_type`.
pub(crate) unsafe fn invoke_callout(callout_type: u32, params: *mut c_void) -> NTSTATUS {
    // SAFETY: forwarded caller contract.
    unsafe { try_invoke_callout(callout_type, params) }.unwrap_or(STATUS_SUCCESS)
}

/// As [`invoke_callout`], but `None` when no dispatcher is established for
/// the current session (none registered, or `win32k.sys` not mapped in it).
///
/// # Safety
/// `params` must match the parameter layout expected for `callout_type`.
unsafe fn try_invoke_callout(callout_type: u32, params: *mut c_void) -> Option<NTSTATUS> {
    let raw = current_callout_ptr();
    if raw.is_null() {
        return None;
    }
    let sess_slot: Option<super::session::SessionRef> =
        if crate::memory::session::is_session_address(raw.addr() as u64) {
            let sess = super::session::current_session_ref()?;
            if !crate::loader::is_session_image_mapped("win32k.sys", sess.session_id) {
                return None;
            }
            Some(sess)
        } else {
            None
        };
    Some(crate::kcore::seh::drop_on_unwind(sess_slot, |_| {
        // SAFETY: `raw` is a registered `Win32CalloutFn`; any `SessionRef` pin
        // is owned by `drop_on_unwind` across the callout.
        let ret = unsafe {
            crate::kcore::seh::call(
                raw as usize,
                [0, callout_type as usize, params as usize, 0],
                &crate::kcore::seh::Guard::Nothing,
            )
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "NTSTATUS return value occupies the low 32 bits of the return register"
        )]
        let status = ret as NTSTATUS;
        status
    }))
}

/// `NtSetSystemInformation(SystemWin32WerStartCallout)`: tell the Win32
/// subsystem of `process`'s session that error reporting is starting for
/// `process` (`PsInvokeWin32Callout(0x20, process)`, run in
/// that session). A process in no session has no one to tell: success. A
/// session without a Win32 subsystem answers `STATUS_INVALID_PARAMETER`, as
/// Windows' empty callback block does.
pub(crate) fn wer_start(process: &super::process::Process) -> NTSTATUS {
    let Some(session) = process.session_id_opt() else {
        return STATUS_SUCCESS;
    };
    if super::session::current_session_id() != Some(session) {
        // Windows attaches to the target's session to call its Win32
        // subsystem; NK cannot yet run code attached to another session.
        if crate::debug::trace_miss() {
            crate::debug::print(format_args!(
                "ex: WER start callout for a process in session {session}, not the caller's\n"
            ));
        }
        return STATUS_NOT_IMPLEMENTED;
    }
    let target = core::ptr::from_ref(process).cast_mut().cast();
    // SAFETY: `CALLOUT_WER_START` takes the `EPROCESS` itself as its parameter.
    unsafe { try_invoke_callout(CALLOUT_WER_START, target) }.unwrap_or(STATUS_INVALID_PARAMETER)
}

/// Tell the Win32 subsystem of `session` what becomes of `job`. It keeps its
/// own record of each job with user-interface limits, from the first
/// [`JobChange::Limits`] to [`JobChange::Deleted`], and refuses to convert a
/// process in a limited job it has no record of.
pub(super) fn job_changed(
    job: *mut super::job::Job,
    session: Option<u32>,
    change: &JobChange<'_>,
) -> NTSTATUS {
    let (kind, data) = match change {
        JobChange::Limits(limits) => (0, *limits as usize),
        JobChange::Joined(process) => (1, core::ptr::from_ref(*process).addr()),
        JobChange::Deleted => (2, 0),
    };
    let tell = || {
        let mut params = Win32JobCalloutParams {
            job: job.cast(),
            kind,
            _pad: 0,
            data,
        };
        // SAFETY: `params` matches `CALLOUT_JOB`.
        unsafe { invoke_callout(CALLOUT_JOB, (&raw mut params).cast()) }
    };
    in_session(session, tell)
}

/// Convert the current thread (and its owning process, if not yet converted)
/// to a GUI thread on its first Win32k shadow system call (`PsConvertToGuiThread`).
pub(crate) fn ensure_gui_thread() -> NTSTATUS {
    // Fast path: already converted.
    if !super::process::current_win32_thread().is_null() {
        return STATUS_SUCCESS;
    }
    if current_callout_ptr().is_null() {
        return STATUS_SUCCESS;
    }
    let Some(cp) = super::process::CurrentProcess::get() else {
        return STATUS_INVALID_PARAMETER;
    };
    let init_st = cp.with(|proc| {
        let state = proc.win32_callout_state();
        let owner = proc.win32_init_owner();
        let me = crate::kcore::pcr::current_thread().cast::<c_void>();
        loop {
            match state.compare_exchange(
                WIN32_STATE_UNINIT,
                WIN32_STATE_INITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    owner.store(me, Ordering::Release);
                    /// # Safety
                    /// `ctx` points to the live current [`super::process::Process`].
                    unsafe fn reset_callout_state(ctx: *mut c_void) {
                        // SAFETY: `ctx` points to the live current `Process`.
                        let p = unsafe { &*ctx.cast::<super::process::Process>() };
                        p.win32_init_owner()
                            .store(core::ptr::null_mut(), Ordering::Release);
                        p.win32_callout_state()
                            .compare_exchange(
                                WIN32_STATE_INITING,
                                WIN32_STATE_UNINIT,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .ok();
                    }
                    let mut pparams = Win32ProcessCalloutParams {
                        process: core::ptr::from_ref(proc).cast_mut().cast(),
                        initialize: 1,
                        _pad: 0,
                    };
                    let run_callout = || {
                        // SAFETY: `pparams` matches `CALLOUT_PROCESS` and stays pinned on this stack.
                        unsafe { invoke_callout(CALLOUT_PROCESS, (&raw mut pparams).cast()) }
                    };
                    // SAFETY: `with_undo` clears `win32_init_owner` and resets
                    // `win32_callout_state` from `INITING -> UNINIT` if `win32k`
                    // raises SEH; no `Drop` owners are live across the call.
                    let st = unsafe {
                        crate::kcore::seh::with_undo(
                            reset_callout_state,
                            core::ptr::from_ref(proc).cast_mut().cast(),
                            run_callout,
                        )
                    };
                    owner.store(core::ptr::null_mut(), Ordering::Release);
                    if !nt_success(st) && st != STATUS_ALREADY_WIN32 {
                        state
                            .compare_exchange(
                                WIN32_STATE_INITING,
                                WIN32_STATE_UNINIT,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .ok();
                        if crate::debug::trace_miss() {
                            kprintln!("win32: CALLOUT_PROCESS failed st={st:#x}");
                        }
                        return st;
                    }
                    state
                        .compare_exchange(
                            WIN32_STATE_INITING,
                            WIN32_STATE_READY,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .ok();
                    return STATUS_SUCCESS;
                }
                Err(WIN32_STATE_READY) => return STATUS_SUCCESS,
                Err(WIN32_STATE_EXITED) => return STATUS_PROCESS_IS_TERMINATING,
                Err(_) => {
                    crate::kcore::thread::yield_now();
                }
            }
        }
    });
    if !nt_success(init_st) {
        return init_st;
    }
    let thread_ptr = crate::kcore::pcr::current_thread().cast::<c_void>();
    let mut tparams = Win32ThreadCalloutParams {
        thread: thread_ptr,
        callout_type: 0, // PsW32ThreadCalloutInitialize
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    let st = unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) };
    if !nt_success(st) && crate::debug::trace_miss() {
        kprintln!("win32: CALLOUT_THREAD failed st={st:#x}");
    }
    st
}

/// Query the current window station's global atom table via win32k callout 2.
/// Returns null if no Win32k callout is registered, if the callout lives in
/// session space and `win32k.sys` is not mapped in the caller's session, or if
/// the caller has no window station atom table.
pub(crate) fn query_global_atom_table() -> *mut c_void {
    let raw = current_callout_ptr();
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    if crate::memory::session::is_session_address(raw.addr() as u64) {
        let Some(sid) = super::session::current_session_id() else {
            return core::ptr::null_mut();
        };
        if !crate::loader::is_session_image_mapped("win32k.sys", sid) {
            return core::ptr::null_mut();
        }
    }
    let mut table: *mut c_void = core::ptr::null_mut();
    // SAFETY: `CALLOUT_GLOBAL_ATOM_TABLE` takes `*mut *mut c_void`: win32k
    // stores the window station's atom table there.
    let st = unsafe { invoke_callout(CALLOUT_GLOBAL_ATOM_TABLE, (&raw mut table).cast()) };
    if nt_success(st) {
        table
    } else {
        core::ptr::null_mut()
    }
}

/// Release `WIN32_STATE_INITING` if `thread` terminated while inside
/// `CALLOUT_PROCESS(initialize = 1)`, preventing a subsequent `on_process_exit`
/// from spinning forever on a claim only `thread` could clear.
pub(crate) fn release_init_claim_for_thread(
    process: &super::process::Process,
    thread: *const crate::kcore::thread::Thread,
) {
    if process
        .win32_init_owner()
        .compare_exchange(
            thread.cast_mut().cast(),
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        process
            .win32_callout_state()
            .compare_exchange(
                WIN32_STATE_INITING,
                WIN32_STATE_UNINIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok();
    }
}

/// Invoke Win32k thread-exit cleanup if `thread` was converted to a Win32 thread.
pub(crate) fn on_thread_exit(thread: &crate::kcore::thread::Thread) {
    if current_callout_ptr().is_null() {
        return;
    }
    if super::process::thread_win32_thread(thread).is_null() {
        return;
    }
    let mut tparams = Win32ThreadCalloutParams {
        thread: core::ptr::from_ref(thread).cast_mut().cast(),
        callout_type: 1, // PsW32ThreadCalloutExit
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    let _ = unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) };
}

/// Invoke Win32k process-exit cleanup at most once if `process` was converted
/// to a Win32 process. Guarded by `win32_callout_state -> WIN32_STATE_EXITED`
/// so `process::deleted` (where `EPROCESS.PointerCount == 0`) cannot re-invoke
/// `CALLOUT_PROCESS(initialize = 0)` after `finalize_process_exit` already ran.
pub(crate) fn on_process_exit(process: &super::process::Process) {
    let state = process.win32_callout_state();
    let me = crate::kcore::pcr::current_thread();
    loop {
        match state.load(Ordering::Acquire) {
            WIN32_STATE_EXITED => return,
            WIN32_STATE_INITING => {
                if process.win32_init_owner().load(Ordering::Acquire) == me.cast() {
                    release_init_claim_for_thread(process, me.cast());
                } else {
                    crate::kcore::thread::yield_now();
                }
            }
            cur => {
                if state
                    .compare_exchange(cur, WIN32_STATE_EXITED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
        }
    }
    if !process.has_win32_process() {
        return;
    }
    // `with_attached_process` switches to `process`'s session space when needed
    // and guarantees detach even if `win32k` raises SEH.
    super::process::with_attached_process(process, |_| {
        if !current_callout_ptr().is_null() {
            let mut pparams = Win32ProcessCalloutParams {
                process: core::ptr::from_ref(process).cast_mut().cast(),
                initialize: 0,
                _pad: 0,
            };
            // SAFETY: `pparams` matches `CALLOUT_PROCESS`.
            let _ = unsafe { invoke_callout(CALLOUT_PROCESS, (&raw mut pparams).cast()) };
        }
    });
}

// ---- Win32k OB object type callout procedures (Windows 10 19045) -----------

#[repr(C)]
struct Win32OpenParams {
    open_reason: u32,
    _pad: u32,
    process: *mut c_void,
    object: *mut c_void,
    granted_access: u32,
    handle_count: u32,
}

#[repr(C)]
struct Win32CloseParams {
    process: *mut c_void,
    object: *mut c_void,
    process_handle_count: u32,
    system_handle_count: u32,
}

#[repr(C)]
struct Win32OkayToCloseParams {
    process: *mut c_void,
    object: *mut c_void,
    handle: *mut c_void,
    previous_mode: crate::syscall::capture::PreviousMode,
    _pad: [u8; 7],
}

#[repr(C)]
struct Win32ParseParams {
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: crate::syscall::capture::PreviousMode,
    _pad: [u8; 3],
    attributes: u32,
    complete_name: *mut nk_ntabi::io::UNICODE_STRING,
    remaining_name: *mut nk_ntabi::io::UNICODE_STRING,
    context: *mut c_void,
    security_qos: *mut c_void,
    object: *mut *mut c_void,
}

/// Dispatch an OB open procedure for a Win32k object type.
///
/// # Safety
/// Called by the object manager with valid object/access pointers.
unsafe fn win32_open_common(
    callout: u32,
    open_reason: u32,
    process: *mut c_void,
    object: *mut c_void,
    granted_access: *mut u32,
    handle_count: u32,
) -> NTSTATUS {
    let mut params = Win32OpenParams {
        open_reason,
        _pad: 0,
        process,
        object,
        granted_access: if granted_access.is_null() {
            0
        } else {
            // SAFETY: per OB_OPEN_METHOD contract.
            unsafe { granted_access.read_unaligned() }
        },
        handle_count,
    };
    // SAFETY: `params` matches Windows' `WIN32_OPENMETHOD_PARAMETERS`.
    unsafe { invoke_callout(callout, (&raw mut params).cast()) }
}

/// Dispatch an OB close procedure for a Win32k object type.
///
/// # Safety
/// Called by the object manager with valid object pointers.
unsafe fn win32_close_common(
    callout: u32,
    process: *mut c_void,
    object: *mut c_void,
    process_handle_count: usize,
    system_handle_count: usize,
) {
    let mut params = Win32CloseParams {
        process,
        object,
        process_handle_count: u32::try_from(process_handle_count).unwrap_or(u32::MAX),
        system_handle_count: u32::try_from(system_handle_count).unwrap_or(u32::MAX),
    };
    // SAFETY: `params` matches Windows' `WIN32_CLOSEMETHOD_PARAMETERS`.
    let _ = unsafe { invoke_callout(callout, (&raw mut params).cast()) };
}

/// Dispatch an OB okay-to-close procedure for a Win32k object type.
///
/// # Safety
/// Called by the object manager with valid pointers.
unsafe fn win32_okay_to_close_common(
    callout: u32,
    process: *mut c_void,
    object: *mut c_void,
    handle: *mut c_void,
    previous_mode: crate::syscall::capture::PreviousMode,
) -> u8 {
    let mut params = Win32OkayToCloseParams {
        process,
        object,
        handle,
        previous_mode,
        _pad: [0; 7],
    };
    // SAFETY: `params` matches Windows' `WIN32_OKAYTOCLOSEMETHOD_PARAMETERS`.
    let st = unsafe { invoke_callout(callout, (&raw mut params).cast()) };
    u8::from(nt_success(st))
}

/// Dispatch an OB delete procedure for a Win32k object type, attaching to the
/// object's creating session when deletion was deferred to a System worker
/// thread (`ObDereferenceObjectDeferDelete` or `PASSIVE_LEVEL` deferral) or
/// triggered from another session.
///
/// # Safety
/// Called by OB on object deletion for a Win32k OB object type registering
/// [`WIN32_OBJECT_FRONT`].
unsafe fn win32_delete_common(callout: u32, object: *mut c_void) {
    // SAFETY: `object` is a deleting Win32k OB object with `WIN32_OBJECT_FRONT`.
    let target_session = unsafe { object_session(object) };
    let tell = || {
        let mut obj = object;
        // SAFETY: `WIN32_DELETEMETHOD_PARAMETERS` is `{ PVOID Object; }`.
        unsafe { invoke_callout(callout, (&raw mut obj).cast()) }
    };
    if let Some(sid) = target_session {
        let _ = in_session(Some(sid), tell);
    } else {
        let _ = tell();
    }
}

macro_rules! win32_ob_procs {
    ($mod_name:ident, $open:expr, $okay:expr, $close:expr, $delete:expr) => {
        pub(crate) mod $mod_name {
            use super::*;
            /// # Safety
            /// Invoked by OB on object open.
            pub(crate) unsafe extern "C" fn open(
                open_reason: u32,
                _access_mode: i8,
                process: *mut c_void,
                object: *mut c_void,
                granted_access: *mut u32,
                handle_count: u32,
            ) -> NTSTATUS {
                // SAFETY: forwarded from OB.
                unsafe {
                    win32_open_common(
                        $open,
                        open_reason,
                        process,
                        object,
                        granted_access,
                        handle_count,
                    )
                }
            }
            /// # Safety
            /// Invoked by OB on handle close.
            pub(crate) unsafe extern "C" fn close(
                process: *mut c_void,
                object: *mut c_void,
                process_handle_count: usize,
                system_handle_count: usize,
            ) {
                // SAFETY: forwarded from OB.
                unsafe {
                    win32_close_common(
                        $close,
                        process,
                        object,
                        process_handle_count,
                        system_handle_count,
                    )
                }
            }
            /// # Safety
            /// Invoked by OB on object deletion.
            pub(crate) unsafe extern "C" fn delete(object: *mut c_void) {
                // SAFETY: forwarded from OB for a Win32k OB object type.
                unsafe { win32_delete_common($delete, object) };
            }
            /// # Safety
            /// Invoked by OB before closing a handle.
            pub(crate) unsafe extern "C" fn okay_to_close(
                process: *mut c_void,
                object: *mut c_void,
                handle: *mut c_void,
                previous_mode: i8,
            ) -> u8 {
                // SAFETY: forwarded from OB.
                unsafe {
                    win32_okay_to_close_common(
                        $okay,
                        process,
                        object,
                        handle,
                        crate::syscall::capture::PreviousMode::from_raw(previous_mode),
                    )
                }
            }
        }
    };
}

// Open, okay-to-close, close and delete of each type; the module header
// says which of the numbers are exercised.
win32_ob_procs!(winsta, 0x10, 0x0C, 0x0D, 0x0E);
win32_ob_procs!(desktop, 0x08, 0x09, 0x0A, 0x0B);
win32_ob_procs!(composition, 0x12, 0x13, 0x14, 0x15);
win32_ob_procs!(raw_input, 0x1B, 0x1C, 0x1D, 0x1E);
win32_ob_procs!(core_messaging, 0x21, 0x22, 0x23, 0x24);
win32_ob_procs!(activation, 0x25, 0x26, 0x27, 0x28);

/// Parse procedure for `ExWindowStationObjectType` (callout `0x0F`).
///
/// # Safety
/// Invoked by OB with valid parse pointers.
pub(crate) unsafe extern "C" fn winsta_parse(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    complete_name: *mut nk_ntabi::io::UNICODE_STRING,
    remaining_name: *mut nk_ntabi::io::UNICODE_STRING,
    context: *mut c_void,
    security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    let mut params = Win32ParseParams {
        parse_object,
        object_type,
        access_state,
        access_mode: crate::syscall::capture::PreviousMode::from_raw(access_mode),
        _pad: [0; 3],
        attributes,
        complete_name,
        remaining_name,
        context,
        security_qos,
        object,
    };
    // SAFETY: `params` matches Windows' `WIN32_PARSEMETHOD_PARAMETERS`.
    unsafe { invoke_callout(0x0F, (&raw mut params).cast()) }
}
