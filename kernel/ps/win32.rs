//! Win32k kernel callout registration (`PsEstablishWin32Callouts`), GUI thread
//! conversion (`PsConvertToGuiThread`), and process/thread Win32 exit callouts.
//!
//! On Windows 10 19045 x86-64, `win32k!DriverEntry` calls
//! `PsEstablishWin32Callouts(W32CalloutDispatchThunk)` once with a single
//! unified dispatch function:
//! `NTSTATUS fn(PVOID Context, ULONG CalloutType, PVOID Params)`.
//!
//! Callout numbers verified from `win32k!W32CalloutDispatchThunk`:
//! - `0`: Process callout (`WIN32_PROCESS_CALLOUT_PARAMS { process, initialize }`)
//! - `1`: Thread callout  (`WIN32_THREAD_CALLOUT_PARAMS  { thread, callout_type }`)
//!   where `callout_type == 0` initializes and `1` exits.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::status::*;

/// Callout 0 (`PsW32CalloutProcess`): process creation / GUI conversion / exit.
pub(crate) const CALLOUT_PROCESS: u32 = 0;
/// Callout 1 (`PsW32CalloutThread`): thread GUI conversion / exit.
pub(crate) const CALLOUT_THREAD: u32 = 1;
/// Callout 2 (`PsW32CalloutGlobalAtomTable`): query the current window
/// station's `RTL_ATOM_TABLE` handle (`params: *mut *mut c_void`).
pub(crate) const CALLOUT_GLOBAL_ATOM_TABLE: u32 = 2;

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

/// Global (non-session / System process) Win32k callout routine used only by
/// callers outside any session; session-scoped callouts live directly on
/// `ps::session::Session::win32_callout`.
// ATOMIC(protocol(Lock-Free Publication and Claims)): fallback Win32k callout table published atomically
static GLOBAL_WIN32_CALLOUT: AtomicUsize = AtomicUsize::new(0);

/// Look up the Win32k callout dispatcher for the current session (falling back
/// to a non-session global registration or Session 0's `win32k.sys` callout,
/// since `win32k!DriverEntry` calls `PsEstablishWin32Callouts` once on initial
/// load and `invoke_callout` verifies `win32k.sys` is mapped in the caller's
/// session before calling any session-space address).
fn current_callout_ptr() -> *mut c_void {
    let cur = super::session::current_session_ref();
    let addr = if let Some(ref sess) = cur {
        let a = sess.win32_callout();
        if a != 0 {
            a
        } else {
            let g = GLOBAL_WIN32_CALLOUT.load(Ordering::Acquire);
            if g != 0 {
                g
            } else if sess.session_id != 0 {
                super::session::session_ref(0)
                    .map(|s0| s0.win32_callout())
                    .unwrap_or(0)
            } else {
                0
            }
        }
    } else {
        let g = GLOBAL_WIN32_CALLOUT.load(Ordering::Acquire);
        if g != 0 {
            g
        } else {
            super::session::session_ref(0)
                .map(|s0| s0.win32_callout())
                .unwrap_or(0)
        }
    };
    core::ptr::with_exposed_provenance_mut(addr)
}

/// [`PsEstablishWin32Callouts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// register `win32k.sys`'s unified callout dispatcher for the calling session.
///
/// # Safety
/// `routine` must be null (to clear in tests) or a valid Win32k callout
/// (`unsafe extern "C" fn(*mut c_void, u32, *mut c_void) -> NTSTATUS`)
/// code pointer that remains live for as long as it is registered.
pub(crate) unsafe extern "C" fn PsEstablishWin32Callouts(routine: *const c_void) {
    let addr = if routine.is_null() {
        0
    } else {
        routine.expose_provenance()
    };
    if let Some(sess) = super::session::current_session_ref() {
        // SAFETY: per `PsEstablishWin32Callouts`'s contract.
        unsafe { sess.set_win32_callout(addr) };
    } else {
        GLOBAL_WIN32_CALLOUT.store(addr, Ordering::Release);
    }
}

#[cfg(feature = "selftest")]
/// Clear any registered Win32 callout (for kernel self-tests only).
pub(crate) fn clear_for_test() {
    GLOBAL_WIN32_CALLOUT.store(0, Ordering::Release);
    super::session::clear_all_win32_callouts_for_test();
}

/// Invoke the registered Win32k callout dispatcher if one is established,
/// pinning the current [`super::session::SessionRef`] across the callout and
/// releasing it via an SEH undo guard on exception unwind.
///
/// # Safety
/// `params` must match the parameter layout expected for `callout_type`.
pub(crate) unsafe fn invoke_callout(callout_type: u32, params: *mut c_void) -> NTSTATUS {
    let raw = current_callout_ptr();
    if raw.is_null() {
        return STATUS_SUCCESS;
    }
    let mut sess_slot: Option<super::session::SessionRef> =
        if crate::mm::session::is_session_address(raw.addr() as u64) {
            let Some(sess) = super::session::current_session_ref() else {
                return STATUS_SUCCESS;
            };
            if !crate::ldr::is_session_image_mapped("win32k.sys", sess.session_id) {
                return STATUS_SUCCESS;
            }
            Some(sess)
        } else {
            None
        };
    if sess_slot.is_some() {
        /// # Safety
        /// `ctx` points to `sess_slot` on `invoke_callout`'s live stack frame.
        unsafe fn drop_session_ref(ctx: *mut c_void) {
            // SAFETY: `ctx` points to `sess_slot` on `invoke_callout`'s stack frame.
            let slot = unsafe { &mut *ctx.cast::<Option<super::session::SessionRef>>() };
            drop(slot.take());
        }
        let guard = crate::ke::seh::Guard::Undo {
            undo: drop_session_ref,
            context: (&raw mut sess_slot).cast(),
        };
        // SAFETY: `raw` is a registered `Win32CalloutFn`; `sess_slot` outlives
        // `seh::call` and `drop_session_ref` runs on SEH unwind.
        let st = unsafe {
            crate::ke::seh::call(
                raw as usize,
                [0, callout_type as usize, params as usize, 0],
                &guard,
            ) as NTSTATUS
        };
        drop(sess_slot.take());
        st
    } else {
        // SAFETY: `raw` is a registered `Win32CalloutFn` per caller contract.
        unsafe {
            crate::ke::seh::call(
                raw as usize,
                [0, callout_type as usize, params as usize, 0],
                &crate::ke::seh::Guard::Nothing,
            ) as NTSTATUS
        }
    }
}

/// Convert the current thread (and its owning process, if not yet converted)
/// to a GUI thread on its first Win32k shadow system call (`PsConvertToGuiThread`).
pub(crate) fn ensure_gui_thread() -> NTSTATUS {
    // Fast path: already converted.
    if !super::process::PsGetCurrentThreadWin32Thread().is_null() {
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
        loop {
            match state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    /// # Safety
                    /// `ctx` points to `Process::win32_callout_state` on the live current process.
                    unsafe fn reset_callout_state(ctx: *mut c_void) {
                        // SAFETY: `ctx` points to `Process::win32_callout_state` on the live current process.
                        let st = unsafe { &*ctx.cast::<core::sync::atomic::AtomicU8>() };
                        st.store(0, Ordering::Release);
                    }
                    let mut pparams = Win32ProcessCalloutParams {
                        process: core::ptr::from_ref(proc).cast_mut().cast(),
                        initialize: 1,
                        _pad: 0,
                    };
                    // SAFETY: `pparams` matches `CALLOUT_PROCESS`; `with_undo` resets
                    // `win32_callout_state` from `1 -> 0` if `win32k` raises SEH.
                    // No `Drop` owners are live in this frame across `invoke_callout`.
                    let st = unsafe {
                        crate::ke::seh::with_undo(
                            reset_callout_state,
                            core::ptr::from_ref(state).cast_mut().cast(),
                            || invoke_callout(CALLOUT_PROCESS, (&raw mut pparams).cast()),
                        )
                    };
                    if !nt_success(st) && st != STATUS_ALREADY_WIN32 {
                        state.store(0, Ordering::Release);
                        if crate::kd::trace_miss() {
                            kprintln!("win32: CALLOUT_PROCESS failed st={st:#x}");
                        }
                        return st;
                    }
                    state.store(2, Ordering::Release);
                    return STATUS_SUCCESS;
                }
                Err(2) => return STATUS_SUCCESS,
                Err(_) => {
                    crate::ke::thread::yield_now();
                }
            }
        }
    });
    if !nt_success(init_st) {
        return init_st;
    }
    let thread_ptr = crate::ke::pcr::current_thread().cast::<c_void>();
    let mut tparams = Win32ThreadCalloutParams {
        thread: thread_ptr,
        callout_type: 0, // PsW32ThreadCalloutInitialize
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    let st = unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) };
    if !nt_success(st) && crate::kd::trace_miss() {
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
    if crate::mm::session::is_session_address(raw.addr() as u64) {
        let Some(sid) = super::session::current_session_id() else {
            return core::ptr::null_mut();
        };
        if !crate::ldr::is_session_image_mapped("win32k.sys", sid) {
            return core::ptr::null_mut();
        }
    }
    let mut table: *mut c_void = core::ptr::null_mut();
    // SAFETY: `CALLOUT_GLOBAL_ATOM_TABLE` takes `*mut *mut c_void` (verified
    // from `win32kbase!W32CalloutDispatch` case 2).
    let st = unsafe { invoke_callout(CALLOUT_GLOBAL_ATOM_TABLE, (&raw mut table).cast()) };
    if nt_success(st) {
        table
    } else {
        core::ptr::null_mut()
    }
}

/// Invoke Win32k thread-exit cleanup if `thread` was converted to a GUI thread.
///
/// # Safety
/// `thread` must be a live `ETHREAD` belonging to the exiting thread.
pub(crate) unsafe fn on_thread_exit(thread: *mut crate::ke::thread::Thread) {
    if thread.is_null() || current_callout_ptr().is_null() {
        return;
    }
    // SAFETY: per the contract.
    if unsafe { super::process::PsGetThreadWin32Thread(thread) }.is_null() {
        return;
    }
    let mut tparams = Win32ThreadCalloutParams {
        thread: thread.cast(),
        callout_type: 1, // PsW32ThreadCalloutExit
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    let _ = unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) };
}

/// Invoke Win32k process-exit cleanup if `process` was converted to a Win32 process.
pub(crate) fn on_process_exit(process: &super::process::Process) {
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
    previous_mode: crate::svc::capture::PreviousMode,
    _pad: [u8; 7],
}

#[repr(C)]
struct Win32ParseParams {
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: crate::svc::capture::PreviousMode,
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
        process_handle_count: process_handle_count as u32,
        system_handle_count: system_handle_count as u32,
    };
    // SAFETY: `params` matches Windows' `WIN32_CLOSEMETHOD_PARAMETERS`.
    let _ = unsafe { invoke_callout(callout, (&raw mut params).cast()) };
}

/// Dispatch an OB delete procedure for a Win32k object type.
///
/// # Safety
/// Called by the object manager with a live object body pointer.
unsafe fn win32_delete_common(callout: u32, mut object: *mut c_void) {
    // SAFETY: `WIN32_DELETEMETHOD_PARAMETERS` is `{ PVOID Object; }`.
    let _ = unsafe { invoke_callout(callout, (&raw mut object).cast()) };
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
    previous_mode: crate::svc::capture::PreviousMode,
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
                // SAFETY: forwarded from OB.
                unsafe { win32_delete_common($delete, object) }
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
                        crate::svc::capture::PreviousMode::from_raw(previous_mode),
                    )
                }
            }
        }
    };
}

// Callout numbers verified from Windows 10 19045.2006 `ntoskrnl!ExpWin32*Procedure`.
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
        access_mode: crate::svc::capture::PreviousMode::from_raw(access_mode),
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
