//! Shadow System Service Descriptor Table (`KeAddSystemServiceTable`,
//! `KeRemoveSystemServiceTable`, and lock-free Win32k `0x1000..` dispatch).
//!
//! On Windows 10 19045 x86-64, `win32k!DriverEntry` registers:
//! - Table 1 (`W32pServiceTable`, `W32pServiceLimit = 1316`, `W32pArgumentTable`):
//!   the primary Win32k shadow service table (`0x1000..=0x1523`).
//! - Table 2 (`W32pServiceTableFilter`, `W32pServiceLimitFilter = 1316`,
//!   `W32pArgumentTableFilter`): the Win32k syscall-filtered table.
//!
//! On disk in `win32k.sys`'s read-only `TABLERO` section, each 32-bit entry is
//! a raw RVA relative to `win32k.sys`'s image base, and each byte of
//! `W32pArgumentTable` holds `4 * stack_args` (4-byte legacy argument units,
//! max 52 -> 13 8-byte stack slots on x86-64). `KeAddSystemServiceTable`
//! decodes the table into an immutable snapshot without mutating `TABLERO`,
//! and also accepts compacted signed `(delta << 4)` tables (used by unit tests
//! or pre-compacted callers).

#![allow(non_snake_case)]

use super::MAX_SYSCALL_ARGS;
use crate::ex::pushlock::PushLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use nk_ntabi::status::nt_success;

/// Maximum supported entries in a shadow service table.
const MAX_SHADOW_SERVICES: u32 = 4096;
/// Maximum stack arguments (matches `MAX_SYSCALL_ARGS - 4`).
const MAX_STACK_ARGS: u8 = (MAX_SYSCALL_ARGS - 4) as u8;

/// Decoded entry in a registered shadow service table.
#[derive(Clone, Copy)]
struct ShadowEntry {
    handler: usize,
    stack_args: u8,
}

/// Immutable decoded shadow table snapshot (reference-counted so an active
/// syscall keeps its table snapshot alive from argument capture through return).
pub(crate) struct ShadowTable {
    entries: Box<[ShadowEntry]>,
}

/// Non-session (System / synthetic test) fallback shadow service tables
/// (`[0]` = primary table 1, `[1]` = filtered table 2). Session-scoped tables
/// live directly on `ps::session::Session::shadow_tables`.
static GLOBAL_SHADOW_TABLES: PushLock<[Option<Arc<ShadowTable>>; 2]> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::ShadowTables, [None, None]);

fn slot_idx(index: u32) -> Option<usize> {
    match index {
        1 => Some(0),
        2 => Some(1),
        _ => None,
    }
}

/// Drop guard that pops the current thread's intrusive shadow-table pin on
/// normal return from [`ShadowCall::invoke`] (zero global lock contention, zero
/// heap allocation).
struct ActiveShadowGuard {
    node: *mut crate::ke::thread::ShadowPinNode,
}

impl Drop for ActiveShadowGuard {
    fn drop(&mut self) {
        // SAFETY: `self.node` is the stack node pushed in `ShadowCall::invoke`.
        if let Some((raw, session_raw)) = unsafe { crate::ke::thread::pop_shadow_pin(self.node) } {
            // Drop `Arc<ShadowTable>` BEFORE `SessionRef` so if `SessionRef`
            // is the last reference and runs `drain_session_tables`, it never
            // self-deadlocks waiting on our own `Arc<ShadowTable>`.
            // SAFETY: `raw` was produced by `Arc::into_raw` in `ShadowCall::invoke`.
            let table =
                unsafe { Arc::from_raw(core::ptr::with_exposed_provenance::<ShadowTable>(raw)) };
            drop(table);
            if session_raw != 0 {
                // SAFETY: `session_raw` was produced by `SessionRef::into_raw`.
                let sess = unsafe { crate::ps::session::SessionRef::from_raw(session_raw) };
                drop(sess);
            }
        }
    }
}

/// Release any in-flight [`ShadowTable`] pins held by the exiting thread so
/// [`KeRemoveSystemServiceTable`] cannot hang if a Win32k service terminates
/// the thread mid-callout. Lock-free and zero-allocation.
pub(crate) fn on_thread_exit() {
    crate::ke::thread::drain_shadow_pins(|raw, session_raw| {
        // SAFETY: `raw` was produced by `Arc::into_raw` in `ShadowCall::invoke`.
        let table =
            unsafe { Arc::from_raw(core::ptr::with_exposed_provenance::<ShadowTable>(raw)) };
        drop(table);
        if session_raw != 0 {
            // SAFETY: `session_raw` was produced by `SessionRef::into_raw`.
            let sess = unsafe { crate::ps::session::SessionRef::from_raw(session_raw) };
            drop(sess);
        }
    });
}

/// Drain and drop a session's shadow service tables during `Session` teardown.
pub(crate) fn drain_session_tables(tables: &PushLock<[Option<Arc<ShadowTable>>; 2]>) {
    let taken = {
        let mut guard = tables.lock();
        [guard[0].take(), guard[1].take()]
    };
    for old in taken.into_iter().flatten() {
        while Arc::strong_count(&old) > 1 {
            crate::ke::thread::yield_now();
        }
        drop(old);
    }
}

/// A resolved shadow service invocation pinning its [`ShadowTable`] snapshot
/// from argument capture through handler return.
///
/// Field drop order is load-bearing: `table` MUST drop before `_session` so
/// releasing the last `SessionRef` (which runs `drain_session_tables`) cannot
/// self-deadlock on our own `Arc<ShadowTable>`.
pub(crate) struct ShadowCall {
    table: Arc<ShadowTable>,
    entry: ShadowEntry,
    _session: Option<crate::ps::session::SessionRef>,
}

impl ShadowCall {
    /// Number of 8-byte stack arguments beyond the 4 register arguments.
    #[inline]
    pub(crate) fn stack_args(&self) -> u8 {
        self.entry.stack_args
    }

    /// Dispatch the resolved Win32k shadow service with captured `args`.
    ///
    /// Automatically converts the calling thread to a GUI thread via
    /// [`crate::ps::win32::ensure_gui_thread`] on its first shadow syscall,
    /// while pinning `self.table` on the current thread's inline shadow-pin
    /// stack so both normal return and mid-call thread termination release the
    /// pin cleanly without touching any global lock.
    ///
    /// # Safety
    /// Must be called from Ring 3 syscall dispatch with `PreviousMode == UserMode`
    /// and `args` populated for at least `4 + self.stack_args()` slots.
    pub(crate) unsafe fn invoke(self, nr: u32, args: &[usize; MAX_SYSCALL_ARGS]) -> usize {
        let ShadowCall {
            table,
            entry,
            _session,
        } = self;
        let raw = Arc::into_raw(table).expose_provenance();
        let session_raw = _session.map_or(0, crate::ps::session::SessionRef::into_raw);
        let mut node = crate::ke::thread::ShadowPinNode {
            raw,
            session: session_raw,
            prev: core::ptr::null_mut(),
        };
        // SAFETY: `node` stays at this fixed stack address until `_pin_guard`
        // drops or `thread::exit()` drains `shadow_pin_head` before switching
        // off this stack.
        let pushed = unsafe { crate::ke::thread::push_shadow_pin(&raw mut node) };
        let _fallback_session = (!pushed && session_raw != 0).then(|| {
            // SAFETY: `session_raw` came from `SessionRef::into_raw` above.
            unsafe { crate::ps::session::SessionRef::from_raw(session_raw) }
        });
        let _fallback = (!pushed).then(|| {
            // Threading not active: reconstruct `Arc` on stack as fallback
            // (declared after `_fallback_session` so `Arc` drops first).
            // SAFETY: `raw` came from `Arc::into_raw` above and was not pushed.
            unsafe { Arc::from_raw(core::ptr::with_exposed_provenance::<ShadowTable>(raw)) }
        });
        let _pin_guard = pushed.then_some(ActiveShadowGuard {
            node: &raw mut node,
        });
        // Wrap both GUI-thread conversion and Win32k dispatch in
        // `seh::system_service` + `seh::call` so an unhandled kernel exception
        // stops at the syscall boundary with `SYSTEM_SERVICE_EXCEPTION` and
        // `win32k.sys` runs with driver-boundary SMAP/PAN (`AC=1` / `PAN=0`).
        /// # Safety
        /// `args` must point to a live `[usize; MAX_SYSCALL_ARGS]` array and
        /// `handler` must be a valid Win32k service entry with `stack_args <= MAX_STACK_ARGS`.
        unsafe extern "C" fn shadow_trampoline(
            handler: usize,
            stack_args: usize,
            args: *const [usize; MAX_SYSCALL_ARGS],
        ) -> usize {
            // SAFETY: per caller contract above.
            unsafe { call_win32_service(handler, stack_args as u8, &*args) }
        }
        let ret = crate::ke::seh::system_service(|| {
            let conv = crate::ps::win32::ensure_gui_thread();
            if !nt_success(conv) {
                return conv as u32 as usize;
            }
            // SAFETY: `shadow_trampoline` runs inside `nk_guarded_call` so
            // `win32k.sys` executes at the driver SEH/SMAP boundary; the table
            // remains pinned until this call returns or the thread exits.
            unsafe {
                crate::ke::seh::call(
                    shadow_trampoline as *const () as usize,
                    [
                        entry.handler,
                        usize::from(entry.stack_args),
                        core::ptr::from_ref(args) as usize,
                        0,
                    ],
                    &crate::ke::seh::Guard::Nothing,
                )
            }
        });
        let _ = nr;
        ret
    }
}

/// [`KeAddSystemServiceTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// register a shadow system service table at `index` (`1` = primary Win32k,
/// `2` = filtered Win32k) for the calling process's session. Returns `1`
/// (`TRUE`) on success, `0` (`FALSE`) if invalid or already registered for
/// this session.
///
/// # Safety
/// `base` must point to `limit` readable `u32` entries and `number` to `limit`
/// readable `u8` argument-byte entries.
pub(crate) unsafe extern "C" fn KeAddSystemServiceTable(
    base: *const u32,
    _count: *const u32,
    limit: u32,
    number: *const u8,
    index: u32,
) -> u8 {
    let Some(slot) = slot_idx(index) else {
        return 0;
    };
    if base.is_null() || number.is_null() || limit == 0 || limit > MAX_SHADOW_SERVICES {
        return 0;
    }
    let sess = crate::ps::session::current_session_ref();
    let tables: &PushLock<[Option<Arc<ShadowTable>>; 2]> = match sess.as_deref() {
        Some(s) => &s.shadow_tables,
        None => &GLOBAL_SHADOW_TABLES,
    };
    let mut guard = tables.lock();
    if guard[slot].is_some() {
        return 0;
    }

    let table_addr = base.addr() as u64;
    let module = crate::ldr::module_containing(table_addr);

    let Ok(mut entries) = crate::rt::try_vec_with_capacity(limit as usize) else {
        return 0;
    };
    for i in 0..(limit as usize) {
        // SAFETY: caller guarantees `base` has `limit` entries and `number` has `limit` bytes.
        let raw = unsafe { base.add(i).read() };
        // SAFETY: as above.
        let arg_bytes = unsafe { number.add(i).read() };
        let stack_args = arg_bytes / 4;
        if stack_args > MAX_STACK_ARGS {
            return 0;
        }
        let handler = if let Some(ref m) = module {
            // Uncompacted PE `TABLERO` table: `raw` is a 32-bit RVA from image base.
            if u64::from(raw) < m.size {
                (m.base + u64::from(raw)) as usize
            } else {
                // Compacted signed `(delta << 4) | meta` relative to `base`.
                let delta = (raw as i32) >> 4;
                table_addr.wrapping_add_signed(i64::from(delta)) as usize
            }
        } else {
            // Synthetic / standalone table (e.g. kernel self-test): signed `(delta << 4)`.
            let delta = (raw as i32) >> 4;
            table_addr.wrapping_add_signed(i64::from(delta)) as usize
        };
        entries.push(ShadowEntry {
            handler,
            stack_args,
        });
    }

    guard[slot] = Some(Arc::new(ShadowTable {
        entries: entries.into_boxed_slice(),
    }));
    1
}

/// `KeRemoveSystemServiceTable`: unregister shadow service table `index` (`1` or `2`)
/// for the calling process's session. Unpublishes the snapshot under the table
/// lock and drains any in-flight shadow dispatches before releasing the table so
/// neither the table nor its owning image can be reclaimed while a handler is
/// still executing. Returns `1` (`TRUE`) if a table was removed, `0` (`FALSE`)
/// otherwise.
pub(crate) extern "C" fn KeRemoveSystemServiceTable(index: u32) -> u8 {
    let Some(slot) = slot_idx(index) else {
        return 0;
    };
    let sess = crate::ps::session::current_session_ref();
    let tables: &PushLock<[Option<Arc<ShadowTable>>; 2]> = match sess.as_deref() {
        Some(s) => &s.shadow_tables,
        None => &GLOBAL_SHADOW_TABLES,
    };
    let old = tables.lock()[slot].take();
    let Some(old) = old else {
        return 0;
    };
    // Drain any in-flight `ShadowCall` holders before returning to the caller
    // (which may immediately unload the owning image).
    while Arc::strong_count(&old) > 1 {
        crate::ke::thread::yield_now();
    }
    drop(old);
    1
}

/// Resolve Win32k shadow syscall `nr` (`0x1000..`) once, returning a
/// [`ShadowCall`] that pins the snapshot from argument capture through return.
pub(crate) fn lookup_shadow(nr: u32) -> Option<ShadowCall> {
    let cur = crate::ps::session::current_session_ref();
    let (table, from_session0) = if let Some(ref sess) = cur {
        if let Some(own) = sess.shadow_tables.read()[0].clone() {
            (own, false)
        } else if let Some(global) = GLOBAL_SHADOW_TABLES.read()[0].clone() {
            (global, false)
        } else if sess.session_id != 0 {
            let s0 = crate::ps::session::session_ref(0)?;
            (s0.shadow_tables.read()[0].clone()?, true)
        } else {
            return None;
        }
    } else if let Some(global) = GLOBAL_SHADOW_TABLES.read()[0].clone() {
        (global, false)
    } else {
        let s0 = crate::ps::session::session_ref(0)?;
        (s0.shadow_tables.read()[0].clone()?, true)
    };
    let idx = (nr & 0x0FFF) as usize;
    let &entry = table.entries.get(idx)?;
    if entry.handler == 0 {
        return None;
    }
    // Never dispatch a Session 0 session-space handler in a non-zero session
    // that has not mapped `win32k.sys`.
    if from_session0 && crate::mm::session::is_session_address(entry.handler as u64) {
        let sid = cur.as_ref()?.session_id;
        if !crate::ldr::is_session_image_mapped("win32k.sys", sid) {
            return None;
        }
    }
    Some(ShadowCall {
        table,
        entry,
        _session: cur,
    })
}

/// Invoke a Win32k C-ABI service function pointer with `4 + stack_args` arguments,
/// preserving the full 64-bit `RAX` return value (`HWND`, `HDC`, `LRESULT`, or `NTSTATUS`).
///
/// # Safety
/// `handler` must be a valid `extern "C"` function pointer accepting `4 + stack_args`
/// arguments.
#[allow(clippy::too_many_arguments)]
unsafe fn call_win32_service(
    handler: usize,
    stack_args: u8,
    a: &[usize; MAX_SYSCALL_ARGS],
) -> usize {
    let p = core::ptr::with_exposed_provenance::<()>(handler);
    // SAFETY: Windows x64 C ABI passes args 0..4 in RCX, RDX, R8, R9 and
    // args 4..4+stack_args on the stack. Passing 4 register args when a
    // routine takes fewer is ABI-safe (caller-saved registers).
    unsafe {
        match stack_args {
            0 => {
                let f: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3])
            }
            1 => {
                let f: unsafe extern "C" fn(usize, usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4])
            }
            2 => {
                let f: unsafe extern "C" fn(usize, usize, usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4], a[5])
            }
            3 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4], a[5], a[6])
            }
            4 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7])
            }
            5 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8])
            }
            6 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9])
            }
            7 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10],
                )
            }
            8 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
                )
            }
            9 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
                )
            }
            10 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
                    a[12], a[13],
                )
            }
            11 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
                    a[12], a[13], a[14],
                )
            }
            12 => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
                    a[12], a[13], a[14], a[15],
                )
            }
            _ => {
                let f: unsafe extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                f(
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
                    a[12], a[13], a[14], a[15], a[16],
                )
            }
        }
    }
}
