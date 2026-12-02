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
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use super::MAX_SYSCALL_ARGS;
use crate::ex::pushlock::PushLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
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
struct ShadowTable {
    entries: Box<[ShadowEntry]>,
}

type SessionShadowList = PushLock<Vec<(Option<u32>, Arc<ShadowTable>)>>;

/// Registered per-session shadow tables: table 1 (primary Win32k) and table 2
/// (filtered Win32k), keyed by `Option<u32>` (`Some(session_id)` for session
/// processes, `None` for non-session/System callers).
static PRIMARY_TABLES: SessionShadowList =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::ShadowTables, Vec::new());
static FILTER_TABLES: SessionShadowList =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::ShadowTables, Vec::new());

/// Active in-flight shadow syscall pins keyed by calling `ETHREAD` address.
/// Storing the `Arc<ShadowTable>` here (instead of only on the Rust stack)
/// lets [`on_thread_exit`] release the pin if a Win32k handler terminates the
/// thread (`NtTerminateThread` / `thread::exit`) without returning, preventing
/// [`KeRemoveSystemServiceTable`] from spinning forever on `Arc::strong_count`.
static ACTIVE_SHADOW_CALLS: PushLock<Vec<(usize, Arc<ShadowTable>)>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::ShadowCalls, Vec::new());

fn slot_for(index: u32) -> Option<&'static SessionShadowList> {
    match index {
        1 => Some(&PRIMARY_TABLES),
        2 => Some(&FILTER_TABLES),
        _ => None,
    }
}

/// Drop guard that pops the current thread's active shadow-table pin on normal
/// return from [`ShadowCall::invoke`].
struct ActiveShadowGuard {
    thread: usize,
}

impl Drop for ActiveShadowGuard {
    fn drop(&mut self) {
        let popped = {
            let mut active = ACTIVE_SHADOW_CALLS.lock();
            active
                .iter()
                .rposition(|&(t, _)| t == self.thread)
                .map(|pos| active.remove(pos))
        };
        drop(popped);
    }
}

/// Release any in-flight [`ShadowTable`] pins held by the exiting thread so
/// [`KeRemoveSystemServiceTable`] cannot hang if a Win32k service terminates
/// the thread mid-callout.
pub fn on_thread_exit() {
    let me = crate::ke::thread::current().addr();
    let drained: Vec<Arc<ShadowTable>> = {
        let mut active = ACTIVE_SHADOW_CALLS.lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < active.len() {
            if active[i].0 == me {
                out.push(active.swap_remove(i).1);
            } else {
                i += 1;
            }
        }
        if active.is_empty() {
            active.shrink_to_fit();
        }
        out
    };
    drop(drained);
}

/// Remove any shadow service tables registered for `session_id` when that
/// session is torn down.
pub fn on_session_exit(session_id: u32) {
    let key = Some(session_id);
    for slot in [&PRIMARY_TABLES, &FILTER_TABLES] {
        let old = {
            let mut list = slot.lock();
            let removed = list
                .iter()
                .position(|&(k, _)| k == key)
                .map(|pos| list.swap_remove(pos).1);
            if list.is_empty() {
                list.shrink_to_fit();
            }
            removed
        };
        if let Some(old) = old {
            while Arc::strong_count(&old) > 1 {
                crate::ke::thread::yield_now();
            }
            drop(old);
        }
    }
}

/// A resolved shadow service invocation pinning its [`ShadowTable`] snapshot
/// from argument capture through handler return.
pub struct ShadowCall {
    table: Arc<ShadowTable>,
    entry: ShadowEntry,
}

impl ShadowCall {
    /// Number of 8-byte stack arguments beyond the 4 register arguments.
    #[inline]
    pub fn stack_args(&self) -> u8 {
        self.entry.stack_args
    }

    /// Dispatch the resolved Win32k shadow service with captured `args`.
    ///
    /// Automatically converts the calling thread to a GUI thread via
    /// [`crate::ps::win32::ensure_gui_thread`] on its first shadow syscall,
    /// while holding `self.table` pinned in [`ACTIVE_SHADOW_CALLS`] so both
    /// normal return and mid-call thread termination release the pin cleanly.
    ///
    /// # Safety
    /// Must be called from Ring 3 syscall dispatch with `PreviousMode == UserMode`
    /// and `args` populated for at least `4 + self.stack_args()` slots.
    pub unsafe fn invoke(self, nr: u32, args: &[usize; MAX_SYSCALL_ARGS]) -> usize {
        let entry = self.entry;
        let me = crate::ke::thread::current().addr();
        ACTIVE_SHADOW_CALLS.lock().push((me, self.table));
        let _pin_guard = ActiveShadowGuard { thread: me };
        // Wrap both GUI-thread conversion and Win32k dispatch in
        // `seh::system_service` so an unhandled kernel exception stops at the
        // syscall boundary with `SYSTEM_SERVICE_EXCEPTION` instead of walking past
        // `nk_syscall_entry` into the user `KTRAP_FRAME`.
        let ret = crate::ke::seh::system_service(|| {
            let conv = crate::ps::win32::ensure_gui_thread();
            if !nt_success(conv) {
                return conv as u32 as usize;
            }
            // SAFETY: `entry.handler` is a registered C-ABI Win32k service function
            // expecting `4 + entry.stack_args` pointer-sized arguments; the table
            // remains pinned in `ACTIVE_SHADOW_CALLS` until this call returns or
            // the thread exits.
            unsafe { call_win32_service(entry.handler, entry.stack_args, args) }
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
pub unsafe extern "C" fn KeAddSystemServiceTable(
    base: *const u32,
    _count: *const u32,
    limit: u32,
    number: *const u8,
    index: u32,
) -> u8 {
    let Some(slot) = slot_for(index) else {
        return 0;
    };
    if base.is_null() || number.is_null() || limit == 0 || limit > MAX_SHADOW_SERVICES {
        return 0;
    }
    let sid = crate::ps::session::current_session_id();
    let mut guard = slot.lock();
    if guard.iter().any(|&(k, _)| k == sid) {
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

    guard.push((
        sid,
        Arc::new(ShadowTable {
            entries: entries.into_boxed_slice(),
        }),
    ));
    1
}

/// `KeRemoveSystemServiceTable`: unregister shadow service table `index` (`1` or `2`)
/// for the calling process's session. Unpublishes the snapshot under the table
/// lock and drains any in-flight shadow dispatches before releasing the table so
/// neither the table nor its owning image can be reclaimed while a handler is
/// still executing. Returns `1` (`TRUE`) if a table was removed, `0` (`FALSE`)
/// otherwise.
pub extern "C" fn KeRemoveSystemServiceTable(index: u32) -> u8 {
    let Some(slot) = slot_for(index) else {
        return 0;
    };
    let sid = crate::ps::session::current_session_id();
    let old = {
        let mut guard = slot.lock();
        let removed = guard
            .iter()
            .position(|&(k, _)| k == sid)
            .map(|pos| guard.swap_remove(pos).1);
        if guard.is_empty() {
            guard.shrink_to_fit();
        }
        removed
    };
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
pub fn lookup_shadow(nr: u32) -> Option<ShadowCall> {
    let sid = crate::ps::session::current_session_id();
    let guard = PRIMARY_TABLES.read();
    // Prefer the calling session's own table; fall back to global (`None`) or
    // Session 0 only when the calling session has not registered its own.
    let table = guard
        .iter()
        .find(|&&(k, _)| k == sid)
        .or_else(|| guard.iter().find(|&&(k, _)| k.is_none()))
        .or_else(|| guard.iter().find(|&&(k, _)| k == Some(0)))
        .map(|(_, t)| t)?;
    let idx = (nr & 0x0FFF) as usize;
    let &entry = table.entries.get(idx)?;
    if entry.handler == 0 {
        return None;
    }
    Some(ShadowCall {
        table: Arc::clone(table),
        entry,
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
