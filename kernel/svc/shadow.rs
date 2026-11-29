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
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::status::{STATUS_INVALID_SYSTEM_SERVICE, nt_success};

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

/// Immutable decoded shadow table snapshot (safe for lock-free dispatch reads).
struct ShadowTable {
    entries: Box<[ShadowEntry]>,
}

/// Lock-free snapshots for table 1 (primary Win32k) and table 2 (filtered Win32k).
static PRIMARY_TABLE: AtomicPtr<ShadowTable> = AtomicPtr::new(core::ptr::null_mut());
static FILTER_TABLE: AtomicPtr<ShadowTable> = AtomicPtr::new(core::ptr::null_mut());

/// Serializes `KeAddSystemServiceTable` / `KeRemoveSystemServiceTable` mutations
/// and retains removed table pointers (never reclaimed while a syscall could be
/// reading a snapshot, unless explicitly freed by a test after quiescence).
static TABLE_LOCK: PushLock<()> = PushLock::new(());

fn slot_for(index: u32) -> Option<&'static AtomicPtr<ShadowTable>> {
    match index {
        1 => Some(&PRIMARY_TABLE),
        2 => Some(&FILTER_TABLE),
        _ => None,
    }
}

/// [`KeAddSystemServiceTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// register a shadow system service table at `index` (`1` = primary Win32k,
/// `2` = filtered Win32k). Returns `1` (`TRUE`) on success, `0` (`FALSE`) if
/// invalid or already registered.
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
    let _guard = TABLE_LOCK.lock();
    if !slot.load(Ordering::Acquire).is_null() {
        return 0;
    }

    let table_addr = base.addr() as u64;
    let module = crate::ldr::module_containing(table_addr);

    let mut entries = Vec::with_capacity(limit as usize);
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

    let boxed = Box::new(ShadowTable {
        entries: entries.into_boxed_slice(),
    });
    slot.store(Box::into_raw(boxed), Ordering::Release);
    1
}

/// `KeRemoveSystemServiceTable`: unregister shadow service table `index` (`1` or `2`).
/// Returns `1` (`TRUE`) if a table was removed, `0` (`FALSE`) otherwise.
pub extern "C" fn KeRemoveSystemServiceTable(index: u32) -> u8 {
    let Some(slot) = slot_for(index) else {
        return 0;
    };
    let _guard = TABLE_LOCK.lock();
    let old = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if old.is_null() {
        return 0;
    }
    // SAFETY: `old` was created via `Box::into_raw` in `KeAddSystemServiceTable`.
    // Removal happens only on driver unload or test teardown when no shadow
    // syscall is executing against this table.
    unsafe { drop(Box::from_raw(old)) };
    1
}

/// Number of 8-byte stack arguments required for Win32k shadow syscall `nr`
/// (`0x1000..`), or `None` if no table is registered or `nr` is out of range.
pub fn shadow_stack_args(nr: u32) -> Option<u8> {
    let table_ptr = PRIMARY_TABLE.load(Ordering::Acquire);
    if table_ptr.is_null() {
        return None;
    }
    let idx = (nr & 0x0FFF) as usize;
    // SAFETY: `table_ptr` points to a live immutable `ShadowTable`.
    let table = unsafe { &*table_ptr };
    table.entries.get(idx).map(|e| e.stack_args)
}

/// Dispatch Win32k shadow syscall `nr` (`(nr >> 12) & 1 == 1`) with captured
/// arguments `args[0..4 + stack_args]`.
///
/// Automatically converts the calling thread to a GUI thread via
/// [`crate::ps::win32::ensure_gui_thread`] on its first shadow syscall.
///
/// # Safety
/// Must be called from Ring 3 syscall dispatch with `PreviousMode == UserMode`
/// and `args` populated for at least `4 + stack_args` slots.
pub unsafe fn dispatch_shadow(nr: u32, args: &[usize; MAX_SYSCALL_ARGS]) -> usize {
    let table_ptr = PRIMARY_TABLE.load(Ordering::Acquire);
    if table_ptr.is_null() {
        return STATUS_INVALID_SYSTEM_SERVICE as u32 as usize;
    }
    let idx = (nr & 0x0FFF) as usize;
    // SAFETY: `table_ptr` points to a live immutable `ShadowTable`.
    let Some(&entry) = (unsafe { &*table_ptr }).entries.get(idx) else {
        return STATUS_INVALID_SYSTEM_SERVICE as u32 as usize;
    };
    if entry.handler == 0 {
        return STATUS_INVALID_SYSTEM_SERVICE as u32 as usize;
    }

    let conv = crate::ps::win32::ensure_gui_thread();
    if !nt_success(conv) {
        return conv as u32 as usize;
    }

    // SAFETY: `entry.handler` is a registered C-ABI Win32k service function
    // expecting `4 + entry.stack_args` pointer-sized arguments.
    unsafe { call_win32_service(entry.handler, entry.stack_args, args) }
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
