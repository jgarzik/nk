//! Performance counters (`Pcw*`): the kernel passes each call to
//! `pcw.sys`, through the extension host it creates for it (id 1,
//! `ExpPcwExtensionHost`; `ex::extension`). Until that driver has
//! registered, each call fails with the status the pinned kernel's
//! `ExpPcwDisabledStatus` gives: `STATUS_NOT_IMPLEMENTED` if the `pcw`
//! service is to start (or has no key, `Start` read as 0), success with
//! nothing registered if it is not.
//!
//! When `pcw.sys` registers, Windows' kernel registers counter sets of
//! its own with it (synchronization, processors, thermal zones, event
//! tracing, file-system disk I/O: `ExpPcwHostCallback`). NK registers
//! none (`doc/design/absent.md`).

#![allow(non_snake_case)]

use super::extension::{self, PCW};
pub(super) use crate::kcore::seh::{self, Guard};
use nk_kcore::BootOnce;
use nk_ntabi::status::*;

/// Cached status for disabled/unregistered `pcw` (`ExpPcwEnableState`):
/// `STATUS_SUCCESS` when `Start != 0`, `STATUS_NOT_IMPLEMENTED` otherwise.
static DISABLED_STATUS: BootOnce<NTSTATUS> = BootOnce::new();

/// The routines of `pcw.sys`'s table, by place (`PCW_EXTENSION_DISPATCH`).
pub(super) const REGISTER: usize = 0;
pub(super) const UNREGISTER: usize = 1;
pub(super) const CREATE_INSTANCE: usize = 2;
pub(super) const CLOSE_INSTANCE: usize = 3;
pub(super) const ADD_INSTANCE: usize = 4;

/// `ExpPcwHostCallback`: what the kernel does as `pcw.sys` registers
/// (event 1) or goes. NK registers no counter sets of its own.
pub(crate) fn host_notification(_event: u32) {}

/// `ExpPcwDisabledStatus`.
///
/// Reads the registry outside [`DISABLED_STATUS`] and publishes via
/// `try_init` (benign race on first concurrent call) so callers never
/// busy-wait across a blocking registry read.
pub(super) fn disabled_status() -> NTSTATUS {
    if let Some(&status) = DISABLED_STATUS.try_get() {
        return status;
    }
    let start =
        match crate::registry::read("Machine\\System\\CurrentControlSet\\Services\\pcw", "Start") {
            Ok((_, data)) => data
                .first_chunk::<4>()
                .map_or(0, |b| u32::from_le_bytes(*b)),
            Err(_) => 0,
        };
    let status = if start != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_IMPLEMENTED
    };
    DISABLED_STATUS.try_init(status).ok();
    status
}

/// Narrow the low 32 bits of a `seh::call` return register to `NTSTATUS`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "NTSTATUS is returned in the low 32 bits of the return register"
)]
#[inline]
pub(super) const fn ret_status(raw: usize) -> NTSTATUS {
    raw as NTSTATUS
}

/// Call routine `index` of `pcw.sys`'s table with `args`, under the
/// host's protection: what it returned, or `None` with no table.
///
/// # Safety
/// `args` are what that routine takes.
pub(super) unsafe fn forward(index: usize, args: [usize; 4]) -> Option<NTSTATUS> {
    let table = extension::table(&PCW)?;
    let status = seh::drop_on_unwind(table, |table| {
        let slot = table.ptr().wrapping_add(index);
        // SAFETY: `table` holds rundown protection on the registered 5-entry PCW table.
        let routine = unsafe { slot.read_unaligned() }.addr();
        // SAFETY: `routine` came from the registered PCW extension table and `args`
        // match the routine's ABI; `drop_on_unwind` releases `table` on normal return
        // and SEH unwind.
        unsafe { seh::call(routine, args, &Guard::Nothing) }
    });
    Some(ret_status(status))
}
