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
use crate::kcore::seh::{self, Guard};
use core::ffi::c_void;
use nk_kcore::BootOnce;
use nk_ntabi::status::*;

/// Cached status for disabled/unregistered `pcw` (`ExpPcwEnableState`):
/// `STATUS_SUCCESS` when `Start != 0`, `STATUS_NOT_IMPLEMENTED` otherwise.
static DISABLED_STATUS: BootOnce<NTSTATUS> = BootOnce::new();

/// The routines of `pcw.sys`'s table, by place (`PCW_EXTENSION_DISPATCH`).
const REGISTER: usize = 0;
const UNREGISTER: usize = 1;
const CREATE_INSTANCE: usize = 2;
const CLOSE_INSTANCE: usize = 3;
const ADD_INSTANCE: usize = 4;

/// `ExpPcwHostCallback`: what the kernel does as `pcw.sys` registers
/// (event 1) or goes. NK registers no counter sets of its own.
pub(crate) fn host_notification(_event: u32) {}

/// `ExpPcwDisabledStatus`.
///
/// Reads the registry outside [`DISABLED_STATUS`] and publishes via
/// `try_init` (benign race on first concurrent call) so callers never
/// busy-wait across a blocking registry read.
fn disabled_status() -> NTSTATUS {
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
const fn ret_status(raw: usize) -> NTSTATUS {
    raw as NTSTATUS
}

/// Call routine `index` of `pcw.sys`'s table with `args`, under the
/// host's protection: what it returned, or `None` with no table.
///
/// # Safety
/// `args` are what that routine takes.
unsafe fn forward(index: usize, args: [usize; 4]) -> Option<NTSTATUS> {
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

/// [`PcwRegister`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pcwregister):
/// `pcw.sys` registers the counter set; without it, nothing is
/// registered (`*registration` is null), with the status above.
///
/// # Safety
/// `registration` is writable and `info` a registration's description.
pub(crate) unsafe extern "C" fn PcwRegister(
    registration: *mut *mut c_void,
    info: *const c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    if let Some(status) = unsafe { forward(REGISTER, [registration.addr(), info.addr(), 0, 0]) } {
        return status;
    }
    // SAFETY: per the contract.
    unsafe { registration.write_unaligned(core::ptr::null_mut()) };
    disabled_status()
}

/// [`PcwUnregister`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pcwunregister):
/// unregister a counter set registered with `PcwRegister`.
///
/// # Safety
/// `registration` came from `PcwRegister` (or is null).
pub(crate) unsafe extern "C" fn PcwUnregister(registration: *mut c_void) {
    if registration.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let _ = unsafe { forward(UNREGISTER, [registration.addr(), 0, 0, 0]) };
}

/// [`PcwCloseInstance`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pcwcloseinstance):
/// close a counter-set instance created with `PcwCreateInstance`.
///
/// # Safety
/// `instance` came from `PcwCreateInstance` (or is null).
pub(crate) unsafe extern "C" fn PcwCloseInstance(instance: *mut c_void) {
    if instance.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let _ = unsafe { forward(CLOSE_INSTANCE, [instance.addr(), 0, 0, 0]) };
}

/// [`PcwCreateInstance`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pcwcreateinstance):
/// create a counter-set instance via `pcw.sys`; without it, writes null and
/// returns the disabled status.
///
/// # Safety
/// `instance` is writable; the remaining pointers match the Windows contract.
pub(crate) unsafe extern "C" fn PcwCreateInstance(
    instance: *mut *mut c_void,
    registration: *mut c_void,
    name: *const c_void,
    count: u32,
    data: *const c_void,
) -> NTSTATUS {
    let Some(table) = extension::table(&PCW) else {
        if !instance.is_null() {
            // SAFETY: checked non-null; per the contract.
            unsafe { instance.write_unaligned(core::ptr::null_mut()) };
        }
        return disabled_status();
    };
    seh::drop_on_unwind(table, |table| {
        let slot = table.ptr().wrapping_add(CREATE_INSTANCE);
        // SAFETY: `table` holds rundown protection on the registered 5-entry PCW table.
        let routine = unsafe { slot.read_unaligned() }.addr();
        // SAFETY: `routine` is `PcwCreateInstance` from the registered table and the
        // arguments match the caller contract; `drop_on_unwind` releases `table` on unwind.
        let raw = unsafe {
            seh::call(
                routine,
                [
                    instance.addr(),
                    registration.addr(),
                    name.addr(),
                    count as usize,
                    data.addr(),
                ],
                &Guard::Nothing,
            )
        };
        ret_status(raw)
    })
}

/// [`PcwAddInstance`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pcwaddinstance):
/// `pcw.sys` adds the instance; without it, the status above.
///
/// # Safety
/// The arguments are what the routine takes.
pub(crate) unsafe extern "C" fn PcwAddInstance(
    buffer: *mut c_void,
    name: *const c_void,
    id: u32,
    count: u32,
    data: *const c_void,
) -> NTSTATUS {
    let Some(table) = extension::table(&PCW) else {
        return disabled_status();
    };
    seh::drop_on_unwind(table, |table| {
        let slot = table.ptr().wrapping_add(ADD_INSTANCE);
        // SAFETY: `table` holds rundown protection on the registered 5-entry PCW table.
        let routine = unsafe { slot.read_unaligned() }.addr();
        // SAFETY: `routine` is `PcwAddInstance` from the registered table and the
        // arguments match the caller contract; `drop_on_unwind` releases `table` on unwind.
        let raw = unsafe {
            seh::call(
                routine,
                [
                    buffer.addr(),
                    name.addr(),
                    id as usize,
                    count as usize,
                    data.addr(),
                ],
                &Guard::Nothing,
            )
        };
        ret_status(raw)
    })
}
