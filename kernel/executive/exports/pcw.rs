//! WDK driver DDI exports extracted from `kernel/executive/pcw.rs`.

#![allow(non_snake_case)]

use super::super::extension::{self, PCW};
use super::super::pcw::*;
use crate::kcore::seh::{self, Guard};
use core::ffi::c_void;
use nk_ntabi::status::*;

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
