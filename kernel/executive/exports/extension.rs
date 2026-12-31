//! WDK driver DDI exports extracted from `kernel/executive/extension.rs`.

#![allow(non_snake_case)]

use super::super::extension::*;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::status::*;

/// `ExRegisterExtension` (exported, undocumented; observed via `pcw.sys` and
/// `iorate.sys`, `doc/BUGS.md`): plug the registration's table of routines
/// into the host it names, and give the caller the host, as its handle, and
/// the host's interface (none for NK's hosts). Parameter validation rules: a
/// registration version other than 1, or a table missing where routines are
/// counted, is `STATUS_INVALID_PARAMETER`; no such host, `STATUS_NOT_FOUND`;
/// fewer routines than the host takes, `STATUS_INVALID_PARAMETER`; a null
/// routine, `STATUS_ACCESS_DENIED`; a host with a table already,
/// `STATUS_OBJECT_NAME_COLLISION`.
///
/// # Safety
/// `extension` is writable; `registration` points to a registration
/// whose table holds its count of routines.
pub(crate) unsafe extern "C" fn ExRegisterExtension(
    extension: *mut *const Host,
    version: u32,
    registration: *const c_void,
) -> NTSTATUS {
    let registration = registration.cast::<Registration>();
    // SAFETY: caller guarantees `registration` points to a readable `Registration`.
    let Registration {
        id,
        version: host_version,
        functions,
        table,
        host_interface,
        ..
    } = unsafe { registration.read_unaligned() };
    if version & 0xFFFF_0000 != REGISTRATION_VERSION || (table.is_null() && functions != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(host) = HOSTS
        .iter()
        .find(|h| h.id == id && h.version == host_version)
    else {
        if WINDOWS_HOSTS.contains(&(id, host_version)) {
            crate::debug::bugcheck(format_args!(
                "ExRegisterExtension: NK does not implement extension host {id} version {host_version}"
            ));
        }
        return STATUS_NOT_FOUND;
    };
    if functions < host.functions {
        return STATUS_INVALID_PARAMETER;
    }
    if (0..usize::from(functions)).any(|i| {
        let slot = table.wrapping_add(i);
        // SAFETY: caller guarantees `table` holds `functions` readable routine pointers.
        unsafe { slot.read_unaligned() }.is_null()
    }) {
        return STATUS_ACCESS_DENIED;
    }
    if host
        .table
        .compare_exchange(
            core::ptr::null_mut(),
            table.cast_mut().cast(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if let Some(notify) = host.notify {
        notify(0);
    }
    // The table may be used from now on.
    host.rundown.reinit();
    if let Some(notify) = host.notify {
        notify(1);
    }
    if !host_interface.is_null() {
        let interface = host.interface.map_or(core::ptr::null_mut(), |t| {
            core::ptr::from_ref(t).cast_mut().cast::<c_void>()
        });
        // SAFETY: caller guarantees non-null `host_interface` is writable.
        unsafe { host_interface.write_unaligned(interface) };
    }
    // SAFETY: caller guarantees `extension` is writable.
    unsafe { extension.write_unaligned(*host) };
    STATUS_SUCCESS
}

/// `ExUnregisterExtension` (exported, not documented): take the table
/// back from the host `extension`, the handle `ExRegisterExtension`
/// gave, once nobody is using it.
///
/// # Safety
/// `extension` is a handle `ExRegisterExtension` gave.
pub(crate) unsafe extern "C" fn ExUnregisterExtension(extension: *const Host) {
    let Some(&host) = HOSTS.iter().find(|&&h| core::ptr::eq(h, extension)) else {
        crate::debug::bugcheck(format_args!(
            "ExUnregisterExtension: {extension:p} is not a registered extension host"
        ));
    };
    if let Some(notify) = host.notify {
        notify(2);
    }
    host.rundown.drain_exclusive();
    host.table.store(core::ptr::null_mut(), Ordering::Release);
    if let Some(notify) = host.notify {
        notify(3);
    }
}
