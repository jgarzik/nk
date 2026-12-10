//! The registry by `RelativeTo` and path: `RtlCheckRegistryKey`,
//! `RtlCreateRegistryKey`, `RtlWriteRegistryValue`,
//! `RtlDeleteRegistryValue`.
//!
//! Each is, in the pinned kernel, one call for the key
//! (`RtlpGetRegistryHandle`: `ZwOpenKey`, or `ZwCreateKey` for all but
//! the check) and one of the system services on it. The key is found
//! as the query tables find theirs (`table::relative`), and made, set
//! and watched as those services do it.

#![allow(non_snake_case)]

use super::table::{RelativeTarget, by_handle, capture_value_bytes, capture_wide_z};
use super::{KeyId, PinnedKey, create_below_id, delete_value_of, set_value};
use nk_ntabi::status::*;

/// Run `with` on the captured key `target`, opened, or made if `create` and it
/// is not there (its parent must be). A key given by handle is the caller's own
/// and is used as it is.
fn on_key(target: RelativeTarget, create: bool, with: impl FnOnce(KeyId) -> NTSTATUS) -> NTSTATUS {
    let is_handle = target.is_handle();
    let (start, rest) = match target.resolve() {
        Ok(found) => found,
        Err(status) => return status,
    };
    if is_handle {
        // Held to the end of the call: longer than the registry's lock.
        return with(start.key());
    }
    let pin = if create {
        create_below_id(
            start.key(),
            &rest,
            false,
            0,
            &[],
            Ok(None),
            None,
            crate::syscall::capture::PreviousMode::Kernel,
        )
        .map(|(pin, _)| pin)
    } else {
        PinnedKey::open(start.key(), &rest)
    };
    // The key the path starts at is let go of with the lock released.
    drop(start);
    match pin {
        Ok(pin) => with(pin.id()),
        Err(status) => status,
    }
}

/// [`RtlCheckRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcheckregistrykey):
/// whether the key is there: `STATUS_SUCCESS`, or the status of
/// opening it. A handle is not looked at, as on Windows: the answer is
/// `STATUS_SUCCESS`.
///
/// # Safety
/// `path` is a key handle if `relative_to` says so, and else null or a
/// terminated string.
pub(crate) unsafe extern "C" fn RtlCheckRegistryKey(
    relative_to: u32,
    path: *const u16,
) -> NTSTATUS {
    if by_handle(relative_to) {
        return STATUS_SUCCESS;
    }
    // SAFETY: caller upholds `RtlCheckRegistryKey` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    on_key(target, false, |_| STATUS_SUCCESS)
}

/// [`RtlCreateRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreateregistrykey):
/// make the key if it is not there; the key it is made under must be.
/// A handle is not looked at, as on Windows.
///
/// # Safety
/// As [`RtlCheckRegistryKey`].
pub(crate) unsafe extern "C" fn RtlCreateRegistryKey(
    relative_to: u32,
    path: *const u16,
) -> NTSTATUS {
    if by_handle(relative_to) {
        return STATUS_SUCCESS;
    }
    // SAFETY: caller upholds `RtlCreateRegistryKey` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    on_key(target, true, |_| STATUS_SUCCESS)
}

/// [`RtlWriteRegistryValue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlwriteregistryvalue):
/// set a value of the key, which is made if it is not there. Whoever
/// watches the key is told, as for `ZwSetValueKey`.
///
/// # Safety
/// As [`RtlCheckRegistryKey`]; `value_name` is null or a terminated
/// string; `value_data` is readable for `value_length` bytes.
pub(crate) unsafe extern "C" fn RtlWriteRegistryValue(
    relative_to: u32,
    path: *const u16,
    value_name: *const u16,
    value_type: u32,
    value_data: *const u8,
    value_length: u32,
) -> NTSTATUS {
    let kind = value_type & 0x00FF_FFFF;
    if value_data.is_null() && value_length > 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller upholds `RtlWriteRegistryValue` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    // SAFETY: `value_name` is null or a NUL-terminated UTF-16 string; copy before locking `HIVE`.
    let name = match unsafe { capture_wide_z(value_name) } {
        Ok(name) => name,
        Err(st) => return st,
    };
    // SAFETY: `value_data`/`value_length` describe the caller's readable value payload.
    let data = match unsafe { capture_value_bytes(kind, value_data, value_length, false) } {
        Ok(data) => data,
        Err(st) => return st,
    };
    on_key(target, true, |key| {
        // The type's high byte is not part of it, as on Windows.
        set_value(key, &name, kind, &data)
    })
}

/// [`RtlDeleteRegistryValue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldeleteregistryvalue):
/// take a value away from the key. The key is made if it is not
/// there, as the pinned kernel's routine makes it, and the value is
/// then not found.
///
/// # Safety
/// As [`RtlCheckRegistryKey`]; `value_name` is null or a terminated
/// string.
pub(crate) unsafe extern "C" fn RtlDeleteRegistryValue(
    relative_to: u32,
    path: *const u16,
    value_name: *const u16,
) -> NTSTATUS {
    // SAFETY: caller upholds `RtlDeleteRegistryValue` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    // SAFETY: `value_name` is null or a NUL-terminated UTF-16 string.
    let name = match unsafe { capture_wide_z(value_name) } {
        Ok(name) => name,
        Err(st) => return st,
    };
    on_key(target, true, |key| delete_value_of(key, &name))
}
