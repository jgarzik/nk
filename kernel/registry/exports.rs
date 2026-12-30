//! WDK driver DDI exports for the registry (`Cm*`, `Rtl*Registry*`).

#![allow(non_snake_case)]

use super::helper::on_key;
use super::notify::TAG_HIVE_NOTIFY;
use super::table::{
    CapturedQuery, RelativeTarget, by_handle, capture_value_bytes, capture_wide_z, run_query,
    top_key,
};
use super::{delete_value_of, set_value};
use crate::kcore::seh::{DriverCall, DriverFn, Guard};
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::cm::RTL_QUERY_REGISTRY_TABLE;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

/// `CmRegisterMachineHiveLoadedNotification`: register for notification when a
/// machine hive (e.g. `SYSTEM`, `SOFTWARE`) is loaded. Currently invokes the
/// driver callback immediately through SEH (`DriverCall`).
///
/// # Safety
/// `callback` is a valid callable routine; `hive_name` is a readable
/// `UNICODE_STRING`; `handle_out` is writable.
pub(crate) unsafe extern "C" fn CmRegisterMachineHiveLoadedNotification(
    callback: Option<unsafe extern "C" fn(*mut c_void)>,
    context: *mut c_void,
    hive_name: *const UNICODE_STRING,
    handle_out: *mut *mut c_void,
) -> NTSTATUS {
    let Some(callback) = callback else {
        return STATUS_INVALID_PARAMETER;
    };
    if hive_name.is_null() || handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(cookie) = pool::PoolBlock::try_alloc_zeroed(size_of::<u64>(), TAG_HIVE_NOTIFY) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    struct UnwindCookie {
        cookie: core::cell::Cell<Option<pool::PoolBlock>>,
        handle_out: *mut *mut c_void,
    }
    impl Drop for UnwindCookie {
        fn drop(&mut self) {
            if let Some(block) = self.cookie.take() {
                // SAFETY: callback unwound before returning; clear caller output handle.
                unsafe { self.handle_out.write_unaligned(core::ptr::null_mut()) };
                drop(block);
            }
        }
    }
    let cb: DriverFn<unsafe extern "C" fn(*mut c_void)> = DriverFn::some(callback);
    // SAFETY: per the contract; `handle_out` is writable before invoking `cb`.
    unsafe { handle_out.write_unaligned(cookie.as_ptr().cast_mut().cast()) };
    crate::kcore::seh::drop_on_unwind(
        UnwindCookie {
            cookie: core::cell::Cell::new(Some(cookie)),
            handle_out,
        },
        |guard| {
            // SAFETY: `cb` is a valid caller callback invoked through SEH;
            // `guard` frees `cookie` and clears `*handle_out` on unwind.
            unsafe {
                let _ = cb.call((context,), &Guard::Nothing);
            }
            if let Some(block) = guard.cookie.take() {
                let _ = block.into_raw();
            }
        },
    );
    STATUS_SUCCESS
}

/// `CmUnregisterMachineHiveLoadedNotification`: release a registration handle
/// returned by [`CmRegisterMachineHiveLoadedNotification`].
///
/// # Safety
/// `handle` is null or was returned by
/// `CmRegisterMachineHiveLoadedNotification` and has not been unregistered.
pub(crate) unsafe extern "C" fn CmUnregisterMachineHiveLoadedNotification(handle: *mut c_void) {
    // SAFETY: per the contract.
    drop(unsafe { pool::PoolBlock::adopt(handle.cast()) });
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
        Err(st) => return st.as_raw(),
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
        Err(st) => return st.as_raw(),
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
        Err(st) => return st.as_raw(),
    };
    // SAFETY: `value_name` is null or a NUL-terminated UTF-16 string; copy before locking `HIVE`.
    let name = match unsafe { capture_wide_z(value_name) } {
        Ok(name) => name,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: `value_data`/`value_length` describe the caller's readable value payload.
    let data = match unsafe { capture_value_bytes(kind, value_data, value_length, false) } {
        Ok(data) => data,
        Err(st) => return st.as_raw(),
    };
    on_key(target, true, |key| {
        // The type's high byte is not part of it, as on Windows.
        set_value(key, &name, kind, &data)
    })
}

/// [`RtlDeleteRegistryValue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldeleteregistryvalue):
/// take a value away from the key. Per WDK / `oracle/nkc-reg.txt`, the key is
/// created if absent and the missing value then returns `STATUS_OBJECT_NAME_NOT_FOUND`.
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
        Err(st) => return st.as_raw(),
    };
    // SAFETY: `value_name` is null or a NUL-terminated UTF-16 string.
    let name = match unsafe { capture_wide_z(value_name) } {
        Ok(name) => name,
        Err(st) => return st.as_raw(),
    };
    on_key(target, true, |key| delete_value_of(key, &name))
}

/// [`RtlQueryRegistryValues`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues).
///
/// # Safety
/// `path` is a terminated string, or a key handle if `relative_to`
/// says so; `table` points to entries, the last with neither routine
/// nor name, whose members are what Microsoft documents for their
/// flags.
pub(crate) unsafe extern "C" fn RtlQueryRegistryValues(
    relative_to: u32,
    path: *const u16,
    table: *const RTL_QUERY_REGISTRY_TABLE,
    context: *mut c_void,
    _environment: *const u16,
) -> NTSTATUS {
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller upholds `RtlQueryRegistryValues` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st.as_raw(),
    };
    let key = match top_key(target) {
        Ok(key) => key,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: caller upholds `RtlQueryRegistryValues` contract on `table` and `context`.
    let captured = match unsafe { CapturedQuery::capture(table, context) } {
        Ok(captured) => captured,
        Err(st) => return st.as_raw(),
    };
    run_query(key, captured)
}

/// [`RtlQueryRegistryValuesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues):
/// [`RtlQueryRegistryValues`] under the name drivers built for Windows
/// 8 and later import.
///
/// # Safety
/// As [`RtlQueryRegistryValues`].
pub(crate) unsafe extern "C" fn RtlQueryRegistryValuesEx(
    relative_to: u32,
    path: *const u16,
    table: *const RTL_QUERY_REGISTRY_TABLE,
    context: *mut c_void,
    _environment: *const u16,
) -> NTSTATUS {
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller upholds `RtlQueryRegistryValuesEx` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st.as_raw(),
    };
    let key = match top_key(target) {
        Ok(key) => key,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: caller upholds `RtlQueryRegistryValuesEx` contract on `table` and `context`.
    let captured = match unsafe { CapturedQuery::capture(table, context) } {
        Ok(captured) => captured,
        Err(st) => return st.as_raw(),
    };
    run_query(key, captured)
}
