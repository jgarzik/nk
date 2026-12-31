//! WDK driver DDI exports extracted from `kernel/rtl/prefix.rs`.

#![allow(non_snake_case)]

use super::super::prefix::*;
use super::super::string::Wide;
use crate::lib::rtl::prefix::{self};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::{UNICODE_PREFIX_TABLE, UNICODE_PREFIX_TABLE_ENTRY};

/// [`RtlInitializeUnicodePrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializeunicodeprefix):
/// make `table` an empty table.
///
/// # Safety
/// `table` is writable for a `UNICODE_PREFIX_TABLE`.
pub(crate) unsafe extern "C" fn RtlInitializeUnicodePrefix(table: *mut UNICODE_PREFIX_TABLE) {
    // SAFETY: per the contract; an empty table links no entry.
    prefix::initialize(&mut unsafe { Driver::of(table) });
}

/// [`RtlInsertUnicodePrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinsertunicodeprefix):
/// put `entry` in the table under the name `name`, which the entry
/// points to from now on. False if that name is in the table already.
///
/// # Safety
/// `table` is an initialised table whose entries, and their names, are
/// valid; `entry` is writable and not in a table; `name` and `entry`
/// stay valid until the entry is removed.
pub(crate) unsafe extern "C" fn RtlInsertUnicodePrefix(
    table: *mut UNICODE_PREFIX_TABLE,
    name: *const UNICODE_STRING,
    entry: *mut UNICODE_PREFIX_TABLE_ENTRY,
) -> u8 {
    field!(entry, Prefix = name.cast_mut());
    // SAFETY: per the contract.
    u8::from(prefix::insert(&mut unsafe { Driver::of(table) }, entry))
}

/// [`RtlFindUnicodePrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfindunicodeprefix):
/// the entry whose name is the longest prefix of `full_name` on a
/// component boundary, or null. Characters before
/// `case_insensitive_index` must match exactly, later ones without
/// regard to case.
///
/// # Safety
/// `table` is an initialised table whose entries, and their names, are
/// valid; `full_name` points to a counted string.
pub(crate) unsafe extern "C" fn RtlFindUnicodePrefix(
    table: *mut UNICODE_PREFIX_TABLE,
    full_name: *const UNICODE_STRING,
    case_insensitive_index: u32,
) -> *mut UNICODE_PREFIX_TABLE_ENTRY {
    // SAFETY: caller guarantees `table` and its linked entries remain valid.
    let mut table = unsafe { Driver::of(table) };
    // SAFETY: caller guarantees `full_name` points to a valid `UNICODE_STRING`.
    let full_name = unsafe { Wide::of(full_name) };
    prefix::find(&mut table, &full_name, case_insensitive_index as usize)
        .unwrap_or(core::ptr::null_mut())
}

/// [`RtlRemoveUnicodePrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlremoveunicodeprefix):
/// take `entry` out of the table.
///
/// # Safety
/// `table` is an initialised table whose entries, and their names, are
/// valid, and `entry` is one of them.
pub(crate) unsafe extern "C" fn RtlRemoveUnicodePrefix(
    table: *mut UNICODE_PREFIX_TABLE,
    entry: *mut UNICODE_PREFIX_TABLE_ENTRY,
) {
    // SAFETY: per the contract.
    prefix::remove(&mut unsafe { Driver::of(table) }, entry);
}

/// [`RtlNextUnicodePrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlnextunicodeprefix):
/// enumerate entries in `table` (`mup.sys`).
///
/// # Safety
/// `table` is an initialized `UNICODE_PREFIX_TABLE` whose entries remain valid.
pub(crate) unsafe extern "C" fn RtlNextUnicodePrefix(
    table: *mut UNICODE_PREFIX_TABLE,
    restart: u8,
) -> *mut UNICODE_PREFIX_TABLE_ENTRY {
    if table.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    prefix::next(&mut unsafe { Driver::of(table) }, restart != 0).unwrap_or(core::ptr::null_mut())
}
