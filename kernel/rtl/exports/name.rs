//! WDK driver DDI exports extracted from `kernel/rtl/name.rs`.

#![allow(non_snake_case)]

use super::super::string::Wide;
use nk_ntabi::io::UNICODE_STRING;

/// [`FsRtlIsNameInExpression`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-_fsrtl_advanced_fcb_header-fsrtlisnameinexpression):
/// whether `name` matches the wildcard expression. Without regard to
/// case the name is compared in upper case, by the caller's table of
/// 65536 capitals if it gives one, else by the system's, and the
/// expression must be in upper case already.
///
/// Both strings are read in place and nothing is allocated, so the
/// routine never raises.
///
/// # Safety
/// `expression` and `name` point to counted strings; `upcase_table` is
/// null or points to 65536 units.
pub(crate) unsafe extern "C" fn FsRtlIsNameInExpression(
    expression: *const UNICODE_STRING,
    name: *const UNICODE_STRING,
    ignore_case: u8,
    upcase_table: *const u16,
) -> u8 {
    // SAFETY: caller guarantees `expression` points to a valid `UNICODE_STRING`.
    let expression = unsafe { Wide::of(expression) };
    // SAFETY: caller guarantees `name` points to a valid `UNICODE_STRING`.
    let name = unsafe { Wide::of(name) };
    let fold = |c: u16| {
        if ignore_case == 0 {
            c
        } else if upcase_table.is_null() {
            crate::lib::rtl::upcase_char(c)
        } else {
            // SAFETY: caller guarantees `upcase_table` has a `u16` entry for every `c`.
            unsafe { upcase_table.wrapping_add(usize::from(c)).read_unaligned() }
        }
    };
    // A counted string is never longer than the longest expression.
    u8::from(
        crate::lib::rtl::wildcard::is_name_in_expression(&expression, &name, fold) == Some(true),
    )
}
