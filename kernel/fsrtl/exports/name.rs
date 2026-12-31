//! WDK driver DDI exports for file name helpers over
//! `crate::lib::rtl::fatname` and `crate::lib::rtl::wildcard`.

#![allow(non_snake_case)]
use crate::lib::rtl::fatname;
use crate::rtl::counted::Narrow;
use crate::rtl::string::Wide;
use alloc::vec::Vec;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::STRING;

/// [`FsRtlDissectName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldissectname):
/// the first component of `path` and the rest, each pointing into the
/// path's buffer; both empty, with no buffer, for an empty path.
///
/// # Safety
/// `path` is a counted string; the outputs are writable.
pub(crate) unsafe extern "C" fn FsRtlDissectName(
    path: UNICODE_STRING,
    first: *mut UNICODE_STRING,
    remaining: *mut UNICODE_STRING,
) {
    let empty = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: core::ptr::null_mut(),
    };
    // SAFETY: `first` is a caller-supplied writable `UNICODE_STRING`.
    unsafe { first.write_unaligned(empty) };
    // SAFETY: `remaining` is a caller-supplied writable `UNICODE_STRING`.
    unsafe { remaining.write_unaligned(empty) };
    // SAFETY: `path` is a caller-supplied counted `UNICODE_STRING`.
    let units: Vec<u16> = unsafe { Wide::of(&raw const path) }.units().collect();
    let Some((head, rest)) = fatname::dissect(&units) else {
        return;
    };
    let part = |range: core::ops::Range<usize>| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "range is a subslice of path, whose byte length already fits in u16"
        )]
        let bytes = (range.len() * 2) as u16;
        UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: path.Buffer.wrapping_add(range.start),
        }
    };
    // SAFETY: `first` is a caller-supplied writable `UNICODE_STRING`.
    unsafe { first.write_unaligned(part(head)) };
    if let Some(rest) = rest {
        // SAFETY: `remaining` is a caller-supplied writable `UNICODE_STRING`.
        unsafe { remaining.write_unaligned(part(rest)) };
    }
}

/// [`FsRtlAreNamesEqual`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlarenamesequal):
/// whether two names are the same, without regard to case if asked, by
/// the caller's upper-case table or the system's. Windows upper-cases
/// copies when it has no table, and raises if it cannot allocate them;
/// NK compares a unit at a time and needs nothing.
///
/// # Safety
/// The names are counted strings; `table` is null or 65536 units.
pub(crate) unsafe extern "C" fn FsRtlAreNamesEqual(
    a: *const UNICODE_STRING,
    b: *const UNICODE_STRING,
    ignore_case: u8,
    table: *const u16,
) -> u8 {
    // SAFETY: `a` is a caller-supplied counted `UNICODE_STRING`.
    let a = unsafe { Wide::of(a) };
    // SAFETY: `b` is a caller-supplied counted `UNICODE_STRING`.
    let b = unsafe { Wide::of(b) };
    let fold = |c: u16| {
        if ignore_case == 0 {
            c
        } else if table.is_null() {
            crate::lib::rtl::upcase_char(c)
        } else {
            // SAFETY: `table` is a non-null 65536-entry upcase table covering every `u16`.
            unsafe { table.wrapping_add(usize::from(c)).read_unaligned() }
        }
    };
    u8::from(a.len() == b.len() && a.units().zip(b.units()).all(|(x, y)| fold(x) == fold(y)))
}

/// [`FsRtlDoesNameContainWildCards`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldoesnamecontainwildcards):
/// whether the last component of `name` holds a wildcard.
///
/// # Safety
/// `name` is a counted string.
pub(crate) unsafe extern "C" fn FsRtlDoesNameContainWildCards(name: *const UNICODE_STRING) -> u8 {
    // SAFETY: per the contract.
    let units: Vec<u16> = unsafe { Wide::of(name) }.units().collect();
    u8::from(fatname::contains_wildcards(&units))
}

/// [`FsRtlIsFatDbcsLegal`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisfatdbcslegal):
/// whether an OEM name (single component or full path, with optional leading
/// backslash and wildcards) is a legal FAT 8.3 name or pattern.
///
/// # Safety
/// `name` is a counted string.
pub(crate) unsafe extern "C" fn FsRtlIsFatDbcsLegal(
    name: STRING,
    wildcards: u8,
    path: u8,
    leading_backslash: u8,
) -> u8 {
    // SAFETY: `name` is a caller-supplied counted ANSI/OEM string.
    let bytes: Vec<u8> = unsafe { Narrow::of(&raw const name) }.bytes().collect();
    u8::from(crate::lib::fsrtl::name::is_fat_dbcs_legal(
        &bytes,
        wildcards != 0,
        path != 0,
        leading_backslash != 0,
    ))
}

/// [`FsRtlIsNameInUnUpcasedExpression`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisnameinunupcasedexpression):
/// match a Unicode `name` against an un-upcased wildcard `expression`, folding
/// case with `table` (or the system upcase table) when `ignore_case != 0`.
///
/// # Safety
/// `expression` and `name` are valid counted strings; `table` is null or 65536 units.
pub(crate) unsafe extern "C" fn FsRtlIsNameInUnUpcasedExpression(
    expression: *const UNICODE_STRING,
    name: *const UNICODE_STRING,
    ignore_case: u8,
    table: *const u16,
) -> u8 {
    if expression.is_null() || name.is_null() {
        return 0;
    }
    // SAFETY: `expression` is a non-null caller-supplied counted `UNICODE_STRING`.
    let expr_units: Vec<u16> = unsafe { Wide::of(expression) }.units().collect();
    // SAFETY: `name` is a non-null caller-supplied counted `UNICODE_STRING`.
    let name_units: Vec<u16> = unsafe { Wide::of(name) }.units().collect();
    let fold = |c: u16| {
        if ignore_case == 0 {
            c
        } else if table.is_null() {
            crate::lib::rtl::upcase_char(c)
        } else {
            // SAFETY: `table` is a non-null 65536-entry upcase table covering every `u16`.
            unsafe { table.wrapping_add(usize::from(c)).read_unaligned() }
        }
    };
    let up_expr: Vec<u16> = expr_units.into_iter().map(fold).collect();
    u8::from(
        crate::lib::rtl::wildcard::is_name_in_expression(&up_expr[..], &name_units[..], fold)
            == Some(true),
    )
}

/// [`FsRtlIsDbcsInExpression`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisdbcsinexpression):
/// whether an OEM name matches an OEM wildcard expression, byte for byte
/// (the OEM page has no double-byte characters): the matcher of
/// `FsRtlIsNameInExpression`.
///
/// # Safety
/// Both are counted strings.
pub(crate) unsafe extern "C" fn FsRtlIsDbcsInExpression(
    expression: *const STRING,
    name: *const STRING,
) -> u8 {
    // SAFETY: `expression` is a caller-supplied counted `STRING`.
    let expression: Vec<u8> = unsafe { Narrow::of(expression) }.bytes().collect();
    // SAFETY: `name` is a caller-supplied counted `STRING`.
    let name: Vec<u8> = unsafe { Narrow::of(name) }.bytes().collect();
    u8::from(
        crate::lib::rtl::wildcard::is_name_in_expression(&expression[..], &name[..], |c| c)
            == Some(true),
    )
}
