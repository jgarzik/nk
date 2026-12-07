//! File names, taken apart and judged as the pinned kernel does: the
//! exports over `nk_rtl::fatname` and `nk_rtl::wildcard`.

#![allow(non_snake_case)]

use crate::rtl::counted::Narrow;
use crate::rtl::string::Wide;
use alloc::vec::Vec;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::STRING;
use nk_rtl::fatname;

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
    // SAFETY: per the contract; the parts point into the path's buffer.
    unsafe {
        first.write_unaligned(empty);
        remaining.write_unaligned(empty);
        let units: Vec<u16> = Wide::of(&raw const path).units().collect();
        let Some((head, rest)) = fatname::dissect(&units) else {
            return;
        };
        let part = |range: core::ops::Range<usize>| {
            let bytes = (range.len() * 2) as u16;
            UNICODE_STRING {
                Length: bytes,
                MaximumLength: bytes,
                Buffer: path.Buffer.add(range.start),
            }
        };
        first.write_unaligned(part(head));
        if let Some(rest) = rest {
            remaining.write_unaligned(part(rest));
        }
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
    // SAFETY: per the contract.
    let (a, b) = unsafe { (Wide::of(a), Wide::of(b)) };
    let fold = |c: u16| {
        if ignore_case == 0 {
            c
        } else if table.is_null() {
            nk_rtl::upcase_char(c)
        } else {
            // SAFETY: per the contract: a unit for every value.
            unsafe { table.add(usize::from(c)).read_unaligned() }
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
    // SAFETY: per the contract.
    let bytes: Vec<u8> = unsafe { Narrow::of(&raw const name) }.bytes().collect();
    if bytes.is_empty() {
        return 0;
    }
    let mut slice = bytes.as_slice();
    if slice.first() == Some(&b'\\') {
        if leading_backslash == 0 {
            return 0;
        }
        slice = &slice[1..];
        if slice.is_empty() {
            // Bare root `\` is legal when leading backslash is permitted.
            return 1;
        }
    }
    if path == 0 {
        return u8::from(fatname::is_fat_legal(slice, wildcards != 0));
    }
    // Path mode: split on `\`; reject empty components (`\\` or trailing `\`);
    // wildcards are only allowed in the final component.
    let mut parts = slice.split(|&b| b == b'\\').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            return 0;
        }
        let is_last = parts.peek().is_none();
        if !fatname::is_fat_legal(part, wildcards != 0 && is_last) {
            return 0;
        }
    }
    1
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
    // SAFETY: per caller contract.
    let (expr_units, name_units): (Vec<u16>, Vec<u16>) = unsafe {
        (
            Wide::of(expression).units().collect(),
            Wide::of(name).units().collect(),
        )
    };
    let fold = |c: u16| {
        if ignore_case == 0 {
            c
        } else if table.is_null() {
            nk_rtl::upcase_char(c)
        } else {
            // SAFETY: caller supplied a 65536-entry upcase table.
            unsafe { table.add(usize::from(c)).read_unaligned() }
        }
    };
    let up_expr: Vec<u16> = expr_units.into_iter().map(fold).collect();
    u8::from(
        nk_rtl::wildcard::is_name_in_expression(&up_expr[..], &name_units[..], fold) == Some(true),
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
    // SAFETY: per the contract.
    let (expression, name): (Vec<u8>, Vec<u8>) = unsafe {
        (
            Narrow::of(expression).bytes().collect(),
            Narrow::of(name).bytes().collect(),
        )
    };
    u8::from(
        nk_rtl::wildcard::is_name_in_expression(&expression[..], &name[..], |c| c) == Some(true),
    )
}
