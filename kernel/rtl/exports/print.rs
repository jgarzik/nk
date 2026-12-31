//! WDK driver DDI exports extracted from `kernel/rtl/print.rs`.

#![allow(non_snake_case)]

use super::super::print::*;
use crate::lib::rtl::format::{format, snprintf_result};
use adapter::Passed;
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

unsafe extern "C" {
    /// [`DbgPrint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgprint).
    pub(crate) fn nk_variadic_DbgPrint(format: *const u8, ...) -> u32;
    /// [`DbgPrintEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgprintex).
    pub(crate) fn nk_variadic_DbgPrintEx(component: u32, level: u32, format: *const u8, ...)
    -> u32;
    /// [`_snwprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/snprintf-snprintf-snprintf-l-snwprintf-snwprintf-l).
    pub(crate) fn nk_variadic__snwprintf(
        buffer: *mut u16,
        count: usize,
        format: *const u16,
        ...
    ) -> i32;
    /// [`sprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/sprintf-s-sprintf-s-l-swprintf-s-swprintf-s-l).
    pub(crate) fn nk_variadic_sprintf_s(
        buffer: *mut u8,
        size: usize,
        format: *const u8,
        ...
    ) -> i32;
    /// [`_snprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/snprintf-s-snprintf-s-l-snwprintf-s-snwprintf-s-l).
    pub(crate) fn nk_variadic__snprintf_s(
        buffer: *mut u8,
        size: usize,
        count: usize,
        format: *const u8,
        ...
    ) -> i32;
    /// [`_snwprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/snprintf-s-snprintf-s-l-snwprintf-s-snwprintf-s-l).
    pub(crate) fn nk_variadic__snwprintf_s(
        buffer: *mut u16,
        size: usize,
        count: usize,
        format: *const u16,
        ...
    ) -> i32;
    /// [`swprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/sprintf-s-sprintf-s-l-swprintf-s-swprintf-s-l).
    pub(crate) fn nk_variadic_swprintf_s(
        buffer: *mut u16,
        size: usize,
        format: *const u16,
        ...
    ) -> i32;
    /// [`sprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/sprintf-sprintf-l-swprintf-swprintf-l-swprintf-l).
    pub(crate) fn nk_variadic_sprintf(buffer: *mut u8, format: *const u8, ...) -> i32;
    /// [`_snprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/snprintf-snprintf-snprintf-l-snwprintf-snwprintf-l).
    pub(crate) fn nk_variadic__snprintf(
        buffer: *mut u8,
        count: usize,
        format: *const u8,
        ...
    ) -> i32;
    /// Legacy MSVC `swprintf(wchar_t *buffer, const wchar_t *format, ...)`.
    pub(crate) fn nk_variadic_swprintf(buffer: *mut u16, format: *const u16, ...) -> i32;
    /// [`sscanf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/sscanf-s-sscanf-s-l-swscanf-s-swscanf-s-l).
    pub(crate) fn nk_variadic_sscanf_s(buffer: *const u8, format: *const u8, ...) -> i32;
}

/// [`vDbgPrintExWithPrefix`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-vdbgprintexwithprefix):
/// `DbgPrintEx` with a prefix before the message and the format's
/// arguments in a `va_list`.
///
/// # Safety
/// `prefix` and `format_string` are NUL-terminated; `arguments` is a
/// `va_list` of at least the arguments the format names.
pub(crate) unsafe extern "C" fn vDbgPrintExWithPrefix(
    prefix: *const u8,
    component: u32,
    level: u32,
    format_string: *const u8,
    arguments: *const u64,
) -> u32 {
    if debug_filter_passes(component, level) {
        // SAFETY: per the contract.
        unsafe { debug_message(prefix, format_string, arguments) };
    }
    0
}

/// [`DbgSetDebugFilterState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgsetdebugfilterstate):
/// turn `level` on or off in a component's filter mask. A component
/// number of -1 names the mask that applies to every component; any
/// other number past the table names the default component's.
#[deprecated(note = "NT export shim; interior code must call `rtl::print::set_debug_filter_state`")]
pub(crate) extern "C" fn DbgSetDebugFilterState(component: u32, level: u32, state: u8) -> NTSTATUS {
    set_debug_filter_state(component, level, state != 0)
}

/// [`DbgPrompt`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgprompt):
/// ask whoever is at the debugger for a line. The request is a
/// breakpoint the debugger answers. With no debugger Windows' stub
/// passes over print and command requests but not this one, which is
/// then an exception, `0x80000003`, like any breakpoint
/// (`doc/design/system.md`, "Breakpoints and the debugger"); NK's debugger
/// that always says go has nobody to type, and the response is empty.
pub(crate) extern "C" fn DbgPrompt(_prompt: *const u8, _response: *mut u8, _length: u32) -> u32 {
    crate::arch::driver_breakpoint();
    0
}

/// `DbgCommandString` (undocumented): hand the debugger a command to
/// run. With no debugger Windows' stub passes over the request, and
/// nothing is done.
pub(crate) extern "C" fn DbgCommandString(_name: *const u8, _command: *const u8) {}

/// [`vsprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsprintf-s-vsprintf-s-l-vswprintf-s-vswprintf-s-l):
/// `va_list` counterpart of `sprintf_s`.
///
/// # Safety
/// `buffer` is writable for `size` bytes; `format_string` is NUL-terminated;
/// `args` holds the format arguments.
pub(crate) unsafe extern "C" fn vsprintf_s(
    buffer: *mut u8,
    size: usize,
    format_string: *const u8,
    args: *const u64,
) -> i32 {
    if buffer.is_null() || size == 0 {
        return -1;
    }
    if format_string.is_null() {
        // SAFETY: `buffer` has at least 1 writable byte.
        unsafe { buffer.write(0) };
        return -1;
    }
    // SAFETY: per the contract.
    match unsafe { _vsnprintf(buffer, size, format_string, args) } {
        written if usize::try_from(written).is_ok_and(|w| w < size) => written,
        _ => {
            // SAFETY: `buffer` has at least 1 writable byte.
            unsafe { buffer.write(0) };
            -1
        }
    }
}

/// [`vDbgPrintEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-vdbgprintex):
/// `va_list` counterpart of `DbgPrintEx`.
///
/// # Safety
/// `format_string` is NUL-terminated; `args` holds the format arguments.
pub(crate) unsafe extern "C" fn vDbgPrintEx(
    component: u32,
    level: u32,
    format_string: *const u8,
    args: *const u64,
) -> NTSTATUS {
    if debug_filter_passes(component, level) && !format_string.is_null() {
        // SAFETY: per the contract.
        unsafe { debug_message(core::ptr::null(), format_string, args) };
    }
    STATUS_SUCCESS
}

/// [`vswprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsprintf-s-vsprintf-s-l-vswprintf-s-vswprintf-s-l):
/// format into `buffer` (capacity `size` `u16`s) using `va_list` arguments;
/// on overflow empties `buffer` and returns `-1`.
///
/// # Safety
/// `buffer` is null or writable for `size` `u16`s; `format_string` is null
/// or NUL-terminated; `arguments` holds the arguments referenced by the format.
pub(crate) unsafe extern "C" fn vswprintf_s(
    buffer: *mut u16,
    size: usize,
    format_string: *const u16,
    arguments: *const u64,
) -> i32 {
    print_s(
        size,
        size,
        buffer.is_null(),
        format_string.is_null(),
        |i, c| {
            // SAFETY: `print_s` only writes indices `< size` into the caller's buffer.
            unsafe { buffer.wrapping_add(i).write_unaligned(c) };
        },
        |sink| {
            // SAFETY: caller guarantees `arguments` holds the format's arguments.
            let mut passed = unsafe { Passed::new(arguments) };
            // SAFETY: caller guarantees `format_string` is NUL-terminated.
            let mut fmt_chars = unsafe { characters(format_string) };
            format(&mut fmt_chars, true, &mut passed, sink);
        },
    )
}

/// [`_vsnprintf_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsnprintf-s-vsnprintf-s-vsnprintf-s-l-vsnwprintf-s-vsnwprintf-s-l):
/// [`print_s`] into a buffer of bytes, from a format of bytes and a
/// `va_list`; wide characters among the arguments are written in the
/// ANSI code page.
///
/// # Safety
/// `buffer` is null or writable for `size` bytes, `format` is null or
/// NUL-terminated, and `arguments` is a `va_list` of at least the
/// arguments the format names.
pub(crate) unsafe extern "C" fn _vsnprintf_s(
    buffer: *mut u8,
    size: usize,
    count: usize,
    format_string: *const u8,
    arguments: *const u64,
) -> i32 {
    print_s(
        size,
        count,
        buffer.is_null(),
        format_string.is_null(),
        |i, c| {
            let b = crate::lib::rtl::codepage::ANSI_1252.encode(c);
            // SAFETY: `print_s` only writes indices `< size` into the caller's buffer.
            unsafe { buffer.wrapping_add(i).write(b) };
        },
        |sink| {
            // SAFETY: caller guarantees `arguments` holds the format's arguments.
            let mut passed = unsafe { Passed::new(arguments) };
            // SAFETY: caller guarantees `format_string` is NUL-terminated.
            let mut fmt_chars = unsafe { characters(format_string) };
            format(&mut fmt_chars, false, &mut passed, sink);
        },
    )
}

/// [`_vsnwprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsnprintf-vsnprintf-vsnprintf-l-vsnwprintf-vsnwprintf-l):
/// format into `buffer`, which has room for `count` characters, taking
/// the format's arguments from a `va_list`. Returns the number of
/// characters written, or -1 when they do not all fit: then the buffer
/// is full. A terminator is written only if there is room for one after
/// the text; nothing is written past `count` characters.
///
/// # Safety
/// `buffer` is writable for `count` characters, `format` is
/// NUL-terminated, and `arguments` is a `va_list` of at least the
/// arguments the format names.
pub(crate) unsafe extern "C" fn _vsnwprintf(
    buffer: *mut u16,
    count: usize,
    format_string: *const u16,
    arguments: *const u64,
) -> i32 {
    // SAFETY: caller guarantees `arguments` holds the format's arguments.
    let mut passed = unsafe { Passed::new(arguments) };
    // SAFETY: caller guarantees `format_string` is NUL-terminated.
    let mut fmt_chars = unsafe { characters(format_string) };
    let mut produced = 0;
    format(&mut fmt_chars, true, &mut passed, &mut |c| {
        if produced < count {
            // SAFETY: `produced < count`, within caller's writable `buffer`.
            unsafe { buffer.wrapping_add(produced).write_unaligned(c) };
        }
        produced += 1;
    });
    // A terminator only if there is room for one.
    if produced < count {
        // SAFETY: `produced < count`, within caller's writable `buffer`.
        unsafe { buffer.wrapping_add(produced).write_unaligned(0) };
    }
    snprintf_result(produced, count)
}

/// [`_vsnprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsnprintf-vsnprintf-vsnprintf-l-vsnwprintf-vsnwprintf-l):
/// [`_vsnwprintf`] into a buffer of bytes, from a format of bytes. A
/// wide character or string among the arguments is written in the ANSI
/// code page.
///
/// # Safety
/// `buffer` is writable for `count` characters, `format` is
/// NUL-terminated, and `arguments` is a `va_list` of at least the
/// arguments the format names.
pub(crate) unsafe extern "C" fn _vsnprintf(
    buffer: *mut u8,
    count: usize,
    format_string: *const u8,
    arguments: *const u64,
) -> i32 {
    // SAFETY: caller guarantees `arguments` holds the format's arguments.
    let mut passed = unsafe { Passed::new(arguments) };
    // SAFETY: caller guarantees `format_string` is NUL-terminated.
    let mut fmt_chars = unsafe { characters(format_string) };
    let mut produced = 0;
    format(&mut fmt_chars, false, &mut passed, &mut |c| {
        if produced < count {
            let b = crate::lib::rtl::codepage::ANSI_1252.encode(c);
            // SAFETY: `produced < count`, within caller's writable `buffer`.
            unsafe { buffer.wrapping_add(produced).write(b) };
        }
        produced += 1;
    });
    // A terminator only if there is room for one.
    if produced < count {
        // SAFETY: `produced < count`, within caller's writable `buffer`.
        unsafe { buffer.wrapping_add(produced).write(0) };
    }
    snprintf_result(produced, count)
}

/// [`wcschr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strchr-wcschr-mbschr-mbschr-l):
/// the first `character` in `string`, or null. The terminator counts as
/// part of the string.
///
/// # Safety
/// `string` is NUL-terminated.
pub(crate) unsafe extern "C" fn wcschr(string: *const u16, character: u16) -> *mut u16 {
    let mut at = string;
    loop {
        // SAFETY: per the contract, up to the terminator.
        let c = unsafe { at.read_unaligned() };
        if c == character {
            return at.cast_mut();
        }
        if c == 0 {
            return core::ptr::null_mut();
        }
        at = at.wrapping_add(1);
    }
}

/// [`_wcsnicmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strnicmp-wcsnicmp-mbsnicmp-strnicmp-l-wcsnicmp-l-mbsnicmp-l):
/// compare at most `count` characters, ASCII letters without regard to
/// case.
///
/// # Safety
/// Both strings are NUL-terminated or at least `count` long.
pub(crate) unsafe extern "C" fn _wcsnicmp(a: *const u16, b: *const u16, count: usize) -> i32 {
    let lower = |c: u16| match c {
        0x41..=0x5A => c + 0x20,
        _ => c,
    };
    for i in 0..count {
        // SAFETY: caller guarantees `a` is NUL-terminated or at least `count` units long.
        let x = lower(unsafe { a.wrapping_add(i).read_unaligned() });
        // SAFETY: caller guarantees `b` is NUL-terminated or at least `count` units long.
        let y = lower(unsafe { b.wrapping_add(i).read_unaligned() });
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        if x == 0 {
            break;
        }
    }
    0
}

/// [`vsprintf`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/vsprintf-vsprintf-l-vswprintf-vswprintf-l-vswprintf-l):
/// unbounded formatted narrow output from a `va_list`.
///
/// # Safety
/// `buffer` is writable for the formatted output plus NUL; `format_string` is
/// NUL-terminated; `arguments` holds the format arguments.
pub(crate) unsafe extern "C" fn vsprintf(
    buffer: *mut u8,
    format_string: *const u8,
    arguments: *const u64,
) -> i32 {
    if buffer.is_null() || format_string.is_null() {
        return -1;
    }
    // SAFETY: caller guarantees `arguments` holds the format's arguments.
    let mut passed = unsafe { Passed::new(arguments) };
    // SAFETY: caller guarantees `format_string` is NUL-terminated.
    let mut fmt_chars = unsafe { characters(format_string) };
    let mut produced = 0usize;
    format(&mut fmt_chars, false, &mut passed, &mut |c| {
        let b = crate::lib::rtl::codepage::ANSI_1252.encode(c);
        // SAFETY: caller guarantees `buffer` is writable for the formatted output plus NUL.
        unsafe { buffer.wrapping_add(produced).write(b) };
        produced += 1;
    });
    // SAFETY: caller guarantees `buffer` has room for the trailing NUL byte.
    unsafe { buffer.wrapping_add(produced).write(0) };
    i32::try_from(produced).unwrap_or(-1)
}

/// [`RtlFreeUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeunicodestring):
/// free a string's buffer, which came from the pool, and empty the
/// string.
///
/// # Safety
/// `string` is a counted string whose buffer is null or from the pool.
pub(crate) unsafe extern "C" fn RtlFreeUnicodeString(string: *mut nk_ntabi::io::UNICODE_STRING) {
    let buf_slot = string
        .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    // SAFETY: caller guarantees `string` points to a readable `UNICODE_STRING`.
    let buffer = unsafe { buf_slot.read_unaligned() };
    // SAFETY: caller guarantees non-null `string.Buffer` came from the pool and is uniquely owned.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(buffer.cast()) });
    // SAFETY: caller guarantees `string` is writable.
    unsafe {
        string.write_unaligned(nk_ntabi::io::UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
}
