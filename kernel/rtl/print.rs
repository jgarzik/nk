//! Formatted output for drivers: `DbgPrint` and its filtered forms,
//! `_snwprintf`, `_vsnwprintf`.
//!
//! `DbgPrint` and `_snwprintf` take a variable number of arguments. Each
//! is entered through an assembly stub (`arch::variadic`) that passes
//! the arguments here as an array; `nk_rtl::format` does the formatting.
//! A `va_list` is the address of such an array (`doc/ABI.md`), so
//! `_vsnwprintf` is an ordinary function and `_snwprintf` is a call of
//! it.

#![allow(non_snake_case)]

use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};
use nk_rtl::dbgfilter;
use nk_rtl::format::{format, snprintf_result};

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

mod adapter {
    use nk_rtl::format::Arguments;

    /// Opaque string-buffer handle produced exclusively from a [`Passed`]
    /// argument stream.
    #[derive(Clone, Copy)]
    pub(super) struct PassedStr(*const u8);

    /// The arguments of a variadic call, as the entry stub laid them out.
    /// Constructible only via `unsafe fn new`.
    ///
    /// # Invariants
    /// `self.0` points to the caller's variadic argument array matching its
    /// format string, and every string or counted-string argument read from it
    /// satisfies the C `printf` / NT `STRING` contract.
    pub(super) struct Passed(*const u64);

    impl Passed {
        /// # Safety
        /// `args` must point to the variadic argument array matching the caller's
        /// format string, and every string pointer read from it must satisfy the
        /// C `printf` contract.
        pub(super) unsafe fn new(args: *const u64) -> Self {
            Self(args)
        }
    }

    impl Arguments for Passed {
        type Str = PassedStr;

        fn next(&mut self) -> u64 {
            // SAFETY: `Passed::new`'s contract guarantees at least as many
            // arguments as the format string asks for.
            let value = unsafe { self.0.read() };
            self.0 = self.0.wrapping_add(1);
            value
        }

        fn next_str(&mut self) -> Option<PassedStr> {
            let addr = self.next();
            (addr != 0).then_some(PassedStr(addr as *const u8))
        }

        fn next_counted(&mut self, wide: bool) -> Option<(PassedStr, usize)> {
            let addr = self.next();
            if addr == 0 {
                return None;
            }
            // `ANSI_STRING` and `UNICODE_STRING` share a shape: length in
            // bytes, capacity, buffer.
            let string = addr as *const nk_ntabi::rtl::STRING;
            // SAFETY: `Passed::new`'s contract guarantees a valid counted string.
            let hdr = unsafe { string.read_unaligned() };
            if hdr.Buffer.is_null() {
                return None;
            }
            let bytes = usize::from(hdr.Length);
            Some((PassedStr(hdr.Buffer), if wide { bytes / 2 } else { bytes }))
        }

        fn narrow(&mut self, s: PassedStr, limit: usize, out: &mut dyn FnMut(u16)) {
            let text = s.0;
            for i in 0..limit {
                // SAFETY: `s` came from `Passed` per `Passed::new`'s contract:
                // NUL-terminated or at least `limit` characters long.
                match unsafe { text.wrapping_add(i).read() } {
                    0 => break,
                    c => out(u16::from(c)),
                }
            }
        }

        fn wide(&mut self, s: PassedStr, limit: usize, out: &mut dyn FnMut(u16)) {
            let text = s.0.cast::<u16>();
            for i in 0..limit {
                // SAFETY: `s` came from `Passed` per `Passed::new`'s contract:
                // NUL-terminated or at least `limit` characters long.
                match unsafe { text.wrapping_add(i).read_unaligned() } {
                    0 => break,
                    c => out(c),
                }
            }
        }
    }
}

use adapter::Passed;

/// The characters of a NUL-terminated string, read as they are asked
/// for.
///
/// # Safety
/// `text` points to a NUL-terminated string of `T`.
pub(crate) unsafe fn characters<T: Copy + Into<u16> + PartialEq + Default>(
    text: *const T,
) -> impl Iterator<Item = u16> {
    (0..)
        // SAFETY: caller guarantees `text` is readable up to the NUL terminator.
        .map(move |i| unsafe { text.wrapping_add(i).read_unaligned() })
        .take_while(|&c| c != T::default())
        .map(Into::into)
}

/// Put a debug message on the console: `prefix`, if there is one, then
/// `format_string` with its arguments.
///
/// # Safety
/// `prefix` is null or NUL-terminated; `format_string` is
/// NUL-terminated; `arguments` holds what the format names.
unsafe fn debug_message(prefix: *const u8, format_string: *const u8, arguments: *const u64) {
    // What Windows hands a debugger, NK puts on the console, a line's
    // worth at a time so that it does not mingle with other output.
    let mut line = [0u8; 256];
    let mut len = 0;
    let mut put = |c: u16| {
        if len < line.len() {
            // Console output is ASCII; anything else shows as `?`.
            line[len] = u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'?');
            len += 1;
        }
    };
    if !prefix.is_null() {
        // SAFETY: caller guarantees non-null `prefix` is NUL-terminated.
        unsafe { characters(prefix) }.for_each(&mut put);
    }
    // SAFETY: caller guarantees `arguments` holds the arguments named by `format_string`.
    let mut passed = unsafe { Passed::new(arguments) };
    // SAFETY: caller guarantees `format_string` is NUL-terminated.
    let mut fmt_chars = unsafe { characters(format_string) };
    format(&mut fmt_chars, false, &mut passed, &mut put);
    let text = core::str::from_utf8(&line[..len]).unwrap_or("?");
    crate::debug::print(format_args!("DbgPrint: {}\n", text.trim_end_matches('\n')));
}

/// `DbgPrint`, entered from its stub: `args[0]` is the format.
///
/// # Safety
/// `args` is the argument array of a `DbgPrint` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_dbg_print(args: *const u64) -> u32 {
    // SAFETY: variadic stub provides at least the `format` slot at `args[0]`.
    let fmt = unsafe { args.read() } as *const u8;
    // SAFETY: caller guarantees `fmt` is NUL-terminated and `args[1..]` holds its arguments.
    unsafe { debug_message(core::ptr::null(), fmt, args.wrapping_add(1)) };
    0
}

/// The filter masks of the components (`nk_rtl::dbgfilter`), and the
/// one that applies to all of them.
// ATOMIC(stat): per-component DbgPrintEx filter masks
static COMPONENT_MASKS: [AtomicU32; dbgfilter::COMPONENTS] =
    [const { AtomicU32::new(0) }; dbgfilter::COMPONENTS];
// ATOMIC(stat): legacy DbgPrint Win2000 filter mask
static WIN2000_MASK: AtomicU32 = AtomicU32::new(dbgfilter::WIN2000_AT_BOOT);

/// Whether a message of `component` at `level` is let through.
pub(crate) fn debug_filter_passes(component: u32, level: u32) -> bool {
    let (decides, wanted) = dbgfilter::message(component, level);
    dbgfilter::passes(
        wanted,
        COMPONENT_MASKS[decides].load(Ordering::Relaxed),
        WIN2000_MASK.load(Ordering::Relaxed),
    )
}

/// Enable every `DbgPrintEx` component/level (boot option `dbgprint=1` /
/// `trace=dbgprint`).
pub(crate) fn enable_debug_print_all() {
    WIN2000_MASK.store(u32::MAX, Ordering::Relaxed);
}

/// Read a 32-bit variadic integer argument from the low 32 bits of a 64-bit ABI slot.
#[expect(
    clippy::cast_possible_truncation,
    reason = "32-bit C variadic arguments occupy the low 32 bits of each 64-bit slot"
)]
const fn slot_u32(slot: u64) -> u32 {
    slot as u32
}

/// Read a `usize` variadic argument from a 64-bit ABI slot.
#[expect(
    clippy::cast_possible_truncation,
    reason = "kernel targets 64-bit UEFI only"
)]
const fn slot_usize(slot: u64) -> usize {
    slot as usize
}

/// `DbgPrintEx`, entered from its stub: component, level, format, then
/// the format's arguments. A message the filter stops is dropped; one
/// it lets through goes where `DbgPrint`'s go.
///
/// # Safety
/// `args` is the argument array of a `DbgPrintEx` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_dbg_print_ex(args: *const u64) -> u32 {
    // SAFETY: variadic stub provides the 3 named arguments `(component, level, format)`.
    let [component, level, fmt] = unsafe { args.cast::<[u64; 3]>().read() };
    if debug_filter_passes(slot_u32(component), slot_u32(level)) {
        // SAFETY: caller guarantees `fmt` is NUL-terminated and `args[3..]` holds its arguments.
        unsafe { debug_message(core::ptr::null(), fmt as *const u8, args.wrapping_add(3)) };
    }
    0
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

/// Update the `DbgPrintEx` filter mask for `(component, level)`.
pub(crate) fn set_debug_filter_state(component: u32, level: u32, state: bool) -> NTSTATUS {
    let mask = match dbgfilter::slot(component) {
        dbgfilter::Slot::Component(index) => &COMPONENT_MASKS[index],
        dbgfilter::Slot::Win2000 => &WIN2000_MASK,
    };
    if state {
        mask.fetch_or(dbgfilter::mask(level), Ordering::Relaxed);
    } else {
        mask.fetch_and(!dbgfilter::mask(level), Ordering::Relaxed);
    }
    STATUS_SUCCESS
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

/// `_snwprintf`, entered from its stub: buffer, count, format, then the
/// format's arguments.
///
/// # Safety
/// `args` is the argument array of an `_snwprintf` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_snwprintf(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 3 named arguments `(buffer, count, format)`.
    let [buf, count, fmt] = unsafe { args.cast::<[u64; 3]>().read() };
    // SAFETY: caller guarantees `_snwprintf` arguments match `_vsnwprintf`'s contract.
    unsafe {
        _vsnwprintf(
            buf as *mut u16,
            slot_usize(count),
            fmt as *const u16,
            args.wrapping_add(3),
        )
    }
}

/// `sprintf_s`, entered from its stub: buffer, its size, format, then
/// the format's arguments. The text and its terminator must fit: then
/// the count of characters, the terminator not counted. Otherwise the
/// parameter is invalid, and as the C runtime does when its handler
/// lets it go on, the buffer is emptied (if there is one) and the answer
/// is -1.
///
/// # Safety
/// `args` is the argument array of a `sprintf_s` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_sprintf_s(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 3 named arguments `(buffer, size, format)`.
    let [buf_raw, size_raw, fmt_raw] = unsafe { args.cast::<[u64; 3]>().read() };
    let buffer = buf_raw as *mut u8;
    let size = slot_usize(size_raw);
    let format_string = fmt_raw as *const u8;
    if buffer.is_null() || size == 0 {
        return -1;
    }
    if format_string.is_null() {
        // SAFETY: `buffer` is non-null with `size >= 1` writable bytes.
        unsafe { buffer.write(0) };
        return -1;
    }
    // SAFETY: caller guarantees `buffer` holds `size` bytes and `args[3..]` matches `format_string`.
    match unsafe { _vsnprintf(buffer, size, format_string, args.wrapping_add(3)) } {
        written if usize::try_from(written).is_ok_and(|w| w < size) => written,
        _ => {
            // SAFETY: `buffer` is non-null with `size >= 1` writable bytes.
            unsafe { buffer.write(0) };
            -1
        }
    }
}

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

/// The secure C runtime's rule for printing into a buffer of `size`
/// characters at most `count` of them (`_snwprintf_s`, `_vsnprintf_s`):
/// with `_TRUNCATE`, as much as fits and -1 if that was not all; with a
/// count below the size, at most that many and -1 if the text was
/// longer; with a count at or above the size, the whole text if it fits
/// and otherwise an emptied buffer and -1. A terminator always follows
/// what was written. A null buffer or a size of 0 is -1, the buffer
/// untouched (the kernel's C runtime has no invalid-parameter handler to
/// stop in); a null format empties the buffer and is -1. `produce` runs
/// the format, calling its argument with each character.
fn print_s(
    size: usize,
    count: usize,
    null_buffer: bool,
    null_format: bool,
    mut write: impl FnMut(usize, u16),
    produce: impl FnOnce(&mut dyn FnMut(u16)),
) -> i32 {
    const TRUNCATE: usize = usize::MAX;
    if null_buffer || size == 0 {
        return -1;
    }
    if null_format {
        write(0, 0);
        return -1;
    }
    let limit = if count != TRUNCATE && count < size {
        count
    } else {
        size - 1
    };
    let mut produced = 0usize;
    produce(&mut |c| {
        if produced < limit {
            write(produced, c);
        }
        produced += 1;
    });
    if produced <= limit {
        write(produced, 0);
        return i32::try_from(produced).unwrap_or(-1);
    }
    if count == TRUNCATE || count < size {
        write(limit, 0);
    } else {
        write(0, 0);
    }
    -1
}

/// `_snprintf_s`, entered from its stub: buffer, its size, count, format,
/// then the format's arguments ([`print_s`]).
///
/// # Safety
/// `args` is the argument array of an `_snprintf_s` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_snprintf_s(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 4 named arguments `(buffer, size, count, format)`.
    let [buf_raw, size_raw, count_raw, fmt_raw] = unsafe { args.cast::<[u64; 4]>().read() };
    let buffer = buf_raw as *mut u8;
    let size = slot_usize(size_raw);
    let count = slot_usize(count_raw);
    let format_string = fmt_raw as *const u8;
    print_s(
        size,
        count,
        buffer.is_null(),
        format_string.is_null(),
        |i, c| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "narrow snprintf_s writes the low byte of each formatted character"
            )]
            let b = c as u8;
            // SAFETY: `print_s` only writes indices `< size` into the caller's buffer.
            unsafe { buffer.wrapping_add(i).write(b) };
        },
        |sink| {
            // SAFETY: caller guarantees `args[4..]` holds the format's arguments.
            let mut passed = unsafe { Passed::new(args.wrapping_add(4)) };
            // SAFETY: caller guarantees `format_string` is NUL-terminated.
            let mut fmt_chars = unsafe { characters(format_string) };
            format(&mut fmt_chars, false, &mut passed, sink);
        },
    )
}

/// `_snwprintf_s`, entered from its stub: buffer, its size, the count,
/// the format, then the format's arguments ([`print_s`]).
///
/// # Safety
/// `args` is the argument array of an `_snwprintf_s` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_snwprintf_s(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 4 named arguments `(buffer, size, count, format)`.
    let [buf_raw, size_raw, count_raw, fmt_raw] = unsafe { args.cast::<[u64; 4]>().read() };
    let buffer = buf_raw as *mut u16;
    let size = slot_usize(size_raw);
    let count = slot_usize(count_raw);
    let format_string = fmt_raw as *const u16;
    print_s(
        size,
        count,
        buffer.is_null(),
        format_string.is_null(),
        |i, c| {
            // SAFETY: `print_s` only writes indices `< size` into the caller's buffer.
            unsafe { buffer.wrapping_add(i).write_unaligned(c) };
        },
        |sink| {
            // SAFETY: caller guarantees `args[4..]` holds the format's arguments.
            let mut passed = unsafe { Passed::new(args.wrapping_add(4)) };
            // SAFETY: caller guarantees `format_string` is NUL-terminated.
            let mut fmt_chars = unsafe { characters(format_string) };
            format(&mut fmt_chars, true, &mut passed, sink);
        },
    )
}

/// `swprintf_s`, entered from its variadic stub: buffer, its size in `u16`s,
/// format, then format arguments.
///
/// # Safety
/// `args` is the argument array of an `swprintf_s` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_swprintf_s(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 3 named arguments `(buffer, size, format)`.
    let [buf_raw, size_raw, fmt_raw] = unsafe { args.cast::<[u64; 3]>().read() };
    let buffer = buf_raw as *mut u16;
    let size = slot_usize(size_raw);
    let format_string = fmt_raw as *const u16;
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
            // SAFETY: caller guarantees `args[3..]` holds the format's arguments.
            let mut passed = unsafe { Passed::new(args.wrapping_add(3)) };
            // SAFETY: caller guarantees `format_string` is NUL-terminated.
            let mut fmt_chars = unsafe { characters(format_string) };
            format(&mut fmt_chars, true, &mut passed, sink);
        },
    )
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
            let b = nk_rtl::codepage::ANSI_1252.from_unicode(c);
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
            let b = nk_rtl::codepage::ANSI_1252.from_unicode(c);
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
        let b = nk_rtl::codepage::ANSI_1252.from_unicode(c);
        // SAFETY: caller guarantees `buffer` is writable for the formatted output plus NUL.
        unsafe { buffer.wrapping_add(produced).write(b) };
        produced += 1;
    });
    // SAFETY: caller guarantees `buffer` has room for the trailing NUL byte.
    unsafe { buffer.wrapping_add(produced).write(0) };
    i32::try_from(produced).unwrap_or(-1)
}

/// `sprintf`, entered from its variadic stub: buffer, format, then arguments.
///
/// # Safety
/// `args` is the argument array of a `sprintf` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_sprintf(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 2 named arguments `(buffer, format)`.
    let [buf, fmt] = unsafe { args.cast::<[u64; 2]>().read() };
    // SAFETY: caller guarantees `sprintf` arguments match `vsprintf`'s contract.
    unsafe { vsprintf(buf as *mut u8, fmt as *const u8, args.wrapping_add(2)) }
}

/// `_snprintf`, entered from its variadic stub: buffer, count, format, then arguments.
///
/// # Safety
/// `args` is the argument array of an `_snprintf` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_snprintf(args: *const u64) -> i32 {
    // SAFETY: variadic stub provides the 3 named arguments `(buffer, count, format)`.
    let [buf, count, fmt] = unsafe { args.cast::<[u64; 3]>().read() };
    // SAFETY: caller guarantees `_snprintf` arguments match `_vsnprintf`'s contract.
    unsafe {
        _vsnprintf(
            buf as *mut u8,
            slot_usize(count),
            fmt as *const u8,
            args.wrapping_add(3),
        )
    }
}

/// Legacy MSVC `swprintf`, entered from its variadic stub: buffer, format, then arguments.
///
/// # Safety
/// `args` is the argument array of a `swprintf` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_swprintf(args: *const u64) -> i32 {
    /// # Safety
    /// Same safety contract as `nk_swprintf`.
    #[inline(never)]
    unsafe fn inner(buffer: *mut u16, format_string: *const u16, arguments: *const u64) -> i32 {
        if buffer.is_null() || format_string.is_null() {
            return -1;
        }
        // SAFETY: caller guarantees `arguments` holds the format's arguments.
        let mut passed = unsafe { Passed::new(arguments) };
        // SAFETY: caller guarantees `format_string` is NUL-terminated.
        let mut fmt_chars = unsafe { characters(format_string) };
        let mut produced = 0usize;
        format(&mut fmt_chars, true, &mut passed, &mut |c| {
            // SAFETY: caller guarantees `buffer` is writable for the formatted output plus NUL.
            unsafe { buffer.wrapping_add(produced).write_unaligned(c) };
            produced += 1;
        });
        // SAFETY: caller guarantees `buffer` has room for the trailing NUL unit.
        unsafe { buffer.wrapping_add(produced).write_unaligned(0) };
        i32::try_from(produced).unwrap_or(-1)
    }
    // SAFETY: variadic stub provides the 2 named arguments `(buffer, format)`.
    let [buf, fmt] = unsafe { args.cast::<[u64; 2]>().read() };
    // SAFETY: caller guarantees `swprintf` arguments match `inner`'s contract.
    core::hint::black_box(unsafe {
        inner(buf as *mut u16, fmt as *const u16, args.wrapping_add(2))
    })
}

/// `sscanf_s`, entered from its variadic stub: input string, format string, then output arguments.
///
/// # Safety
/// `args` is the argument array of an `sscanf_s` call.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_sscanf_s(args: *const u64) -> i32 {
    /// # Safety
    /// Same safety contract as `nk_sscanf_s`.
    #[inline(never)]
    unsafe fn inner(input_ptr: *const u8, format_ptr: *const u8, mut out_args: *const u64) -> i32 {
        if input_ptr.is_null() || format_ptr.is_null() {
            return -1;
        }
        const MAX_SCAN: usize = 64 * 1024;
        // SAFETY: caller provides NUL-terminated `input_ptr`.
        let ilen = unsafe { crate::arch::bytes::scan8(input_ptr, 0, MAX_SCAN) };
        // SAFETY: caller provides NUL-terminated `format_ptr`.
        let flen = unsafe { crate::arch::bytes::scan8(format_ptr, 0, MAX_SCAN) };
        // SAFETY: `input_ptr` is readable for `ilen` bytes before its NUL terminator.
        let Some(iv) = (unsafe { crate::foreign::ForeignSlice::from_raw(input_ptr, ilen) }) else {
            return -1;
        };
        // SAFETY: `format_ptr` is readable for `flen` bytes before its NUL terminator.
        let Some(fv) = (unsafe { crate::foreign::ForeignSlice::from_raw(format_ptr, flen) }) else {
            return -1;
        };
        let (Some(input), Some(fmt)) = (iv.try_to_vec(), fv.try_to_vec()) else {
            return -1;
        };
        nk_rtl::crt::scan_s(&input, &fmt, |write| {
            // SAFETY: caller passes destination pointers matching `format`.
            let dst = unsafe { out_args.read() };
            out_args = out_args.wrapping_add(1);
            match write {
                nk_rtl::crt::ScanWrite::Int { bits, value } => {
                    if dst == 0 {
                        return false;
                    }
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "sscanf integer conversion writes the target width's low bits"
                    )]
                    match bits {
                        8 => {
                            // SAFETY: caller passed writable `*mut u8` matching format specifier.
                            unsafe { (dst as *mut u8).write_unaligned(value as u8) };
                        }
                        16 => {
                            // SAFETY: caller passed writable `*mut u16` matching format specifier.
                            unsafe { (dst as *mut u16).write_unaligned(value as u16) };
                        }
                        64 => {
                            // SAFETY: caller passed writable `*mut u64` matching format specifier.
                            unsafe { (dst as *mut u64).write_unaligned(value) };
                        }
                        _ => {
                            // SAFETY: caller passed writable `*mut u32` matching format specifier.
                            unsafe { (dst as *mut u32).write_unaligned(value as u32) };
                        }
                    }
                    true
                }
                nk_rtl::crt::ScanWrite::Bytes(bytes) => {
                    // Per MSVC/WDK ABI on x64/ARM64, `sscanf_s` takes a 32-bit
                    // `unsigned int` buffer size (upper 32 bits of the slot are undefined).
                    // SAFETY: caller passed buffer size argument after `%s` destination pointer.
                    let cap = slot_u32(unsafe { out_args.read() }) as usize;
                    out_args = out_args.wrapping_add(1);
                    let buf = dst as *mut u8;
                    if buf.is_null() || cap == 0 {
                        return false;
                    }
                    if bytes.len() + 1 > cap {
                        // SAFETY: `buf` is non-null with `cap >= 1` writable bytes.
                        unsafe { buf.write(0) };
                        return false;
                    }
                    // SAFETY: `bytes.len() + 1 <= cap`, within caller's writable `buf`.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
                    // SAFETY: `bytes.len() < cap`, within caller's writable `buf`.
                    unsafe { buf.wrapping_add(bytes.len()).write(0) };
                    true
                }
                nk_rtl::crt::ScanWrite::Chars(bytes) => {
                    // 32-bit `unsigned int` capacity per MSVC/WDK `sscanf_s` ABI.
                    // SAFETY: caller passed buffer size argument after `%c` destination pointer.
                    let cap = slot_u32(unsafe { out_args.read() }) as usize;
                    out_args = out_args.wrapping_add(1);
                    let buf = dst as *mut u8;
                    if buf.is_null() || cap < bytes.len() {
                        return false;
                    }
                    // SAFETY: `bytes.len() <= cap`, within caller's writable `buf`.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
                    true
                }
            }
        })
    }
    // SAFETY: variadic stub provides the 2 named arguments `(input, format)`.
    let [input, fmt] = unsafe { args.cast::<[u64; 2]>().read() };
    // SAFETY: caller guarantees `sscanf_s` arguments match `inner`'s contract.
    core::hint::black_box(unsafe {
        inner(input as *const u8, fmt as *const u8, args.wrapping_add(2))
    })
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
    if !buffer.is_null() {
        // SAFETY: caller guarantees non-null `string.Buffer` came from the pool and is uniquely owned.
        unsafe { crate::memory::pool::free_checked(buffer.cast()) };
    }
    // SAFETY: caller guarantees `string` is writable.
    unsafe {
        string.write_unaligned(nk_ntabi::io::UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
}
