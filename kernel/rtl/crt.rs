//! The C runtime's string functions, as the kernel exports them. The
//! comparisons and searches are `nk_rtl::crt`, which reads a string one
//! character at a time and no further than its answer needs: here each
//! character comes straight from the caller's memory.

#![allow(non_snake_case)]

use super::print::characters;
use crate::kcore::seh::{self, Guard};
use core::sync::atomic::{AtomicU32, Ordering};
use nk_rtl::crt;

/// [`_stricmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/stricmp-wcsicmp-mbsicmp-stricmp-l-wcsicmp-l-mbsicmp-l):
/// compare two strings, the letters `A` to `Z` without regard to case.
///
/// # Safety
/// Both strings are NUL-terminated.
pub(crate) unsafe extern "C" fn _stricmp(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated.
    let cb = unsafe { characters(b) };
    crt::stricmp(ca, cb)
}

/// C++ pure virtual function call handler (`_purecall`): bugchecks the kernel,
/// matching Windows `ntoskrnl.exe`.
pub(crate) extern "C" fn _purecall() -> i32 {
    crate::debug::bugcheck(format_args!("_purecall: pure virtual function called"));
}

/// `_wcsicmp`: [`_stricmp`] for wide strings.
///
/// # Safety
/// Both strings are NUL-terminated.
pub(crate) unsafe extern "C" fn _wcsicmp(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated.
    let cb = unsafe { characters(b) };
    crt::wcsicmp(ca, cb)
}

/// [`strncmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncmp-wcsncmp-mbsncmp-mbsncmp-l):
/// compare at most `count` characters.
///
/// # Safety
/// Each string is NUL-terminated or at least `count` characters long.
pub(crate) unsafe extern "C" fn strncmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated or at least `count` bytes long.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated or at least `count` bytes long.
    let cb = unsafe { characters(b) };
    crt::strncmp(ca, cb, count)
}

/// [`wcsncmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncmp-wcsncmp-mbsncmp-mbsncmp-l):
/// [`strncmp`] for wide strings.
///
/// # Safety
/// Each string is NUL-terminated or at least `count` characters long.
pub(crate) unsafe extern "C" fn wcsncmp(a: *const u16, b: *const u16, count: usize) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated or at least `count` units long.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated or at least `count` units long.
    let cb = unsafe { characters(b) };
    crt::strncmp(ca, cb, count)
}

/// [`strrchr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strrchr-wcsrchr-mbsrchr-mbsrchr-l):
/// the last `character` in `string`, or null. Only the low byte of
/// `character` counts, and the terminator is part of the string.
///
/// # Safety
/// `string` is NUL-terminated.
pub(crate) unsafe extern "C" fn strrchr(string: *const u8, character: i32) -> *mut u8 {
    let target = u16::from(character.to_le_bytes()[0]);
    // SAFETY: per the contract.
    match crt::strrchr(unsafe { characters(string) }, target) {
        Some(at) => string.wrapping_add(at).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// [`wcsstr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strstr-wcsstr-mbsstr-mbsstr-l):
/// the first place `needle` occurs in `haystack`, or null. An empty
/// needle is found at the start.
///
/// # Safety
/// Both strings are NUL-terminated.
pub(crate) unsafe extern "C" fn wcsstr(haystack: *const u16, needle: *const u16) -> *mut u16 {
    let unit = |string: *const u16| {
        move |at: usize| {
            // SAFETY: caller guarantees `string` is NUL-terminated and search stops at NUL.
            unsafe { string.wrapping_add(at).read_unaligned() }
        }
    };
    match crt::wcsstr(unit(haystack), unit(needle)) {
        Some(at) => haystack.wrapping_add(at).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// The character at each index of a NUL-terminated string.
///
/// # Safety
/// `string` is NUL-terminated, and the result is asked for nothing past
/// the terminator.
unsafe fn at(string: *const u8) -> impl Fn(usize) -> u8 {
    // SAFETY: caller guarantees `string` is NUL-terminated and index never passes NUL.
    move |index| unsafe { string.wrapping_add(index).read() }
}

/// [`_strnicmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strnicmp-wcsnicmp-mbsnicmp-strnicmp-l-wcsnicmp-l-mbsnicmp-l):
/// [`_stricmp`] over at most `count` characters.
///
/// # Safety
/// Each string is NUL-terminated or at least `count` characters long.
pub(crate) unsafe extern "C" fn _strnicmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated or at least `count` bytes long.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated or at least `count` bytes long.
    let cb = unsafe { characters(b) };
    crt::strnicmp(ca, cb, count)
}

/// [`strchr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strchr-wcschr-mbschr-mbschr-l):
/// the first `character` in `string`, or null. Only the low byte of
/// `character` counts, and the terminator is part of the string.
///
/// # Safety
/// `string` is NUL-terminated.
pub(crate) unsafe extern "C" fn strchr(string: *const u8, character: i32) -> *mut u8 {
    // SAFETY: per the contract.
    match crt::strchr(unsafe { characters(string) }, character.to_le_bytes()[0]) {
        Some(at) => string.wrapping_add(at).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// [`strstr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strstr-wcsstr-mbsstr-mbsstr-l):
/// [`wcsstr`] for byte strings.
///
/// # Safety
/// Both strings are NUL-terminated.
pub(crate) unsafe extern "C" fn strstr(haystack: *const u8, needle: *const u8) -> *mut u8 {
    let unit = |string: *const u8| {
        move |at: usize| {
            // SAFETY: caller guarantees `string` is NUL-terminated and search stops at NUL.
            u16::from(unsafe { string.wrapping_add(at).read() })
        }
    };
    match crt::wcsstr(unit(haystack), unit(needle)) {
        Some(at) => haystack.wrapping_add(at).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// [`strnlen`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strnlen-strnlen-s).
///
/// # Safety
/// `string` is NUL-terminated or at least `max` characters long.
pub(crate) unsafe extern "C" fn strnlen(string: *const u8, max: usize) -> usize {
    if string.is_null() {
        return 0;
    }
    // SAFETY: per the contract; the string is not read past NUL or `max`.
    unsafe { crate::arch::bytes::scan8(string, 0, max) }
}

/// [`isspace`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/isspace-iswspace-isspace-l-iswspace-l),
/// in the C locale.
pub(crate) extern "C" fn isspace(character: i32) -> i32 {
    crt::isspace(character)
}

/// [`_strupr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strupr-strupr-l-mbsupr-mbsupr-l-wcsupr-l-wcsupr):
/// make `a` to `z` upper case, in place.
///
/// # Safety
/// `string` is NUL-terminated and writable.
pub(crate) unsafe extern "C" fn _strupr(string: *mut u8) -> *mut u8 {
    let mut at = string;
    loop {
        // SAFETY: caller guarantees `string` is NUL-terminated and readable.
        let ch = unsafe { at.read() };
        if ch == 0 {
            break;
        }
        // SAFETY: caller guarantees `string` is writable up to its NUL terminator.
        unsafe { at.write(crt::upper(ch)) };
        at = at.wrapping_add(1);
    }
    string
}

/// The seed of [`rand`]: one for the whole system, as the kernel's C
/// runtime has no thread to keep one for. Must remain lock-free because
/// Windows' `rand` has no IRQL limit (e.g. `storport.sys` runs at DIRQL) and
/// a racy LCG seed advance is harmless.
// ATOMIC(stat): kernel CRT rand() PRNG seed (any-IRQL, racy advance is harmless)
static SEED: AtomicU32 = AtomicU32::new(1);

/// [`rand`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/rand).
pub(crate) extern "C" fn rand() -> i32 {
    let before = SEED
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |seed| {
            Some(crt::rand(seed).0)
        })
        .unwrap_or_else(|seed| seed);
    crt::rand(before).1
}

/// [`_strtoui64`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strtoui64-wcstoui64-strtoui64-l-wcstoui64-l).
/// The details are stated at `nk_rtl::crt::strtoui64`.
///
/// # Safety
/// `string` is NUL-terminated; `end` is null or writable.
pub(crate) unsafe extern "C" fn _strtoui64(string: *const u8, end: *mut *mut u8, base: i32) -> u64 {
    // SAFETY: caller guarantees `string` is NUL-terminated.
    let reader = unsafe { at(string) };
    let (value, after) = crt::strtoui64(reader, base);
    if !end.is_null() {
        // SAFETY: caller guarantees non-null `end` is writable.
        unsafe { end.write_unaligned(string.wrapping_add(after).cast_mut()) };
    }
    value
}

/// [`strncpy_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncpy-s-strncpy-s-l-wcsncpy-s-wcsncpy-s-l-mbsncpy-s-mbsncpy-s-l).
/// A bad argument is answered with its error number: the kernel's C
/// runtime has no invalid-parameter handler to stop in.
///
/// # Safety
/// `destination` is null or writable for `size` characters; `source` is
/// null, NUL-terminated or at least `count` characters long.
pub(crate) unsafe extern "C" fn strncpy_s(
    destination: *mut u8,
    size: usize,
    source: *const u8,
    count: usize,
) -> i32 {
    // SAFETY: caller guarantees `destination` is writable for `size` bytes; rule writes `< size`.
    let write = (!destination.is_null())
        .then_some(move |index: usize, c: u8| unsafe { destination.wrapping_add(index).write(c) });
    // SAFETY: caller guarantees non-null `source` is NUL-terminated or at least `count` bytes long.
    let read = (!source.is_null()).then(|| unsafe { at(source) });
    crt::strncpy_s(write, size, read, count)
}

/// [`strtok_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strtok-s-strtok-s-l-wcstok-s-wcstok-s-l-mbstok-s-mbstok-s-l).
///
/// # Safety
/// `string` is null or NUL-terminated and writable; `delimiters` is
/// NUL-terminated; `context` is writable and, when `string` is null,
/// holds what an earlier call left there.
pub(crate) unsafe extern "C" fn strtok_s(
    string: *mut u8,
    delimiters: *const u8,
    context: *mut *mut u8,
) -> *mut u8 {
    let string = if string.is_null() {
        // SAFETY: caller guarantees `context` holds the previous cursor when `string` is null.
        unsafe { context.read_unaligned() }
    } else {
        string
    };
    // SAFETY: caller guarantees `delimiters` is NUL-terminated.
    let delim_chars = unsafe { characters(delimiters) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "characters(*const u8) yields u8 bytes widened to u16"
    )]
    let delimiters = delim_chars.map(|c| c as u8);
    // SAFETY: `string` is NUL-terminated per caller contract or prior `strtok_s` call.
    let reader = unsafe { at(string) };
    let token = crt::strtok(reader, delimiters);
    if token.next != token.end {
        // SAFETY: `token.end` lies within the caller's writable `string`.
        unsafe { string.wrapping_add(token.end).write(0) };
    }
    // SAFETY: caller guarantees `context` is writable.
    unsafe { context.write_unaligned(string.wrapping_add(token.next)) };
    match token.start {
        Some(start) => string.wrapping_add(start),
        None => core::ptr::null_mut(),
    }
}

/// [`wcsncpy_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncpy-s-strncpy-s-l-wcsncpy-s-wcsncpy-s-l-mbsncpy-s-mbsncpy-s-l):
/// bounded wide-string copy with NUL termination; supports `_TRUNCATE` (`usize::MAX`).
///
/// # Safety
/// `destination` is null or writable for `size` `u16` units; `source` is null or
/// readable up to its NUL or `count` units.
pub(crate) unsafe extern "C" fn wcsncpy_s(
    destination: *mut u16,
    size: usize,
    source: *const u16,
    count: usize,
) -> i32 {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    const STRUNCATE: i32 = 80;
    if destination.is_null() || size == 0 {
        return EINVAL;
    }
    if source.is_null() {
        // SAFETY: checked non-null and size > 0.
        unsafe { destination.write(0) };
        return if count == 0 { 0 } else { EINVAL };
    }
    let truncate = count == usize::MAX;
    let limit = if truncate { size - 1 } else { count };
    let mut i = 0usize;
    while i < limit && i < size - 1 {
        // SAFETY: `i < limit`, before `source` ends or reaches `count`.
        let c = unsafe { source.wrapping_add(i).read() };
        if c == 0 {
            // SAFETY: `i < size - 1`, within caller's writable `destination`.
            unsafe { destination.wrapping_add(i).write(0) };
            return 0;
        }
        // SAFETY: `i < size - 1`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write(c) };
        i += 1;
    }
    if truncate {
        // SAFETY: `i <= size - 1`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write(0) };
        // SAFETY: `source` did not terminate before index `i`, so `source[i]` is readable.
        let ended = unsafe { source.wrapping_add(i).read() } == 0;
        return if ended { 0 } else { STRUNCATE };
    }
    let done = if i == limit {
        true
    } else {
        // SAFETY: `source` did not terminate before index `i`, so `source[i]` is readable.
        let c = unsafe { source.wrapping_add(i).read() };
        c == 0
    };
    if done {
        // SAFETY: `i <= size - 1`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write(0) };
        return 0;
    }
    // SAFETY: `size > 0` checked above, so `destination[0]` is writable.
    unsafe { destination.write(0) };
    ERANGE
}

/// [`wcscat_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strcat-s-wcscat-s-mbscat-s):
/// bounded wide-string concatenation with NUL termination.
///
/// # Safety
/// `destination` is writable for `size` `u16` units and NUL-terminated; `source`
/// is NUL-terminated.
pub(crate) unsafe extern "C" fn wcscat_s(
    destination: *mut u16,
    size: usize,
    source: *const u16,
) -> i32 {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    if destination.is_null() || size == 0 {
        return EINVAL;
    }
    if source.is_null() {
        // SAFETY: checked non-null and size > 0.
        unsafe { destination.write(0) };
        return EINVAL;
    }
    let mut dst_len = 0usize;
    while dst_len < size {
        // SAFETY: `dst_len < size`, within caller's `destination`.
        if unsafe { destination.wrapping_add(dst_len).read() } == 0 {
            break;
        }
        dst_len += 1;
    }
    if dst_len == size {
        // SAFETY: `size > 0`, so `destination[0]` is writable.
        unsafe { destination.write(0) };
        return EINVAL;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: caller guarantees `source` is NUL-terminated.
        let c = unsafe { source.wrapping_add(i).read() };
        if dst_len + i >= size {
            // SAFETY: `size > 0`, so `destination[0]` is writable.
            unsafe { destination.write(0) };
            return ERANGE;
        }
        // SAFETY: `dst_len + i < size`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(dst_len + i).write(c) };
        if c == 0 {
            return 0;
        }
        i += 1;
    }
}

/// [`wcscmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strcmp-wcscmp-mbscmp):
/// compare two wide strings.
///
/// # Safety
/// Both strings are NUL-terminated.
pub(crate) unsafe extern "C" fn wcscmp(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: caller guarantees `a` is NUL-terminated.
    let ca = unsafe { characters(a) };
    // SAFETY: caller guarantees `b` is NUL-terminated.
    let cb = unsafe { characters(b) };
    crt::strncmp(ca, cb, usize::MAX)
}

/// [`wcsrchr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strrchr-wcsrchr-mbsrchr-mbsrchr-l):
/// the last `character` in `string`, or null; the terminator is part of
/// the string.
///
/// # Safety
/// `string` is NUL-terminated.
pub(crate) unsafe extern "C" fn wcsrchr(string: *const u16, character: u16) -> *mut u16 {
    // SAFETY: per the contract.
    match crt::strrchr(unsafe { characters(string) }, character) {
        Some(at) => string.wrapping_add(at).cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// [`strcpy_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strcpy-s-wcscpy-s-mbscpy-s):
/// a bad argument, or a source that does not fit, is answered with its
/// error number, the buffer emptied: the kernel's C runtime has no
/// invalid-parameter handler to stop in.
///
/// # Safety
/// `destination` is null or writable for `size` characters; `source` is
/// null or NUL-terminated.
pub(crate) unsafe extern "C" fn strcpy_s(
    destination: *mut u8,
    size: usize,
    source: *const u8,
) -> i32 {
    // SAFETY: caller guarantees `destination` is writable for `size` bytes; rule writes `< size`.
    let write = (!destination.is_null())
        .then_some(move |index: usize, c: u8| unsafe { destination.wrapping_add(index).write(c) });
    // SAFETY: caller guarantees non-null `source` is NUL-terminated.
    let read = (!source.is_null()).then(|| unsafe { at(source) });
    crt::strcpy_s(write, size, read)
}

/// `wcscpy_s`: [`strcpy_s`] for wide strings.
///
/// # Safety
/// As [`strcpy_s`], in characters of two bytes.
pub(crate) unsafe extern "C" fn wcscpy_s(
    destination: *mut u16,
    size: usize,
    source: *const u16,
) -> i32 {
    // SAFETY: caller guarantees `destination` is writable for `size` units; rule writes `< size`.
    let write = (!destination.is_null()).then_some(move |index: usize, c: u16| unsafe {
        destination.wrapping_add(index).write_unaligned(c)
    });
    // SAFETY: caller guarantees non-null `source` is NUL-terminated.
    let read = (!source.is_null())
        .then_some(move |index: usize| unsafe { source.wrapping_add(index).read_unaligned() });
    crt::strcpy_s(write, size, read)
}

/// [`RtlPrefetchMemoryNonTemporal`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlprefetchmemorynontemporal):
/// architectural cache-prefetch hint with no observable side effects.
pub(crate) extern "C" fn RtlPrefetchMemoryNonTemporal(
    _source: *const core::ffi::c_void,
    _length: usize,
) {
}

/// Swap `width` bytes between non-overlapping pointers `a` and `b`.
///
/// # Safety
/// `a` and `b` are valid for `width` readable/writable bytes and do not overlap.
unsafe fn swap_bytes(a: *mut u8, b: *mut u8, width: usize) {
    if a == b {
        return;
    }
    for i in 0..width {
        let pa = a.wrapping_add(i);
        let pb = b.wrapping_add(i);
        // SAFETY: caller guarantees `a` is readable for `width` bytes.
        let x = unsafe { pa.read() };
        // SAFETY: caller guarantees `b` is readable for `width` bytes.
        let y = unsafe { pb.read() };
        // SAFETY: caller guarantees `a` is writable for `width` bytes.
        unsafe { pa.write(y) };
        // SAFETY: caller guarantees `b` is writable for `width` bytes.
        unsafe { pb.write(x) };
    }
}

/// [`qsort`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/qsort):
/// in-place heapsort (O(n log n) worst-case, O(1) stack space).
///
/// # Safety
/// `base` points to `num` elements of `width` bytes; `compare` compares any
/// two elements safely.
pub(crate) unsafe extern "C" fn qsort(
    base: *mut core::ffi::c_void,
    num: usize,
    width: usize,
    compare: Option<
        unsafe extern "C" fn(*const core::ffi::c_void, *const core::ffi::c_void) -> i32,
    >,
) {
    let Some(compare) = compare else {
        return;
    };
    if base.is_null() || num < 2 || width == 0 {
        return;
    }
    let cmp_addr = compare as *const () as usize;
    let bytes = base.cast::<u8>();
    let elem = |idx: usize| bytes.wrapping_add(idx * width);
    crt::heapsort(
        num,
        |a, b| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "C-ABI comparator returns i32 in the low 32 bits of the return register"
            )]
            // SAFETY: `a` and `b` point to elements within `base`; no NK RAII guards are held.
            unsafe {
                seh::call(
                    cmp_addr,
                    [elem(a).addr(), elem(b).addr(), 0, 0],
                    &Guard::Nothing,
                ) as i32
            }
        },
        |a, b| {
            // SAFETY: distinct element slices within `base`.
            unsafe { swap_bytes(elem(a), elem(b), width) };
        },
    );
}

/// [`bsearch`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/bsearch):
/// binary search over `num` sorted elements of `width` bytes.
///
/// # Safety
/// `key` and `base` are valid for `compare` over `num` elements of `width` bytes.
pub(crate) unsafe extern "C" fn bsearch(
    key: *const core::ffi::c_void,
    base: *const core::ffi::c_void,
    num: usize,
    width: usize,
    compare: Option<
        unsafe extern "C" fn(*const core::ffi::c_void, *const core::ffi::c_void) -> i32,
    >,
) -> *mut core::ffi::c_void {
    let Some(compare) = compare else {
        return core::ptr::null_mut();
    };
    if base.is_null() || width == 0 {
        return core::ptr::null_mut();
    }
    let cmp_addr = compare as *const () as usize;
    let bytes = base.cast::<u8>();
    let found = crt::bsearch(num, |mid| {
        let ptr = bytes.wrapping_add(mid * width);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "C-ABI comparator returns i32 in the low 32 bits of the return register"
        )]
        // SAFETY: per the contract; no NK RAII guards are held.
        unsafe {
            seh::call(cmp_addr, [key.addr(), ptr.addr(), 0, 0], &Guard::Nothing) as i32
        }
    });
    match found {
        Some(idx) => bytes.wrapping_add(idx * width).cast_mut().cast(),
        None => core::ptr::null_mut(),
    }
}

/// [`qsort_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/qsort-s):
/// heapsort `num` elements of `width` bytes with MSVC comparator `(context, a, b)`
/// (`mrxsmb20.sys`).
///
/// # Safety
/// `base` points to `num` elements of `width` bytes; `compare` compares any
/// two elements safely with `context`.
pub(crate) unsafe extern "C" fn qsort_s(
    base: *mut core::ffi::c_void,
    num: usize,
    width: usize,
    compare: Option<
        unsafe extern "C" fn(
            *mut core::ffi::c_void,
            *const core::ffi::c_void,
            *const core::ffi::c_void,
        ) -> i32,
    >,
    context: *mut core::ffi::c_void,
) {
    let Some(compare) = compare else {
        return;
    };
    if base.is_null() || num < 2 || width == 0 {
        return;
    }
    let cmp_addr = compare as *const () as usize;
    let bytes = base.cast::<u8>();
    let elem = |idx: usize| bytes.wrapping_add(idx * width);
    crt::heapsort(
        num,
        |a, b| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "C-ABI comparator returns i32 in the low 32 bits of the return register"
            )]
            // SAFETY: `a` and `b` point to elements within `base`; no NK RAII guards are held.
            unsafe {
                seh::call(
                    cmp_addr,
                    [context.addr(), elem(a).addr(), elem(b).addr(), 0],
                    &Guard::Nothing,
                ) as i32
            }
        },
        |a, b| {
            // SAFETY: distinct element slices within `base`.
            unsafe { swap_bytes(elem(a), elem(b), width) };
        },
    );
}

/// [`bsearch_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/bsearch-s):
/// binary search over `num` sorted elements of `width` bytes with MSVC comparator
/// `(context, key, elem)` (`mrxsmb20.sys`).
///
/// # Safety
/// `key` and `base` are valid for `compare` over `num` elements of `width` bytes.
pub(crate) unsafe extern "C" fn bsearch_s(
    key: *const core::ffi::c_void,
    base: *const core::ffi::c_void,
    num: usize,
    width: usize,
    compare: Option<
        unsafe extern "C" fn(
            *mut core::ffi::c_void,
            *const core::ffi::c_void,
            *const core::ffi::c_void,
        ) -> i32,
    >,
    context: *mut core::ffi::c_void,
) -> *mut core::ffi::c_void {
    let Some(compare) = compare else {
        return core::ptr::null_mut();
    };
    if base.is_null() || width == 0 {
        return core::ptr::null_mut();
    }
    let cmp_addr = compare as *const () as usize;
    let bytes = base.cast::<u8>();
    let found = crt::bsearch(num, |mid| {
        let ptr = bytes.wrapping_add(mid * width);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "C-ABI comparator returns i32 in the low 32 bits of the return register"
        )]
        // SAFETY: per the contract; no NK RAII guards are held.
        unsafe {
            seh::call(
                cmp_addr,
                [context.addr(), key.addr(), ptr.addr(), 0],
                &Guard::Nothing,
            ) as i32
        }
    });
    match found {
        Some(idx) => bytes.wrapping_add(idx * width).cast_mut().cast(),
        None => core::ptr::null_mut(),
    }
}

/// [`strcmp`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strcmp-wcscmp-mbscmp).
///
/// # Safety
/// `a` and `b` are NUL-terminated byte strings.
pub(crate) unsafe extern "C" fn strcmp(mut a: *const u8, mut b: *const u8) -> i32 {
    loop {
        // SAFETY: caller guarantees `a` is NUL-terminated.
        let x = unsafe { a.read() };
        // SAFETY: caller guarantees `b` is NUL-terminated.
        let y = unsafe { b.read() };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        if x == 0 {
            return 0;
        }
        a = a.wrapping_add(1);
        b = b.wrapping_add(1);
    }
}

/// [`wcsnlen`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strnlen-strnlen-s):
/// length of wide string `s` up to `maxlen` UTF-16 code units.
///
/// # Safety
/// `s` is readable up to the first NUL or `maxlen` units.
pub(crate) unsafe extern "C" fn wcsnlen(s: *const u16, maxlen: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    // SAFETY: per the contract; stops at NUL or `maxlen`.
    unsafe { crate::arch::bytes::scan16(s, 0, maxlen) }
}

/// [`_wtoi`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/atoi-atoi-l-wtoi-wtoi-l):
/// parse leading optional whitespace, sign, and decimal digits from UTF-16 text.
///
/// # Safety
/// `s` is null or NUL-terminated UTF-16.
pub(crate) unsafe extern "C" fn _wtoi(mut s: *const u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { s.read_unaligned() };
        if matches!(c, 0x20 | 0x09..=0x0D) {
            s = s.wrapping_add(1);
        } else {
            break;
        }
    }
    // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
    let neg = match unsafe { s.read_unaligned() } {
        0x2D => {
            s = s.wrapping_add(1);
            true
        }
        0x2B => {
            s = s.wrapping_add(1);
            false
        }
        _ => false,
    };
    let mut acc = 0i64;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { s.read_unaligned() };
        if !(u16::from(b'0')..=u16::from(b'9')).contains(&c) {
            break;
        }
        acc = acc
            .saturating_mul(10)
            .saturating_add(i64::from(c - u16::from(b'0')));
        s = s.wrapping_add(1);
    }
    let signed = if neg { -acc } else { acc };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to i32::MIN..=i32::MAX"
    )]
    {
        signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    }
}

/// [`towlower`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/tolower-tolower-towlower-tolower-l-towlower-l):
/// convert an uppercase wide character to lowercase in the C locale.
pub(crate) extern "C" fn towlower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) {
        c + 32
    } else {
        c
    }
}

/// [`towupper`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/toupper-toupper-towupper-toupper-l-towupper-l):
/// convert a lowercase wide character to uppercase in the C locale.
pub(crate) extern "C" fn towupper(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) {
        c - 32
    } else {
        c
    }
}

/// [`_wcslwr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strlwr-wcslwr-mbslwr-strlwr-l-wcslwr-l-mbslwr-l):
/// convert a NUL-terminated UTF-16 string to lowercase in place.
///
/// # Safety
/// `s` is null or points to a writable NUL-terminated UTF-16 string.
pub(crate) unsafe extern "C" fn _wcslwr(s: *mut u16) -> *mut u16 {
    if s.is_null() {
        return s;
    }
    let mut p = s;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { p.read_unaligned() };
        if c == 0 {
            break;
        }
        // SAFETY: caller guarantees `s` is writable up to its NUL terminator.
        unsafe { p.write_unaligned(towlower(c)) };
        p = p.wrapping_add(1);
    }
    s
}

/// [`_wcsupr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strupr-strupr-l-mbsupr-mbsupr-l-wcsupr-l-wcsupr):
/// convert a NUL-terminated UTF-16 string to uppercase in place.
///
/// # Safety
/// `s` is null or points to a writable NUL-terminated UTF-16 string.
pub(crate) unsafe extern "C" fn _wcsupr(s: *mut u16) -> *mut u16 {
    if s.is_null() {
        return s;
    }
    let mut p = s;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { p.read_unaligned() };
        if c == 0 {
            break;
        }
        // SAFETY: caller guarantees `s` is writable up to its NUL terminator.
        unsafe { p.write_unaligned(towupper(c)) };
        p = p.wrapping_add(1);
    }
    s
}

// IEEE-754 `nk_sqrt` / `nk_sqrtf` assembly symbols are defined in `kernel/arch/`.
unsafe extern "C" {
    pub(crate) fn nk_sqrt();
    pub(crate) fn nk_sqrtf();
}

/// `iswspace`: the space flag (8) for a wide character the kernel's
/// table calls a space (`iorate.sys`); see [`nk_rtl::crt::iswspace`].
pub(crate) extern "C" fn iswspace(c: u16) -> i32 {
    nk_rtl::crt::iswspace(c)
}

/// `iswdigit`: nonzero if `c` is an ASCII decimal digit `'0'..='9'`.
pub(crate) extern "C" fn iswdigit(c: u16) -> i32 {
    i32::from((u16::from(b'0')..=u16::from(b'9')).contains(&c))
}

/// `wcscspn`: length of initial prefix of `s` containing no character from `reject`.
///
/// # Safety
/// `s` and `reject` are NUL-terminated UTF-16 strings.
pub(crate) unsafe extern "C" fn wcscspn(s: *const u16, reject: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let ch = unsafe { s.wrapping_add(len).read_unaligned() };
        if ch == 0 {
            return len;
        }
        if !reject.is_null() {
            let mut j = 0usize;
            loop {
                // SAFETY: caller guarantees `reject` is NUL-terminated UTF-16.
                let r = unsafe { reject.wrapping_add(j).read_unaligned() };
                if r == 0 {
                    break;
                }
                if r == ch {
                    return len;
                }
                j += 1;
            }
        }
        len += 1;
    }
}

/// `wcsspn`: length of initial prefix of `s` consisting entirely of characters in `accept`.
///
/// # Safety
/// `s` and `accept` are NUL-terminated UTF-16 strings.
pub(crate) unsafe extern "C" fn wcsspn(s: *const u16, accept: *const u16) -> usize {
    if s.is_null() || accept.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let ch = unsafe { s.wrapping_add(len).read_unaligned() };
        if ch == 0 {
            return len;
        }
        let mut found = false;
        let mut j = 0usize;
        loop {
            // SAFETY: caller guarantees `accept` is NUL-terminated UTF-16.
            let a = unsafe { accept.wrapping_add(j).read_unaligned() };
            if a == 0 {
                break;
            }
            if a == ch {
                found = true;
                break;
            }
            j += 1;
        }
        if !found {
            return len;
        }
        len += 1;
    }
}

/// `wcstoul`: parse an unsigned 32-bit integer from a wide string.
///
/// # Safety
/// `s` is NUL-terminated; `end` is null or writable.
pub(crate) unsafe extern "C" fn wcstoul(s: *const u16, end: *mut *mut u16, mut base: i32) -> u32 {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    // Skip leading whitespace.
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { s.wrapping_add(i).read_unaligned() };
        if matches!(c, 0x20 | 0x09..=0x0D) {
            i += 1;
        } else {
            break;
        }
    }
    let mut neg = false;
    // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
    let sign = unsafe { s.wrapping_add(i).read_unaligned() };
    if sign == u16::from(b'-') {
        neg = true;
        i += 1;
    } else if sign == u16::from(b'+') {
        i += 1;
    }
    if base == 0 {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c0 = unsafe { s.wrapping_add(i).read_unaligned() };
        if c0 == u16::from(b'0') {
            // SAFETY: `c0 != 0`, so `s[i + 1]` is readable within `s`.
            let c1 = unsafe { s.wrapping_add(i + 1).read_unaligned() };
            if c1 == u16::from(b'x') || c1 == u16::from(b'X') {
                base = 16;
                i += 2;
            } else {
                base = 8;
            }
        } else {
            base = 10;
        }
    } else if base == 16 {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c0 = unsafe { s.wrapping_add(i).read_unaligned() };
        if c0 == u16::from(b'0') {
            // SAFETY: `c0 != 0`, so `s[i + 1]` is readable within `s`.
            let c1 = unsafe { s.wrapping_add(i + 1).read_unaligned() };
            if c1 == u16::from(b'x') || c1 == u16::from(b'X') {
                i += 2;
            }
        }
    }
    if !(2..=36).contains(&base) {
        if !end.is_null() {
            // SAFETY: caller guarantees non-null `end` is writable.
            unsafe { end.write_unaligned(s.cast_mut()) };
        }
        return 0;
    }
    let radix = base.cast_unsigned();
    let start_digits = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    loop {
        // SAFETY: caller guarantees `s` is NUL-terminated UTF-16.
        let c = unsafe { s.wrapping_add(i).read_unaligned() };
        let digit = match u8::try_from(c) {
            Ok(b @ b'0'..=b'9') => u32::from(b - b'0'),
            Ok(b @ b'a'..=b'z') => u32::from(b - b'a' + 10),
            Ok(b @ b'A'..=b'Z') => u32::from(b - b'A' + 10),
            _ => break,
        };
        if digit >= radix {
            break;
        }
        acc = acc * u64::from(radix) + u64::from(digit);
        if acc > u64::from(u32::MAX) {
            overflow = true;
            acc = u64::from(u32::MAX);
        }
        i += 1;
    }
    if !end.is_null() {
        let end_ptr = if i == start_digits {
            s.cast_mut()
        } else {
            s.wrapping_add(i).cast_mut()
        };
        // SAFETY: caller guarantees non-null `end` is writable.
        unsafe { end.write_unaligned(end_ptr) };
    }
    if overflow {
        u32::MAX
    } else {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "acc <= u32::MAX when !overflow"
        )]
        let val = acc as u32;
        if neg { val.wrapping_neg() } else { val }
    }
}

/// `isprint`: non-zero if `c` is a printable ASCII character (`0x20..=0x7E`).
pub(crate) extern "C" fn isprint(c: i32) -> i32 {
    i32::from((0x20..=0x7E).contains(&c))
}

/// `atol`: parse a NUL-terminated ASCII decimal integer into a 32-bit Windows
/// `long` (`kdcom.dll`).
///
/// # Safety
/// `s` is null or points to a NUL-terminated ASCII byte string.
pub(crate) unsafe extern "C" fn atol(s: *const u8) -> i32 {
    if s.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees NUL-terminated string.
    let len = unsafe { crate::arch::bytes::scan8(s, 0, 64) };
    let mut buf = [0u8; 64];
    // SAFETY: `len <= 64` bytes precede the NUL terminator.
    if let Some(view) = unsafe { crate::foreign::ForeignSlice::from_raw(s, len) } {
        let _ = view.copy_elements_at(0, &mut buf[..len]);
    }
    nk_rtl::crt::parse_atol(&buf[..len])
}

/// `atoi`: parse a NUL-terminated ASCII decimal integer.
///
/// # Safety
/// `s` is null or points to a NUL-terminated ASCII byte string.
pub(crate) unsafe extern "C" fn atoi(s: *const u8) -> i32 {
    // SAFETY: identical 32-bit signed integer conversion on LLP64 Windows.
    unsafe { atol(s) }
}

/// `tolower`: lowercase an ASCII character (`'A'..='Z'`).
pub(crate) extern "C" fn tolower(c: i32) -> i32 {
    if (i32::from(b'A')..=i32::from(b'Z')).contains(&c) {
        c + 32
    } else {
        c
    }
}

/// `toupper`: uppercase an ASCII character (`'a'..='z'`).
pub(crate) extern "C" fn toupper(c: i32) -> i32 {
    if (i32::from(b'a')..=i32::from(b'z')).contains(&c) {
        c - 32
    } else {
        c
    }
}

/// `_itoa_s`: convert signed 32-bit `value` in `radix` (2..=36) to a
/// NUL-terminated ASCII string in `buf[..size]`. Returns `0` on success or
/// `EINVAL` (22) / `ERANGE` (34).
///
/// # Safety
/// `buf` is null or writable for `size` bytes.
pub(crate) unsafe extern "C" fn _itoa_s(value: i32, buf: *mut u8, size: usize, radix: i32) -> i32 {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    if buf.is_null() || size == 0 || !(2..=36).contains(&radix) {
        return EINVAL;
    }
    let radix_u = radix.cast_unsigned();
    let neg = radix == 10 && value < 0;
    let mut n = if neg {
        value.unsigned_abs()
    } else {
        value.cast_unsigned()
    };
    let mut digits = [0u8; 34];
    let mut len = 0usize;
    loop {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "radix_u <= 36 so remainder fits in u8"
        )]
        let d = (n % radix_u) as u8;
        digits[len] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
        len += 1;
        n /= radix_u;
        if n == 0 {
            break;
        }
    }
    if neg {
        digits[len] = b'-';
        len += 1;
    }
    if len + 1 > size {
        // SAFETY: `size > 0` checked above.
        unsafe { buf.write(0) };
        return ERANGE;
    }
    for i in 0..len {
        // SAFETY: `i < len < size`, within caller's writable `buf`.
        unsafe { buf.wrapping_add(i).write(digits[len - 1 - i]) };
    }
    // SAFETY: `len + 1 <= size`, so the NUL slot at `len` is writable.
    unsafe { buf.wrapping_add(len).write(0) };
    0
}

/// `_i64tow_s`: convert signed 64-bit `value` in `radix` (2..=36) to a
/// NUL-terminated UTF-16 string in `buf[..size]` (`wof.sys`).
///
/// # Safety
/// `buf` is null or writable for `size` `u16` code units.
pub(crate) unsafe extern "C" fn _i64tow_s(
    value: i64,
    buf: *mut u16,
    size: usize,
    radix: i32,
) -> i32 {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    if buf.is_null() || size == 0 || !(2..=36).contains(&radix) {
        return EINVAL;
    }
    let radix_u = u64::from(radix.cast_unsigned());
    let neg = radix == 10 && value < 0;
    let mut n = if neg {
        value.unsigned_abs()
    } else {
        value.cast_unsigned()
    };
    let mut digits = [0u16; 66];
    let mut len = 0usize;
    loop {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "radix_u <= 36 so remainder fits in u8"
        )]
        let d = (n % radix_u) as u8;
        digits[len] = u16::from(if d < 10 { b'0' + d } else { b'a' + (d - 10) });
        len += 1;
        n /= radix_u;
        if n == 0 {
            break;
        }
    }
    if neg {
        digits[len] = u16::from(b'-');
        len += 1;
    }
    if len + 1 > size {
        // SAFETY: `size > 0` checked above.
        unsafe { buf.write_unaligned(0) };
        return ERANGE;
    }
    for i in 0..len {
        // SAFETY: `i < len < size`, within caller's writable `buf`.
        unsafe { buf.wrapping_add(i).write_unaligned(digits[len - 1 - i]) };
    }
    // SAFETY: `len + 1 <= size`, so the NUL slot at `len` is writable.
    unsafe { buf.wrapping_add(len).write_unaligned(0) };
    0
}

/// [`strncpy`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncpy-strncpy-l-wcsncpy-wcsncpy-l-mbsncpy-mbsncpy-l):
/// copy at most `count` bytes from `source` into `destination`, NUL-padding
/// any remaining bytes up to `count`.
///
/// # Safety
/// `destination` is writable for `count` bytes; `source` is NUL-terminated or
/// readable for `count` bytes, and does not overlap `destination`.
pub(crate) unsafe extern "C" fn strncpy(
    destination: *mut u8,
    source: *const u8,
    count: usize,
) -> *mut u8 {
    let mut i = 0usize;
    while i < count {
        // SAFETY: `i < count`, before `source` ends or reaches `count`.
        let b = unsafe { source.wrapping_add(i).read() };
        // SAFETY: `i < count`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write(b) };
        i += 1;
        if b == 0 {
            break;
        }
    }
    while i < count {
        // SAFETY: `i < count`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write(0) };
        i += 1;
    }
    destination
}

/// [`strncat`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncat-strncat-l-wcsncat-wcsncat-l-mbsncat-mbsncat-l):
/// append at most `count` bytes from `source` onto NUL-terminated `destination`
/// and write a trailing NUL byte.
///
/// # Safety
/// `destination` is NUL-terminated with room for `count + 1` appended bytes;
/// `source` is NUL-terminated or readable for `count` bytes.
pub(crate) unsafe extern "C" fn strncat(
    destination: *mut u8,
    source: *const u8,
    count: usize,
) -> *mut u8 {
    let mut end = destination;
    // SAFETY: caller guarantees `destination` is NUL-terminated.
    while unsafe { end.read() } != 0 {
        end = end.wrapping_add(1);
    }
    let mut i = 0usize;
    while i < count {
        // SAFETY: `i < count`, before `source` ends or reaches `count`.
        let b = unsafe { source.wrapping_add(i).read() };
        if b == 0 {
            break;
        }
        // SAFETY: caller guarantees `destination` has room for `count + 1` appended bytes.
        unsafe { end.wrapping_add(i).write(b) };
        i += 1;
    }
    // SAFETY: caller guarantees `destination` has room for the trailing NUL byte.
    unsafe { end.wrapping_add(i).write(0) };
    destination
}

/// [`wcsncpy`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/strncpy-strncpy-l-wcsncpy-wcsncpy-l-mbsncpy-mbsncpy-l):
/// wide-string counterpart of [`strncpy`].
///
/// # Safety
/// `destination` is writable for `count` `u16` units; `source` is NUL-terminated
/// or readable for `count` `u16` units.
pub(crate) unsafe extern "C" fn wcsncpy(
    destination: *mut u16,
    source: *const u16,
    count: usize,
) -> *mut u16 {
    let mut i = 0usize;
    while i < count {
        // SAFETY: `i < count`, before `source` ends or reaches `count`.
        let c = unsafe { source.wrapping_add(i).read_unaligned() };
        // SAFETY: `i < count`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write_unaligned(c) };
        i += 1;
        if c == 0 {
            break;
        }
    }
    while i < count {
        // SAFETY: `i < count`, within caller's writable `destination`.
        unsafe { destination.wrapping_add(i).write_unaligned(0) };
        i += 1;
    }
    destination
}

/// [`memchr`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/memchr-wmemchr):
/// find the first byte equal to `character as u8` in `buf[..count]`, or null.
///
/// # Safety
/// `buf` is readable for `count` bytes (when `count > 0`).
pub(crate) unsafe extern "C" fn memchr(
    buf: *const core::ffi::c_void,
    character: i32,
    count: usize,
) -> *mut core::ffi::c_void {
    if buf.is_null() || count == 0 {
        return core::ptr::null_mut();
    }
    let bytes = buf.cast::<u8>();
    // SAFETY: per caller contract; stops at the first match or `count`.
    let idx = unsafe { crate::arch::bytes::scan8(bytes, character.to_le_bytes()[0], count) };
    if idx < count {
        bytes.wrapping_add(idx).cast_mut().cast()
    } else {
        core::ptr::null_mut()
    }
}

/// [`memcpy_s`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/memcpy-s-wmemcpy-s):
/// bounded memory copy returning `0`, `EINVAL` (`22`), or `ERANGE` (`34`).
///
/// # Safety
/// `dest` is null or writable for `dest_size` bytes; `src` is null or readable
/// for `count` bytes and does not overlap `dest`.
pub(crate) unsafe extern "C" fn memcpy_s(
    dest: *mut core::ffi::c_void,
    dest_size: usize,
    src: *const core::ffi::c_void,
    count: usize,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if dest.is_null() {
        return crt::EINVAL;
    }
    if src.is_null() {
        // SAFETY: `dest` is non-null with capacity `dest_size`.
        unsafe { crate::arch::bytes::fill(dest.cast::<u8>(), 0, dest_size) };
        return crt::EINVAL;
    }
    if dest_size < count {
        // SAFETY: `dest` is non-null with capacity `dest_size`.
        unsafe { crate::arch::bytes::fill(dest.cast::<u8>(), 0, dest_size) };
        return crt::ERANGE;
    }
    // SAFETY: non-overlapping buffers validated above.
    unsafe {
        crate::arch::bytes::copy(dest.cast::<u8>(), src.cast::<u8>(), count);
    }
    0
}
