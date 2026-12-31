//! WDK driver DDI exports for IPv4/IPv6 text conversion, `RtlHashUnicodeString`,
//! and `RtlCompareAltitudes`. Pure logic lives in `crate::lib::rtl::ip`.

#![allow(non_snake_case)]

use crate::lib::rtl::ip;
use core::ptr::null;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// The caller's text as `crate::lib::rtl::ip` reads it: a unit at a time, where
/// it lies, and nothing past its terminator.
///
/// # Safety
/// `s` points to a NUL-terminated string that outlives the result.
unsafe fn text<T: Copy + Into<u16>>(s: *const T) -> impl Fn(usize) -> u16 {
    // SAFETY: the parsers ask for no unit past the terminator.
    move |at| unsafe { s.wrapping_add(at).read_unaligned() }.into()
}

/// Store what a parser made of the string `s`.
///
/// # Safety
/// `addr` is writable; `terminator` is null or writable.
unsafe fn store_parsed<T, const N: usize>(
    s: *const T,
    parsed: Result<([u8; N], usize), Option<usize>>,
    terminator: *mut *const T,
    addr: *mut [u8; N],
) -> NTSTATUS {
    let (stopped, status) = match parsed {
        Ok((bytes, used)) => {
            // SAFETY: per the contract.
            unsafe { addr.write_unaligned(bytes) };
            (Some(used), STATUS_SUCCESS)
        }
        Err(stopped) => (stopped, STATUS_INVALID_PARAMETER),
    };
    if let Some(stopped) = stopped
        && !terminator.is_null()
    {
        // SAFETY: not null, so writable per the contract.
        unsafe { terminator.write_unaligned(s.wrapping_add(stopped)) };
    }
    status
}

/// Store the text of an address, which is ASCII, and its terminator;
/// returns where the terminator is.
///
/// # Safety
/// `s` is writable for the text and its terminator.
unsafe fn store_ascii(s: *mut u8, text: &[u16]) -> *mut u8 {
    for (at, &unit) in text.iter().chain(&[0]).enumerate() {
        // SAFETY: per the contract.
        unsafe { s.wrapping_add(at).write(unit.to_le_bytes()[0]) };
    }
    s.wrapping_add(text.len())
}

/// [`RtlIpv4AddressToStringA`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4addresstostringa).
///
/// # Safety
/// `addr` points to 4 bytes; `s` is writable for at least 16.
pub(crate) unsafe extern "C" fn RtlIpv4AddressToStringA(
    addr: *const [u8; 4],
    s: *mut u8,
) -> *mut u8 {
    // SAFETY: per the contract.
    let (text, length) = ip::format_ipv4(unsafe { addr.read_unaligned() }, 0);
    // SAFETY: an address without a port has at most 15 characters.
    let end = unsafe { store_ascii(s, &text[..length]) };
    // SAFETY: `s` has 16 bytes.
    unsafe { s.wrapping_add(ip::IPV4_LAST).write(0) };
    end
}

/// [`RtlIpv6AddressToStringA`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6addresstostringa).
///
/// # Safety
/// `addr` points to 16 bytes; `s` is writable for at least 46.
pub(crate) unsafe extern "C" fn RtlIpv6AddressToStringA(
    addr: *const [u8; 16],
    s: *mut u8,
) -> *mut u8 {
    // SAFETY: per the contract.
    let (text, length) = ip::format_ipv6(unsafe { addr.read_unaligned() }, 0, 0);
    // SAFETY: an address without a scope or port has at most 45 characters.
    unsafe { store_ascii(s, &text[..length]) }
}

/// [`RtlIpv6StringToAddressA`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6stringtoaddressa).
///
/// # Safety
/// `s` is NUL-terminated; `terminator` and `addr` are writable (if non-null).
pub(crate) unsafe extern "C" fn RtlIpv6StringToAddressA(
    s: *const u8,
    terminator: *mut *const u8,
    addr: *mut [u8; 16],
) -> NTSTATUS {
    if s.is_null() || addr.is_null() {
        if !terminator.is_null() {
            // SAFETY: non-null per check above.
            unsafe { terminator.write_unaligned(null()) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees `s` is NUL-terminated.
    let parsed = ip::parse_ipv6(unsafe { text(s) });
    // SAFETY: per the contract.
    unsafe { store_parsed(s, parsed, terminator, addr) }
}

/// [`RtlIpv4AddressToStringW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4addresstostringw):
/// format `addr` into `s` and return a pointer to the NUL terminator.
///
/// # Safety
/// `addr` points to 4 bytes; `s` is writable for at least 16 `u16`s.
pub(crate) unsafe extern "C" fn RtlIpv4AddressToStringW(
    addr: *const [u8; 4],
    s: *mut u16,
) -> *mut u16 {
    // SAFETY: caller guarantees `addr` points to 4 readable bytes.
    let bytes = unsafe { addr.read_unaligned() };
    let (buf, len) = ip::format_ipv4(bytes, 0);
    for (i, &ch) in buf[..len].iter().enumerate() {
        // SAFETY: caller guarantees `s` is writable for at least 16 `u16` units.
        unsafe { s.wrapping_add(i).write_unaligned(ch) };
    }
    let end = s.wrapping_add(len);
    // SAFETY: `len < 16`, so `end` is within `s`'s writable capacity.
    unsafe { end.write_unaligned(0) };
    // SAFETY: `s` has 16 units.
    unsafe { s.wrapping_add(ip::IPV4_LAST).write_unaligned(0) };
    end
}

/// [`RtlIpv4AddressToStringExW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4addresstostringexw):
/// format `address` (and optional network-byte-order `port`) into
/// `address_string`. `*address_string_length` counts `u16` units including NUL.
///
/// # Safety
/// `address` and `address_string_length` are readable/writable as documented;
/// `address_string` is null or writable for `*address_string_length` units.
pub(crate) unsafe extern "C" fn RtlIpv4AddressToStringExW(
    address: *const [u8; 4],
    port: u16,
    address_string: *mut u16,
    address_string_length: *mut u32,
) -> NTSTATUS {
    if address.is_null() || address_string_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `address` points to 4 readable bytes.
    let bytes = unsafe { address.read_unaligned() };
    let (buf, len) = ip::format_ipv4(bytes, port);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "formatted IPv4 string length fits in u32"
    )]
    let needed = (len + 1) as u32;
    // SAFETY: caller guarantees `address_string_length` is readable.
    let avail = unsafe { address_string_length.read_unaligned() };
    // SAFETY: caller guarantees `address_string_length` is writable.
    unsafe { address_string_length.write_unaligned(needed) };
    if address_string.is_null() || avail < needed {
        return STATUS_INVALID_PARAMETER;
    }
    for (i, &ch) in buf[..len].iter().enumerate() {
        // SAFETY: `avail >= needed = len + 1`, so `address_string` is writable through `len`.
        unsafe { address_string.wrapping_add(i).write_unaligned(ch) };
    }
    // SAFETY: `avail >= needed = len + 1`, so the NUL slot at `len` is writable.
    unsafe { address_string.wrapping_add(len).write_unaligned(0) };
    STATUS_SUCCESS
}

/// [`RtlIpv4StringToAddressW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4stringtoaddressw).
///
/// # Safety
/// `s` is NUL-terminated; `terminator` and `addr` are writable (if non-null).
pub(crate) unsafe extern "C" fn RtlIpv4StringToAddressW(
    s: *const u16,
    strict: u8,
    terminator: *mut *const u16,
    addr: *mut [u8; 4],
) -> NTSTATUS {
    if s.is_null() || addr.is_null() {
        if !terminator.is_null() {
            // SAFETY: non-null per check above.
            unsafe { terminator.write_unaligned(null()) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees `s` is NUL-terminated.
    let parsed = ip::parse_ipv4(unsafe { text(s) }, strict != 0).map_err(Some);
    // SAFETY: per the contract.
    unsafe { store_parsed(s, parsed, terminator, addr) }
}

/// [`RtlIpv4StringToAddressA`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4stringtoaddressa):
/// parse a NUL-terminated ASCII IPv4 address string into 4 network-order bytes.
///
/// # Safety
/// `s` is NUL-terminated; `terminator` and `addr` are writable (if non-null).
pub(crate) unsafe extern "C" fn RtlIpv4StringToAddressA(
    s: *const u8,
    strict: u8,
    terminator: *mut *const u8,
    addr: *mut [u8; 4],
) -> NTSTATUS {
    if s.is_null() || addr.is_null() {
        if !terminator.is_null() {
            // SAFETY: non-null per check above.
            unsafe { terminator.write_unaligned(null()) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees `s` is NUL-terminated.
    let parsed = ip::parse_ipv4(unsafe { text(s) }, strict != 0).map_err(Some);
    // SAFETY: per the contract.
    unsafe { store_parsed(s, parsed, terminator, addr) }
}

/// [`RtlIpv6AddressToStringW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6addresstostringw):
/// format `addr` into `s` and return a pointer to the NUL terminator.
///
/// # Safety
/// `addr` points to 16 bytes; `s` is writable for at least 46 `u16`s.
pub(crate) unsafe extern "C" fn RtlIpv6AddressToStringW(
    addr: *const [u8; 16],
    s: *mut u16,
) -> *mut u16 {
    // SAFETY: caller guarantees `addr` points to 16 readable bytes.
    let bytes = unsafe { addr.read_unaligned() };
    let (buf, len) = ip::format_ipv6(bytes, 0, 0);
    for (i, &ch) in buf[..len].iter().enumerate() {
        // SAFETY: caller guarantees `s` is writable for at least 46 `u16` units.
        unsafe { s.wrapping_add(i).write_unaligned(ch) };
    }
    let end = s.wrapping_add(len);
    // SAFETY: `len < 46`, so `end` is within `s`'s writable capacity.
    unsafe { end.write_unaligned(0) };
    end
}

/// [`RtlIpv6AddressToStringExW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6addresstostringexw).
///
/// # Safety
/// `address` and `address_string_length` are readable/writable; `address_string`
/// is null or writable for `*address_string_length` units.
pub(crate) unsafe extern "C" fn RtlIpv6AddressToStringExW(
    address: *const [u8; 16],
    scope_id: u32,
    port: u16,
    address_string: *mut u16,
    address_string_length: *mut u32,
) -> NTSTATUS {
    if address.is_null() || address_string_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `address` points to 16 readable bytes.
    let bytes = unsafe { address.read_unaligned() };
    let (buf, len) = ip::format_ipv6(bytes, scope_id, port);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "formatted IPv6 string length fits in u32"
    )]
    let needed = (len + 1) as u32;
    // SAFETY: caller guarantees `address_string_length` is readable.
    let avail = unsafe { address_string_length.read_unaligned() };
    // SAFETY: caller guarantees `address_string_length` is writable.
    unsafe { address_string_length.write_unaligned(needed) };
    if address_string.is_null() || avail < needed {
        return STATUS_INVALID_PARAMETER;
    }
    for (i, &ch) in buf[..len].iter().enumerate() {
        // SAFETY: `avail >= needed = len + 1`, so `address_string` is writable through `len`.
        unsafe { address_string.wrapping_add(i).write_unaligned(ch) };
    }
    // SAFETY: `avail >= needed = len + 1`, so the NUL slot at `len` is writable.
    unsafe { address_string.wrapping_add(len).write_unaligned(0) };
    STATUS_SUCCESS
}

/// [`RtlIpv6StringToAddressW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6stringtoaddressw).
///
/// # Safety
/// `s` is NUL-terminated; `terminator` and `addr` are writable (if non-null).
pub(crate) unsafe extern "C" fn RtlIpv6StringToAddressW(
    s: *const u16,
    terminator: *mut *const u16,
    addr: *mut [u8; 16],
) -> NTSTATUS {
    if s.is_null() || addr.is_null() {
        if !terminator.is_null() {
            // SAFETY: non-null per check above.
            unsafe { terminator.write_unaligned(null()) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees `s` is NUL-terminated.
    let parsed = ip::parse_ipv6(unsafe { text(s) });
    // SAFETY: per the contract.
    unsafe { store_parsed(s, parsed, terminator, addr) }
}

/// [`RtlIpv4StringToAddressExW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4stringtoaddressexw)
/// (`mup.sys`).
///
/// # Safety
/// `address_string` is NUL-terminated; `address` and `port` are writable.
pub(crate) unsafe extern "C" fn RtlIpv4StringToAddressExW(
    address_string: *const u16,
    strict: u8,
    address: *mut [u8; 4],
    port: *mut u16,
) -> NTSTATUS {
    if address_string.is_null() || address.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees a NUL-terminated string.
    match ip::parse_ipv4_ex(unsafe { text(address_string) }, strict != 0) {
        Some((bytes, p)) => {
            // SAFETY: caller guarantees `address` is writable.
            unsafe { address.write_unaligned(bytes) };
            // SAFETY: caller guarantees `port` is writable.
            unsafe { port.write_unaligned(p) };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlIpv6StringToAddressExW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv6stringtoaddressexw)
/// (`mup.sys`).
///
/// # Safety
/// `address_string` is NUL-terminated; `address`, `scope_id`, and `port` are writable.
pub(crate) unsafe extern "C" fn RtlIpv6StringToAddressExW(
    address_string: *const u16,
    address: *mut [u8; 16],
    scope_id: *mut u32,
    port: *mut u16,
) -> NTSTATUS {
    if address_string.is_null() || address.is_null() || scope_id.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller guarantees a NUL-terminated string.
    match ip::parse_ipv6_ex(unsafe { text(address_string) }) {
        Some((bytes, scope, p)) => {
            // SAFETY: caller guarantees `address` is writable.
            unsafe { address.write_unaligned(bytes) };
            // SAFETY: caller guarantees `scope_id` is writable.
            unsafe { scope_id.write_unaligned(scope) };
            // SAFETY: caller guarantees `port` is writable.
            unsafe { port.write_unaligned(p) };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlHashUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlhashunicodestring):
/// hash `string` using `HASH_STRING_ALGORITHM_DEFAULT` (0) or `X65599` (1).
///
/// # Safety
/// `string` is a valid `UNICODE_STRING`; `hash_value` is writable.
pub(crate) unsafe extern "C" fn RtlHashUnicodeString(
    string: *const UNICODE_STRING,
    case_insensitive: u8,
    hash_algorithm: u32,
    hash_value: *mut u32,
) -> NTSTATUS {
    if string.is_null() || hash_value.is_null() || hash_algorithm > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let units = unsafe { super::super::caller_units(string) };
    let h = ip::hash_unicode_x65599(units, case_insensitive != 0);
    // SAFETY: checked non-null; per the contract.
    unsafe { hash_value.write_unaligned(h) };
    STATUS_SUCCESS
}

/// [`RtlCompareAltitudes`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparealtitudes):
/// compare two minifilter altitude strings numerically (`-1`, `0`, `1`).
///
/// # Safety
/// `altitude1` and `altitude2` are valid `UNICODE_STRING`s.
pub(crate) unsafe extern "C" fn RtlCompareAltitudes(
    altitude1: *const UNICODE_STRING,
    altitude2: *const UNICODE_STRING,
) -> i32 {
    // SAFETY: caller guarantees `altitude1` points to a valid `UNICODE_STRING`.
    let a = unsafe { super::super::caller_units(altitude1) };
    // SAFETY: caller guarantees `altitude2` points to a valid `UNICODE_STRING`.
    let b = unsafe { super::super::caller_units(altitude2) };
    ip::compare_altitudes(a, b)
}
