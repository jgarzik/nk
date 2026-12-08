//! IPv4/IPv6 text conversion (`RtlIpv4*`, `RtlIpv6*`), `RtlHashUnicodeString`,
//! and `RtlCompareAltitudes`. Pure logic lives in `nk_rtl::ip`.

#![allow(non_snake_case)]

use core::ptr::null;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use nk_rtl::ip;

/// Maximum UTF-16 input scanned for an IP address literal.
const MAX_IP_SCAN: usize = 128;

/// Copy up to `MAX_IP_SCAN` UTF-16 units up to NUL from a caller string.
///
/// # Safety
/// `s` points to a NUL-terminated UTF-16 string.
unsafe fn scan_wstr(s: *const u16) -> ([u16; MAX_IP_SCAN], usize) {
    let mut buf = [0u16; MAX_IP_SCAN];
    let mut len = 0;
    while len < MAX_IP_SCAN {
        // SAFETY: per the contract.
        let ch = unsafe { s.add(len).read_unaligned() };
        if ch == 0 {
            break;
        }
        buf[len] = ch;
        len += 1;
    }
    (buf, len)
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
    // SAFETY: per the contract.
    unsafe {
        let (buf, len) = ip::format_ipv4(addr.read_unaligned(), 0);
        for (i, &ch) in buf[..len].iter().enumerate() {
            s.add(i).write_unaligned(ch);
        }
        let end = s.add(len);
        end.write_unaligned(0);
        end
    }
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
    // SAFETY: per the contract.
    unsafe {
        let (buf, len) = ip::format_ipv4(address.read_unaligned(), port);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "formatted IPv4 string length fits in u32"
        )]
        let needed = (len + 1) as u32;
        let avail = address_string_length.read_unaligned();
        address_string_length.write_unaligned(needed);
        if address_string.is_null() || avail < needed {
            return STATUS_INVALID_PARAMETER;
        }
        for (i, &ch) in buf[..len].iter().enumerate() {
            address_string.add(i).write_unaligned(ch);
        }
        address_string.add(len).write_unaligned(0);
    }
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
    // SAFETY: per the contract.
    let (buf, len) = unsafe { scan_wstr(s) };
    match ip::parse_ipv4(&buf[..len], strict != 0) {
        Ok((bytes, used)) => {
            // SAFETY: per the contract.
            unsafe {
                addr.write_unaligned(bytes);
                if !terminator.is_null() {
                    terminator.write_unaligned(s.add(used));
                }
            }
            STATUS_SUCCESS
        }
        Err(stopped) => {
            if !terminator.is_null() {
                // SAFETY: per the contract.
                unsafe { terminator.write_unaligned(s.add(stopped)) };
            }
            STATUS_INVALID_PARAMETER
        }
    }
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
    let mut buf = [0u16; MAX_IP_SCAN];
    let mut len = 0usize;
    while len < MAX_IP_SCAN {
        // SAFETY: per caller contract.
        let ch = unsafe { s.add(len).read() };
        if ch == 0 {
            break;
        }
        buf[len] = u16::from(ch);
        len += 1;
    }
    match ip::parse_ipv4(&buf[..len], strict != 0) {
        Ok((bytes, used)) => {
            // SAFETY: per caller contract.
            unsafe {
                addr.write_unaligned(bytes);
                if !terminator.is_null() {
                    terminator.write_unaligned(s.add(used));
                }
            }
            STATUS_SUCCESS
        }
        Err(stopped) => {
            if !terminator.is_null() {
                // SAFETY: per caller contract.
                unsafe { terminator.write_unaligned(s.add(stopped)) };
            }
            STATUS_INVALID_PARAMETER
        }
    }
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
    // SAFETY: per the contract.
    unsafe {
        let (buf, len) = ip::format_ipv6(addr.read_unaligned(), 0, 0);
        for (i, &ch) in buf[..len].iter().enumerate() {
            s.add(i).write_unaligned(ch);
        }
        let end = s.add(len);
        end.write_unaligned(0);
        end
    }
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
    // SAFETY: per the contract.
    unsafe {
        let (buf, len) = ip::format_ipv6(address.read_unaligned(), scope_id, port);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "formatted IPv6 string length fits in u32"
        )]
        let needed = (len + 1) as u32;
        let avail = address_string_length.read_unaligned();
        address_string_length.write_unaligned(needed);
        if address_string.is_null() || avail < needed {
            return STATUS_INVALID_PARAMETER;
        }
        for (i, &ch) in buf[..len].iter().enumerate() {
            address_string.add(i).write_unaligned(ch);
        }
        address_string.add(len).write_unaligned(0);
    }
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
    // SAFETY: per the contract.
    let (buf, len) = unsafe { scan_wstr(s) };
    match ip::parse_ipv6(&buf[..len]) {
        Ok((bytes, used)) => {
            // SAFETY: per the contract.
            unsafe {
                addr.write_unaligned(bytes);
                if !terminator.is_null() {
                    terminator.write_unaligned(s.add(used));
                }
            }
            STATUS_SUCCESS
        }
        Err(stopped) => {
            if !terminator.is_null() {
                // SAFETY: per the contract.
                unsafe { terminator.write_unaligned(s.add(stopped)) };
            }
            STATUS_INVALID_PARAMETER
        }
    }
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
    // SAFETY: per the contract.
    let (buf, len) = unsafe { scan_wstr(address_string) };
    match ip::parse_ipv4_ex(&buf[..len], strict != 0) {
        Some((bytes, p)) => {
            // SAFETY: checked non-null.
            unsafe {
                address.write_unaligned(bytes);
                port.write_unaligned(p);
            }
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
    // SAFETY: per the contract.
    let (buf, len) = unsafe { scan_wstr(address_string) };
    match ip::parse_ipv6_ex(&buf[..len]) {
        Some((bytes, scope, p)) => {
            // SAFETY: checked non-null.
            unsafe {
                address.write_unaligned(bytes);
                scope_id.write_unaligned(scope);
                port.write_unaligned(p);
            }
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
    let units = unsafe { super::copy_unicode(string) };
    let h = ip::hash_unicode_x65599(units.into_iter(), case_insensitive != 0);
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
    // SAFETY: per the contract.
    let (a, b) = unsafe {
        (
            super::copy_unicode(altitude1),
            super::copy_unicode(altitude2),
        )
    };
    ip::compare_altitudes(&a, &b)
}
