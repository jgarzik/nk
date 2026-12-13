//! IPv4/IPv6 text conversion (`RtlIpv4*`, `RtlIpv6*`), `RtlHashUnicodeString`,
//! and `RtlCompareAltitudes`. Pure logic lives in `nk_rtl::ip`.

#![allow(non_snake_case)]

/// Maximum UTF-16 input scanned for an IP address literal.
pub(super) const MAX_IP_SCAN: usize = 128;

/// Copy up to `MAX_IP_SCAN` UTF-16 units up to NUL from a caller string.
///
/// # Safety
/// `s` points to a NUL-terminated UTF-16 string.
pub(super) unsafe fn scan_wstr(s: *const u16) -> ([u16; MAX_IP_SCAN], usize) {
    let mut buf = [0u16; MAX_IP_SCAN];
    let mut len = 0;
    while len < MAX_IP_SCAN {
        // SAFETY: caller guarantees `s` is a readable NUL-terminated UTF-16 string.
        let ch = unsafe { s.wrapping_add(len).read_unaligned() };
        if ch == 0 {
            break;
        }
        buf[len] = ch;
        len += 1;
    }
    (buf, len)
}
