//! IPv4 and IPv6 text formatting and parsing (`RtlIpv4*`, `RtlIpv6*`), plus
//! filter-altitude comparison (`RtlCompareAltitudes`) and x65599 string hash
//! (`RtlHashUnicodeString`).

/// Maximum UTF-16 units (excluding NUL) produced by `RtlIpv4AddressToStringExW`:
/// `255.255.255.255:65535` = 21 characters.
pub const IPV4_TEXT_MAX: usize = 22;
/// The last unit of the 16 a caller of `RtlIpv4AddressToStringA` and `W`
/// has for the text. Windows stores a NUL there too.
pub const IPV4_LAST: usize = 15;
/// Maximum UTF-16 units (excluding NUL) produced by `RtlIpv6AddressToStringExW`:
/// `[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%4294967295]:65535` = 65 characters.
pub const IPV6_TEXT_MAX: usize = 66;

fn push_dec_u32(out: &mut [u16], pos: &mut usize, mut v: u32) {
    let mut digits = [0u16; 10];
    let mut n = 0;
    loop {
        digits[n] = u16::from(b'0' + (v % 10) as u8);
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        out[*pos] = digits[n];
        *pos += 1;
    }
}

fn push_hex_u16(out: &mut [u16], pos: &mut usize, v: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut started = false;
    for shift in (0..16).step_by(4).rev() {
        let nibble = ((v >> shift) & 0xF) as usize;
        if nibble != 0 || started || shift == 0 {
            out[*pos] = u16::from(HEX[nibble]);
            *pos += 1;
            started = true;
        }
    }
}

/// Format an IPv4 address (`a.b.c.d`) and optional network-byte-order `port`
/// (`:port` when non-zero) into a UTF-16 buffer. Returns `(buf, len)` without
/// NUL terminator.
pub fn format_ipv4(addr: [u8; 4], port_be: u16) -> ([u16; IPV4_TEXT_MAX], usize) {
    let mut buf = [0u16; IPV4_TEXT_MAX];
    let mut pos = 0;
    for (i, &octet) in addr.iter().enumerate() {
        if i != 0 {
            buf[pos] = u16::from(b'.');
            pos += 1;
        }
        push_dec_u32(&mut buf, &mut pos, u32::from(octet));
    }
    if port_be != 0 {
        buf[pos] = u16::from(b':');
        pos += 1;
        push_dec_u32(&mut buf, &mut pos, u32::from(u16::from_be(port_be)));
    }
    (buf, pos)
}

/// The value of `unit` as a digit in `radix`.
fn digit(unit: u16, radix: u32) -> Option<u32> {
    char::from_u32(unit.into())?.to_digit(radix)
}

/// Parse an IPv4 address from UTF-16 text: `units` gives the unit at an
/// index, and 0 at the end of the text, past which it is not asked.
/// Returns `Ok((addr, consumed_units))` or `Err(stopped_at_units)`.
///
/// With `strict == true`, requires 4 decimal octets (`0..=255`, no leading
/// zeros except `"0"`). With `strict == false`, accepts 1–4 parts in decimal,
/// octal (`0...`), or hex (`0x...`) per `RtlIpv4StringToAddressW`.
pub fn parse_ipv4(units: impl Fn(usize) -> u16, strict: bool) -> Result<([u8; 4], usize), usize> {
    const DOT: u16 = b'.' as u16;
    let mut parts = [0u64; 4];
    let mut count = 0usize;
    let mut i = 0usize;
    loop {
        let mut base = 10;
        if units(i) == u16::from(b'0') {
            match units(i + 1) {
                0x58 | 0x78 => {
                    base = 16;
                    i += 2;
                }
                0x30..=0x39 => {
                    base = 8;
                    i += 1;
                }
                _ => {}
            }
            if strict && base != 10 {
                return Err(i);
            }
        }
        let digit_start = i;
        let mut val = 0u64;
        // An 8 or a 9 in an octal number is an error, not its end.
        while let Some(d) = digit(units(i), base.max(10)) {
            if d >= base {
                return Err(i);
            }
            val = val * u64::from(base) + u64::from(d);
            if val > u64::from(u32::MAX) {
                return Err(i);
            }
            i += 1;
        }
        if i == digit_start {
            // A `.` in a number's place is passed over.
            return Err(i + usize::from(units(i) == DOT));
        }
        parts[count] = val;
        count += 1;
        if units(i) != DOT {
            break;
        }
        if count == 4 {
            return Err(i);
        }
        i += 1;
    }

    if strict && count != 4 {
        return Err(i);
    }
    let ip: u32 = match count {
        1 => parts[0] as u32,
        2 => {
            if parts[0] > 0xFF || parts[1] > 0xFF_FFFF {
                return Err(i);
            }
            ((parts[0] as u32) << 24) | (parts[1] as u32)
        }
        3 => {
            if parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFFFF {
                return Err(i);
            }
            ((parts[0] as u32) << 24) | ((parts[1] as u32) << 16) | (parts[2] as u32)
        }
        4 => {
            if parts.iter().any(|&p| p > 0xFF) {
                return Err(i);
            }
            ((parts[0] as u32) << 24)
                | ((parts[1] as u32) << 16)
                | ((parts[2] as u32) << 8)
                | (parts[3] as u32)
        }
        _ => return Err(i),
    };
    Ok((ip.to_be_bytes(), i))
}

/// Format an IPv6 address (RFC 5952 zero compression, and an IPv4 tail where
/// Windows writes one: `oracle/user/rtl-more.txt`) with optional `scope_id` (`%scope`) and network-byte-order `port`
/// (`[addr]:port`). Returns `(buf, len)` without NUL terminator.
pub fn format_ipv6(addr: [u8; 16], scope_id: u32, port_be: u16) -> ([u16; IPV6_TEXT_MAX], usize) {
    let mut words = [0u16; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]]);
    }
    // The last two groups are written as an IPv4 address in an
    // IPv4-compatible, -mapped (`::ffff:a.b.c.d`) or -translated
    // (`::ffff:0:a.b.c.d`) address whose seventh group is not zero, and in
    // every ISATAP one (`…:0:5efe:a.b.c.d`, `…:200:5efe:a.b.c.d`).
    let embeds = words[..4] == [0; 4]
        && matches!((words[4], words[5]), (0, 0 | 0xFFFF) | (0xFFFF, 0))
        && words[6] != 0;
    let isatap = words[4] & !0x200 == 0 && words[5] == 0x5EFE;
    let ipv4_tail = embeds || isatap;
    let hex_groups = if ipv4_tail { 6 } else { 8 };

    // Longest run of >= 2 zero 16-bit groups (leftmost wins ties).
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let mut cur = 0usize;
    while cur < hex_groups {
        if words[cur] == 0 {
            let start = cur;
            while cur < hex_groups && words[cur] == 0 {
                cur += 1;
            }
            let len = cur - start;
            if len >= 2 && len > best_len {
                best_start = start;
                best_len = len;
            }
        } else {
            cur += 1;
        }
    }

    let mut buf = [0u16; IPV6_TEXT_MAX];
    let mut pos = 0;
    if port_be != 0 {
        buf[pos] = u16::from(b'[');
        pos += 1;
    }

    let mut g = 0;
    while g < hex_groups {
        if best_len >= 2 && g == best_start {
            buf[pos] = u16::from(b':');
            buf[pos + 1] = u16::from(b':');
            pos += 2;
            g += best_len;
            continue;
        }
        if g > 0 && !(best_len >= 2 && g == best_start + best_len) {
            buf[pos] = u16::from(b':');
            pos += 1;
        }
        push_hex_u16(&mut buf, &mut pos, words[g]);
        g += 1;
    }

    if ipv4_tail {
        if !(best_len >= 2 && best_start + best_len == 6) {
            buf[pos] = u16::from(b':');
            pos += 1;
        }
        let (v4, v4_len) = format_ipv4([addr[12], addr[13], addr[14], addr[15]], 0);
        buf[pos..pos + v4_len].copy_from_slice(&v4[..v4_len]);
        pos += v4_len;
    }

    if scope_id != 0 {
        buf[pos] = u16::from(b'%');
        pos += 1;
        push_dec_u32(&mut buf, &mut pos, scope_id);
    }

    if port_be != 0 {
        buf[pos] = u16::from(b']');
        buf[pos + 1] = u16::from(b':');
        pos += 2;
        push_dec_u32(&mut buf, &mut pos, u32::from(u16::from_be(port_be)));
    }

    (buf, pos)
}

/// Parse the IPv6 address at the start of the text `units` gives, as for
/// [`parse_ipv4`]: the address and how many units it takes. What follows an address that is whole is not looked at.
/// The error is where the text stopped being one. It is `None`, and Windows
/// leaves the caller's terminator alone, for a number too large that has
/// after it the separator the next number would follow
/// (`oracle/user/rtl-more.txt`).
pub fn parse_ipv6(units: impl Fn(usize) -> u16) -> Result<([u8; 16], usize), Option<usize>> {
    const COLON: u16 = b':' as u16;
    let digits = |from: usize, radix: u32| {
        let is_digit = |&at: &usize| digit(units(at), radix).is_some();
        (from..).take_while(is_digit).count()
    };
    let mut groups = [0u16; 8];
    let mut count = 0;
    // Where the `::` goes, and the groups there is still room for: one at
    // the start takes the room of two.
    let mut gap = None;
    let mut room = 8;
    let mut i = 0;
    if units(0) == COLON {
        if units(1) != COLON {
            return Err(Some(0));
        }
        (gap, room, i) = (Some(0), 6, 2);
    }
    let mut after_gap = gap.is_some();
    while room > 0 {
        let length = digits(i, 16);
        if length == 0 {
            if after_gap {
                break;
            }
            return Err(Some(i));
        }
        if room >= 2 && digits(i, 10) == length && units(i + length) == u16::from(b'.') {
            let (address, end) = parse_ipv4_tail(&units, i)?;
            groups[count] = u16::from_be_bytes([address[0], address[1]]);
            groups[count + 1] = u16::from_be_bytes([address[2], address[3]]);
            count += 2;
            room -= 2;
            i = end;
            break;
        }
        let end = i + length;
        if length > 4 {
            return Err((room == 1 || units(end) != COLON).then_some(end));
        }
        groups[count] = (i..end).fold(0, |value, at| {
            value << 4 | digit(units(at), 16).unwrap_or(0) as u16
        });
        count += 1;
        room -= 1;
        i = end;
        if room == 0 || units(i) != COLON {
            break;
        }
        after_gap = units(i + 1) == COLON;
        if !after_gap {
            i += 1;
        } else if gap.is_some() {
            break;
        } else {
            gap = Some(count);
            room -= 1;
            i += 2;
        }
    }
    let head = match gap {
        Some(at) => at,
        None if room == 0 => count,
        None => return Err(Some(i)),
    };
    let mut words = [0u16; 8];
    words[..head].copy_from_slice(&groups[..head]);
    words[8 - (count - head)..].copy_from_slice(&groups[head..count]);
    let mut address = [0u8; 16];
    for (pair, word) in address.as_chunks_mut::<2>().0.iter_mut().zip(words) {
        *pair = word.to_be_bytes();
    }
    Ok((address, i))
}

/// The IPv4 address that ends an IPv6 one, from unit `i` on: four numbers of
/// one to three digits, all decimal. The results are [`parse_ipv6`]'s.
fn parse_ipv4_tail(
    units: impl Fn(usize) -> u16,
    mut i: usize,
) -> Result<([u8; 4], usize), Option<usize>> {
    let mut address = [0u8; 4];
    for (at, octet) in address.iter_mut().enumerate() {
        let start = i;
        let mut value = 0u32;
        while let Some(digit) = digit(units(i), 10) {
            value = value.saturating_mul(10).saturating_add(digit);
            i += 1;
        }
        if i == start {
            return Err(Some(i));
        }
        let more = at < 3 && units(i) == u16::from(b'.');
        *octet = match u8::try_from(value) {
            Ok(value) if i - start <= 3 => value,
            _ => return Err((!more).then_some(i)),
        };
        if more {
            i += 1;
        } else if at < 3 {
            return Err(Some(i));
        }
    }
    Ok((address, i))
}

/// Parse an unsigned 16-bit port number (decimal or `0x` hex) from unit `i`
/// to the end of the text into big-endian network byte order, matching
/// Windows `RtlIpv{4,6}StringToAddressExW`.
fn parse_port_be(units: impl Fn(usize) -> u16, mut i: usize) -> Option<u16> {
    let mut radix = 10;
    if units(i) == u16::from(b'0') && matches!(units(i + 1), 0x58 | 0x78) {
        radix = 16;
        i += 2;
    }
    let start = i;
    let mut val = 0u32;
    while units(i) != 0 {
        val = val * radix + digit(units(i), radix)?;
        if val > u32::from(u16::MAX) {
            return None;
        }
        i += 1;
    }
    (i > start).then_some((val as u16).to_be())
}

/// `RtlIpv4StringToAddressExW`: parse `a.b.c.d[:port]` into `(addr, port_be)`.
pub fn parse_ipv4_ex(units: impl Fn(usize) -> u16, strict: bool) -> Option<([u8; 4], u16)> {
    let (addr, used) = parse_ipv4(&units, strict).ok()?;
    let port = match units(used) {
        0 => 0,
        0x3A => parse_port_be(&units, used + 1)?,
        _ => return None,
    };
    Some((addr, port))
}

/// `RtlIpv6StringToAddressExW`: parse `addr[%scope]` or `[addr[%scope]][:port]`
/// into `(addr, scope_id, port_be)`.
pub fn parse_ipv6_ex(units: impl Fn(usize) -> u16) -> Option<([u8; 16], u32, u16)> {
    let bracketed = units(0) == u16::from(b'[');
    let inner = |at: usize| units(at + usize::from(bracketed));
    let (addr, mut pos) = parse_ipv6(inner).ok()?;
    let mut scope_id = 0u32;
    if inner(pos) == u16::from(b'%') {
        pos += 1;
        let start = pos;
        while let Some(d) = digit(inner(pos), 10) {
            scope_id = scope_id.checked_mul(10)?.checked_add(d)?;
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    let mut port = 0u16;
    if bracketed {
        if inner(pos) != u16::from(b']') {
            return None;
        }
        pos += 1;
        port = match inner(pos) {
            0 => 0,
            0x3A => parse_port_be(inner, pos + 1)?,
            _ => return None,
        };
    } else if inner(pos) != 0 {
        return None;
    }
    Some((addr, scope_id, port))
}

/// `RtlHashUnicodeString` x65599 hash (`HASH_STRING_ALGORITHM_DEFAULT` /
/// `HASH_STRING_ALGORITHM_X65599`).
pub fn hash_unicode_x65599(units: impl Iterator<Item = u16>, case_insensitive: bool) -> u32 {
    let mut hash = 0u32;
    for unit in units {
        let ch = if case_insensitive {
            crate::lib::rtl::upcase_char(unit)
        } else {
            unit
        };
        hash = hash.wrapping_mul(65599).wrapping_add(u32::from(ch));
    }
    hash
}

/// `RtlCompareAltitudes`: compare two numeric minifilter altitude strings
/// (`integer[.fraction]`). Returns -1, 0, or 1.
pub fn compare_altitudes(
    a: impl Iterator<Item = u16> + Clone,
    b: impl Iterator<Item = u16> + Clone,
) -> i32 {
    const DOT: u16 = b'.' as u16;
    const ZERO: u16 = b'0' as u16;
    fn integer(s: impl Iterator<Item = u16>) -> impl Iterator<Item = u16> {
        s.take_while(|&c| c != DOT).skip_while(|&c| c == ZERO)
    }
    fn fraction(s: impl Iterator<Item = u16>) -> impl Iterator<Item = u16> {
        s.skip_while(|&c| c != DOT).skip(1).fuse()
    }
    // Of two integers without leading zeros the longer is the greater.
    let lengths = integer(a.clone()).count().cmp(&integer(b.clone()).count());
    let integers = lengths.then_with(|| integer(a.clone()).cmp(integer(b.clone())));
    integers.then_with(|| compare_fractions(fraction(a), fraction(b))) as i32
}

/// Compare the digits after two decimal points; a missing one is a zero.
fn compare_fractions(
    mut a: impl Iterator<Item = u16>,
    mut b: impl Iterator<Item = u16>,
) -> core::cmp::Ordering {
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            return core::cmp::Ordering::Equal;
        }
        let order = x.unwrap_or(b'0'.into()).cmp(&y.unwrap_or(b'0'.into()));
        if order.is_ne() {
            return order;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// A text as the parsers are given one; asked past its end, it panics.
    fn t(s: &str) -> impl Fn(usize) -> u16 {
        |at| (s.bytes().chain([0]).nth(at)).expect("past the end").into()
    }

    fn s(u: &[u16]) -> String {
        String::from_utf16_lossy(u)
    }

    #[test]
    fn ipv4_format_and_parse_round_trip() {
        let (buf, len) = format_ipv4([10, 0, 2, 15], 0);
        assert_eq!(s(&buf[..len]), "10.0.2.15");
        let (buf, len) = format_ipv4([127, 0, 0, 1], 8080u16.to_be());
        assert_eq!(s(&buf[..len]), "127.0.0.1:8080");

        assert_eq!(
            parse_ipv4(t("192.168.1.42/24"), true),
            Ok(([192, 168, 1, 42], 12))
        );
        assert!(parse_ipv4(t("010.0.0.1"), true).is_err());
        assert_eq!(parse_ipv4(t("010.0.0.1"), false), Ok(([8, 0, 0, 1], 9)));
        assert_eq!(parse_ipv4(t("0x7f000001"), false), Ok(([127, 0, 0, 1], 10)));
        assert!(parse_ipv4(t("127.1"), true).is_err());
        assert_eq!(parse_ipv4(t("127.1"), false), Ok(([127, 0, 0, 1], 5)));
    }

    #[test]
    fn ipv6_format_and_parse_round_trip() {
        let cases: &[([u8; 16], &str)] = &[
            ([0; 16], "::"),
            ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], "::1"),
            (
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                "fe80::1",
            ),
            (
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 2, 15],
                "::ffff:10.0.2.15",
            ),
            (
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
                "2001:db8:0:1::2",
            ),
        ];
        for &(addr, expected) in cases {
            let (buf, len) = format_ipv6(addr, 0, 0);
            assert_eq!(s(&buf[..len]), expected);
            let (parsed, used) = parse_ipv6(t(expected)).unwrap();
            assert_eq!((parsed, used), (addr, expected.len()));
        }
        let (buf, len) = format_ipv6(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            7,
            443u16.to_be(),
        );
        assert_eq!(s(&buf[..len]), "[fe80::1%7]:443");
    }

    #[test]
    fn altitudes_compare_numerically() {
        assert_eq!(
            compare_altitudes("320000".encode_utf16(), "320000.00".encode_utf16()),
            0
        );
        assert_eq!(
            compare_altitudes("040000".encode_utf16(), "320000".encode_utf16()),
            -1
        );
        assert_eq!(
            compare_altitudes("320000.5".encode_utf16(), "320000.49".encode_utf16()),
            1
        );
        assert_eq!(
            compare_altitudes("1000000".encode_utf16(), "999999".encode_utf16()),
            1
        );
    }

    #[test]
    fn x65599_hash_is_case_folded_when_asked() {
        let a = hash_unicode_x65599(w("Tcpip").into_iter(), true);
        let b = hash_unicode_x65599(w("TCPIP").into_iter(), true);
        let c = hash_unicode_x65599(w("tcpip").into_iter(), false);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn ipv4_and_ipv6_ex_parse_ports_and_scopes() {
        assert_eq!(
            parse_ipv4_ex(t("10.0.2.15"), true),
            Some(([10, 0, 2, 15], 0))
        );
        assert_eq!(
            parse_ipv4_ex(t("10.0.2.15:8080"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert_eq!(
            parse_ipv4_ex(t("10.0.2.15:0x1F90"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert!(parse_ipv4_ex(t("10.0.2.15:99999"), true).is_none());
        assert!(parse_ipv4_ex(t("10.0.2.15/24"), true).is_none());

        let mut want6 = [0u8; 16];
        want6[0] = 0xfe;
        want6[1] = 0x80;
        want6[15] = 1;
        assert_eq!(parse_ipv6_ex(t("fe80::1")), Some((want6, 0, 0)));
        assert_eq!(parse_ipv6_ex(t("fe80::1%7")), Some((want6, 7, 0)));
        assert_eq!(
            parse_ipv6_ex(t("[fe80::1%7]:443")),
            Some((want6, 7, 443u16.to_be()))
        );
        assert_eq!(
            parse_ipv6_ex(t("[::1]:53")),
            Some((
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                0,
                53u16.to_be()
            ))
        );
        assert!(parse_ipv6_ex(t("[fe80::1")).is_none());
        assert!(parse_ipv6_ex(t("fe80::1%")).is_none());
        assert!(parse_ipv6_ex(t("")).is_none());
        assert!(parse_ipv6_ex(t("[::1]junk")).is_none());
        assert!(parse_ipv6_ex(t("fe80::1/64")).is_none());
        assert!(parse_ipv4_ex(t("10.0.2.15:"), true).is_none());
        assert_eq!(
            parse_ipv4_ex(t("10.0.2.15:0x1f90"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert!(parse_ipv4_ex(t("10.0.2.15:80a"), true).is_none());
    }

    #[test]
    fn ipv4_ipv6_and_altitude_edge_cases() {
        // IPv4: empty, trailing dot, uppercase hex, bad octal digit, overflow, 3-part, 2/3/4-part range errors.
        assert!(parse_ipv4(t(""), true).is_err());
        assert!(parse_ipv4(t("1.2.3.4."), true).is_err());
        assert_eq!(
            parse_ipv4(t("0xAB.0.0.1"), false),
            Ok(([0xAB, 0, 0, 1], 10))
        );
        assert!(parse_ipv4(t("08.0.0.1"), false).is_err());
        assert!(parse_ipv4(t("4294967296"), false).is_err());
        assert!(parse_ipv4(t("0x"), false).is_err());
        assert!(parse_ipv4(t("256.1"), false).is_err());
        assert!(parse_ipv4(t("1.16777216"), false).is_err());
        assert_eq!(parse_ipv4(t("10.1.258"), false), Ok(([10, 1, 1, 2], 8)));
        assert!(parse_ipv4(t("10.1.70000"), false).is_err());
        assert!(parse_ipv4(t("256.0.0.1"), true).is_err());

        // IPv6: leading single colon, full embedded IPv4 (no ::), uppercase hex,
        // :: followed by non-hex, bad group, >4 hex digits, 8 groups + ':',
        // trailing single ':', wrong group count.
        assert_eq!(parse_ipv6(t(":1::2")), Err(Some(0)));
        assert_eq!(
            parse_ipv6(t("0:0:0:0:0:ffff:10.0.2.15")),
            Ok(([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 2, 15], 24))
        );
        assert_eq!(
            parse_ipv6(t("FE80::ABCD")),
            Ok((
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd],
                10
            ))
        );
        assert_eq!(parse_ipv6(t("::/64")), Ok(([0; 16], 2)));
        assert!(parse_ipv6(t("1:g")).is_err());
        assert!(parse_ipv6(t("12345::1")).is_err());
        assert!(parse_ipv6(t("1:2:")).is_err());
        assert!(parse_ipv6(t("1:2:3")).is_err());
        // 8 full groups stop at trailing ':'.
        let full = "1:2:3:4:5:6:7:8:9";
        let (addr, used) = parse_ipv6(t(full)).unwrap();
        assert_eq!(used, 15);
        assert_eq!(addr[15], 8);
        let (addr2, used2) = parse_ipv6(t("1:2:3:4:5:6:7:8/64")).unwrap();
        assert_eq!(used2, 15);
        assert_eq!(addr2, addr);

        // Altitudes with equal integer length but different digits.
        assert_eq!(
            compare_altitudes("310000".encode_utf16(), "320000".encode_utf16()),
            -1
        );
        assert_eq!(
            compare_altitudes("320000".encode_utf16(), "310000".encode_utf16()),
            1
        );
    }
}
