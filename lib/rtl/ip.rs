//! IPv4 and IPv6 text formatting and parsing (`RtlIpv4*`, `RtlIpv6*`), plus
//! filter-altitude comparison (`RtlCompareAltitudes`) and x65599 string hash
//! (`RtlHashUnicodeString`).

/// Maximum UTF-16 units (excluding NUL) produced by `RtlIpv4AddressToStringExW`:
/// `255.255.255.255:65535` = 21 characters.
pub const IPV4_TEXT_MAX: usize = 22;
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

/// Parse an IPv4 address from UTF-16 text.
/// Returns `Ok((addr, consumed_units))` or `Err(stopped_at_units)`.
///
/// With `strict == true`, requires 4 decimal octets (`0..=255`, no leading
/// zeros except `"0"`). With `strict == false`, accepts 1–4 parts in decimal,
/// octal (`0...`), or hex (`0x...`) per `RtlIpv4StringToAddressW`.
pub fn parse_ipv4(units: &[u16], strict: bool) -> Result<([u8; 4], usize), usize> {
    let mut parts = [0u64; 4];
    let mut count = 0usize;
    let mut i = 0usize;
    loop {
        if count == 4 || i >= units.len() {
            return Err(i);
        }
        let start = i;
        let base: u64;
        if !strict && units[i] == u16::from(b'0') {
            if i + 1 < units.len()
                && (units[i + 1] == u16::from(b'x') || units[i + 1] == u16::from(b'X'))
            {
                base = 16;
                i += 2;
            } else {
                base = 8;
            }
        } else {
            base = 10;
        }
        let digit_start = i;
        let mut val = 0u64;
        while i < units.len() {
            let d = match units[i] {
                c if (u16::from(b'0')..=u16::from(b'9')).contains(&c) => {
                    u64::from(c - u16::from(b'0'))
                }
                c if base == 16 && (u16::from(b'a')..=u16::from(b'f')).contains(&c) => {
                    u64::from(c - u16::from(b'a') + 10)
                }
                c if base == 16 && (u16::from(b'A')..=u16::from(b'F')).contains(&c) => {
                    u64::from(c - u16::from(b'A') + 10)
                }
                _ => break,
            };
            if d >= base {
                return Err(i);
            }
            val = val.saturating_mul(base).saturating_add(d);
            if val > u64::from(u32::MAX) {
                return Err(i);
            }
            i += 1;
        }
        if i == digit_start {
            return Err(start);
        }
        if strict && i - start > 1 && units[start] == u16::from(b'0') {
            return Err(start);
        }
        parts[count] = val;
        count += 1;
        if i < units.len() && units[i] == u16::from(b'.') {
            i += 1;
            continue;
        }
        break;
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

/// Format an IPv6 address (RFC 5952 canonical zero compression + IPv4-mapped
/// form) with optional `scope_id` (`%scope`) and network-byte-order `port`
/// (`[addr]:port`). Returns `(buf, len)` without NUL terminator.
pub fn format_ipv6(addr: [u8; 16], scope_id: u32, port_be: u16) -> ([u16; IPV6_TEXT_MAX], usize) {
    let mut words = [0u16; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]]);
    }
    // IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`, non-zero
    // and excluding `::` and `::1`).
    let ipv4_tail = words[0..5] == [0; 5]
        && (words[5] == 0xFFFF
            || (words[5] == 0 && (words[6] != 0 || (words[7] != 0 && words[7] != 1))));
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

/// Parse an IPv6 address from UTF-16 text (including `::` compression and
/// embedded IPv4 tail). Returns `Ok((addr, consumed_units))` or
/// `Err(stopped_at_units)`.
pub fn parse_ipv6(units: &[u16]) -> Result<([u8; 16], usize), usize> {
    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    let mut saw_double = false;
    let mut i = 0usize;

    if units.len() >= 2 && units[0] == u16::from(b':') && units[1] == u16::from(b':') {
        saw_double = true;
        i = 2;
    } else if units.first() == Some(&u16::from(b':')) {
        return Err(0);
    }

    while i < units.len() {
        let total = head_len + tail_len;
        if total == 8 {
            break;
        }
        // Try embedded IPv4 tail when a '.' appears before the next ':' or end.
        let group_start = i;
        let mut scan = i;
        let mut saw_dot = false;
        while scan < units.len() {
            let c = units[scan];
            if c == u16::from(b'.') {
                saw_dot = true;
                break;
            }
            if !(u16::from(b'0')..=u16::from(b'9')).contains(&c) {
                break;
            }
            scan += 1;
        }
        if saw_dot && total <= 6 {
            let (v4, used) =
                parse_ipv4(&units[group_start..], true).map_err(|e| group_start + e)?;
            let w0 = u16::from_be_bytes([v4[0], v4[1]]);
            let w1 = u16::from_be_bytes([v4[2], v4[3]]);
            if saw_double {
                tail[tail_len] = w0;
                tail[tail_len + 1] = w1;
                tail_len += 2;
            } else {
                head[head_len] = w0;
                head[head_len + 1] = w1;
                head_len += 2;
            }
            i = group_start + used;
            break;
        }

        let mut val = 0u32;
        let mut digits = 0usize;
        while i < units.len() && digits < 4 {
            let d = match units[i] {
                c if (u16::from(b'0')..=u16::from(b'9')).contains(&c) => {
                    u32::from(c - u16::from(b'0'))
                }
                c if (u16::from(b'a')..=u16::from(b'f')).contains(&c) => {
                    u32::from(c - u16::from(b'a') + 10)
                }
                c if (u16::from(b'A')..=u16::from(b'F')).contains(&c) => {
                    u32::from(c - u16::from(b'A') + 10)
                }
                _ => break,
            };
            val = (val << 4) | d;
            digits += 1;
            i += 1;
        }
        if digits == 0 {
            if saw_double && tail_len == 0 {
                // `::` followed by terminator or non-hex char.
                break;
            }
            return Err(i);
        }
        // Reject > 4 hex digits in one group.
        if i < units.len()
            && matches!(
                units[i],
                c if (u16::from(b'0')..=u16::from(b'9')).contains(&c)
                    || (u16::from(b'a')..=u16::from(b'f')).contains(&c)
                    || (u16::from(b'A')..=u16::from(b'F')).contains(&c)
            )
        {
            return Err(i);
        }

        if saw_double {
            tail[tail_len] = val as u16;
            tail_len += 1;
        } else {
            head[head_len] = val as u16;
            head_len += 1;
        }

        if i < units.len() && units[i] == u16::from(b':') {
            if i + 1 < units.len() && units[i + 1] == u16::from(b':') {
                if saw_double {
                    return Err(i);
                }
                saw_double = true;
                i += 2;
            } else {
                // Single ':' must be followed by another group (unless already 8).
                if head_len + tail_len == 8 {
                    break;
                }
                i += 1;
                if i >= units.len() {
                    return Err(i);
                }
            }
        } else {
            break;
        }
    }

    let total = head_len + tail_len;
    if (!saw_double && total != 8) || (saw_double && total > 7) {
        return Err(i);
    }
    let mut words = [0u16; 8];
    words[..head_len].copy_from_slice(&head[..head_len]);
    words[8 - tail_len..].copy_from_slice(&tail[..tail_len]);
    let mut out = [0u8; 16];
    for (idx, w) in words.iter().enumerate() {
        let b = w.to_be_bytes();
        out[idx * 2] = b[0];
        out[idx * 2 + 1] = b[1];
    }
    Ok((out, i))
}

/// Parse an unsigned 16-bit port number (decimal or `0x` hex) into big-endian
/// network byte order, matching Windows `RtlIpv{4,6}StringToAddressExW`.
fn parse_port_be(units: &[u16]) -> Option<u16> {
    if units.is_empty() {
        return None;
    }
    let (radix, digits) = if units.len() > 2
        && units[0] == u16::from(b'0')
        && (units[1] == u16::from(b'x') || units[1] == u16::from(b'X'))
    {
        (16u32, &units[2..])
    } else {
        (10u32, units)
    };
    if digits.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &u in digits {
        let d = match u {
            0x30..=0x39 => u32::from(u - 0x30),
            0x41..=0x46 if radix == 16 => u32::from(u - 0x41 + 10),
            0x61..=0x66 if radix == 16 => u32::from(u - 0x61 + 10),
            _ => return None,
        };
        val = val.checked_mul(radix)?.checked_add(d)?;
        if val > u32::from(u16::MAX) {
            return None;
        }
    }
    Some((val as u16).to_be())
}

/// `RtlIpv4StringToAddressExW`: parse `a.b.c.d[:port]` into `(addr, port_be)`.
pub fn parse_ipv4_ex(units: &[u16], strict: bool) -> Option<([u8; 4], u16)> {
    let (addr, used) = parse_ipv4(units, strict).ok()?;
    if used == units.len() {
        return Some((addr, 0));
    }
    if units[used] == u16::from(b':') {
        let port = parse_port_be(&units[used + 1..])?;
        Some((addr, port))
    } else {
        None
    }
}

/// `RtlIpv6StringToAddressExW`: parse `addr[%scope]` or `[addr[%scope]][:port]`
/// into `(addr, scope_id, port_be)`.
pub fn parse_ipv6_ex(units: &[u16]) -> Option<([u8; 16], u32, u16)> {
    if units.is_empty() {
        return None;
    }
    let bracketed = units[0] == u16::from(b'[');
    let inner = if bracketed { &units[1..] } else { units };
    let (addr, mut pos) = parse_ipv6(inner).ok()?;
    let mut scope_id = 0u32;
    if pos < inner.len() && inner[pos] == u16::from(b'%') {
        pos += 1;
        let start = pos;
        while pos < inner.len() && (0x30..=0x39).contains(&inner[pos]) {
            let d = u32::from(inner[pos] - 0x30);
            scope_id = scope_id.checked_mul(10)?.checked_add(d)?;
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    let mut port = 0u16;
    if bracketed {
        if pos >= inner.len() || inner[pos] != u16::from(b']') {
            return None;
        }
        pos += 1;
        if pos < inner.len() {
            if inner[pos] != u16::from(b':') {
                return None;
            }
            port = parse_port_be(&inner[pos + 1..])?;
        }
    } else if pos != inner.len() {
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
            crate::upcase_char(unit)
        } else {
            unit
        };
        hash = hash.wrapping_mul(65599).wrapping_add(u32::from(ch));
    }
    hash
}

/// `RtlCompareAltitudes`: compare two numeric minifilter altitude strings
/// (`integer[.fraction]`). Returns -1, 0, or 1.
pub fn compare_altitudes(a: &[u16], b: &[u16]) -> i32 {
    fn split(s: &[u16]) -> (&[u16], &[u16]) {
        match s.iter().position(|&c| c == u16::from(b'.')) {
            Some(dot) => (&s[..dot], &s[dot + 1..]),
            None => (s, &[]),
        }
    }
    fn strip_leading_zeros(s: &[u16]) -> &[u16] {
        let first = s
            .iter()
            .position(|&c| c != u16::from(b'0'))
            .unwrap_or(s.len());
        &s[first..]
    }
    let (ai, af) = split(a);
    let (bi, bf) = split(b);
    let (ai, bi) = (strip_leading_zeros(ai), strip_leading_zeros(bi));
    if ai.len() != bi.len() {
        return if ai.len() < bi.len() { -1 } else { 1 };
    }
    for (&x, &y) in ai.iter().zip(bi.iter()) {
        if x != y {
            return if x < y { -1 } else { 1 };
        }
    }
    let max_frac = af.len().max(bf.len());
    for idx in 0..max_frac {
        let x = af.get(idx).copied().unwrap_or(u16::from(b'0'));
        let y = bf.get(idx).copied().unwrap_or(u16::from(b'0'));
        if x != y {
            return if x < y { -1 } else { 1 };
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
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
            parse_ipv4(&w("192.168.1.42/24"), true),
            Ok(([192, 168, 1, 42], 12))
        );
        assert!(parse_ipv4(&w("010.0.0.1"), true).is_err());
        assert_eq!(parse_ipv4(&w("010.0.0.1"), false), Ok(([8, 0, 0, 1], 9)));
        assert_eq!(
            parse_ipv4(&w("0x7f000001"), false),
            Ok(([127, 0, 0, 1], 10))
        );
        assert!(parse_ipv4(&w("127.1"), true).is_err());
        assert_eq!(parse_ipv4(&w("127.1"), false), Ok(([127, 0, 0, 1], 5)));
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
            let (parsed, used) = parse_ipv6(&w(expected)).unwrap();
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
        assert_eq!(compare_altitudes(&w("320000"), &w("320000.00")), 0);
        assert_eq!(compare_altitudes(&w("040000"), &w("320000")), -1);
        assert_eq!(compare_altitudes(&w("320000.5"), &w("320000.49")), 1);
        assert_eq!(compare_altitudes(&w("1000000"), &w("999999")), 1);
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
            parse_ipv4_ex(&w("10.0.2.15"), true),
            Some(([10, 0, 2, 15], 0))
        );
        assert_eq!(
            parse_ipv4_ex(&w("10.0.2.15:8080"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert_eq!(
            parse_ipv4_ex(&w("10.0.2.15:0x1F90"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert!(parse_ipv4_ex(&w("10.0.2.15:99999"), true).is_none());
        assert!(parse_ipv4_ex(&w("10.0.2.15/24"), true).is_none());

        let mut want6 = [0u8; 16];
        want6[0] = 0xfe;
        want6[1] = 0x80;
        want6[15] = 1;
        assert_eq!(parse_ipv6_ex(&w("fe80::1")), Some((want6, 0, 0)));
        assert_eq!(parse_ipv6_ex(&w("fe80::1%7")), Some((want6, 7, 0)));
        assert_eq!(
            parse_ipv6_ex(&w("[fe80::1%7]:443")),
            Some((want6, 7, 443u16.to_be()))
        );
        assert_eq!(
            parse_ipv6_ex(&w("[::1]:53")),
            Some((
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                0,
                53u16.to_be()
            ))
        );
        assert!(parse_ipv6_ex(&w("[fe80::1")).is_none());
        assert!(parse_ipv6_ex(&w("fe80::1%")).is_none());
        assert!(parse_ipv6_ex(&w("")).is_none());
        assert!(parse_ipv6_ex(&w("[::1]junk")).is_none());
        assert!(parse_ipv6_ex(&w("fe80::1/64")).is_none());
        assert!(parse_ipv4_ex(&w("10.0.2.15:"), true).is_none());
        assert_eq!(
            parse_ipv4_ex(&w("10.0.2.15:0x1f90"), true),
            Some(([10, 0, 2, 15], 8080u16.to_be()))
        );
        assert!(parse_ipv4_ex(&w("10.0.2.15:80a"), true).is_none());
    }

    #[test]
    fn ipv4_ipv6_and_altitude_edge_cases() {
        // IPv4: empty, trailing dot, uppercase hex, bad octal digit, overflow, 3-part, 2/3/4-part range errors.
        assert!(parse_ipv4(&w(""), true).is_err());
        assert!(parse_ipv4(&w("1.2.3.4."), true).is_err());
        assert_eq!(
            parse_ipv4(&w("0xAB.0.0.1"), false),
            Ok(([0xAB, 0, 0, 1], 10))
        );
        assert!(parse_ipv4(&w("08.0.0.1"), false).is_err());
        assert!(parse_ipv4(&w("4294967296"), false).is_err());
        assert!(parse_ipv4(&w("0x"), false).is_err());
        assert!(parse_ipv4(&w("256.1"), false).is_err());
        assert!(parse_ipv4(&w("1.16777216"), false).is_err());
        assert_eq!(parse_ipv4(&w("10.1.258"), false), Ok(([10, 1, 1, 2], 8)));
        assert!(parse_ipv4(&w("10.1.70000"), false).is_err());
        assert!(parse_ipv4(&w("256.0.0.1"), true).is_err());

        // IPv6: leading single colon, full embedded IPv4 (no ::), uppercase hex,
        // :: followed by non-hex, bad group, >4 hex digits, double ::, 8 groups + ':',
        // trailing single ':', wrong group count.
        assert_eq!(parse_ipv6(&w(":1::2")), Err(0));
        assert_eq!(
            parse_ipv6(&w("0:0:0:0:0:ffff:10.0.2.15")),
            Ok(([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 2, 15], 24))
        );
        assert_eq!(
            parse_ipv6(&w("FE80::ABCD")),
            Ok((
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd],
                10
            ))
        );
        assert_eq!(parse_ipv6(&w("::/64")), Ok(([0; 16], 2)));
        assert!(parse_ipv6(&w("1:g")).is_err());
        assert!(parse_ipv6(&w("12345::1")).is_err());
        assert!(parse_ipv6(&w("1::2::3")).is_err());
        assert!(parse_ipv6(&w("1:2:")).is_err());
        assert!(parse_ipv6(&w("1:2:3")).is_err());
        assert!(parse_ipv6(&w("1:2:3:4:5:6:7::8")).is_err());
        // 8 full groups stop at trailing ':'.
        let full = "1:2:3:4:5:6:7:8:9";
        let (addr, used) = parse_ipv6(&w(full)).unwrap();
        assert_eq!(used, 15);
        assert_eq!(addr[15], 8);
        let (addr2, used2) = parse_ipv6(&w("1:2:3:4:5:6:7:8/64")).unwrap();
        assert_eq!(used2, 15);
        assert_eq!(addr2, addr);

        // Altitudes with equal integer length but different digits.
        assert_eq!(compare_altitudes(&w("310000"), &w("320000")), -1);
        assert_eq!(compare_altitudes(&w("320000"), &w("310000")), 1);
    }
}
