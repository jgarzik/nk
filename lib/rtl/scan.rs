//! Pure, total `sscanf_s` parser over byte slices.
//!
//! Input and format strings may be arbitrary/corrupted bytes; every access is
//! bounds-checked and all arithmetic is checked or saturating so scanning never
//! panics.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use crate::lib::rtl::crt::isspace;

/// One value parsed by [`scan_s`] to be written to the caller's output argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanWrite<'a> {
    Int { bits: u8, value: u64 },
    Bytes(&'a [u8]),
    Chars(&'a [u8]),
}

/// Secure `sscanf_s` parser over byte slices `input` and `format`.
///
/// For each assigned conversion, `emit` receives the scanned value (and, for
/// `%s`/`%c`, inspects/writes into the caller's `(ptr, buf_size)` pair); it
/// returns `false` on buffer overflow or invalid output pointer so scanning
/// halts immediately. Returns the number of successfully assigned fields, or
/// `-1` (`EOF`) when input ends before any assignment or matching failure.
pub fn scan_s(input: &[u8], format: &[u8], mut emit: impl FnMut(ScanWrite<'_>) -> bool) -> i32 {
    scan_s_inner(input, format, &mut emit)
}

fn scan_s_inner(input: &[u8], format: &[u8], emit: &mut dyn FnMut(ScanWrite<'_>) -> bool) -> i32 {
    let mut ip = 0usize;
    let mut fp = 0usize;
    let mut assigned = 0i32;

    while let Some(&f) = format.get(fp) {
        if isspace(i32::from(f)) != 0 {
            fp = fp.saturating_add(1);
            while let Some(&b) = input.get(ip) {
                if isspace(i32::from(b)) == 0 {
                    break;
                }
                ip = ip.saturating_add(1);
            }
            continue;
        }
        if f != b'%' {
            let Some(&b) = input.get(ip) else {
                return if assigned == 0 { -1 } else { assigned };
            };
            if b != f {
                return assigned;
            }
            ip = ip.saturating_add(1);
            fp = fp.saturating_add(1);
            continue;
        }
        fp = fp.saturating_add(1);
        let Some(&next_f) = format.get(fp) else {
            return assigned;
        };
        if next_f == b'%' {
            let Some(&b) = input.get(ip) else {
                return if assigned == 0 { -1 } else { assigned };
            };
            if b != b'%' {
                return assigned;
            }
            ip = ip.saturating_add(1);
            fp = fp.saturating_add(1);
            continue;
        }
        let suppress = if next_f == b'*' {
            fp = fp.saturating_add(1);
            true
        } else {
            false
        };
        let mut width: Option<usize> = None;
        while let Some(&b) = format.get(fp) {
            if !b.is_ascii_digit() {
                break;
            }
            let d = usize::from(b.saturating_sub(b'0'));
            width = Some(width.unwrap_or(0).saturating_mul(10).saturating_add(d));
            fp = fp.saturating_add(1);
        }
        let mut bits: u8 = 32;
        if let Some(&len_ch) = format.get(fp) {
            if len_ch == b'h' {
                fp = fp.saturating_add(1);
                if format.get(fp) == Some(&b'h') {
                    fp = fp.saturating_add(1);
                    bits = 8;
                } else {
                    bits = 16;
                }
            } else if len_ch == b'l' {
                fp = fp.saturating_add(1);
                if format.get(fp) == Some(&b'l') {
                    fp = fp.saturating_add(1);
                    bits = 64;
                } else {
                    // Windows LLP64: `long` is 32 bits.
                    bits = 32;
                }
            } else if len_ch == b'I' {
                let tail = fp.checked_add(3).and_then(|end| format.get(fp..end));
                if tail == Some(b"I64") {
                    fp = fp.saturating_add(3);
                    bits = 64;
                } else if tail == Some(b"I32") {
                    fp = fp.saturating_add(3);
                    bits = 32;
                }
            } else if matches!(len_ch, b'z' | b'j' | b't') {
                fp = fp.saturating_add(1);
                bits = 64;
            }
        }
        let Some(&spec) = format.get(fp) else {
            return assigned;
        };
        fp = fp.saturating_add(1);
        match spec {
            b'n' => {
                if !suppress
                    && !emit(ScanWrite::Int {
                        bits,
                        value: ip as u64,
                    })
                {
                    return assigned;
                }
            }
            b'c' => {
                let count = width.unwrap_or(1);
                if count == 0 {
                    return assigned;
                }
                let Some(slice) = input.get(ip..).and_then(|tail| tail.get(..count)) else {
                    return if assigned == 0 && ip >= input.len() {
                        -1
                    } else {
                        assigned
                    };
                };
                ip = ip.saturating_add(count);
                if !suppress {
                    if !emit(ScanWrite::Chars(slice)) {
                        return assigned;
                    }
                    assigned = assigned.saturating_add(1);
                }
            }
            b's' => {
                while let Some(&b) = input.get(ip) {
                    if isspace(i32::from(b)) == 0 {
                        break;
                    }
                    ip = ip.saturating_add(1);
                }
                if ip >= input.len() {
                    return if assigned == 0 { -1 } else { assigned };
                }
                let start = ip;
                let max_end =
                    width.map_or(input.len(), |w| input.len().min(start.saturating_add(w)));
                while ip < max_end
                    && let Some(&b) = input.get(ip)
                    && isspace(i32::from(b)) == 0
                {
                    ip = ip.saturating_add(1);
                }
                if !suppress {
                    let slice = input.get(start..ip).unwrap_or(&[]);
                    if !emit(ScanWrite::Bytes(slice)) {
                        return assigned;
                    }
                    assigned = assigned.saturating_add(1);
                }
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                while let Some(&b) = input.get(ip) {
                    if isspace(i32::from(b)) == 0 {
                        break;
                    }
                    ip = ip.saturating_add(1);
                }
                if ip >= input.len() {
                    return if assigned == 0 { -1 } else { assigned };
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ip.saturating_add(w)));
                let mut cur = ip;
                let mut neg = false;
                if cur < max_end
                    && let Some(&sign) = input.get(cur)
                    && (sign == b'-' || sign == b'+')
                {
                    neg = sign == b'-';
                    cur = cur.saturating_add(1);
                }
                let has_hex_prefix = |pos: usize| -> bool {
                    pos.checked_add(1).is_some_and(|next| {
                        next < max_end
                            && input.get(pos) == Some(&b'0')
                            && input
                                .get(next)
                                .is_some_and(|b| b.eq_ignore_ascii_case(&b'x'))
                    })
                };
                let base: u32 = match spec {
                    b'd' | b'u' => 10,
                    b'o' => 8,
                    b'x' | b'X' | b'p' => {
                        if has_hex_prefix(cur) {
                            cur = cur.saturating_add(2);
                        }
                        16
                    }
                    _ => {
                        if has_hex_prefix(cur) {
                            cur = cur.saturating_add(2);
                            16
                        } else if cur < max_end && input.get(cur) == Some(&b'0') {
                            8
                        } else {
                            10
                        }
                    }
                };
                let digits_start = cur;
                let mut value = 0u64;
                while cur < max_end
                    && let Some(&b) = input.get(cur)
                    && let Some(d) = char::from(b).to_digit(base)
                {
                    value = value
                        .wrapping_mul(u64::from(base))
                        .wrapping_add(u64::from(d));
                    cur = cur.saturating_add(1);
                }
                if cur == digits_start {
                    return assigned;
                }
                ip = cur;
                if neg {
                    value = value.wrapping_neg();
                }
                let out_bits = if spec == b'p' { 64 } else { bits };
                if !suppress {
                    if !emit(ScanWrite::Int {
                        bits: out_bits,
                        value,
                    }) {
                        return assigned;
                    }
                    assigned = assigned.saturating_add(1);
                }
            }
            _ => return assigned,
        }
    }
    assigned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totality_truncation_corruption_and_prng_splice_sweep() {
        let pairs: &[(&[u8], &[u8])] = &[
            (b"42 -7 0xDEAD 077 hello AB", b"%d %i %x %o %5s %2c%n"),
            (
                b"18446744073709551615 0Xff % 12345",
                b"%I64u %llx %% %*d %I32d",
            ),
            (
                b"-0x10 +010 99999999999999999999",
                b"%i %i %99999999999999999999llu",
            ),
        ];
        // Truncation sweep on both input and format.
        for &(inp, fmt) in pairs {
            for ilen in 0..=inp.len() {
                for flen in 0..=fmt.len() {
                    let _ = scan_s(&inp[..ilen], &fmt[..flen], |_| true);
                }
            }
        }
        // Single-byte corruption sweep.
        let interesting = [
            0u8, b'%', b'*', b' ', b'-', b'+', b'0', b'x', b'I', b's', b'c', b'n', 0xFF,
        ];
        for &(inp, fmt) in pairs {
            for pos in 0..fmt.len() {
                for &b in &interesting {
                    let mut mfmt = fmt.to_vec();
                    mfmt[pos] = b;
                    let _ = scan_s(inp, &mfmt, |_| true);
                }
            }
            for pos in 0..inp.len() {
                for &b in &interesting {
                    let mut minp = inp.to_vec();
                    minp[pos] = b;
                    let _ = scan_s(&minp, fmt, |_| true);
                }
            }
        }
        // Seeded PRNG splice sweep.
        let mut rng = 0x5CA9_5EED_u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let fmt_alpha = b"%* 019hlI6432zjtncsdixXoup\x00\xff";
        let inp_alpha = b" \t\n+-0129xXafAF%abc\x00\xff";
        for _ in 0..1024 {
            let fl = (next_u64() as usize) % 32;
            let il = (next_u64() as usize) % 48;
            let fmt: Vec<u8> = (0..fl)
                .map(|_| fmt_alpha[(next_u64() as usize) % fmt_alpha.len()])
                .collect();
            let inp: Vec<u8> = (0..il)
                .map(|_| inp_alpha[(next_u64() as usize) % inp_alpha.len()])
                .collect();
            let fail_after = (next_u64() as usize) % 6;
            let mut count = 0usize;
            let _ = scan_s(&inp, &fmt, |_| {
                count += 1;
                count <= fail_after
            });
        }
    }

    fn accept(_: ScanWrite<'_>) -> bool {
        true
    }

    fn reject(_: ScanWrite<'_>) -> bool {
        false
    }

    #[test]
    fn length_modifiers_pointer_and_failure_branches() {
        let mut vals = Vec::new();
        let n = scan_s(
            b"7 -8 9 10 11 12 0x1234",
            b"%hhd %hd %ld %zd %jd %td %p",
            |w| {
                if let ScanWrite::Int { bits, value } = w {
                    vals.push((bits, value));
                }
                true
            },
        );
        assert_eq!(n, 7);
        assert_eq!(
            vals,
            vec![
                (8, 7),
                (16, (-8i64) as u64),
                (32, 9),
                (64, 10),
                (64, 11),
                (64, 12),
                (64, 0x1234),
            ]
        );

        // Literal / `%%` EOF and mismatch paths.
        assert_eq!(scan_s(b"", b"x", accept), -1);
        assert_eq!(scan_s(b"1", b"%dx", accept), 1);
        assert_eq!(scan_s(b"", b"%%", accept), -1);
        assert_eq!(scan_s(b"1", b"%d%%", accept), 1);
        assert_eq!(scan_s(b"a", b"%%", accept), 0);

        // `%c` width 0, EOF, and emit failure.
        assert_eq!(scan_s(b"ab", b"%0c", accept), 0);
        assert_eq!(scan_s(b"", b"%c", accept), -1);
        assert_eq!(scan_s(b"ab", b"%2c", reject), 0);

        // `%s` whitespace skipping, `%n`, and `%d` emit failure and EOF after prior assignment.
        assert_eq!(scan_s(b"123   abc", b"%d%s", accept), 2);
        assert_eq!(scan_s(b"123 ", b"%d %s", accept), 1);
        assert_eq!(scan_s(b"hi", b"%s", reject), 0);
        assert_eq!(scan_s(b"hi", b"hi%n", reject), 0);
        assert_eq!(scan_s(b"123", b"%d", reject), 0);
        assert_eq!(scan_s(b"123 ", b"%d %d", accept), 1);
    }
}
