//! Formatted output, as the C runtime in the Windows kernel does it:
//! the engine behind `DbgPrint`, `_snwprintf` and their kin.
//!
//! A format is `%[flags][width][.precision][size]type`. The engine is
//! given the format's characters, a source of arguments, and a sink for
//! the characters produced; it reads nothing itself, so strings an
//! argument points to are fetched through the argument source.
//!
//! Supported, because drivers use them:
//!
//! - flags `-` `+` space `#` `0`; width and precision as digits or `*`;
//! - sizes `h` `hh` `l` `ll` `w` `I` `I32` `I64`;
//! - `d` `i` `u` `x` `X` `o` (32 bits unless the size says 64 or, with
//!   `h`, 16), `p` (a
//!   pointer: sixteen upper-case hex digits);
//! - `c` `C`, `s` `S` (a string of the format's own width, or of the
//!   other; `hs`/`ws`/`ls` say which outright), `Z` (`ANSI_STRING`),
//!   `wZ` (`UNICODE_STRING`); `%%`.
//!
//! Floating point is not: the kernel's own does not format it either.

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

/// Upper bound on padding or numeric leading zeros emitted for one specifier,
/// preventing malformed formats (e.g. `%99999999999999999999d`) from hanging.
const MAX_PAD: usize = 65_536;

/// Where a format's arguments come from, and how what they point to is
/// read.
pub trait Arguments {
    /// Opaque handle for a string pointer read from the argument stream.
    /// Implementors whose backing reads raw memory keep the inner pointer
    /// private so callers cannot forge arbitrary addresses.
    type Str: Copy;

    /// The next argument, as the 64 bits it was passed in.
    fn next(&mut self) -> u64;
    /// Pop the next string-pointer argument; `None` if null.
    fn next_str(&mut self) -> Option<Self::Str>;
    /// Pop the next counted-string (`ANSI_STRING` or `UNICODE_STRING`) argument
    /// and return its buffer handle and character count, or `None` if either
    /// the descriptor pointer or its buffer pointer is null.
    fn next_counted(&mut self, wide: bool) -> Option<(Self::Str, usize)>;
    /// The characters of the NUL-terminated narrow string `s`,
    /// at most `limit` of them.
    fn narrow(&mut self, s: Self::Str, limit: usize, out: &mut dyn FnMut(u16));
    /// The same for a wide string.
    fn wide(&mut self, s: Self::Str, limit: usize, out: &mut dyn FnMut(u16));
}

/// Where produced characters go.
type Sink<'a> = &'a mut dyn FnMut(u16);

#[derive(Default, Clone, Copy)]
struct Spec {
    left: bool,
    plus: bool,
    space: bool,
    alternate: bool,
    zero: bool,
    width: usize,
    precision: Option<usize>,
    /// 64-bit integer; or a wide (`Some(true)`) or narrow string.
    long: bool,
    wide: Option<bool>,
}

/// Pad `body` (given as a way to emit it, and its length) to the width.
fn padded(spec: &Spec, len: usize, out: &mut dyn FnMut(u16), body: &mut dyn FnMut(Sink<'_>)) {
    let pad = spec.width.saturating_sub(len).min(MAX_PAD);
    if !spec.left {
        (0..pad).for_each(|_| out(u16::from(b' ')));
    }
    body(out);
    if spec.left {
        (0..pad).for_each(|_| out(u16::from(b' ')));
    }
}

/// A number: sign or prefix, zeros up to the precision (or the width,
/// with the `0` flag), then the digits.
fn number(
    spec: &Spec,
    value: u64,
    negative: bool,
    radix: u64,
    upper: bool,
    out: &mut dyn FnMut(u16),
) {
    let mut digits = [0u8; 22];
    let mut n = 0usize;
    let mut rest = value;
    while rest != 0 {
        let Some(rem) = rest.checked_rem(radix) else {
            break;
        };
        let d = rem as u8;
        let ch = match d {
            0..=9 => b'0'.wrapping_add(d),
            _ if upper => b'A'.wrapping_add(d.wrapping_sub(10)),
            _ => b'a'.wrapping_add(d.wrapping_sub(10)),
        };
        if let Some(slot) = digits.get_mut(n) {
            *slot = ch;
            n = n.saturating_add(1);
        }
        let Some(next) = rest.checked_div(radix) else {
            break;
        };
        rest = next;
    }
    // Zero prints as "0" unless the precision is zero.
    if n == 0 && spec.precision != Some(0) {
        digits = [b'0'; 22];
        n = 1;
    }
    let mut prefix = [0u8; 2];
    let mut p = 0usize;
    if negative {
        prefix = [b'-', 0];
        p = 1;
    } else if radix == 10 && spec.plus {
        prefix = [b'+', 0];
        p = 1;
    } else if radix == 10 && spec.space {
        prefix = [b' ', 0];
        p = 1;
    } else if spec.alternate && radix == 16 && value != 0 {
        prefix = [b'0', if upper { b'X' } else { b'x' }];
        p = 2;
    } else if spec.alternate && radix == 8 && value != 0 {
        prefix = [b'0', 0];
        p = 1;
    }
    let zeros = match spec.precision {
        Some(precision) => precision.saturating_sub(n),
        None if spec.zero && !spec.left => spec.width.saturating_sub(n.saturating_add(p)),
        None => 0,
    }
    .min(MAX_PAD);
    let total = p.saturating_add(zeros).saturating_add(n);
    padded(spec, total, out, &mut |out| {
        if let Some(pref) = prefix.get(..p) {
            pref.iter().for_each(|&c| out(u16::from(c)));
        }
        (0..zeros).for_each(|_| out(u16::from(b'0')));
        if let Some(digs) = digits.get(..n) {
            digs.iter().rev().for_each(|&c| out(u16::from(c)));
        }
    });
}

/// A string argument: counted first, so that it can be padded.
fn string<A: Arguments + ?Sized>(
    spec: &Spec,
    args: &mut A,
    text: Option<A::Str>,
    wide: bool,
    limit: usize,
    out: &mut dyn FnMut(u16),
) {
    let Some(text) = text else {
        let null = b"(null)";
        let shown = spec.precision.map_or(null.len(), |p| p.min(null.len()));
        return padded(spec, shown, out, &mut |out| {
            if let Some(slice) = null.get(..shown) {
                slice.iter().for_each(|&c| out(u16::from(c)));
            }
        });
    };
    let limit = spec.precision.map_or(limit, |p| p.min(limit));
    let mut len = 0usize;
    if wide {
        args.wide(text, limit, &mut |_| len = len.saturating_add(1));
    } else {
        args.narrow(text, limit, &mut |_| len = len.saturating_add(1));
    }
    padded(spec, len, out, &mut |out| {
        if wide {
            args.wide(text, limit, out);
        } else {
            args.narrow(text, limit, out);
        }
    });
}

/// A width or precision at `pending`: digits, or `*` for "the next
/// argument". None if there is neither.
fn count<A: Arguments + ?Sized>(
    pending: &mut Option<u16>,
    format: &mut dyn Iterator<Item = u16>,
    args: &mut A,
) -> Option<i64> {
    if *pending == Some(u16::from(b'*')) {
        *pending = format.next();
        return Some(i64::from(args.next() as i32));
    }
    let mut value = None;
    while let Some(d) = pending
        .and_then(|c| u8::try_from(c).ok())
        .filter(u8::is_ascii_digit)
    {
        value = Some(
            value
                .unwrap_or(0i64)
                .saturating_mul(10)
                .saturating_add(i64::from(d.saturating_sub(b'0'))),
        );
        *pending = format.next();
    }
    value
}

/// Write `format`, with its arguments substituted, to `out`.
/// `wide_format` says whether the format itself is a wide string, which
/// decides what a bare `%s` and `%c` mean.
pub fn format<A: Arguments + ?Sized>(
    format: &mut dyn Iterator<Item = u16>,
    wide_format: bool,
    args: &mut A,
    out: &mut dyn FnMut(u16),
) {
    let is = |c: Option<u16>, ch: u8| c == Some(u16::from(ch));
    let mut pending = format.next();
    while let Some(c) = pending {
        pending = format.next();
        if c != u16::from(b'%') {
            out(c);
            continue;
        }
        let mut spec = Spec::default();
        // Flags.
        loop {
            match pending.and_then(|c| u8::try_from(c).ok()) {
                Some(b'-') => spec.left = true,
                Some(b'+') => spec.plus = true,
                Some(b' ') => spec.space = true,
                Some(b'#') => spec.alternate = true,
                Some(b'0') => spec.zero = true,
                _ => break,
            }
            pending = format.next();
        }
        // Width and precision: digits, or `*` for "the next argument".
        if let Some(width) = count(&mut pending, format, args) {
            // A negative width from `*` means left-justify.
            spec.left |= width < 0;
            spec.width = width.unsigned_abs() as usize;
        }
        if is(pending, b'.') {
            pending = format.next();
            // A negative precision from `*` means none was given.
            spec.precision = usize::try_from(count(&mut pending, format, args).unwrap_or(0)).ok();
        }
        // Size.
        loop {
            match pending.and_then(|c| u8::try_from(c).ok()) {
                Some(b'h') => spec.wide = Some(false),
                Some(b'w') => spec.wide = Some(true),
                Some(b'l') => {
                    // `l` widens a string; `ll` a number.
                    if spec.wide == Some(true) {
                        spec.long = true;
                    }
                    spec.wide = Some(true);
                }
                Some(b'I') => {
                    // `I` alone is pointer-sized; `I32`/`I64` say.
                    spec.long = true;
                    pending = format.next();
                    if is(pending, b'6') || is(pending, b'3') {
                        spec.long = is(pending, b'6');
                        // The second digit, then on.
                        let _ = format.next();
                        pending = format.next();
                    }
                    continue;
                }
                _ => break,
            }
            pending = format.next();
        }
        let Some(kind) = pending.and_then(|c| u8::try_from(c).ok()) else {
            // A format that ends inside a specification: nothing more.
            return;
        };
        pending = format.next();
        match kind {
            b'%' => out(u16::from(b'%')),
            b'd' | b'i' => {
                let raw = args.next();
                // `h` marks a short, as it marks a narrow string.
                let value = if spec.long {
                    raw as i64
                } else if spec.wide == Some(false) {
                    i64::from(raw as i16)
                } else {
                    i64::from(raw as i32)
                };
                number(&spec, value.unsigned_abs(), value < 0, 10, false, out);
            }
            b'u' | b'x' | b'X' | b'o' => {
                let raw = args.next();
                let value = if spec.long {
                    raw
                } else if spec.wide == Some(false) {
                    u64::from(raw as u16)
                } else {
                    u64::from(raw as u32)
                };
                let radix = match kind {
                    b'u' => 10,
                    b'o' => 8,
                    _ => 16,
                };
                number(&spec, value, false, radix, kind == b'X', out);
            }
            b'p' => {
                let pointer = Spec {
                    precision: Some(16),
                    ..spec
                };
                number(&pointer, args.next(), false, 16, true, out);
            }
            b'c' | b'C' => {
                let c = args.next();
                // A narrow character is one byte; a wide one, sixteen bits.
                let wide = spec.wide.unwrap_or((kind == b'c') == wide_format);
                let c = if wide { c as u16 } else { u16::from(c as u8) };
                padded(&spec, 1, out, &mut |out| out(c));
            }
            b's' | b'S' => {
                let wide = spec.wide.unwrap_or((kind == b's') == wide_format);
                let text = args.next_str();
                string(&spec, args, text, wide, usize::MAX, out);
            }
            b'Z' => {
                let wide = spec.wide == Some(true);
                match args.next_counted(wide) {
                    None => string(&spec, args, None, wide, 0, out),
                    Some((buffer, len)) => string(&spec, args, Some(buffer), wide, len, out),
                }
            }
            // Not a type this engine knows: Windows prints the
            // character itself.
            other => out(u16::from(other)),
        }
    }
}

/// What `_snwprintf` and `_snprintf` return for `produced` characters
/// and a buffer of `count`: the number written when they fit (with a
/// terminator only if there is room for one), -1 when they do not.
pub const fn snprintf_result(produced: usize, count: usize) -> i32 {
    if produced > count {
        -1
    } else {
        produced as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arguments from a list; "addresses" are indices into string tables.
    struct Test<'a> {
        values: core::iter::Copied<core::slice::Iter<'a, u64>>,
        narrow: &'a [&'a str],
        wide: &'a [&'a str],
    }

    impl Arguments for Test<'_> {
        type Str = usize;

        fn next(&mut self) -> u64 {
            self.values
                .next()
                .expect("the format asks for an argument that was not passed")
        }
        fn next_str(&mut self) -> Option<usize> {
            let v = self.next();
            (v != 0).then_some(v as usize)
        }
        fn next_counted(&mut self, wide: bool) -> Option<(usize, usize)> {
            let addr = self.next_str()?;
            let table = if wide { self.wide } else { self.narrow };
            // Counted strings: the same tables, but only the first 3.
            Some((addr, table[addr - 1].len().min(3)))
        }
        fn narrow(&mut self, s: usize, limit: usize, out: &mut dyn FnMut(u16)) {
            self.narrow[s - 1]
                .bytes()
                .take(limit)
                .for_each(|b| out(u16::from(b)));
        }
        fn wide(&mut self, s: usize, limit: usize, out: &mut dyn FnMut(u16)) {
            self.wide[s - 1].encode_utf16().take(limit).for_each(out);
        }
    }

    const NARROW: &[&str] = &["hello", "a much longer narrow string"];
    const WIDE: &[&str] = &["wide", "CancelSamp"];

    fn run(wide_format: bool, fmt: &str, values: &[u64]) -> String {
        run_with(wide_format, fmt, values, NARROW, WIDE)
    }

    fn run_with(
        wide_format: bool,
        fmt: &str,
        values: &[u64],
        narrow: &[&str],
        wide: &[&str],
    ) -> String {
        let mut args = Test {
            values: values.iter().copied(),
            narrow,
            wide,
        };
        let mut out = Vec::new();
        format(&mut fmt.encode_utf16(), wide_format, &mut args, &mut |c| {
            out.push(c)
        });
        assert!(
            args.values.next().is_none(),
            "{fmt}: an argument was not used"
        );
        String::from_utf16(&out).unwrap()
    }

    fn narrow(fmt: &str, values: &[u64]) -> String {
        run(false, fmt, values)
    }

    #[test]
    fn plain_text_and_percent() {
        assert_eq!(narrow("", &[]), "");
        assert_eq!(narrow("no specifications", &[]), "no specifications");
        assert_eq!(narrow("100%% sure", &[]), "100% sure");
        assert_eq!(narrow("ends in %", &[]), "ends in ");
    }

    #[test]
    fn integers() {
        assert_eq!(narrow("%d %i", &[42, (-7i64) as u64]), "42 -7");
        // 32 bits unless told otherwise: the upper half is not looked at.
        assert_eq!(narrow("%d", &[0xFFFF_FFFF_0000_0005]), "5");
        assert_eq!(narrow("%d", &[0xFFFF_FFFF]), "-1");
        assert_eq!(narrow("%u", &[0xFFFF_FFFF]), "4294967295");
        assert_eq!(narrow("%x %X %o", &[0xBEEF, 0xBEEF, 8]), "beef BEEF 10");
        assert_eq!(narrow("%lu %lx", &[7, 0xAB]), "7 ab");
        assert_eq!(
            narrow("%I64d %I64u", &[(-5i64) as u64, u64::MAX]),
            "-5 18446744073709551615"
        );
        assert_eq!(
            narrow("%llx %Ix %I32x", &[1 << 40, 1 << 40, 1 << 40]),
            "10000000000 10000000000 0"
        );
        assert_eq!(narrow("%d", &[0]), "0");
        assert_eq!(narrow("[%.0d]", &[0]), "[]");
    }

    #[test]
    fn a_short_integer_is_sixteen_bits_of_its_argument() {
        // A short is promoted to an int on the way in; `h` takes it
        // back to the sixteen bits that were passed.
        assert_eq!(
            narrow("%hx %hu %ho", &[0xFFFF_FFFF, 0xFFFF_FFFF, 0x1_0008]),
            "ffff 65535 10"
        );
        assert_eq!(narrow("%hd %hi", &[0xFFFF_FFFF, 0x1_8000]), "-1 -32768");
        assert_eq!(narrow("%hd", &[0x1_0005]), "5");
        // It still marks a string or character as narrow.
        assert_eq!(run(true, "%hs%hc", &[1, 0x1241]), "helloA");
    }

    #[test]
    fn width_flags_and_precision() {
        assert_eq!(
            narrow("[%5d][%-5d][%05d]", &[42, 42, 42]),
            "[   42][42   ][00042]"
        );
        assert_eq!(
            narrow("[%+d][% d][%+d]", &[5, 5, (-5i64) as u64]),
            "[+5][ 5][-5]"
        );
        assert_eq!(narrow("[%05d]", &[(-42i64) as u64]), "[-0042]");
        assert_eq!(narrow("[%.3d][%8.3d]", &[7, 7]), "[007][     007]");
        assert_eq!(
            narrow("[%#x][%#X][%#o][%#x]", &[255, 255, 8, 0]),
            "[0xff][0XFF][010][0]"
        );
        assert_eq!(narrow("[%#06x]", &[255]), "[0x00ff]");
        assert_eq!(
            narrow("[%*d][%-*d][%.*d]", &[4, 7, 4, 7, 3, 7]),
            "[   7][7   ][007]"
        );
        // A negative width from an argument left-justifies.
        assert_eq!(narrow("[%*d]", &[(-4i64) as u64, 7]), "[7   ]");
        // Left-justified ignores the zero flag.
        assert_eq!(narrow("[%-05d]", &[42]), "[42   ]");
    }

    #[test]
    fn pointers_are_sixteen_upper_case_digits() {
        assert_eq!(
            narrow("DeviceObject %p\n", &[0xFFFF_F880_0013_8040]),
            "DeviceObject FFFFF88000138040\n"
        );
        assert_eq!(narrow("%p", &[0]), "0000000000000000");
    }

    #[test]
    fn the_guid_format_of_the_device_security_library() {
        let guid = "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}";
        let parts = [
            0x4D36_E96C,
            0xE325,
            0x11CE,
            0xBF,
            0xC1,
            0x08,
            0x00,
            0x2B,
            0xE1,
            0x03,
            0x18,
        ];
        assert_eq!(
            run(true, guid, &parts),
            "{4D36E96C-E325-11CE-BFC1-08002BE10318}"
        );
    }

    #[test]
    fn strings_follow_the_formats_width_unless_told() {
        // In a narrow format %s is narrow and %S wide...
        assert_eq!(
            narrow("%s/%S/%ws/%ls/%hs", &[1, 1, 2, 2, 1]),
            "hello/wide/CancelSamp/CancelSamp/hello"
        );
        // ...and in a wide one the other way round.
        assert_eq!(
            run(true, "%s/%S/%hs/%ws", &[1, 1, 1, 2]),
            "wide/hello/hello/CancelSamp"
        );
        assert_eq!(
            narrow("[%8s][%-8s][%.2s][%6.2s]", &[1, 1, 1, 1]),
            "[   hello][hello   ][he][    he]"
        );
        assert_eq!(
            narrow("[%s][%.3s][%8s]", &[0, 0, 0]),
            "[(null)][(nu][  (null)]"
        );
    }

    #[test]
    fn counted_strings() {
        // The test tables give a counted string a length of 3.
        assert_eq!(narrow("%Z|%wZ|%5wZ|", &[1, 2, 2]), "hel|Can|  Can|");
        assert_eq!(narrow("%wZ", &[0]), "(null)");
    }

    #[test]
    fn characters() {
        assert_eq!(
            narrow("%c%c%C", &[u64::from(b'o'), u64::from(b'k'), 0x263A]),
            "ok\u{263A}"
        );
        // A narrow character is one byte of the argument.
        assert_eq!(narrow("%c", &[0x1234_5641]), "A");
        assert_eq!(
            run(true, "%c%wc%hc", &[0x263A, 0x263A, 0x1241]),
            "\u{263A}\u{263A}A"
        );
        assert_eq!(narrow("[%3c][%-3c]", &[65, 65]), "[  A][A  ]");
    }

    #[test]
    fn what_is_not_a_specification_is_printed() {
        assert_eq!(narrow("%y %q", &[]), "y q");
    }

    /// Every format the conformance driver `nkc-rtl` passes to
    /// `_vsnwprintf`, with the text its source predicts of Windows.
    #[test]
    fn the_formats_of_the_conformance_driver() {
        // A string argument is its index, from 1, in these tables; a
        // counted string shows three characters of its entry.
        let narrow = ["narrow", "hs", "ansi", "n"];
        let wide = ["wide", "ws", "unicode", "abcdef", "right", "left", "xyz"];
        let minus = |n: i64| n as u64;
        for (fmt, values, expected) in [
            ("%s|%S|%ws|%hs", &[1, 1, 2, 2][..], "wide|narrow|ws|hs"),
            ("%wZ|%Z", &[3, 3], "uni|ans"),
            (
                "%d|%i|%u|%x|%X|%o|%x",
                &[minus(-5), 7, 4_000_000_000, 0xBEEF, 0xBEEF, 8, minus(-1)],
                "-5|7|4000000000|beef|BEEF|10|ffffffff",
            ),
            (
                "%5d|%-5d|%05d|%+d|% d",
                &[42, 42, 42, 42, 42],
                "   42|42   |00042|+42| 42",
            ),
            (
                "%8x|%08X|%#x|%#X",
                &[0xAB, 0xAB, 0xAB, 0xAB],
                "      ab|000000AB|0xab|0XAB",
            ),
            ("%.5d|%8.3d|%.0d", &[42, 42, 0], "00042|     042|"),
            ("%p", &[0x1234_ABCD], "000000001234ABCD"),
            (
                "%I64d|%I64u|%I64x",
                &[u64::MAX, u64::MAX, 0x0123_4567_89AB_CDEF],
                "-1|18446744073709551615|123456789abcdef",
            ),
            (
                "%llx|%Ix|%I32d",
                &[0x0123_4567_89AB_CDEF, 0xAB_CDEF_0123, 77],
                "123456789abcdef|abcdef0123|77",
            ),
            (
                "%ld|%lu|%lx|%hd|%hu",
                &[
                    minus(-100_000),
                    3_000_000_000,
                    0xDEAD_BEEF,
                    0xFFFF_FFFE,
                    0x1_FFFF,
                ],
                "-100000|3000000000|deadbeef|-2|65535",
            ),
            (
                "%.3s|%10s|%-10s|%.*s|%*d",
                &[4, 5, 6, 2, 7, 4, 7],
                "abc|     right|left      |xy|   7",
            ),
            ("%c|%C|%wc|%hc|%%", &[0x77, 0x6E, 0x57, 0x68], "w|n|W|h|%"),
            ("%s|%wZ", &[0, 0], "(null)|(null)"),
            ("", &[], ""),
        ] {
            assert_eq!(
                run_with(true, fmt, values, &narrow, &wide),
                expected,
                "{fmt}"
            );
        }
    }

    #[test]
    fn the_bounded_forms_report_what_fits() {
        assert_eq!(snprintf_result(5, 10), 5);
        assert_eq!(
            snprintf_result(10, 10),
            10,
            "fits exactly, with no room for a terminator"
        );
        assert_eq!(snprintf_result(11, 10), -1);
        assert_eq!(snprintf_result(0, 0), 0);
    }

    #[test]
    fn huge_width_and_precision_do_not_overflow_or_panic() {
        struct InfiniteArgs(u64);
        impl Arguments for InfiniteArgs {
            type Str = usize;
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(1);
                self.0
            }
            fn next_str(&mut self) -> Option<usize> {
                let v = self.next();
                (v % 3 != 0).then_some((v % 2) as usize + 1)
            }
            fn next_counted(&mut self, _: bool) -> Option<(usize, usize)> {
                Some((1, 4))
            }
            fn narrow(&mut self, _: usize, limit: usize, out: &mut dyn FnMut(u16)) {
                b"abcd".iter().take(limit).for_each(|&b| out(u16::from(b)));
            }
            fn wide(&mut self, _: usize, limit: usize, out: &mut dyn FnMut(u16)) {
                "wxyz".encode_utf16().take(limit).for_each(out);
            }
        }
        for fmt in [
            "%99999999999999999999d",
            "%.99999999999999999999d",
            "%99999999999999999999.99999999999999999999x",
            "%*.*d",
            "%I",
            "%I6",
            "%I3",
            "%llllll",
            "%hhwZ",
            "%%%",
        ] {
            let mut args = InfiniteArgs(0x8000_0000_0000_0000);
            let mut emitted = 0usize;
            format(&mut fmt.encode_utf16(), false, &mut args, &mut |_| {
                emitted += 1
            });
            assert!(emitted <= MAX_PAD * 4 + 64);
        }
    }

    #[test]
    fn totality_truncation_corruption_and_prng_splice_sweep() {
        struct SweepArgs(u64);
        impl Arguments for SweepArgs {
            type Str = usize;
            fn next(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                self.0
            }
            fn next_str(&mut self) -> Option<usize> {
                let v = self.next();
                (v & 3 != 0).then_some(1)
            }
            fn next_counted(&mut self, _: bool) -> Option<(usize, usize)> {
                let v = self.next();
                (v & 1 == 0).then_some((1, (v as usize) & 7))
            }
            fn narrow(&mut self, _: usize, limit: usize, out: &mut dyn FnMut(u16)) {
                b"hello".iter().take(limit).for_each(|&b| out(u16::from(b)));
            }
            fn wide(&mut self, _: usize, limit: usize, out: &mut dyn FnMut(u16)) {
                "wide".encode_utf16().take(limit).for_each(out);
            }
        }
        let seeds: &[&[u8]] = &[
            b"%08X-%+5.3d-%#llx-%I64u-%wZ-%Z-%*.*s-%p-%hc-%wc-%%",
            b"%-0+ #12.4hd %I32o %ws %hs %S %C %q",
        ];
        // Truncation sweep.
        for seed in seeds {
            for len in 0..=seed.len() {
                let mut args = SweepArgs(len as u64 + 1);
                let mut it = seed[..len].iter().map(|&b| u16::from(b));
                format(&mut it, len % 2 == 0, &mut args, &mut |_| {});
            }
        }
        // Single-byte corruption sweep.
        let interesting = [
            0u8, b'%', b'*', b'.', b'-', b'0', b'9', b'I', b'h', b'l', b'Z', 0xFF,
        ];
        for seed in seeds {
            for pos in 0..seed.len() {
                for &byte in &interesting {
                    let mut mutated = seed.to_vec();
                    mutated[pos] = byte;
                    let mut args = SweepArgs((pos as u64) << 8 | u64::from(byte));
                    let mut it = mutated.iter().map(|&b| u16::from(b));
                    format(&mut it, false, &mut args, &mut |_| {});
                }
            }
        }
        // Seeded PRNG splice sweep (keep digit runs <= 3 so test stays fast while hitting all paths).
        let mut rng = 0x5EED_F044_u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let alphabet = b"%+-# 012.*hlwI364diuxXopcCsSZq\x00\xff";
        for _ in 0..512 {
            let n = (next_u64() as usize) % 48;
            let mut buf = Vec::new();
            let mut digit_run = 0usize;
            for _ in 0..n {
                let mut b = alphabet[(next_u64() as usize) % alphabet.len()];
                if b.is_ascii_digit() {
                    digit_run += 1;
                    if digit_run > 3 {
                        b = b'x';
                        digit_run = 0;
                    }
                } else {
                    digit_run = 0;
                }
                buf.push(u16::from(b));
            }
            let mut args = SweepArgs(next_u64());
            format(
                &mut buf.into_iter(),
                (next_u64() & 1) != 0,
                &mut args,
                &mut |_| {},
            );
        }
    }
}
