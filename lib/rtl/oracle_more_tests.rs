//! NK's routines asked what `oracle/user/rtl-more.ps1` asked of Windows'
//! `ntdll.dll`; `oracle/user/rtl-more.txt` holds what it answered, a call
//! and its answer on each line.

use crate::lib::rtl::{bitmap, convert, correlation, counted, crc, crt, ip};

const TRANSCRIPT: &str = include_str!("../../oracle/user/rtl-more.txt");

const SUCCESS: u32 = 0;
const OVERFLOW: u32 = 0x8000_0005;
const INVALID_PARAMETER: u32 = 0xC000_000D;

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap_or_else(|_| panic!("not a number: {text}"))
}

fn map(words: &str) -> Vec<u64> {
    words.split(',').map(hex).chain([0]).take(4).collect()
}

fn words(map: &[u64]) -> String {
    let mut text: Vec<String> = map.iter().map(|word| format!("{word:x}")).collect();
    text.resize(4, String::from("0"));
    text.join(",")
}

fn units(text: &str) -> Vec<u16> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',').map(|unit| hex(unit) as u16).collect()
}

fn bytes(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| hex(core::str::from_utf8(pair).unwrap()) as u8)
        .collect()
}

fn dump(bytes: impl IntoIterator<Item = u8>) -> String {
    bytes
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A text as the address parsers are given one.
fn text(units: &str) -> impl Fn(usize) -> u16 {
    let units = self::units(units);
    move |at| *units.iter().chain(&[0]).nth(at).expect("past the end")
}

/// A bitmap that says whether a byte from `writable` on was written.
struct Guarded {
    bits: Vec<u64>,
    writable: usize,
    faulted: bool,
}

impl bitmap::Bits64 for Guarded {
    fn word64(&self, index: usize) -> u64 {
        self.bits[index]
    }
    fn set_word64(&mut self, index: usize, value: u64) {
        self.faulted |= index * 8 + 8 > self.writable;
        self.bits[index] = value;
    }
    fn byte64(&self, index: usize) -> u8 {
        self.bits[..].byte64(index)
    }
    fn set_byte64(&mut self, index: usize, value: u8) {
        self.faulted |= index >= self.writable;
        self.bits[..].set_byte64(index, value);
    }
}

/// With 1 to 9 writable bytes at a bitmap's start, whether `call` writes
/// past them.
fn width(call: impl Fn(&mut Guarded)) -> String {
    let faults = (1..10).map(|writable| {
        let mut guarded = Guarded {
            bits: vec![0; 2],
            writable,
            faulted: false,
        };
        call(&mut guarded);
        if guarded.faulted { 'x' } else { '-' }
    });
    faults.collect()
}

/// The text of an address in a buffer of 0xEE, with the units NK stores
/// after it.
fn address(text: &[u16], stored: &[(usize, u8)], room: usize) -> Vec<u8> {
    let mut buffer = vec![0xEE; room];
    for (to, &unit) in buffer.iter_mut().zip(text) {
        *to = unit as u8;
    }
    for &(at, unit) in stored {
        buffer[at] = unit;
    }
    buffer
}

fn integer(value: u64, negative: bool, size: &str, radix: &str) -> String {
    let size = hex(size) as usize;
    let mut buffer = vec![0xEEEEu16; size + 1];
    let radix = hex(radix) as i32;
    let result = crt::integer_text_s(value, negative, radix, size, |at, c| buffer[at] = c.into());
    // The script's buffer had 80 bytes.
    let shown = dump(buffer.iter().flat_map(|unit| unit.to_le_bytes()).take(80));
    format!("{result:x} {shown}")
}

/// What NK answers to the call `line` holds; `None` for one that another
/// crate or a boot test answers.
fn answer(line: &str) -> Option<String> {
    let args: Vec<&str> = line.split(' ').collect();
    let n = |at: usize| hex(args[at]);
    let bit = |found: Option<u64>| format!("{:x}", found.unwrap_or(u64::MAX));
    Some(match args[0] {
        "find_set" => bit(bitmap::find_set_ex(&map(args[1])[..], n(2), n(3), n(4))),
        "find_clear" => bit(bitmap::find_clear_ex(&map(args[1])[..], n(2), n(3), n(4))),
        "count_set" => format!("{:x}", bitmap::count_set_ex(&map(args[1])[..], n(2))),
        verb @ ("set" | "clear") => {
            let mut bits = map(args[1]);
            bitmap::set_run_ex(&mut bits[..], n(3), n(4), verb == "set");
            words(&bits)
        }
        verb @ ("set_all" | "clear_all") => {
            let mut bits = map(args[1]);
            bitmap::fill_ex(&mut bits[..], n(2), verb == "set_all");
            words(&bits)
        }
        "width" => {
            let numbers: Vec<u64> = args[1].split('_').filter_map(|n| n.parse().ok()).collect();
            match (
                args[1].trim_end_matches(|c| char::is_ascii_digit(&c) || c == '_'),
                &numbers[..],
            ) {
                ("set", &[start, count]) => width(|b| bitmap::set_run_ex(b, start, count, true)),
                ("clear", &[start, count]) => width(|b| bitmap::set_run_ex(b, start, count, false)),
                ("set_bit", &[bit]) => width(|b| bitmap::set_ex(b, bit)),
                ("clear_bit", &[bit]) => width(|b| bitmap::clear_ex(b, bit)),
                ("set_all", &[size]) => width(|b| bitmap::fill_ex(b, size, true)),
                ("clear_all", &[size]) => width(|b| bitmap::fill_ex(b, size, false)),
                other => panic!("no operation {other:?}"),
            }
        }
        "crc32" => format!("{:x}", crc::crc32c(bytes(args[1]).into_iter(), n(2) as u32)),
        "crc64" => format!("{:x}", crc::crc64(&bytes(args[1])[..], n(2))),
        "since1980" => match convert::seconds_since_1980(n(1).cast_signed()) {
            Some(seconds) => format!("1 {seconds:x}"),
            None => String::from("0 eeeeeeee"),
        },
        "isdigit_all" => (-1..256)
            .filter(|&c| crt::isdigit(c) != 0)
            .map(|c| format!("{c:x}:{:x}", crt::isdigit(c)))
            .collect::<Vec<_>>()
            .join(","),
        "ultow" => integer(n(1), false, args[2], args[3]),
        "i64tow" => {
            let value = n(1).cast_signed();
            let negative = value < 0 && args[3] == "a";
            let magnitude = if negative { value.unsigned_abs() } else { n(1) };
            integer(magnitude, negative, args[2], args[3])
        }
        verb @ ("ipv4_a" | "ipv4_w") => {
            let (text, length) = ip::format_ipv4(bytes(args[1]).try_into().unwrap(), 0);
            // The kernel stores both terminators.
            let shown = address(&text[..length], &[(length, 0), (ip::IPV4_LAST, 0)], 17);
            let widen = |byte: u8| match byte {
                0xEE => [0xEE; 2],
                byte => [byte, 0],
            };
            let shown = if verb == "ipv4_a" {
                dump(shown)
            } else {
                dump(shown.into_iter().flat_map(widen))
            };
            format!("{length:x} {shown}")
        }
        "ipv6_a" => {
            let (text, length) = ip::format_ipv6(bytes(args[1]).try_into().unwrap(), 0, 0);
            let shown = address(&text[..length], &[(length, 0)], length + 2);
            format!("{length:x} {}", dump(shown))
        }
        "ipv4_from_w" => match ip::parse_ipv4(text(args[2]), args[1] == "1") {
            Ok((address, used)) => format!("{SUCCESS:08x} {used:x} {}", dump(address)),
            Err(stopped) => format!("{INVALID_PARAMETER:08x} {stopped:x} -"),
        },
        "ipv6_from_a" | "ipv6_from_w" => match ip::parse_ipv6(text(args[1])) {
            Ok((address, used)) => format!("{SUCCESS:08x} {used:x} {}", dump(address)),
            Err(Some(stopped)) => format!("{INVALID_PARAMETER:08x} {stopped:x}"),
            Err(None) => format!("{INVALID_PARAMETER:08x} -"),
        },
        "validate" => {
            let header = (args[2] != "-").then(|| {
                let parts: Vec<&str> = args[2].split(',').collect();
                counted::Header {
                    length: hex(parts[0]) as u16,
                    maximum: hex(parts[1]) as u16,
                    buffer_is_null: parts[2] == "0",
                }
            });
            let valid = counted::valid(n(1) as u32, header);
            format!("{:08x}", if valid { SUCCESS } else { INVALID_PARAMETER })
        }
        "substring" => {
            let (full, search) = (units(args[1]), units(args[2]));
            let found = counted::find_substring(
                (full.len(), |at| full[at]),
                (search.len(), |at| search[at]),
                args[3] == "1",
            );
            found.map_or(String::from("-"), |at| format!("{at:x}"))
        }
        // Without a GUID the kernel's wrapper refuses.
        "cv_init" if args[2] == "-" => return None,
        "cv_init" => {
            let guid = bytes(args[2]).try_into().unwrap();
            match correlation::initialize(n(1) as i32, &guid) {
                Some((text, length)) => {
                    let text = String::from_utf8(text[..length].to_vec()).unwrap();
                    format!("{SUCCESS:08x} {} {text}", args[1])
                }
                None => format!("{INVALID_PARAMETER:08x} eeee"),
            }
        }
        verb @ ("cv_inc" | "cv_ext") => {
            // One text has a space in it, and `-` stands for an empty one.
            let shown = line.splitn(3, ' ').nth(2).unwrap();
            let given = if shown == "-" { "" } else { shown };
            let mut text = [0; correlation::TEXT];
            text[..given.len()].copy_from_slice(given.as_bytes());
            let change = if verb == "cv_inc" {
                correlation::increment
            } else {
                correlation::extend
            };
            let done = change(n(1) as u8, &mut text);
            let length = text.iter().position(|&c| c == 0).unwrap();
            let text = core::str::from_utf8(&text[..length]).unwrap();
            let text = if text.is_empty() { "-" } else { text };
            format!(
                "{:08x} {} {text}",
                if done { SUCCESS } else { OVERFLOW },
                args[1]
            )
        }
        // `lib/pe`, `lib/security` and `kernel/selftest/rtl_more.rs`.
        "directory" | "token_access" | "token_hash" | "time_of_day" => return None,
        "nt_header" | "nt_header_old" | "nt_header_at" | "sid_hash" | "sid_hash_null_sids"
        | "sid_hash_null_hash" | "copy_sids" | "copy_luids" => return None,
        other => panic!("no routine {other}"),
    })
}

#[test]
fn every_routine_answers_as_windows_did() {
    let mut wrong = Vec::new();
    for line in TRANSCRIPT.lines() {
        let (call, windows) = line.split_once(" = ").expect("a call and its answer");
        if let Some(nk) = answer(call)
            && nk != windows
        {
            wrong.push(format!("{call}: Windows {windows}, NK {nk}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
