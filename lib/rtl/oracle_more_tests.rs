//! NK's routines asked what `oracle/user/rtl-more.ps1` asked of Windows'
//! `ntdll.dll`; `oracle/user/rtl-more.txt` holds what it answered, a call
//! and its answer on each line.

use crate::ip;

const TRANSCRIPT: &str = include_str!("../../oracle/user/rtl-more.txt");

const SUCCESS: u32 = 0;
const INVALID_PARAMETER: u32 = 0xC000_000D;

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap_or_else(|_| panic!("not a number: {text}"))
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

/// What NK answers to the call `line` holds, if it is about addresses.
fn answer(line: &str) -> Option<String> {
    let args: Vec<&str> = line.split(' ').collect();
    Some(match args[0] {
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
        "ipv4_from_w" => match ip::parse_ipv4(&units(args[2]), args[1] == "1") {
            Ok((address, used)) => format!("{SUCCESS:08x} {used:x} {}", dump(address)),
            Err(stopped) => format!("{INVALID_PARAMETER:08x} {stopped:x} -"),
        },
        "ipv6_from_a" | "ipv6_from_w" => match ip::parse_ipv6(&units(args[1])) {
            Ok((address, used)) => format!("{SUCCESS:08x} {used:x} {}", dump(address)),
            Err(Some(stopped)) => format!("{INVALID_PARAMETER:08x} {stopped:x}"),
            Err(None) => format!("{INVALID_PARAMETER:08x} -"),
        },
        _ => return None,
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
