//! NK's routines asked what `oracle/user/rtl.ps1` asked of Windows'
//! `ntdll.dll`; `oracle/user/rtl.txt` holds what it answered, a call and
//! its answer on each line.

use crate::lib::rtl::{bitmap, convert, counted, crt, gen83, resource};

const TRANSCRIPT: &str = include_str!("../../oracle/user/rtl.txt");

const SUCCESS: u32 = 0;
const INVALID_PARAMETER: u32 = 0xC000_000D;
const UNSUCCESSFUL: u32 = 0xC000_0001;
const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const NAME_TOO_LONG: u32 = 0xC000_0106;
const FILE_SYSTEM_LIMITATION: u32 = 0xC000_0427;

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap_or_else(|_| panic!("not a number: {text}"))
}

fn hex32(text: &str) -> u32 {
    hex(text) as u32
}

/// A bitmap's bytes, from its `ULONG`s, with room after them.
fn map(words: &str) -> Vec<u8> {
    words
        .split(',')
        .flat_map(|word| hex32(word).to_le_bytes())
        .chain([0; 64])
        .collect()
}

fn units(text: &str) -> Vec<u16> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',').map(|unit| hex(unit) as u16).collect()
}

fn bit(found: Option<u32>) -> String {
    format!("{:x}", found.unwrap_or(u32::MAX))
}

fn run((start, length): (u32, u32)) -> String {
    format!("{start:x} {length:x}")
}

/// What NK answers to the call `line` holds.
fn answer(line: &str) -> String {
    let args: Vec<&str> = line.split(' ').collect();
    let n = |at: usize| hex32(args[at]);
    match args[0] {
        "find_set" => bit(bitmap::find_set(&map(args[1])[..], n(2), n(3), n(4))),
        "find_clear" => bit(bitmap::find_clear(&map(args[1])[..], n(2), n(3), n(4))),
        "are_clear" => format!(
            "{:x}",
            u8::from(bitmap::are_clear(&map(args[1])[..], n(2), n(3), n(4)))
        ),
        "next" => run(bitmap::next_clear_run(&map(args[1])[..], n(2), n(3))),
        "last" => run(bitmap::last_clear_run(&map(args[1])[..], n(2), n(3))),
        "longest" => run(bitmap::longest_clear_run(&map(args[1])[..], n(2))),
        "copy" => {
            let (source, mut target) = (map(args[1]), map(args[3]));
            let count = bitmap::copy_count(n(2), n(4), n(5));
            bitmap::copy(&source[..], &mut target[..], n(5), count, false);
            target[..12]
                .chunks(4)
                .map(|word| format!("{:x}", u32::from_le_bytes(word.try_into().unwrap())))
                .collect::<Vec<_>>()
                .join(",")
        }
        "integer" => {
            let value = convert::unicode_to_integer(n(2) as u16, units(args[1]).into_iter(), n(3));
            let status = if value.is_some() {
                SUCCESS
            } else {
                INVALID_PARAMETER
            };
            format!("{status:08x} {:x}", value.unwrap_or(0))
        }
        "guid" => match convert::guid_from_text(units(args[1]).into_iter()) {
            None => format!("{INVALID_PARAMETER:08x} -"),
            Some((a, b, c, d)) => {
                let bytes = [&a.to_le_bytes()[..], &b.to_le_bytes(), &c.to_le_bytes(), &d];
                let text: String = bytes
                    .concat()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                format!("{SUCCESS:08x} {text}")
            }
        },
        "crc" => {
            let bytes: Vec<u8> = args[2]
                .as_bytes()
                .chunks(2)
                .filter(|pair| pair.len() == 2)
                .map(|pair| hex(core::str::from_utf8(pair).unwrap()) as u8)
                .collect();
            format!("{:x}", convert::crc32(n(1), bytes.into_iter()))
        }
        "time" => convert::time_fields(hex(args[1]).cast_signed())
            .map(|field| format!("{field:x}"))
            .join(" "),
        "reparse" => format!(
            "{:x}",
            u8::from(crate::lib::rtl::tag_allowed_when_not_empty(n(1)))
        ),
        "init" => {
            let (length, maximum) = counted::init_string_lengths(hex(args[1]) as usize);
            format!("{length:x} {maximum:x}")
        }
        "append" => match counted::append(n(1) as u16, n(2) as u16, n(3) as u16) {
            None => format!("{BUFFER_TOO_SMALL:08x} {:x} 0", n(1)),
            Some((length, ended)) => format!("{SUCCESS:08x} {length:x} {}", u8::from(ended)),
        },
        "copy_string" => {
            let (length, ended) = counted::copy(n(1) as u16, n(2) as u16);
            format!("{length:x} {}", u8::from(ended))
        }
        "duplicate" => {
            let source = (args[2] != "-").then(|| {
                let header: Vec<&str> = args[2].split(',').collect();
                counted::Header {
                    length: hex(header[0]) as u16,
                    maximum: hex(header[1]) as u16,
                    buffer_is_null: header[2] == "0",
                }
            });
            match counted::duplicate(n(1), source) {
                Err(counted::DuplicateError::InvalidParameter) => {
                    format!("{INVALID_PARAMETER:08x} -")
                }
                Err(counted::DuplicateError::NameTooLong) => format!("{NAME_TOO_LONG:08x} -"),
                Ok((length, maximum)) => {
                    format!(
                        "{SUCCESS:08x} {length:x} {maximum:x} {}",
                        u8::from(maximum != 0)
                    )
                }
            }
        }
        "encode" => {
            let (kind, flags) = (n(1) as u8, n(2) as u16);
            match resource::encode(kind, flags, hex(args[3]), hex(args[4])) {
                Ok(made) => format!(
                    "{SUCCESS:08x} {:x} {:x} {:x} {:x}",
                    made.resource_type, made.flags, made.length, made.alignment
                ),
                Err(resource::EncodeError::InvalidParameter) => {
                    format!("{INVALID_PARAMETER:08x} 0 {flags:x} 0 0")
                }
                Err(resource::EncodeError::Unsuccessful { flags }) => {
                    format!("{UNSUCCESSFUL:08x} 0 {flags:x} 0 0")
                }
            }
        }
        "io_decode" => {
            let (length, alignment) = resource::io_decode(n(1) as u8, n(2) as u16, n(3), n(4));
            format!("{length:x} {alignment:x}")
        }
        "cm_decode" => format!("{:x}", resource::cm_decode(n(1) as u8, n(2) as u16, n(3))),
        "closest" => {
            let (length, found) = resource::closest_encodable(hex(args[1]));
            let status = if found { SUCCESS } else { UNSUCCESSFUL };
            format!("{status:08x} {length:x}")
        }
        "iswspace_all" => {
            let mut nonzero = Vec::new();
            for c in 0u32..=0xFFFF {
                let r = crt::iswspace(c as u16);
                if r != 0 {
                    nonzero.push(format!("{c:x}:{r:x}"));
                }
            }
            nonzero.join(",")
        }
        "gen83" => {
            let name = units(args[1]);
            let extended = n(2) != 0;
            let iter = n(3) as usize;
            let mut ctx = nk_ntabi::rtl::GENERATE_NAME_CONTEXT::default();
            let mut out = [0u16; gen83::MAX_SHORT];
            let mut last = Ok(0usize);
            for _ in 0..iter {
                last = gen83::generate(&name, extended, true, &mut ctx, &mut out);
            }
            let (status, len) = match last {
                Ok(n) => (SUCCESS, n),
                Err(n) => (FILE_SYSTEM_LIMITATION, n),
            };
            let encoded = if len == 0 {
                String::from("-")
            } else {
                out[..len]
                    .iter()
                    .map(|u| format!("{u:x}"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            format!("{status:08x} {encoded}")
        }
        other => panic!("no routine {other}"),
    }
}

#[test]
fn every_routine_answers_as_windows_did() {
    let mut wrong = Vec::new();
    for line in TRANSCRIPT.lines() {
        let (call, windows) = line.split_once(" = ").expect("a call and its answer");
        let nk = answer(call);
        if nk != windows {
            wrong.push(format!("{call}: Windows {windows}, NK {nk}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
