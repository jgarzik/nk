//! NK's security routines asked what `oracle/user/security.ps1` asked of
//! Windows' `ntdll.dll`; `oracle/user/security.txt` holds what Windows 10
//! 19045.2006 answered, a call and its answer on each line.

use crate::lib::security::{
    AclError, SYSTEM_PROCESS_TRUST_LABEL_ACE, add_process_trust_label_ace, capability,
    is_process_trust_label_sid, sid,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const TRANSCRIPT: &str = include_str!("../../oracle/user/security.txt");

const SUCCESS: u32 = 0;
const INVALID_PARAMETER: u32 = 0xC000_000D;
const REVISION_MISMATCH: u32 = 0xC000_0059;
const INVALID_ACL: u32 = 0xC000_0077;
const INVALID_SID: u32 = 0xC000_0078;
const ALLOTTED_SPACE_EXCEEDED: u32 = 0xC000_0099;

fn decode_hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn make_sid(auth: u8, subs: &[u32]) -> Vec<u8> {
    let (buf, len) = sid(auth, subs);
    buf[..len].to_vec()
}

fn empty_acl(rev: u8, size: u16) -> Vec<u8> {
    let mut b = vec![0u8; usize::from(size)];
    b[0] = rev;
    b[2..4].copy_from_slice(&size.to_le_bytes());
    b
}

fn acl_err_status(err: AclError) -> u32 {
    match err {
        AclError::InvalidAcl => INVALID_ACL,
        AclError::InvalidParameter => INVALID_PARAMETER,
        AclError::InvalidSid => INVALID_SID,
        AclError::RevisionMismatch => REVISION_MISMATCH,
        AclError::NoRoom => ALLOTTED_SPACE_EXCEEDED,
    }
}

fn answer(line: &str) -> String {
    let args: Vec<&str> = line.split(' ').collect();
    match args[0] {
        "trust_sid" => {
            let s = decode_hex(args[1]);
            format!("{:x}", u8::from(is_process_trust_label_sid(&s)))
        }
        "trust_ace" => {
            let good_sid = make_sid(19, &[512, 4096]);
            let bad_trust_sid = make_sid(5, &[18]);
            let bad_sid = vec![2u8, 1, 0, 0, 0, 0, 0, 19, 0, 0, 0, 0];
            let mut bad_acl = vec![0u8; 32];
            bad_acl[0] = 1;
            bad_acl[2..4].copy_from_slice(&32u16.to_le_bytes());

            let (mut acl, rev, flags, s, ty, mask) = match args[1] {
                "bad_acl_and_bad_type" => (bad_acl, 5, 0x80, bad_sid, 0x00, 0x8000_0000),
                "bad_type_and_bad_sid" => (empty_acl(2, 64), 5, 0x80, bad_sid, 0x00, 0x8000_0000),
                "bad_sid_and_bad_rev" => (
                    empty_acl(2, 64),
                    5,
                    0x80,
                    bad_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x8000_0000,
                ),
                "non_trust_sid_and_bad_rev" => (
                    empty_acl(2, 64),
                    5,
                    0x80,
                    bad_trust_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x8000_0000,
                ),
                "bad_rev_and_bad_flags" => (
                    empty_acl(2, 64),
                    5,
                    0x80,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x8000_0000,
                ),
                "bad_flags" => (
                    empty_acl(2, 64),
                    4,
                    0x20,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x0000_0001,
                ),
                "generic_mask" => (
                    empty_acl(2, 64),
                    4,
                    0x00,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x8000_0000,
                ),
                "reserved_mask" => (
                    empty_acl(2, 64),
                    4,
                    0x00,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x0100_0000,
                ),
                "no_room" => (
                    empty_acl(2, 16),
                    4,
                    0x00,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x0000_0001,
                ),
                "ok_rev2" => (
                    empty_acl(2, 32),
                    2,
                    0x03,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x0000_0003,
                ),
                "ok_rev4" => (
                    empty_acl(2, 32),
                    4,
                    0x00,
                    good_sid,
                    SYSTEM_PROCESS_TRUST_LABEL_ACE,
                    0x0000_0001,
                ),
                other => panic!("unknown trust_ace case {other}"),
            };
            match add_process_trust_label_ace(&mut acl, rev, flags, &s, ty, mask) {
                Ok(()) => format!("{SUCCESS:08x} {}", encode_hex(&acl)),
                Err(e) => format!("{:08x} -", acl_err_status(e)),
            }
        }
        "cap" => {
            let upper: Vec<u16> = args[1].to_ascii_uppercase().encode_utf16().collect();
            let (grp, cap) = capability::derive(&upper);
            format!("{SUCCESS:08x} {} {}", encode_hex(&grp), encode_hex(&cap))
        }
        other => panic!("no routine {other}"),
    }
}

#[test]
fn every_security_routine_answers_as_windows_did() {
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

/// The SID-hash lines of `oracle/user/rtl-more.txt`, whose other lines
/// `lib/rtl` and `lib/pe` answer.
#[test]
fn a_sid_hash_is_as_windows_made_it() {
    let transcript = include_str!("../../oracle/user/rtl-more.txt");
    let mut lines = 0;
    for line in transcript.lines() {
        let Some(line) = line.strip_prefix("sid_hash ") else {
            continue;
        };
        let (sids, windows) = line.split_once(" = ").unwrap();
        let last = sids.split(',').filter(|&sid| sid != "-").map(|sid| {
            let number = sid.rsplit('-').next().unwrap();
            number.parse::<u32>().unwrap() as u8
        });
        let table: Vec<String> = sid::hash(last).iter().map(|w| format!("{w:x}")).collect();
        assert_eq!(windows.rsplit(' ').next(), Some(table.join(",").as_str()));
        lines += 1;
    }
    assert_eq!(lines, 3);
}
