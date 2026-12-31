//! The lines of `oracle/user/rtl-more.txt` whose answer is what a routine
//! leaves in its caller's memory; `crate::lib::rtl`, `crate::lib::pe` and `crate::lib::security`
//! answer the others on the host.

use crate::lib::bootinfo::BootInfo;
use crate::rtl::exports::*;
use crate::security::exports::*;
use crate::test::{Group, Report};
use core::ffi::c_void;
use core::ptr::null_mut;
use nk_ntabi::rtl::CORRELATION_VECTOR;
use nk_ntabi::se::{SID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES_HASH};
use nk_ntabi::status::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_IMAGE_FORMAT, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

static GROUP: Group = Group {
    names: &["rtl.sid-arrays", "rtl.nt-header", "rtl.correlation"],
    run,
    manual: false,
};

/// S-1-1-0, S-1-5-18 and S-1-5-32-544, one after another.
const SIDS: [u8; 40] = *b"\x01\x01\0\0\0\0\0\x01\0\0\0\0\x01\x01\0\0\0\0\0\x05\x12\0\0\0\x01\x02\0\0\0\0\0\x05\x20\0\0\0\x20\x02\0\0";
const AT: [usize; 3] = [0, 12, 24];

fn sid_arrays() -> Result<(), &'static str> {
    let mut sids = SIDS;
    let first = (&raw mut sids).cast::<u8>();
    let mut attributes = 0x1110;
    let mut source = AT.map(|at| {
        attributes += 1;
        SID_AND_ATTRIBUTES {
            Sid: first.wrapping_add(at).cast(),
            Attributes: attributes,
        }
    });
    let none = SID_AND_ATTRIBUTES {
        Sid: null_mut(),
        Attributes: 0,
    };
    // Room for all three with ten bytes to spare, for exactly three, two and
    // none.
    for (size, copied) in [(50, 3), (40, 3), (39, 2), (24, 2), (11, 0)] {
        let (mut entries, mut area) = ([none; 3], [0xEE_u8; 50]);
        let (mut rest, mut left) = (null_mut(), 0xEEEE);
        let start = (&raw mut area).cast::<u8>();
        // SAFETY: every buffer is a local as large as the call is told.
        let status = unsafe {
            RtlCopySidAndAttributesArray(
                3,
                (&raw const source).cast(),
                size,
                (&raw mut entries).cast(),
                start,
                &raw mut rest,
                &raw mut left,
            )
        };
        let whole = copied == 3;
        let expected = if whole {
            (STATUS_SUCCESS, start.wrapping_add(40), size - 40)
        } else {
            (STATUS_BUFFER_TOO_SMALL, null_mut(), 0xEEEE)
        };
        if (status, rest, left) != expected {
            return Err("RtlCopySidAndAttributesArray's results are wrong");
        }
        for (at, entry) in entries.iter().enumerate() {
            let (sid, attributes) = if at < copied {
                (start.wrapping_add(AT[at]).cast(), source[at].Attributes)
            } else {
                (null_mut(), 0)
            };
            if entry.Sid != sid || entry.Attributes != attributes {
                return Err("RtlCopySidAndAttributesArray's entries are wrong");
            }
        }
        let used = [0, 12, 24, 40][copied];
        if area[..used] != SIDS[..used] || area[used..].iter().any(|&byte| byte != 0xEE) {
            return Err("RtlCopySidAndAttributesArray's SIDs are wrong");
        }
    }

    let mut hash = SID_AND_ATTRIBUTES_HASH {
        SidCount: 9,
        SidAttr: null_mut(),
        Hash: [9; 32],
    };
    let entries = (&raw mut source).cast();
    // SAFETY: the entries and the table are locals.
    let status = unsafe { RtlSidHashInitialize(entries, 3, &raw mut hash) };
    let mut table = [0; 32];
    // The low bytes are 0, 0x12 and 0x20.
    (table[0], table[2], table[16], table[17], table[18]) = (0b101, 0b10, 0b1, 0b10, 0b100);
    if status != STATUS_SUCCESS || (hash.SidCount, hash.SidAttr) != (3, entries) {
        return Err("RtlSidHashInitialize did not fill in the header");
    }
    if hash.Hash != table {
        return Err("RtlSidHashInitialize's table is wrong");
    }
    // SAFETY: a null table is refused.
    if unsafe { RtlSidHashInitialize(entries, 3, null_mut()) } != STATUS_INVALID_PARAMETER {
        return Err("RtlSidHashInitialize took a null table");
    }
    Ok(())
}

fn nt_header() -> Result<(), &'static str> {
    #[repr(align(8))]
    struct Image([u8; 0x200]);
    let mut image = Image([0; 0x200]);
    image.0[..2].copy_from_slice(b"MZ");
    image.0[0x3C] = 0x80;
    image.0[0x80..0x84].copy_from_slice(b"PE\0\0");
    let base: *mut c_void = (&raw mut image).cast();
    let there = base.wrapping_byte_add(0x80);
    let bad = STATUS_INVALID_IMAGE_FORMAT;
    let refused = STATUS_INVALID_PARAMETER;
    for (flags, base, size, expected) in [
        (0, base, 0x99, (STATUS_SUCCESS, there)),
        (2, base, 0x99, (STATUS_SUCCESS, there)),
        (0, base, 0x98, (bad, null_mut())),
        (0, base, 0x3F, (bad, null_mut())),
        (1, base, 0, (STATUS_SUCCESS, there)),
        (4, base, 0x200, (refused, null_mut())),
        (0, null_mut(), 0x200, (refused, null_mut())),
        (
            1,
            null_mut::<c_void>().wrapping_byte_sub(1),
            0x200,
            (refused, null_mut()),
        ),
    ] {
        let mut found = base;
        // SAFETY: the image is a local and its headers lie in it.
        let status = unsafe { RtlImageNtHeaderEx(flags, base, size, &raw mut found) };
        if (status, found) != expected {
            return Err("RtlImageNtHeaderEx answered differently from Windows");
        }
    }
    Ok(())
}

fn correlation() -> Result<(), &'static str> {
    let mut vector = CORRELATION_VECTOR {
        Version: 0xEE,
        Vector: [0xEE; 129],
    };
    let v = &raw mut vector;
    let guid = [0u8; 16];
    // SAFETY: the vector and the GUID are locals; a null GUID is refused.
    let refused = unsafe { RtlInitializeCorrelationVector(v, 1, core::ptr::null()) };
    if refused != STATUS_INVALID_PARAMETER || vector.Version != 0xEE {
        return Err("RtlInitializeCorrelationVector took a null GUID");
    }
    // SAFETY: as above.
    let made = unsafe { RtlInitializeCorrelationVector(v, 1, &raw const guid) };
    // SAFETY: the vector was just initialised.
    let extended = unsafe { RtlExtendCorrelationVector(v) };
    // SAFETY: as above.
    let incremented = unsafe { RtlIncrementCorrelationVector(v) };
    if [made, extended, incremented] != [STATUS_SUCCESS; 3] {
        return Err("a correlation vector was refused");
    }
    if vector.Version != 1 || !vector.Vector.starts_with(b"AAAAAAAAAAAAAAAA.0.1\0") {
        return Err("a correlation vector's text is wrong");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("rtl.sid-arrays", sid_arrays);
    r.check("rtl.nt-header", nt_header);
    r.check("rtl.correlation", correlation);
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
