//! Security identifiers, access lists and security descriptors, as the
//! bytes Windows lays them out in. Pure: everything here works on byte
//! slices and can be tested on the host.
//!
//! - A SID is a revision, a count, a 6-byte authority, and that many
//!   32-bit sub-authorities: 8 + 4n bytes.
//! - An ACL is an 8-byte header (revision, size of the whole list in
//!   bytes, number of entries) followed by its entries, each with its
//!   own 4-byte header (type, flags, size).
//! - A security descriptor points to an owner, a group and two ACLs. An
//!   absolute one holds pointers; a self-relative one is a single block
//!   holding offsets, with the parts after a 20-byte header.
//!
//! `sid` takes SIDs apart and tells app-container SIDs from others.
//!
//! On those layouts stand the rules, one module each: who a subject is
//! (`token`), whether it may have an access (`access`) or holds a
//! privilege (`privilege`), what descriptor a new object gets
//! (`assign`), how an object's descriptor is read and changed
//! (`descriptor`), and what a token answers about itself
//! (`information`). Each module states which of its rules Microsoft
//! documents and which are INFERRED from what Windows does.

#![forbid(unsafe_code)]

pub mod access;
pub mod acl;
pub mod assign;
pub mod capability;
pub mod ci;
pub mod ci_roots;
pub mod descriptor;
pub mod information;
#[cfg(test)]
mod oracle_tests;
pub mod privilege;
pub mod sddl;
pub mod sid;
pub mod token;
pub mod types;

pub use types::{Acl, AclRef, Sid, SidRef};

/// The revision of every SID.
pub const SID_REVISION: u8 = 1;
/// The most sub-authorities a SID may have.
pub const SID_MAX_SUB_AUTHORITIES: usize = 15;
/// The largest a SID can be.
pub const SID_MAX_SIZE: usize = 8 + 4 * SID_MAX_SUB_AUTHORITIES;

/// The revision `RtlCreateSecurityDescriptor` accepts.
pub const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
/// `ACL_REVISION`, and the highest revision an ACL may have.
pub const ACL_REVISION: u8 = 2;
pub const ACL_REVISION4: u8 = 4;
/// Size of an ACL's header.
pub const ACL_HEADER: usize = 8;
/// `ACCESS_ALLOWED_ACE_TYPE`.
pub const ACCESS_ALLOWED_ACE: u8 = 0;

/// `SECURITY_DESCRIPTOR_CONTROL` bits.
pub const SE_OWNER_DEFAULTED: u16 = 0x0001;
pub const SE_GROUP_DEFAULTED: u16 = 0x0002;
pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_DACL_DEFAULTED: u16 = 0x0008;
pub const SE_SACL_PRESENT: u16 = 0x0010;
pub const SE_SACL_DEFAULTED: u16 = 0x0020;
pub const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
pub const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
pub const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
pub const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
pub const SE_DACL_PROTECTED: u16 = 0x1000;
pub const SE_SACL_PROTECTED: u16 = 0x2000;
pub const SE_SELF_RELATIVE: u16 = 0x8000;

/// Size of a self-relative descriptor's header.
pub const RELATIVE_HEADER: usize = 20;
/// Size of an absolute descriptor on a 64-bit system.
pub const ABSOLUTE_SIZE: usize = 40;

/// The length of a SID with `sub_authorities` sub-authorities.
pub const fn sid_length(sub_authorities: usize) -> usize {
    8 + 4 * sub_authorities
}

/// A well-known SID, built in place: its bytes and their count.
pub const fn sid(authority: u8, sub_authorities: &[u32]) -> ([u8; SID_MAX_SIZE], usize) {
    let mut bytes = [0u8; SID_MAX_SIZE];
    bytes[0] = SID_REVISION;
    bytes[1] = sub_authorities.len() as u8;
    // The authority is six bytes, big endian; every well-known one fits
    // in the last.
    bytes[7] = authority;
    let mut i = 0;
    while i < sub_authorities.len() {
        let sub = sub_authorities[i].to_le_bytes();
        let at = 8 + 4 * i;
        bytes[at] = sub[0];
        bytes[at + 1] = sub[1];
        bytes[at + 2] = sub[2];
        bytes[at + 3] = sub[3];
        i += 1;
    }
    (bytes, sid_length(sub_authorities.len()))
}

/// The length of the SID that starts `bytes`, if it is a valid one that
/// fits.
pub fn valid_sid(bytes: &[u8]) -> Option<usize> {
    let (&revision, &count) = (bytes.first()?, bytes.get(1)?);
    let length = sid_length(usize::from(count));
    (revision == SID_REVISION
        && usize::from(count) <= SID_MAX_SUB_AUTHORITIES
        && bytes.len() >= length)
        .then_some(length)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// What is wrong with a request to change an ACL, as the status Windows
/// gives for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclError {
    /// `STATUS_INVALID_SID`
    InvalidSid,
    /// `STATUS_REVISION_MISMATCH`
    RevisionMismatch,
    /// `STATUS_INVALID_ACL`
    InvalidAcl,
    /// `STATUS_ALLOTTED_SPACE_EXCEEDED`
    NoRoom,
    /// `STATUS_INVALID_PARAMETER`
    InvalidParameter,
}

/// An ACL's size and entry count, if its header is sound and it fits in
/// `acl`.
fn acl_header(acl: &[u8]) -> Option<(usize, usize)> {
    let size = usize::from(u16_at(acl, 2)?);
    let count = usize::from(u16_at(acl, 4)?);
    (acl[0] >= ACL_REVISION && acl[0] <= ACL_REVISION4 && size >= ACL_HEADER && size <= acl.len())
        .then_some((size, count))
}

/// Where the first unused byte of an ACL is: after its last entry.
/// `None` if the entries do not fit the list's size.
pub fn acl_used(acl: &[u8]) -> Option<usize> {
    let (size, count) = acl_header(acl)?;
    let mut at = ACL_HEADER;
    for _ in 0..count {
        let entry = usize::from(u16_at(acl, at + 2)?);
        if entry < 4 || at + entry > size {
            return None;
        }
        at += entry;
    }
    Some(at)
}

/// Append an entry allowing `mask` to `sid` (`RtlAddAccessAllowedAce`).
/// `acl` is the list's storage, at least as long as its `AclSize`.
pub fn add_access_allowed(
    acl: &mut [u8],
    revision: u32,
    mask: u32,
    sid: &[u8],
) -> Result<(), AclError> {
    add_access_allowed_ex(acl, revision, 0, mask, sid)
}

/// Append an entry allowing `mask` to `sid` with `ace_flags`
/// (`RtlAddAccessAllowedAceEx`).
pub fn add_access_allowed_ex(
    acl: &mut [u8],
    revision: u32,
    ace_flags: u8,
    mask: u32,
    sid: &[u8],
) -> Result<(), AclError> {
    let sid_len = valid_sid(sid).ok_or(AclError::InvalidSid)?;
    if acl.first().is_none_or(|&r| r > ACL_REVISION4) || revision > u32::from(ACL_REVISION4) {
        return Err(AclError::RevisionMismatch);
    }
    let (size, count) = acl_header(acl).ok_or(AclError::InvalidAcl)?;
    let at = acl_used(acl).ok_or(AclError::InvalidAcl)?;
    // Type, flags, size, mask, then the SID.
    let entry = 8 + sid_len;
    if at + entry > size {
        return Err(AclError::NoRoom);
    }
    acl[at] = ACCESS_ALLOWED_ACE;
    acl[at + 1] = ace_flags;
    acl[at + 2..at + 4].copy_from_slice(&(entry as u16).to_le_bytes());
    acl[at + 4..at + 8].copy_from_slice(&mask.to_le_bytes());
    acl[at + 8..at + entry].copy_from_slice(&sid[..sid_len]);
    acl[4..6].copy_from_slice(&(count as u16 + 1).to_le_bytes());
    // The list takes the higher of its revision and the entry's.
    acl[0] = acl[0].max(revision as u8);
    Ok(())
}

/// `SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE` (`winnt.h`).
pub const SYSTEM_PROCESS_TRUST_LABEL_ACE: u8 = 0x14;

/// Whether `sid` (a valid SID) is a process trust label,
/// `S-1-19-<type>-<level>`, as Windows' `RtlIsValidProcessTrustLabelSid`
/// has it: two subauthorities, and a level only with a type.
pub fn is_process_trust_label_sid(sid: &[u8]) -> bool {
    let sub = |i: usize| {
        sid.get(8 + 4 * i..12 + 4 * i)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    sid.len() >= 16
        && sid[0] == 1
        && sid[1] == 2
        && sid[2..8] == [0, 0, 0, 0, 0, 19]
        && (sub(0) != Some(0) || sub(1) == Some(0))
}

/// Append a `SYSTEM_PROCESS_TRUST_LABEL_ACE` entry to `acl`
/// (`RtlAddProcessTrustLabelAce`), validating in the precedence order measured
/// against `ntdll!RtlAddProcessTrustLabelAce` on Windows 10 19045.2006
/// (`oracle/user/security.txt`): a malformed ACL, an ACE type other than the
/// trust label's, an invalid SID, a non-trust-label SID, a revision past 4,
/// unknown ACE flags, generic or reserved access bits, and insufficient space.
pub fn add_process_trust_label_ace(
    acl: &mut [u8],
    revision: u32,
    ace_flags: u32,
    sid: &[u8],
    ace_type: u8,
    mask: u32,
) -> Result<(), AclError> {
    let (size, count) = acl_header(acl).ok_or(AclError::InvalidAcl)?;
    if ace_type != SYSTEM_PROCESS_TRUST_LABEL_ACE {
        return Err(AclError::InvalidParameter);
    }
    let sid_len = valid_sid(sid).ok_or(AclError::InvalidSid)?;
    if !is_process_trust_label_sid(&sid[..sid_len]) {
        return Err(AclError::InvalidParameter);
    }
    if acl[0] > ACL_REVISION4 || revision > u32::from(ACL_REVISION4) {
        return Err(AclError::RevisionMismatch);
    }
    if ace_flags & !0x1F != 0 || mask & 0xFF00_0000 != 0 {
        return Err(AclError::InvalidParameter);
    }
    let at = acl_used(acl).ok_or(AclError::InvalidAcl)?;
    let entry = 8 + sid_len;
    if at + entry > size {
        return Err(AclError::NoRoom);
    }
    acl[at] = SYSTEM_PROCESS_TRUST_LABEL_ACE;
    acl[at + 1] = ace_flags as u8;
    acl[at + 2..at + 4].copy_from_slice(&(entry as u16).to_le_bytes());
    acl[at + 4..at + 8].copy_from_slice(&mask.to_le_bytes());
    acl[at + 8..at + entry].copy_from_slice(&sid[..sid_len]);
    acl[4..6].copy_from_slice(&(count as u16 + 1).to_le_bytes());
    acl[0] = acl[0].max(revision as u8);
    Ok(())
}

/// Round up to a multiple of four, as the parts of a descriptor are.
pub const fn aligned(length: usize) -> usize {
    (length + 3) & !3
}

/// A security descriptor's parts, whichever layout they came from. Each
/// part is its bytes, exactly as long as it says it is.
///
/// Fields are crate-private so external callers can only construct `Parts`
/// through validated constructors ([`Parts::new`], [`Parts::try_from_slices`],
/// [`Parts::empty`], [`parse_relative`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Parts<'a> {
    pub(crate) control: u16,
    pub(crate) owner: Option<&'a [u8]>,
    pub(crate) group: Option<&'a [u8]>,
    pub(crate) sacl: Option<&'a [u8]>,
    pub(crate) dacl: Option<&'a [u8]>,
}

impl<'a> Parts<'a> {
    /// Construct validated descriptor parts from pre-validated SID and ACL references.
    pub const fn new(
        control: u16,
        owner: Option<SidRef<'a>>,
        group: Option<SidRef<'a>>,
        sacl: Option<AclRef<'a>>,
        dacl: Option<AclRef<'a>>,
    ) -> Self {
        Self {
            control,
            owner: match owner {
                Some(s) => Some(s.as_bytes()),
                None => None,
            },
            group: match group {
                Some(s) => Some(s.as_bytes()),
                None => None,
            },
            sacl: match sacl {
                Some(a) => Some(a.as_bytes()),
                None => None,
            },
            dacl: match dacl {
                Some(a) => Some(a.as_bytes()),
                None => None,
            },
        }
    }

    /// Construct and validate descriptor parts from raw byte slices.
    pub fn try_from_slices(
        control: u16,
        owner: Option<&'a [u8]>,
        group: Option<&'a [u8]>,
        sacl: Option<&'a [u8]>,
        dacl: Option<&'a [u8]>,
    ) -> Result<Self, Invalid> {
        let owner = match owner {
            Some(s) => Some(SidRef::parse(s).ok_or(Invalid::Sid)?),
            None => None,
        };
        let group = match group {
            Some(s) => Some(SidRef::parse(s).ok_or(Invalid::Sid)?),
            None => None,
        };
        let sacl = match sacl {
            Some(a) => Some(AclRef::parse(a).ok_or(Invalid::Acl)?),
            None => None,
        };
        let dacl = match dacl {
            Some(a) => Some(AclRef::parse(a).ok_or(Invalid::Acl)?),
            None => None,
        };
        Ok(Self::new(control, owner, group, sacl, dacl))
    }

    /// Descriptor control flags (`SE_*`).
    pub const fn control(&self) -> u16 {
        self.control
    }

    /// Owner SID bytes, if present.
    pub const fn owner(&self) -> Option<&'a [u8]> {
        self.owner
    }

    /// Primary group SID bytes, if present.
    pub const fn group(&self) -> Option<&'a [u8]> {
        self.group
    }

    /// SACL bytes, if present.
    pub const fn sacl(&self) -> Option<&'a [u8]> {
        self.sacl
    }

    /// DACL bytes, if present.
    pub const fn dacl(&self) -> Option<&'a [u8]> {
        self.dacl
    }

    /// Return a copy of `self` with its DACL replaced by a validated [`AclRef`].
    #[must_use]
    pub const fn with_dacl(self, dacl: Option<AclRef<'a>>) -> Self {
        Self {
            dacl: match dacl {
                Some(a) => Some(a.as_bytes()),
                None => None,
            },
            ..self
        }
    }
}

impl Parts<'_> {
    /// The sum of the parts' lengths, each rounded up to four bytes.
    pub fn parts_length(&self) -> usize {
        [self.owner, self.group, self.sacl, self.dacl]
            .iter()
            .flatten()
            .map(|part| aligned(part.len()))
            .sum()
    }

    /// How long the self-relative form is.
    pub fn relative_length(&self) -> usize {
        RELATIVE_HEADER + self.parts_length()
    }

    /// Write the self-relative form into `out`
    /// (`RtlAbsoluteToSelfRelativeSD`): the header, then SACL, DACL,
    /// owner and group. `Err` with the length needed if `out` is short.
    pub fn write_relative(&self, out: &mut [u8]) -> Result<usize, usize> {
        self.write_ordered(out, false)
    }

    /// Write the self-relative form into any [`nk_pod::ByteSink`].
    pub fn write_relative_to(
        &self,
        out: &mut (impl nk_pod::ByteSink + ?Sized),
    ) -> Result<usize, usize> {
        self.write_ordered(out, false)
    }

    /// Write the self-relative form into `out` as a query of an
    /// object's security lays it out (`SeQuerySecurityDescriptorInfo`):
    /// the header, then owner, group, DACL and SACL. `Err` with the
    /// length needed if `out` is short.
    pub fn write_queried(&self, out: &mut [u8]) -> Result<usize, usize> {
        self.write_ordered(out, true)
    }

    /// The self-relative form, the SIDs before the lists or after.
    fn write_ordered(
        &self,
        out: &mut (impl nk_pod::ByteSink + ?Sized),
        sids_first: bool,
    ) -> Result<usize, usize> {
        let total = self.relative_length();
        if out.cap() < total {
            return Err(total);
        }
        if !out.fill_at(0, total, 0)
            || !out.put_u8(0, SECURITY_DESCRIPTOR_REVISION)
            || !out.put_u16_le(2, self.control | SE_SELF_RELATIVE)
        {
            return Err(total);
        }
        let mut at = RELATIVE_HEADER;
        // (the part, where in the header its offset goes)
        let (owner, group) = ((self.owner, 4), (self.group, 8));
        let (sacl, dacl) = ((self.sacl, 12), (self.dacl, 16));
        let order = if sids_first {
            [owner, group, dacl, sacl]
        } else {
            [sacl, dacl, owner, group]
        };
        for (part, field) in order {
            if let Some(part) = part {
                if !out.put_at(at, part) || !out.put_u32_le(field, at as u32) {
                    return Err(total);
                }
                at += aligned(part.len());
            }
        }
        Ok(total)
    }
}

/// `SECURITY_INFORMATION` bits: which parts of a descriptor a request
/// is about.
pub const OWNER_SECURITY_INFORMATION: u32 = 1;
pub const GROUP_SECURITY_INFORMATION: u32 = 2;
pub const DACL_SECURITY_INFORMATION: u32 = 4;
pub const SACL_SECURITY_INFORMATION: u32 = 8;
pub const LABEL_SECURITY_INFORMATION: u32 = 0x10;

/// What is wrong with a descriptor's parts, as the status Windows gives
/// for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// `STATUS_INVALID_SID`
    Sid,
    /// `STATUS_INVALID_ACL`
    Acl,
}

impl<'a> Parts<'a> {
    /// This descriptor as its control bits say to read it: an ACL not
    /// marked present is not there, whatever the field holds.
    #[must_use]
    pub fn present(&self) -> Parts<'a> {
        let mut parts = *self;
        if parts.control & SE_DACL_PRESENT == 0 {
            parts.dacl = None;
        }
        if parts.control & SE_SACL_PRESENT == 0 {
            parts.sacl = None;
        }
        parts
    }

    /// This descriptor with the parts `information` names replaced by
    /// those of `new`, control bits included: what setting an object's
    /// security does to the descriptor it has.
    #[must_use]
    pub fn replaced(&self, new: &Parts<'a>, information: u32) -> Parts<'a> {
        self.merged(
            new,
            information,
            SE_DACL_PRESENT | SE_DACL_DEFAULTED,
            SE_SACL_PRESENT | SE_SACL_DEFAULTED,
        )
    }

    /// The parts `information` names and nothing else, each with every
    /// control bit that describes it: what querying an object's security
    /// copies out.
    #[must_use]
    pub fn selected(&self, information: u32) -> Parts<'a> {
        Parts::default().merged(
            self,
            information,
            SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED,
            SE_SACL_PRESENT | SE_SACL_DEFAULTED | SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED,
        )
    }

    /// This descriptor with the parts `information` names taken from
    /// `new`, along with their control bits: `dacl_bits` and `sacl_bits`
    /// for the lists, the "defaulted" bit for owner and group.
    fn merged(
        &self,
        new: &Parts<'a>,
        information: u32,
        dacl_bits: u16,
        sacl_bits: u16,
    ) -> Parts<'a> {
        let mut merged = *self;
        let mut take = |bit: u32, control: u16| {
            let chosen = information & bit != 0;
            if chosen {
                merged.control = merged.control & !control | new.control & control;
            }
            chosen
        };
        if take(OWNER_SECURITY_INFORMATION, SE_OWNER_DEFAULTED) {
            merged.owner = new.owner;
        }
        if take(GROUP_SECURITY_INFORMATION, SE_GROUP_DEFAULTED) {
            merged.group = new.group;
        }
        if take(DACL_SECURITY_INFORMATION, dacl_bits) {
            merged.dacl = new.dacl;
        }
        if take(SACL_SECURITY_INFORMATION, sacl_bits) {
            merged.sacl = new.sacl;
        }
        merged
    }
}

/// Bounding byte span of a self-relative security descriptor from its header
/// `control` word and `[owner, group, sacl, dacl]` `(offset, length)` pairs.
///
/// Unlike `RtlLengthSecurityDescriptor` (which sums aligned part lengths and
/// ignores gaps or non-present SACLs sitting in front of another part), this
/// returns the minimum buffer length starting at byte 0 that contains the
/// header and every present part, matching `RtlValidRelativeSecurityDescriptor`
/// on Windows 10 19045.2006. Returns `None` if not self-relative, if any
/// present offset is `< RELATIVE_HEADER` or unaligned, if a present part has
/// zero length, or on arithmetic overflow.
pub fn relative_sd_span(control: u16, parts: [(usize, usize); 4]) -> Option<usize> {
    if control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    let mut span = RELATIVE_HEADER;
    for (i, (offset, len)) in parts.into_iter().enumerate() {
        if i == 2 && control & SE_SACL_PRESENT == 0 {
            continue;
        }
        if i == 3 && control & SE_DACL_PRESENT == 0 {
            continue;
        }
        if offset == 0 {
            continue;
        }
        if offset < RELATIVE_HEADER || offset % 4 != 0 || len == 0 {
            return None;
        }
        let end = offset.checked_add(len)?;
        span = span.max(end);
    }
    Some(span)
}

/// Read a self-relative descriptor. `None` if a part lies outside the
/// block or is not what it should be.
pub fn parse_relative(block: &[u8]) -> Option<Parts<'_>> {
    let control = u16_at(block, 2)?;
    if block.len() < RELATIVE_HEADER || control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    let offset = |field: usize| {
        Some(u32::from_le_bytes(block.get(field..field + 4)?.try_into().ok()?) as usize)
    };
    let sid = |field: usize| -> Option<Option<&[u8]>> {
        match offset(field)? {
            0 => Some(None),
            at => {
                let rest = block.get(at..)?;
                Some(Some(&rest[..valid_sid(rest)?]))
            }
        }
    };
    let acl = |present: bool, field: usize| -> Option<Option<&[u8]>> {
        if !present {
            return Some(None);
        }
        match offset(field)? {
            0 => Some(None),
            at => {
                let rest = block.get(at..)?;
                Some(Some(&rest[..acl_header(rest)?.0]))
            }
        }
    };
    Some(Parts {
        control,
        owner: sid(4)?,
        group: sid(8)?,
        sacl: acl(control & SE_SACL_PRESENT != 0, 12)?,
        dacl: acl(control & SE_DACL_PRESENT != 0, 16)?,
    })
}

/// Validate a self-relative security descriptor contained within `block`
/// (`RtlValidRelativeSecurityDescriptor`), checking revision, alignment,
/// bounds of every present part, ACL integrity, and `required_info` bits.
pub fn valid_relative_sd(block: &[u8], required_info: u32) -> bool {
    if block.len() < RELATIVE_HEADER || block[0] != SECURITY_DESCRIPTOR_REVISION {
        return false;
    }
    let Some(control) = u16_at(block, 2) else {
        return false;
    };
    if control & SE_SELF_RELATIVE == 0 {
        return false;
    }
    let offset = |field: usize| -> usize {
        u32::from_le_bytes([
            block[field],
            block[field + 1],
            block[field + 2],
            block[field + 3],
        ]) as usize
    };
    let owner_off = offset(4);
    let group_off = offset(8);
    let sacl_off = offset(12);
    let dacl_off = offset(16);

    if required_info & OWNER_SECURITY_INFORMATION != 0 && owner_off == 0 {
        return false;
    }
    if required_info & GROUP_SECURITY_INFORMATION != 0 && group_off == 0 {
        return false;
    }
    if required_info & DACL_SECURITY_INFORMATION != 0 && control & SE_DACL_PRESENT == 0 {
        return false;
    }
    if required_info & SACL_SECURITY_INFORMATION != 0 && control & SE_SACL_PRESENT == 0 {
        return false;
    }

    for sid_off in [owner_off, group_off] {
        if sid_off != 0 {
            if sid_off < RELATIVE_HEADER || sid_off % 4 != 0 {
                return false;
            }
            let Some(rest) = block.get(sid_off..) else {
                return false;
            };
            if valid_sid(rest).is_none() {
                return false;
            }
        }
    }

    for (present, acl_off) in [
        (control & SE_SACL_PRESENT != 0, sacl_off),
        (control & SE_DACL_PRESENT != 0, dacl_off),
    ] {
        if present && acl_off != 0 {
            if acl_off < RELATIVE_HEADER || acl_off % 4 != 0 {
                return false;
            }
            let Some(rest) = block.get(acl_off..) else {
                return false;
            };
            if acl_used(rest).is_none() {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system() -> Vec<u8> {
        let (bytes, len) = sid(5, &[18]);
        bytes[..len].to_vec()
    }

    fn admins() -> Vec<u8> {
        let (bytes, len) = sid(5, &[32, 544]);
        bytes[..len].to_vec()
    }

    fn empty_acl(room: usize) -> Vec<u8> {
        let mut acl = vec![0u8; room];
        acl[0] = ACL_REVISION;
        acl[2..4].copy_from_slice(&(room as u16).to_le_bytes());
        acl
    }

    #[test]
    fn well_known_sids() {
        // S-1-5-18, the system.
        assert_eq!(system(), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        // S-1-5-32-544, administrators.
        assert_eq!(
            admins(),
            [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]
        );
        // S-1-1-0, everyone.
        let (world, len) = sid(1, &[0]);
        assert_eq!((len, &world[..8]), (12, &[1, 1, 0, 0, 0, 0, 0, 1][..]));
        assert_eq!(sid_length(0), 8);
        assert_eq!(valid_sid(&system()), Some(12));
        assert_eq!(valid_sid(&admins()), Some(16));
    }

    #[test]
    fn what_is_not_a_sid() {
        assert_eq!(valid_sid(&[]), None);
        assert_eq!(valid_sid(&[1]), None);
        assert_eq!(valid_sid(&system()[..11]), None, "cut short");
        let mut wrong = system();
        wrong[0] = 2;
        assert_eq!(valid_sid(&wrong), None, "another revision");
        let mut many = vec![1, 16];
        many.resize(8 + 64, 0);
        assert_eq!(valid_sid(&many), None, "too many sub-authorities");
    }

    #[test]
    fn entries_are_appended_until_the_list_is_full() {
        let mut acl = empty_acl(64);
        assert_eq!(acl_used(&acl), Some(8));
        assert_eq!(
            add_access_allowed(&mut acl, 2, 0x1000_0000, &system()),
            Ok(())
        );
        assert_eq!(
            add_access_allowed(&mut acl, 2, 0x1000_0000, &admins()),
            Ok(())
        );
        // Two entries: 8 + 12 and 8 + 16 bytes after the header.
        assert_eq!(
            (u16_at(&acl, 4), acl_used(&acl)),
            (Some(2), Some(8 + 20 + 24))
        );
        // The first entry, byte for byte.
        assert_eq!(acl[8..16], [0, 0, 20, 0, 0, 0, 0, 0x10]);
        assert_eq!(acl[16..28], system()[..]);
        // 12 bytes are left: not enough for another.
        assert_eq!(
            add_access_allowed(&mut acl, 2, 1, &system()),
            Err(AclError::NoRoom)
        );
        assert_eq!(u16_at(&acl, 4), Some(2), "a refused entry changes nothing");
        // Exactly enough room is enough.
        let mut exact = empty_acl(8 + 20);
        assert_eq!(add_access_allowed(&mut exact, 2, 1, &system()), Ok(()));
        assert_eq!(
            add_access_allowed(&mut exact, 2, 1, &system()),
            Err(AclError::NoRoom)
        );
    }

    #[test]
    fn requests_that_are_refused() {
        let mut acl = empty_acl(64);
        assert_eq!(
            add_access_allowed(&mut acl, 7, 1, &system()),
            Err(AclError::RevisionMismatch)
        );
        assert_eq!(
            add_access_allowed(&mut acl, 2, 1, &system()[..5]),
            Err(AclError::InvalidSid)
        );
        let mut newer = empty_acl(64);
        newer[0] = 9;
        assert_eq!(
            add_access_allowed(&mut newer, 2, 1, &system()),
            Err(AclError::RevisionMismatch)
        );
        // A list that claims to be larger than its storage.
        let mut lying = empty_acl(64);
        lying[2..4].copy_from_slice(&200u16.to_le_bytes());
        assert_eq!(
            add_access_allowed(&mut lying, 2, 1, &system()),
            Err(AclError::InvalidAcl)
        );
        // A list whose entries run past its end.
        let mut broken = empty_acl(64);
        broken[4] = 3;
        assert_eq!(acl_used(&broken), None);
        assert_eq!(
            add_access_allowed(&mut broken, 2, 1, &system()),
            Err(AclError::InvalidAcl)
        );
        // A higher revision of entry raises the list's.
        assert_eq!(add_access_allowed(&mut acl, 4, 1, &system()), Ok(()));
        assert_eq!(acl[0], 4);
        assert_eq!(
            add_access_allowed(&mut [], 2, 1, &system()),
            Err(AclError::RevisionMismatch)
        );
    }

    #[test]
    fn a_descriptor_survives_the_self_relative_form() {
        let mut acl = empty_acl(64);
        add_access_allowed(&mut acl, 2, 0x1000_0000, &system()).unwrap();
        let (owner, group) = (admins(), system());
        let parts = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(&owner),
            group: Some(&group),
            sacl: None,
            dacl: Some(&acl),
        };
        assert_eq!(parts.relative_length(), 20 + 64 + 16 + 12);
        let mut block = [0xEEu8; 200];
        // Too short: told how long.
        assert_eq!(parts.write_relative(&mut block[..50]), Err(112));
        assert_eq!(parts.write_relative(&mut []), Err(112));
        assert_eq!(parts.write_relative(&mut block), Ok(112));
        // Header: revision 1, the control bits plus "self-relative";
        // DACL right after the header, then owner, then group.
        assert_eq!(block[..4], [1, 0, 0x04, 0x80]);
        let field = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
        assert_eq!((field(4), field(8), field(12), field(16)), (84, 100, 0, 20));
        assert_eq!(block[112], 0xEE, "nothing past the length reported");
        let back = parse_relative(&block[..112]).unwrap();
        assert_eq!(back.control, SE_DACL_PRESENT | SE_SELF_RELATIVE);
        assert_eq!(
            (back.owner, back.group, back.sacl),
            (Some(&owner[..]), Some(&group[..]), None)
        );
        assert_eq!(back.dacl, Some(&acl[..]));
    }

    #[test]
    fn setting_security_replaces_only_the_parts_named() {
        let (mut old_acl, mut new_acl) = (empty_acl(32), empty_acl(40));
        add_access_allowed(&mut old_acl, 2, 1, &system()).unwrap();
        add_access_allowed(&mut new_acl, 2, 2, &admins()).unwrap();
        let (sys, adm) = (system(), admins());
        let old = Parts {
            control: SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_OWNER_DEFAULTED,
            owner: Some(&sys),
            group: Some(&sys),
            sacl: None,
            dacl: Some(&old_acl),
        };
        let new = Parts {
            control: SE_DACL_PRESENT | SE_GROUP_DEFAULTED | SE_SACL_PRESENT,
            owner: Some(&adm),
            group: None,
            sacl: Some(&new_acl),
            dacl: Some(&new_acl),
        };
        // Nothing named: nothing changes.
        let same = old.replaced(&new, 0);
        assert_eq!(
            (same.control, same.owner, same.dacl),
            (old.control, old.owner, old.dacl)
        );
        // The DACL alone: it and its two control bits.
        let dacl = old.replaced(&new, DACL_SECURITY_INFORMATION);
        assert_eq!(dacl.dacl, Some(&new_acl[..]));
        assert_eq!(dacl.control, SE_DACL_PRESENT | SE_OWNER_DEFAULTED);
        assert_eq!(
            (dacl.owner, dacl.group, dacl.sacl),
            (old.owner, old.group, None)
        );
        // Everything.
        let all = old.replaced(&new, 0xF);
        assert_eq!((all.owner, all.group), (Some(&adm[..]), None));
        assert_eq!(
            (all.sacl, all.dacl),
            (Some(&new_acl[..]), Some(&new_acl[..]))
        );
        assert_eq!(all.control, new.control);
        // Owner and group, one at a time.
        assert_eq!(
            old.replaced(&new, OWNER_SECURITY_INFORMATION).control,
            SE_DACL_PRESENT | SE_DACL_DEFAULTED
        );
        let group = old.replaced(&new, GROUP_SECURITY_INFORMATION);
        assert_eq!((group.group, group.owner), (None, old.owner));
        assert_eq!(group.control, old.control | SE_GROUP_DEFAULTED);
        assert_eq!(
            old.replaced(&new, SACL_SECURITY_INFORMATION).sacl,
            Some(&new_acl[..])
        );
    }

    #[test]
    fn an_acl_not_marked_present_is_not_there() {
        let acl = empty_acl(8);
        let both = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            sacl: Some(&acl),
            dacl: Some(&acl),
            ..Parts::default()
        };
        let kept = both.present();
        assert_eq!((kept.sacl, kept.dacl), (Some(&acl[..]), Some(&acl[..])));
        let dacl_only = Parts {
            control: SE_DACL_PRESENT,
            ..both
        }
        .present();
        assert_eq!((dacl_only.sacl, dacl_only.dacl), (None, Some(&acl[..])));
        let neither = Parts { control: 0, ..both }.present();
        assert!(neither.sacl.is_none() && neither.dacl.is_none());
    }

    #[test]
    fn an_empty_descriptor_is_just_a_header() {
        let parts = Parts::default();
        let mut block = [0u8; 20];
        assert_eq!(parts.write_relative(&mut block), Ok(20));
        assert_eq!(block[..4], [1, 0, 0, 0x80]);
        let back = parse_relative(&block).unwrap();
        assert!(back.owner.is_none() && back.dacl.is_none());
        assert_eq!(aligned(0), 0);
        assert_eq!((aligned(13), aligned(16)), (16, 16));
    }

    #[test]
    fn a_damaged_self_relative_descriptor_is_refused() {
        assert!(parse_relative(&[]).is_none());
        assert!(
            parse_relative(&[1, 0, 0, 0x80]).is_none(),
            "shorter than its header"
        );
        let mut absolute = [0u8; 20];
        absolute[0] = 1;
        assert!(
            parse_relative(&absolute).is_none(),
            "not marked self-relative"
        );
        let mut block = [0u8; 40];
        Parts::default().write_relative(&mut block[..20]).unwrap();
        // An owner offset past the end; one pointing at what is no SID.
        block[4] = 200;
        assert!(parse_relative(&block).is_none());
        block[4] = 20;
        assert!(parse_relative(&block).is_none());
        // A DACL offset pointing at what is no ACL (when marked present).
        block[2] |= SE_DACL_PRESENT as u8;
        block[4] = 0;
        block[16] = 24;
        assert!(parse_relative(&block).is_none());
        // With SE_SACL_PRESENT clear, a non-zero Sacl offset is ignored while
        // a present DACL placed behind it still parses.
        let mut gapped = [0u8; 76];
        gapped[0] = SECURITY_DESCRIPTOR_REVISION;
        gapped[2..4].copy_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        gapped[12..16].copy_from_slice(&20u32.to_le_bytes());
        gapped[16..20].copy_from_slice(&48u32.to_le_bytes());
        let dacl = empty_acl(28);
        gapped[48..76].copy_from_slice(&dacl);
        assert!(valid_relative_sd(&gapped, 0));
        let parsed = parse_relative(&gapped).unwrap();
        assert!(parsed.sacl.is_none());
        assert_eq!(parsed.dacl, Some(dacl.as_slice()));
    }

    #[test]
    fn relative_sd_span_covers_gaps_and_rejects_bad_offsets() {
        let ctrl = SE_SELF_RELATIVE | SE_DACL_PRESENT;
        // Header only.
        assert_eq!(relative_sd_span(SE_SELF_RELATIVE, [(0, 0); 4]), Some(20));
        // Compact owner@20(12) + dacl@32(28) -> 60.
        assert_eq!(
            relative_sd_span(ctrl, [(20, 12), (0, 0), (0, 0), (32, 28)]),
            Some(60)
        );
        // Hidden SACL@20 (SE_SACL_PRESENT clear) + DACL@48(28) -> 76.
        assert_eq!(
            relative_sd_span(ctrl, [(0, 0), (0, 0), (20, 28), (48, 28)]),
            Some(76)
        );
        // Hidden SACL with bogus offset is ignored when SE_SACL_PRESENT clear.
        assert_eq!(
            relative_sd_span(ctrl, [(0, 0), (0, 0), (12, 0), (48, 28)]),
            Some(76)
        );
        // Present SACL@20(28) + non-present DACL -> 48.
        assert_eq!(
            relative_sd_span(
                SE_SELF_RELATIVE | SE_SACL_PRESENT,
                [(0, 0), (0, 0), (20, 28), (48, 28)]
            ),
            Some(48)
        );
        // Non-self-relative, offset inside header, unaligned, zero len, overflow.
        assert_eq!(
            relative_sd_span(SE_DACL_PRESENT, [(20, 12), (0, 0), (0, 0), (0, 0)]),
            None
        );
        assert_eq!(
            relative_sd_span(ctrl, [(16, 12), (0, 0), (0, 0), (0, 0)]),
            None
        );
        assert_eq!(
            relative_sd_span(ctrl, [(22, 12), (0, 0), (0, 0), (0, 0)]),
            None
        );
        assert_eq!(
            relative_sd_span(ctrl, [(20, 0), (0, 0), (0, 0), (0, 0)]),
            None
        );
        assert_eq!(
            relative_sd_span(ctrl, [(usize::MAX - 3, 12), (0, 0), (0, 0), (0, 0)]),
            None
        );
        // Large `len` near `usize::MAX` must not overflow or wrap, and an
        // unaligned `AclSize` must not round past the caller's buffer end.
        assert_eq!(
            relative_sd_span(ctrl, [(20, usize::MAX - 1), (0, 0), (0, 0), (0, 0)]),
            None
        );
        assert_eq!(
            relative_sd_span(ctrl, [(0, 0), (0, 0), (0, 0), (20, 10)]),
            Some(30)
        );
    }

    #[test]
    fn valid_relative_sd_checks_bounds_and_required_parts() {
        let owner = system();
        let mut dacl = empty_acl(64);
        add_access_allowed_ex(&mut dacl, u32::from(ACL_REVISION), 0x03, 0x100, &owner).unwrap();
        assert_eq!(dacl[9], 0x03);
        let parts = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(&owner),
            group: None,
            sacl: None,
            dacl: Some(&dacl),
        };
        let mut buf = vec![0u8; parts.relative_length()];
        parts.write_relative(&mut buf).unwrap();
        assert!(valid_relative_sd(&buf, 0));
        assert!(valid_relative_sd(
            &buf,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        ));
        assert!(!valid_relative_sd(&buf, GROUP_SECURITY_INFORMATION));
        assert!(!valid_relative_sd(&buf, SACL_SECURITY_INFORMATION));
        // Truncated descriptor fails validation.
        assert!(!valid_relative_sd(&buf[..buf.len() - 4], 0));
    }

    fn trust_sid(level: u32, kind: u32) -> Vec<u8> {
        let mut sid = vec![1u8, 2, 0, 0, 0, 0, 0, 19];
        sid.extend_from_slice(&level.to_le_bytes());
        sid.extend_from_slice(&kind.to_le_bytes());
        sid
    }

    #[test]
    fn process_trust_label_ace_appends_and_validates() {
        // S-1-19-512-4096 (protected process light / Windows trust label SID).
        let sid = trust_sid(512, 4096);
        let t = SYSTEM_PROCESS_TRUST_LABEL_ACE;
        let rev = u32::from(ACL_REVISION);
        let mut acl = empty_acl(128);
        add_process_trust_label_ace(&mut acl, rev, 0x02, &sid, t, 0x0002_0000).unwrap();
        assert_eq!(acl[4..6], 1u16.to_le_bytes());
        assert_eq!(acl[8], SYSTEM_PROCESS_TRUST_LABEL_ACE);
        assert_eq!(acl[9], 0x02);
        assert_eq!(acl[10..12], ((8 + sid.len()) as u16).to_le_bytes());
        assert_eq!(acl[12..16], 0x0002_0000u32.to_le_bytes());
        assert_eq!(&acl[16..16 + sid.len()], sid.as_slice());
        // Any revision up to 4 is taken; the list keeps the higher.
        add_process_trust_label_ace(&mut acl, 1, 0, &sid, t, 0).unwrap();
        assert_eq!(acl[0], ACL_REVISION);
        // S-1-19-0-0 (no trust) is a trust label too.
        add_process_trust_label_ace(&mut acl, rev, 0, &trust_sid(0, 0), t, 0).unwrap();
    }

    #[test]
    fn process_trust_label_ace_refuses_as_windows_does() {
        let sid = trust_sid(512, 4096);
        let t = SYSTEM_PROCESS_TRUST_LABEL_ACE;
        let rev = u32::from(ACL_REVISION);
        let mut acl = empty_acl(64);
        let add = |acl: &mut [u8], rev, flags, sid: &[u8], kind, mask| {
            add_process_trust_label_ace(acl, rev, flags, sid, kind, mask)
        };
        let mut small = empty_acl(12);
        assert_eq!(add(&mut small, rev, 0, &sid, t, 0), Err(AclError::NoRoom));
        assert_eq!(
            add(&mut acl, 5, 0, &sid, t, 0),
            Err(AclError::RevisionMismatch)
        );
        assert_eq!(
            add(&mut acl, rev, 0, &[0, 0], t, 0),
            Err(AclError::InvalidSid)
        );
        // Only the trust label type, a trust label SID, the ACE flags
        // that exist, and a mask with no generic bits.
        assert_eq!(
            add(&mut acl, rev, 0, &sid, 0x11, 0),
            Err(AclError::InvalidParameter)
        );
        assert_eq!(
            add(&mut acl, rev, 0, &system(), t, 0),
            Err(AclError::InvalidParameter)
        );
        assert_eq!(
            add(&mut acl, rev, 0, &trust_sid(0, 1), t, 0),
            Err(AclError::InvalidParameter)
        );
        assert_eq!(
            add(&mut acl, rev, 0x20, &sid, t, 0),
            Err(AclError::InvalidParameter)
        );
        assert_eq!(
            add(&mut acl, rev, 0, &sid, t, 0x1000_0000),
            Err(AclError::InvalidParameter)
        );
        // A list that is not one is refused before anything else.
        assert_eq!(
            add(&mut [0u8; 4], rev, 0, &sid, 0x11, 0),
            Err(AclError::InvalidAcl)
        );
        assert_eq!(acl[4..6], 0u16.to_le_bytes());
    }

    #[test]
    fn security_parsers_survive_truncation_corruption_and_prng_sweep() {
        let base_sd = crate::lib::security::sddl::parse(
            "O:SYG:BAD:(D;;GA;;;AN)(A;OICI;GA;;;SY)(A;;GRGX;;;WD)",
        )
        .expect("sample SDDL parses");
        let base_parts = parse_relative(&base_sd).expect("parsed SDDL parts");
        let mut sacl = empty_acl(64);
        add_process_trust_label_ace(
            &mut sacl,
            u32::from(ACL_REVISION),
            0,
            &trust_sid(512, 4096),
            SYSTEM_PROCESS_TRUST_LABEL_ACE,
            0x0001,
        )
        .expect("trust label ACE");
        let full_parts = Parts {
            control: base_parts.control | SE_SACL_PRESENT,
            owner: base_parts.owner,
            group: base_parts.group,
            dacl: base_parts.dacl,
            sacl: Some(&sacl),
        };
        let mut sd = vec![0u8; full_parts.relative_length()];
        full_parts
            .write_relative(&mut sd)
            .expect("write relative SD");
        let tok = crate::lib::security::token::Token::system();
        let gm = crate::lib::security::access::GenericMapping {
            read: 0x0002_0001,
            write: 0x0002_0002,
            execute: 0x0002_0004,
            all: 0x001F_0007,
        };

        let exercise_sd = |bytes: &[u8]| {
            let _ = valid_relative_sd(bytes, 0);
            let _ = valid_relative_sd(
                bytes,
                OWNER_SECURITY_INFORMATION
                    | GROUP_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | SACL_SECURITY_INFORMATION,
            );
            let mut qbuf = [0u8; 256];
            if let Some(parts) = parse_relative(bytes) {
                if let Some(dacl) = parts.dacl {
                    let _ = acl_used(dacl);
                    for (i, ace) in crate::lib::security::acl::aces(dacl).enumerate() {
                        let _ = ace.basic();
                        let _ = crate::lib::security::acl::ace_offset(dacl, i);
                    }
                    let _ = crate::lib::security::acl::applied(dacl, &gm);
                }
                if let Some(owner) = parts.owner {
                    let _ = valid_sid(owner);
                    let _ = crate::lib::security::sid::app_container_sid_type(owner);
                    let _ = crate::lib::security::sid::app_container_parent(owner);
                }
                crate::lib::security::descriptor::query_security(
                    Some(&parts),
                    OWNER_SECURITY_INFORMATION
                        | GROUP_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | SACL_SECURITY_INFORMATION,
                    &mut qbuf,
                )
                .ok();
                let _ = crate::lib::security::access::access_check(
                    &crate::lib::security::access::Request {
                        descriptor: &parts,
                        token: &tok,
                        impersonation_level: None,
                        desired: 0x0001_0001,
                        previously_granted: 0,
                        mapping: gm,
                        kernel_mode: false,
                    },
                );
            }
        };

        // 1. Every truncation and every single-byte corruption of the sample SD.
        for len in 0..=sd.len() {
            exercise_sd(&sd[..len]);
        }
        let mut bad = sd.clone();
        for i in 0..sd.len() {
            let orig = sd[i];
            for mutated in [orig ^ 0xFF, 0x00, orig ^ 0x55] {
                bad[i] = mutated;
                exercise_sd(&bad);
            }
            bad[i] = orig;
        }

        // 2. Truncation + corruption of SIDs and ACLs directly.
        let sample_sid = system();
        for len in 0..=sample_sid.len() {
            let _ = valid_sid(&sample_sid[..len]);
            let _ = SidRef::parse(&sample_sid[..len]);
            let _ = Sid::from_slice(&sample_sid[..len]);
            let _ = crate::lib::security::sid::app_container_sid_type(&sample_sid[..len]);
            let _ = crate::lib::security::sid::app_container_parent(&sample_sid[..len]);
        }
        for len in 0..=sacl.len() {
            let _ = AclRef::parse(&sacl[..len]);
            let _ = Acl::from_slice(&sacl[..len]);
        }

        // 3. Seeded PRNG sweep over SD, SID, ACL, and SDDL parsers.
        let mut rng = 0x5E5E_C0DE_CAFE_BABEu64;
        let mut next = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut buf = Vec::new();
        buf.try_reserve_exact(256).unwrap();
        for iter in 0..5_000usize {
            buf.clear();
            if (iter & 1) == 0 {
                let cut = (next() as usize) % (sd.len() + 1);
                buf.extend_from_slice(&sd[..cut]);
                for _ in 0..1 + ((next() as usize) % 4) {
                    if !buf.is_empty() {
                        let idx = (next() as usize) % buf.len();
                        buf[idx] ^= (next() as u8) | 1;
                    }
                }
            } else {
                let n = (next() as usize) % 192;
                for _ in 0..n {
                    buf.push(next() as u8);
                }
            }
            exercise_sd(&buf);
            let _ = valid_sid(&buf);
            let _ = Sid::from_slice(&buf);
            let _ = Acl::from_slice(&buf);
            let _ = acl_used(&buf);
            let _ = crate::lib::security::sid::app_container_sid_type(&buf);
            let _ = crate::lib::security::sid::app_container_parent(&buf);
            if iter < 1_000 {
                // Build printable ASCII strings for SDDL parser fuzzing.
                let s: String = buf
                    .iter()
                    .take(96)
                    .map(|&b| char::from(0x20 + (b % 95)))
                    .collect();
                crate::lib::security::sddl::parse(&s).ok();
                crate::lib::security::sddl::parse_sid(&s).ok();
            }
        }
    }

    #[test]
    fn security_descriptor_rejects_header_overlapping_and_unaligned_offsets() {
        // Craft a 20-byte self-relative SD whose Owner offset points into the
        // 20-byte header at offset 1 (`bytes[1..9]` = `[1, 0, 0x80, ...]` which
        // passes `valid_sid` as a 0-sub-authority SID).
        let mut overlapping = alloc::vec![0u8; RELATIVE_HEADER];
        overlapping[0] = SECURITY_DESCRIPTOR_REVISION; // Revision = 1
        overlapping[1] = 1; // Sbz1 = 1 -> SID revision = 1 at offset 1
        overlapping[2..4].copy_from_slice(&SE_SELF_RELATIVE.to_le_bytes()); // byte 2 = 0 -> SubAuthorityCount = 0
        overlapping[4..8].copy_from_slice(&1u32.to_le_bytes()); // Owner offset = 1 (< 20)
        assert!(
            !valid_relative_sd(&overlapping, 0),
            "must reject owner offset overlapping 20-byte header"
        );

        // Unaligned offset (>= 20, but not 4-byte aligned).
        let mut unaligned = alloc::vec![0u8; RELATIVE_HEADER + 10];
        unaligned[0] = SECURITY_DESCRIPTOR_REVISION;
        unaligned[2..4].copy_from_slice(&SE_SELF_RELATIVE.to_le_bytes());
        unaligned[4..8].copy_from_slice(&21u32.to_le_bytes());
        unaligned[21] = 1;
        unaligned[22] = 0;
        assert!(
            !valid_relative_sd(&unaligned, 0),
            "must reject non-4-byte-aligned owner offset"
        );
    }

    #[test]
    fn validated_domain_types_reject_malformed_and_preserve_valid() {
        let sys_sid = Sid::new(5, &[18]).expect("S-1-5-18");
        assert_eq!(sys_sid.authority(), [0, 0, 0, 0, 0, 5]);
        assert_eq!(sys_sid.sub_authorities().collect::<Vec<_>>(), [18]);
        assert!(Sid::new(5, &[0; 16]).is_none());
        assert!(Sid::from_slice(&[]).is_none());
        let mut trailing = sys_sid.as_bytes().to_vec();
        trailing.push(0);
        assert!(Sid::from_slice(&trailing).is_none());

        let mut raw_acl = empty_acl(48);
        add_access_allowed(&mut raw_acl, 2, 0x1000_0000, &sys_sid).unwrap();
        let valid_acl = Acl::from_slice(&raw_acl).expect("valid ACL");
        assert_eq!(&*valid_acl, raw_acl.as_slice());
        let mut bad_acl = raw_acl.clone();
        bad_acl[4] = 9;
        assert!(Acl::from_slice(&bad_acl).is_none());
        let mut trailing_acl = raw_acl.clone();
        trailing_acl.push(0);
        assert!(Acl::from_slice(&trailing_acl).is_none());
    }
}
