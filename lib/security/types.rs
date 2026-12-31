//! Validated security domain types: [`Sid`], [`SidRef`], [`Acl`], [`AclRef`],
//! and [`SecurityDescriptor`].
//!
//! Every constructor validates the Windows wire layout (revision, sub-authority
//! count, exact length, ACL header and ACE walk, self-relative descriptor
//! bounds) so downstream security code operates on structurally sound values
//! without re-validating or panicking on short slices.

use crate::lib::security::{
    Invalid, Parts, SID_MAX_SUB_AUTHORITIES, acl_header, acl_used, parse_relative, sid, valid_sid,
};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;

/// A borrowed, structurally validated binary Windows SID.
///
/// Guaranteed to have revision `1`, at most 15 sub-authorities, and exact
/// length `8 + 4 * sub_authority_count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SidRef<'a>(&'a [u8]);

impl<'a> SidRef<'a> {
    /// Validate that `bytes` is an exact binary Windows SID.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        (valid_sid(bytes) == Some(bytes.len())).then_some(Self(bytes))
    }

    /// Validate a leading binary Windows SID at the start of `bytes`, trimming
    /// trailing bytes.
    pub fn parse_prefix(bytes: &'a [u8]) -> Option<Self> {
        let len = valid_sid(bytes)?;
        Some(Self(&bytes[..len]))
    }

    /// The SID's wire bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The SID revision (always `1`).
    pub const fn revision(&self) -> u8 {
        self.0[0]
    }

    /// Number of 32-bit sub-authorities (`0..=15`).
    pub const fn sub_authority_count(&self) -> u8 {
        self.0[1]
    }

    /// The 6-byte big-endian identifier authority.
    pub fn authority(&self) -> [u8; 6] {
        // Length is guaranteed >= 8 by construction.
        [
            self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]
    }

    /// Iterate the SID's 32-bit little-endian sub-authorities.
    pub fn sub_authorities(&self) -> impl Iterator<Item = u32> + 'a {
        self.0[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|sub| u32::from_le_bytes(*sub))
    }

    /// Clone into an owned [`Sid`].
    pub fn to_owned_sid(self) -> Sid {
        Sid(self.0.to_vec())
    }
}

impl Deref for SidRef<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl AsRef<[u8]> for SidRef<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for SidRef<'a> {
    type Error = Invalid;

    fn try_from(value: &'a [u8]) -> Result<Self, Self::Error> {
        Self::parse(value).ok_or(Invalid::Sid)
    }
}

impl PartialEq<[u8]> for SidRef<'_> {
    fn eq(&self, other: &[u8]) -> bool {
        self.0 == other
    }
}

impl PartialEq<&[u8]> for SidRef<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0 == *other
    }
}

impl PartialEq<Sid> for SidRef<'_> {
    fn eq(&self, other: &Sid) -> bool {
        self.0 == other.0.as_slice()
    }
}

/// An owned, structurally validated binary Windows SID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// Validate and adopt an owned byte buffer as an exact Windows SID.
    pub fn from_vec(bytes: Vec<u8>) -> Option<Self> {
        (valid_sid(&bytes) == Some(bytes.len())).then_some(Self(bytes))
    }

    /// Validate and clone an exact Windows SID from `bytes`.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        SidRef::parse(bytes).map(|r| r.to_owned_sid())
    }

    /// Validate and clone a leading Windows SID prefix from `bytes`.
    pub fn from_prefix(bytes: &[u8]) -> Option<Self> {
        SidRef::parse_prefix(bytes).map(|r| r.to_owned_sid())
    }

    /// Build a SID from a single-byte well-known authority and up to 15
    /// sub-authorities.
    pub fn new(authority: u8, sub_authorities: &[u32]) -> Option<Self> {
        if sub_authorities.len() > SID_MAX_SUB_AUTHORITIES {
            return None;
        }
        let (buf, len) = sid(authority, sub_authorities);
        Some(Self(buf[..len].to_vec()))
    }

    /// Borrow as a [`SidRef`].
    pub fn as_sid_ref(&self) -> SidRef<'_> {
        SidRef(&self.0)
    }

    /// The SID's wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Alias for [`Self::as_bytes`].
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Unwrap into the underlying byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The 6-byte big-endian identifier authority.
    pub fn authority(&self) -> [u8; 6] {
        self.as_sid_ref().authority()
    }

    /// Iterate the SID's 32-bit little-endian sub-authorities.
    pub fn sub_authorities(&self) -> impl Iterator<Item = u32> + '_ {
        self.0[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|sub| u32::from_le_bytes(*sub))
    }
}

impl Deref for Sid {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Sid {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for Sid {
    type Error = Invalid;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_vec(value).ok_or(Invalid::Sid)
    }
}

impl TryFrom<&[u8]> for Sid {
    type Error = Invalid;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(value).ok_or(Invalid::Sid)
    }
}

impl PartialEq<[u8]> for Sid {
    fn eq(&self, other: &[u8]) -> bool {
        self.0.as_slice() == other
    }
}

impl PartialEq<&[u8]> for Sid {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Sid {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.0.as_slice() == other.as_slice()
    }
}

impl PartialEq<Vec<u8>> for Sid {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.0 == *other
    }
}

impl PartialEq<SidRef<'_>> for Sid {
    fn eq(&self, other: &SidRef<'_>) -> bool {
        self.0.as_slice() == other.0
    }
}

/// A borrowed, structurally validated Windows ACL.
///
/// Guaranteed to have valid revision (`2..=4`), `AclSize == bytes.len()`, and
/// a sound ACE chain fitting within `AclSize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclRef<'a>(&'a [u8]);

impl<'a> AclRef<'a> {
    /// Validate that `bytes` is an exact, structurally sound Windows ACL.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (size, _) = acl_header(bytes)?;
        if size != bytes.len() || acl_used(bytes).is_none() {
            return None;
        }
        Some(Self(bytes))
    }

    /// Validate a leading Windows ACL prefix in `bytes`, trimming trailing bytes.
    pub fn parse_prefix(bytes: &'a [u8]) -> Option<Self> {
        let (size, _) = acl_header(bytes)?;
        let slice = bytes.get(..size)?;
        acl_used(slice)?;
        Some(Self(slice))
    }

    /// The ACL's wire bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Clone into an owned [`Acl`].
    pub fn to_owned_acl(self) -> Acl {
        Acl(self.0.to_vec())
    }
}

impl Deref for AclRef<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl AsRef<[u8]> for AclRef<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> TryFrom<&'a [u8]> for AclRef<'a> {
    type Error = Invalid;

    fn try_from(value: &'a [u8]) -> Result<Self, Self::Error> {
        Self::parse(value).ok_or(Invalid::Acl)
    }
}

impl PartialEq<[u8]> for AclRef<'_> {
    fn eq(&self, other: &[u8]) -> bool {
        self.0 == other
    }
}

/// An owned, structurally validated Windows ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl(Vec<u8>);

impl Acl {
    /// Validate and adopt an owned byte buffer as an exact Windows ACL.
    pub fn from_vec(bytes: Vec<u8>) -> Option<Self> {
        AclRef::parse(&bytes)?;
        Some(Self(bytes))
    }

    /// Validate and clone an exact Windows ACL from `bytes`.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        AclRef::parse(bytes).map(|r| r.to_owned_acl())
    }

    /// Borrow as an [`AclRef`].
    pub fn as_acl_ref(&self) -> AclRef<'_> {
        AclRef(&self.0)
    }

    /// The ACL's wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Alias for [`Self::as_bytes`].
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Unwrap into the underlying byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl Deref for Acl {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Acl {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for Acl {
    type Error = Invalid;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_vec(value).ok_or(Invalid::Acl)
    }
}

impl TryFrom<&[u8]> for Acl {
    type Error = Invalid;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(value).ok_or(Invalid::Acl)
    }
}

impl PartialEq<[u8]> for Acl {
    fn eq(&self, other: &[u8]) -> bool {
        self.0.as_slice() == other
    }
}

impl PartialEq<&[u8]> for Acl {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for Acl {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.0 == *other
    }
}

/// An owned, structurally validated self-relative Windows security descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityDescriptor(Vec<u8>);

impl SecurityDescriptor {
    /// Validate and adopt a self-relative security descriptor byte buffer.
    pub fn from_vec(bytes: Vec<u8>) -> Option<Self> {
        if !crate::lib::security::valid_relative_sd(&bytes, 0) {
            return None;
        }
        let parts = parse_relative(&bytes)?;
        parts.validate().ok()?;
        Some(Self(bytes))
    }

    /// Validate and clone a self-relative security descriptor from `bytes`.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if !crate::lib::security::valid_relative_sd(bytes, 0) {
            return None;
        }
        let parts = parse_relative(bytes)?;
        parts.validate().ok()?;
        Some(Self(bytes.to_vec()))
    }

    /// Serialize validated [`Parts`] into an owned self-relative descriptor.
    pub fn from_parts(parts: &Parts<'_>) -> Result<Self, Invalid> {
        parts.validate()?;
        let mut out = vec![0u8; parts.relative_length()];
        let written = parts.write_relative(&mut out);
        debug_assert_eq!(written, Ok(out.len()));
        Ok(Self(out))
    }

    /// The descriptor's self-relative wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Unwrap into the underlying byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// View the descriptor's parts without re-validating.
    pub fn parts(&self) -> Parts<'_> {
        parse_relative(&self.0).expect("SecurityDescriptor bytes are validated on construction")
    }
}

impl Deref for SecurityDescriptor {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecurityDescriptor {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for SecurityDescriptor {
    type Error = ();

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_vec(value).ok_or(())
    }
}

impl TryFrom<&[u8]> for SecurityDescriptor {
    type Error = ();

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(value).ok_or(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::security::{RELATIVE_HEADER, SE_SELF_RELATIVE, SECURITY_DESCRIPTOR_REVISION};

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
            SecurityDescriptor::from_slice(&overlapping).is_none(),
            "must reject owner offset overlapping 20-byte header"
        );
        assert!(
            SecurityDescriptor::from_vec(overlapping).is_none(),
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
            SecurityDescriptor::from_slice(&unaligned).is_none(),
            "must reject non-4-byte-aligned owner offset"
        );
    }

    #[test]
    fn domain_type_conversions_accessors_and_equality() {
        // Sid / SidRef constructors, accessors, Deref, AsRef, TryFrom, PartialEq.
        assert!(Sid::new(5, &[0u32; 16]).is_none());
        let sid = Sid::new(5, &[18]).unwrap();
        let raw_sid = sid.as_bytes().to_vec();
        assert_eq!(sid.as_slice(), raw_sid.as_slice());
        assert_eq!(sid.as_ref(), raw_sid.as_slice());
        assert_eq!(&*sid, raw_sid.as_slice());
        assert_eq!(sid.authority(), [0, 0, 0, 0, 0, 5]);
        assert_eq!(sid.sub_authorities().collect::<Vec<_>>(), [18]);

        let sid_ref = SidRef::try_from(raw_sid.as_slice()).unwrap();
        assert_eq!(sid_ref.revision(), 1);
        assert_eq!(sid_ref.sub_authority_count(), 1);
        assert_eq!(sid_ref.authority(), [0, 0, 0, 0, 0, 5]);
        assert_eq!(sid_ref.sub_authorities().collect::<Vec<_>>(), [18]);
        assert_eq!(sid_ref.as_bytes(), raw_sid.as_slice());
        assert_eq!(sid_ref.as_ref(), raw_sid.as_slice());
        assert_eq!(&*sid_ref, raw_sid.as_slice());
        assert!(sid_ref == *raw_sid.as_slice());
        assert!(sid_ref == raw_sid.as_slice());
        assert!(sid_ref == sid);
        assert!(sid == *raw_sid.as_slice());
        assert!(sid == raw_sid.as_slice());
        assert!(sid == raw_sid);
        assert!(sid == sid_ref);
        let raw_arr: [u8; 12] = raw_sid.as_slice().try_into().unwrap();
        assert!(sid == raw_arr);

        assert_eq!(Sid::try_from(raw_sid.clone()), Ok(sid.clone()));
        assert_eq!(Sid::try_from(raw_sid.as_slice()), Ok(sid.clone()));
        assert_eq!(SidRef::try_from(&[0u8; 2][..]), Err(Invalid::Sid));
        assert_eq!(Sid::try_from(vec![0u8; 2]), Err(Invalid::Sid));
        assert_eq!(Sid::try_from(&[0u8; 2][..]), Err(Invalid::Sid));
        let mut with_tail = raw_sid.clone();
        with_tail.extend_from_slice(&[0xAA, 0xBB]);
        assert_eq!(Sid::from_prefix(&with_tail), Some(sid.clone()));
        assert_eq!(sid.clone().into_bytes(), raw_sid);

        // Acl / AclRef constructors, accessors, Deref, AsRef, TryFrom, PartialEq.
        let mut raw_acl = [0u8; crate::lib::security::ACL_HEADER];
        raw_acl[0] = crate::lib::security::ACL_REVISION;
        raw_acl[2] = raw_acl.len() as u8;
        let acl_ref = AclRef::try_from(raw_acl.as_slice()).unwrap();
        assert_eq!(acl_ref.as_bytes(), raw_acl.as_slice());
        assert_eq!(acl_ref.as_ref(), raw_acl.as_slice());
        assert_eq!(&*acl_ref, raw_acl.as_slice());
        assert!(acl_ref == *raw_acl.as_slice());
        assert_eq!(AclRef::try_from(&[0u8; 4][..]), Err(Invalid::Acl));

        let acl = Acl::try_from(raw_acl.to_vec()).unwrap();
        assert_eq!(Acl::try_from(raw_acl.as_slice()), Ok(acl.clone()));
        assert_eq!(Acl::try_from(vec![0u8; 4]), Err(Invalid::Acl));
        assert_eq!(Acl::try_from(&[0u8; 4][..]), Err(Invalid::Acl));
        assert_eq!(acl.as_acl_ref(), acl_ref);
        assert_eq!(acl.as_bytes(), raw_acl.as_slice());
        assert_eq!(acl.as_slice(), raw_acl.as_slice());
        assert_eq!(acl.as_ref(), raw_acl.as_slice());
        assert_eq!(&*acl, raw_acl.as_slice());
        assert!(acl == *raw_acl.as_slice());
        assert!(acl == raw_acl.as_slice());
        assert!(acl == raw_acl.to_vec());
        assert_eq!(acl.into_bytes(), raw_acl.to_vec());

        // SecurityDescriptor constructors, accessors, Deref, AsRef, TryFrom.
        let parts = Parts::new(
            crate::lib::security::SE_DACL_PRESENT,
            Some(sid.as_sid_ref()),
            Some(sid.as_sid_ref()),
            None,
            Some(acl_ref),
        );
        let sd = SecurityDescriptor::from_parts(&parts).unwrap();
        let sd_bytes = sd.as_bytes().to_vec();
        assert_eq!(sd.as_ref(), sd_bytes.as_slice());
        assert_eq!(&*sd, sd_bytes.as_slice());
        assert_eq!(sd.parts().owner(), Some(raw_sid.as_slice()));
        assert_eq!(
            SecurityDescriptor::try_from(sd_bytes.clone()),
            Ok(sd.clone())
        );
        assert_eq!(
            SecurityDescriptor::try_from(sd_bytes.as_slice()),
            Ok(sd.clone())
        );
        assert_eq!(SecurityDescriptor::try_from(vec![0u8; 4]), Err(()));
        assert_eq!(SecurityDescriptor::try_from(&[0u8; 4][..]), Err(()));
        assert_eq!(sd.into_bytes(), sd_bytes);
    }
}
