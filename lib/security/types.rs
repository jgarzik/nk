//! Validated security domain types: [`Sid`], [`SidRef`], [`Acl`] and
//! [`AclRef`].
//!
//! Every constructor validates the Windows wire layout (revision, sub-authority
//! count, exact length, ACL header and ACE walk), so downstream security code
//! operates on structurally sound values without re-validating or panicking on
//! short slices.

use crate::lib::security::{SID_MAX_SUB_AUTHORITIES, acl_header, acl_used, sid, valid_sid};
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

    /// The SID's wire bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The 6-byte big-endian identifier authority.
    pub fn authority(&self) -> [u8; 6] {
        // Length is guaranteed >= 8 by construction.
        [
            self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]
    }

    /// Clone into an owned [`Sid`].
    pub fn to_owned_sid(self) -> Sid {
        Sid(self.0.to_vec())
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

    /// The ACL's wire bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Clone into an owned [`Acl`].
    pub fn to_owned_acl(self) -> Acl {
        Acl(self.0.to_vec())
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
}

impl Deref for Acl {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}
