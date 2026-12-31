//! What a token answers when asked about itself
//! (`SeQueryInformationToken`), as the bytes the caller receives.
//!
//! [SeQueryInformationToken] hands most classes back in a pool block it
//! allocates, and two (`TokenSessionId`, `TokenIntegrityLevel`) as "a
//! DWORD value (not a pointer to it)" stored where the block's address
//! would go. `token_information` returns which, with the bytes.
//!
//! A block that holds pointers (to a SID or an ACL later in the same
//! block) needs the address it will live at. The caller asks twice:
//! once with any `base` to learn the length, then, the block allocated,
//! with its address; it copies the second answer in.
//!
//! The layouts are the structures of `ntifs.h` for a 64-bit system
//! ([TOKEN_INFORMATION_CLASS] links each one): a count or pointers
//! first, the SIDs or the ACL packed after them in order.
//!
//! Which classes are values, that `TokenIsAppContainer` is one of them,
//! that a block is exactly as long as its parts, and that
//! `TokenImpersonationLevel` of a primary token fails with
//! `STATUS_INVALID_INFO_CLASS` are what Windows 10 19045.2006 showed the
//! conformance driver `nkc-se` (`oracle/nkc-se.txt`).
//!
//! INFERRED, for the conformance drivers: the variable parts follow the
//! fixed part in the order of the array; a token without a default
//! DACL answers a null pointer; `TokenGroups` includes the integrity
//! label.
//!
//! Not done: every other class (`TokenSource`, restricted SIDs, linked
//! tokens, claims, capabilities, ...).
//!
//! [SeQueryInformationToken]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryinformationtoken
//! [TOKEN_INFORMATION_CLASS]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class

use crate::lib::security::token::{SE_GROUP_INTEGRITY, SE_GROUP_LOGON_ID, Token, TokenType};
use alloc::vec::Vec;

/// `TOKEN_INFORMATION_CLASS` values answered here.
pub const TOKEN_USER: u32 = 1;
pub const TOKEN_GROUPS: u32 = 2;
pub const TOKEN_PRIVILEGES: u32 = 3;
pub const TOKEN_OWNER: u32 = 4;
pub const TOKEN_PRIMARY_GROUP: u32 = 5;
pub const TOKEN_DEFAULT_DACL: u32 = 6;
pub const TOKEN_TYPE: u32 = 8;
pub const TOKEN_IMPERSONATION_LEVEL: u32 = 9;
pub const TOKEN_STATISTICS: u32 = 10;
pub const TOKEN_RESTRICTED_SIDS: u32 = 11;
pub const TOKEN_SESSION_ID: u32 = 12;
pub const TOKEN_GROUPS_AND_PRIVILEGES: u32 = 13;
pub const TOKEN_SANDBOX_INERT: u32 = 14;
pub const TOKEN_ORIGIN: u32 = 16;
pub const TOKEN_ELEVATION_TYPE: u32 = 18;
pub const TOKEN_ELEVATION: u32 = 20;
pub const TOKEN_HAS_RESTRICTIONS: u32 = 21;
pub const TOKEN_ACCESS_INFORMATION_CLASS: u32 = 22;
pub const TOKEN_VIRTUALIZATION_ALLOWED: u32 = 23;
pub const TOKEN_VIRTUALIZATION_ENABLED: u32 = 24;
pub const TOKEN_INTEGRITY_LEVEL: u32 = 25;
pub const TOKEN_UI_ACCESS: u32 = 26;
pub const TOKEN_MANDATORY_POLICY: u32 = 27;
pub const TOKEN_LOGON_SID: u32 = 28;
pub const TOKEN_IS_APP_CONTAINER: u32 = 29;
pub const TOKEN_CAPABILITIES: u32 = 30;
pub const TOKEN_APP_CONTAINER_SID: u32 = 31;
pub const TOKEN_APP_CONTAINER_NUMBER: u32 = 32;
pub const TOKEN_USER_CLAIM_ATTRIBUTES: u32 = 33;
pub const TOKEN_DEVICE_CLAIM_ATTRIBUTES: u32 = 34;
pub const TOKEN_RESTRICTED_USER_CLAIM_ATTRIBUTES: u32 = 35;
pub const TOKEN_RESTRICTED_DEVICE_CLAIM_ATTRIBUTES: u32 = 36;
pub const TOKEN_DEVICE_GROUPS: u32 = 37;
pub const TOKEN_RESTRICTED_DEVICE_GROUPS: u32 = 38;
pub const TOKEN_SECURITY_ATTRIBUTES: u32 = 39;
pub const TOKEN_IS_RESTRICTED: u32 = 40;
pub const TOKEN_PROCESS_TRUST_LEVEL: u32 = 41;
pub const TOKEN_PRIVATE_NAME_SPACE: u32 = 42;
pub const TOKEN_SINGLETON_ATTRIBUTES: u32 = 43;
pub const TOKEN_BNO_ISOLATION: u32 = 44;
pub const TOKEN_CHILD_PROCESS_FLAGS: u32 = 45;
pub const TOKEN_IS_LESS_PRIVILEGED_APP_CONTAINER: u32 = 46;
pub const TOKEN_IS_SANDBOXED: u32 = 47;

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Information {
    /// A number, stored in the caller's variable itself.
    Value(u32),
    /// The contents of a pool block, whose address the caller's
    /// variable receives.
    Block(Vec<u8>),
}

/// Why there is no answer, as the status Windows gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryError {
    /// `STATUS_INVALID_INFO_CLASS`
    InvalidInfoClass,
    /// `STATUS_NOT_FOUND`
    NotFound,
}

/// `SeQueryInformationToken`: what `token` answers for `class`. `base`
/// is the address a block will have; pointers in it are made from it.
pub fn token_information(token: &Token, class: u32, base: u64) -> Result<Information, QueryError> {
    let block = match class {
        // TOKEN_USER: one SID_AND_ATTRIBUTES.
        TOKEN_USER => sids(base, &[], &[(&token.user.sid, token.user.attributes)]),
        // TOKEN_GROUPS: the count, padding, then the array.
        TOKEN_GROUPS => {
            let groups: Vec<(&[u8], u32)> = token
                .groups
                .iter()
                .map(|group| (&group.sid[..], group.attributes))
                .collect();
            let count = (groups.len() as u64).to_le_bytes();
            sids(base, &count, &groups)
        }
        // TOKEN_PRIVILEGES: the count, then LUID_AND_ATTRIBUTES of 12
        // bytes each.
        TOKEN_PRIVILEGES => {
            let mut block = (token.privileges.len() as u32).to_le_bytes().to_vec();
            for privilege in &token.privileges {
                block.extend(privilege.luid.to_le_bytes());
                block.extend(privilege.attributes.to_le_bytes());
            }
            block
        }
        // TOKEN_OWNER, TOKEN_PRIMARY_GROUP, TOKEN_DEFAULT_DACL: one
        // pointer, then what it points to.
        TOKEN_OWNER => pointed(base, Some(&token.owner)),
        TOKEN_PRIMARY_GROUP => pointed(base, Some(&token.primary_group)),
        TOKEN_DEFAULT_DACL => pointed(base, token.default_dacl.as_deref()),
        TOKEN_TYPE => (token.token_type as u32).to_le_bytes().to_vec(),
        TOKEN_IMPERSONATION_LEVEL if token.token_type == TokenType::Impersonation => {
            token.impersonation_level.to_le_bytes().to_vec()
        }
        TOKEN_STATISTICS => {
            let mut block = Vec::new();
            block.try_reserve_exact(56).ok();
            block.extend(token.token_id.to_le_bytes());
            block.extend(token.authentication_id.to_le_bytes());
            block.extend(token.expiration_time.to_le_bytes());
            block.extend((token.token_type as u32).to_le_bytes());
            block.extend(token.impersonation_level.to_le_bytes());
            block.extend(token.dynamic_charged.to_le_bytes());
            block.extend(token.dynamic_available.to_le_bytes());
            block.extend((token.groups.len() as u32).to_le_bytes());
            block.extend((token.privileges.len() as u32).to_le_bytes());
            block.extend(token.modified_id.to_le_bytes());
            block
        }
        TOKEN_RESTRICTED_SIDS => {
            let entries: Vec<(&[u8], u32)> = token
                .restricted_sids
                .iter()
                .map(|g| (g.sid.as_slice(), g.attributes))
                .collect();
            let count = (entries.len() as u64).to_le_bytes();
            sids(base, &count, &entries)
        }
        TOKEN_SESSION_ID => return Ok(Information::Value(token.session_id)),
        TOKEN_GROUPS_AND_PRIVILEGES => groups_and_privileges(token, base),
        TOKEN_ORIGIN => token.origin.to_le_bytes().to_vec(),
        TOKEN_ELEVATION_TYPE => return Ok(Information::Value(2)), // TokenElevationTypeFull
        TOKEN_ELEVATION => return Ok(Information::Value(1)),      // TokenIsElevated = TRUE
        TOKEN_ACCESS_INFORMATION_CLASS => access_information(token, base),
        TOKEN_INTEGRITY_LEVEL => return Ok(Information::Value(token.integrity_level())),
        TOKEN_UI_ACCESS => return Ok(Information::Value(token.ui_access)),
        TOKEN_MANDATORY_POLICY => return Ok(Information::Value(token.mandatory_policy)),
        TOKEN_VIRTUALIZATION_ALLOWED => {
            return Ok(Information::Value(token.virtualization_allowed));
        }
        TOKEN_VIRTUALIZATION_ENABLED => {
            return Ok(Information::Value(token.virtualization_enabled));
        }
        TOKEN_LOGON_SID => {
            let Some(logon) = token
                .groups
                .iter()
                .find(|g| (g.attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
            else {
                return Err(QueryError::NotFound);
            };
            sids(
                base,
                &1u64.to_le_bytes(),
                &[(logon.sid.as_slice(), logon.attributes)],
            )
        }
        TOKEN_HAS_RESTRICTIONS | TOKEN_IS_RESTRICTED => {
            return Ok(Information::Value(u32::from(token.is_restricted())));
        }
        TOKEN_IS_SANDBOXED => {
            return Ok(Information::Value(u32::from(
                token.is_restricted() || token.is_appcontainer,
            )));
        }
        TOKEN_IS_APP_CONTAINER => {
            return Ok(Information::Value(u32::from(token.is_appcontainer)));
        }
        TOKEN_APP_CONTAINER_NUMBER => {
            return Ok(Information::Value(token.appcontainer_number));
        }
        TOKEN_SANDBOX_INERT
        | TOKEN_PRIVATE_NAME_SPACE
        | TOKEN_CHILD_PROCESS_FLAGS
        | TOKEN_IS_LESS_PRIVILEGED_APP_CONTAINER => {
            return Ok(Information::Value(0));
        }
        TOKEN_APP_CONTAINER_SID => pointed(base, token.package_sid.as_deref()),
        TOKEN_PROCESS_TRUST_LEVEL => pointed(base, None),
        TOKEN_CAPABILITIES => {
            let entries: Vec<(&[u8], u32)> = token
                .capabilities
                .iter()
                .map(|g| (g.sid.as_slice(), g.attributes))
                .collect();
            let count = (entries.len() as u64).to_le_bytes();
            sids(base, &count, &entries)
        }
        // Empty `TOKEN_GROUPS`: `GroupCount = 0` (plus 4-byte 64-bit alignment pad).
        TOKEN_DEVICE_GROUPS | TOKEN_RESTRICTED_DEVICE_GROUPS => {
            alloc::vec![0u8; 8]
        }
        // Empty `{ Version: 1u16, Reserved: 0u16, AttributeCount: 0u32, pAttributeV1: NULL }`.
        TOKEN_USER_CLAIM_ATTRIBUTES
        | TOKEN_DEVICE_CLAIM_ATTRIBUTES
        | TOKEN_RESTRICTED_USER_CLAIM_ATTRIBUTES
        | TOKEN_RESTRICTED_DEVICE_CLAIM_ATTRIBUTES
        | TOKEN_SECURITY_ATTRIBUTES
        | TOKEN_SINGLETON_ATTRIBUTES => {
            let mut b = alloc::vec![0u8; 16];
            b[0..2].copy_from_slice(&1u16.to_le_bytes());
            b
        }
        TOKEN_BNO_ISOLATION => alloc::vec![0u8; 16],
        _ => return Err(QueryError::InvalidInfoClass),
    };
    Ok(Information::Block(block))
}

/// Whether `class` is one answered here at all, for some token.
pub fn class_known(class: u32) -> bool {
    matches!(
        class,
        TOKEN_USER..=TOKEN_DEFAULT_DACL
            | TOKEN_TYPE..=TOKEN_RESTRICTED_SIDS
            | TOKEN_SESSION_ID
            | TOKEN_GROUPS_AND_PRIVILEGES
            | TOKEN_SANDBOX_INERT
            | TOKEN_ORIGIN
            | TOKEN_ELEVATION_TYPE
            | TOKEN_ELEVATION
            | TOKEN_HAS_RESTRICTIONS
            | TOKEN_ACCESS_INFORMATION_CLASS
            | TOKEN_VIRTUALIZATION_ENABLED
            | TOKEN_INTEGRITY_LEVEL
            | TOKEN_UI_ACCESS
            | TOKEN_MANDATORY_POLICY
            | TOKEN_LOGON_SID
            | TOKEN_IS_APP_CONTAINER
            | TOKEN_CAPABILITIES
            | TOKEN_APP_CONTAINER_SID
            | TOKEN_APP_CONTAINER_NUMBER
            | TOKEN_USER_CLAIM_ATTRIBUTES
            | TOKEN_DEVICE_CLAIM_ATTRIBUTES
            | TOKEN_RESTRICTED_USER_CLAIM_ATTRIBUTES
            | TOKEN_RESTRICTED_DEVICE_CLAIM_ATTRIBUTES
            | TOKEN_DEVICE_GROUPS
            | TOKEN_RESTRICTED_DEVICE_GROUPS
            | TOKEN_SECURITY_ATTRIBUTES
            | TOKEN_IS_RESTRICTED
            | TOKEN_PROCESS_TRUST_LEVEL
            | TOKEN_PRIVATE_NAME_SPACE
            | TOKEN_SINGLETON_ATTRIBUTES
            | TOKEN_BNO_ISOLATION
            | TOKEN_CHILD_PROCESS_FLAGS
            | TOKEN_IS_LESS_PRIVILEGED_APP_CONTAINER
            | TOKEN_IS_SANDBOXED
    )
}

/// `NtQueryInformationToken`: what `token` answers for `class`, as the
/// bytes of the caller's buffer, which is at `base`. The classes that
/// [`token_information`] hands out in a block are the same bytes here.
/// Those it answers with a number are four bytes, but for the
/// integrity level, which here is a `TOKEN_MANDATORY_LABEL`: the
/// label's SID and attributes (a null SID for a token without one).
pub fn token_information_buffer(
    token: &Token,
    class: u32,
    base: u64,
) -> Result<Vec<u8>, QueryError> {
    if class == TOKEN_INTEGRITY_LEVEL {
        let label = token
            .groups
            .iter()
            .find(|group| group.attributes & SE_GROUP_INTEGRITY != 0);
        return Ok(match label {
            Some(label) => sids(base, &[], &[(&label.sid, label.attributes)]),
            None => alloc::vec![0; 16],
        });
    }
    Ok(match token_information(token, class, base)? {
        Information::Value(value) => value.to_le_bytes().to_vec(),
        Information::Block(block) => block,
    })
}

/// `header`, an array of `SID_AND_ATTRIBUTES` (a pointer, the
/// attributes, padding: 16 bytes), then the SIDs the pointers name.
fn sids(base: u64, header: &[u8], entries: &[(&[u8], u32)]) -> Vec<u8> {
    let mut block = header.to_vec();
    let mut at = base + (header.len() + 16 * entries.len()) as u64;
    for (sid, attributes) in entries {
        block.extend(at.to_le_bytes());
        block.extend(u64::from(*attributes).to_le_bytes());
        at += sid.len() as u64;
    }
    for (sid, _) in entries {
        block.extend(*sid);
    }
    block
}

/// A pointer and, right after it, the SID or ACL it points to; a null
/// pointer alone for `None`.
fn pointed(base: u64, part: Option<&[u8]>) -> Vec<u8> {
    let mut block = part.map_or(0, |_| base + 8).to_le_bytes().to_vec();
    block.extend(part.unwrap_or_default());
    block
}

/// Build a self-contained `TOKEN_ACCESS_INFORMATION` block (class 22)
/// holding `SidHash` (user + groups), `Privileges`, and token metadata.
fn access_information(token: &Token, base: u64) -> Vec<u8> {
    const HDR_SIZE: usize = 88;
    const HASH_SIZE: usize = 272;
    let sid_count = 1 + token.groups.len();
    let restricted_count = token.restricted_sids.len();
    let caps_count = token.capabilities.len();
    let hash_off = HDR_SIZE;
    let restricted_hash_off = hash_off + HASH_SIZE;
    let caps_hash_off = restricted_hash_off + HASH_SIZE;
    let attrs_off = caps_hash_off + HASH_SIZE;
    let restricted_attrs_off = attrs_off + sid_count * 16;
    let caps_attrs_off = restricted_attrs_off + restricted_count * 16;
    let priv_off = caps_attrs_off + caps_count * 16;
    let priv_len = 4 + token.privileges.len() * 12;
    let sids_off = (priv_off + priv_len + 7) & !7;
    let user_groups_restricted_caps_len: usize = token.user.sid.len()
        + token.groups.iter().map(|g| g.sid.len()).sum::<usize>()
        + token
            .restricted_sids
            .iter()
            .map(|g| g.sid.len())
            .sum::<usize>()
        + token
            .capabilities
            .iter()
            .map(|g| g.sid.len())
            .sum::<usize>();
    let pkg_len = token.package_sid.as_ref().map_or(0, |s| s.len());
    let sids_len = user_groups_restricted_caps_len + pkg_len;
    let pkg_va = if token.package_sid.is_some() {
        base + (sids_off + user_groups_restricted_caps_len) as u64
    } else {
        0u64
    };

    let token_flags: u32 = (if token.is_restricted() {
        0x0010 // TOKEN_IS_RESTRICTED
    } else {
        0
    }) | (if token.is_restricted() && token.write_restricted {
        0x0008 // TOKEN_WRITE_RESTRICTED
    } else {
        0
    });

    let mut block = Vec::new();
    block.try_reserve_exact(sids_off + sids_len).ok();
    // TOKEN_ACCESS_INFORMATION (88 bytes)
    block.extend((base + hash_off as u64).to_le_bytes()); // SidHash @ 0
    block.extend((base + restricted_hash_off as u64).to_le_bytes()); // RestrictedSidHash @ 8
    block.extend((base + priv_off as u64).to_le_bytes()); // Privileges @ 16
    block.extend(token.authentication_id.to_le_bytes()); // AuthenticationId @ 24
    block.extend((token.token_type as u32).to_le_bytes()); // TokenType @ 32
    block.extend(token.impersonation_level.to_le_bytes()); // ImpersonationLevel @ 36
    block.extend(token.mandatory_policy.to_le_bytes()); // MandatoryPolicy @ 40
    block.extend(token_flags.to_le_bytes()); // Flags @ 44
    block.extend(u64::from(token.appcontainer_number).to_le_bytes()); // AppContainerNumber @ 48 + pad
    block.extend(pkg_va.to_le_bytes()); // PackageSid @ 56
    block.extend((base + caps_hash_off as u64).to_le_bytes()); // CapabilitiesHash @ 64
    block.extend(0u64.to_le_bytes()); // TrustLevelSid @ 72
    block.extend(0u64.to_le_bytes()); // SecurityAttributes @ 80
    debug_assert_eq!(block.len(), hash_off);

    // Three SID_AND_ATTRIBUTES_HASH (272 bytes each): of the user and the
    // groups, of the restricting SIDs and of the capabilities. An empty one
    // points at an array all the same.
    let groups = token.groups.iter().map(|g| &g.sid[..]);
    let user_and_groups = core::iter::once(&token.user.sid[..]).chain(groups);
    let restricted = token.restricted_sids.iter().map(|g| &g.sid[..]);
    let capabilities = token.capabilities.iter().map(|g| &g.sid[..]);
    let last_byte = |sid: &[u8]| sid.len().checked_sub(4).map_or(0, |at| sid[at]);
    let tables = [
        (
            sid_count,
            attrs_off,
            crate::lib::security::sid::hash(user_and_groups.map(last_byte)),
        ),
        (
            restricted_count,
            restricted_attrs_off,
            crate::lib::security::sid::hash(restricted.map(last_byte)),
        ),
        (
            caps_count,
            caps_attrs_off,
            crate::lib::security::sid::hash(capabilities.map(last_byte)),
        ),
    ];
    for (count, array_off, hash) in tables {
        block.extend((count as u64).to_le_bytes()); // SidCount + pad
        block.extend((base + array_off as u64).to_le_bytes()); // SidAttr
        block.extend(hash.iter().flat_map(|word| word.to_le_bytes()));
    }
    debug_assert_eq!(block.len(), attrs_off);

    // SID_AND_ATTRIBUTES array: user first, then groups, restricted SIDs, capabilities.
    let mut sid_at = base + sids_off as u64;
    block.extend(sid_at.to_le_bytes());
    block.extend(u64::from(token.user.attributes).to_le_bytes());
    sid_at += token.user.sid.len() as u64;
    for group in &token.groups {
        block.extend(sid_at.to_le_bytes());
        block.extend(u64::from(group.attributes).to_le_bytes());
        sid_at += group.sid.len() as u64;
    }
    debug_assert_eq!(block.len(), restricted_attrs_off);
    for rsid in &token.restricted_sids {
        block.extend(sid_at.to_le_bytes());
        block.extend(u64::from(rsid.attributes).to_le_bytes());
        sid_at += rsid.sid.len() as u64;
    }
    debug_assert_eq!(block.len(), caps_attrs_off);
    for cap in &token.capabilities {
        block.extend(sid_at.to_le_bytes());
        block.extend(u64::from(cap.attributes).to_le_bytes());
        sid_at += cap.sid.len() as u64;
    }
    debug_assert_eq!(block.len(), priv_off);

    // TOKEN_PRIVILEGES
    block.extend((token.privileges.len() as u32).to_le_bytes());
    for privilege in &token.privileges {
        block.extend(privilege.luid.to_le_bytes());
        block.extend(privilege.attributes.to_le_bytes());
    }
    block.resize(sids_off, 0);

    // SID bytes
    block.extend_from_slice(&token.user.sid);
    for group in &token.groups {
        block.extend_from_slice(&group.sid);
    }
    for rsid in &token.restricted_sids {
        block.extend_from_slice(&rsid.sid);
    }
    for cap in &token.capabilities {
        block.extend_from_slice(&cap.sid);
    }
    if let Some(pkg) = &token.package_sid {
        block.extend_from_slice(pkg);
    }
    block
}

/// Build a self-contained `TOKEN_GROUPS_AND_PRIVILEGES` block (class 13).
fn groups_and_privileges(token: &Token, base: u64) -> Vec<u8> {
    const HDR_SIZE: usize = 56;
    let sid_count = 1 + token.groups.len();
    let sid_bytes_len: usize =
        token.user.sid.len() + token.groups.iter().map(|g| g.sid.len()).sum::<usize>();
    let sids_attrs_off = HDR_SIZE;
    let sids_data_off = sids_attrs_off + sid_count * 16;
    let sid_length = sid_count * 16 + sid_bytes_len;

    let restricted_count = token.restricted_sids.len();
    let restricted_bytes_len: usize = token.restricted_sids.iter().map(|g| g.sid.len()).sum();
    let restricted_attrs_off = (sids_data_off + sid_bytes_len + 7) & !7;
    let restricted_data_off = restricted_attrs_off + restricted_count * 16;
    let restricted_length = if restricted_count > 0 {
        restricted_count * 16 + restricted_bytes_len
    } else {
        0
    };

    let priv_count = token.privileges.len();
    let priv_length = priv_count * 12;
    let priv_off = (restricted_data_off + restricted_bytes_len + 7) & !7;

    let mut block = Vec::new();
    block.try_reserve_exact(priv_off + priv_length).ok();
    // TOKEN_GROUPS_AND_PRIVILEGES (56 bytes)
    block.extend((sid_count as u32).to_le_bytes()); // SidCount @ 0
    block.extend((sid_length as u32).to_le_bytes()); // SidLength @ 4
    block.extend((base + sids_attrs_off as u64).to_le_bytes()); // Sids @ 8
    block.extend((restricted_count as u32).to_le_bytes()); // RestrictedSidCount @ 16
    block.extend((restricted_length as u32).to_le_bytes()); // RestrictedSidLength @ 20
    block.extend(
        (if restricted_count > 0 {
            base + restricted_attrs_off as u64
        } else {
            0
        })
        .to_le_bytes(),
    ); // RestrictedSids @ 24
    block.extend((priv_count as u32).to_le_bytes()); // PrivilegeCount @ 32
    block.extend((priv_length as u32).to_le_bytes()); // PrivilegeLength @ 36
    block.extend(
        (if priv_count > 0 {
            base + priv_off as u64
        } else {
            0
        })
        .to_le_bytes(),
    ); // Privileges @ 40
    block.extend(token.authentication_id.to_le_bytes()); // AuthenticationId @ 48
    debug_assert_eq!(block.len(), sids_attrs_off);

    // User + group SID_AND_ATTRIBUTES, then SID bytes.
    let mut sid_at = base + sids_data_off as u64;
    block.extend(sid_at.to_le_bytes());
    block.extend(u64::from(token.user.attributes).to_le_bytes());
    sid_at += token.user.sid.len() as u64;
    for group in &token.groups {
        block.extend(sid_at.to_le_bytes());
        block.extend(u64::from(group.attributes).to_le_bytes());
        sid_at += group.sid.len() as u64;
    }
    debug_assert_eq!(block.len(), sids_data_off);
    block.extend_from_slice(&token.user.sid);
    for group in &token.groups {
        block.extend_from_slice(&group.sid);
    }

    // Restricted SID_AND_ATTRIBUTES + SID bytes.
    block.resize(restricted_attrs_off, 0);
    let mut rsid_at = base + restricted_data_off as u64;
    for rsid in &token.restricted_sids {
        block.extend(rsid_at.to_le_bytes());
        block.extend(u64::from(rsid.attributes).to_le_bytes());
        rsid_at += rsid.sid.len() as u64;
    }
    debug_assert_eq!(block.len(), restricted_data_off);
    for rsid in &token.restricted_sids {
        block.extend_from_slice(&rsid.sid);
    }

    // LUID_AND_ATTRIBUTES array.
    block.resize(priv_off, 0);
    for privilege in &token.privileges {
        block.extend(privilege.luid.to_le_bytes());
        block.extend(privilege.attributes.to_le_bytes());
    }
    block
}

/// `TOKEN_ADJUST_DEFAULT` access right mask.
pub const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
/// `TOKEN_ADJUST_SESSIONID` access right mask.
pub const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;

/// Maximum `TokenAuditPolicy` payload accepted by `NtSetInformationToken` (64 KiB).
pub const MAX_AUDIT_POLICY_BYTES: usize = 64 * 1024;

/// Settable `TOKEN_INFORMATION_CLASS` values supported by `NtSetInformationToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSetClass {
    Owner,
    PrimaryGroup,
    DefaultDacl,
    SessionId,
    AuditPolicy,
    Origin,
    SessionReference,
    LinkedToken,
    VirtualizationAllowed,
    VirtualizationEnabled,
    IntegrityLevel,
    UiAccess,
    MandatoryPolicy,
}

impl TokenSetClass {
    /// Classify a raw `TOKEN_INFORMATION_CLASS` integer (`ntifs.h` values).
    pub const fn from_raw(class: u32) -> Option<Self> {
        match class {
            4 => Some(Self::Owner),
            5 => Some(Self::PrimaryGroup),
            6 => Some(Self::DefaultDacl),
            12 => Some(Self::SessionId),
            14 => Some(Self::SessionReference),
            16 => Some(Self::AuditPolicy),
            17 => Some(Self::Origin),
            19 => Some(Self::LinkedToken),
            23 => Some(Self::VirtualizationAllowed),
            24 => Some(Self::VirtualizationEnabled),
            25 => Some(Self::IntegrityLevel),
            26 => Some(Self::UiAccess),
            27 => Some(Self::MandatoryPolicy),
            _ => None,
        }
    }

    /// Required token handle access mask (`TOKEN_ADJUST_SESSIONID` or `TOKEN_ADJUST_DEFAULT`).
    pub const fn required_access(self) -> u32 {
        match self {
            Self::SessionId => TOKEN_ADJUST_SESSIONID,
            _ => TOKEN_ADJUST_DEFAULT,
        }
    }

    /// User-mode privileges of which at least one must be held before applying
    /// this set-information class (empty slice means no upfront privilege gate).
    pub const fn required_any_privilege(self) -> &'static [crate::lib::security::token::Luid] {
        use crate::lib::security::token::{SE_CREATE_TOKEN_PRIVILEGE, SE_TCB_PRIVILEGE};
        match self {
            Self::SessionId
            | Self::MandatoryPolicy
            | Self::UiAccess
            | Self::Origin
            | Self::VirtualizationAllowed
            | Self::SessionReference
            | Self::AuditPolicy => &[SE_TCB_PRIVILEGE],
            Self::LinkedToken => &[SE_CREATE_TOKEN_PRIVILEGE, SE_TCB_PRIVILEGE],
            Self::VirtualizationEnabled
            | Self::IntegrityLevel
            | Self::Owner
            | Self::PrimaryGroup
            | Self::DefaultDacl => &[],
        }
    }

    /// Minimum input buffer size in bytes required for this class on 64-bit Windows.
    pub const fn min_length(self) -> usize {
        match self {
            Self::SessionId
            | Self::MandatoryPolicy
            | Self::UiAccess
            | Self::VirtualizationEnabled
            | Self::VirtualizationAllowed
            | Self::SessionReference => 4,
            Self::Origin
            | Self::LinkedToken
            | Self::Owner
            | Self::PrimaryGroup
            | Self::DefaultDacl => 8,
            Self::IntegrityLevel => 16,
            Self::AuditPolicy => 0,
        }
    }
}

/// Error returned while decoding a `NtSetInformationToken` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetDecodeError {
    /// `STATUS_INFO_LENGTH_MISMATCH`
    InfoLengthMismatch,
    /// `STATUS_INVALID_PARAMETER`
    InvalidParameter,
    /// `STATUS_INVALID_SID`
    InvalidSid,
}

/// Validated typed mutation decoded for `NtSetInformationToken`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSet {
    SessionId(u32),
    MandatoryPolicy(u32),
    UiAccess(u32),
    VirtualizationEnabled(u32),
    Origin(u64),
    VirtualizationAllowed(u32),
    IntegrityLevel { rid: u32 },
    Owner(crate::lib::security::Sid),
    PrimaryGroup(crate::lib::security::Sid),
    DefaultDacl(Option<crate::lib::security::Acl>),
    SessionReference(u32),
    LinkedToken(Option<u64>),
    AuditPolicy(Option<Vec<u8>>),
}

impl TokenSet {
    /// Decode an inline-payload `TokenSetClass` (all classes that carry no
    /// nested caller pointers; pointer-bearing classes capture their SID/ACL
    /// separately and construct `TokenSet::{Owner, PrimaryGroup, DefaultDacl,
    /// IntegrityLevel}` directly).
    pub fn decode_inline(class: TokenSetClass, bytes: &[u8]) -> Result<Self, SetDecodeError> {
        let min = class.min_length();
        if bytes.len() < min {
            return Err(SetDecodeError::InfoLengthMismatch);
        }
        let read_u32 = || u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let read_u64 = || {
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        };
        match class {
            TokenSetClass::SessionId => Ok(Self::SessionId(read_u32())),
            TokenSetClass::MandatoryPolicy => {
                let policy = read_u32();
                if (policy & !0x3) != 0 {
                    return Err(SetDecodeError::InvalidParameter);
                }
                Ok(Self::MandatoryPolicy(policy))
            }
            TokenSetClass::UiAccess => Ok(Self::UiAccess(u32::from(read_u32() != 0))),
            TokenSetClass::VirtualizationEnabled => {
                Ok(Self::VirtualizationEnabled(u32::from(read_u32() != 0)))
            }
            TokenSetClass::Origin => Ok(Self::Origin(read_u64())),
            TokenSetClass::VirtualizationAllowed => {
                Ok(Self::VirtualizationAllowed(u32::from(read_u32() != 0)))
            }
            TokenSetClass::SessionReference => Ok(Self::SessionReference(read_u32())),
            TokenSetClass::AuditPolicy => {
                if bytes.is_empty() {
                    Ok(Self::AuditPolicy(None))
                } else if bytes.len() > MAX_AUDIT_POLICY_BYTES {
                    Err(SetDecodeError::InvalidParameter)
                } else {
                    Ok(Self::AuditPolicy(Some(bytes.to_vec())))
                }
            }
            TokenSetClass::Owner
            | TokenSetClass::PrimaryGroup
            | TokenSetClass::DefaultDacl
            | TokenSetClass::IntegrityLevel
            | TokenSetClass::LinkedToken => Err(SetDecodeError::InvalidParameter),
        }
    }

    /// Validate a mandatory integrity label SID (`S-1-16-<rid>`) and extract its RID.
    pub fn validate_integrity_sid(sid: &crate::lib::security::Sid) -> Result<u32, SetDecodeError> {
        if sid.len() != 12 || sid.authority() != [0, 0, 0, 0, 0, 16] {
            return Err(SetDecodeError::InvalidSid);
        }
        sid.sub_authorities()
            .next()
            .ok_or(SetDecodeError::InvalidSid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::security::token::{
        ADMINISTRATORS, AUTHENTICATED_USERS, LOCAL_SYSTEM, SECURITY_IDENTIFICATION, SYSTEM_LABEL,
        WORLD,
    };

    const BASE: u64 = 0xFFFF_8000_1234_5000;

    fn block(token: &Token, class: u32) -> Vec<u8> {
        match token_information(token, class, BASE) {
            Ok(Information::Block(block)) => block,
            other => panic!("class {class}: {other:?}"),
        }
    }
    fn u32_at(block: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(block[at..at + 4].try_into().unwrap())
    }
    fn u64_at(block: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(block[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn the_user() {
        let mut token = Token::system();
        let user = block(&token, TOKEN_USER);
        assert_eq!(user.len(), 16 + 12);
        assert_eq!(u64_at(&user, 0), BASE + 16, "Sid");
        assert_eq!(u64_at(&user, 8), 0, "Attributes, padding");
        assert_eq!(user[16..], LOCAL_SYSTEM);
        token.user.attributes = 0x10;
        assert_eq!(u32_at(&block(&token, TOKEN_USER), 8), 0x10);
    }

    #[test]
    fn the_groups() {
        let groups = block(&Token::system(), TOKEN_GROUPS);
        // Count and padding, four entries, the four SIDs.
        assert_eq!(groups.len(), 8 + 4 * 16 + 16 + 12 + 12 + 12);
        assert_eq!(u64_at(&groups, 0), 4, "GroupCount, padding");
        let expected: [(&[u8], u32); 4] = [
            (&ADMINISTRATORS, 0xE),
            (&WORLD, 0x7),
            (&AUTHENTICATED_USERS, 0x7),
            (&SYSTEM_LABEL, 0x60),
        ];
        let mut at = 8 + 4 * 16;
        for (i, (sid, attributes)) in expected.into_iter().enumerate() {
            let entry = 8 + 16 * i;
            assert_eq!(u64_at(&groups, entry), BASE + at as u64, "Groups[{i}].Sid");
            assert_eq!(u64_at(&groups, entry + 8), u64::from(attributes));
            assert_eq!(&groups[at..at + sid.len()], sid, "the SID it points to");
            at += sid.len();
        }
        assert_eq!(at, groups.len());
        // No groups: the count alone.
        let mut alone = Token::system();
        alone.groups.clear();
        assert_eq!(block(&alone, TOKEN_GROUPS), [0; 8]);
    }

    #[test]
    fn the_privileges() {
        let token = Token::system();
        let privileges = block(&token, TOKEN_PRIVILEGES);
        assert_eq!(privileges.len(), 4 + 12 * 31);
        assert_eq!(u32_at(&privileges, 0), 31, "PrivilegeCount");
        for (i, held) in token.privileges.iter().enumerate() {
            let entry = 4 + 12 * i;
            assert_eq!(u32_at(&privileges, entry), held.luid as u32, "Luid.LowPart");
            assert_eq!(u32_at(&privileges, entry + 4), 0, "Luid.HighPart");
            assert_eq!(u32_at(&privileges, entry + 8), held.attributes);
        }
        // The first two, byte for byte: create-token off, and the third,
        // lock-memory, on.
        assert_eq!(privileges[4..16], [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(privileges[28..40], [4, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]);
    }

    #[test]
    fn the_owner_the_primary_group_and_the_default_dacl() {
        let mut token = Token::system();
        let owner = block(&token, TOKEN_OWNER);
        assert_eq!((owner.len(), u64_at(&owner, 0)), (8 + 16, BASE + 8));
        assert_eq!(owner[8..], ADMINISTRATORS);
        let group = block(&token, TOKEN_PRIMARY_GROUP);
        assert_eq!((group.len(), u64_at(&group, 0)), (8 + 12, BASE + 8));
        assert_eq!(group[8..], LOCAL_SYSTEM);
        let dacl = block(&token, TOKEN_DEFAULT_DACL);
        assert_eq!((dacl.len(), u64_at(&dacl, 0)), (8 + 60, BASE + 8));
        assert_eq!(dacl[8..], token.default_dacl.clone().unwrap()[..]);
        token.default_dacl = None;
        assert_eq!(block(&token, TOKEN_DEFAULT_DACL), [0; 8]);
    }

    #[test]
    fn the_type_and_the_impersonation_level() {
        let mut token = Token::system();
        assert_eq!(block(&token, TOKEN_TYPE), [1, 0, 0, 0]);
        assert_eq!(
            token_information(&token, TOKEN_IMPERSONATION_LEVEL, BASE),
            Err(QueryError::InvalidInfoClass),
            "a primary token has none"
        );
        token.token_type = TokenType::Impersonation;
        token.impersonation_level = SECURITY_IDENTIFICATION;
        assert_eq!(block(&token, TOKEN_TYPE), [2, 0, 0, 0]);
        assert_eq!(block(&token, TOKEN_IMPERSONATION_LEVEL), [1, 0, 0, 0]);
    }

    #[test]
    fn the_statistics() {
        let mut token = Token::system();
        token.token_id = 0x1_0000_03EA;
        token.modified_id = 0x3EB;
        token.dynamic_charged = 0x1000;
        token.dynamic_available = 0x0F00;
        let statistics = block(&token, TOKEN_STATISTICS);
        assert_eq!(statistics.len(), 56);
        assert_eq!(u32_at(&statistics, 0), 0x3EA, "TokenId.LowPart");
        assert_eq!(u32_at(&statistics, 4), 1, "TokenId.HighPart");
        assert_eq!(u64_at(&statistics, 8), 0x3E7, "AuthenticationId");
        assert_eq!(
            u64_at(&statistics, 16),
            crate::lib::security::token::SYSTEM_TOKEN_EXPIRATION as u64,
            "ExpirationTime"
        );
        assert_eq!(u32_at(&statistics, 24), 1, "TokenType");
        assert_eq!(u32_at(&statistics, 28), 0, "ImpersonationLevel");
        assert_eq!(u32_at(&statistics, 32), 0x1000, "DynamicCharged");
        assert_eq!(u32_at(&statistics, 36), 0x0F00, "DynamicAvailable");
        assert_eq!(u32_at(&statistics, 40), 4, "GroupCount");
        assert_eq!(u32_at(&statistics, 44), 31, "PrivilegeCount");
        assert_eq!(u64_at(&statistics, 48), 0x3EB, "ModifiedId");
    }

    #[test]
    fn the_values() {
        let mut token = Token::system();
        token.session_id = 3;
        let value = |class| token_information(&token, class, BASE);
        assert_eq!(value(TOKEN_SESSION_ID), Ok(Information::Value(3)));
        assert_eq!(value(TOKEN_INTEGRITY_LEVEL), Ok(Information::Value(0x4000)));
        assert_eq!(value(TOKEN_IS_APP_CONTAINER), Ok(Information::Value(0)));
    }

    #[test]
    fn the_classes_not_answered() {
        let token = Token::system();
        // TokenSource, TokenLinkedToken, and numbers that are no class.
        for class in [0, 7, 19, 1000] {
            assert_eq!(
                token_information(&token, class, BASE),
                Err(QueryError::InvalidInfoClass),
                "class {class}"
            );
        }
        assert_eq!(
            token_information(&token, TOKEN_LOGON_SID, BASE),
            Err(QueryError::NotFound)
        );
    }

    #[test]
    fn the_buffer_form_of_an_answer() {
        let token = Token::system();
        // A block class: the same bytes.
        assert_eq!(
            token_information_buffer(&token, TOKEN_USER, 0x1000),
            Ok(match token_information(&token, TOKEN_USER, 0x1000) {
                Ok(Information::Block(block)) => block,
                other => panic!("{other:?}"),
            })
        );
        // A number: four bytes.
        assert_eq!(
            token_information_buffer(&token, TOKEN_SESSION_ID, 0),
            Ok(alloc::vec![0; 4])
        );
        assert_eq!(
            token_information_buffer(&token, TOKEN_IS_APP_CONTAINER, 0).map(|b| b.len()),
            Ok(4)
        );
        // The integrity level: a label of 28 bytes, its SID after it.
        let label = token_information_buffer(&token, TOKEN_INTEGRITY_LEVEL, 0x2000).unwrap();
        assert_eq!(label.len(), 28);
        assert_eq!(u64_at(&label, 0), 0x2010);
        assert_eq!(u64_at(&label, 8), 0x60);
        assert_eq!(label[16..], crate::lib::security::token::SYSTEM_LABEL);
        let mut bare = token.clone();
        bare.groups.pop();
        assert_eq!(
            token_information_buffer(&bare, TOKEN_INTEGRITY_LEVEL, 0x2000),
            Ok(alloc::vec![0; 16])
        );
        // What has no answer has none here either.
        assert_eq!(
            token_information_buffer(&token, TOKEN_IMPERSONATION_LEVEL, 0),
            Err(QueryError::InvalidInfoClass)
        );
        assert_eq!(
            token_information_buffer(&token, 0x7F, 0),
            Err(QueryError::InvalidInfoClass)
        );
    }

    #[test]
    fn the_classes_there_are() {
        for class in [
            1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 16, 18, 20, 21, 22, 24, 25, 26, 27, 28, 29,
            30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        ] {
            assert!(class_known(class), "{class}");
        }
        for class in [0, 7, 15, 17, 19, 23, 0x7F] {
            assert!(!class_known(class), "{class}");
        }
    }

    #[test]
    fn restricted_and_claim_classes_answer_expected_shapes() {
        let mut token = Token::system();
        assert_eq!(
            token_information(&token, TOKEN_HAS_RESTRICTIONS, BASE),
            Ok(Information::Value(0))
        );
        assert_eq!(
            token_information(&token, TOKEN_IS_RESTRICTED, BASE),
            Ok(Information::Value(0))
        );
        token
            .restricted_sids
            .push(crate::lib::security::token::SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(&crate::lib::security::token::WORLD)
                    .unwrap(),
                attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            });
        assert_eq!(
            token_information(&token, TOKEN_HAS_RESTRICTIONS, BASE),
            Ok(Information::Value(1))
        );
        assert_eq!(
            token_information(&token, TOKEN_IS_RESTRICTED, BASE),
            Ok(Information::Value(1))
        );
        let rsids = block(&token, TOKEN_RESTRICTED_SIDS);
        assert_eq!(u32_at(&rsids, 0), 1);
        let gap = block(&token, TOKEN_GROUPS_AND_PRIVILEGES);
        assert_eq!(u32_at(&gap, 0), 1 + token.groups.len() as u32);
        assert_eq!(u32_at(&gap, 16), 1, "RestrictedSidCount");
        let claims = block(&token, TOKEN_USER_CLAIM_ATTRIBUTES);
        assert_eq!(claims.len(), 16);
        assert_eq!(u16::from_le_bytes([claims[0], claims[1]]), 1);
    }

    #[test]
    fn access_information_packs_user_groups_and_privileges() {
        let token = Token::system();
        let data = block(&token, TOKEN_ACCESS_INFORMATION_CLASS);
        assert_eq!(u64_at(&data, 0), BASE + 88, "SidHash");
        let restricted = u64_at(&data, 8);
        assert!(
            restricted >= BASE && restricted < BASE + data.len() as u64,
            "RestrictedSidHash"
        );
        assert_eq!(u32_at(&data, (restricted - BASE) as usize), 0);
        let caps = u64_at(&data, 64);
        assert!(
            caps >= BASE && caps < BASE + data.len() as u64,
            "CapabilitiesHash"
        );
        assert_eq!(u32_at(&data, (caps - BASE) as usize), 0);
        assert_eq!(u64_at(&data, 24), token.authentication_id);
        assert_eq!(u32_at(&data, 32), token.token_type as u32);
        assert_eq!(u32_at(&data, 88), 1 + token.groups.len() as u32);
        let attrs_off = (u64_at(&data, 96) - BASE) as usize;
        let priv_off = (u64_at(&data, 16) - BASE) as usize;
        assert_eq!(u32_at(&data, priv_off), token.privileges.len() as u32);
        let user_off = (u64_at(&data, attrs_off) - BASE) as usize;
        assert_eq!(&data[user_off..user_off + LOCAL_SYSTEM.len()], LOCAL_SYSTEM);
        assert_eq!(u32_at(&data, 44), 0, "unrestricted token flags");

        // Restricted vs write-restricted flag bits (`0x0010` vs `0x0008`).
        let mut restr = Token::system();
        restr.apply_restricted_sids(
            alloc::vec![crate::lib::security::token::SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(&crate::lib::security::token::WORLD)
                    .unwrap(),
                attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            }],
            false,
        );
        let rdata = block(&restr, TOKEN_ACCESS_INFORMATION_CLASS);
        assert_eq!(u32_at(&rdata, 44), 0x0010, "TOKEN_IS_RESTRICTED");
        // Each table is what `RtlSidHashInitialize` makes of its SIDs, and an
        // empty one points at an array too, as on Windows (the `token_hash`
        // lines of `oracle/user/rtl-more.txt`).
        for (field, count) in [(0, 1 + restr.groups.len()), (8, 1), (64, 0)] {
            let table = (u64_at(&rdata, field) - BASE) as usize;
            assert_eq!(u32_at(&rdata, table) as usize, count);
            let array = (u64_at(&rdata, table + 8) - BASE) as usize;
            let last_bytes = (0..count).map(|i| {
                let sid = (u64_at(&rdata, array + 16 * i) - BASE) as usize;
                rdata[sid + 4 + 4 * usize::from(rdata[sid + 1])]
            });
            let words = (0..32).map(|i| u64_at(&rdata, table + 16 + 8 * i));
            assert!(
                words.eq(crate::lib::security::sid::hash(last_bytes)),
                "table at {field}"
            );
        }

        let mut wrestr = Token::system();
        wrestr.apply_restricted_sids(
            alloc::vec![crate::lib::security::token::SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(&crate::lib::security::token::WORLD)
                    .unwrap(),
                attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            }],
            true,
        );
        wrestr.mandatory_policy = 3;
        wrestr.origin = 0x1234;
        wrestr.ui_access = 1;
        wrestr.virtualization_enabled = 1;
        let wdata = block(&wrestr, TOKEN_ACCESS_INFORMATION_CLASS);
        assert_eq!(
            u32_at(&wdata, 44),
            0x0018,
            "TOKEN_IS_RESTRICTED | TOKEN_WRITE_RESTRICTED"
        );
        assert_eq!(u32_at(&wdata, 40), 3, "MandatoryPolicy");
        assert_eq!(block(&wrestr, TOKEN_ORIGIN), 0x1234u64.to_le_bytes());
        assert_eq!(
            token_information(&wrestr, TOKEN_UI_ACCESS, 0),
            Ok(Information::Value(1))
        );
        assert_eq!(
            token_information(&wrestr, TOKEN_MANDATORY_POLICY, 0),
            Ok(Information::Value(3))
        );
        assert_eq!(
            token_information(&wrestr, TOKEN_VIRTUALIZATION_ENABLED, 0),
            Ok(Information::Value(1))
        );
    }

    #[test]
    fn the_base_moves_only_the_pointers() {
        let token = Token::system();
        for class in [TOKEN_USER, TOKEN_GROUPS, TOKEN_OWNER, TOKEN_DEFAULT_DACL] {
            let (low, high) = (
                token_information(&token, class, 0).unwrap(),
                token_information(&token, class, BASE).unwrap(),
            );
            let (Information::Block(low), Information::Block(high)) = (low, high) else {
                panic!("class {class} is a block");
            };
            assert_eq!(low.len(), high.len());
            assert_ne!(low, high);
        }
        assert_eq!(
            token_information(&token, TOKEN_STATISTICS, 0),
            token_information(&token, TOKEN_STATISTICS, BASE)
        );
    }

    #[test]
    fn token_set_class_policy_and_decode_rules() {
        use crate::lib::security::token::{SE_CREATE_TOKEN_PRIVILEGE, SE_TCB_PRIVILEGE};

        assert_eq!(
            TokenSetClass::from_raw(TOKEN_SESSION_ID),
            Some(TokenSetClass::SessionId)
        );
        assert_eq!(
            TokenSetClass::SessionId.required_access(),
            TOKEN_ADJUST_SESSIONID
        );
        assert_eq!(TokenSetClass::Owner.required_access(), TOKEN_ADJUST_DEFAULT);
        assert_eq!(
            TokenSetClass::SessionId.required_any_privilege(),
            &[SE_TCB_PRIVILEGE]
        );
        assert_eq!(
            TokenSetClass::LinkedToken.required_any_privilege(),
            &[SE_CREATE_TOKEN_PRIVILEGE, SE_TCB_PRIVILEGE]
        );
        assert_eq!(
            TokenSetClass::MandatoryPolicy.required_any_privilege(),
            &[SE_TCB_PRIVILEGE]
        );
        assert_eq!(TokenSetClass::from_raw(999), None);

        // Inline decoding checks length, bitmasks, boolean normalization, and caps.
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::SessionId, &[1, 0, 0]),
            Err(SetDecodeError::InfoLengthMismatch)
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::SessionId, &7u32.to_le_bytes()),
            Ok(TokenSet::SessionId(7))
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::MandatoryPolicy, &4u32.to_le_bytes()),
            Err(SetDecodeError::InvalidParameter)
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::MandatoryPolicy, &3u32.to_le_bytes()),
            Ok(TokenSet::MandatoryPolicy(3))
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::UiAccess, &42u32.to_le_bytes()),
            Ok(TokenSet::UiAccess(1))
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::Origin, &0x1234u64.to_le_bytes()),
            Ok(TokenSet::Origin(0x1234))
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::AuditPolicy, &[]),
            Ok(TokenSet::AuditPolicy(None))
        );
        assert_eq!(
            TokenSet::decode_inline(TokenSetClass::AuditPolicy, &[1, 2, 3]),
            Ok(TokenSet::AuditPolicy(Some(alloc::vec![1, 2, 3])))
        );
        assert_eq!(
            TokenSet::decode_inline(
                TokenSetClass::AuditPolicy,
                &alloc::vec![0u8; MAX_AUDIT_POLICY_BYTES + 1]
            ),
            Err(SetDecodeError::InvalidParameter)
        );

        // Integrity label validation: S-1-16-0x2000 succeeds; non-authority-16 or extra RIDs fail.
        let medium = crate::lib::security::Sid::new(16, &[0x2000]).unwrap();
        assert_eq!(TokenSet::validate_integrity_sid(&medium), Ok(0x2000));
        let wrong_auth = crate::lib::security::Sid::new(5, &[18]).unwrap();
        assert_eq!(
            TokenSet::validate_integrity_sid(&wrong_auth),
            Err(SetDecodeError::InvalidSid)
        );
        let two_rids = crate::lib::security::Sid::new(16, &[0x2000, 1]).unwrap();
        assert_eq!(
            TokenSet::validate_integrity_sid(&two_rids),
            Err(SetDecodeError::InvalidSid)
        );
    }

    #[test]
    fn appcontainer_capabilities_and_access_information() {
        let mut tok = Token::system();
        let pkg = crate::lib::security::Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, 7]).unwrap();
        let cap = crate::lib::security::Sid::new(15, &[3, 1]).unwrap();
        tok.is_appcontainer = true;
        tok.appcontainer_number = 42;
        tok.package_sid = Some(pkg.clone());
        tok.capabilities
            .push(crate::lib::security::token::SidAndAttributes {
                sid: cap.clone(),
                attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            });

        assert_eq!(
            token_information(&tok, TOKEN_IS_APP_CONTAINER, 0),
            Ok(Information::Value(1))
        );
        assert_eq!(
            token_information(&tok, TOKEN_APP_CONTAINER_NUMBER, 0),
            Ok(Information::Value(42))
        );
        assert_eq!(
            token_information(&tok, TOKEN_IS_SANDBOXED, 0),
            Ok(Information::Value(1))
        );

        let base = 0x1000_0000u64;
        let Information::Block(caps_blk) =
            token_information(&tok, TOKEN_CAPABILITIES, base).unwrap()
        else {
            panic!("expected block");
        };
        assert_eq!(u32::from_le_bytes(caps_blk[0..4].try_into().unwrap()), 1);
        let cap_va = u64::from_le_bytes(caps_blk[8..16].try_into().unwrap());
        let cap_off = (cap_va - base) as usize;
        assert_eq!(&caps_blk[cap_off..cap_off + cap.len()], cap.as_slice());

        let Information::Block(tai) =
            token_information(&tok, TOKEN_ACCESS_INFORMATION_CLASS, base).unwrap()
        else {
            panic!("expected block");
        };
        assert_eq!(u32::from_le_bytes(tai[48..52].try_into().unwrap()), 42);
        let pkg_va = u64::from_le_bytes(tai[56..64].try_into().unwrap());
        assert_ne!(pkg_va, 0);
        let pkg_off = (pkg_va - base) as usize;
        assert_eq!(&tai[pkg_off..pkg_off + pkg.len()], pkg.as_slice());
        let caps_hash_va = u64::from_le_bytes(tai[64..72].try_into().unwrap());
        let caps_hash_off = (caps_hash_va - base) as usize;
        assert_eq!(
            u32::from_le_bytes(tai[caps_hash_off..caps_hash_off + 4].try_into().unwrap()),
            1
        );
    }

    #[test]
    fn token_set_class_from_raw_and_extended_query_classes() {
        for (raw, expected) in [
            (4, Some(TokenSetClass::Owner)),
            (5, Some(TokenSetClass::PrimaryGroup)),
            (6, Some(TokenSetClass::DefaultDacl)),
            (12, Some(TokenSetClass::SessionId)),
            (14, Some(TokenSetClass::SessionReference)),
            (16, Some(TokenSetClass::AuditPolicy)),
            (17, Some(TokenSetClass::Origin)),
            (19, Some(TokenSetClass::LinkedToken)),
            (23, Some(TokenSetClass::VirtualizationAllowed)),
            (24, Some(TokenSetClass::VirtualizationEnabled)),
            (25, Some(TokenSetClass::IntegrityLevel)),
            (26, Some(TokenSetClass::UiAccess)),
            (27, Some(TokenSetClass::MandatoryPolicy)),
            (0, None),
            (99, None),
        ] {
            assert_eq!(TokenSetClass::from_raw(raw), expected, "class {raw}");
        }

        let mut tok = Token::system();
        tok.virtualization_allowed = 1;
        let logon_sid = crate::lib::security::Sid::new(5, &[5, 0, 0x1234]).unwrap();
        tok.groups
            .push(crate::lib::security::token::SidAndAttributes {
                sid: logon_sid.clone(),
                attributes: crate::lib::security::token::SE_GROUP_LOGON_ID
                    | crate::lib::security::token::SE_GROUP_ENABLED,
            });
        assert_eq!(
            token_information(&tok, TOKEN_VIRTUALIZATION_ALLOWED, 0),
            Ok(Information::Value(1))
        );
        assert_eq!(
            token_information(&tok, TOKEN_SANDBOX_INERT, 0),
            Ok(Information::Value(0))
        );
        let Information::Block(logon_blk) =
            token_information(&tok, TOKEN_LOGON_SID, 0x1000).unwrap()
        else {
            panic!("expected logon sid block");
        };
        assert_eq!(u32::from_le_bytes(logon_blk[0..4].try_into().unwrap()), 1);
        assert!(matches!(
            token_information(&tok, TOKEN_APP_CONTAINER_SID, 0x1000),
            Ok(Information::Block(_))
        ));
        assert!(matches!(
            token_information(&tok, TOKEN_PROCESS_TRUST_LEVEL, 0x1000),
            Ok(Information::Block(_))
        ));
        assert!(matches!(
            token_information(&tok, TOKEN_DEVICE_GROUPS, 0x1000),
            Ok(Information::Block(b)) if b == [0u8; 8]
        ));
        assert!(matches!(
            token_information(&tok, TOKEN_BNO_ISOLATION, 0x1000),
            Ok(Information::Block(b)) if b == [0u8; 16]
        ));
    }
}
