//! Reading and changing the security descriptor an object has
//! (`SeQuerySecurityDescriptorInfo`, `SeSetSecurityDescriptorInfo`).
//!
//! [Query] copies the parts a `SECURITY_INFORMATION` names into a
//! self-relative descriptor in the caller's buffer and always reports
//! the length that takes; a buffer too short gets nothing. [Set]
//! replaces the parts named with those of another descriptor and yields
//! the object's new descriptor; an object without one, or with one that
//! is not self-relative, is refused.
//!
//! INFERRED, for the conformance drivers:
//! - Query: a part that is not named, or that the object lacks, is left
//!   out and its control bits are clear; a part named brings every
//!   control bit that describes it (defaulted, present, auto-inherited,
//!   protected). An object with no descriptor yields an empty one.
//! - Query: the parts are laid out owner, group, DACL, SACL: the order
//!   Windows shows `nkc-se` (`oracle/nkc-se.txt`) for the first three;
//!   `NtQuerySecurityObject` on Windows 10 19045.2006 puts the SACL last.
//! - Set: a SACL named and not marked present leaves the object
//!   without one. Its "present" and "defaulted" bits follow the new
//!   list; "protected" and "auto-inherited" are left as they were.
//!
//! Set, as Windows shows `nkc-se` (`oracle/nkc-se.txt`), but for what
//! concerns the SACL and the "protected" and "auto-inherited" bits, which
//! it does not ask about (`doc/BUGS.md`):
//! - The descriptor that results must have an owner and a group, the
//!   new one if it is named and else the object's: without the owner
//!   `STATUS_INVALID_OWNER`, then without the group
//!   `STATUS_INVALID_PRIMARY_GROUP`. So naming either and not supplying
//!   it is refused, and so is any change to an object that lacks one.
//! - An owner or group that is set is not marked defaulted.
//! - A DACL that is named is always marked present afterwards: with the
//!   new list, or null (which allows everyone everything) when the
//!   modification has none marked present. It is not marked defaulted;
//!   it is protected if the modification says so, and auto-inherited if
//!   the modification says both that and "auto-inherit required".
//! - Generic rights in the new ACLs' effective entries are mapped;
//!   creator SIDs are not replaced. A new ACL is stored whole, as long
//!   as it says it is (`acl::applied`).
//! - Control bits that describe none of the four parts are not kept.
//!
//! Not done: Windows also maps the lists it keeps, and merges into a
//! SACL the label, attribute and policy entries that the other
//! `SECURITY_INFORMATION` bits name.
//!
//! Not here: whether the caller may set what it names. The kernel asks
//! the caller's token whether a new owner is valid
//! (`Token::valid_owner`); the access check is the object's owner's to
//! make.
//!
//! [Query]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysecuritydescriptorinfo
//! [Set]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfo

use crate::lib::security::access::GenericMapping;
use crate::lib::security::acl::{SYSTEM_MANDATORY_LABEL_ACE, aces, applied, build};
use crate::lib::security::{
    ACL_REVISION, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, Parts, SACL_SECURITY_INFORMATION,
    SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_DEFAULTED, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SE_GROUP_DEFAULTED, SE_OWNER_DEFAULTED, SE_SACL_AUTO_INHERITED,
    SE_SACL_DEFAULTED, SE_SACL_PRESENT, SE_SACL_PROTECTED, acl_used, parse_relative,
};
use alloc::vec::Vec;

/// Why an object's descriptor was not changed, as the status Windows
/// gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetError {
    /// `STATUS_NO_SECURITY_ON_OBJECT`
    NoSecurityOnObject,
    /// `STATUS_BAD_DESCRIPTOR_FORMAT`
    BadDescriptorFormat,
    /// `STATUS_INVALID_OWNER`
    InvalidOwner,
    /// `STATUS_INVALID_PRIMARY_GROUP`
    InvalidPrimaryGroup,
    /// `STATUS_INVALID_ACL`
    InvalidAcl,
    /// `STATUS_INSUFFICIENT_RESOURCES`
    NoMemory,
}

/// Fallible clone of `slice` into a `Vec<u8>`.
fn try_clone_bytes(slice: &[u8]) -> Result<Vec<u8>, SetError> {
    let mut out = Vec::new();
    out.try_reserve_exact(slice.len())
        .map_err(|_| SetError::NoMemory)?;
    out.extend_from_slice(slice);
    Ok(out)
}

/// Fallible allocation of a zeroed `Vec<u8>` of length `len`.
fn try_zeroed_bytes(len: usize) -> Result<Vec<u8>, SetError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| SetError::NoMemory)?;
    out.resize(len, 0);
    Ok(out)
}

/// Filter `sacl` to contain only `SYSTEM_MANDATORY_LABEL_ACE` entries (when
/// `only_labels` is true) or only non-label entries (when false).
fn filter_sacl(sacl: Option<&[u8]>, only_labels: bool) -> Result<Option<Vec<u8>>, SetError> {
    let Some(sacl) = sacl else {
        return Ok(None);
    };
    if acl_used(sacl).is_none() {
        return Ok(None);
    }
    let mut entries: Vec<Vec<u8>> = Vec::new();
    for ace in aces(sacl) {
        let is_label = ace.kind == SYSTEM_MANDATORY_LABEL_ACE;
        if is_label == only_labels {
            entries.try_reserve(1).map_err(|_| SetError::NoMemory)?;
            entries.push(try_clone_bytes(ace.bytes)?);
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    build(sacl[0].max(ACL_REVISION), &entries)
        .map(Some)
        .ok_or(SetError::InvalidAcl)
}

/// `SeQuerySecurityDescriptorInfo`: write the parts of `object` that
/// `information` names into `out`, self-relative. The length written,
/// or `Err` with the length needed when `out` is shorter
/// (`STATUS_BUFFER_TOO_SMALL`): either way the value for `*Length`.
///
/// When `LABEL_SECURITY_INFORMATION` is queried without
/// `SACL_SECURITY_INFORMATION`, only `SYSTEM_MANDATORY_LABEL_ACE` entries are
/// exposed so callers holding only `READ_CONTROL` cannot read audit SACL ACEs.
pub fn query_security(
    object: Option<&Parts<'_>>,
    information: u32,
    out: &mut [u8],
) -> Result<usize, usize> {
    let label_only = (information & LABEL_SECURITY_INFORMATION) != 0
        && (information & SACL_SECURITY_INFORMATION) == 0;
    let present = object.map(Parts::present);
    let label_sacl = if label_only {
        present
            .as_ref()
            .and_then(|p| filter_sacl(p.sacl, true).ok().flatten())
    } else {
        None
    };
    let mut selected = present.map(|p| p.selected(information)).unwrap_or_default();
    if label_only {
        if let Some(ref sacl_bytes) = label_sacl {
            selected.sacl = Some(sacl_bytes.as_slice());
            selected.control |= SE_SACL_PRESENT;
        } else {
            selected.sacl = None;
            selected.control &= !(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
        }
    }
    selected.write_queried(out)
}

/// Encode the parts of `object` named by `information` as a self-relative
/// security descriptor, filtering SACL entries to `SYSTEM_MANDATORY_LABEL_ACE`
/// when `LABEL_SECURITY_INFORMATION` is queried without
/// `SACL_SECURITY_INFORMATION`.
pub fn selected_relative(object: &Parts<'_>, information: u32) -> Result<Vec<u8>, SetError> {
    let present = object.present();
    let label_only = (information & LABEL_SECURITY_INFORMATION) != 0
        && (information & SACL_SECURITY_INFORMATION) == 0;
    let label_sacl = if label_only {
        filter_sacl(present.sacl, true)?
    } else {
        None
    };
    let mut selected = present.selected(information);
    if label_only {
        if let Some(ref sacl_bytes) = label_sacl {
            selected.sacl = Some(sacl_bytes.as_slice());
            selected.control |= SE_SACL_PRESENT;
        } else {
            selected.sacl = None;
            selected.control &= !(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
        }
    }
    let mut block = try_zeroed_bytes(selected.relative_length())?;
    let written = selected.write_relative(&mut block);
    debug_assert_eq!(written, Ok(block.len()));
    Ok(block)
}

/// Merge SACL entries symmetrically between `old_sacl` and `new_sacl` when
/// updating only one of `LABEL_SECURITY_INFORMATION` or
/// `SACL_SECURITY_INFORMATION`:
/// - `update_label_only == true` (`LABEL` without `SACL`): preserve non-label
///   (audit/alarm) ACEs from `old_sacl`, replace mandatory label ACEs from `new_sacl`.
/// - `update_label_only == false` (`SACL` without `LABEL`): preserve mandatory
///   label ACEs from `old_sacl`, replace non-label ACEs from `new_sacl`.
///
/// Returns `Ok(None)` when the merged SACL has zero entries.
pub fn merge_sacl(
    old_sacl: Option<&[u8]>,
    new_sacl: Option<&[u8]>,
    update_label_only: bool,
) -> Result<Option<Vec<u8>>, SetError> {
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut revision = ACL_REVISION;
    if let Some(old) = old_sacl
        && acl_used(old).is_some()
    {
        revision = revision.max(old[0]);
        for ace in aces(old) {
            let is_label = ace.kind == SYSTEM_MANDATORY_LABEL_ACE;
            if is_label != update_label_only {
                entries.try_reserve(1).map_err(|_| SetError::NoMemory)?;
                entries.push(try_clone_bytes(ace.bytes)?);
            }
        }
    }
    if let Some(new) = new_sacl {
        if acl_used(new).is_none() {
            return Err(SetError::InvalidAcl);
        }
        revision = revision.max(new[0]);
        for ace in aces(new) {
            let is_label = ace.kind == SYSTEM_MANDATORY_LABEL_ACE;
            if is_label == update_label_only {
                entries.try_reserve(1).map_err(|_| SetError::NoMemory)?;
                entries.push(try_clone_bytes(ace.bytes)?);
            }
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    build(revision, &entries)
        .map(Some)
        .ok_or(SetError::InvalidAcl)
}

/// Replace the parts of `old` named by `information` with those of `new`
/// (symmetrically merging SACL vs mandatory label ACEs when only one of
/// `SACL_SECURITY_INFORMATION` or `LABEL_SECURITY_INFORMATION` is set)
/// and encode the result as a self-relative security descriptor.
pub fn replaced_relative(
    old: &Parts<'_>,
    new: &Parts<'_>,
    information: u32,
) -> Result<Vec<u8>, SetError> {
    let old = old.present();
    let new = new.present();
    let has_sacl = (information & SACL_SECURITY_INFORMATION) != 0;
    let has_label = (information & LABEL_SECURITY_INFORMATION) != 0;
    let merged_sacl = match (has_sacl, has_label) {
        (false, true) => Some(merge_sacl(old.sacl, new.sacl, true)?),
        (true, false) => Some(merge_sacl(old.sacl, new.sacl, false)?),
        _ => None,
    };
    let mut parts = old.replaced(&new, information);
    if let Some(ref sacl_opt) = merged_sacl {
        if let Some(sacl_bytes) = sacl_opt {
            parts.sacl = Some(sacl_bytes.as_slice());
            parts.control = (parts.control & !SE_SACL_DEFAULTED) | SE_SACL_PRESENT;
        } else {
            parts.sacl = None;
            parts.control &= !(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
        }
    }
    let mut block = try_zeroed_bytes(parts.relative_length())?;
    let written = parts.write_relative(&mut block);
    debug_assert_eq!(written, Ok(block.len()));
    Ok(block)
}

/// `SeSetSecurityDescriptorInfo`: the descriptor `object` (a
/// self-relative block) becomes when the parts `information` names are
/// replaced by those of `modification`.
pub fn set_security(
    object: Option<&[u8]>,
    modification: &Parts<'_>,
    information: u32,
    mapping: &GenericMapping,
) -> Result<Vec<u8>, SetError> {
    let old = parse_relative(object.ok_or(SetError::NoSecurityOnObject)?)
        .ok_or(SetError::BadDescriptorFormat)?
        .present();
    let new = modification.present();
    let named = |bit: u32| information & bit != 0;
    // The part to end up with, and the control bits that come with it.
    let (owner, owner_bits) = if named(OWNER_SECURITY_INFORMATION) {
        (new.owner, 0)
    } else {
        (old.owner, old.control & SE_OWNER_DEFAULTED)
    };
    let (group, group_bits) = if named(GROUP_SECURITY_INFORMATION) {
        (new.group, 0)
    } else {
        (old.group, old.control & SE_GROUP_DEFAULTED)
    };
    if owner.is_none() {
        return Err(SetError::InvalidOwner);
    }
    if group.is_none() {
        return Err(SetError::InvalidPrimaryGroup);
    }
    // A new list as this object holds it.
    let mapped = |acl: Option<&[u8]>| {
        acl.map(|acl| applied(acl, mapping).ok_or(SetError::InvalidAcl))
            .transpose()
    };
    let new_dacl = mapped(new.dacl.filter(|_| named(DACL_SECURITY_INFORMATION)))?;
    let has_sacl = named(SACL_SECURITY_INFORMATION);
    let has_label = named(LABEL_SECURITY_INFORMATION);
    let new_sacl = match (has_sacl, has_label) {
        (true, true) => mapped(new.sacl)?,
        (true, false) => {
            let mapped_new = mapped(new.sacl)?;
            // Preserve existing mandatory label ACEs unless `old.sacl` has none
            // and `mapped_new` is present (avoiding empty-vs-null ACL mismatch).
            let has_old_label = old.sacl.is_some_and(|s| {
                acl_used(s).is_some() && aces(s).any(|a| a.kind == SYSTEM_MANDATORY_LABEL_ACE)
            });
            let has_new_label = mapped_new.as_deref().is_some_and(|s| {
                acl_used(s).is_some() && aces(s).any(|a| a.kind == SYSTEM_MANDATORY_LABEL_ACE)
            });
            if has_old_label || has_new_label {
                merge_sacl(old.sacl, mapped_new.as_deref(), false)?
            } else {
                mapped_new
            }
        }
        (false, true) => merge_sacl(old.sacl, new.sacl, true)?,
        (false, false) => None,
    };
    let (dacl, dacl_bits) = if named(DACL_SECURITY_INFORMATION) {
        const INHERITS: u16 = SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
        let inherited = if new.control & INHERITS == INHERITS {
            SE_DACL_AUTO_INHERITED
        } else {
            0
        };
        let bits = SE_DACL_PRESENT | new.control & SE_DACL_PROTECTED | inherited;
        (new_dacl.as_deref(), bits)
    } else {
        const DACL: u16 =
            SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
        (old.dacl, old.control & DACL)
    };
    let (sacl, sacl_bits) = {
        const LIST: u16 = SE_SACL_PRESENT | SE_SACL_DEFAULTED;
        const INHERITANCE: u16 = SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED;
        if has_sacl && !has_label && new_sacl.is_some() {
            let bits =
                SE_SACL_PRESENT | (new.control & SE_SACL_DEFAULTED) | (old.control & INHERITANCE);
            (new_sacl.as_deref(), bits)
        } else if has_sacl {
            let bits = (new.control & LIST) | (old.control & INHERITANCE);
            (new_sacl.as_deref(), bits)
        } else if has_label {
            let present = if new_sacl.is_some() {
                SE_SACL_PRESENT
            } else {
                0
            };
            (new_sacl.as_deref(), present | (old.control & INHERITANCE))
        } else {
            (old.sacl, old.control & (LIST | INHERITANCE))
        }
    };
    let merged = Parts {
        control: owner_bits | group_bits | dacl_bits | sacl_bits,
        owner,
        group,
        sacl,
        dacl,
    };
    let mut block = try_zeroed_bytes(merged.relative_length())?;
    let written = merged.write_relative(&mut block);
    debug_assert_eq!(written, Ok(block.len()));
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::security::access::GENERIC_READ;
    use crate::lib::security::acl::INHERIT_ONLY_ACE;
    use crate::lib::security::acl::tests::{entry, list};
    use crate::lib::security::token::{ADMINISTRATORS, CREATOR_OWNER, LOCAL_SYSTEM, WORLD};
    use crate::lib::security::{
        SE_DACL_AUTO_INHERITED, SE_DACL_DEFAULTED, SE_DACL_PRESENT, SE_DACL_PROTECTED,
        SE_GROUP_DEFAULTED, SE_OWNER_DEFAULTED, SE_SACL_AUTO_INHERITED, SE_SACL_DEFAULTED,
        SE_SACL_PRESENT, SE_SACL_PROTECTED, SE_SELF_RELATIVE,
    };
    use alloc::vec;

    const OWNER: u32 = OWNER_SECURITY_INFORMATION;
    const GROUP: u32 = GROUP_SECURITY_INFORMATION;
    const DACL: u32 = DACL_SECURITY_INFORMATION;
    const SACL: u32 = SACL_SECURITY_INFORMATION;
    const MAPPING: GenericMapping = GenericMapping {
        read: 0x0012_0089,
        write: 0x0012_0116,
        execute: 0x0012_00A0,
        all: 0x001F_01FF,
    };

    fn dacl() -> Vec<u8> {
        list(&[
            entry(0, 0, 0x001F_01FF, &LOCAL_SYSTEM),
            entry(1, 0, 2, &WORLD),
        ])
    }
    fn sacl() -> Vec<u8> {
        list(&[entry(2, 0x40, 1, &WORLD)])
    }

    /// A descriptor with every part and every control bit.
    fn full<'a>(dacl: &'a [u8], sacl: &'a [u8]) -> Parts<'a> {
        Parts {
            control: 0x3C3F,
            owner: Some(&ADMINISTRATORS),
            group: Some(&LOCAL_SYSTEM),
            sacl: Some(sacl),
            dacl: Some(dacl),
        }
    }

    fn block(parts: &Parts<'_>) -> Vec<u8> {
        let mut block = vec![0; parts.relative_length()];
        parts.write_relative(&mut block).unwrap();
        block
    }

    #[test]
    fn a_query_copies_the_parts_named() {
        let (dacl, sacl) = (dacl(), sacl());
        let object = full(&dacl, &sacl);
        // (what is asked, the control bits that come with it, its bytes)
        let parts: [(u32, u16, usize); 4] = [
            (OWNER, SE_OWNER_DEFAULTED, 16),
            (GROUP, SE_GROUP_DEFAULTED, 12),
            (
                DACL,
                SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED,
                dacl.len(),
            ),
            (
                SACL,
                SE_SACL_PRESENT | SE_SACL_DEFAULTED | SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED,
                sacl.len(),
            ),
        ];
        // Every combination of the four.
        for information in 0..16u32 {
            let asked = |bit: u32| information & bit != 0;
            let (mut control, mut length) = (SE_SELF_RELATIVE, 20);
            for (bit, bits, bytes) in parts {
                if asked(bit) {
                    control |= bits;
                    length += bytes;
                }
            }
            let mut out = [0xEEu8; 200];
            assert_eq!(
                query_security(Some(&object), information, &mut out),
                Ok(length),
                "{information:#x}"
            );
            assert_eq!(out[length], 0xEE, "nothing past the length");
            let copy = parse_relative(&out[..length]).unwrap();
            assert_eq!(copy.control, control, "{information:#x}");
            assert_eq!(copy.owner, asked(OWNER).then_some(&ADMINISTRATORS[..]));
            assert_eq!(copy.group, asked(GROUP).then_some(&LOCAL_SYSTEM[..]));
            assert_eq!(copy.dacl, asked(DACL).then_some(&dacl[..]));
            assert_eq!(copy.sacl, asked(SACL).then_some(&sacl[..]));
            // Laid out owner, group, DACL, SACL, each where the one
            // before it ends.
            let mut at = 20;
            for (index, field) in [(0, 4), (1, 8), (2, 16), (3, 12)] {
                let (bit, _, bytes) = parts[index];
                let offset = u32::from_le_bytes(out[field..field + 4].try_into().unwrap());
                if asked(bit) {
                    assert_eq!(offset as usize, at, "{information:#x}: part {bit}");
                    at += bytes;
                } else {
                    assert_eq!(offset, 0, "{information:#x}: part {bit}");
                }
            }
        }
    }

    #[test]
    fn a_query_reports_the_length_it_needs() {
        let (dacl, sacl) = (dacl(), sacl());
        let object = full(&dacl, &sacl);
        let needed = 20 + sacl.len() + dacl.len() + 16 + 12;
        let mut out = [0xEEu8; 200];
        assert_eq!(query_security(Some(&object), 0xF, &mut []), Err(needed));
        assert_eq!(
            query_security(Some(&object), 0xF, &mut out[..needed - 1]),
            Err(needed)
        );
        assert!(out.iter().all(|&byte| byte == 0xEE), "nothing was copied");
        assert_eq!(
            query_security(Some(&object), 0xF, &mut out[..needed]),
            Ok(needed)
        );
        assert_eq!(
            query_security(Some(&object), OWNER, &mut out[..20]),
            Err(36)
        );
        assert_eq!(query_security(Some(&object), 0, &mut out[..20]), Ok(20));
        assert_eq!(query_security(Some(&object), 0, &mut out[..19]), Err(20));
    }

    #[test]
    fn a_query_of_what_is_not_there() {
        let mut out = [0xEEu8; 64];
        // No descriptor at all: an empty one.
        assert_eq!(query_security(None, 0xF, &mut out), Ok(20));
        assert_eq!(
            out[..20],
            [
                1, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        // A null DACL is reported as present and null; a DACL that is
        // not marked present is not reported.
        let list = dacl();
        let null = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(&LOCAL_SYSTEM),
            ..Parts::default()
        };
        assert_eq!(
            query_security(Some(&null), DACL | SACL | GROUP, &mut out),
            Ok(20)
        );
        assert_eq!(out[..4], [1, 0, 0x04, 0x80]);
        let unmarked = Parts {
            control: 0,
            dacl: Some(&list),
            ..null
        };
        assert_eq!(query_security(Some(&unmarked), DACL, &mut out), Ok(20));
        assert_eq!(out[..4], [1, 0, 0, 0x80]);
    }

    #[test]
    fn a_set_replaces_the_parts_named() {
        let (old_dacl, old_sacl) = (dacl(), sacl());
        let old = Parts {
            control: SE_DACL_PRESENT
                | SE_SACL_PRESENT
                | SE_DACL_PROTECTED
                | SE_DACL_AUTO_INHERITED
                | SE_OWNER_DEFAULTED
                | SE_GROUP_DEFAULTED,
            ..full(&old_dacl, &old_sacl)
        };
        let object = block(&old);
        let new_dacl = list(&[entry(0, 0, 1, &ADMINISTRATORS)]);
        let new_sacl = list(&[entry(2, 0x80, 2, &ADMINISTRATORS)]);
        let new = Parts {
            control: SE_DACL_PRESENT
                | SE_DACL_DEFAULTED
                | SE_DACL_AUTO_INHERITED
                | SE_SACL_PRESENT
                | SE_OWNER_DEFAULTED
                | SE_GROUP_DEFAULTED
                | SE_SACL_PROTECTED,
            owner: Some(&WORLD),
            group: Some(&ADMINISTRATORS),
            sacl: Some(&new_sacl),
            dacl: Some(&new_dacl),
        };
        let set = |information| set_security(Some(&object), &new, information, &MAPPING).unwrap();

        assert_eq!(set(0), object, "nothing named, nothing changed");
        let changed = set(OWNER);
        let got = parse_relative(&changed).unwrap();
        assert_eq!(got.owner, Some(&WORLD[..]));
        assert_eq!(
            (got.group, got.dacl, got.sacl),
            (old.group, old.dacl, old.sacl)
        );
        assert_eq!(
            got.control,
            SE_SELF_RELATIVE | old.control & !SE_OWNER_DEFAULTED,
            "an owner that is set is not defaulted"
        );
        let changed = set(GROUP);
        let got = parse_relative(&changed).unwrap();
        assert_eq!(
            (got.group, got.owner),
            (Some(&ADMINISTRATORS[..]), old.owner)
        );
        assert_eq!(
            got.control,
            SE_SELF_RELATIVE | old.control & !SE_GROUP_DEFAULTED,
            "nor is a group"
        );
        let changed = set(DACL);
        let got = parse_relative(&changed).unwrap();
        assert_eq!((got.dacl, got.sacl), (Some(&new_dacl[..]), old.sacl));
        assert_eq!(
            got.control,
            SE_SELF_RELATIVE
                | SE_DACL_PRESENT
                | SE_SACL_PRESENT
                | SE_OWNER_DEFAULTED
                | SE_GROUP_DEFAULTED,
            "the list is the modification's: not defaulted, protected or auto-inherited"
        );
        // Protected if the modification says so; auto-inherited if it
        // also says that it must be.
        for (bits, kept) in [
            (SE_DACL_PROTECTED, SE_DACL_PROTECTED),
            (SE_DACL_AUTO_INHERIT_REQ, 0),
            (
                SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED,
                SE_DACL_AUTO_INHERITED,
            ),
        ] {
            let marked = Parts {
                control: SE_DACL_PRESENT | bits,
                ..new
            };
            let changed = set_security(Some(&object), &marked, DACL, &MAPPING).unwrap();
            assert_eq!(
                parse_relative(&changed).unwrap().control,
                SE_SELF_RELATIVE
                    | SE_DACL_PRESENT
                    | SE_SACL_PRESENT
                    | SE_OWNER_DEFAULTED
                    | SE_GROUP_DEFAULTED
                    | kept,
                "{bits:#x}"
            );
        }
        let changed = set(SACL);
        let got = parse_relative(&changed).unwrap();
        assert_eq!((got.sacl, got.dacl), (Some(&new_sacl[..]), old.dacl));
        assert_eq!(got.control, SE_SELF_RELATIVE | old.control, "not protected");
        let changed = set(0xF);
        let got = parse_relative(&changed).unwrap();
        assert_eq!(
            (got.owner, got.group, got.sacl, got.dacl),
            (new.owner, new.group, new.sacl, new.dacl)
        );

        // What was set is what a query then reads, laid out its own way.
        let mut out = [0u8; 200];
        let length = query_security(Some(&got), 0xF, &mut out).unwrap();
        assert_eq!(length, changed.len());
        let read = parse_relative(&out[..length]).unwrap();
        assert_eq!(
            (read.control, read.owner, read.group, read.sacl, read.dacl),
            (got.control, got.owner, got.group, got.sacl, got.dacl)
        );
    }

    #[test]
    fn a_set_with_a_part_missing() {
        let (old_dacl, old_sacl) = (dacl(), sacl());
        let old = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            ..full(&old_dacl, &old_sacl)
        };
        let object = block(&old);
        let nothing = Parts::default();
        let set =
            |new: &Parts<'_>, information| set_security(Some(&object), new, information, &MAPPING);
        // No owner, no group: refused, the owner first.
        assert_eq!(set(&nothing, OWNER), Err(SetError::InvalidOwner));
        assert_eq!(set(&nothing, 0xF), Err(SetError::InvalidOwner));
        assert_eq!(set(&nothing, GROUP), Err(SetError::InvalidPrimaryGroup));
        let owner_only = Parts {
            owner: Some(&WORLD),
            ..nothing
        };
        assert_eq!(
            set(&owner_only, OWNER | GROUP),
            Err(SetError::InvalidPrimaryGroup)
        );
        // No DACL, one not marked present, or a null one: the object
        // has a null DACL, marked present.
        let unmarked = Parts {
            dacl: Some(&old_dacl),
            ..nothing
        };
        let null = Parts {
            control: SE_DACL_PRESENT,
            ..nothing
        };
        for new in [&nothing, &unmarked, &null] {
            let changed = set(new, DACL).unwrap();
            let got = parse_relative(&changed).unwrap();
            assert_eq!(got.dacl, None);
            assert_eq!(
                got.control,
                SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT
            );
            assert_eq!(got.sacl, old.sacl);
        }
        // No SACL: the object has none.
        let changed = set(&null, DACL | SACL).unwrap();
        let got = parse_relative(&changed).unwrap();
        assert_eq!((got.dacl, got.sacl), (None, None));
        assert_eq!(got.control, SE_SELF_RELATIVE | SE_DACL_PRESENT);
        assert_eq!(changed.len(), 20 + 16 + 12);
    }

    #[test]
    fn an_object_without_an_owner_or_a_group_cannot_be_changed() {
        let (dacl, sacl) = (dacl(), sacl());
        let whole = full(&dacl, &sacl);
        let no_owner = block(&Parts {
            owner: None,
            ..whole
        });
        let no_group = block(&Parts {
            group: None,
            ..whole
        });
        let set = |object: &[u8], information| {
            set_security(Some(object), &whole, information, &MAPPING).map(|_| ())
        };
        assert_eq!(set(&no_owner, DACL), Err(SetError::InvalidOwner));
        assert_eq!(set(&no_owner, GROUP), Err(SetError::InvalidOwner));
        assert_eq!(set(&no_owner, OWNER), Ok(()));
        assert_eq!(set(&no_group, 0), Err(SetError::InvalidPrimaryGroup));
        assert_eq!(set(&no_group, OWNER), Err(SetError::InvalidPrimaryGroup));
        assert_eq!(set(&no_group, GROUP), Ok(()));
        // Other control bits do not survive a change.
        let mut odd = block(&whole);
        odd[3] |= 0x40;
        let changed = set_security(Some(&odd), &whole, 0, &MAPPING).unwrap();
        assert_eq!(changed, block(&whole));
    }

    #[test]
    fn a_set_maps_generic_rights_in_what_it_stores() {
        let object = block(&Parts {
            owner: Some(&LOCAL_SYSTEM),
            group: Some(&LOCAL_SYSTEM),
            ..Parts::default()
        });
        let mut generic = list(&[
            entry(0, 0, GENERIC_READ, &CREATOR_OWNER),
            entry(0, INHERIT_ONLY_ACE, GENERIC_READ, &WORLD),
        ]);
        // Spare room, which is stored too.
        generic.extend([0; 8]);
        generic[2] += 8;
        let new = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT | SE_SACL_DEFAULTED,
            sacl: Some(&generic),
            dacl: Some(&generic),
            ..Parts::default()
        };
        let mut stored = list(&[
            entry(0, 0, MAPPING.read, &CREATOR_OWNER),
            entry(0, INHERIT_ONLY_ACE, GENERIC_READ, &WORLD),
        ]);
        stored.extend([0; 8]);
        stored[2] += 8;
        let changed = set_security(Some(&object), &new, DACL | SACL, &MAPPING).unwrap();
        let got = parse_relative(&changed).unwrap();
        assert_eq!((got.dacl, got.sacl), (Some(&stored[..]), Some(&stored[..])));
        assert_eq!(
            got.control,
            SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT | SE_SACL_DEFAULTED
        );
        assert_eq!(got.owner, Some(&LOCAL_SYSTEM[..]));
    }

    #[test]
    fn a_set_that_is_refused() {
        let object = block(&Parts {
            owner: Some(&LOCAL_SYSTEM),
            group: Some(&LOCAL_SYSTEM),
            ..Parts::default()
        });
        let new = Parts::default();
        assert_eq!(
            set_security(None, &new, 0, &MAPPING),
            Err(SetError::NoSecurityOnObject)
        );
        // Absolute (not marked self-relative), or not a descriptor.
        let mut absolute = object.clone();
        absolute[3] = 0;
        for bad in [&absolute[..], &object[..10], &[]] {
            assert_eq!(
                set_security(Some(bad), &new, 0, &MAPPING),
                Err(SetError::BadDescriptorFormat)
            );
        }
        // A damaged list is refused when it is the one to store.
        let mut broken = dacl();
        broken[4] = 9;
        let new = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            sacl: Some(&broken),
            dacl: Some(&broken),
            ..Parts::default()
        };
        for information in [DACL, SACL] {
            assert_eq!(
                set_security(Some(&object), &new, information, &MAPPING),
                Err(SetError::InvalidAcl)
            );
        }
        assert_eq!(set_security(Some(&object), &new, 0, &MAPPING), Ok(object));
    }

    #[test]
    fn label_security_information_merges_without_dropping_audit_aces() {
        use crate::lib::security::acl::{SYSTEM_AUDIT_ACE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP};
        use crate::lib::security::token::{HIGH_LABEL, LOW_LABEL};

        let audit_ace = entry(SYSTEM_AUDIT_ACE, 0, 1, &WORLD);
        let low_ml = entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            &LOW_LABEL,
        );
        let old_sacl = list(&[audit_ace.clone(), low_ml]);
        let object = block(&Parts {
            control: SE_SACL_PRESENT,
            owner: Some(&LOCAL_SYSTEM),
            group: Some(&LOCAL_SYSTEM),
            sacl: Some(&old_sacl),
            dacl: None,
        });

        let high_ml = entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            &HIGH_LABEL,
        );
        let new_sacl = list(&[high_ml]);
        let mod_parts = Parts {
            control: SE_SACL_PRESENT,
            sacl: Some(&new_sacl),
            ..Parts::default()
        };
        let updated = set_security(
            Some(&object),
            &mod_parts,
            LABEL_SECURITY_INFORMATION,
            &MAPPING,
        )
        .unwrap();
        let parsed = parse_relative(&updated).unwrap();
        assert_ne!(parsed.control & SE_SACL_PRESENT, 0);
        let got_aces: Vec<_> = aces(parsed.sacl.unwrap()).collect();
        assert_eq!(got_aces.len(), 2);
        assert_eq!(got_aces[0].kind, SYSTEM_AUDIT_ACE);
        assert_eq!(
            got_aces[1].mandatory_label(),
            Some((SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, 0x3000))
        );

        // Querying LABEL_SECURITY_INFORMATION alone MUST filter out audit ACEs.
        let mut qbuf = vec![0u8; 256];
        let qlen = query_security(Some(&parsed), LABEL_SECURITY_INFORMATION, &mut qbuf).unwrap();
        let qparts = parse_relative(&qbuf[..qlen]).unwrap();
        let qaces: Vec<_> = aces(qparts.sacl.unwrap()).collect();
        assert_eq!(qaces.len(), 1);
        assert_eq!(
            qaces[0].mandatory_label(),
            Some((SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, 0x3000))
        );
        let sel = selected_relative(&parsed, LABEL_SECURITY_INFORMATION).unwrap();
        let sel_parts = parse_relative(&sel).unwrap();
        let sel_aces: Vec<_> = aces(sel_parts.sacl.unwrap()).collect();
        assert_eq!(sel_aces.len(), 1);
        assert_eq!(sel_aces[0].kind, SYSTEM_MANDATORY_LABEL_ACE);

        // Updating SACL_SECURITY_INFORMATION alone preserves existing mandatory
        // label ACEs and ignores any mandatory label ACE injected in `new_sacl`.
        let audit2 = entry(SYSTEM_AUDIT_ACE, 0, 2, &WORLD);
        let bogus_sys_ml = entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            &crate::lib::security::token::SYSTEM_LABEL,
        );
        let sacl_update = list(&[audit2, bogus_sys_ml]);
        let sacl_mod = Parts {
            control: SE_SACL_PRESENT,
            sacl: Some(&sacl_update),
            ..Parts::default()
        };
        let after_sacl = set_security(
            Some(&updated),
            &sacl_mod,
            SACL_SECURITY_INFORMATION,
            &MAPPING,
        )
        .unwrap();
        let after_parts = parse_relative(&after_sacl).unwrap();
        let after_aces: Vec<_> = aces(after_parts.sacl.unwrap()).collect();
        assert_eq!(after_aces.len(), 2);
        assert_eq!(
            after_aces[0].mandatory_label(),
            Some((SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, 0x3000))
        );
        assert_eq!(after_aces[1].kind, SYSTEM_AUDIT_ACE);

        // `replaced_relative` normalizes `.present()` (unmarked SACL is ignored).
        let unmarked = Parts {
            control: 0,
            sacl: Some(&new_sacl),
            ..Parts::default()
        };
        let norm = replaced_relative(&parsed, &unmarked, LABEL_SECURITY_INFORMATION).unwrap();
        let norm_parts = parse_relative(&norm).unwrap();
        let norm_aces: Vec<_> = aces(norm_parts.sacl.unwrap()).collect();
        assert_eq!(norm_aces.len(), 1);
        assert_eq!(norm_aces[0].kind, SYSTEM_AUDIT_ACE);
    }
}
