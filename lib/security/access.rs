//! The access check: may this subject have this access to an object
//! with this security descriptor (`SeAccessCheck`).
//!
//! The rules are those of [MS-DTYP] 2.5.3.2 and of ["How DACLs control
//! access to an object"], with the particulars Windows 10 19045.2006 showed
//! the conformance driver `nkc-se` (`oracle/nkc-se.txt`). Where the two
//! differ Windows decides: it is what a driver gets. What the driver does
//! not ask is in `doc/BUGS.md`.
//!
//! In order:
//!
//! 1. A kernel-mode caller is granted what it asked and what it had,
//!    `MAXIMUM_ALLOWED` becoming the mapping's "generic all", and
//!    nothing is looked at.
//! 2. A subject that impersonates below `SecurityImpersonation` is
//!    refused with `STATUS_BAD_IMPERSONATION_LEVEL`. The level is the
//!    subject context's, not the token's.
//! 3. A request for nothing succeeds with what was granted before, and
//!    is denied if that is nothing too.
//! 4. The object's owner is granted `READ_CONTROL` and `WRITE_DAC` if
//!    it asks for them (or for `MAXIMUM_ALLOWED`), unless the DACL has
//!    an effective entry for OWNER RIGHTS (S-1-3-4), which then stands
//!    for the owner in the walk ([MS-DTYP]).
//! 5. `ACCESS_SYSTEM_SECURITY` is granted by `SeSecurityPrivilege` and
//!    by nothing else; without it the check fails at once with
//!    `STATUS_PRIVILEGE_NOT_HELD`.
//! 6. No DACL: everything asked is granted; `MAXIMUM_ALLOWED` gives
//!    "generic all plus any additional access the caller explicitly
//!    requests" ([SeAccessCheck]).
//! 7. `WRITE_OWNER` is granted by `SeTakeOwnershipPrivilege`, when the
//!    object has a DACL. Neither privilege is consulted unless its
//!    right is asked for by name.
//! 8. The DACL is walked in the order stored. An entry counts when it
//!    is not inherit-only and its SID is in the token
//!    (`Token::has_sid`). A request by name ends in refusal at the
//!    first counting denial of a right still wanted, and succeeds when
//!    allowances have covered every right. `MAXIMUM_ALLOWED` collects:
//!    each right goes to whichever counting entry names it first, allow
//!    or deny.
//! 9. A success grants what was asked (or collected) and what was
//!    granted before; a success that would grant nothing at all is a
//!    denial. A refusal grants nothing.
//!
//! Generic rights are not mapped, neither those asked for nor those in
//! an entry: [SeAccessCheck] wants the caller to have mapped the
//! request, and an object's stored descriptor holds mapped entries
//! (`assign`, `descriptor`). An unmapped generic bit is one more right
//! nobody grants.
//!
//! Not done: object-specific and conditional entries (skipped, as are
//! all types but allow, deny, and mandatory label), process trust
//! labels, central access policy checks, auditing.
//!
//! [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/4f1bbcbb-814a-4c70-a11e-2a5b8779a6f9
//! ["How DACLs control access to an object"]: https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object
//! [SeAccessCheck]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck

use crate::lib::security::acl::{
    ACCESS_DENIED_ACE, INHERIT_ONLY_ACE, SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP,
    SYSTEM_MANDATORY_LABEL_NO_READ_UP, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
    SYSTEM_MANDATORY_LABEL_VALID_MASK, aces,
};
use crate::lib::security::token::{
    Luid, OWNER_RIGHTS, SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE, SECURITY_IMPERSONATION,
    SECURITY_MANDATORY_MEDIUM_RID, TOKEN_MANDATORY_POLICY_NO_WRITE_UP, Token,
};
use crate::lib::security::{ACCESS_ALLOWED_ACE, Parts, acl_used};
use alloc::vec::Vec;

/// Access rights every object type has (`ACCESS_MASK`).
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;

/// What each generic right means for one type of object
/// (`GENERIC_MAPPING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenericMapping {
    pub read: u32,
    pub write: u32,
    pub execute: u32,
    pub all: u32,
}

/// `mask` with its generic rights replaced by what they stand for
/// (`RtlMapGenericMask`).
pub const fn map_generic(mask: u32, mapping: &GenericMapping) -> u32 {
    let mut mapped = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if mask & GENERIC_READ != 0 {
        mapped |= mapping.read;
    }
    if mask & GENERIC_WRITE != 0 {
        mapped |= mapping.write;
    }
    if mask & GENERIC_EXECUTE != 0 {
        mapped |= mapping.execute;
    }
    if mask & GENERIC_ALL != 0 {
        mapped |= mapping.all;
    }
    mapped
}

/// How a check ended, as the status Windows gives for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `STATUS_SUCCESS`
    Success,
    /// `STATUS_ACCESS_DENIED`
    AccessDenied,
    /// `STATUS_PRIVILEGE_NOT_HELD`
    PrivilegeNotHeld,
    /// `STATUS_BAD_IMPERSONATION_LEVEL`
    BadImpersonationLevel,
}

/// One question for the access check.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The token that asks: see `subject_token`.
    pub token: &'a Token,
    /// The level at which the subject impersonates
    /// (`SECURITY_SUBJECT_CONTEXT.ImpersonationLevel`), when `token` is
    /// a client's; `None` when the subject acts as itself.
    pub impersonation_level: Option<u32>,
    /// The object's descriptor.
    pub descriptor: &'a Parts<'a>,
    /// The rights wanted, `MAXIMUM_ALLOWED` included.
    pub desired: u32,
    /// Rights the caller already has; a success grants them as well.
    pub previously_granted: u32,
    pub mapping: GenericMapping,
    /// Whether the access mode is `KernelMode`.
    pub kernel_mode: bool,
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The rights granted; zero unless `status` is `Success`.
    pub granted: u32,
    pub status: Status,
    /// The privileges that granted a right, for the caller's
    /// `PRIVILEGE_SET`.
    pub privileges: Vec<Luid>,
}

/// The token an access check is made against: the client's while a
/// thread impersonates, else the process's (`SECURITY_SUBJECT_CONTEXT`).
pub fn subject_token<'a>(client: Option<&'a Token>, primary: &'a Token) -> &'a Token {
    client.unwrap_or(primary)
}

/// Extract the effective mandatory integrity `(level_rid, policy_mask)` of
/// `descriptor` from the first non-inherit-only `SYSTEM_MANDATORY_LABEL_ACE`
/// in its SACL. Objects without an effective mandatory label default to
/// Medium (`0x2000`) with `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP` (`0x1`),
/// matching Windows (MS-DTYP 2.5.3.2).
pub fn mandatory_label(descriptor: &Parts<'_>) -> (u32, u32) {
    if let Some(sacl) = descriptor.sacl
        && acl_used(sacl).is_some()
    {
        for ace in aces(sacl) {
            if ace.flags & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            if let Some((mask, rid)) = ace.mandatory_label() {
                return (rid, mask & SYSTEM_MANDATORY_LABEL_VALID_MASK);
            }
        }
    }
    (
        SECURITY_MANDATORY_MEDIUM_RID,
        SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
    )
}

/// Maximum access mask permitted by Mandatory Integrity Control (MIC) for
/// `token` against `descriptor` under `mapping`.
fn mandatory_allowed_mask(token: &Token, descriptor: &Parts<'_>, mapping: &GenericMapping) -> u32 {
    let (obj_il, obj_policy) = mandatory_label(descriptor);
    if token.effective_integrity_level() >= obj_il {
        return u32::MAX;
    }
    let no_write_up = (obj_policy & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) != 0
        && (token.mandatory_policy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP) != 0;
    let no_read_up = (obj_policy & SYSTEM_MANDATORY_LABEL_NO_READ_UP) != 0;
    let no_execute_up = (obj_policy & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP) != 0;
    if !no_write_up && !no_read_up && !no_execute_up {
        return u32::MAX;
    }
    if no_write_up {
        let mut allowed = 0u32;
        if !no_read_up {
            allowed |= mapping.read | READ_CONTROL | SYNCHRONIZE;
        }
        if !no_execute_up {
            allowed |= mapping.execute | SYNCHRONIZE;
        }
        if no_read_up {
            allowed &= !((mapping.read & !SYNCHRONIZE) | READ_CONTROL);
        }
        if no_execute_up {
            allowed &= !(mapping.execute & !(mapping.read | READ_CONTROL | SYNCHRONIZE));
        }
        allowed
    } else {
        let mut allowed = u32::MAX;
        if no_read_up {
            allowed &= !((mapping.read & !SYNCHRONIZE) | READ_CONTROL);
        }
        if no_execute_up {
            allowed &=
                !(mapping.execute & !(mapping.read | mapping.write | READ_CONTROL | SYNCHRONIZE));
        }
        allowed
    }
}

/// Run [`access_check`] against a security descriptor whose DACL entries may
/// still carry unmapped generic rights (`GENERIC_READ`, `GENERIC_WRITE`,
/// `GENERIC_EXECUTE`, `GENERIC_ALL`), such as `Control\Notifications` WNF
/// registry blobs or caller-supplied descriptors.
pub fn access_check_mapped(request: &Request<'_>) -> Outcome {
    let descriptor = request.descriptor.present();
    let mapped_dacl = match descriptor.dacl {
        Some(dacl) => match crate::lib::security::acl::applied(dacl, &request.mapping) {
            Some(acl) => Some(acl),
            None => {
                return Outcome {
                    granted: 0,
                    status: Status::AccessDenied,
                    privileges: Vec::new(),
                };
            }
        },
        None => None,
    };
    let Ok(mapped_parts) = Parts::try_from_slices(
        descriptor.control,
        descriptor.owner,
        descriptor.group,
        descriptor.sacl,
        mapped_dacl.as_deref(),
    ) else {
        return Outcome {
            granted: 0,
            status: Status::AccessDenied,
            privileges: Vec::new(),
        };
    };
    access_check(&Request {
        descriptor: &mapped_parts,
        ..*request
    })
}

/// `SeAccessCheck`: see the module's description for the rules.
pub fn access_check(request: &Request<'_>) -> Outcome {
    let refused = |status| Outcome {
        granted: 0,
        status,
        privileges: Vec::new(),
    };
    // A success that grants nothing is a denial.
    let granted = |rights: u32, privileges| match rights | request.previously_granted {
        0 => refused(Status::AccessDenied),
        granted => Outcome {
            granted,
            status: Status::Success,
            privileges,
        },
    };
    let (token, mapping) = (request.token, &request.mapping);
    let maximum = request.desired & MAXIMUM_ALLOWED != 0;
    let explicit_wanted = request.desired & !MAXIMUM_ALLOWED;
    let mut wanted = explicit_wanted;
    // "Everything": what a kernel caller or an unprotected object gets.
    let everything = |wanted: u32| {
        if maximum {
            wanted | mapping.all
        } else {
            wanted
        }
    };
    if request.kernel_mode {
        return Outcome {
            granted: everything(wanted) | request.previously_granted,
            status: Status::Success,
            privileges: Vec::new(),
        };
    }
    if request
        .impersonation_level
        .is_some_and(|level| level < SECURITY_IMPERSONATION)
    {
        return refused(Status::BadImpersonationLevel);
    }
    if request.desired == 0 {
        return granted(0, Vec::new());
    }

    let descriptor = request.descriptor.present();
    // NK's decision: a DACL that cannot be read protects the object.
    if descriptor.dacl.is_some_and(|dacl| acl_used(dacl).is_none()) {
        return refused(Status::AccessDenied);
    }
    let mut priv_allowed = 0;
    let mut privileges = Vec::new();
    // `ACCESS_SYSTEM_SECURITY` is checked via `SeSecurityPrivilege` before MIC
    // so callers lacking the privilege always receive `STATUS_PRIVILEGE_NOT_HELD`
    // and callers holding it are not blocked by `NO_WRITE_UP`.
    if wanted & ACCESS_SYSTEM_SECURITY != 0 {
        if !token.privilege_enabled(SE_SECURITY_PRIVILEGE) {
            return refused(Status::PrivilegeNotHeld);
        }
        priv_allowed |= ACCESS_SYSTEM_SECURITY;
        wanted &= !ACCESS_SYSTEM_SECURITY;
        privileges.push(SE_SECURITY_PRIVILEGE);
        if !maximum && wanted == 0 {
            return granted(priv_allowed, privileges);
        }
    }
    // Mandatory Integrity Control (MIC) evaluates before DACL/owner checks:
    // any explicitly requested right (other than `SeSecurityPrivilege`-granted
    // `ACCESS_SYSTEM_SECURITY`) blocked by MIC fails immediately.
    let mic_allowed = mandatory_allowed_mask(token, &descriptor, mapping);
    if (explicit_wanted & !priv_allowed) & !mic_allowed != 0 {
        return refused(Status::AccessDenied);
    }
    // An entry of the DACL that takes part: (denies, mask, SID).
    let effective =
        || {
            descriptor
                .dacl
                .into_iter()
                .flat_map(aces)
                .filter_map(|ace| {
                    let (mask, sid) = ace.basic()?;
                    (ace.flags & INHERIT_ONLY_ACE == 0 && ace.kind <= ACCESS_DENIED_ACE)
                        .then_some((ace.kind != ACCESS_ALLOWED_ACE, mask, sid))
                })
        };

    // Secondary DACL pass helper shared by restricted tokens (`NtFilterToken`)
    // and AppContainer tokens (`NtCreateLowBoxToken`).
    let secondary_dacl_pass = |match_sid: &dyn Fn(&[u8], bool) -> bool| -> u32 {
        let owner_pass = descriptor
            .owner
            .is_some_and(|owner| match_sid(owner, false));
        let mut allowed_pass = 0u32;
        if owner_pass && !effective().any(|(_, _, sid)| sid == OWNER_RIGHTS) {
            allowed_pass |= READ_CONTROL | WRITE_DAC;
        }
        let (mut collected_pass, mut denied_pass) = (0u32, 0u32);
        for (denies, mask, sid) in effective() {
            let applies = if sid == OWNER_RIGHTS {
                owner_pass
            } else {
                match_sid(sid, denies)
            };
            if !applies {
                continue;
            }
            let mask = mask & !(ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED);
            if denies {
                denied_pass |= mask & !collected_pass;
            } else {
                collected_pass |= mask & !denied_pass;
            }
        }
        allowed_pass | collected_pass
    };

    // Dual-pass restricted-SID enforcement (`NtFilterToken`), AppContainer
    // sandbox enforcement (`NtCreateLowBoxToken`), and MIC ceiling masking.
    let finalize = |dacl_rights: u32, priv_rights: u32, privileges: Vec<Luid>| -> Outcome {
        let mut rights = dacl_rights;
        if token.is_restricted() && descriptor.dacl.is_some() {
            // For `WRITE_RESTRICTED` tokens, Windows evaluates Pass 2 on write/
            // modify rights: `GenericWrite` (excluding read/execute/control/sync
            // bits such as `STANDARD_RIGHTS_WRITE == READ_CONTROL`) plus
            // `DELETE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY` (which
            // are always restricted even if a mapping includes them in read/exec).
            // Non-write custom rights outside `GenericWrite` (e.g. LSA
            // `POLICY_NOTIFICATION = 0x1000`) remain exempt.
            let write_rights = (mapping.write
                & !(mapping.read | mapping.execute | READ_CONTROL | SYNCHRONIZE))
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | ACCESS_SYSTEM_SECURITY;
            let (need_restrict, exempt) = if token.write_restricted {
                (rights & write_rights, rights & !write_rights)
            } else {
                (rights, 0)
            };
            if need_restrict != 0 {
                let pass2_allowed =
                    secondary_dacl_pass(&|sid, denies| token.has_restricted_sid(sid, denies));
                if maximum {
                    rights = exempt | (need_restrict & pass2_allowed);
                } else if need_restrict & !pass2_allowed != 0 {
                    return refused(Status::AccessDenied);
                }
            }
        }
        if token.is_appcontainer && descriptor.dacl.is_some() {
            let ac_allowed =
                secondary_dacl_pass(&|sid, denies| token.has_appcontainer_sid(sid, denies));
            if maximum {
                rights &= ac_allowed;
            } else if rights & !ac_allowed != 0 {
                return refused(Status::AccessDenied);
            }
        }
        let mic_exempt = priv_rights & ACCESS_SYSTEM_SECURITY;
        let final_rights = ((rights | priv_rights) & mic_allowed) | mic_exempt;
        if maximum && explicit_wanted & !(final_rights | request.previously_granted) != 0 {
            return refused(Status::AccessDenied);
        }
        granted(final_rights, privileges)
    };

    // What ownership and privileges give, before any entry is read.
    // Each right given is no longer wanted of the DACL.
    let mut owner_allowed = 0;
    let owner = descriptor
        .owner
        .is_some_and(|owner| token.has_sid(owner, false));
    let implicit = READ_CONTROL | WRITE_DAC;
    if owner
        && (maximum || wanted & implicit != 0)
        && !effective().any(|(_, _, sid)| sid == OWNER_RIGHTS)
    {
        owner_allowed |= if maximum { implicit } else { wanted & implicit };
        wanted &= !implicit;
        if !maximum && wanted == 0 {
            return finalize(owner_allowed, priv_allowed, privileges);
        }
    }
    if descriptor.dacl.is_none() {
        let mic_exempt = priv_allowed & ACCESS_SYSTEM_SECURITY;
        return granted(
            ((owner_allowed | priv_allowed | everything(wanted)) & mic_allowed) | mic_exempt,
            privileges,
        );
    }
    if wanted & WRITE_OWNER != 0 && token.privilege_enabled(SE_TAKE_OWNERSHIP_PRIVILEGE) {
        priv_allowed |= WRITE_OWNER;
        wanted &= !WRITE_OWNER;
        privileges.push(SE_TAKE_OWNERSHIP_PRIVILEGE);
        if !maximum && wanted == 0 {
            return finalize(owner_allowed, priv_allowed, privileges);
        }
    }

    // The walk. `collected` and `denied` are what `MAXIMUM_ALLOWED`
    // gathers; `remaining` is what a request by name still lacks.
    let (mut collected, mut denied, mut remaining) = (0, 0, wanted);
    for (denies, mask, sid) in effective() {
        let applies = if sid == OWNER_RIGHTS {
            owner
        } else {
            token.has_sid(sid, denies)
        };
        if !applies {
            continue;
        }
        // A DACL grants neither of these two ([MS-DTYP]: only the
        // privilege grants the first; the second is not a right).
        let mask = mask & !(ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED);
        if denies {
            if !maximum && remaining & mask != 0 {
                return refused(Status::AccessDenied);
            }
            denied |= mask & !collected;
        } else {
            remaining &= !mask;
            collected |= mask & !denied;
        }
    }
    if maximum {
        // A right asked for by name beside the most there is must be
        // among what was collected.
        if wanted & !collected != 0 {
            return refused(Status::AccessDenied);
        }
        return finalize(owner_allowed | collected, priv_allowed, privileges);
    }
    if remaining != 0 {
        return refused(Status::AccessDenied);
    }
    finalize(owner_allowed | wanted, priv_allowed, privileges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::security::SE_DACL_PRESENT;
    use crate::lib::security::acl::tests::{entry, list};
    use crate::lib::security::token::{
        Privilege, SE_GROUP_ENABLED, SE_GROUP_MANDATORY, SE_GROUP_USE_FOR_DENY_ONLY,
        SE_PRIVILEGE_ENABLED, SECURITY_IDENTIFICATION, SidAndAttributes, WORLD,
    };

    // The case table (`cases`) is plain data so that a conformance
    // driver can replay it on Windows: tokens, descriptors and requests
    // are spelled out, nothing is computed.

    /// A token, as the parts that matter here.
    struct Who {
        user: &'static [u8],
        groups: &'static [(&'static [u8], u32)],
        /// (privilege, attributes)
        privileges: &'static [(Luid, u32)],
        /// The level of an impersonation token; `None` for a primary.
        impersonation: Option<u32>,
    }

    /// (type, flags, mask, SID)
    type Entry = (u8, u8, u32, &'static [u8]);

    struct Case {
        name: &'static str,
        who: &'static Who,
        owner: Option<&'static [u8]>,
        /// `None`: the descriptor has no DACL.
        dacl: Option<&'static [Entry]>,
        desired: u32,
        previously: u32,
        kernel: bool,
        granted: u32,
        status: Status,
        privileges: &'static [Luid],
    }

    /// S-1-5-21-1-2-3-`rid`.
    const fn account(rid: u32) -> [u8; 28] {
        let (bytes, _) = crate::lib::security::sid(5, &[21, 1, 2, 3, rid]);
        let mut out = [0u8; 28];
        let mut i = 0;
        while i < 28 {
            out[i] = bytes[i];
            i += 1;
        }
        out
    }
    const ALICE: &[u8] = &account(1001);
    const BOB: &[u8] = &account(1002);
    const STAFF: &[u8] = &account(2000);
    const DISABLED: &[u8] = &account(2001);
    const DENY_ONLY: &[u8] = &account(2002);
    const EVERYONE: &[u8] = &WORLD;
    const OWNER: &[u8] = &OWNER_RIGHTS;

    const ON: u32 = SE_GROUP_MANDATORY | SE_GROUP_ENABLED;
    const GROUPS: &[(&[u8], u32)] = &[
        (EVERYONE, ON),
        (STAFF, ON),
        (DISABLED, 0),
        (DENY_ONLY, SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_ENABLED),
    ];
    /// An ordinary user with no privileges.
    const PLAIN: &Who = &Who {
        user: ALICE,
        groups: GROUPS,
        privileges: &[],
        impersonation: None,
    };
    /// The same, with the two privileges an access check may use.
    const PRIVILEGED: &Who = &Who {
        user: ALICE,
        groups: GROUPS,
        privileges: &[
            (SE_SECURITY_PRIVILEGE, SE_PRIVILEGE_ENABLED),
            (SE_TAKE_OWNERSHIP_PRIVILEGE, SE_PRIVILEGE_ENABLED),
        ],
        impersonation: None,
    };
    /// The same, holding them disabled.
    const SWITCHED_OFF: &Who = &Who {
        user: ALICE,
        groups: GROUPS,
        privileges: &[(SE_SECURITY_PRIVILEGE, 0), (SE_TAKE_OWNERSHIP_PRIVILEGE, 0)],
        impersonation: None,
    };
    const IDENTIFIED: &Who = &Who {
        user: ALICE,
        groups: GROUPS,
        privileges: &[],
        impersonation: Some(SECURITY_IDENTIFICATION),
    };
    const IMPERSONATED: &Who = &Who {
        user: ALICE,
        groups: GROUPS,
        privileges: &[],
        impersonation: Some(SECURITY_IMPERSONATION),
    };

    /// The mapping of a file.
    const MAPPING: GenericMapping = GenericMapping {
        read: 0x0012_0089,
        write: 0x0012_0116,
        execute: 0x0012_00A0,
        all: 0x001F_01FF,
    };
    const ALL: u32 = MAPPING.all;
    const ALLOW: u8 = 0;
    const DENY: u8 = 1;
    const IO: u8 = INHERIT_ONLY_ACE;
    const MAX: u32 = MAXIMUM_ALLOWED;
    const ASS: u32 = ACCESS_SYSTEM_SECURITY;
    const OK: Status = Status::Success;
    const NO: Status = Status::AccessDenied;

    /// A case with the common defaults: owned by Bob, user mode,
    /// nothing granted before, no privilege used.
    fn case(
        name: &'static str,
        dacl: Option<&'static [Entry]>,
        desired: u32,
        granted: u32,
        status: Status,
    ) -> Case {
        Case {
            name,
            who: PLAIN,
            owner: Some(BOB),
            dacl,
            desired,
            previously: 0,
            kernel: false,
            granted,
            status,
            privileges: &[],
        }
    }

    fn owned(owner: &'static [u8], mut case: Case) -> Case {
        case.owner = Some(owner);
        case
    }
    fn by(who: &'static Who, used: &'static [Luid], mut case: Case) -> Case {
        case.who = who;
        case.privileges = used;
        case
    }
    fn kernel(mut case: Case) -> Case {
        case.kernel = true;
        case
    }
    fn having(previously: u32, mut case: Case) -> Case {
        case.previously = previously;
        case
    }

    fn cases() -> Vec<Case> {
        vec![
            // Generic rights.
            case(
                "a generic right asked for is not mapped",
                Some(&[(ALLOW, 0, 0x0012_0089, ALICE)]),
                GENERIC_READ,
                0,
                NO,
            ),
            case(
                "a generic right in an entry is not mapped",
                Some(&[(ALLOW, 0, GENERIC_READ, ALICE)]),
                0x0012_0089,
                0,
                NO,
            ),
            case(
                "generic all needs every right",
                Some(&[(ALLOW, 0, GENERIC_READ | GENERIC_WRITE, ALICE)]),
                GENERIC_ALL,
                0,
                NO,
            ),
            case(
                "the user and an enabled group add up",
                Some(&[
                    (ALLOW, 0, 1, ALICE),
                    (ALLOW, 0, 2, STAFF),
                    (ALLOW, 0, 4, EVERYONE),
                ]),
                7,
                7,
                OK,
            ),
            case(
                "a stranger's entry gives nothing",
                Some(&[(ALLOW, 0, 1, BOB)]),
                1,
                0,
                NO,
            ),
            // MAXIMUM_ALLOWED.
            case(
                "maximum allowed collects every allowed right",
                Some(&[(ALLOW, 0, 3, ALICE), (ALLOW, 0, SYNCHRONIZE, STAFF)]),
                MAX,
                0x0010_0003,
                OK,
            ),
            case(
                "maximum allowed with a right that is granted",
                Some(&[(ALLOW, 0, 3, ALICE)]),
                MAX | 1,
                3,
                OK,
            ),
            case(
                "maximum allowed with a right that is not",
                Some(&[(ALLOW, 0, 3, ALICE)]),
                MAX | 4,
                0,
                NO,
            ),
            case(
                "maximum allowed of nothing is refused",
                Some(&[(ALLOW, 0, 3, BOB)]),
                MAX,
                0,
                NO,
            ),
            having(
                4,
                case(
                    "maximum allowed of nothing new keeps what was granted",
                    Some(&[]),
                    MAX,
                    4,
                    OK,
                ),
            ),
            case(
                "a DACL grants neither system security nor maximum allowed",
                Some(&[(ALLOW, 0, ASS | MAX | 1, ALICE)]),
                MAX,
                1,
                OK,
            ),
            // No DACL, empty DACL.
            case("no DACL grants what is asked", None, ALL, ALL, OK),
            case(
                "no DACL grants generic all for maximum allowed",
                None,
                MAX,
                ALL,
                OK,
            ),
            case(
                "no DACL: maximum allowed plus what is named",
                None,
                MAX | 0x0020_0000,
                ALL | 0x0020_0000,
                OK,
            ),
            case("an empty DACL grants nothing", Some(&[]), 1, 0, NO),
            // The owner.
            owned(
                ALICE,
                case(
                    "the owner may read and write the DACL",
                    Some(&[]),
                    READ_CONTROL | WRITE_DAC,
                    READ_CONTROL | WRITE_DAC,
                    OK,
                ),
            ),
            owned(
                ALICE,
                case(
                    "the owner gets no more than that",
                    Some(&[]),
                    READ_CONTROL | 1,
                    0,
                    NO,
                ),
            ),
            owned(
                ALICE,
                case(
                    "the owner's maximum over an empty DACL",
                    Some(&[]),
                    MAX,
                    READ_CONTROL | WRITE_DAC,
                    OK,
                ),
            ),
            owned(
                ALICE,
                case(
                    "the owner's rights join the DACL's",
                    Some(&[(ALLOW, 0, 1, EVERYONE)]),
                    WRITE_DAC | 1,
                    WRITE_DAC | 1,
                    OK,
                ),
            ),
            owned(
                ALICE,
                case(
                    "a deny entry does not take the owner's rights",
                    Some(&[(DENY, 0, READ_CONTROL | WRITE_DAC, ALICE)]),
                    READ_CONTROL,
                    READ_CONTROL,
                    OK,
                ),
            ),
            owned(
                STAFF,
                case(
                    "an enabled group may be the owner",
                    Some(&[]),
                    WRITE_DAC,
                    WRITE_DAC,
                    OK,
                ),
            ),
            owned(
                DISABLED,
                case(
                    "a disabled group is not the owner",
                    Some(&[]),
                    WRITE_DAC,
                    0,
                    NO,
                ),
            ),
            owned(
                DENY_ONLY,
                case(
                    "a deny-only group is not the owner",
                    Some(&[]),
                    WRITE_DAC,
                    0,
                    NO,
                ),
            ),
            case("someone else's object", Some(&[]), READ_CONTROL, 0, NO),
            Case {
                owner: None,
                ..case(
                    "a descriptor without an owner has none",
                    Some(&[]),
                    READ_CONTROL,
                    0,
                    NO,
                )
            },
            // OWNER RIGHTS.
            owned(
                ALICE,
                case(
                    "owner rights replace the implicit rights",
                    Some(&[(ALLOW, 0, READ_CONTROL, OWNER)]),
                    WRITE_DAC,
                    0,
                    NO,
                ),
            ),
            owned(
                ALICE,
                case(
                    "owner rights grant what they say",
                    Some(&[(ALLOW, 0, READ_CONTROL | 1, OWNER)]),
                    READ_CONTROL | 1,
                    READ_CONTROL | 1,
                    OK,
                ),
            ),
            owned(
                ALICE,
                case(
                    "owner rights may deny",
                    Some(&[(DENY, 0, WRITE_DAC, OWNER), (ALLOW, 0, ALL, ALICE)]),
                    WRITE_DAC,
                    0,
                    NO,
                ),
            ),
            case(
                "owner rights are not for others",
                Some(&[(ALLOW, 0, READ_CONTROL, OWNER)]),
                READ_CONTROL,
                0,
                NO,
            ),
            owned(
                ALICE,
                case(
                    "an inherit-only owner rights entry changes nothing",
                    Some(&[(ALLOW, IO, 1, OWNER)]),
                    WRITE_DAC,
                    WRITE_DAC,
                    OK,
                ),
            ),
            // Order: as stored.
            case(
                "allow before deny allows",
                Some(&[(ALLOW, 0, 1, ALICE), (DENY, 0, 1, ALICE)]),
                1,
                1,
                OK,
            ),
            case(
                "deny before allow denies",
                Some(&[(DENY, 0, 1, ALICE), (ALLOW, 0, 1, ALICE)]),
                1,
                0,
                NO,
            ),
            case(
                "a deny of another right does not matter",
                Some(&[(DENY, 0, 2, ALICE), (ALLOW, 0, 1, ALICE)]),
                1,
                1,
                OK,
            ),
            case(
                "one denied right refuses the request",
                Some(&[(DENY, 0, 2, EVERYONE), (ALLOW, 0, 3, ALICE)]),
                3,
                0,
                NO,
            ),
            case(
                "maximum allowed leaves out what was denied first",
                Some(&[(DENY, 0, 2, ALICE), (ALLOW, 0, 3, ALICE)]),
                MAX,
                1,
                OK,
            ),
            case(
                "maximum allowed keeps what was allowed first",
                Some(&[(ALLOW, 0, 3, ALICE), (DENY, 0, 2, ALICE)]),
                MAX,
                3,
                OK,
            ),
            // Deny-only and disabled groups, inherit-only and other entries.
            case(
                "a deny-only group is not allowed",
                Some(&[(ALLOW, 0, 1, DENY_ONLY)]),
                1,
                0,
                NO,
            ),
            case(
                "a deny-only group is denied",
                Some(&[(DENY, 0, 1, DENY_ONLY), (ALLOW, 0, 1, ALICE)]),
                1,
                0,
                NO,
            ),
            case(
                "a disabled group is not allowed",
                Some(&[(ALLOW, 0, 1, DISABLED)]),
                1,
                0,
                NO,
            ),
            case(
                "a disabled group is not denied",
                Some(&[(DENY, 0, 1, DISABLED), (ALLOW, 0, 1, ALICE)]),
                1,
                1,
                OK,
            ),
            case(
                "an inherit-only allow is skipped",
                Some(&[(ALLOW, IO, 1, ALICE)]),
                1,
                0,
                NO,
            ),
            case(
                "an inherit-only deny is skipped",
                Some(&[(DENY, IO, 1, ALICE), (ALLOW, 0, 1, ALICE)]),
                1,
                1,
                OK,
            ),
            case(
                "audit, conditional and label entries are skipped",
                Some(&[(2, 0, 1, ALICE), (9, 0, 1, ALICE), (0x11, 0, 1, ALICE)]),
                1,
                0,
                NO,
            ),
            case(
                "a conditional deny is skipped",
                Some(&[(10, 0, 1, ALICE), (ALLOW, 0, 1, ALICE)]),
                1,
                1,
                OK,
            ),
            // Kernel mode.
            kernel(case(
                "kernel mode is granted what it asks",
                Some(&[]),
                1,
                1,
                OK,
            )),
            kernel(case(
                "kernel mode: generic rights stay as asked",
                Some(&[]),
                GENERIC_WRITE,
                GENERIC_WRITE,
                OK,
            )),
            kernel(case(
                "kernel mode: maximum allowed is generic all",
                Some(&[]),
                MAX | 0x0020_0000,
                ALL | 0x0020_0000,
                OK,
            )),
            kernel(case(
                "kernel mode needs no privilege",
                Some(&[]),
                ASS,
                ASS,
                OK,
            )),
            kernel(having(
                SYNCHRONIZE,
                case(
                    "kernel mode keeps what was granted",
                    Some(&[]),
                    0,
                    SYNCHRONIZE,
                    OK,
                ),
            )),
            kernel(by(
                IDENTIFIED,
                &[],
                case(
                    "kernel mode ignores the impersonation level",
                    Some(&[]),
                    1,
                    1,
                    OK,
                ),
            )),
            // Granted before.
            having(
                SYNCHRONIZE,
                case(
                    "rights granted before are kept",
                    Some(&[(ALLOW, 0, 1, ALICE)]),
                    1,
                    SYNCHRONIZE | 1,
                    OK,
                ),
            ),
            having(
                2,
                case(
                    "rights granted before do not survive a refusal",
                    Some(&[]),
                    1,
                    0,
                    NO,
                ),
            ),
            having(
                2,
                case("asking nothing keeps what was granted", Some(&[]), 0, 2, OK),
            ),
            case(
                "asking nothing with nothing granted is refused",
                None,
                0,
                0,
                NO,
            ),
            // Privileges.
            by(
                PRIVILEGED,
                &[SE_SECURITY_PRIVILEGE],
                case(
                    "the security privilege grants system security",
                    Some(&[]),
                    ASS,
                    ASS,
                    OK,
                ),
            ),
            by(
                PRIVILEGED,
                &[SE_SECURITY_PRIVILEGE],
                case(
                    "system security beside a right from the DACL",
                    Some(&[(ALLOW, 0, 1, ALICE)]),
                    ASS | 1,
                    ASS | 1,
                    OK,
                ),
            ),
            by(
                PRIVILEGED,
                &[],
                case("a refusal uses no privilege", Some(&[]), ASS | 1, 0, NO),
            ),
            Case {
                status: Status::PrivilegeNotHeld,
                ..case(
                    "system security without the privilege",
                    Some(&[(ALLOW, 0, ASS, ALICE)]),
                    ASS,
                    0,
                    NO,
                )
            },
            Case {
                status: Status::PrivilegeNotHeld,
                ..by(
                    SWITCHED_OFF,
                    &[],
                    case(
                        "system security with the privilege disabled",
                        Some(&[]),
                        ASS,
                        0,
                        NO,
                    ),
                )
            },
            Case {
                status: Status::PrivilegeNotHeld,
                ..case(
                    "system security without the privilege, no DACL",
                    None,
                    ASS,
                    0,
                    NO,
                )
            },
            by(
                PRIVILEGED,
                &[SE_TAKE_OWNERSHIP_PRIVILEGE],
                case(
                    "the take-ownership privilege grants write owner",
                    Some(&[]),
                    WRITE_OWNER,
                    WRITE_OWNER,
                    OK,
                ),
            ),
            by(
                PRIVILEGED,
                &[SE_TAKE_OWNERSHIP_PRIVILEGE],
                case(
                    "the privilege is used before a deny entry is read",
                    Some(&[(DENY, 0, WRITE_OWNER, ALICE)]),
                    WRITE_OWNER,
                    WRITE_OWNER,
                    OK,
                ),
            ),
            by(
                PRIVILEGED,
                &[],
                case(
                    "with no DACL the right to take ownership needs no privilege",
                    None,
                    WRITE_OWNER,
                    WRITE_OWNER,
                    OK,
                ),
            ),
            by(
                PRIVILEGED,
                &[SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE],
                case(
                    "both privileges at once",
                    Some(&[]),
                    ASS | WRITE_OWNER,
                    ASS | WRITE_OWNER,
                    OK,
                ),
            ),
            case(
                "write owner from the DACL uses no privilege",
                Some(&[(ALLOW, 0, WRITE_OWNER, ALICE)]),
                WRITE_OWNER,
                WRITE_OWNER,
                OK,
            ),
            by(
                SWITCHED_OFF,
                &[],
                case(
                    "write owner with the privilege disabled",
                    Some(&[]),
                    WRITE_OWNER,
                    0,
                    NO,
                ),
            ),
            by(
                PRIVILEGED,
                &[],
                case(
                    "maximum allowed consults no privilege",
                    Some(&[(ALLOW, 0, 1, ALICE)]),
                    MAX,
                    1,
                    OK,
                ),
            ),
            // Impersonation.
            Case {
                status: Status::BadImpersonationLevel,
                ..by(
                    IDENTIFIED,
                    &[],
                    case(
                        "an identification token may not ask",
                        Some(&[(ALLOW, 0, 1, ALICE)]),
                        1,
                        0,
                        NO,
                    ),
                )
            },
            by(
                IMPERSONATED,
                &[],
                case(
                    "an impersonation token may",
                    Some(&[(ALLOW, 0, 1, ALICE)]),
                    1,
                    1,
                    OK,
                ),
            ),
        ]
    }

    fn token(who: &Who) -> Token {
        let mut token = Token::system();
        token.user = SidAndAttributes {
            sid: crate::lib::security::Sid::from_slice(who.user).unwrap(),
            attributes: 0,
        };
        token.groups = who
            .groups
            .iter()
            .map(|&(sid, attributes)| SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(sid).unwrap(),
                attributes,
            })
            .collect();
        token.privileges = who
            .privileges
            .iter()
            .map(|&(luid, attributes)| Privilege { luid, attributes })
            .collect();
        if let Some(level) = who.impersonation {
            token.token_type = crate::lib::security::token::TokenType::Impersonation;
            token.impersonation_level = level;
        }
        token
    }

    fn dacl(entries: &[Entry]) -> Vec<u8> {
        let entries: Vec<Vec<u8>> = entries
            .iter()
            .map(|&(kind, flags, mask, sid)| entry(kind, flags, mask, sid))
            .collect();
        list(&entries)
    }

    #[test]
    fn the_case_table() {
        for case in cases() {
            let token = token(case.who);
            let dacl = case.dacl.map(dacl);
            let descriptor = Parts {
                control: SE_DACL_PRESENT,
                owner: case.owner,
                group: None,
                sacl: None,
                dacl: dacl.as_deref(),
            };
            let outcome = access_check(&Request {
                token: &token,
                descriptor: &descriptor,
                desired: case.desired,
                previously_granted: case.previously,
                impersonation_level: case.who.impersonation,
                mapping: MAPPING,
                kernel_mode: case.kernel,
            });
            assert_eq!(
                (outcome.granted, outcome.status, &outcome.privileges[..]),
                (case.granted, case.status, case.privileges),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn case_names_are_unique() {
        let cases = cases();
        let mut names: Vec<&str> = cases.iter().map(|case| case.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), cases.len());
    }

    fn ask(descriptor: &Parts<'_>, desired: u32) -> (u32, Status) {
        let token = token(PLAIN);
        let outcome = access_check(&Request {
            token: &token,
            descriptor,
            desired,
            impersonation_level: None,
            previously_granted: 0,
            mapping: MAPPING,
            kernel_mode: false,
        });
        (outcome.granted, outcome.status)
    }

    #[test]
    fn a_dacl_that_is_not_present_is_no_dacl() {
        // The list is there, but the control bits say to ignore it.
        let empty = dacl(&[]);
        let descriptor = Parts {
            control: 0,
            owner: Some(BOB),
            dacl: Some(&empty),
            ..Parts::default()
        };
        assert_eq!(ask(&descriptor, 1), (1, OK));
        // Present and null is no DACL either.
        let null = Parts {
            control: SE_DACL_PRESENT,
            ..Parts::default()
        };
        assert_eq!(ask(&null, 1), (1, OK));
    }

    #[test]
    fn a_damaged_dacl_protects_the_object() {
        let mut broken = dacl(&[(ALLOW, 0, 1, ALICE)]);
        broken[4] = 2;
        let descriptor = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(ALICE),
            dacl: Some(&broken),
            ..Parts::default()
        };
        assert_eq!(ask(&descriptor, 1), (0, NO));
        assert_eq!(ask(&descriptor, READ_CONTROL), (0, NO));
    }

    #[test]
    fn the_accounts_of_the_table_are_sids() {
        assert_eq!(&account(1001)[..], ALICE);
        for sid in [ALICE, BOB, STAFF, DISABLED, DENY_ONLY] {
            assert_eq!(crate::lib::security::valid_sid(sid), Some(28));
        }
        // S-1-5-21-1-2-3-1002.
        assert_eq!(BOB[..12], [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
        assert_eq!(BOB[24..], [0xEA, 3, 0, 0]);
    }

    #[test]
    fn the_subject_is_the_client_while_impersonating() {
        let (primary, client) = (Token::system(), token(IMPERSONATED));
        assert_eq!(subject_token(None, &primary), &primary);
        assert_eq!(subject_token(Some(&client), &primary), &client);
    }

    #[test]
    fn generic_rights_map_one_by_one() {
        assert_eq!(map_generic(GENERIC_READ, &MAPPING), MAPPING.read);
        assert_eq!(map_generic(GENERIC_WRITE, &MAPPING), MAPPING.write);
        assert_eq!(map_generic(GENERIC_EXECUTE, &MAPPING), MAPPING.execute);
        assert_eq!(map_generic(GENERIC_ALL, &MAPPING), MAPPING.all);
        assert_eq!(
            map_generic(GENERIC_READ | GENERIC_EXECUTE | DELETE, &MAPPING),
            MAPPING.read | MAPPING.execute | DELETE
        );
        assert_eq!(map_generic(MAX | 5, &MAPPING), MAX | 5, "nothing generic");
    }

    #[test]
    fn restricted_token_dual_pass_and_write_restricted() {
        let mut restricted = token(PLAIN);
        restricted.restricted_sids.push(SidAndAttributes {
            sid: crate::lib::security::Sid::from_slice(STAFF).unwrap(),
            attributes: SE_GROUP_ENABLED,
        });
        // DACL grants ALICE read(1)|write(2), STAFF read(1) only.
        let acl = dacl(&[(ALLOW, 0, 1 | 2, ALICE), (ALLOW, 0, 1, STAFF)]);
        let sd = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(BOB),
            dacl: Some(&acl),
            ..Parts::default()
        };
        let req = |tok: &Token, desired: u32| {
            let out = access_check(&Request {
                token: tok,
                impersonation_level: None,
                descriptor: &sd,
                desired,
                previously_granted: 0,
                mapping: MAPPING,
                kernel_mode: false,
            });
            (out.granted, out.status)
        };
        // Full restricted token: read(1) passes both passes; write(2) fails restricted pass.
        assert_eq!(req(&restricted, 1), (1, OK));
        assert_eq!(req(&restricted, 2), (0, NO));
        assert_eq!(req(&restricted, MAX), (1, OK));

        // Write-restricted token: read(1) skips restricted pass even if STAFF has no ACE;
        // write(2) still requires the restricted pass.
        let acl_alice_only = dacl(&[(ALLOW, 0, 1 | 2, ALICE)]);
        let sd_alice = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(BOB),
            dacl: Some(&acl_alice_only),
            ..Parts::default()
        };
        let mut write_restr = restricted.clone();
        write_restr.write_restricted = true;
        let ask_wr = |desired: u32| {
            let out = access_check(&Request {
                token: &write_restr,
                impersonation_level: None,
                descriptor: &sd_alice,
                desired,
                previously_granted: 0,
                mapping: MAPPING,
                kernel_mode: false,
            });
            (out.granted, out.status)
        };
        assert_eq!(ask_wr(1), (1, OK));
        assert_eq!(ask_wr(2), (0, NO));
        // Standard destructive rights (`DELETE`, `WRITE_DAC`, `WRITE_OWNER`)
        // must NOT bypass WRITE_RESTRICTED Pass 2 even if a mapping overlaps
        // them with read/execute, while non-write custom rights outside
        // `GenericWrite` (e.g. LSA `POLICY_NOTIFICATION = 0x1000`) stay exempt.
        let acl_custom = dacl(&[(ALLOW, 0, 1 | 2 | 0x1000 | DELETE | WRITE_DAC, ALICE)]);
        let sd_custom = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(BOB),
            dacl: Some(&acl_custom),
            ..Parts::default()
        };
        let ask_custom = |desired: u32| {
            let out = access_check(&Request {
                token: &write_restr,
                impersonation_level: None,
                descriptor: &sd_custom,
                desired,
                previously_granted: 0,
                mapping: GenericMapping {
                    read: MAPPING.read | DELETE,
                    ..MAPPING
                },
                kernel_mode: false,
            });
            (out.granted, out.status)
        };
        assert_eq!(ask_custom(1), (1, OK));
        assert_eq!(ask_custom(0x1000), (0x1000, OK));
        assert_eq!(ask_custom(DELETE), (0, NO));
        assert_eq!(ask_custom(WRITE_DAC), (0, NO));

        // Disjoint intersection of restricting SIDs keeps the token restricted
        // (fail-closed) rather than reverting to unrestricted.
        let mut disjoint = token(PLAIN);
        disjoint.apply_restricted_sids(
            vec![SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(STAFF).unwrap(),
                attributes: SE_GROUP_ENABLED,
            }],
            false,
        );
        disjoint.apply_restricted_sids(
            vec![SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(BOB).unwrap(),
                attributes: SE_GROUP_ENABLED,
            }],
            false,
        );
        assert!(disjoint.is_restricted());
        assert!(disjoint.restricted_sids.is_empty());
        assert_eq!(req(&disjoint, 1), (0, NO));
    }

    #[test]
    fn mandatory_integrity_control_enforces_policies() {
        use crate::lib::security::SE_SACL_PRESENT;
        use crate::lib::security::acl::{
            SYSTEM_MANDATORY_LABEL_ACE, SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP,
            SYSTEM_MANDATORY_LABEL_NO_READ_UP, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
        };
        use crate::lib::security::token::{
            HIGH_LABEL, LOW_LABEL, SECURITY_MANDATORY_HIGH_RID, SECURITY_MANDATORY_LOW_RID,
            SECURITY_MANDATORY_MEDIUM_RID, SYSTEM_LABEL, TOKEN_MANDATORY_POLICY_NO_WRITE_UP,
            TOKEN_MANDATORY_POLICY_OFF,
        };

        let acl_all = dacl(&[(
            ALLOW,
            0,
            MAPPING.all | DELETE | WRITE_DAC | WRITE_OWNER | READ_CONTROL | SYNCHRONIZE,
            EVERYONE,
        )]);
        let ask_sd = |tok: &Token, sd: &Parts<'_>, desired: u32, kernel_mode: bool| {
            let out = access_check(&Request {
                token: tok,
                impersonation_level: None,
                descriptor: sd,
                desired,
                previously_granted: 0,
                mapping: MAPPING,
                kernel_mode,
            });
            (out.granted, out.status)
        };

        // 1. Unlabeled object defaults to Medium (0x2000) + NO_WRITE_UP.
        let unlabeled = Parts {
            control: SE_DACL_PRESENT,
            owner: Some(ALICE),
            dacl: Some(&acl_all),
            ..Parts::default()
        };
        assert_eq!(
            mandatory_label(&unlabeled),
            (
                SECURITY_MANDATORY_MEDIUM_RID,
                SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
            )
        );
        let mut low_tok = token(PLAIN);
        low_tok.set_integrity_level(SECURITY_MANDATORY_LOW_RID);
        // Low token can read/execute/READ_CONTROL/SYNCHRONIZE on unlabeled Medium object,
        // but cannot write, delete, or change DACL/owner — even when owner!
        assert_eq!(
            ask_sd(&low_tok, &unlabeled, MAPPING.read, false),
            (MAPPING.read, OK)
        );
        assert_eq!(
            ask_sd(&low_tok, &unlabeled, MAPPING.execute, false),
            (MAPPING.execute, OK)
        );
        assert_eq!(
            ask_sd(&low_tok, &unlabeled, READ_CONTROL | SYNCHRONIZE, false),
            (READ_CONTROL | SYNCHRONIZE, OK)
        );
        assert_eq!(ask_sd(&low_tok, &unlabeled, MAPPING.write, false), (0, NO));
        assert_eq!(ask_sd(&low_tok, &unlabeled, DELETE, false), (0, NO));
        assert_eq!(ask_sd(&low_tok, &unlabeled, WRITE_DAC, false), (0, NO));
        assert_eq!(ask_sd(&low_tok, &unlabeled, WRITE_OWNER, false), (0, NO));
        // MAXIMUM_ALLOWED strips write/delete/WRITE_DAC/WRITE_OWNER down to read|exec|RC|SYNC.
        assert_eq!(
            ask_sd(&low_tok, &unlabeled, MAX, false),
            (
                MAPPING.read | MAPPING.execute | READ_CONTROL | SYNCHRONIZE,
                OK
            )
        );
        // KernelMode bypasses MIC.
        assert_eq!(
            ask_sd(&low_tok, &unlabeled, MAPPING.write, true),
            (MAPPING.write, OK)
        );

        // 2. Token with TOKEN_MANDATORY_POLICY_OFF disables NO_WRITE_UP enforcement.
        let mut policy_off = low_tok.clone();
        policy_off.mandatory_policy = TOKEN_MANDATORY_POLICY_OFF;
        assert_eq!(
            ask_sd(&policy_off, &unlabeled, MAPPING.write, false),
            (MAPPING.write, OK)
        );
        policy_off.mandatory_policy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
        assert_eq!(
            ask_sd(&policy_off, &unlabeled, MAPPING.write, false),
            (0, NO)
        );

        // 3. Explicit Low label lets Low token write; High label with NO_READ_UP + NO_WRITE_UP
        // blocks both read and write for Medium token (leaving only execute + SYNCHRONIZE).
        let sacl_low = list(&[entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            &LOW_LABEL,
        )]);
        let low_sd = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            owner: Some(BOB),
            sacl: Some(&sacl_low),
            dacl: Some(&acl_all),
            ..Parts::default()
        };
        assert_eq!(
            ask_sd(&low_tok, &low_sd, MAPPING.write | DELETE, false),
            (MAPPING.write | DELETE, OK)
        );

        let sacl_high_nr_nw = list(&[entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP,
            &HIGH_LABEL,
        )]);
        let high_sd = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            owner: Some(BOB),
            sacl: Some(&sacl_high_nr_nw),
            dacl: Some(&acl_all),
            ..Parts::default()
        };
        let mut med_tok = token(PLAIN);
        med_tok.set_integrity_level(SECURITY_MANDATORY_MEDIUM_RID);
        assert_eq!(ask_sd(&med_tok, &high_sd, MAPPING.read, false), (0, NO));
        assert_eq!(ask_sd(&med_tok, &high_sd, READ_CONTROL, false), (0, NO));
        assert_eq!(ask_sd(&med_tok, &high_sd, MAPPING.write, false), (0, NO));
        // `FILE_GENERIC_EXECUTE` includes `READ_CONTROL | FILE_READ_ATTRIBUTES`
        // (read rights), so `NO_READ_UP` blocks it while pure `FILE_EXECUTE | SYNCHRONIZE` passes.
        assert_eq!(ask_sd(&med_tok, &high_sd, MAPPING.execute, false), (0, NO));
        let exec_only = MAPPING.execute & !((MAPPING.read & !SYNCHRONIZE) | READ_CONTROL);
        assert_eq!(
            ask_sd(&med_tok, &high_sd, exec_only, false),
            (exec_only, OK)
        );
        assert_eq!(ask_sd(&med_tok, &high_sd, MAX, false), (exec_only, OK));
        // High token passes High label cleanly.
        let mut high_tok = token(PLAIN);
        high_tok.set_integrity_level(SECURITY_MANDATORY_HIGH_RID);
        assert_eq!(
            ask_sd(&high_tok, &high_sd, MAPPING.read | MAPPING.write, false),
            (MAPPING.read | MAPPING.write, OK)
        );

        // 4. NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP blocks everything for lower IL, even NULL DACL.
        let sacl_sys_all = list(&[entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
                | SYSTEM_MANDATORY_LABEL_NO_READ_UP
                | SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP,
            &SYSTEM_LABEL,
        )]);
        let null_dacl_sys = Parts {
            control: SE_SACL_PRESENT,
            owner: Some(BOB),
            sacl: Some(&sacl_sys_all),
            dacl: None,
            ..Parts::default()
        };
        assert_eq!(
            ask_sd(&high_tok, &null_dacl_sys, MAPPING.read, false),
            (0, NO)
        );
        assert_eq!(
            ask_sd(&high_tok, &null_dacl_sys, MAPPING.execute, false),
            (0, NO)
        );
        assert_eq!(ask_sd(&high_tok, &null_dacl_sys, MAX, false), (0, NO));

        // 5. Inherit-only mandatory label ACE does not apply to the object itself (defaults to Medium).
        let sacl_io_only = list(&[entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            INHERIT_ONLY_ACE,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP,
            &SYSTEM_LABEL,
        )]);
        let io_sd = Parts {
            control: SE_DACL_PRESENT | SE_SACL_PRESENT,
            owner: Some(BOB),
            sacl: Some(&sacl_io_only),
            dacl: Some(&acl_all),
            ..Parts::default()
        };
        assert_eq!(
            mandatory_label(&io_sd),
            (
                SECURITY_MANDATORY_MEDIUM_RID,
                SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
            )
        );
        assert_eq!(
            ask_sd(&med_tok, &io_sd, MAPPING.write, false),
            (MAPPING.write, OK)
        );

        // 6. ACCESS_SYSTEM_SECURITY checks SeSecurityPrivilege before MIC:
        // lacking the privilege yields PrivilegeNotHeld, while holding it
        // succeeds even at Low IL against a Medium/High object.
        assert_eq!(
            ask_sd(&low_tok, &high_sd, ACCESS_SYSTEM_SECURITY, false),
            (0, Status::PrivilegeNotHeld)
        );
        let mut low_sec_priv = low_tok.clone();
        low_sec_priv.privileges.push(Privilege {
            luid: SE_SECURITY_PRIVILEGE,
            attributes: SE_PRIVILEGE_ENABLED,
        });
        assert_eq!(
            ask_sd(&low_sec_priv, &high_sd, ACCESS_SYSTEM_SECURITY, false),
            (ACCESS_SYSTEM_SECURITY, OK)
        );
    }

    #[test]
    fn appcontainer_sandbox_enforces_package_parent_and_capabilities() {
        use crate::lib::security::SE_SACL_PRESENT;
        use crate::lib::security::acl::{
            SYSTEM_MANDATORY_LABEL_ACE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
        };
        use crate::lib::security::token::{
            ALL_APPLICATION_PACKAGES, LOW_LABEL, SECURITY_MANDATORY_LOW_RID,
        };

        let parent_pkg =
            crate::lib::security::Sid::new(15, &[2, 10, 20, 30, 40, 50, 60, 70]).unwrap();
        let child_pkg =
            crate::lib::security::Sid::new(15, &[2, 10, 20, 30, 40, 50, 60, 70, 1, 2, 3, 4])
                .unwrap();
        let other_pkg =
            crate::lib::security::Sid::new(15, &[2, 99, 20, 30, 40, 50, 60, 70]).unwrap();
        let cap_net = crate::lib::security::Sid::new(15, &[3, 1]).unwrap();
        let cap_disabled = crate::lib::security::Sid::new(15, &[3, 2]).unwrap();

        let make_ac = |pkg: &crate::lib::security::Sid, caps: Vec<SidAndAttributes>| {
            let mut t = token(PLAIN);
            t.set_integrity_level(SECURITY_MANDATORY_LOW_RID);
            t.is_appcontainer = true;
            t.appcontainer_number = 7;
            t.package_sid = Some(pkg.clone());
            t.capabilities = caps;
            t
        };

        let ac_parent = make_ac(
            &parent_pkg,
            vec![
                SidAndAttributes {
                    sid: cap_net.clone(),
                    attributes: SE_GROUP_ENABLED,
                },
                SidAndAttributes {
                    sid: cap_disabled.clone(),
                    attributes: 0,
                },
            ],
        );
        let ac_child = make_ac(&child_pkg, Vec::new());
        let ac_other = make_ac(&other_pkg, Vec::new());

        let sacl_low = list(&[entry(
            SYSTEM_MANDATORY_LABEL_ACE,
            0,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            &LOW_LABEL,
        )]);

        let ask_ac =
            |tok: &Token, dacl_bytes: Option<&[u8]>, owner: Option<&[u8]>, desired: u32| {
                let sd = Parts {
                    control: SE_SACL_PRESENT
                        | if dacl_bytes.is_some() {
                            SE_DACL_PRESENT
                        } else {
                            0
                        },
                    owner,
                    sacl: Some(&sacl_low),
                    dacl: dacl_bytes,
                    ..Parts::default()
                };
                let out = access_check(&Request {
                    token: tok,
                    impersonation_level: None,
                    descriptor: &sd,
                    desired,
                    previously_granted: 0,
                    mapping: MAPPING,
                    kernel_mode: false,
                });
                (out.granted, out.status)
            };

        // 1. Everyone-only DACL denies AppContainer even when user is owner.
        let everyone_acl = dacl(&[(ALLOW, 0, MAPPING.all, EVERYONE)]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&everyone_acl), Some(ALICE), MAPPING.read),
            (0, NO)
        );
        assert_eq!(
            ask_ac(&ac_parent, Some(&everyone_acl), Some(ALICE), MAX),
            (0, NO)
        );

        // 2. ALL APPLICATION PACKAGES grants read to all AppContainers, denies write.
        let ac_acl = dacl(&[
            (ALLOW, 0, MAPPING.all, EVERYONE),
            (ALLOW, 0, MAPPING.read, &ALL_APPLICATION_PACKAGES),
        ]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&ac_acl), Some(BOB), MAPPING.read),
            (MAPPING.read, OK)
        );
        assert_eq!(
            ask_ac(&ac_parent, Some(&ac_acl), Some(BOB), MAPPING.write),
            (0, NO)
        );
        assert_eq!(
            ask_ac(&ac_parent, Some(&ac_acl), Some(BOB), MAX),
            (MAPPING.read, OK)
        );

        // 2b. ALL APPLICATION PACKAGES alone (without a Pass-1 user/group ACE)
        // denies AppContainer, matching Windows 10 dual-pass enforcement.
        let ac_only_acl = dacl(&[(ALLOW, 0, MAPPING.read, &ALL_APPLICATION_PACKAGES)]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&ac_only_acl), Some(BOB), MAPPING.read),
            (0, NO)
        );

        // 3. Explicit deny for specific package SID overrides ALL APPLICATION PACKAGES.
        let deny_pkg_acl = list(&[
            entry(DENY, 0, MAPPING.read, parent_pkg.as_slice()),
            entry(ALLOW, 0, MAPPING.read, &ALL_APPLICATION_PACKAGES),
            entry(ALLOW, 0, MAPPING.read, EVERYONE),
        ]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&deny_pkg_acl), Some(BOB), MAPPING.read),
            (0, NO)
        );
        assert_eq!(
            ask_ac(&ac_other, Some(&deny_pkg_acl), Some(BOB), MAPPING.read),
            (MAPPING.read, OK)
        );

        // 4. Parent package SID ACE grants access to both parent and child AppContainers,
        // but NOT to an unrelated package SID.
        let parent_acl = list(&[
            entry(ALLOW, 0, MAPPING.all, EVERYONE),
            entry(
                ALLOW,
                0,
                MAPPING.read | MAPPING.write,
                parent_pkg.as_slice(),
            ),
        ]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&parent_acl), Some(BOB), MAPPING.write),
            (MAPPING.write, OK)
        );
        assert_eq!(
            ask_ac(&ac_child, Some(&parent_acl), Some(BOB), MAPPING.write),
            (MAPPING.write, OK)
        );
        assert_eq!(
            ask_ac(&ac_other, Some(&parent_acl), Some(BOB), MAPPING.read),
            (0, NO)
        );

        // 5. Capability SID grants access only when enabled in the token.
        let cap_acl = list(&[
            entry(ALLOW, 0, MAPPING.all, EVERYONE),
            entry(ALLOW, 0, MAPPING.read, cap_net.as_slice()),
            entry(ALLOW, 0, MAPPING.write, cap_disabled.as_slice()),
        ]);
        assert_eq!(
            ask_ac(&ac_parent, Some(&cap_acl), Some(BOB), MAPPING.read),
            (MAPPING.read, OK)
        );
        assert_eq!(
            ask_ac(&ac_parent, Some(&cap_acl), Some(BOB), MAPPING.write),
            (0, NO)
        );
        assert_eq!(
            ask_ac(&ac_other, Some(&cap_acl), Some(BOB), MAPPING.read),
            (0, NO)
        );

        // 6. NULL DACL grants access to AppContainer (still bounded by MIC!).
        assert_eq!(
            ask_ac(&ac_parent, None, Some(BOB), MAPPING.read | MAPPING.write),
            (MAPPING.read | MAPPING.write, OK)
        );
        // On an unlabeled (default Medium) NULL-DACL object, Low AppContainer is blocked from write by MIC.
        let med_null_dacl = Parts {
            control: 0,
            owner: Some(BOB),
            sacl: None,
            dacl: None,
            ..Parts::default()
        };
        let out_write = access_check(&Request {
            token: &ac_parent,
            impersonation_level: None,
            descriptor: &med_null_dacl,
            desired: MAPPING.write,
            previously_granted: 0,
            mapping: MAPPING,
            kernel_mode: false,
        });
        assert_eq!((out_write.granted, out_write.status), (0, NO));
    }

    #[test]
    fn access_check_mapped_maps_generic_rights_in_wnf_dacls() {
        const WNF_WRITE: u32 = 0x0002;
        const WNF_MAP: GenericMapping = GenericMapping {
            read: 0x0002_0001,
            write: 0x0002_0002,
            execute: 0x0002_0000,
            all: 0x001F_0003,
        };
        let mut tok = token(PLAIN);
        tok.set_integrity_level(crate::lib::security::token::SECURITY_MANDATORY_SYSTEM_RID);

        let check_mask = |ace_mask: u32, mapped: bool| {
            let acl = dacl(&[(0, 0, ace_mask, ALICE)]);
            let parts = Parts {
                control: SE_DACL_PRESENT,
                dacl: Some(&acl),
                ..Parts::default()
            };
            let req = Request {
                token: &tok,
                impersonation_level: None,
                descriptor: &parts,
                desired: WNF_WRITE,
                previously_granted: 0,
                mapping: WNF_MAP,
                kernel_mode: false,
            };
            let out = if mapped {
                access_check_mapped(&req)
            } else {
                access_check(&req)
            };
            out.status
        };

        // Raw `access_check` denies unmapped GENERIC_WRITE (reproducing the dwm.exe WNF bug).
        assert_eq!(check_mask(GENERIC_WRITE, false), NO);
        assert_eq!(check_mask(GENERIC_READ | GENERIC_WRITE, false), NO);
        assert_eq!(check_mask(GENERIC_ALL, false), NO);

        // `access_check_mapped` maps generic rights through WNF_MAP.
        assert_eq!(check_mask(GENERIC_WRITE, true), OK);
        assert_eq!(check_mask(GENERIC_READ | GENERIC_WRITE, true), OK);
        assert_eq!(check_mask(GENERIC_ALL, true), OK);
        assert_eq!(check_mask(WNF_WRITE, true), OK);
        // GENERIC_READ alone still does not grant WNF_WRITE.
        assert_eq!(check_mask(GENERIC_READ, true), NO);

        // `DELETE` (0x0001_0000) is granted by GENERIC_ALL / explicit DELETE,
        // never by GENERIC_WRITE alone (so writers cannot delete a WNF state name).
        let check_delete = |ace_mask: u32| {
            let acl = dacl(&[(0, 0, ace_mask, ALICE)]);
            let parts = Parts {
                control: SE_DACL_PRESENT,
                dacl: Some(&acl),
                ..Parts::default()
            };
            access_check_mapped(&Request {
                token: &tok,
                impersonation_level: None,
                descriptor: &parts,
                desired: 0x0001_0000,
                previously_granted: 0,
                mapping: WNF_MAP,
                kernel_mode: false,
            })
            .status
        };
        assert_eq!(check_delete(GENERIC_WRITE), NO);
        assert_eq!(check_delete(GENERIC_READ | GENERIC_WRITE), NO);
        assert_eq!(check_delete(GENERIC_ALL), OK);
        assert_eq!(check_delete(0x0001_0000), OK);
    }
}
