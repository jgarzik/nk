//! Security: SIDs, ACLs, security descriptors, tokens, impersonation,
//! privilege checks, and DACL access enforcement (`SeAccessCheck`).
//!
//! Pure byte-layout, validation, and access-evaluation rules live in
//! `crate::lib::security` (host-tested). This module owns the kernel's
//! `TOKEN_TYPE` objects, thread impersonation and `SeTokenCanImpersonate`
//! enforcement, well-known SIDs and privileges (`SeExports`), and the
//! `Nt*Token` / `NtAccessCheck*` system service interiors (with boundary
//! capture in `syscall::capture` and `security::syscalls`).

#![allow(non_snake_case, non_upper_case_globals)]

pub(crate) mod access;
pub(crate) mod audit;
pub(crate) mod ci;
pub(crate) mod descriptor;
pub(crate) mod exports;
pub(crate) mod impersonate;
pub(crate) mod rm;
pub(crate) mod sid;
pub(crate) mod syscalls;
pub(crate) mod token;
pub(crate) mod zwtoken;

use crate::lib::security::descriptor::replaced_relative;
use crate::lib::security::{AclError, Parts};
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::se::{LUID, PSID, SE_EXPORTS, SECURITY_DESCRIPTOR};
use nk_ntabi::status::*;

/// Pool tag of captured security descriptors.
const TAG: u32 = u32::from_le_bytes(*b"SeSc");

/// A well-known SID's bytes, aligned as a SID is.
#[repr(C, align(4))]
struct Sid([u8; crate::lib::security::SID_MAX_SIZE]);

const fn well_known(authority: u8, sub_authorities: &[u32]) -> Sid {
    Sid(crate::lib::security::sid(authority, sub_authorities).0)
}

const fn at(sid: &'static Sid) -> PSID {
    core::ptr::from_ref(sid).cast()
}

const fn privilege(number: u32) -> LUID {
    LUID {
        LowPart: number,
        HighPart: 0,
    }
}

// Authorities: 0 null, 1 world, 2 local, 3 creator, 5 NT, 15 app
// packages, 16 mandatory labels, 19 process trust.
static NULL: Sid = well_known(0, &[0]);
static WORLD: Sid = well_known(1, &[0]);
static LOCAL: Sid = well_known(2, &[0]);
static CREATOR_OWNER: Sid = well_known(3, &[0]);
static CREATOR_GROUP: Sid = well_known(3, &[1]);
static OWNER_RIGHTS: Sid = well_known(3, &[4]);
static NT_AUTHORITY: Sid = well_known(5, &[]);
static DIALUP: Sid = well_known(5, &[1]);
static NETWORK: Sid = well_known(5, &[2]);
static BATCH: Sid = well_known(5, &[3]);
static INTERACTIVE: Sid = well_known(5, &[4]);
static ANONYMOUS: Sid = well_known(5, &[7]);
static AUTHENTICATED: Sid = well_known(5, &[11]);
static RESTRICTED: Sid = well_known(5, &[12]);
static IUSER: Sid = well_known(5, &[17]);
static LOCAL_SYSTEM: Sid = well_known(5, &[18]);
static LOCAL_SERVICE: Sid = well_known(5, &[19]);
static NETWORK_SERVICE: Sid = well_known(5, &[20]);
static ADMINS: Sid = well_known(5, &[32, 544]);
static USERS: Sid = well_known(5, &[32, 545]);
static GUESTS: Sid = well_known(5, &[32, 546]);
static POWER_USERS: Sid = well_known(5, &[32, 547]);
static ACCOUNT_OPS: Sid = well_known(5, &[32, 548]);
static SYSTEM_OPS: Sid = well_known(5, &[32, 549]);
static PRINT_OPS: Sid = well_known(5, &[32, 550]);
static BACKUP_OPS: Sid = well_known(5, &[32, 551]);
static TRUSTED_INSTALLER: Sid = well_known(
    5,
    &[
        80,
        956_008_885,
        3_418_522_649,
        1_831_038_044,
        1_853_292_631,
        2_271_478_464,
    ],
);
static USER_MODE_DRIVERS: Sid = well_known(5, &[84, 0, 0, 0, 0, 0]);
static ALL_APP_PACKAGES: Sid = well_known(15, &[2, 1]);
static UNTRUSTED: Sid = well_known(16, &[0]);
static LOW: Sid = well_known(16, &[0x1000]);
static MEDIUM: Sid = well_known(16, &[0x2000]);
static HIGH: Sid = well_known(16, &[0x3000]);
static SYSTEM: Sid = well_known(16, &[0x4000]);
static WIN_TCB: Sid = well_known(19, &[1024, 8192]);

#[repr(transparent)]
pub(crate) struct Exports(SE_EXPORTS);

impl Exports {
    /// The underlying `SE_EXPORTS` table pointer.
    #[allow(dead_code)] // Called by selftests.
    pub(crate) fn table(&self) -> *const SE_EXPORTS {
        &raw const self.0
    }
}

// SAFETY: immutable, and every pointer in it names an immutable static.
unsafe impl Sync for Exports {}

/// The table `SeExports` points to. Privileges carry their well-known
/// numbers (`SE_*_PRIVILEGE` in `wdm.h`).
static EXPORTS: Exports = Exports(SE_EXPORTS {
    SeCreateTokenPrivilege: privilege(2),
    SeAssignPrimaryTokenPrivilege: privilege(3),
    SeLockMemoryPrivilege: privilege(4),
    SeIncreaseQuotaPrivilege: privilege(5),
    SeUnsolicitedInputPrivilege: privilege(6),
    SeTcbPrivilege: privilege(7),
    SeSecurityPrivilege: privilege(8),
    SeTakeOwnershipPrivilege: privilege(9),
    SeLoadDriverPrivilege: privilege(10),
    SeCreatePagefilePrivilege: privilege(15),
    SeIncreaseBasePriorityPrivilege: privilege(14),
    SeSystemProfilePrivilege: privilege(11),
    SeSystemtimePrivilege: privilege(12),
    SeProfileSingleProcessPrivilege: privilege(13),
    SeCreatePermanentPrivilege: privilege(16),
    SeBackupPrivilege: privilege(17),
    SeRestorePrivilege: privilege(18),
    SeShutdownPrivilege: privilege(19),
    SeDebugPrivilege: privilege(20),
    SeAuditPrivilege: privilege(21),
    SeSystemEnvironmentPrivilege: privilege(22),
    SeChangeNotifyPrivilege: privilege(23),
    SeRemoteShutdownPrivilege: privilege(24),
    SeNullSid: at(&NULL),
    SeWorldSid: at(&WORLD),
    SeLocalSid: at(&LOCAL),
    SeCreatorOwnerSid: at(&CREATOR_OWNER),
    SeCreatorGroupSid: at(&CREATOR_GROUP),
    SeNtAuthoritySid: at(&NT_AUTHORITY),
    SeDialupSid: at(&DIALUP),
    SeNetworkSid: at(&NETWORK),
    SeBatchSid: at(&BATCH),
    SeInteractiveSid: at(&INTERACTIVE),
    SeLocalSystemSid: at(&LOCAL_SYSTEM),
    SeAliasAdminsSid: at(&ADMINS),
    SeAliasUsersSid: at(&USERS),
    SeAliasGuestsSid: at(&GUESTS),
    SeAliasPowerUsersSid: at(&POWER_USERS),
    SeAliasAccountOpsSid: at(&ACCOUNT_OPS),
    SeAliasSystemOpsSid: at(&SYSTEM_OPS),
    SeAliasPrintOpsSid: at(&PRINT_OPS),
    SeAliasBackupOpsSid: at(&BACKUP_OPS),
    SeAuthenticatedUsersSid: at(&AUTHENTICATED),
    SeRestrictedSid: at(&RESTRICTED),
    SeAnonymousLogonSid: at(&ANONYMOUS),
    SeUndockPrivilege: privilege(25),
    SeSyncAgentPrivilege: privilege(26),
    SeEnableDelegationPrivilege: privilege(27),
    SeLocalServiceSid: at(&LOCAL_SERVICE),
    SeNetworkServiceSid: at(&NETWORK_SERVICE),
    SeManageVolumePrivilege: privilege(28),
    SeImpersonatePrivilege: privilege(29),
    SeCreateGlobalPrivilege: privilege(30),
    SeTrustedCredManAccessPrivilege: privilege(31),
    SeRelabelPrivilege: privilege(32),
    SeIncreaseWorkingSetPrivilege: privilege(33),
    SeTimeZonePrivilege: privilege(34),
    SeCreateSymbolicLinkPrivilege: privilege(35),
    SeIUserSid: at(&IUSER),
    SeUntrustedMandatorySid: at(&UNTRUSTED),
    SeLowMandatorySid: at(&LOW),
    SeMediumMandatorySid: at(&MEDIUM),
    SeHighMandatorySid: at(&HIGH),
    SeSystemMandatorySid: at(&SYSTEM),
    SeOwnerRightsSid: at(&OWNER_RIGHTS),
    SeAllAppPackagesSid: at(&ALL_APP_PACKAGES),
    SeUserModeDriversSid: at(&USER_MODE_DRIVERS),
    SeProcTrustWinTcbSid: at(&WIN_TCB),
    SeTrustedInstallerSid: at(&TRUSTED_INSTALLER),
    SeDelegateSessionUserImpersonatePrivilege: privilege(36),
});

/// `SeExports` (`ntifs.h`): the kernel's well-known SIDs and privileges.
pub(crate) static SeExports: crate::export::Variable<&'static Exports> =
    crate::export::Variable::new(&EXPORTS);

/// Static immutable public default DACL (`ACL` revision 2, 2 ACEs):
/// - `ACCESS_ALLOWED_ACE` granting `GENERIC_ALL` (`0x1000_0000`) to `SYSTEM` (`S-1-5-18`)
/// - `ACCESS_ALLOWED_ACE` granting `GENERIC_READ | GENERIC_EXECUTE` (`0xA000_0000`) to `Everyone` (`S-1-1-0`)
///
/// Total size: 8 (ACL) + 20 (SYSTEM ACE) + 20 (WORLD ACE) = 48 bytes.
#[repr(C, align(8))]
pub(crate) struct StaticAcl([u8; 48]);

static PUBLIC_DEFAULT_DACL_BYTES: StaticAcl = StaticAcl([
    // ACL header: AclRevision=2, Sbz1=0, AclSize=48, AceCount=2, Sbz2=0
    2, 0, 48, 0, 2, 0, 0, 0,
    // ACE 0: AccessAllowed(0), flags=0, size=20, mask=GENERIC_ALL (0x10000000), S-1-5-18
    0, 0, 20, 0, 0x00, 0x00, 0x00, 0x10, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
    // ACE 1: AccessAllowed(0), flags=0, size=20, mask=GENERIC_READ|GENERIC_EXECUTE (0xA0000000), S-1-1-0
    0, 0, 20, 0, 0x00, 0x00, 0x00, 0xA0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
]);

/// `SePublicDefaultDacl` (`ntifs.h`): pointer to the kernel's public default DACL.
pub(crate) static SePublicDefaultDacl: crate::export::Variable<&'static StaticAcl> =
    crate::export::Variable::new(&PUBLIC_DEFAULT_DACL_BYTES);

/// The length a SID says it has.
///
/// # Safety
/// `sid` points to a SID's first two bytes at least.
unsafe fn sid_length(sid: *const u8) -> usize {
    // SAFETY: per the contract.
    crate::lib::security::sid_length(usize::from(unsafe { sid.wrapping_add(1).read() }))
}

/// The length an ACL says it has.
///
/// # Safety
/// `acl` points to an ACL's header.
unsafe fn acl_length(acl: *const u8) -> usize {
    // SAFETY: per the contract.
    usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() })
}

/// A copy of `len` bytes of a driver's memory, or `None` without memory
/// for it.
///
/// # Safety
/// `from` is readable for `len` bytes.
pub(crate) unsafe fn copied(from: *const u8, len: usize) -> Option<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(len).ok()?;
    // SAFETY: per the contract.
    copy.extend((0..len).map(|i| unsafe { from.wrapping_add(i).read() }));
    Some(copy)
}

/// A security descriptor's control bits and where its parts are (owner,
/// group, SACL, DACL; null for a part it lacks), whichever form it has.
/// An ACL counts only if the descriptor says it is present.
///
/// # Safety
/// `sd` points to a security descriptor.
unsafe fn parts_of(sd: *const u8) -> (u16, [*const u8; 4]) {
    // SAFETY: per the contract: `Control` is at byte offset +2 of any security descriptor.
    let control = unsafe { sd.wrapping_add(2).cast::<u16>().read_unaligned() };
    let mut parts = if control & crate::lib::security::SE_SELF_RELATIVE != 0 {
        [4, 8, 12, 16].map(|field| {
            // SAFETY: a self-relative descriptor stores four 32-bit offsets at +4..+20.
            match unsafe { sd.wrapping_add(field).cast::<u32>().read_unaligned() } {
                0 => core::ptr::null(),
                offset => sd.wrapping_add(offset as usize),
            }
        })
    } else {
        [8, 16, 24, 32].map(|field| {
            // SAFETY: an absolute descriptor stores four pointers at +8..+40.
            unsafe { sd.wrapping_add(field).cast::<*const u8>().read_unaligned() }
        })
    };
    if control & crate::lib::security::SE_SACL_PRESENT == 0 {
        parts[2] = core::ptr::null();
    }
    if control & crate::lib::security::SE_DACL_PRESENT == 0 {
        parts[3] = core::ptr::null();
    }
    (control, parts)
}

/// Validated owned copies of a descriptor's parts.
pub(crate) struct Copies {
    pub(crate) control: u16,
    pub(crate) owner: Option<crate::lib::security::Sid>,
    pub(crate) group: Option<crate::lib::security::Sid>,
    pub(crate) sacl: Option<crate::lib::security::Acl>,
    pub(crate) dacl: Option<crate::lib::security::Acl>,
}

impl Copies {
    /// A descriptor with no parts.
    pub(crate) const fn empty() -> Self {
        Self {
            control: 0,
            owner: None,
            group: None,
            sacl: None,
            dacl: None,
        }
    }

    /// Copy and validate the parts of `sd` selected by `info_mask`
    /// (`OWNER | GROUP | DACL | SACL` `SECURITY_INFORMATION` bits).
    ///
    /// A descriptor at a user-range address (a driver may pass one it has
    /// probed) is copied fault-safely, as [`crate::syscall::capture::ddi::capture_sd`]
    /// copies it.
    ///
    /// # Safety
    /// `sd` points to a security descriptor whose selected parts are readable
    /// where the header says.
    pub(crate) unsafe fn try_of_selected(sd: *const u8, info_mask: u32) -> Result<Self, NtError> {
        if (sd.addr() as u64) < crate::memory::USER_PROBE_ADDRESS {
            // SAFETY: `ddi::capture_sd` copies a user-range descriptor fault-safely.
            let all = unsafe {
                crate::syscall::capture::ddi::capture_sd(
                    sd.cast(),
                    crate::syscall::capture::PreviousMode::Kernel,
                )
            }?;
            return Ok(all.selected(info_mask));
        }
        const PART_BITS: [u32; 4] = [
            crate::lib::security::OWNER_SECURITY_INFORMATION,
            crate::lib::security::GROUP_SECURITY_INFORMATION,
            crate::lib::security::SACL_SECURITY_INFORMATION
                | crate::lib::security::LABEL_SECURITY_INFORMATION,
            crate::lib::security::DACL_SECURITY_INFORMATION,
        ];
        // SAFETY: `sd` points to a readable security descriptor header.
        let (control, at) = unsafe { parts_of(sd) };
        let mut owner = None;
        let mut group = None;
        let mut sacl = None;
        let mut dacl = None;
        for (i, (&part, &bit)) in at.iter().zip(PART_BITS.iter()).enumerate() {
            if part.is_null() || (info_mask & bit) == 0 {
                continue;
            }
            if i < 2 {
                // SAFETY: `part` points to a readable SID header in `sd`.
                let len = unsafe { sid_length(part) };
                if len > crate::lib::security::SID_MAX_SIZE {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_SID));
                }
                // SAFETY: `part` is readable for `len` bytes.
                let bytes = unsafe { copied(part, len) }
                    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                let sid = crate::lib::security::Sid::from_vec(bytes)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_SID))?;
                if i == 0 {
                    owner = Some(sid);
                } else {
                    group = Some(sid);
                }
            } else {
                // SAFETY: `part` points to a readable ACL header in `sd`.
                let len = unsafe { acl_length(part) };
                if len < crate::lib::security::ACL_HEADER {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL));
                }
                // SAFETY: `part` is readable for `len` bytes.
                let bytes = unsafe { copied(part, len) }
                    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                let acl = crate::lib::security::Acl::from_vec(bytes)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_ACL))?;
                if i == 2 {
                    sacl = Some(acl);
                } else {
                    dacl = Some(acl);
                }
            }
        }
        Ok(Self {
            control,
            owner,
            group,
            sacl,
            dacl,
        })
    }

    /// These copies with only the parts `info_mask` selects.
    fn selected(self, info_mask: u32) -> Self {
        let has = |bits: u32| info_mask & bits != 0;
        Self {
            control: self.control,
            owner: self
                .owner
                .filter(|_| has(crate::lib::security::OWNER_SECURITY_INFORMATION)),
            group: self
                .group
                .filter(|_| has(crate::lib::security::GROUP_SECURITY_INFORMATION)),
            sacl: self.sacl.filter(|_| {
                has(crate::lib::security::SACL_SECURITY_INFORMATION
                    | crate::lib::security::LABEL_SECURITY_INFORMATION)
            }),
            dacl: self
                .dacl
                .filter(|_| has(crate::lib::security::DACL_SECURITY_INFORMATION)),
        }
    }

    /// All four `SECURITY_INFORMATION` component bits (`OWNER | GROUP | SACL | DACL`).
    pub(crate) const ALL_PARTS: u32 = crate::lib::security::OWNER_SECURITY_INFORMATION
        | crate::lib::security::GROUP_SECURITY_INFORMATION
        | crate::lib::security::SACL_SECURITY_INFORMATION
        | crate::lib::security::DACL_SECURITY_INFORMATION;

    /// # Safety
    /// `sd` points to a security descriptor whose parts are where it
    /// says.
    pub(crate) unsafe fn of(sd: *const u8) -> Option<Self> {
        // SAFETY: `sd` points to a readable security descriptor.
        unsafe { Self::try_of_selected(sd, Self::ALL_PARTS) }.ok()
    }

    /// Decode owned validated copies of the parts of a self-relative security
    /// descriptor byte slice (such as [`crate::object::security::SdRef::bytes`]).
    pub(crate) fn from_relative(bytes: &[u8]) -> Option<Self> {
        let p = crate::lib::security::parse_relative(bytes)?;
        let owner = match p.owner() {
            Some(s) => Some(crate::lib::security::Sid::from_vec(
                crate::rt::try_clone_slice(s).ok()?,
            )?),
            None => None,
        };
        let group = match p.group() {
            Some(s) => Some(crate::lib::security::Sid::from_vec(
                crate::rt::try_clone_slice(s).ok()?,
            )?),
            None => None,
        };
        let sacl = match p.sacl() {
            Some(a) => Some(crate::lib::security::Acl::from_vec(
                crate::rt::try_clone_slice(a).ok()?,
            )?),
            None => None,
        };
        let dacl = match p.dacl() {
            Some(a) => Some(crate::lib::security::Acl::from_vec(
                crate::rt::try_clone_slice(a).ok()?,
            )?),
            None => None,
        };
        Some(Self {
            control: p.control(),
            owner,
            group,
            sacl,
            dacl,
        })
    }

    pub(crate) fn parts(&self) -> Parts<'_> {
        Parts::new(
            self.control,
            self.owner
                .as_ref()
                .map(crate::lib::security::Sid::as_sid_ref),
            self.group
                .as_ref()
                .map(crate::lib::security::Sid::as_sid_ref),
            self.sacl
                .as_ref()
                .map(crate::lib::security::Acl::as_acl_ref),
            self.dacl
                .as_ref()
                .map(crate::lib::security::Acl::as_acl_ref),
        )
    }

    /// Encode this descriptor in self-relative byte form, failing with
    /// `STATUS_INSUFFICIENT_RESOURCES` on allocation failure.
    pub(crate) fn try_to_relative(&self) -> Result<Vec<u8>, NtError> {
        let parts = self.parts();
        let len = parts.relative_length();
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        buf.resize(len, 0);
        let written = parts
            .write_relative(&mut buf)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_SECURITY_DESCR))?;
        buf.truncate(written);
        Ok(buf)
    }
}

/// The revision check every routine that reads a descriptor starts
/// with.
///
/// # Safety
/// `sd` points to a security descriptor.
unsafe fn known_revision(sd: *const u8) -> bool {
    // SAFETY: per the contract.
    unsafe { sd.read() == crate::lib::security::SECURITY_DESCRIPTOR_REVISION }
}

/// The ACL `which` (2 SACL, 3 DACL) of a descriptor: whether it is
/// present, and if so where it is and whether it was defaulted.
///
/// # Safety
/// `sd` points to a security descriptor; the three results are
/// writable.
unsafe fn get_acl(
    sd: *const u8,
    which: usize,
    present_bit: u16,
    defaulted_bit: u16,
    present: *mut u8,
    acl: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract, `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: `sd` points to a readable security descriptor.
    let (control, parts) = unsafe { parts_of(sd) };
    let is_present = control & present_bit != 0;
    // SAFETY: caller guarantees `present` is writable.
    unsafe { present.write(u8::from(is_present)) };
    // Without one, the other two results are left as they were.
    if is_present {
        // SAFETY: caller guarantees `acl` is writable.
        unsafe { acl.write_unaligned(parts[which].cast_mut().cast()) };
        // SAFETY: caller guarantees `defaulted` is writable.
        unsafe { defaulted.write(u8::from(control & defaulted_bit != 0)) };
    }
    STATUS_SUCCESS
}

/// The SID `which` (0 owner, 1 group) of a descriptor, null if it has
/// none, and whether it was defaulted.
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
unsafe fn get_sid(
    sd: *const u8,
    which: usize,
    defaulted_bit: u16,
    sid: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract, `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: `sd` points to a readable security descriptor.
    let (control, parts) = unsafe { parts_of(sd) };
    // SAFETY: caller guarantees `sid` is writable.
    unsafe { sid.write_unaligned(parts[which].cast_mut().cast()) };
    // SAFETY: caller guarantees `defaulted` is writable.
    unsafe { defaulted.write(u8::from(control & defaulted_bit != 0)) };
    STATUS_SUCCESS
}

/// Set the SID field `field` of an absolute descriptor (the owner's or
/// the group's) and its defaulted bit.
///
/// # Safety
/// `sd` points to a security descriptor the caller may write, `field`
/// to that field of it.
unsafe fn set_sid(
    sd: *mut SECURITY_DESCRIPTOR,
    field: *mut *mut c_void,
    defaulted_bit: u16,
    sid: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    // SAFETY: per the contract, `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Control))
        .cast::<u16>();
    // SAFETY: `sd` points to a readable `SECURITY_DESCRIPTOR`.
    let bits = unsafe { control.read_unaligned() };
    // Only an absolute descriptor has a pointer to set.
    if bits & crate::lib::security::SE_SELF_RELATIVE != 0 {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    // SAFETY: `field` points to the writable `Owner` or `Group` slot of `sd`.
    unsafe { field.write_unaligned(sid) };
    // SAFETY: `sd` is writable.
    unsafe {
        control.write_unaligned(if defaulted != 0 {
            bits | defaulted_bit
        } else {
            bits & !defaulted_bit
        });
    }
    STATUS_SUCCESS
}

/// Compute the serialized byte length of `sd` (header + aligned parts).
///
/// # Safety
/// `sd` points to a readable security descriptor whose parts are where it says.
pub(crate) unsafe fn sd_length_raw(sd: *const c_void) -> u32 {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (control, parts) = unsafe { parts_of(sd.cast()) };
    let mut length = if control & crate::lib::security::SE_SELF_RELATIVE != 0 {
        crate::lib::security::RELATIVE_HEADER
    } else {
        crate::lib::security::ABSOLUTE_SIZE
    };
    for (i, &part) in parts.iter().enumerate() {
        if !part.is_null() {
            let part_len = if i < 2 {
                // SAFETY: non-null SID part is readable per caller contract.
                unsafe { sid_length(part) }
            } else {
                // SAFETY: non-null ACL part is readable per caller contract.
                unsafe { acl_length(part) }
            };
            length += crate::lib::security::aligned(part_len);
        }
    }
    u32::try_from(length).unwrap_or(u32::MAX)
}

/// Compute the bounding byte span of a self-relative security descriptor from
/// byte 0 through the furthest present part.
///
/// Reads the 20-byte header and each present part's header once so callers
/// (such as `ObLogSecurityDescriptor`) do not truncate descriptors with gaps
/// or hidden non-present SACLs. Callers must still validate the copied bytes
/// against concurrent mutation.
///
/// # Safety
/// `sd` points to a readable self-relative security descriptor.
pub(crate) unsafe fn relative_sd_span_raw(sd: *const c_void) -> Option<usize> {
    use crate::lib::security::{
        ACL_HEADER, RELATIVE_HEADER, SE_DACL_PRESENT, SE_SACL_PRESENT, SE_SELF_RELATIVE,
        SECURITY_DESCRIPTOR_REVISION, SID_MAX_SUB_AUTHORITIES, SID_REVISION, relative_sd_span,
    };
    let base = sd.cast::<u8>();
    // SAFETY: caller guarantees `sd` points to a readable 20-byte header.
    let hdr = unsafe { base.cast::<[u8; RELATIVE_HEADER]>().read_unaligned() };
    if hdr[0] != SECURITY_DESCRIPTOR_REVISION {
        return None;
    }
    let control = u16::from_le_bytes([hdr[2], hdr[3]]);
    if control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    let offsets = [4usize, 8, 12, 16]
        .map(|at| u32::from_le_bytes([hdr[at], hdr[at + 1], hdr[at + 2], hdr[at + 3]]) as usize);
    let mut parts = [(0usize, 0usize); 4];
    for (i, off) in offsets.into_iter().enumerate() {
        if (i == 2 && control & SE_SACL_PRESENT == 0)
            || (i == 3 && control & SE_DACL_PRESENT == 0)
            || off == 0
        {
            continue;
        }
        if off < RELATIVE_HEADER || off % 4 != 0 || base.addr().checked_add(off).is_none() {
            return None;
        }
        let part_ptr = base.wrapping_add(off);
        let len = if i < 2 {
            // SAFETY: present SID at `off` is readable for its 2-byte header.
            let sid_hdr = unsafe { part_ptr.cast::<[u8; 2]>().read_unaligned() };
            if sid_hdr[0] != SID_REVISION || usize::from(sid_hdr[1]) > SID_MAX_SUB_AUTHORITIES {
                return None;
            }
            crate::lib::security::sid_length(usize::from(sid_hdr[1]))
        } else {
            // SAFETY: present ACL at `off` is readable for its 8-byte header.
            let acl_size = unsafe { part_ptr.wrapping_add(2).cast::<u16>().read_unaligned() };
            let acl_len = usize::from(acl_size);
            if acl_len < ACL_HEADER {
                return None;
            }
            acl_len
        };
        parts[i] = (off, len);
    }
    relative_sd_span(control, parts)
}

/// Append an access-allowed ACE with `flags` and `mask` for `sid` to `acl`.
///
/// # Safety
/// `acl` points to a writable ACL with the room its `AclSize` says; `sid` to a
/// readable SID.
unsafe fn add_access_allowed_ace_raw(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    mask: u32,
    sid: PSID,
) -> NTSTATUS {
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let room = unsafe { acl_length(acl) }.max(crate::lib::security::ACL_HEADER);
    // SAFETY: caller guarantees `acl` is readable for `room` bytes.
    let Some(mut list) = (unsafe { copied(acl, room) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `sid` points to a readable SID header.
    let sid_len = unsafe { sid_length(sid) };
    // SAFETY: caller guarantees `sid` is readable for `sid_len` bytes.
    let Some(who) = (unsafe { copied(sid, sid_len) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ACE_HEADER::AceFlags is 8-bit; NT DDI passes AceFlags in a ULONG"
    )]
    let ace_flags = flags as u8;
    match crate::lib::security::add_access_allowed_ex(&mut list, revision, ace_flags, mask, &who) {
        Ok(()) => {
            // SAFETY: caller guarantees `acl` is writable for `list.len() == room` bytes.
            unsafe { core::ptr::copy_nonoverlapping(list.as_ptr(), acl, list.len()) };
            STATUS_SUCCESS
        }
        Err(e) => acl_status(e),
    }
}

/// The status an ACL edit's refusal is reported as.
fn acl_status(e: AclError) -> NTSTATUS {
    match e {
        AclError::InvalidSid => STATUS_INVALID_SID,
        AclError::RevisionMismatch => STATUS_REVISION_MISMATCH,
        AclError::InvalidAcl => STATUS_INVALID_ACL,
        AclError::NoRoom => STATUS_ALLOTTED_SPACE_EXCEEDED,
        AclError::InvalidParameter => STATUS_INVALID_PARAMETER,
    }
}

/// Whether `sid` is an enabled SID of `token` and, for a restricted
/// token that is not write-restricted, also an enabled restricting SID
/// (`RtlCheckTokenMembership`'s answer).
pub(crate) fn token_is_member(token: &crate::lib::security::token::Token, sid: &[u8]) -> bool {
    (token.has_sid(sid, false) || token.has_appcontainer_sid(sid, false))
        && (!token.is_restricted()
            || token.write_restricted
            || token.has_restricted_sid(sid, false))
}

/// Check whether `token_handle` (or the current thread/process subject token
/// when null) grants the named capability `capability_name`.
///
/// Non-AppContainer tokens (SYSTEM/standard desktop) grant capabilities
/// (`Ok(true)`); AppContainer tokens derive `(group_sid, capability_sid)` via
/// `crate::lib::security::capability::derive` and require an enabled matching
/// capability or group SID.
pub(crate) fn check_token_capability(
    token_handle: nk_ntabi::ob::Handle,
    capability_name: &[u16],
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<bool, NtError> {
    if capability_name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let tok = if token_handle.is_null() {
        let subject = token::SubjectContext::capture();
        subject
            .effective()
            .ok_or(nk_ntabi::nt_err!(STATUS_NO_TOKEN))?
            .snapshot()
    } else {
        zwtoken::lookup_token::<token::TokenQuery>(token_handle, rq)?.snapshot()
    };
    if !tok.is_appcontainer {
        return Ok(true);
    }
    let upper: Vec<u16> = capability_name
        .iter()
        .copied()
        .map(crate::lib::rtl::upcase::upcase_char)
        .collect();
    let (group_sid, cap_sid) = crate::lib::security::capability::derive(&upper);
    Ok(tok.has_capability(&cap_sid) || tok.has_sid(&group_sid, false))
}

impl Copies {
    /// A self-relative descriptor of `parts` in a fresh pool block.
    fn block(parts: &Parts<'_>) -> Option<pool::PoolBlock> {
        let needed = parts.relative_length();
        let mut block = pool::PoolBlock::try_alloc(needed, TAG).ok()?;
        // SAFETY: the block is fresh, `needed` bytes long, and the
        // kernel's own until it is returned.
        let mut dst =
            unsafe { crate::foreign::ForeignSliceMut::from_raw(block.as_mut_ptr(), needed) }?;
        let written = parts.write_relative_to(&mut dst);
        debug_assert_eq!(written, Ok(needed));
        Some(block)
    }
}

/// Core of `NtQuerySecurityObject`: fetch the filtered self-relative security
/// descriptor bytes for `handle` and `security_information`.
pub(super) fn query_security_object_bytes(
    rq: &crate::syscall::capture::Requestor<'_>,
    handle: nk_ntabi::ob::Handle,
    security_information: u32,
) -> Result<Vec<u8>, NtError> {
    const READ_CONTROL: u32 = 0x0002_0000;
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    const SACL_SECURITY_INFORMATION: u32 = 0x0000_0008;
    let mut req_access = 0u32;
    if (security_information & !SACL_SECURITY_INFORMATION) != 0 {
        req_access |= READ_CONTROL;
    }
    if (security_information & SACL_SECURITY_INFORMATION) != 0 {
        req_access |= ACCESS_SYSTEM_SECURITY;
    }
    let (held, _) = crate::object::handle::reference_for(handle.as_u64(), None, req_access, rq)?;
    let encode_filtered = |c: &Copies| -> Option<Vec<u8>> {
        crate::lib::security::descriptor::selected_relative(&c.parts(), security_information).ok()
    };
    let ty = held.object_type();
    let proc = ty.security_procedure();
    let filtered: Vec<u8> = if proc.is_some() {
        crate::kcore::seh::drop_on_unwind(held, |held| {
            held.query_security_via_procedure(proc, security_information)
        })?
        .unwrap_or_default()
    } else if let Some(sd) = held.security_descriptor() {
        // SAFETY: `sd` holds a live reference to an immutable stored self-relative SD.
        unsafe { Copies::of(sd.bytes().as_ptr()) }
            .and_then(|c| encode_filtered(&c))
            .unwrap_or_default()
    } else {
        // Unnamed objects without `OB_TYPE_SECURITY_REQUIRED` have a null
        // `OBJECT_HEADER.SecurityDescriptor`; Windows `NtQuerySecurityObject`
        // returns an empty 20-byte self-relative `SECURITY_DESCRIPTOR_RELATIVE`
        // (`Revision = 1`, `Control = SE_SELF_RELATIVE`, all offsets zero).
        let mut empty = crate::rt::try_vec_with_capacity::<u8>(20)?;
        empty.extend_from_slice(&[
            1, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        empty
    };
    let filtered: Vec<u8> = if !filtered.is_empty() {
        filtered
    } else if let Some(def) = default_device_sd() {
        // SAFETY: `def` is a fresh pool self-relative SD from `default_device_sd()`.
        let b = unsafe { Copies::of(def.as_ptr()) }.and_then(|c| encode_filtered(&c));
        drop(def);
        b.ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?
    } else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    Ok(filtered)
}

/// Core of `NtSetSecurityObject` on an already-captured security descriptor.
pub(super) fn set_security_object_captured(
    rq: &crate::syscall::capture::Requestor<'_>,
    handle: nk_ntabi::ob::Handle,
    information: u32,
    captured: Copies,
) -> NtResult {
    use crate::object::handle;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SACL_SECURITY_INFORMATION: u32 = 0x0000_0008;
    const LABEL_SECURITY_INFORMATION: u32 = 0x0000_0010;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;

    let mut req_access = 0u32;
    if (information
        & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION))
        != 0
    {
        req_access |= WRITE_OWNER;
    }
    if (information & DACL_SECURITY_INFORMATION) != 0 {
        req_access |= WRITE_DAC;
    }
    if (information & SACL_SECURITY_INFORMATION) != 0 {
        req_access |= ACCESS_SYSTEM_SECURITY;
    }
    if rq.is_user()
        && (information & OWNER_SECURITY_INFORMATION) != 0
        && let Some(owner) = captured.parts().owner()
    {
        let valid = token::snapshot_current_effective().is_some_and(|t| t.valid_owner(owner));
        if !valid {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_OWNER));
        }
    }
    let check_relabel_caller = if rq.is_user() && (information & LABEL_SECURITY_INFORMATION) != 0 {
        let tok = token::snapshot_current_effective();
        let caller_il = tok.as_ref().map_or(0, |t| t.effective_integrity_level());
        let can_relabel = tok.as_ref().is_some_and(|t| {
            t.privilege_enabled(crate::lib::security::token::SE_RELABEL_PRIVILEGE)
        });
        if !can_relabel {
            if let Some(sacl) = captured.parts().sacl()
                && crate::lib::security::acl::aces(sacl)
                    .filter_map(|a| a.mandatory_label())
                    .any(|(_, rid)| rid > caller_il)
            {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            Some(caller_il)
        } else {
            None
        }
    } else {
        None
    };
    let (body, _) = handle::reference_for(handle.as_u64(), None, req_access, rq)?;
    let kblock =
        Copies::block(&captured.parts()).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let st = crate::kcore::seh::drop_on_unwind((body, kblock), |(body, kblock)| {
        if let Some(caller_il) = check_relabel_caller {
            let existing_il = if let Some(sd) = body.security_descriptor() {
                crate::lib::security::parse_relative(sd.bytes()).map_or(
                    crate::lib::security::token::SECURITY_MANDATORY_MEDIUM_RID,
                    |p| crate::lib::security::access::mandatory_label(&p.present()).0,
                )
            } else {
                let proc = body.object_type().security_procedure();
                if proc.is_some() {
                    body.query_security_via_procedure(proc, LABEL_SECURITY_INFORMATION)
                        .ok()
                        .flatten()
                        .and_then(|bytes| {
                            crate::lib::security::parse_relative(&bytes).map(|p| {
                                crate::lib::security::access::mandatory_label(&p.present()).0
                            })
                        })
                        .unwrap_or(crate::lib::security::token::SECURITY_MANDATORY_MEDIUM_RID)
                } else {
                    crate::lib::security::token::SECURITY_MANDATORY_MEDIUM_RID
                }
            };
            if existing_il > caller_il {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
        }
        // SAFETY: `body` is referenced and `kblock` is a validated self-relative kernel SD.
        unsafe { set_object_security_by_pointer(body.cast(), information, kblock.as_ptr().cast()) }
    });
    NtSuccess::from_status(st)
}

/// Capture a kernel-mode security descriptor update and apply `generic_mapping`
/// to newly supplied SACL/DACL entries (`SeSetSecurityDescriptorInfoEx` ->
/// `RtlpApplyAclToObject`), keeping `INHERIT_ONLY_ACE` entries untouched.
///
/// # Safety
/// `descriptor` must point to a valid kernel security descriptor; `generic_mapping`
/// must point to a valid `GENERIC_MAPPING` (or null to skip generic mapping).
pub(crate) unsafe fn prepare_security_update(
    descriptor: *const c_void,
    information: u32,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
) -> Result<Copies, NTSTATUS> {
    // SAFETY: caller guarantees `descriptor` points to a valid kernel security descriptor.
    let mut new = unsafe {
        crate::syscall::capture::ddi::capture_sd(
            descriptor,
            crate::syscall::capture::PreviousMode::Kernel,
        )?
    };
    if !generic_mapping.is_null() {
        // SAFETY: caller guarantees non-null `generic_mapping` points to a readable `GENERIC_MAPPING`.
        let mapping = access::mapping_of_ref(&unsafe { generic_mapping.read_unaligned() });
        if (information & 0x0000_0008) != 0
            && let Some(ref sacl) = new.sacl
            && let Some(mapped) = crate::lib::security::acl::applied(sacl, &mapping)
            && let Some(valid) = crate::lib::security::Acl::from_vec(mapped)
        {
            new.sacl = Some(valid);
        }
        if (information & 0x0000_0004) != 0
            && let Some(ref dacl) = new.dacl
            && let Some(mapped) = crate::lib::security::acl::applied(dacl, &mapping)
            && let Some(valid) = crate::lib::security::Acl::from_vec(mapped)
        {
            new.dacl = Some(valid);
        }
    }
    Ok(new)
}

/// Merge `new` into `old` (null means empty) according to `information` and
/// return a newly allocated self-relative pool block (`Copies::block`).
///
/// # Safety
/// `old` is null or points to a valid self-relative security descriptor.
pub(crate) unsafe fn merge_sd_block(
    old: *const u8,
    new: &Copies,
    information: u32,
) -> Option<*mut u8> {
    let old = if old.is_null() {
        Copies::empty()
    } else {
        // SAFETY: `old` is a live self-relative security descriptor per caller contract.
        unsafe { Copies::of(old) }?
    };
    let bytes = replaced_relative(&old.parts(), &new.parts(), information).ok()?;
    Copies::block(&crate::lib::security::parse_relative(&bytes)?).map(pool::PoolBlock::into_raw)
}

/// Default `SET_SECURITY_DESCRIPTOR` implementation for objects backed by the
/// deduplicated object-manager descriptor store (`ob::security`). Returns the
/// resulting self-relative descriptor bytes so custom `SecurityProcedure`
/// implementations (e.g. `KEY_TYPE`) can mirror them to backing storage.
///
/// # Safety
/// `body` is a live referenced object; `descriptor` and `generic_mapping`
/// satisfy [`prepare_security_update`].
pub(crate) unsafe fn set_default_object_security(
    body: *mut u8,
    information: u32,
    descriptor: *const c_void,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
) -> Result<Vec<u8>, NTSTATUS> {
    // SAFETY: per the contract.
    let new = unsafe { prepare_security_update(descriptor, information, generic_mapping)? };
    // SAFETY: per the contract, `body` is a live referenced object.
    let old_ref = unsafe { crate::object::security::SdRef::get(body) };
    let merged = {
        let old = match old_ref.as_ref() {
            None => Copies::empty(),
            Some(sd) => match Copies::from_relative(sd.bytes()) {
                Some(c) => c,
                None => return Err(STATUS_INSUFFICIENT_RESOURCES),
            },
        };
        replaced_relative(&old.parts(), &new.parts(), information).map_err(|e| match e {
            crate::lib::security::descriptor::SetError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            _ => STATUS_INVALID_ACL,
        })?
    };
    drop(old_ref);
    let bytes = merged;
    // SAFETY: `body` is a live referenced object.
    if !unsafe { crate::object::security::set(body, &bytes) } {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(bytes)
}

/// Capture `descriptor` as self-relative bytes in a `Vec<u8>`.
///
/// # Safety
/// `descriptor` must point to a valid kernel security descriptor.
pub(crate) unsafe fn capture_self_relative_bytes(
    descriptor: *const c_void,
) -> Result<Vec<u8>, NTSTATUS> {
    // SAFETY: caller guarantees `descriptor` points to a valid kernel security descriptor.
    let copies = unsafe {
        crate::syscall::capture::ddi::capture_sd(
            descriptor,
            crate::syscall::capture::PreviousMode::Kernel,
        )?
    };
    let parts = copies.parts();
    let needed = parts.relative_length();
    let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(needed) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    buf.resize(needed, 0);
    if parts.write_relative(&mut buf).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(buf)
}

/// Safe wrapper around [`assign_created_sd_from_copies`] for an object of type
/// `ty`, honoring Windows' `OB_TYPE_SECURITY_REQUIRED` rule: unnamed objects
/// with no explicit `SecurityDescriptor` receive `Ok(None)` (null
/// `OBJECT_HEADER.SecurityDescriptor`) when `ty` does not set
/// `OB_TYPE_SECURITY_REQUIRED` (such as `Section`, `Event`, `Mutant`,
/// `Semaphore`, `Timer`, `IoCompletion`).
pub(crate) fn assign_created_sd_for_type(
    oa: Option<&crate::syscall::capture::CapturedObjectAttributes>,
    ty: &crate::object::object::ObjectType,
    is_directory: bool,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Option<Vec<u8>>, NtError> {
    let explicit = match oa {
        Some(o) => o.security_descriptor()?,
        None => None,
    };
    let named = oa.and_then(|o| o.name()).is_some_and(|n| !n.is_empty());
    let sec_required =
        (ty.initializer().ObjectTypeFlags & nk_ntabi::ob::OB_TYPE_SECURITY_REQUIRED) != 0;
    if !named && explicit.is_none() && !sec_required {
        return Ok(None);
    }
    let user_rq = crate::syscall::capture::Requestor::user();
    let eff_rq = if oa.is_some_and(|o| o.mode().is_user()) {
        &user_rq
    } else {
        rq
    };
    assign_created_sd_from_copies(
        None,
        explicit,
        is_directory,
        &ty.generic_mapping_copy(),
        eff_rq,
    )
}

/// Safe wrapper around [`assign_created_sd_from_copies`] for a
/// [`CapturedObjectAttributes`](crate::syscall::capture::CapturedObjectAttributes)
/// whose `SecurityDescriptor` was eagerly captured at `capture_oa` time.
pub(crate) fn assign_created_sd_from_oa(
    oa: Option<&crate::syscall::capture::CapturedObjectAttributes>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Option<Vec<u8>>, NtError> {
    let explicit = match oa {
        Some(o) => o.security_descriptor()?,
        None => None,
    };
    let user_rq = crate::syscall::capture::Requestor::user();
    let eff_rq = if oa.is_some_and(|o| o.mode().is_user()) {
        &user_rq
    } else {
        rq
    };
    assign_created_sd_from_copies(None, explicit, is_directory, mapping, eff_rq)
}

/// Safe `SeAssignSecurity` over an already-captured explicit security descriptor
/// ([`Copies`]) and optional parent directory [`ObRef`](crate::object::object::ObRef).
pub(crate) fn assign_created_sd_from_copies(
    parent_body: Option<&crate::object::object::ObRef>,
    explicit: Option<&Copies>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Option<Vec<u8>>, NtError> {
    let parent_sd = parent_body.and_then(crate::object::object::ObRef::security_descriptor);
    assign_created_sd_inner(parent_sd, explicit, is_directory, mapping, rq.is_kernel())
}

/// Kernel-internal counterpart of [`assign_created_sd_from_copies`] for
/// kernel-owned objects without an explicit caller SD.
pub(crate) fn assign_created_sd_kernel(
    parent_body: Option<&crate::object::object::ObRef>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
) -> Result<Option<Vec<u8>>, NtError> {
    let parent_sd = parent_body.and_then(crate::object::object::ObRef::security_descriptor);
    assign_created_sd_inner(parent_sd, None, is_directory, mapping, true)
}

/// Capture an optional `OBJECT_ATTRIBUTES.SecurityDescriptor` for a newly
/// created object, run `SeAssignSecurity` rules (defaulting owner, group, and
/// DACL from the creator's effective token when `explicit` is null, and
/// mapping generic ACE masks against `mapping`), and return the resulting
/// self-relative descriptor bytes.
///
/// Returns `Ok(None)` only during early boot before `PsInitialSystemProcess`
/// exists.
///
/// # Safety
/// `explicit` must satisfy `mode` (`KernelMode` valid pointer or `UserMode`
/// probed pointer); `mapping` must point to a valid `GENERIC_MAPPING`.
pub(crate) unsafe fn assign_created_sd(
    explicit: *const c_void,
    is_directory: bool,
    mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<Option<Vec<u8>>, NtError> {
    // SAFETY: per the contract.
    unsafe { assign_created_sd_with_parent(None, explicit, is_directory, mapping, mode) }
}

/// Like [`assign_created_sd`], inheriting inheritable ACEs from `parent_body`'s
/// security descriptor when present (matching Windows `ObInsertObject` ->
/// `SeAssignSecurity` on named object-manager directories such as `\RPC Control`).
///
/// # Safety
/// `parent_body` (if `Some`) is a live object body; `explicit` is null or
/// readable per `mode`; `mapping` is a valid `GENERIC_MAPPING`.
pub(crate) unsafe fn assign_created_sd_with_parent(
    parent_body: Option<*mut u8>,
    explicit: *const c_void,
    is_directory: bool,
    mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<Option<Vec<u8>>, NtError> {
    let captured = if explicit.is_null() {
        None
    } else {
        // SAFETY: `explicit` satisfies `mode` (`KernelMode` valid pointer or `UserMode` probed).
        Some(unsafe { crate::syscall::capture::ddi::capture_sd(explicit, mode) }?)
    };
    // SAFETY: per the contract, `mapping` points to a valid `GENERIC_MAPPING`.
    let mapping_ref = unsafe { &*mapping };
    // SAFETY: per the contract, `parent_body` (if `Some`) is a live object body.
    let parent_sd = parent_body.and_then(|p| unsafe { crate::object::security::SdRef::get(p) });
    assign_created_sd_inner(
        parent_sd,
        captured.as_ref(),
        is_directory,
        mapping_ref,
        mode.is_kernel(),
    )
}

/// `SeAssignSecurity` for an object the kernel itself creates, with no
/// parent descriptor to inherit from.
pub(crate) fn assign_created_sd_for_kernel(
    explicit: Option<&Copies>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
) -> Result<Option<Vec<u8>>, NtError> {
    assign_created_sd_inner(None, explicit, is_directory, mapping, true)
}

fn assign_created_sd_inner(
    parent_sd: Option<crate::object::security::SdRef>,
    explicit: Option<&Copies>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    kernel_mode: bool,
) -> Result<Option<Vec<u8>>, NtError> {
    let Some(eff_snap) = token::snapshot_current_effective() else {
        return Ok(None);
    };
    assign_sd(
        parent_sd,
        explicit,
        is_directory,
        mapping,
        &eff_snap,
        kernel_mode,
    )
    .map(Some)
}

/// `SeAssignSecurity` for an object the kernel makes for whoever `token`
/// stands for: its owner and group are the token's, and its access list is
/// `parent`'s, inherited.
pub(crate) fn assign_created_sd_for_token(
    parent: Option<&crate::object::object::ObRef>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    token: &token::TokenBody,
) -> Result<Vec<u8>, NtError> {
    let parent_sd = parent.and_then(crate::object::object::ObRef::security_descriptor);
    assign_sd(
        parent_sd,
        None,
        is_directory,
        mapping,
        &token.snapshot(),
        true,
    )
}

fn assign_sd(
    parent_sd: Option<crate::object::security::SdRef>,
    explicit: Option<&Copies>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    token: &crate::lib::security::token::Token,
    kernel_mode: bool,
) -> Result<Vec<u8>, NtError> {
    let parent_copies = parent_sd.and_then(|psd| Copies::from_relative(psd.bytes()));
    let parent_parts = parent_copies.as_ref().map(Copies::parts);
    let explicit_parts = explicit.map(Copies::parts);
    let generic_mapping = access::mapping_of_ref(mapping);
    let assigned =
        crate::lib::security::assign::assign_security(&crate::lib::security::assign::Creation {
            parent: parent_parts.as_ref(),
            explicit: explicit_parts.as_ref(),
            token,
            is_directory,
            mapping: generic_mapping,
            kernel_mode,
        });
    match assigned {
        Ok(bytes) => Ok(bytes),
        Err(crate::lib::security::assign::AssignError::InvalidOwner) => {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_OWNER))
        }
        Err(crate::lib::security::assign::AssignError::PrivilegeNotHeld) => {
            Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD))
        }
        Err(crate::lib::security::assign::AssignError::InvalidAcl) => {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL))
        }
    }
}

/// Assign the creator token's default self-relative security descriptor to
/// `body` using its `ObjectType::generic_mapping()`. No-op during
/// early boot before `PsInitialSystemProcess` exists. Returns `false` only on
/// pool exhaustion.
///
/// # Safety
/// `body` is a live kernel object body whose type has a static `GENERIC_MAPPING`.
pub(crate) unsafe fn assign_default_sd(body: *mut u8, is_directory: bool) -> bool {
    // SAFETY: `body` is a live object.
    let ty = unsafe { crate::object::object::type_of(body) };
    // SAFETY: `ty.generic_mapping()` is a static `GENERIC_MAPPING`.
    match unsafe {
        assign_created_sd(
            core::ptr::null(),
            is_directory,
            ty.generic_mapping(),
            crate::syscall::capture::PreviousMode::Kernel,
        )
    } {
        Ok(Some(bytes)) => {
            // SAFETY: `body` is live.
            unsafe { crate::object::security::set(body, &bytes) }
        }
        Ok(None) => true,
        Err(_) => false,
    }
}

/// Standard self-relative security descriptor for public boot object-manager
/// directories (`\`, `\Device`, `\BaseNamedObjects`, etc.): `SYSTEM` and
/// `Administrators` get `DIRECTORY_ALL_ACCESS` (`0x000F_000F`), while
/// `Everyone` (`S-1-1-0`) gets `DIRECTORY_QUERY | DIRECTORY_TRAVERSE |
/// READ_CONTROL` (`0x0002_0003`).
pub(crate) fn public_directory_sd() -> Option<Vec<u8>> {
    crate::lib::security::sddl::parse(
        "O:BAG:SYD:P(A;;0x000F000F;;;SY)(A;;0x000F000F;;;BA)(A;;0x00020003;;;WD)",
    )
    .ok()
}

/// Security descriptor for `\BaseNamedObjects`, matching Windows' `basesrv`
/// DACL (`O:BAG:SYD:P(A;;0x000F000F;;;SY)(A;;0x000F000F;;;BA)(A;;0x0002000F;;;WD)(A;;0x00000002;;;RC)`)
/// so `LocalService`, `NetworkService`, authenticated users, and
/// `WRITE_RESTRICTED` services (`WD` / `S-1-5-33`) can open and create
/// synchronization objects.
pub(crate) fn base_named_objects_sd() -> Option<Vec<u8>> {
    crate::lib::security::sddl::parse(
        "O:BAG:SYD:P(A;;0x000F000F;;;SY)(A;;0x000F000F;;;BA)(A;;0x0002000F;;;WD)(A;;0x00000002;;;RC)",
    )
    .ok()
}

/// Whether the calling thread's effective token holds `SeChangeNotifyPrivilege`
/// enabled (Windows bypass-traverse-checking privilege).
pub(crate) fn subject_has_traverse_privilege() -> bool {
    if crate::kcore::thread::CurrentThread::get().is_none() {
        return true;
    }
    impersonate::current_effective_token().is_some_and(|(tok, _)| {
        tok.privilege_enabled(crate::lib::security::token::SE_CHANGE_NOTIFY_PRIVILEGE)
    })
}

/// `ObSetSecurityObjectByPointer` (`ntifs.h`): replace the parts of
/// `object`'s security descriptor that `information` names with those
/// of `descriptor`, dispatching through the object type's registered
/// `SecurityProcedure` when present and falling back to the default
/// `ob::security` descriptor store otherwise.
///
/// # Safety
/// `object` is a referenced object; `descriptor` points to a security
/// descriptor whose parts are where it says.
/// Apply `information` parts of `descriptor` to `object`, dispatching through
/// its object type's `SecurityProcedure` when present and falling back to the
/// default `ob::security` store otherwise.
///
/// # Safety
/// `object` is a referenced object; `descriptor` points to a valid security
/// descriptor.
pub(crate) unsafe fn set_object_security_by_pointer(
    object: *mut c_void,
    information: u32,
    descriptor: *const c_void,
) -> NTSTATUS {
    use crate::object::{object as ob_object, security as ob_sec};
    if object.is_null() || descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    use crate::kcore::seh::{DriverCall, Guard};
    let body = object.cast::<u8>();
    // SAFETY: caller guarantees `object` is a live referenced OB body.
    let ty = unsafe { ob_object::type_of(body) };
    let proc = ty.security_procedure();
    if proc.is_some() {
        let mut info = information;
        let mut len = 0u32;
        let mut obj_sd = core::ptr::null_mut();
        // SAFETY: `body` is a live object of `ty` and `descriptor` is valid per caller.
        return unsafe {
            proc.call(
                (
                    object,
                    ob_sec::SET_SECURITY_DESCRIPTOR,
                    &raw mut info,
                    descriptor.cast_mut(),
                    &raw mut len,
                    &raw mut obj_sd,
                    0,
                    ty.generic_mapping(),
                    nk_ntabi::io::KERNEL_MODE,
                ),
                ty.procedure_guard(proc, &Guard::Nothing),
            )
            .unwrap_or(STATUS_INVALID_PARAMETER)
        };
    }
    // SAFETY: `body` and `descriptor` are valid per caller.
    match unsafe {
        set_default_object_security(body, information, descriptor, ty.generic_mapping())
    } {
        Ok(_) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// Build Windows' default self-relative device security descriptor in a pool
/// block (`IopCreateDefaultDeviceSecurityDescriptor`): Owner `SYSTEM`, Group
/// `SYSTEM`, DACL granting `SYSTEM` and `Administrators` `GENERIC_ALL` and
/// `Everyone` `GENERIC_READ | GENERIC_EXECUTE`. Returns `None` without memory.
pub(crate) fn default_device_sd() -> Option<pool::PoolBlock> {
    let map = nk_ntabi::io::FILE_GENERIC_MAPPING;
    let all = map.GenericAll;
    let read_exec = map.GenericRead | map.GenericExecute;
    const DEFAULT_DACL_LEN: usize = 72;
    const DEFAULT_DACL_LEN_U16: u16 = 72;
    let mut acl = [0u8; DEFAULT_DACL_LEN];
    acl[0] = crate::lib::security::ACL_REVISION;
    acl[2..4].copy_from_slice(&DEFAULT_DACL_LEN_U16.to_le_bytes());
    let rev = u32::from(crate::lib::security::ACL_REVISION);
    crate::lib::security::add_access_allowed(
        &mut acl,
        rev,
        all,
        &crate::lib::security::token::LOCAL_SYSTEM,
    )
    .ok()?;
    crate::lib::security::add_access_allowed(
        &mut acl,
        rev,
        all,
        &crate::lib::security::token::ADMINISTRATORS,
    )
    .ok()?;
    crate::lib::security::add_access_allowed(
        &mut acl,
        rev,
        read_exec,
        &crate::lib::security::token::WORLD,
    )
    .ok()?;
    let parts = crate::lib::security::Parts::try_from_slices(
        crate::lib::security::SE_DACL_PRESENT,
        Some(&crate::lib::security::token::LOCAL_SYSTEM),
        Some(&crate::lib::security::token::LOCAL_SYSTEM),
        None,
        Some(&acl),
    )
    .ok()?;
    Copies::block(&parts)
}

/// A self-relative copy of a descriptor, in a pool block the caller
/// frees. `None` without memory.
///
/// # Safety
/// `sd` points to a security descriptor whose parts are where it says.
pub(crate) unsafe fn capture(sd: *const u8) -> Option<*mut u8> {
    // SAFETY: per the contract.
    unsafe { Copies::block(&Copies::of(sd)?.parts()).map(pool::PoolBlock::into_raw) }
}
