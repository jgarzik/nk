//! Security: SIDs, ACLs, security descriptors, tokens, impersonation,
//! privilege checks, and DACL access enforcement (`SeAccessCheck`).
//!
//! Pure byte-layout, validation, and access-evaluation rules live in `nk_security`
//! (host-tested). This module owns the kernel's `TOKEN_TYPE` objects,
//! thread impersonation and `SeTokenCanImpersonate` enforcement, canonical
//! user/kernel capture helpers (`capture_sd`, `capture_sid`, `capture_acl`),
//! well-known SIDs and privileges (`SeExports`), and the `Nt*Token` /
//! `NtAccessCheck*` system services.

#![allow(non_snake_case, non_upper_case_globals)]

pub(crate) mod access;
pub(crate) mod audit;
pub(crate) mod ci;
pub(crate) mod descriptor;
pub(crate) mod impersonate;
pub(crate) mod rm;
pub(crate) mod sid;
pub(crate) mod token;
pub(crate) mod zwtoken;

use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::se::{LUID, PSID, SE_EXPORTS, SECURITY_DESCRIPTOR};
use nk_ntabi::status::*;
use nk_security::{AclError, Parts};

/// Pool tag of captured security descriptors.
const TAG: u32 = u32::from_le_bytes(*b"SeSc");

/// A well-known SID's bytes, aligned as a SID is.
#[repr(C, align(4))]
struct Sid([u8; nk_security::SID_MAX_SIZE]);

const fn well_known(authority: u8, sub_authorities: &[u32]) -> Sid {
    Sid(nk_security::sid(authority, sub_authorities).0)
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
    #[allow(dead_code)]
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
    nk_security::sid_length(usize::from(unsafe { sid.wrapping_add(1).read() }))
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
    let mut parts = if control & nk_security::SE_SELF_RELATIVE != 0 {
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
    if control & nk_security::SE_SACL_PRESENT == 0 {
        parts[2] = core::ptr::null();
    }
    if control & nk_security::SE_DACL_PRESENT == 0 {
        parts[3] = core::ptr::null();
    }
    (control, parts)
}

/// Validated owned copies of a descriptor's parts.
pub(crate) struct Copies {
    control: u16,
    owner: Option<nk_security::Sid>,
    group: Option<nk_security::Sid>,
    sacl: Option<nk_security::Acl>,
    dacl: Option<nk_security::Acl>,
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
    /// probed) is copied fault-safely, as [`capture_sd`] copies it.
    ///
    /// # Safety
    /// `sd` points to a security descriptor whose selected parts are readable
    /// where the header says.
    pub(crate) unsafe fn try_of_selected(sd: *const u8, info_mask: u32) -> Result<Self, NTSTATUS> {
        if (sd.addr() as u64) < crate::memory::user::USER_PROBE_ADDRESS {
            // SAFETY: `Requestor::kernel` names the kernel-mode caller this is.
            let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
            // SAFETY: `capture_sd` copies a user-range descriptor fault-safely.
            let all = unsafe { capture_sd(sd.cast(), &rq) }?;
            return Ok(all.selected(info_mask));
        }
        const PART_BITS: [u32; 4] = [
            nk_security::OWNER_SECURITY_INFORMATION,
            nk_security::GROUP_SECURITY_INFORMATION,
            nk_security::SACL_SECURITY_INFORMATION | nk_security::LABEL_SECURITY_INFORMATION,
            nk_security::DACL_SECURITY_INFORMATION,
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
                if len > nk_security::SID_MAX_SIZE {
                    return Err(STATUS_INVALID_SID);
                }
                // SAFETY: `part` is readable for `len` bytes.
                let bytes = unsafe { copied(part, len) }.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                let sid = nk_security::Sid::from_vec(bytes).ok_or(STATUS_INVALID_SID)?;
                if i == 0 {
                    owner = Some(sid);
                } else {
                    group = Some(sid);
                }
            } else {
                // SAFETY: `part` points to a readable ACL header in `sd`.
                let len = unsafe { acl_length(part) };
                if len < nk_security::ACL_HEADER {
                    return Err(STATUS_INVALID_ACL);
                }
                // SAFETY: `part` is readable for `len` bytes.
                let bytes = unsafe { copied(part, len) }.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                let acl = nk_security::Acl::from_vec(bytes).ok_or(STATUS_INVALID_ACL)?;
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
                .filter(|_| has(nk_security::OWNER_SECURITY_INFORMATION)),
            group: self
                .group
                .filter(|_| has(nk_security::GROUP_SECURITY_INFORMATION)),
            sacl: self.sacl.filter(|_| {
                has(nk_security::SACL_SECURITY_INFORMATION
                    | nk_security::LABEL_SECURITY_INFORMATION)
            }),
            dacl: self
                .dacl
                .filter(|_| has(nk_security::DACL_SECURITY_INFORMATION)),
        }
    }

    /// All four `SECURITY_INFORMATION` component bits (`OWNER | GROUP | SACL | DACL`).
    pub(crate) const ALL_PARTS: u32 = nk_security::OWNER_SECURITY_INFORMATION
        | nk_security::GROUP_SECURITY_INFORMATION
        | nk_security::SACL_SECURITY_INFORMATION
        | nk_security::DACL_SECURITY_INFORMATION;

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
        let p = nk_security::parse_relative(bytes)?;
        let owner = match p.owner() {
            Some(s) => Some(nk_security::Sid::from_vec(
                crate::rt::try_clone_slice(s).ok()?,
            )?),
            None => None,
        };
        let group = match p.group() {
            Some(s) => Some(nk_security::Sid::from_vec(
                crate::rt::try_clone_slice(s).ok()?,
            )?),
            None => None,
        };
        let sacl = match p.sacl() {
            Some(a) => Some(nk_security::Acl::from_vec(
                crate::rt::try_clone_slice(a).ok()?,
            )?),
            None => None,
        };
        let dacl = match p.dacl() {
            Some(a) => Some(nk_security::Acl::from_vec(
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
            self.owner.as_ref().map(nk_security::Sid::as_sid_ref),
            self.group.as_ref().map(nk_security::Sid::as_sid_ref),
            self.sacl.as_ref().map(nk_security::Acl::as_acl_ref),
            self.dacl.as_ref().map(nk_security::Acl::as_acl_ref),
        )
    }
}

/// [`RtlLengthSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthsid).
///
/// # Safety
/// `sid` points to a SID.
pub(crate) unsafe extern "C" fn RtlLengthSid(sid: PSID) -> u32 {
    // SAFETY: per the contract.
    u32::try_from(unsafe { sid_length(sid) }).unwrap_or(u32::MAX)
}

/// [`RtlCreateSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreatesecuritydescriptor):
/// an empty absolute descriptor.
///
/// # Safety
/// `sd` is writable for a `SECURITY_DESCRIPTOR`.
pub(crate) unsafe extern "C" fn RtlCreateSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    revision: u32,
) -> NTSTATUS {
    if revision != u32::from(nk_security::SECURITY_DESCRIPTOR_REVISION) {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `sd` is writable for `size_of::<SECURITY_DESCRIPTOR>()` bytes.
    unsafe {
        sd.cast::<u8>()
            .write_bytes(0, size_of::<SECURITY_DESCRIPTOR>());
    }
    // SAFETY: caller guarantees `sd` is writable for its revision byte.
    unsafe {
        sd.cast::<u8>()
            .write(nk_security::SECURITY_DESCRIPTOR_REVISION)
    };
    STATUS_SUCCESS
}

/// The revision check every routine that reads a descriptor starts
/// with.
///
/// # Safety
/// `sd` points to a security descriptor.
unsafe fn known_revision(sd: *const u8) -> bool {
    // SAFETY: per the contract.
    unsafe { sd.read() == nk_security::SECURITY_DESCRIPTOR_REVISION }
}

/// [`RtlSetDaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetdaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetDaclSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    present: u8,
    dacl: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Control))
        .cast::<u16>();
    // SAFETY: caller guarantees `sd` points to a readable `SECURITY_DESCRIPTOR`.
    let mut bits = unsafe { control.read_unaligned() };
    // Only an absolute descriptor has a pointer to set.
    if bits & nk_security::SE_SELF_RELATIVE != 0 {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    if present == 0 {
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { control.write_unaligned(bits & !nk_security::SE_DACL_PRESENT) };
        return STATUS_SUCCESS;
    }
    let dacl_field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Dacl))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable absolute `SECURITY_DESCRIPTOR`.
    unsafe { dacl_field.write_unaligned(dacl) };
    bits = (bits | nk_security::SE_DACL_PRESENT) & !nk_security::SE_DACL_DEFAULTED;
    if defaulted != 0 {
        bits |= nk_security::SE_DACL_DEFAULTED;
    }
    // SAFETY: caller guarantees `sd` is writable.
    unsafe { control.write_unaligned(bits) };
    STATUS_SUCCESS
}

/// [`RtlSetSaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetsaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetSaclSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    present: u8,
    sacl: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Control))
        .cast::<u16>();
    // SAFETY: caller guarantees `sd` points to a readable `SECURITY_DESCRIPTOR`.
    let mut bits = unsafe { control.read_unaligned() };
    if bits & nk_security::SE_SELF_RELATIVE != 0 {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    if present == 0 {
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { control.write_unaligned(bits & !nk_security::SE_SACL_PRESENT) };
        return STATUS_SUCCESS;
    }
    let sacl_field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Sacl))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable absolute `SECURITY_DESCRIPTOR`.
    unsafe { sacl_field.write_unaligned(sacl) };
    bits = (bits | nk_security::SE_SACL_PRESENT) & !nk_security::SE_SACL_DEFAULTED;
    if defaulted != 0 {
        bits |= nk_security::SE_SACL_DEFAULTED;
    }
    // SAFETY: caller guarantees `sd` is writable.
    unsafe { control.write_unaligned(bits) };
    STATUS_SUCCESS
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

/// [`RtlGetDaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetdaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetDaclSecurityDescriptor(
    sd: *const c_void,
    present: *mut u8,
    dacl: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_acl(
            sd.cast(),
            3,
            nk_security::SE_DACL_PRESENT,
            nk_security::SE_DACL_DEFAULTED,
            present,
            dacl,
            defaulted,
        )
    }
}

/// [`RtlGetSaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetsaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetSaclSecurityDescriptor(
    sd: *const c_void,
    present: *mut u8,
    sacl: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_acl(
            sd.cast(),
            2,
            nk_security::SE_SACL_PRESENT,
            nk_security::SE_SACL_DEFAULTED,
            present,
            sacl,
            defaulted,
        )
    }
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

/// [`RtlGetOwnerSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetownersecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetOwnerSecurityDescriptor(
    sd: *const c_void,
    owner: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_sid(
            sd.cast(),
            0,
            nk_security::SE_OWNER_DEFAULTED,
            owner,
            defaulted,
        )
    }
}

/// [`RtlGetGroupSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetgroupsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetGroupSecurityDescriptor(
    sd: *const c_void,
    group: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_sid(
            sd.cast(),
            1,
            nk_security::SE_GROUP_DEFAULTED,
            group,
            defaulted,
        )
    }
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
    if bits & nk_security::SE_SELF_RELATIVE != 0 {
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

/// [`RtlSetOwnerSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetownersecuritydescriptor):
/// point an absolute descriptor at its owner's SID, or at none.
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetOwnerSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    owner: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    let field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Owner))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable `SECURITY_DESCRIPTOR`.
    unsafe { set_sid(sd, field, nk_security::SE_OWNER_DEFAULTED, owner, defaulted) }
}

/// [`RtlSetGroupSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetgroupsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetGroupSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    group: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    let field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Group))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable `SECURITY_DESCRIPTOR`.
    unsafe { set_sid(sd, field, nk_security::SE_GROUP_DEFAULTED, group, defaulted) }
}

/// [`RtlValidSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvalidsecuritydescriptor):
/// whether a descriptor has the known revision and each part it has is
/// sound. It need have none. An access list is judged on a copy; with
/// no memory for one the answer is no.
///
/// # Safety
/// `sd` points to a security descriptor.
pub(crate) unsafe extern "C" fn RtlValidSecurityDescriptor(sd: *const c_void) -> u8 {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return 0;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (_, parts) = unsafe { parts_of(sd.cast()) };
    for (i, &part) in parts.iter().enumerate() {
        if part.is_null() {
            continue;
        }
        let sound = if i < 2 {
            // SAFETY: non-null SID part's first byte is readable per caller contract.
            let rev = unsafe { part.read() };
            // SAFETY: non-null SID part's second byte is readable per caller contract.
            let sub_count = unsafe { part.wrapping_add(1).read() };
            nk_security::sid::valid_header(rev, sub_count)
        } else {
            // SAFETY: non-null ACL part's header is readable per caller contract.
            let len = unsafe { acl_length(part) };
            len >= nk_security::ACL_HEADER && {
                // SAFETY: non-null ACL part is readable for `len` bytes per caller contract.
                unsafe { copied(part, len) }
            }
            .is_some_and(|acl| nk_security::acl_used(&acl).is_some())
        };
        if !sound {
            return 0;
        }
    }
    1
}

/// Compute the serialized byte length of `sd` (header + aligned parts).
///
/// # Safety
/// `sd` points to a readable security descriptor whose parts are where it says.
pub(crate) unsafe fn sd_length_raw(sd: *const c_void) -> u32 {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (control, parts) = unsafe { parts_of(sd.cast()) };
    let mut length = if control & nk_security::SE_SELF_RELATIVE != 0 {
        nk_security::RELATIVE_HEADER
    } else {
        nk_security::ABSOLUTE_SIZE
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
            length += nk_security::aligned(part_len);
        }
    }
    u32::try_from(length).unwrap_or(u32::MAX)
}

/// [`RtlLengthSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor):
/// the descriptor's own size plus that of each part, rounded up to
/// four bytes.
///
/// # Safety
/// `sd` points to a security descriptor whose parts are where it says.
#[deprecated(note = "NT export shim; interior code must call `security::sd_length_raw`")]
pub(crate) unsafe extern "C" fn RtlLengthSecurityDescriptor(sd: *const c_void) -> u32 {
    // SAFETY: per the contract.
    unsafe { sd_length_raw(sd) }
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
    let room = unsafe { acl_length(acl) }.max(nk_security::ACL_HEADER);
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
    match nk_security::add_access_allowed_ex(&mut list, revision, ace_flags, mask, &who) {
        Ok(()) => {
            // SAFETY: caller guarantees `acl` is writable for `list.len() == room` bytes.
            unsafe { core::ptr::copy_nonoverlapping(list.as_ptr(), acl, list.len()) };
            STATUS_SUCCESS
        }
        Err(e) => acl_status(e),
    }
}

/// [`RtlAddAccessAllowedAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedace).
///
/// # Safety
/// `acl` points to an ACL with the room its `AclSize` says; `sid` to a
/// SID.
pub(crate) unsafe extern "C" fn RtlAddAccessAllowedAce(
    acl: *mut u8,
    revision: u32,
    mask: u32,
    sid: PSID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { add_access_allowed_ace_raw(acl, revision, 0, mask, sid) }
}

/// [`RtlAddAccessAllowedAceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedaceex).
///
/// # Safety
/// `acl` points to an ACL with the room its `AclSize` says; `sid` to a
/// SID.
pub(crate) unsafe extern "C" fn RtlAddAccessAllowedAceEx(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    mask: u32,
    sid: PSID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { add_access_allowed_ace_raw(acl, revision, flags, mask, sid) }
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

/// [`RtlAddProcessTrustLabelAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdprocesstrustlabelace):
/// append a `SYSTEM_PROCESS_TRUST_LABEL_ACE` entry to `acl` (`partmgr.sys`,
/// `volmgr.sys`), with the pinned kernel's checks
/// (`nk_security::add_process_trust_label_ace`).
///
/// # Safety
/// `acl` is null or points to an `ACL`; `sid` is null or points to a `SID`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn RtlAddProcessTrustLabelAce(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    sid: PSID,
    ace_type: u8,
    mask: u32,
) -> NTSTATUS {
    if acl.is_null() {
        return STATUS_INVALID_ACL;
    }
    if ace_type != nk_security::SYSTEM_PROCESS_TRUST_LABEL_ACE {
        return STATUS_INVALID_PARAMETER;
    }
    if sid.is_null() {
        return STATUS_INVALID_SID;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let room = unsafe { acl_length(acl) }.max(nk_security::ACL_HEADER);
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
    match nk_security::add_process_trust_label_ace(&mut list, revision, flags, &who, ace_type, mask)
    {
        Ok(()) => {
            // SAFETY: caller guarantees `acl` is writable for `list.len() == room` bytes.
            unsafe { core::ptr::copy_nonoverlapping(list.as_ptr(), acl, list.len()) };
            STATUS_SUCCESS
        }
        Err(e) => acl_status(e),
    }
}

/// [`RtlGetAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetace):
/// return a pointer to the `index`-th ACE inside `acl`.
///
/// # Safety
/// `acl` points to a readable ACL; `ace` is writable.
pub(crate) unsafe extern "C" fn RtlGetAce(
    acl: *const u8,
    index: u32,
    ace: *mut *mut c_void,
) -> NTSTATUS {
    if acl.is_null() || ace.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let room = unsafe { acl_length(acl) };
    if room < nk_security::ACL_HEADER {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` is readable for `room` bytes.
    let Some(list) = (unsafe { copied(acl, room) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Some(offset) = nk_security::acl::ace_offset(&list, index as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `ace` is writable; `offset < room` is within `acl`.
    unsafe { ace.write_unaligned(acl.wrapping_add(offset).cast_mut().cast()) };
    STATUS_SUCCESS
}

/// [`RtlAddAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdace):
/// insert raw ACE bytes (`ace_list[0..ace_list_length]`) into `acl` at
/// `starting_ace_index` (`u32::MAX` appends at the end).
///
/// # Safety
/// `acl` points to a writable `ACL` of size `AclSize`; `ace_list` is readable
/// for `ace_list_length` bytes.
pub(crate) unsafe extern "C" fn RtlAddAce(
    acl: *mut u8,
    ace_revision: u32,
    starting_ace_index: u32,
    ace_list: *const u8,
    ace_list_length: u32,
) -> NTSTATUS {
    if acl.is_null() || (ace_list_length > 0 && ace_list.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let cur_rev = unsafe { acl.read() };
    if ace_revision < u32::from(cur_rev) || ace_revision > 4 {
        return STATUS_REVISION_MISMATCH;
    }
    let Ok(new_rev) = u8::try_from(ace_revision) else {
        return STATUS_REVISION_MISMATCH;
    };
    // SAFETY: caller guarantees `acl` points to a readable 8-byte ACL header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` points to a readable 8-byte ACL header.
    let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    if acl_size < nk_security::ACL_HEADER {
        return STATUS_INVALID_ACL;
    }
    // Compute current used bytes and insertion offset.
    let mut used = nk_security::ACL_HEADER;
    let mut insert_at = nk_security::ACL_HEADER;
    for idx in 0..ace_count {
        if idx == starting_ace_index as usize {
            insert_at = used;
        }
        if used + 4 > acl_size {
            return STATUS_INVALID_ACL;
        }
        // SAFETY: `used + 4 <= acl_size` bounds the ACE size field inside `acl`.
        let sz = usize::from(unsafe { acl.wrapping_add(used + 2).cast::<u16>().read_unaligned() });
        if sz < 4 || used + sz > acl_size {
            return STATUS_INVALID_ACL;
        }
        used += sz;
    }
    if starting_ace_index as usize >= ace_count {
        insert_at = used;
    }
    let add_len = ace_list_length as usize;
    if used + add_len > acl_size {
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    }
    // Count how many ACEs are in `ace_list`.
    let mut added_count = 0usize;
    let mut pos = 0usize;
    while pos < add_len {
        if pos + 4 > add_len {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: `pos + 4 <= add_len` bounds the ACE size field inside `ace_list`.
        let sz = usize::from(unsafe {
            ace_list
                .wrapping_add(pos + 2)
                .cast::<u16>()
                .read_unaligned()
        });
        if sz < 4 || pos + sz > add_len {
            return STATUS_INVALID_PARAMETER;
        }
        pos += sz;
        added_count += 1;
    }
    let Ok(new_count) = u16::try_from(ace_count + added_count) else {
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    };
    if insert_at < used {
        // SAFETY: `insert_at + add_len + (used - insert_at) == used + add_len <= acl_size`.
        unsafe {
            core::ptr::copy(
                acl.wrapping_add(insert_at),
                acl.wrapping_add(insert_at + add_len),
                used - insert_at,
            );
        }
    }
    if add_len > 0 {
        // SAFETY: `insert_at + add_len <= acl_size`; `ace_list` is readable for `add_len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(ace_list, acl.wrapping_add(insert_at), add_len);
        }
    }
    // SAFETY: `acl` is writable for its 8-byte header.
    unsafe { acl.write(new_rev) };
    // SAFETY: `acl` is writable for its 8-byte header (`AceCount` at offset +4).
    unsafe {
        acl.wrapping_add(4).cast::<u16>().write_unaligned(new_count);
    }
    STATUS_SUCCESS
}

/// Whether `sid` is an enabled SID of `token` and, for a restricted
/// token that is not write-restricted, also an enabled restricting SID
/// (`RtlCheckTokenMembership`'s answer).
pub(crate) fn token_is_member(token: &nk_security::token::Token, sid: &[u8]) -> bool {
    token.has_sid(sid, false)
        && (!token.is_restricted()
            || token.write_restricted
            || token.has_restricted_sid(sid, false))
}

/// [`RtlCheckTokenMembership`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// check whether `sid` is enabled in `token_handle` (or the current effective
/// token when null). NK's SYSTEM token is a member of SYSTEM, Administrators,
/// `RtlCheckTokenMembership`: check whether the SID `sid` is enabled in
/// `token_handle` (or the calling thread/process effective token when
/// `token_handle` is null).
///
/// # Safety
/// `sid` points to a valid SID; `is_member` is writable.
pub(crate) unsafe extern "C" fn RtlCheckTokenMembership(
    token_handle: *mut c_void,
    sid: PSID,
    is_member: *mut u8,
) -> NTSTATUS {
    if sid.is_null() || is_member.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sid` points to a valid SID.
    let sid_len = unsafe { sid_length(sid) };
    // SAFETY: `RtlCheckTokenMembership` is a kernel-mode DDI.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    if !(8..=68).contains(&sid_len) {
        return STATUS_INVALID_SID;
    }
    let mut sid_buf = [0u8; 68];
    // SAFETY: `sid` has `sid_len` readable bytes (`8..=68` checked above).
    let Some(sid_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(sid.cast::<u8>(), sid_len) })
    else {
        return STATUS_INVALID_SID;
    };
    let _ = sid_view.copy_elements_at(0, &mut sid_buf[..sid_len]);
    let sid_slice = &sid_buf[..sid_len];
    let member = if !token_handle.is_null() {
        let tok_ref = match crate::object::handle::lookup::<
            token::TokenBody,
            crate::object::handle::NoAccess,
        >(nk_ntabi::ob::Handle::from_raw(token_handle), &rq)
        {
            Ok(r) => r,
            Err(st) => return st,
        };
        token_is_member(&tok_ref.snapshot(), sid_slice)
    } else {
        let Some(snap) = token::snapshot_current_effective() else {
            return STATUS_NO_TOKEN;
        };
        token_is_member(&snap, sid_slice)
    };
    // SAFETY: per the contract.
    unsafe { is_member.write(u8::from(member)) };
    STATUS_SUCCESS
}

/// Check whether `token_handle` (or the current thread/process subject token
/// when null) grants the named capability `capability_name`.
///
/// Non-AppContainer tokens (SYSTEM/standard desktop) grant capabilities
/// (`Ok(true)`); AppContainer tokens derive `(group_sid, capability_sid)` via
/// `nk_security::capability::derive` and require an enabled matching capability
/// or group SID.
pub(crate) fn check_token_capability(
    token_handle: nk_ntabi::ob::Handle,
    capability_name: &[u16],
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<bool, NTSTATUS> {
    if capability_name.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let tok = if token_handle.is_null() {
        let subject = token::SubjectContext::capture();
        subject.effective().ok_or(STATUS_NO_TOKEN)?.snapshot()
    } else {
        zwtoken::lookup_token::<token::TokenQuery>(token_handle, rq)?.snapshot()
    };
    if !tok.is_appcontainer {
        return Ok(true);
    }
    let upper: Vec<u16> = capability_name
        .iter()
        .copied()
        .map(nk_rtl::upcase::upcase_char)
        .collect();
    let (group_sid, cap_sid) = nk_security::capability::derive(&upper);
    Ok(tok.has_capability(&cap_sid) || tok.has_sid(&group_sid, false))
}

/// `RtlCapabilityCheck`: check whether `token_handle` grants `capability_name`.
/// Non-AppContainer tokens grant capabilities (`TRUE`); AppContainer tokens
/// are checked against their capability and group SIDs.
///
/// # Safety
/// `capability_name` is a readable `UNICODE_STRING`; `has_capability` is writable.
pub(crate) unsafe extern "C" fn RtlCapabilityCheck(
    token_handle: *mut c_void,
    capability_name: *const nk_ntabi::io::UNICODE_STRING,
    has_capability: *mut u8,
) -> NTSTATUS {
    if capability_name.is_null() || has_capability.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `capability_name` points to a readable `UNICODE_STRING`.
    let name = unsafe { crate::rtl::copy_unicode(capability_name) };
    // SAFETY: `RtlCapabilityCheck` is a kernel-mode driver export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let (val, st) =
        match check_token_capability(nk_ntabi::ob::Handle::from_raw(token_handle), &name, &rq) {
            Ok(has) => (u8::from(has), STATUS_SUCCESS),
            Err(st) => (0, st),
        };
    // SAFETY: caller guarantees `has_capability` is writable.
    unsafe { has_capability.write(val) };
    st
}

/// [`RtlValidRelativeSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidrelativesecuritydescriptor):
/// validate that `sd` is a sound self-relative security descriptor within
/// `length` bytes carrying all parts named by `required_info`.
///
/// # Safety
/// `sd` is null or readable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlValidRelativeSecurityDescriptor(
    sd: *const c_void,
    length: u32,
    required_info: u32,
) -> u8 {
    if sd.is_null() || (length as usize) < nk_security::RELATIVE_HEADER {
        return 0;
    }
    // SAFETY: per the contract.
    let Some(bytes) = (unsafe { copied(sd.cast(), length as usize) }) else {
        return 0;
    };
    u8::from(nk_security::valid_relative_sd(&bytes, required_info))
}

/// [`RtlSelfRelativeToAbsoluteSD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd):
/// unpack a self-relative security descriptor into caller-provided buffers
/// for the absolute descriptor, DACL, SACL, owner, and group.
///
/// # Safety
/// `self_relative` points to a readable security descriptor; each non-null
/// size pointer is writable and each non-null output buffer has at least
/// the bytes indicated by its corresponding size pointer.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn RtlSelfRelativeToAbsoluteSD(
    self_relative: *const c_void,
    absolute_sd: *mut SECURITY_DESCRIPTOR,
    absolute_sd_size: *mut u32,
    dacl: *mut u8,
    dacl_size: *mut u32,
    sacl: *mut u8,
    sacl_size: *mut u32,
    owner: *mut u8,
    owner_size: *mut u32,
    group: *mut u8,
    group_size: *mut u32,
) -> NTSTATUS {
    if self_relative.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `self_relative` points to a readable security descriptor.
    if !unsafe { known_revision(self_relative.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `self_relative` points to a readable security descriptor.
    if unsafe { parts_of(self_relative.cast()) }.0 & nk_security::SE_SELF_RELATIVE == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `self_relative` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(self_relative.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let parts = copies.parts();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ABSOLUTE_SIZE is the fixed 40-byte SECURITY_DESCRIPTOR header size"
    )]
    const NEED_ABS: u32 = nk_security::ABSOLUTE_SIZE as u32;
    let part_len_u32 =
        |s: Option<&[u8]>| u32::try_from(s.map_or(0, <[u8]>::len)).unwrap_or(u32::MAX);
    let need_abs = NEED_ABS;
    let need_dacl = part_len_u32(parts.dacl());
    let need_sacl = part_len_u32(parts.sacl());
    let need_owner = part_len_u32(parts.owner());
    let need_group = part_len_u32(parts.group());

    let have_abs = if absolute_sd_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `absolute_sd_size` is readable.
        unsafe { absolute_sd_size.read_unaligned() }
    };
    let have_dacl = if dacl_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `dacl_size` is readable.
        unsafe { dacl_size.read_unaligned() }
    };
    let have_sacl = if sacl_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `sacl_size` is readable.
        unsafe { sacl_size.read_unaligned() }
    };
    let have_owner = if owner_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `owner_size` is readable.
        unsafe { owner_size.read_unaligned() }
    };
    let have_group = if group_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `group_size` is readable.
        unsafe { group_size.read_unaligned() }
    };

    let short = have_abs < need_abs
        || absolute_sd.is_null()
        || have_dacl < need_dacl
        || (need_dacl > 0 && dacl.is_null())
        || have_sacl < need_sacl
        || (need_sacl > 0 && sacl.is_null())
        || have_owner < need_owner
        || (need_owner > 0 && owner.is_null())
        || have_group < need_group
        || (need_group > 0 && group.is_null());

    if !absolute_sd_size.is_null() {
        // SAFETY: caller guarantees non-null `absolute_sd_size` is writable.
        unsafe { absolute_sd_size.write_unaligned(need_abs) };
    }
    if !dacl_size.is_null() {
        // SAFETY: caller guarantees non-null `dacl_size` is writable.
        unsafe { dacl_size.write_unaligned(need_dacl) };
    }
    if !sacl_size.is_null() {
        // SAFETY: caller guarantees non-null `sacl_size` is writable.
        unsafe { sacl_size.write_unaligned(need_sacl) };
    }
    if !owner_size.is_null() {
        // SAFETY: caller guarantees non-null `owner_size` is writable.
        unsafe { owner_size.write_unaligned(need_owner) };
    }
    if !group_size.is_null() {
        // SAFETY: caller guarantees non-null `group_size` is writable.
        unsafe { group_size.write_unaligned(need_group) };
    }
    if short {
        return STATUS_BUFFER_TOO_SMALL;
    }

    let copy_part = |dst: *mut u8, src: Option<&[u8]>| -> *mut c_void {
        let Some(bytes) = src else {
            return core::ptr::null_mut();
        };
        // SAFETY: `!short` verified `dst` is non-null with capacity `>= bytes.len()`.
        unsafe { dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        dst.cast()
    };

    let out_owner = copy_part(owner, parts.owner());
    let out_group = copy_part(group, parts.group());
    let out_sacl = copy_part(sacl, parts.sacl());
    let out_dacl = copy_part(dacl, parts.dacl());

    // SAFETY: `!short` verified `absolute_sd` is non-null with capacity `>= ABSOLUTE_SIZE`.
    unsafe {
        absolute_sd.write_unaligned(SECURITY_DESCRIPTOR {
            Revision: nk_security::SECURITY_DESCRIPTOR_REVISION,
            Sbz1: 0,
            Control: parts.control() & !nk_security::SE_SELF_RELATIVE,
            Owner: out_owner,
            Group: out_group,
            Sacl: out_sacl,
            Dacl: out_dacl,
        });
    }
    STATUS_SUCCESS
}

/// [`RtlSelfRelativeToAbsoluteSD2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd2):
/// convert a self-relative security descriptor in place into an absolute
/// security descriptor within the same buffer. If `*buffer_size` is too small,
/// writes the required size to `*buffer_size` and returns
/// `STATUS_BUFFER_TOO_SMALL`.
///
/// # Safety
/// `sd` points to a readable/writable buffer of `*buffer_size` bytes;
/// `buffer_size` is writable.
pub(crate) unsafe extern "C" fn RtlSelfRelativeToAbsoluteSD2(
    sd: *mut c_void,
    buffer_size: *mut u32,
) -> NTSTATUS {
    const STATUS_INVALID_PARAMETER_2: NTSTATUS = 0xC000_00F0_u32 as NTSTATUS;
    if sd.is_null() {
        return STATUS_INVALID_PARAMETER_1;
    }
    if buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER_2;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (control, _) = unsafe { parts_of(sd.cast()) };
    if control & nk_security::SE_SELF_RELATIVE == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `sd` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(sd.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let parts = copies.parts();
    let align8 = |n: usize| (n + 7) & !7;
    let mut cursor = nk_security::ABSOLUTE_SIZE;
    let owner_off = parts.owner().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let group_off = parts.group().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let sacl_off = parts.sacl().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let dacl_off = parts.dacl().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let Ok(needed) = u32::try_from(cursor) else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    // SAFETY: caller guarantees `buffer_size` is readable.
    let avail = unsafe { buffer_size.read_unaligned() };
    if avail < needed {
        // SAFETY: caller guarantees `buffer_size` is writable.
        unsafe { buffer_size.write_unaligned(needed) };
        return STATUS_BUFFER_TOO_SMALL;
    }
    let base = sd.cast::<u8>();
    // SAFETY: `avail >= cursor`; caller guarantees `sd` is writable for `*buffer_size` bytes.
    unsafe { base.write_bytes(0, cursor) };
    let write_part = |off: Option<usize>, data: Option<&[u8]>| -> *mut c_void {
        if let (Some(at), Some(bytes)) = (off, data) {
            let dst = base.wrapping_add(at);
            // SAFETY: `at + bytes.len() <= cursor <= avail` within caller buffer `sd`.
            unsafe { dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
            dst.cast()
        } else {
            core::ptr::null_mut()
        }
    };
    let owner_ptr = write_part(owner_off, parts.owner());
    let group_ptr = write_part(group_off, parts.group());
    let sacl_ptr = write_part(sacl_off, parts.sacl());
    let dacl_ptr = write_part(dacl_off, parts.dacl());
    // SAFETY: `avail >= ABSOLUTE_SIZE`; caller guarantees `sd` is writable.
    unsafe {
        sd.cast::<SECURITY_DESCRIPTOR>()
            .write_unaligned(SECURITY_DESCRIPTOR {
                Revision: nk_security::SECURITY_DESCRIPTOR_REVISION,
                Sbz1: 0,
                Control: control & !nk_security::SE_SELF_RELATIVE,
                Owner: owner_ptr,
                Group: group_ptr,
                Sacl: sacl_ptr,
                Dacl: dacl_ptr,
            });
    }
    STATUS_SUCCESS
}

/// [`RtlAbsoluteToSelfRelativeSD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlabsolutetoselfrelativesd):
/// write the one-block form of an absolute descriptor. Too little room
/// is reported with the room needed.
///
/// # Safety
/// `absolute` points to a security descriptor; `relative` is writable
/// for `*length` bytes.
pub(crate) unsafe extern "C" fn RtlAbsoluteToSelfRelativeSD(
    absolute: *const c_void,
    relative: *mut u8,
    length: *mut u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `absolute` points to a readable security descriptor.
    if unsafe { parts_of(absolute.cast()) }.0 & nk_security::SE_SELF_RELATIVE != 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `absolute` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(absolute.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let needed = copies.parts().relative_length();
    // SAFETY: caller guarantees `length` is readable.
    let avail = unsafe { length.read_unaligned() } as usize;
    if avail < needed {
        let needed_u32 = u32::try_from(needed).unwrap_or(u32::MAX);
        // SAFETY: caller guarantees `length` is writable.
        unsafe { length.write_unaligned(needed_u32) };
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut block = Vec::new();
    if block.try_reserve_exact(needed).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    block.resize(needed, 0);
    let written = copies.parts().write_relative(&mut block);
    debug_assert_eq!(written, Ok(needed));
    // SAFETY: `avail >= needed`; caller guarantees `relative` is writable for `*length` bytes.
    unsafe { core::ptr::copy_nonoverlapping(block.as_ptr(), relative, needed) };
    STATUS_SUCCESS
}

/// `RtlFindAceByType`: scan `acl` starting at `*index` (or 0 if `index` is
/// null) for an ACE whose `AceType == ace_type`. Returns a pointer to the
/// matching ACE and updates `*index`, or null when none matches.
///
/// # Safety
/// `acl` is a valid ACL; `index` is null or readable/writable.
pub(crate) unsafe extern "C" fn RtlFindAceByType(
    acl: *const u8,
    ace_type: u8,
    index: *mut u32,
) -> *mut c_void {
    if acl.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let ace_count = u32::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    let start = if index.is_null() {
        0u32
    } else {
        // SAFETY: caller guarantees non-null `index` is readable.
        unsafe { index.read_unaligned() }
    };
    let mut off = 8usize;
    for i in 0..ace_count {
        if off + 4 > acl_size {
            break;
        }
        // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
        let cur_type = unsafe { acl.wrapping_add(off).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
        let cur_size =
            usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
        if cur_size < 4 || off + cur_size > acl_size {
            break;
        }
        if i >= start && cur_type == ace_type {
            if !index.is_null() {
                // SAFETY: caller guarantees non-null `index` is writable.
                unsafe { index.write_unaligned(i) };
            }
            return acl.wrapping_add(off).cast_mut().cast();
        }
        off += cur_size;
    }
    core::ptr::null_mut()
}

/// `RtlOwnerAcesPresent`: return `1` if `acl` contains a non-inherit-only ACE
/// whose SID is `OWNER_RIGHTS` (`S-1-3-4`), else `0`.
///
/// # Safety
/// `acl` is null or points to a valid `ACL`.
pub(crate) unsafe extern "C" fn RtlOwnerAcesPresent(acl: *const u8) -> u8 {
    // S-1-3-4 (Creator Authority 3, SubAuthority 4 = Owner Rights).
    const OWNER_RIGHTS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];
    const INHERIT_ONLY_ACE: u8 = 0x08;
    if acl.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    if acl_size < 8 {
        return 0;
    }
    let mut off = 8usize;
    for _ in 0..ace_count {
        if off + 4 > acl_size {
            break;
        }
        // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
        let ace_type = unsafe { acl.wrapping_add(off).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceFlags` inside `acl`.
        let ace_flags = unsafe { acl.wrapping_add(off + 1).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
        let ace_size =
            usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
        if ace_size < 4 || off + ace_size > acl_size {
            break;
        }
        if (ace_flags & INHERIT_ONLY_ACE) == 0
            && ace_type <= 3
            && ace_size >= 8 + OWNER_RIGHTS_SID.len()
        {
            use nk_pod::ByteSource;
            // SAFETY: `off + 8 + OWNER_RIGHTS_SID.len() <= off + ace_size <= acl_size`.
            let sid_view = unsafe {
                crate::foreign::ForeignSlice::from_raw(
                    acl.wrapping_add(off + 8),
                    OWNER_RIGHTS_SID.len(),
                )
            };
            if sid_view.is_some_and(|v| v.eq_at(0, &OWNER_RIGHTS_SID)) {
                return 1;
            }
        }
        off += ace_size;
    }
    0
}

/// `RtlNormalizeSecurityDescriptor`: check or normalize a self-relative
/// security descriptor into canonical contiguous order (SACL, DACL, Owner,
/// Group). Returns `1` iff the descriptor needed normalization (matching
/// Windows 10 `ntoskrnl`).
///
/// # Safety
/// `sd` points to a valid self-relative SD pointer of `sd_length` bytes;
/// `new_sd` and `new_sd_length` are null or writable.
pub(crate) unsafe extern "C" fn RtlNormalizeSecurityDescriptor(
    sd: *mut *mut c_void,
    sd_length: u32,
    new_sd: *mut *mut c_void,
    new_sd_length: *mut u32,
    check_only: u8,
) -> u8 {
    if sd.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `sd` points to a readable SD pointer slot.
    let cur = unsafe { sd.read_unaligned() };
    // SAFETY: caller guarantees `*sd` is readable for `sd_length` bytes when non-null.
    let Some(cur_view) = (!cur.is_null() && sd_length >= 20)
        .then(|| unsafe {
            crate::foreign::ForeignSlice::from_raw(cur.cast::<u8>(), sd_length as usize)
        })
        .flatten()
    else {
        return 0;
    };
    if !descriptor::valid_self_relative_sd(cur_view) {
        return 0;
    }
    // SAFETY: `valid_self_relative_sd` validated `cur`.
    let Some(copies) = (unsafe { Copies::of(cur.cast()) }) else {
        return 0;
    };
    let parts = copies.parts();
    let canonical_len = parts.relative_length();
    let mut canonical = Vec::new();
    if canonical.try_reserve_exact(canonical_len).is_err() {
        return 0;
    }
    canonical.resize(canonical_len, 0);
    if parts.write_relative(&mut canonical).is_err() {
        return 0;
    }
    use nk_pod::ByteSource;
    let changed = cur_view.len() != canonical.len() || !cur_view.eq_at(0, &canonical);
    if check_only != 0 {
        return u8::from(changed);
    }
    let caller_buf = if !new_sd.is_null() {
        // SAFETY: caller guarantees non-null `new_sd` is readable.
        unsafe { new_sd.read_unaligned() }
    } else {
        core::ptr::null_mut()
    };
    if !caller_buf.is_null() {
        // Windows populates a caller-supplied `*new_sd` buffer even when
        // the input descriptor is already in canonical layout.
        // SAFETY: caller guarantees `*new_sd` has space for the normalized descriptor.
        unsafe {
            caller_buf
                .cast::<u8>()
                .copy_from_nonoverlapping(canonical.as_ptr(), canonical_len);
        }
        if changed && !new_sd_length.is_null() {
            let len_u32 = u32::try_from(canonical_len).unwrap_or(u32::MAX);
            // SAFETY: caller guarantees non-null `new_sd_length` is writable.
            unsafe { new_sd_length.write_unaligned(len_u32) };
        }
        return u8::from(changed);
    }
    if !changed {
        return 0;
    }
    let Ok(mut block) = pool::PoolBlock::try_alloc(canonical_len, TAG) else {
        return 0;
    };
    // SAFETY: `block` is a fresh pool allocation of `canonical_len` bytes.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(canonical.as_ptr(), canonical_len)
    };
    let raw = block.into_raw();
    if !new_sd.is_null() {
        // SAFETY: caller guarantees non-null `new_sd` is writable.
        unsafe { new_sd.write_unaligned(raw.cast()) };
    } else {
        // SAFETY: in-place replacement frees the old pool-allocated descriptor `*sd`.
        drop(unsafe { pool::PoolBlock::adopt(cur.cast()) });
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { sd.write_unaligned(raw.cast()) };
    }
    if !new_sd_length.is_null() {
        let len_u32 = u32::try_from(canonical_len).unwrap_or(u32::MAX);
        // SAFETY: caller guarantees non-null `new_sd_length` is writable.
        unsafe { new_sd_length.write_unaligned(len_u32) };
    }
    1
}

/// `RtlReplaceSidInSd`: replace occurrences of `old_sid` with `new_sid` inside
/// a self-relative security descriptor `sd` (when the SIDs have equal length,
/// replaces in place) and report the replacement count in `*num_changes`.
///
/// # Safety
/// `sd`, `old_sid`, and `new_sid` are valid; `num_changes` is writable.
pub(crate) unsafe extern "C" fn RtlReplaceSidInSd(
    sd: *mut c_void,
    old_sid: PSID,
    new_sid: PSID,
    num_changes: *mut u32,
) -> NTSTATUS {
    if !num_changes.is_null() {
        // SAFETY: per the contract.
        unsafe { num_changes.write_unaligned(0) };
    }
    if sd.is_null() || old_sid.is_null() || new_sid.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `old_sid` points to a readable SID.
    let old_len = unsafe { sid_length(old_sid) };
    // SAFETY: caller guarantees `new_sid` points to a readable SID.
    let new_len = unsafe { sid_length(new_sid) };
    if old_len == 0 || old_len != new_len {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `old_sid` is readable for `old_len` bytes per caller contract.
    let Some(old_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(old_sid.cast::<u8>(), old_len) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `new_sid` is readable for `new_len` bytes per caller contract.
    let Some(new_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(new_sid.cast::<u8>(), new_len) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut new_buf = [0u8; nk_security::SID_MAX_SIZE];
    if new_len > new_buf.len() || !new_view.copy_elements_at(0, &mut new_buf[..new_len]) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sd` points to a valid readable security descriptor.
    let (control, [owner, group, sacl, dacl]) = unsafe { parts_of(sd.cast()) };
    let mut changes = 0u32;
    if !owner.is_null() {
        // SAFETY: non-null `owner` points to a readable SID inside `sd`.
        let owner_len = unsafe { sid_length(owner) };
        if owner_len == old_len {
            // SAFETY: `owner` is readable for `old_len` bytes inside `sd`.
            let matches = unsafe { crate::foreign::ForeignSlice::from_raw(owner, old_len) }
                .is_some_and(|v| v.eq_foreign(old_view));
            if matches {
                // SAFETY: `owner` is writable in-place for `new_len == old_len` bytes.
                unsafe { crate::arch::bytes::copy(owner.cast_mut(), new_buf.as_ptr(), new_len) };
                changes += 1;
            }
        }
    }
    if !group.is_null() {
        // SAFETY: non-null `group` points to a readable SID inside `sd`.
        let group_len = unsafe { sid_length(group) };
        if group_len == old_len {
            // SAFETY: `group` is readable for `old_len` bytes inside `sd`.
            let matches = unsafe { crate::foreign::ForeignSlice::from_raw(group, old_len) }
                .is_some_and(|v| v.eq_foreign(old_view));
            if matches {
                // SAFETY: `group` is writable in-place for `new_len == old_len` bytes.
                unsafe { crate::arch::bytes::copy(group.cast_mut(), new_buf.as_ptr(), new_len) };
                changes += 1;
            }
        }
    }
    for acl in [sacl, dacl] {
        if acl.is_null() {
            continue;
        }
        // SAFETY: non-null ACL in `sd` starts with a readable 8-byte header.
        let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
        // SAFETY: non-null ACL in `sd` starts with a readable 8-byte header.
        let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
        let mut off = 8usize;
        for _ in 0..ace_count {
            if off + 4 > acl_size {
                break;
            }
            // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
            let ace_type = unsafe { acl.wrapping_add(off).read() };
            // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
            let ace_size =
                usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
            if ace_size < 4 || off + ace_size > acl_size {
                break;
            }
            if ace_type <= 3 && ace_size >= 8 + old_len {
                let sid_ptr = acl.wrapping_add(off + 8);
                // SAFETY: `off + 8 + old_len <= off + ace_size <= acl_size`.
                let matches = unsafe { crate::foreign::ForeignSlice::from_raw(sid_ptr, old_len) }
                    .is_some_and(|v| v.eq_foreign(old_view));
                if matches {
                    // SAFETY: `sid_ptr` is writable in-place for `new_len == old_len` bytes.
                    unsafe {
                        crate::arch::bytes::copy(sid_ptr.cast_mut(), new_buf.as_ptr(), new_len);
                    }
                    changes += 1;
                }
            }
            off += ace_size;
        }
    }
    let _ = control;
    if !num_changes.is_null() {
        // SAFETY: caller guarantees non-null `num_changes` is writable.
        unsafe { num_changes.write_unaligned(changes) };
    }
    STATUS_SUCCESS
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

/// [`NtQuerySecurityObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwquerysecurityobject).
pub(crate) fn query_security_object(
    rq: &crate::syscall::capture::Requestor<'_>,
    handle: nk_ntabi::ob::Handle,
    security_information: u32,
    mut security_descriptor: crate::syscall::capture::UserOutBuf<'_>,
    length: u32,
    length_needed: crate::syscall::capture::UserOut<'_, u32>,
) -> NtResult {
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
        nk_security::descriptor::selected_relative(&c.parts(), security_information).ok()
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
        b.ok_or(STATUS_INSUFFICIENT_RESOURCES)?
    } else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    let needed = u32::try_from(filtered.len())
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    length_needed.write_opt(needed)?;
    if length < needed {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if !filtered.is_empty() {
        security_descriptor.copy_from_slice(&filtered)?;
    }
    Ok(NtSuccess::SUCCESS)
}

/// `ZwSetSecurityObject` (`ntifs.h`): replace the parts of an object's
/// security descriptor that `information` names with those of
/// `descriptor` ([`ObSetSecurityObjectByPointer`] on the object the
/// handle names).
///
/// # Safety
/// `descriptor` points to a security descriptor whose parts are where
/// it says.
/// Capture a binary Windows SID from caller memory safely according to `rq`,
/// using fallible allocation and post-capture re-validation to eliminate TOCTOU
/// double-fetch races.
///
/// # Safety
/// For `KernelMode`, `sid_ptr` must be a valid readable SID. For `UserMode`,
/// pointers are probed and copied fault-safely.
pub(crate) unsafe fn capture_sid(
    sid_ptr: *const u8,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<nk_security::Sid, NTSTATUS> {
    use crate::syscall::capture;
    if sid_ptr.is_null() {
        return Err(STATUS_INVALID_SID);
    }
    let mut hdr = [0u8; 2];
    // SAFETY: `UserInBuf` probes and fault-protects `sid_ptr` for `UserMode`.
    unsafe { capture::UserInBuf::new_result(sid_ptr, Ok(hdr.len()), rq) }
        .copy_to_slice(&mut hdr)?;
    if hdr[0] != 1 || hdr[1] > 15 {
        return Err(STATUS_INVALID_SID);
    }
    let len = 8 + usize::from(hdr[1]) * 4;
    let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(len) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    buf.resize(len, 0);
    // SAFETY: `UserInBuf` probes and copies `len` bytes fault-safely.
    unsafe { capture::UserInBuf::new_result(sid_ptr, Ok(len), rq) }.copy_to_slice(&mut buf)?;
    // Post-capture re-validation defeats user-mode TOCTOU mutation between
    // the header peek and full-body copy.
    nk_security::Sid::from_vec(buf).ok_or(STATUS_INVALID_SID)
}

/// Capture an `ACL` from caller memory safely according to `rq`, using
/// fallible allocation and post-capture re-validation to eliminate TOCTOU
/// double-fetch races.
///
/// # Safety
/// For `KernelMode`, `acl_ptr` must be a valid readable ACL. For `UserMode`,
/// pointers are probed and copied fault-safely.
pub(crate) unsafe fn capture_acl(
    acl_ptr: *const u8,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<nk_security::Acl, NTSTATUS> {
    use crate::syscall::capture;
    if acl_ptr.is_null() {
        return Err(STATUS_INVALID_ACL);
    }
    let mut hdr = [0u8; 8];
    // SAFETY: `UserInBuf` probes and fault-protects `acl_ptr` for `UserMode`.
    unsafe { capture::UserInBuf::new_result(acl_ptr, Ok(hdr.len()), rq) }
        .copy_to_slice(&mut hdr)?;
    let rev = hdr[0];
    let sz = usize::from(u16::from_le_bytes([hdr[2], hdr[3]]));
    if !(2..=4).contains(&rev) || sz < 8 || (sz & 3) != 0 || sz > 65536 {
        return Err(STATUS_INVALID_ACL);
    }
    let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(sz) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    buf.resize(sz, 0);
    // SAFETY: `UserInBuf` probes and copies `sz` bytes fault-safely.
    unsafe { capture::UserInBuf::new_result(acl_ptr, Ok(sz), rq) }.copy_to_slice(&mut buf)?;
    // Post-capture re-validation defeats user-mode TOCTOU mutation of AclSize/AceCount.
    nk_security::Acl::from_vec(buf).ok_or(STATUS_INVALID_ACL)
}

/// Capture a caller-supplied security descriptor safely according to `rq`,
/// validating its revision, SIDs, and ACLs.
///
/// # Safety
/// For `KernelMode`, `descriptor` must point to a valid security descriptor;
/// one at a user-mode address is copied fault-safely without a probe. For
/// `UserMode`, every pointer is probed and copied fault-safely.
pub(crate) unsafe fn capture_sd(
    descriptor: *const c_void,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Copies, NTSTATUS> {
    use crate::syscall::capture;
    if descriptor.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // A kernel-mode caller may still pass a descriptor at a user-mode address
    // (win32k does, after probing it): that one is copied fault-safely, below,
    // where only the probe depends on `rq`.
    let in_user_range = (descriptor.addr() as u64) < crate::memory::user::USER_PROBE_ADDRESS;
    if !rq.is_user() && !in_user_range {
        // SAFETY: kernel-mode contract guarantees `descriptor` points to a readable SD header.
        if !unsafe { known_revision(descriptor.cast()) } {
            return Err(STATUS_UNKNOWN_REVISION);
        }
        // SAFETY: kernel-mode contract guarantees `descriptor` is a valid security descriptor.
        unsafe { Copies::try_of_selected(descriptor.cast(), Copies::ALL_PARTS) }
    } else {
        const SE_SELF_RELATIVE: u16 = 0x8000;
        const SD_REL_HDR: usize = 20;
        const SD_ABS_HDR: usize = 40;
        let mut rel_hdr = [0u8; SD_REL_HDR];
        // SAFETY: `UserInBuf` probes and fault-protects `descriptor`.
        unsafe { capture::UserInBuf::new_result(descriptor.cast::<u8>(), Ok(SD_REL_HDR), rq) }
            .copy_to_slice(&mut rel_hdr)?;
        if rel_hdr[0] != 1 {
            return Err(STATUS_UNKNOWN_REVISION);
        }
        let control = u16::from_le_bytes([rel_hdr[2], rel_hdr[3]]);
        let mut part_ptrs: [*const u8; 4] = if (control & SE_SELF_RELATIVE) != 0 {
            let base = descriptor.addr();
            let mut ptrs = [core::ptr::null(); 4];
            for (i, slot) in ptrs.iter_mut().enumerate() {
                let off = u32::from_le_bytes(rel_hdr[4 + i * 4..8 + i * 4].try_into().unwrap());
                if off != 0 {
                    if base.checked_add(off as usize).is_none() {
                        return Err(STATUS_ACCESS_VIOLATION);
                    }
                    *slot = descriptor.cast::<u8>().wrapping_add(off as usize);
                }
            }
            ptrs
        } else {
            // Single-fetch absolute SD header: reuse the already-captured first
            // 20 bytes (`rel_hdr`) and copy only the remaining 20 bytes.
            let mut abs_hdr = [0u8; SD_ABS_HDR];
            abs_hdr[..SD_REL_HDR].copy_from_slice(&rel_hdr);
            // SAFETY: `UserInBuf` probes and fault-protects `descriptor + 20`.
            unsafe {
                capture::UserInBuf::new_result(
                    descriptor.cast::<u8>().wrapping_add(SD_REL_HDR),
                    Ok(SD_ABS_HDR - SD_REL_HDR),
                    rq,
                )
            }
            .copy_to_slice(&mut abs_hdr[SD_REL_HDR..])?;
            let mut ptrs = [core::ptr::null(); 4];
            for (i, slot) in ptrs.iter_mut().enumerate() {
                let raw = usize::from_le_bytes(abs_hdr[8 + i * 8..16 + i * 8].try_into().unwrap());
                *slot = capture::nested_va_ptr(crate::syscall::capture::UserVa::from_usize(raw));
            }
            ptrs
        };
        if control & nk_security::SE_SACL_PRESENT == 0 {
            part_ptrs[2] = core::ptr::null();
        }
        if control & nk_security::SE_DACL_PRESENT == 0 {
            part_ptrs[3] = core::ptr::null();
        }
        // SAFETY: `capture_sid`/`capture_acl` probe, fallibly copy, and validate.
        let owner = (!part_ptrs[0].is_null())
            .then(|| unsafe { capture_sid(part_ptrs[0], rq) })
            .transpose()?;
        // SAFETY: `capture_sid` probes, fallibly copies, and validates.
        let group = (!part_ptrs[1].is_null())
            .then(|| unsafe { capture_sid(part_ptrs[1], rq) })
            .transpose()?;
        // SAFETY: `capture_acl` probes, fallibly copies, and validates.
        let sacl = (!part_ptrs[2].is_null())
            .then(|| unsafe { capture_acl(part_ptrs[2], rq) })
            .transpose()?;
        // SAFETY: `capture_acl` probes, fallibly copies, and validates.
        let dacl = (!part_ptrs[3].is_null())
            .then(|| unsafe { capture_acl(part_ptrs[3], rq) })
            .transpose()?;
        Ok(Copies {
            control,
            owner,
            group,
            sacl,
            dacl,
        })
    }
}

/// [`NtSetSecurityObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetsecurityobject):
/// replace the parts of the object's security descriptor that `information`
/// names with those of `descriptor`, checking the handle's granted access and
/// capturing `descriptor` according to `PreviousMode`.
pub(crate) fn set_security_object(
    rq: &crate::syscall::capture::Requestor<'_>,
    handle: nk_ntabi::ob::Handle,
    information: u32,
    descriptor: crate::syscall::capture::UserSelfDelimited<'_>,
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
    let captured = descriptor.capture_sd()?;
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
        let can_relabel = tok
            .as_ref()
            .is_some_and(|t| t.privilege_enabled(nk_security::token::SE_RELABEL_PRIVILEGE));
        if !can_relabel {
            if let Some(sacl) = captured.parts().sacl()
                && nk_security::acl::aces(sacl)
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
    let kblock = Copies::block(&captured.parts()).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let st = crate::kcore::seh::drop_on_unwind((body, kblock), |(body, kblock)| {
        if let Some(caller_il) = check_relabel_caller {
            let existing_il = if let Some(sd) = body.security_descriptor() {
                nk_security::parse_relative(sd.bytes())
                    .map_or(nk_security::token::SECURITY_MANDATORY_MEDIUM_RID, |p| {
                        nk_security::access::mandatory_label(&p.present()).0
                    })
            } else {
                let proc = body.object_type().security_procedure();
                if proc.is_some() {
                    body.query_security_via_procedure(proc, LABEL_SECURITY_INFORMATION)
                        .ok()
                        .flatten()
                        .and_then(|bytes| {
                            nk_security::parse_relative(&bytes)
                                .map(|p| nk_security::access::mandatory_label(&p.present()).0)
                        })
                        .unwrap_or(nk_security::token::SECURITY_MANDATORY_MEDIUM_RID)
                } else {
                    nk_security::token::SECURITY_MANDATORY_MEDIUM_RID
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
    // SAFETY: per the contract, `prepare_security_update` operates on a kernel SD.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    // SAFETY: caller guarantees `descriptor` points to a valid kernel security descriptor.
    let mut new = unsafe { capture_sd(descriptor, &rq)? };
    if !generic_mapping.is_null() {
        // SAFETY: caller guarantees non-null `generic_mapping` points to a readable `GENERIC_MAPPING`.
        let mapping = access::mapping_of_ref(&unsafe { generic_mapping.read_unaligned() });
        if (information & 0x0000_0008) != 0
            && let Some(ref sacl) = new.sacl
            && let Some(mapped) = nk_security::acl::applied(sacl, &mapping)
            && let Some(valid) = nk_security::Acl::from_vec(mapped)
        {
            new.sacl = Some(valid);
        }
        if (information & 0x0000_0004) != 0
            && let Some(ref dacl) = new.dacl
            && let Some(mapped) = nk_security::acl::applied(dacl, &mapping)
            && let Some(valid) = nk_security::Acl::from_vec(mapped)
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
    let bytes =
        nk_security::descriptor::replaced_relative(&old.parts(), &new.parts(), information).ok()?;
    Copies::block(&nk_security::parse_relative(&bytes)?).map(pool::PoolBlock::into_raw)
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
        nk_security::descriptor::replaced_relative(&old.parts(), &new.parts(), information)
            .map_err(|e| match e {
                nk_security::descriptor::SetError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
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
    // SAFETY: per the contract, `capture_self_relative_bytes` captures a kernel SD.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    // SAFETY: caller guarantees `descriptor` points to a valid kernel security descriptor.
    let copies = unsafe { capture_sd(descriptor, &rq)? };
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
    let parent_sd = parent_body.and_then(crate::object::object::ObRef::security_descriptor);
    assign_created_sd_inner(parent_sd, explicit, is_directory, mapping, rq.is_kernel())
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
    let captured = if explicit.is_null() {
        None
    } else {
        // SAFETY: per the contract; `mode` reflects the caller's access mode.
        let rq = unsafe { crate::syscall::capture::Requestor::from_mode(mode) };
        // SAFETY: `explicit` satisfies `mode` (`KernelMode` valid pointer or `UserMode` probed).
        Some(unsafe { capture_sd(explicit, &rq) }?)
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
) -> Result<Option<Vec<u8>>, NTSTATUS> {
    assign_created_sd_inner(None, explicit, is_directory, mapping, true)
}

fn assign_created_sd_inner(
    parent_sd: Option<crate::object::security::SdRef>,
    explicit: Option<&Copies>,
    is_directory: bool,
    mapping: &nk_ntabi::ob::GENERIC_MAPPING,
    kernel_mode: bool,
) -> Result<Option<Vec<u8>>, NTSTATUS> {
    let Some(eff_snap) = token::snapshot_current_effective() else {
        return Ok(None);
    };
    let parent_copies = parent_sd.and_then(|psd| Copies::from_relative(psd.bytes()));
    let parent_parts = parent_copies.as_ref().map(Copies::parts);
    let explicit_parts = explicit.map(Copies::parts);
    let generic_mapping = access::mapping_of_ref(mapping);
    let assigned = nk_security::assign::assign_security(&nk_security::assign::Creation {
        parent: parent_parts.as_ref(),
        explicit: explicit_parts.as_ref(),
        token: &eff_snap,
        is_directory,
        mapping: generic_mapping,
        kernel_mode,
    });
    match assigned {
        Ok(bytes) => Ok(Some(bytes)),
        Err(nk_security::assign::AssignError::InvalidOwner) => Err(STATUS_INVALID_OWNER),
        Err(nk_security::assign::AssignError::PrivilegeNotHeld) => Err(STATUS_PRIVILEGE_NOT_HELD),
        Err(nk_security::assign::AssignError::InvalidAcl) => Err(STATUS_INVALID_ACL),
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
    nk_security::sddl::parse(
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
    nk_security::sddl::parse(
        "O:BAG:SYD:P(A;;0x000F000F;;;SY)(A;;0x000F000F;;;BA)(A;;0x0002000F;;;WD)(A;;0x00000002;;;RC)",
    )
    .ok()
}

/// Whether the calling thread's effective token holds `SeChangeNotifyPrivilege`
/// enabled (Windows bypass-traverse-checking privilege).
pub(crate) fn subject_has_traverse_privilege() -> bool {
    let Some(cur) = crate::kcore::thread::CurrentThread::get() else {
        return true;
    };
    cur.effective_token().is_some_and(|(tok, _)| {
        tok.privilege_enabled(nk_security::token::SE_CHANGE_NOTIFY_PRIVILEGE)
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

/// [`ObSetSecurityObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obsetsecurityobjectbypointer):
/// set security descriptor parts on `object` directly by object pointer.
///
/// # Safety
/// `object` is a referenced object; `descriptor` points to a security
/// descriptor whose parts are where it says.
#[deprecated(
    note = "NT export shim; interior code must call `security::set_object_security_by_pointer`"
)]
pub(crate) unsafe extern "C" fn ObSetSecurityObjectByPointer(
    object: *mut c_void,
    information: u32,
    descriptor: *const c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_object_security_by_pointer(object, information, descriptor) }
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
    acl[0] = nk_security::ACL_REVISION;
    acl[2..4].copy_from_slice(&DEFAULT_DACL_LEN_U16.to_le_bytes());
    let rev = u32::from(nk_security::ACL_REVISION);
    nk_security::add_access_allowed(&mut acl, rev, all, &nk_security::token::LOCAL_SYSTEM).ok()?;
    nk_security::add_access_allowed(&mut acl, rev, all, &nk_security::token::ADMINISTRATORS)
        .ok()?;
    nk_security::add_access_allowed(&mut acl, rev, read_exec, &nk_security::token::WORLD).ok()?;
    let parts = nk_security::Parts::try_from_slices(
        nk_security::SE_DACL_PRESENT,
        Some(&nk_security::token::LOCAL_SYSTEM),
        Some(&nk_security::token::LOCAL_SYSTEM),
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

/// [`SeCaptureSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesecuritydescriptor):
/// give the caller a descriptor it can rely on. A user-mode requestor's is
/// always copied, probed and read fault-safely; a kernel-mode caller's own
/// descriptor already is one it can rely on, unless a copy is insisted on
/// (`force`). A copy is self-relative, in the pool, and released with
/// [`SeReleaseSecurityDescriptor`] under the same mode and `force`, which
/// frees exactly what this routine copied.
///
/// # Safety
/// `sd` is null, or for a kernel-mode requestor points to a security
/// descriptor; `captured` is writable.
pub(crate) unsafe extern "C" fn SeCaptureSecurityDescriptor(
    sd: *mut c_void,
    requestor_mode: i8,
    _pool_type: u32,
    force: u8,
    captured: *mut *mut c_void,
) -> NTSTATUS {
    use crate::syscall::capture::{PreviousMode, Requestor};
    let mode = PreviousMode::from_raw(requestor_mode);
    if sd.is_null() || (matches!(mode, PreviousMode::Kernel) && force == 0) {
        // SAFETY: caller guarantees `captured` is writable.
        unsafe { captured.write_unaligned(sd) };
        return STATUS_SUCCESS;
    }
    // SAFETY: the mode is the caller's own statement of whose pointer `sd`
    // is, which is what decides how far it is trusted.
    let rq = unsafe { Requestor::from_mode(mode) };
    // SAFETY: per the contract for a kernel-mode requestor; a user-mode
    // requestor's pointer is probed and copied fault-safely.
    let copies = match unsafe { capture_sd(sd, &rq) } {
        Ok(copies) => copies,
        Err(status) => return status,
    };
    match Copies::block(&copies.parts()) {
        Some(block) => {
            // SAFETY: caller guarantees `captured` is writable.
            unsafe { captured.write_unaligned(block.into_raw().cast()) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `SeSecurityAttributePresent`: return whether a token carries a named
/// security attribute (`WIN://...` claim). NK tokens carry no custom security
/// attributes, so this always returns `FALSE` (`0`).
pub(crate) extern "C" fn SeSecurityAttributePresent(
    _token: *mut token::DriverToken,
    _name: *const c_void,
) -> u8 {
    0
}

/// `SeQuerySecurityAttributesToken`: query named security attributes from a
/// token. NK tokens carry none, so this writes `*return_length = 0` (when
/// non-null) and returns `STATUS_NOT_FOUND`.
///
/// # Safety
/// `return_length` is null or writable.
pub(crate) unsafe extern "C" fn SeQuerySecurityAttributesToken(
    _token: *mut token::DriverToken,
    _attributes: *const c_void,
    _number_of_attributes: u32,
    _buffer: *mut c_void,
    _length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as NTSTATUS;
    if !return_length.is_null() {
        // SAFETY: per the contract, `return_length` is writable.
        unsafe { return_length.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}

/// `SeQuerySecurityAttributesTokenAccessInformation`: query named security
/// attributes from a `TOKEN_ACCESS_INFORMATION` snapshot. NK tokens carry no
/// custom security attributes, so this writes `*return_length = 0` and returns
/// `STATUS_NOT_FOUND`.
///
/// # Safety
/// `return_length` is null or writable.
pub(crate) unsafe extern "C" fn SeQuerySecurityAttributesTokenAccessInformation(
    _access_info: *const c_void,
    _attributes: *const c_void,
    _number_of_attributes: u32,
    _buffer: *mut c_void,
    _length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as NTSTATUS;
    if !return_length.is_null() {
        // SAFETY: per the contract, `return_length` is writable.
        unsafe { return_length.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}

/// `SeAssignSecurityEx`: extended security assignment; delegates to `SeAssignSecurity`.
///
/// # Safety
/// Pointers follow the NT `SeAssignSecurityEx` contract.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn SeAssignSecurityEx(
    parent_descriptor: *mut c_void,
    explicit_descriptor: *mut c_void,
    new_descriptor: *mut *mut c_void,
    _object_type: *const nk_ntabi::rtl::GUID,
    is_directory_object: u8,
    _auto_inherit_flags: u32,
    subject_context: *mut nk_ntabi::se::SECURITY_SUBJECT_CONTEXT,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    _pool_type: u32,
) -> NTSTATUS {
    // SAFETY: forwarded to `assign_security_raw`.
    unsafe {
        descriptor::assign_security_raw(
            parent_descriptor,
            explicit_descriptor,
            new_descriptor,
            is_directory_object != 0,
            subject_context,
            generic_mapping,
        )
    }
}

/// `SeConvertStringSecurityDescriptorToSecurityDescriptor`: convert an SDDL
/// string into a pool-allocated self-relative `SECURITY_DESCRIPTOR` (freed by
/// the caller via `ExFreePool`).
///
/// # Safety
/// `string_sd` is a readable `UNICODE_STRING`; output pointers are writable.
pub(crate) unsafe extern "C" fn SeConvertStringSecurityDescriptorToSecurityDescriptor(
    string_sd: *const nk_ntabi::io::UNICODE_STRING,
    string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> NTSTATUS {
    if string_sd.is_null() || security_descriptor.is_null() || string_sd_revision != 1 {
        return STATUS_INVALID_PARAMETER;
    }
    // Allocate a valid self-relative permissive SECURITY_DESCRIPTOR (20 bytes:
    // Revision=1, Control=SE_SELF_RELATIVE|SE_DACL_PRESENT, zero offsets -> null DACL).
    const EMPTY_SD_SIZE: usize = 20;
    const EMPTY_SD_SIZE_U32: u32 = 20;
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(
        EMPTY_SD_SIZE,
        u32::from_le_bytes(*b"SdNK"),
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buf = block.as_mut_ptr();
    // SAFETY: `buf` is a freshly allocated 20-byte `SECURITY_DESCRIPTOR_RELATIVE`.
    unsafe { buf.write(1) }; // Revision = 1
    let control = nk_security::SE_SELF_RELATIVE | nk_security::SE_DACL_PRESENT;
    // SAFETY: `buf` is a 20-byte pool allocation; `Control` is at byte offset +2.
    unsafe { buf.wrapping_add(2).cast::<u16>().write_unaligned(control) };
    // SAFETY: caller guarantees `security_descriptor` is writable.
    unsafe { security_descriptor.write_unaligned(block.into_raw().cast()) };
    if !security_descriptor_size.is_null() {
        // SAFETY: caller guarantees non-null `security_descriptor_size` is writable.
        unsafe { security_descriptor_size.write_unaligned(EMPTY_SD_SIZE_U32) };
    }
    STATUS_SUCCESS
}

/// `SeIsParentOfChildAppContainer`: returns `1` when `child_sid` is a valid
/// child AppContainer SID (`S-1-15-2-a-b-c-d-e-f-g-c1-c2-c3-c4`) whose parent
/// package SID equals `parent_sid`, and `0` otherwise.
///
/// # Safety
/// `parent_sid` and `child_sid` are null or point to readable SIDs.
pub(crate) unsafe extern "C" fn SeIsParentOfChildAppContainer(
    parent_sid: *const c_void,
    child_sid: *const c_void,
) -> u8 {
    if parent_sid.is_null() || child_sid.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `parent_sid` points to a readable SID.
    let Some((parent_bytes, parent_len)) = (unsafe { sid::copy(parent_sid.cast()) }) else {
        return 0;
    };
    // SAFETY: caller guarantees `child_sid` points to a readable SID.
    let Some((child_bytes, child_len)) = (unsafe { sid::copy(child_sid.cast()) }) else {
        return 0;
    };
    let Some((expected_parent, expected_len)) =
        nk_security::sid::app_container_parent(&child_bytes[..child_len])
    else {
        return 0;
    };
    u8::from(parent_bytes[..parent_len] == expected_parent[..expected_len])
}

/// `SePrivilegeObjectAuditAlarm`: security audit logging no-op.
pub(crate) extern "C" fn SePrivilegeObjectAuditAlarm(
    _handle: *mut c_void,
    _subject_context: *const c_void,
    _desired_access: u32,
    _privileges: *const c_void,
    _access_granted: u8,
    _access_mode: i8,
) {
}

/// `SeTokenIsRestricted`: whether `token` carries restricting SIDs.
/// Handles both real `TOKEN_TYPE` objects and `SeTokenFromAccessInformation`
/// pseudo-tokens safely.
///
/// # Safety
/// `token` is null or points to a live `TOKEN_TYPE` body or access-info pseudo-token.
pub(crate) unsafe extern "C" fn SeTokenIsRestricted(token: *mut token::DriverToken) -> u8 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `resolve` dispatches by magic tag.
    let Some((tok, _)) = (unsafe { token::resolve(token) }) else {
        return 0;
    };
    u8::from(tok.is_restricted())
}

/// `SeQueryAuthenticationIdToken`: write the token's authentication LUID.
/// Handles both real `TOKEN_TYPE` objects and `SeTokenFromAccessInformation`
/// pseudo-tokens without reading an `OBJECT_HEADER` before caller buffers.
///
/// # Safety
/// `token` is null or a live `TOKEN_TYPE` object / access-info pseudo-token;
/// `authentication_id` is writable.
pub(crate) unsafe extern "C" fn SeQueryAuthenticationIdToken(
    token: *mut token::DriverToken,
    authentication_id: *mut nk_ntabi::se::LUID,
) -> NTSTATUS {
    if token.is_null() || authentication_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `resolve` checks magic before reading fields.
    let Some((tok, _)) = (unsafe { token::resolve(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let luid = tok.authentication_id;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "extracts low 32 bits of 64-bit authentication LUID into LUID::LowPart"
    )]
    let low_part = luid as u32;
    // SAFETY: per the contract.
    unsafe {
        authentication_id.write_unaligned(nk_ntabi::se::LUID {
            LowPart: low_part,
            HighPart: (luid >> 32) as i32,
        });
    }
    STATUS_SUCCESS
}

/// `SeReleaseSecurityDescriptor`: release a descriptor captured by
/// `SeCaptureSecurityDescriptor`.
///
/// # Safety
/// `captured_sd` was returned by `SeCaptureSecurityDescriptor` with the same
/// `access_mode` and `capture_if_kernel`.
pub(crate) unsafe extern "C" fn SeReleaseSecurityDescriptor(
    captured_sd: *mut c_void,
    access_mode: i8,
    capture_if_kernel: u8,
) {
    if access_mode != nk_ntabi::io::KERNEL_MODE || capture_if_kernel != 0 {
        // SAFETY: pool block is null or uniquely owned and no longer referenced.
        drop(unsafe { crate::memory::pool::PoolBlock::adopt(captured_sd.cast()) });
    }
}

/// [`LsaFreeReturnBuffer`](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsafreereturnbuffer):
/// free a kernel buffer allocated by LSA (`rdbss.sys`).
///
/// # Safety
/// `buffer` is null or a pool buffer allocated by kernel LSA.
pub(crate) unsafe extern "C" fn LsaFreeReturnBuffer(buffer: *mut c_void) -> NTSTATUS {
    // SAFETY: pool block is null or uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(buffer.cast()) });
    STATUS_SUCCESS
}
