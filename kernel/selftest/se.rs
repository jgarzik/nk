//! Tests of security descriptors, access lists and the well-known SIDs,
//! through the routines drivers call.

use crate::lib::bootinfo::BootInfo;
use crate::memory::pool;
use crate::security::exports::*;
use crate::security::*;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::se::SECURITY_DESCRIPTOR;

pub(super) static GROUP: Group = Group {
    names: &[
        "se.well-known",
        "se.descriptor",
        "se.replace-sid",
        "se.capture",
        "se.device",
        "se.token",
        "se.capture-user-address",
        "se.capture-user-mode",
    ],
    run,
    manual: false,
};

const GENERIC_ALL: u32 = 0x1000_0000;
const ACL_ROOM: usize = 64;

/// An empty access list in `room` bytes.
fn empty_acl(room: usize) -> Vec<u8> {
    let mut acl = alloc::vec![0u8; room];
    acl[0] = crate::lib::security::ACL_REVISION;
    acl[2..4].copy_from_slice(&(room as u16).to_le_bytes());
    acl
}

/// The bytes that `hex` spells, and after them the 64 bytes of 0xEE that
/// `oracle/user/replace-sid.ps1` puts behind every argument.
fn padded(hex: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for at in (0..hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()?);
    }
    bytes.extend([0xEE; 64]);
    Some(bytes)
}

/// Whether `RtlReplaceSidInSd` answers one line of the transcript, whose
/// format the script explains, as Windows did.
fn replaces_like_windows(line: &str) -> Option<bool> {
    let (asked, answer) = line.split_once(" = ")?;
    let mut asked = asked.split(' ').skip(1);
    let mut sd = padded(asked.next()?)?;
    let old = asked.next()?;
    let new = padded(asked.next()?)?;
    let apart = match old.strip_prefix('@') {
        Some(_) => Vec::new(),
        None => padded(old)?,
    };
    let sd_at = sd.as_mut_ptr();
    let old_at = match old.strip_prefix('@') {
        Some(offset) => sd_at.wrapping_add(offset.parse().ok()?).cast_const(),
        None => apart.as_ptr(),
    };
    let mut count = u32::MAX;
    // SAFETY: the descriptor and both SIDs are whole and have room behind
    // them; the vectors outlive the call.
    let status = unsafe { RtlReplaceSidInSd(sd_at.cast(), old_at, new.as_ptr(), &raw mut count) };

    let mut answer = answer.split(' ');
    let same = u32::from_str_radix(answer.next()?, 16).ok()? == status.cast_unsigned()
        && answer.next()?.parse::<u32>().ok()? == count
        && padded(answer.next()?)? == sd;
    Some(same)
}

/// `RtlReplaceSidInSd`, asked what `oracle/user/replace-sid.ps1` asked of
/// Windows.
fn replace_sid() -> Result<(), &'static str> {
    let mut right = true;
    for line in include_str!("../../oracle/user/replace-sid.txt").lines() {
        if replaces_like_windows(line) != Some(true) {
            let label = line.split(' ').next().unwrap_or_default();
            crate::debug::print(format_args!("se.replace-sid: {label} differs\n"));
            right = false;
        }
    }
    if !right {
        return Err("RtlReplaceSidInSd does not answer as Windows does");
    }
    Ok(())
}

/// A descriptor written to a page mapped at a user-mode address. Dropping
/// it unmaps the page, then frees its frame.
struct UserDescriptor {
    /// The descriptor's bytes.
    want: Vec<u8>,
    /// Where they are.
    ptr: *mut c_void,
    _mapping: crate::memory::map::KernelMapping,
    _frame: crate::memory::OwnedFrame,
}

impl UserDescriptor {
    fn new() -> Result<Self, &'static str> {
        const VA: u64 =
            crate::memory::user::USER_PROBE_ADDRESS - 6 * crate::memory::PAGE_SIZE as u64;
        let want = crate::lib::security::sddl::parse("O:SYD:(A;;GA;;;WD)").map_err(|_| "SDDL")?;
        let frame = crate::memory::OwnedFrame::alloc().ok_or("no frame")?;
        let mapping = crate::memory::map::KernelMapping::map_fixed_at(
            VA,
            frame.pa(),
            1,
            crate::lib::memory::pt::Prot::USER_RW,
        )
        .map_err(|_| "cannot map a user page")?;
        let range =
            crate::memory::user::UserRange::from_allocation(VA, want.len()).ok_or("range")?;
        crate::memory::user::copy_to_user(range, &want).map_err(|_| "cannot write the page")?;
        Ok(Self {
            want,
            ptr: core::ptr::with_exposed_provenance_mut::<c_void>(VA as usize),
            _mapping: mapping,
            _frame: frame,
        })
    }
}

/// A kernel-mode caller may hand over a descriptor at a user-mode address
/// (win32k creates window stations with the descriptor its caller passed,
/// already probed, and `KernelMode` as the probe mode). Windows reads it
/// in place; NK copies it with the fault-safe user copy, and the copy is
/// the descriptor written there.
fn capture_user_address() -> Result<(), &'static str> {
    let user = UserDescriptor::new()?;
    let (want, ptr) = (user.want.clone(), user.ptr);
    let ptr = ptr.cast_const();
    // SAFETY: `ptr` is a mapped, readable user page holding a descriptor.
    let captured = unsafe {
        crate::syscall::capture::ddi::capture_sd(ptr, crate::syscall::capture::PreviousMode::Kernel)
    };
    // The exports that take a driver's descriptor copy it the same way;
    // asking for the owner alone gives the owner alone.
    // SAFETY: as above.
    let owner_only = unsafe {
        crate::security::Copies::try_of_selected(
            ptr.cast(),
            crate::lib::security::OWNER_SECURITY_INFORMATION,
        )
    };
    drop(user);
    let owner_only = owner_only.map_err(|_| "the owner was refused")?;
    if owner_only.parts().owner().is_none() || owner_only.parts().dacl().is_some() {
        return Err("selecting the owner did not give the owner alone");
    }
    let copies = captured.map_err(|_| "the descriptor was refused")?;
    let parts = copies.parts();
    let mut got = alloc::vec![0u8; parts.relative_length()];
    parts
        .write_relative(&mut got)
        .map_err(|_| "cannot rebuild")?;
    if got != want {
        return Err("the captured descriptor differs");
    }
    Ok(())
}

/// A user-mode requestor's descriptor is always captured, forced or not:
/// what `SeCaptureSecurityDescriptor` gives back is the kernel's own copy
/// in the pool, and `SeReleaseSecurityDescriptor` with the same mode frees
/// it. (win32k's window station path captures for `UserMode` without
/// forcing and releases the same way; handed its caller's pointer back, the
/// release frees a user address.)
fn capture_user_mode() -> Result<(), &'static str> {
    use nk_ntabi::io::USER_MODE;
    let user = UserDescriptor::new()?;
    let ptr = user.ptr;

    let before = pool::usage().blocks;
    let mut captured: *mut c_void = core::ptr::null_mut();
    // SAFETY: `ptr` is a mapped user page holding a descriptor; `captured` is writable.
    let status = unsafe { SeCaptureSecurityDescriptor(ptr, USER_MODE, 1, 0, &raw mut captured) };
    let copied = if status != 0 {
        Err("a user-mode requestor's descriptor was refused")
    } else if captured.is_null() || captured == ptr {
        Err("a user-mode requestor's descriptor was handed back uncaptured")
    } else if pool::usage().blocks != before + 1 {
        Err("the capture is not one pool block")
    } else {
        // SAFETY: a successful capture is a self-relative copy at least as
        // long as the descriptor it copied.
        let copy = unsafe { core::slice::from_raw_parts(captured.cast::<u8>(), user.want.len()) };
        if copy == &user.want[..] {
            Ok(())
        } else {
            Err("the captured descriptor differs")
        }
    };
    if copied.is_ok() {
        // SAFETY: `captured` came from the capture above, with this mode and no force.
        unsafe { SeReleaseSecurityDescriptor(captured, USER_MODE, 0) };
    }
    let left = pool::usage().blocks;
    drop(user);
    copied?;
    if left != before {
        return Err("releasing the capture left its block behind");
    }
    let before = pool::usage().blocks;

    // Nothing is mapped there now: the read faults, and the fault is the
    // status. A kernel address fails the probe.
    let mut none = core::ptr::dangling_mut::<c_void>();
    // SAFETY: a user-mode requestor's pointer is probed and read fault-safely.
    let unmapped = unsafe { SeCaptureSecurityDescriptor(ptr, USER_MODE, 1, 0, &raw mut none) };
    if unmapped as u32 != 0xC000_0005 {
        return Err("an unmapped user descriptor did not give STATUS_ACCESS_VIOLATION");
    }
    let mut kernel_sd = [0u8; 20];
    kernel_sd[0] = 1;
    // SAFETY: as above; the address is the kernel's and must be refused unread.
    let probed = unsafe {
        SeCaptureSecurityDescriptor(
            kernel_sd.as_mut_ptr().cast(),
            USER_MODE,
            1,
            0,
            &raw mut none,
        )
    };
    if probed as u32 != 0xC000_0005 {
        return Err("a user-mode requestor's kernel address was not refused");
    }
    if pool::usage().blocks != before {
        return Err("a refused capture left a block behind");
    }
    // No descriptor is not an error for either mode.
    // SAFETY: `none` is writable.
    if unsafe { SeCaptureSecurityDescriptor(core::ptr::null_mut(), USER_MODE, 1, 0, &raw mut none) }
        != 0
        || !none.is_null()
    {
        return Err("capturing no descriptor did not give none");
    }
    Ok(())
}

/// The table drivers reach through `SeExports` holds real SIDs.
fn well_known() -> Result<(), &'static str> {
    // SAFETY: the table and what it points to are immutable statics.
    unsafe {
        let table = SeExports.0.table();
        let bytes = |sid: *const u8| core::slice::from_raw_parts(sid, RtlLengthSid(sid) as usize);
        if bytes((*table).SeLocalSystemSid) != [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0] {
            return Err("the system's SID is not S-1-5-18");
        }
        if bytes((*table).SeAliasAdminsSid) != [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]
        {
            return Err("the administrators' SID is not S-1-5-32-544");
        }
        if bytes((*table).SeWorldSid) != [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0] {
            return Err("everyone's SID is not S-1-1-0");
        }
        if RtlLengthSid((*table).SeNtAuthoritySid) != 8
            || RtlLengthSid((*table).SeTrustedInstallerSid) != 32
        {
            return Err("a well-known SID has the wrong length");
        }
        if (*table).SeLoadDriverPrivilege.LowPart != 10 {
            return Err("the load-driver privilege is not number 10");
        }

        // Exercise SeSetAuditParameter, SeReportSecurityEventWithSubCategory,
        // SeAuditFipsCryptoSelftests, SeSrpAccessCheck, and
        // SeSetSessionIdTokenWithLinked.
        let mut params = core::mem::zeroed::<nk_ntabi::se::SE_ADT_PARAMETER_ARRAY>();
        let mut val = 0x1234_5678u32;
        if crate::security::exports::SeSetAuditParameter(
            &raw mut params,
            3,
            0,
            (&raw mut val).cast(),
        ) != 0
            || params.ParameterCount != 1
            || params.Parameters[0].Type != 3
            || params.Parameters[0].Length != 4
            || params.Parameters[0].Data[0] != 0x1234_5678
        {
            return Err("SeSetAuditParameter did not populate ULONG slot");
        }
        let sys_sid = (*table).SeLocalSystemSid;
        if crate::security::exports::SeSetAuditParameter(
            &raw mut params,
            4,
            2,
            sys_sid.cast_mut().cast(),
        ) != 0
            || params.ParameterCount != 3
            || params.Parameters[2].Length != RtlLengthSid(sys_sid)
        {
            return Err("SeSetAuditParameter did not populate SID slot");
        }
        if crate::security::exports::SeSetAuditParameter(
            &raw mut params,
            3,
            32,
            (&raw mut val).cast(),
        ) == 0
            || crate::security::exports::SeSetAuditParameter(
                core::ptr::null_mut(),
                3,
                0,
                (&raw mut val).cast(),
            ) == 0
        {
            return Err("SeSetAuditParameter accepted invalid index or null array");
        }
        let src = nk_ntabi::io::UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        if crate::security::exports::SeReportSecurityEventWithSubCategory(
            0,
            core::ptr::null(),
            core::ptr::null(),
            &raw const params,
            1,
        ) == 0
            || crate::security::exports::SeReportSecurityEventWithSubCategory(
                0,
                &raw const src,
                core::ptr::null(),
                &raw const params,
                1,
            ) != 0
        {
            return Err("SeReportSecurityEventWithSubCategory validation failed");
        }
        crate::security::exports::SeAuditFipsCryptoSelftests(1, 0);
        let mut gen_close = 1u8;
        crate::security::exports::SeOpenObjectAuditAlarm(
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            1,
            0, // KernelMode
            &raw mut gen_close,
        );
        // Non-OB audit alarm takes 10 args with arg 5 = ACCESS_MASK (not
        // ACCESS_STATE*); passing UserMode with a non-pointer mask must not
        // dereference arg 5.
        crate::security::exports::SeOpenObjectAuditAlarmForNonObObject(
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            0x001F_0001,
            core::ptr::null(),
            0x001F_0001,
            0,
            &raw mut gen_close,
            1, // UserMode
        );
        // SeGetLinkedToken takes (class, token, out); invalid class fails,
        // valid class (2|3) with null token writes null and returns
        // STATUS_NO_SUCH_LOGON_SESSION.
        let mut linked: *mut crate::security::token::TokenBody =
            core::ptr::without_provenance_mut(0xDEAD);
        if crate::security::exports::SeGetLinkedToken(0, core::ptr::null_mut(), &raw mut linked)
            != nk_ntabi::status::STATUS_INVALID_PARAMETER
            || crate::security::exports::SeGetLinkedToken(2, core::ptr::null_mut(), &raw mut linked)
                != nk_ntabi::status::STATUS_NO_SUCH_LOGON_SESSION
            || !linked.is_null()
        {
            return Err("SeGetLinkedToken 3-arg contract failed");
        }
        // ExInitializeFastResource validates flags and sets Flag bit 0x40
        // when flag bit 0 is set.
        let mut fast_res: nk_ntabi::ex::ERESOURCE = core::mem::zeroed();
        if crate::executive::exports::ExInitializeFastResource(&raw mut fast_res, 2)
            != nk_ntabi::status::STATUS_INVALID_PARAMETER
            || crate::executive::exports::ExInitializeFastResource(&raw mut fast_res, 1)
                != nk_ntabi::status::STATUS_SUCCESS
            || (fast_res.Flag & 0x41) != 0x41
        {
            return Err("ExInitializeFastResource 2-arg flags contract failed");
        }
        crate::executive::exports::ExDeleteResourceLite(&raw mut fast_res);
        // IoBoostThreadIo validates 4th arg flags == 0.
        if crate::io::exports::IoBoostThreadIo(core::ptr::null_mut(), 0, 1, 1)
            != nk_ntabi::status::STATUS_INVALID_PARAMETER
            || crate::io::exports::IoBoostThreadIo(core::ptr::null_mut(), 0, 1, 0)
                != nk_ntabi::status::STATUS_SUCCESS
        {
            return Err("IoBoostThreadIo 4-arg contract failed");
        }
        if crate::executive::exports::HvlUnregisterInterruptCallback(0, 0)
            != nk_ntabi::status::STATUS_NOT_SUPPORTED
        {
            return Err("HvlUnregisterInterruptCallback 2-arg contract failed");
        }
        if crate::power::exports::TtmNotifyDeviceArrival(
            0,
            core::ptr::null(),
            core::ptr::null(),
            0,
            core::ptr::null(),
        ) != nk_ntabi::status::STATUS_SUCCESS
        {
            return Err("TtmNotifyDeviceArrival 5-arg contract failed");
        }
        crate::power::exports::TtmNotifyDeviceInput(0, core::ptr::null(), 0);
        if crate::io::exports::IoCheckRedirectionTrustLevel(
            1,
            0,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
        ) != nk_ntabi::status::STATUS_SUCCESS
        {
            return Err("IoCheckRedirectionTrustLevel 5-arg contract failed");
        }
        if crate::fsrtl::exports::FsRtlHeatLogIo(
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ) != nk_ntabi::status::STATUS_INVALID_PARAMETER_2
        {
            return Err("FsRtlHeatLogIo 5-arg contract failed");
        }
        if crate::security::exports::SeSrpAccessCheck(
            core::ptr::null_mut(),
            0,
            core::ptr::null(),
            core::ptr::null_mut(),
        ) == 0
            || crate::security::exports::SeSrpAccessCheck(
                core::ptr::without_provenance_mut(1),
                0,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) != 0
        {
            return Err("SeSrpAccessCheck validation failed");
        }
        if crate::security::exports::SeSetSessionIdTokenWithLinked(core::ptr::null_mut(), 1) == 0 {
            return Err("SeSetSessionIdTokenWithLinked accepted null token");
        }
        // As partmgr.sys and volmgr.sys call it: the trust label type and
        // SID, and the access mask after them.
        let mut trust_sid = [1u8, 2, 0, 0, 0, 0, 0, 19, 0, 2, 0, 0, 0, 0x10, 0, 0];
        let trust = trust_sid.as_mut_ptr().cast();
        let label = crate::lib::security::SYSTEM_PROCESS_TRUST_LABEL_ACE;
        let rev = u32::from(crate::lib::security::ACL_REVISION);
        let mut trust_acl = empty_acl(ACL_ROOM);
        let added =
            RtlAddProcessTrustLabelAce(trust_acl.as_mut_ptr(), rev, 0, trust, label, 0x0002_0000);
        if added != 0 || trust_acl[8] != label || trust_acl[12..16] != 0x0002_0000u32.to_le_bytes()
        {
            return Err("RtlAddProcessTrustLabelAce did not append trust label ACE");
        }
        if RtlAddProcessTrustLabelAce(trust_acl.as_mut_ptr(), rev, 0, sys_sid, label, 1)
            != nk_ntabi::status::STATUS_INVALID_PARAMETER
            || RtlAddProcessTrustLabelAce(trust_acl.as_mut_ptr(), rev, 0, trust, 0x11, 1)
                != nk_ntabi::status::STATUS_INVALID_PARAMETER
        {
            return Err("RtlAddProcessTrustLabelAce took a SID or type that is not a trust label");
        }
        if crate::rtl::exports::RtlMapSecurityErrorToNtStatus(0x8009_030Cu32 as i32)
            != 0xC000_006Du32 as i32
        {
            return Err("RtlMapSecurityErrorToNtStatus did not map SEC_E_LOGON_DENIED");
        }
        if crate::rtl::exports::RtlCreateSystemVolumeInformationFolder(core::ptr::null())
            != nk_ntabi::status::STATUS_INVALID_PARAMETER
        {
            return Err("RtlCreateSystemVolumeInformationFolder accepted null path");
        }
        if !crate::process::exports::PsGetProcessSecurityPort(
            crate::process::process::system().cast(),
        )
        .is_null()
        {
            return Err("PsGetProcessSecurityPort was non-null for System process");
        }
    }
    Ok(())
}

/// What a driver does to give its device an access list, step by step:
/// the same calls, in the same order, as the conformance driver
/// `nkc-se` makes, and the values it logs.
fn descriptor() -> Result<(), &'static str> {
    let mut log = Vec::new();
    // SAFETY: every pointer names a local that outlives the calls.
    unsafe {
        let table = SeExports.0.table();
        let (system, admins, world) = (
            (*table).SeLocalSystemSid,
            (*table).SeAliasAdminsSid,
            (*table).SeWorldSid,
        );
        let mut sd = core::mem::zeroed::<SECURITY_DESCRIPTOR>();
        let sd_ptr = &raw mut sd;
        let mut acl = empty_acl(ACL_ROOM);
        let mut relative = [0u8; 256];
        let (mut present, mut defaulted) = (1u8, 1u8);
        let mut got: *mut c_void = core::ptr::null_mut();

        log.extend([
            RtlLengthSid(system),
            RtlLengthSid(admins),
            RtlLengthSid(world),
        ]);
        log.push(RtlCreateSecurityDescriptor(sd_ptr, 2) as u32);
        log.push(RtlCreateSecurityDescriptor(sd_ptr, 1) as u32);
        log.push(RtlLengthSecurityDescriptor(sd_ptr.cast()));
        log.push(u32::from((&raw const (*sd_ptr).Control).read()));

        let mut sid = core::ptr::dangling_mut::<c_void>();
        log.push(
            RtlGetOwnerSecurityDescriptor(sd_ptr.cast(), &raw mut sid, &raw mut defaulted) as u32,
        );
        log.push(u32::from(!sid.is_null()));
        log.push(RtlGetDaclSecurityDescriptor(
            sd_ptr.cast(),
            &raw mut present,
            &raw mut got,
            &raw mut defaulted,
        ) as u32);
        log.push(u32::from(present));

        log.push(RtlAddAccessAllowedAce(acl.as_mut_ptr(), 7, GENERIC_ALL, system) as u32);
        log.push(RtlAddAccessAllowedAce(acl.as_mut_ptr(), 2, GENERIC_ALL, system) as u32);
        log.push(RtlAddAccessAllowedAce(acl.as_mut_ptr(), 2, GENERIC_ALL, admins) as u32);
        log.push(u32::from(u16::from_le_bytes([acl[4], acl[5]])));
        log.push(crate::lib::security::acl_used(&acl).ok_or("the access list is damaged")? as u32);

        let mut small = empty_acl(16);
        log.push(RtlAddAccessAllowedAce(small.as_mut_ptr(), 2, GENERIC_ALL, admins) as u32);

        log.push(RtlSetDaclSecurityDescriptor(sd_ptr, 1, acl.as_mut_ptr().cast(), 0) as u32);
        log.push(RtlGetDaclSecurityDescriptor(
            sd_ptr.cast(),
            &raw mut present,
            &raw mut got,
            &raw mut defaulted,
        ) as u32);
        log.push(u32::from(present));
        log.push(u32::from(got == acl.as_mut_ptr().cast()));
        log.push(u32::from(defaulted));
        log.push(u32::from((&raw const (*sd_ptr).Control).read()));
        log.push(RtlLengthSecurityDescriptor(sd_ptr.cast()));

        let mut length = 0u32;
        log.push(
            RtlAbsoluteToSelfRelativeSD(sd_ptr.cast(), relative.as_mut_ptr(), &raw mut length)
                as u32,
        );
        log.push(length);
        length = relative.len() as u32;
        log.push(
            RtlAbsoluteToSelfRelativeSD(sd_ptr.cast(), relative.as_mut_ptr(), &raw mut length)
                as u32,
        );
        log.push(u32::from(u16::from_le_bytes([relative[2], relative[3]])));
        log.push(RtlLengthSecurityDescriptor(relative.as_ptr().cast()));
        log.push(RtlGetDaclSecurityDescriptor(
            relative.as_ptr().cast(),
            &raw mut present,
            &raw mut got,
            &raw mut defaulted,
        ) as u32);
        log.push((got as usize - relative.as_ptr() as usize) as u32);
        log.push(u32::from_le_bytes([
            relative[4],
            relative[5],
            relative[6],
            relative[7],
        ]));
        log.push(u32::from_le_bytes([
            relative[16],
            relative[17],
            relative[18],
            relative[19],
        ]));
        log.push(RtlSetDaclSecurityDescriptor(
            relative.as_mut_ptr().cast(),
            1,
            acl.as_mut_ptr().cast(),
            0,
        ) as u32);

        let mut captured: *mut c_void = core::ptr::null_mut();
        log.push(SeCaptureSecurityDescriptor(sd_ptr.cast(), 0, 0, 0, &raw mut captured) as u32);
        log.push(u32::from(captured == sd_ptr.cast()));

        // The copy holds the access list byte for byte.
        if relative[20..84] != acl[..] || relative[84] != 0 {
            return Err("the self-relative form does not hold the access list");
        }
    }
    const EXPECTED: &[u32] = &[
        12,
        16,
        12, // SID lengths
        0xC000_0058,
        0, // a descriptor is created at revision 1 only
        40,
        0, // empty: its length, its control bits
        0,
        0,
        0,
        0, // no owner, no access list
        0xC000_0059,
        0,
        0,
        2,
        52,          // two entries added
        0xC000_0099, // no room for one
        0,
        0,
        1,
        1,
        0,
        4,   // the list is set and comes back
        104, // the descriptor with its list
        0xC000_0023,
        84,
        0,
        0x8004,
        84,
        0,
        20,
        0,
        20,          // the self-relative form
        0xC000_0079, // which has no pointer to set
        0,
        1, // captured unforced: the caller's own
    ];
    if log != *EXPECTED {
        crate::debug::print(format_args!("se.descriptor observed: {log:x?}\n"));
        return Err("building a security descriptor did not give the expected values");
    }
    Ok(())
}

/// A forced capture is a self-relative copy in the pool, the caller's
/// to free.
fn capture() -> Result<(), &'static str> {
    // SAFETY: every pointer names a local that outlives the calls.
    unsafe {
        let table = SeExports.0.table();
        let mut sd = core::mem::zeroed::<SECURITY_DESCRIPTOR>();
        let sd_ptr = &raw mut sd;
        let mut acl = empty_acl(ACL_ROOM);
        RtlCreateSecurityDescriptor(sd_ptr, 1);
        RtlAddAccessAllowedAce(acl.as_mut_ptr(), 2, GENERIC_ALL, (*table).SeLocalSystemSid);
        RtlSetDaclSecurityDescriptor(sd_ptr, 1, acl.as_mut_ptr().cast(), 0);
        (&raw mut (*sd_ptr).Owner).write((*table).SeAliasAdminsSid.cast_mut().cast());

        let before = pool::usage().blocks;
        let mut captured: *mut c_void = core::ptr::null_mut();
        if SeCaptureSecurityDescriptor(sd_ptr.cast(), 0, 1, 1, &raw mut captured) != 0 {
            return Err("a forced capture failed");
        }
        if captured.is_null() || captured == sd_ptr.cast() || pool::usage().blocks != before + 1 {
            return Err("a forced capture did not make a copy in the pool");
        }
        // Header, the list, then the owner.
        if RtlLengthSecurityDescriptor(captured) != 20 + 64 + 16 {
            return Err("the captured copy has the wrong length");
        }
        let copy = core::slice::from_raw_parts(captured.cast::<u8>(), 100);
        let parts = crate::lib::security::parse_relative(copy)
            .ok_or("the captured copy is not a sound descriptor")?;
        if parts.dacl() != Some(&acl[..])
            || parts.owner().map(<[u8]>::len) != Some(16)
            || parts.group().is_some()
        {
            return Err("the captured copy does not hold the original's parts");
        }
        crate::memory::exports::ExFreePoolWithTag(captured, 0);
        if pool::usage().blocks != before {
            return Err("freeing the captured copy left memory behind");
        }
        // Nothing to capture is not an error; a descriptor of another
        // revision is.
        let mut none = sd_ptr.cast::<c_void>();
        if SeCaptureSecurityDescriptor(core::ptr::null_mut(), 0, 1, 1, &raw mut none) != 0
            || !none.is_null()
        {
            return Err("capturing no descriptor did not give none");
        }
        sd_ptr.cast::<u8>().write(9);
        if SeCaptureSecurityDescriptor(sd_ptr.cast(), 0, 1, 1, &raw mut none) as u32 != 0xC000_0058
        {
            return Err("a descriptor of an unknown revision was captured");
        }
        // The group and SACL readers, on a descriptor with neither.
        sd_ptr.cast::<u8>().write(1);
        let (mut present, mut defaulted) = (1u8, 1u8);
        let mut part = core::ptr::dangling_mut::<c_void>();
        if RtlGetGroupSecurityDescriptor(sd_ptr.cast(), &raw mut part, &raw mut defaulted) != 0
            || !part.is_null()
            || defaulted != 0
            || RtlGetSaclSecurityDescriptor(
                sd_ptr.cast(),
                &raw mut present,
                &raw mut part,
                &raw mut defaulted,
            ) != 0
            || present != 0
        {
            return Err("a descriptor without group or SACL reported one");
        }
    }
    Ok(())
}

/// A device is an object a handle can be opened to, and setting its
/// security through the handle gives it a descriptor of its own, which
/// lives as long as the device's memory does.
fn device() -> Result<(), &'static str> {
    use crate::io::exports::{IoCreateDevice, IoDeleteDevice};
    use crate::object::exports::ObfDereferenceObject;
    use crate::object::exports::{ObOpenObjectByPointer, ObReferenceObjectByHandle};
    use crate::object::object::{ExEventObjectType, IoDeviceObjectType};
    use crate::syscall::zw::{ZwClose, ZwSetSecurityObject};
    use nk_ntabi::io::{DEVICE_OBJECT, DRIVER_EXTENSION, DRIVER_OBJECT};

    // Pool blocks in use, the handle table's own storage aside.
    let blocks = || pool::usage().blocks - crate::object::handle::storage().0;
    const DACL: u32 = crate::lib::security::DACL_SECURITY_INFORMATION;
    const OWNER: u32 = crate::lib::security::OWNER_SECURITY_INFORMATION;
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    // SAFETY: the test's own driver object and locals; the device is
    // used only while this test holds it or a handle to it.
    let result = unsafe {
        (|| {
            let table = SeExports.0.table();
            let mut acl = empty_acl(ACL_ROOM);
            // A list that claims more entries than it holds.
            let mut damaged = empty_acl(ACL_ROOM);
            damaged[4] = 9;
            let before = blocks();
            let mut dev: *mut DEVICE_OBJECT = core::ptr::null_mut();
            if IoCreateDevice(driver, 0, core::ptr::null(), 0x22, 0, 0, &raw mut dev) != 0 {
                return Err("no device");
            }
            let mut wrong = nk_ntabi::ob::Handle::from_raw(core::ptr::dangling_mut::<c_void>());
            let status = ObOpenObjectByPointer(
                dev.cast(),
                0x200,
                core::ptr::null_mut(),
                0,
                ExEventObjectType.value(),
                0,
                &raw mut wrong,
            );
            if status as u32 != 0xC000_0024 || !wrong.is_null() {
                return Err("a device was opened as an event");
            }
            let mut handle = nk_ntabi::ob::Handle::NULL;
            if ObOpenObjectByPointer(
                dev.cast(),
                0x200,
                core::ptr::null_mut(),
                0,
                IoDeviceObjectType.value(),
                0,
                &raw mut handle,
            ) != 0
            {
                return Err("a handle to a device could not be opened");
            }
            let mut back = core::ptr::null_mut();
            if ObReferenceObjectByHandle(
                handle,
                0,
                IoDeviceObjectType.value(),
                0,
                &raw mut back,
                core::ptr::null_mut(),
            ) != 0
                || back != dev.cast()
            {
                return Err("the handle does not name the device");
            }
            ObfDereferenceObject(back);

            // A descriptor with an access list, set as the list alone.
            let mut sd = core::mem::zeroed::<SECURITY_DESCRIPTOR>();
            let sd_ptr = &raw mut sd;
            RtlCreateSecurityDescriptor(sd_ptr, 1);
            RtlAddAccessAllowedAce(acl.as_mut_ptr(), 2, GENERIC_ALL, (*table).SeLocalSystemSid);
            RtlSetDaclSecurityDescriptor(sd_ptr, 1, acl.as_mut_ptr().cast(), 0);
            (&raw mut (*sd_ptr).Owner).write((*table).SeAliasAdminsSid.cast_mut().cast());
            // A new device carries Windows' default security descriptor
            // (Owner SYSTEM, Group SYSTEM, DACL for SYSTEM/Admins/World).
            let initial = (&raw const (*dev).SecurityDescriptor).read();
            if initial.is_null() || RtlValidSecurityDescriptor(initial) == 0 {
                return Err("a new device does not carry a valid default descriptor");
            }
            let initial_copy = core::slice::from_raw_parts(
                initial.cast::<u8>(),
                RtlLengthSecurityDescriptor(initial) as usize,
            );
            let initial_parts = crate::lib::security::parse_relative(initial_copy)
                .ok_or("a new device's default descriptor is damaged")?;
            if initial_parts.owner().map(<[u8]>::len) != Some(12)
                || initial_parts.group().map(<[u8]>::len) != Some(12)
                || initial_parts.dacl().is_none()
            {
                return Err("a new device's default descriptor is missing owner, group, or DACL");
            }
            if ZwSetSecurityObject(handle, DACL, sd_ptr.cast()) != 0 {
                return Err("setting a device's access list failed");
            }
            let first = (&raw const (*dev).SecurityDescriptor).read();
            if first.is_null() || RtlLengthSecurityDescriptor(first) != 20 + 12 + 12 + 64 {
                return Err("the device's descriptor did not keep owner/group with the new DACL");
            }
            let held = blocks();
            // Then the owner: the list and group stay, the old block goes.
            if ZwSetSecurityObject(handle, OWNER, sd_ptr.cast()) != 0 {
                return Err("setting a device's owner failed");
            }
            let second = (&raw const (*dev).SecurityDescriptor).read();
            let copy = core::slice::from_raw_parts(
                second.cast::<u8>(),
                RtlLengthSecurityDescriptor(second) as usize,
            );
            let parts = crate::lib::security::parse_relative(copy)
                .ok_or("the device's descriptor is damaged")?;
            let dev_map = *crate::object::object::DEVICE_TYPE.generic_mapping();
            let expected_dacl = crate::lib::security::acl::applied(
                &acl,
                &crate::lib::security::access::GenericMapping {
                    read: dev_map.GenericRead,
                    write: dev_map.GenericWrite,
                    execute: dev_map.GenericExecute,
                    all: dev_map.GenericAll,
                },
            )
            .ok_or("device ACL mapping failed")?;
            if parts.dacl() != Some(expected_dacl.as_slice())
                || parts.owner().map(<[u8]>::len) != Some(16)
                || parts.group().map(<[u8]>::len) != Some(12)
                || copy.len() != 112
            {
                return Err("the device's descriptor lost a part");
            }
            drop(expected_dacl);
            if blocks() != held {
                return Err("replacing a descriptor did not free the old one");
            }

            // What is refused: a damaged list, a bad revision, no
            // descriptor, a handle that is none, an object without one.
            RtlSetDaclSecurityDescriptor(sd_ptr, 1, damaged.as_mut_ptr().cast(), 0);
            let bad_list = ZwSetSecurityObject(handle, DACL, sd_ptr.cast()) as u32;
            RtlSetDaclSecurityDescriptor(sd_ptr, 1, acl.as_mut_ptr().cast(), 0);
            let no_handle = ZwSetSecurityObject(
                nk_ntabi::ob::Handle::from_usize(0x1234),
                DACL,
                sd_ptr.cast(),
            ) as u32;
            let nothing = ZwSetSecurityObject(handle, DACL, core::ptr::null()) as u32;
            sd_ptr.cast::<u8>().write(7);
            let revision = ZwSetSecurityObject(handle, DACL, sd_ptr.cast()) as u32;
            sd_ptr.cast::<u8>().write(1);
            if (bad_list, no_handle, nothing, revision)
                != (0xC000_0077, 0xC000_0008, 0xC000_000D, 0xC000_0058)
            {
                return Err("a request that should be refused was not, or with the wrong status");
            }
            if (&raw const (*dev).SecurityDescriptor).read() != second {
                return Err("a refused request changed the descriptor");
            }
            // Non-device objects store their descriptor in `ob::security`
            // (e.g. `ndis.sys` sets a DACL on its directory/section handles)
            // and free it when the object goes.
            let mut ev = nk_ntabi::ob::Handle::NULL;
            if crate::syscall::zw::ZwCreateEvent(&raw mut ev, 0x001F_0003, core::ptr::null(), 0, 0)
                != 0
            {
                return Err("a temporary event for security testing could not be created");
            }
            let set_ev = ZwSetSecurityObject(ev, DACL, sd_ptr.cast());
            let mut ev_obj = core::ptr::null_mut();
            let got_ev = ObReferenceObjectByHandle(
                ev,
                0,
                core::ptr::null(),
                0,
                &raw mut ev_obj,
                core::ptr::null_mut(),
            );
            let mut ev_sd = core::ptr::null_mut();
            let mut ev_alloc = 0u8;
            let got_sd = if got_ev == 0 {
                let st = crate::object::exports::ObGetObjectSecurity(
                    ev_obj,
                    &raw mut ev_sd,
                    &raw mut ev_alloc,
                );
                ObfDereferenceObject(ev_obj);
                st
            } else {
                got_ev
            };
            let ev_len = if got_sd == 0 && !ev_sd.is_null() {
                let n = RtlLengthSecurityDescriptor(ev_sd);
                crate::object::exports::ObReleaseObjectSecurity(ev_sd, ev_alloc);
                n
            } else {
                0
            };
            ZwClose(ev);
            if set_ev != 0 || got_ev != 0 || got_sd != 0 || ev_len < 20 + 64 {
                return Err("a non-device object did not keep the security descriptor set on it");
            }

            // Deleted while the handle is open, the device's memory and
            // its descriptor stay until the handle is closed.
            IoDeleteDevice(dev);
            if blocks() != held {
                return Err("a device with an open handle was freed when deleted");
            }
            if ZwClose(handle) != 0 || blocks() != before {
                return Err("closing the last handle did not free the device and its descriptor");
            }
            Ok(())
        })()
    };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    result?;
    ob_insert_maps_generic_explicit_sd()?;
    unnamed_section_has_null_sd()
}

/// `ObCreateObject` + `ObInsertObject` with an explicit SD granting
/// `GENERIC_ALL` must run `SeAssignSecurity` so generic ACE masks map against
/// the object type's `GenericMapping` (matching `win32kbase!CompositionObject`
/// opened by `LogonUI.exe`).
fn ob_insert_maps_generic_explicit_sd() -> Result<(), &'static str> {
    use crate::object::exports::ObOpenObjectByPointer;
    use crate::object::exports::{ObCreateObject, ObInsertObject, ObfDereferenceObject};
    use crate::object::object::ExCompositionObjectType;
    use crate::syscall::zw::ZwClose;

    let ga_sd = crate::lib::security::sddl::parse("D:(A;;GA;;;SY)")
        .map_err(|_| "failed to build GENERIC_ALL SDDL")?;
    let oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
        Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: 0,
        SecurityDescriptor: ga_sd.as_ptr().cast_mut().cast(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut comp: *mut c_void = core::ptr::null_mut();
    // SAFETY: kernel-mode `ObCreateObject` with valid stack `oa` and `comp` out-pointer.
    let st_create = unsafe {
        ObCreateObject(
            0,
            ExCompositionObjectType.value(),
            &raw const oa,
            0,
            core::ptr::null_mut(),
            16,
            0,
            0,
            &raw mut comp,
        )
    };
    if st_create != 0 || comp.is_null() {
        return Err("ObCreateObject failed for explicit GENERIC_ALL SD");
    }
    let mut comp_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: `comp` is a fresh object from `ObCreateObject`; bias=1 keeps one ref.
    let st_ins = unsafe {
        ObInsertObject(
            comp,
            core::ptr::null_mut(),
            0x1,
            1,
            core::ptr::null_mut(),
            &raw mut comp_h,
        )
    };
    if st_ins != 0 || comp_h.is_null() {
        return Err("ObInsertObject failed for explicit GENERIC_ALL SD");
    }
    let mut user_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: `comp` is kept alive by our bias reference; `user_h` is writable.
    let st_open = unsafe {
        ObOpenObjectByPointer(
            comp,
            0,
            core::ptr::null_mut(),
            0x1,
            ExCompositionObjectType.value(),
            1, /* UserMode */
            &raw mut user_h,
        )
    };
    // SAFETY: releases the bias reference acquired in `ObInsertObject`.
    unsafe { ObfDereferenceObject(comp) };
    if !user_h.is_null() {
        ZwClose(user_h);
    }
    ZwClose(comp_h);
    if st_open != 0 {
        return Err("ObInsertObject did not map GENERIC_ALL in explicit SD for UserMode open");
    }
    Ok(())
}

/// Unnamed objects whose type does not set `OB_TYPE_SECURITY_REQUIRED` (such
/// as `Section`, `Event`, `Mutant`, `Semaphore`, `Timer`, `IoCompletion`) have
/// a null security descriptor when created without an explicit SD (verified on
/// Windows 10 19045.2006 via `tools/oracle.py`). This lets `win32kbase.sys`
/// create an unnamed DComp `CSharedSection` in a client process and open it
/// for `dwm.exe` via `ObOpenObjectByPointer(..., UserMode, ...)` while attached
/// to `dwm.exe`.
fn unnamed_section_has_null_sd() -> Result<(), &'static str> {
    use crate::object::exports::ObfDereferenceObject;
    use crate::object::exports::{ObOpenObjectByPointer, ObReferenceObjectByHandle};
    use crate::object::object::MmSectionObjectType;
    use crate::syscall::nt::NtQuerySecurityObject;
    use crate::syscall::zw::{ZwClose, ZwCreateSection};

    let mut h_sec = nk_ntabi::ob::Handle::NULL;
    let max_sz: i64 = 0x4000;
    // SAFETY: stack pointers for `h_sec` and `max_sz` in KernelMode.
    let st_create = unsafe {
        ZwCreateSection(
            &raw mut h_sec,
            0x000F_001F,
            core::ptr::null(),
            &raw const max_sz,
            0x04,       /* PAGE_READWRITE */
            0x08000000, /* SEC_COMMIT */
            nk_ntabi::ob::Handle::NULL,
        )
    };
    if st_create != 0 || h_sec.is_null() {
        return Err("ZwCreateSection(unnamed) failed");
    }
    let mut sd_buf = [0u8; 64];
    let mut needed = 0u32;
    // SAFETY: valid kernel stack buffers for `NtQuerySecurityObject`.
    let st_q = unsafe {
        NtQuerySecurityObject(
            h_sec,
            0x0000_0007, /* OWNER|GROUP|DACL */
            sd_buf.as_mut_ptr().cast(),
            sd_buf.len() as u32,
            &raw mut needed,
        )
    };
    let mut sec_ptr = core::ptr::null_mut();
    // SAFETY: `h_sec` is a live `Section` handle; `sec_ptr` is writable.
    let st_ref = unsafe {
        ObReferenceObjectByHandle(
            h_sec,
            0,
            MmSectionObjectType.value(),
            0, /* KernelMode */
            &raw mut sec_ptr,
            core::ptr::null_mut(),
        )
    };
    ZwClose(h_sec);
    if st_q != 0 || needed != 20 {
        if st_ref == 0 && !sec_ptr.is_null() {
            // SAFETY: balances `ObReferenceObjectByHandle`.
            unsafe { ObfDereferenceObject(sec_ptr) };
        }
        return Err("unnamed Section did not report empty 20-byte SD");
    }
    if st_ref != 0 || sec_ptr.is_null() {
        return Err("ObReferenceObjectByHandle failed for unnamed Section");
    }
    let anon = crate::security::token::create(crate::lib::security::token::Token::anonymous())
        .ok_or("failed to create anonymous token for unnamed Section open test")?;
    let cur_thr = crate::kcore::thread::CurrentThread::current();
    crate::security::impersonate::set(
        &cur_thr,
        Some(crate::security::impersonate::Worn {
            token: anon,
            level: crate::lib::security::token::SECURITY_IMPERSONATION,
            effective_only: false,
            copy_on_open: false,
        }),
    );
    let mut h_user = nk_ntabi::ob::Handle::NULL;
    // SAFETY: `sec_ptr` is pinned by `ObReferenceObjectByHandle`; `h_user` is writable.
    let st_open = unsafe {
        ObOpenObjectByPointer(
            sec_ptr,
            0,
            core::ptr::null_mut(),
            0x6, /* SECTION_MAP_WRITE | SECTION_MAP_READ */
            MmSectionObjectType.value(),
            1, /* UserMode */
            &raw mut h_user,
        )
    };
    let mut h_user_zero = nk_ntabi::ob::Handle::NULL;
    // SAFETY: `sec_ptr` is pinned by `ObReferenceObjectByHandle`; `h_user_zero` is writable.
    let st_open_zero = unsafe {
        ObOpenObjectByPointer(
            sec_ptr,
            0,
            core::ptr::null_mut(),
            0,
            MmSectionObjectType.value(),
            1, /* UserMode */
            &raw mut h_user_zero,
        )
    };
    crate::security::impersonate::set(&cur_thr, None);
    // SAFETY: balances `ObReferenceObjectByHandle`.
    unsafe { ObfDereferenceObject(sec_ptr) };
    if !h_user.is_null() {
        ZwClose(h_user);
    }
    if !h_user_zero.is_null() {
        ZwClose(h_user_zero);
    }
    if st_open != 0 || h_user.is_null() {
        return Err("ObOpenObjectByPointer(UserMode) denied non-admin open of unnamed Section");
    }
    if st_open_zero != 0 || h_user_zero.is_null() {
        return Err("ObOpenObjectByPointer(UserMode, desired=0) denied open of null-SD Section");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("se.well-known", well_known);
    r.check("se.descriptor", descriptor);
    r.check("se.replace-sid", replace_sid);
    r.check("se.capture", capture);
    r.check("se.device", device);
    r.check("se.token", token::token_test);
    r.check("se.capture-user-address", capture_user_address);
    r.check("se.capture-user-mode", capture_user_mode);
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
