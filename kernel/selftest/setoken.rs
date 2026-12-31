//! Tests of tokens, subjects and access checks through the routines
//! drivers call: each test makes the calls a driver makes, with the
//! driver's own structures, and reads back what a driver would read.

use crate::kcore::mutex::apcs_disabled;
use crate::lib::bootinfo::BootInfo;
use crate::memory::pool;
use crate::object::object;
use crate::process::process;
use crate::security::access::*;
use crate::security::exports::*;
use crate::security::token::*;
use crate::syscall::zw::{
    ZwDuplicateToken, ZwImpersonateAnonymousToken, ZwOpenProcessTokenEx, ZwOpenThreadTokenEx,
    ZwQueryInformationToken,
};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::FILE_GENERIC_MAPPING;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, LUID_AND_ATTRIBUTES, PRIVILEGE_SET, SECURITY_CLIENT_CONTEXT,
    SECURITY_DESCRIPTOR, SECURITY_QUALITY_OF_SERVICE, SECURITY_SUBJECT_CONTEXT,
    TOKEN_HAS_TRAVERSE_PRIVILEGE,
};

pub(super) static GROUP: Group = Group {
    names: &[
        "se.subject-context",
        "se.access-state",
        "se.access-check",
        "se.access-check.privileges",
        "se.privileges",
        "se.privileges.append",
        "se.assign",
        "se.descriptor-info",
        "se.token-query",
        "se.token-handles",
        "se.impersonation",
        "se.client-security",
        "se.anonymous",
        "se.audit",
    ],
    run,
    manual: false,
};

/// Pool tag of the tests' own blocks.
const TAG: u32 = u32::from_le_bytes(*b"SeTs");

/// `GENERIC_READ`, `DELETE`, `MAXIMUM_ALLOWED`.
const GENERIC_READ: u32 = 0x8000_0000;
const DELETE: u32 = 0x0001_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// A structure a driver would have on its stack, every byte `0xA5`:
/// whatever a routine does not write stays visible.
fn dirty<T>() -> T {
    let mut value = core::mem::MaybeUninit::<T>::uninit();
    // SAFETY: the bytes of `value`; the types this is used for are
    // integers and pointers, for which any bytes are a value.
    unsafe {
        value.as_mut_ptr().write_bytes(0xA5, 1);
        value.assume_init()
    }
}

/// The System process's token with a reference, and how many it has.
fn primary() -> (*mut u8, i64) {
    let token = process::reference_primary_token().cast::<u8>();
    // SAFETY: the reference just taken.
    (token, unsafe { references(token) })
}

/// A captured subject is the System process acting as itself, holds
/// its token until released, and locking it is a critical region.
fn subject_context() -> Result<(), &'static str> {
    let (token, before) = primary();
    let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
    let subject = &raw mut subject;
    // SAFETY: a local that outlives the calls; the token outlives all.
    let verdict = unsafe {
        SeCaptureSubjectContext(subject);
        let captured = subject.read();
        let held = references(token);
        let free = apcs_disabled();
        SeLockSubjectContext(subject);
        let locked = apcs_disabled();
        SeUnlockSubjectContext(subject);
        let unlocked = apcs_disabled();
        SeReleaseSubjectContext(subject);
        let released = subject.read();
        if !captured.ClientToken.is_null()
            || captured.PrimaryToken != token.cast()
            || captured.ProcessAuditId as u64 != nk_ntabi::process::SYSTEM_PROCESS_ID
        {
            Err("a captured subject is not the System process acting as itself")
        } else if captured.ImpersonationLevel != 0xA5A5_A5A5 {
            Err("a capture with no client wrote an impersonation level")
        } else if held != before + 1 || references(token) != before {
            Err("a captured subject did not hold its token exactly until released")
        } else if free || !locked || unlocked {
            Err("a locked subject is not a critical region, or an unlocked one is")
        } else if !released.ClientToken.is_null() || !released.PrimaryToken.is_null() {
            Err("a released subject still names its tokens")
        } else {
            Ok(())
        }
    };
    // SAFETY: the reference `primary` took.
    unsafe { object::dereference(token) };
    verdict
}

/// What `SeCreateAccessState` leaves in the caller's two structures,
/// and what `SeDeleteAccessState` gives back.
fn access_state() -> Result<(), &'static str> {
    let (token, before) = primary();
    let (mut states, mut auxes): ([ACCESS_STATE; 3], [AUX_ACCESS_DATA; 3]) = (dirty(), dirty());
    let (states, auxes) = (states.as_mut_ptr(), auxes.as_mut_ptr());
    let aux = |i: usize| auxes.wrapping_add(i);
    let [first, second, third] = [0, 1, 2].map(|i| states.wrapping_add(i));
    // SAFETY: locals that outlive the calls; the token outlives all.
    let verdict = unsafe {
        let made = [
            SeCreateAccessState(first, aux(0), GENERIC_READ | DELETE, &FILE_GENERIC_MAPPING),
            SeCreateAccessState(second, aux(1), MAXIMUM_ALLOWED, &FILE_GENERIC_MAPPING),
            SeCreateAccessState(third, aux(2), GENERIC_READ, core::ptr::null()),
        ];
        let held = references(token);
        let verdict = (|| {
            if made != [0; 3] {
                return Err("an access state was not created");
            }
            let (a, x) = (&*first.cast_const(), &*aux(0).cast_const());
            if a.RemainingDesiredAccess != 0x13_0089
                || a.OriginalDesiredAccess != 0x13_0089
                || a.PreviouslyGrantedAccess != 0
            {
                return Err("a new access state does not hold the access asked for, mapped");
            }
            if (*second).RemainingDesiredAccess != MAXIMUM_ALLOWED
                || (*third).RemainingDesiredAccess != GENERIC_READ
            {
                return Err("access that no mapping applies to was changed");
            }
            if a.Flags != TOKEN_HAS_TRAVERSE_PRIVILEGE {
                return Err("the System token's right to traverse is not in the access state");
            }
            let subject = &a.SubjectSecurityContext;
            if subject.PrimaryToken != token.cast()
                || !subject.ClientToken.is_null()
                || subject.ProcessAuditId as u64 != 4
            {
                return Err("a new access state's subject is not the caller");
            }
            let id = |state: *const ACCESS_STATE| {
                ((*state).OperationID.LowPart, (*state).OperationID.HighPart)
            };
            if id(first) == (0, 0) || id(first) == id(second) || id(second) == id(third) {
                return Err("two access states share an operation id");
            }
            if a.AuxData != aux(0).cast()
                || x.PrivilegesUsed != (&raw mut (*first).Privileges).cast()
                || x.GenericMapping.GenericRead != FILE_GENERIC_MAPPING.GenericRead
                || x.GenericMapping.GenericAll != FILE_GENERIC_MAPPING.GenericAll
                || (*aux(2)).GenericMapping.GenericAll != 0
            {
                return Err("the auxiliary data is not the caller's room, filled in");
            }
            let quiet = a.SecurityEvaluated == 0
                && a.GenerateAudit == 0
                && a.GenerateOnClose == 0
                && a.PrivilegesAllocated == 0
                && a.AuditPrivileges == 0
                && a.SecurityDescriptor.is_null()
                && a.Privileges == [0; 11]
                && a.ObjectName.Length == 0
                && a.ObjectName.Buffer.is_null()
                && a.ObjectTypeName.Buffer.is_null()
                && x.AccessesToAudit == 0
                && x.NewSecurityDescriptor.is_null()
                && x.DeRefSecurityDescriptor.is_null()
                && x.AccessReasons == [0; 32]
                && x.GenerateStagingEvents == 0;
            if !quiet {
                return Err("a new access state holds something nobody put there");
            }
            Ok(())
        })();
        // What an open leaves in the pool for the state to free: the
        // names, and a descriptor nobody took. The group's leak check
        // says whether they were freed.
        (&raw mut (*first).ObjectName.Buffer).write(pool::alloc(32, TAG).cast());
        (&raw mut (*first).ObjectTypeName.Buffer).write(pool::alloc(32, TAG).cast());
        (&raw mut (*aux(0)).NewSecurityDescriptor).write(pool::alloc(32, TAG).cast());
        for state in [first, second, third] {
            SeDeleteAccessState(state);
        }
        if verdict.is_ok() && held != before + 3 {
            Err("an access state did not hold its token")
        } else if verdict.is_ok() && references(token) != before {
            Err("a deleted access state still holds its token")
        } else if verdict.is_ok() && !(*aux(0)).NewSecurityDescriptor.is_null() {
            Err("a deleted access state still names the descriptor it freed")
        } else {
            verdict
        }
    };
    // SAFETY: the reference `primary` took.
    unsafe { object::dereference(token) };
    verdict
}

// ---- descriptors made by hand ---------------------------------------------

/// A SID of one or two sub-authorities, laid out as the kernel's.
#[repr(C, align(4))]
struct Sid([u8; 16]);

const fn sid(authority: u8, sub_authorities: &[u32]) -> Sid {
    let (bytes, _) = crate::lib::security::sid(authority, sub_authorities);
    let mut out = [0; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = bytes[i];
        i += 1;
    }
    Sid(out)
}

static SYSTEM: Sid = sid(5, &[18]);
static ADMINS: Sid = sid(5, &[32, 544]);
static WORLD: Sid = sid(1, &[0]);
static AUTHENTICATED: Sid = sid(5, &[11]);
static ANONYMOUS: Sid = sid(5, &[7]);
static OWNER_RIGHTS: Sid = sid(3, &[4]);
static NULL_SID: Sid = sid(0, &[0]);

impl Sid {
    fn bytes(&self) -> &[u8] {
        &self.0[..crate::lib::security::sid_length(usize::from(self.0[1]))]
    }
}

const ALLOW: u8 = 0;
const DENY: u8 = 1;

/// One entry of an access list: type, flags, mask, SID.
type Ace = (u8, u8, u32, &'static Sid);

/// An access list of these entries, exactly as long as they are.
fn acl(aces: &[Ace]) -> Vec<u8> {
    let mut list = alloc::vec![
        crate::lib::security::ACL_REVISION,
        0,
        0,
        0,
        aces.len() as u8,
        0,
        0,
        0
    ];
    for &(kind, flags, mask, sid) in aces {
        let sid = sid.bytes();
        list.extend([kind, flags, 8 + sid.len() as u8, 0]);
        list.extend(mask.to_le_bytes());
        list.extend(sid);
    }
    list[2] = list.len() as u8;
    list
}

/// How a descriptor's access list is given.
#[derive(Clone, Copy)]
enum Dacl {
    /// None: the "present" bit is clear.
    Absent,
    /// Present, and a null pointer.
    Null,
    List(&'static [Ace]),
}

/// An absolute descriptor as a driver builds one, with the list it
/// points to.
struct Absolute {
    sd: SECURITY_DESCRIPTOR,
    _list: Vec<u8>,
}

impl Absolute {
    fn new(owner: Option<&'static Sid>, group: Option<&'static Sid>, dacl: Dacl) -> Self {
        Self::with_control(owner, group, dacl, 0)
    }

    fn with_control(
        owner: Option<&'static Sid>,
        group: Option<&'static Sid>,
        dacl: Dacl,
        control: u16,
    ) -> Self {
        let mut list = match dacl {
            Dacl::List(aces) => acl(aces),
            _ => Vec::new(),
        };
        let pointer = |sid: Option<&'static Sid>| {
            sid.map_or(core::ptr::null_mut(), |sid| {
                core::ptr::from_ref(sid).cast_mut().cast()
            })
        };
        let sd = SECURITY_DESCRIPTOR {
            Revision: crate::lib::security::SECURITY_DESCRIPTOR_REVISION,
            Sbz1: 0,
            Control: control
                | match dacl {
                    Dacl::Absent => 0,
                    _ => crate::lib::security::SE_DACL_PRESENT,
                },
            Owner: pointer(owner),
            Group: pointer(group),
            Sacl: core::ptr::null_mut(),
            Dacl: match dacl {
                Dacl::List(_) => list.as_mut_ptr().cast(),
                _ => core::ptr::null_mut(),
            },
        };
        Self { sd, _list: list }
    }

    fn pointer(&mut self) -> *mut c_void {
        (&raw mut self.sd).cast()
    }
}

// ---- the access check -----------------------------------------------------

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const ASS: u32 = 0x0100_0000;
const MAX: u32 = MAXIMUM_ALLOWED;
const FILE_ALL: u32 = 0x001F_01FF;
const FILE_READ: u32 = 0x0012_0089;
const GENERIC_ALL: u32 = 0x1000_0000;
const DENIED: u32 = 0xC000_0022;
const NOT_HELD: u32 = 0xC000_0061;
const BAD_LEVEL: u32 = 0xC000_00A5;
const INHERIT_ONLY: u8 = 0x08;

static ALLOW_RW: [Ace; 1] = [(ALLOW, 0, 3, &SYSTEM)];
static ALLOW_R: [Ace; 1] = [(ALLOW, 0, 1, &SYSTEM)];
static ALLOW_ALL: [Ace; 1] = [(ALLOW, 0, FILE_ALL, &SYSTEM)];
static DENY_ALL: [Ace; 1] = [(DENY, 0, FILE_ALL, &SYSTEM)];
static DENY_FIRST: [Ace; 2] = [(DENY, 0, 1, &SYSTEM), (ALLOW, 0, 3, &SYSTEM)];
static DENY_LAST: [Ace; 2] = [(ALLOW, 0, 3, &SYSTEM), (DENY, 0, 1, &SYSTEM)];
static BY_GROUPS: [Ace; 3] = [
    (ALLOW, 0, 1, &WORLD),
    (ALLOW, 0, 2, &ADMINS),
    (ALLOW, 0, 4, &AUTHENTICATED),
];
static DENY_GROUP: [Ace; 2] = [(DENY, 0, 2, &WORLD), (ALLOW, 0, 3, &SYSTEM)];
static STRANGER: [Ace; 1] = [(ALLOW, 0, FILE_ALL, &ANONYMOUS)];
static DENY_STRANGER: [Ace; 2] = [(DENY, 0, 1, &ANONYMOUS), (ALLOW, 0, 1, &SYSTEM)];
static OWNER_READS: [Ace; 1] = [(ALLOW, 0, READ_CONTROL, &OWNER_RIGHTS)];
static OWNER_ONE: [Ace; 1] = [(ALLOW, 0, 1, &OWNER_RIGHTS)];
static GENERIC_READ_ACE: [Ace; 1] = [(ALLOW, 0, GENERIC_READ, &SYSTEM)];
static GENERIC_ALL_ACE: [Ace; 1] = [(ALLOW, 0, GENERIC_ALL, &SYSTEM)];
static FILE_READ_ACE: [Ace; 1] = [(ALLOW, 0, FILE_READ, &SYSTEM)];
static INHERIT_ONLY_ACE: [Ace; 1] = [(ALLOW, INHERIT_ONLY, 1, &SYSTEM)];

/// One question: the owner, the list, what is asked, what was granted
/// before, whether for kernel mode; and the answer: status and access
/// granted (the routine returns TRUE exactly when the status is zero).
type Check = (&'static Sid, Dacl, u32, u32, bool, u32, u32);

/// The questions the conformance driver `nkc-se` asks of the System
/// process's token, in its order, with the answers Windows gave it
/// (`oracle/nkc-se.txt`).
static CHECKS: &[Check] = &[
    // Kernel mode: nothing is looked at.
    (
        &ANONYMOUS,
        Dacl::List(&STRANGER),
        FILE_ALL,
        0,
        true,
        0,
        FILE_ALL,
    ),
    (&ANONYMOUS, Dacl::List(&STRANGER), MAX, 0, true, 0, FILE_ALL),
    (
        &ANONYMOUS,
        Dacl::List(&STRANGER),
        ASS | 1,
        0,
        true,
        0,
        ASS | 1,
    ),
    // An entry for the user.
    (&ANONYMOUS, Dacl::List(&ALLOW_RW), 1, 0, false, 0, 1),
    (&ANONYMOUS, Dacl::List(&ALLOW_RW), 7, 0, false, DENIED, 0),
    // Deny, then allow; allow, then deny: the order stored decides.
    (&ANONYMOUS, Dacl::List(&DENY_FIRST), 2, 0, false, 0, 2),
    (&ANONYMOUS, Dacl::List(&DENY_FIRST), 3, 0, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&DENY_FIRST), MAX, 0, false, 0, 2),
    (&ANONYMOUS, Dacl::List(&DENY_LAST), 3, 0, false, 0, 3),
    (&ANONYMOUS, Dacl::List(&DENY_LAST), MAX, 0, false, 0, 3),
    // Groups.
    (&ANONYMOUS, Dacl::List(&BY_GROUPS), 7, 0, false, 0, 7),
    (&ANONYMOUS, Dacl::List(&DENY_GROUP), 2, 0, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&DENY_GROUP), MAX, 0, false, 0, 1),
    // Entries for a SID the token does not have.
    (&ANONYMOUS, Dacl::List(&STRANGER), 1, 0, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&STRANGER), MAX, 0, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&DENY_STRANGER), 1, 0, false, 0, 1),
    // No access list, and one that is present and null.
    (&ANONYMOUS, Dacl::Absent, 1, 0, false, 0, 1),
    (&ANONYMOUS, Dacl::Absent, MAX, 0, false, 0, FILE_ALL),
    (
        &ANONYMOUS,
        Dacl::Absent,
        MAX | 0x1000,
        0,
        false,
        0,
        FILE_ALL | 0x1000,
    ),
    (&ANONYMOUS, Dacl::Null, 1, 0, false, 0, 1),
    (&ANONYMOUS, Dacl::Null, MAX, 0, false, 0, FILE_ALL),
    // An empty list: nothing, but for what an owner has unasked.
    (&ANONYMOUS, Dacl::List(&[]), 1, 0, false, DENIED, 0),
    (
        &ANONYMOUS,
        Dacl::List(&[]),
        READ_CONTROL,
        0,
        false,
        DENIED,
        0,
    ),
    (&ANONYMOUS, Dacl::List(&[]), MAX, 0, false, DENIED, 0),
    (
        &SYSTEM,
        Dacl::List(&[]),
        READ_CONTROL | WRITE_DAC,
        0,
        false,
        0,
        0x6_0000,
    ),
    (&SYSTEM, Dacl::List(&[]), DELETE, 0, false, DENIED, 0),
    (&SYSTEM, Dacl::List(&[]), MAX, 0, false, 0, 0x6_0000),
    (
        &ADMINS,
        Dacl::List(&[]),
        READ_CONTROL,
        0,
        false,
        0,
        READ_CONTROL,
    ),
    // An entry for OWNER RIGHTS replaces what the owner has unasked.
    (
        &SYSTEM,
        Dacl::List(&OWNER_READS),
        WRITE_DAC,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &SYSTEM,
        Dacl::List(&OWNER_READS),
        READ_CONTROL,
        0,
        false,
        0,
        READ_CONTROL,
    ),
    (
        &SYSTEM,
        Dacl::List(&OWNER_READS),
        MAX,
        0,
        false,
        0,
        READ_CONTROL,
    ),
    (&ANONYMOUS, Dacl::List(&OWNER_ONE), 1, 0, false, DENIED, 0),
    (&SYSTEM, Dacl::List(&OWNER_ONE), 1, 0, false, 0, 1),
    (
        &SYSTEM,
        Dacl::List(&OWNER_ONE),
        READ_CONTROL,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &SYSTEM,
        Dacl::List(&DENY_ALL),
        READ_CONTROL,
        0,
        false,
        0,
        READ_CONTROL,
    ),
    // Generic rights are nobody's to map here: not an entry's, not the
    // request's.
    (
        &ANONYMOUS,
        Dacl::List(&GENERIC_READ_ACE),
        FILE_READ,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&GENERIC_READ_ACE),
        FILE_READ | 2,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&GENERIC_ALL_ACE),
        MAX,
        0,
        false,
        0,
        GENERIC_ALL,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&FILE_READ_ACE),
        GENERIC_READ,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&INHERIT_ONLY_ACE),
        1,
        0,
        false,
        DENIED,
        0,
    ),
    // Access granted before.
    (&ANONYMOUS, Dacl::List(&ALLOW_R), 1, 0x100, false, 0, 0x101),
    (&ANONYMOUS, Dacl::List(&ALLOW_R), 2, 0x100, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&ALLOW_R), 0, 0, false, DENIED, 0),
    (&ANONYMOUS, Dacl::List(&ALLOW_R), 0, 0x100, false, 0, 0x100),
    (
        &ANONYMOUS,
        Dacl::List(&STRANGER),
        MAX,
        0x100,
        false,
        0,
        0x100,
    ),
    // Rights a privilege gives: the token holds both, disabled.
    (
        &ANONYMOUS,
        Dacl::List(&ALLOW_ALL),
        ASS,
        0,
        false,
        NOT_HELD,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&ALLOW_ALL),
        MAX | ASS,
        0,
        false,
        NOT_HELD,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&[]),
        WRITE_OWNER,
        0,
        false,
        DENIED,
        0,
    ),
    (
        &ANONYMOUS,
        Dacl::List(&ALLOW_ALL),
        WRITE_OWNER,
        0,
        false,
        0,
        WRITE_OWNER,
    ),
];

/// What one call of `SeAccessCheck` wrote and returned: the status, the
/// access granted, the return value, and the privilege set.
struct Answer {
    status: u32,
    granted: u32,
    allowed: u8,
    privileges: *mut PRIVILEGE_SET,
}

/// One access check, the way a driver makes it: results start out as
/// rubbish, so what the routine does not write shows.
///
/// # Safety
/// `subject` is a captured subject context.
unsafe fn check(
    descriptor: *mut c_void,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    desired: u32,
    previously: u32,
    kernel: bool,
) -> Answer {
    let mut privileges = core::ptr::dangling_mut::<PRIVILEGE_SET>();
    let (mut granted, mut status) = (0xAAAA_AAAAu32, 0xAAAA_AAAAu32 as i32);
    // SAFETY: per the contract; the results are locals.
    let allowed = unsafe {
        SeAccessCheck(
            descriptor,
            subject,
            1,
            desired,
            previously,
            &raw mut privileges,
            &FILE_GENERIC_MAPPING,
            i8::from(!kernel),
            &raw mut granted,
            &raw mut status,
        )
    };
    Answer {
        status: status as u32,
        granted,
        allowed,
        privileges,
    }
}

/// Every question of the table gets Windows' answer, as the System
/// process's own subject.
fn access_check() -> Result<(), &'static str> {
    let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
    let subject = &raw mut subject;
    let mut wrong = 0;
    // SAFETY: the subject is captured for as long as it is used.
    unsafe {
        SeCaptureSubjectContext(subject);
        for (i, &(owner, dacl, desired, previously, kernel, status, granted)) in
            CHECKS.iter().enumerate()
        {
            let mut descriptor = Absolute::new(Some(owner), Some(&SYSTEM), dacl);
            let answer = check(descriptor.pointer(), subject, desired, previously, kernel);
            let expected = (status, granted, u8::from(status == 0));
            if (answer.status, answer.granted, answer.allowed) != expected
                || !answer.privileges.is_null()
            {
                crate::debug::print(format_args!(
                    "se.access-check: question {i}: {:#x} {:#x} {}, not {expected:#x?}\n",
                    answer.status, answer.granted, answer.allowed
                ));
                wrong += 1;
            }
        }
        // A null descriptor: refused for user mode, not looked at for
        // kernel mode.
        let null = core::ptr::null_mut();
        let (user, kernel) = (
            check(null, subject, 1, 0, false),
            check(null, subject, 1, 0, true),
        );
        SeReleaseSubjectContext(subject);
        if (user.status, user.granted, user.allowed) != (DENIED, 0, 0)
            || (kernel.status, kernel.granted, kernel.allowed) != (0, 1, 1)
        {
            return Err("a null descriptor was not refused, or was looked at for kernel mode");
        }
    }
    if wrong != 0 {
        return Err("an access check gave another answer than Windows");
    }
    Ok(())
}

/// A subject context a test fills in itself: `client` at `level`,
/// beside the System process's token.
struct Subject {
    context: SECURITY_SUBJECT_CONTEXT,
}

impl Subject {
    /// # Safety
    /// `client` is a token object; the subject takes no reference of
    /// its own on it, so it must outlive the subject.
    unsafe fn acting_as(client: *mut u8, level: u32) -> Self {
        Self {
            context: SECURITY_SUBJECT_CONTEXT {
                ClientToken: client.cast(),
                ImpersonationLevel: level,
                PrimaryToken: process::reference_primary_token().cast(),
                ProcessAuditId: nk_ntabi::process::SYSTEM_PROCESS_ID as *mut c_void,
            },
        }
    }

    fn pointer(&mut self) -> *mut SECURITY_SUBJECT_CONTEXT {
        &raw mut self.context
    }
}

impl Drop for Subject {
    fn drop(&mut self) {
        // SAFETY: the reference `acting_as` took.
        unsafe { object::dereference(self.context.PrimaryToken.cast()) };
    }
}

/// A token like the System process's with `SeSecurityPrivilege` and
/// `SeTakeOwnershipPrivilege` enabled, as an object.
fn privileged_token() -> Result<*mut u8, &'static str> {
    use crate::lib::security::token::{
        SE_PRIVILEGE_ENABLED, SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE, Token,
    };
    let mut token = Token::system();
    for privilege in &mut token.privileges {
        if [SE_SECURITY_PRIVILEGE, SE_TAKE_OWNERSHIP_PRIVILEGE].contains(&privilege.luid) {
            privilege.attributes |= SE_PRIVILEGE_ENABLED;
        }
    }
    create(token)
        .map(|p| p.into_typed_raw().cast())
        .ok_or("no memory for a token")
}

/// The privileges of a set: each number, with its attributes.
///
/// # Safety
/// `set` is a privilege set.
unsafe fn privileges_of(set: *const PRIVILEGE_SET) -> Vec<(u32, u32)> {
    // SAFETY: per the contract: the count says how many entries follow.
    unsafe {
        let first = (&raw const (*set).Privilege).cast::<LUID_AND_ATTRIBUTES>();
        (0..(*set).PrivilegeCount as usize)
            .map(|i| {
                let entry = first.add(i).read();
                (entry.Luid.LowPart, entry.Attributes)
            })
            .collect()
    }
}

/// A privilege that grants a right is handed out in a set the caller
/// frees; the level of a client decides whether it may ask at all.
fn access_check_privileges() -> Result<(), &'static str> {
    const USED: u32 = 0x8000_0000;
    let client = privileged_token()?;
    let mut descriptor = Absolute::new(Some(&ANONYMOUS), Some(&SYSTEM), Dacl::List(&ALLOW_R));
    let descriptor = descriptor.pointer();
    // SAFETY: the client token lives until the last line.
    let verdict = unsafe {
        let mut impersonating = Subject::acting_as(client, 2);
        let mut identifying = Subject::acting_as(client, 1);
        let both = check(
            descriptor,
            impersonating.pointer(),
            ASS | WRITE_OWNER | 1,
            0,
            false,
        );
        let one = check(descriptor, impersonating.pointer(), ASS, 0, false);
        let none = check(descriptor, impersonating.pointer(), 1, 0, false);
        let refused = check(descriptor, impersonating.pointer(), ASS | 2, 0, false);
        let level = check(descriptor, identifying.pointer(), 1, 0, false);
        let kernel = check(descriptor, identifying.pointer(), ASS, 0, true);
        let sets = [both.privileges, one.privileges].map(|set| {
            if set.is_null() {
                Vec::new()
            } else {
                let privileges = privileges_of(set);
                let control = (*set).Control;
                SeFreePrivileges(set);
                if control == 0 { privileges } else { Vec::new() }
            }
        });
        if (both.status, both.granted, both.allowed) != (0, ASS | WRITE_OWNER | 1, 1)
            || sets[0] != [(8, USED), (9, USED)]
        {
            Err("two privileges that granted rights were not handed out as used")
        } else if (one.status, one.granted) != (0, ASS) || sets[1] != [(8, USED)] {
            Err("the privilege that granted system security was not handed out")
        } else if (none.status, none.granted) != (0, 1) || !none.privileges.is_null() {
            Err("a check no privilege took part in handed out a privilege set")
        } else if (refused.status, refused.granted, refused.allowed) != (DENIED, 0, 0)
            || !refused.privileges.is_null()
        {
            Err("a refused check handed out a privilege set")
        } else if (level.status, level.granted, level.allowed) != (BAD_LEVEL, 0, 0) {
            Err("a client that only identifies was checked for access")
        } else if (kernel.status, kernel.granted) != (0, ASS) || !kernel.privileges.is_null() {
            Err("kernel mode looked at the subject")
        } else {
            Ok(())
        }
    };
    // SAFETY: the reference `privileged_token` gave.
    unsafe { object::dereference(client) };
    verdict
}

// ---- privileges -----------------------------------------------------------

/// A set of up to four privileges, as a driver declares one: the set,
/// then the entries after its first.
#[repr(C)]
struct Set {
    set: PRIVILEGE_SET,
    more: [LUID_AND_ATTRIBUTES; 3],
}

impl Set {
    fn of(control: u32, privileges: &[(u32, u32)]) -> Self {
        // SAFETY: integers, for which all-zero is a value.
        let mut set: Self = unsafe { core::mem::zeroed() };
        set.set.PrivilegeCount = privileges.len() as u32;
        set.set.Control = control;
        let first = (&raw mut set.set.Privilege).cast::<LUID_AND_ATTRIBUTES>();
        for (i, &(number, attributes)) in privileges.iter().enumerate() {
            // SAFETY: at most four entries, which the structure has.
            unsafe {
                (*first.add(i)).Luid.LowPart = number;
                (*first.add(i)).Attributes = attributes;
            }
        }
        set
    }

    fn pointer(&mut self) -> *mut PRIVILEGE_SET {
        &raw mut self.set
    }
}

const fn luid(number: u32) -> nk_ntabi::se::LUID {
    nk_ntabi::se::LUID {
        LowPart: number,
        HighPart: 0,
    }
}

/// The privilege checks, with the sets and the answers of `nkc-se`.
fn privileges() -> Result<(), &'static str> {
    const ALL: u32 = 1;
    const USED: u32 = 0x8000_0000;
    // Which privileges, by number, the System token holds enabled.
    let held = (0..64).fold(0u64, |held, number| {
        held | u64::from(single_privilege_check(
            luid(number),
            crate::syscall::capture::PreviousMode::User,
        )) << number
    });
    if held != 0x1E_60B1_E890 {
        return Err("the privileges the System token holds enabled are not Windows'");
    }
    if !single_privilege_check(luid(8), crate::syscall::capture::PreviousMode::Kernel)
        || !single_privilege_check(luid(63), crate::syscall::capture::PreviousMode::Kernel)
    {
        return Err("kernel mode does not hold every privilege");
    }
    let (token, before) = primary();
    let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
    let subject = &raw mut subject;
    // (control, the set, for kernel mode) and (answer, the set after).
    type Case = (u32, &'static [(u32, u32)], bool, u8, &'static [(u32, u32)]);
    let cases: [Case; 8] = [
        (ALL, &[(7, 0)], false, 1, &[(7, USED)]),
        (ALL, &[(7, 0), (2, 0)], false, 0, &[(7, USED), (2, 0)]),
        (0, &[(7, 0), (2, 0)], false, 1, &[(7, USED), (2, 0)]),
        (ALL, &[(63, 0)], false, 0, &[(63, 0)]),
        (ALL, &[(63, 0)], true, 1, &[(63, 0)]),
        (ALL, &[], false, 1, &[]),
        (0, &[], false, 0, &[]),
        (
            0,
            &[(2, USED | 1), (20, 1)],
            false,
            1,
            &[(2, 1), (20, USED | 1)],
        ),
    ];
    let mut wrong = 0;
    // SAFETY: the subject is captured for as long as it is used.
    unsafe {
        SeCaptureSubjectContext(subject);
        for (i, &(control, set, kernel, answer, after)) in cases.iter().enumerate() {
            let mut set = Set::of(control, set);
            let got = SePrivilegeCheck(set.pointer(), subject, i8::from(!kernel));
            if got != answer || privileges_of(set.pointer()) != after {
                crate::debug::print(format_args!("se.privileges: set {i}: {got}\n"));
                wrong += 1;
            }
        }
        SeReleaseSubjectContext(subject);
        // A client that only identifies holds nothing.
        let mut identifying = Subject::acting_as(token, 1);
        let mut set = Set::of(ALL, &[(7, 0)]);
        if SePrivilegeCheck(set.pointer(), identifying.pointer(), 1) != 0
            || privileges_of(set.pointer()) != [(7, 0)]
        {
            wrong += 1;
        }
    }
    // SAFETY: the reference `primary` took.
    let left = unsafe {
        let left = references(token);
        object::dereference(token);
        left
    };
    if wrong != 0 {
        return Err("a privilege check gave another answer than Windows");
    }
    if left != before {
        return Err("a privilege check kept a reference to the token");
    }
    Ok(())
}

/// Privileges an open has used stay in the access state while three
/// are enough, then move to the pool, which the state's end frees.
fn append_privileges() -> Result<(), &'static str> {
    let (mut state, mut aux): (ACCESS_STATE, AUX_ACCESS_DATA) = (dirty(), dirty());
    let (state, aux) = (&raw mut state, &raw mut aux);
    let numbers = |set: *const PRIVILEGE_SET| -> Vec<u32> {
        // SAFETY: a privilege set of the state.
        unsafe { privileges_of(set) }
            .iter()
            .map(|&(number, _)| number)
            .collect()
    };
    // SAFETY: locals that outlive the calls.
    unsafe {
        if SeCreateAccessState(state, aux, 1, &FILE_GENERIC_MAPPING) != 0 {
            return Err("no access state");
        }
        let own = (&raw mut (*state).Privileges).cast::<PRIVILEGE_SET>();
        let verdict = (|| {
            let mut one = Set::of(1, &[(7, 0)]);
            let mut two = Set::of(1, &[(23, 0), (20, 0)]);
            if SeAppendPrivileges(state, one.pointer()) != 0
                || numbers(own) != [7]
                || (*state).PrivilegesAllocated != 0
            {
                return Err("the first privilege is not in the state's own set");
            }
            if SeAppendPrivileges(state, two.pointer()) != 0
                || numbers(own) != [7, 23, 20]
                || (*state).PrivilegesAllocated != 0
                || (*aux).PrivilegesUsed != own
                || (*own).Control != 0
            {
                return Err("three privileges do not fit the state's own set");
            }
            let mut fourth = Set::of(1, &[(21, 0)]);
            if SeAppendPrivileges(state, fourth.pointer()) != 0 {
                return Err("a fourth privilege was refused");
            }
            let moved = (*aux).PrivilegesUsed;
            if moved == own || (*state).PrivilegesAllocated != 1 {
                return Err("a fourth privilege did not move the set to the pool");
            }
            if numbers(moved) != [7, 23, 20, 21] || numbers(own) != [7, 23, 20] {
                return Err("the moved set is not the old one and the new privilege");
            }
            // Once more: from the pool to the pool, the old block freed.
            if SeAppendPrivileges(state, two.pointer()) != 0
                || numbers((*aux).PrivilegesUsed) != [7, 23, 20, 21, 23, 20]
            {
                return Err("privileges were not added to a set in the pool");
            }
            Ok(())
        })();
        // Frees the set in the pool: the group's leak check says so.
        SeDeleteAccessState(state);
        verdict
    }
}

// ---- the descriptor of an object ------------------------------------------

/// A descriptor a routine handed out, taken apart: control bits, owner,
/// group, and the access list's entries (type, flags, mask, SID), or
/// `None` for no list.
type Dump = (u16, Vec<u8>, Vec<u8>, Option<Vec<(u8, u8, u32, Vec<u8>)>>);

/// # Safety
/// `descriptor` is a self-relative descriptor in a pool block.
unsafe fn dump(descriptor: *mut c_void) -> Option<Dump> {
    // SAFETY: per the contract; its length is what its parts say.
    let block = unsafe {
        let length = crate::security::exports::RtlLengthSecurityDescriptor(descriptor) as usize;
        core::slice::from_raw_parts(descriptor.cast::<u8>(), length)
    };
    let parts = crate::lib::security::parse_relative(block)?;
    let entries = parts.dacl().map(|dacl| {
        crate::lib::security::acl::aces(dacl)
            .filter_map(|ace| {
                let (mask, sid) = ace.basic()?;
                Some((ace.kind, ace.flags, mask, sid.to_vec()))
            })
            .collect()
    });
    Some((
        parts.control(),
        parts.owner().unwrap_or_default().to_vec(),
        parts.group().unwrap_or_default().to_vec(),
        entries,
    ))
}

static USERS: Sid = sid(5, &[32, 545]);
static CREATOR_OWNER: Sid = sid(3, &[0]);
const OI: u8 = 0x01;
const CI: u8 = 0x02;
const NP: u8 = 0x04;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// A parent's list: an entry for each way of being inherited.
static PARENT: [Ace; 7] = [
    (ALLOW, OI, 1, &WORLD),
    (ALLOW, CI, 2, &ADMINS),
    (ALLOW, OI | CI | INHERIT_ONLY, GENERIC_EXECUTE, &SYSTEM),
    (ALLOW, CI | NP, 8, &AUTHENTICATED),
    (ALLOW, OI | CI, GENERIC_ALL, &CREATOR_OWNER),
    (ALLOW, 0, 0x10, &USERS),
    (DENY, OI, 0x20, &ANONYMOUS),
];
/// A list the creator supplies.
static SUPPLIED: [Ace; 2] = [
    (ALLOW, 0, GENERIC_READ, &WORLD),
    (ALLOW, 0, GENERIC_ALL, &CREATOR_OWNER),
];
static WRITE: [Ace; 1] = [(ALLOW, 0, GENERIC_WRITE, &WORLD)];
/// The list the System token gives a new object by default, mapped
/// for a file.
static FROM_TOKEN: [Ace; 2] = [
    (ALLOW, 0, FILE_ALL, &SYSTEM),
    (ALLOW, 0, 0x12_00A9, &ADMINS),
];
/// `SUPPLIED` as assigned: mapped, the creator-owner SID kept.
static FROM_SUPPLIED: [Ace; 2] = [
    (ALLOW, 0, FILE_READ, &WORLD),
    (ALLOW, 0, FILE_ALL, &CREATOR_OWNER),
];
/// What an object that is not a directory inherits from `PARENT`,
/// owned by administrators.
static FROM_PARENT: [Ace; 4] = [
    (ALLOW, 0, 1, &WORLD),
    (ALLOW, 0, 0x12_00A0, &SYSTEM),
    (ALLOW, 0, FILE_ALL, &ADMINS),
    (DENY, 0, 0x20, &ANONYMOUS),
];

/// `SeAssignSecurity` as the System process's subject: the status and
/// the new descriptor, or null.
fn assign(parent: Option<&mut Absolute>, explicit: Option<&mut Absolute>) -> (i32, *mut c_void) {
    let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
    let subject = &raw mut subject;
    let mut new = core::ptr::dangling_mut::<c_void>();
    let pointer = |sd: Option<&mut Absolute>| sd.map_or(core::ptr::null_mut(), Absolute::pointer);
    // SAFETY: the descriptors and the subject outlive the call.
    let status = unsafe {
        SeCaptureSubjectContext(subject);
        let status = SeAssignSecurity(
            pointer(parent),
            pointer(explicit),
            &raw mut new,
            0,
            subject,
            &FILE_GENERIC_MAPPING,
            1,
        );
        SeReleaseSubjectContext(subject);
        status
    };
    (status, new)
}

/// The descriptor a new object gets: from the token alone, from what
/// its creator supplies, from its parent.
fn assign_security() -> Result<(), &'static str> {
    type Entries = &'static [(u8, u8, u32, &'static Sid)];
    let same = |dump: Option<Dump>, owner: &Sid, group: &Sid, entries: Option<Entries>| {
        let expected = entries.map(|entries| {
            entries
                .iter()
                .map(|&(kind, flags, mask, sid)| (kind, flags, mask, sid.bytes().to_vec()))
                .collect::<Vec<_>>()
        });
        dump.is_some_and(|(control, its_owner, its_group, its_entries)| {
            control == 0x8004
                && its_owner == owner.bytes()
                && its_group == group.bytes()
                && its_entries == expected
        })
    };
    let mut parent = Absolute::new(Some(&USERS), Some(&USERS), Dacl::List(&PARENT));
    let mut supplied = Absolute::new(Some(&SYSTEM), Some(&ADMINS), Dacl::List(&SUPPLIED));
    let mut stranger = Absolute::new(Some(&ANONYMOUS), Some(&ANONYMOUS), Dacl::Absent);
    let mut null = Absolute::new(None, None, Dacl::Null);
    let cases: [(Option<&mut Absolute>, Option<&mut Absolute>); 5] = [
        (None, None),
        (None, Some(&mut supplied)),
        (Some(&mut parent), None),
        (None, Some(&mut stranger)),
        (None, Some(&mut null)),
    ];
    // What each must come to: owner, group, entries.
    let expected: [(&Sid, &Sid, Option<Entries>); 5] = [
        // All from the token: its default owner, group and list.
        (&ADMINS, &SYSTEM, Some(&FROM_TOKEN)),
        // Supplied: generic rights mapped, the creator-owner entry
        // still for the creator owner.
        (&SYSTEM, &ADMINS, Some(&FROM_SUPPLIED)),
        // Inherited by an object that is not a directory.
        (&ADMINS, &SYSTEM, Some(&FROM_PARENT)),
        // An owner the token could not be, from a kernel-mode creator.
        (&ANONYMOUS, &ANONYMOUS, Some(&FROM_TOKEN)),
        // A list that is present and null.
        (&ADMINS, &SYSTEM, None),
    ];
    let mut wrong = 0;
    for (i, ((parent, explicit), (owner, group, entries))) in
        cases.into_iter().zip(expected).enumerate()
    {
        let (status, mut new) = assign(parent, explicit);
        // SAFETY: a descriptor the routine made, freed here.
        let right = status == 0
            && !new.is_null()
            && unsafe {
                let right = same(dump(new), owner, group, entries);
                let freed = SeDeassignSecurity(&raw mut new);
                right && freed == 0 && new.is_null()
            };
        if !right {
            crate::debug::print(format_args!("se.assign: case {i}: status {status:#x}\n"));
            wrong += 1;
        }
    }
    if wrong != 0 {
        return Err("a new object's descriptor is not the one Windows assigns");
    }
    Ok(())
}

/// Reading parts of an object's descriptor into a caller's buffer, and
/// changing them.
fn descriptor_info() -> Result<(), &'static str> {
    const OWNER: u32 = 1;
    const GROUP: u32 = 2;
    const DACL: u32 = 4;
    const TOO_SMALL: i32 = 0xC000_0023u32 as i32;
    const INVALID_OWNER: i32 = 0xC000_005Au32 as i32;
    const INVALID_PRIMARY_GROUP: i32 = 0xC000_005Bu32 as i32;
    const NO_SECURITY: i32 = 0xC000_00D7u32 as i32;
    let mut supplied = Absolute::new(Some(&SYSTEM), Some(&ADMINS), Dacl::List(&SUPPLIED));
    let (status, mut object) = assign(None, Some(&mut supplied));
    if status != 0 || object.is_null() {
        return Err("no descriptor to work on");
    }
    // The header a query wrote: control bits and the four offsets.
    let query = |object: &mut *mut c_void, information: u32, room: u32| {
        let mut out = [0xA5u8; 128];
        let mut length = room;
        // SAFETY: the buffer is longer than any `room` used.
        let status = unsafe {
            SeQuerySecurityDescriptorInfo(
                &raw const information,
                out.as_mut_ptr(),
                &raw mut length,
                object,
            )
        };
        let word = |at: usize| u32::from_le_bytes([out[at], out[at + 1], out[at + 2], out[at + 3]]);
        (
            status,
            length,
            word(0) >> 16,
            [word(4), word(8), word(12), word(16)],
        )
    };
    let set = |object: &mut *mut c_void, information: u32, modification: &mut Absolute| {
        let old = *object;
        // SAFETY: the object's descriptor and a local modification.
        let status = unsafe {
            SeSetSecurityDescriptorInfo(
                core::ptr::null_mut(),
                &raw const information,
                modification.pointer(),
                object,
                1,
                &FILE_GENERIC_MAPPING,
            )
        };
        let changed = *object != old;
        if changed {
            // The one the object had is the caller's to free.
            // SAFETY: a pool block from this module.
            unsafe { crate::memory::exports::ExFreePoolWithTag(old, 0) };
        }
        (status, changed)
    };
    let verdict = (|| {
        // Owner alone: 20 bytes of header and a 12-byte SID.
        if query(&mut object, OWNER, 0) != (TOO_SMALL, 32, 0xA5A5, [0xA5A5_A5A5; 4]) {
            return Err("a buffer too short was written, or not told the length needed");
        }
        if query(&mut object, OWNER, 128) != (0, 32, 0x8000, [20, 0, 0, 0]) {
            return Err("the owner alone is not what a query for the owner gives");
        }
        // The list alone: 8 bytes and two entries of 20.
        if query(&mut object, DACL, 128) != (0, 68, 0x8004, [0, 0, 0, 20]) {
            return Err("the access list alone is not what a query for it gives");
        }
        // Owner, group and list together, in that order: SIDs of 12
        // and 16 bytes, then the list.
        if query(&mut object, OWNER | GROUP | DACL, 128) != (0, 96, 0x8004, [20, 32, 0, 48]) {
            return Err("a query does not lay out owner, group and list as Windows does");
        }
        if query(&mut object, 0, 128) != (0, 20, 0x8000, [0; 4]) {
            return Err("a query for nothing does not give an empty descriptor");
        }
        let mut none = core::ptr::null_mut();
        if query(&mut none, OWNER | DACL, 128) != (0, 20, 0x8000, [0; 4]) {
            return Err("an object with no descriptor does not give an empty one");
        }
        // A new list: its generic right mapped; owner and group stay.
        let mut write = Absolute::new(None, None, Dacl::List(&WRITE));
        if set(&mut object, DACL, &mut write) != (0, true) {
            return Err("a new access list was not set");
        }
        // SAFETY: the object's descriptor.
        let now = unsafe { dump(object) }.ok_or("the new descriptor is not sound")?;
        if now.1 != SYSTEM.bytes()
            || now.2 != ADMINS.bytes()
            || now.3 != Some(alloc::vec![(ALLOW, 0, 0x12_0116, WORLD.bytes().to_vec())])
        {
            return Err("a new access list did not leave the rest, or was not mapped");
        }
        // Owners: none given, one the token may be, one it may not.
        let mut admins = Absolute::new(Some(&ADMINS), None, Dacl::Absent);
        let mut anonymous = Absolute::new(Some(&ANONYMOUS), None, Dacl::Absent);
        if set(&mut object, OWNER, &mut write) != (INVALID_OWNER, false)
            || set(&mut object, OWNER, &mut anonymous) != (INVALID_OWNER, false)
        {
            return Err("an owner that is not valid was set, or not refused as Windows does");
        }
        if set(&mut object, OWNER, &mut admins) != (0, true)
            // SAFETY: the object's descriptor.
            || unsafe { dump(object) }.is_none_or(|now| now.1 != ADMINS.bytes())
        {
            return Err("an owner the token may be was not set");
        }
        // A group named and not given: refused, the object as it was.
        if set(&mut object, GROUP, &mut write) != (INVALID_PRIMARY_GROUP, false)
            // SAFETY: the object's descriptor.
            || unsafe { dump(object) }.is_none_or(|now| now.2 != ADMINS.bytes())
        {
            return Err("a group named and not given was not refused as Windows does");
        }
        // A list named and not given: the object has a null list,
        // marked present, and its owner and group still.
        if set(&mut object, DACL, &mut admins) != (0, true)
            // SAFETY: the object's descriptor.
            || unsafe { dump(object) }.is_none_or(|now| {
                now.0 != 0x8004 || now.1 != ADMINS.bytes() || now.2 != ADMINS.bytes() || now.3.is_some()
            })
        {
            return Err("a list named and not given did not leave a null list");
        }
        if set(&mut none, DACL, &mut write) != (NO_SECURITY, false) {
            return Err("an object with no descriptor had one set");
        }
        Ok(())
    })();
    // SAFETY: the object's descriptor, freed once.
    let freed = unsafe { SeDeassignSecurity(&raw mut object) };
    verdict?;
    if freed != 0 || !object.is_null() {
        return Err("the descriptor was not given back");
    }
    Ok(())
}

// ---- what a token answers -------------------------------------------------

static SYSTEM_LABEL: Sid = sid(16, &[0x4000]);
const INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
/// What a query's result variable holds before the call.
const UNTOUCHED: usize = 0xAAAA_AAAA_AAAA_AAAA;

/// One query of a token: the status, and what is where the block's
/// address goes.
///
/// # Safety
/// `token` is a token object the caller holds a reference to.
unsafe fn query(token: *mut u8, class: u32) -> (i32, usize) {
    let mut answer = UNTOUCHED as *mut c_void;
    // SAFETY: per the contract; the result is a local.
    let status = unsafe { SeQueryInformationToken(token.cast(), class, &raw mut answer) };
    (status, answer as usize)
}

/// The block a query handed out, read as 64-bit words and then freed.
/// `None` if the query failed or handed out nothing.
///
/// # Safety
/// As [`query`]; `words` is no more than the block holds.
unsafe fn block_of(token: *mut u8, class: u32, words: usize) -> Option<(usize, Vec<u64>)> {
    // SAFETY: per the contract.
    unsafe {
        let (status, block) = query(token, class);
        if status != 0 || block == UNTOUCHED || block == 0 {
            return None;
        }
        let read = (0..words)
            .map(|i| (block as *const u64).add(i).read_unaligned())
            .collect();
        Some((block, read))
    }
}

/// The SID at `address`.
///
/// # Safety
/// `address` points to a SID.
unsafe fn sid_at(address: u64) -> Vec<u8> {
    // SAFETY: per the contract.
    unsafe {
        let sid = address as *const u8;
        core::slice::from_raw_parts(sid, crate::security::exports::RtlLengthSid(sid) as usize)
            .to_vec()
    }
}

fn free(block: usize) {
    // SAFETY: a pool block a query handed out, freed once.
    unsafe { crate::memory::exports::ExFreePoolWithTag(block as *mut c_void, 0) };
}

/// The System process's token, class by class, as
/// `SeQueryInformationToken` tells it.
fn token_query() -> Result<(), &'static str> {
    let (token, before) = primary();
    // SAFETY: the token is referenced until the last line; each block
    // is read within its length and freed once.
    let verdict = unsafe {
        (|| {
            if SeTokenType(token.cast()) != 1 {
                return Err("the System token is not a primary token");
            }
            // The user: one SID_AND_ATTRIBUTES, then the SID.
            let (block, user) = block_of(token, 1, 2).ok_or("no user")?;
            let right = user[0] == block as u64 + 16
                && user[1] as u32 == 0
                && sid_at(user[0]) == SYSTEM.bytes();
            free(block);
            if !right {
                return Err("the token's user is not the system, in a block of its own");
            }
            // The groups: a count, then SID_AND_ATTRIBUTES each.
            let (block, groups) = block_of(token, 2, 9).ok_or("no groups")?;
            let expected: [(&Sid, u32); 4] = [
                (&ADMINS, 0xE),
                (&WORLD, 7),
                (&AUTHENTICATED, 7),
                (&SYSTEM_LABEL, 0x60),
            ];
            let right = groups[0] as u32 == 4
                && expected.iter().enumerate().all(|(i, &(sid, attributes))| {
                    let (pointer, its) = (groups[1 + 2 * i], groups[2 + 2 * i] as u32);
                    pointer > block as u64 && its == attributes && sid_at(pointer) == sid.bytes()
                });
            free(block);
            if !right {
                return Err("the token's groups are not the System token's");
            }
            // The privileges: a count, then 12 bytes each.
            let (block, privileges) = block_of(token, 3, 2).ok_or("no privileges")?;
            let right = privileges[0] as u32 == 31
                && (privileges[0] >> 32) as u32 == 2
                && privileges[1] == 0;
            free(block);
            if !right {
                return Err("the token's privileges do not begin as the System token's");
            }
            // Owner, primary group, default list: a pointer, then it.
            for (class, sid) in [(4, &ADMINS), (5, &SYSTEM)] {
                let (block, part) = block_of(token, class, 1).ok_or("no owner or group")?;
                let right = part[0] == block as u64 + 8 && sid_at(part[0]) == sid.bytes();
                free(block);
                if !right {
                    return Err("the token's owner or primary group is not as on Windows");
                }
            }
            let (block, list) = block_of(token, 6, 2).ok_or("no default list")?;
            // An ACL header: revision 2, 60 bytes, two entries.
            let right = list[0] == block as u64 + 8 && list[1] == 0x0002_003C_0002;
            free(block);
            if !right {
                return Err("the token's default list is not the System token's");
            }
            // The type, in a block of its own; no level for a primary.
            let (status, block) = query(token, 8);
            if status != 0 || block == UNTOUCHED {
                return Err("no type");
            }
            let kind = (block as *const u32).read();
            free(block);
            if kind != 1 || query(token, 9) != (INVALID_INFO_CLASS, UNTOUCHED) {
                return Err("the type is not primary, or a primary token told a level");
            }
            let (block, statistics) = block_of(token, 10, 7).ok_or("no statistics")?;
            free(block);
            if statistics[1] != 0x3E7
                || statistics[2] != 0x0620_7526_B64C_EB90
                || statistics[3] != 1
                || statistics[5] != 4 | 31 << 32
            {
                return Err("the statistics are not the system logon's");
            }
            // Three classes answered with a number, four bytes of it,
            // where the address would go.
            let low = |value: u32| UNTOUCHED & !0xFFFF_FFFF | value as usize;
            if query(token, 12) != (0, low(0))
                || query(token, 25) != (0, low(0x4000))
                || query(token, 29) != (0, low(0))
            {
                return Err("the session, integrity level or container answer is not a number");
            }
            if query(token, 0x7F) != (INVALID_INFO_CLASS, UNTOUCHED) {
                return Err("a class there is not was answered");
            }
            // Mutating a token must advance `ModifiedId` in snapshots.
            let fresh = create(crate::lib::security::token::Token::system())
                .ok_or("failed to allocate temporary token for ModifiedId check")?;
            let m0 = fresh.snapshot().modified_id;
            if m0 == 0 {
                return Err("fresh token ModifiedId is zero");
            }
            fresh.set_session_id(7);
            let m1 = fresh.snapshot().modified_id;
            if m1 <= m0 {
                return Err("set_session_id did not advance ModifiedId");
            }
            let _ = fresh.adjust_privileges(false, &[(17, 2)], None);
            let m2 = fresh.snapshot().modified_id;
            if m2 <= m1 {
                return Err("adjust_privileges did not advance ModifiedId");
            }
            if let Some(cur) = crate::kcore::thread::CurrentThread::get()
                && cur.create_time() <= 0
            {
                return Err("current thread create_time not initialized");
            }
            Ok(())
        })()
    };
    // SAFETY: the reference `primary` took.
    let left = unsafe {
        let left = references(token);
        object::dereference(token);
        left
    };
    verdict?;
    if left != before {
        return Err("a query kept a reference to the token");
    }
    Ok(())
}

// ---- tokens by handle -----------------------------------------------------

const TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const BAD_LEVEL_STATUS: i32 = BAD_LEVEL as i32;
const OBJ_KERNEL_HANDLE: u32 = 0x200;
const TOKEN_QUERY: u32 = 0x8;
const TOKEN_DUPLICATE: u32 = 0x2;

/// `ZwQueryInformationToken` with `room` bytes of a buffer: the status,
/// the length returned (rubbish before the call), the buffer, and
/// where the buffer was.
fn ask(handle: *mut c_void, class: u32, room: u32) -> (i32, u32, [u64; 8], u64) {
    let mut buffer = [0u64; 8];
    let mut length = 0xAAAA_AAAAu32;
    // SAFETY: the buffer is 64 bytes, and no `room` is more.
    let status = unsafe {
        ZwQueryInformationToken(
            nk_ntabi::ob::Handle::from_raw(handle),
            class,
            buffer.as_mut_ptr().cast(),
            room,
            &raw mut length,
        )
    };
    (status, length, buffer, buffer.as_ptr() as u64)
}

/// A token handle's type and impersonation level (or the status that
/// refuses to tell it).
fn brief(handle: *mut c_void) -> (u32, i32) {
    let (kind, level) = (ask(handle, 8, 4), ask(handle, 9, 4));
    (
        kind.2[0] as u32,
        if level.0 == 0 {
            level.2[0] as i32
        } else {
            level.0
        },
    )
}

/// `ZwDuplicateToken` of `source` as `kind` at `level` (`None`: no
/// quality of service): the status and the new handle.
fn duplicate(source: *mut c_void, kind: u32, level: Option<u32>) -> (i32, *mut c_void) {
    let mut qos = SECURITY_QUALITY_OF_SERVICE {
        Length: 12,
        ImpersonationLevel: level.unwrap_or(0),
        ContextTrackingMode: 0,
        EffectiveOnly: 0,
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: 48,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: match level {
            Some(_) => (&raw mut qos).cast(),
            None => core::ptr::null_mut(),
        },
    };
    let mut copy = nk_ntabi::ob::Handle::NULL;
    // SAFETY: locals that outlive the call.
    let status = unsafe {
        ZwDuplicateToken(
            nk_ntabi::ob::Handle::from_raw(source),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &raw const attributes,
            0,
            kind,
            &raw mut copy,
        )
    };
    (status, copy.as_raw())
}

/// The System process's token opened, asked and copied by handle, as
/// `nkc-se` does.
fn token_handles() -> Result<(), &'static str> {
    let mut primary = nk_ntabi::ob::Handle::NULL;
    // SAFETY: the result is a local.
    let opened = unsafe {
        ZwOpenProcessTokenEx(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            TOKEN_QUERY | TOKEN_DUPLICATE,
            OBJ_KERNEL_HANDLE,
            &raw mut primary,
        )
    };
    let primary = primary.as_raw();
    if opened != 0 {
        return Err("the process's token was not opened");
    }
    let verdict = (|| {
        // The user: no room, then room.
        if ask(primary, 1, 0).0 != TOO_SMALL || ask(primary, 1, 0).1 != 28 {
            return Err("a buffer too short was not told the length needed");
        }
        let (status, length, user, _) = ask(primary, 1, 64);
        if status != 0 || length != 28 || user[1] != 0 {
            return Err("the user was not told");
        }
        // The SID S-1-5-18 follows the pointer to it. The pointer is
        // into the buffer `ask` had; `ask` moves the buffer when it
        // returns it, so the label below is where the pointer is held
        // to the buffer's address.
        if user[0] == 0 || user[2] != 0x0500_0000_0000_0101 {
            return Err("the user's SID is not in the buffer, after the pointer to it");
        }
        if ask(primary, 8, 2).0 != TOO_SMALL || ask(primary, 8, 2).1 != 4 {
            return Err("two bytes were enough for a token's type");
        }
        if brief(primary) != (1, INVALID_INFO_CLASS) || ask(primary, 9, 4).1 != 0xAAAA_AAAA {
            return Err("the primary token is not one, or told a level, or a length for it");
        }
        let (session, container) = (ask(primary, 12, 4), ask(primary, 29, 4));
        if (session.0, session.1, session.2[0]) != (0, 4, 0)
            || (container.0, container.1, container.2[0]) != (0, 4, 0)
        {
            return Err("the session or the container answer is not four bytes of zero");
        }
        let label = ask(primary, 25, 64);
        if (label.0, label.1, label.2[1]) != (0, 28, 0x60)
            || label.2[2] != 0x1000_0000_0000_0101
            || label.2[0] != label.3 + 16
        {
            return Err("the integrity level is not a label of the system level");
        }
        let statistics = ask(primary, 10, 64);
        if (statistics.0, statistics.1, statistics.2[1], statistics.2[3]) != (0, 56, 0x3E7, 1) {
            return Err("the statistics are not the system logon's");
        }
        // A class there is not: refused before the handle is looked at.
        if ask(primary, 0x7F, 64).0 != INVALID_INFO_CLASS
            || ask(core::ptr::null_mut(), 0x7F, 64).0 != INVALID_INFO_CLASS
            || ask(core::ptr::null_mut(), 1, 64).0 == 0
        {
            return Err("a class there is not, or a handle there is not, was answered");
        }
        // Copies: an impersonation token at each level; at the source's
        // own level when none is said; a primary token again.
        let mut identifying = core::ptr::null_mut();
        for level in 0..4 {
            let (status, copy) = duplicate(primary, 2, Some(level));
            if status != 0 || brief(copy) != (2, level as i32) {
                return Err("a copy is not an impersonation token of the level asked");
            }
            if level == 1 {
                identifying = copy;
            } else {
                crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(copy));
            }
        }
        let (unsaid, again, neither) = (
            duplicate(primary, 2, None),
            duplicate(primary, 1, None),
            duplicate(primary, 3, Some(2)),
        );
        let briefs = (brief(unsaid.1), brief(again.1));
        // What a copy that only identifies may be copied to.
        let (higher, as_primary, lower) = (
            duplicate(identifying, 2, Some(2)),
            duplicate(identifying, 1, None),
            duplicate(identifying, 2, Some(0)),
        );
        let lower_brief = brief(lower.1);
        for handle in [unsaid.1, again.1, lower.1, identifying] {
            crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(handle));
        }
        if (unsaid.0, again.0) != (0, 0) || briefs != ((2, 0), (1, INVALID_INFO_CLASS)) {
            return Err("a copy with no level said, or a primary copy, is not as on Windows");
        }
        if neither.0 != 0xC000_000Du32 as i32 {
            return Err("a copy of a type there is not was made");
        }
        if higher.0 != BAD_LEVEL_STATUS || as_primary.0 != BAD_LEVEL_STATUS {
            return Err("a token that only identifies was copied to more than it is");
        }
        if lower.0 != 0 || lower_brief != (2, 0) {
            return Err("a token that only identifies was not copied to a lower level");
        }
        Ok(())
    })();
    if crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(primary)) != 0 {
        return Err("the token's handle was not closed");
    }
    verdict
}

// ---- impersonation --------------------------------------------------------

const NO_TOKEN: i32 = 0xC000_007Cu32 as i32;
const BAD_TOKEN_TYPE: i32 = 0xC000_00A8u32 as i32;
const LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const THREAD_IMPERSONATION_TOKEN: u32 = 5;
const CURRENT_THREAD: *mut c_void = usize::MAX.wrapping_sub(1) as *mut c_void;

/// What the calling thread impersonates, as a driver asks: the token
/// (referenced and given up again), and the three facts, which are
/// `0xAA` where the routine wrote nothing.
fn wearing() -> (*mut c_void, u8, u8, u32) {
    let (mut copy_on_open, mut effective_only, mut level) = (0xAAu8, 0xAAu8, 0xAAu32);
    // SAFETY: the running thread; the results are locals.
    unsafe {
        let token = PsReferenceImpersonationToken(
            crate::kcore::thread::CurrentThread::current().ptr().cast(),
            &raw mut copy_on_open,
            &raw mut effective_only,
            &raw mut level,
        );
        PsDereferenceImpersonationToken(token);
        (token.cast(), copy_on_open, effective_only, level)
    }
}

/// `ZwSetInformationThread(ThreadImpersonationToken)` on the calling
/// thread, with `length` bytes of a handle.
fn wear(token: *mut c_void, length: u32) -> i32 {
    // SAFETY: a local that outlives the call.
    unsafe {
        crate::syscall::zw::ZwSetInformationThread(
            nk_ntabi::ob::Handle::from_raw(CURRENT_THREAD),
            THREAD_IMPERSONATION_TOKEN,
            (&raw const token).cast(),
            length,
        )
    }
}

/// The calling thread's token, opened: the status and the handle,
/// which is 1 where the routine wrote nothing.
fn open_thread_token() -> (i32, *mut c_void) {
    let mut opened = nk_ntabi::ob::Handle::from_raw(core::ptr::dangling_mut::<c_void>());
    // SAFETY: the result is a local.
    let status = unsafe {
        ZwOpenThreadTokenEx(
            nk_ntabi::ob::Handle::CURRENT_THREAD,
            TOKEN_QUERY,
            1,
            OBJ_KERNEL_HANDLE,
            &raw mut opened,
        )
    };
    (status, opened.as_raw())
}

/// The object a token handle names; the reference taken to find it is
/// given up again, the handle keeps the object.
fn token_of(handle: *mut c_void) -> *mut c_void {
    crate::object::handle::reference(handle as u64, None)
        .map_or(core::ptr::null_mut(), |body| body.cast())
}

/// A thread takes on a token, is seen to wear it by every routine that
/// asks, and puts it off.
fn impersonating() -> Result<(), &'static str> {
    if wearing() != (core::ptr::null_mut(), 0xAA, 0xAA, 0xAA) {
        return Err("a new thread impersonates, or was told how");
    }
    if open_thread_token() != (NO_TOKEN, core::ptr::dangling_mut()) {
        return Err("a thread that impersonates nobody had a token to open");
    }
    let mut primary = nk_ntabi::ob::Handle::NULL;
    // SAFETY: the result is a local.
    let opened = unsafe {
        ZwOpenProcessTokenEx(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            TOKEN_QUERY | TOKEN_DUPLICATE,
            OBJ_KERNEL_HANDLE,
            &raw mut primary,
        )
    };
    let primary = primary.as_raw();
    let (made, worn) = duplicate(primary, 2, Some(2));
    if opened != 0 || made != 0 {
        return Err("no token to impersonate with");
    }
    let token = token_of(worn);
    let verdict = (|| {
        if wear(worn, 4) != LENGTH_MISMATCH || wear(primary, 8) != BAD_TOKEN_TYPE {
            return Err("half a handle, or a primary token, was taken on");
        }
        if !wearing().0.is_null() {
            return Err("a refused token was taken on");
        }
        if wear(worn, 8) != 0 || wearing() != (token, 0, 0, 2) {
            return Err("the thread does not wear the token it took on, at its level");
        }
        // The thread's subject now has a client beside the process.
        let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
        let subject = &raw mut subject;
        // SAFETY: a local, captured for as long as it is used.
        let (captured, regions) = unsafe {
            SeCaptureSubjectContext(subject);
            let captured = subject.read();
            SeLockSubjectContext(subject);
            let regions = crate::kcore::thread::object_field!(
                crate::kcore::thread::CurrentThread::current().ptr(),
                nk_ntabi::thread::KERNEL_APC_DISABLE,
                i16
            )
            .read();
            SeUnlockSubjectContext(subject);
            SeReleaseSubjectContext(subject);
            (captured, regions)
        };
        let system = process::reference_primary_token();
        // SAFETY: the reference just taken.
        unsafe { object::dereference(system.cast()) };
        if captured.ClientToken != token
            || captured.ImpersonationLevel != 2
            || captured.PrimaryToken != system.cast()
        {
            return Err("a captured subject does not have the thread's client token");
        }
        if regions != -2 || apcs_disabled() {
            return Err("locking a subject with a client is not two critical regions");
        }
        // Opened, the thread's token is that token itself.
        let (status, opened) = open_thread_token();
        let same = token_of(opened) == token && brief(opened) == (2, 2);
        crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(opened));
        if status != 0 || !same {
            return Err("the thread's token, opened, is not the token it wears");
        }
        // Another token in its place; then nobody, twice.
        let (made, other) = duplicate(primary, 2, Some(1));
        let replaced = made == 0 && wear(other, 8) == 0 && wearing() == (token_of(other), 0, 0, 1);
        crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(other));
        if !replaced {
            return Err("a second token did not take the first one's place");
        }
        if wear(core::ptr::null_mut(), 8) != 0
            || !wearing().0.is_null()
            || wear(core::ptr::null_mut(), 8) != 0
        {
            return Err("the thread did not put its token off");
        }
        // Left on: the thread ends wearing it, and its end lets it go.
        if wear(worn, 8) != 0 {
            return Err("the token was not taken on again");
        }
        Ok(())
    })();
    crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(worn));
    crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(primary));
    verdict
}

/// Run `test` on a thread made for it and wait for the thread to end
/// and be freed: whatever it left on itself goes with it.
fn on_a_thread(test: fn() -> Result<(), &'static str>) -> Result<(), &'static str> {
    struct Job {
        test: fn() -> Result<(), &'static str>,
        verdict: Result<(), &'static str>,
    }
    fn run(job: usize) {
        let job = job as *mut Job;
        // SAFETY: the creator's local, which it keeps until this
        // thread has ended; nothing else touches it meanwhile.
        unsafe { (&raw mut (*job).verdict).write(((*job).test)()) };
    }
    let mut job = Job {
        test,
        verdict: Err("the thread did not run"),
    };
    let before = crate::kcore::thread::count();
    let thread = crate::kcore::thread::create_referenced(
        run,
        (&raw mut job).addr(),
        crate::kcore::thread::NORMAL_PRIORITY,
        crate::kcore::thread::ANYWHERE,
    )
    .map_err(|_| "no memory for a thread")?;
    // SAFETY: the thread, referenced until here; the wait is for its
    // end.
    unsafe {
        crate::kcore::wait::wait(Some(thread.cast()), None);
        object::dereference(thread.cast());
    }
    // Its last reference, the one it held on itself, goes when the
    // processor it ran on has left its stack.
    while crate::kcore::thread::count() != before {
        crate::kcore::thread::yield_now();
    }
    job.verdict
}

/// Impersonation on a thread made for it: whatever it has taken on
/// ends with it, and the group's leak check says the token went.
fn impersonation() -> Result<(), &'static str> {
    on_a_thread(impersonating)
}

// ---- client security ------------------------------------------------------

/// A client context of the calling thread: the status and the context
/// (every byte `0xA5` where the routine wrote nothing).
fn client_of(level: u32, dynamic: bool) -> (i32, SECURITY_CLIENT_CONTEXT) {
    let qos = SECURITY_QUALITY_OF_SERVICE {
        Length: 12,
        ImpersonationLevel: level,
        ContextTrackingMode: u8::from(dynamic),
        EffectiveOnly: 0,
    };
    let mut context: SECURITY_CLIENT_CONTEXT = dirty();
    // SAFETY: the running thread and locals.
    let status = unsafe {
        SeCreateClientSecurity(
            crate::kcore::thread::CurrentThread::current().ptr().cast(),
            &raw const qos,
            0,
            &raw mut context,
        )
    };
    (status, context)
}

/// What the header's `SeDeleteClientSecurity` does: give up the
/// context's token, by its type.
fn delete_client(context: &SECURITY_CLIENT_CONTEXT) {
    // SAFETY: a context that holds a reference to its token.
    unsafe {
        if SeTokenType(context.ClientToken.cast()) == 1 {
            crate::process::exports::PsDereferencePrimaryToken(context.ClientToken.cast());
        } else {
            PsDereferenceImpersonationToken(context.ClientToken.cast());
        }
    }
}

/// One access check as the calling thread's subject, client token and
/// all: the status and the access granted.
fn check_now(dacl: &'static [Ace], desired: u32) -> (u32, u32) {
    let mut subject: SECURITY_SUBJECT_CONTEXT = dirty();
    let subject = &raw mut subject;
    let mut descriptor = Absolute::new(Some(&USERS), Some(&SYSTEM), Dacl::List(dacl));
    // SAFETY: a local, captured for as long as it is used.
    unsafe {
        SeCaptureSubjectContext(subject);
        let answer = check(descriptor.pointer(), subject, desired, 0, false);
        SeReleaseSubjectContext(subject);
        (answer.status, answer.granted)
    }
}

/// A server records its client and acts for it, as `nkc-se` does.
fn client_security_on_thread() -> Result<(), &'static str> {
    let (primary, _) = primary();
    // SAFETY: the reference just taken; the process keeps the token.
    unsafe { object::dereference(primary) };
    {
        // Tracked dynamically: the thread's own token, directly.
        let (status, client) = client_of(2, true);
        if status != 0 {
            return Err("no client context");
        }
        let right = client.DirectlyAccessClientToken == 1
            && client.ClientToken == primary.cast()
            && client.SecurityQos.ImpersonationLevel == 2
            && client.SecurityQos.Length == 12
            && client.ServerIsRemote == 0
            && client.DirectAccessEffectiveOnly == 0;
        delete_client(&client);
        if !right {
            return Err("a client tracked dynamically is not the thread's own token");
        }
        // Tracked statically: a copy, an impersonation token.
        let (status, client) = client_of(2, false);
        if status != 0 {
            return Err("no client context with a copy");
        }
        // SAFETY: the context's token, which it holds.
        let kind = unsafe { SeTokenType(client.ClientToken.cast()) };
        let right = client.DirectlyAccessClientToken == 0
            && kind == 2
            && client.ClientToken != primary.cast()
            && client.SecurityQos.ImpersonationLevel == 2;
        // SAFETY: the context, not deleted yet.
        let taken = unsafe { SeImpersonateClientEx(&raw const client, core::ptr::null_mut()) };
        let worn = wearing();
        // The thread's token, opened, is a copy: copy-on-open.
        let (opened_status, opened) = open_thread_token();
        let copied =
            opened_status == 0 && token_of(opened) != client.ClientToken && brief(opened) == (2, 2);
        crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(opened));
        let as_system = check_now(&ALLOW_R, 1);
        // A client of a thread that impersonates is what it wears.
        let (nested_status, nested) = client_of(2, true);
        let nested_right = nested_status == 0 && nested.ClientToken == client.ClientToken;
        if nested_status == 0 {
            delete_client(&nested);
        }
        let put_off = wear(core::ptr::null_mut(), 8);
        delete_client(&client);
        if !right || taken != 0 || worn != (client.ClientToken, 1, 0, 2) {
            return Err("the thread does not wear its client's copy, copied on open");
        }
        if !copied {
            return Err("the token of a thread that wears a client was not copied on open");
        }
        if as_system != (0, 1) || !nested_right || put_off != 0 {
            return Err("acting for a client that is the system is not acting as the system");
        }
        // A client that only identifies: worn, and no good for access.
        let (status, client) = client_of(1, false);
        if status != 0 {
            return Err("no client context that identifies");
        }
        // SAFETY: the context, not deleted yet.
        let taken = unsafe { SeImpersonateClientEx(&raw const client, core::ptr::null_mut()) };
        let worn = wearing();
        let refused = check_now(&ALLOW_R, 1);
        let (nested_status, _) = client_of(1, true);
        let put_off = wear(core::ptr::null_mut(), 8);
        delete_client(&client);
        if taken != 0 || worn != (client.ClientToken, 1, 0, 1) || put_off != 0 {
            return Err("the thread does not wear a client that identifies at that level");
        }
        if refused != (BAD_LEVEL, 0) || nested_status != BAD_LEVEL_STATUS {
            return Err("a client that only identifies was good for access, or for a client");
        }
        // Tracking and levels there are not.
        let qos = SECURITY_QUALITY_OF_SERVICE {
            Length: 12,
            ImpersonationLevel: 4,
            ContextTrackingMode: 0,
            EffectiveOnly: 0,
        };
        let mut context: SECURITY_CLIENT_CONTEXT = dirty();
        // SAFETY: the running thread and locals.
        let status = unsafe {
            SeCreateClientSecurity(
                crate::kcore::thread::CurrentThread::current().ptr().cast(),
                &raw const qos,
                0,
                &raw mut context,
            )
        };
        if status != 0xC000_000Du32 as i32 {
            return Err("a level there is not was recorded");
        }
        Ok(())
    }
}

fn client_security() -> Result<(), &'static str> {
    on_a_thread(client_security_on_thread)
}

// ---- the anonymous logon --------------------------------------------------

static FOR_ANONYMOUS: [Ace; 1] = [(ALLOW, 0, 1, &ANONYMOUS)];
static UNTRUSTED_LABEL: Sid = sid(16, &[0]);

/// A thread takes on the anonymous token and is nobody: as `nkc-se`
/// does, with the answers Windows gave it (`oracle/nkc-se.txt`).
fn anonymous_on_thread() -> Result<(), &'static str> {
    let nobody = anonymous();
    if ZwImpersonateAnonymousToken(nk_ntabi::ob::Handle::CURRENT_THREAD) != 0 {
        return Err("the anonymous token was not taken on");
    }
    // At the impersonation level, copied on open.
    let worn = wearing();
    // The token itself: a primary token whose user is S-1-5-7.
    // SAFETY: the anonymous token lives for ever; each block is read
    // within its length and freed once.
    let itself = unsafe {
        let user = block_of(nobody.cast(), 1, 2);
        let groups = block_of(nobody.cast(), 2, 3);
        let right = SeTokenType(nobody.cast()) == 1
            && query(nobody.cast(), 9).0 == INVALID_INFO_CLASS
            && query(nobody.cast(), 25).1 as u32 == 0
            && user
                .as_ref()
                .is_some_and(|(_, user)| sid_at(user[0]) == ANONYMOUS.bytes())
            && groups.as_ref().is_some_and(|(_, groups)| {
                groups[0] as u32 == 1
                    && groups[2] as u32 == 0x60
                    && sid_at(groups[1]) == UNTRUSTED_LABEL.bytes()
            });
        for (block, _) in user.into_iter().chain(groups) {
            free(block);
        }
        right
    };
    // As anonymous a list for the system gives nothing, one for
    // anonymous does; and nobody holds no privilege.
    let (as_system, as_anonymous) = (check_now(&ALLOW_R, 1), check_now(&FOR_ANONYMOUS, 1));
    let privileged = single_privilege_check(luid(23), crate::syscall::capture::PreviousMode::User);
    // The thread's token, opened: a copy, an impersonation token.
    let (status, opened) = open_thread_token();
    let user = ask(opened, 1, 64);
    let copied = status == 0
        && token_of(opened) != nobody.cast()
        && brief(opened) == (2, 2)
        && (user.0, user.1) == (0, 28)
        && user.2[2] == 0x0500_0000_0000_0101
        && user.2[3] as u32 == 7;
    crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(opened));
    let put_off = wear(core::ptr::null_mut(), 8);
    if worn != (nobody.cast(), 1, 0, 2) {
        return Err("the thread does not wear the anonymous token at the impersonation level");
    }
    if !itself {
        return Err("the anonymous token is not a primary token of S-1-5-7, untrusted");
    }
    if as_system != (DENIED, 0) || as_anonymous != (0, 1) || privileged {
        return Err("a check made while anonymous was not made as anonymous");
    }
    if !copied {
        return Err("the anonymous thread's token, opened, is not a copy of it");
    }
    if put_off != 0 || !wearing().0.is_null() || check_now(&ALLOW_R, 1) != (0, 1) {
        return Err("the thread is not the system again");
    }
    Ok(())
}

fn anonymous_logon() -> Result<(), &'static str> {
    on_a_thread(anonymous_on_thread)
}

// ---- auditing -------------------------------------------------------------

/// An open to audit, with auditing off: what the routine writes, and
/// what it leaves.
fn audit_alarm() -> Result<(), &'static str> {
    let (mut state, mut aux): (ACCESS_STATE, AUX_ACCESS_DATA) = (dirty(), dirty());
    let (state, aux) = (&raw mut state, &raw mut aux);
    let mut descriptor = Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&ALLOW_ALL));
    let descriptor = descriptor.pointer();
    // The three bytes a driver could read afterwards: the caller's
    // flag, the state's "generate audit", the staging mark.
    let alarm = |descriptor: *mut c_void, user: bool| {
        let mut generate = 0xAAu8;
        // SAFETY: the state was created below and is not deleted yet.
        unsafe {
            (&raw mut (*state).GenerateAudit).write(0xAA);
            (&raw mut (*aux).GenerateStagingEvents).write(0xAA);
            SeOpenObjectAuditAlarm(
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null(),
                descriptor,
                state,
                0,
                1,
                i8::from(user),
                &raw mut generate,
            );
            (
                generate,
                (*state).GenerateAudit,
                (*aux).GenerateStagingEvents,
                (*state).GenerateOnClose,
            )
        }
    };
    // SAFETY: locals that outlive the calls.
    unsafe {
        if SeCreateAccessState(state, aux, 1, &FILE_GENERIC_MAPPING) != 0 {
            return Err("no access state");
        }
        let answers = (
            alarm(descriptor, false),
            alarm(descriptor, true),
            alarm(core::ptr::null_mut(), true),
        );
        SeDeleteAccessState(state);
        if answers.0 != (0xAA, 0xAA, 0xAA, 0) {
            return Err("an open by kernel mode was looked at for auditing");
        }
        if answers.1 != (0xAA, 0, 0, 0) || answers.2 != (0xAA, 0, 0xAA, 0) {
            return Err("with auditing off an open is not left as Windows leaves it");
        }
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("se.subject-context", subject_context);
    r.check("se.access-state", access_state);
    r.check("se.access-check", access_check);
    r.check("se.access-check.privileges", access_check_privileges);
    r.check("se.privileges", privileges);
    r.check("se.privileges.append", append_privileges);
    r.check("se.assign", assign_security);
    r.check("se.descriptor-info", descriptor_info);
    r.check("se.token-query", token_query);
    r.check("se.token-handles", token_handles);
    r.check("se.impersonation", impersonation);
    r.check("se.client-security", client_security);
    r.check("se.anonymous", anonymous_logon);
    r.check("se.audit", audit_alarm);
}

// ---- handle-open DACL enforcement for non-System tokens --------------------

static TEST_USER: Sid = sid(5, &[32, 545]);

/// Event DACL: SYSTEM gets GENERIC_ALL; TEST_USER gets GENERIC_READ
/// (mapped by `assign_created_sd` to `STANDARD_RIGHTS_READ | EVENT_QUERY_STATE`).
static EVENT_DACL: [Ace; 2] = [
    (ALLOW, 0, GENERIC_ALL, &SYSTEM),
    (ALLOW, 0, GENERIC_READ, &TEST_USER),
];
/// Section DACL: SYSTEM gets GENERIC_ALL; TEST_USER gets SECTION_MAP_READ | SECTION_QUERY (0x5).
static SECTION_DACL: [Ace; 2] = [
    (ALLOW, 0, GENERIC_ALL, &SYSTEM),
    (ALLOW, 0, 0x0005, &TEST_USER),
];
/// Registry key DACL: SYSTEM gets GENERIC_ALL; TEST_USER gets KEY_READ (0x20019).
static KEY_DACL: [Ace; 2] = [
    (ALLOW, 0, GENERIC_ALL, &SYSTEM),
    (ALLOW, 0, 0x0002_0019, &TEST_USER),
];
/// Key DACL granting SYSTEM all and TEST_USER read plus
/// `KEY_CREATE_SUB_KEY`, but not `KEY_CREATE_LINK`.
static LINK_PARENT_DACL: [Ace; 2] = [
    (ALLOW, 0, GENERIC_ALL, &SYSTEM),
    (ALLOW, 0, 0x0002_001D, &TEST_USER),
];
/// Restrictive DACL granting SYSTEM all and TEST_USER nothing.
static SYSTEM_ONLY_DACL: [Ace; 1] = [(ALLOW, 0, 0x001F_01FF, &SYSTEM)];
/// Secure device DACL: SYSTEM gets FILE_ALL; TEST_USER gets FILE_READ_DATA | SYNCHRONIZE.
static DEVICE_DACL: [Ace; 2] = [
    (ALLOW, 0, FILE_ALL, &SYSTEM),
    (ALLOW, 0, 0x0010_0001, &TEST_USER),
];

fn make_non_system_token() -> Result<*mut u8, &'static str> {
    use crate::lib::security::token::{
        DYNAMIC_CHARGE, SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_MANDATORY,
        SECURITY_IMPERSONATION, SYSTEM_TOKEN_EXPIRATION, SidAndAttributes, Token, TokenType,
    };
    let group_attrs = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
    let tok = Token {
        user: SidAndAttributes {
            sid: crate::lib::security::Sid::from_slice(TEST_USER.bytes()).expect("valid test SID"),
            attributes: 0,
        },
        groups: alloc::vec![
            SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(WORLD.bytes())
                    .expect("valid well-known SID"),
                attributes: group_attrs,
            },
            SidAndAttributes {
                sid: crate::lib::security::Sid::from_slice(AUTHENTICATED.bytes())
                    .expect("valid well-known SID"),
                attributes: group_attrs,
            },
        ],
        restricted_sids: Vec::new(),
        restricted: false,
        write_restricted: false,
        origin: 0,
        mandatory_policy: 1,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: false,
        appcontainer_number: 0,
        package_sid: None,
        capabilities: Vec::new(),
        privileges: Vec::new(),
        owner: crate::lib::security::Sid::from_slice(TEST_USER.bytes()).expect("valid test SID"),
        primary_group: crate::lib::security::Sid::from_slice(TEST_USER.bytes())
            .expect("valid test SID"),
        default_dacl: None,
        token_type: TokenType::Impersonation,
        impersonation_level: SECURITY_IMPERSONATION,
        token_id: 0,
        authentication_id: 0x1001,
        modified_id: 0,
        expiration_time: SYSTEM_TOKEN_EXPIRATION,
        session_id: 1,
        dynamic_charged: DYNAMIC_CHARGE,
        dynamic_available: 0,
    };
    crate::security::token::create(tok)
        .map(|p| p.into_typed_raw().cast())
        .ok_or("failed to create non-System user token")
}

/// # Safety
/// Called by the I/O manager with a valid `IRP` owned by this dispatch routine.
unsafe extern "C" fn acl_dev_ok(
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
    irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    // SAFETY: valid IRP owned by this dispatch routine.
    unsafe {
        (*irp).IoStatus.Status = 0;
        (*irp).IoStatus.Information = 0;
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
    0
}

fn acl_enforcement_on_thread() -> Result<(), &'static str> {
    use crate::io::irp;
    use crate::kcore::thread;
    use crate::lib::security::token::SECURITY_IMPERSONATION;
    use crate::security::exports::ObSetSecurityObjectByPointer;
    use crate::syscall::nt::{NtCreateSection, NtOpenSection};
    use crate::syscall::zw::ZwClose;
    use crate::syscall::zw::ZwSetSecurityObject;
    use crate::syscall::zw::{ZwCreateEvent, ZwOpenEvent};
    use crate::syscall::zw::{ZwCreateKey, ZwDeleteKey, ZwOpenKey};
    use nk_ntabi::io::{
        DO_DEVICE_INITIALIZING, DRIVER_OBJECT, IO_STATUS_BLOCK, IRP_MJ_CLEANUP, IRP_MJ_CLOSE,
        IRP_MJ_CREATE, IRP_MJ_MAXIMUM_FUNCTION, UNICODE_STRING,
    };
    use nk_ntabi::status::*;

    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const OBJ_OPENIF: u32 = 0x80;
    const OBJ_KERNEL_HANDLE: u32 = 0x200;
    const OBJ_FORCE_ACCESS_CHECK: u32 = 0x400;
    const EVENT_QUERY_STATE: u32 = 0x0001;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
    const SECTION_MAP_WRITE: u32 = 0x0002;
    const SECTION_MAP_READ: u32 = 0x0004;
    const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const KEY_ALL_ACCESS: u32 = 0x000F_003F;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_DEVICE_SECURE_OPEN: u32 = 0x0100;
    const DACL_SECURITY_INFORMATION: u32 = 0x0004;
    const SEC_COMMIT: u32 = 0x0800_0000;
    const PAGE_READWRITE: u32 = 0x04;

    let user_tok = make_non_system_token()?;
    let cur_thread = thread::CurrentThread::current().ptr();
    let impersonate_user = || {
        // SAFETY: `cur_thread` is current thread; `user_tok` is live & referenced.
        unsafe {
            crate::object::object::reference(user_tok);
            let tok_ref = crate::object::object::ObRef::adopt_typed(user_tok.cast());
            crate::security::impersonate::set(
                &*cur_thread,
                Some(crate::security::impersonate::Worn {
                    token: tok_ref,
                    level: SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
        }
    };
    let revert_system = || {
        // SAFETY: `cur_thread` is current thread.
        crate::security::impersonate::set(unsafe { &*cur_thread }, None);
    };
    let open_ev_oa = |access: u32,
                      oa: &OBJECT_ATTRIBUTES|
     -> (nk_ntabi::status::NTSTATUS, nk_ntabi::ob::Handle) {
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: caller passes a valid stack `OBJECT_ATTRIBUTES`.
        let st = unsafe { ZwOpenEvent(&raw mut h, access, oa) };
        (st, h)
    };
    let create_ev_oa = |access: u32,
                        oa: &OBJECT_ATTRIBUTES|
     -> (nk_ntabi::status::NTSTATUS, nk_ntabi::ob::Handle) {
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: caller passes a valid stack `OBJECT_ATTRIBUTES`.
        let st = unsafe { ZwCreateEvent(&raw mut h, access, oa, 0, 0) };
        (st, h)
    };
    let open_ev_status = |name_str: &str, access: u32| -> nk_ntabi::status::NTSTATUS {
        let w: Vec<u16> = name_str.encode_utf16().collect();
        let us = UNICODE_STRING {
            Length: (w.len() * 2) as u16,
            MaximumLength: (w.len() * 2) as u16,
            Buffer: w.as_ptr().cast_mut(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let (st, h) = open_ev_oa(access, &oa);
        if st == STATUS_SUCCESS {
            ZwClose(h);
        }
        st
    };
    let create_ev_sd =
        |name_str: &str, sd_bytes: &[u8]| -> Result<nk_ntabi::ob::Handle, &'static str> {
            let w: Vec<u16> = name_str.encode_utf16().collect();
            let us = UNICODE_STRING {
                Length: (w.len() * 2) as u16,
                MaximumLength: (w.len() * 2) as u16,
                Buffer: w.as_ptr().cast_mut(),
            };
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: sd_bytes.as_ptr().cast_mut().cast(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let (st, h) = create_ev_oa(EVENT_ALL_ACCESS, &oa);
            if st != STATUS_SUCCESS {
                return Err("se.acl: ZwCreateEvent failed");
            }
            Ok(h)
        };
    let open_key_status = |oa: &OBJECT_ATTRIBUTES, access: u32| -> nk_ntabi::status::NTSTATUS {
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: caller passes a valid stack `OBJECT_ATTRIBUTES`.
        let st = unsafe { ZwOpenKey(&raw mut h, access, oa) };
        if st == STATUS_SUCCESS {
            ZwClose(h);
        }
        st
    };

    let verdict = (|| -> Result<(), &'static str> {
        // 1. OB Event: explicit DACL via OBJECT_ATTRIBUTES.SecurityDescriptor,
        //    proving generic ACE mapping and OBJ_OPENIF access enforcement.
        let ev_name_w: Vec<u16> = "\\BaseNamedObjects\\NkSeAclEvent".encode_utf16().collect();
        let ev_us = UNICODE_STRING {
            Length: (ev_name_w.len() * 2) as u16,
            MaximumLength: (ev_name_w.len() * 2) as u16,
            Buffer: ev_name_w.as_ptr().cast_mut(),
        };
        let mut ev_sd = Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&EVENT_DACL));
        let ev_create_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const ev_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: ev_sd.pointer(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let (st, ev_sys_h) = create_ev_oa(EVENT_ALL_ACCESS, &ev_create_oa);
        if st != STATUS_SUCCESS {
            return Err("se.acl: failed to create protected event");
        }

        let ev_open_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const ev_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let ev_openif_oa = OBJECT_ATTRIBUTES {
            Attributes: OBJ_CASE_INSENSITIVE
                | OBJ_OPENIF
                | OBJ_KERNEL_HANDLE
                | OBJ_FORCE_ACCESS_CHECK,
            ..ev_open_oa
        };

        impersonate_user();
        let (st_read, h) = open_ev_oa(EVENT_QUERY_STATE, &ev_open_oa);
        if st_read == STATUS_SUCCESS {
            ZwClose(h);
        }
        let (st_write, h_deny) = open_ev_oa(EVENT_MODIFY_STATE, &ev_open_oa);
        if st_write == STATUS_SUCCESS {
            ZwClose(h_deny);
        }
        let (st_openif_deny, h_openif_deny) = create_ev_oa(EVENT_MODIFY_STATE, &ev_openif_oa);
        if nt_success(st_openif_deny) {
            ZwClose(h_openif_deny);
        }
        let (st_openif_ok, h_openif_ok) = create_ev_oa(EVENT_QUERY_STATE, &ev_openif_oa);
        if nt_success(st_openif_ok) {
            ZwClose(h_openif_ok);
        }
        revert_system();

        // SYSTEM must still succeed with EVENT_MODIFY_STATE under OBJ_FORCE_ACCESS_CHECK.
        let (st_sys_ev, h_sys_check) = open_ev_oa(EVENT_MODIFY_STATE, &ev_open_oa);
        if st_sys_ev == STATUS_SUCCESS {
            ZwClose(h_sys_check);
        }
        // OBJ_OPENIF on an existing event with an invalid creation SD must ignore
        // the creation SD and still open the existing event (`STATUS_OBJECT_NAME_EXISTS`).
        let mut bad_sd = [99u8; 40];
        let ev_bad_sd_openif_oa = OBJECT_ATTRIBUTES {
            SecurityDescriptor: bad_sd.as_mut_ptr().cast(),
            ..ev_openif_oa
        };
        let (st_bad_sd_openif, h_bad_sd) = create_ev_oa(EVENT_QUERY_STATE, &ev_bad_sd_openif_oa);
        if nt_success(st_bad_sd_openif) {
            ZwClose(h_bad_sd);
        }
        ZwClose(ev_sys_h);

        if st_read != STATUS_SUCCESS {
            return Err("se.acl: non-System user denied allowed EVENT_QUERY_STATE");
        }
        if st_write != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user not denied EVENT_MODIFY_STATE on ZwOpenEvent");
        }
        if st_openif_deny != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user bypassed event DACL via OBJ_OPENIF");
        }
        if st_openif_ok != STATUS_OBJECT_NAME_EXISTS {
            return Err("se.acl: non-System user failed allowed OBJ_OPENIF event open");
        }
        if st_sys_ev != STATUS_SUCCESS {
            return Err("se.acl: SYSTEM token denied EVENT_MODIFY_STATE");
        }
        if st_bad_sd_openif != STATUS_OBJECT_NAME_EXISTS {
            return Err("se.acl: OBJ_OPENIF on existing event did not ignore creation SD");
        }

        // 2. OB Section: explicit DACL enforced on NtOpenSection and NtCreateSection(OBJ_OPENIF).
        let sec_name_w: Vec<u16> = "\\BaseNamedObjects\\NkSeAclSection"
            .encode_utf16()
            .collect();
        let sec_us = UNICODE_STRING {
            Length: (sec_name_w.len() * 2) as u16,
            MaximumLength: (sec_name_w.len() * 2) as u16,
            Buffer: sec_name_w.as_ptr().cast_mut(),
        };
        let mut sec_sd = Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&SECTION_DACL));
        let sec_create_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const sec_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: sec_sd.pointer(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let max_sz: i64 = 0x1000;
        let mut sec_sys_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st = unsafe {
            NtCreateSection(
                &raw mut sec_sys_h,
                SECTION_ALL_ACCESS,
                &raw const sec_create_oa,
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_COMMIT,
                nk_ntabi::ob::Handle::NULL,
            )
        };
        if st != STATUS_SUCCESS {
            return Err("se.acl: failed to create protected section");
        }
        let sec_open_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const sec_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let sec_openif_oa = OBJECT_ATTRIBUTES {
            Attributes: OBJ_CASE_INSENSITIVE
                | OBJ_OPENIF
                | OBJ_KERNEL_HANDLE
                | OBJ_FORCE_ACCESS_CHECK,
            ..sec_open_oa
        };

        impersonate_user();
        let mut sec_r_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_sec_r =
            unsafe { NtOpenSection(&raw mut sec_r_h, SECTION_MAP_READ, &raw const sec_open_oa) };
        if st_sec_r == STATUS_SUCCESS {
            ZwClose(sec_r_h);
        }
        let mut sec_w_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_sec_w =
            unsafe { NtOpenSection(&raw mut sec_w_h, SECTION_MAP_WRITE, &raw const sec_open_oa) };
        if st_sec_w == STATUS_SUCCESS {
            ZwClose(sec_w_h);
        }
        let mut sec_oi_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_sec_oi = unsafe {
            NtCreateSection(
                &raw mut sec_oi_h,
                SECTION_MAP_WRITE,
                &raw const sec_openif_oa,
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_COMMIT,
                nk_ntabi::ob::Handle::NULL,
            )
        };
        if nt_success(st_sec_oi) {
            ZwClose(sec_oi_h);
        }
        revert_system();

        let mut sec_sys_check = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_sys_sec = unsafe {
            NtOpenSection(
                &raw mut sec_sys_check,
                SECTION_MAP_WRITE,
                &raw const sec_open_oa,
            )
        };
        if st_sys_sec == STATUS_SUCCESS {
            ZwClose(sec_sys_check);
        }
        ZwClose(sec_sys_h);

        if st_sec_r != STATUS_SUCCESS {
            return Err("se.acl: non-System user denied allowed SECTION_MAP_READ");
        }
        if st_sec_w != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user not denied SECTION_MAP_WRITE");
        }
        if st_sec_oi != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user bypassed section DACL via OBJ_OPENIF");
        }
        if st_sys_sec != STATUS_SUCCESS {
            return Err("se.acl: SYSTEM token denied SECTION_MAP_WRITE");
        }

        // 3. CM Registry Key: persisted DACL enforced on ZwOpenKey, ZwCreateKey
        //    (existing), and updated via ZwSetSecurityObject across fresh opens.
        let key_name_w: Vec<u16> = "\\Registry\\Machine\\Software\\NkSeAclKey"
            .encode_utf16()
            .collect();
        let key_us = UNICODE_STRING {
            Length: (key_name_w.len() * 2) as u16,
            MaximumLength: (key_name_w.len() * 2) as u16,
            Buffer: key_name_w.as_ptr().cast_mut(),
        };
        let mut key_sd = Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&KEY_DACL));
        let key_create_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const key_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: key_sd.pointer(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut key_sys_h = nk_ntabi::ob::Handle::NULL;
        let mut disp = 0u32;
        // SAFETY: valid kernel pointers.
        let st = unsafe {
            ZwCreateKey(
                &raw mut key_sys_h,
                KEY_ALL_ACCESS,
                &raw const key_create_oa,
                0,
                core::ptr::null(),
                0,
                &raw mut disp,
            )
        };
        if st != STATUS_SUCCESS {
            return Err("se.acl: failed to create protected registry key");
        }
        let key_open_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const key_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };

        impersonate_user();
        let st_key_r = open_key_status(&key_open_oa, KEY_QUERY_VALUE);
        let st_key_w = open_key_status(&key_open_oa, KEY_SET_VALUE);
        let mut kc_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_key_create_existing = unsafe {
            ZwCreateKey(
                &raw mut kc_h,
                KEY_SET_VALUE,
                &raw const key_open_oa,
                0,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
            )
        };
        if st_key_create_existing == STATUS_SUCCESS {
            ZwClose(kc_h);
        }
        revert_system();

        // Tighten the key DACL via ZwSetSecurityObject to SYSTEM-only and verify
        // the updated DACL persists across a brand-new ZwOpenKey handle.
        let mut tight_sd =
            Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&SYSTEM_ONLY_DACL));
        // SAFETY: valid handle and absolute SD.
        let st_set_sd = unsafe {
            ZwSetSecurityObject(key_sys_h, DACL_SECURITY_INFORMATION, tight_sd.pointer())
        };
        impersonate_user();
        let st_key_r_after = open_key_status(&key_open_oa, KEY_QUERY_VALUE);
        revert_system();

        let st_sys_key = open_key_status(&key_open_oa, KEY_SET_VALUE);
        let _ = ZwDeleteKey(key_sys_h);
        ZwClose(key_sys_h);

        // Recreating a key without a DACL in the freed slot must not inherit
        // the deleted key's restrictive DACL.
        let key_plain_oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const key_us,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut key_reused_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_recreate = unsafe {
            ZwCreateKey(
                &raw mut key_reused_h,
                KEY_ALL_ACCESS,
                &raw const key_plain_oa,
                0,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
            )
        };
        if st_recreate != STATUS_SUCCESS {
            return Err("se.acl: failed to recreate key after delete");
        }
        impersonate_user();
        let st_reused_open = open_key_status(&key_open_oa, KEY_SET_VALUE);
        revert_system();
        let _ = ZwDeleteKey(key_reused_h);
        ZwClose(key_reused_h);
        // With default SDs, a key recreated as SYSTEM with a null SD
        // receives SYSTEM's default DACL (denying non-admin `KEY_SET_VALUE`),
        // whereas one recreated while impersonating `user_tok` (no default
        // DACL) inherits that of the keys above, which lets everyone read;
        // the deleted slot's stale DACL would let only SYSTEM.
        if st_reused_open != STATUS_ACCESS_DENIED {
            return Err("se.acl: SYSTEM-recreated key with null SD did not enforce default DACL");
        }
        impersonate_user();
        let mut key_user_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_recreate_u = unsafe {
            ZwCreateKey(
                &raw mut key_user_h,
                KEY_ALL_ACCESS,
                &raw const key_plain_oa,
                0,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
            )
        };
        let mut kreused_u2 = nk_ntabi::ob::Handle::NULL;
        let st_reused_open_u = if st_recreate_u == STATUS_SUCCESS {
            // SAFETY: valid kernel pointers.
            unsafe { ZwOpenKey(&raw mut kreused_u2, KEY_QUERY_VALUE, &raw const key_open_oa) }
        } else {
            st_recreate_u
        };
        if st_reused_open_u == STATUS_SUCCESS {
            ZwClose(kreused_u2);
        }
        revert_system();
        if st_recreate_u == STATUS_SUCCESS {
            let _ = ZwDeleteKey(key_user_h);
            ZwClose(key_user_h);
        }
        if st_reused_open_u != STATUS_SUCCESS {
            return Err("se.acl: recreated key inherited stale DACL from deleted slot");
        }

        // Creating a key below another, with the access check forced. A link
        // needs `KEY_CREATE_LINK` on the parent as well as `KEY_CREATE_SUB_KEY`
        // (Windows' `CmpCheckCreateAccess`).
        let create_as = |path: &str, options: u32, force: bool, dacl: &'static [Ace]| {
            let name_w: Vec<u16> = path.encode_utf16().collect();
            let us = UNICODE_STRING {
                Length: (name_w.len() * 2) as u16,
                MaximumLength: (name_w.len() * 2) as u16,
                Buffer: name_w.as_ptr().cast_mut(),
            };
            let mut sd = Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(dacl));
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const us,
                Attributes: OBJ_CASE_INSENSITIVE
                    | OBJ_KERNEL_HANDLE
                    | if force { OBJ_FORCE_ACCESS_CHECK } else { 0 },
                SecurityDescriptor: if force {
                    core::ptr::null_mut()
                } else {
                    sd.pointer()
                },
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st = unsafe {
                ZwCreateKey(
                    &raw mut h,
                    if force {
                        KEY_QUERY_VALUE
                    } else {
                        KEY_ALL_ACCESS
                    },
                    &raw const oa,
                    0,
                    core::ptr::null(),
                    options,
                    core::ptr::null_mut(),
                )
            };
            (st, h)
        };
        // `(st_plain, st_link)` for a user creating a plain subkey and a link
        // below a key whose DACL is `dacl`, with the check forced.
        let user_creates_below = |dacl: &'static [Ace]| {
            let parent_path = "\\Registry\\Machine\\Software\\NkSeAclLinkParent";
            let (st_parent, parent_h) = create_as(parent_path, 0, false, dacl);
            if st_parent != STATUS_SUCCESS {
                return Err("se.acl: failed to create the create test's parent key");
            }
            let plain = alloc::format!("{parent_path}\\Plain");
            let link = alloc::format!("{parent_path}\\Link");
            impersonate_user();
            let made = [
                create_as(&plain, 0, true, dacl),
                create_as(&link, 2, true, dacl),
            ];
            revert_system();
            for (st, h) in made {
                if st == STATUS_SUCCESS {
                    ZwClose(h);
                }
            }
            for child in [&plain, &link] {
                let (st, h) = create_as(child, 0, false, dacl);
                if st == STATUS_SUCCESS {
                    let _ = ZwDeleteKey(h);
                    ZwClose(h);
                }
            }
            let _ = ZwDeleteKey(parent_h);
            ZwClose(parent_h);
            Ok((made[0].0, made[1].0))
        };
        // A forced check parses as `UserMode`, so creating below a key
        // the user may not add to is refused.
        let (st_no_right, _) = user_creates_below(&KEY_DACL)?;
        if st_no_right != STATUS_ACCESS_DENIED {
            return Err("se.acl: a forced-check create skipped the parent's KEY_CREATE_SUB_KEY");
        }
        let (st_plain, st_link) = user_creates_below(&LINK_PARENT_DACL)?;
        if st_plain != STATUS_SUCCESS {
            return Err("se.acl: KEY_CREATE_SUB_KEY did not let a user create a subkey");
        }
        if st_link != STATUS_ACCESS_DENIED {
            return Err("se.acl: a user made a link key without KEY_CREATE_LINK");
        }
        // The new key's owner is still checked against the thread's previous
        // mode, as Windows' `RtlpNewSecurityObject` does: a kernel caller
        // may name the null SID under a forced check, as `NETIO.SYS` does
        // for `Control\Nsi`.
        let st_null_owner = {
            let name_w: Vec<u16> = "\\Registry\\Machine\\Software\\NkSeAclNullOwner"
                .encode_utf16()
                .collect();
            let us = UNICODE_STRING {
                Length: (name_w.len() * 2) as u16,
                MaximumLength: (name_w.len() * 2) as u16,
                Buffer: name_w.as_ptr().cast_mut(),
            };
            let mut sd = Absolute::new(Some(&NULL_SID), Some(&NULL_SID), Dacl::List(&KEY_DACL));
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                SecurityDescriptor: sd.pointer(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st = unsafe {
                ZwCreateKey(
                    &raw mut h,
                    KEY_ALL_ACCESS,
                    &raw const oa,
                    0,
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut(),
                )
            };
            if st == STATUS_SUCCESS {
                let _ = ZwDeleteKey(h);
                ZwClose(h);
            }
            st
        };
        if st_null_owner != STATUS_SUCCESS {
            return Err(
                "se.acl: a kernel forced-check create could not name the null SID as owner",
            );
        }

        // Volatile subkeys created by kernel drivers under `\Registry\Machine\HARDWARE`
        // with a null creation SD (e.g. `mssmbios.sys` creating `DESCRIPTION\System\BIOS`)
        // must inherit `HARDWARE`'s read-for-Everyone DACL rather than falling back to
        // `Token::system()`'s `SY`+`BA`-only default DACL (which locked `dwm.exe` out of
        // `HARDWARE\DESCRIPTION\System\BIOS`).
        let (st_hw_r, st_hw_w) = {
            let hw_w: Vec<u16> =
                "\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\NkBiosAclTest"
                    .encode_utf16()
                    .collect();
            let hw_us = UNICODE_STRING {
                Length: (hw_w.len() * 2) as u16,
                MaximumLength: (hw_w.len() * 2) as u16,
                Buffer: hw_w.as_ptr().cast_mut(),
            };
            let hw_create_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const hw_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut hw_h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st_create = unsafe {
                ZwCreateKey(
                    &raw mut hw_h,
                    KEY_ALL_ACCESS,
                    &raw const hw_create_oa,
                    0,
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut(),
                )
            };
            if st_create != STATUS_SUCCESS {
                return Err(
                    "se.acl: failed to create test subkey under HARDWARE\\DESCRIPTION\\System",
                );
            }
            let hw_open_oa = OBJECT_ATTRIBUTES {
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                ..hw_create_oa
            };
            impersonate_user();
            let st_r = open_key_status(&hw_open_oa, KEY_QUERY_VALUE);
            let st_w = open_key_status(&hw_open_oa, KEY_SET_VALUE);
            revert_system();
            let _ = ZwDeleteKey(hw_h);
            ZwClose(hw_h);
            (st_r, st_w)
        };
        if st_hw_r != STATUS_SUCCESS {
            return Err("se.acl: non-admin user denied KEY_QUERY_VALUE on HARDWARE subkey");
        }
        if st_hw_w != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-admin user allowed KEY_SET_VALUE on HARDWARE subkey");
        }

        if crate::syscall::nt::NtShutdownSystem(99) != STATUS_INVALID_PARAMETER {
            return Err("se.acl: NtShutdownSystem accepted invalid action");
        }

        if st_key_r != STATUS_SUCCESS {
            return Err("se.acl: non-System user denied allowed KEY_QUERY_VALUE");
        }
        if st_key_w != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user not denied KEY_SET_VALUE on ZwOpenKey");
        }
        if st_key_create_existing != STATUS_ACCESS_DENIED {
            return Err("se.acl: non-System user bypassed key DACL via ZwCreateKey");
        }
        if st_set_sd != STATUS_SUCCESS || st_key_r_after != STATUS_ACCESS_DENIED {
            return Err("se.acl: ZwSetSecurityObject on key did not persist across reopen");
        }
        if st_sys_key != STATUS_SUCCESS {
            return Err("se.acl: SYSTEM token denied KEY_SET_VALUE");
        }

        // 4. IO FILE_DEVICE_SECURE_OPEN device: enforce DACL on both direct and
        //    sub-path opens for non-System user tokens.
        let drv = pool::alloc_zeroed(size_of::<DRIVER_OBJECT>(), TAG).cast::<DRIVER_OBJECT>();
        if drv.is_null() {
            return Err("se.acl: failed to allocate test driver object");
        }
        let dev_name_w: Vec<u16> = "\\Device\\NkSeAclDev".encode_utf16().collect();
        let dev_us = UNICODE_STRING {
            Length: (dev_name_w.len() * 2) as u16,
            MaximumLength: (dev_name_w.len() * 2) as u16,
            Buffer: dev_name_w.as_ptr().cast_mut(),
        };
        let mut dev_obj = core::ptr::null_mut();
        // SAFETY: fresh driver object and valid local UNICODE_STRING.
        let dev_res = unsafe {
            (*drv).MajorFunction = [crate::kcore::seh::DriverFn::some(irp::invalid_device_request);
                IRP_MJ_MAXIMUM_FUNCTION + 1];
            (*drv).MajorFunction[usize::from(IRP_MJ_CREATE)] =
                crate::kcore::seh::DriverFn::some(acl_dev_ok);
            (*drv).MajorFunction[usize::from(IRP_MJ_CLEANUP)] =
                crate::kcore::seh::DriverFn::some(acl_dev_ok);
            (*drv).MajorFunction[usize::from(IRP_MJ_CLOSE)] =
                crate::kcore::seh::DriverFn::some(acl_dev_ok);
            let st_dev = crate::io::exports::IoCreateDevice(
                drv,
                0,
                &raw const dev_us,
                0x22,
                FILE_DEVICE_SECURE_OPEN,
                0,
                &raw mut dev_obj,
            );
            if st_dev != STATUS_SUCCESS {
                Err("se.acl: IoCreateDevice failed")
            } else {
                (*dev_obj).Flags.fetch_and(
                    !DO_DEVICE_INITIALIZING,
                    core::sync::atomic::Ordering::AcqRel,
                );
                let mut dev_sd =
                    Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&DEVICE_DACL));
                let st_sd = ObSetSecurityObjectByPointer(
                    dev_obj.cast(),
                    DACL_SECURITY_INFORMATION,
                    dev_sd.pointer(),
                );
                if st_sd != STATUS_SUCCESS {
                    crate::io::exports::IoDeleteDevice(dev_obj);
                    Err("se.acl: ObSetSecurityObjectByPointer on device failed")
                } else {
                    let sub_w: Vec<u16> = "\\Device\\NkSeAclDev\\sub".encode_utf16().collect();
                    let sub_us = UNICODE_STRING {
                        Length: (sub_w.len() * 2) as u16,
                        MaximumLength: (sub_w.len() * 2) as u16,
                        Buffer: sub_w.as_ptr().cast_mut(),
                    };
                    let dev_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw const sub_us,
                        Attributes: OBJ_CASE_INSENSITIVE
                            | OBJ_KERNEL_HANDLE
                            | OBJ_FORCE_ACCESS_CHECK,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut iosb = IO_STATUS_BLOCK {
                        Status: 0,
                        Information: 0,
                    };
                    impersonate_user();
                    let mut fh_r = nk_ntabi::ob::Handle::NULL;
                    let st_dr = crate::syscall::zw::ZwCreateFile(
                        &raw mut fh_r,
                        FILE_READ_DATA,
                        &raw const dev_oa,
                        &raw mut iosb,
                        core::ptr::null(),
                        0,
                        7,
                        1,
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                    if st_dr == STATUS_SUCCESS {
                        ZwClose(fh_r);
                    }
                    let mut fh_w = nk_ntabi::ob::Handle::NULL;
                    let st_dw = crate::syscall::zw::ZwCreateFile(
                        &raw mut fh_w,
                        FILE_WRITE_DATA,
                        &raw const dev_oa,
                        &raw mut iosb,
                        core::ptr::null(),
                        0,
                        7,
                        1,
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                    if st_dw == STATUS_SUCCESS {
                        ZwClose(fh_w);
                    }
                    revert_system();

                    let mut fh_sys = nk_ntabi::ob::Handle::NULL;
                    let st_dsys = crate::syscall::zw::ZwCreateFile(
                        &raw mut fh_sys,
                        FILE_WRITE_DATA,
                        &raw const dev_oa,
                        &raw mut iosb,
                        core::ptr::null(),
                        0,
                        7,
                        1,
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                    if st_dsys == STATUS_SUCCESS {
                        ZwClose(fh_sys);
                    }
                    crate::io::exports::IoDeleteDevice(dev_obj);

                    if st_dr != STATUS_SUCCESS {
                        Err(
                            "se.acl: non-System user denied allowed FILE_READ_DATA on secure device",
                        )
                    } else if st_dw != STATUS_ACCESS_DENIED {
                        Err("se.acl: non-System user not denied FILE_WRITE_DATA on secure device")
                    } else if st_dsys != STATUS_SUCCESS {
                        Err("se.acl: SYSTEM token denied FILE_WRITE_DATA on secure device")
                    } else {
                        Ok(())
                    }
                }
            }
        };
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(drv.cast()) }.ok();
        dev_res?;

        // 5. Default SD on System process & System token blocks
        //    non-admin `ObOpenObjectByPointer` and `NtOpenProcessTokenEx`.
        {
            const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
            const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
            let sys_proc = crate::process::process::system();
            let mut proc_h = nk_ntabi::ob::Handle::NULL;
            let mut tok_h = nk_ntabi::ob::Handle::NULL;
            impersonate_user();
            // SAFETY: `sys_proc` is live forever; `OBJ_FORCE_ACCESS_CHECK` forces `SeAccessCheck`.
            let st_proc = unsafe {
                crate::object::exports::ObOpenObjectByPointer(
                    sys_proc.cast(),
                    OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                    core::ptr::null_mut(),
                    PROCESS_ALL_ACCESS,
                    &raw const object::PROCESS_TYPE,
                    nk_ntabi::io::KERNEL_MODE,
                    &raw mut proc_h,
                )
            };
            if st_proc == STATUS_SUCCESS {
                ZwClose(proc_h);
            }
            // SAFETY: `sys_proc` is live; open its primary token directly with `OBJ_FORCE_ACCESS_CHECK`.
            let sys_tok =
                unsafe { crate::process::exports::PsReferencePrimaryToken(sys_proc.cast()) };
            // SAFETY: `sys_tok` is referenced above.
            let st_tok = unsafe {
                crate::object::exports::ObOpenObjectByPointer(
                    sys_tok.cast(),
                    OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                    core::ptr::null_mut(),
                    TOKEN_ALL_ACCESS,
                    &raw const object::TOKEN_TYPE,
                    nk_ntabi::io::KERNEL_MODE,
                    &raw mut tok_h,
                )
            };
            // SAFETY: release reference from `PsReferencePrimaryToken`.
            unsafe { object::dereference(sys_tok.cast()) };
            if st_tok == STATUS_SUCCESS {
                ZwClose(tok_h);
            }
            revert_system();
            if st_proc != STATUS_ACCESS_DENIED {
                return Err("se.acl: non-System user opened System process via default SD");
            }
            if st_tok != STATUS_ACCESS_DENIED {
                return Err("se.acl: non-System user opened System token via default SD");
            }
        }

        // 6. ALPC port with Everyone-deny DACL refuses connect with
        //    `STATUS_ACCESS_DENIED` (`PORT_CONNECT` enforced).
        {
            static ALPC_DENY_DACL: [Ace; 2] = [
                (DENY, 0, 0x001F_0001, &WORLD),
                (ALLOW, 0, 0x001F_0001, &SYSTEM),
            ];
            let port_w: Vec<u16> = "\\BaseNamedObjects\\NkSeAclDenyPort"
                .encode_utf16()
                .collect();
            let port_us = UNICODE_STRING {
                Length: (port_w.len() * 2) as u16,
                MaximumLength: (port_w.len() * 2) as u16,
                Buffer: port_w.as_ptr().cast_mut(),
            };
            let mut port_sd =
                Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&ALPC_DENY_DACL));
            let port_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const port_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: port_sd.pointer(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut srv_port = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st_srv = unsafe {
                crate::syscall::nt::NtAlpcCreatePort(
                    &raw mut srv_port,
                    &raw const port_oa,
                    core::ptr::null(),
                )
            };
            if st_srv != STATUS_SUCCESS {
                return Err("se.acl: NtAlpcCreatePort with deny DACL failed");
            }
            let conn_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: core::ptr::null(),
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut cli_port = nk_ntabi::ob::Handle::NULL;
            let timeout: i64 = -100_000; // 10 ms
            impersonate_user();
            // SAFETY: valid kernel pointers; `OBJ_FORCE_ACCESS_CHECK` forces `PORT_CONNECT` check.
            let st_conn = unsafe {
                crate::syscall::nt::NtAlpcConnectPort(
                    &raw mut cli_port,
                    &raw const port_us,
                    &raw const conn_oa,
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw const timeout,
                )
            };
            revert_system();
            if st_conn == STATUS_SUCCESS {
                ZwClose(cli_port);
            }
            ZwClose(srv_port);
            if st_conn != STATUS_ACCESS_DENIED {
                return Err("se.acl: Everyone-deny ALPC port did not refuse connect");
            }
        }

        // 7. Traverse-denied directory hides both existing and nonexistent
        //    children from callers without `SeChangeNotifyPrivilege`.
        {
            static ALLOW_ALL_DACL: [Ace; 1] = [(ALLOW, 0, GENERIC_ALL, &WORLD)];
            let dir_w: Vec<u16> = "\\BaseNamedObjects\\NkSeNoTrav".encode_utf16().collect();
            let dir_us = UNICODE_STRING {
                Length: (dir_w.len() * 2) as u16,
                MaximumLength: (dir_w.len() * 2) as u16,
                Buffer: dir_w.as_ptr().cast_mut(),
            };
            let mut dir_sd =
                Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&SYSTEM_ONLY_DACL));
            let dir_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const dir_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: dir_sd.pointer(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut dir_h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st_dir = unsafe {
                crate::syscall::nt::NtCreateDirectoryObject(
                    &raw mut dir_h,
                    0x000F_000F,
                    &raw const dir_oa,
                )
            };
            if st_dir != STATUS_SUCCESS {
                return Err("se.acl: failed to create traverse-denied directory");
            }
            let child_w: Vec<u16> = "\\BaseNamedObjects\\NkSeNoTrav\\Secret"
                .encode_utf16()
                .collect();
            let child_us = UNICODE_STRING {
                Length: (child_w.len() * 2) as u16,
                MaximumLength: (child_w.len() * 2) as u16,
                Buffer: child_w.as_ptr().cast_mut(),
            };
            let mut child_sd =
                Absolute::new(Some(&SYSTEM), Some(&SYSTEM), Dacl::List(&ALLOW_ALL_DACL));
            let child_create_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const child_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: child_sd.pointer(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut child_h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            let st_child = unsafe {
                ZwCreateEvent(
                    &raw mut child_h,
                    EVENT_ALL_ACCESS,
                    &raw const child_create_oa,
                    0,
                    0,
                )
            };
            if st_child != STATUS_SUCCESS {
                ZwClose(dir_h);
                return Err("se.acl: failed to create child event in traverse-denied dir");
            }

            impersonate_user();
            let st_exist =
                open_ev_status("\\BaseNamedObjects\\NkSeNoTrav\\Secret", EVENT_QUERY_STATE);
            let st_missing = open_ev_status(
                "\\BaseNamedObjects\\NkSeNoTrav\\DoesNotExist",
                EVENT_QUERY_STATE,
            );
            revert_system();

            // SYSTEM (with `SeChangeNotifyPrivilege`) still reaches the child.
            let st_sys_child =
                open_ev_status("\\BaseNamedObjects\\NkSeNoTrav\\Secret", EVENT_QUERY_STATE);

            ZwClose(child_h);
            ZwClose(dir_h);

            if st_exist != STATUS_ACCESS_DENIED {
                return Err("se.acl: traverse-denied directory exposed existing child");
            }
            if st_missing != STATUS_ACCESS_DENIED {
                return Err("se.acl: traverse-denied directory leaked nonexistence");
            }
            if st_sys_child != STATUS_SUCCESS {
                return Err("se.acl: SYSTEM could not open child under traverse-denied dir");
            }
        }

        // ---- 8. Mandatory Integrity Control (MIC) across OB & CM ----
        {
            const LABEL_SECURITY_INFORMATION: u32 = 0x0000_0010;
            const SYNCHRONIZE: u32 = 0x0010_0000;
            const KEY_READ: u32 = 0x0002_0019;

            let hi_nw_sd =
                crate::lib::security::sddl::parse("O:SYG:SYD:(A;;0x001F0003;;;WD)S:(ML;;NW;;;HI)")
                    .map_err(|_| "se.acl: failed to parse HI NW SDDL")?;
            let hi_nwnr_sd = crate::lib::security::sddl::parse(
                "O:SYG:SYD:(A;;0x001F0003;;;WD)S:(ML;;NWNR;;;HI)",
            )
            .map_err(|_| "se.acl: failed to parse HI NWNR SDDL")?;

            let nw_h = create_ev_sd("\\BaseNamedObjects\\NkSeMicHiNw", &hi_nw_sd)?;
            let nwnr_h = match create_ev_sd("\\BaseNamedObjects\\NkSeMicHiNwNr", &hi_nwnr_sd) {
                Ok(h) => h,
                Err(e) => {
                    ZwClose(nw_h);
                    return Err(e);
                }
            };

            let nw_name: Vec<u16> = "\\BaseNamedObjects\\NkSeMicHiNw".encode_utf16().collect();
            let nw_us = UNICODE_STRING {
                Length: (nw_name.len() * 2) as u16,
                MaximumLength: (nw_name.len() * 2) as u16,
                Buffer: nw_name.as_ptr().cast_mut(),
            };
            let nw_open_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const nw_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };

            // Medium user token vs HI NW event: read passes, write fails, MAXIMUM_ALLOWED strips write.
            impersonate_user();
            let st_rd = open_ev_status(
                "\\BaseNamedObjects\\NkSeMicHiNw",
                EVENT_QUERY_STATE | SYNCHRONIZE,
            );
            let st_wr = open_ev_status("\\BaseNamedObjects\\NkSeMicHiNw", EVENT_MODIFY_STATE);
            let (st_max, h_max) = open_ev_oa(MAXIMUM_ALLOWED, &nw_open_oa);
            let max_granted = if st_max == STATUS_SUCCESS {
                let g = super::with_kernel_rq(|krq| {
                    crate::object::handle::lookup::<
                        nk_ntabi::ke::KEVENT,
                        crate::object::handle::NoAccess,
                    >(h_max, krq)
                    .map(|held| held.granted_access())
                })
                .unwrap_or(u32::MAX);
                ZwClose(h_max);
                g
            } else {
                u32::MAX
            };
            // Medium user token vs HI NWNR event: read is also blocked by NO_READ_UP.
            let st_nwnr = open_ev_status("\\BaseNamedObjects\\NkSeMicHiNwNr", EVENT_QUERY_STATE);
            revert_system();

            ZwClose(nwnr_h);
            ZwClose(nw_h);

            if st_rd != STATUS_SUCCESS {
                return Err("se.acl: MIC HI NW blocked Medium read");
            }
            if st_wr != STATUS_ACCESS_DENIED {
                return Err("se.acl: MIC HI NW allowed Medium write");
            }
            if st_max != STATUS_SUCCESS
                || (max_granted & EVENT_QUERY_STATE) == 0
                || (max_granted & (EVENT_MODIFY_STATE | DELETE)) != 0
            {
                return Err("se.acl: MIC HI NW MAXIMUM_ALLOWED failed to strip write right");
            }
            if st_nwnr != STATUS_ACCESS_DENIED {
                return Err("se.acl: MIC HI NWNR allowed Medium read");
            }

            // Registry key with High NO_WRITE_UP set via NtSetSecurityObject(LABEL_SECURITY_INFORMATION).
            let key_w: Vec<u16> = "\\Registry\\Machine\\Software\\NkSeMicKey"
                .encode_utf16()
                .collect();
            let key_us = UNICODE_STRING {
                Length: (key_w.len() * 2) as u16,
                MaximumLength: (key_w.len() * 2) as u16,
                Buffer: key_w.as_ptr().cast_mut(),
            };
            let key_dacl_sd = crate::lib::security::sddl::parse("O:SYG:SYD:(A;;KA;;;WD)")
                .map_err(|_| "se.acl: failed to parse key Everyone SDDL")?;
            let key_create_oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const key_us,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: key_dacl_sd.as_ptr().cast_mut().cast(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut key_h = nk_ntabi::ob::Handle::NULL;
            let mut disp = 0u32;
            // SAFETY: valid kernel pointers.
            if unsafe {
                ZwCreateKey(
                    &raw mut key_h,
                    KEY_ALL_ACCESS,
                    &raw const key_create_oa,
                    0,
                    core::ptr::null(),
                    0,
                    &raw mut disp,
                )
            } != STATUS_SUCCESS
            {
                return Err("se.acl: ZwCreateKey (MIC) failed");
            }
            let hi_label_sd = crate::lib::security::sddl::parse("S:(ML;;NW;;;HI)")
                .map_err(|_| "se.acl: failed to parse HI label SDDL")?;
            // SAFETY: valid kernel handle and self-relative SD.
            if unsafe {
                crate::syscall::nt::NtSetSecurityObject(
                    key_h,
                    LABEL_SECURITY_INFORMATION,
                    hi_label_sd.as_ptr().cast_mut().cast(),
                )
            } != STATUS_SUCCESS
            {
                ZwClose(key_h);
                return Err("se.acl: NtSetSecurityObject(LABEL_SECURITY_INFORMATION) failed");
            }
            let key_open_oa = OBJECT_ATTRIBUTES {
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                SecurityDescriptor: core::ptr::null_mut(),
                ..key_create_oa
            };
            impersonate_user();
            let st_krd = open_key_status(&key_open_oa, KEY_READ);
            let st_kwr = open_key_status(&key_open_oa, KEY_SET_VALUE);
            revert_system();
            let _ = ZwDeleteKey(key_h);
            ZwClose(key_h);
            if st_krd != STATUS_SUCCESS {
                return Err("se.acl: MIC HI key blocked Medium read");
            }
            if st_kwr != STATUS_ACCESS_DENIED {
                return Err("se.acl: MIC HI key allowed Medium write");
            }
        }

        // ---- 9. AppContainer LowBox tokens, capabilities, parent/child, and SeAccessCheckFromState ----
        {
            use crate::lib::security::information::{
                TOKEN_ACCESS_INFORMATION_CLASS, TOKEN_APP_CONTAINER_NUMBER,
                TOKEN_APP_CONTAINER_SID, TOKEN_CAPABILITIES, TOKEN_INTEGRITY_LEVEL,
                TOKEN_IS_APP_CONTAINER, TOKEN_IS_SANDBOXED,
            };
            use nk_ntabi::se::SID_AND_ATTRIBUTES;

            let make_lowbox = |src: nk_ntabi::ob::Handle,
                               pkg: &[u8],
                               caps: &[SID_AND_ATTRIBUTES]|
             -> (nk_ntabi::status::NTSTATUS, nk_ntabi::ob::Handle) {
                let mut h = nk_ntabi::ob::Handle::NULL;
                let cap_ptr = if caps.is_empty() {
                    core::ptr::null_mut()
                } else {
                    caps.as_ptr().cast_mut().cast()
                };
                // SAFETY: valid kernel pointers.
                let st = unsafe {
                    crate::syscall::nt::NtCreateLowBoxToken(
                        &raw mut h,
                        src,
                        0x000F_01FF,
                        core::ptr::null(),
                        pkg.as_ptr().cast(),
                        caps.len() as u32,
                        cap_ptr,
                        0,
                        core::ptr::null(),
                    )
                };
                (st, h)
            };
            let query_tok = |tok_h: nk_ntabi::ob::Handle,
                             class: u32,
                             buf: &mut [u8]|
             -> (nk_ntabi::status::NTSTATUS, u32) {
                let mut rlen = 0u32;
                let ptr = if buf.is_empty() {
                    core::ptr::null_mut()
                } else {
                    buf.as_mut_ptr().cast()
                };
                // SAFETY: valid token handle and caller buffer.
                let st = unsafe {
                    ZwQueryInformationToken(tok_h, class, ptr, buf.len() as u32, &raw mut rlen)
                };
                (st, rlen)
            };
            let is_parent_ac = |p: &[u8], c: &[u8]| -> u8 {
                // SAFETY: valid SID buffers.
                unsafe {
                    crate::security::exports::SeIsParentOfChildAppContainer(
                        p.as_ptr().cast(),
                        c.as_ptr().cast(),
                    )
                }
            };
            let cap_check =
                |tok_h: nk_ntabi::ob::Handle, name: &str| -> (nk_ntabi::status::NTSTATUS, u8) {
                    let w: Vec<u16> = name.encode_utf16().collect();
                    let us = UNICODE_STRING {
                        Length: (w.len() * 2) as u16,
                        MaximumLength: (w.len() * 2) as u16,
                        Buffer: w.as_ptr().cast_mut(),
                    };
                    let mut has = 0xA5u8;
                    // SAFETY: valid token handle and stack buffers.
                    let st = unsafe {
                        crate::security::exports::RtlCapabilityCheck(
                            tok_h.as_raw(),
                            &raw const us,
                            &raw mut has,
                        )
                    };
                    (st, has)
                };
            let check_from_state =
                |sd_bytes: &[u8], tai_buf: &[u8], access: u32| -> (u8, u32, i32) {
                    let ev_gm = object::EVENT_TYPE.generic_mapping_copy();
                    let (mut granted, mut status) = (0u32, 0i32);
                    // SAFETY: valid SD and TOKEN_ACCESS_INFORMATION buffer.
                    let ok = unsafe {
                        SeAccessCheckFromState(
                            sd_bytes.as_ptr().cast_mut().cast(),
                            tai_buf.as_ptr().cast(),
                            core::ptr::null(),
                            access,
                            0,
                            core::ptr::null_mut(),
                            &raw const ev_gm,
                            1, // UserMode
                            &raw mut granted,
                            &raw mut status,
                        )
                    };
                    (ok, granted, status)
                };

            let mut h_sys = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            if unsafe {
                ZwOpenProcessTokenEx(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    0x000F_01FF,
                    OBJ_KERNEL_HANDLE,
                    &raw mut h_sys,
                )
            } != STATUS_SUCCESS
            {
                return Err("se.acl: ZwOpenProcessTokenEx failed");
            }

            let parent_pkg = crate::lib::security::Sid::new(15, &[2, 10, 20, 30, 40, 50, 60, 70])
                .expect("valid parent pkg SID");
            let child_pkg =
                crate::lib::security::Sid::new(15, &[2, 10, 20, 30, 40, 50, 60, 70, 1, 2, 3, 4])
                    .expect("valid child pkg SID");
            let other_pkg = crate::lib::security::Sid::new(15, &[2, 99, 20, 30, 40, 50, 60, 70])
                .expect("valid other pkg SID");
            let cap_inet =
                crate::lib::security::Sid::new(15, &[3, 1]).expect("valid internetClient SID");

            if is_parent_ac(parent_pkg.as_slice(), child_pkg.as_slice()) != 1
                || is_parent_ac(child_pkg.as_slice(), parent_pkg.as_slice()) != 0
                || is_parent_ac(other_pkg.as_slice(), child_pkg.as_slice()) != 0
            {
                ZwClose(h_sys);
                return Err("se.acl: SeIsParentOfChildAppContainer mismatch");
            }

            // NtCreateLowBoxToken rejects non-capability SIDs.
            let bad_cap = [SID_AND_ATTRIBUTES {
                Sid: crate::lib::security::token::LOCAL_SYSTEM
                    .as_ptr()
                    .cast_mut()
                    .cast(),
                Attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            }];
            let (st_bad_cap, h_bad) = make_lowbox(h_sys, parent_pkg.as_slice(), &bad_cap);
            if st_bad_cap != STATUS_INVALID_PARAMETER {
                if st_bad_cap == STATUS_SUCCESS {
                    ZwClose(h_bad);
                }
                ZwClose(h_sys);
                return Err("se.acl: NtCreateLowBoxToken accepted non-capability SID");
            }

            let good_cap = [SID_AND_ATTRIBUTES {
                Sid: cap_inet.as_ptr().cast_mut().cast(),
                Attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            }];
            let (st_ac, h_ac) = make_lowbox(h_sys, parent_pkg.as_slice(), &good_cap);
            if st_ac != STATUS_SUCCESS {
                ZwClose(h_sys);
                return Err("se.acl: NtCreateLowBoxToken with capability failed");
            }
            let (st_child, h_child) = make_lowbox(h_sys, child_pkg.as_slice(), &[]);
            let (st_other, h_other) = make_lowbox(h_sys, other_pkg.as_slice(), &[]);
            if st_child != STATUS_SUCCESS || st_other != STATUS_SUCCESS {
                if st_child == STATUS_SUCCESS {
                    ZwClose(h_child);
                }
                if st_other == STATUS_SUCCESS {
                    ZwClose(h_other);
                }
                ZwClose(h_ac);
                ZwClose(h_sys);
                return Err("se.acl: child/other NtCreateLowBoxToken failed");
            }

            for (class, err_msg) in [
                (TOKEN_IS_APP_CONTAINER, "se.acl: TokenIsAppContainer != 1"),
                (TOKEN_IS_SANDBOXED, "se.acl: TokenIsSandboxed != 1"),
                (
                    TOKEN_APP_CONTAINER_NUMBER,
                    "se.acl: TokenAppContainerNumber == 0",
                ),
            ] {
                let mut u32_buf = [0u8; 4];
                let (st_q, _) = query_tok(h_ac, class, &mut u32_buf);
                if st_q != STATUS_SUCCESS || u32::from_le_bytes(u32_buf) == 0 {
                    ZwClose(h_other);
                    ZwClose(h_child);
                    ZwClose(h_ac);
                    ZwClose(h_sys);
                    return Err(err_msg);
                }
            }
            let mut il_buf = [0u8; 64];
            let (st_il, _) = query_tok(h_ac, TOKEN_INTEGRITY_LEVEL, &mut il_buf);
            let il_ptr = usize::from_le_bytes(il_buf[0..8].try_into().unwrap());
            let il_off = il_ptr.wrapping_sub(il_buf.as_ptr().addr());
            let il_rid = if st_il == STATUS_SUCCESS && il_off + 12 <= il_buf.len() {
                u32::from_le_bytes(il_buf[il_off + 8..il_off + 12].try_into().unwrap())
            } else {
                u32::MAX
            };
            let mut caps_buf = [0u8; 128];
            let (st_caps, _) = query_tok(h_ac, TOKEN_CAPABILITIES, &mut caps_buf);
            let caps_count = u32::from_le_bytes(caps_buf[0..4].try_into().unwrap());
            let mut pkg_buf = [0u8; 128];
            let (st_pkg, _) = query_tok(h_ac, TOKEN_APP_CONTAINER_SID, &mut pkg_buf);
            let pkg_out_ptr = usize::from_le_bytes(pkg_buf[0..8].try_into().unwrap());
            if il_rid != crate::lib::security::token::SECURITY_MANDATORY_LOW_RID
                || st_caps != STATUS_SUCCESS
                || caps_count != 1
                || st_pkg != STATUS_SUCCESS
                || pkg_out_ptr == 0
            {
                ZwClose(h_other);
                ZwClose(h_child);
                ZwClose(h_ac);
                ZwClose(h_sys);
                return Err("se.acl: LowBox token IL/capabilities/package query mismatch");
            }

            if cap_check(h_ac, "internetClient") != (STATUS_SUCCESS, 1)
                || cap_check(h_ac, "privateNetworkClientServer") != (STATUS_SUCCESS, 0)
                || cap_check(h_sys, "privateNetworkClientServer") != (STATUS_SUCCESS, 1)
            {
                ZwClose(h_other);
                ZwClose(h_child);
                ZwClose(h_ac);
                ZwClose(h_sys);
                return Err("se.acl: RtlCapabilityCheck mismatch");
            }

            let sd_wd =
                crate::lib::security::sddl::parse("O:SYG:SYD:(A;;0x001F0003;;;WD)S:(ML;;NW;;;LW)")
                    .map_err(|_| "se.acl: sd_wd parse failed")?;
            let sd_ac = crate::lib::security::sddl::parse(
                "O:SYG:SYD:(A;;0x001F0003;;;WD)(A;;0x00000001;;;AC)S:(ML;;NW;;;LW)",
            )
            .map_err(|_| "se.acl: sd_ac parse failed")?;
            let sd_cap = crate::lib::security::sddl::parse(
                "O:SYG:SYD:(A;;0x001F0003;;;WD)(A;;0x00000003;;;S-1-15-3-1)S:(ML;;NW;;;LW)",
            )
            .map_err(|_| "se.acl: sd_cap parse failed")?;
            let sd_par = crate::lib::security::sddl::parse(
                "O:SYG:SYD:(A;;0x001F0003;;;WD)(A;;0x00000003;;;S-1-15-2-10-20-30-40-50-60-70)S:(ML;;NW;;;LW)",
            )
            .map_err(|_| "se.acl: sd_par parse failed")?;

            let try_open_as = |tok_h: nk_ntabi::ob::Handle,
                               name_str: &str,
                               access: u32|
             -> Result<nk_ntabi::status::NTSTATUS, &'static str> {
                let tok_ref =
                    crate::object::handle::reference(tok_h.as_u64(), Some(&object::TOKEN_TYPE))
                        .and_then(|r| {
                            r.downcast::<TokenBody>()
                                .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
                        })
                        .map_err(|_| "se.acl: failed to ref AC token")?;
                // SAFETY: `cur_thread` is current thread.
                crate::security::impersonate::set(
                    unsafe { &*cur_thread },
                    Some(crate::security::impersonate::Worn {
                        token: tok_ref,
                        level: SECURITY_IMPERSONATION,
                        effective_only: false,
                        copy_on_open: false,
                    }),
                );
                let st = open_ev_status(name_str, access);
                revert_system();
                Ok(st)
            };

            let ev_wd = create_ev_sd("\\BaseNamedObjects\\NkSeAcWd", &sd_wd);
            let ev_ac = create_ev_sd("\\BaseNamedObjects\\NkSeAcAllPkg", &sd_ac);
            let ev_cap = create_ev_sd("\\BaseNamedObjects\\NkSeAcCap", &sd_cap);
            let ev_par = create_ev_sd("\\BaseNamedObjects\\NkSeAcPar", &sd_par);

            let ac_verdict: Result<(), &'static str> = (|| {
                let _ = ev_wd?;
                let _ = ev_ac?;
                let _ = ev_cap?;
                let _ = ev_par?;
                if try_open_as(h_ac, "\\BaseNamedObjects\\NkSeAcWd", EVENT_QUERY_STATE)?
                    != STATUS_ACCESS_DENIED
                {
                    return Err("se.acl: AppContainer opened WD-only event");
                }
                if try_open_as(h_ac, "\\BaseNamedObjects\\NkSeAcAllPkg", EVENT_QUERY_STATE)?
                    != STATUS_SUCCESS
                {
                    return Err("se.acl: AppContainer denied AC-allowed read");
                }
                if try_open_as(h_ac, "\\BaseNamedObjects\\NkSeAcAllPkg", EVENT_MODIFY_STATE)?
                    != STATUS_ACCESS_DENIED
                {
                    return Err("se.acl: AppContainer allowed AC-ungranted write");
                }
                if try_open_as(h_ac, "\\BaseNamedObjects\\NkSeAcCap", EVENT_MODIFY_STATE)?
                    != STATUS_SUCCESS
                {
                    return Err("se.acl: AppContainer denied granted capability SID");
                }
                if try_open_as(h_child, "\\BaseNamedObjects\\NkSeAcCap", EVENT_MODIFY_STATE)?
                    != STATUS_ACCESS_DENIED
                {
                    return Err("se.acl: child AppContainer allowed ungranted capability SID");
                }
                if try_open_as(h_child, "\\BaseNamedObjects\\NkSeAcPar", EVENT_MODIFY_STATE)?
                    != STATUS_SUCCESS
                {
                    return Err("se.acl: child AppContainer denied parent package SID");
                }
                if try_open_as(h_other, "\\BaseNamedObjects\\NkSeAcPar", EVENT_MODIFY_STATE)?
                    != STATUS_ACCESS_DENIED
                {
                    return Err("se.acl: unrelated AppContainer allowed parent package SID");
                }

                let (_, tai_len) = query_tok(h_ac, TOKEN_ACCESS_INFORMATION_CLASS, &mut []);
                if tai_len == 0 {
                    return Err("se.acl: TokenAccessInformation returned zero length");
                }
                let mut tai_buf = alloc::vec![0u8; tai_len as usize];
                let (st_tai, _) = query_tok(h_ac, TOKEN_ACCESS_INFORMATION_CLASS, &mut tai_buf);
                if st_tai != STATUS_SUCCESS {
                    return Err("se.acl: ZwQueryInformationToken(TokenAccessInformation) failed");
                }
                let (ok_wd, _, status_wd) = check_from_state(&sd_wd, &tai_buf, EVENT_QUERY_STATE);
                let (ok_cap, granted_cap, status_cap) =
                    check_from_state(&sd_cap, &tai_buf, EVENT_MODIFY_STATE);
                if ok_wd != 0 || status_wd != STATUS_ACCESS_DENIED {
                    return Err("se.acl: SeAccessCheckFromState allowed AC on WD-only SD");
                }
                if ok_cap == 0 || status_cap != STATUS_SUCCESS || granted_cap != EVENT_MODIFY_STATE
                {
                    return Err("se.acl: SeAccessCheckFromState denied AC on capability SD");
                }
                Ok(())
            })();

            for h in [ev_par, ev_cap, ev_ac, ev_wd].into_iter().flatten() {
                ZwClose(h);
            }
            ZwClose(h_other);
            ZwClose(h_child);
            ZwClose(h_ac);
            ZwClose(h_sys);
            ac_verdict?;
        }

        // 11. Sub-process primary token propagation (`SeSubProcessToken`):
        //     when SYSTEM spawns a process inheriting or assigned a non-SYSTEM
        //     primary token (such as Winlogon launching `dwm.exe` with
        //     `S-1-5-90-0-1`), the child token's descriptor comes from the
        //     token defaults. The source object's DACL is independent.
        {
            use crate::lib::security::token::{
                SECURITY_MANDATORY_SYSTEM_RID, SidAndAttributes, Token, TokenType,
            };
            use crate::security::token;
            const TOKEN_ADJUST_SESSIONID: u32 = 0x0000_0100;
            let dwm_sid =
                crate::lib::security::Sid::new(5, &[90, 0, 1]).ok_or("se.acl: invalid DWM SID")?;
            let il_sid = crate::lib::security::Sid::new(16, &[SECURITY_MANDATORY_SYSTEM_RID])
                .ok_or("se.acl: invalid integrity SID")?;
            let defaults = crate::lib::security::sddl::parse(
                "D:(A;;0x0000000A;;;S-1-5-90-0-1)(A;;0x000F01FF;;;SY)",
            )
            .map_err(|_| "se.acl: failed to parse DWM token default DACL")?;
            let default_dacl = crate::lib::security::parse_relative(&defaults)
                .and_then(|parts| parts.present().dacl())
                .and_then(crate::lib::security::Acl::from_slice)
                .ok_or("se.acl: missing DWM token default DACL")?;
            let dwm_raw = Token {
                user: SidAndAttributes {
                    sid: dwm_sid.clone(),
                    attributes: 0,
                },
                groups: alloc::vec![SidAndAttributes {
                    sid: il_sid,
                    attributes: crate::lib::security::token::SE_GROUP_INTEGRITY
                        | crate::lib::security::token::SE_GROUP_INTEGRITY_ENABLED,
                }],
                restricted_sids: alloc::vec::Vec::new(),
                restricted: false,
                write_restricted: false,
                origin: 0,
                mandatory_policy: crate::lib::security::token::TOKEN_MANDATORY_POLICY_NO_WRITE_UP,
                ui_access: 0,
                virtualization_allowed: 0,
                virtualization_enabled: 0,
                is_appcontainer: false,
                appcontainer_number: 0,
                package_sid: None,
                capabilities: alloc::vec::Vec::new(),
                privileges: alloc::vec::Vec::new(),
                owner: dwm_sid.clone(),
                primary_group: dwm_sid,
                default_dacl: Some(default_dacl),
                token_type: TokenType::Primary,
                impersonation_level: 0,
                token_id: token::allocate_luid(),
                authentication_id: 0x3e7,
                modified_id: token::allocate_luid(),
                expiration_time: i64::MAX,
                session_id: 1,
                dynamic_charged: crate::lib::security::token::DYNAMIC_CHARGE,
                dynamic_available: 0,
            };
            let dwm_tok = token::create(dwm_raw).ok_or("se.acl: failed to create DWM token")?;
            let dwm_sd =
                crate::lib::security::sddl::parse("O:SYG:SYD:(A;;0x000F01FF;;;SY)S:(ML;;NW;;;SI)")
                    .map_err(|_| "se.acl: failed to parse DWM token SDDL")?;
            if !crate::object::security::set_typed(&dwm_tok, &dwm_sd) {
                return Err("se.acl: failed to attach explicit SD to DWM token");
            }

            let explicit_dup = token::duplicate_for_sub_process(&dwm_tok)
                .map_err(|_| "se.acl: duplicate_for_sub_process failed")?;
            if explicit_dup.token_id() == dwm_tok.token_id() {
                return Err("se.acl: sub-process token did not receive a distinct TokenId");
            }
            let sys_proc = crate::process::process::CurrentProcess::get()
                .ok_or("se.acl: missing current System process")?
                .reference();
            let p1 = crate::process::process::create_minimal_unpublished(
                b"dwm-parent",
                &sys_proc,
                false,
                Some(explicit_dup),
                None,
            )
            .map_err(|_| "se.acl: create_minimal_unpublished(p1) failed")?;
            let p1_tok = p1
                .primary_token()
                .ok_or("se.acl: parent process missing primary token")?;
            let p2 = crate::process::process::create_minimal_unpublished(
                b"dwm-child",
                &p1,
                false,
                None,
                None,
            )
            .map_err(|_| "se.acl: create_minimal_unpublished(p2) failed")?;
            let child_tok = p2
                .primary_token()
                .ok_or("se.acl: child process missing primary token")?;
            if child_tok.token_id() == p1_tok.token_id() {
                return Err("se.acl: inherited process token did not receive a distinct TokenId");
            }

            let try_open_tok = |target: &object::ObRef<TokenBody>,
                                access: u32|
             -> nk_ntabi::status::NTSTATUS {
                let rq = crate::syscall::capture::Requestor::user();
                match crate::object::handle::PendingHandle::reserve_by_ref(target, 0, access, &rq) {
                    Ok(pending) => {
                        drop(pending);
                        STATUS_SUCCESS
                    }
                    Err(st) => st.as_raw(),
                }
            };

            let cur_thr = crate::kcore::thread::CurrentThread::current();
            let sub_verdict: Result<(), &'static str> = (|| {
                // Impersonate DWM (`S-1-5-90-0-1`) and verify authorized self-open succeeds
                // while ungranted `TOKEN_ADJUST_SESSIONID` is still denied.
                crate::security::impersonate::set(
                    &cur_thr,
                    Some(crate::security::impersonate::Worn {
                        token: dwm_tok.clone(),
                        level: SECURITY_IMPERSONATION,
                        effective_only: false,
                        copy_on_open: false,
                    }),
                );
                let st_query = try_open_tok(&child_tok, TOKEN_QUERY);
                let st_adjust_sess = try_open_tok(&child_tok, TOKEN_ADJUST_SESSIONID);
                revert_system();

                if st_query != STATUS_SUCCESS {
                    return Err("se.acl: sub-process token denied owner TOKEN_QUERY");
                }
                if st_adjust_sess != STATUS_ACCESS_DENIED {
                    return Err(
                        "se.acl: sub-process token granted unallowed TOKEN_ADJUST_SESSIONID",
                    );
                }

                // Unrelated non-SYSTEM user must still be denied `TOKEN_QUERY`.
                impersonate_user();
                let st_other = try_open_tok(&child_tok, TOKEN_QUERY);
                revert_system();
                if st_other != STATUS_ACCESS_DENIED {
                    return Err("se.acl: unrelated user opened sub-process token");
                }
                Ok(())
            })();
            drop(child_tok);
            drop(p1_tok);
            drop(p2);
            drop(p1);
            drop(dwm_tok);
            sub_verdict?;
        }
        Ok(())
    })();

    revert_system();
    // SAFETY: releasing the reference returned by `token::create`.
    unsafe { object::dereference(user_tok) };
    verdict
}

fn acl_enforcement() -> Result<(), &'static str> {
    on_a_thread(acl_enforcement_on_thread)
}

pub(super) static ACL_GROUP: Group = Group {
    names: &["se.acl"],
    run: |r, _| {
        r.check("se.acl", acl_enforcement);
    },
    manual: true,
};

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP, &ACL_GROUP];
