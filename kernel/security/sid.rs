//! SIDs as drivers build, compare, copy and print them. A SID is the
//! driver's memory: its two header bytes say whether it is one and how
//! long it is, so they are read first and the rest only then.

use crate::memory::pool;
use crate::rtl::string;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::se::PSID;
use nk_ntabi::status::*;
use nk_security::SID_MAX_SIZE;
use nk_security::sid::AppContainerSidType;

/// Pool tag of the SIDs these routines allocate.
const TAG: u32 = u32::from_le_bytes(*b"SeSi");

/// Whether `sid` points to a valid SID.
///
/// # Safety
/// `sid` is null or its first two bytes are readable.
unsafe fn valid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: per the contract, the first two bytes of `sid` are readable.
    let rev = unsafe { sid.read() };
    // SAFETY: second header byte of a non-null SID pointer is readable.
    let sub_count = unsafe { sid.wrapping_add(1).read() };
    nk_security::sid::valid_header(rev, sub_count)
}

/// A copy of the SID at `sid`, and its length; `None` if it is not a
/// valid one.
///
/// # Safety
/// `sid` is null or points to a SID.
pub(super) unsafe fn copy(sid: PSID) -> Option<([u8; SID_MAX_SIZE], usize)> {
    // SAFETY: per the contract; `sid` is null or its first two bytes are readable.
    if !unsafe { valid(sid) } {
        return None;
    }
    // SAFETY: `valid(sid)` confirmed `sid` points to a valid SID header.
    let length = unsafe { super::sid_length(sid) };
    let mut bytes = [0u8; SID_MAX_SIZE];
    // SAFETY: a valid SID is readable for `length <= SID_MAX_SIZE` bytes; `bytes` is local.
    unsafe { core::ptr::copy_nonoverlapping(sid, bytes.as_mut_ptr(), length) };
    Some((bytes, length))
}

/// [`RtlValidSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvalidsid).
///
/// # Safety
/// `sid` is null or its first two bytes are readable.
pub(crate) unsafe extern "C" fn RtlValidSid(sid: PSID) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { valid(sid) })
}

/// [`RtlEqualSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalsid).
///
/// # Safety
/// Both point to SIDs.
pub(crate) unsafe extern "C" fn RtlEqualSid(a: PSID, b: PSID) -> u8 {
    // SAFETY: per the contract: the comparison reads neither SID past
    // the length its own header gives it.
    let byte = |sid: PSID| move |at: usize| unsafe { sid.wrapping_add(at).read() };
    u8::from(nk_security::sid::equal(byte(a), byte(b)))
}

/// [`RtlCopySid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopysid).
///
/// # Safety
/// `source` points to a SID; `destination` is writable for `length`
/// bytes.
pub(crate) unsafe extern "C" fn RtlCopySid(
    length: u32,
    destination: *mut u8,
    source: PSID,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid SID.
    let needed = unsafe { super::sid_length(source) };
    if (length as usize) < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // The two may overlap, as with `RtlMoveMemory`.
    // SAFETY: `source` is readable and `destination` is writable for `needed <= length` bytes.
    unsafe { core::ptr::copy(source, destination, needed) };
    STATUS_SUCCESS
}

/// [`RtlLengthRequiredSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthrequiredsid).
pub(crate) extern "C" fn RtlLengthRequiredSid(sub_authorities: u32) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "header-only SID length is 8 bytes, fitting in u32"
    )]
    const SID_HEADER_LEN: u32 = nk_security::sid_length(0) as u32;
    SID_HEADER_LEN.wrapping_add(sub_authorities.wrapping_mul(4))
}

/// [`RtlInitializeSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesid):
/// the header of a SID; its sub-authorities are the caller's to fill.
///
/// # Safety
/// `sid` is writable for eight bytes; `authority` points to six.
pub(crate) unsafe extern "C" fn RtlInitializeSid(
    sid: *mut u8,
    authority: *const u8,
    sub_authorities: u8,
) -> NTSTATUS {
    if usize::from(sub_authorities) > nk_security::SID_MAX_SUB_AUTHORITIES {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sid` is writable for 8 bytes.
    unsafe { sid.write(nk_security::SID_REVISION) };
    // SAFETY: caller guarantees `sid` is writable for 8 bytes.
    unsafe { sid.wrapping_add(1).write(sub_authorities) };
    // SAFETY: caller guarantees `sid + 2..8` is writable and `authority` is readable for 6 bytes.
    unsafe { core::ptr::copy(authority, sid.wrapping_add(2), 6) };
    STATUS_SUCCESS
}

unsafe extern "C" {
    /// [`RtlInitializeSidEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesidex):
    /// variadic entry initializing a SID and `sub_authorities` `u32` sub-authority values.
    pub(crate) fn nk_variadic_RtlInitializeSidEx(
        sid: *mut u8,
        authority: *const u8,
        sub_authorities: u8,
        ...
    ) -> NTSTATUS;
}

/// # Safety
/// `args` points to the contiguous `u64` argument slots prepared by `nk_variadic`.
#[inline(never)]
unsafe fn init_sid_ex_inner(args: *const u64) -> NTSTATUS {
    // SAFETY: `nk_variadic` lays out all arguments as contiguous `u64` slots.
    let sid = unsafe { args.read() } as *mut u8;
    // SAFETY: `nk_variadic` provides argument slot 1 (`authority`).
    let authority = unsafe { args.wrapping_add(1).read() } as *const u8;
    // SAFETY: `nk_variadic` provides argument slot 2 (`sub_authorities`).
    let count_raw = unsafe { args.wrapping_add(2).read() };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows ABI passes UCHAR SubAuthorityCount in the low 8 bits of the 64-bit variadic slot"
    )]
    let count = count_raw as u8;
    if sid.is_null() || authority.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if usize::from(count) > nk_security::SID_MAX_SUB_AUTHORITIES {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `authority` is readable for 6 bytes.
    let auth = unsafe { authority.cast::<[u8; 6]>().read_unaligned() };
    let hdr = [
        nk_security::SID_REVISION,
        count,
        auth[0],
        auth[1],
        auth[2],
        auth[3],
        auth[4],
        auth[5],
    ];
    // SAFETY: caller guarantees `sid` is writable for 8 bytes.
    unsafe { sid.cast::<[u8; 8]>().write_unaligned(hdr) };
    for i in 0..usize::from(count) {
        // SAFETY: `nk_variadic` provides `count` variadic sub-authority slots starting at index 3.
        let raw = unsafe { args.wrapping_add(3 + i).read() };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Windows ABI passes variadic ULONG sub-authorities in the low 32 bits of each 64-bit slot"
        )]
        let val = raw as u32;
        // SAFETY: caller guarantees `sid` has space for `count` 32-bit sub-authorities after the 8-byte header.
        unsafe {
            sid.wrapping_add(8 + i * 4)
                .cast::<u32>()
                .write_unaligned(val)
        };
    }
    STATUS_SUCCESS
}

/// Rust target for `nk_variadic_RtlInitializeSidEx`.
///
/// # Safety
/// `args` points to `[sid, authority, sub_authorities, sub0, sub1, ...]`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_rtl_initialize_sid_ex(args: *const u64) -> NTSTATUS {
    // SAFETY: per the contract; non-inline helper guarantees a `.pdata` frame.
    let st = unsafe { init_sid_ex_inner(args) };
    core::hint::black_box(st)
}

/// `SeConvertStringSidToSid`: parse a string SID (`S-1-5-...` or SDDL alias)
/// from `string_sid` into a newly pool-allocated binary SID (`pdc.sys`).
///
/// # Safety
/// `string_sid` points to a NUL-terminated UTF-16 string; `sid` is writable.
pub(crate) unsafe extern "C" fn SeConvertStringSidToSid(
    string_sid: *const u16,
    sid: *mut PSID,
) -> NTSTATUS {
    if string_sid.is_null() || sid.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut text = alloc::string::String::new();
    let mut i = 0usize;
    while i < 512 {
        // SAFETY: NUL-terminated UTF-16 input per caller contract.
        let u = unsafe { string_sid.wrapping_add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        let Some(ch) = char::from_u32(u32::from(u)) else {
            return STATUS_INVALID_SID;
        };
        text.push(ch);
        i += 1;
    }
    let Ok(bytes) = nk_security::sddl::parse_sid(&text) else {
        return STATUS_INVALID_SID;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes.len(), TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is a fresh pool allocation of `bytes.len()` bytes.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
    };
    // SAFETY: caller guarantees `sid` is writable.
    unsafe { sid.write_unaligned(block.into_raw()) };
    STATUS_SUCCESS
}

/// [`RtlCheckTokenCapability`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlchecktokencapability):
/// report whether `token_handle` (or the current thread/process effective token
/// when null) contains `capability_sid`.
///
/// # Safety
/// `capability_sid` points to a valid SID; `has_capability` is writable.
pub(crate) unsafe extern "C" fn RtlCheckTokenCapability(
    token_handle: nk_ntabi::ob::Handle,
    capability_sid: PSID,
    has_capability: *mut u8,
) -> NTSTATUS {
    if capability_sid.is_null() || has_capability.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let Some((sid_bytes, sid_len)) = (unsafe { copy(capability_sid) }) else {
        return STATUS_INVALID_SID;
    };
    let eff = if token_handle.is_null() {
        nk_ntabi::ob::Handle::CURRENT_EFFECTIVE_TOKEN
    } else {
        token_handle
    };
    // SAFETY: `RtlCheckTokenCapability` is a kernel-mode export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let tok_ref = match super::zwtoken::lookup_token::<crate::object::handle::NoAccess>(eff, &rq) {
        Ok(g) => g,
        Err(st) => return st,
    };
    let snap = tok_ref.snapshot();
    let has = snap.has_sid(&sid_bytes[..sid_len], false)
        && (!snap.is_restricted()
            || snap.write_restricted
            || snap.has_restricted_sid(&sid_bytes[..sid_len], false));
    // SAFETY: `has_capability` is writable per caller contract.
    unsafe { has_capability.write_unaligned(u8::from(has)) };
    STATUS_SUCCESS
}

/// `SeGetLinkedToken`: return the UAC split-token linked to `token` (`rdbss.sys`).
///
/// # Safety
/// `token` is null or a valid `DriverToken`; `linked_token` is writable.
pub(crate) unsafe extern "C" fn SeGetLinkedToken(
    token: *mut super::token::DriverToken,
    linked_token: *mut *mut super::token::TokenBody,
) -> NTSTATUS {
    if linked_token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let kind = unsafe { super::token::DriverToken::classify(token) };
    if let Some(super::token::TokenKind::Real(body)) = kind
        && let Some(linked) = body.linked_token()
    {
        // SAFETY: per caller contract; transfers one OB reference to caller.
        unsafe { linked_token.write_unaligned(linked.into_typed_raw()) };
        return STATUS_SUCCESS;
    }
    // SAFETY: per caller contract.
    unsafe { linked_token.write_unaligned(core::ptr::null_mut()) };
    STATUS_NO_SUCH_LOGON_SESSION
}

/// [`RtlSubAuthoritySid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsubauthoritysid):
/// where sub-authority `index` of a SID is.
pub(crate) extern "C" fn RtlSubAuthoritySid(sid: PSID, index: u32) -> *mut u32 {
    sid.wrapping_add(nk_security::sid_length(index as usize))
        .cast_mut()
        .cast()
}

/// [`RtlSubAuthorityCountSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsubauthoritycountsid):
/// where a SID's count of sub-authorities is.
pub(crate) extern "C" fn RtlSubAuthorityCountSid(sid: PSID) -> *mut u8 {
    sid.wrapping_add(1).cast_mut()
}

/// A SID's text, `S-1-5-18`, unterminated, and its length in characters;
/// `None` for an invalid SID.
///
/// # Safety
/// `sid` points to a readable SID.
unsafe fn text_of(sid: PSID) -> Option<([u16; nk_rtl::string::SID_TEXT_MAX], usize)> {
    // SAFETY: the caller guarantees `sid` points to a readable SID.
    let (bytes, length) = unsafe { copy(sid) }?;
    let sid = &bytes[..length];
    let mut subs = [0u32; nk_security::SID_MAX_SUB_AUTHORITIES];
    let count = usize::from(sid[1]);
    for (slot, sub) in subs.iter_mut().zip(nk_security::sid::sub_authorities(sid)) {
        *slot = sub;
    }
    let mut out = [0u16; nk_rtl::string::SID_TEXT_MAX];
    let chars = nk_rtl::string::sid_text(
        sid[0],
        &nk_security::sid::authority(sid),
        &subs[..count],
        &mut out,
    )?;
    Some((out, chars))
}

/// The pool tag of `SeConvertSidToStringSid`'s strings, Windows' own.
const SDDL_TAG: u32 = u32::from_le_bytes(*b"SeSd");

/// `SeConvertSidToStringSid` (exported, not documented; `filecrypt.sys`):
/// a SID's text, `S-1-5-18`, terminated, in paged pool the caller frees
/// with `ExFreePool`. As the pinned kernel: a null argument is
/// `STATUS_INVALID_PARAMETER`, an invalid SID `STATUS_INVALID_SID`, and
/// with no memory `*string_sid` is null and the status `STATUS_NO_MEMORY`.
///
/// # Safety
/// `sid` is null or points to a readable SID; `string_sid` is null or
/// writable.
pub(crate) unsafe extern "C" fn SeConvertSidToStringSid(
    sid: PSID,
    string_sid: *mut *mut u16,
) -> NTSTATUS {
    if sid.is_null() || string_sid.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, non-null `sid` points to a readable SID.
    let Some((text, chars)) = (unsafe { text_of(sid) }) else {
        return STATUS_INVALID_SID;
    };
    let Ok(mut block) =
        pool::PoolBlock::try_alloc_with_tag(1 /* PagedPool */, (chars + 1) * 2, SDDL_TAG)
    else {
        // SAFETY: per the contract, non-null `string_sid` is writable.
        unsafe { string_sid.write_unaligned(core::ptr::null_mut()) };
        return STATUS_NO_MEMORY;
    };
    let buffer = block.as_mut_ptr().cast::<u16>();
    for (at, &unit) in text[..chars].iter().chain(&[0]).enumerate() {
        // SAFETY: `buffer` holds `chars + 1` UTF-16 units.
        unsafe { buffer.wrapping_add(at).write_unaligned(unit) };
    }
    // SAFETY: per the contract, non-null `string_sid` is writable.
    unsafe { string_sid.write_unaligned(block.into_raw().cast()) };
    STATUS_SUCCESS
}

/// [`RtlConvertSidToUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlconvertsidtounicodestring):
/// a SID's text, `S-1-5-18`, terminated, in the string's buffer or in
/// one allocated for it.
///
/// # Safety
/// `sid` points to a SID; `text` is writable and, unless a buffer is to
/// be allocated, its buffer has `MaximumLength` bytes.
pub(crate) unsafe extern "C" fn RtlConvertSidToUnicodeString(
    text: *mut UNICODE_STRING,
    sid: PSID,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `sid` points to a readable SID.
    let Some((out, chars)) = (unsafe { text_of(sid) }) else {
        return STATUS_INVALID_SID;
    };
    if allocate != 0 {
        // SAFETY: caller guarantees `text` is writable.
        return unsafe { string::allocated(text, &out[..chars]) };
    }
    // The text and its terminator must fit.
    let (stored, needed) = nk_rtl::init_unicode_lengths(chars);
    // SAFETY: caller guarantees `text` is a readable `UNICODE_STRING`.
    let max_len = unsafe {
        text.wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>()
            .read_unaligned()
    };
    if max_len < needed {
        return STATUS_BUFFER_OVERFLOW;
    }
    // SAFETY: caller guarantees `text` is a readable `UNICODE_STRING`.
    let to = unsafe {
        text.wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>()
            .read_unaligned()
    };
    for (at, &unit) in out[..chars].iter().chain(&[0]).enumerate() {
        // SAFETY: `max_len >= needed` covers `chars + 1` UTF-16 code units in `to`.
        unsafe { to.wrapping_add(at).write_unaligned(unit) };
    }
    // SAFETY: caller guarantees `text` is writable.
    unsafe {
        text.wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Length))
            .cast::<u16>()
            .write_unaligned(stored);
    }
    STATUS_SUCCESS
}

/// [`RtlGetAppContainerSidType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetappcontainersidtype):
/// whether a SID is an app container's, and a parent's or a child's.
/// The type is stored whatever it is; a SID that is neither, not an
/// app container's or one of the wrong length (the invalid type),
/// fails with `STATUS_NOT_APPCONTAINER`, as on Windows.
///
/// # Safety
/// `sid` is null or points to a SID; `kind` is writable.
pub(crate) unsafe extern "C" fn RtlGetAppContainerSidType(sid: PSID, kind: *mut u32) -> NTSTATUS {
    // SAFETY: caller guarantees `sid` is null or points to a readable SID.
    let Some((bytes, length)) = (unsafe { copy(sid) }) else {
        return STATUS_INVALID_SID;
    };
    let found = nk_security::sid::app_container_sid_type(&bytes[..length]);
    // SAFETY: caller guarantees `kind` is writable.
    unsafe { kind.write_unaligned(found as u32) };
    match found {
        AppContainerSidType::Child | AppContainerSidType::Parent => STATUS_SUCCESS,
        _ => STATUS_NOT_APPCONTAINER,
    }
}

/// [`RtlGetAppContainerParent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetappcontainerparent):
/// the SID of a child app container's parent, in a pool block the
/// caller frees. Any SID that is no child's, an app container's or
/// not, fails with `STATUS_INVALID_PARAMETER`, as on Windows.
///
/// # Safety
/// `sid` is null or points to a SID; `parent` is writable.
pub(crate) unsafe extern "C" fn RtlGetAppContainerParent(sid: PSID, parent: *mut PSID) -> NTSTATUS {
    // SAFETY: caller guarantees `sid` is null or points to a readable SID.
    let Some((bytes, length)) = (unsafe { copy(sid) }) else {
        return STATUS_INVALID_SID;
    };
    let sid = &bytes[..length];
    let Some((bytes, length)) = nk_security::sid::app_container_parent(sid) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(length, TAG) else {
        return STATUS_NO_MEMORY;
    };
    // SAFETY: `block` is a fresh pool allocation of `length` bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), block.as_mut_ptr(), length) };
    // SAFETY: caller guarantees `parent` is writable.
    unsafe { parent.write_unaligned(block.into_raw()) };
    STATUS_SUCCESS
}

/// [`RtlCreateAcl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreateacl):
/// an empty ACL in `length` bytes.
///
/// # Safety
/// `acl` is writable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlCreateAcl(
    acl: *mut c_void,
    length: u32,
    revision: u32,
) -> NTSTATUS {
    use nk_security::sid::NewAclError;
    match nk_security::sid::new_acl(length, revision) {
        Ok(header) => {
            for (at, &byte) in header.iter().enumerate() {
                // SAFETY: per the contract; the header fits in `length`.
                unsafe { acl.cast::<u8>().wrapping_add(at).write(byte) };
            }
            STATUS_SUCCESS
        }
        Err(NewAclError::TooSmall) => STATUS_BUFFER_TOO_SMALL,
        Err(NewAclError::Invalid) => STATUS_INVALID_PARAMETER,
    }
}
