//! WDK driver DDI exports extracted from `kernel/security/sid.rs`.

#![allow(non_snake_case)]

pub(crate) use super::super::sid::nk_variadic_RtlInitializeSidEx;
use super::super::sid::*;
use crate::lib::security::sid::AppContainerSidType;
use crate::memory::pool;
use crate::rtl::string;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::se::{LUID_AND_ATTRIBUTES, PSID, SID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES_HASH};
use nk_ntabi::status::*;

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
    // SAFETY: caller guarantees `a` points to a SID.
    let header = unsafe { header(a) };
    // SAFETY: both are SIDs, and `header` is `a`'s.
    u8::from(unsafe { same(a, header, b) })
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
    let header = unsafe { header(source) };
    if (length as usize) < measured(header) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // The two may overlap, as with `RtlMoveMemory`.
    // SAFETY: `source` is a SID, and `destination` has room for it.
    unsafe { place(destination, source, header) };
    STATUS_SUCCESS
}

/// [`RtlLengthRequiredSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthrequiredsid).
pub(crate) extern "C" fn RtlLengthRequiredSid(sub_authorities: u32) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "header-only SID length is 8 bytes, fitting in u32"
    )]
    const SID_HEADER_LEN: u32 = crate::lib::security::sid_length(0) as u32;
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
    if usize::from(sub_authorities) > crate::lib::security::SID_MAX_SUB_AUTHORITIES {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sid` is writable for 8 bytes.
    unsafe { sid.write(crate::lib::security::SID_REVISION) };
    // SAFETY: caller guarantees `sid` is writable for 8 bytes.
    unsafe { sid.wrapping_add(1).write(sub_authorities) };
    // SAFETY: caller guarantees `sid + 2..8` is writable and `authority` is readable for 6 bytes.
    unsafe { core::ptr::copy(authority, sid.wrapping_add(2), 6) };
    STATUS_SUCCESS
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
    let text = match crate::kcore::seh::drop_on_unwind_preserving_user(
        core::cell::RefCell::new(alloc::string::String::new()),
        |cell| {
            let mut text = cell.borrow_mut();
            let mut i = 0usize;
            while i < 512 {
                // SAFETY: NUL-terminated UTF-16 input per caller contract.
                let u = unsafe { string_sid.wrapping_add(i).read_unaligned() };
                if u == 0 {
                    break;
                }
                let Some(ch) = char::from_u32(u32::from(u)) else {
                    return Err(STATUS_INVALID_SID);
                };
                if text.try_reserve(ch.len_utf8()).is_err() {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                text.push(ch);
                i += 1;
            }
            Ok(core::mem::take(&mut *text))
        },
    ) {
        Ok(text) => text,
        Err(status) => return status,
    };
    let Ok(bytes) = crate::lib::security::sddl::parse_sid(&text) else {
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
    drop(bytes);
    drop(text);
    let raw = block.as_mut_ptr();
    crate::kcore::seh::drop_on_unwind_preserving_user(core::cell::Cell::new(Some(block)), |slot| {
        // SAFETY: caller guarantees `sid` is writable.
        unsafe { sid.write_unaligned(raw) };
        if let Some(owned) = slot.take() {
            let _ = owned.into_raw();
        }
    });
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
    let tok_ref =
        match super::super::zwtoken::lookup_token::<crate::object::handle::NoAccess>(eff, &rq) {
            Ok(g) => g,
            Err(st) => return st.as_raw(),
        };
    let snap = tok_ref.snapshot();
    let has = (snap.has_sid(&sid_bytes[..sid_len], false)
        || snap.has_appcontainer_sid(&sid_bytes[..sid_len], false))
        && (!snap.is_restricted()
            || snap.write_restricted
            || snap.has_restricted_sid(&sid_bytes[..sid_len], false));
    // SAFETY: `has_capability` is writable per caller contract.
    unsafe { has_capability.write_unaligned(u8::from(has)) };
    STATUS_SUCCESS
}

/// `SeGetLinkedToken`: return the UAC split-token linked to `token` (`rdbss.sys`).
///
/// `token_info_class` selects the linked-token query mode (`2` or `3`); any
/// other value fails with `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `token` is null or a valid `DriverToken`; `linked_token` is writable.
pub(crate) unsafe extern "C" fn SeGetLinkedToken(
    token_info_class: u32,
    token: *mut super::super::token::DriverToken,
    linked_token: *mut *mut super::super::token::TokenBody,
) -> NTSTATUS {
    if !matches!(token_info_class, 2 | 3) || linked_token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let kind = unsafe { super::super::token::DriverToken::classify(token) };
    if let Some(super::super::token::TokenKind::Real(body)) = kind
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
    sid.wrapping_add(crate::lib::security::sid_length(index as usize))
        .cast_mut()
        .cast()
}

/// [`RtlSubAuthorityCountSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsubauthoritycountsid):
/// where a SID's count of sub-authorities is.
pub(crate) extern "C" fn RtlSubAuthorityCountSid(sid: PSID) -> *mut u8 {
    sid.wrapping_add(1).cast_mut()
}

/// `SeConvertSidToStringSid` (exported, undocumented; observed via
/// `filecrypt.sys`, `doc/BUGS.md`): a SID's text (`S-1-5-18`), NUL-terminated,
/// in paged pool freed with `ExFreePool`. Parameter checks: null argument ->
/// `STATUS_INVALID_PARAMETER`, invalid SID -> `STATUS_INVALID_SID`, OOM ->
/// null `*string_sid` and `STATUS_NO_MEMORY`.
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
    crate::kcore::seh::drop_on_unwind_preserving_user(core::cell::Cell::new(Some(block)), |slot| {
        // SAFETY: per the contract, non-null `string_sid` is writable.
        unsafe { string_sid.write_unaligned(buffer) };
        if let Some(owned) = slot.take() {
            let _ = owned.into_raw();
        }
    });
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
    let (stored, needed) = crate::lib::rtl::init_unicode_lengths(chars);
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
    let found = crate::lib::security::sid::app_container_sid_type(&bytes[..length]);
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
    let Some((bytes, length)) = crate::lib::security::sid::app_container_parent(sid) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(length, TAG) else {
        return STATUS_NO_MEMORY;
    };
    // SAFETY: `block` is a fresh pool allocation of `length` bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), block.as_mut_ptr(), length) };
    let raw = block.as_mut_ptr();
    crate::kcore::seh::drop_on_unwind_preserving_user(core::cell::Cell::new(Some(block)), |slot| {
        // SAFETY: caller guarantees `parent` is writable.
        unsafe { parent.write_unaligned(raw) };
        if let Some(owned) = slot.take() {
            let _ = owned.into_raw();
        }
    });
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
    use crate::lib::security::sid::NewAclError;
    match crate::lib::security::sid::new_acl(length, revision) {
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

/// `RtlSidHashInitialize` (imported by `luafv.sys`): fill in the table by
/// which an access check looks SIDs up.
///
/// # Safety
/// `sids` has `count` entries that point to SIDs; `hash` is null or writable.
pub(crate) unsafe extern "C" fn RtlSidHashInitialize(
    sids: *mut SID_AND_ATTRIBUTES,
    count: u32,
    hash: *mut SID_AND_ATTRIBUTES_HASH,
) -> NTSTATUS {
    if hash.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let count = if sids.is_null() { 0 } else { count };
    let last_bytes = (0..count as usize).map(|at| {
        // SAFETY: per the contract.
        let sid: PSID = unsafe { sids.wrapping_add(at).read_unaligned() }.Sid.cast();
        // SAFETY: per the contract.
        let length = unsafe { super::super::sid_length(sid) };
        // SAFETY: the last sub-authority is within the SID.
        unsafe { sid.wrapping_add(length - 4).read() }
    });
    let made = SID_AND_ATTRIBUTES_HASH {
        SidCount: count,
        SidAttr: if count == 0 {
            core::ptr::null_mut()
        } else {
            sids
        },
        Hash: crate::lib::security::sid::hash(last_bytes),
    };
    // SAFETY: not null, so writable per the contract.
    unsafe { hash.write_unaligned(made) };
    STATUS_SUCCESS
}

/// `RtlCopySidAndAttributesArray` (imported by `luafv.sys`): copy `count`
/// entries to `destination` and their SIDs, one after another, to
/// `sid_area`. When a SID does not fit, those before it stay copied and
/// the two results are not stored.
///
/// # Safety
/// `source` has `count` entries that point to SIDs; `destination` has room
/// for as many, `sid_area` for `sid_area_size` bytes; the results are
/// writable.
pub(crate) unsafe extern "C" fn RtlCopySidAndAttributesArray(
    count: u32,
    source: *const SID_AND_ATTRIBUTES,
    sid_area_size: u32,
    destination: *mut SID_AND_ATTRIBUTES,
    sid_area: *mut u8,
    remaining_sid_area: *mut *mut u8,
    remaining_sid_area_size: *mut u32,
) -> NTSTATUS {
    let (mut area, mut left) = (sid_area, sid_area_size);
    for at in 0..count as usize {
        // SAFETY: per the contract.
        let from = unsafe { source.wrapping_add(at).read_unaligned() };
        let sid: PSID = from.Sid.cast();
        // SAFETY: per the contract.
        let header = unsafe { header(sid) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a one-byte count bounds a SID at 1028 bytes"
        )]
        let length = measured(header) as u32;
        if left < length {
            return STATUS_BUFFER_TOO_SMALL;
        }
        // SAFETY: the SID is readable and `area` has room for it.
        unsafe { place(area, sid, header) };
        let to = destination.wrapping_add(at);
        // SAFETY: per the contract, `to` is in bounds.
        let sid = unsafe { &raw mut (*to).Sid };
        // SAFETY: as above.
        let attributes = unsafe { &raw mut (*to).Attributes };
        // SAFETY: writable per the contract.
        unsafe { sid.write_unaligned(area.cast()) };
        // SAFETY: as above. The padding after `Attributes` is left alone.
        unsafe { attributes.write_unaligned(from.Attributes) };
        area = area.wrapping_add(length as usize);
        left -= length;
    }
    // SAFETY: per the contract.
    unsafe { remaining_sid_area.write_unaligned(area) };
    // SAFETY: per the contract.
    unsafe { remaining_sid_area_size.write_unaligned(left) };
    STATUS_SUCCESS
}

/// `RtlCopyLuidAndAttributesArray` (imported by `luafv.sys`).
///
/// # Safety
/// `source` has `count` entries and `destination` room for as many.
pub(crate) unsafe extern "C" fn RtlCopyLuidAndAttributesArray(
    count: u32,
    source: *const LUID_AND_ATTRIBUTES,
    destination: *mut LUID_AND_ATTRIBUTES,
) {
    for at in 0..count as usize {
        // SAFETY: per the contract.
        let entry = unsafe { source.wrapping_add(at).read_unaligned() };
        // SAFETY: per the contract.
        unsafe { destination.wrapping_add(at).write_unaligned(entry) };
    }
}
