//! SIDs as drivers build, compare, copy and print them. A SID is the
//! driver's memory: its two header bytes say whether it is one and how
//! long it is, so they are read first and the rest only then.

pub(super) use crate::lib::security::SID_MAX_SIZE;
pub(super) use nk_ntabi::se::PSID;
pub(super) use nk_ntabi::status::*;

/// Pool tag of the SIDs these routines allocate.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"SeSi");

/// Whether `sid` points to a valid SID.
///
/// # Safety
/// `sid` is null or its first two bytes are readable.
pub(super) unsafe fn valid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: per the contract, the first two bytes of `sid` are readable.
    let rev = unsafe { sid.read() };
    // SAFETY: second header byte of a non-null SID pointer is readable.
    let sub_count = unsafe { sid.wrapping_add(1).read() };
    crate::lib::security::sid::valid_header(rev, sub_count)
}

/// A copy of the SID at `sid`, and its length; `None` if it is not a
/// valid one.
///
/// # Safety
/// `sid` is null or points to a SID.
pub(super) unsafe fn copy(sid: PSID) -> Option<([u8; SID_MAX_SIZE], usize)> {
    if sid.is_null() {
        return None;
    }
    // Read once: in memory another thread can write, a second read could
    // give a count nobody checked, and a length past the end of `bytes`.
    // SAFETY: a SID's two header bytes are readable.
    let [revision, count] = unsafe { sid.cast::<[u8; 2]>().read() };
    if !crate::lib::security::sid::valid_header(revision, count) {
        return None;
    }
    let length = crate::lib::security::sid_length(usize::from(count));
    let mut bytes = [0u8; SID_MAX_SIZE];
    // SAFETY: a valid SID is readable for `length <= SID_MAX_SIZE` bytes; `bytes` is local.
    unsafe { core::ptr::copy_nonoverlapping(sid, bytes.as_mut_ptr(), length) };
    [bytes[0], bytes[1]] = [revision, count];
    Some((bytes, length))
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
    if usize::from(count) > crate::lib::security::SID_MAX_SUB_AUTHORITIES {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `authority` is readable for 6 bytes.
    let auth = unsafe { authority.cast::<[u8; 6]>().read_unaligned() };
    let hdr = [
        crate::lib::security::SID_REVISION,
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

/// A SID's text, `S-1-5-18`, unterminated, and its length in characters;
/// `None` for an invalid SID.
///
/// # Safety
/// `sid` points to a readable SID.
pub(super) unsafe fn text_of(
    sid: PSID,
) -> Option<([u16; crate::lib::rtl::string::SID_TEXT_MAX], usize)> {
    // SAFETY: the caller guarantees `sid` points to a readable SID.
    let (bytes, length) = unsafe { copy(sid) }?;
    let sid = &bytes[..length];
    let mut subs = [0u32; crate::lib::security::SID_MAX_SUB_AUTHORITIES];
    let count = usize::from(sid[1]);
    for (slot, sub) in subs
        .iter_mut()
        .zip(crate::lib::security::sid::sub_authorities(sid))
    {
        *slot = sub;
    }
    let mut out = [0u16; crate::lib::rtl::string::SID_TEXT_MAX];
    let chars = crate::lib::rtl::string::sid_text(
        sid[0],
        &crate::lib::security::sid::authority(sid),
        &subs[..count],
        &mut out,
    )?;
    Some((out, chars))
}

/// The pool tag of `SeConvertSidToStringSid`'s strings, Windows' own.
pub(super) const SDDL_TAG: u32 = u32::from_le_bytes(*b"SeSd");
