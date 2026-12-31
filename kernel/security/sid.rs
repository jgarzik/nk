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

/// The revision and sub-authority count of the SID at `sid`, fetched once.
/// Another thread may be able to write that memory, so what is checked,
/// measured and stored has to come from one fetch: [`measured`] and
/// [`place`] take it.
///
/// # Safety
/// `sid`'s first two bytes are readable.
pub(super) unsafe fn header(sid: PSID) -> [u8; 2] {
    let mut header = [0u8; 2];
    // SAFETY: per the contract; `header` is local.
    unsafe { crate::arch::bytes::copy(header.as_mut_ptr(), sid, header.len()) };
    header
}

/// How long a SID with this `header` is.
pub(super) fn measured([_, count]: [u8; 2]) -> usize {
    crate::lib::security::sid_length(usize::from(count))
}

/// Whether the SID at `a`, whose `header_of_a` was fetched before, is the one
/// at `b`
/// ([`RtlEqualSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalsid)).
/// Neither is read past its header unless the headers are the same.
///
/// # Safety
/// `a` is readable for `measured(header_of_a)` bytes, and `b` points to a SID.
pub(super) unsafe fn same(a: PSID, header_of_a: [u8; 2], b: PSID) -> bool {
    // SAFETY: a SID's two header bytes are readable.
    if header_of_a != unsafe { header(b) } {
        return false;
    }
    let rest = measured(header_of_a) - header_of_a.len();
    let past_header = |sid: PSID| sid.wrapping_add(header_of_a.len());
    // SAFETY: per the contract; `b`'s header gives it the length of `a`.
    unsafe { crate::arch::bytes::compare(past_header(a), past_header(b), rest) == rest }
}

/// Where the sub-authorities of a SID begin.
const SUB_AUTHORITIES: usize = crate::lib::security::sid_length(0);

/// If the SID at `at` is the one at `old` and no longer than `room` bytes,
/// give it the sub-authorities of the one at `new`, as many as it has, and
/// return true. Its revision, count and authority stay, and nothing
/// compares the lengths of the two: so Windows does it
/// (`oracle/user/replace-sid.txt`).
///
/// # Safety
/// `at` points to a SID or to `room` bytes, readable and writable; `old`
/// points to a SID. `new` is readable for as many sub-authorities as `old`
/// has, whatever its own count.
pub(super) unsafe fn replace(at: *mut u8, room: usize, old: PSID, new: PSID) -> bool {
    if room < SUB_AUTHORITIES {
        return false;
    }
    // SAFETY: `at` is a SID, or has room for a header.
    let header = unsafe { header(at) };
    let length = measured(header);
    // SAFETY: `at` is a SID of `length` bytes, or `room` is no fewer.
    if length > room || !unsafe { same(at, header, old) } {
        return false;
    }
    // The new SID may be in the descriptor too.
    // SAFETY: per the contract, for the `length` bytes `old` has as well.
    unsafe {
        crate::arch::bytes::move_(
            at.wrapping_add(SUB_AUTHORITIES),
            new.wrapping_add(SUB_AUTHORITIES),
            length - SUB_AUTHORITIES,
        );
    }
    true
}

/// Copy the SID at `sid`, whose `header` was fetched before, to `to`. The
/// two may overlap.
///
/// # Safety
/// `sid` is readable and `to` writable for `measured(header)` bytes.
pub(super) unsafe fn place(to: *mut u8, sid: PSID, header: [u8; 2]) {
    // SAFETY: per the contract.
    unsafe { crate::arch::bytes::move_(to, sid, measured(header)) };
    // SAFETY: per the contract; a SID is longer than its header.
    unsafe { crate::arch::bytes::copy(to, header.as_ptr(), header.len()) };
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
    // SAFETY: a SID's two header bytes are readable.
    let header = unsafe { header(sid) };
    if !crate::lib::security::sid::valid_header(header[0], header[1]) {
        return None;
    }
    let mut bytes = [0u8; SID_MAX_SIZE];
    // SAFETY: a valid header measures at most `SID_MAX_SIZE` bytes, which
    // `sid` has; `bytes` is local.
    unsafe { place(bytes.as_mut_ptr(), sid, header) };
    Some((bytes, measured(header)))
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
