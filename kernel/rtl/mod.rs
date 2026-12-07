//! Runtime-library exports. The logic is in `lib/rtl`.

#![allow(non_snake_case)]

pub(crate) mod atom;
pub(crate) mod avl;
pub(crate) mod bitmap;
pub(crate) mod compress;
pub(crate) mod counted;
pub(crate) mod crt;
pub(crate) mod feature;
pub(crate) mod gen83;
pub(crate) mod generic_table;
pub(crate) mod hashtable;
pub(crate) mod heap;
pub(crate) mod image;
pub(crate) mod ip;
pub(crate) mod name;
pub(crate) mod nls;
pub(crate) mod oem;
pub(crate) mod once;
pub(crate) mod persist;
pub(crate) mod prefix;
pub(crate) mod print;
pub(crate) mod range;
pub(crate) mod resource;
pub(crate) mod splay;
pub(crate) mod string;

use nk_ntabi::io::{RTL_OSVERSIONINFOEXW, UNICODE_STRING};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_REVISION_MISMATCH, STATUS_SUCCESS,
};

/// Copy a driver's counted string out of its memory.
///
/// # Safety
/// `us` must be null or point to a `UNICODE_STRING` whose buffer holds
/// `Length` bytes.
pub(crate) unsafe fn copy_unicode(us: *const UNICODE_STRING) -> alloc::vec::Vec<u16> {
    let mut out = alloc::vec::Vec::new();
    if us.is_null() {
        return out;
    }
    // SAFETY: per the contract, the header is readable and the buffer
    // holds `Length / 2` units. Drivers may pack strings, so read unaligned.
    unsafe {
        let (buf, len) = ((*us).Buffer, usize::from((*us).Length) / 2);
        if !buf.is_null() {
            out.extend((0..len).map(|i| buf.add(i).read_unaligned()));
        }
    }
    out
}

/// [`RtlCheckPortableOperatingSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcheckportableoperatingsystem):
/// whether the system started as a portable (Windows To Go) workspace,
/// which the control set's `PortableOperatingSystem` value says. Without
/// it, not.
///
/// # Safety
/// `portable` is writable.
pub(crate) unsafe extern "system" fn RtlCheckPortableOperatingSystem(
    portable: *mut u8,
) -> NTSTATUS {
    let set = matches!(
        crate::registry::read(
            "Machine\\System\\CurrentControlSet\\Control",
            "PortableOperatingSystem"
        ),
        Ok((_, data)) if data.iter().any(|&b| b != 0)
    );
    // SAFETY: per the contract.
    unsafe { portable.write(u8::from(set)) };
    STATUS_SUCCESS
}

/// `RtlInitUnicodeString`: point `destination` at the NUL-terminated
/// string `source` without copying it.
///
/// # Safety
/// `destination` must be writable; `source` must be null or NUL terminated.
pub(crate) unsafe extern "C" fn RtlInitUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const u16,
) {
    let (length, maximum) = if source.is_null() {
        (0, 0)
    } else {
        // The scan stops at the longest length the function can report.
        // SAFETY: the caller guarantees a terminator, and every unit before it is readable.
        let chars = unsafe { crate::arch::bytes::scan16(source, 0, nk_rtl::MAX_INIT_LENGTH / 2) };
        nk_rtl::init_unicode_lengths(chars)
    };
    // SAFETY: the caller guarantees `destination` is writable.
    unsafe {
        destination.write_unaligned(UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: source.cast_mut(),
        });
    }
}

/// The Windows version NK presents: 10.0, build 19045, the build its
/// reference machine runs.
pub(crate) const VERSION: (u32, u32, u32) = (10, 0, 19045);

/// [`RtlGetVersion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion).
/// Fills in as much of the structure as its size field says is there.
///
/// # Safety
/// `info` points to an `RTL_OSVERSIONINFOW` or `RTL_OSVERSIONINFOEXW`
/// whose size field says which.
pub(crate) unsafe extern "C" fn RtlGetVersion(info: *mut RTL_OSVERSIONINFOEXW) -> NTSTATUS {
    /// `VER_PLATFORM_WIN32_NT`.
    const PLATFORM_NT: u32 = 2;
    /// `VER_NT_WORKSTATION`.
    const WORKSTATION: u8 = 1;
    // SAFETY: per the contract.
    unsafe {
        let size = (&raw const (*info).dwOSVersionInfoSize).read();
        (&raw mut (*info).dwMajorVersion).write(VERSION.0);
        (&raw mut (*info).dwMinorVersion).write(VERSION.1);
        (&raw mut (*info).dwBuildNumber).write(VERSION.2);
        (&raw mut (*info).dwPlatformId).write(PLATFORM_NT);
        // No service pack: an empty string.
        (&raw mut (*info).szCSDVersion).cast::<u16>().write(0);
        if size as usize == size_of::<RTL_OSVERSIONINFOEXW>() {
            (&raw mut (*info).wServicePackMajor).write(0);
            (&raw mut (*info).wServicePackMinor).write(0);
            (&raw mut (*info).wSuiteMask).write(0x0110);
            (&raw mut (*info).wProductType).write(WORKSTATION);
            (&raw mut (*info).wReserved).write(0);
        }
    }
    STATUS_SUCCESS
}

/// [`RtlNtStatusToDosErrorNoTeb`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-rtlntstatustodoserror):
/// the Windows error code for `status`, by the pinned kernel's table
/// (`nk_rtl::doserror`).
pub(crate) extern "C" fn RtlNtStatusToDosErrorNoTeb(status: NTSTATUS) -> u32 {
    nk_rtl::doserror::dos_error(status as u32)
}

/// [`RtlNtStatusToDosError`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-rtlntstatustodoserror):
/// the same. Windows also keeps `status` as the last status in the
/// calling thread's TEB; NK's threads have no TEB, as Windows' system
/// threads have none, and for those Windows keeps nothing either.
pub(crate) extern "C" fn RtlNtStatusToDosError(status: NTSTATUS) -> u32 {
    RtlNtStatusToDosErrorNoTeb(status)
}

/// [`RtlIsStateSeparationEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisstateseparationenabled):
/// whether OS state separation is enabled. False on NK (and standard
/// Windows 10 desktop installations).
pub(crate) extern "C" fn RtlIsStateSeparationEnabled() -> u8 {
    0
}

/// [`RtlGetActiveConsoleId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetactiveconsoleid):
/// session id of the active local console session.
pub(crate) extern "C" fn RtlGetActiveConsoleId() -> u32 {
    crate::process::session::active_console_id()
}

/// `RtlSetActiveConsoleId`: set the active local console session ID and mirror
/// it to `KUSER_SHARED_DATA.ActiveConsoleId`.
pub(crate) extern "C" fn RtlSetActiveConsoleId(session_id: u32) {
    crate::process::session::set_active_console_id(session_id);
}

/// `RtlSetConsoleSessionForegroundProcessId`: update the foreground process ID
/// of the active console session in `KUSER_SHARED_DATA`.
pub(crate) extern "C" fn RtlSetConsoleSessionForegroundProcessId(pid: i64) {
    crate::process::session::set_console_foreground_pid(pid as u64);
}

/// `RtlGetCurrentServiceSessionId`: session ID of the services session (0 in
/// the host silo).
pub(crate) extern "C" fn RtlGetCurrentServiceSessionId() -> u32 {
    0
}

/// [`RtlIsNtDdiVersionAvailable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlisntddiversionavailable):
/// whether the OS supports at least the given `NTDDI_*` version.
/// Windows 10 2004–22H2 (build 19041–19045) is `NTDDI_WIN10_VB` (`0x0A00_0008`).
pub(crate) extern "C" fn RtlIsNtDdiVersionAvailable(version: u32) -> u8 {
    const NTDDI_WIN10_VB: u32 = 0x0A00_0008;
    u8::from(version <= NTDDI_WIN10_VB)
}

/// [`VerSetConditionMask`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-versetconditionmask):
/// record comparison operator `condition` (1..=7) for each version field bit
/// set in `type_mask`.
pub(crate) extern "C" fn VerSetConditionMask(
    mut condition_mask: u64,
    type_mask: u32,
    condition: u8,
) -> u64 {
    let op = u64::from(condition & 0x7);
    if type_mask == 0 {
        return condition_mask;
    }
    for bit in 0..8u32 {
        if type_mask & (1 << bit) != 0 {
            let shift = bit * 3;
            condition_mask = (condition_mask & !(0x7u64 << shift)) | (op << shift);
        }
    }
    condition_mask
}

/// Compare `actual` against `asked` under Windows' `VER_*` condition code.
fn version_matches(actual: u32, asked: u32, condition: u8) -> bool {
    match condition {
        1 => actual == asked, // VER_EQUAL
        2 => actual > asked,  // VER_GREATER
        3 => actual >= asked, // VER_GREATER_EQUAL
        4 => actual < asked,  // VER_LESS
        5 => actual <= asked, // VER_LESS_EQUAL
        _ => false,
    }
}

/// [`RtlVerifyVersionInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlverifyversioninfo):
/// compare `version_info` against NK's reported Windows 10.0.19045 Workstation
/// version using the operators encoded in `condition_mask`.
///
/// # Safety
/// `version_info` points to a readable `RTL_OSVERSIONINFOEXW`.
pub(crate) unsafe extern "C" fn RtlVerifyVersionInfo(
    version_info: *const RTL_OSVERSIONINFOEXW,
    type_mask: u32,
    condition_mask: u64,
) -> NTSTATUS {
    if version_info.is_null() || type_mask == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    let info = unsafe { version_info.read_unaligned() };
    let cond = |bit: u32| ((condition_mask >> (bit * 3)) & 0x7) as u8;
    // Hierarchical comparison for major/minor/build/SP per Microsoft docs:
    // if major/minor/SP are compared with >= or <=, a strictly greater/lesser
    // higher component satisfies lower components automatically.
    const VER_MINORVERSION: u32 = 0x01;
    const VER_MAJORVERSION: u32 = 0x02;
    const VER_BUILDNUMBER: u32 = 0x04;
    const VER_PLATFORMID: u32 = 0x08;
    const VER_SERVICEPACKMINOR: u32 = 0x10;
    const VER_SERVICEPACKMAJOR: u32 = 0x20;
    const VER_SUITENAME: u32 = 0x40;
    const VER_PRODUCT_TYPE: u32 = 0x80;

    // NK reports Windows 10.0.19045, Platform 2 (NT), SP 0.0, ProductType 1 (Workstation).
    let actual_major = 10u32;
    let actual_minor = 0u32;
    let actual_build = 19045u32;
    let actual_platform = 2u32;
    let actual_sp_major = 0u32;
    let actual_sp_minor = 0u32;
    let actual_suite = 0x0110u32;
    let actual_product = 1u32;

    if type_mask & VER_PLATFORMID != 0
        && !version_matches(actual_platform, info.dwPlatformId, cond(3))
    {
        return STATUS_REVISION_MISMATCH;
    }
    if type_mask & VER_PRODUCT_TYPE != 0
        && !version_matches(actual_product, u32::from(info.wProductType), cond(7))
    {
        return STATUS_REVISION_MISMATCH;
    }
    if type_mask & VER_SUITENAME != 0 {
        let asked = u32::from(info.wSuiteMask);
        let ok = match cond(6) {
            6 => (actual_suite & asked) == asked, // VER_AND
            7 => (actual_suite & asked) != 0,     // VER_OR
            other => version_matches(actual_suite, asked, other),
        };
        if !ok {
            return STATUS_REVISION_MISMATCH;
        }
    }
    if type_mask & VER_BUILDNUMBER != 0
        && !version_matches(actual_build, info.dwBuildNumber, cond(2))
    {
        return STATUS_REVISION_MISMATCH;
    }
    // Hierarchical version tuple comparison (major, minor, sp_major, sp_minor).
    // VER_BUILDNUMBER is intentionally evaluated independently above: on Windows
    // a strictly greater major version does not short-circuit build-number checks.
    let mut decided = false;
    for (mask, bit, actual, asked) in [
        (VER_MAJORVERSION, 1, actual_major, info.dwMajorVersion),
        (VER_MINORVERSION, 0, actual_minor, info.dwMinorVersion),
        (
            VER_SERVICEPACKMAJOR,
            5,
            actual_sp_major,
            u32::from(info.wServicePackMajor),
        ),
        (
            VER_SERVICEPACKMINOR,
            4,
            actual_sp_minor,
            u32::from(info.wServicePackMinor),
        ),
    ] {
        if type_mask & mask == 0 || decided {
            continue;
        }
        let op = cond(bit);
        if !version_matches(actual, asked, op) {
            return STATUS_REVISION_MISMATCH;
        }
        if actual != asked && matches!(op, 2..=5) {
            decided = true;
        }
    }
    STATUS_SUCCESS
}

/// The room `RtlDeriveCapabilitySidsFromName` clears in its callers'
/// buffers: a SID of nine and of ten sub-authorities.
const GROUP_SID_ROOM: usize = 0x2C;
const CAPABILITY_SID_ROOM: usize = 0x30;

/// `RtlDeriveCapabilitySidsFromName` (exported, not documented): the
/// group SID and the capability SID of the capability named `name`
/// (`nk_security::capability`), written into the caller's buffers. A missing
/// argument is a fast fail, as on Windows.
///
/// # Safety
/// `name` is a counted string; the buffers are writable for a SID of
/// nine and of ten sub-authorities.
pub(crate) unsafe extern "C" fn RtlDeriveCapabilitySidsFromName(
    name: *const UNICODE_STRING,
    group_sid: *mut u8,
    capability_sid: *mut u8,
) -> NTSTATUS {
    if name.is_null() || group_sid.is_null() || capability_sid.is_null() {
        crate::debug::bugcheck(format_args!(
            "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: RtlDeriveCapabilitySidsFromName was given no buffer (parameter 1 0x0000000000000005)"
        ));
    }
    // SAFETY: per the contract.
    let upper: alloc::vec::Vec<u16> = unsafe { copy_unicode(name) }
        .into_iter()
        .map(nk_rtl::upcase::upcase_char)
        .collect();
    let (group, capability) = nk_security::capability::derive(&upper);
    // SAFETY: per the contract; each SID fits the room it is given.
    unsafe {
        group_sid.write_bytes(0, GROUP_SID_ROOM);
        capability_sid.write_bytes(0, CAPABILITY_SID_ROOM);
        group_sid.copy_from_nonoverlapping(group.as_ptr(), group.len());
        capability_sid.copy_from_nonoverlapping(capability.as_ptr(), capability.len());
    }
    STATUS_SUCCESS
}

/// Static NUL-terminated UTF-16 `C:\Windows` returned by [`RtlGetNtSystemRoot`].
static NT_SYSTEM_ROOT: [u16; 11] = [
    b'C' as u16,
    b':' as u16,
    b'\\' as u16,
    b'W' as u16,
    b'i' as u16,
    b'n' as u16,
    b'd' as u16,
    b'o' as u16,
    b'w' as u16,
    b's' as u16,
    0,
];

/// `RtlGetNtSystemRoot`: NUL-terminated UTF-16 Windows directory (`C:\Windows`).
pub(crate) extern "C" fn RtlGetNtSystemRoot() -> *const u16 {
    NT_SYSTEM_ROOT.as_ptr()
}

/// [`RtlGetNtProductType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetntproducttype):
/// writes `NtProductWinNt` (`1`) and returns `TRUE`.
///
/// # Safety
/// `product_type` is writable.
pub(crate) unsafe extern "C" fn RtlGetNtProductType(product_type: *mut u32) -> u8 {
    if product_type.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe { product_type.write_unaligned(1) };
    1
}

/// `RtlGetSuiteMask`: suite bitmask (`VER_SUITE_TERMINAL | VER_SUITE_SINGLEUSERTS = 0x110`).
pub(crate) extern "C" fn RtlGetSuiteMask() -> u32 {
    0x0110
}

/// `RtlGetProductInfo`: report Windows 10 Pro (`PRODUCT_PROFESSIONAL = 48`).
///
/// # Safety
/// `returned_product_type` is writable.
pub(crate) unsafe extern "C" fn RtlGetProductInfo(
    _os_major: u32,
    _os_minor: u32,
    _sp_major: u32,
    _sp_minor: u32,
    returned_product_type: *mut u32,
) -> u8 {
    if returned_product_type.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe { returned_product_type.write_unaligned(48) };
    1
}

/// `RtlIsMultiSessionSku`: workstation SKU is single-session (`FALSE`).
pub(crate) extern "C" fn RtlIsMultiSessionSku() -> u8 {
    0
}

/// [`RtlCopyLuid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopyluid):
/// copy an 8-byte `LUID`.
///
/// # Safety
/// `dst` is writable and `src` is readable for 8 bytes.
pub(crate) unsafe extern "C" fn RtlCopyLuid(dst: *mut u64, src: *const u64) {
    if !dst.is_null() && !src.is_null() {
        // SAFETY: per the contract.
        unsafe { dst.write_unaligned(src.read_unaligned()) };
    }
}

/// [`RtlCompareMemoryUlong`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparememoryulong):
/// count leading bytes (in multiples of 4) of `source` whose `u32` words equal `pattern`.
///
/// # Safety
/// `source` is readable for `length & !3` bytes.
pub(crate) unsafe extern "C" fn RtlCompareMemoryUlong(
    source: *const u32,
    length: usize,
    pattern: u32,
) -> usize {
    if source.is_null() {
        return 0;
    }
    let words = length / 4;
    for i in 0..words {
        // SAFETY: per the contract.
        if unsafe { source.add(i).read_unaligned() } != pattern {
            return i * 4;
        }
    }
    words * 4
}

/// [`RtlAppendStringToString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlappendstringtostring):
/// append `source` `STRING` bytes to `destination`.
///
/// # Safety
/// `destination` and `source` point to valid `STRING` headers and buffers.
pub(crate) unsafe extern "C" fn RtlAppendStringToString(
    destination: *mut nk_ntabi::rtl::STRING,
    source: *const nk_ntabi::rtl::STRING,
) -> NTSTATUS {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        let src_len = usize::from((*source).Length);
        if src_len == 0 {
            return STATUS_SUCCESS;
        }
        let dst_len = usize::from((*destination).Length);
        let dst_max = usize::from((*destination).MaximumLength);
        let Some(new_len) = dst_len.checked_add(src_len) else {
            return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
        };
        if new_len > dst_max || (*destination).Buffer.is_null() || (*source).Buffer.is_null() {
            return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
        }
        (*destination)
            .Buffer
            .add(dst_len)
            .copy_from_nonoverlapping((*source).Buffer, src_len);
        (*destination).Length = new_len as u16;
    }
    STATUS_SUCCESS
}

/// [`RtlFormatCurrentUserKeyPath`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlformatcurrentuserkeypath):
/// allocate `\Registry\User\.DEFAULT` in pool into `current_user_key_path`.
///
/// # Safety
/// `current_user_key_path` is writable.
pub(crate) unsafe extern "C" fn RtlFormatCurrentUserKeyPath(
    current_user_key_path: *mut UNICODE_STRING,
) -> NTSTATUS {
    if current_user_key_path.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    const PATH: &str = "\\Registry\\User\\.DEFAULT";
    let units: alloc::vec::Vec<u16> = PATH.encode_utf16().collect();
    let byte_len = units.len() * 2;
    let alloc_len = byte_len + 2;
    let buf = crate::memory::pool::alloc(alloc_len, u32::from_le_bytes(*b"RtlU")).cast::<u16>();
    if buf.is_null() {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: freshly allocated pool block of `alloc_len` bytes.
    unsafe {
        buf.copy_from_nonoverlapping(units.as_ptr(), units.len());
        buf.add(units.len()).write(0);
        current_user_key_path.write_unaligned(UNICODE_STRING {
            Length: byte_len as u16,
            MaximumLength: alloc_len as u16,
            Buffer: buf,
        });
    }
    STATUS_SUCCESS
}

/// Clean-room RFC 3174 SHA-1 for RFC 4122 v5 UUID generation (`RtlGenerateClass5Guid`).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    #[expect(
        clippy::disallowed_methods,
        reason = "internal SHA-1 digest helper over small bounded GUID+input buffers"
    )]
    let mut msg = alloc::vec::Vec::with_capacity((data.len() + 9).next_multiple_of(64));
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// `RtlGenerateClass5Guid`: RFC 4122 version-5 (SHA-1) deterministic UUID from
/// `namespace_guid` + `input[0..input_len]`.
///
/// # Safety
/// `namespace_guid` and `guid_out` point to 16-byte `GUID`s; `input` is readable
/// for `input_len` bytes when `input_len > 0`.
pub(crate) unsafe extern "C" fn RtlGenerateClass5Guid(
    namespace_guid: *const nk_ntabi::rtl::GUID,
    input: *const u8,
    input_len: u32,
    guid_out: *mut nk_ntabi::rtl::GUID,
) -> NTSTATUS {
    if namespace_guid.is_null() || guid_out.is_null() || (input_len > 0 && input.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let ns = unsafe { namespace_guid.read_unaligned() };
    let Ok(mut buf) = crate::rt::try_vec_with_capacity::<u8>(16 + input_len as usize) else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    buf.extend_from_slice(&ns.Data1.to_be_bytes());
    buf.extend_from_slice(&ns.Data2.to_be_bytes());
    buf.extend_from_slice(&ns.Data3.to_be_bytes());
    buf.extend_from_slice(&ns.Data4);
    if input_len > 0 {
        let n = input_len as usize;
        // SAFETY: per the contract.
        let Some(view) = (unsafe { crate::foreign::ForeignSlice::from_raw(input, n) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        buf.resize(16 + n, 0);
        let _ = view.copy_elements_at(0, &mut buf[16..]);
    }
    let digest = sha1(&buf);
    let data1 = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let data2 = u16::from_be_bytes([digest[4], digest[5]]);
    let data3 = (u16::from_be_bytes([digest[6], digest[7]]) & 0x0FFF) | 0x5000;
    let mut data4 = [0u8; 8];
    data4.copy_from_slice(&digest[8..16]);
    data4[0] = (data4[0] & 0x3F) | 0x80;
    // SAFETY: per the contract.
    unsafe {
        guid_out.write_unaligned(nk_ntabi::rtl::GUID {
            Data1: data1,
            Data2: data2,
            Data3: data3,
            Data4: data4,
        });
    }
    STATUS_SUCCESS
}

/// `RtlInitUnicodeStringEx`: initialize a `UNICODE_STRING`, returning
/// `STATUS_NAME_TOO_LONG` if `source` exceeds 32766 UTF-16 code units.
///
/// # Safety
/// `destination` is writable; `source` is null or NUL-terminated.
pub(crate) unsafe extern "C" fn RtlInitUnicodeStringEx(
    destination: *mut UNICODE_STRING,
    source: *const u16,
) -> NTSTATUS {
    if destination.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if source.is_null() {
        // SAFETY: per the contract.
        unsafe {
            destination.write_unaligned(UNICODE_STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
        }
        return STATUS_SUCCESS;
    }
    // Scan up to 0x7FFF units so any NUL at index <= 0x7FFE is found.
    // SAFETY: per the contract.
    let chars = unsafe { crate::arch::bytes::scan16(source, 0, 0x7FFF) };
    if chars <= 0x7FFE {
        let len = (chars * 2) as u16;
        // SAFETY: per the contract.
        unsafe {
            destination.write_unaligned(UNICODE_STRING {
                Length: len,
                MaximumLength: len + 2,
                Buffer: source.cast_mut(),
            });
        }
        return STATUS_SUCCESS;
    }
    nk_ntabi::status::STATUS_NAME_TOO_LONG
}

/// `RtlIntegerToChar`: format `value` in `base` (2, 8, 10, 16; default 10)
/// into ASCII `string` of `length` bytes.
///
/// # Safety
/// `string` is writable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlIntegerToChar(
    mut value: u32,
    base: u32,
    length: i32,
    string: *mut u8,
) -> NTSTATUS {
    if string.is_null() || length == 0 {
        return nk_ntabi::status::STATUS_BUFFER_OVERFLOW;
    }
    let radix = match base {
        0 => 10,
        2 | 8 | 10 | 16 => base,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let mut digits = [0u8; 32];
    let mut n = 0usize;
    if value == 0 {
        digits[0] = b'0';
        n = 1;
    } else {
        while value > 0 {
            let d = (value % radix) as u8;
            digits[n] = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
            value /= radix;
            n += 1;
        }
    }
    let cap = length.unsigned_abs() as usize;
    if n > cap {
        return nk_ntabi::status::STATUS_BUFFER_OVERFLOW;
    }
    let mut pos = 0usize;
    if length < 0 && n < cap {
        let pad = cap - n;
        for _ in 0..pad {
            // SAFETY: within `cap`.
            unsafe { string.add(pos).write(b'0') };
            pos += 1;
        }
    }
    for i in (0..n).rev() {
        // SAFETY: within `cap`.
        unsafe { string.add(pos).write(digits[i]) };
        pos += 1;
    }
    if pos < cap {
        // SAFETY: within `cap`.
        unsafe { string.add(pos).write(0) };
    }
    STATUS_SUCCESS
}

/// `RtlPrefixString`: return `1` if `string1` is a prefix of `string2`.
///
/// # Safety
/// `string1` and `string2` point to readable `STRING` headers.
pub(crate) unsafe extern "C" fn RtlPrefixString(
    string1: *const nk_ntabi::rtl::STRING,
    string2: *const nk_ntabi::rtl::STRING,
    case_insensitive: u8,
) -> u8 {
    if string1.is_null() || string2.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let (s1, s2) = unsafe { (string1.read_unaligned(), string2.read_unaligned()) };
    if s1.Length > s2.Length {
        return 0;
    }
    for i in 0..usize::from(s1.Length) {
        // SAFETY: lengths checked above.
        let mut a = unsafe { s1.Buffer.add(i).read() };
        // SAFETY: lengths checked above.
        let mut b = unsafe { s2.Buffer.add(i).read() };
        if case_insensitive != 0 {
            a = a.to_ascii_lowercase();
            b = b.to_ascii_lowercase();
        }
        if a != b {
            return 0;
        }
    }
    1
}

/// `RtlAreAllAccessesGranted`: true if every bit in `desired` is in `granted`.
pub(crate) extern "C" fn RtlAreAllAccessesGranted(granted: u32, desired: u32) -> u8 {
    u8::from((granted & desired) == desired)
}

/// `RtlAreAnyAccessesGranted`: true if any bit in `desired` is in `granted`.
pub(crate) extern "C" fn RtlAreAnyAccessesGranted(granted: u32, desired: u32) -> u8 {
    u8::from((granted & desired) != 0)
}

/// `RtlRandomEx` / `RtlRandom`: Windows Park-Miller-style LCG PRNG.
///
/// # Safety
/// `seed` points to a readable/writable `u32`.
pub(crate) unsafe extern "C" fn RtlRandomEx(seed: *mut u32) -> u32 {
    if seed.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let s = unsafe { seed.read_unaligned() };
    let next = ((0x7FFF_FFEDu64
        .wrapping_mul(u64::from(s))
        .wrapping_add(0x7FFF_FFC3))
        % 0x7FFF_FFFFu64) as u32;
    // SAFETY: per the contract.
    unsafe { seed.write_unaligned(next) };
    next
}

/// `RtlRandom`: identical LCG to [`RtlRandomEx`].
///
/// # Safety
/// `seed` points to a readable/writable `u32`.
pub(crate) unsafe extern "C" fn RtlRandom(seed: *mut u32) -> u32 {
    // SAFETY: forwarded to `RtlRandomEx`.
    unsafe { RtlRandomEx(seed) }
}

/// `RtlGetNtGlobalFlags`: return the system `NtGlobalFlag` mask (`0`).
pub(crate) extern "C" fn RtlGetNtGlobalFlags() -> u32 {
    0
}

/// `RtlQueryElevationFlags`: report UAC elevation flags (`0`, disabled).
///
/// # Safety
/// `flags` is writable when non-null.
pub(crate) unsafe extern "C" fn RtlQueryElevationFlags(flags: *mut u32) -> NTSTATUS {
    if !flags.is_null() {
        // SAFETY: per the contract.
        unsafe { flags.write_unaligned(0) };
    }
    STATUS_SUCCESS
}

/// `RtlGetThreadLangIdByIndex`: return the thread's UI language (`0x0409` en-US).
///
/// # Safety
/// `lang_id` is writable when non-null.
pub(crate) unsafe extern "C" fn RtlGetThreadLangIdByIndex(
    _teb: *mut core::ffi::c_void,
    index: u32,
    lang_id: *mut u16,
    _flags: u32,
) -> NTSTATUS {
    if index != 0 {
        return nk_ntabi::status::STATUS_NOT_FOUND;
    }
    if !lang_id.is_null() {
        // SAFETY: per the contract.
        unsafe { lang_id.write_unaligned(0x0409) };
    }
    STATUS_SUCCESS
}

/// `RtlCapabilityCheckForSingleSessionSku`: check capability on single-session SKU.
///
/// # Safety
/// `has_capability` is writable when non-null.
pub(crate) unsafe extern "C" fn RtlCapabilityCheckForSingleSessionSku(
    _token_handle: *mut core::ffi::c_void,
    _capability_name: *const UNICODE_STRING,
    has_capability: *mut u8,
) -> NTSTATUS {
    if has_capability.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe { has_capability.write(1) };
    STATUS_SUCCESS
}

/// `RtlQueryPackageClaims`: AppX package identity claims (none on NK).
pub(crate) extern "C" fn RtlQueryPackageClaims(
    _token_handle: *mut core::ffi::c_void,
    _package_full_name: *mut u16,
    _package_size: *mut usize,
    _app_id: *mut u16,
    _app_id_size: *mut usize,
    _dynamic_id: *mut u8,
    _pkg_info: *mut core::ffi::c_void,
    _capabilities: *mut u64,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_FOUND
}

/// `RtlWalkFrameChain`: walk kernel stack frames and write return addresses
/// into `callers[0..count]`. Returns number of frames captured.
///
/// # Safety
/// `callers` is writable for `count` pointers.
pub(crate) unsafe extern "C" fn RtlWalkFrameChain(
    callers: *mut *mut core::ffi::c_void,
    count: u32,
    flags: u32,
) -> u32 {
    let _ = flags;
    if callers.is_null() || count == 0 {
        return 0;
    }
    // Best-effort safe capture without relying on frame-pointer omission;
    // returns 0 frames rather than risking faulting on unmapped stack links.
    0
}

/// `RtlCopyMemoryNonTemporal`: copy `length` bytes from `source` to
/// `destination` with non-temporal ordering fence (imported by `cdd.dll`).
///
/// # Safety
/// `destination` is writable and `source` is readable for `length` bytes,
/// and the ranges do not overlap.
pub(crate) unsafe extern "C" fn RtlCopyMemoryNonTemporal(
    destination: *mut core::ffi::c_void,
    source: *const core::ffi::c_void,
    length: usize,
) {
    if destination.is_null() || source.is_null() || length == 0 {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        crate::arch::bytes::copy(destination.cast::<u8>(), source.cast::<u8>(), length);
    }
    crate::arch::store_barrier();
}

/// [`RtlCrc64`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcrc64):
/// compute Windows' 64-bit CRC over `buffer[..size]` starting from `initial_crc`.
///
/// # Safety
/// `buffer` is readable for `size` bytes when `size > 0`.
pub(crate) unsafe extern "C" fn RtlCrc64(buffer: *const u8, size: usize, initial_crc: u64) -> u64 {
    if size == 0 || buffer.is_null() {
        return initial_crc;
    }
    // SAFETY: per the contract.
    let Some(view) = (unsafe { crate::foreign::ForeignSlice::from_raw(buffer, size) }) else {
        return initial_crc;
    };
    nk_rtl::crc::crc64(&view, initial_crc)
}

/// [`RtlCopyString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcopystring):
/// copy a counted narrow `STRING` (`ANSI_STRING`) into `destination`.
///
/// # Safety
/// `destination` is writable; `source` is null or a valid `STRING`.
pub(crate) unsafe extern "C" fn RtlCopyString(
    destination: *mut nk_ntabi::rtl::STRING,
    source: *const nk_ntabi::rtl::STRING,
) {
    if destination.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        if source.is_null() {
            (&raw mut (*destination).Length).write_unaligned(0);
            return;
        }
        let src_len = usize::from((&raw const (*source).Length).read_unaligned());
        let dst_max = usize::from((&raw const (*destination).MaximumLength).read_unaligned());
        let src_buf = (&raw const (*source).Buffer).read_unaligned();
        let dst_buf = (&raw const (*destination).Buffer).read_unaligned();
        let copy = src_len.min(dst_max);
        if copy > 0 && !src_buf.is_null() && !dst_buf.is_null() {
            core::ptr::copy(src_buf, dst_buf, copy);
        }
        (&raw mut (*destination).Length).write_unaligned(copy as u16);
    }
}

/// [`RtlUpperString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupperstring):
/// copy a counted narrow `STRING` into `destination`, converting ASCII
/// lowercase letters to uppercase.
///
/// # Safety
/// `destination` is writable; `source` is a valid `STRING`.
pub(crate) unsafe extern "C" fn RtlUpperString(
    destination: *mut nk_ntabi::rtl::STRING,
    source: *const nk_ntabi::rtl::STRING,
) {
    if destination.is_null() || source.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let src_len = usize::from((&raw const (*source).Length).read_unaligned());
        let dst_max = usize::from((&raw const (*destination).MaximumLength).read_unaligned());
        let src_buf = (&raw const (*source).Buffer).read_unaligned();
        let dst_buf = (&raw const (*destination).Buffer).read_unaligned();
        let copy = src_len.min(dst_max);
        if copy > 0 && !src_buf.is_null() && !dst_buf.is_null() {
            for i in 0..copy {
                let b = src_buf.add(i).read();
                dst_buf.add(i).write(b.to_ascii_uppercase());
            }
        }
        (&raw mut (*destination).Length).write_unaligned(copy as u16);
    }
}

/// `RtlFormatMessage`: format a UTF-16 message template into `buffer`,
/// expanding `%n` to `\r\n`, `%%` to `%`, and `%1`..`%9` when inserts are not
/// ignored.
///
/// # Safety
/// `message_format` is a NUL-terminated UTF-16 string; `buffer` is writable
/// for `length` bytes; `return_length` is null or writable.
pub(crate) unsafe extern "C" fn RtlFormatMessage(
    message_format: *const u16,
    _maximum_width: u32,
    ignore_inserts: u8,
    ansi: u8,
    arguments_are_an_array: u8,
    arguments: *const usize,
    buffer: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    use nk_ntabi::status::STATUS_BUFFER_OVERFLOW;
    if message_format.is_null() || buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut src_units = alloc::vec::Vec::new();
    // SAFETY: per the contract, `message_format` is NUL-terminated UTF-16.
    unsafe {
        let mut p = message_format;
        while p.read_unaligned() != 0 {
            src_units.push(p.read_unaligned());
            p = p.add(1);
        }
    }
    let Ok(mut out_units) = crate::rt::try_vec_with_capacity::<u16>(src_units.len() + 1) else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    let mut i = 0usize;
    while i < src_units.len() {
        let ch = src_units[i];
        if ch == u16::from(b'%') && i + 1 < src_units.len() {
            let next = src_units[i + 1];
            match next {
                x if x == u16::from(b'%') => {
                    out_units.push(u16::from(b'%'));
                    i += 2;
                    continue;
                }
                x if x == u16::from(b'n') => {
                    out_units.push(u16::from(b'\r'));
                    out_units.push(u16::from(b'\n'));
                    i += 2;
                    continue;
                }
                x if x == u16::from(b'0') => {
                    break;
                }
                x if ignore_inserts == 0
                    && !arguments.is_null()
                    && x >= u16::from(b'1')
                    && x <= u16::from(b'9') =>
                {
                    let idx = usize::from(x - u16::from(b'1'));
                    let _ = arguments_are_an_array;
                    // SAFETY: caller-provided argument array or va_list slot.
                    let ptr = unsafe { arguments.add(idx).read_unaligned() };
                    if ptr != 0 {
                        if ansi != 0 {
                            let mut s = ptr as *const u8;
                            // SAFETY: caller supplied NUL-terminated ANSI insert.
                            unsafe {
                                while s.read() != 0 {
                                    out_units.push(u16::from(s.read()));
                                    s = s.add(1);
                                }
                            }
                        } else {
                            let mut s = ptr as *const u16;
                            // SAFETY: caller supplied NUL-terminated UTF-16 insert.
                            unsafe {
                                while s.read_unaligned() != 0 {
                                    out_units.push(s.read_unaligned());
                                    s = s.add(1);
                                }
                            }
                        }
                    }
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out_units.push(ch);
        i += 1;
    }
    out_units.push(0);

    let need_bytes = if ansi != 0 {
        out_units.len()
    } else {
        out_units.len() * 2
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        unsafe { return_length.write_unaligned(need_bytes as u32) };
    }
    if (length as usize) < need_bytes {
        return STATUS_BUFFER_OVERFLOW;
    }
    if ansi != 0 {
        for (idx, &u) in out_units.iter().enumerate() {
            // SAFETY: `idx < need_bytes <= length`.
            unsafe { buffer.add(idx).write(u as u8) };
        }
    } else {
        let out_w = buffer.cast::<u16>();
        for (idx, &u) in out_units.iter().enumerate() {
            // SAFETY: `idx * 2 + 2 <= need_bytes <= length`.
            unsafe { out_w.add(idx).write_unaligned(u) };
        }
    }
    STATUS_SUCCESS
}

/// [`RtlIsNonEmptyDirectoryReparsePointAllowed`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisnonemptydirectoryreparsepointallowed):
/// whether a non-empty directory may carry `reparse_tag` (bit 28 set or
/// `IO_REPARSE_TAG_WOF` / `0x80000018`, verified against Windows 10 `ntoskrnl`).
pub(crate) extern "C" fn RtlIsNonEmptyDirectoryReparsePointAllowed(reparse_tag: u32) -> u8 {
    u8::from((reparse_tag & (1u32 << 28)) != 0 || reparse_tag == 0x8000_0018)
}

/// [`RtlGetNonVolatileToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetnonvolatiletoken):
/// issue a non-volatile memory flush token (bit 0 = valid, matching `ntoskrnl`).
///
/// # Safety
/// `nv_token` is writable.
pub(crate) unsafe extern "C" fn RtlGetNonVolatileToken(
    _nv_buffer: *mut core::ffi::c_void,
    _size: usize,
    nv_token: *mut *mut core::ffi::c_void,
) -> NTSTATUS {
    if nv_token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; opaque non-volatile token with validity bit 0 set.
    unsafe { nv_token.write_unaligned(core::ptr::without_provenance_mut(1)) };
    STATUS_SUCCESS
}

/// [`RtlFreeNonVolatileToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfreenonvolatiletoken):
/// validate and release a token obtained from [`RtlGetNonVolatileToken`].
pub(crate) extern "C" fn RtlFreeNonVolatileToken(nv_token: *mut core::ffi::c_void) -> NTSTATUS {
    if (nv_token as usize) & 1 == 0 {
        STATUS_INVALID_PARAMETER
    } else {
        STATUS_SUCCESS
    }
}

/// [`RtlFillNonVolatileMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfillnonvolatilememory):
/// fill `nv_destination[..size]` with `value` and issue a store fence.
///
/// # Safety
/// `nv_destination` is writable for `size` bytes.
pub(crate) unsafe extern "C" fn RtlFillNonVolatileMemory(
    nv_token: *mut core::ffi::c_void,
    nv_destination: *mut core::ffi::c_void,
    size: usize,
    value: u8,
    _flags: u32,
) -> NTSTATUS {
    if (nv_token as usize) & 1 == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if size > 0 && !nv_destination.is_null() {
        // SAFETY: per the contract.
        unsafe { crate::arch::bytes::fill(nv_destination.cast::<u8>(), value, size) };
        crate::arch::store_barrier();
    }
    STATUS_SUCCESS
}

/// [`RtlMapSecurityErrorToNtStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmapsecurityerrortontstatus):
/// translate a `SECURITY_STATUS` (`SEC_E_*` / `SEC_I_*`) code to its
/// `NTSTATUS` equivalent (`ksecdd.sys`).
pub(crate) extern "C" fn RtlMapSecurityErrorToNtStatus(security_error: i32) -> NTSTATUS {
    nk_rtl::doserror::map_security_error(security_error)
}

/// [`RtlUnicodeStringToInt64`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoint64):
/// parse a signed 64-bit integer from a counted UTF-16 string (`mup.sys`).
///
/// # Safety
/// `string` points to a valid `UNICODE_STRING`; `value` is writable;
/// `end_pointer` is null or writable.
pub(crate) unsafe extern "C" fn RtlUnicodeStringToInt64(
    string: *const UNICODE_STRING,
    base: u32,
    value: *mut i64,
    end_pointer: *mut *const u16,
) -> NTSTATUS {
    if string.is_null() || value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let us = unsafe { string.read_unaligned() };
    // SAFETY: per the contract.
    let units = unsafe { copy_unicode(string) };
    match nk_rtl::convert::unicode_to_int64(&units, base) {
        Some((v, consumed)) => {
            // SAFETY: checked non-null.
            unsafe {
                value.write_unaligned(v);
                if !end_pointer.is_null() {
                    let end = if us.Buffer.is_null() {
                        core::ptr::null()
                    } else {
                        us.Buffer.add(consumed)
                    };
                    end_pointer.write_unaligned(end);
                }
            }
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlCreateSystemVolumeInformationFolder`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreatesystemvolumeinformationfolder):
/// create `<VolumeRootPath>\System Volume Information` with a `SYSTEM`-only
/// `FILE_ALL_ACCESS` DACL and hidden/system attributes (`mountmgr.sys`).
///
/// # Safety
/// `volume_root_path` is null or points to a readable `UNICODE_STRING`.
pub(crate) unsafe extern "C" fn RtlCreateSystemVolumeInformationFolder(
    volume_root_path: *const UNICODE_STRING,
) -> NTSTATUS {
    use nk_ntabi::io::{FILE_SYNCHRONOUS_IO_NONALERT, IO_STATUS_BLOCK};
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;
    use nk_ntabi::se::SECURITY_DESCRIPTOR;

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_OPEN_IF: u32 = 3;
    use nk_ntabi::ob::{OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE};

    if volume_root_path.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    let root = unsafe { copy_unicode(volume_root_path) };
    if root.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }

    let mut path = root;
    if path.last() != Some(&u16::from(b'\\')) {
        path.push(u16::from(b'\\'));
    }
    path.extend("System Volume Information".encode_utf16());
    let byte_len = path.len().saturating_mul(2);
    if byte_len > u16::MAX as usize {
        return STATUS_INVALID_PARAMETER;
    }
    let mut name = UNICODE_STRING {
        Length: byte_len as u16,
        MaximumLength: byte_len as u16,
        Buffer: path.as_mut_ptr(),
    };

    // Build a SECURITY_DESCRIPTOR granting FILE_ALL_ACCESS (0x001F_01FF) to
    // NT AUTHORITY\SYSTEM with OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE (0x03).
    let mut sd = SECURITY_DESCRIPTOR {
        Revision: 0,
        Sbz1: 0,
        Control: 0,
        Owner: core::ptr::null_mut(),
        Group: core::ptr::null_mut(),
        Sacl: core::ptr::null_mut(),
        Dacl: core::ptr::null_mut(),
    };
    let mut dacl = [0u8; 64];
    // SAFETY: local buffers and immutable `SeExports` SYSTEM SID.
    let sd_status = unsafe {
        let mut st = crate::security::RtlCreateSecurityDescriptor(&raw mut sd, 1);
        if st == STATUS_SUCCESS {
            st = crate::security::sid::RtlCreateAcl(
                dacl.as_mut_ptr().cast(),
                dacl.len() as u32,
                u32::from(nk_security::ACL_REVISION),
            );
        }
        if st == STATUS_SUCCESS {
            let sys_sid = (*crate::security::SeExports.0.table()).SeLocalSystemSid;
            st = crate::security::RtlAddAccessAllowedAceEx(
                dacl.as_mut_ptr(),
                u32::from(nk_security::ACL_REVISION),
                0x03,
                0x001F_01FF,
                sys_sid,
            );
        }
        if st == STATUS_SUCCESS {
            st = crate::security::RtlSetDaclSecurityDescriptor(
                &raw mut sd,
                1,
                dacl.as_mut_ptr().cast(),
                0,
            );
        }
        st
    };
    if sd_status != STATUS_SUCCESS {
        return sd_status;
    }

    let oa = OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: (&raw mut sd).cast(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    let mut handle = nk_ntabi::ob::Handle::NULL;
    fn create_svi_inner(
        rq: &crate::syscall::capture::Requestor<'_>,
        handle_ptr: &mut nk_ntabi::ob::Handle,
        oa_ref: &OBJECT_ATTRIBUTES,
        iosb_ref: &mut IO_STATUS_BLOCK,
    ) -> NTSTATUS {
        // SAFETY: local stack structures valid for the duration of `create_file`.
        let (h_out, oa_in, iosb_out) = unsafe {
            (
                crate::syscall::capture::UserOut::new(core::ptr::from_mut(handle_ptr), rq),
                crate::syscall::capture::UserIn::new(core::ptr::from_ref(oa_ref), rq),
                crate::syscall::capture::UserOut::new(core::ptr::from_mut(iosb_ref), rq),
            )
        };
        let status = match crate::io::zwfile::create_file(
            rq,
            h_out,
            0x0010_0001, // SYNCHRONIZE | FILE_LIST_DIRECTORY
            oa_in,
            iosb_out,
            crate::syscall::capture::UserIn::null(rq),
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            0x0000_0007, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            crate::syscall::capture::UserInBuf::null(rq),
            0,
        ) {
            Ok(s) => s.as_raw(),
            Err(e) => e.as_raw(),
        };
        if status == STATUS_SUCCESS && !handle_ptr.is_null() {
            crate::object::handle::close_for(handle_ptr.as_u64(), rq);
        }
        status
    }
    // SAFETY: kernel-mode export creating System Volume Information directory;
    // switch `PreviousMode` to `KernelMode` across IRP dispatch so external
    // filesystem/filter drivers calling `ExGetPreviousMode()` or
    // `SeAssignSecurity` observe `KernelMode`.
    unsafe {
        crate::kcore::thread::with_kernel_previous_mode(|| {
            create_svi_inner(
                &crate::syscall::capture::Requestor::kernel(),
                &mut handle,
                &oa,
                &mut iosb,
            )
        })
    }
}
