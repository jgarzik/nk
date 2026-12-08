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

use core::mem::offset_of;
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
    // SAFETY: caller guarantees `us` points to a readable `UNICODE_STRING`.
    // Drivers may pack strings, so read unaligned.
    let hdr = unsafe { us.read_unaligned() };
    let (buf, len) = (hdr.Buffer, usize::from(hdr.Length) / 2);
    if !buf.is_null() {
        out.extend((0..len).map(|i| {
            // SAFETY: caller guarantees `buf` holds at least `Length / 2` `u16` units.
            unsafe { buf.wrapping_add(i).read_unaligned() }
        }));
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
    let size_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, dwOSVersionInfoSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `info` points to a readable `RTL_OSVERSIONINFO(EX)W`.
    let size = unsafe { size_slot.read() };
    let major_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, dwMajorVersion))
        .cast::<u32>();
    // SAFETY: caller guarantees `info` is writable.
    unsafe { major_slot.write(VERSION.0) };
    let minor_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, dwMinorVersion))
        .cast::<u32>();
    // SAFETY: caller guarantees `info` is writable.
    unsafe { minor_slot.write(VERSION.1) };
    let build_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, dwBuildNumber))
        .cast::<u32>();
    // SAFETY: caller guarantees `info` is writable.
    unsafe { build_slot.write(VERSION.2) };
    let platform_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, dwPlatformId))
        .cast::<u32>();
    // SAFETY: caller guarantees `info` is writable.
    unsafe { platform_slot.write(PLATFORM_NT) };
    // No service pack: an empty string.
    let csd_slot = info
        .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, szCSDVersion))
        .cast::<u16>();
    // SAFETY: caller guarantees `info` is writable.
    unsafe { csd_slot.write(0) };
    if size as usize == size_of::<RTL_OSVERSIONINFOEXW>() {
        let sp_major = info
            .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, wServicePackMajor))
            .cast::<u16>();
        // SAFETY: `dwOSVersionInfoSize` matches `RTL_OSVERSIONINFOEXW`, so Ex fields are writable.
        unsafe { sp_major.write(0) };
        let sp_minor = info
            .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, wServicePackMinor))
            .cast::<u16>();
        // SAFETY: `dwOSVersionInfoSize` matches `RTL_OSVERSIONINFOEXW`, so Ex fields are writable.
        unsafe { sp_minor.write(0) };
        let suite = info
            .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, wSuiteMask))
            .cast::<u16>();
        // SAFETY: `dwOSVersionInfoSize` matches `RTL_OSVERSIONINFOEXW`, so Ex fields are writable.
        unsafe { suite.write(0x0110) };
        let product = info
            .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, wProductType))
            .cast::<u8>();
        // SAFETY: `dwOSVersionInfoSize` matches `RTL_OSVERSIONINFOEXW`, so Ex fields are writable.
        unsafe { product.write(WORKSTATION) };
        let reserved = info
            .wrapping_byte_add(offset_of!(RTL_OSVERSIONINFOEXW, wReserved))
            .cast::<u8>();
        // SAFETY: `dwOSVersionInfoSize` matches `RTL_OSVERSIONINFOEXW`, so Ex fields are writable.
        unsafe { reserved.write(0) };
    }
    STATUS_SUCCESS
}

/// [`RtlNtStatusToDosErrorNoTeb`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-rtlntstatustodoserror):
/// the Windows error code for `status`, by the pinned kernel's table
/// (`nk_rtl::doserror`).
pub(crate) extern "C" fn RtlNtStatusToDosErrorNoTeb(status: NTSTATUS) -> u32 {
    nk_rtl::doserror::dos_error(status.cast_unsigned())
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
    crate::process::session::set_console_foreground_pid(pid.cast_unsigned());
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
    condition_mask: u64,
    type_mask: u32,
    condition: u8,
) -> u64 {
    nk_rtl::version::set_condition_mask(condition_mask, type_mask, condition)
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
    let asked = nk_rtl::version::OsVersion {
        major: info.dwMajorVersion,
        minor: info.dwMinorVersion,
        build: info.dwBuildNumber,
        platform_id: info.dwPlatformId,
        sp_major: info.wServicePackMajor,
        sp_minor: info.wServicePackMinor,
        suite_mask: info.wSuiteMask,
        product_type: info.wProductType,
    };
    if nk_rtl::version::verify_version_info(
        nk_rtl::version::NK_OS_VERSION,
        asked,
        type_mask,
        condition_mask,
    ) {
        STATUS_SUCCESS
    } else {
        STATUS_REVISION_MISMATCH
    }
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
    // SAFETY: caller guarantees `group_sid` is writable for `GROUP_SID_ROOM` bytes.
    unsafe { group_sid.write_bytes(0, GROUP_SID_ROOM) };
    // SAFETY: caller guarantees `capability_sid` is writable for `CAPABILITY_SID_ROOM` bytes.
    unsafe { capability_sid.write_bytes(0, CAPABILITY_SID_ROOM) };
    // SAFETY: `group.len() <= GROUP_SID_ROOM` and `group_sid` is writable.
    unsafe { group_sid.copy_from_nonoverlapping(group.as_ptr(), group.len()) };
    // SAFETY: `capability.len() <= CAPABILITY_SID_ROOM` and `capability_sid` is writable.
    unsafe { capability_sid.copy_from_nonoverlapping(capability.as_ptr(), capability.len()) };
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
        // SAFETY: caller guarantees `src` is readable for 8 bytes.
        let val = unsafe { src.read_unaligned() };
        // SAFETY: caller guarantees `dst` is writable for 8 bytes.
        unsafe { dst.write_unaligned(val) };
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
        // SAFETY: caller guarantees `source` is readable for `words` `u32` words.
        if unsafe { source.wrapping_add(i).read_unaligned() } != pattern {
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
    // SAFETY: caller guarantees `source` points to a readable `STRING`.
    let src = unsafe { source.read() };
    if src.Length == 0 {
        return STATUS_SUCCESS;
    }
    // SAFETY: caller guarantees `destination` points to a readable/writable `STRING`.
    let dst = unsafe { destination.read() };
    let Some(new_len) = dst.Length.checked_add(src.Length) else {
        return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
    };
    if new_len > dst.MaximumLength || dst.Buffer.is_null() || src.Buffer.is_null() {
        return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
    }
    let dst_tail = dst.Buffer.wrapping_add(usize::from(dst.Length));
    // SAFETY: `new_len <= dst.MaximumLength`, so `dst_tail` holds `src.Length` writable bytes.
    unsafe { dst_tail.copy_from_nonoverlapping(src.Buffer, usize::from(src.Length)) };
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { (*destination).Length = new_len };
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
    #[expect(
        clippy::cast_possible_truncation,
        reason = "fixed registry path length is 48 bytes"
    )]
    let (length, max_length) = (byte_len as u16, alloc_len as u16);
    // SAFETY: freshly allocated pool block of `alloc_len = (units.len() + 1) * 2` bytes.
    unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    // SAFETY: `buf` has space for the trailing NUL `u16` at `units.len()`.
    unsafe { buf.wrapping_add(units.len()).write(0) };
    // SAFETY: caller guarantees `current_user_key_path` is writable.
    unsafe {
        current_user_key_path.write_unaligned(UNICODE_STRING {
            Length: length,
            MaximumLength: max_length,
            Buffer: buf,
        });
    }
    STATUS_SUCCESS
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
    let mut hasher = nk_rtl::version::Sha1::new();
    hasher.update(&ns.Data1.to_be_bytes());
    hasher.update(&ns.Data2.to_be_bytes());
    hasher.update(&ns.Data3.to_be_bytes());
    hasher.update(&ns.Data4);
    if input_len > 0 {
        let n = input_len as usize;
        // SAFETY: per the contract.
        let Some(view) = (unsafe { crate::foreign::ForeignSlice::from_raw(input, n) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        let mut chunk = [0u8; 64];
        let mut off = 0usize;
        while off < n {
            let take = (n - off).min(chunk.len());
            let _ = view.copy_elements_at(off, &mut chunk[..take]);
            hasher.update(&chunk[..take]);
            off += take;
        }
    }
    let (data1, data2, data3, data4) = nk_rtl::version::finish_class5_guid(hasher.finalize());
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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "chars <= 0x7FFE checked above"
        )]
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
            #[expect(
                clippy::cast_possible_truncation,
                reason = "radix <= 16 so remainder fits in u8"
            )]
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
            // SAFETY: `pos < cap`, within caller's writable buffer.
            unsafe { string.wrapping_add(pos).write(b'0') };
            pos += 1;
        }
    }
    for i in (0..n).rev() {
        // SAFETY: `pos < cap`, within caller's writable buffer.
        unsafe { string.wrapping_add(pos).write(digits[i]) };
        pos += 1;
    }
    if pos < cap {
        // SAFETY: `pos < cap`, within caller's writable buffer.
        unsafe { string.wrapping_add(pos).write(0) };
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
    // SAFETY: caller guarantees `string1` points to a readable `STRING`.
    let s1 = unsafe { string1.read_unaligned() };
    // SAFETY: caller guarantees `string2` points to a readable `STRING`.
    let s2 = unsafe { string2.read_unaligned() };
    if s1.Length > s2.Length {
        return 0;
    }
    for i in 0..usize::from(s1.Length) {
        // SAFETY: `i < s1.Length`, within `s1.Buffer`.
        let mut a = unsafe { s1.Buffer.wrapping_add(i).read() };
        // SAFETY: `i < s1.Length <= s2.Length`, within `s2.Buffer`.
        let mut b = unsafe { s2.Buffer.wrapping_add(i).read() };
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
    let len_slot = destination
        .wrapping_byte_add(offset_of!(nk_ntabi::rtl::STRING, Length))
        .cast::<u16>();
    if source.is_null() {
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(0) };
        return;
    }
    // SAFETY: caller guarantees `source` points to a readable `STRING`.
    let src = unsafe { source.read_unaligned() };
    // SAFETY: caller guarantees `destination` points to a readable `STRING`.
    let dst = unsafe { destination.read_unaligned() };
    let copy = src.Length.min(dst.MaximumLength);
    if copy > 0 && !src.Buffer.is_null() && !dst.Buffer.is_null() {
        // SAFETY: `src.Buffer` is readable and `dst.Buffer` is writable for `copy` bytes.
        unsafe { core::ptr::copy(src.Buffer, dst.Buffer, usize::from(copy)) };
    }
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(copy) };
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
    // SAFETY: caller guarantees `source` points to a readable `STRING`.
    let src = unsafe { source.read_unaligned() };
    // SAFETY: caller guarantees `destination` points to a readable `STRING`.
    let dst = unsafe { destination.read_unaligned() };
    let copy = src.Length.min(dst.MaximumLength);
    if copy > 0 && !src.Buffer.is_null() && !dst.Buffer.is_null() {
        for i in 0..usize::from(copy) {
            // SAFETY: `i < copy <= src.Length`, within `src.Buffer`.
            let b = unsafe { src.Buffer.wrapping_add(i).read() };
            // SAFETY: `i < copy <= dst.MaximumLength`, within `dst.Buffer`.
            unsafe { dst.Buffer.wrapping_add(i).write(b.to_ascii_uppercase()) };
        }
    }
    let len_slot = destination
        .wrapping_byte_add(offset_of!(nk_ntabi::rtl::STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(copy) };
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
    let mut p = message_format;
    loop {
        // SAFETY: caller guarantees `message_format` is a readable NUL-terminated UTF-16 string.
        let ch = unsafe { p.read_unaligned() };
        if ch == 0 {
            break;
        }
        src_units.push(ch);
        p = p.wrapping_add(1);
    }
    let Ok(mut out_units) = crate::rt::try_vec_with_capacity::<u16>(src_units.len() + 1) else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    let _ = arguments_are_an_array;
    let mut oom = false;
    nk_rtl::message::format_message(
        &src_units,
        ignore_inserts != 0 || arguments.is_null(),
        |idx, sink| {
            // SAFETY: caller-provided argument array or va_list slot for `%1`..`%9`.
            let ptr = unsafe { arguments.wrapping_add(idx).read_unaligned() };
            if ptr == 0 {
                return;
            }
            if ansi != 0 {
                let mut s = ptr as *const u8;
                loop {
                    // SAFETY: caller supplied NUL-terminated ANSI insert.
                    let b = unsafe { s.read() };
                    if b == 0 {
                        break;
                    }
                    sink(u16::from(b));
                    s = s.wrapping_add(1);
                }
            } else {
                let mut s = ptr as *const u16;
                loop {
                    // SAFETY: caller supplied NUL-terminated UTF-16 insert.
                    let u = unsafe { s.read_unaligned() };
                    if u == 0 {
                        break;
                    }
                    sink(u);
                    s = s.wrapping_add(1);
                }
            }
        },
        |u| {
            if !oom && crate::rt::try_push(&mut out_units, u).is_err() {
                oom = true;
            }
        },
    );
    if oom {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    }

    let Some(need_bytes_u32) = (if ansi != 0 {
        Some(out_units.len())
    } else {
        out_units.len().checked_mul(2)
    })
    .and_then(|n| u32::try_from(n).ok()) else {
        return STATUS_BUFFER_OVERFLOW;
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        unsafe { return_length.write_unaligned(need_bytes_u32) };
    }
    if length < need_bytes_u32 {
        return STATUS_BUFFER_OVERFLOW;
    }
    if ansi != 0 {
        for (idx, &u) in out_units.iter().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "ANSI RtlFormatMessage writes the low byte of each formatted unit"
            )]
            let b = u as u8;
            // SAFETY: `idx < need_bytes <= length`.
            unsafe { buffer.wrapping_add(idx).write(b) };
        }
    } else {
        let out_w = buffer.cast::<u16>();
        for (idx, &u) in out_units.iter().enumerate() {
            // SAFETY: `idx * 2 + 2 <= need_bytes <= length`.
            unsafe { out_w.wrapping_add(idx).write_unaligned(u) };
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
            // SAFETY: caller guarantees `value` is writable.
            unsafe { value.write_unaligned(v) };
            if !end_pointer.is_null() {
                let end = if us.Buffer.is_null() {
                    core::ptr::null()
                } else {
                    us.Buffer.wrapping_add(consumed)
                };
                // SAFETY: caller guarantees non-null `end_pointer` is writable.
                unsafe { end_pointer.write_unaligned(end) };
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
    let Some(byte_len) = path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: path.as_mut_ptr(),
    };

    // Build a SECURITY_DESCRIPTOR granting FILE_ALL_ACCESS (0x001F_01FF) to
    // NT AUTHORITY\SYSTEM with OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE (0x03).
    let mut dacl = [0u8; 64];
    dacl[0] = nk_security::ACL_REVISION;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "dacl is a 64-byte stack buffer"
    )]
    let dacl_size = dacl.len() as u16;
    dacl[2..4].copy_from_slice(&dacl_size.to_le_bytes());
    if nk_security::add_access_allowed_ex(
        &mut dacl,
        u32::from(nk_security::ACL_REVISION),
        0x03,
        0x001F_01FF,
        &nk_security::token::LOCAL_SYSTEM,
    )
    .is_err()
    {
        return nk_ntabi::status::STATUS_INVALID_ACL;
    }
    let mut sd = SECURITY_DESCRIPTOR {
        Revision: nk_security::SECURITY_DESCRIPTOR_REVISION,
        Sbz1: 0,
        Control: nk_security::SE_DACL_PRESENT,
        Owner: core::ptr::null_mut(),
        Group: core::ptr::null_mut(),
        Sacl: core::ptr::null_mut(),
        Dacl: dacl.as_mut_ptr().cast(),
    };

    #[expect(
        clippy::cast_possible_truncation,
        reason = "OBJECT_ATTRIBUTES size fits in u32"
    )]
    let oa_len = core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32;
    let oa = OBJECT_ATTRIBUTES {
        Length: oa_len,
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
        // SAFETY: `handle_ptr` points to a local stack `Handle` valid across `create_file`.
        let h_out =
            unsafe { crate::syscall::capture::UserOut::new(core::ptr::from_mut(handle_ptr), rq) };
        // SAFETY: `oa_ref` points to a local stack `OBJECT_ATTRIBUTES` valid across `create_file`.
        let oa_in =
            unsafe { crate::syscall::capture::UserIn::new(core::ptr::from_ref(oa_ref), rq) };
        // SAFETY: `iosb_ref` points to a local stack `IO_STATUS_BLOCK` valid across `create_file`.
        let iosb_out =
            unsafe { crate::syscall::capture::UserOut::new(core::ptr::from_mut(iosb_ref), rq) };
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
    let body = || {
        // SAFETY: invoked inside `with_kernel_previous_mode`, so `PreviousMode` is `KernelMode`.
        let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        create_svi_inner(&rq, &mut handle, &oa, &mut iosb)
    };
    // SAFETY: kernel-mode export creating System Volume Information directory;
    // switch `PreviousMode` to `KernelMode` across IRP dispatch so external
    // filesystem/filter drivers calling `ExGetPreviousMode()` or
    // `SeAssignSecurity` observe `KernelMode`.
    unsafe { crate::kcore::thread::with_kernel_previous_mode(body) }
}
