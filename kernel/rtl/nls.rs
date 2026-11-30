//! The OEM code page's variables, which file systems import to decide
//! how to treat bytes of a short name (`ntifs.h`: `NLS_MB_OEM_CODE_PAGE_TAG`,
//! `NLS_OEM_LEAD_BYTE_INFO`, read by `FsRtlIsLeadDbcsCharacter`).
//!
//! NK's OEM page is 437, Windows' for the English (United States)
//! system locale: one byte per character, so no byte leads a
//! double-byte character.

#![allow(non_upper_case_globals)]

/// `NlsMbOemCodePageTag`: a `BOOLEAN`, true when the OEM page has
/// double-byte characters. 437 has none.
#[repr(transparent)]
pub struct Tag(u8);

impl Tag {
    /// The address drivers import.
    pub const fn address(&'static self) -> *const () {
        (&raw const self.0).cast()
    }
}

/// The tag: 437 has no double-byte characters.
pub static NlsMbOemCodePageTag: Tag = Tag(0);

/// For each byte, whether it leads a double-byte character: none do.
static LEAD_BYTES: [u16; 256] = [0; 256];

/// `NlsOemLeadByteInfo`: a pointer to the page's lead-byte table.
#[repr(transparent)]
pub struct LeadByteInfo(*const u16);

// SAFETY: immutable, and the pointer names a static.
unsafe impl Sync for LeadByteInfo {}

impl LeadByteInfo {
    /// The address drivers import.
    pub const fn address(&'static self) -> *const () {
        (&raw const self.0).cast()
    }
}

/// The table no byte of which leads.
pub static NlsOemLeadByteInfo: LeadByteInfo = LeadByteInfo(LEAD_BYTES.as_ptr());

/// `NlsMbCodePageTag`: `BOOLEAN`, true when the ANSI code page is MBCS (CP1252 is SBCS = 0).
pub static NlsMbCodePageTag: Tag = Tag(0);

/// Exported `USHORT` codepage variable (`NlsAnsiCodePage`, `NlsOemCodePage`).
#[repr(transparent)]
pub struct CodePage(u16);

impl CodePage {
    /// The address drivers import.
    pub const fn address(&'static self) -> *const () {
        (&raw const self.0).cast()
    }
}

/// `NlsAnsiCodePage`: `1252` (Windows-1252, English US).
pub static NlsAnsiCodePage: CodePage = CodePage(1252);

/// `NlsOemCodePage`: `437` (IBM437, English US).
pub static NlsOemCodePage: CodePage = CodePage(437);

/// `RtlGetDefaultCodePage`: return default ANSI (1252) and OEM (437) code pages.
///
/// # Safety
/// `ansi_code_page` and `oem_code_page` are writable when non-null.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlGetDefaultCodePage(ansi_code_page: *mut u16, oem_code_page: *mut u16) {
    // SAFETY: per the contract.
    unsafe {
        if !ansi_code_page.is_null() {
            ansi_code_page.write_unaligned(1252);
        }
        if !oem_code_page.is_null() {
            oem_code_page.write_unaligned(437);
        }
    }
}

/// `CPTABLEINFO` (Windows `ntifs.h`, 64 bytes on x64).
#[repr(C)]
#[allow(non_snake_case, clippy::upper_case_acronyms)]
pub struct CPTABLEINFO {
    pub CodePage: u16,
    pub MaximumCharacterSize: u16,
    pub DefaultChar: u16,
    pub UniDefaultChar: u16,
    pub TransDefaultChar: u16,
    pub TransUniDefaultChar: u16,
    pub DBCSCodePage: u16,
    pub LeadByte: [u8; 12],
    pub MultiByteTable: *mut u16,
    pub WideCharTable: *mut core::ffi::c_void,
    pub DBCSRanges: *mut u16,
    pub DBCSOffsets: *mut u16,
}

static IDENTITY_MB_TO_W: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = i as u16;
        i += 1;
    }
    t
};

/// `RtlInitCodePageTable`: initialize a `CPTABLEINFO` from an NLS code-page table
/// buffer (or fallback to SBCS identity for CP1252/CP437).
///
/// # Safety
/// `table_base` points to an NLS code-page file header; `code_page_table` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlInitCodePageTable(
    table_base: *mut u16,
    code_page_table: *mut CPTABLEINFO,
) {
    if code_page_table.is_null() {
        return;
    }
    let mut info = CPTABLEINFO {
        CodePage: 1252,
        MaximumCharacterSize: 1,
        DefaultChar: u16::from(b'?'),
        UniDefaultChar: u16::from(b'?'),
        TransDefaultChar: u16::from(b'?'),
        TransUniDefaultChar: u16::from(b'?'),
        DBCSCodePage: 0,
        LeadByte: [0; 12],
        MultiByteTable: IDENTITY_MB_TO_W.as_ptr().cast_mut(),
        WideCharTable: core::ptr::null_mut(),
        DBCSRanges: core::ptr::null_mut(),
        DBCSOffsets: core::ptr::null_mut(),
    };
    if !table_base.is_null() {
        // Windows NLS `.nls` header: [0]=HeaderSize(words, 0x0D), [1]=CodePage,
        // [2]=MaxCharSize, [3]=DefaultChar, [4]=UniDefaultChar,
        // [5]=TransDefaultChar, [6]=TransUniDefaultChar, [7..13]=LeadBytes(12B).
        // SAFETY: per the contract.
        unsafe {
            let hdr_words = table_base.read_unaligned() as usize;
            if hdr_words >= 13 {
                info.CodePage = table_base.add(1).read_unaligned();
                info.MaximumCharacterSize = table_base.add(2).read_unaligned().max(1);
                info.DefaultChar = table_base.add(3).read_unaligned();
                info.UniDefaultChar = table_base.add(4).read_unaligned();
                info.TransDefaultChar = table_base.add(5).read_unaligned();
                info.TransUniDefaultChar = table_base.add(6).read_unaligned();
                core::ptr::copy_nonoverlapping(
                    table_base.add(7).cast::<u8>(),
                    info.LeadByte.as_mut_ptr(),
                    12,
                );
                info.MultiByteTable = table_base.add(hdr_words);
            }
        }
    }
    // SAFETY: per the contract.
    unsafe { code_page_table.write_unaligned(info) };
}

/// `RtlCustomCPToUnicodeN`: convert SBCS bytes using `custom_cp` to UTF-16LE.
///
/// # Safety
/// Pointers follow the NT `RtlCustomCPToUnicodeN` contract.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlCustomCPToUnicodeN(
    custom_cp: *const CPTABLEINFO,
    unicode_string: *mut u16,
    max_bytes_in_unicode_string: u32,
    bytes_in_unicode_string: *mut u32,
    custom_cp_string: *const u8,
    bytes_in_custom_cp_string: u32,
) -> nk_ntabi::status::NTSTATUS {
    let max_chars = (max_bytes_in_unicode_string / 2) as usize;
    let count = (bytes_in_custom_cp_string as usize).min(max_chars);
    let table = if !custom_cp.is_null() {
        // SAFETY: per the contract.
        unsafe { (*custom_cp).MultiByteTable }
    } else {
        core::ptr::null_mut()
    };
    for i in 0..count {
        // SAFETY: per the contract.
        let b = unsafe { custom_cp_string.add(i).read() } as usize;
        let w = if !table.is_null() {
            // SAFETY: `MultiByteTable` has 256 `u16` entries.
            unsafe { table.add(b).read_unaligned() }
        } else {
            b as u16
        };
        if !unicode_string.is_null() {
            // SAFETY: per the contract.
            unsafe { unicode_string.add(i).write_unaligned(w) };
        }
    }
    if !bytes_in_unicode_string.is_null() {
        // SAFETY: per the contract.
        unsafe { bytes_in_unicode_string.write_unaligned((count * 2) as u32) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `RtlUnicodeToCustomCPN`: convert UTF-16LE to SBCS bytes using `custom_cp`.
///
/// # Safety
/// Pointers follow the NT `RtlUnicodeToCustomCPN` contract.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlUnicodeToCustomCPN(
    _custom_cp: *const CPTABLEINFO,
    custom_cp_string: *mut u8,
    max_bytes_in_custom_cp_string: u32,
    bytes_in_custom_cp_string: *mut u32,
    unicode_string: *const u16,
    bytes_in_unicode_string: u32,
) -> nk_ntabi::status::NTSTATUS {
    let chars = (bytes_in_unicode_string / 2) as usize;
    let count = chars.min(max_bytes_in_custom_cp_string as usize);
    for i in 0..count {
        // SAFETY: per the contract.
        let w = unsafe { unicode_string.add(i).read_unaligned() };
        let b = if w <= 0xFF { w as u8 } else { b'?' };
        if !custom_cp_string.is_null() {
            // SAFETY: per the contract.
            unsafe { custom_cp_string.add(i).write(b) };
        }
    }
    if !bytes_in_custom_cp_string.is_null() {
        // SAFETY: per the contract.
        unsafe { bytes_in_custom_cp_string.write_unaligned(count as u32) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `RtlMultiByteToUnicodeSize`: bytes needed to hold the UTF-16 conversion of
/// an SBCS multi-byte string.
///
/// # Safety
/// `bytes_in_unicode_string` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlMultiByteToUnicodeSize(
    bytes_in_unicode_string: *mut u32,
    _multi_byte_string: *const u8,
    bytes_in_multi_byte_string: u32,
) -> nk_ntabi::status::NTSTATUS {
    if !bytes_in_unicode_string.is_null() {
        // SAFETY: per the contract.
        unsafe {
            bytes_in_unicode_string.write_unaligned(bytes_in_multi_byte_string.saturating_mul(2))
        };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `RtlUnicodeToMultiByteSize`: bytes needed to hold the SBCS conversion of
/// a UTF-16 string.
///
/// # Safety
/// `bytes_in_multi_byte_string` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlUnicodeToMultiByteSize(
    bytes_in_multi_byte_string: *mut u32,
    _unicode_string: *const u16,
    bytes_in_unicode_string: u32,
) -> nk_ntabi::status::NTSTATUS {
    if !bytes_in_multi_byte_string.is_null() {
        // SAFETY: per the contract.
        unsafe { bytes_in_multi_byte_string.write_unaligned(bytes_in_unicode_string / 2) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `RtlUpcaseUnicodeToMultiByteN`: uppercase and convert UTF-16LE to SBCS bytes.
///
/// # Safety
/// Pointers follow the NT `RtlUpcaseUnicodeToMultiByteN` contract.
#[allow(non_snake_case)]
pub unsafe extern "C" fn RtlUpcaseUnicodeToMultiByteN(
    multi_byte_string: *mut u8,
    max_bytes_in_multi_byte_string: u32,
    bytes_in_multi_byte_string: *mut u32,
    unicode_string: *const u16,
    bytes_in_unicode_string: u32,
) -> nk_ntabi::status::NTSTATUS {
    let chars = (bytes_in_unicode_string / 2) as usize;
    let count = chars.min(max_bytes_in_multi_byte_string as usize);
    for i in 0..count {
        // SAFETY: per the contract.
        let w = unsafe { unicode_string.add(i).read_unaligned() };
        let b = if (u16::from(b'a')..=u16::from(b'z')).contains(&w) {
            (w as u8) - 32
        } else if w <= 0xFF {
            w as u8
        } else {
            b'?'
        };
        if !multi_byte_string.is_null() {
            // SAFETY: per the contract.
            unsafe { multi_byte_string.add(i).write(b) };
        }
    }
    if !bytes_in_multi_byte_string.is_null() {
        // SAFETY: per the contract.
        unsafe { bytes_in_multi_byte_string.write_unaligned(count as u32) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}
