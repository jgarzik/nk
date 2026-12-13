//! The OEM code page's variables, which file systems import to decide
//! how to treat bytes of a short name (`ntifs.h`: `NLS_MB_OEM_CODE_PAGE_TAG`,
//! `NLS_OEM_LEAD_BYTE_INFO`, read by `FsRtlIsLeadDbcsCharacter`).
//!
//! NK's OEM page is 437, Windows' for the English (United States)
//! system locale: one byte per character, so no byte leads a
//! double-byte character.

#![deny(unsafe_code)]
#![allow(non_upper_case_globals)]

pub(super) use crate::export::Variable;

/// `NlsMbOemCodePageTag`: a `BOOLEAN`, true when the OEM page has
/// double-byte characters. 437 has none.
pub(crate) static NlsMbOemCodePageTag: Variable<u8> = Variable::new(0);

/// For each byte, whether it leads a double-byte character: none do.
static LEAD_BYTES: [u16; 256] = [0; 256];

/// `NlsOemLeadByteInfo`: a pointer to the page's lead-byte table (no byte leads).
pub(crate) static NlsOemLeadByteInfo: Variable<&'static [u16; 256]> = Variable::new(&LEAD_BYTES);

/// `NlsMbCodePageTag`: `BOOLEAN`, true when the ANSI code page is MBCS (CP1252 is SBCS = 0).
pub(crate) static NlsMbCodePageTag: Variable<u8> = Variable::new(0);

/// `NlsAnsiCodePage`: `1252` (Windows-1252, English US).
pub(crate) static NlsAnsiCodePage: Variable<u16> = Variable::new(1252);

/// `NlsOemCodePage`: `437` (IBM437, English US).
pub(crate) static NlsOemCodePage: Variable<u16> = Variable::new(437);

/// `CPTABLEINFO` (Windows `ntifs.h`, 64 bytes on x64).
#[repr(C)]
#[allow(non_snake_case, clippy::upper_case_acronyms)]
pub(crate) struct CPTABLEINFO {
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

pub(super) static IDENTITY_MB_TO_W: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "loop index i < 256 fits in u16"
        )]
        {
            t[i] = i as u16;
        }
        i += 1;
    }
    t
};
