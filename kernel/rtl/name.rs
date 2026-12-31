//! File names, as the file-system runtime library judges them: the
//! wildcard match and the table of characters legal in a name. They
//! are `FsRtl` routines; their rules are `crate::lib::rtl::wildcard` and
//! `crate::lib::rtl::legal`.

#![deny(unsafe_code)]
#![allow(non_snake_case, non_upper_case_globals)]

/// The table itself, where drivers can read and nothing can write.
static LEGAL: [u8; 128] = crate::lib::rtl::legal::LEGAL_ANSI_CHARACTERS;

/// `FsRtlLegalAnsiCharacterArray` (`ntifs.h`): for each character below
/// 0x80, the file systems in whose names it is legal and whether it is
/// a wildcard.
pub(crate) static FsRtlLegalAnsiCharacterArray: crate::export::Variable<&'static [u8; 128]> =
    crate::export::Variable::new(&LEGAL);
