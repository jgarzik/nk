//! The length rules of `ZwQuerySystemInformation` and
//! `RtlQueryModuleInformation`, and the path a loaded module is
//! reported under.
//!
//! What length a class accepts, what it reports as the length needed, and
//! how much of a list that does not fit is still written are what Windows
//! 10 19045.2006 answers a program: class by class in the `sys.length`
//! lines of `oracle/user/nkt.txt`, which `nkt.exe` prints on Windows and on
//! NK alike. The module list of class 11 was asked for with buffers that
//! end inside its header, inside and between its entries and past its end.

/// Bytes of one module in the list of class 11
/// (`RTL_PROCESS_MODULE_INFORMATION`), and of the count before them.
pub const MODULE_ENTRY: u32 = 0x128;
pub const MODULES_HEADER: u32 = 8;
/// Bytes of a module's path, its terminator included.
pub const PATH_LENGTH: usize = 256;

/// How a class with a structure of fixed size treats the caller's
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fixed {
    /// The length must be the structure's size exactly.
    Exactly(u32),
    /// The length must be at least the structure's size.
    AtLeast(u32),
    /// The structure has grown: any length from the size it first had is
    /// taken, and as much of it as fits is written.
    Grown { least: u32, whole: u32 },
}

/// What a query of such a class does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedAnswer {
    /// Whether the structure is written; else the status is
    /// `STATUS_INFO_LENGTH_MISMATCH`.
    pub fits: bool,
    /// What is reported as the length, written or not.
    pub length: u32,
}

impl Fixed {
    pub fn answer(self, given: u32) -> FixedAnswer {
        let (fits, length) = match self {
            Fixed::Exactly(size) => (given == size, size),
            Fixed::AtLeast(size) => (given >= size, size),
            Fixed::Grown { least, whole } if given >= least => (true, given.min(whole)),
            Fixed::Grown { whole, .. } => (false, whole),
        };
        FixedAnswer { fits, length }
    }
}

/// What a query for the list of `count` modules does with a buffer of
/// `given` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleList {
    /// How many entries are written: those that fit whole, from the
    /// first.
    pub entries: u32,
    /// Whether the count, which is always of all the modules, is
    /// written: the buffer holds at least the header.
    pub count: bool,
    /// The length reported: what the whole list needs.
    pub needed: u32,
    /// Whether everything fit; else `STATUS_INFO_LENGTH_MISMATCH`.
    pub complete: bool,
}

pub fn module_list(count: u32, given: u32) -> ModuleList {
    let needed = MODULES_HEADER + MODULE_ENTRY * count;
    let entries = (given.saturating_sub(MODULES_HEADER) / MODULE_ENTRY).min(count);
    ModuleList {
        entries,
        count: given >= MODULES_HEADER,
        needed,
        complete: given >= MODULES_HEADER && entries == count,
    }
}

/// The two sizes `RtlQueryModuleInformation` reports a module in:
/// its base alone, or base, size and path.
pub const AUX_BASIC: u32 = 8;
pub const AUX_EXTENDED: u32 = 0x110;

/// What `RtlQueryModuleInformation` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxAnswer {
    /// A size per module that is neither of the two:
    /// `STATUS_INVALID_PARAMETER_2`. The length is left alone.
    BadSize,
    /// A buffer that is not aligned for a pointer:
    /// `STATUS_INVALID_PARAMETER_3`. The length is left alone.
    Misaligned,
    /// No buffer: success, and the length is set to what is needed.
    Needed(u32),
    /// A buffer too small: `STATUS_BUFFER_TOO_SMALL`, and the length is
    /// set to what is needed.
    TooSmall(u32),
    /// Every module is written; the length is set to the bytes written.
    Written(u32),
}

/// Decide a call for `count` modules: `buffer` is the buffer's address,
/// zero for none, and `given` the length the caller states.
pub fn aux_modules(count: u32, size_per_module: u32, buffer: usize, given: u32) -> AuxAnswer {
    if size_per_module != AUX_BASIC && size_per_module != AUX_EXTENDED {
        return AuxAnswer::BadSize;
    }
    if buffer % 8 != 0 {
        return AuxAnswer::Misaligned;
    }
    let needed = count * size_per_module;
    if buffer == 0 {
        AuxAnswer::Needed(needed)
    } else if given < needed {
        AuxAnswer::TooSmall(needed)
    } else {
        AuxAnswer::Written(needed)
    }
}

/// Where a loaded image is said to have come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The kernel and what goes by its side: `\SystemRoot\system32`.
    System,
    /// A driver: `\SystemRoot\System32\drivers`, which NK's boot files
    /// stand for.
    Driver,
}

/// The path a module is reported under, as bytes with a terminator, and
/// where the file name begins in it. A path too long for the field is
/// cut to fit, as Windows cuts it.
pub fn module_path(origin: Origin, file_name: &[u8]) -> ([u8; PATH_LENGTH], u16) {
    let directory: &[u8] = match origin {
        Origin::System => b"\\SystemRoot\\system32\\",
        Origin::Driver => b"\\SystemRoot\\System32\\drivers\\",
    };
    let mut path = [0u8; PATH_LENGTH];
    let bytes = directory.iter().chain(file_name).take(PATH_LENGTH - 1);
    for (slot, &byte) in path.iter_mut().zip(bytes) {
        *slot = byte;
    }
    (path, file_name_offset(&path))
}

/// Where the file name begins in a terminated path: after its last
/// backslash, or at its start if it has none.
pub fn file_name_offset(path: &[u8]) -> u16 {
    let length = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    path[..length]
        .iter()
        .rposition(|&b| b == b'\\')
        .map_or(0, |at| at as u16 + 1)
}

/// Encode an inline `UNICODE_STRING` + UTF-16LE NUL-terminated path into `out`
/// (used by `SystemSystemPartitionInformation` class 98, matching Windows 10
/// 19045.2006 where `Buffer` points to `user_buf_addr + 16`).
///
/// Returns `Ok(total_bytes)` when `out` is large enough, or `Err(needed_bytes)`
/// when `out.len() < needed_bytes` (so the caller returns
/// `STATUS_BUFFER_TOO_SMALL` with `ReturnLength = needed_bytes`).
pub fn encode_unicode_string_info(
    path: &str,
    user_buf_addr: u64,
    out: &mut [u8],
) -> Result<u32, u32> {
    let units = path.encode_utf16().count();
    let str_bytes = units.checked_mul(2).and_then(|n| u16::try_from(n).ok());
    let max_bytes = str_bytes.and_then(|n| n.checked_add(2));
    let (Some(str_bytes), Some(max_bytes)) = (str_bytes, max_bytes) else {
        return Err(0);
    };
    let total = 16usize.saturating_add(usize::from(max_bytes));
    let Ok(total_u32) = u32::try_from(total) else {
        return Err(0);
    };
    if out.len() < total {
        return Err(total_u32);
    }
    let Some(dst) = out.get_mut(..total) else {
        return Err(total_u32);
    };
    dst.fill(0);
    if let Some(slot) = dst.get_mut(0..2) {
        slot.copy_from_slice(&str_bytes.to_le_bytes());
    }
    if let Some(slot) = dst.get_mut(2..4) {
        slot.copy_from_slice(&max_bytes.to_le_bytes());
    }
    if let Some(slot) = dst.get_mut(8..16) {
        slot.copy_from_slice(&user_buf_addr.wrapping_add(16).to_le_bytes());
    }
    let mut off = 16usize;
    for u in path.encode_utf16() {
        let Some(end) = off.checked_add(2) else {
            return Err(total_u32);
        };
        if let Some(slot) = dst.get_mut(off..end) {
            slot.copy_from_slice(&u.to_le_bytes());
        }
        off = end;
    }
    Ok(total_u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_of_exact_size_takes_that_length_only() {
        let class = Fixed::Exactly(0x40);
        assert_eq!(
            class.answer(0x40),
            FixedAnswer {
                fits: true,
                length: 0x40
            }
        );
        for given in [0, 8, 0x3F, 0x41, 0x1000] {
            let answer = class.answer(given);
            assert!(!answer.fits, "{given:#x}");
            // The length needed is reported all the same.
            assert_eq!(answer.length, 0x40);
        }
    }

    #[test]
    fn a_class_of_minimum_size_takes_larger_buffers() {
        let class = Fixed::AtLeast(2);
        assert!(!class.answer(0).fits);
        assert!(!class.answer(1).fits);
        for given in [2, 3, 0x100] {
            assert_eq!(
                class.answer(given),
                FixedAnswer {
                    fits: true,
                    length: 2
                }
            );
        }
    }

    #[test]
    fn a_structure_that_has_grown_is_cut_to_the_buffer() {
        let class = Fixed::Grown { least: 4, whole: 8 };
        for (given, fits, length) in [
            (0, false, 8),
            (3, false, 8),
            (4, true, 4),
            (5, true, 5),
            (8, true, 8),
            (0x100, true, 8),
        ] {
            assert_eq!(class.answer(given), FixedAnswer { fits, length });
        }
    }

    #[test]
    fn no_buffer_reports_what_the_module_list_needs() {
        let list = module_list(3, 0);
        assert_eq!(
            list,
            ModuleList {
                entries: 0,
                count: false,
                needed: 8 + 3 * 0x128,
                complete: false
            }
        );
    }

    #[test]
    fn a_short_buffer_gets_the_whole_count_and_the_entries_that_fit() {
        // The header alone: the count, no entries.
        let list = module_list(3, 8);
        assert_eq!((list.entries, list.count, list.complete), (0, true, false));
        // One byte short of the second entry.
        let list = module_list(3, 8 + 2 * 0x128 - 1);
        assert_eq!((list.entries, list.count, list.complete), (1, true, false));
        // Less than the header.
        let list = module_list(3, 7);
        assert_eq!((list.entries, list.count, list.complete), (0, false, false));
        assert_eq!(list.needed, 8 + 3 * 0x128);
    }

    #[test]
    fn a_buffer_that_holds_the_list_is_complete() {
        for given in [8 + 3 * 0x128, 8 + 3 * 0x128 + 1, 0x10000] {
            let list = module_list(3, given);
            assert_eq!((list.entries, list.count, list.complete), (3, true, true));
            assert_eq!(list.needed, 8 + 3 * 0x128);
        }
        // No modules: the header is the list.
        assert!(module_list(0, 8).complete);
        assert!(!module_list(0, 4).complete);
    }

    #[test]
    fn module_information_comes_in_two_sizes_only() {
        for size in [0, 4, 12, 0x10, 0x108, 0x128] {
            assert_eq!(aux_modules(3, size, 0, 0), AuxAnswer::BadSize, "{size:#x}");
        }
        // The size is looked at before the buffer.
        assert_eq!(aux_modules(3, 12, 0x1001, 0), AuxAnswer::BadSize);
        assert_eq!(aux_modules(3, 8, 0x1001, 64), AuxAnswer::Misaligned);
        assert_eq!(aux_modules(3, 0x110, 0x1004, 0x1000), AuxAnswer::Misaligned);
    }

    #[test]
    fn module_information_reports_the_length_it_needs_or_wrote() {
        assert_eq!(aux_modules(3, 0x110, 0, 0), AuxAnswer::Needed(0x330));
        // With no buffer the stated length does not matter.
        assert_eq!(aux_modules(3, 0x110, 0, 0x10000), AuxAnswer::Needed(0x330));
        assert_eq!(
            aux_modules(3, 0x110, 0x1000, 0x110),
            AuxAnswer::TooSmall(0x330)
        );
        assert_eq!(
            aux_modules(3, 0x110, 0x1000, 0x32F),
            AuxAnswer::TooSmall(0x330)
        );
        assert_eq!(
            aux_modules(3, 0x110, 0x1000, 0x330),
            AuxAnswer::Written(0x330)
        );
        assert_eq!(
            aux_modules(3, 0x110, 0x1000, 0x10000),
            AuxAnswer::Written(0x330)
        );
        assert_eq!(aux_modules(3, 8, 0x1000, 24), AuxAnswer::Written(24));
    }

    fn text(path: &[u8; PATH_LENGTH]) -> &str {
        let length = path.iter().position(|&b| b == 0).unwrap();
        core::str::from_utf8(&path[..length]).unwrap()
    }

    #[test]
    fn the_kernel_and_drivers_are_reported_where_windows_keeps_them() {
        let (path, at) = module_path(Origin::System, b"ntoskrnl.exe");
        assert_eq!(text(&path), "\\SystemRoot\\system32\\ntoskrnl.exe");
        assert_eq!(&text(&path)[usize::from(at)..], "ntoskrnl.exe");
        let (path, at) = module_path(Origin::Driver, b"sioctl.sys");
        assert_eq!(text(&path), "\\SystemRoot\\System32\\drivers\\sioctl.sys");
        assert_eq!(&text(&path)[usize::from(at)..], "sioctl.sys");
    }

    #[test]
    fn a_path_too_long_is_cut_and_still_ends() {
        let name = [b'n'; 300];
        let (path, at) = module_path(Origin::Driver, &name);
        assert_eq!(path[PATH_LENGTH - 1], 0);
        assert_eq!(text(&path).len(), PATH_LENGTH - 1);
        assert_eq!(usize::from(at), "\\SystemRoot\\System32\\drivers\\".len());
    }

    #[test]
    fn a_path_without_a_backslash_is_all_file_name() {
        assert_eq!(file_name_offset(b"plain.sys\0"), 0);
        assert_eq!(file_name_offset(b"a\\b\\c.sys\0"), 4);
        // What follows the terminator is not looked at.
        assert_eq!(file_name_offset(b"a.sys\0\\junk"), 0);
        assert_eq!(file_name_offset(b""), 0);
    }

    #[test]
    fn unicode_string_info_encodes_inline_path_and_reports_needed_size() {
        let path = "\\Device\\HarddiskVolume1";
        let mut tiny = [0u8; 16];
        // 16-byte UNICODE_STRING + 23*2 + 2 NUL = 64 bytes (matches Win10 19045.2006).
        assert_eq!(
            encode_unicode_string_info(path, 0x2000_0000, &mut tiny),
            Err(64)
        );

        let mut buf = [0xEEu8; 80];
        assert_eq!(
            encode_unicode_string_info(path, 0x2000_0000, &mut buf),
            Ok(64)
        );
        assert_eq!(u16::from_le_bytes(buf[0..2].try_into().unwrap()), 46);
        assert_eq!(u16::from_le_bytes(buf[2..4].try_into().unwrap()), 48);
        assert_eq!(
            u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            0x2000_0010
        );
        let decoded: Vec<u16> = buf[16..62]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        assert_eq!(String::from_utf16(&decoded).unwrap(), path);
        assert_eq!(u16::from_le_bytes(buf[62..64].try_into().unwrap()), 0);
    }
}
