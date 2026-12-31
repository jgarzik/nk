//! Pure FAT DBCS path/name legality rules (`FsRtlIsFatDbcsLegal`).

use crate::lib::rtl::fatname;

/// Whether an OEM byte sequence is a legal FAT 8.3 name or path, honoring
/// `wildcards`, `path` (multi-component backslash separation), and
/// `leading_backslash`.
pub fn is_fat_dbcs_legal(
    bytes: &[u8],
    wildcards: bool,
    path: bool,
    leading_backslash: bool,
) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut slice = bytes;
    if slice.first() == Some(&b'\\') {
        if !leading_backslash {
            return false;
        }
        slice = &slice[1..];
        if slice.is_empty() {
            // Bare root `\` is legal when leading backslash is permitted.
            return true;
        }
    }
    if !path {
        return fatname::is_fat_legal(slice, wildcards);
    }
    // Path mode: split on `\`; reject empty components (`\\` or trailing `\`);
    // wildcards are only allowed in the final component.
    let mut parts = slice.split(|&b| b == b'\\').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            return false;
        }
        let is_last = parts.peek().is_none();
        if !fatname::is_fat_legal(part, wildcards && is_last) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_root_handling() {
        assert!(!is_fat_dbcs_legal(b"", false, false, false));
        assert!(!is_fat_dbcs_legal(b"", true, true, true));
        assert!(!is_fat_dbcs_legal(b"\\", false, true, false));
        assert!(is_fat_dbcs_legal(b"\\", false, true, true));
        assert!(is_fat_dbcs_legal(b"\\", false, false, true));
    }

    #[test]
    fn single_component_and_path_rules() {
        assert!(is_fat_dbcs_legal(b"FOO.TXT", false, false, false));
        assert!(!is_fat_dbcs_legal(b"DIR\\FOO.TXT", false, false, false));
        assert!(is_fat_dbcs_legal(b"DIR\\FOO.TXT", false, true, false));
        assert!(is_fat_dbcs_legal(b"\\DIR\\FOO.TXT", false, true, true));
        assert!(!is_fat_dbcs_legal(b"\\DIR\\FOO.TXT", false, true, false));
        assert!(!is_fat_dbcs_legal(b"DIR\\\\FOO.TXT", false, true, false));
        assert!(!is_fat_dbcs_legal(b"DIR\\FOO.TXT\\", false, true, false));
    }

    #[test]
    fn wildcards_only_allowed_in_final_component() {
        assert!(is_fat_dbcs_legal(b"DIR\\*.TXT", true, true, false));
        assert!(!is_fat_dbcs_legal(b"DIR\\*.TXT", false, true, false));
        assert!(!is_fat_dbcs_legal(b"D*R\\FOO.TXT", true, true, false));
    }
}
