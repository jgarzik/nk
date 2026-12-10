//! Pure decoding helpers for `RTL_USER_PROCESS_PARAMETERS` strings and
//! environment blocks (`NtCreateUserProcess`).
//!
//! Operates exclusively on already-captured byte slices so all UTF-16LE
//! slicing, offset bounds, double-NUL scanning, and truncation cases are
//! host-testable without touching user memory.

use alloc::vec::Vec;

/// Maximum UTF-16 code units permitted in a single process-parameter string.
pub const MAX_PARAM_UNITS: usize = 32768;

/// Maximum explicit `EnvironmentSize` accepted from `RTL_USER_PROCESS_PARAMETERS`.
pub const MAX_EXPLICIT_ENV_BYTES: usize = 256 * 1024;

/// Maximum bytes scanned when discovering a double-NUL-terminated environment
/// block without an explicit `EnvironmentSize`.
pub const MAX_SCAN_ENV_BYTES: usize = 64 * 1024;

/// Why decoding a process-parameter string or inline environment slice failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamsError {
    /// String length exceeds [`MAX_PARAM_UNITS`] (`STATUS_INVALID_PARAMETER`).
    InvalidParameter,
    /// Denormalized offset + length falls outside the captured parameter block
    /// (`STATUS_ACCESS_VIOLATION`).
    OutOfBounds,
    /// Fallible heap reservation failed (`STATUS_INSUFFICIENT_RESOURCES`).
    NoMemory,
}

/// The environment the first user process (`smss.exe`) starts with, for a
/// system root such as `C:\\Windows`, as Windows' host silo builds it
/// (`PspInitializeProtectedProcessParameters`): the system directory as
/// `Path`, the root's drive as `SystemDrive`, then `SystemRoot`, each
/// NUL-terminated, the block ending in a second NUL.
pub fn first_process_environment(system_root: &str) -> Vec<u16> {
    let drive: alloc::string::String = system_root.chars().take(2).collect();
    alloc::format!(
        "Path={system_root}\\System32\0SystemDrive={drive}\0SystemRoot={system_root}\0\0"
    )
    .encode_utf16()
    .collect()
}

/// Validate a `UNICODE_STRING.Length` byte count for a process-parameter string
/// and return `(utf16_units, even_byte_len)`.
pub const fn validated_string_len(byte_len: u16) -> Result<(usize, usize), ParamsError> {
    let units = (byte_len as usize) / 2;
    if units > MAX_PARAM_UNITS {
        return Err(ParamsError::InvalidParameter);
    }
    Ok((units, units * 2))
}

/// Decode a little-endian UTF-16 byte slice into a NUL-terminated `Vec<u16>`
/// using fallible reservation.
pub fn decode_utf16_nul(raw: &[u8]) -> Result<Vec<u16>, ParamsError> {
    let units = raw.len() / 2;
    let mut out = Vec::new();
    out.try_reserve_exact(units + 1)
        .map_err(|_| ParamsError::NoMemory)?;
    for chunk in raw.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(*chunk));
    }
    out.push(0);
    Ok(out)
}

/// Extract a denormalized inline UTF-16LE parameter string at `offset..offset+byte_len`
/// from `raw_block`, returning a NUL-terminated `Vec<u16>`.
pub fn extract_inline_string(
    raw_block: &[u8],
    offset: usize,
    length_bytes: u16,
) -> Result<Vec<u16>, ParamsError> {
    let (_units, byte_len) = validated_string_len(length_bytes)?;
    let end = offset
        .checked_add(byte_len)
        .ok_or(ParamsError::OutOfBounds)?;
    let slice = raw_block.get(offset..end).ok_or(ParamsError::OutOfBounds)?;
    decode_utf16_nul(slice)
}

/// Decode an explicit-length UTF-16LE environment byte slice into `Vec<u16>`,
/// guaranteeing trailing double-NUL termination.
pub fn decode_environment_bytes(raw: &[u8]) -> Result<Vec<u16>, ParamsError> {
    let units = raw.len() / 2;
    let mut env = Vec::new();
    env.try_reserve_exact(units + 2)
        .map_err(|_| ParamsError::NoMemory)?;
    for chunk in raw.as_chunks::<2>().0 {
        env.push(u16::from_le_bytes(*chunk));
    }
    ensure_double_nul(&mut env)?;
    Ok(env)
}

/// Extract an inline (denormalized) environment block from `raw_block` starting
/// at `offset`, either using `declared_size` (when in `1..=MAX_EXPLICIT_ENV_BYTES`)
/// or scanning up to [`MAX_SCAN_ENV_BYTES`] for a double-NUL terminator.
pub fn extract_inline_environment(
    raw_block: &[u8],
    offset: usize,
    declared_size: usize,
) -> Result<Vec<u16>, ParamsError> {
    if declared_size > 0 && declared_size <= MAX_EXPLICIT_ENV_BYTES {
        let bytes_len = declared_size & !1;
        let end = offset
            .checked_add(bytes_len)
            .ok_or(ParamsError::OutOfBounds)?;
        let slice = raw_block.get(offset..end).ok_or(ParamsError::OutOfBounds)?;
        return decode_environment_bytes(slice);
    }
    let mut env = Vec::new();
    if let Some(slice) = raw_block.get(offset..) {
        let max_bytes = slice.len().min(MAX_SCAN_ENV_BYTES);
        let mut prev_nul = false;
        for (i, chunk) in slice[..max_bytes].as_chunks::<2>().0.iter().enumerate() {
            let ch = u16::from_le_bytes(*chunk);
            env.try_reserve(1).map_err(|_| ParamsError::NoMemory)?;
            env.push(ch);
            if ch == 0 {
                if prev_nul || i == 0 {
                    break;
                }
                prev_nul = true;
            } else {
                prev_nul = false;
            }
        }
    }
    ensure_double_nul(&mut env)?;
    Ok(env)
}

/// Guarantee `env` ends with `[0, 0]` (double-NUL UTF-16 termination).
pub fn ensure_double_nul(env: &mut Vec<u16>) -> Result<(), ParamsError> {
    if !env.ends_with(&[0, 0]) {
        if env.last() != Some(&0) {
            env.try_reserve(2).map_err(|_| ParamsError::NoMemory)?;
            env.push(0);
            env.push(0);
        } else {
            env.try_reserve(1).map_err(|_| ParamsError::NoMemory)?;
            env.push(0);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn first_process_environment_is_windows_order() {
        let env: alloc::string::String =
            char::decode_utf16(first_process_environment("C:\\Windows"))
                .map(|c| c.unwrap())
                .collect();
        assert_eq!(
            env,
            "Path=C:\\Windows\\System32\0SystemDrive=C:\0SystemRoot=C:\\Windows\0\0"
        );
    }

    use super::*;
    use alloc::vec;

    fn utf16_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn inline_string_decoding_and_bounds() {
        let mut block = vec![0u8; 64];
        let hello = utf16_bytes("hello");
        block[16..16 + hello.len()].copy_from_slice(&hello);
        let got = extract_inline_string(&block, 16, hello.len() as u16).unwrap();
        assert_eq!(
            got,
            [
                u16::from(b'h'),
                u16::from(b'e'),
                u16::from(b'l'),
                u16::from(b'l'),
                u16::from(b'o'),
                0
            ]
        );

        // Out-of-bounds offset or overflow returns OutOfBounds.
        assert_eq!(
            extract_inline_string(&block, 60, 10),
            Err(ParamsError::OutOfBounds)
        );
        assert_eq!(
            extract_inline_string(&block, usize::MAX, 4),
            Err(ParamsError::OutOfBounds)
        );
        // Odd byte length truncates trailing byte cleanly.
        let odd = extract_inline_string(&block, 16, 5).unwrap();
        assert_eq!(odd, [u16::from(b'h'), u16::from(b'e'), 0]);
    }

    #[test]
    fn inline_environment_explicit_and_scanned() {
        let mut block = vec![0u8; 96];
        let env_raw = utf16_bytes("A=1\0B=2\0\0");
        block[20..20 + env_raw.len()].copy_from_slice(&env_raw);

        let scanned = extract_inline_environment(&block, 20, 0).unwrap();
        assert_eq!(scanned, "A=1\0B=2\0\0".encode_utf16().collect::<Vec<_>>());

        // Explicit length without trailing NULs still ends with double-NUL.
        let explicit = extract_inline_environment(&block, 20, 6).unwrap();
        assert_eq!(explicit, "A=1\0\0".encode_utf16().collect::<Vec<_>>());

        // Explicit out-of-bounds rejected.
        assert_eq!(
            extract_inline_environment(&block, 90, 20),
            Err(ParamsError::OutOfBounds)
        );
    }

    #[test]
    fn params_parsers_survive_prng_corruption_sweep() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut buf = Vec::new();
        buf.try_reserve_exact(128).unwrap();
        for _ in 0..2_000 {
            buf.clear();
            let len = (next() as usize) % 128;
            for _ in 0..len {
                buf.push(next() as u8);
            }
            let off = (next() as usize) % 160;
            let str_len = (next() as u16) % 200;
            extract_inline_string(&buf, off, str_len).ok();
            extract_inline_environment(&buf, off, (next() as usize) % 200).ok();
            extract_inline_environment(&buf, off, 0).ok();
        }
    }
}
