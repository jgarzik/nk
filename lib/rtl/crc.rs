//! NT 64-bit CRC (`RtlCrc64`) and CRC-32C (`RtlCrc32`).
//!
//! Uses the Windows 10 `ntoskrnl.exe` reflected polynomial
//! `0x9A6C_9329_AC4B_C9B5` with pre/post bitwise inversion (`!initial_crc` in,
//! `!crc` out).

const POLY: u64 = 0x9A6C_9329_AC4B_C9B5;

const fn make_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if c & 1 != 0 {
                c = (c >> 1) ^ POLY;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static TABLE: [u64; 256] = make_table();

use nk_pod::ByteSource;

/// [`RtlCrc32`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcrc32):
/// the checksum of [RFC 3720](https://www.rfc-editor.org/rfc/rfc3720#appendix-B.4)
/// (CRC-32C, Castagnoli), which chains through `initial`. It is not the
/// polynomial of `RtlComputeCrc32`.
pub fn crc32c(bytes: impl Iterator<Item = u8>, initial: u32) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    !bytes.fold(!initial, |crc, byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            crc >> 1 ^ if crc & 1 != 0 { POLY } else { 0 }
        })
    })
}

/// Compute NT `RtlCrc64(data, initial_crc)` over any [`ByteSource`].
pub fn crc64(data: &(impl ByteSource + ?Sized), initial_crc: u64) -> u64 {
    let mut crc = !initial_crc;
    let len = data.len();
    let mut off = 0usize;
    let mut chunk = [0u8; 64];
    while off < len {
        let take = (len - off).min(chunk.len());
        if !data.copy_at(off, &mut chunk[..take]) {
            break;
        }
        for &b in &chunk[..take] {
            let idx = ((crc as u8) ^ b) as usize;
            crc = (crc >> 8) ^ TABLE[idx];
        }
        off += take;
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_windows_ntoskrnl() {
        let runtime_table = make_table();
        assert_eq!(runtime_table, TABLE);
        assert_eq!(TABLE[0], 0);
        assert_eq!(TABLE[1], 0x7F6E_F0C8_3035_8979);
        assert_eq!(TABLE[2], 0xFEDD_E190_606B_12F2);
        assert_eq!(TABLE[128], POLY);
        assert_eq!(TABLE[255], 0x2ADA_5047_EFEC_8728);
    }

    #[test]
    fn crc64_empty_and_streaming() {
        assert_eq!(crc64(b"", 0), 0);
        assert_eq!(crc64(b"", 0x1234_5678), 0x1234_5678);
        let full = crc64(b"123456789", 0);
        let part1 = crc64(b"1234", 0);
        let part2 = crc64(b"56789", part1);
        assert_eq!(full, part2);
        assert_ne!(full, 0);
    }
}
