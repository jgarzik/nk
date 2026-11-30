//! NT 64-bit CRC (`RtlCrc64`).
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

/// Compute NT `RtlCrc64(data, initial_crc)`.
pub fn crc64(data: &[u8], initial_crc: u64) -> u64 {
    let mut crc = !initial_crc;
    for &b in data {
        let idx = ((crc as u8) ^ b) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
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
