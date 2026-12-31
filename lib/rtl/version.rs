//! Pure OS version verification (`VerSetConditionMask`, `RtlVerifyVersionInfo`)
//! and RFC 3174 SHA-1 / RFC 4122 version-5 GUID generation
//! (`RtlGenerateClass5Guid`).
//!
//! Zero heap allocation and compiler-enforced totality.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

/// Version fields compared by [`verify_version_info`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform_id: u32,
    pub sp_major: u16,
    pub sp_minor: u16,
    pub suite_mask: u16,
    pub product_type: u8,
}

/// NK's reported Windows 10 22H2 (10.0.19045) Workstation version.
pub const NK_OS_VERSION: OsVersion = OsVersion {
    major: 10,
    minor: 0,
    build: 19045,
    platform_id: 2,
    sp_major: 0,
    sp_minor: 0,
    suite_mask: 0x0110,
    product_type: 1,
};

const VER_MINORVERSION: u32 = 0x01;
const VER_MAJORVERSION: u32 = 0x02;
const VER_BUILDNUMBER: u32 = 0x04;
const VER_PLATFORMID: u32 = 0x08;
const VER_SERVICEPACKMINOR: u32 = 0x10;
const VER_SERVICEPACKMAJOR: u32 = 0x20;
const VER_SUITENAME: u32 = 0x40;
const VER_PRODUCT_TYPE: u32 = 0x80;

/// Record comparison operator `condition` (1..=7) for each version field bit
/// set in `type_mask` (`VerSetConditionMask`).
pub const fn set_condition_mask(mut condition_mask: u64, type_mask: u32, condition: u8) -> u64 {
    let op = (condition & 0x7) as u64;
    if type_mask == 0 {
        return condition_mask;
    }
    let mut bit = 0u32;
    while bit < 8 {
        if type_mask & (1u32 << bit) != 0 {
            let shift = bit.wrapping_mul(3);
            condition_mask = (condition_mask & !(0x7u64 << shift)) | (op << shift);
        }
        bit = bit.wrapping_add(1);
    }
    condition_mask
}

const fn version_matches(actual: u32, asked: u32, condition: u8) -> bool {
    match condition {
        1 => actual == asked, // VER_EQUAL
        2 => actual > asked,  // VER_GREATER
        3 => actual >= asked, // VER_GREATER_EQUAL
        4 => actual < asked,  // VER_LESS
        5 => actual <= asked, // VER_LESS_EQUAL
        _ => false,
    }
}

const fn cond(condition_mask: u64, bit: u32) -> u8 {
    ((condition_mask >> bit.wrapping_mul(3)) & 0x7) as u8
}

/// Compare `asked` against `actual` using the operators encoded in
/// `condition_mask` for the fields named by `type_mask` (`RtlVerifyVersionInfo`).
///
/// Returns `true` when all requested comparisons hold, `false` on mismatch.
pub const fn verify_version_info(
    actual: OsVersion,
    asked: OsVersion,
    type_mask: u32,
    condition_mask: u64,
) -> bool {
    if type_mask & VER_PLATFORMID != 0
        && !version_matches(
            actual.platform_id,
            asked.platform_id,
            cond(condition_mask, 3),
        )
    {
        return false;
    }
    if type_mask & VER_PRODUCT_TYPE != 0
        && !version_matches(
            actual.product_type as u32,
            asked.product_type as u32,
            cond(condition_mask, 7),
        )
    {
        return false;
    }
    if type_mask & VER_SUITENAME != 0 {
        let a_suite = actual.suite_mask as u32;
        let q_suite = asked.suite_mask as u32;
        let ok = match cond(condition_mask, 6) {
            6 => (a_suite & q_suite) == q_suite, // VER_AND
            7 => (a_suite & q_suite) != 0,       // VER_OR
            other => version_matches(a_suite, q_suite, other),
        };
        if !ok {
            return false;
        }
    }
    if type_mask & VER_BUILDNUMBER != 0
        && !version_matches(actual.build, asked.build, cond(condition_mask, 2))
    {
        return false;
    }
    // Hierarchical comparison for (major, minor, sp_major, sp_minor).
    // `VER_BUILDNUMBER` is evaluated independently above.
    let checks: [(u32, u32, u32, u32); 4] = [
        (VER_MAJORVERSION, 1, actual.major, asked.major),
        (VER_MINORVERSION, 0, actual.minor, asked.minor),
        (
            VER_SERVICEPACKMAJOR,
            5,
            actual.sp_major as u32,
            asked.sp_major as u32,
        ),
        (
            VER_SERVICEPACKMINOR,
            4,
            actual.sp_minor as u32,
            asked.sp_minor as u32,
        ),
    ];
    let mut i = 0usize;
    let mut decided = false;
    while i < 4 {
        let (mask, bit, act, ask) = match i {
            0 => checks[0],
            1 => checks[1],
            2 => checks[2],
            _ => checks[3],
        };
        i = i.wrapping_add(1);
        if type_mask & mask == 0 || decided {
            continue;
        }
        let op = cond(condition_mask, bit);
        if !version_matches(act, ask, op) {
            return false;
        }
        if act != ask && matches!(op, 2..=5) {
            decided = true;
        }
    }
    true
}

/// Zero-allocation streaming RFC 3174 SHA-1 hasher.
pub struct Sha1 {
    h: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub const fn new() -> Self {
        Self {
            h: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 5], chunk: &[u8; 64]) {
        let mut w = [0u32; 80];
        let mut i = 0usize;
        while i < 16 {
            let base = i.wrapping_mul(4);
            let b0 = chunk.get(base).copied().unwrap_or(0);
            let b1 = chunk.get(base.wrapping_add(1)).copied().unwrap_or(0);
            let b2 = chunk.get(base.wrapping_add(2)).copied().unwrap_or(0);
            let b3 = chunk.get(base.wrapping_add(3)).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes([b0, b1, b2, b3]);
            }
            i = i.wrapping_add(1);
        }
        while i < 80 {
            let a = w.get(i.wrapping_sub(3)).copied().unwrap_or(0);
            let b = w.get(i.wrapping_sub(8)).copied().unwrap_or(0);
            let c = w.get(i.wrapping_sub(14)).copied().unwrap_or(0);
            let d = w.get(i.wrapping_sub(16)).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = (a ^ b ^ c ^ d).rotate_left(1);
            }
            i = i.wrapping_add(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (idx, &wi) in w.iter().enumerate() {
            let (f, k) = match idx {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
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

    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.total_len = self.total_len.wrapping_add(1);
            if let Some(slot) = self.block.get_mut(self.block_len) {
                *slot = byte;
                self.block_len = self.block_len.wrapping_add(1);
            }
            if self.block_len == 64 {
                Self::compress(&mut self.h, &self.block);
                self.block_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.block.get_mut(self.block_len) {
            *slot = 0x80;
            self.block_len = self.block_len.wrapping_add(1);
        }
        if self.block_len > 56 {
            if let Some(rest) = self.block.get_mut(self.block_len..) {
                rest.fill(0);
            }
            Self::compress(&mut self.h, &self.block);
            self.block_len = 0;
        }
        if let Some(rest) = self.block.get_mut(self.block_len..56) {
            rest.fill(0);
        }
        if let Some(tail) = self.block.get_mut(56..64) {
            tail.copy_from_slice(&bit_len.to_be_bytes());
        }
        Self::compress(&mut self.h, &self.block);

        let mut out = [0u8; 20];
        for (i, &word) in self.h.iter().enumerate() {
            let start = i.wrapping_mul(4);
            let end = start.wrapping_add(4);
            if let Some(dst) = out.get_mut(start..end) {
                dst.copy_from_slice(&word.to_be_bytes());
            }
        }
        out
    }
}

/// RFC 4122 version-5 (SHA-1) deterministic UUID from `namespace`
/// `(Data1, Data2, Data3, Data4)` and an iterator of input byte chunks.
///
/// Returns `(Data1, Data2, Data3, Data4)` with zero heap allocation.
#[cfg(test)]
pub fn generate_class5_guid(
    namespace: (u32, u16, u16, [u8; 8]),
    input: &[u8],
) -> (u32, u16, u16, [u8; 8]) {
    let mut hasher = Sha1::new();
    hasher.update(&namespace.0.to_be_bytes());
    hasher.update(&namespace.1.to_be_bytes());
    hasher.update(&namespace.2.to_be_bytes());
    hasher.update(&namespace.3);
    hasher.update(input);
    finish_class5_guid(hasher.finalize())
}

/// Convert a 20-byte SHA-1 digest into an RFC 4122 version-5 GUID tuple
/// `(Data1, Data2, Data3, Data4)`.
pub fn finish_class5_guid(digest: [u8; 20]) -> (u32, u16, u16, [u8; 8]) {
    let data1 = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let data2 = u16::from_be_bytes([digest[4], digest[5]]);
    let data3 = (u16::from_be_bytes([digest[6], digest[7]]) & 0x0FFF) | 0x5000;
    let mut data4 = [
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ];
    data4[0] = (data4[0] & 0x3F) | 0x80;
    (data1, data2, data3, data4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_rfc3174_vectors() {
        let mut h = Sha1::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize(),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
        // 56-byte boundary triggers the two-block finalization path.
        let mut h2 = Sha1::new();
        h2.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            h2.finalize(),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51,
                0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
            ]
        );
    }

    #[test]
    fn uuidv5_rfc4122_dns_vector() {
        // RFC 4122 Appendix B / errata: DNS namespace + "www.example.org"
        // -> 74738ff5-5367-5958-9aee-98fffdcd1876 (for python.org) /
        // DNS + "www.widgets.com" -> 21f7f8de-8051-5b89-8680-0195ef798b6a.
        let dns = (
            0x6ba7_b810,
            0x9dad,
            0x11d1,
            [0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8],
        );
        let (d1, d2, d3, d4) = generate_class5_guid(dns, b"www.widgets.com");
        assert_eq!(d1, 0x21f7_f8de);
        assert_eq!(d2, 0x8051);
        assert_eq!(d3, 0x5b89);
        assert_eq!(d4, [0x86, 0x80, 0x01, 0x95, 0xef, 0x79, 0x8b, 0x6a]);
    }

    #[test]
    fn version_condition_mask_and_hierarchy() {
        let mut mask = 0u64;
        mask = set_condition_mask(mask, VER_MAJORVERSION | VER_MINORVERSION, 3); // >=
        let asked = OsVersion {
            major: 6,
            minor: 3,
            ..NK_OS_VERSION
        };
        // 10.0 >= 6.3 must succeed via hierarchical short-circuit.
        assert!(verify_version_info(
            NK_OS_VERSION,
            asked,
            VER_MAJORVERSION | VER_MINORVERSION,
            mask
        ));
        // Independent build number must still be enforced even when major > asked.major.
        let mask_with_build = set_condition_mask(mask, VER_BUILDNUMBER, 3);
        let higher_build = OsVersion {
            major: 6,
            minor: 3,
            build: 26100,
            ..NK_OS_VERSION
        };
        assert!(!verify_version_info(
            NK_OS_VERSION,
            higher_build,
            VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER,
            mask_with_build
        ));

        // `Sha1::default()` agrees with `Sha1::new()`.
        let mut h = Sha1::default();
        h.update(b"abc");
        assert_eq!(h.finalize()[0], 0xa9);

        // `type_mask == 0` leaves condition mask unchanged.
        assert_eq!(set_condition_mask(0x1234, 0, 3), 0x1234);

        // Test all operators (EQ=1, GT=2, GE=3, LT=4, LE=5, invalid=0) and fields
        // (platform_id, product_type, suite_mask AND/OR/EQ, sp_major, sp_minor).
        let eq = set_condition_mask(0, VER_PLATFORMID, 1);
        assert!(verify_version_info(
            NK_OS_VERSION,
            NK_OS_VERSION,
            VER_PLATFORMID,
            eq
        ));
        assert!(!verify_version_info(
            NK_OS_VERSION,
            OsVersion {
                platform_id: 1,
                ..NK_OS_VERSION
            },
            VER_PLATFORMID,
            eq
        ));
        let gt = set_condition_mask(0, VER_PRODUCT_TYPE, 2);
        assert!(!verify_version_info(
            NK_OS_VERSION,
            NK_OS_VERSION,
            VER_PRODUCT_TYPE,
            gt
        ));
        assert!(verify_version_info(
            OsVersion {
                product_type: 3,
                ..NK_OS_VERSION
            },
            NK_OS_VERSION,
            VER_PRODUCT_TYPE,
            gt
        ));
        let lt = set_condition_mask(0, VER_SERVICEPACKMAJOR, 4);
        assert!(verify_version_info(
            NK_OS_VERSION,
            OsVersion {
                sp_major: 1,
                ..NK_OS_VERSION
            },
            VER_SERVICEPACKMAJOR,
            lt
        ));
        let le = set_condition_mask(0, VER_SERVICEPACKMINOR, 5);
        assert!(verify_version_info(
            NK_OS_VERSION,
            NK_OS_VERSION,
            VER_SERVICEPACKMINOR,
            le
        ));
        assert!(!verify_version_info(
            NK_OS_VERSION,
            NK_OS_VERSION,
            VER_SERVICEPACKMINOR,
            0 // invalid op 0 -> false
        ));

        // Suite mask: VER_AND (6), VER_OR (7), VER_EQUAL (1).
        let suite_and = set_condition_mask(0, VER_SUITENAME, 6);
        assert!(verify_version_info(
            NK_OS_VERSION,
            OsVersion {
                suite_mask: 0x0100,
                ..NK_OS_VERSION
            },
            VER_SUITENAME,
            suite_and
        ));
        assert!(!verify_version_info(
            NK_OS_VERSION,
            OsVersion {
                suite_mask: 0x0200,
                ..NK_OS_VERSION
            },
            VER_SUITENAME,
            suite_and
        ));
        let suite_or = set_condition_mask(0, VER_SUITENAME, 7);
        assert!(verify_version_info(
            NK_OS_VERSION,
            OsVersion {
                suite_mask: 0x0210,
                ..NK_OS_VERSION
            },
            VER_SUITENAME,
            suite_or
        ));
        let suite_eq = set_condition_mask(0, VER_SUITENAME, 1);
        assert!(verify_version_info(
            NK_OS_VERSION,
            NK_OS_VERSION,
            VER_SUITENAME,
            suite_eq
        ));
    }
}
